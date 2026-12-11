import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, DeleteCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;

const dynamoClient = new DynamoDBClient({ region: REGION });
const docClient = DynamoDBDocumentClient.from(dynamoClient);
const ssmClient = new SSMClient({ region: REGION });

let cachedConfig = null;
let cachedConfigAt = 0;

async function getConfig() {
    const now = Date.now();
    if (cachedConfig && now - cachedConfigAt < CONFIG_CACHE_TTL_MS) {
        return cachedConfig;
    }
    const res = await ssmClient.send(new GetParameterCommand({
        Name: SSM_CONFIG_PARAM,
        WithDecryption: true
    }));
    const raw = res?.Parameter?.Value;
    if (!raw) {
        throw new Error(`SSM 파라미터(${SSM_CONFIG_PARAM})를 찾을 수 없습니다.`);
    }
    cachedConfig = JSON.parse(raw);
    cachedConfigAt = now;
    return cachedConfig;
}

function buildHeaders(event, config, extraHeaders = {}) {
    const allowed = Array.isArray(config?.cors?.allowed_origins) ? config.cors.allowed_origins : [];
    const defaultOrigin = String(config?.cors?.default_origin || allowed[0] || '');
    const reqOrigin = event?.headers?.origin || event?.headers?.Origin || '';
    const allowOrigin = allowed.includes(reqOrigin) ? reqOrigin : defaultOrigin;

    return {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        ...(allowOrigin ? { 'Access-Control-Allow-Origin': allowOrigin } : {}),
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        Vary: 'Origin',
        ...extraHeaders
    };
}

function respond(event, config, statusCode, payload, extraHeaders = {}) {
    return {
        statusCode,
        headers: buildHeaders(event, config, extraHeaders),
        body: JSON.stringify(payload)
    };
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(value).digest('hex');
}

function extractCookie(event, name) {
    const pairs = [];
    if (Array.isArray(event?.cookies)) {
        pairs.push(...event.cookies);
    }
    const headerCookie = event?.headers?.cookie || event?.headers?.Cookie;
    if (typeof headerCookie === 'string' && headerCookie.trim()) {
        pairs.push(...headerCookie.split(';'));
    }
    for (const raw of pairs) {
        const idx = raw.indexOf('=');
        if (idx === -1) continue;
        const key = raw.slice(0, idx).trim();
        if (key === name) {
            return raw.slice(idx + 1).trim();
        }
    }
    return '';
}

function buildClearSessionCookie(config) {
    const attrs = [
        `${config.auth.session_cookie_name}=`,
        'Path=/',
        'HttpOnly',
        'Secure',
        `SameSite=${config.auth.cookie_same_site}`,
        'Max-Age=0',
        'Expires=Thu, 01 Jan 1970 00:00:00 GMT'
    ];
    if (config.auth.cookie_domain) {
        attrs.push(`Domain=${config.auth.cookie_domain}`);
    }
    return attrs.join('; ');
}

export const handler = async (event) => {
    let config = cachedConfig;
    try {
        config = await getConfig();

        // CORS Preflight(OPTIONS) 요청 처리
        if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
            return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
        }

        // 1. 요청 쿠키에서 세션 토큰 추출
        const rawToken = extractCookie(event, config.auth.session_cookie_name);
        if (!rawToken) {
            return respond(event, config, 200, {
                result: true,
                authenticated: false
            });
        }

        if (!SESSION_TOKEN_PATTERN.test(rawToken)) {
            return respond(
                event,
                config,
                200,
                { result: true, authenticated: false },
                { 'Set-Cookie': buildClearSessionCookie(config) }
            );
        }

        // 2. 세션 테이블에서 해시된 session_id 조회
        const sessionId = sha256Hex(rawToken);
        const sessionResponse = await docClient.send(new GetCommand({
            TableName: config.tables.auth_session,
            Key: { session_id: sessionId }
        }));

        const session = sessionResponse.Item;
        const nowSec = Math.floor(Date.now() / 1000);

        if (!session || nowSec > Number(session.expires_at ?? 0)) {
            if (session) {
                await docClient.send(new DeleteCommand({
                    TableName: config.tables.auth_session,
                    Key: { session_id: sessionId }
                })).catch(() => {});
            }

            return respond(
                event,
                config,
                200,
                { result: true, authenticated: false },
                { 'Set-Cookie': buildClearSessionCookie(config) }
            );
        }

        // 3. 인증된 최소 프로필만 반환 (user_uuid 미노출)
        return respond(event, config, 200, {
            result: true,
            authenticated: true,
            email: session.email,
            role: Number(session.role ?? 0)
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
