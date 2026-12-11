import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, DeleteCommand, GetCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;
const DELETABLE_PHASES = new Set(['completed', 'failed']);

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

function buildHeaders(event, config) {
    const allowed = Array.isArray(config?.cors?.allowed_origins) ? config.cors.allowed_origins : [];
    const defaultOrigin = String(config?.cors?.default_origin || allowed[0] || '');
    const reqOrigin = event?.headers?.origin || event?.headers?.Origin || '';
    const allowOrigin = allowed.includes(reqOrigin) ? reqOrigin : defaultOrigin;

    return {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        ...(allowOrigin ? { 'Access-Control-Allow-Origin': allowOrigin } : {}),
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Methods': 'DELETE, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        Vary: 'Origin'
    };
}

function respond(event, config, statusCode, payload) {
    return {
        statusCode,
        headers: buildHeaders(event, config),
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

async function requireSession(event, config) {
    const rawToken = extractCookie(event, config.auth.session_cookie_name);
    if (!rawToken || !SESSION_TOKEN_PATTERN.test(rawToken)) {
        return null;
    }

    const sessionId = sha256Hex(rawToken);
    const res = await docClient.send(new GetCommand({
        TableName: config.tables.auth_session,
        Key: { session_id: sessionId }
    }));

    const session = res.Item;
    const nowSec = Math.floor(Date.now() / 1000);
    if (!session || !session.user_uuid || nowSec > Number(session.expires_at ?? 0)) {
        return null;
    }
    return session;
}

export const handler = async (event) => {
    let config = cachedConfig;
    try {
        config = await getConfig();

        if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
            return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
        }

        const session = await requireSession(event, config);
        if (!session) {
            return respond(event, config, 401, {
                result: false,
                data: '로그인이 필요합니다.'
            });
        }
        const requesterUuid = String(session.user_uuid).trim();

        const scannerUuid = String(
            event.queryStringParameters?.scanner_uuid ?? event.scanner_uuid ?? ''
        ).trim();

        if (!scannerUuid) {
            return respond(event, config, 400, {
                result: false,
                data: 'scanner_uuid 쿼리 스트링은 필수 값입니다.'
            });
        }

        const res = await docClient.send(new GetCommand({
            TableName: config.tables.agent,
            Key: { scanner_uuid: scannerUuid }
        }));

        const item = res.Item;
        if (!item) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scanner_uuid(${scannerUuid})의 AI 검증 정보를 찾을 수 없습니다.`
            });
        }

        if (String(item.user_uuid || '').trim() !== requesterUuid) {
            return respond(event, config, 403, {
                result: false,
                data: '해당 항목을 삭제할 권한이 없습니다.'
            });
        }

        const phase = String(item.agent_phase || '');
        if (!DELETABLE_PHASES.has(phase)) {
            return respond(event, config, 400, {
                result: false,
                agent_phase: phase,
                data: `완료 또는 실패된 AI 검증 항목만 삭제할 수 있습니다. (현재 상태: ${phase})`
            });
        }

        await Promise.all([
            docClient.send(new DeleteCommand({
                TableName: config.tables.agent,
                Key: { scanner_uuid: scannerUuid }
            })),
            docClient.send(new DeleteCommand({
                TableName: config.tables.agent_report,
                Key: { scanner_uuid: scannerUuid }
            }))
        ]);

        return respond(event, config, 200, {
            result: true,
            scanner_uuid: scannerUuid
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
