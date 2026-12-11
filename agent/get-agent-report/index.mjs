import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';
import zlib from 'zlib';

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
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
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

function decodeReport(rawReport) {
    if (rawReport instanceof Uint8Array || Buffer.isBuffer(rawReport)) {
        const buf = Buffer.from(rawReport);
        const isGzip = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b;
        const jsonText = (isGzip ? zlib.gunzipSync(buf) : buf).toString('utf8');
        return JSON.parse(jsonText);
    }
    if (typeof rawReport === 'string') {
        return JSON.parse(rawReport);
    }
    return rawReport;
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

        const [agentRes, reportRes] = await Promise.all([
            docClient.send(new GetCommand({
                TableName: config.tables.agent,
                Key: { scanner_uuid: scannerUuid }
            })),
            docClient.send(new GetCommand({
                TableName: config.tables.agent_report,
                Key: { scanner_uuid: scannerUuid }
            }))
        ]);

        const agentItem = agentRes.Item;
        if (!agentItem) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scanner_uuid(${scannerUuid})의 AI 보고서 정보를 찾을 수 없습니다.`
            });
        }

        if (String(agentItem.user_uuid || '').trim() !== requesterUuid) {
            return respond(event, config, 403, {
                result: false,
                data: '해당 AI 보고서를 조회할 권한이 없습니다.'
            });
        }

        const reportItem = reportRes.Item;
        if (!reportItem || reportItem.report === undefined) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scanner_uuid(${scannerUuid})의 AI 보고서 데이터를 찾을 수 없습니다.`
            });
        }

        const reportJson = decodeReport(reportItem.report);

        return respond(event, config, 200, {
            result: true,
            scanner_uuid: reportItem.scanner_uuid,
            data: reportJson
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
