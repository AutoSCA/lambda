import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand } from '@aws-sdk/lib-dynamodb';
import crypto from 'crypto';
import zlib from 'zlib';

const client = new DynamoDBClient({
    region: process.env.AWS_REGION || 'ap-northeast-2'
});
const docClient = DynamoDBDocumentClient.from(client);

const AGENT_TABLE = process.env.DYNAMO_DB_TABLE_AGENT || 'gachon-p-project-sca-agent';
const AGENT_REPORT_TABLE = process.env.DYNAMO_DB_TABLE_AGENT_REPORT || 'gachon-p-project-sca-agent-report';
const SESSION_TABLE = process.env.DYNAMO_DB_TABLE_SESSION || 'gachon-p-project-sca-session';
const SESSION_COOKIE_NAME = process.env.SESSION_COOKIE_NAME || 'autosca_session';
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;

const ALLOWED_ORIGINS = new Set(
    (process.env.ALLOWED_ORIGINS || 'https://autosca.cloud,https://www.autosca.cloud,http://localhost:5173,http://127.0.0.1:5173')
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean)
);

function buildHeaders(event) {
    const reqOrigin = event?.headers?.origin || event?.headers?.Origin || '';
    const allowOrigin = ALLOWED_ORIGINS.has(reqOrigin) ? reqOrigin : 'https://autosca.cloud';

    return {
        'Content-Type': 'application/json',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': allowOrigin,
        'Access-Control-Allow-Credentials': 'true',
        'Access-Control-Allow-Methods': 'GET, OPTIONS',
        'Access-Control-Allow-Headers': 'Content-Type',
        Vary: 'Origin'
    };
}

function respond(event, statusCode, payload) {
    return {
        statusCode,
        headers: buildHeaders(event),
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

async function requireSession(event) {
    const rawToken = extractCookie(event, SESSION_COOKIE_NAME);
    if (!rawToken || !SESSION_TOKEN_PATTERN.test(rawToken)) {
        return null;
    }

    const sessionId = sha256Hex(rawToken);
    const res = await docClient.send(new GetCommand({
        TableName: SESSION_TABLE,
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
    if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
        return { statusCode: 200, headers: buildHeaders(event), body: '' };
    }

    try {
        const session = await requireSession(event);
        if (!session) {
            return respond(event, 401, {
                result: false,
                data: '로그인이 필요합니다.'
            });
        }
        const requesterUuid = String(session.user_uuid).trim();

        const sandboxUuid = String(
            event.queryStringParameters?.sandbox_uuid ?? event.sandbox_uuid ?? ''
        ).trim();

        if (!sandboxUuid) {
            return respond(event, 400, {
                result: false,
                data: 'sandbox_uuid 쿼리 스트링은 필수 값입니다.'
            });
        }

        const [agentRes, reportRes] = await Promise.all([
            docClient.send(new GetCommand({
                TableName: AGENT_TABLE,
                Key: { sandbox_uuid: sandboxUuid }
            })),
            docClient.send(new GetCommand({
                TableName: AGENT_REPORT_TABLE,
                Key: { sandbox_uuid: sandboxUuid }
            }))
        ]);

        const agentItem = agentRes.Item;
        if (!agentItem) {
            return respond(event, 404, {
                result: false,
                data: `해당 sandbox_uuid(${sandboxUuid})의 AI 보고서 정보를 찾을 수 없습니다.`
            });
        }

        if (String(agentItem.user_uuid || '').trim() !== requesterUuid) {
            return respond(event, 403, {
                result: false,
                data: '해당 AI 보고서를 조회할 권한이 없습니다.'
            });
        }

        const reportItem = reportRes.Item;
        if (!reportItem || reportItem.report === undefined) {
            return respond(event, 404, {
                result: false,
                data: `해당 sandbox_uuid(${sandboxUuid})의 AI 보고서 데이터를 찾을 수 없습니다.`
            });
        }

        const reportJson = decodeReport(reportItem.report);

        return respond(event, 200, {
            result: true,
            sandbox_uuid: reportItem.sandbox_uuid,
            data: reportJson
        });
    }
    catch (error) {
        return respond(event, 500, {
            result: false,
            data: error.message
        });
    }
};