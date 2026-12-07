import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
import crypto from 'crypto';

const client = new DynamoDBClient({
    region: process.env.AWS_REGION || 'ap-northeast-2'
});
const docClient = DynamoDBDocumentClient.from(client);

const SANDBOX_TABLE = process.env.DYNAMO_DB_TABLE_SANDBOX || 'gachon-p-project-sca-sandbox';
const AGENT_TABLE = process.env.DYNAMO_DB_TABLE_AGENT || 'gachon-p-project-sca-agent';
const SESSION_TABLE = process.env.DYNAMO_DB_TABLE_SESSION || 'gachon-p-project-sca-session';
const SESSION_COOKIE_NAME = process.env.SESSION_COOKIE_NAME || 'autosca_session';
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;

const ACTIVE_PHASES = new Set(['queued', 'report', 'source', 'indexing', 'verifying', 'saving']);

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
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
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

        let body;
        try {
            body = typeof event.body === 'string'
                ? JSON.parse(event.body || '{}')
                : (event.body ?? event ?? {});
        }
        catch {
            return respond(event, 400, {
                result: false,
                data: '요청 JSON 형식이 올바르지 않습니다.'
            });
        }

        const sandboxUuid = String(body.sandbox_uuid ?? '').trim();
        if (!sandboxUuid) {
            return respond(event, 400, {
                result: false,
                data: 'sandbox_uuid 는 필수 값입니다.'
            });
        }

        const nowSec = Math.floor(Date.now() / 1000);
        const [sandboxRes, existingAgentRes] = await Promise.all([
            docClient.send(new GetCommand({
                TableName: SANDBOX_TABLE,
                Key: { sandbox_uuid: sandboxUuid }
            })),
            docClient.send(new GetCommand({
                TableName: AGENT_TABLE,
                Key: { sandbox_uuid: sandboxUuid }
            }))
        ]);

        const sandboxItem = sandboxRes.Item;
        if (!sandboxItem) {
            return respond(event, 404, {
                result: false,
                data: `해당 sandbox_uuid(${sandboxUuid})의 진단 보고서를 찾을 수 없습니다.`
            });
        }

        if (String(sandboxItem.user_uuid || '').trim() !== requesterUuid) {
            return respond(event, 403, {
                result: false,
                data: '해당 보고서에 대해 AI 검증을 요청할 권한이 없습니다.'
            });
        }

        if (Number(sandboxItem.sandbox_status) !== 7) {
            return respond(event, 400, {
                result: false,
                data: `진단이 완료된 보고서(status 7)만 AI 검증할 수 있습니다. (현재 상태: ${sandboxItem.sandbox_status})`
            });
        }

        const existingAgent = existingAgentRes.Item;
        if (existingAgent && ACTIVE_PHASES.has(String(existingAgent.agent_phase || ''))) {
            return respond(event, 409, {
                result: false,
                data: '이미 AI 검증이 진행 중인 보고서입니다.'
            });
        }

        const item = {
            sandbox_uuid: sandboxUuid,
            user_uuid: requesterUuid,
            github_url: String(sandboxItem.github_url || '').trim(),
            agent_phase: 'queued',
            processed_vulns: 0,
            total_vulns: 0,
            current_vuln_id: null,
            percent: 0,
            error_message: null,
            created_at: nowSec,
            completed_at: null
        };

        await docClient.send(new PutCommand({
            TableName: AGENT_TABLE,
            Item: item
        }));

        const { user_uuid: _hiddenUuid, ...publicItem } = item;

        return respond(event, 200, {
            result: true,
            data: publicItem
        });
    }
    catch (error) {
        return respond(event, 500, {
            result: false,
            data: error.message
        });
    }
};