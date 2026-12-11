import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;
const ACTIVE_PHASES = new Set(['queued', 'report', 'source', 'indexing', 'verifying', 'saving']);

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
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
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

        let body;
        try {
            body = typeof event.body === 'string'
                ? JSON.parse(event.body || '{}')
                : (event.body ?? event ?? {});
        }
        catch {
            return respond(event, config, 400, {
                result: false,
                data: '요청 JSON 형식이 올바르지 않습니다.'
            });
        }

        const scannerUuid = String(body.scanner_uuid ?? '').trim();
        if (!scannerUuid) {
            return respond(event, config, 400, {
                result: false,
                data: 'scanner_uuid 는 필수 값입니다.'
            });
        }

        const nowSec = Math.floor(Date.now() / 1000);
        const [scannerRes, existingAgentRes, agentConfigRes] = await Promise.all([
            docClient.send(new GetCommand({
                TableName: config.tables.scanner,
                Key: { scanner_uuid: scannerUuid }
            })),
            docClient.send(new GetCommand({
                TableName: config.tables.agent,
                Key: { scanner_uuid: scannerUuid }
            })),
            docClient.send(new GetCommand({
                TableName: config.tables.agent_config,
                Key: { user_uuid: requesterUuid }
            }))
        ]);

        const agentConfig = agentConfigRes.Item;
        if (!agentConfig || !agentConfig.provider || !agentConfig.model || !agentConfig.api_key_enc) {
            return respond(event, config, 400, {
                result: false,
                code: 'AGENT_CONFIG_REQUIRED',
                data: '먼저 설정에서 AI 제공자 및 API 키를 등록해주세요.'
            });
        }

        const scannerItem = scannerRes.Item;
        if (!scannerItem) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scanner_uuid(${scannerUuid})의 진단 보고서를 찾을 수 없습니다.`
            });
        }

        if (String(scannerItem.user_uuid || '').trim() !== requesterUuid) {
            return respond(event, config, 403, {
                result: false,
                data: '해당 보고서에 대해 AI 검증을 요청할 권한이 없습니다.'
            });
        }

        if (Number(scannerItem.scanner_status) !== 7) {
            return respond(event, config, 400, {
                result: false,
                data: `진단이 완료된 보고서(status 7)만 AI 검증할 수 있습니다. (현재 상태: ${scannerItem.scanner_status})`
            });
        }

        const existingAgent = existingAgentRes.Item;
        if (existingAgent && ACTIVE_PHASES.has(String(existingAgent.agent_phase || ''))) {
            return respond(event, config, 409, {
                result: false,
                data: '이미 AI 검증이 진행 중인 보고서입니다.'
            });
        }

        const item = {
            scanner_uuid: scannerUuid,
            user_uuid: requesterUuid,
            github_url: String(scannerItem.github_url || '').trim(),
            provider: String(agentConfig.provider),
            model: String(agentConfig.model),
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
            TableName: config.tables.agent,
            Item: item
        }));

        const { user_uuid: _hiddenUuid, ...publicItem } = item;

        return respond(event, config, 200, {
            result: true,
            data: publicItem
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
