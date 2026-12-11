import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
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

async function resolveSession(event, config) {
    const rawToken = extractCookie(event, config.auth.session_cookie_name);
    if (!rawToken) {
        return { hasCookie: false, session: null };
    }
    if (!SESSION_TOKEN_PATTERN.test(rawToken)) {
        return { hasCookie: true, session: null };
    }

    const sessionId = sha256Hex(rawToken);
    const res = await docClient.send(new GetCommand({
        TableName: config.tables.auth_session,
        Key: { session_id: sessionId }
    }));

    const session = res.Item;
    const nowSec = Math.floor(Date.now() / 1000);
    if (!session || !session.user_uuid || nowSec > Number(session.expires_at ?? 0)) {
        return { hasCookie: true, session: null };
    }
    return { hasCookie: true, session };
}

export const handler = async (event) => {
    let config = cachedConfig;
    try {
        config = await getConfig();

        // CORS Preflight(OPTIONS) 요청 처리
        if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
            return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
        }

        // 1. API Gateway Body(JSON) 또는 Lambda 콘솔 직접 테스트 입력 파싱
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

        const githubUrl = body.github_url !== undefined ? String(body.github_url).trim() : '';
        if (!githubUrl) {
            return respond(event, config, 400, {
                result: false,
                data: 'github_url 은 필수 값입니다.'
            });
        }

        // 2. 헤더 세션 쿠키 우선 확인 -> 세션이 없을 때만 바디의 user_uuid 확인
        const { hasCookie, session } = await resolveSession(event, config);
        const isGuest = !session;
        let userUuid = '';

        if (session) {
            userUuid = String(session.user_uuid).trim();
        } else {
            const bodyUserUuid = body.user_uuid !== undefined ? String(body.user_uuid).trim() : '';
            if (bodyUserUuid) {
                userUuid = bodyUserUuid;
            } else if (hasCookie) {
                return respond(event, config, 401, {
                    result: false,
                    data: '세션이 만료되었습니다. 다시 로그인해주세요.'
                });
            } else {
                return respond(event, config, 400, {
                    result: false,
                    data: 'user_uuid 와 github_url 은 필수 값입니다.'
                });
            }
        }

        // 3. 고유한 scanner_uuid 생성, 초기 상태(0) 및 등록 일시(Unix Epoch 초 단위) 설정
        // 비로그인(게스트) 요청에만 DynamoDB TTL을 부여하고, 로그인 회원은 영구 보관
        const nowSec = Math.floor(Date.now() / 1000);
        const guestTtlSec = Number(config.scanner.guest_ttl_sec);
        const newItem = {
            scanner_uuid: crypto.randomUUID(),
            user_uuid: userUuid,
            github_url: githubUrl,
            scanner_status: '0',
            created_at: nowSec
        };
        if (isGuest) {
            newItem.ttl = nowSec + guestTtlSec;
        }

        // 4. DynamoDB 에 행 추가 (중복 scanner_uuid 덮어쓰기 방지 포함)
        await docClient.send(new PutCommand({
            TableName: config.tables.scanner,
            Item: newItem,
            ConditionExpression: 'attribute_not_exists(scanner_uuid)'
        }));

        return respond(event, config, 201, {
            result: true,
            scanner_uuid: newItem.scanner_uuid,
            created_at: newItem.created_at
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
