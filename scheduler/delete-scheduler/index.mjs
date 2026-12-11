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

async function resolveSession(event, config) {
    const rawToken = extractCookie(event, config.auth.session_cookie_name);
    if (!SESSION_TOKEN_PATTERN.test(rawToken)) {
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

        // CORS Preflight(OPTIONS) 요청 처리
        if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
            return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
        }

        // 1. Cookie 헤더의 세션 토큰 검증
        const session = await resolveSession(event, config);
        if (!session) {
            return respond(event, config, 401, {
                result: false,
                data: '로그인이 필요합니다.'
            });
        }

        const ownerUuid = String(session.user_uuid).trim();

        // 2. 쿼리 스트링(?scheduler_uuid=...)에서 scheduler_uuid 추출
        const schedulerUuid = String(
            event.queryStringParameters?.scheduler_uuid ??
            event.queryStringParameters?.['scheduler-uuid'] ??
            event.scheduler_uuid ??
            event['scheduler-uuid'] ??
            ''
        ).trim();

        if (!schedulerUuid) {
            return respond(event, config, 400, {
                result: false,
                data: 'scheduler_uuid 쿼리 스트링은 필수 값입니다.'
            });
        }

        // 3. DynamoDB 에서 해당 scheduler_uuid 존재 및 소유권 조회
        const dynamoResponse = await docClient.send(new GetCommand({
            TableName: config.tables.scheduler,
            Key: {
                scheduler_uuid: schedulerUuid
            }
        }));

        if (!dynamoResponse.Item) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scheduler_uuid(${schedulerUuid}) 정보를 찾을 수 없습니다.`
            });
        }

        if (String(dynamoResponse.Item.user_uuid || '').trim() !== ownerUuid) {
            return respond(event, config, 403, {
                result: false,
                data: '해당 예약 항목을 삭제할 권한이 없습니다.'
            });
        }

        // 4. 소유자 조건을 걸고 삭제
        await docClient.send(new DeleteCommand({
            TableName: config.tables.scheduler,
            Key: {
                scheduler_uuid: schedulerUuid
            },
            ConditionExpression: 'user_uuid = :ownerUuid',
            ExpressionAttributeValues: {
                ':ownerUuid': ownerUuid
            }
        }));

        return respond(event, config, 200, {
            result: true,
            scheduler_uuid: schedulerUuid
        });
    }
    catch (error) {
        if (error?.name === 'ConditionalCheckFailedException') {
            return respond(event, config, 403, {
                result: false,
                data: '해당 예약 항목을 삭제할 권한이 없습니다.'
            });
        }
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
