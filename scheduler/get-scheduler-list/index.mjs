import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, ScanCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;
const VALID_STATUS_FILTERS = new Set(['all', 'active', 'inactive']);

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

function parsePositiveInt(raw, fallback) {
    const n = Number.parseInt(String(raw ?? ''), 10);
    return Number.isFinite(n) && n > 0 ? n : fallback;
}

export const handler = async (event) => {
    let config = cachedConfig;
    try {
        config = await getConfig();

        // CORS Preflight(OPTIONS) 요청 처리
        if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
            return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
        }

        // 1. Cookie 헤더의 세션 토큰 검증 후 서버에서 user_uuid 조회
        const session = await resolveSession(event, config);
        if (!session) {
            return respond(event, config, 401, {
                result: false,
                data: '로그인이 필요합니다.'
            });
        }

        const userUuid = String(session.user_uuid).trim();
        const qs = event.queryStringParameters ?? {};
        const statusFilter = String(qs.status ?? event.status ?? 'all').trim().toLowerCase() || 'all';
        if (!VALID_STATUS_FILTERS.has(statusFilter)) {
            return respond(event, config, 400, {
                result: false,
                data: 'status 파라미터는 all, active, inactive 중 하나여야 합니다.'
            });
        }
        const searchQuery = String(qs.q ?? event.q ?? '').trim().toLowerCase();
        const requestedPage = parsePositiveInt(qs.page ?? event.page, 1);
        const limit = Math.min(MAX_LIMIT, parsePositiveInt(qs.limit ?? event.limit, DEFAULT_LIMIT));

        // 2. DynamoDB 에서 해당 세션 소유자의 스케줄러 항목 전체 조회
        const allItems = [];
        const counts = { all: 0, active: 0, inactive: 0 };
        let lastEvaluatedKey;

        do {
            const response = await docClient.send(new ScanCommand({
                TableName: config.tables.scheduler,
                FilterExpression: 'user_uuid = :userUuid',
                ExpressionAttributeValues: {
                    ':userUuid': userUuid
                },
                ExclusiveStartKey: lastEvaluatedKey
            }));

            if (Array.isArray(response.Items)) {
                for (const item of response.Items) {
                    const { user_uuid: _hidden, ...publicItem } = item;
                    const bucket = Number(publicItem.scheduler_status) === 1 ? 'active' : 'inactive';
                    counts.all += 1;
                    counts[bucket] += 1;
                    allItems.push({ item: publicItem, bucket });
                }
            }
            lastEvaluatedKey = response.LastEvaluatedKey;
        } while (lastEvaluatedKey);

        // 3. 상태/검색 필터 + 요일·시간순 정렬 + 페이지 슬라이싱
        const filtered = allItems
            .filter(({ item, bucket }) => {
                if (statusFilter !== 'all' && bucket !== statusFilter) return false;
                if (searchQuery) {
                    const url = String(item.github_url || '').toLowerCase();
                    if (!url.includes(searchQuery)) return false;
                }
                return true;
            })
            .map(({ item }) => item)
            .sort((a, b) =>
                Number(a.scheduler_day ?? 0) - Number(b.scheduler_day ?? 0) ||
                Number(a.scheduler_time ?? 0) - Number(b.scheduler_time ?? 0) ||
                String(a.github_url || '').localeCompare(String(b.github_url || ''))
            );

        const total = filtered.length;
        const totalPages = total > 0 ? Math.ceil(total / limit) : 0;
        const page = totalPages > 0 ? Math.min(requestedPage, totalPages) : 1;
        const start = (page - 1) * limit;
        const pageItems = filtered.slice(start, start + limit);

        return respond(event, config, 200, {
            result: true,
            data: pageItems,
            pagination: {
                page,
                limit,
                total,
                total_pages: totalPages,
                has_next: totalPages > 0 && page < totalPages,
                has_prev: totalPages > 0 && page > 1
            },
            counts
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
