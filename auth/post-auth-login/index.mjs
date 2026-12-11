import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, DeleteCommand, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';
import util from 'util';

const scryptAsync = util.promisify(crypto.scrypt);

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const DYNAMO_TTL_BUFFER_SEC = 3600;

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DUMMY_SALT = '00000000000000000000000000000000';
const DUMMY_DERIVED_HEX = '0'.repeat(128);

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
        'Access-Control-Allow-Methods': 'POST, OPTIONS',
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

function safeHexEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
        return false;
    }
    const bufA = Buffer.from(a, 'hex');
    const bufB = Buffer.from(b, 'hex');
    if (bufA.length === 0 || bufA.length !== bufB.length) {
        return false;
    }
    return crypto.timingSafeEqual(bufA, bufB);
}

async function verifyPassword(password, storedHash) {
    const parts = typeof storedHash === 'string' ? storedHash.split('$') : [];
    const validFormat =
        parts.length === 3 &&
        parts[0] === 'scrypt' &&
        parts[1].length > 0 &&
        parts[2].length === 128;

    const salt = validFormat ? parts[1] : DUMMY_SALT;
    const targetHex = validFormat ? parts[2] : DUMMY_DERIVED_HEX;

    const derived = await scryptAsync(password, salt, 64);
    const derivedHex = Buffer.from(derived).toString('hex');
    const matched = safeHexEqual(derivedHex, targetHex);

    return validFormat && matched;
}

function buildSessionCookie(config, rawToken, maxAgeSec) {
    const attrs = [
        `${config.auth.session_cookie_name}=${rawToken}`,
        'Path=/',
        'HttpOnly',
        'Secure',
        `SameSite=${config.auth.cookie_same_site}`,
        `Max-Age=${maxAgeSec}`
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

        // 1. 요청 Body 파싱 및 기본 입력 검증
        let body;
        try {
            body = typeof event.body === 'string'
                ? JSON.parse(event.body || '{}')
                : (event.body ?? event ?? {});
        }
        catch {
            return respond(event, config, 400, { result: false, data: '요청 JSON 형식이 올바르지 않습니다.' });
        }

        const email = body.email !== undefined ? String(body.email).trim().toLowerCase() : '';
        const password = typeof body.password === 'string' ? body.password : '';

        if (!email || !EMAIL_PATTERN.test(email)) {
            return respond(event, config, 400, { result: false, data: '올바른 이메일 형식을 입력해주세요.' });
        }
        if (!password) {
            return respond(event, config, 400, { result: false, data: '비밀번호를 입력해주세요.' });
        }

        // 2. 연속 실패 잠금 상태 및 회원 정보 조회 (미가입 계정도 동일하게 잠금·scrypt 연산 수행해 계정 열거 방어)
        const nowSec = Math.floor(Date.now() / 1000);
        const loginMaxAttempts = Number(config.auth.login_max_attempts);
        const loginLockSec = Number(config.auth.login_lock_sec);
        const loginWindowSec = Number(config.auth.login_window_sec);
        const sessionTtlSec = Number(config.auth.session_ttl_sec);

        const [failResponse, userResponse] = await Promise.all([
            docClient.send(new GetCommand({
                TableName: config.tables.auth_login_attempt,
                Key: { email }
            })),
            docClient.send(new GetCommand({
                TableName: config.tables.auth_user,
                Key: { email }
            }))
        ]);

        const failItem = failResponse.Item;
        const lockedUntil = Number(failItem?.locked_until ?? 0);
        if (lockedUntil > nowSec) {
            const retryAfterSec = Math.max(1, lockedUntil - nowSec);
            return respond(
                event,
                config,
                429,
                {
                    result: false,
                    code: 'LOGIN_LOCKED',
                    retry_after: retryAfterSec,
                    data: '로그인 시도 횟수를 초과했습니다. 잠시 후 다시 시도해주세요.'
                },
                {
                    'Retry-After': String(retryAfterSec)
                }
            );
        }

        const user = userResponse.Item;
        const isPasswordValid = await verifyPassword(password, user?.password_hash);

        if (!user || !isPasswordValid) {
            const windowAlive = nowSec <= Number(failItem?.window_expires_at ?? 0);
            const nextAttempts = windowAlive ? Number(failItem?.attempt_count ?? 0) + 1 : 1;

            if (nextAttempts >= loginMaxAttempts) {
                const nextLockedUntil = nowSec + loginLockSec;
                await docClient.send(new PutCommand({
                    TableName: config.tables.auth_login_attempt,
                    Item: {
                        email,
                        attempt_count: nextAttempts,
                        locked_until: nextLockedUntil,
                        window_expires_at: nextLockedUntil,
                        ttl: nextLockedUntil + DYNAMO_TTL_BUFFER_SEC
                    }
                }));

                return respond(
                    event,
                    config,
                    429,
                    {
                        result: false,
                        code: 'LOGIN_LOCKED',
                        retry_after: loginLockSec,
                        data: '로그인 시도 횟수를 초과했습니다. 잠시 후 다시 시도해주세요.'
                    },
                    {
                        'Retry-After': String(loginLockSec)
                    }
                );
            }

            const windowExpiresAt = nowSec + loginWindowSec;
            await docClient.send(new PutCommand({
                TableName: config.tables.auth_login_attempt,
                Item: {
                    email,
                    attempt_count: nextAttempts,
                    locked_until: 0,
                    window_expires_at: windowExpiresAt,
                    ttl: windowExpiresAt + DYNAMO_TTL_BUFFER_SEC
                }
            }));

            return respond(event, config, 401, {
                result: false,
                code: 'INVALID_CREDENTIALS',
                data: '이메일 또는 비밀번호가 올바르지 않습니다.'
            });
        }

        // 3. 로그인 성공 시 누적 실패 카운트 즉시 초기화 및 세션 토큰 발급
        const rawToken = crypto.randomBytes(32).toString('hex');
        const sessionId = sha256Hex(rawToken);
        const expiresAt = nowSec + sessionTtlSec;
        const role = Number(user.role ?? 0);

        await Promise.all([
            docClient.send(new PutCommand({
                TableName: config.tables.auth_session,
                Item: {
                    session_id: sessionId,
                    user_uuid: user.user_uuid,
                    email: user.email,
                    role,
                    expires_at: expiresAt,
                    ttl: expiresAt + DYNAMO_TTL_BUFFER_SEC
                }
            })),
            failItem
                ? docClient.send(new DeleteCommand({
                    TableName: config.tables.auth_login_attempt,
                    Key: { email }
                })).catch(() => {})
                : Promise.resolve()
        ]);

        // 4. HttpOnly 세션 쿠키 설정 (응답 바디에 user_uuid 미노출)
        return respond(
            event,
            config,
            200,
            {
                result: true,
                email: user.email,
                role
            },
            {
                'Set-Cookie': buildSessionCookie(config, rawToken, sessionTtlSec)
            }
        );
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
