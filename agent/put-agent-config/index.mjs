import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, PutCommand } from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const SSM_ENCRYPTION_KEY_PARAM = process.env.SSM_ENCRYPTION_KEY_PARAM || '/autosca/encryption-key';
const CONFIG_CACHE_TTL_MS = 60_000;
const VALIDATION_TIMEOUT_MS = 8_000;

const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;
const VALID_PROVIDERS = new Set(['gemini', 'openai', 'anthropic']);
const MODEL_PATTERN = /^[a-zA-Z0-9._:/-]{2,120}$/;
const MAX_API_KEY_LEN = 512;

const dynamoClient = new DynamoDBClient({ region: REGION });
const docClient = DynamoDBDocumentClient.from(dynamoClient);
const ssmClient = new SSMClient({ region: REGION });

let cachedConfig = null;
let cachedConfigAt = 0;
let cachedEncKey = null;
let cachedEncKeyAt = 0;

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

async function getEncryptionKey() {
    const now = Date.now();
    if (cachedEncKey && now - cachedEncKeyAt < CONFIG_CACHE_TTL_MS) {
        return cachedEncKey;
    }
    const res = await ssmClient.send(new GetParameterCommand({
        Name: SSM_ENCRYPTION_KEY_PARAM,
        WithDecryption: true
    }));
    const raw = String(res?.Parameter?.Value || '').trim();
    if (!raw) {
        throw new Error(`SSM 암호화 키(${SSM_ENCRYPTION_KEY_PARAM})를 찾을 수 없습니다.`);
    }

    let keyBuf;
    if (/^[a-fA-F0-9]{64}$/.test(raw)) {
        keyBuf = Buffer.from(raw, 'hex');
    } else {
        const b64 = Buffer.from(raw, 'base64');
        if (b64.length === 32) {
            keyBuf = b64;
        } else {
            throw new Error(`SSM 암호화 키(${SSM_ENCRYPTION_KEY_PARAM})는 32바이트(64자리 hex 또는 base64)여야 합니다.`);
        }
    }

    cachedEncKey = keyBuf;
    cachedEncKeyAt = now;
    return cachedEncKey;
}

function encryptSecret(plainText, keyBuf) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', keyBuf, iv);
    const ciphertext = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return {
        alg: 'aes-256-gcm',
        iv: iv.toString('base64'),
        tag: tag.toString('base64'),
        ciphertext: ciphertext.toString('base64')
    };
}

function decryptSecret(enc, keyBuf) {
    if (!enc || !enc.iv || !enc.tag || !enc.ciphertext) {
        throw new Error('저장된 암호화 키 형식이 올바르지 않습니다.');
    }
    const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        keyBuf,
        Buffer.from(enc.iv, 'base64')
    );
    decipher.setAuthTag(Buffer.from(enc.tag, 'base64'));
    const plain = Buffer.concat([
        decipher.update(Buffer.from(enc.ciphertext, 'base64')),
        decipher.final()
    ]);
    return plain.toString('utf8');
}

function maskApiKey(apiKey) {
    if (apiKey.length >= 10) {
        return `${apiKey.slice(0, 4)}••••${apiKey.slice(-4)}`;
    }
    if (apiKey.length >= 5) {
        return `${apiKey.slice(0, 2)}••••${apiKey.slice(-2)}`;
    }
    return '••••';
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
        'Access-Control-Allow-Methods': 'PUT, OPTIONS',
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

// 토큰 과금 없는 공식 모델 메타 조회 API로 API 키 및 모델 유효성 검증
async function validateProviderCredentials(provider, model, apiKey) {
    let url;
    let headers;
    let providerLabel;

    if (provider === 'gemini') {
        providerLabel = 'Gemini';
        url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}`;
        headers = { 'x-goog-api-key': apiKey };
    } else if (provider === 'openai') {
        providerLabel = 'OpenAI';
        url = `https://api.openai.com/v1/models/${encodeURIComponent(model)}`;
        headers = { Authorization: `Bearer ${apiKey}` };
    } else {
        providerLabel = 'Claude';
        url = `https://api.anthropic.com/v1/models/${encodeURIComponent(model)}`;
        headers = {
            'x-api-key': apiKey,
            'anthropic-version': '2023-06-01'
        };
    }

    let res;
    try {
        res = await fetch(url, {
            method: 'GET',
            headers,
            signal: AbortSignal.timeout(VALIDATION_TIMEOUT_MS)
        });
    }
    catch {
        return {
            ok: false,
            statusCode: 502,
            code: 'PROVIDER_UNAVAILABLE',
            message: `${providerLabel} API 서버에 연결할 수 없습니다. 잠시 후 다시 시도해주세요.`
        };
    }

    if (res.ok) {
        return { ok: true };
    }

    if (res.status === 401 || res.status === 403 || (provider === 'gemini' && res.status === 400)) {
        return {
            ok: false,
            statusCode: 400,
            code: 'INVALID_API_KEY',
            message: `${providerLabel} API 키가 유효하지 않거나 접근 권한이 없습니다.`
        };
    }

    if (res.status === 404) {
        return {
            ok: false,
            statusCode: 400,
            code: 'MODEL_NOT_FOUND',
            message: `해당 ${providerLabel} 모델(${model})을 찾을 수 없습니다. 모델명을 확인해주세요.`
        };
    }

    return {
        ok: false,
        statusCode: 502,
        code: 'PROVIDER_UNAVAILABLE',
        message: `${providerLabel} API 확인 중 오류가 발생했습니다. (HTTP ${res.status})`
    };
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
        const userUuid = String(session.user_uuid).trim();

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

        const provider = body.provider !== undefined ? String(body.provider).trim().toLowerCase() : '';
        let model = body.model !== undefined ? String(body.model).trim() : '';
        const inputApiKey = typeof body.api_key === 'string' ? body.api_key.trim() : '';

        if (!VALID_PROVIDERS.has(provider)) {
            return respond(event, config, 400, {
                result: false,
                code: 'INVALID_PROVIDER',
                data: '지원하지 않는 AI 제공자입니다. (gemini, openai, anthropic 중 선택)'
            });
        }

        if (provider === 'gemini' && model.startsWith('models/')) {
            model = model.slice('models/'.length);
        }

        if (!model || !MODEL_PATTERN.test(model) || model.includes('..')) {
            return respond(event, config, 400, {
                result: false,
                code: 'INVALID_MODEL',
                data: '올바른 모델명을 입력해주세요.'
            });
        }

        if (inputApiKey.length > MAX_API_KEY_LEN || /\s/.test(inputApiKey)) {
            return respond(event, config, 400, {
                result: false,
                code: 'INVALID_API_KEY',
                data: 'API 키 형식이 올바르지 않습니다.'
            });
        }

        const encKey = await getEncryptionKey();
        let plainApiKey = inputApiKey;
        let apiKeyEnc = null;
        let apiKeyHint = '';

        // 동일 제공자에서 모델만 변경하는 경우 기존 암호화 키 재사용 허용
        if (!plainApiKey) {
            const existingRes = await docClient.send(new GetCommand({
                TableName: config.tables.agent_config,
                Key: { user_uuid: userUuid }
            }));
            const existing = existingRes.Item;
            if (!existing || existing.provider !== provider || !existing.api_key_enc) {
                return respond(event, config, 400, {
                    result: false,
                    code: 'API_KEY_REQUIRED',
                    data: 'API 키를 입력해주세요.'
                });
            }
            plainApiKey = decryptSecret(existing.api_key_enc, encKey);
            apiKeyEnc = existing.api_key_enc;
            apiKeyHint = String(existing.api_key_hint || maskApiKey(plainApiKey));
        }

        // 공식 API 모델 조회로 키·모델 유효성 검증 (토큰 소비 0)
        const validation = await validateProviderCredentials(provider, model, plainApiKey);
        if (!validation.ok) {
            return respond(event, config, validation.statusCode, {
                result: false,
                code: validation.code,
                data: validation.message
            });
        }

        if (!apiKeyEnc) {
            apiKeyEnc = encryptSecret(plainApiKey, encKey);
            apiKeyHint = maskApiKey(plainApiKey);
        }

        const nowSec = Math.floor(Date.now() / 1000);
        await docClient.send(new PutCommand({
            TableName: config.tables.agent_config,
            Item: {
                user_uuid: userUuid,
                provider,
                model,
                api_key_enc: apiKeyEnc,
                api_key_hint: apiKeyHint,
                updated_at: nowSec
            }
        }));

        return respond(event, config, 200, {
            result: true,
            data: {
                configured: true,
                provider,
                model,
                api_key_hint: apiKeyHint,
                updated_at: nowSec
            }
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
