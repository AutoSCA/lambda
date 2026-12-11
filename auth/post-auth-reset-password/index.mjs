import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import {
    DynamoDBDocumentClient,
    GetCommand,
    UpdateCommand,
    DeleteCommand,
    ScanCommand
} from '@aws-sdk/lib-dynamodb';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';
import util from 'util';

const scryptAsync = util.promisify(crypto.scrypt);

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MIN_PASSWORD_LEN = 8;
const MAX_PASSWORD_LEN = 128;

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

const HEADERS = {
    'Content-Type': 'application/json',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type'
};

function respond(statusCode, payload) {
    return {
        statusCode,
        headers: HEADERS,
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

function isValidPassword(pw) {
    if (typeof pw !== 'string') return false;
    if (pw.length < MIN_PASSWORD_LEN || pw.length > MAX_PASSWORD_LEN) return false;
    return (
        /[A-Z]/.test(pw) &&
        /[a-z]/.test(pw) &&
        /[0-9]/.test(pw) &&
        /[^A-Za-z0-9\s]/.test(pw)
    );
}

async function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = await scryptAsync(password, salt, 64);
    return `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;
}

async function invalidateUserSessions(sessionTable, email, userUuid) {
    const sessionIds = [];
    let exclusiveStartKey;

    do {
        const filterExpr = userUuid ? 'email = :email OR user_uuid = :userUuid' : 'email = :email';
        const exprValues = userUuid
            ? { ':email': email, ':userUuid': userUuid }
            : { ':email': email };

        const scanRes = await docClient.send(new ScanCommand({
            TableName: sessionTable,
            FilterExpression: filterExpr,
            ExpressionAttributeValues: exprValues,
            ProjectionExpression: 'session_id',
            ...(exclusiveStartKey ? { ExclusiveStartKey: exclusiveStartKey } : {})
        }));

        for (const item of scanRes.Items ?? []) {
            if (item?.session_id) sessionIds.push(item.session_id);
        }
        exclusiveStartKey = scanRes.LastEvaluatedKey;
    } while (exclusiveStartKey);

    if (sessionIds.length === 0) return;

    await Promise.allSettled(
        sessionIds.map((sessionId) =>
            docClient.send(new DeleteCommand({
                TableName: sessionTable,
                Key: { session_id: sessionId }
            }))
        )
    );
}

export const handler = async (event) => {
    // CORS Preflight(OPTIONS) 요청 처리
    if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
        return { statusCode: 200, headers: HEADERS, body: '' };
    }

    try {
        const config = await getConfig();

        // 1. 요청 Body 파싱 및 입력 검증
        let body;
        try {
            body = typeof event.body === 'string'
                ? JSON.parse(event.body || '{}')
                : (event.body ?? event ?? {});
        }
        catch {
            return respond(400, { result: false, data: '요청 JSON 형식이 올바르지 않습니다.' });
        }

        const email = body.email !== undefined ? String(body.email).trim().toLowerCase() : '';
        const password = typeof body.password === 'string' ? body.password : '';
        const verificationToken =
            body.verification_token !== undefined ? String(body.verification_token).trim() : '';

        if (!email || !EMAIL_PATTERN.test(email)) {
            return respond(400, { result: false, data: '올바른 이메일 형식을 입력해주세요.' });
        }
        if (!verificationToken) {
            return respond(400, { result: false, data: '이메일 인증이 필요합니다.' });
        }
        if (!isValidPassword(password)) {
            return respond(400, {
                result: false,
                data: '8자 이상, 영문 대소문자·숫자·특수기호를 모두 포함해주세요.'
            });
        }

        // 2. 비밀번호 재설정용 OTP 인증 완료 여부 및 일회성 토큰 검증 (회원가입 OTP와 키 완전 분리)
        const otpKey = `reset#${email}`;
        const otpResponse = await docClient.send(new GetCommand({
            TableName: config.tables.auth_email_otp,
            Key: { email: otpKey }
        }));

        const otpItem = otpResponse.Item;
        const nowSec = Math.floor(Date.now() / 1000);

        if (
            !otpItem ||
            otpItem.purpose !== 'reset' ||
            otpItem.is_decoy === true ||
            otpItem.verified !== true ||
            !otpItem.verification_token_hash ||
            nowSec > Number(otpItem.token_expires_at ?? 0)
        ) {
            return respond(401, {
                result: false,
                data: '이메일 인증이 만료되었거나 유효하지 않습니다. 다시 인증해주세요.'
            });
        }

        const tokenHash = sha256Hex(verificationToken);
        if (!safeHexEqual(tokenHash, otpItem.verification_token_hash)) {
            return respond(401, {
                result: false,
                data: '유효하지 않은 이메일 인증 토큰입니다.'
            });
        }

        // 3. 새 비밀번호 단방향 해시 생성 및 회원 테이블 업데이트 (존재하는 계정만 원자적 갱신)
        const passwordHash = await hashPassword(password);
        let updatedUser;
        try {
            const updateRes = await docClient.send(new UpdateCommand({
                TableName: config.tables.auth_user,
                Key: { email },
                UpdateExpression: 'SET password_hash = :passwordHash',
                ConditionExpression: 'attribute_exists(email)',
                ExpressionAttributeValues: {
                    ':passwordHash': passwordHash
                },
                ReturnValues: 'ALL_NEW'
            }));
            updatedUser = updateRes.Attributes;
        }
        catch (updateError) {
            if (updateError?.name === 'ConditionalCheckFailedException') {
                return respond(401, {
                    result: false,
                    data: '비밀번호를 변경할 수 없습니다. 다시 시도해주세요.'
                });
            }
            throw updateError;
        }

        // 4. 사용 완료된 OTP·로그인 실패 잠금 레코드 즉시 삭제 및 기존 로그인 세션 전부 무효화
        await Promise.allSettled([
            docClient.send(new DeleteCommand({
                TableName: config.tables.auth_email_otp,
                Key: { email: otpKey }
            })),
            docClient.send(new DeleteCommand({
                TableName: config.tables.auth_login_attempt,
                Key: { email }
            })),
            invalidateUserSessions(
                config.tables.auth_session,
                email,
                updatedUser?.user_uuid ? String(updatedUser.user_uuid).trim() : ''
            )
        ]);

        return respond(200, {
            result: true,
            email
        });
    }
    catch (error) {
        return respond(500, {
            result: false,
            data: error.message
        });
    }
};
