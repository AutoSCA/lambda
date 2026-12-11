import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand, DeleteCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, ListObjectsV2Command, DeleteObjectsCommand } from '@aws-sdk/client-s3';
import { SSMClient, GetParameterCommand } from '@aws-sdk/client-ssm';
import crypto from 'crypto';

const REGION = process.env.AWS_REGION || 'ap-northeast-2';
const SSM_CONFIG_PARAM = process.env.SSM_CONFIG_PARAM || '/autosca/config';
const CONFIG_CACHE_TTL_MS = 60_000;
const SESSION_TOKEN_PATTERN = /^[a-f0-9]{64}$/;

const dynamoClient = new DynamoDBClient({ region: REGION });
const docClient = DynamoDBDocumentClient.from(dynamoClient);
const s3Client = new S3Client({ region: REGION });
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

        // 1. 쿼리 스트링(?scanner_uuid=...)에서 scanner_uuid 추출
        const scannerUuid = String(
            event.queryStringParameters?.scanner_uuid ?? event.scanner_uuid ?? ''
        ).trim();

        if (!scannerUuid) {
            return respond(event, config, 400, {
                result: false,
                data: 'scanner_uuid 쿼리 스트링은 필수 값입니다.'
            });
        }

        // 2. 헤더 세션 쿠키 우선 확인 -> 세션이 없을 때만 쿼리 스트링의 user_uuid 확인
        const { hasCookie, session } = await resolveSession(event, config);
        let requesterUuid = '';

        if (session) {
            requesterUuid = String(session.user_uuid).trim();
        } else {
            const queryUserUuid = String(
                event.queryStringParameters?.user_uuid ?? event.user_uuid ?? ''
            ).trim();
            if (queryUserUuid) {
                requesterUuid = queryUserUuid;
            } else if (hasCookie) {
                return respond(event, config, 401, {
                    result: false,
                    data: '세션이 만료되었습니다. 다시 로그인해주세요.'
                });
            } else {
                return respond(event, config, 400, {
                    result: false,
                    data: 'user_uuid 쿼리 스트링은 필수 값입니다.'
                });
            }
        }

        // 3. DynamoDB 에서 해당 scanner_uuid 존재·소유권·상태 확인
        const dynamoResponse = await docClient.send(new GetCommand({
            TableName: config.tables.scanner,
            Key: {
                scanner_uuid: scannerUuid
            }
        }));

        const item = dynamoResponse.Item;
        if (!item) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scanner_uuid(${scannerUuid}) 정보를 찾을 수 없습니다.`
            });
        }

        if (String(item.user_uuid || '').trim() !== requesterUuid) {
            return respond(event, config, 403, {
                result: false,
                data: '해당 항목을 삭제할 권한이 없습니다.'
            });
        }

        // 4. scanner_status 가 7 이상인지 확인
        const statusNum = Number(item.scanner_status);
        if (Number.isNaN(statusNum) || statusNum < 7) {
            return respond(event, config, 400, {
                result: false,
                scanner_status: item.scanner_status,
                data: `검사가 완료된 항목(status 7 이상)만 삭제할 수 있습니다. (현재 상태: ${item.scanner_status})`
            });
        }

        // 5. S3 에서 해당 scanner_uuid/ 폴더 내 파일 목록 조회 후 존재할 때만 통째로 삭제
        const bucketName = config.s3.bucket;
        const listResponse = await s3Client.send(new ListObjectsV2Command({
            Bucket: bucketName,
            Prefix: `${scannerUuid}/`
        }));

        const s3Objects = listResponse.Contents ?? [];
        if (s3Objects.length > 0) {
            await s3Client.send(new DeleteObjectsCommand({
                Bucket: bucketName,
                Delete: {
                    Objects: s3Objects.map((obj) => ({ Key: obj.Key })),
                    Quiet: true
                }
            }));
        }

        // 6. 소유자 조건을 걸고 DynamoDB(scanner 테이블 + scanner_report 테이블) 에서 해당 행 함께 삭제
        await Promise.all([
            docClient.send(new DeleteCommand({
                TableName: config.tables.scanner,
                Key: {
                    scanner_uuid: scannerUuid
                },
                ConditionExpression: 'user_uuid = :ownerUuid',
                ExpressionAttributeValues: {
                    ':ownerUuid': requesterUuid
                }
            })),
            docClient.send(new DeleteCommand({
                TableName: config.tables.scanner_report,
                Key: {
                    scanner_uuid: scannerUuid
                }
            }))
        ]);

        return respond(event, config, 200, {
            result: true,
            scanner_uuid: scannerUuid
        });
    }
    catch (error) {
        if (error?.name === 'ConditionalCheckFailedException') {
            return respond(event, config, 403, {
                result: false,
                data: '해당 항목을 삭제할 권한이 없습니다.'
            });
        }
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
