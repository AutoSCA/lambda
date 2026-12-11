import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, GetCommand } from '@aws-sdk/lib-dynamodb';
import { S3Client, ListObjectsV2Command, GetObjectCommand } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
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

export const handler = async (event) => {
    let config = cachedConfig;
    try {
        config = await getConfig();

        // CORS Preflight(OPTIONS) 요청 처리
        if (event.requestContext?.http?.method === 'OPTIONS' || event.httpMethod === 'OPTIONS') {
            return { statusCode: 200, headers: buildHeaders(event, config), body: '' };
        }

        // 1. 로그인 세션 필수 검증 (비로그인 PDF 다운로드 차단)
        const session = await resolveSession(event, config);
        if (!session) {
            return respond(event, config, 401, {
                result: false,
                data: 'PDF 다운로드는 로그인 후 이용할 수 있습니다.'
            });
        }

        const ownerUuid = String(session.user_uuid).trim();

        // 2. 쿼리 스트링(?scanner_uuid=...)에서 scanner_uuid 추출
        const scannerUuid = String(
            event.queryStringParameters?.scanner_uuid ?? event.scanner_uuid ?? ''
        ).trim();

        if (!scannerUuid) {
            return respond(event, config, 400, {
                result: false,
                data: 'scanner_uuid 쿼리 스트링은 필수 값입니다.'
            });
        }

        // 3. DynamoDB 에서 해당 scanner_uuid 존재·소유권·상태(7) 확인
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

        if (String(item.user_uuid || '').trim() !== ownerUuid) {
            return respond(event, config, 403, {
                result: false,
                data: '해당 보고서 PDF를 다운로드할 권한이 없습니다.'
            });
        }

        // scanner_status 가 7(S3 업로드 완료)인 경우에만 S3 탐색 진행
        if (String(item.scanner_status) !== '7') {
            return respond(event, config, 400, {
                result: false,
                scanner_status: item.scanner_status,
                data: `아직 보고서 업로드가 완료되지 않았습니다. (현재 상태: ${item.scanner_status})`
            });
        }

        // 4. S3 에서 해당 scanner_uuid/ 폴더 내 PDF 파일 탐색
        const bucketName = config.s3.bucket;
        const listResponse = await s3Client.send(new ListObjectsV2Command({
            Bucket: bucketName,
            Prefix: `${scannerUuid}/`
        }));

        const pdfObject = (listResponse.Contents ?? []).find(
            (obj) => obj.Key && obj.Key.toLowerCase().endsWith('.pdf')
        );

        if (!pdfObject) {
            return respond(event, config, 404, {
                result: false,
                data: `해당 scanner_uuid(${scannerUuid}) 폴더에 PDF 파일이 존재하지 않습니다.`
            });
        }

        // 5. S3 Presigned 다운로드 URL 생성 (유효시간 1시간)
        const fileName = pdfObject.Key.split('/').pop() || 'report.pdf';
        const downloadUrl = await getSignedUrl(
            s3Client,
            new GetObjectCommand({
                Bucket: bucketName,
                Key: pdfObject.Key,
                ResponseContentDisposition: `attachment; filename="${encodeURIComponent(fileName)}"`
            }),
            { expiresIn: 3600 }
        );

        return respond(event, config, 200, {
            result: true,
            download_url: downloadUrl
        });
    }
    catch (error) {
        return respond(event, config, 500, {
            result: false,
            data: error.message
        });
    }
};
