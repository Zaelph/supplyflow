import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  Optional,
} from "@nestjs/common";

export const ALLOWED_DOC_MIMES = new Set([
  "application/pdf",
  "text/csv",
  "application/json",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
]);

export const MAX_DOC_BYTES = 10 * 1024 * 1024;
const SHA256_HEX_RE = /^[a-f0-9]{64}$/i;
const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const FORBIDDEN_PROD_MINIO_KEYS = ["supplyflow_minio_dev", "change_me", "minioadmin"];

export interface PresignedUploadResult {
  bucket: string;
  objectKey: string;
  uploadUrl: string;
  method: "PUT";
  expiresInSec: number;
  requiredHeaders: Record<string, string>;
}

export interface VerifiedObjectResult {
  objectKey: string;
  actualBytes: number;
  actualSha256: string;
  contentType: string | null;
}

export type MinioFetchLike = (
  input: string,
  init?: { method?: string; headers?: Record<string, string> },
) => Promise<{
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  arrayBuffer(): Promise<ArrayBuffer>;
}>;

function sha256Hex(input: string | Buffer | Uint8Array): string {
  return createHash("sha256").update(input).digest("hex");
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

function formatAmzDate(date: Date): { amzDate: string; dateStamp: string } {
  const iso = date.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return {
    amzDate: iso,
    dateStamp: iso.slice(0, 8),
  };
}

function encodeRfc3986(value: string): string {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );
}

@Injectable()
export class MinioStorageService {
  private readonly endpointUrl: URL;
  private readonly basePath: string;
  private readonly bucket: string;
  private readonly accessKey: string;
  private readonly secretKey: string;
  private readonly region: string;
  private readonly fetchImpl: MinioFetchLike;

  constructor(
    @Optional()
    options?: {
      endpoint?: string;
      bucket?: string;
      accessKey?: string;
      secretKey?: string;
      region?: string;
      nodeEnv?: string;
      fetchImpl?: MinioFetchLike;
    },
  ) {
    const nodeEnv = options?.nodeEnv ?? process.env.NODE_ENV ?? "development";
    const rawEndpoint = (
      options?.endpoint ??
      process.env.MINIO_ENDPOINT ??
      "http://127.0.0.1:9000"
    ).replace(/\/+$/, "");
    const parsed = new URL(rawEndpoint);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error("MINIO_ENDPOINT must use http:// or https://");
    }
    this.endpointUrl = parsed;
    this.basePath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");

    const bucket = options?.bucket ?? process.env.MINIO_BUCKET ?? "supplyflow-specs";
    if (!BUCKET_NAME_RE.test(bucket)) {
      throw new Error(`Invalid MINIO_BUCKET name: ${bucket}`);
    }
    this.bucket = bucket;

    const rawAccess = options?.accessKey ?? process.env.MINIO_ACCESS_KEY;
    const rawSecret = options?.secretKey ?? process.env.MINIO_SECRET_KEY;

    if (nodeEnv === "production") {
      if (!rawAccess || !rawSecret) {
        throw new Error(
          "FATAL: MINIO_ACCESS_KEY and MINIO_SECRET_KEY are required when NODE_ENV=production.",
        );
      }
      if (
        rawSecret.length < 16 ||
        FORBIDDEN_PROD_MINIO_KEYS.some((m) => rawSecret.toLowerCase().includes(m))
      ) {
        throw new Error("FATAL: Production MINIO_SECRET_KEY must not use dev placeholder.");
      }
      this.accessKey = rawAccess;
      this.secretKey = rawSecret;
    } else {
      this.accessKey = rawAccess ?? "supplyflow_local";
      this.secretKey = rawSecret ?? "supplyflow_minio_dev";
    }

    this.region = options?.region ?? process.env.MINIO_REGION ?? "us-east-1";
    this.fetchImpl = options?.fetchImpl ?? (globalThis.fetch as unknown as MinioFetchLike);
  }

  getHealthConfig(): { endpoint: string; bucket: string; region: string } {
    return {
      endpoint: this.endpointUrl.origin + this.basePath,
      bucket: this.bucket,
      region: this.region,
    };
  }

  sanitizeFileName(rawName: string): string {
    const trimmed = rawName.trim();
    if (!trimmed) {
      throw new BadRequestException("Имя файла не может быть пустым.");
    }
    if (
      trimmed.includes("..") ||
      trimmed.includes("/") ||
      trimmed.includes("\\") ||
      trimmed.includes("\0")
    ) {
      throw new BadRequestException("Недопустимые символы пути в имени файла (path traversal).");
    }
    const safe = trimmed.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120);
    if (!safe || safe.startsWith(".")) {
      throw new BadRequestException("Некорректное имя файла спецификации.");
    }
    return safe;
  }

  validateUploadPolicy(params: {
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256: string;
  }): { safeFileName: string; normalizedSha256: string } {
    const safeFileName = this.sanitizeFileName(params.fileName);

    if (!ALLOWED_DOC_MIMES.has(params.mimeType)) {
      throw new BadRequestException(
        `Недопустимый MIME-тип (${params.mimeType}). Разрешены PDF, XLSX, CSV и JSON.`,
      );
    }

    if (
      !Number.isInteger(params.sizeBytes) ||
      params.sizeBytes <= 0 ||
      params.sizeBytes > MAX_DOC_BYTES
    ) {
      throw new BadRequestException("Размер файла должен быть от 1 байта до 10 МБ.");
    }

    if (!SHA256_HEX_RE.test(params.sha256)) {
      throw new BadRequestException("Некорректный SHA-256 (ожидается 64 hex-символа).");
    }

    return {
      safeFileName,
      normalizedSha256: params.sha256.toLowerCase(),
    };
  }

  private buildCanonicalUri(objectKey: string): string {
    const encodedPrefix = this.basePath
      ? `/${this.basePath.split("/").filter(Boolean).map(encodeRfc3986).join("/")}`
      : "";
    const encodedKey = objectKey.split("/").map(encodeRfc3986).join("/");
    return `${encodedPrefix}/${encodeRfc3986(this.bucket)}/${encodedKey}`;
  }

  private signPresignedUrl(params: {
    method: "PUT" | "GET";
    objectKey: string;
    signedHeaders: Record<string, string>;
    expiresInSec: number;
    now: Date;
  }): string {
    const host = this.endpointUrl.host;
    const canonicalUri = this.buildCanonicalUri(params.objectKey);
    const { amzDate, dateStamp } = formatAmzDate(params.now);
    const credentialScope = `${dateStamp}/${this.region}/s3/aws4_request`;

    const normalizedHeaders: Array<[string, string]> = Object.entries({
      ...params.signedHeaders,
      host,
    })
      .map(([k, v]) => [k.toLowerCase(), v.trim().replace(/\s+/g, " ")] as [string, string])
      .sort(([a], [b]) => a.localeCompare(b));

    const signedHeaderNames = normalizedHeaders.map(([k]) => k).join(";");
    const canonicalHeaders = `${normalizedHeaders.map(([k, v]) => `${k}:${v}`).join("\n")}\n`;

    const queryPairs: Array<[string, string]> = [
      ["X-Amz-Algorithm", "AWS4-HMAC-SHA256"],
      ["X-Amz-Credential", `${this.accessKey}/${credentialScope}`],
      ["X-Amz-Date", amzDate],
      ["X-Amz-Expires", String(params.expiresInSec)],
      ["X-Amz-SignedHeaders", signedHeaderNames],
    ];
    queryPairs.sort(([a], [b]) => a.localeCompare(b));
    const canonicalQueryString = queryPairs
      .map(([k, v]) => `${encodeRfc3986(k)}=${encodeRfc3986(v)}`)
      .join("&");

    const canonicalRequest = [
      params.method,
      canonicalUri,
      canonicalQueryString,
      canonicalHeaders,
      signedHeaderNames,
      "UNSIGNED-PAYLOAD",
    ].join("\n");

    const stringToSign = [
      "AWS4-HMAC-SHA256",
      amzDate,
      credentialScope,
      sha256Hex(canonicalRequest),
    ].join("\n");

    const kDate = hmacSha256(`AWS4${this.secretKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, this.region);
    const kService = hmacSha256(kRegion, "s3");
    const kSigning = hmacSha256(kService, "aws4_request");
    const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");

    return `${this.endpointUrl.origin}${canonicalUri}?${canonicalQueryString}&X-Amz-Signature=${signature}`;
  }

  /**
   * Generates a real AWS Signature Version 4 (SigV4) presigned PUT URL compatible with MinIO / S3.
   * Cryptographically signs both host and content-type headers.
   */
  createPresignedPutUrl(params: {
    tenantId: string;
    orderId: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256: string;
    expiresInSec?: number;
    now?: Date;
  }): PresignedUploadResult {
    const { safeFileName } = this.validateUploadPolicy(params);
    const expiresInSec = Math.min(Math.max(params.expiresInSec ?? 300, 60), 900);
    const objectKey = `tenants/${params.tenantId}/orders/${params.orderId}/${randomUUID()}-${safeFileName}`;

    const uploadUrl = this.signPresignedUrl({
      method: "PUT",
      objectKey,
      signedHeaders: {
        "content-type": params.mimeType,
      },
      expiresInSec,
      now: params.now ?? new Date(),
    });

    return {
      bucket: this.bucket,
      objectKey,
      uploadUrl,
      method: "PUT",
      expiresInSec,
      requiredHeaders: {
        "Content-Type": params.mimeType,
      },
    };
  }

  createPresignedGetUrl(objectKey: string, expiresInSec = 120, now = new Date()): string {
    return this.signPresignedUrl({
      method: "GET",
      objectKey,
      signedHeaders: {},
      expiresInSec,
      now,
    });
  }

  /**
   * Downloads the uploaded object from MinIO using a server-signed SigV4 GET URL,
   * enforces max size and MIME, and computes SHA-256 directly from object bytes.
   */
  async verifyUploadedObject(params: {
    objectKey: string;
    expectedSha256: string;
    expectedSizeBytes: number;
    expectedMimeType: string;
  }): Promise<VerifiedObjectResult> {
    const getUrl = this.createPresignedGetUrl(params.objectKey, 120);
    let response: Awaited<ReturnType<MinioFetchLike>>;
    try {
      response = await this.fetchImpl(getUrl, { method: "GET" });
    } catch {
      throw new BadRequestException("Не удалось подключиться к MinIO для проверки объекта.");
    }

    if (response.status === 404) {
      throw new NotFoundException("Объект ещё не загружен в MinIO.");
    }
    if (!response.ok) {
      throw new BadRequestException(`MinIO вернул статус ${response.status} при чтении объекта.`);
    }

    const declaredLen = response.headers.get("content-length");
    if (declaredLen !== null) {
      const parsedLen = Number.parseInt(declaredLen, 10);
      if (Number.isFinite(parsedLen) && parsedLen > MAX_DOC_BYTES) {
        throw new BadRequestException("Фактический размер объекта в MinIO превышает 10 МБ.");
      }
    }

    const bytes = Buffer.from(await response.arrayBuffer());
    if (bytes.byteLength === 0 || bytes.byteLength > MAX_DOC_BYTES) {
      throw new BadRequestException(
        "Фактический размер загруженного файла вне лимита 1 Б .. 10 МБ.",
      );
    }
    if (bytes.byteLength !== params.expectedSizeBytes) {
      throw new ConflictException(
        `Размер файла в MinIO (${bytes.byteLength} Б) не совпадает с заявленным (${params.expectedSizeBytes} Б).`,
      );
    }

    const rawMime = response.headers.get("content-type")?.split(";")[0]?.trim() ?? null;
    if (rawMime && rawMime !== "application/octet-stream" && rawMime !== params.expectedMimeType) {
      throw new ConflictException(
        `MIME-тип в MinIO (${rawMime}) не совпадает с заявленным (${params.expectedMimeType}).`,
      );
    }

    const actualSha256 = sha256Hex(bytes);
    if (!this.verifyChecksum(params.expectedSha256, actualSha256)) {
      throw new ConflictException(
        "Серверная контрольная сумма SHA-256 объекта в MinIO не совпадает с заявленной.",
      );
    }

    return {
      objectKey: params.objectKey,
      actualBytes: bytes.byteLength,
      actualSha256,
      contentType: rawMime,
    };
  }

  verifyChecksum(expectedSha256: string, actualSha256: string): boolean {
    if (!SHA256_HEX_RE.test(expectedSha256) || !SHA256_HEX_RE.test(actualSha256)) {
      return false;
    }
    const a = Buffer.from(expectedSha256.toLowerCase(), "hex");
    const b = Buffer.from(actualSha256.toLowerCase(), "hex");
    return a.length === b.length && timingSafeEqual(a, b);
  }
}
