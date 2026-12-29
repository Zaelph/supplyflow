import { createHash } from "node:crypto";
import type { INestApplication } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import { type Socket as ClientSocket, io as createSocketClient } from "socket.io-client";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AppModule } from "../src/app.module";
import { JwtTokenService } from "../src/auth/jwt.service";
import { CacheAndQueueService } from "../src/cache/cache.service";
import { OrdersRepository } from "../src/orders/orders.repository";
import { type MinioFetchLike, MinioStorageService } from "../src/storage/minio.service";

const ALPHA_ORDER_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
const BETA_ORDER_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2";

function sha256(buf: Buffer | string): string {
  return createHash("sha256").update(buf).digest("hex");
}

describe("SupplyFlow NestJS Core (AppSec, Concurrency, RBAC, MinIO, Queue, Socket.IO)", () => {
  let app: INestApplication;
  let serverUrl: string;
  let cacheQueue: CacheAndQueueService;
  let alphaManagerToken: string;
  let alphaManagerRefresh: string;
  let alphaViewerToken: string;
  let betaManagerToken: string;

  // Simulated in-process S3 object bucket to verify server-side byte downloading + SHA-256
  const fakeMinioBucket = new Map<string, { body: Buffer; contentType: string }>();

  const mockMinioFetch: MinioFetchLike = async (rawUrl) => {
    const u = new URL(rawUrl);
    // pathname: /supplyflow-specs/<objectKey>
    const key = decodeURIComponent(u.pathname.replace(/^\/[^/]+\//, ""));
    const stored = fakeMinioBucket.get(key);
    if (!stored) {
      return {
        ok: false,
        status: 404,
        headers: { get: () => null },
        arrayBuffer: async () => new ArrayBuffer(0),
      };
    }
    return {
      ok: true,
      status: 200,
      headers: {
        get: (name: string) => {
          const lower = name.toLowerCase();
          if (lower === "content-type") return stored.contentType;
          if (lower === "content-length") return String(stored.body.byteLength);
          return null;
        },
      },
      arrayBuffer: async () => Uint8Array.from(stored.body).buffer,
    };
  };

  beforeAll(async () => {
    process.env.NODE_ENV = "test";
    delete process.env.DATABASE_URL;
    delete process.env.REDIS_URL;

    app = await NestFactory.create(AppModule, { logger: false });
    // Inject mock MinIO transport into the DI-managed MinioStorageService instance
    const minioInstance = app.get(MinioStorageService);
    (minioInstance as unknown as { fetchImpl: MinioFetchLike }).fetchImpl = mockMinioFetch;

    await app.listen(0, "127.0.0.1");
    serverUrl = await app.getUrl();
    cacheQueue = app.get(CacheAndQueueService);

    const login = async (email: string) => {
      const res = await request(app.getHttpServer())
        .post("/api/v1/auth/login")
        .send({ email, password: "SupplyFlow!2026" })
        .expect(200);
      return res.body as { accessToken: string; refreshToken: string };
    };

    const alphaMgr = await login("manager@alpha.local");
    alphaManagerToken = alphaMgr.accessToken;
    alphaManagerRefresh = alphaMgr.refreshToken;
    alphaViewerToken = (await login("viewer@alpha.local")).accessToken;
    betaManagerToken = (await login("manager@beta.local")).accessToken;
  });

  afterAll(async () => {
    await app.close();
  });

  it("refuses unsafe production startup configs (P0-01)", () => {
    const distinctValidKeyA = "unit-test-production-key-alpha-".repeat(2);
    const distinctValidKeyB = "unit-test-production-key-bravo-".repeat(2);

    expect(() => new JwtTokenService({ nodeEnv: "production" })).toThrow(/required/i);
    expect(
      () =>
        new JwtTokenService({
          nodeEnv: "production",
          accessSecret: "change_me_access_secret_at_least_32_chars",
          refreshSecret: distinctValidKeyB,
        }),
    ).toThrow(/placeholder/i);
    expect(
      () =>
        new JwtTokenService({
          nodeEnv: "production",
          accessSecret: distinctValidKeyA,
          refreshSecret: distinctValidKeyA,
        }),
    ).toThrow(/distinct/i);
    expect(
      () =>
        new MinioStorageService({
          nodeEnv: "production",
          accessKey: "prod_key",
          secretKey: "supplyflow_minio_dev",
        }),
    ).toThrow(/placeholder/i);
    expect(
      () =>
        new OrdersRepository({
          nodeEnv: "production",
          databaseUrl: null,
        }),
    ).toThrow(/DATABASE_URL/i);
  });

  it("rejects malformed/forged JWTs including null JSON header and enforces refresh rotation", async () => {
    const jwtSvc = app.get(JwtTokenService);
    const nullHeaderToken = `${Buffer.from("null").toString("base64url")}.e30.sig`;
    expect(() => jwtSvc.verifyAccessToken(nullHeaderToken)).toThrow(/Unsupported JWT/i);

    const noneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString(
      "base64url",
    );
    expect(() => jwtSvc.verifyAccessToken(`${noneHeader}.e30.sig`)).toThrow(/Unsupported JWT/i);

    // Refresh token must not be accepted as access token
    await request(app.getHttpServer())
      .get("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaManagerRefresh}`)
      .expect(401);

    // First refresh succeeds and rotates token pair
    const first = await request(app.getHttpServer())
      .post("/api/v1/auth/refresh")
      .send({ refreshToken: alphaManagerRefresh })
      .expect(200);
    expect(first.body.accessToken).toBeTruthy();

    // Replay of already-rotated refresh token is rejected with 401
    await request(app.getHttpServer())
      .post("/api/v1/auth/refresh")
      .send({ refreshToken: alphaManagerRefresh })
      .expect(401);
  });

  it("enforces full auth/RBAC/IDOR matrix across anonymous, viewer, other-tenant, and owner", async () => {
    const http = app.getHttpServer();

    // Anonymous -> 401
    await request(http).get("/api/v1/orders").expect(401);
    await request(http).post("/api/v1/orders").send({ code: "PO-ANON" }).expect(401);

    // Viewer -> 200 read, 403 on all mutations
    await request(http)
      .get("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaViewerToken}`)
      .expect(200);
    await request(http)
      .post("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaViewerToken}`)
      .send({ code: "PO-VIEW-1", supplierName: "Test Supplier", totalRub: 15_000 })
      .expect(403);
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/transition`)
      .set("Authorization", `Bearer ${alphaViewerToken}`)
      .send({ nextStatus: "APPROVED", expectedVersion: 2 })
      .expect(403);

    // Cross-tenant IDOR -> 404 (never leaks foreign UUID existence)
    await request(http)
      .get(`/api/v1/orders/${BETA_ORDER_ID}`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .expect(404);
    await request(http)
      .get(`/api/v1/orders/${BETA_ORDER_ID}/audit`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .expect(404);
    await request(http)
      .post(`/api/v1/orders/${BETA_ORDER_ID}/transition`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ nextStatus: "IN_TRANSIT", expectedVersion: 3 })
      .expect(404);

    // Owner read -> 200
    const own = await request(http)
      .get(`/api/v1/orders/${ALPHA_ORDER_ID}`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .expect(200);
    expect(own.body.code).toBe("PO-2026-041");
  });

  it("enforces concurrent and payload-aware Idempotency-Key (P0-06)", async () => {
    const http = app.getHttpServer();
    const payload = {
      code: "PO-2026-501",
      supplierName: "ООО Камский Свет",
      totalRub: 315_000,
    };

    // Parallel identical requests with the same Idempotency-Key -> 1 order, no 409
    const [r1, r2] = await Promise.all([
      request(http)
        .post("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaManagerToken}`)
        .set("Idempotency-Key", "idem-parallel-501")
        .send(payload)
        .expect(201),
      request(http)
        .post("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaManagerToken}`)
        .set("Idempotency-Key", "idem-parallel-501")
        .send(payload)
        .expect(201),
    ]);
    expect(r1.body.order.id).toBe(r2.body.order.id);
    expect([r1.body.replayed, r2.body.replayed].sort()).toEqual([false, true]);

    // Same key with different payload -> 409 Conflict
    await request(http)
      .post("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .set("Idempotency-Key", "idem-parallel-501")
      .send({ ...payload, totalRub: 999_999 })
      .expect(409);

    // Malformed / short key -> 400
    await request(http)
      .post("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .set("Idempotency-Key", "bad")
      .send({ code: "PO-2026-502", supplierName: "ООО Тест", totalRub: 10_000 })
      .expect(400);
  });

  it("enforces optimistic locking, state machine, and audit trail with comment", async () => {
    const http = app.getHttpServer();

    // Stale version -> 409
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/transition`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ nextStatus: "APPROVED", expectedVersion: 1 })
      .expect(409);

    // Valid transition with comment -> 200 + version incremented
    const approved = await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/transition`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({
        nextStatus: "APPROVED",
        expectedVersion: 2,
        comment: "Согласовано коммерческим директором",
      })
      .expect(200);
    expect(approved.body.status).toBe("APPROVED");
    expect(approved.body.version).toBe(3);

    // Verify comment is persisted in audit trail
    const audit = await request(http)
      .get(`/api/v1/orders/${ALPHA_ORDER_ID}/audit`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .expect(200);
    expect(audit.body[0]?.action).toBe("ORDER_TRANSITIONED");
    expect(audit.body[0]?.payload?.comment).toBe("Согласовано коммерческим директором");

    // Illegal jump APPROVED -> RECEIVED -> 409
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/transition`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ nextStatus: "RECEIVED", expectedVersion: 3 })
      .expect(409);
  });

  it("enforces MinIO SigV4 content-type signing, server-side SHA-256 verification, idempotent confirm, and cache invalidation (P0-03, P1-11)", async () => {
    const http = app.getHttpServer();
    const pdfBytes = Buffer.from("%PDF-1.7 SupplyFlow specification 24V LED bars\n", "utf8");
    const validSha = sha256(pdfBytes);

    // Reject path traversal & forbidden MIME
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/presign`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({
        fileName: "../../etc/passwd",
        mimeType: "application/pdf",
        sizeBytes: 100,
        sha256: validSha,
      })
      .expect(400);
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/presign`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({
        fileName: "shell.exe",
        mimeType: "application/x-msdownload",
        sizeBytes: 100,
        sha256: validSha,
      })
      .expect(400);

    // Warm order list cache before presign
    await request(http)
      .get("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .expect(200);

    // Presign valid PDF
    const presign = await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/presign`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({
        fileName: "spec_led_24v.pdf",
        mimeType: "application/pdf",
        sizeBytes: pdfBytes.byteLength,
        sha256: validSha,
      })
      .expect(201);

    const { document, presigned } = presign.body;
    expect(presigned.uploadUrl).toContain("X-Amz-Algorithm=AWS4-HMAC-SHA256");
    expect(presigned.uploadUrl).toContain("X-Amz-SignedHeaders=content-type%3Bhost");

    // List cache was invalidated by presign -> must MISS and show the new document
    const listAfterPresign = await request(http)
      .get("/api/v1/orders")
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .expect(200);
    expect(listAfterPresign.body.cacheStatus).toBe("MISS");
    const targetOrder = listAfterPresign.body.items.find(
      (o: { id: string }) => o.id === ALPHA_ORDER_ID,
    );
    expect(targetOrder.documents.some((d: { id: string }) => d.id === document.id)).toBe(true);

    // Confirm BEFORE upload -> 404 (never trusts client without real storage object!)
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/confirm`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ documentId: document.id })
      .expect(404);

    // Upload tampered bytes (same length, different hash) -> 409 Conflict
    fakeMinioBucket.set(document.objectKey, {
      body: Buffer.from("%PDF-1.7 TAMPERED!! specification 24V LED bars\n", "utf8"),
      contentType: "application/pdf",
    });
    await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/confirm`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ documentId: document.id })
      .expect(409);

    // Upload real matching PDF bytes -> 200 verified
    fakeMinioBucket.set(document.objectKey, {
      body: pdfBytes,
      contentType: "application/pdf",
    });
    const confirm1 = await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/confirm`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ documentId: document.id })
      .expect(200);
    expect(confirm1.body.document.verified).toBe(true);
    expect(confirm1.body.alreadyVerified).toBe(false);

    // Repeated confirm is idempotent -> alreadyVerified=true
    const confirm2 = await request(http)
      .post(`/api/v1/orders/${ALPHA_ORDER_ID}/documents/confirm`)
      .set("Authorization", `Bearer ${alphaManagerToken}`)
      .send({ documentId: document.id })
      .expect(200);
    expect(confirm2.body.alreadyVerified).toBe(true);
  });

  it("isolates cache metrics per tenant and processes FIFO async jobs with backoff + DLQ (P0-05, P1-10)", async () => {
    const http = app.getHttpServer();
    // Tenant Beta has not queried orders yet -> its telemetry hits/misses must NOT include Alpha's
    const betaBefore = await request(http)
      .get("/api/v1/telemetry")
      .set("Authorization", `Bearer ${betaManagerToken}`)
      .expect(200);
    expect(betaBefore.body.cacheAndQueue.hits).toBe(0);
    expect(betaBefore.body.cacheAndQueue.misses).toBe(0);

    // FIFO + exponential backoff + DLQ isolation
    const testTenant = "33333333-3333-4333-8333-333333333333";
    const job1 = cacheQueue.enqueueJob(testTenant, "SYNC_ERP_ORDER", { seq: 1 }, 2, 10_000);
    const job2 = cacheQueue.enqueueJob(testTenant, "NOTIFY_SUPPLIER", { seq: 2 }, 2, 10_001);

    // FIFO: job1 runs first and fails -> RETRYING with future nextRunAtMs
    const attempt1 = await cacheQueue.processNextJob(
      testTenant,
      async () => {
        throw new Error("ERP 504 timeout");
      },
      10_010,
    );
    expect(attempt1?.id).toBe(job1.id);
    expect(attempt1?.status).toBe("RETRYING");
    expect((attempt1?.nextRunAtMs ?? 0) > 10_010).toBe(true);

    // Next eligible job immediately is job2 (since job1 is backing off) -> COMPLETED
    const attempt2 = await cacheQueue.processNextJob(testTenant, async () => {}, 10_020);
    expect(attempt2?.id).toBe(job2.id);
    expect(attempt2?.status).toBe("COMPLETED");

    // Once backoff elapses, job1 runs attempt 2/2 and moves to DLQ
    const attempt3 = await cacheQueue.processNextJob(
      testTenant,
      async () => {
        throw new Error("ERP 504 timeout");
      },
      20_000,
    );
    expect(attempt3?.id).toBe(job1.id);
    expect(attempt3?.status).toBe("DLQ");
    expect(cacheQueue.getStats(testTenant).queue.dlq).toBe(1);
    expect(cacheQueue.getStats(testTenant).queue.completed).toBe(1);
  });

  it("authenticates live Socket.IO clients and strictly isolates tenant rooms (P1-06, P1-07)", async () => {
    const connectClient = (token?: string): Promise<ClientSocket> =>
      new Promise((resolve, reject) => {
        const client = createSocketClient(`${serverUrl}/realtime`, {
          transports: ["websocket"],
          auth: token ? { token } : {},
          reconnection: false,
          timeout: 3_000,
        });
        client.once("connect", () => resolve(client));
        client.once("connect_error", (err) => {
          client.close();
          reject(err);
        });
      });

    // Unauthenticated client rejected by namespace middleware
    await expect(connectClient()).rejects.toThrow(/Unauthorized/i);

    const alphaSocket = await connectClient(alphaManagerToken);
    const betaSocket = await connectClient(betaManagerToken);

    try {
      const alphaReceived: Array<{ orderId: string; payload: { code: string } }> = [];
      const betaReceived: Array<{ orderId: string }> = [];

      alphaSocket.on("order.created", (ev) => alphaReceived.push(ev));
      betaSocket.on("order.created", (ev) => betaReceived.push(ev));

      // Wait briefly so room joins settle
      await new Promise((r) => setTimeout(r, 80));

      await request(app.getHttpServer())
        .post("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaManagerToken}`)
        .send({ code: "PO-WS-777", supplierName: "ООО СокетТест", totalRub: 55_000 })
        .expect(201);

      await new Promise((r) => setTimeout(r, 120));
      expect(alphaReceived.some((e) => e.payload.code === "PO-WS-777")).toBe(true);
      expect(betaReceived.length).toBe(0);
    } finally {
      alphaSocket.close();
      betaSocket.close();
    }
  });
});
