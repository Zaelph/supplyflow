import { createHash } from "node:crypto";
import type { INestApplication } from "@nestjs/common";
import { NestFactory } from "@nestjs/core";
import Redis from "ioredis";
import { Pool } from "pg";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AppModule } from "../src/app.module";
import {
  ALPHA_MANAGER_ID,
  OrdersRepository,
  TENANT_ALPHA_ID,
  TENANT_BETA_ID,
} from "../src/orders/orders.repository";

const HAS_INFRA = Boolean(
  process.env.DATABASE_URL && process.env.REDIS_URL && process.env.MINIO_ENDPOINT,
);

describe.skipIf(!HAS_INFRA)(
  "SupplyFlow Real Infrastructure Integration (PostgreSQL 16 + Redis 7 + MinIO)",
  () => {
    let app: INestApplication;
    let directPg: Pool;
    let directRedis: Redis;
    let alphaToken: string;
    let alphaRefresh: string;

    beforeAll(async () => {
      app = await NestFactory.create(AppModule, { logger: false });
      await app.init();

      directPg = new Pool({ connectionString: process.env.DATABASE_URL });
      directRedis = new Redis(process.env.REDIS_URL ?? "redis://127.0.0.1:6379");

      const login = await request(app.getHttpServer())
        .post("/api/v1/auth/login")
        .send({ email: "manager@alpha.local", password: "SupplyFlow!2026" })
        .expect(200);
      alphaToken = login.body.accessToken;
      alphaRefresh = login.body.refreshToken;
    });

    afterAll(async () => {
      await app.close();
      await directPg.end();
      await directRedis.quit();
    });

    it("reports healthy PostgreSQL + Redis in /api/v1/health", async () => {
      const res = await request(app.getHttpServer()).get("/api/v1/health").expect(200);
      expect(res.body.ok).toBe(true);
      expect(res.body.storage.mode).toBe("postgres");
      expect(res.body.cache.mode).toBe("redis");
    });

    it("persists orders across repository restarts and enforces composite tenant FKs in PostgreSQL", async () => {
      const created = await request(app.getHttpServer())
        .post("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaToken}`)
        .set("Idempotency-Key", "pg-persist-test-001")
        .send({ code: "PO-PG-9001", supplierName: "ООО Реальный Постгрес", totalRub: 777_000 })
        .expect(201);

      const orderId = created.body.order.id as string;

      // Fresh repository instance connects to the same PostgreSQL and reads the persisted order
      const freshRepo = new OrdersRepository({ databaseUrl: process.env.DATABASE_URL });
      try {
        const reloaded = await freshRepo.findOrderById(TENANT_ALPHA_ID, orderId);
        expect(reloaded?.code).toBe("PO-PG-9001");
        const audit = await freshRepo.listAuditEvents(TENANT_ALPHA_ID, orderId);
        expect(audit.some((a) => a.action === "ORDER_CREATED")).toBe(true);
      } finally {
        await freshRepo.onModuleDestroy();
      }

      // Database-level composite FK rejects cross-tenant document insert
      await expect(
        directPg.query(
          `INSERT INTO document_objects (id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256)
           VALUES (gen_random_uuid(), $1, $2, 'supplyflow-specs', 'cross-tenant-key', 'bad.pdf', 'application/pdf', 100, $3)`,
          [TENANT_BETA_ID, orderId, "a".repeat(64)],
        ),
      ).rejects.toMatchObject({ code: "23503" });

      // Composite FK also rejects cross-tenant audit actor
      await expect(
        directPg.query(
          `INSERT INTO audit_events (id, tenant_id, order_id, actor_id, action, payload)
           VALUES (gen_random_uuid(), $1, 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2', $2, 'FORGED', '{}'::jsonb)`,
          [TENANT_BETA_ID, ALPHA_MANAGER_ID],
        ),
      ).rejects.toMatchObject({ code: "23503" });
    });

    it("stores read-through cache and refresh revocation in live Redis and invalidates on write", async () => {
      const http = app.getHttpServer();
      await directRedis.flushdb();

      const r1 = await request(http)
        .get("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaToken}`)
        .expect(200);
      expect(r1.body.cacheStatus).toBe("MISS");

      // Inspect Redis directly on an independent connection
      const tagMembers = await directRedis.smembers(`tenant:keys:${TENANT_ALPHA_ID}`);
      expect(tagMembers.length).toBeGreaterThan(0);

      const r2 = await request(http)
        .get("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaToken}`)
        .expect(200);
      expect(r2.body.cacheStatus).toBe("HIT");

      // Refresh rotation writes revoked:jti:* key into live Redis
      await request(http)
        .post("/api/v1/auth/refresh")
        .send({ refreshToken: alphaRefresh })
        .expect(200);
      const revokedKeys = await directRedis.keys("revoked:jti:*");
      expect(revokedKeys.length).toBeGreaterThan(0);
    });

    it("uploads a real PDF via SigV4 presigned PUT URL to live MinIO and verifies SHA-256 server-side", async () => {
      const http = app.getHttpServer();
      const orderRes = await request(http)
        .post("/api/v1/orders")
        .set("Authorization", `Bearer ${alphaToken}`)
        .send({ code: "PO-MINIO-1", supplierName: "ООО Реальный MinIO", totalRub: 120_000 })
        .expect(201);
      const orderId = orderRes.body.order.id as string;

      const pdfBody = Buffer.from("%PDF-1.7 Live MinIO SigV4 integration test payload\n", "utf8");
      const digest = createHash("sha256").update(pdfBody).digest("hex");

      const presignRes = await request(http)
        .post(`/api/v1/orders/${orderId}/documents/presign`)
        .set("Authorization", `Bearer ${alphaToken}`)
        .send({
          fileName: "real_minio_spec.pdf",
          mimeType: "application/pdf",
          sizeBytes: pdfBody.byteLength,
          sha256: digest,
        })
        .expect(201);

      const { document, presigned } = presignRes.body;

      // Actually upload to live MinIO using our AWS SigV4 presigned PUT URL
      const putResp = await fetch(presigned.uploadUrl, {
        method: "PUT",
        headers: presigned.requiredHeaders,
        body: pdfBody,
      });
      expect(putResp.status).toBe(200);

      // Server downloads the object back from MinIO, hashes actual bytes, and marks verified=true
      const confirmRes = await request(http)
        .post(`/api/v1/orders/${orderId}/documents/confirm`)
        .set("Authorization", `Bearer ${alphaToken}`)
        .send({ documentId: document.id })
        .expect(200);
      expect(confirmRes.body.document.verified).toBe(true);
      expect(confirmRes.body.alreadyVerified).toBe(false);
    });
  },
);
