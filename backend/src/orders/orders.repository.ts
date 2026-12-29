import { randomUUID } from "node:crypto";
import {
  ConflictException,
  Injectable,
  Logger,
  NotFoundException,
  OnModuleDestroy,
  OnModuleInit,
  Optional,
} from "@nestjs/common";
import { Pool } from "pg";
import { hashPasswordAsync, type UserRole } from "../auth/jwt.service";
import {
  type AuditEventRecord,
  canTransitionOrder,
  type OrderDocumentRecord,
  type OrderStatus,
  type PurchaseOrderRecord,
  type UserRecord,
} from "./order.domain";

export const TENANT_ALPHA_ID = "11111111-1111-4111-8111-111111111111";
export const TENANT_BETA_ID = "22222222-2222-4222-8222-222222222222";
export const ALPHA_MANAGER_ID = "10000000-0000-4000-8000-000000000001";
export const ALPHA_VIEWER_ID = "10000000-0000-4000-8000-000000000002";
export const BETA_MANAGER_ID = "20000000-0000-4000-8000-000000000001";

export const MAX_DOCUMENTS_PER_ORDER = 25;

interface IdempotencyEntry {
  requestHash: string;
  order: PurchaseOrderRecord;
}

interface OrderRow {
  id: string;
  tenant_id: string;
  code: string;
  supplier_name: string;
  total_rub: number;
  status: OrderStatus;
  version: number;
  created_by_id: string;
  created_at: Date | string;
  updated_at: Date | string;
}

interface DocumentRow {
  id: string;
  tenant_id: string;
  order_id: string;
  bucket: string;
  object_key: string;
  file_name: string;
  mime_type: string;
  size_bytes: number;
  sha256: string;
  verified: boolean;
  created_at: Date | string;
}

interface UserRow {
  id: string;
  tenant_id: string;
  email: string;
  role: UserRole;
  password_hash: string;
}

function toIso(val: Date | string): string {
  return val instanceof Date ? val.toISOString() : new Date(val).toISOString();
}

function mapDocRow(row: DocumentRow): OrderDocumentRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    orderId: row.order_id,
    bucket: row.bucket,
    objectKey: row.object_key,
    fileName: row.file_name,
    mimeType: row.mime_type,
    sizeBytes: Number(row.size_bytes),
    sha256: row.sha256.trim(),
    verified: Boolean(row.verified),
    createdAt: toIso(row.created_at),
  };
}

function mapOrderRow(row: OrderRow, docs: OrderDocumentRecord[]): PurchaseOrderRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    code: row.code,
    supplierName: row.supplier_name,
    totalRub: Number(row.total_rub),
    status: row.status,
    version: Number(row.version),
    createdById: row.created_by_id,
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
    documents: docs,
  };
}

@Injectable()
export class OrdersRepository implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(OrdersRepository.name);
  private readonly pool: Pool | null;
  private readonly nodeEnv: string;

  // In-memory store (used only when DATABASE_URL is omitted in unit/dev mode)
  private readonly memUsers = new Map<string, UserRecord>();
  private readonly memOrders = new Map<string, PurchaseOrderRecord>();
  private readonly memAuditEvents: AuditEventRecord[] = [];
  private readonly memIdempotency = new Map<string, IdempotencyEntry>();
  private readonly inflightCreates = new Map<
    string,
    { requestHash: string; promise: Promise<PurchaseOrderRecord> }
  >();
  private memSeedPromise: Promise<void> | null = null;

  constructor(
    @Optional()
    options?: {
      databaseUrl?: string | null;
      nodeEnv?: string;
    },
  ) {
    this.nodeEnv = options?.nodeEnv ?? process.env.NODE_ENV ?? "development";
    const dbUrl =
      options?.databaseUrl !== undefined ? options.databaseUrl : process.env.DATABASE_URL;

    if (this.nodeEnv === "production" && !dbUrl) {
      throw new Error("FATAL: DATABASE_URL is required when NODE_ENV=production.");
    }

    if (dbUrl) {
      this.pool = new Pool({
        connectionString: dbUrl,
        max: 10,
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 5_000,
      });
    } else {
      this.pool = null;
      this.memSeedPromise = this.seedInMemoryDemoData();
    }
  }

  get mode(): "postgres" | "memory" {
    return this.pool ? "postgres" : "memory";
  }

  async onModuleInit(): Promise<void> {
    if (this.pool) {
      await this.pool.query("SELECT 1");
      if (this.nodeEnv !== "production" && process.env.ALLOW_DEMO_AUTH !== "false") {
        await this.seedPostgresDemoData();
      }
      this.logger.log("Connected to PostgreSQL backend.");
    } else if (this.memSeedPromise) {
      await this.memSeedPromise;
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.pool) {
      await this.pool.end().catch(() => {});
    }
  }

  private async ensureMemReady(): Promise<void> {
    if (this.memSeedPromise) {
      await this.memSeedPromise;
    }
  }

  private async seedInMemoryDemoData(): Promise<void> {
    if (this.nodeEnv === "production") return;
    const demoPass = process.env.DEMO_USER_PASSWORD ?? "SupplyFlow!2026";
    const passHash = await hashPasswordAsync(demoPass);
    const demoUsers: UserRecord[] = [
      {
        id: ALPHA_MANAGER_ID,
        tenantId: TENANT_ALPHA_ID,
        email: "manager@alpha.local",
        role: "MANAGER",
        passwordHash: passHash,
      },
      {
        id: ALPHA_VIEWER_ID,
        tenantId: TENANT_ALPHA_ID,
        email: "viewer@alpha.local",
        role: "VIEWER",
        passwordHash: passHash,
      },
      {
        id: BETA_MANAGER_ID,
        tenantId: TENANT_BETA_ID,
        email: "manager@beta.local",
        role: "MANAGER",
        passwordHash: passHash,
      },
    ];
    for (const u of demoUsers) {
      this.memUsers.set(u.id, u);
    }

    const now = new Date().toISOString();
    const seededOrders: PurchaseOrderRecord[] = [
      {
        id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
        tenantId: TENANT_ALPHA_ID,
        code: "PO-2026-041",
        supplierName: "ООО КамСвет Автоэлектрика",
        totalRub: 482_500,
        status: "SUBMITTED",
        version: 2,
        createdById: ALPHA_MANAGER_ID,
        createdAt: now,
        updatedAt: now,
        documents: [],
      },
      {
        id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
        tenantId: TENANT_BETA_ID,
        code: "PO-2026-901",
        supplierName: "ЗАО УралТрансДеталь",
        totalRub: 1_240_000,
        status: "APPROVED",
        version: 3,
        createdById: BETA_MANAGER_ID,
        createdAt: now,
        updatedAt: now,
        documents: [],
      },
    ];
    for (const order of seededOrders) {
      this.memOrders.set(order.id, order);
    }
  }

  async seedPostgresDemoData(): Promise<void> {
    if (!this.pool) return;
    const demoPass = process.env.DEMO_USER_PASSWORD ?? "SupplyFlow!2026";
    const passHash = await hashPasswordAsync(demoPass);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        `INSERT INTO tenants (id, slug, name)
         VALUES ($1, 'alpha', 'ООО Альфа-Логистика'), ($2, 'beta', 'АО Бета-Снаб')
         ON CONFLICT (id) DO NOTHING`,
        [TENANT_ALPHA_ID, TENANT_BETA_ID],
      );
      await client.query(
        `INSERT INTO users (id, tenant_id, email, password_hash, role)
         VALUES
           ($1, $4, 'manager@alpha.local', $6, 'MANAGER'),
           ($2, $4, 'viewer@alpha.local', $6, 'VIEWER'),
           ($3, $5, 'manager@beta.local', $6, 'MANAGER')
         ON CONFLICT (id) DO NOTHING`,
        [
          ALPHA_MANAGER_ID,
          ALPHA_VIEWER_ID,
          BETA_MANAGER_ID,
          TENANT_ALPHA_ID,
          TENANT_BETA_ID,
          passHash,
        ],
      );
      await client.query(
        `INSERT INTO purchase_orders (id, tenant_id, code, supplier_name, total_rub, status, version, created_by_id)
         VALUES
           ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', $1, 'PO-2026-041', 'ООО КамСвет Автоэлектрика', 482500, 'SUBMITTED', 2, $3),
           ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2', $2, 'PO-2026-901', 'ЗАО УралТрансДеталь', 1240000, 'APPROVED', 3, $4)
         ON CONFLICT (id) DO NOTHING`,
        [TENANT_ALPHA_ID, TENANT_BETA_ID, ALPHA_MANAGER_ID, BETA_MANAGER_ID],
      );
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async checkHealth(): Promise<{ ok: boolean; mode: "postgres" | "memory" }> {
    if (!this.pool) {
      return { ok: this.nodeEnv !== "production", mode: "memory" };
    }
    try {
      await this.pool.query("SELECT 1");
      return { ok: true, mode: "postgres" };
    } catch {
      return { ok: false, mode: "postgres" };
    }
  }

  async findUserByEmail(email: string): Promise<UserRecord | null> {
    if (this.pool) {
      const res = await this.pool.query<UserRow>(
        `SELECT id, tenant_id, email, role, password_hash
         FROM users
         WHERE LOWER(email) = LOWER($1)
         LIMIT 1`,
        [email],
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        id: row.id,
        tenantId: row.tenant_id,
        email: row.email,
        role: row.role,
        passwordHash: row.password_hash,
      };
    }

    await this.ensureMemReady();
    for (const user of this.memUsers.values()) {
      if (user.email.toLowerCase() === email.toLowerCase()) {
        return { ...user };
      }
    }
    return null;
  }

  async findUserById(userId: string): Promise<UserRecord | null> {
    if (this.pool) {
      const res = await this.pool.query<UserRow>(
        `SELECT id, tenant_id, email, role, password_hash
         FROM users
         WHERE id = $1
         LIMIT 1`,
        [userId],
      );
      const row = res.rows[0];
      if (!row) return null;
      return {
        id: row.id,
        tenantId: row.tenant_id,
        email: row.email,
        role: row.role,
        passwordHash: row.password_hash,
      };
    }

    await this.ensureMemReady();
    const found = this.memUsers.get(userId);
    return found ? { ...found } : null;
  }

  async listOrders(params: {
    tenantId: string;
    statusFilter?: OrderStatus;
    limit: number;
    offset: number;
  }): Promise<{ items: PurchaseOrderRecord[]; total: number }> {
    if (this.pool) {
      const whereClause = params.statusFilter
        ? "WHERE tenant_id = $1 AND status = $2"
        : "WHERE tenant_id = $1";
      const countParams = params.statusFilter
        ? [params.tenantId, params.statusFilter]
        : [params.tenantId];
      const countRes = await this.pool.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt FROM purchase_orders ${whereClause}`,
        countParams,
      );
      const total = Number.parseInt(countRes.rows[0]?.cnt ?? "0", 10);

      const listParams = params.statusFilter
        ? [params.tenantId, params.statusFilter, params.limit, params.offset]
        : [params.tenantId, params.limit, params.offset];
      const limitIdx = params.statusFilter ? "$3" : "$2";
      const offsetIdx = params.statusFilter ? "$4" : "$3";

      const ordersRes = await this.pool.query<OrderRow>(
        `SELECT id, tenant_id, code, supplier_name, total_rub, status, version, created_by_id, created_at, updated_at
         FROM purchase_orders
         ${whereClause}
         ORDER BY created_at DESC, id DESC
         LIMIT ${limitIdx} OFFSET ${offsetIdx}`,
        listParams,
      );

      if (ordersRes.rows.length === 0) {
        return { items: [], total };
      }

      const ids = ordersRes.rows.map((r) => r.id);
      const docsRes = await this.pool.query<DocumentRow>(
        `SELECT id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified, created_at
         FROM document_objects
         WHERE tenant_id = $1 AND order_id = ANY($2::uuid[])
         ORDER BY created_at DESC`,
        [params.tenantId, ids],
      );

      const docsByOrder = new Map<string, OrderDocumentRecord[]>();
      for (const d of docsRes.rows) {
        const list = docsByOrder.get(d.order_id) ?? [];
        list.push(mapDocRow(d));
        docsByOrder.set(d.order_id, list);
      }

      return {
        items: ordersRes.rows.map((row) => mapOrderRow(row, docsByOrder.get(row.id) ?? [])),
        total,
      };
    }

    await this.ensureMemReady();
    const filtered = Array.from(this.memOrders.values())
      .filter((order) => order.tenantId === params.tenantId)
      .filter((order) => (!params.statusFilter ? true : order.status === params.statusFilter))
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));

    const slice = filtered
      .slice(params.offset, params.offset + params.limit)
      .map((o) => structuredClone(o));

    return { items: slice, total: filtered.length };
  }

  async findOrderById(tenantId: string, orderId: string): Promise<PurchaseOrderRecord | null> {
    if (this.pool) {
      const orderRes = await this.pool.query<OrderRow>(
        `SELECT id, tenant_id, code, supplier_name, total_rub, status, version, created_by_id, created_at, updated_at
         FROM purchase_orders
         WHERE id = $1 AND tenant_id = $2
         LIMIT 1`,
        [orderId, tenantId],
      );
      const row = orderRes.rows[0];
      if (!row) return null;

      const docsRes = await this.pool.query<DocumentRow>(
        `SELECT id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified, created_at
         FROM document_objects
         WHERE tenant_id = $1 AND order_id = $2
         ORDER BY created_at DESC`,
        [tenantId, orderId],
      );
      return mapOrderRow(row, docsRes.rows.map(mapDocRow));
    }

    await this.ensureMemReady();
    const order = this.memOrders.get(orderId);
    if (!order || order.tenantId !== tenantId) return null;
    return structuredClone(order);
  }

  async createOrderAtomic(params: {
    tenantId: string;
    actorId: string;
    code: string;
    supplierName: string;
    totalRub: number;
    idempotencyKey?: string;
    requestHash: string;
  }): Promise<{ order: PurchaseOrderRecord; replayed: boolean }> {
    const normalizedCode = params.code.toUpperCase();
    const inflightKey = params.idempotencyKey
      ? `${params.tenantId}:${params.idempotencyKey}`
      : null;

    // Coalesce concurrent requests sharing the exact same Idempotency-Key in-process
    if (inflightKey) {
      const active = this.inflightCreates.get(inflightKey);
      if (active) {
        if (active.requestHash !== params.requestHash) {
          throw new ConflictException(
            "Idempotency-Key уже используется параллельным запросом с другими параметрами заказа.",
          );
        }
        const resolved = await active.promise;
        return { order: structuredClone(resolved), replayed: true };
      }
    }

    if (this.pool) {
      const workPromise = this.createOrderPostgres({ ...params, code: normalizedCode });
      if (inflightKey) {
        this.inflightCreates.set(inflightKey, {
          requestHash: params.requestHash,
          promise: workPromise.then((r) => r.order),
        });
      }
      try {
        return await workPromise;
      } finally {
        if (inflightKey) this.inflightCreates.delete(inflightKey);
      }
    }

    await this.ensureMemReady();

    if (inflightKey) {
      const existingIdem = this.memIdempotency.get(inflightKey);
      if (existingIdem) {
        if (existingIdem.requestHash !== params.requestHash) {
          throw new ConflictException(
            "Idempotency-Key уже был использован с другими параметрами заказа.",
          );
        }
        return { order: structuredClone(existingIdem.order), replayed: true };
      }
    }

    const duplicateCode = Array.from(this.memOrders.values()).some(
      (item) =>
        item.tenantId === params.tenantId &&
        item.code.toLowerCase() === normalizedCode.toLowerCase(),
    );
    if (duplicateCode) {
      throw new ConflictException(`Заказ с кодом ${normalizedCode} уже существует.`);
    }

    const now = new Date().toISOString();
    const order: PurchaseOrderRecord = {
      id: randomUUID(),
      tenantId: params.tenantId,
      code: normalizedCode,
      supplierName: params.supplierName,
      totalRub: params.totalRub,
      status: "DRAFT",
      version: 1,
      createdById: params.actorId,
      createdAt: now,
      updatedAt: now,
      documents: [],
    };

    this.memOrders.set(order.id, order);
    this.memAuditEvents.unshift({
      id: randomUUID(),
      tenantId: params.tenantId,
      orderId: order.id,
      actorId: params.actorId,
      action: "ORDER_CREATED",
      payload: { code: order.code, totalRub: order.totalRub },
      createdAt: now,
    });
    if (inflightKey) {
      this.memIdempotency.set(inflightKey, {
        requestHash: params.requestHash,
        order: structuredClone(order),
      });
    }
    return { order: structuredClone(order), replayed: false };
  }

  private async createOrderPostgres(params: {
    tenantId: string;
    actorId: string;
    code: string;
    supplierName: string;
    totalRub: number;
    idempotencyKey?: string;
    requestHash: string;
  }): Promise<{ order: PurchaseOrderRecord; replayed: boolean }> {
    const pool = this.pool;
    if (!pool) throw new Error("PostgreSQL pool not initialized");
    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      if (params.idempotencyKey) {
        // Advisory lock scoped to (tenantId, idempotencyKey) prevents cross-process race
        await client.query("SELECT pg_advisory_xact_lock(hashtext($1), hashtext($2))", [
          params.tenantId,
          params.idempotencyKey,
        ]);

        const existingRes = await client.query<{
          request_hash: string;
          response_json: PurchaseOrderRecord;
        }>(
          `SELECT request_hash, response_json
           FROM idempotency_records
           WHERE tenant_id = $1 AND idempotency_key = $2
           LIMIT 1`,
          [params.tenantId, params.idempotencyKey],
        );

        const existing = existingRes.rows[0];
        if (existing) {
          await client.query("COMMIT");
          if (existing.request_hash.trim() !== params.requestHash) {
            throw new ConflictException(
              "Idempotency-Key уже был использован с другими параметрами заказа.",
            );
          }
          return { order: existing.response_json, replayed: true };
        }
      }

      const orderId = randomUUID();
      let inserted: OrderRow;
      try {
        const insertRes = await client.query<OrderRow>(
          `INSERT INTO purchase_orders (
             id, tenant_id, code, supplier_name, total_rub, status, version, idempotency_key, created_by_id
           )
           VALUES ($1, $2, $3, $4, $5, 'DRAFT', 1, $6, $7)
           RETURNING id, tenant_id, code, supplier_name, total_rub, status, version, created_by_id, created_at, updated_at`,
          [
            orderId,
            params.tenantId,
            params.code,
            params.supplierName,
            params.totalRub,
            params.idempotencyKey ?? null,
            params.actorId,
          ],
        );
        const firstInserted = insertRes.rows[0];
        if (!firstInserted) {
          throw new Error("Failed to insert purchase order row");
        }
        inserted = firstInserted;
      } catch (err) {
        const pgErr = err as { code?: string; constraint?: string };
        if (pgErr.code === "23505" && pgErr.constraint === "uq_orders_tenant_code") {
          throw new ConflictException(`Заказ с кодом ${params.code} уже существует.`);
        }
        throw err;
      }

      const orderRecord = mapOrderRow(inserted, []);

      if (params.idempotencyKey) {
        await client.query(
          `INSERT INTO idempotency_records (tenant_id, idempotency_key, request_hash, order_id, response_json)
           VALUES ($1, $2, $3, $4, $5::jsonb)`,
          [
            params.tenantId,
            params.idempotencyKey,
            params.requestHash,
            orderRecord.id,
            JSON.stringify(orderRecord),
          ],
        );
      }

      await client.query(
        `INSERT INTO audit_events (id, tenant_id, order_id, actor_id, action, payload)
         VALUES ($1, $2, $3, $4, 'ORDER_CREATED', $5::jsonb)`,
        [
          randomUUID(),
          params.tenantId,
          orderRecord.id,
          params.actorId,
          JSON.stringify({ code: orderRecord.code, totalRub: orderRecord.totalRub }),
        ],
      );

      await client.query("COMMIT");
      return { order: orderRecord, replayed: false };
    } catch (err) {
      await client.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      client.release();
    }
  }

  async transitionOrderAtomic(params: {
    tenantId: string;
    orderId: string;
    actorId: string;
    expectedVersion: number;
    nextStatus: OrderStatus;
    comment?: string;
  }): Promise<{ previousStatus: OrderStatus; order: PurchaseOrderRecord }> {
    if (this.pool) {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        const currRes = await client.query<OrderRow>(
          `SELECT id, tenant_id, code, supplier_name, total_rub, status, version, created_by_id, created_at, updated_at
           FROM purchase_orders
           WHERE id = $1 AND tenant_id = $2
           FOR UPDATE`,
          [params.orderId, params.tenantId],
        );
        const current = currRes.rows[0];
        if (!current) {
          throw new NotFoundException("Заказ не найден в вашем рабочем пространстве.");
        }
        if (Number(current.version) !== params.expectedVersion) {
          throw new ConflictException(
            `Конфликт версий (оптимистичная блокировка): актуальная версия v${current.version}, передана v${params.expectedVersion}.`,
          );
        }
        if (!canTransitionOrder(current.status, params.nextStatus)) {
          throw new ConflictException(
            `Недопустимый переход статуса: ${current.status} -> ${params.nextStatus}.`,
          );
        }

        const updRes = await client.query<OrderRow>(
          `UPDATE purchase_orders
           SET status = $3, version = version + 1, updated_at = NOW()
           WHERE id = $1 AND tenant_id = $2 AND version = $4
           RETURNING id, tenant_id, code, supplier_name, total_rub, status, version, created_by_id, created_at, updated_at`,
          [params.orderId, params.tenantId, params.nextStatus, params.expectedVersion],
        );
        const updated = updRes.rows[0];
        if (!updated) {
          throw new ConflictException("Конфликт версий при параллельном обновлении заказа.");
        }

        await client.query(
          `INSERT INTO audit_events (id, tenant_id, order_id, actor_id, action, payload)
           VALUES ($1, $2, $3, $4, 'ORDER_TRANSITIONED', $5::jsonb)`,
          [
            randomUUID(),
            params.tenantId,
            params.orderId,
            params.actorId,
            JSON.stringify({
              from: current.status,
              to: params.nextStatus,
              version: Number(updated.version),
              comment: params.comment ?? null,
            }),
          ],
        );

        const docsRes = await client.query<DocumentRow>(
          `SELECT id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified, created_at
           FROM document_objects
           WHERE tenant_id = $1 AND order_id = $2
           ORDER BY created_at DESC`,
          [params.tenantId, params.orderId],
        );

        await client.query("COMMIT");
        return {
          previousStatus: current.status,
          order: mapOrderRow(updated, docsRes.rows.map(mapDocRow)),
        };
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        throw err;
      } finally {
        client.release();
      }
    }

    await this.ensureMemReady();
    const order = this.memOrders.get(params.orderId);
    if (!order || order.tenantId !== params.tenantId) {
      throw new NotFoundException("Заказ не найден в вашем рабочем пространстве.");
    }
    if (order.version !== params.expectedVersion) {
      throw new ConflictException(
        `Конфликт версий (оптимистичная блокировка): актуальная версия v${order.version}, передана v${params.expectedVersion}.`,
      );
    }
    if (!canTransitionOrder(order.status, params.nextStatus)) {
      throw new ConflictException(
        `Недопустимый переход статуса: ${order.status} -> ${params.nextStatus}.`,
      );
    }

    const previousStatus = order.status;
    const now = new Date().toISOString();
    const updated: PurchaseOrderRecord = {
      ...order,
      status: params.nextStatus,
      version: order.version + 1,
      updatedAt: now,
    };
    this.memOrders.set(updated.id, updated);
    this.memAuditEvents.unshift({
      id: randomUUID(),
      tenantId: params.tenantId,
      orderId: updated.id,
      actorId: params.actorId,
      action: "ORDER_TRANSITIONED",
      payload: {
        from: previousStatus,
        to: updated.status,
        version: updated.version,
        comment: params.comment ?? null,
      },
      createdAt: now,
    });
    return { previousStatus, order: structuredClone(updated) };
  }

  async addPendingDocument(params: {
    tenantId: string;
    orderId: string;
    bucket: string;
    objectKey: string;
    fileName: string;
    mimeType: string;
    sizeBytes: number;
    sha256: string;
  }): Promise<OrderDocumentRecord> {
    if (this.pool) {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        const countRes = await client.query<{ cnt: string }>(
          `SELECT COUNT(*)::text AS cnt FROM document_objects WHERE tenant_id = $1 AND order_id = $2`,
          [params.tenantId, params.orderId],
        );
        if (Number.parseInt(countRes.rows[0]?.cnt ?? "0", 10) >= MAX_DOCUMENTS_PER_ORDER) {
          throw new ConflictException(
            `Превышен лимит документов (${MAX_DOCUMENTS_PER_ORDER}) для одного заказа.`,
          );
        }

        const docId = randomUUID();
        const ins = await client.query<DocumentRow>(
          `INSERT INTO document_objects (
             id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified
           )
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, FALSE)
           RETURNING id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified, created_at`,
          [
            docId,
            params.tenantId,
            params.orderId,
            params.bucket,
            params.objectKey,
            params.fileName,
            params.mimeType,
            params.sizeBytes,
            params.sha256.toLowerCase(),
          ],
        );
        await client.query("COMMIT");
        const insertedDoc = ins.rows[0];
        if (!insertedDoc) {
          throw new Error("Failed to insert document_objects row");
        }
        return mapDocRow(insertedDoc);
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        throw err;
      } finally {
        client.release();
      }
    }

    await this.ensureMemReady();
    const order = this.memOrders.get(params.orderId);
    if (!order || order.tenantId !== params.tenantId) {
      throw new NotFoundException("Заказ не найден в вашем рабочем пространстве.");
    }
    if (order.documents.length >= MAX_DOCUMENTS_PER_ORDER) {
      throw new ConflictException(
        `Превышен лимит документов (${MAX_DOCUMENTS_PER_ORDER}) для одного заказа.`,
      );
    }

    const docRecord: OrderDocumentRecord = {
      id: randomUUID(),
      tenantId: params.tenantId,
      orderId: params.orderId,
      bucket: params.bucket,
      objectKey: params.objectKey,
      fileName: params.fileName,
      mimeType: params.mimeType,
      sizeBytes: params.sizeBytes,
      sha256: params.sha256.toLowerCase(),
      verified: false,
      createdAt: new Date().toISOString(),
    };
    order.documents.unshift(docRecord);
    return structuredClone(docRecord);
  }

  async markDocumentVerified(params: {
    tenantId: string;
    orderId: string;
    documentId: string;
    actorId: string;
  }): Promise<{ document: OrderDocumentRecord; newlyVerified: boolean }> {
    if (this.pool) {
      const client = await this.pool.connect();
      try {
        await client.query("BEGIN");
        const existingRes = await client.query<DocumentRow>(
          `SELECT id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified, created_at
           FROM document_objects
           WHERE id = $1 AND order_id = $2 AND tenant_id = $3
           FOR UPDATE`,
          [params.documentId, params.orderId, params.tenantId],
        );
        const existing = existingRes.rows[0];
        if (!existing) {
          throw new NotFoundException("Документ не найден у данного заказа.");
        }
        if (existing.verified) {
          await client.query("COMMIT");
          return { document: mapDocRow(existing), newlyVerified: false };
        }

        const upd = await client.query<DocumentRow>(
          `UPDATE document_objects
           SET verified = TRUE
           WHERE id = $1 AND order_id = $2 AND tenant_id = $3
           RETURNING id, tenant_id, order_id, bucket, object_key, file_name, mime_type, size_bytes, sha256, verified, created_at`,
          [params.documentId, params.orderId, params.tenantId],
        );
        const updatedRow = upd.rows[0];
        if (!updatedRow) {
          throw new Error("Failed to update document_objects row");
        }
        const updatedDoc = mapDocRow(updatedRow);

        await client.query(
          `INSERT INTO audit_events (id, tenant_id, order_id, actor_id, action, payload)
           VALUES ($1, $2, $3, $4, 'DOCUMENT_VERIFIED', $5::jsonb)`,
          [
            randomUUID(),
            params.tenantId,
            params.orderId,
            params.actorId,
            JSON.stringify({
              documentId: updatedDoc.id,
              objectKey: updatedDoc.objectKey,
              sha256: updatedDoc.sha256,
            }),
          ],
        );

        await client.query("COMMIT");
        return { document: updatedDoc, newlyVerified: true };
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        throw err;
      } finally {
        client.release();
      }
    }

    await this.ensureMemReady();
    const order = this.memOrders.get(params.orderId);
    if (!order || order.tenantId !== params.tenantId) {
      throw new NotFoundException("Заказ не найден в вашем рабочем пространстве.");
    }
    const doc = order.documents.find((d) => d.id === params.documentId);
    if (!doc) {
      throw new NotFoundException("Документ не найден у данного заказа.");
    }
    if (doc.verified) {
      return { document: structuredClone(doc), newlyVerified: false };
    }
    doc.verified = true;
    this.memAuditEvents.unshift({
      id: randomUUID(),
      tenantId: params.tenantId,
      orderId: params.orderId,
      actorId: params.actorId,
      action: "DOCUMENT_VERIFIED",
      payload: {
        documentId: doc.id,
        objectKey: doc.objectKey,
        sha256: doc.sha256,
      },
      createdAt: new Date().toISOString(),
    });
    return { document: structuredClone(doc), newlyVerified: true };
  }

  async listAuditEvents(tenantId: string, orderId: string): Promise<AuditEventRecord[]> {
    if (this.pool) {
      const res = await this.pool.query<{
        id: string;
        tenant_id: string;
        order_id: string;
        actor_id: string;
        action: string;
        payload: Record<string, unknown>;
        created_at: Date | string;
      }>(
        `SELECT id, tenant_id, order_id, actor_id, action, payload, created_at
         FROM audit_events
         WHERE tenant_id = $1 AND order_id = $2
         ORDER BY created_at DESC
         LIMIT 50`,
        [tenantId, orderId],
      );
      return res.rows.map((r) => ({
        id: r.id,
        tenantId: r.tenant_id,
        orderId: r.order_id,
        actorId: r.actor_id,
        action: r.action,
        payload: r.payload,
        createdAt: toIso(r.created_at),
      }));
    }

    await this.ensureMemReady();
    return this.memAuditEvents
      .filter((ev) => ev.tenantId === tenantId && ev.orderId === orderId)
      .slice(0, 50)
      .map((ev) => structuredClone(ev));
  }
}
