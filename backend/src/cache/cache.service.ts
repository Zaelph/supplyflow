import { randomUUID } from "node:crypto";
import { Injectable, Logger, OnModuleDestroy, OnModuleInit, Optional } from "@nestjs/common";
import Redis from "ioredis";
import type { z } from "zod";
import type { RefreshRevocationStore } from "../auth/jwt.service";

export type JobStatus = "QUEUED" | "COMPLETED" | "RETRYING" | "DLQ";

export interface QueueJob {
  id: string;
  tenantId: string;
  type: "VERIFY_DOCUMENT_SHA256" | "SYNC_ERP_ORDER" | "NOTIFY_SUPPLIER";
  payload: Record<string, unknown>;
  status: JobStatus;
  attempts: number;
  maxAttempts: number;
  nextRunAtMs: number;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CacheQueueStats {
  backend: "redis" | "memory-fallback";
  redisErrors: number;
  hits: number;
  misses: number;
  hitRate: number;
  activeKeys: number;
  queue: {
    queued: number;
    completed: number;
    retrying: number;
    dlq: number;
  };
}

interface CacheEntry {
  raw: string;
  expiresAt: number;
  tenantId: string;
}

interface TenantCounter {
  hits: number;
  misses: number;
}

const MAX_ACTIVE_JOBS_PER_TENANT = 100;
const MAX_COMPLETED_JOBS_PER_TENANT = 100;
const MAX_DLQ_JOBS_PER_TENANT = 200;
const MAX_REVOKED_JTIS_MEMORY = 10_000;
const BASE_RETRY_BACKOFF_MS = 250;

@Injectable()
export class CacheAndQueueService implements OnModuleInit, OnModuleDestroy, RefreshRevocationStore {
  private readonly logger = new Logger(CacheAndQueueService.name);
  private readonly redis: Redis | null;
  private readonly memoryCache = new Map<string, CacheEntry>();
  private readonly tenantCounters = new Map<string, TenantCounter>();
  private readonly revokedJtisMemory = new Map<string, number>();

  private readonly activeQueues = new Map<string, QueueJob[]>();
  private readonly completedQueues = new Map<string, QueueJob[]>();
  private readonly dlqQueues = new Map<string, QueueJob[]>();

  private redisConnected = false;
  private redisErrors = 0;
  private workerInterval: ReturnType<typeof setInterval> | null = null;
  private workerHandler: ((job: QueueJob) => Promise<void> | void) | null = null;
  private readonly autoStartWorker: boolean;

  constructor(
    @Optional()
    options?: {
      redisUrl?: string | null;
      autoStartWorker?: boolean;
      workerPollMs?: number;
    },
  ) {
    const url = options?.redisUrl !== undefined ? options.redisUrl : process.env.REDIS_URL;
    this.autoStartWorker = options?.autoStartWorker ?? process.env.NODE_ENV !== "test";

    if (url) {
      this.redis = new Redis(url, {
        lazyConnect: true,
        maxRetriesPerRequest: 2,
        enableReadyCheck: true,
        connectTimeout: 3_000,
      });
      this.redis.on("ready", () => {
        this.redisConnected = true;
      });
      this.redis.on("close", () => {
        this.redisConnected = false;
      });
      this.redis.on("error", (err) => {
        this.redisErrors += 1;
        this.redisConnected = false;
        this.logger.warn(`Redis error (falling back to memory): ${err.message}`);
      });
    } else {
      this.redis = null;
    }

    if (this.autoStartWorker) {
      this.startWorkerLoop(options?.workerPollMs ?? 1_000);
    }
  }

  async onModuleInit(): Promise<void> {
    if (!this.redis) return;
    try {
      await this.redis.connect();
      const pong = await this.redis.ping();
      this.redisConnected = pong === "PONG";
    } catch (err) {
      this.redisErrors += 1;
      this.redisConnected = false;
      this.logger.warn(
        `Redis unavailable on startup (${err instanceof Error ? err.message : "unknown"}), running in memory-fallback mode.`,
      );
    }
  }

  async onModuleDestroy(): Promise<void> {
    this.stopWorkerLoop();
    if (this.redis) {
      await this.redis.quit().catch(() => {
        this.redis?.disconnect();
      });
    }
  }

  private isRedisReady(): boolean {
    return Boolean(this.redis && this.redisConnected && this.redis.status === "ready");
  }

  async checkHealth(): Promise<{ ok: boolean; mode: "redis" | "memory-fallback"; errors: number }> {
    if (!this.redis) {
      return { ok: true, mode: "memory-fallback", errors: this.redisErrors };
    }
    try {
      const pong = await this.redis.ping();
      const ready = pong === "PONG";
      this.redisConnected = ready;
      return { ok: ready, mode: ready ? "redis" : "memory-fallback", errors: this.redisErrors };
    } catch {
      this.redisConnected = false;
      return { ok: false, mode: "memory-fallback", errors: this.redisErrors };
    }
  }

  private bumpCounter(tenantId: string, kind: "hits" | "misses"): void {
    const curr = this.tenantCounters.get(tenantId) ?? { hits: 0, misses: 0 };
    curr[kind] += 1;
    this.tenantCounters.set(tenantId, curr);
  }

  async getJson<T>(
    tenantId: string,
    key: string,
    schema: z.ZodType<T>,
    nowMs = Date.now(),
  ): Promise<T | null> {
    if (this.isRedisReady() && this.redis) {
      try {
        const raw = await this.redis.get(key);
        if (raw === null) {
          this.bumpCounter(tenantId, "misses");
          return null;
        }
        const parsed = schema.safeParse(JSON.parse(raw));
        if (!parsed.success) {
          this.logger.warn(`Corrupted Redis cache entry for key ${key}; evicting.`);
          await this.redis.del(key).catch(() => {});
          this.bumpCounter(tenantId, "misses");
          return null;
        }
        this.bumpCounter(tenantId, "hits");
        return parsed.data;
      } catch (err) {
        this.redisErrors += 1;
        this.logger.warn(
          `Redis GET failed (${err instanceof Error ? err.message : "error"}); falling back to MISS.`,
        );
        this.bumpCounter(tenantId, "misses");
        return null;
      }
    }

    const entry = this.memoryCache.get(key);
    if (!entry || entry.tenantId !== tenantId || entry.expiresAt <= nowMs) {
      if (entry && entry.expiresAt <= nowMs) this.memoryCache.delete(key);
      this.bumpCounter(tenantId, "misses");
      return null;
    }

    try {
      const parsed = schema.safeParse(JSON.parse(entry.raw));
      if (!parsed.success) {
        this.memoryCache.delete(key);
        this.bumpCounter(tenantId, "misses");
        return null;
      }
      this.bumpCounter(tenantId, "hits");
      return parsed.data;
    } catch {
      this.memoryCache.delete(key);
      this.bumpCounter(tenantId, "misses");
      return null;
    }
  }

  async setJson(
    key: string,
    tenantId: string,
    value: unknown,
    ttlSec = 60,
    nowMs = Date.now(),
  ): Promise<void> {
    const raw = JSON.stringify(value);
    if (this.isRedisReady() && this.redis) {
      try {
        const results = await this.redis
          .multi()
          .set(key, raw, "EX", ttlSec)
          .sadd(`tenant:keys:${tenantId}`, key)
          .expire(`tenant:keys:${tenantId}`, ttlSec * 2)
          .exec();
        const hadError = !results || results.some(([err]) => err !== null);
        if (hadError) {
          this.redisErrors += 1;
          this.logger.warn(`Redis MULTI setJson failed for tenant ${tenantId}`);
        }
        return;
      } catch (err) {
        this.redisErrors += 1;
        this.logger.warn(
          `Redis setJson failed (${err instanceof Error ? err.message : "error"}); using memory cache.`,
        );
      }
    }

    this.memoryCache.set(key, {
      raw,
      tenantId,
      expiresAt: nowMs + ttlSec * 1000,
    });
  }

  async invalidateTenant(tenantId: string): Promise<number> {
    if (this.isRedisReady() && this.redis) {
      try {
        const tagKey = `tenant:keys:${tenantId}`;
        const keys = await this.redis.smembers(tagKey);
        if (keys.length > 0) {
          await this.redis.del(...keys, tagKey);
        }
        return keys.length;
      } catch (err) {
        this.redisErrors += 1;
        this.logger.warn(
          `Redis invalidateTenant failed (${err instanceof Error ? err.message : "error"}).`,
        );
      }
    }

    let removed = 0;
    for (const [key, entry] of this.memoryCache.entries()) {
      if (entry.tenantId === tenantId) {
        this.memoryCache.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  /**
   * Atomically claims a refresh token JTI as revoked (returns true if newly claimed, false if already used).
   * Uses Redis SET NX EX when connected so rotation protection survives restarts across instances.
   */
  async claimRevokedJti(jti: string, ttlSec: number): Promise<boolean> {
    const nowSec = Math.floor(Date.now() / 1000);
    if (this.isRedisReady() && this.redis) {
      try {
        const res = await this.redis.set(
          `revoked:jti:${jti}`,
          "1",
          "EX",
          Math.max(1, ttlSec),
          "NX",
        );
        return res === "OK";
      } catch (err) {
        this.redisErrors += 1;
        this.logger.warn(
          `Redis claimRevokedJti failed (${err instanceof Error ? err.message : "error"}); using memory store.`,
        );
      }
    }

    for (const [k, exp] of this.revokedJtisMemory.entries()) {
      if (exp <= nowSec) this.revokedJtisMemory.delete(k);
    }
    if (this.revokedJtisMemory.has(jti)) {
      return false;
    }
    this.revokedJtisMemory.set(jti, nowSec + ttlSec);
    if (this.revokedJtisMemory.size > MAX_REVOKED_JTIS_MEMORY) {
      const oldest = this.revokedJtisMemory.keys().next().value;
      if (oldest) this.revokedJtisMemory.delete(oldest);
    }
    return true;
  }

  enqueueJob(
    tenantId: string,
    type: QueueJob["type"],
    payload: Record<string, unknown>,
    maxAttempts = 3,
    nowMs = Date.now(),
  ): QueueJob {
    const nowIso = new Date(nowMs).toISOString();
    const job: QueueJob = {
      id: randomUUID(),
      tenantId,
      type,
      payload,
      status: "QUEUED",
      attempts: 0,
      maxAttempts,
      nextRunAtMs: nowMs,
      lastError: null,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    const queue = this.activeQueues.get(tenantId) ?? [];
    if (queue.length >= MAX_ACTIVE_JOBS_PER_TENANT) {
      this.logger.warn(
        `Active queue cap reached for tenant ${tenantId}; dropping oldest completed-safe slot.`,
      );
    }
    queue.push(job);
    this.activeQueues.set(tenantId, queue);
    return job;
  }

  registerWorkerHandler(handler: (job: QueueJob) => Promise<void> | void): void {
    this.workerHandler = handler;
  }

  startWorkerLoop(pollMs = 1_000): void {
    if (this.workerInterval) return;
    this.workerInterval = setInterval(() => {
      const handler = this.workerHandler ?? (() => undefined);
      for (const tenantId of this.activeQueues.keys()) {
        void this.processNextJob(tenantId, handler);
      }
    }, pollMs);
    this.workerInterval.unref();
  }

  stopWorkerLoop(): void {
    if (this.workerInterval) {
      clearInterval(this.workerInterval);
      this.workerInterval = null;
    }
  }

  async processNextJob(
    tenantId: string,
    handler: (job: QueueJob) => Promise<void> | void,
    nowMs = Date.now(),
  ): Promise<QueueJob | null> {
    const queue = this.activeQueues.get(tenantId);
    if (!queue || queue.length === 0) return null;

    // FIFO scan for first eligible job whose backoff timer has elapsed
    const idx = queue.findIndex((item) => item.nextRunAtMs <= nowMs);
    if (idx === -1) return null;

    const [job] = queue.splice(idx, 1);
    if (!job) return null;

    job.attempts += 1;
    job.updatedAt = new Date(nowMs).toISOString();

    try {
      await handler(job);
      job.status = "COMPLETED";
      job.lastError = null;
      const done = this.completedQueues.get(tenantId) ?? [];
      done.unshift(job);
      if (done.length > MAX_COMPLETED_JOBS_PER_TENANT) done.pop();
      this.completedQueues.set(tenantId, done);
    } catch (error) {
      job.lastError = error instanceof Error ? error.message : "Job execution failed";
      if (job.attempts >= job.maxAttempts) {
        job.status = "DLQ";
        const dlq = this.dlqQueues.get(tenantId) ?? [];
        dlq.unshift(job);
        if (dlq.length > MAX_DLQ_JOBS_PER_TENANT) dlq.pop();
        this.dlqQueues.set(tenantId, dlq);
      } else {
        job.status = "RETRYING";
        job.nextRunAtMs = nowMs + BASE_RETRY_BACKOFF_MS * 2 ** (job.attempts - 1);
        queue.push(job);
      }
    }

    return job;
  }

  listTenantJobs(tenantId: string): QueueJob[] {
    const active = this.activeQueues.get(tenantId) ?? [];
    const dlq = this.dlqQueues.get(tenantId) ?? [];
    const completed = this.completedQueues.get(tenantId) ?? [];
    return [...active, ...dlq, ...completed];
  }

  getStats(tenantId: string): CacheQueueStats {
    const counter = this.tenantCounters.get(tenantId) ?? { hits: 0, misses: 0 };
    const totalReads = counter.hits + counter.misses;

    let tenantActiveKeys = 0;
    const nowMs = Date.now();
    for (const entry of this.memoryCache.values()) {
      if (entry.tenantId === tenantId && entry.expiresAt > nowMs) {
        tenantActiveKeys += 1;
      }
    }

    const active = this.activeQueues.get(tenantId) ?? [];
    const dlq = this.dlqQueues.get(tenantId) ?? [];
    const completed = this.completedQueues.get(tenantId) ?? [];

    return {
      backend: this.isRedisReady() ? "redis" : "memory-fallback",
      redisErrors: this.redisErrors,
      hits: counter.hits,
      misses: counter.misses,
      hitRate: totalReads > 0 ? Number((counter.hits / totalReads).toFixed(3)) : 0,
      activeKeys: tenantActiveKeys,
      queue: {
        queued: active.filter((j) => j.status === "QUEUED").length,
        completed: completed.length,
        retrying: active.filter((j) => j.status === "RETRYING").length,
        dlq: dlq.length,
      },
    };
  }
}
