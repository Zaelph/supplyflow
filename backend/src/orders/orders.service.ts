import { createHash } from "node:crypto";
import { BadRequestException, Inject, Injectable, NotFoundException } from "@nestjs/common";
import { AuthPrincipal } from "../auth/jwt.service";
import { CacheAndQueueService } from "../cache/cache.service";
import { OrdersGateway } from "../realtime/orders.gateway";
import { MinioStorageService, PresignedUploadResult } from "../storage/minio.service";
import {
  ConfirmDocumentSchema,
  CreateOrderSchema,
  IdempotencyKeySchema,
  type OrderDocumentRecord,
  type OrderStatus,
  PresignDocumentSchema,
  PurchaseOrderListCacheSchema,
  type PurchaseOrderRecord,
  TransitionOrderSchema,
} from "./order.domain";
import { OrdersRepository } from "./orders.repository";

export {
  ALPHA_MANAGER_ID,
  ALPHA_VIEWER_ID,
  BETA_MANAGER_ID,
  TENANT_ALPHA_ID,
  TENANT_BETA_ID,
} from "./orders.repository";

function hashCreatePayload(input: {
  code: string;
  supplierName: string;
  totalRub: number;
}): string {
  const canonical = JSON.stringify({
    code: input.code.toUpperCase(),
    supplierName: input.supplierName.trim(),
    totalRub: input.totalRub,
  });
  return createHash("sha256").update(canonical).digest("hex");
}

@Injectable()
export class OrdersService {
  constructor(
    @Inject(OrdersRepository) private readonly repository: OrdersRepository,
    @Inject(CacheAndQueueService) private readonly cacheQueue: CacheAndQueueService,
    @Inject(MinioStorageService) private readonly minio: MinioStorageService,
    @Inject(OrdersGateway) private readonly gateway: OrdersGateway,
  ) {}

  async listOrders(
    user: AuthPrincipal,
    options?: {
      statusFilter?: OrderStatus;
      limit?: number;
      offset?: number;
    },
  ): Promise<{ items: PurchaseOrderRecord[]; total: number; cacheStatus: "HIT" | "MISS" }> {
    const limit = Math.min(Math.max(options?.limit ?? 25, 1), 100);
    const offset = Math.max(options?.offset ?? 0, 0);
    const statusFilter = options?.statusFilter;

    const cacheKey = `orders:list:${user.tenantId}:${statusFilter ?? "ALL"}:${limit}:${offset}`;
    const cached = await this.cacheQueue.getJson(
      user.tenantId,
      cacheKey,
      PurchaseOrderListCacheSchema,
    );
    if (cached?.items.every((item) => item.tenantId === user.tenantId)) {
      return { items: cached.items, total: cached.total, cacheStatus: "HIT" };
    }

    const result = await this.repository.listOrders({
      tenantId: user.tenantId,
      statusFilter,
      limit,
      offset,
    });
    await this.cacheQueue.setJson(cacheKey, user.tenantId, result, 60);
    return { ...result, cacheStatus: "MISS" };
  }

  async getOrderById(user: AuthPrincipal, orderId: string): Promise<PurchaseOrderRecord> {
    const order = await this.repository.findOrderById(user.tenantId, orderId);
    // Strict tenant isolation: foreign tenant UUID returns 404 to prevent IDOR enumeration
    if (!order || order.tenantId !== user.tenantId) {
      throw new NotFoundException("Заказ не найден в вашем рабочем пространстве.");
    }
    return order;
  }

  async createOrder(
    user: AuthPrincipal,
    rawInput: unknown,
    idempotencyKey?: string,
  ): Promise<{ order: PurchaseOrderRecord; replayed: boolean }> {
    const parsed = CreateOrderSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new BadRequestException(
        parsed.error.issues[0]?.message ?? "Некорректные данные заказа.",
      );
    }

    let cleanKey: string | undefined;
    if (idempotencyKey !== undefined && idempotencyKey.trim().length > 0) {
      const checkedKey = IdempotencyKeySchema.safeParse(idempotencyKey);
      if (!checkedKey.success) {
        throw new BadRequestException(
          checkedKey.error.issues[0]?.message ?? "Некорректный Idempotency-Key.",
        );
      }
      cleanKey = checkedKey.data;
    }

    const requestHash = hashCreatePayload(parsed.data);
    const { order, replayed } = await this.repository.createOrderAtomic({
      tenantId: user.tenantId,
      actorId: user.sub,
      code: parsed.data.code,
      supplierName: parsed.data.supplierName,
      totalRub: parsed.data.totalRub,
      idempotencyKey: cleanKey,
      requestHash,
    });

    if (!replayed) {
      await this.cacheQueue.invalidateTenant(user.tenantId);
      this.cacheQueue.enqueueJob(user.tenantId, "SYNC_ERP_ORDER", {
        orderId: order.id,
        code: order.code,
      });
      this.gateway.emitTenantEvent({
        event: "order.created",
        tenantId: user.tenantId,
        orderId: order.id,
        payload: { code: order.code, status: order.status, version: order.version },
      });
    }

    return { order, replayed };
  }

  async transitionOrder(
    user: AuthPrincipal,
    orderId: string,
    rawInput: unknown,
  ): Promise<PurchaseOrderRecord> {
    const parsed = TransitionOrderSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new BadRequestException("Некорректные параметры смены статуса.");
    }

    const { previousStatus, order } = await this.repository.transitionOrderAtomic({
      tenantId: user.tenantId,
      orderId,
      actorId: user.sub,
      expectedVersion: parsed.data.expectedVersion,
      nextStatus: parsed.data.nextStatus,
      comment: parsed.data.comment,
    });

    await this.cacheQueue.invalidateTenant(user.tenantId);
    this.cacheQueue.enqueueJob(user.tenantId, "NOTIFY_SUPPLIER", {
      orderId: order.id,
      status: order.status,
      comment: parsed.data.comment ?? null,
    });
    this.gateway.emitTenantEvent({
      event: "order.transitioned",
      tenantId: user.tenantId,
      orderId: order.id,
      payload: {
        from: previousStatus,
        to: order.status,
        version: order.version,
        actor: user.email,
        comment: parsed.data.comment ?? null,
      },
    });

    return order;
  }

  async createPresignedDocumentUpload(
    user: AuthPrincipal,
    orderId: string,
    rawInput: unknown,
  ): Promise<{ document: OrderDocumentRecord; presigned: PresignedUploadResult }> {
    const parsed = PresignDocumentSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new BadRequestException(
        parsed.error.issues[0]?.message ?? "Некорректные метаданные файла.",
      );
    }

    const order = await this.getOrderById(user, orderId);
    const presigned = this.minio.createPresignedPutUrl({
      tenantId: user.tenantId,
      orderId: order.id,
      fileName: parsed.data.fileName,
      mimeType: parsed.data.mimeType,
      sizeBytes: parsed.data.sizeBytes,
      sha256: parsed.data.sha256,
    });

    const docRecord = await this.repository.addPendingDocument({
      tenantId: user.tenantId,
      orderId: order.id,
      bucket: presigned.bucket,
      objectKey: presigned.objectKey,
      fileName: this.minio.sanitizeFileName(parsed.data.fileName),
      mimeType: parsed.data.mimeType,
      sizeBytes: parsed.data.sizeBytes,
      sha256: parsed.data.sha256,
    });

    // Invalidate cached order list immediately so list and detail never diverge
    await this.cacheQueue.invalidateTenant(user.tenantId);
    return { document: docRecord, presigned };
  }

  async confirmDocumentUpload(
    user: AuthPrincipal,
    orderId: string,
    rawInput: unknown,
  ): Promise<{ document: OrderDocumentRecord; alreadyVerified: boolean }> {
    const parsed = ConfirmDocumentSchema.safeParse(rawInput);
    if (!parsed.success) {
      throw new BadRequestException("Некорректные параметры подтверждения документа.");
    }

    const order = await this.getOrderById(user, orderId);
    const doc = order.documents.find((item) => item.id === parsed.data.documentId);
    if (!doc) {
      throw new NotFoundException("Документ не найден у данного заказа.");
    }

    if (doc.verified) {
      return { document: doc, alreadyVerified: true };
    }

    // Server-side verification: download object from MinIO via SigV4 GET and hash actual bytes
    await this.minio.verifyUploadedObject({
      objectKey: doc.objectKey,
      expectedSha256: doc.sha256,
      expectedSizeBytes: doc.sizeBytes,
      expectedMimeType: doc.mimeType,
    });

    const { document, newlyVerified } = await this.repository.markDocumentVerified({
      tenantId: user.tenantId,
      orderId: order.id,
      documentId: doc.id,
      actorId: user.sub,
    });

    if (newlyVerified) {
      await this.cacheQueue.invalidateTenant(user.tenantId);
      this.cacheQueue.enqueueJob(user.tenantId, "VERIFY_DOCUMENT_SHA256", {
        orderId: order.id,
        documentId: document.id,
        sha256: document.sha256,
      });
      this.gateway.emitTenantEvent({
        event: "document.verified",
        tenantId: user.tenantId,
        orderId: order.id,
        payload: {
          documentId: document.id,
          fileName: document.fileName,
          sha256: document.sha256,
        },
      });
    }

    return { document, alreadyVerified: !newlyVerified };
  }

  async listAuditEvents(user: AuthPrincipal, orderId: string) {
    await this.getOrderById(user, orderId);
    return this.repository.listAuditEvents(user.tenantId, orderId);
  }
}
