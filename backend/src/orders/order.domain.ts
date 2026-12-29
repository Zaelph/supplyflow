import { z } from "zod";
import type { UserRole } from "../auth/jwt.service";

export const ORDER_STATUSES = [
  "DRAFT",
  "SUBMITTED",
  "APPROVED",
  "IN_TRANSIT",
  "RECEIVED",
  "CANCELLED",
] as const;

export type OrderStatus = (typeof ORDER_STATUSES)[number];

export const ALLOWED_TRANSITIONS: Record<OrderStatus, readonly OrderStatus[]> = {
  DRAFT: ["SUBMITTED", "CANCELLED"],
  SUBMITTED: ["APPROVED", "CANCELLED"],
  APPROVED: ["IN_TRANSIT", "CANCELLED"],
  IN_TRANSIT: ["RECEIVED"],
  RECEIVED: [],
  CANCELLED: [],
};

export function canTransitionOrder(from: OrderStatus, to: OrderStatus): boolean {
  return ALLOWED_TRANSITIONS[from].includes(to);
}

export const IdempotencyKeySchema = z
  .string()
  .trim()
  .min(8, "Idempotency-Key должен содержать от 8 до 128 символов.")
  .max(128, "Idempotency-Key должен содержать от 8 до 128 символов.")
  .regex(
    /^[a-zA-Z0-9._:-]+$/,
    "Idempotency-Key допускает только латиницу, цифры и символы . _ : -",
  );

export const CreateOrderSchema = z.object({
  code: z
    .string()
    .trim()
    .min(3)
    .max(40)
    .regex(/^[A-Z0-9-]+$/i, "Код заказа может содержать только латиницу, цифры и дефис."),
  supplierName: z.string().trim().min(2).max(120),
  totalRub: z.number().int().positive().max(500_000_000),
});

export const TransitionOrderSchema = z.object({
  nextStatus: z.enum(ORDER_STATUSES),
  expectedVersion: z.number().int().positive(),
  comment: z.string().trim().max(240).optional(),
});

export const PresignDocumentSchema = z.object({
  fileName: z.string().trim().min(1).max(160),
  mimeType: z.string().trim().min(3).max(120),
  sizeBytes: z.number().int().positive(),
  sha256: z.string().trim().length(64),
});

export const ConfirmDocumentSchema = z.object({
  documentId: z.string().uuid(),
});

export const OrderDocumentRecordSchema = z.object({
  id: z.string().uuid(),
  tenantId: z.string().uuid(),
  orderId: z.string().uuid(),
  bucket: z.string(),
  objectKey: z.string(),
  fileName: z.string(),
  mimeType: z.string(),
  sizeBytes: z.number().int().positive(),
  sha256: z.string().length(64),
  verified: z.boolean(),
  createdAt: z.string(),
});

export const PurchaseOrderRecordSchema = z.object({
  id: z.string().uuid(),
  tenantId: z.string().uuid(),
  code: z.string(),
  supplierName: z.string(),
  totalRub: z.number().int().positive(),
  status: z.enum(ORDER_STATUSES),
  version: z.number().int().positive(),
  createdById: z.string().uuid(),
  createdAt: z.string(),
  updatedAt: z.string(),
  documents: z.array(OrderDocumentRecordSchema),
});

export const PurchaseOrderListCacheSchema = z.object({
  items: z.array(PurchaseOrderRecordSchema),
  total: z.number().int().nonnegative(),
});

export type OrderDocumentRecord = z.infer<typeof OrderDocumentRecordSchema>;
export type PurchaseOrderRecord = z.infer<typeof PurchaseOrderRecordSchema>;

export interface UserRecord {
  id: string;
  tenantId: string;
  email: string;
  role: UserRole;
  passwordHash: string;
}

export interface AuditEventRecord {
  id: string;
  tenantId: string;
  orderId: string;
  actorId: string;
  action: string;
  payload: Record<string, unknown>;
  createdAt: string;
}
