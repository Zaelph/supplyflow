export type OrderStatus =
  "DRAFT" | "SUBMITTED" | "APPROVED" | "IN_TRANSIT" | "RECEIVED" | "CANCELLED";

export type PersonaId = "alpha_manager" | "alpha_viewer" | "beta_manager" | "anonymous";

export interface Persona {
  id: PersonaId;
  label: string;
  tenantId: string | null;
  tenantName: string;
  role: "MANAGER" | "VIEWER" | "ANON";
  email: string;
}

export interface OrderDocument {
  id: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  sha256: string;
  objectKey: string;
  verified: boolean;
  uploadedAt: string;
}

export interface OrderRecord {
  id: string;
  tenantId: string;
  code: string;
  supplierName: string;
  totalRub: number;
  status: OrderStatus;
  version: number;
  updatedAt: string;
  documents: OrderDocument[];
}

export interface SocketEventRecord {
  id: string;
  tenantId: string;
  room: string;
  event: "order.created" | "order.transitioned" | "document.verified" | "auth.rejected";
  detail: string;
  timestamp: string;
}

export interface QueueJobRecord {
  id: string;
  tenantId: string;
  type: "SYNC_ERP_ORDER" | "VERIFY_DOCUMENT_SHA256" | "NOTIFY_SUPPLIER";
  orderCode: string;
  status: "QUEUED" | "COMPLETED" | "RETRYING" | "DLQ";
  attempts: number;
  maxAttempts: number;
  lastError: string | null;
}

export const TENANT_ALPHA = "11111111-1111-4111-8111-111111111111";
export const TENANT_BETA = "22222222-2222-4222-8222-222222222222";
export const ALPHA_PRIMARY_ORDER_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
export const BETA_PRIMARY_ORDER_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1";

export const DEFAULT_PERSONA: Persona = {
  id: "alpha_manager",
  label: "Tenant Alpha · Manager",
  tenantId: TENANT_ALPHA,
  tenantName: "ООО Альфа-Логистика",
  role: "MANAGER",
  email: "manager@alpha.local",
};

export const PERSONAS: Persona[] = [
  DEFAULT_PERSONA,
  {
    id: "alpha_viewer",
    label: "Tenant Alpha · Viewer",
    tenantId: TENANT_ALPHA,
    tenantName: "ООО Альфа-Логистика",
    role: "VIEWER",
    email: "viewer@alpha.local",
  },
  {
    id: "beta_manager",
    label: "Tenant Beta · Manager",
    tenantId: TENANT_BETA,
    tenantName: "АО Бета-Снаб",
    role: "MANAGER",
    email: "manager@beta.local",
  },
  {
    id: "anonymous",
    label: "Anonymous (без JWT)",
    tenantId: null,
    tenantName: "Нет токена",
    role: "ANON",
    email: "guest",
  },
];

export const ALLOWED_TRANSITIONS: Record<OrderStatus, readonly OrderStatus[]> = {
  DRAFT: ["SUBMITTED", "CANCELLED"],
  SUBMITTED: ["APPROVED", "CANCELLED"],
  APPROVED: ["IN_TRANSIT", "CANCELLED"],
  IN_TRANSIT: ["RECEIVED"],
  RECEIVED: [],
  CANCELLED: [],
};

export const STATUS_LABELS: Record<OrderStatus, string> = {
  DRAFT: "Черновик",
  SUBMITTED: "На согласовании",
  APPROVED: "Согласован",
  IN_TRANSIT: "В пути",
  RECEIVED: "Принят на склад",
  CANCELLED: "Отменён",
};

export const ALLOWED_MIME_TYPES = new Set([
  "application/pdf",
  "text/csv",
  "application/json",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
]);

export function evaluateAccess(
  persona: Persona,
  action: "READ" | "MUTATE",
  resourceTenantId: string,
): { status: number; allowed: boolean; reason: string } {
  if (persona.role === "ANON" || !persona.tenantId) {
    return { status: 401, allowed: false, reason: "401 Unauthorized · Отсутствует Bearer JWT" };
  }
  if (persona.tenantId !== resourceTenantId) {
    return {
      status: 404,
      allowed: false,
      reason: "404 Not Found · Изоляция тенантов (IDOR заблокирован, чужой UUID скрыт)",
    };
  }
  if (action === "MUTATE" && persona.role !== "MANAGER") {
    return {
      status: 403,
      allowed: false,
      reason: "403 Forbidden · Роль VIEWER не имеет прав на изменение ресурсов",
    };
  }
  return {
    status: 200,
    allowed: true,
    reason: "200 OK · Доступ подтверждён (JWT + Tenant + RBAC)",
  };
}

export function validateCreateOrderInput(params: {
  code: string;
  supplierName: string;
  totalRub: number;
  idempotencyKey?: string;
}):
  | {
      ok: true;
      normalized: {
        code: string;
        supplierName: string;
        totalRub: number;
        idempotencyKey: string | null;
      };
    }
  | { ok: false; reason: string } {
  const code = params.code.trim().toUpperCase();
  if (!/^[A-Z0-9-]{3,40}$/.test(code)) {
    return {
      ok: false,
      reason: "400 Bad Request · Код заказа: латиница, цифры и дефис (от 3 до 40 символов).",
    };
  }

  const supplierName = params.supplierName.trim();
  if (supplierName.length < 2 || supplierName.length > 120) {
    return {
      ok: false,
      reason: "400 Bad Request · Наименование поставщика должно содержать от 2 до 120 символов.",
    };
  }

  if (
    !Number.isFinite(params.totalRub) ||
    !Number.isInteger(params.totalRub) ||
    params.totalRub <= 0 ||
    params.totalRub > 500_000_000
  ) {
    return {
      ok: false,
      reason: "400 Bad Request · Сумма заказа: целое число от 1 до 500 000 000 ₽.",
    };
  }

  const rawKey = (params.idempotencyKey ?? "").trim();
  if (rawKey.length > 0 && !/^[a-zA-Z0-9._:-]{8,128}$/.test(rawKey)) {
    return {
      ok: false,
      reason: "400 Bad Request · Idempotency-Key: от 8 до 128 символов (латиница, цифры, . _ : -).",
    };
  }

  return {
    ok: true,
    normalized: {
      code,
      supplierName,
      totalRub: params.totalRub,
      idempotencyKey: rawKey.length > 0 ? rawKey : null,
    },
  };
}

export function validateMinioUpload(params: {
  fileName: string;
  mimeType: string;
  sizeBytes: number;
}): { ok: true; safeName: string } | { ok: false; reason: string } {
  const trimmed = params.fileName.trim();
  if (!trimmed) return { ok: false, reason: "400 Bad Request · Пустое имя файла" };
  if (
    trimmed.includes("..") ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    trimmed.includes("\0")
  ) {
    return { ok: false, reason: "400 Bad Request · Обнаружен path traversal в имени файла" };
  }
  const safeName = trimmed.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 120);
  if (!safeName || safeName.startsWith(".")) {
    return { ok: false, reason: "400 Bad Request · Имя файла не может начинаться с точки" };
  }
  if (!params.mimeType || !ALLOWED_MIME_TYPES.has(params.mimeType)) {
    return {
      ok: false,
      reason: `400 Bad Request · Запрещённый или пустой MIME (${params.mimeType || "empty"}). Разрешены PDF/XLSX/CSV/JSON`,
    };
  }
  if (
    !Number.isInteger(params.sizeBytes) ||
    params.sizeBytes <= 0 ||
    params.sizeBytes > 10 * 1024 * 1024
  ) {
    return { ok: false, reason: "400 Bad Request · Размер файла должен быть от 1 байта до 10 МБ" };
  }
  return { ok: true, safeName };
}

export function createInitialOrders(): OrderRecord[] {
  const now = "18:40:12";
  return [
    {
      id: ALPHA_PRIMARY_ORDER_ID,
      tenantId: TENANT_ALPHA,
      code: "PO-2026-041",
      supplierName: "ООО КамСвет Автоэлектрика",
      totalRub: 482_500,
      status: "SUBMITTED",
      version: 2,
      updatedAt: now,
      documents: [
        {
          id: "doc-alpha-1",
          fileName: "spec_led_bars_24v.pdf",
          mimeType: "application/pdf",
          sizeBytes: 184_320,
          sha256: "7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069",
          objectKey: `tenants/${TENANT_ALPHA}/orders/${ALPHA_PRIMARY_ORDER_ID}/spec_led_bars_24v.pdf`,
          verified: true,
          uploadedAt: "18:35:04",
        },
      ],
    },
    {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
      tenantId: TENANT_ALPHA,
      code: "PO-2026-042",
      supplierName: "ТД ВолгаПромЗапчасть",
      totalRub: 739_200,
      status: "APPROVED",
      version: 3,
      updatedAt: now,
      documents: [],
    },
    {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
      tenantId: TENANT_ALPHA,
      code: "PO-2026-043",
      supplierName: "ООО Прикамье Реле и Жгуты",
      totalRub: 196_800,
      status: "DRAFT",
      version: 1,
      updatedAt: now,
      documents: [],
    },
    {
      id: BETA_PRIMARY_ORDER_ID,
      tenantId: TENANT_BETA,
      code: "PO-2026-901",
      supplierName: "ЗАО УралТрансДеталь",
      totalRub: 1_240_000,
      status: "APPROVED",
      version: 3,
      updatedAt: "18:22:10",
      documents: [
        {
          id: "doc-beta-1",
          fileName: "contract_ural_axle_2026.pdf",
          mimeType: "application/pdf",
          sizeBytes: 245_120,
          sha256: "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
          objectKey: `tenants/${TENANT_BETA}/orders/${BETA_PRIMARY_ORDER_ID}/contract_ural_axle_2026.pdf`,
          verified: true,
          uploadedAt: "18:20:01",
        },
      ],
    },
    {
      id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
      tenantId: TENANT_BETA,
      code: "PO-2026-902",
      supplierName: "ООО СибГидравлика",
      totalRub: 540_000,
      status: "SUBMITTED",
      version: 2,
      updatedAt: "18:29:45",
      documents: [],
    },
  ];
}

export function createInitialSocketEvents(): SocketEventRecord[] {
  return [
    {
      id: "evt-alpha-1",
      tenantId: TENANT_ALPHA,
      room: `tenant:${TENANT_ALPHA}`,
      event: "document.verified",
      detail: "PO-2026-041 · spec_led_bars_24v.pdf · SHA-256 подтверждён",
      timestamp: "18:35:04",
    },
    {
      id: "evt-alpha-2",
      tenantId: TENANT_ALPHA,
      room: `tenant:${TENANT_ALPHA}`,
      event: "order.transitioned",
      detail: "PO-2026-042 · SUBMITTED -> APPROVED (v3)",
      timestamp: "18:38:19",
    },
    {
      id: "evt-beta-1",
      tenantId: TENANT_BETA,
      room: `tenant:${TENANT_BETA}`,
      event: "document.verified",
      detail: "PO-2026-901 · contract_ural_axle_2026.pdf · SHA-256 подтверждён",
      timestamp: "18:20:01",
    },
  ];
}

export function createInitialJobs(): QueueJobRecord[] {
  return [
    {
      id: "job-alpha-101",
      tenantId: TENANT_ALPHA,
      type: "VERIFY_DOCUMENT_SHA256",
      orderCode: "PO-2026-041",
      status: "COMPLETED",
      attempts: 1,
      maxAttempts: 3,
      lastError: null,
    },
    {
      id: "job-alpha-102",
      tenantId: TENANT_ALPHA,
      type: "SYNC_ERP_ORDER",
      orderCode: "PO-2026-042",
      status: "QUEUED",
      attempts: 0,
      maxAttempts: 3,
      lastError: null,
    },
    {
      id: "job-beta-201",
      tenantId: TENANT_BETA,
      type: "NOTIFY_SUPPLIER",
      orderCode: "PO-2026-901",
      status: "QUEUED",
      attempts: 0,
      maxAttempts: 3,
      lastError: null,
    },
  ];
}

export function computeStaleVersion(currentVersion: number): number {
  return currentVersion - 1;
}

export async function sha256HexBrowser(data: ArrayBuffer | Uint8Array): Promise<string> {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const hashBuf = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function formatRub(amount: number): string {
  return `${amount.toLocaleString("ru-RU")} ₽`;
}
