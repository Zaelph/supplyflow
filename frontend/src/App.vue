<script setup lang="ts">
import { computed, ref, watch } from "vue";
import {
  ALLOWED_TRANSITIONS,
  ALPHA_PRIMARY_ORDER_ID,
  computeStaleVersion,
  createInitialJobs,
  createInitialOrders,
  createInitialSocketEvents,
  DEFAULT_PERSONA,
  evaluateAccess,
  formatRub,
  type OrderRecord,
  type OrderStatus,
  PERSONAS,
  type Persona,
  type PersonaId,
  type QueueJobRecord,
  type SocketEventRecord,
  STATUS_LABELS,
  sha256HexBrowser,
  TENANT_ALPHA,
  TENANT_BETA,
  validateCreateOrderInput,
  validateMinioUpload,
} from "./core/workbenchEngine";

type ActiveTab = "orders" | "storage" | "cache" | "security";

interface TabDef {
  id: ActiveTab;
  label: string;
}

const TABS: TabDef[] = [
  { id: "orders", label: "1. Ядро заказов и Socket.IO" },
  { id: "storage", label: "2. MinIO SigV4 и SHA-256" },
  { id: "cache", label: "3. Кеш Redis и очереди" },
  { id: "security", label: "4. RBAC / IDOR и PostgreSQL" },
];

let seqCounter = 1000;
function nextId(prefix: string): string {
  seqCounter += 1;
  return `${prefix}-${seqCounter}`;
}

const activeTab = ref<ActiveTab>("orders");
const selectedPersonaId = ref<PersonaId>("alpha_manager");
const orders = ref<OrderRecord[]>(createInitialOrders());
const selectedOrderId = ref<string>(ALPHA_PRIMARY_ORDER_ID);
const socketEvents = ref<SocketEventRecord[]>(createInitialSocketEvents());
const jobs = ref<QueueJobRecord[]>(createInitialJobs());

const cacheByTenant = ref<Record<string, { hits: number; misses: number; warm: boolean }>>({
  [TENANT_ALPHA]: { hits: 14, misses: 3, warm: true },
  [TENANT_BETA]: { hits: 6, misses: 2, warm: true },
});

const idempotencyRecords = ref<Map<string, { fingerprint: string; orderCode: string }>>(new Map());

const bannerMessage = ref<{ tone: "ok" | "warn" | "err"; text: string } | null>(null);
const newOrderCode = ref("PO-2026-044");
const newSupplier = ref("ООО АвтоПрибор Челны");
const newTotalRub = ref<number>(318_000);
const idempotencyKeyInput = ref("idem-2026-044");

const isUploading = ref(false);
let uploadRequestSeq = 0;

const presignResult = ref<{
  objectKey: string;
  uploadUrl: string;
  sha256: string;
  fileName: string;
  status: string;
} | null>(null);

const accessLog = ref<
  Array<{
    id: string;
    time: string;
    persona: string;
    action: string;
    status: number;
    reason: string;
  }>
>([]);

const currentPersona = computed<Persona>(() => {
  return PERSONAS.find((p) => p.id === selectedPersonaId.value) ?? DEFAULT_PERSONA;
});

const activeTenantId = computed<string | null>(() => currentPersona.value.tenantId);

const visibleOrders = computed<OrderRecord[]>(() => {
  const tid = activeTenantId.value;
  if (!tid) return [];
  return orders.value.filter((o) => o.tenantId === tid);
});

const visibleSocketEvents = computed<SocketEventRecord[]>(() => {
  const tid = activeTenantId.value;
  if (!tid) return [];
  return socketEvents.value.filter((ev) => ev.tenantId === tid);
});

const visibleJobs = computed<QueueJobRecord[]>(() => {
  const tid = activeTenantId.value;
  if (!tid) return [];
  return jobs.value.filter((j) => j.tenantId === tid);
});

const selectedOrder = computed<OrderRecord | null>(() => {
  const list = visibleOrders.value;
  if (list.length === 0) return null;
  return list.find((o) => o.id === selectedOrderId.value) ?? list[0] ?? null;
});

const currentCache = computed(() => {
  const tid = activeTenantId.value;
  if (!tid) return { hits: 0, misses: 0, warm: false };
  return cacheByTenant.value[tid] ?? { hits: 0, misses: 0, warm: false };
});

const cacheHitRate = computed(() => {
  const total = currentCache.value.hits + currentCache.value.misses;
  return total === 0 ? 0 : Math.round((currentCache.value.hits / total) * 100);
});

watch(selectedPersonaId, () => {
  uploadRequestSeq += 1;
  isUploading.value = false;
  presignResult.value = null;
  bannerMessage.value = null;
  const first = visibleOrders.value[0];
  selectedOrderId.value = first ? first.id : "";
});

watch(selectedOrderId, () => {
  uploadRequestSeq += 1;
  isUploading.value = false;
  presignResult.value = null;
});

function nowTime(): string {
  return new Date().toLocaleTimeString("ru-RU", { hour12: false });
}

function setTenantCacheWarm(tenantId: string, warm: boolean): void {
  const curr = cacheByTenant.value[tenantId] ?? { hits: 0, misses: 0, warm: false };
  cacheByTenant.value[tenantId] = { ...curr, warm };
}

function pushSocketEvent(
  tenantId: string,
  event: SocketEventRecord["event"],
  detail: string,
): void {
  socketEvents.value.unshift({
    id: nextId("evt"),
    tenantId,
    room: `tenant:${tenantId}`,
    event,
    detail,
    timestamp: nowTime(),
  });
  const perTenant = socketEvents.value.filter((e) => e.tenantId === tenantId);
  if (perTenant.length > 14) {
    const lastId = perTenant[perTenant.length - 1]?.id;
    if (lastId) {
      socketEvents.value = socketEvents.value.filter((e) => e.id !== lastId);
    }
  }
}

function handleTabKeydown(event: KeyboardEvent, idx: number): void {
  if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
  event.preventDefault();
  const delta = event.key === "ArrowRight" ? 1 : -1;
  const nextIdx = (idx + delta + TABS.length) % TABS.length;
  const nextTab = TABS[nextIdx];
  if (nextTab) {
    activeTab.value = nextTab.id;
  }
}

function handleCreateOrder(): void {
  const tenantId = activeTenantId.value;
  const access = evaluateAccess(currentPersona.value, "MUTATE", tenantId ?? TENANT_ALPHA);
  if (!access.allowed || !tenantId) {
    bannerMessage.value = { tone: "err", text: access.reason };
    if (tenantId) {
      pushSocketEvent(
        tenantId,
        "auth.rejected",
        `${currentPersona.value.label} · ${access.reason}`,
      );
    }
    return;
  }

  const validated = validateCreateOrderInput({
    code: newOrderCode.value,
    supplierName: newSupplier.value,
    totalRub: Number(newTotalRub.value),
    idempotencyKey: idempotencyKeyInput.value,
  });
  if (!validated.ok) {
    bannerMessage.value = { tone: "err", text: validated.reason };
    return;
  }

  const { code, supplierName, totalRub, idempotencyKey } = validated.normalized;
  const fingerprint = JSON.stringify({ code, supplierName, totalRub });

  if (idempotencyKey) {
    const scopedKey = `${tenantId}:${idempotencyKey}`;
    const existing = idempotencyRecords.value.get(scopedKey);
    if (existing) {
      if (existing.fingerprint !== fingerprint) {
        bannerMessage.value = {
          tone: "err",
          text: `409 Conflict · Idempotency-Key «${idempotencyKey}» уже использован для заказа ${existing.orderCode} с другими параметрами.`,
        };
        return;
      }
      bannerMessage.value = {
        tone: "warn",
        text: `201 Replayed · Idempotency-Key «${idempotencyKey}» уже обработан: возвращён заказ ${existing.orderCode} без дубля.`,
      };
      return;
    }
  }

  if (orders.value.some((o) => o.tenantId === tenantId && o.code === code)) {
    bannerMessage.value = {
      tone: "err",
      text: `409 Conflict · Код ${code} уже существует в текущем тенанте.`,
    };
    return;
  }

  const created: OrderRecord = {
    id: `${tenantId.slice(0, 8)}-aaaa-4aaa-8aaa-${seqCounter.toString(16).padStart(12, "0")}`,
    tenantId,
    code,
    supplierName,
    totalRub,
    status: "DRAFT",
    version: 1,
    updatedAt: nowTime(),
    documents: [],
  };
  seqCounter += 1;

  orders.value.unshift(created);
  selectedOrderId.value = created.id;
  if (idempotencyKey) {
    idempotencyRecords.value.set(`${tenantId}:${idempotencyKey}`, {
      fingerprint,
      orderCode: created.code,
    });
  }

  setTenantCacheWarm(tenantId, false);
  jobs.value.push({
    id: nextId("job"),
    tenantId,
    type: "SYNC_ERP_ORDER",
    orderCode: created.code,
    status: "QUEUED",
    attempts: 0,
    maxAttempts: 3,
    lastError: null,
  });
  pushSocketEvent(
    tenantId,
    "order.created",
    `${created.code} · ${created.supplierName} (${formatRub(created.totalRub)})`,
  );
  bannerMessage.value = {
    tone: "ok",
    text: `201 Created · Заказ ${created.code} создан (sandbox), кеш тенанта инвалидирован, событие отправлено в комнату Socket.IO.`,
  };
}

function handleStaleTransition(order: OrderRecord): void {
  const firstNext = ALLOWED_TRANSITIONS[order.status][0];
  if (!firstNext) return;
  handleTransition(order, firstNext, true);
}

function handleTransition(order: OrderRecord, nextStatus: OrderStatus, staleVersion = false): void {
  const access = evaluateAccess(currentPersona.value, "MUTATE", order.tenantId);
  if (!access.allowed) {
    bannerMessage.value = { tone: "err", text: access.reason };
    return;
  }

  const expectedVersion = staleVersion ? computeStaleVersion(order.version) : order.version;
  if (expectedVersion !== order.version) {
    bannerMessage.value = {
      tone: "err",
      text: `409 Optimistic Lock · Передана устаревшая версия v${expectedVersion}, актуальная версия v${order.version}. Заказ не изменён.`,
    };
    return;
  }

  if (!ALLOWED_TRANSITIONS[order.status].includes(nextStatus)) {
    bannerMessage.value = {
      tone: "err",
      text: `409 Conflict · Недопустимый переход ${order.status} -> ${nextStatus}.`,
    };
    return;
  }

  const prev = order.status;
  order.status = nextStatus;
  order.version += 1;
  order.updatedAt = nowTime();
  setTenantCacheWarm(order.tenantId, false);

  jobs.value.push({
    id: nextId("job"),
    tenantId: order.tenantId,
    type: "NOTIFY_SUPPLIER",
    orderCode: order.code,
    status: "QUEUED",
    attempts: 0,
    maxAttempts: 3,
    lastError: null,
  });
  pushSocketEvent(
    order.tenantId,
    "order.transitioned",
    `${order.code} · ${prev} -> ${nextStatus} (v${order.version})`,
  );
  bannerMessage.value = {
    tone: "ok",
    text: `200 OK · ${order.code}: ${STATUS_LABELS[prev]} -> ${STATUS_LABELS[nextStatus]} (v${order.version}).`,
  };
}

async function handleSimulatedUpload(
  kind: "valid" | "traversal" | "bad_mime",
  file?: File,
): Promise<void> {
  if (isUploading.value) return;

  const order = selectedOrder.value;
  const personaSnapshot = currentPersona.value;
  const access = evaluateAccess(
    personaSnapshot,
    "MUTATE",
    order?.tenantId ?? personaSnapshot.tenantId ?? TENANT_ALPHA,
  );
  if (!access.allowed || !order) {
    bannerMessage.value = { tone: "err", text: access.reason };
    return;
  }

  const fileName =
    file?.name ??
    (kind === "traversal"
      ? "../../etc/passwd"
      : kind === "bad_mime"
        ? "payload.exe"
        : `invoice_${order.code.toLowerCase()}.pdf`);
  const mimeType = file
    ? file.type
    : kind === "bad_mime"
      ? "application/x-msdownload"
      : "application/pdf";
  const sizeBytes = file ? file.size : 86_420;

  const check = validateMinioUpload({ fileName, mimeType, sizeBytes });
  if (!check.ok) {
    presignResult.value = {
      objectKey: "BLOCKED",
      uploadUrl: "Запрос отклонён политикой валидации MinIO",
      sha256: "n/a",
      fileName,
      status: check.reason,
    };
    bannerMessage.value = { tone: "err", text: check.reason };
    return;
  }

  uploadRequestSeq += 1;
  const mySeq = uploadRequestSeq;
  const targetOrderId = order.id;
  const targetPersonaId = personaSnapshot.id;
  isUploading.value = true;

  try {
    const rawBytes = file
      ? await file.arrayBuffer()
      : new TextEncoder().encode(`SupplyFlow spec ${order.code} ${Date.now()}`);
    const sha = await sha256HexBrowser(rawBytes);

    // Abort stale async completion if user switched persona or order mid-flight
    if (
      mySeq !== uploadRequestSeq ||
      selectedPersonaId.value !== targetPersonaId ||
      selectedOrder.value?.id !== targetOrderId
    ) {
      return;
    }

    const objectKey = `tenants/${order.tenantId}/orders/${order.id}/${check.safeName}`;
    const previewUrl = `http://127.0.0.1:9000/supplyflow-specs/${objectKey}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=content-type%3Bhost&X-Amz-Expires=300&X-Amz-Signature=<sandbox-preview>`;

    order.documents.unshift({
      id: nextId("doc"),
      fileName: check.safeName,
      mimeType,
      sizeBytes,
      sha256: sha,
      objectKey,
      verified: true,
      uploadedAt: nowTime(),
    });

    presignResult.value = {
      objectKey,
      uploadUrl: previewUrl,
      sha256: sha,
      fileName: check.safeName,
      status:
        "Sandbox: WebCrypto SHA-256 вычислен локально (в backend работает реальная SigV4 + MinIO проверка)",
    };
    setTenantCacheWarm(order.tenantId, false);
    pushSocketEvent(
      order.tenantId,
      "document.verified",
      `${order.code} · ${check.safeName} · ${sha.slice(0, 12)}...`,
    );
    bannerMessage.value = {
      tone: "ok",
      text: `WebCrypto SHA-256 подтверждён локально для ${check.safeName} (${sha.slice(0, 16)}...).`,
    };
  } catch {
    bannerMessage.value = {
      tone: "err",
      text: "Не удалось прочитать файл или вычислить WebCrypto SHA-256 в браузере.",
    };
  } finally {
    if (mySeq === uploadRequestSeq) {
      isUploading.value = false;
    }
  }
}

function handleFileInput(event: Event): void {
  const input = event.target as HTMLInputElement;
  const file = input.files?.[0];
  input.value = "";
  if (file) {
    void handleSimulatedUpload("valid", file);
  }
}

function triggerCacheRead(): void {
  const tid = activeTenantId.value;
  const access = evaluateAccess(currentPersona.value, "READ", tid ?? TENANT_ALPHA);
  if (!access.allowed || !tid) {
    bannerMessage.value = { tone: "err", text: access.reason };
    return;
  }

  const curr = cacheByTenant.value[tid] ?? { hits: 0, misses: 0, warm: false };
  if (curr.warm) {
    cacheByTenant.value[tid] = { ...curr, hits: curr.hits + 1 };
    bannerMessage.value = {
      tone: "ok",
      text: `Sandbox Cache GET orders:list:${tid.slice(0, 8)} -> HIT (прогретый кеш тенанта).`,
    };
  } else {
    cacheByTenant.value[tid] = { ...curr, misses: curr.misses + 1, warm: true };
    bannerMessage.value = {
      tone: "warn",
      text: `Sandbox Cache GET orders:list:${tid.slice(0, 8)} -> MISS -> чтение репозитория и прогрев кеша (TTL 60s).`,
    };
  }
}

function handleInvalidateCache(): void {
  const tid = activeTenantId.value;
  const access = evaluateAccess(currentPersona.value, "MUTATE", tid ?? TENANT_ALPHA);
  if (!access.allowed || !tid) {
    bannerMessage.value = { tone: "err", text: access.reason };
    return;
  }
  setTenantCacheWarm(tid, false);
  bannerMessage.value = { tone: "warn", text: "Кеш текущего тенанта принудительно сброшен." };
}

function processQueue(injectFailure: boolean): void {
  const tid = activeTenantId.value;
  const access = evaluateAccess(currentPersona.value, "MUTATE", tid ?? TENANT_ALPHA);
  if (!access.allowed || !tid) {
    bannerMessage.value = { tone: "err", text: access.reason };
    return;
  }

  const target = jobs.value.find(
    (j) => j.tenantId === tid && (j.status === "QUEUED" || j.status === "RETRYING"),
  );
  if (!target) {
    bannerMessage.value = {
      tone: "warn",
      text: "Активных задач в очереди текущего тенанта нет: создайте или обновите заказ.",
    };
    return;
  }

  target.attempts += 1;
  if (injectFailure) {
    target.lastError = "ERP upstream HTTP 504 timeout";
    target.status = target.attempts >= target.maxAttempts ? "DLQ" : "RETRYING";
    bannerMessage.value = {
      tone: "err",
      text:
        target.status === "DLQ"
          ? `Задача ${target.id} исчерпала ${target.maxAttempts} попытки и переведена в DLQ.`
          : `Попытка ${target.attempts}/${target.maxAttempts} не удалась: задача переведена в RETRYING.`,
    };
  } else {
    target.lastError = null;
    target.status = "COMPLETED";
    bannerMessage.value = {
      tone: "ok",
      text: `Воркер (FIFO) выполнил задачу ${target.type} (${target.orderCode}).`,
    };
  }
}

function testAccessMatrix(action: "READ" | "MUTATE"): void {
  const res = evaluateAccess(currentPersona.value, action, TENANT_ALPHA);
  accessLog.value.unshift({
    id: nextId("acl"),
    time: nowTime(),
    persona: currentPersona.value.label,
    action:
      action === "READ"
        ? `GET /api/v1/orders/${ALPHA_PRIMARY_ORDER_ID}`
        : `POST /api/v1/orders/${ALPHA_PRIMARY_ORDER_ID}/transition`,
    status: res.status,
    reason: res.reason,
  });
  if (accessLog.value.length > 8) accessLog.value.pop();
  bannerMessage.value = { tone: res.allowed ? "ok" : "err", text: res.reason };
}

const sqlSnippet = `-- Составные ключи (tenant_id, id) гарантируют изоляцию тенантов на уровне PostgreSQL
CREATE TABLE document_objects (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
  order_id UUID NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  sha256 CHAR(64) NOT NULL,
  verified BOOLEAN NOT NULL DEFAULT FALSE,
  CONSTRAINT fk_docs_tenant_order
    FOREIGN KEY (tenant_id, order_id)
    REFERENCES purchase_orders (tenant_id, id) ON DELETE CASCADE
);

-- Атомарная смена статуса с оптимистичной блокировкой в одной транзакции с audit_events
UPDATE purchase_orders
SET status = $3, version = version + 1, updated_at = NOW()
WHERE id = $1 AND tenant_id = $2 AND version = $4
RETURNING *;`;
</script>

<template>
  <div class="min-h-screen bg-[#0b1016] text-[#e6edf5]">
    <!-- Top Header -->
    <header class="border-b border-[#1e2937] bg-[#0f1620]/95 backdrop-blur">
      <div class="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
        <div class="flex min-w-0 items-center gap-3">
          <div class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-sky-500/15 font-mono text-sm font-bold text-sky-400 ring-1 ring-sky-500/40">
            SF
          </div>
          <div class="min-w-0">
            <div class="flex flex-wrap items-center gap-2">
              <h1 class="text-base font-semibold tracking-tight text-white">SupplyFlow Core</h1>
              <span class="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                Vue 3 · NestJS · PostgreSQL · Redis · MinIO
              </span>
            </div>
            <p class="text-xs text-slate-300">
              Многотенантное ядро закупок, SigV4-хранилище спецификаций и Socket.IO-события
            </p>
          </div>
        </div>

        <div class="flex flex-wrap items-center gap-2.5">
          <label for="persona-select" class="text-xs text-slate-300">JWT-роль:</label>
          <select
            id="persona-select"
            v-model="selectedPersonaId"
            class="rounded-lg border border-[#2a384b] bg-[#131d2a] px-3 py-1.5 text-xs font-medium text-slate-100 focus:border-sky-400 focus:outline-none focus:ring-2 focus:ring-sky-400/40"
          >
            <option v-for="p in PERSONAS" :key="p.id" :value="p.id">
              {{ p.label }}
            </option>
          </select>
          <span
            class="rounded-full border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-mono text-[11px] text-amber-200"
            title="Интерфейс GitHub Pages моделирует серверные сценарии локально в браузере; полный NestJS + PostgreSQL + Redis + MinIO backend тестируется в CI"
          >
            Sandbox · локальная симуляция
          </span>
        </div>
      </div>

      <!-- Navigation tabs -->
      <nav
        role="tablist"
        aria-label="Разделы системы"
        class="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 sm:px-6"
      >
        <button
          v-for="(tab, idx) in TABS"
          :id="`tab-${tab.id}`"
          :key="tab.id"
          role="tab"
          :aria-selected="activeTab === tab.id"
          :aria-controls="`panel-${tab.id}`"
          :tabindex="activeTab === tab.id ? 0 : -1"
          type="button"
          @click="activeTab = tab.id"
          @keydown="handleTabKeydown($event, idx)"
          class="whitespace-nowrap border-b-2 px-3.5 py-2.5 text-xs font-medium transition focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          :class="
            activeTab === tab.id
              ? 'border-sky-400 text-sky-300'
              : 'border-transparent text-slate-300 hover:text-white'
          "
        >
          {{ tab.label }}
        </button>
      </nav>
    </header>

    <main class="mx-auto max-w-7xl px-4 py-6 sm:px-6">
      <!-- Sandbox Honesty Banner -->
      <div class="mb-5 rounded-xl border border-sky-500/25 bg-[#0f1a28] px-4 py-2.5 text-xs text-slate-300">
        <strong class="text-sky-300">Режим браузерной песочницы (GitHub Pages):</strong>
        правила RBAC, изоляция тенантов, конечный автомат, WebCrypto SHA-256 и очередь исполняются локально в браузере без внешнего сервера.
        Реальный NestJS API с транзакциями PostgreSQL 16, Redis 7, MinIO SigV4 и Socket.IO находится в <code class="text-sky-200">backend/</code> и прогоняется в GitHub Actions CI.
      </div>

      <!-- Feedback Banner -->
      <div
        v-if="bannerMessage"
        role="status"
        aria-live="polite"
        class="mb-5 flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs font-medium"
        :class="
          bannerMessage.tone === 'ok'
            ? 'border-emerald-500/35 bg-emerald-950/50 text-emerald-200'
            : bannerMessage.tone === 'warn'
              ? 'border-amber-500/35 bg-amber-950/50 text-amber-200'
              : 'border-rose-500/40 bg-rose-950/50 text-rose-200'
        "
      >
        <span class="min-w-0 break-words">{{ bannerMessage.text }}</span>
        <button
          type="button"
          class="shrink-0 text-xs underline opacity-85 hover:opacity-100"
          @click="bannerMessage = null"
        >
          Скрыть
        </button>
      </div>

      <!-- KPI Strip -->
      <section class="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div class="rounded-xl border border-[#1e2937] bg-[#101823] p-4">
          <div class="text-[11px] uppercase tracking-wider text-slate-300">Заказов в тенанте</div>
          <div class="mt-1.5 font-mono text-2xl font-semibold text-white">{{ visibleOrders.length }}</div>
          <div class="mt-1 text-xs text-slate-400">
            {{ activeTenantId ? "Оптимистичная блокировка vN" : "401 · нет токена" }}
          </div>
        </div>
        <div class="rounded-xl border border-[#1e2937] bg-[#101823] p-4">
          <div class="text-[11px] uppercase tracking-wider text-slate-300">Cache Hit Rate (тенант)</div>
          <div class="mt-1.5 font-mono text-2xl font-semibold text-sky-400">{{ cacheHitRate }}%</div>
          <div class="mt-1 text-xs text-slate-400">
            {{
              !activeTenantId
                ? "Скрыто без JWT"
                : currentCache.warm
                  ? "Кеш прогрет (TTL 60s)"
                  : "Инвалидирован после записи"
            }}
          </div>
        </div>
        <div class="rounded-xl border border-[#1e2937] bg-[#101823] p-4">
          <div class="text-[11px] uppercase tracking-wider text-slate-300">Очередь задач тенанта</div>
          <div class="mt-1.5 font-mono text-2xl font-semibold text-emerald-400">
            {{ visibleJobs.filter((j) => j.status === "QUEUED" || j.status === "RETRYING").length }}
          </div>
          <div class="mt-1 text-xs text-slate-400">
            Выполнено: {{ visibleJobs.filter((j) => j.status === "COMPLETED").length }} · DLQ:
            {{ visibleJobs.filter((j) => j.status === "DLQ").length }}
          </div>
        </div>
        <div class="rounded-xl border border-[#1e2937] bg-[#101823] p-4">
          <div class="text-[11px] uppercase tracking-wider text-slate-300">Симулируемая JWT-роль</div>
          <div class="mt-1.5 truncate font-mono text-sm font-semibold text-amber-300">
            {{ currentPersona.role }}
          </div>
          <div class="mt-1 truncate text-xs text-slate-400">{{ currentPersona.tenantName }}</div>
        </div>
      </section>

      <!-- TAB 1: ORDERS & SOCKET.IO -->
      <section
        v-if="activeTab === 'orders'"
        id="panel-orders"
        role="tabpanel"
        aria-labelledby="tab-orders"
        class="grid gap-6 lg:grid-cols-[minmax(0,1.35fr)_minmax(0,0.9fr)]"
      >
        <div class="min-w-0 space-y-5">
          <!-- Create Order Form with Idempotency-Key -->
          <div class="rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h2 class="text-sm font-semibold text-white">Создать заказ (POST /api/v1/orders)</h2>
              <span class="font-mono text-[11px] text-slate-300">Idempotency-Key + проверка payload</span>
            </div>
            <div class="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div>
                <label class="block text-xs text-slate-300" for="ord-code">Код</label>
                <input
                  id="ord-code"
                  v-model="newOrderCode"
                  type="text"
                  class="mt-1 w-full rounded-lg border border-[#2a384b] bg-[#0b1016] px-3 py-2 font-mono text-xs text-white focus:border-sky-400 focus:outline-none"
                />
              </div>
              <div>
                <label class="block text-xs text-slate-300" for="ord-supplier">Поставщик</label>
                <input
                  id="ord-supplier"
                  v-model="newSupplier"
                  type="text"
                  class="mt-1 w-full rounded-lg border border-[#2a384b] bg-[#0b1016] px-3 py-2 text-xs text-white focus:border-sky-400 focus:outline-none"
                />
              </div>
              <div>
                <label class="block text-xs text-slate-300" for="ord-total">Сумма, ₽</label>
                <input
                  id="ord-total"
                  v-model.number="newTotalRub"
                  type="number"
                  min="1"
                  max="500000000"
                  step="1"
                  class="mt-1 w-full rounded-lg border border-[#2a384b] bg-[#0b1016] px-3 py-2 font-mono text-xs text-white focus:border-sky-400 focus:outline-none"
                />
              </div>
              <div>
                <label class="block text-xs text-slate-300" for="ord-idem">Idempotency-Key</label>
                <input
                  id="ord-idem"
                  v-model="idempotencyKeyInput"
                  type="text"
                  class="mt-1 w-full rounded-lg border border-[#2a384b] bg-[#0b1016] px-3 py-2 font-mono text-xs text-sky-300 focus:border-sky-400 focus:outline-none"
                />
              </div>
            </div>
            <div class="mt-4 flex flex-wrap gap-2">
              <button
                type="button"
                @click="handleCreateOrder"
                class="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-sky-400"
              >
                Создать заказ (повтор проверит Idempotency)
              </button>
            </div>
          </div>

          <!-- Orders List & State Machine -->
          <div class="rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
            <h2 class="text-sm font-semibold text-white">Заказы и конечный автомат статусов</h2>

            <div
              v-if="!activeTenantId"
              class="mt-4 rounded-xl border border-rose-500/35 bg-rose-950/35 p-4 text-xs text-rose-200"
            >
              <strong>401 Unauthorized:</strong> у роли Anonymous нет Bearer JWT. Список заказов скрыт, чтобы исключить утечку данных тенантов. Выберите Tenant Alpha или Tenant Beta в верхнем меню.
            </div>

            <div v-else class="mt-4 space-y-3">
              <div
                v-for="order in visibleOrders"
                :key="order.id"
                class="rounded-xl border p-4 transition"
                :class="
                  selectedOrder?.id === order.id
                    ? 'border-sky-500/60 bg-[#131e2c]'
                    : 'border-[#1e2937] bg-[#0d141e]'
                "
              >
                <div class="flex flex-wrap items-start justify-between gap-2">
                  <div class="min-w-0 flex-1">
                    <div class="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        :aria-pressed="selectedOrder?.id === order.id"
                        class="break-all font-mono text-sm font-semibold text-sky-300 hover:underline focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
                        @click="selectedOrderId = order.id"
                      >
                        {{ order.code }}
                      </button>
                      <span
                        v-if="selectedOrder?.id === order.id"
                        class="rounded-full border border-sky-400/50 bg-sky-500/15 px-2 py-0.5 text-[10px] font-semibold text-sky-200"
                      >
                        Выбран
                      </span>
                      <span class="rounded-full border border-slate-700 bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-200">
                        v{{ order.version }}
                      </span>
                      <span class="rounded-full border border-sky-500/30 bg-sky-500/10 px-2.5 py-0.5 text-[11px] font-medium text-sky-200">
                        {{ STATUS_LABELS[order.status] }}
                      </span>
                    </div>
                    <p class="mt-1 break-words text-xs text-slate-200">{{ order.supplierName }}</p>
                  </div>
                  <div class="shrink-0 text-right">
                    <div class="font-mono text-sm font-semibold text-white">{{ formatRub(order.totalRub) }}</div>
                    <div class="text-xs text-slate-400">Файлов MinIO: {{ order.documents.length }}</div>
                  </div>
                </div>

                <div class="mt-3 flex flex-wrap gap-2">
                  <button
                    v-for="nextSt in ALLOWED_TRANSITIONS[order.status]"
                    :key="nextSt"
                    type="button"
                    @click="handleTransition(order, nextSt, false)"
                    class="rounded-lg border border-emerald-500/35 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/20"
                  >
                    -> {{ STATUS_LABELS[nextSt] }}
                  </button>
                  <button
                    v-if="ALLOWED_TRANSITIONS[order.status].length > 0"
                    type="button"
                    @click="handleStaleTransition(order)"
                    class="rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 transition hover:bg-amber-500/20"
                  >
                    Тест конфликта версий (stale v{{ computeStaleVersion(order.version) }})
                  </button>
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- Socket.IO Realtime Feed -->
        <aside class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <div class="flex items-center justify-between gap-2">
            <h2 class="text-sm font-semibold text-white">Socket.IO · Лента комнаты тенанта</h2>
            <span class="inline-flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-emerald-400">
              <span class="h-2 w-2 rounded-full bg-emerald-400" />
              /realtime
            </span>
          </div>
          <p class="mt-1 text-xs text-slate-300">
            Каждый сокет проверяет JWT на handshake и подписывается только на свою комнату
            <code class="text-sky-300">tenant:&lt;uuid&gt;</code>.
          </p>
          <div
            v-if="!activeTenantId"
            class="mt-4 rounded-xl border border-rose-500/35 bg-rose-950/35 p-3.5 text-xs text-rose-200"
          >
            Соединение отклонено middleware Socket.IO: отсутствует валидный JWT.
          </div>
          <ul v-else class="mt-4 space-y-2.5">
            <li
              v-for="ev in visibleSocketEvents"
              :key="ev.id"
              class="rounded-xl border border-[#1e2937] bg-[#0c121b] p-3 text-xs"
            >
              <div class="flex items-center justify-between gap-2 font-mono text-[11px]">
                <span :class="ev.event === 'auth.rejected' ? 'text-rose-400' : 'text-sky-300'">
                  {{ ev.event }}
                </span>
                <span class="text-slate-400">{{ ev.timestamp }}</span>
              </div>
              <p class="mt-1 break-words text-slate-200">{{ ev.detail }}</p>
              <div class="mt-1 truncate font-mono text-[11px] text-slate-400">{{ ev.room }}</div>
            </li>
          </ul>
        </aside>
      </section>

      <!-- TAB 2: MINIO STORAGE -->
      <section
        v-if="activeTab === 'storage'"
        id="panel-storage"
        role="tabpanel"
        aria-labelledby="tab-storage"
        class="grid gap-6 lg:grid-cols-2"
      >
        <div class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <h2 class="text-sm font-semibold text-white">Загрузка спецификаций в MinIO (SigV4 + SHA-256)</h2>
          <p class="mt-1 text-xs text-slate-300">
            Активный заказ:
            <strong class="font-mono text-sky-300">{{ selectedOrder?.code ?? "нет доступа (401)" }}</strong>.
            В браузере проверяется политика MIME / пути / размера и вычисляется реальный WebCrypto SHA-256; в NestJS backend выполняется серверная SigV4-подпись (<code class="text-sky-300">content-type;host</code>) и вычитка объекта из MinIO.
          </p>

          <div class="mt-4 flex flex-wrap gap-2">
            <button
              type="button"
              :disabled="isUploading"
              @click="handleSimulatedUpload('valid')"
              class="rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {{ isUploading ? "Хеширование..." : "Проверить политику и SHA-256 PDF" }}
            </button>
            <label
              class="relative inline-flex cursor-pointer items-center rounded-lg border border-[#2a384b] bg-[#131d2a] px-3.5 py-2 text-xs font-medium text-slate-100 focus-within:ring-2 focus-within:ring-sky-400 hover:border-sky-400"
            >
              Выбрать свой файл
              <input
                type="file"
                :disabled="isUploading"
                class="sr-only"
                @change="handleFileInput"
              />
            </label>
            <button
              type="button"
              :disabled="isUploading"
              @click="handleSimulatedUpload('traversal')"
              class="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3.5 py-2 text-xs font-medium text-rose-200 hover:bg-rose-900/40 disabled:opacity-50"
            >
              Тест path traversal (../../etc/passwd)
            </button>
            <button
              type="button"
              :disabled="isUploading"
              @click="handleSimulatedUpload('bad_mime')"
              class="rounded-lg border border-amber-500/40 bg-amber-950/40 px-3.5 py-2 text-xs font-medium text-amber-200 hover:bg-amber-900/40 disabled:opacity-50"
            >
              Тест .exe MIME
            </button>
          </div>

          <div v-if="presignResult" class="mt-5 rounded-xl border border-[#1e2937] bg-[#0b1016] p-4 font-mono text-xs">
            <div class="break-words text-sky-300">{{ presignResult.status }}</div>
            <div class="mt-2 break-all text-[11px] text-slate-200">
              <span class="text-slate-400">objectKey:</span> {{ presignResult.objectKey }}
            </div>
            <div class="mt-1 break-all text-[11px] text-slate-300">
              <span class="text-slate-400">SHA-256:</span> {{ presignResult.sha256 }}
            </div>
            <div class="mt-1 break-all text-[11px] text-emerald-300">
              <span class="text-slate-400">PUT URL:</span> {{ presignResult.uploadUrl }}
            </div>
          </div>
        </div>

        <div class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <h2 class="text-sm font-semibold text-white">Реестр проверенных объектов заказа</h2>
          <div
            v-if="!activeTenantId"
            class="mt-4 rounded-xl border border-rose-500/35 bg-rose-950/35 p-4 text-xs text-rose-200"
          >
            401 Unauthorized · Документы тенантов скрыты без JWT-токена.
          </div>
          <ul v-else-if="selectedOrder && selectedOrder.documents.length > 0" class="mt-4 space-y-2.5">
            <li
              v-for="doc in selectedOrder.documents"
              :key="doc.id"
              class="rounded-xl border border-[#1e2937] bg-[#0c121b] p-3.5 text-xs"
            >
              <div class="flex flex-wrap items-center justify-between gap-2">
                <span class="min-w-0 break-all font-medium text-white">{{ doc.fileName }}</span>
                <span class="shrink-0 rounded-full bg-emerald-500/15 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
                  SHA-256 VERIFIED
                </span>
              </div>
              <div class="mt-1.5 break-words font-mono text-[11px] text-slate-300">
                {{ doc.mimeType }} · {{ (doc.sizeBytes / 1024).toFixed(1) }} КБ · {{ doc.uploadedAt }}
              </div>
              <div class="mt-1 break-all font-mono text-[11px] text-slate-400">{{ doc.sha256 }}</div>
            </li>
          </ul>
          <p v-else class="mt-4 text-xs text-slate-300">
            У выбранного заказа пока нет загруженных спецификаций.
          </p>
        </div>
      </section>

      <!-- TAB 3: REDIS CACHE & QUEUE -->
      <section
        v-if="activeTab === 'cache'"
        id="panel-cache"
        role="tabpanel"
        aria-labelledby="tab-cache"
        class="grid gap-6 lg:grid-cols-2"
      >
        <div class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <h2 class="text-sm font-semibold text-white">Redis Read-Through кеш и теговая инвалидация</h2>
          <p class="mt-1 text-xs text-slate-300">
            Метрики кеша изолированы по тенанту. Запись в заказы удаляет ключи по тегу
            <code class="text-sky-300">tenant:keys:&lt;id&gt;</code>; чтение требует JWT, сброс требует роль MANAGER.
          </p>
          <div class="mt-4 flex flex-wrap gap-2">
            <button
              type="button"
              @click="triggerCacheRead"
              class="rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              Выполнить GET /api/v1/orders
            </button>
            <button
              type="button"
              @click="handleInvalidateCache"
              class="rounded-lg border border-[#2a384b] bg-[#131d2a] px-3.5 py-2 text-xs font-medium text-slate-100 hover:border-amber-400"
            >
              Инвалидировать кеш тенанта
            </button>
          </div>
          <div class="mt-5 grid grid-cols-3 gap-3 font-mono">
            <div class="rounded-xl border border-[#1e2937] bg-[#0b1016] p-3">
              <div class="text-[11px] text-slate-400">HITS</div>
              <div class="mt-1 text-lg text-emerald-400">{{ currentCache.hits }}</div>
            </div>
            <div class="rounded-xl border border-[#1e2937] bg-[#0b1016] p-3">
              <div class="text-[11px] text-slate-400">MISSES</div>
              <div class="mt-1 text-lg text-amber-300">{{ currentCache.misses }}</div>
            </div>
            <div class="rounded-xl border border-[#1e2937] bg-[#0b1016] p-3">
              <div class="text-[11px] text-slate-400">HIT RATE</div>
              <div class="mt-1 text-lg text-sky-400">{{ cacheHitRate }}%</div>
            </div>
          </div>
        </div>

        <div class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-sm font-semibold text-white">Фоновый воркер (FIFO): Retry + DLQ</h2>
            <div class="flex flex-wrap gap-2">
              <button
                type="button"
                @click="processQueue(false)"
                class="rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Выполнить шаг
              </button>
              <button
                type="button"
                @click="processQueue(true)"
                class="rounded-lg border border-rose-500/40 bg-rose-950/40 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-900/40"
              >
                Инъекция сбоя (DLQ)
              </button>
            </div>
          </div>
          <div
            v-if="!activeTenantId"
            class="mt-4 rounded-xl border border-rose-500/35 bg-rose-950/35 p-4 text-xs text-rose-200"
          >
            401 Unauthorized · Очередь задач скрыта без JWT.
          </div>
          <ul v-else class="mt-4 space-y-2">
            <li
              v-for="job in visibleJobs"
              :key="job.id"
              class="rounded-xl border border-[#1e2937] bg-[#0c121b] p-3 text-xs"
            >
              <div class="flex flex-wrap items-center justify-between gap-2 font-mono">
                <span class="min-w-0 break-all text-slate-200">{{ job.type }} · {{ job.orderCode }}</span>
                <span
                  class="shrink-0 rounded px-2 py-0.5 text-[11px]"
                  :class="
                    job.status === 'COMPLETED'
                      ? 'bg-emerald-500/15 text-emerald-300'
                      : job.status === 'DLQ'
                        ? 'bg-rose-500/20 text-rose-300'
                        : 'bg-amber-500/15 text-amber-300'
                  "
                >
                  {{ job.status }} ({{ job.attempts }}/{{ job.maxAttempts }})
                </span>
              </div>
              <p v-if="job.lastError" class="mt-1 break-words font-mono text-[11px] text-rose-300">
                {{ job.lastError }}
              </p>
            </li>
          </ul>
        </div>
      </section>

      <!-- TAB 4: RBAC / IDOR & POSTGRESQL -->
      <section
        v-if="activeTab === 'security'"
        id="panel-security"
        role="tabpanel"
        aria-labelledby="tab-security"
        class="grid gap-6 lg:grid-cols-2"
      >
        <div class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <h2 class="text-sm font-semibold text-white">Матрица доступа: JWT + RBAC + IDOR</h2>
          <p class="mt-1 text-xs text-slate-300">
            Проверьте обращение текущей выбранной роли к заказу <code class="text-sky-300">{{ ALPHA_PRIMARY_ORDER_ID }}</code> (Tenant Alpha).
            Чужой тенант получает <code class="text-amber-300">404</code> вместо <code class="text-rose-300">403</code>, чтобы скрыть сам факт существования UUID.
          </p>
          <div class="mt-4 flex flex-wrap gap-2">
            <button
              type="button"
              @click="testAccessMatrix('READ')"
              class="rounded-lg bg-sky-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400"
            >
              Тест GET (чтение)
            </button>
            <button
              type="button"
              @click="testAccessMatrix('MUTATE')"
              class="rounded-lg border border-[#2a384b] bg-[#131d2a] px-3.5 py-2 text-xs font-medium text-slate-100 hover:border-sky-400"
            >
              Тест POST (смена статуса)
            </button>
          </div>
          <ul v-if="accessLog.length > 0" class="mt-4 space-y-2">
            <li
              v-for="row in accessLog"
              :key="row.id"
              class="rounded-xl border border-[#1e2937] bg-[#0c121b] p-3 text-xs"
            >
              <div class="flex items-center justify-between gap-2 font-mono text-[11px]">
                <span class="text-slate-200">{{ row.persona }}</span>
                <span
                  :class="
                    row.status === 200
                      ? 'text-emerald-400'
                      : row.status === 404
                        ? 'text-amber-300'
                        : 'text-rose-400'
                  "
                >
                  HTTP {{ row.status }}
                </span>
              </div>
              <div class="mt-1 break-all font-mono text-[11px] text-slate-400">{{ row.action }}</div>
              <div class="mt-1 break-words text-slate-200">{{ row.reason }}</div>
            </li>
          </ul>
          <p v-else class="mt-4 text-xs text-slate-300">
            Нажмите кнопку выше и переключайте JWT-роль в правом верхнем углу для проверки 200 / 401 / 403 / 404.
          </p>
        </div>

        <div class="min-w-0 rounded-2xl border border-[#1e2937] bg-[#101823] p-5">
          <h2 class="text-sm font-semibold text-white">PostgreSQL 16: составные FK и блокировка версий</h2>
          <p class="mt-1 text-xs text-slate-300">
            Миграция <code class="text-sky-300">backend/db/migrations/0001_init.sql</code> защищает целостность тенантов на уровне СУБД и прогоняется против реального PostgreSQL 16 в CI.
          </p>
          <pre class="mt-4 overflow-x-auto rounded-xl border border-[#1e2937] bg-[#0b1016] p-4 font-mono text-[11px] leading-relaxed text-sky-200">{{ sqlSnippet }}</pre>
        </div>
      </section>
    </main>
  </div>
</template>
