# SupplyFlow: многотенантное ядро B2B-закупок

Модульный fullstack-проект для управления закупками, серверной проверки спецификаций поставщиков через MinIO S3 и рассылки событий по комнатам Socket.IO.

> **Честное разделение режимов:**
> - **GitHub Pages (браузерная песочница):** статический Vue 3 интерфейс работает автономно без сервера, локально моделируя RBAC, изоляцию тенантов, оптимистичные блокировки, очередь и WebCrypto SHA-256.
> - **Backend (`backend/`):** полноценный NestJS 11 API с транзакционным PostgreSQL 16 репозиторием (`pg`), подключённым Redis 7 (`ioredis` через `OnModuleInit`), серверной проверкой объектов MinIO (AWS SigV4 `PUT` + вычитка `GET` + SHA-256) и Socket.IO middleware. В GitHub Actions CI прогоняется реальный интеграционный стенд с PostgreSQL 16, Redis 7 и MinIO.

## Стек и архитектура

- **Frontend (`frontend/`):** Vue 3 (`<script setup lang="ts">`), TypeScript (strict), Tailwind CSS v4, Vite, Vitest.
- **Backend (`backend/`):** NestJS 11, TypeScript (strict), PostgreSQL 16 (`pg` с параметризованными транзакциями и единой SQL-миграцией `backend/db/migrations/0001_init.sql`), JWT (HS256, access + refresh rotation с хранением отозванных JTI в Redis `SET NX EX`), Socket.IO (`/realtime` с проверкой JWT в namespace middleware, проверкой `Origin` и автоотключением по `exp`), Redis 7 (read-through кеш с теговой инвалидацией и раздельной статистикой по тенантам), FIFO-воркер с backoff и DLQ, MinIO S3 (AWS SigV4 с подписью `content-type;host` и серверной проверкой SHA-256).
- **Инфраструктура:** `docker-compose.yml` (PostgreSQL 16 + автоинициализация схемы, Redis 7 с паролем и `volatile-lru`, MinIO + `minio-init` бакета), non-root `backend/Dockerfile` + `.dockerignore`, GitHub Actions CI + GitHub Pages.

## Ключевые инженерные решения

1. **Изоляция тенантов на двух уровнях (API + PostgreSQL).** В API чужой `orderId` возвращает `404 Not Found` (предотвращает перебор UUID / IDOR), а роль `VIEWER` получает `403 Forbidden` на любые мутации. В PostgreSQL составные уникальные и внешние ключи `(tenant_id, id)` запрещают связать документ, заказ или аудит разных тенантов на уровне СУБД.
2. **Fail-fast конфигурация в production.** При `NODE_ENV=production` сервис отказывается запускаться без двух независимых JWT-секретов (>=32 байт без шаблонных значений), без `DATABASE_URL`, без боевых ключей MinIO или при включённом `ALLOW_DEMO_AUTH=true`. Вход защищён выравниванием времени ответа (`scrypt` async) и rate-limit (`429`).
3. **Конечный автомат заказов, аудит и оптимистичная блокировка.** Разрешённые переходы: `DRAFT -> SUBMITTED | CANCELLED`, `SUBMITTED -> APPROVED | CANCELLED`, `APPROVED -> IN_TRANSIT | CANCELLED`, `IN_TRANSIT -> RECEIVED` (отмена из `IN_TRANSIT` запрещена). Обновление версии (`WHERE id=$1 AND tenant_id=$2 AND version=$4`) и запись в `audit_events` выполняются в одной SQL-транзакции.
4. **Конкурентная идемпотентность с проверкой тела запроса.** `Idempotency-Key` защищён `pg_advisory_xact_lock` + таблицей `idempotency_records (tenant_id, idempotency_key, request_hash)`. Параллельные одинаковые запросы возвращают один заказ (`replayed: true`), а повторное использование ключа с другими параметрами возвращает `409 Conflict`.
5. **Серверная проверка объектов MinIO (AWS SigV4).** Presigned `PUT` подписывает `content-type;host` (с поддержкой префикса пути endpoint), а `POST /documents/confirm` идемпотентно скачивает объект из MinIO по серверному SigV4 `GET`, сверяет фактический размер, MIME и SHA-256 через `timingSafeEqual`.
6. **Надёжный Redis и FIFO-воркер.** Клиент `ioredis` подключается в `OnModuleInit` с проверкой `PING`, валидирует десериализованный кеш через Zod, ведёт метрики `hits/misses` раздельно по тенантам и запускает асинхронный FIFO-воркер с экспоненциальным backoff и выделенной DLQ.

## Быстрый старт

### 1. Инфраструктура (PostgreSQL 16 + Redis 7 + MinIO + бакет)

```bash
cp .env.example .env
docker compose up -d
```

### 2. Backend (NestJS)

```bash
cd backend
npm ci
npm run typecheck
npm test
npm run build
npm start
```

Для прогона интеграционных тестов против поднятого `docker compose` (PostgreSQL + Redis + MinIO):

```bash
cd backend
npm run test:integration
```

### 3. Frontend (Vue 3 + TypeScript + Tailwind)

```bash
cd frontend
npm ci
npm run typecheck
npm test
npm run build
npm run dev
```

## Проверки качества и CI

- `backend/tests/supplyflow.test.ts`: fail-fast конфиги production, JWT/refresh ротация, матрица `401/403/404/200`, конкурентная идемпотентность, оптимистичная блокировка + аудит, серверная проверка MinIO SigV4/SHA-256, изоляция метрик кеша, FIFO-воркер + DLQ и живые клиенты `socket.io-client`.
- `backend/tests/integration.test.ts`: запускается в CI против реальных контейнеров PostgreSQL 16, Redis 7 и MinIO (проверка сохранности после рестарта, составных FK, реального Redis и реального `PUT` + `GET` SHA-256 в MinIO).
- `frontend/tests/workbench.test.ts`: матрица доступа, изоляция данных Alpha/Beta, вычисление устаревшей версии, валидация форм 1:1 с API и политика загрузки файлов.
