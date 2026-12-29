-- SupplyFlow PostgreSQL 16 initial schema migration
-- Dialect: PostgreSQL
-- Enforces tenant isolation via composite (tenant_id, id) unique & foreign keys.

CREATE TYPE role_enum AS ENUM ('ADMIN', 'MANAGER', 'VIEWER');
CREATE TYPE order_status_enum AS ENUM (
    'DRAFT',
    'SUBMITTED',
    'APPROVED',
    'IN_TRANSIT',
    'RECEIVED',
    'CANCELLED'
);
CREATE TYPE job_status_enum AS ENUM ('QUEUED', 'COMPLETED', 'RETRYING', 'DLQ');

CREATE TABLE tenants (
    id UUID PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW()
);

CREATE TABLE users (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role role_enum NOT NULL DEFAULT 'VIEWER',
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_users_tenant_id UNIQUE (tenant_id, id)
);

CREATE INDEX idx_users_tenant_role ON users (tenant_id, role);

CREATE TABLE purchase_orders (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    supplier_name TEXT NOT NULL,
    total_rub INTEGER NOT NULL CHECK (total_rub > 0 AND total_rub <= 500000000),
    status order_status_enum NOT NULL DEFAULT 'DRAFT',
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    idempotency_key TEXT,
    created_by_id UUID NOT NULL,
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_orders_tenant_id UNIQUE (tenant_id, id),
    CONSTRAINT uq_orders_tenant_code UNIQUE (tenant_id, code),
    CONSTRAINT uq_orders_tenant_idempotency UNIQUE (tenant_id, idempotency_key),
    CONSTRAINT fk_orders_tenant_creator
        FOREIGN KEY (tenant_id, created_by_id)
        REFERENCES users (tenant_id, id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_orders_tenant_status_created
ON purchase_orders (tenant_id, status, created_at DESC);

CREATE TABLE idempotency_records (
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idempotency_key TEXT NOT NULL,
    request_hash CHAR(64) NOT NULL,
    order_id UUID NOT NULL,
    response_json JSONB NOT NULL,
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, idempotency_key),
    CONSTRAINT fk_idem_tenant_order
        FOREIGN KEY (tenant_id, order_id)
        REFERENCES purchase_orders (tenant_id, id)
        ON DELETE CASCADE
);

CREATE TABLE document_objects (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    order_id UUID NOT NULL,
    bucket TEXT NOT NULL,
    object_key TEXT NOT NULL UNIQUE,
    file_name TEXT NOT NULL,
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 10485760),
    sha256 CHAR(64) NOT NULL,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_docs_tenant_order
        FOREIGN KEY (tenant_id, order_id)
        REFERENCES purchase_orders (tenant_id, id)
        ON DELETE CASCADE
);

CREATE INDEX idx_documents_tenant_order ON document_objects (tenant_id, order_id);

CREATE TABLE audit_events (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    order_id UUID NOT NULL,
    actor_id UUID NOT NULL,
    action TEXT NOT NULL,
    payload JSONB NOT NULL,
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    CONSTRAINT fk_audit_tenant_order
        FOREIGN KEY (tenant_id, order_id)
        REFERENCES purchase_orders (tenant_id, id)
        ON DELETE CASCADE,
    CONSTRAINT fk_audit_tenant_actor
        FOREIGN KEY (tenant_id, actor_id)
        REFERENCES users (tenant_id, id)
        ON DELETE RESTRICT
);

CREATE INDEX idx_audit_tenant_order_created
ON audit_events (tenant_id, order_id, created_at DESC);

CREATE TABLE outbox_jobs (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    job_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    status job_status_enum NOT NULL DEFAULT 'QUEUED',
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts >= 1),
    next_run_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    last_error TEXT,
    created_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ(6) NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_outbox_status_next_run ON outbox_jobs (status, next_run_at);
CREATE INDEX idx_outbox_tenant_created ON outbox_jobs (tenant_id, created_at DESC);
