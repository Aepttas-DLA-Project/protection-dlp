-- AepttasShield Auth, RBAC, Sessions, API Keys, Audit Logs & Notifications
-- Additive and idempotent on top of full_platform_schema.sql

CREATE TABLE IF NOT EXISTS public.auth_accounts (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(255),
    password_hash TEXT NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'ANALYST', -- ADMIN, POLICY_MANAGER, ANALYST, VIEWER
    department VARCHAR(100),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_auth_accounts_email ON public.auth_accounts (email);

CREATE TABLE IF NOT EXISTS public.auth_sessions (
    id SERIAL PRIMARY KEY,
    account_id INTEGER NOT NULL REFERENCES public.auth_accounts(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    user_agent TEXT,
    ip_address VARCHAR(64),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_auth_sessions_account ON public.auth_sessions (account_id);
CREATE INDEX IF NOT EXISTS ix_auth_sessions_expires ON public.auth_sessions (expires_at);

CREATE TABLE IF NOT EXISTS public.auth_api_keys (
    id SERIAL PRIMARY KEY,
    account_id INTEGER REFERENCES public.auth_accounts(id) ON DELETE SET NULL,
    name VARCHAR(128) NOT NULL,
    key_prefix VARCHAR(16) NOT NULL,
    key_hash CHAR(64) NOT NULL UNIQUE,
    scopes JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    last_used_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.audit_logs (
    id BIGSERIAL PRIMARY KEY,
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(64) NOT NULL, -- LOGIN, LOGOUT, CREATE, UPDATE, DELETE, EVALUATE, SYNC
    resource_type VARCHAR(100) NOT NULL,
    resource_id VARCHAR(255),
    details JSONB DEFAULT '{}'::jsonb,
    ip_address VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON public.audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS ix_audit_logs_resource ON public.audit_logs (resource_type, resource_id);

CREATE TABLE IF NOT EXISTS public.notifications (
    id SERIAL PRIMARY KEY,
    account_id INTEGER REFERENCES public.auth_accounts(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'INFO', -- INFO, LOW, MEDIUM, HIGH, CRITICAL
    category VARCHAR(64) NOT NULL DEFAULT 'SYSTEM',
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    metadata JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_notifications_account_read ON public.notifications (account_id, is_read);
CREATE INDEX IF NOT EXISTS ix_notifications_created_at ON public.notifications (created_at DESC);
