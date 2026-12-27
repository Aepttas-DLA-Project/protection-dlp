-- AepttasShield Complete Enterprise DLP Platform Schema (PostgreSQL / Neon)
-- Additive and idempotent: preserves all 12 existing Intelligence DLP tables
-- in `public` and adds tables for:
--   1. Rust Endpoint Agent & Endpoints page
--   2. Every DLP module page (GenAI, Email, USB, Cloud/CASB, Mobile,
--      Data Discovery, Data Classification, Data Lineage, OCR, EDM)
--   3. Compliance Matrix & Framework Rules
--   4. System Integrations & Settings
--   5. Separate `policy_engine` schema for Aepttas-security/policies
--      (avoids colliding with `public.policies`)

-- =============================================================================
-- 1. RUST ENDPOINT AGENT & ENDPOINTS PAGE (public)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.endpoint_agents (
    id SERIAL PRIMARY KEY,
    agent_id VARCHAR(255) NOT NULL UNIQUE,
    hostname VARCHAR(255) NOT NULL,
    user_id INTEGER REFERENCES public.users(id) ON DELETE SET NULL,
    device_id INTEGER REFERENCES public.devices(id) ON DELETE SET NULL,
    os_name VARCHAR(100),
    os_version VARCHAR(100),
    agent_version VARCHAR(50),
    ip_address VARCHAR(64),
    status VARCHAR(32) NOT NULL DEFAULT 'ONLINE',
    trust_level VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    is_managed BOOLEAN NOT NULL DEFAULT FALSE,
    policy_version VARCHAR(100),
    last_heartbeat_at TIMESTAMPTZ DEFAULT now(),
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata JSONB DEFAULT '{}'::jsonb
);
CREATE INDEX IF NOT EXISTS ix_endpoint_agents_hostname ON public.endpoint_agents (hostname);
CREATE INDEX IF NOT EXISTS ix_endpoint_agents_status ON public.endpoint_agents (status);
CREATE INDEX IF NOT EXISTS ix_endpoint_agents_last_heartbeat ON public.endpoint_agents (last_heartbeat_at);

CREATE TABLE IF NOT EXISTS public.endpoint_events (
    id SERIAL PRIMARY KEY,
    event_id VARCHAR(255) NOT NULL UNIQUE,
    dlp_event_id INTEGER REFERENCES public.dlp_events(id) ON DELETE SET NULL,
    agent_id VARCHAR(255),
    hostname VARCHAR(255) NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    event_type VARCHAR(100) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'INFO',
    rule_id VARCHAR(100),
    channel VARCHAR(100),
    data_class VARCHAR(50),
    detector VARCHAR(100),
    destination TEXT,
    action VARCHAR(50) DEFAULT 'ALERT',
    risk_score_impact INTEGER DEFAULT 0,
    correlation_id VARCHAR(255),
    user_message TEXT,
    soc_evidence JSONB,
    source_path TEXT,
    destination_path TEXT,
    file_path TEXT,
    file_name VARCHAR(512),
    file_size BIGINT,
    drive_letter VARCHAR(16),
    process_name VARCHAR(255),
    process_id INTEGER,
    metadata JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_timestamp ON public.endpoint_events (timestamp DESC);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_hostname ON public.endpoint_events (hostname);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_agent_id ON public.endpoint_events (agent_id);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_event_type ON public.endpoint_events (event_type);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_channel ON public.endpoint_events (channel);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_correlation_id ON public.endpoint_events (correlation_id);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_severity ON public.endpoint_events (severity);

CREATE TABLE IF NOT EXISTS public.usb_device_events (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE CASCADE,
    agent_id VARCHAR(255),
    hostname VARCHAR(255) NOT NULL,
    event_type VARCHAR(64) NOT NULL, -- USB_CONNECTED, USB_DISCONNECTED, USB_STORAGE_MOUNTED, FILE_TRANSFER_TO_USB, etc.
    drive_letter VARCHAR(16),
    device_serial VARCHAR(255),
    vendor_id VARCHAR(64),
    product_id VARCHAR(64),
    file_name VARCHAR(512),
    file_size BIGINT,
    source_path TEXT,
    destination_path TEXT,
    action VARCHAR(32) NOT NULL DEFAULT 'ALERT',
    severity VARCHAR(32) NOT NULL DEFAULT 'INFO',
    data_class VARCHAR(50),
    rule_id VARCHAR(100),
    metadata JSONB DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_usb_device_events_hostname ON public.usb_device_events (hostname);
CREATE INDEX IF NOT EXISTS ix_usb_device_events_occurred_at ON public.usb_device_events (occurred_at DESC);

CREATE TABLE IF NOT EXISTS public.endpoint_policy_rules (
    id SERIAL PRIMARY KEY,
    rule_id VARCHAR(100) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    regex_pattern TEXT NOT NULL,
    data_class VARCHAR(50) NOT NULL DEFAULT 'CONFIDENTIAL',
    severity VARCHAR(32) NOT NULL DEFAULT 'HIGH',
    action VARCHAR(32) NOT NULL DEFAULT 'BLOCK',
    frameworks JSONB DEFAULT '[]'::jsonb,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    version VARCHAR(64) NOT NULL DEFAULT 'v2.1.0-master-spec',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_endpoint_policy_rules_active ON public.endpoint_policy_rules (is_active);

-- =============================================================================
-- 2. DLP MODULE PAGES (GenAI, Email, Cloud/CASB, Mobile, Discovery,
--    Classification, Lineage, OCR, EDM)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.genai_evaluations (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    user_identifier VARCHAR(255) NOT NULL,
    application VARCHAR(255),
    destination_ai VARCHAR(255) NOT NULL,
    action VARCHAR(32) NOT NULL, -- ALLOW, REDACT, BLOCK
    reason TEXT,
    rule_id VARCHAR(100),
    data_class VARCHAR(50),
    prompt_length INTEGER DEFAULT 0,
    prompt_preview TEXT,
    scrubbed_preview TEXT,
    findings JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_genai_evaluations_user ON public.genai_evaluations (user_identifier);
CREATE INDEX IF NOT EXISTS ix_genai_evaluations_created_at ON public.genai_evaluations (created_at DESC);

CREATE TABLE IF NOT EXISTS public.email_evaluations (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    sender VARCHAR(255) NOT NULL,
    recipients JSONB NOT NULL DEFAULT '[]'::jsonb,
    external_recipients JSONB NOT NULL DEFAULT '[]'::jsonb,
    subject TEXT,
    action VARCHAR(32) NOT NULL, -- ALLOW, QUARANTINE, STRIP_ATTACHMENTS, BLOCK
    reason TEXT,
    rule_id VARCHAR(100),
    data_class VARCHAR(50),
    stripped_attachments JSONB DEFAULT '[]'::jsonb,
    findings JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_email_evaluations_sender ON public.email_evaluations (sender);
CREATE INDEX IF NOT EXISTS ix_email_evaluations_created_at ON public.email_evaluations (created_at DESC);

CREATE TABLE IF NOT EXISTS public.cloud_evaluations (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    source_type VARCHAR(32) NOT NULL DEFAULT 'UPLOAD', -- UPLOAD, CASB_WEBHOOK
    user_identifier VARCHAR(255) NOT NULL,
    provider VARCHAR(100),
    destination_url TEXT,
    file_id VARCHAR(255),
    file_name VARCHAR(512),
    visibility VARCHAR(64),
    action VARCHAR(32) NOT NULL, -- ALLOW, BLOCK, REVOKE_PUBLIC, QUARANTINE
    reason TEXT,
    rule_id VARCHAR(100),
    data_class VARCHAR(50),
    findings JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_cloud_evaluations_user ON public.cloud_evaluations (user_identifier);
CREATE INDEX IF NOT EXISTS ix_cloud_evaluations_created_at ON public.cloud_evaluations (created_at DESC);

CREATE TABLE IF NOT EXISTS public.mobile_events (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    device_id VARCHAR(255) NOT NULL,
    event_category VARCHAR(32) NOT NULL, -- CLIPBOARD, SCREENSHOT
    app_source VARCHAR(255) NOT NULL,
    app_destination VARCHAR(255),
    action VARCHAR(32) NOT NULL, -- ALLOW, BLOCK
    reason TEXT,
    severity VARCHAR(32) DEFAULT 'INFO',
    findings JSONB DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_mobile_events_device ON public.mobile_events (device_id);
CREATE INDEX IF NOT EXISTS ix_mobile_events_created_at ON public.mobile_events (created_at DESC);

CREATE TABLE IF NOT EXISTS public.discovery_scans (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    host_id VARCHAR(255) NOT NULL,
    scan_target VARCHAR(255),
    file_path TEXT NOT NULL,
    is_sensitive BOOLEAN NOT NULL DEFAULT FALSE,
    classification_tags JSONB DEFAULT '[]'::jsonb,
    findings JSONB DEFAULT '[]'::jsonb,
    scanned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_discovery_scans_host ON public.discovery_scans (host_id);
CREATE INDEX IF NOT EXISTS ix_discovery_scans_sensitive ON public.discovery_scans (is_sensitive);

CREATE TABLE IF NOT EXISTS public.data_classifications (
    id SERIAL PRIMARY KEY,
    asset_identifier TEXT NOT NULL,
    asset_type VARCHAR(64) NOT NULL DEFAULT 'FILE', -- FILE, EMAIL, PROMPT, IMAGE, TABLE
    hostname VARCHAR(255),
    data_class VARCHAR(50) NOT NULL, -- PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED, CRITICAL
    confidence DOUBLE PRECISION DEFAULT 1.0,
    tags JSONB DEFAULT '[]'::jsonb,
    frameworks JSONB DEFAULT '[]'::jsonb,
    classified_by VARCHAR(100) NOT NULL DEFAULT 'SYSTEM',
    classified_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_data_classifications_asset ON public.data_classifications (asset_identifier);
CREATE INDEX IF NOT EXISTS ix_data_classifications_class ON public.data_classifications (data_class);

CREATE TABLE IF NOT EXISTS public.data_lineage_events (
    id SERIAL PRIMARY KEY,
    correlation_id VARCHAR(255),
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    asset_name VARCHAR(512),
    source_location TEXT,
    destination_location TEXT,
    channel VARCHAR(100) NOT NULL,
    operation VARCHAR(64) NOT NULL, -- CREATED, COPIED, ARCHIVED, UPLOADED, EMAILED, PRINTED, SCREENSHOT, USB_TRANSFER
    actor VARCHAR(255),
    hostname VARCHAR(255),
    data_class VARCHAR(50),
    action_taken VARCHAR(50),
    metadata JSONB DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_data_lineage_correlation ON public.data_lineage_events (correlation_id);
CREATE INDEX IF NOT EXISTS ix_data_lineage_occurred_at ON public.data_lineage_events (occurred_at DESC);

CREATE TABLE IF NOT EXISTS public.ocr_scans (
    id SERIAL PRIMARY KEY,
    endpoint_event_id INTEGER REFERENCES public.endpoint_events(id) ON DELETE SET NULL,
    user_identifier VARCHAR(255) NOT NULL,
    image_name VARCHAR(512) NOT NULL,
    action VARCHAR(32) NOT NULL, -- ALLOW, BLOCK
    reason TEXT,
    detector VARCHAR(100) DEFAULT 'GEMINI_VISION',
    extracted_preview TEXT,
    findings JSONB DEFAULT '[]'::jsonb,
    scanned_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_ocr_scans_user ON public.ocr_scans (user_identifier);
CREATE INDEX IF NOT EXISTS ix_ocr_scans_scanned_at ON public.ocr_scans (scanned_at DESC);

CREATE TABLE IF NOT EXISTS public.edm_datasets (
    id SERIAL PRIMARY KEY,
    dataset_name VARCHAR(255) NOT NULL,
    file_name VARCHAR(512) NOT NULL,
    indexed_columns JSONB NOT NULL DEFAULT '[]'::jsonb,
    row_count INTEGER NOT NULL DEFAULT 0,
    hash_count INTEGER NOT NULL DEFAULT 0,
    uploaded_by VARCHAR(255),
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.edm_hashes (
    id BIGSERIAL PRIMARY KEY,
    dataset_id INTEGER NOT NULL REFERENCES public.edm_datasets(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL,
    column_name VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ix_edm_hashes_dataset_hash ON public.edm_hashes (dataset_id, token_hash);
CREATE INDEX IF NOT EXISTS ix_edm_hashes_token_hash ON public.edm_hashes (token_hash);

-- =============================================================================
-- 3. COMPLIANCE MATRIX & FRAMEWORK RULES (public)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.compliance_rules (
    id SERIAL PRIMARY KEY,
    rule_id VARCHAR(100) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    framework VARCHAR(100) NOT NULL, -- DPDP, GDPR, HIPAA, PCI-DSS, ISO27001, SOC2
    data_class VARCHAR(50) NOT NULL,
    regex_pattern TEXT,
    description TEXT,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_compliance_rules_framework ON public.compliance_rules (framework);

CREATE TABLE IF NOT EXISTS public.compliance_frameworks (
    framework_id SERIAL PRIMARY KEY,
    name VARCHAR(255) NOT NULL UNIQUE,
    version VARCHAR(64),
    description TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.compliance_controls (
    control_id SERIAL PRIMARY KEY,
    framework_id INTEGER NOT NULL REFERENCES public.compliance_frameworks(framework_id) ON DELETE CASCADE,
    policy_id INTEGER REFERENCES public.policies(id) ON DELETE SET NULL,
    control_code VARCHAR(100) NOT NULL,
    control_name VARCHAR(255) NOT NULL,
    description TEXT,
    severity VARCHAR(32) DEFAULT 'MEDIUM',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (framework_id, control_code)
);

CREATE TABLE IF NOT EXISTS public.compliance_assessments (
    assessment_id SERIAL PRIMARY KEY,
    control_id INTEGER NOT NULL REFERENCES public.compliance_controls(control_id) ON DELETE CASCADE,
    result VARCHAR(32) NOT NULL DEFAULT 'NOT_ASSESSED', -- PASS, FAIL, PARTIAL, NOT_ASSESSED
    assessor VARCHAR(255),
    notes TEXT,
    assessed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.compliance_evidence (
    evidence_id SERIAL PRIMARY KEY,
    assessment_id INTEGER NOT NULL REFERENCES public.compliance_assessments(assessment_id) ON DELETE CASCADE,
    evidence_type VARCHAR(64) NOT NULL DEFAULT 'POLICY_LOG',
    title VARCHAR(255) NOT NULL,
    description TEXT,
    source_ref VARCHAR(255),
    collected_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.compliance_audit_history (
    history_id SERIAL PRIMARY KEY,
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(100) NOT NULL,
    target_type VARCHAR(100) NOT NULL,
    target_id VARCHAR(100),
    description TEXT,
    "timestamp" TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_compliance_audit_history_ts ON public.compliance_audit_history ("timestamp" DESC);

-- =============================================================================
-- 4. SYSTEM INTEGRATIONS & SETTINGS (public)
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.integrations (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL UNIQUE,
    integration_type VARCHAR(64) NOT NULL, -- SIEM, EMAIL, CASB, MDM, AI_LLM, DATABASE
    provider VARCHAR(100),
    status VARCHAR(32) NOT NULL DEFAULT 'DISCONNECTED', -- CONNECTED, DISCONNECTED, ERROR
    endpoint_url TEXT,
    config JSONB DEFAULT '{}'::jsonb,
    last_sync_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.system_settings (
    setting_key VARCHAR(128) PRIMARY KEY,
    setting_value JSONB NOT NULL,
    category VARCHAR(64) NOT NULL DEFAULT 'GENERAL',
    description TEXT,
    updated_by VARCHAR(255),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =============================================================================
-- 5. SEPARATE SCHEMA FOR Aepttas-security/policies REPO (policy_engine)
--    Avoids table-name collision with public.policies
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS policy_engine;

CREATE TABLE IF NOT EXISTS policy_engine.policies (
    policy_id SERIAL PRIMARY KEY,
    rule_id VARCHAR(100) NOT NULL UNIQUE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    channel VARCHAR(100),
    data_class VARCHAR(50),
    action VARCHAR(50) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'MEDIUM',
    priority INTEGER NOT NULL DEFAULT 100,
    is_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_engine.policy_versions (
    version_id SERIAL PRIMARY KEY,
    policy_id INTEGER NOT NULL REFERENCES policy_engine.policies(policy_id) ON DELETE CASCADE,
    version_number INTEGER NOT NULL,
    snapshot JSONB NOT NULL,
    changed_by VARCHAR(255),
    change_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_engine.policy_conditions (
    condition_id SERIAL PRIMARY KEY,
    policy_id INTEGER NOT NULL REFERENCES policy_engine.policies(policy_id) ON DELETE CASCADE,
    field_name VARCHAR(100) NOT NULL,
    operator VARCHAR(32) NOT NULL,
    expected_value TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_engine.policy_exceptions (
    exception_id SERIAL PRIMARY KEY,
    policy_id INTEGER NOT NULL REFERENCES policy_engine.policies(policy_id) ON DELETE CASCADE,
    principal VARCHAR(255) NOT NULL,
    reason TEXT,
    expires_at TIMESTAMPTZ,
    created_by VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS policy_engine.policy_audit_log (
    audit_id SERIAL PRIMARY KEY,
    policy_id INTEGER REFERENCES policy_engine.policies(policy_id) ON DELETE SET NULL,
    actor VARCHAR(255),
    rule_id VARCHAR(100),
    outcome VARCHAR(64),
    channel VARCHAR(100),
    data_class VARCHAR(50),
    destination TEXT,
    risk_score DOUBLE PRECISION,
    explanation TEXT,
    event_timestamp TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_pe_policy_audit_log_ts ON policy_engine.policy_audit_log (event_timestamp DESC);

-- =============================================================================
-- 6. IDEMPOTENT SEED DATA (Compliance Frameworks, Integrations, Settings)
-- =============================================================================

INSERT INTO public.compliance_frameworks (name, version, description, status)
SELECT v.name, v.version, v.description, 'ACTIVE'
FROM (
    VALUES
        ('DPDP Act', '2023', 'India Digital Personal Data Protection Act'),
        ('GDPR', '2018', 'EU General Data Protection Regulation'),
        ('HIPAA', '1996', 'US Health Insurance Portability and Accountability Act'),
        ('PCI-DSS', '4.0', 'Payment Card Industry Data Security Standard')
) AS v(name, version, description)
WHERE NOT EXISTS (
    SELECT 1 FROM public.compliance_frameworks f WHERE f.name = v.name
);

INSERT INTO public.integrations (name, integration_type, provider, status, config)
SELECT v.name, v.integration_type, v.provider, v.status, v.config::jsonb
FROM (
    VALUES
        ('Neon Postgres', 'DATABASE', 'Neon', 'CONNECTED', '{"database": "neondb", "region": "aws-us-east-2"}'),
        ('Gemini AI Classifier', 'AI_LLM', 'Google Gemini', 'CONNECTED', '{"model": "gemini-2.0-flash"}'),
        ('SIEM File Logger', 'SIEM', 'Local JSONL', 'CONNECTED', '{"file": "dlp_events.jsonl"}'),
        ('Rust Endpoint Agent', 'MDM', 'AepttasShield Agent', 'CONNECTED', '{"sync_endpoint": "/api/v1/policies/sync"}')
) AS v(name, integration_type, provider, status, config)
WHERE NOT EXISTS (
    SELECT 1 FROM public.integrations i WHERE i.name = v.name
);

INSERT INTO public.system_settings (setting_key, setting_value, category, description)
SELECT v.setting_key, v.setting_value::jsonb, v.category, v.description
FROM (
    VALUES
        ('trusted_domains', '[]', 'CLOUD_CASB', 'Domains exempt from untrusted cloud upload blocking'),
        ('internal_domains', '[]', 'EMAIL_DLP', 'Internal email domains allowed without external DLP quarantine'),
        ('authorized_recipients', '[]', 'EMAIL_DLP', 'External partner emails authorized to receive sensitive content'),
        ('managed_apps', '[]', 'MOBILE_MDM', 'Corporate managed Android applications')
) AS v(setting_key, setting_value, category, description)
WHERE NOT EXISTS (
    SELECT 1 FROM public.system_settings s WHERE s.setting_key = v.setting_key
);
