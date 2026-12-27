-- AepttasShield Intelligence DLP Backend - PostgreSQL / Neon Schema
-- Matches SQLAlchemy models in app/models/* 1:1 (including external_event_id
-- for idempotent ingestion from End_point_madhan).
--
-- Note: Do NOT load the separate Aepttas-security/policies repo into the same
-- `public` schema — both define a `policies` table with incompatible columns.
-- If you later share this Neon database with that repo, put it in its own
-- schema (e.g. `CREATE SCHEMA IF NOT EXISTS policy_engine;`).

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username VARCHAR NOT NULL UNIQUE,
    role VARCHAR NOT NULL,
    department VARCHAR,
    current_risk_score DOUBLE PRECISION DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ix_users_id ON users (id);

CREATE TABLE IF NOT EXISTS devices (
    id SERIAL PRIMARY KEY,
    device_name VARCHAR NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    device_type VARCHAR,
    trust_level VARCHAR DEFAULT 'UNKNOWN',
    is_managed BOOLEAN DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS ix_devices_id ON devices (id);

CREATE TABLE IF NOT EXISTS policies (
    id SERIAL PRIMARY KEY,
    policy_name VARCHAR NOT NULL,
    data_classification VARCHAR NOT NULL,
    channel VARCHAR NOT NULL,
    destination_type VARCHAR,
    severity VARCHAR,
    action VARCHAR NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    priority INTEGER NOT NULL DEFAULT 100,
    minimum_risk_score DOUBLE PRECISION DEFAULT 0,
    minimum_volume DOUBLE PRECISION DEFAULT 0,
    required_device_trust VARCHAR,
    description VARCHAR
);
CREATE INDEX IF NOT EXISTS ix_policies_id ON policies (id);

CREATE TABLE IF NOT EXISTS dlp_events (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    device_id INTEGER REFERENCES devices(id),
    policy_id INTEGER REFERENCES policies(id),
    event_type VARCHAR NOT NULL,
    data_classification VARCHAR NOT NULL,
    channel VARCHAR NOT NULL,
    destination VARCHAR,
    volume DOUBLE PRECISION DEFAULT 0,
    severity VARCHAR,
    action_taken VARCHAR,
    timestamp TIMESTAMPTZ DEFAULT now(),
    external_event_id VARCHAR(255)
);
CREATE INDEX IF NOT EXISTS ix_dlp_events_id ON dlp_events (id);
CREATE UNIQUE INDEX IF NOT EXISTS ix_dlp_events_external_event_id ON dlp_events (external_event_id);

CREATE TABLE IF NOT EXISTS public.ingested_events (
    event_id VARCHAR(100) NOT NULL PRIMARY KEY,
    dlp_event_id INTEGER NOT NULL REFERENCES public.dlp_events(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS incidents (
    id SERIAL PRIMARY KEY,
    event_id INTEGER REFERENCES dlp_events(id),
    user_id INTEGER REFERENCES users(id),
    title VARCHAR NOT NULL,
    severity VARCHAR,
    risk_score DOUBLE PRECISION,
    description TEXT,
    status VARCHAR DEFAULT 'OPEN',
    created_at TIMESTAMPTZ DEFAULT now(),
    resolved_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS ix_incidents_id ON incidents (id);

CREATE TABLE IF NOT EXISTS risk_scores (
    id SERIAL PRIMARY KEY,
    incident_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    department VARCHAR(100),
    data_type VARCHAR(100),
    classification VARCHAR(50),
    detection_rule VARCHAR(255),
    action VARCHAR(50),
    channel VARCHAR(100),
    destination VARCHAR(100),
    severity VARCHAR(50),
    number_of_violations INTEGER NOT NULL DEFAULT 0,
    previous_violations INTEGER NOT NULL DEFAULT 0,
    data_sensitivity_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    destination_trust_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    user_risk_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    device_trust_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    behaviour_anomaly_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    transfer_volume_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    channel_risk_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    severity_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    frequency_risk_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    total_risk_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    risk_level VARCHAR(20) NOT NULL,
    risk_action VARCHAR(100),
    risk_reason TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_risk_scores_id ON risk_scores (id);
CREATE INDEX IF NOT EXISTS ix_risk_scores_incident_id ON risk_scores (incident_id);
CREATE INDEX IF NOT EXISTS ix_risk_scores_user_id ON risk_scores (user_id);
CREATE INDEX IF NOT EXISTS ix_risk_scores_department ON risk_scores (department);
CREATE INDEX IF NOT EXISTS ix_risk_scores_total_risk_score ON risk_scores (total_risk_score);
CREATE INDEX IF NOT EXISTS ix_risk_scores_risk_level ON risk_scores (risk_level);
CREATE INDEX IF NOT EXISTS ix_risk_scores_created_at ON risk_scores (created_at);

CREATE TABLE IF NOT EXISTS risk_factors (
    id SERIAL PRIMARY KEY,
    risk_score_id INTEGER NOT NULL REFERENCES risk_scores(id) ON DELETE CASCADE,
    factor_name VARCHAR(100) NOT NULL,
    factor_value VARCHAR(255),
    factor_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    weight DOUBLE PRECISION NOT NULL DEFAULT 1,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_risk_factors_risk_score_id ON risk_factors (risk_score_id);

CREATE TABLE IF NOT EXISTS risk_alerts (
    id SERIAL PRIMARY KEY,
    risk_score_id INTEGER NOT NULL REFERENCES risk_scores(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL,
    alert_type VARCHAR(100) NOT NULL,
    message TEXT NOT NULL,
    severity VARCHAR(20) NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'OPEN',
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_risk_alerts_risk_score_id ON risk_alerts (risk_score_id);
CREATE INDEX IF NOT EXISTS ix_risk_alerts_user_id ON risk_alerts (user_id);
CREATE INDEX IF NOT EXISTS ix_risk_alerts_created_at ON risk_alerts (created_at);

CREATE TABLE IF NOT EXISTS behavior_profiles (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL UNIQUE,
    average_volume DOUBLE PRECISION DEFAULT 0,
    normal_start_hour INTEGER DEFAULT 9,
    normal_end_hour INTEGER DEFAULT 18,
    average_events_per_day DOUBLE PRECISION DEFAULT 0,
    common_channel VARCHAR,
    common_destination VARCHAR,
    common_data_classification VARCHAR,
    baseline_event_count INTEGER DEFAULT 0,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_behavior_profiles_id ON behavior_profiles (id);
CREATE UNIQUE INDEX IF NOT EXISTS ix_behavior_profiles_user_id ON behavior_profiles (user_id);

CREATE TABLE IF NOT EXISTS behavior_anomalies (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    event_id INTEGER REFERENCES dlp_events(id),
    anomaly_type VARCHAR NOT NULL,
    anomaly_score DOUBLE PRECISION DEFAULT 0,
    severity VARCHAR DEFAULT 'LOW',
    reason TEXT,
    correlation_id VARCHAR(100),
    related_event_ids TEXT,
    correlation_window_minutes INTEGER,
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_behavior_anomalies_id ON behavior_anomalies (id);
CREATE INDEX IF NOT EXISTS ix_behavior_anomalies_user_id ON behavior_anomalies (user_id);
CREATE INDEX IF NOT EXISTS ix_behavior_anomalies_event_id ON behavior_anomalies (event_id);
CREATE INDEX IF NOT EXISTS ix_behavior_anomalies_correlation_id ON behavior_anomalies (correlation_id);
CREATE INDEX IF NOT EXISTS ix_behavior_anomalies_detected_at ON behavior_anomalies (detected_at);

CREATE TABLE IF NOT EXISTS ueba_alerts (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    anomaly_id INTEGER REFERENCES behavior_anomalies(id),
    alert_type VARCHAR NOT NULL,
    severity VARCHAR DEFAULT 'MEDIUM',
    risk_score DOUBLE PRECISION DEFAULT 0,
    message TEXT,
    status VARCHAR DEFAULT 'OPEN',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS ix_ueba_alerts_id ON ueba_alerts (id);
CREATE INDEX IF NOT EXISTS ix_ueba_alerts_user_id ON ueba_alerts (user_id);
CREATE INDEX IF NOT EXISTS ix_ueba_alerts_anomaly_id ON ueba_alerts (anomaly_id);
CREATE INDEX IF NOT EXISTS ix_ueba_alerts_created_at ON ueba_alerts (created_at);

-- Default policies (idempotent seed matching app/main.py on_startup).
-- Devices are NOT seeded until a user exists (created automatically on ingest).
INSERT INTO policies (
    policy_name, data_classification, channel, destination_type,
    severity, action, priority, is_active, minimum_volume, description
)
SELECT
    v.policy_name, v.data_classification, v.channel, v.destination_type,
    v.severity, v.action, v.priority, TRUE, v.minimum_volume, v.description
FROM (
    VALUES
        (
            'Critical Data Exfiltration Prevention', 'CRITICAL', '*', '*',
            'CRITICAL', 'BLOCK', 1, 0.0,
            'Block any unauthorized transfer of critical classified data.'
        ),
        (
            'Removable Media Restricted Data Block', 'RESTRICTED', 'usb', 'external',
            'HIGH', 'BLOCK', 5, 0.0,
            'Block transfer of restricted datasets to USB/removable media.'
        ),
        (
            'External Cloud Upload Restriction', 'RESTRICTED', 'cloud_upload', 'external',
            'HIGH', 'BLOCK', 10, 0.0,
            'Block restricted data upload to external cloud destinations.'
        ),
        (
            'Confidential Data External Email Warning', 'CONFIDENTIAL', 'corporate_email', 'external',
            'MEDIUM', 'WARN', 20, 0.0,
            'Warn when confidential information is sent to external email addresses.'
        ),
        (
            'High Volume Data Transfer Policy', '*', '*', '*',
            'HIGH', 'JUSTIFY', 30, 500.0,
            'Require employee justification for high volume data transfers (>500MB).'
        ),
        (
            'Internal Operational Flow Monitoring', 'INTERNAL', 'internal_application', 'internal',
            'LOW', 'MONITOR', 100, 0.0,
            'Monitor normal internal application data movements.'
        )
) AS v(
    policy_name, data_classification, channel, destination_type,
    severity, action, priority, minimum_volume, description
)
WHERE NOT EXISTS (
    SELECT 1 FROM policies p WHERE p.policy_name = v.policy_name
);
