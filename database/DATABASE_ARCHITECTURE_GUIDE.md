# AepttasShield Enterprise DLP — Database Architecture Guide (Neon PostgreSQL)

## 1. Overview: Are all tables in one schema?
Almost — your live Neon database (`neondb`, project `misty-dew-84353100`, branch `production`, Postgres 18) has **44 tables across 2 schemas**:
- **`public` schema (39 tables):** All core Intelligence DLP tables, Rust Endpoint Agent tables, every module page, Compliance Matrix, Integrations, Settings, Auth/RBAC, Audit Logs, and Notifications.
- **`policy_engine` schema (5 tables):** The separate `Aepttas-security/policies` repository is isolated here because both apps define a `policies` table with different columns. Putting them in separate schemas prevents collisions.

## 2. End-to-End Data Flow
```
Rust Endpoint Agent / Frontend Dashboard
          │  (POST /api/v1/events, /genai/*, /email/*, /cloud/*, /mobile/*, /discovery/*, /ocr/*, /edm/*)
          ▼
End_point_madhan/backend (FastAPI, port 8000)
          ├──► Saves directly to Neon Postgres (`public.*` via psycopg2 pool)
          │      • endpoint_agents, endpoint_events, usb_device_events, data_lineage_events
          │      • genai_evaluations, email_evaluations, cloud_evaluations, mobile_events
          │      • discovery_scans, data_classifications, ocr_scans, edm_datasets, edm_hashes
          │      • auth_accounts, auth_sessions, auth_api_keys, audit_logs, notifications
          │      • compliance_*, integrations, system_settings, endpoint_policy_rules
          │
          └──► Forwards `/api/v1/events` batches to Intelligence Backend (POST /ingest/events)
                        │
                        ▼
AepttasShield-Intelligence-DLP-Backend (FastAPI, port 8001)
          ├──► Deduplicates using `dlp_events.external_event_id` (and `ingested_events`)
          ├──► Auto-creates `users` and `devices` if missing
          ├──► Matches active `policies`
          ├──► Computes Risk Score (`risk_scores`, `risk_factors`, `risk_alerts`, `incidents`)
          └──► Runs UEBA (`behavior_profiles`, `behavior_anomalies`, `ueba_alerts`)
```

## 3. Complete Table Map (44 Tables)

| Area / Page | Schema | Tables |
| --- | --- | --- |
| **Core Identity & Devices** | `public` | `users`, `devices` |
| **Events & Incidents** | `public` | `dlp_events`, `ingested_events`, `incidents`, `policies` |
| **Risk Analytics** | `public` | `risk_scores`, `risk_factors`, `risk_alerts` |
| **UEBA** | `public` | `behavior_profiles`, `behavior_anomalies`, `ueba_alerts` |
| **Rust Endpoint Agent & Endpoints** | `public` | `endpoint_agents`, `endpoint_events`, `usb_device_events`, `endpoint_policy_rules` |
| **DLP Modules** | `public` | `genai_evaluations`, `email_evaluations`, `cloud_evaluations`, `mobile_events`, `discovery_scans`, `data_classifications`, `data_lineage_events`, `ocr_scans`, `edm_datasets`, `edm_hashes` |
| **Compliance Matrix & Rules** | `public` | `compliance_rules`, `compliance_frameworks`, `compliance_controls`, `compliance_assessments`, `compliance_evidence`, `compliance_audit_history` |
| **Auth, RBAC & Audit** | `public` | `auth_accounts`, `auth_sessions`, `auth_api_keys`, `audit_logs`, `notifications` |
| **Integrations & Settings** | `public` | `integrations`, `system_settings` |
| **Policy Engine Repo (isolated)** | `policy_engine` | `policies`, `policy_versions`, `policy_conditions`, `policy_exceptions`, `policy_audit_log` |

## 4. SQL Execution Order (fresh DB)
1. [01_core_intelligence_schema.sql](01_core_intelligence_schema.sql) — 12 core Intelligence tables + 6 default policies
2. [02_full_platform_schema.sql](02_full_platform_schema.sql) — 22 module/agent/compliance/settings tables + 5 `policy_engine` tables + seed data
3. [03_auth_and_audit_schema.sql](03_auth_and_audit_schema.sql) — 5 Auth/RBAC/Audit/Notification tables

All three scripts are **idempotent** (`IF NOT EXISTS` + `WHERE NOT EXISTS`) and safe to re-run.

## 5. Production Readiness Gap & Estimate
- **Already done:** Live Neon schema (44 tables), DB pooling & persistence layer, Auth/RBAC (`scrypt` + hashed session tokens), full CRUD APIs across modules, Rust agent telemetry tables, endpoint → Intelligence ingest bridge.
- **Remaining before production:**
  1. Wire `End_point_madhan/frontend` pages to live DB endpoints & Auth login flow.
  2. Add JWT/session auth enforcement on Intelligence `/risk/*` & `/ueba/*` routes and remove legacy hardcoded `API_KEY` fallback.
  3. Restore/verify `agent/src/policy/mod.rs` and complete end-to-end Rust agent testing on real Windows endpoints.
  4. Migrate from deprecated `google-generativeai` to `google-genai`.
  5. Rate limiting, backups, structured monitoring, and full load/security QA.
