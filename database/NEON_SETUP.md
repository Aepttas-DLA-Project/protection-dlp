# Neon & Backend Integration Setup

## 1. Security first
1. **Reset your Neon database password** in the Neon Console (since it was pasted in chat) and update it anywhere it is stored locally (including `End_point_madhan/backend/.env` if it still holds the old value).
2. **Generate a shared ingest API key** for endpoint-to-Intelligence forwarding (e.g., `python -c "import secrets; print(secrets.token_urlsafe(32))"`).

## 2. Neon project details (verified via Neon CLI)
- Organization: `Madhan` (`org-royal-haze-06103257`) — note you also have an empty org `dlp` (`org-dark-rice-99916081`)
- Project: `my-neon-project` (`misty-dew-84353100`), Postgres 18, region `aws-us-east-2`
- Default branch: `production` (`br-soft-glitter-bnb4irin`)
- Compute endpoint: `ep-misty-dew-bn1ie478` (`read_write`, `active`)
- Database / role: `neondb` / `neondb_owner`
- Data API (not required for these SQLAlchemy backends): `active` on schema `public`

## 3. Why the schema was not pushed automatically from this session
`neon.tech`, `console.neon.tech`, and `mcp.neon.tech` resolve normally, so the Neon CLI and MCP setup succeeded. However, the current Wi-Fi DNS resolver (`172.20.10.1`) returns `RCODE_REFUSED` for `aws.neon.tech` (`ep-misty-dew-bn1ie478-pooler.c-10.us-east-2.aws.neon.tech`, direct endpoint, and `apirest` URL). Public resolvers (`1.1.1.1` / `8.8.8.8`) resolve it normally.

Once you switch networks or set DNS to `1.1.1.1` / `8.8.8.8` in your OS/router settings, direct connections work. Alternatively, paste [sql/schema.sql](sql/schema.sql) into the Neon Console **SQL Editor** to create all 11 tables, indexes, and the 6 default policies immediately.

## 4. Configure & run the Intelligence DLP backend (port 8001)
1. Copy `.env.example` to `.env`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Set in `.env`:
   ```env
   DATABASE_URL=postgresql://neondb_owner:<NEW_PASSWORD>@ep-misty-dew-bn1ie478-pooler.c-10.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require
   INGEST_API_KEY=<YOUR_SHARED_INGEST_KEY>
   ```
   Standard `postgres://` and `postgresql://` URLs are normalized to `postgresql+psycopg2://` automatically in `app/core/database.py`.
3. Create a venv, install dependencies, and start the API:
   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   uvicorn app.main:app --reload --port 8001
   ```
   On startup the app creates any missing tables, applies idempotent additive migrations (including `behavior_anomalies` correlation columns and `dlp_events.external_event_id`), and seeds the 6 default policies. Example devices are seeded only if a user already exists.
4. Verify:
   - `http://127.0.0.1:8001/test-db`
   - `http://127.0.0.1:8001/docs`
   - `http://127.0.0.1:8001/risk/summary`
   - `http://127.0.0.1:8001/ueba/summary`

## 5. Configure & run the Endpoint backend (port 8000)
1. In `End_point_madhan/backend/.env` (see `.env.example`), add:
   ```env
   INTELLIGENCE_BACKEND_URL=http://127.0.0.1:8001
   INTELLIGENCE_INGEST_API_KEY=<SAME_SHARED_INGEST_KEY>
   ```
2. Install the updated dependencies (`python-multipart` and `httpx` were added to `requirements.txt`):
   ```powershell
   cd ..\End_point_madhan\backend
   .\.venv\Scripts\Activate.ps1
   python -m pip install -r requirements.txt
   uvicorn app.main:app --reload --port 8000
   ```
3. Flow: `agent -> POST http://127.0.0.1:8000/api/v1/events -> POST http://127.0.0.1:8001/ingest/events -> Neon (dlp_events, incidents, risk_scores, risk_factors, risk_alerts, behavior_profiles, behavior_anomalies, ueba_alerts)`

Re-sending the same `event_id` returns `deduplicated: true` without creating duplicate rows.

## 6. Known caveats & items intentionally left out
- **Authentication**: `POST /ingest/events` requires `X-API-Key` (fails closed with HTTP `503` if `INGEST_API_KEY` is unset). Existing `/risk/*` and `/ueba/*` endpoints do **not** enforce auth yet. `End_point_madhan/backend/app/api/events.py` reads `API_KEY` from the environment, with the legacy hardcoded fallback kept for local compatibility.
- **Module routes**: Only `POST /api/v1/events` forwards automatically. Module-specific `/evaluate_*` endpoints in `End_point_madhan` still write only to in-memory `EVENT_STORE`.
- **Risk weight / identity**: A first-time blocked copy of restricted data to USB during business hours scores ~51 (`MEDIUM`) under the current rulebook weights. Hostname is used as the username unless `metadata.username` is provided.
- **`policies` repo**: `Aepttas-security/policies` is a separate FastAPI app whose `policies` table has incompatible columns with this backend's `policies` table. Do **not** load both into `public`; use a separate schema (e.g., `policy_engine`) if you put it on the same Neon DB later.
- **Node/S3 packages**: `@aws-sdk/client-s3` and `@aws-sdk/s3-request-presigner` in `e:\DlP\package.json` are unused by these Python backends.
- **Neon agent tooling**: CLI (`neon` 9.23.0), global Antigravity skills, and the Antigravity MCP config (`https://mcp.neon.tech/mcp?projectId=misty-dew-84353100`, OAuth) are configured. Restart your agent/IDE session to load the new skills and MCP server.
