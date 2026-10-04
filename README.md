<div align="center">

<h1>🛡️ AepttasShield — Enterprise DLP Platform</h1>

<p><strong>Full-spectrum, open-source Data Loss Prevention.<br/>
Clone it. Configure it. Run it. Everything works out of the box.</strong></p>

<p>
  <img src="https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white"/>
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white"/>
  <img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white"/>
  <img src="https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white"/>
  <img src="https://img.shields.io/badge/Gemini_AI-4285F4?style=for-the-badge&logo=google&logoColor=white"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge"/>
</p>

<p>
  <img src="https://img.shields.io/badge/GDPR-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/HIPAA-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/PCI--DSS-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/DPDP-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/ISO27001-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/SAMA-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/SOX-%E2%9C%85-blue?style=flat-square"/>
</p>

</div>

---

## 🎁 About This Project

**AepttasShield** is a free, open-source **Enterprise Data Loss Prevention (DLP)** platform, gifted to the global security community by **Aepttas DLA**.

We built a production-grade, full-spectrum DLP system covering **10 distinct data leakage channels** and we're open-sourcing every line of code so any organization can protect their sensitive data.

> *"Security should not be a privilege of the few. We built it. Now it belongs to everyone."*

---

## 📦 What's Included In This Repo

| Component | Language | Status |
|---|---|---|
| Rust Endpoint Agent (source) | Rust | ✅ Full source code |
| Pre-built `bin/agent.exe` | Binary | ✅ Run without installing Rust |
| Python FastAPI Backend (10 modules) | Python | ✅ Full source code |
| 151+ Compliance Rules | JSON | ✅ Included in `compliance_rules.json` |
| Full Test Suite | Python | ✅ 8 test files |
| Config & Launcher Scripts | TOML/PS1 | ✅ Ready to use |
| MIT License | — | ✅ Free to use commercially |

---

## ✅ Does It Work When I Clone It?

**Yes — completely.** Here is exactly what each component needs:

| Component | What It Needs | Provided? |
|---|---|---|
| Rust Agent | `config/agent.toml` (relative path — auto-found) | ✅ Included |
| Policy DB | SQLite — **auto-created** on first run | ✅ Auto |
| Backend | `pip install -r requirements.txt` | ✅ Included |
| 151+ Rules | `compliance_rules.json` | ✅ Included |
| OCR | Tesseract (optional) | ⚙️ Install separately if needed |
| AI/Gemini | `GEMINI_API_KEY` in `.env` (optional) | ⚙️ Works without it |
| Database | SQLite embedded — zero external DB needed | ✅ Auto |

---

## 🚀 Full Setup Guide — Step by Step

### ─── STEP 0: Clone the Repository ───

```powershell
git clone https://github.com/Aepttas-DLA-Project/enterprise-dlp.git
cd enterprise-dlp
```

---

### ─── STEP 1: Set Up the Python Backend ───

```powershell
cd backend

# Create virtual environment
python -m venv .venv

# Activate it
.\.venv\Scripts\Activate.ps1

# Install all dependencies
pip install -r requirements.txt
```

**What gets installed (`requirements.txt`):**

| Package | Version | Purpose |
|---|---|---|
| `fastapi` | ≥0.111.0 | Web framework for all 10 API modules |
| `uvicorn` | ≥0.30.1 | ASGI server to run FastAPI |
| `pydantic` | ≥2.7.4 | Data validation & schema enforcement |
| `google-generativeai` | ≥0.8.2 | Gemini AI integration (GenAI Guard + OCR) |
| `python-dotenv` | ≥1.0.1 | Load `.env` file for secrets |

---

### ─── STEP 2: Configure Environment Variables (Optional but Recommended) ───

Create a file `backend/.env`:

```env
# ── Gemini AI (for GenAI Guard + AI-powered OCR) ──────────────────────────
# Get free key at: https://aistudio.google.com/apikey
GEMINI_API_KEY=your_gemini_api_key_here

# ── Cloud/CASB Trusted Domains ─────────────────────────────────────────────
TRUSTED_DOMAINS=yourcompany.com,partner.org

# ── Email DLP Internal Domains ─────────────────────────────────────────────
INTERNAL_DOMAINS=yourcompany.com

# ── Authorized Email Recipients ────────────────────────────────────────────
AUTHORIZED_RECIPIENTS=legal@yourcompany.com,ciso@yourcompany.com

# ── Mobile Managed Apps ────────────────────────────────────────────────────
MANAGED_APPS=Slack,Teams,Outlook
```

> **Without `GEMINI_API_KEY`:** The system works fully using regex-based detection (151+ rules). Gemini is only used as an optional AI layer on top.

---

### ─── STEP 3: Start the Backend ───

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload --port 8000
```

**Verify it's running:**
```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"
# Expected: { "status": "healthy" }
```

**Auto-generated Swagger UI (interactive API docs):**
```
http://127.0.0.1:8000/docs
```

---

### ─── STEP 4: Configure the Rust Agent ───

Edit `config/agent.toml` — this is the **only file you need to change**:

```toml
[agent]
enabled = true               # Master on/off switch for the entire agent

[file_monitor]
enabled = true
paths = [
    "C:\\Users\\YourName\\Documents",
    "C:\\Users\\YourName\\Desktop",
    "C:\\Sensitive\\Data"
]
# Add any directories you want to monitor for file activity

[usb_monitor]
enabled = true               # Monitor USB device plug/unplug events

[clipboard_monitor]
enabled = true               # Capture clipboard text (50-char preview only)

[logging]
level = "info"               # Options: trace | debug | info | warn | error

[queue]
spool_file = "events.jsonl"  # Local file buffer when backend is unreachable

[backend]
url     = "http://127.0.0.1:8000"              # Your backend URL
api_key = "aepttas-shield-secret-internship-key"  # Must match backend API key
```

> ⚠️ **Important**: The `api_key` here must match the `API_KEY` value in `backend/app/api/events.py`. Change both to the same secret string in production.

---

### ─── STEP 5: Run the Rust Agent ───

#### Option A — Pre-built Binary (No Rust Required)

```powershell
# Run from the project ROOT directory (so config/ is found correctly)
cd "C:\path\to\enterprise-dlp"
.\bin\agent.exe
```

**What you'll see in the console:**
```
INFO AepttasShield Endpoint Agent starting up...
INFO [DetectionEngine] Loaded 151 compliance templates
INFO File Monitor started on: C:\Users\YourName\Documents
INFO USB Monitor started
INFO Clipboard Monitor started
INFO Print Monitor started
INFO Screenshot Monitor started
INFO Running in console mode (not under SCM)
INFO Starting service loop...
```

#### Option B — Install as Windows Background Service (Runs on Every Boot)

```powershell
# Run PowerShell as Administrator
cd "C:\path\to\enterprise-dlp\agent"
.\install.ps1
```

The installer will:
1. Auto-detect `bin\agent.exe` (or `target\release\agent.exe` if you compiled)
2. Register it with Windows Service Control Manager (SCM)
3. Set `StartupType = Automatic` (starts on every Windows boot)
4. Start the service immediately

**Manage the service:**
```powershell
# Check status
Get-Service -Name AepttasShield

# Stop the agent
Stop-Service -Name AepttasShield

# Start the agent
Start-Service -Name AepttasShield

# Remove the service entirely
Stop-Service -Name AepttasShield
sc.exe delete AepttasShield

# View in Windows UI
services.msc    # Look for "AepttasShield Endpoint Agent"
```

#### Option C — Build from Source (Requires Rust)

```powershell
# Install Rust first: https://rustup.rs
# Install Visual Studio Build Tools 2019+: https://visualstudio.microsoft.com/visual-cpp-build-tools/

cd agent

# Debug build (faster compile, larger binary)
cargo build

# Production build (optimized, smaller binary)
cargo build --release

# Run debug build
.\target\debug\agent.exe

# Run release build
.\target\release\agent.exe
```

**Rust dependencies (from `Cargo.toml`):**

| Crate | Purpose |
|---|---|
| `tokio` | Async runtime |
| `serde` + `serde_json` | JSON serialization of events |
| `tracing` + `tracing-subscriber` | Structured logging |
| `tracing-appender` | Log file appender |
| `config` | Reads `agent.toml` configuration |
| `windows-service` | Windows SCM service registration |
| `reqwest` (blocking + json) | HTTP client to POST events to backend |
| `notify` | Cross-platform file system watcher |
| `chrono` | Timestamps on all events |
| `uuid` | Unique event IDs (UUIDv4) |
| `lazy_static` | Static global event channel |
| `hostname` | Gets machine hostname for event metadata |
| `rusqlite` (bundled) | **Embedded SQLite** — local policy DB, zero external DB needed |
| `regex` | Policy pattern matching |
| `windows` crate | Native Win32 APIs: USB, Clipboard, Print, Screenshot |

**Windows APIs used by the agent:**

| Win32 API | Used For |
|---|---|
| `ReadDirectoryChangesW` | File system monitoring |
| `cfgmgr32.dll` | USB hardware Manufacturer + Friendly Name |
| `AddClipboardFormatListener` + `WM_CLIPBOARDUPDATE` | Clipboard monitoring |
| `OpenPrinter` / `EnumJobs` | Print job monitoring |
| Windows SCM (`CreateService`) | Background service registration |
| `GetComputerNameExW` | Machine hostname |

---

### ─── STEP 6: One-Click Launch (All Together) ───

```powershell
# From the project root — starts Backend + Agent simultaneously
.\start_aepttas_shield.ps1
```

This script:
1. Creates `.venv` if it doesn't exist, installs requirements
2. Starts the **FastAPI backend** in a minimized window
3. Waits for backend health check to pass
4. Starts the **Rust agent** in a visible window
5. Prints all URLs

---

## 🔌 Complete API Reference

### 🔐 Authentication (Required on ALL endpoints)

```http
X-API-Key: aepttas-shield-secret-internship-key
```

Default key is set in `backend/app/api/events.py` line 13:
```python
API_KEY = "aepttas-shield-secret-internship-key"
```
**Change this in production.**

---

### 1️⃣ Core Event API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/health` | ❌ None | Backend health check |
| `POST` | `/api/v1/events` | ✅ Yes | Ingest events from Rust agent |
| `GET` | `/api/v1/events` | ✅ Yes | Retrieve all stored events (last 1000) |
| `GET` | `/api/v1/stats` | ✅ Yes | Dashboard statistics |

**POST `/api/v1/events` — Example payload:**
```json
[
  {
    "event_id": "550e8400-e29b-41d4-a716-446655440000",
    "timestamp": "2026-10-04T15:00:00Z",
    "event_type": "FILE_TRANSFER_TO_USB",
    "severity": "HIGH",
    "hostname": "DESKTOP-ABC123",
    "process_name": "explorer.exe",
    "source_path": "C:\\Users\\john\\Documents\\salary.xlsx",
    "drive_letter": "E:\\"
  }
]
```

**GET `/api/v1/stats` — Response:**
```json
{
  "posture": 84,
  "protected_endpoints": 3,
  "active_incidents": 8,
  "genai_blocks": 2,
  "risk_distribution": [1, 7, 12, 45]
}
```

---

### 2️⃣ Email DLP API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/email/evaluate_email` | ✅ Yes | Analyze email for DLP violations |

**Request:**
```json
{
  "sender": "alice@company.com",
  "recipients": ["external@gmail.com"],
  "subject": "Q4 Financial Report",
  "body_text": "Please find the attached confidential report.",
  "attachment_texts": ["SSN: 987-65-4321, Credit Card: 4532-1234-5678-9012"]
}
```

**Response:**
```json
{
  "action": "QUARANTINE",
  "reason": "Attachment contains PII: SSN + Credit Card",
  "findings": [...]
}
```

**Actions returned:** `ALLOW` | `QUARANTINE` | `STRIP_ATTACHMENT`

---

### 3️⃣ Cloud / CASB API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/cloud/evaluate_upload` | ✅ Yes | Evaluate a cloud upload for violations |

**Request:**
```json
{
  "user_id": "john.doe@company.com",
  "destination_url": "https://drive.google.com/upload",
  "file_name": "customer_export.csv",
  "extracted_text": "Customer ID, Name, SSN, Credit Card..."
}
```

**Response:**
```json
{
  "action": "BLOCK",
  "reason": "File contains RESTRICTED data — SSN detected",
  "remediation": "Public link revoked automatically"
}
```

---

### 4️⃣ Mobile / CASB API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/mobile/evaluate_event` | ✅ Yes | Evaluate mobile clipboard/OCR event |

**Request:**
```json
{
  "device_id": "iPhone-ABCD1234",
  "event_type": "CLIPBOARD_PASTE",
  "app_source": "Outlook",
  "app_destination": "WhatsApp",
  "extracted_text": "Meeting notes: project codename CONFIDENTIAL..."
}
```

---

### 5️⃣ OCR API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/ocr/process_image` | ✅ Yes | Extract text from image and scan for violations |

**Request:**
```json
{
  "user_id": "analyst@company.com",
  "image_name": "screenshot.png",
  "base64_image": "<base64-encoded image data>"
}
```

**Response:**
```json
{
  "action": "BLOCK",
  "extracted_text": "SSN: 123-45-6789 found in screenshot",
  "findings": [...],
  "reason": "Sensitive data detected in image OCR scan."
}
```

> **With `GEMINI_API_KEY`**: Uses Gemini Vision for real OCR text extraction from images.
> **Without it**: Falls back to base64-decoded text scanning.

---

### 6️⃣ GenAI / LLM Guard API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/genai/evaluate_prompt` | ✅ Yes | Inspect AI prompt before it reaches LLM |
| `POST` | `/api/v1/genai/events` | ✅ Yes | Ingest GenAI events from other systems |
| `GET` | `/api/v1/genai/events` | ✅ Yes | Retrieve GenAI-specific events |

**Request:**
```json
{
  "user_id": "analyst@company.com",
  "application": "Google Chrome",
  "destination_ai": "ChatGPT",
  "prompt_text": "Summarize this customer: SSN 987-65-4321, CC 4532-1234-5678-9012"
}
```

**Response (when sensitive data found):**
```json
{
  "action": "REDACT",
  "reason": "Prompt scrubbed by PCI-001: Contains Credit Card",
  "findings": [...],
  "scrubbed_prompt": "Summarize this customer: SSN [REDACTED_SSN_DETECTOR], CC [REDACTED_PCI_DETECTOR]\n\n[System Note: Sensitive data was redacted by AepttasShield DLP]"
}
```

**Actions returned:** `ALLOW` | `REDACT`

---

### 7️⃣ UEBA API (User & Entity Behavior Analytics)

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/ueba/analyze` | ✅ Yes | Analyze user behavior for anomalies |
| `GET` | `/api/v1/ueba/risk_scores` | ✅ Yes | Get all user risk scores |

**Request:**
```json
{
  "user_id": "john.doe@company.com",
  "events": [...]
}
```

**Detects:** Channel chaining, after-hours activity, bulk downloads, unusual destinations.

---

### 8️⃣ Data Discovery API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/discovery/scan` | ✅ Yes | Classify data at rest |

**Request:**
```json
{
  "file_path": "C:\\Shared\\HR\\employees.csv",
  "content": "Name, DOB, Aadhaar, PAN, Salary..."
}
```

**Response:**
```json
{
  "classification": "RESTRICTED",
  "frameworks": ["DPDP", "GDPR", "HIPAA"],
  "findings": [...]
}
```

---

### 9️⃣ EDM (Exact Data Match) API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `POST` | `/api/v1/edm/match` | ✅ Yes | Check if content matches indexed records |
| `GET` | `/api/v1/edm/index` | ✅ Yes | View indexed fingerprints |

---

### 🔟 Policies API

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| `GET` | `/api/v1/policies/sync` | ✅ Yes | Sync all 151+ active compliance rules to agent |

---

## 🧪 Run the Full Test Suite

```powershell
cd backend
.\.venv\Scripts\Activate.ps1

# Test 1: Endpoint event ingestion
python test_demo.py

# Test 2: Email DLP
python test_email.py

# Test 3: Cloud/CASB
python test_casb.py

# Test 4: OCR scanning
python test_ocr.py

# Test 5: GenAI prompt guard
python test_genai.py

# Test 6: UEBA behavior analysis
python test_ueba.py

# Test 7: Exact Data Match
python test_edm.py

# Test 8: Data discovery
python test_discovery.py

# OR run everything at once from project root:
..\run_all_tests.ps1
```

**Live agent tests:**
```powershell
# Create a file → triggers FILE_CREATED event
New-Item "$env:USERPROFILE\Documents\dlp-test.txt" -Value "test"

# Check events were captured
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/events" `
  -Headers @{"X-API-Key" = "aepttas-shield-secret-internship-key"}

# Insert a USB drive → triggers USB_CONNECTED with real manufacturer name

# Copy sensitive text → triggers CLIPBOARD_CHANGED
# Try copying: "SSN: 987-65-4321" or "4532-1234-5678-9012"
```

---

## 🔧 How the Detection Engine Works

All 10 DLP modules share one **central detection engine** (`backend/app/engines/detector.py`):

```
Incoming Text
     │
     ▼
┌─────────────────────────────────────────────────────────┐
│              DetectionEngine.scan_text()                │
│                                                         │
│  1. EDM Check (O(1) hash lookup against indexed records)│
│     └── If match → FINDING: "EDM_MATCH"                 │
│                                                         │
│  2. Regex Rules (151+ compliance rules from JSON)       │
│     ├── SSN pattern → FINDING: "PII-001"                │
│     ├── Credit Card → FINDING: "PCI-001"                │
│     ├── Aadhaar → FINDING: "DPDP-001"                   │
│     ├── IBAN → FINDING: "GDPR-001"                      │
│     └── ... 147 more rules ...                          │
│                                                         │
│  3. Gemini AI (only if GEMINI_API_KEY is set AND        │
│     no regex findings — contextual detection)           │
│     └── If sensitive → FINDING: "AI-001"                │
└─────────────────────────────────────────────────────────┘
     │
     ▼
  findings[] → Action: ALLOW / BLOCK / QUARANTINE / REDACT
```

---

## 🗂️ Complete File & Folder Structure

```
enterprise-dlp/
│
├── 📁 agent/                              # Rust Endpoint Agent
│   ├── 📁 src/
│   │   ├── main.rs                        # Entry point — loads config, calls service::run()
│   │   ├── 📁 config/mod.rs               # Parses agent.toml into AgentConfig struct
│   │   ├── 📁 service/mod.rs              # Windows SCM wrapper + spawns all monitor threads
│   │   ├── 📁 file_monitor/mod.rs         # ReadDirectoryChangesW — FILE_CREATED/MODIFIED/DELETED
│   │   ├── 📁 usb_monitor/mod.rs          # cfgmgr32.dll — USB_CONNECTED/DISCONNECTED
│   │   ├── 📁 clipboard_monitor/mod.rs    # WM_CLIPBOARDUPDATE — CLIPBOARD_CHANGED (50-char)
│   │   ├── 📁 print_monitor/mod.rs        # Print job interception — PRINT_JOB_DETECTED
│   │   ├── 📁 screenshot_monitor/mod.rs   # Screenshot detection — SCREENSHOT_TAKEN
│   │   ├── 📁 correlation/mod.rs          # DLP engine: upgrades FILE_WRITE→FILE_TRANSFER_TO_USB
│   │   │                                  # HTTP sender: POST /api/v1/events
│   │   ├── 📁 queue/mod.rs                # Offline spooler — writes to events.jsonl
│   │   │                                  # Auto-flush every 30s when backend recovers
│   │   ├── 📁 policy/mod.rs               # Local SQLite policy engine (rusqlite bundled)
│   │   │                                  # Syncs rules from backend, enforces offline
│   │   ├── 📁 events/mod.rs               # EndpointEvent struct + JSON models
│   │   ├── 📁 logger/mod.rs               # tracing + tracing-subscriber setup
│   │   └── 📁 utils/mod.rs                # AppError enum
│   ├── Cargo.toml                         # All Rust crate dependencies
│   └── install.ps1                        # Windows Service installer
│                                          # Auto-finds bin\ or target\release\
│
├── 📁 backend/                            # Python FastAPI Backend
│   ├── 📁 app/
│   │   ├── main.py                        # FastAPI app entry point — registers all 10 routers
│   │   ├── config.py                      # Reads .env: TRUSTED_DOMAINS, INTERNAL_DOMAINS, etc.
│   │   │
│   │   ├── 📁 api/
│   │   │   ├── events.py                  # /api/v1/events — ingest + retrieve + stats
│   │   │   │                              # In-memory deque (1000 events max)
│   │   │   │                              # Persists to dlp_events.jsonl (SIEM format)
│   │   │   │                              # API_KEY validation (X-API-Key header)
│   │   │   ├── email.py                   # /api/v1/email/evaluate_email
│   │   │   │                              # Scans: sender, recipients, body, attachments
│   │   │   │                              # Actions: ALLOW, QUARANTINE, STRIP_ATTACHMENT
│   │   │   ├── cloud.py                   # /api/v1/cloud/evaluate_upload
│   │   │   │                              # Trusted domain checking + content scanning
│   │   │   │                              # Auto-remediation: revoke public links
│   │   │   ├── mobile.py                  # /api/v1/mobile/evaluate_event
│   │   │   │                              # App-boundary clipboard + OCR screenshot DLP
│   │   │   ├── ocr.py                     # /api/v1/ocr/process_image
│   │   │   │                              # Base64 image → Gemini Vision OCR → DLP scan
│   │   │   ├── genai.py                   # /api/v1/genai/evaluate_prompt
│   │   │   │                              # Prompt redaction + context injection marker
│   │   │   ├── ueba.py                    # /api/v1/ueba/analyze + /risk_scores
│   │   │   │                              # Channel chaining + after-hours detection
│   │   │   ├── discovery.py               # /api/v1/discovery/scan
│   │   │   │                              # Data at rest → compliance classification
│   │   │   ├── edm.py                     # /api/v1/edm/match + /index
│   │   │   │                              # Exact record fingerprint matching
│   │   │   └── policies.py                # /api/v1/policies/sync
│   │   │                                  # Returns all 151+ rules to agent
│   │   │
│   │   ├── 📁 engines/
│   │   │   ├── detector.py                # Central detection engine
│   │   │   │                              # Step 1: EDM hash lookup (O(1))
│   │   │   │                              # Step 2: 151+ regex rules
│   │   │   │                              # Step 3: Gemini AI (if key set)
│   │   │   │                              # Also does text redaction
│   │   │   ├── edm.py                     # EDM fingerprint indexer
│   │   │   ├── risk.py                    # Risk scoring & severity engine
│   │   │   └── compliance_rules.json      # 151+ prebuilt DLP rules (GDPR/HIPAA/PCI-DSS/DPDP)
│   │   │
│   │   └── 📁 models/
│   │       └── event.py                   # Pydantic schemas: EndpointEvent, Severity, EventType
│   │
│   ├── requirements.txt                   # fastapi, uvicorn, pydantic, google-generativeai, dotenv
│   ├── generate_compliance_rules.py       # Utility to regenerate compliance_rules.json
│   ├── generate_pdf_docs.py               # Utility to generate PDF compliance reports
│   ├── test_demo.py                       # Test: endpoint events
│   ├── test_email.py                      # Test: Email DLP
│   ├── test_casb.py                       # Test: Cloud/CASB
│   ├── test_ocr.py                        # Test: OCR
│   ├── test_genai.py                      # Test: GenAI prompt guard
│   ├── test_ueba.py                       # Test: UEBA analytics
│   ├── test_edm.py                        # Test: Exact Data Match
│   └── test_discovery.py                  # Test: Data discovery
│
├── 📁 config/
│   └── agent.toml                         # Agent config: paths, backend URL, API key
│
├── 📁 bin/
│   └── agent.exe                          # Pre-built Windows binary (16.68 MB, debug build)
│                                          # Paths resolved relative to exe — works anywhere
│
├── start_aepttas_shield.ps1               # One-click: backend + agent + health check
├── run_all_tests.ps1                      # Runs all 8 test_*.py files
├── test_dlp.ps1                           # Integration tests (PowerShell)
├── .gitignore                             # Excludes: target/, .venv/, .env, *.jsonl, *.db
├── LICENSE                                # MIT License — free to use commercially
└── README.md                              # This file
```

---

## 🌍 Compliance Coverage (151+ Built-In Rules)

| Regulation | Region | Examples Covered |
|---|---|---|
| **GDPR** | 🇪🇺 Europe | IBAN, EU VAT, Passport, NI Number |
| **DPDP** | 🇮🇳 India | Aadhaar, PAN Card, VoterID, Passport |
| **HIPAA & HITECH** | 🇺🇸 USA | SSN, Medical Record Number, NPI, DEA |
| **PCI-DSS** | 🌍 Global | Credit Card (Visa/MC/Amex/Discover), CVV |
| **PDPL & SAMA** | 🇸🇦 Saudi Arabia | National ID, Iqama, IBAN SAR |
| **CCPA** | 🇺🇸 California | SSN, Driver's License, Biometrics |
| **SOX & GLBA** | 🇺🇸 USA | Financial account numbers, routing numbers |
| **AML** | 🌍 Global | Bank transfers, SWIFT codes |
| **ISO 27001** | 🌍 Global | API keys, Passwords, Private keys |
| **SOC 2** | 🌍 Global | Access tokens, secrets |

---

## ⚙️ External APIs / Keys Required

| API | Required? | Used For | Get It |
|---|---|---|---|
| **Google Gemini API** | ⚙️ Optional | AI-powered OCR + contextual prompt detection | [aistudio.google.com](https://aistudio.google.com/apikey) |

> Everything else works with **zero external API keys**. The 151+ regex rules, EDM, UEBA, Email, Cloud, Mobile DLP — all work offline with no external dependencies.

---

## 🔒 Security Notes

- Change `API_KEY` in `backend/app/api/events.py` before deploying
- Change `api_key` in `config/agent.toml` to match
- Never commit your `backend/.env` file (it's in `.gitignore`)
- The agent captures **metadata only** — file paths, event types — never file contents unless a DLP rule triggers a content scan
- Clipboard is limited to a **50-character preview** to protect privacy
- The local policy SQLite DB is auto-created next to `agent.exe` on first run

---

## 🏢 About Aepttas DLA

**Aepttas DLA** built this complete DLP platform across 3 development phases and is open-sourcing it entirely as a contribution to the global security community.

---

## 🤝 Contributing

1. Fork the repo
2. Create a branch: `git checkout -b feature/your-feature`
3. Commit: `git commit -m "Add: your feature"`
4. Push: `git push origin feature/your-feature`
5. Open a Pull Request

---

## 📄 License

**MIT License** — free to use, modify, and distribute, commercially or privately.

---

<div align="center">
  <p>Built with ❤️ by <strong>Aepttas DLA</strong> — Gifted to the world 🌍</p>
  <p>
    ⭐ Star this repo if it helped you!
    &nbsp;·&nbsp;
    🐛 <a href="https://github.com/Aepttas-DLA-Project/enterprise-dlp/issues">Report a Bug</a>
    &nbsp;·&nbsp;
    💡 <a href="https://github.com/Aepttas-DLA-Project/enterprise-dlp/issues">Request a Feature</a>
  </p>
</div>
