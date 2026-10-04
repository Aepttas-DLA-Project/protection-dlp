<div align="center">

<h1>🛡️ AepttasShield — Enterprise DLP Platform</h1>

<p><strong>A full-spectrum, open-source Data Loss Prevention platform.<br/>
Clone it. Run it. It just works.</strong></p>

<p>
  <img src="https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white"/>
  <img src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white"/>
  <img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white"/>
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge"/>
</p>

<p>
  <img src="https://img.shields.io/badge/GDPR-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/HIPAA-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/PCI--DSS-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/DPDP-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/ISO27001-%E2%9C%85-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/SAMA-%E2%9C%85-blue?style=flat-square"/>
</p>

</div>

---

## 🎁 What Is This?

**AepttasShield** is a free, open-source **Enterprise Data Loss Prevention (DLP)** platform gifted to the community by **Aepttas DLA**.

We built a production-grade, full-spectrum DLP system from the ground up — covering every major data leakage channel — and we're open-sourcing it completely so any organization, developer, or researcher can deploy it.

> **"Security should not be a privilege of the few. We built it. Now it belongs to everyone."**

---

## ✅ Will It Work When I Clone It?

**Yes. Everything is self-contained.** Here's what you get:

| Component | Status |
|---|---|
| Pre-built `bin/agent.exe` | ✅ Ready to run — no Rust compiler needed |
| Python backend | ✅ Works after `pip install -r requirements.txt` |
| Config file | ✅ `config/agent.toml` — edit to your paths |
| No hardcoded machine paths | ✅ All paths are relative to where you put the exe |
| No external DB required | ✅ SQLite is embedded — created automatically |

---

## 🚀 Quick Start (5 Minutes)

### Step 1 — Clone
```powershell
git clone https://github.com/Aepttas-DLA-Project/enterprise-dlp.git
cd enterprise-dlp
```

### Step 2 — Start the Backend
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

> ✅ Verify: open `http://127.0.0.1:8000/health` → `{"status": "healthy"}`

### Step 3 — Configure the Agent
Edit `config/agent.toml` — change the paths you want to monitor:
```toml
[agent]
enabled = true

[file_monitor]
enabled = true
paths = ["C:\\Users\\YourName\\Documents"]   # <-- change this

[usb_monitor]
enabled = true

[clipboard_monitor]
enabled = true

[logging]
level = "info"

[queue]
spool_file = "events.jsonl"

[backend]
url     = "http://127.0.0.1:8000"
api_key = "aepttas-shield-secret-internship-key"  # <-- change this in production
```

### Step 4 — Run the Agent

**Option A: Pre-built binary (no Rust needed)**
```powershell
# Console mode — run directly
.\bin\agent.exe
```

**Option B: Install as Windows Background Service (runs on every boot)**
```powershell
# Run as Administrator
cd agent
.\install.ps1
```
> The service auto-starts on boot, runs silently in the background, and survives reboots.

**Option C: Build from source**
```powershell
cd agent
cargo build --release
.\target\release\agent.exe
```

### Step 5 — One-click launcher (starts both backend + agent)
```powershell
# From the project root — starts everything
.\start_aepttas_shield.ps1
```

---

## 📡 DLP Channels Covered

| # | Channel | What It Does | Module |
|---|---|---|---|
| 1 | 🖥️ **Endpoint** | File, USB, clipboard, print, screenshot monitoring | `agent/src/` |
| 2 | 📧 **Email DLP** | Scans attachments, body & recipients for violations | `backend/app/api/email.py` |
| 3 | 🔌 **USB & Removable Media** | Hardware-level device fingerprinting via `cfgmgr32.dll` | `agent/src/usb_monitor/` |
| 4 | ☁️ **Cloud / CASB** | Webhook integration, upload interception, auto-remediation | `backend/app/api/cloud.py` |
| 5 | 📱 **Mobile DLP** | App-boundary clipboard evaluation, OCR screenshots | `backend/app/api/mobile.py` |
| 6 | 🔍 **OCR** | Extracts and scans text from images & screenshots | `backend/app/api/ocr.py` |
| 7 | 🤖 **GenAI / LLM Guard** | Inspects and redacts AI prompts before they leave | `backend/app/api/genai.py` |
| 8 | 👤 **UEBA** | Behavioral analytics, channel chaining, after-hours alerts | `backend/app/api/ueba.py` |
| 9 | 🗃️ **Data Discovery** | Compliance classification for data at rest | `backend/app/api/discovery.py` |
| 10 | 🔑 **EDM (Exact Data Match)** | Fingerprint-based sensitive record matching | `backend/app/api/edm.py` |

---

## 🗂️ Complete File & Folder Structure

```
enterprise-dlp/
│
├── 📁 agent/                              # Rust Endpoint Agent
│   ├── 📁 src/
│   │   ├── main.rs                        # Entry point — loads config, starts service
│   │   │
│   │   ├── 📁 config/
│   │   │   └── mod.rs                     # Loads agent.toml → AgentConfig struct
│   │   │
│   │   ├── 📁 service/
│   │   │   └── mod.rs                     # Windows SCM service wrapper + main run loop
│   │   │                                  # Spawns all monitor threads
│   │   │
│   │   ├── 📁 file_monitor/
│   │   │   └── mod.rs                     # Windows ReadDirectoryChangesW API watcher
│   │   │                                  # Detects: CREATE, MODIFY, DELETE, RENAME
│   │   │
│   │   ├── 📁 usb_monitor/
│   │   │   └── mod.rs                     # USB mount/unmount via cfgmgr32.dll
│   │   │                                  # Extracts real Manufacturer + Friendly Name
│   │   │
│   │   ├── 📁 clipboard_monitor/
│   │   │   └── mod.rs                     # AddClipboardFormatListener (WM_CLIPBOARDUPDATE)
│   │   │                                  # Captures 50-char preview of copied text
│   │   │
│   │   ├── 📁 print_monitor/
│   │   │   └── mod.rs                     # Windows print job interception
│   │   │
│   │   ├── 📁 screenshot_monitor/
│   │   │   └── mod.rs                     # Screenshot detection and alerting
│   │   │
│   │   ├── 📁 correlation/
│   │   │   └── mod.rs                     # DLP Correlation Engine
│   │   │                                  # Upgrades FILE_WRITE → FILE_TRANSFER_TO_USB
│   │   │                                  # HTTP sender to FastAPI backend
│   │   │
│   │   ├── 📁 queue/
│   │   │   └── mod.rs                     # Offline spooling to events.jsonl
│   │   │                                  # Auto-flush when backend comes back online
│   │   │
│   │   ├── 📁 policy/
│   │   │   └── mod.rs                     # Local SQLite policy engine
│   │   │                                  # Syncs rules from backend, enforces offline
│   │   │
│   │   ├── 📁 events/
│   │   │   └── mod.rs                     # EndpointEvent struct + JSON serialization
│   │   │
│   │   ├── 📁 logger/
│   │   │   └── mod.rs                     # Structured tracing/logging setup
│   │   │
│   │   └── 📁 utils/
│   │       └── mod.rs                     # AppError enum + shared helpers
│   │
│   ├── Cargo.toml                         # Rust dependencies
│   └── install.ps1                        # Windows Service installer script
│                                          # Auto-detects bin/ or target/release/
│
├── 📁 backend/                            # Python FastAPI Backend
│   ├── 📁 app/
│   │   ├── main.py                        # FastAPI app — mounts all routers
│   │   │                                  # CORS, health check, API versioning
│   │   │
│   │   ├── config.py                      # Reads env vars (TRUSTED_DOMAINS,
│   │   │                                  # INTERNAL_DOMAINS, etc.) via .env
│   │   │
│   │   ├── 📁 api/
│   │   │   ├── events.py                  # POST /api/v1/events — ingest endpoint events
│   │   │   │                              # GET  /api/v1/events — retrieve stored events
│   │   │   │                              # GET  /api/v1/stats  — event statistics
│   │   │   │
│   │   │   ├── email.py                   # POST /api/v1/email/evaluate_email
│   │   │   │                              # Scans: sender, recipients, subject, body, attachments
│   │   │   │                              # Actions: ALLOW, QUARANTINE, STRIP_ATTACHMENT
│   │   │   │
│   │   │   ├── cloud.py                   # POST /api/v1/cloud/evaluate_upload
│   │   │   │                              # Webhook receiver for SaaS (Google Drive, OneDrive)
│   │   │   │                              # Auto-remediation: revoke public links
│   │   │   │
│   │   │   ├── mobile.py                  # POST /api/v1/mobile/evaluate_event
│   │   │   │                              # App-boundary clipboard + OCR screenshot analysis
│   │   │   │
│   │   │   ├── ocr.py                     # POST /api/v1/ocr/scan
│   │   │   │                              # Extracts text from images using Tesseract
│   │   │   │                              # Scans extracted text against DLP policies
│   │   │   │
│   │   │   ├── genai.py                   # POST /api/v1/genai/evaluate_prompt
│   │   │   │                              # Inspects LLM prompts before sending to AI
│   │   │   │                              # Redacts PII, credentials, classified data
│   │   │   │
│   │   │   ├── ueba.py                    # POST /api/v1/ueba/analyze
│   │   │   │                              # GET  /api/v1/ueba/risk_scores
│   │   │   │                              # Channel chaining + after-hours alerts
│   │   │   │
│   │   │   ├── discovery.py               # POST /api/v1/discovery/scan
│   │   │   │                              # Classifies data at rest (GDPR, HIPAA, PCI-DSS)
│   │   │   │
│   │   │   ├── edm.py                     # POST /api/v1/edm/match
│   │   │   │                              # GET  /api/v1/edm/index
│   │   │   │                              # Fingerprint-based exact record matching
│   │   │   │
│   │   │   └── policies.py               # GET  /api/v1/policies/sync
│   │   │                                  # Returns all 151+ active compliance rules
│   │   │
│   │   ├── 📁 engines/
│   │   │   ├── edm.py                     # EDM fingerprint indexer engine
│   │   │   └── risk.py                    # Risk scoring & severity calculation engine
│   │   │
│   │   └── 📁 models/
│   │       └── event.py                   # Pydantic schemas for all event types
│   │
│   ├── requirements.txt                   # Python dependencies (FastAPI, uvicorn, etc.)
│   ├── generate_compliance_rules.py       # Utility: generates the 151+ rule library
│   ├── generate_pdf_docs.py               # Utility: generates PDF compliance docs
│   │
│   └── 📁 Test Suite
│       ├── test_demo.py                   # Tests: endpoint event ingestion
│       ├── test_email.py                  # Tests: Email DLP evaluation
│       ├── test_casb.py                   # Tests: Cloud/CASB upload scanning
│       ├── test_ocr.py                    # Tests: OCR image scanning
│       ├── test_genai.py                  # Tests: GenAI prompt inspection
│       ├── test_ueba.py                   # Tests: UEBA behavior analysis
│       ├── test_edm.py                    # Tests: Exact Data Match
│       └── test_discovery.py             # Tests: Data discovery classification
│
├── 📁 config/
│   └── agent.toml                         # Master agent configuration file
│                                          # Paths to monitor, backend URL, API key
│
├── 📁 bin/
│   └── agent.exe                          # Pre-built Windows binary (16.68 MB)
│                                          # No Rust compiler needed — run directly
│
├── start_aepttas_shield.ps1               # One-click launcher: starts backend + agent
├── run_all_tests.ps1                      # Runs all test_*.py files in sequence
├── test_dlp.ps1                           # End-to-end DLP integration tests
├── .gitignore                             # Excludes: target/, .venv/, .env, logs
├── LICENSE                                # MIT License
└── README.md                              # This file
```

---

## 📋 Prerequisites

### For the Pre-built Agent (easiest — no Rust needed)
| Requirement | Notes |
|---|---|
| **Windows 10/11 (64-bit)** | Required for the Rust agent |
| **Python 3.10+** | For the backend |
| **pip** | Included with Python |

### For Building the Agent from Source
| Requirement | Install |
|---|---|
| **Rust + Cargo** | [rustup.rs](https://rustup.rs) |
| **Visual Studio Build Tools 2019+** | [Download here](https://visualstudio.microsoft.com/visual-cpp-build-tools/) |

### Optional — For OCR Module
```powershell
winget install UB-Mannheim.TesseractOCR
```

---

## ⚙️ Configuration Reference (`config/agent.toml`)

```toml
[agent]
enabled = true               # Master on/off switch

[file_monitor]
enabled = true
paths = ["C:\\Users"]        # Directories to watch (add multiple paths)

[usb_monitor]
enabled = true               # Monitors USB connect/disconnect events

[clipboard_monitor]
enabled = true               # Captures 50-char clipboard preview

[logging]
level = "info"               # Options: trace, debug, info, warn, error

[queue]
spool_file = "events.jsonl"  # Offline buffer when backend is unreachable

[backend]
url     = "http://127.0.0.1:8000"
api_key = "your-secret-key"  # Must match X-API-Key on all API calls
```

### Environment Variables (Backend)
Create `backend/.env` to override defaults:
```env
TRUSTED_DOMAINS=company.com,partner.org
INTERNAL_DOMAINS=aepttas.com
AUTHORIZED_RECIPIENTS=legal@aepttas.com,ciso@aepttas.com
MANAGED_APPS=Slack,Teams,Outlook
```

---

## 🔌 Complete API Reference

### Authentication
All endpoints require:
```http
X-API-Key: your-secret-key
```

### Endpoint Events
| Method | Path | Description |
|---|---|---|
| `GET` | `/health` | Backend health check |
| `POST` | `/api/v1/events` | Ingest events from the Rust agent |
| `GET` | `/api/v1/events` | Retrieve stored events |
| `GET` | `/api/v1/stats` | Event statistics & counts |

### DLP Channels
| Method | Path | Description |
|---|---|---|
| `POST` | `/api/v1/email/evaluate_email` | Analyze email for violations |
| `POST` | `/api/v1/cloud/evaluate_upload` | Evaluate cloud/SaaS upload |
| `POST` | `/api/v1/mobile/evaluate_event` | Evaluate mobile clipboard/OCR event |
| `POST` | `/api/v1/ocr/scan` | Scan image for sensitive data |
| `POST` | `/api/v1/genai/evaluate_prompt` | Inspect AI prompt before sending |
| `POST` | `/api/v1/ueba/analyze` | Analyze user behavior |
| `GET` | `/api/v1/ueba/risk_scores` | Get all user risk scores |
| `POST` | `/api/v1/discovery/scan` | Classify data at rest |
| `POST` | `/api/v1/edm/match` | Exact data match lookup |
| `GET` | `/api/v1/edm/index` | View EDM fingerprint index |
| `GET` | `/api/v1/policies/sync` | Sync all 151+ compliance rules |

> **Swagger UI**: `http://127.0.0.1:8000/docs` — interactive API docs auto-generated by FastAPI

---

## 🏗️ How It All Works Together

```
┌─────────────────────────────────────────────────────────────────────┐
│                         WINDOWS MACHINE                             │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │              RUST ENDPOINT AGENT (bin/agent.exe)             │   │
│  │                                                              │   │
│  │  ┌─────────────┐  ┌───────────┐  ┌───────────┐  ┌───────┐  │   │
│  │  │ File Monitor│  │USB Monitor│  │ Clipboard │  │ Print │  │   │
│  │  │(ReadDir API)│  │(cfgmgr32) │  │(Win32 MSG)│  │Monitor│  │   │
│  │  └──────┬──────┘  └─────┬─────┘  └─────┬─────┘  └───┬───┘  │   │
│  │         └───────────────┴──────────────┴────────────┘       │   │
│  │                         │ Event Bus (mpsc channel)           │   │
│  │                         ▼                                    │   │
│  │              ┌─────────────────────┐                         │   │
│  │              │  Correlation Engine │ ← Upgrades severity     │   │
│  │              │  + Policy Engine    │ ← Local SQLite DB       │   │
│  │              └──────────┬──────────┘                         │   │
│  │                         │                                    │   │
│  │              ┌──────────▼──────────┐                         │   │
│  │              │   Offline Queue     │ events.jsonl spool      │   │
│  │              └──────────┬──────────┘                         │   │
│  └─────────────────────────┼────────────────────────────────────┘   │
│                            │ HTTP POST /api/v1/events               │
│                            ▼                                        │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │              PYTHON FASTAPI BACKEND                          │   │
│  │                                                              │   │
│  │  ┌────────┐ ┌───────┐ ┌────────┐ ┌───────┐ ┌───────────┐   │   │
│  │  │ Events │ │ Email │ │  CASB  │ │  OCR  │ │  GenAI    │   │   │
│  │  │  API   │ │  DLP  │ │ Cloud  │ │ Scan  │ │  Guard    │   │   │
│  │  └────────┘ └───────┘ └────────┘ └───────┘ └───────────┘   │   │
│  │  ┌────────┐ ┌───────┐ ┌────────┐ ┌───────┐ ┌───────────┐   │   │
│  │  │  UEBA  │ │  EDM  │ │Discov- │ │Mobile │ │ Policies  │   │   │
│  │  │ Engine │ │Engine │ │  ery   │ │  DLP  │ │ 151 Rules │   │   │
│  │  └────────┘ └───────┘ └────────┘ └───────┘ └───────────┘   │   │
│  └──────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

**Event Flow:**
1. Monitor detects event (file created, USB inserted, text copied)
2. Correlation engine checks: is this a policy violation? What severity?
3. Policy engine enforces local rules (works even if backend is offline)
4. Event queued in `events.jsonl` if offline, sent immediately if online
5. FastAPI backend validates, scores risk, stores event
6. UEBA engine tracks patterns across time and channels
7. All data available via REST API + Swagger UI

---

## 🧪 Testing Everything

```powershell
# Run all tests at once
.\run_all_tests.ps1

# Or individually
cd backend
.\.venv\Scripts\Activate.ps1

python test_demo.py        # ✅ Endpoint event pipeline
python test_email.py       # ✅ Email DLP
python test_casb.py        # ✅ Cloud/CASB
python test_ocr.py         # ✅ OCR scanning
python test_genai.py       # ✅ GenAI prompt guard
python test_ueba.py        # ✅ UEBA behavior analytics
python test_edm.py         # ✅ Exact Data Match
python test_discovery.py   # ✅ Data discovery
```

**Manual tests:**
```powershell
# Test 1: Create a file → agent logs FILE_CREATED
New-Item "C:\Users\$env:USERNAME\Documents\test.txt"

# Test 2: Insert a USB drive → agent logs USB_CONNECTED with manufacturer name

# Test 3: Copy text → agent logs CLIPBOARD_CHANGED with 50-char preview

# Test 4: Check backend health
Invoke-RestMethod -Uri "http://127.0.0.1:8000/health"

# Test 5: View captured events
Invoke-RestMethod -Uri "http://127.0.0.1:8000/api/v1/events" -Headers @{"X-API-Key"="aepttas-shield-secret-internship-key"}
```

---

## 🌍 Built-In Compliance Coverage (151+ Rules)

| Regulation | Region | Domain |
|---|---|---|
| **GDPR** | 🇪🇺 Europe | Data Privacy |
| **DPDP** | 🇮🇳 India | Data Privacy |
| **HIPAA & HITECH** | 🇺🇸 USA | Healthcare |
| **PCI-DSS** | 🌍 Global | Payment Cards |
| **PDPL & SAMA** | 🇸🇦 Saudi Arabia | Cybersecurity |
| **CCPA** | 🇺🇸 California | Consumer Privacy |
| **SOX & GLBA** | 🇺🇸 USA | Financial Reporting |
| **AML** | 🌍 Global | Anti-Money Laundering |
| **ISO 27001** | 🌍 Global | Information Security |
| **SOC 2** | 🌍 Global | Service Organization |

---

## 🔒 Security Notes

- **No hardcoded secrets in source code** — use `config/agent.toml` and `.env`
- **Metadata only** — the agent collects file paths and event types, never file contents, unless a DLP rule explicitly triggers content scan
- **Clipboard privacy** — only a 50-character preview is captured, never the full clipboard
- **Offline-capable** — the agent works without internet; events are spooled locally and flushed when the backend is reachable
- **Authentication** — every API call requires `X-API-Key` header

---

## 🏢 About Aepttas DLA

**Aepttas DLA** is an enterprise data security organization. This project is our complete **Phase 1–3 DLP implementation**, battle-tested and now open-sourced.

| Technology Used | Purpose |
|---|---|
| Rust + Windows Native APIs | High-performance endpoint agent |
| Python + FastAPI + Pydantic | Backend platform & APIs |
| SQLite (embedded) | Local policy DB — zero external dependencies |
| Tesseract OCR | Image text extraction |
| 151+ regex rules | Compliance pattern matching |

---

## 🤝 Contributing

1. Fork the repository
2. Create a branch: `git checkout -b feature/your-feature`
3. Commit: `git commit -m "Add: your feature"`
4. Push: `git push origin feature/your-feature`
5. Open a Pull Request

---

## 📄 License

**MIT License** — free to use, modify, and distribute commercially or privately.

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
