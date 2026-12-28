import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const defaultDbPath = path.join(__dirname, "data", "dlp.db");

export function createDatabase(dbPath = process.env.DLP_DB_PATH || defaultDbPath) {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA foreign_keys = ON;");
  if (dbPath !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
  }

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      totp_secret TEXT NOT NULL,
      name TEXT NOT NULL,
      role TEXT NOT NULL,
      initials TEXT NOT NULL,
      permissions_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS revoked_tokens (
      jti TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS classifications (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT NOT NULL,
      source TEXT NOT NULL,
      owner TEXT NOT NULL,
      sensitivity TEXT NOT NULL CHECK(sensitivity IN ('Restricted', 'Confidential', 'Internal', 'Public')),
      records TEXT NOT NULL,
      record_count INTEGER NOT NULL DEFAULT 0,
      confidence INTEGER NOT NULL CHECK(confidence >= 0 AND confidence <= 100),
      method TEXT NOT NULL DEFAULT 'AI-assisted',
      scope TEXT NOT NULL DEFAULT 'All connected sources',
      patterns TEXT NOT NULL DEFAULT '',
      scanned TEXT NOT NULL,
      active INTEGER NOT NULL DEFAULT 1,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS classification_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      source TEXT NOT NULL,
      records_analyzed TEXT NOT NULL,
      time_label TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_repositories (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      type TEXT NOT NULL,
      owner TEXT NOT NULL,
      health TEXT NOT NULL CHECK(health IN ('Healthy', 'Attention', 'Testing')),
      assets INTEGER NOT NULL DEFAULT 0,
      coverage INTEGER NOT NULL DEFAULT 0,
      credential_hash TEXT NOT NULL DEFAULT '',
      credential_configured INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_findings (
      id TEXT PRIMARY KEY,
      path TEXT NOT NULL,
      owner TEXT NOT NULL,
      repository TEXT NOT NULL,
      label TEXT NOT NULL CHECK(label IN ('Restricted', 'Confidential', 'Internal', 'Public')),
      regulation TEXT NOT NULL,
      rule TEXT NOT NULL,
      density INTEGER NOT NULL,
      confidence INTEGER NOT NULL,
      risk TEXT NOT NULL CHECK(risk IN ('Critical', 'High', 'Medium', 'Low')),
      exposure TEXT NOT NULL,
      snippet TEXT NOT NULL,
      status TEXT NOT NULL,
      last_reason TEXT NOT NULL DEFAULT '',
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_precision_settings (
      id INTEGER PRIMARY KEY CHECK(id = 1),
      engine TEXT NOT NULL,
      threshold INTEGER NOT NULL,
      exclusions_json TEXT NOT NULL,
      validation_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_precision_rows (
      id TEXT PRIMARY KEY,
      asset TEXT NOT NULL,
      path TEXT NOT NULL,
      pattern TEXT NOT NULL,
      confidence TEXT NOT NULL CHECK(confidence IN ('High', 'Medium', 'Low')),
      score INTEGER NOT NULL,
      sample TEXT NOT NULL,
      fp INTEGER NOT NULL DEFAULT 0,
      review INTEGER NOT NULL DEFAULT 0,
      last_action TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS discovery_profiles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      target TEXT NOT NULL,
      rule_set TEXT NOT NULL,
      depth TEXT NOT NULL,
      schedule TEXT NOT NULL,
      size TEXT NOT NULL,
      types TEXT NOT NULL,
      exclude TEXT NOT NULL,
      throttle TEXT NOT NULL,
      blackout TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_rules (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      label TEXT NOT NULL,
      name TEXT NOT NULL,
      method TEXT NOT NULL,
      expression TEXT NOT NULL,
      sensitivity TEXT NOT NULL,
      regulation TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_fingerprints (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      label TEXT NOT NULL,
      kind TEXT NOT NULL DEFAULT 'EDM',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_scans (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      profile_name TEXT NOT NULL,
      target TEXT NOT NULL,
      state TEXT NOT NULL CHECK(state IN ('Idle', 'Running', 'Paused', 'Completed', 'Cancelled')),
      progress INTEGER NOT NULL DEFAULT 0,
      errors INTEGER NOT NULL DEFAULT 0,
      items_per_min INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS discovery_saved_views (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      query TEXT NOT NULL,
      risk TEXT NOT NULL,
      regulation TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS lineage_flows (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      sensitivity TEXT NOT NULL,
      owner TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS lineage_events (
      id TEXT PRIMARY KEY,
      flow_id TEXT NOT NULL REFERENCES lineage_flows(id) ON DELETE CASCADE,
      seq INTEGER NOT NULL,
      name TEXT NOT NULL,
      channel TEXT NOT NULL,
      time TEXT NOT NULL,
      actor TEXT NOT NULL,
      device TEXT NOT NULL,
      destination TEXT NOT NULL,
      action TEXT NOT NULL,
      risk TEXT NOT NULL,
      policy TEXT NOT NULL,
      note TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS lineage_provenance (
      id TEXT PRIMARY KEY,
      time TEXT NOT NULL,
      source TEXT NOT NULL,
      system TEXT NOT NULL,
      process TEXT NOT NULL,
      target TEXT NOT NULL,
      transform TEXT NOT NULL,
      risk TEXT NOT NULL CHECK(risk IN ('Low', 'Med', 'High')),
      trust INTEGER NOT NULL,
      sensitivity TEXT NOT NULL,
      verified INTEGER NOT NULL DEFAULT 0,
      known_etl INTEGER NOT NULL DEFAULT 0,
      resolution TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      policy TEXT NOT NULL,
      user TEXT NOT NULL,
      channel TEXT NOT NULL,
      severity TEXT NOT NULL CHECK(severity IN ('Critical', 'High', 'Medium', 'Low')),
      status TEXT NOT NULL CHECK(status IN ('Open', 'Investigating', 'Contained', 'Resolved')),
      raised TEXT NOT NULL,
      assignee TEXT NOT NULL,
      data_type TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS endpoints (
      id TEXT PRIMARY KEY,
      host TEXT NOT NULL,
      user TEXT NOT NULL,
      os TEXT NOT NULL,
      agent TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('Protected', 'At risk', 'Offline')),
      compliance INTEGER NOT NULL,
      last_seen TEXT NOT NULL,
      location TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS compliance_controls (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      framework TEXT NOT NULL,
      control TEXT NOT NULL,
      requirement TEXT NOT NULL,
      status TEXT NOT NULL CHECK(status IN ('Compliant', 'Partial', 'Gap')),
      score INTEGER NOT NULL,
      evidence TEXT NOT NULL,
      reviewed TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS monitor_events (
      id TEXT PRIMARY KEY,
      time TEXT NOT NULL,
      actor TEXT NOT NULL,
      action TEXT NOT NULL,
      destination TEXT NOT NULL,
      classification TEXT NOT NULL,
      verdict TEXT NOT NULL CHECK(verdict IN ('Blocked', 'Allowed', 'Quarantined', 'Alerted')),
      risk INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      actor_email TEXT NOT NULL,
      module TEXT NOT NULL,
      action TEXT NOT NULL,
      target_id TEXT NOT NULL,
      details_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );
  `);

  seedInitialData(db);
  return db;
}

function seedInitialData(db) {
  const now = new Date().toISOString();

  if (db.prepare("SELECT COUNT(*) AS count FROM classifications").get().count === 0) {
    const insertClass = db.prepare(
      `INSERT INTO classifications (name, description, source, owner, sensitivity, records, record_count, confidence, method, scope, patterns, scanned, active, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const seedClasses = [
      ["Payment Card Information", "PCI account and cardholder patterns", "Finance Data Lake", "Finance", "Restricted", "18,492", 18492, 98, "AI-assisted", "Cloud repositories", "PAN, CVV, cardholder", "2 min ago", 1],
      ["Personal Identifiable Information", "Names, government IDs and addresses", "Customer CRM", "Customer Ops", "Restricted", "42,817", 42817, 96, "AI-assisted", "All connected sources", "SSN, passport, national ID", "8 min ago", 1],
      ["Employee Records", "HR, payroll and benefits information", "HR Workspace", "People", "Confidential", "7,204", 7204, 94, "Pattern rules", "Email and collaboration", "payroll, salary, employee ID", "22 min ago", 1],
      ["Source Code & Secrets", "Credentials, tokens and proprietary code", "Engineering Cloud", "Engineering", "Confidential", "3,116", 3116, 91, "Pattern rules", "Cloud repositories", "API_KEY, PRIVATE KEY, secret", "1 hr ago", 1],
      ["Internal Communications", "Business email and collaboration content", "Microsoft 365", "IT", "Internal", "25,680", 25680, 87, "AI-assisted", "Email and collaboration", "internal memo, draft", "3 hrs ago", 0],
      ["Public Marketing Assets", "Approved public-facing collateral", "Brand Portal", "Marketing", "Public", "1,924", 1924, 99, "AI-assisted", "All connected sources", "press release, brochure", "Yesterday", 1],
    ];
    for (const row of seedClasses) {
      insertClass.run(...row, now, now);
    }
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM classification_scans").get().count === 0) {
    const insertScan = db.prepare(
      `INSERT INTO classification_scans (source, records_analyzed, time_label, created_at) VALUES (?, ?, ?, ?)`,
    );
    insertScan.run("Finance Data Lake", "12.4K records", "2m", now);
    insertScan.run("Customer CRM", "8.2K records", "8m", now);
    insertScan.run("Engineering Cloud", "1.1K records", "1h", now);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_repositories").get().count === 0) {
    const insertRepo = db.prepare(
      `INSERT INTO discovery_repositories (id, name, type, owner, health, assets, coverage, credential_hash, credential_configured, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, '', 1, ?)`,
    );
    const seedRepos = [
      ["SRC-001", "Finance Data Lake", "Cloud storage", "Finance", "Healthy", 1284, 98],
      ["SRC-002", "Customer CRM", "Database", "Customer Ops", "Attention", 866, 94],
      ["SRC-003", "HR Workspace", "Mailbox", "People", "Healthy", 412, 99],
      ["SRC-004", "Employee Laptops", "Endpoint", "IT", "Attention", 1248, 76],
      ["SRC-005", "Archive Server", "Network share", "IT", "Healthy", 704, 91],
    ];
    for (const row of seedRepos) {
      insertRepo.run(...row, now);
    }
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_findings").get().count === 0) {
    const insertFinding = db.prepare(
      `INSERT INTO discovery_findings (id, path, owner, repository, label, regulation, rule, density, confidence, risk, exposure, snippet, status, last_reason, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)`,
    );
    const seedFindings = [
      ["F-1024", "/finance/settlement/cardholders.csv", "Finance", "Finance Data Lake", "Restricted", "PCI-DSS", "Payment card · regex", 42, 98, "Critical", "Shared externally", "Card •••• •••• •••• 3829", "Open"],
      ["F-1025", "/customers/export/contacts.xlsx", "Customer Ops", "Customer CRM", "Restricted", "GDPR", "Personal data · EDM", 27, 96, "High", "Public link", "Email a••••@example.com", "Open"],
      ["F-1026", "/hr/payroll/september.pdf", "People", "HR Workspace", "Confidential", "DPDP Act", "National ID · OCR", 18, 92, "High", "Internal", "ID •••• •••• 2841", "Open"],
      ["F-1027", "C:/Users/Ana/Documents/patients.docx", "IT", "Employee Laptops", "Confidential", "HIPAA", "Patient record · dictionary", 11, 88, "Medium", "Device only", "Patient •••••• diagnosis ••••••", "Open"],
      ["F-1028", "/archives/contracts/vendor-2026.pdf", "IT", "Archive Server", "Internal", "GDPR", "Personal data · proximity", 4, 78, "Low", "Internal", "Name •••••• address ••••••", "Open"],
      ["F-1029", "/finance/exports/accounts.xlsx", "Finance", "Finance Data Lake", "Restricted", "PCI-DSS", "Account number · fingerprint", 36, 99, "Critical", "Shared externally", "Account •••••• 2931", "Open"],
    ];
    for (const row of seedFindings) {
      insertFinding.run(...row, now);
    }
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_precision_settings").get().count === 0) {
    db.prepare(
      `INSERT INTO discovery_precision_settings (id, engine, threshold, exclusions_json, validation_json, updated_at)
       VALUES (1, ?, ?, ?, ?, ?)`,
    ).run(
      "Strict Regex + Context ML Engine",
      85,
      JSON.stringify({ test: true, mock: true, samples: true, staging: false }),
      JSON.stringify({ proximity: true, luhn: true }),
      now,
    );
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_precision_rows").get().count === 0) {
    const insertPrec = db.prepare(
      `INSERT INTO discovery_precision_rows (id, asset, path, pattern, confidence, score, sample, fp, review, last_action)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '')`,
    );
    const seedPrec = [
      ["DF-01", "Finance Share", "/finance/settlements/q3.xlsx", "Financial · Card", "High", 97, "4111 •••• •••• 1111", 0, 0],
      ["DF-02", "HR Workspace", "/people/payroll/2026-09.csv", "PII · National ID", "High", 92, "•••-••-6789", 0, 0],
      ["DF-03", "QA Staging DB", "staging.customers_mock", "PII · Email", "Low", 41, "t••t@example.com", 1, 0],
      ["DF-04", "Support Mailbox", "/inbox/ticket-8812.eml", "PII · Phone", "Medium", 68, "+91 ••••• ••210", 0, 1],
      ["DF-05", "Analytics Lake", "s3://lake/orders/part-0007", "Financial · IBAN", "Medium", 74, "DE89 •••• •••• 3000", 0, 1],
      ["DF-06", "Dev Sandbox", "/samples/fake_cards.json", "Financial · Card", "Low", 33, "4242 •••• •••• 4242", 1, 0],
    ];
    for (const row of seedPrec) {
      insertPrec.run(...row);
    }
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_profiles").get().count === 0) {
    db.prepare(
      `INSERT INTO discovery_profiles (name, target, rule_set, depth, schedule, size, types, exclude, throttle, blackout, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run("Enterprise sensitive data", "All sources", "Enterprise default", "Content + OCR", "Daily", "50", "pdf, csv, docx", "/temp/**", "25", "00:00–04:00", now);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_rules").get().count === 0) {
    const insertRule = db.prepare(
      `INSERT INTO discovery_rules (label, name, method, expression, sensitivity, regulation, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    );
    insertRule.run("Payment card · regex", "Payment card", "Regex", "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\\b", "Restricted", "PCI-DSS", now);
    insertRule.run("Personal data · EDM", "Personal data", "Dictionary", "ssn, passport, date of birth, national id", "Restricted", "GDPR", now);
    insertRule.run("National ID · OCR", "National ID", "Regex", "[0-9]{4}[- ][0-9]{4}[- ][0-9]{4}", "Confidential", "DPDP Act", now);
    insertRule.run("Patient record · dictionary", "Patient record", "Dictionary", "diagnosis, patient id, medical record", "Confidential", "HIPAA", now);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_fingerprints").get().count === 0) {
    const insertFp = db.prepare(`INSERT INTO discovery_fingerprints (label, kind, created_at) VALUES (?, ?, ?)`);
    insertFp.run("Customer records · EDM", "EDM", now);
    insertFp.run("Contract templates · IDM", "IDM", now);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM discovery_scans").get().count === 0) {
    db.prepare(
      `INSERT INTO discovery_scans (profile_name, target, state, progress, errors, items_per_min, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).run("Enterprise sensitive data", "All sources", "Idle", 0, 0, 0, now);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM lineage_flows").get().count === 0) {
    const insertFlow = db.prepare(`INSERT INTO lineage_flows (id, name, sensitivity, owner, created_at) VALUES (?, ?, ?, ?, ?)`);
    const insertEvent = db.prepare(
      `INSERT INTO lineage_events (id, flow_id, seq, name, channel, time, actor, device, destination, action, risk, policy, note)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );

    insertFlow.run("F-1024", "Cardholder settlement", "Restricted", "Finance", now);
    const f1Events = [
      ["E-01", "F-1024", 1, "Payment Gateway", "Network/Web", "09:10", "settlement-service", "gateway-01", "Finance Data Lake", "Allowed", "Low", "PCI-01", "Records ingested"],
      ["E-02", "F-1024", 2, "Finance Data Lake", "Cloud", "09:12", "settlement-service", "cloud-worker-01", "Finance Data Lake", "Allowed", "Low", "PCI-01", "Encrypted at rest"],
      ["E-03", "F-1024", 3, "Analyst laptop", "Endpoint", "09:17", "finance.analyst", "FIN-LT-221", "Local downloads", "Warned", "Medium", "PCI-02", "Local copy created"],
      ["E-04", "F-1024", 4, "Email attachment", "Email", "09:21", "finance.analyst", "FIN-LT-221", "external@example.com", "Blocked", "Critical", "PCI-EGRESS-04", "Cardholder file attempted external egress"],
      ["E-05", "F-1024", 5, "AI prompt check", "AI/LLM", "09:24", "finance.analyst", "FIN-LT-221", "AI assistant", "Blocked", "High", "AI-SENSITIVE-01", "Sensitive prompt blocked"],
    ];
    for (const ev of f1Events) insertEvent.run(...ev);

    insertFlow.run("F-1025", "Customer profile sync", "Restricted", "Customer Ops", now);
    const f2Events = [
      ["C-01", "F-1025", 1, "Signup Forms", "Network/Web", "08:02", "customer", "web-client", "Customer CRM", "Allowed", "Low", "GDPR-01", "Records collected"],
      ["C-02", "F-1025", 2, "Customer CRM", "Cloud", "08:05", "sync-worker", "crm-01", "Marketing Sync", "Allowed", "Low", "GDPR-01", "Profile copied"],
      ["C-03", "F-1025", 3, "Partner Export", "Email", "08:11", "marketing.user", "MKT-17", "partner@example.com", "Blocked", "High", "PII-EXTERNAL-02", "External sharing blocked"],
    ];
    for (const ev of f2Events) insertEvent.run(...ev);

    insertFlow.run("F-1026", "Payroll processing", "Confidential", "People", now);
    const f3Events = [
      ["P-01", "F-1026", 1, "HR Workspace", "Cloud", "10:01", "hr.user", "HR-02", "Payroll Engine", "Allowed", "Low", "HR-01", "Employee details updated"],
      ["P-02", "F-1026", 2, "Payroll Engine", "Endpoint", "10:04", "payroll-service", "payroll-01", "Finance Archive", "Allowed", "Low", "HR-01", "Monthly copy retained"],
    ];
    for (const ev of f3Events) insertEvent.run(...ev);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM lineage_provenance").get().count === 0) {
    const insertProv = db.prepare(
      `INSERT INTO lineage_provenance (id, time, source, system, process, target, transform, risk, trust, sensitivity, verified, known_etl, resolution)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')`,
    );
    insertProv.run("L-01", "02:00:04", "Production DB", "PostgreSQL", "etl-daily-backup", "Backup Vault (S3)", "AES-256 encryption", "Low", 99, "Restricted", 1, 1);
    insertProv.run("L-02", "03:15:22", "Customer CRM", "Salesforce", "anonymizer-v3", "Customer Analytics Lake", "SHA-256 hash · PII masked", "Low", 96, "Confidential", 1, 1);
    insertProv.run("L-03", "09:41:10", "Production DB", "PostgreSQL", "user:r.mehta", "Personal Drive", "None", "High", 18, "Restricted", 0, 0);
    insertProv.run("L-04", "11:05:37", "HR Workspace", "Workday", "payroll-sync", "Payroll Engine", "Tokenized IDs", "Med", 72, "Confidential", 0, 0);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM incidents").get().count === 0) {
    const insertInc = db.prepare(
      `INSERT INTO incidents (id, title, policy, user, channel, severity, status, raised, assignee, data_type, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const seedIncs = [
      ["INC-4821", "Cardholder data uploaded to personal cloud", "PCI Exfiltration Block", "r.mehta@corp.io", "Web upload", "Critical", "Open", "4 min ago", "Unassigned", "Payment Card Information"],
      ["INC-4818", "Customer database exported to USB drive", "Removable Media Control", "j.alvarez@corp.io", "USB", "High", "Investigating", "37 min ago", "S. Dutta", "Personal Identifiable Information"],
      ["INC-4809", "Payroll file emailed to external domain", "Outbound Email DLP", "p.nair@corp.io", "Email", "High", "Contained", "2 hrs ago", "A. Rahman", "Employee Records"],
      ["INC-4794", "API key committed to public repository", "Secret Detection", "svc-build", "SaaS", "Critical", "Investigating", "5 hrs ago", "K. Iyer", "Source Code & Secrets"],
      ["INC-4772", "Bulk print of confidential contracts", "Print Monitoring", "l.gomez@corp.io", "Printer", "Medium", "Resolved", "Yesterday", "S. Dutta", "Internal Communications"],
      ["INC-4765", "Screenshot of restricted dashboard", "Screen Capture Guard", "t.wong@corp.io", "Endpoint", "Low", "Resolved", "Yesterday", "A. Rahman", "Personal Identifiable Information"],
    ];
    for (const row of seedIncs) insertInc.run(...row, now);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM endpoints").get().count === 0) {
    const insertEp = db.prepare(
      `INSERT INTO endpoints (id, host, user, os, agent, status, compliance, last_seen, location)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const seedEps = [
      ["EP-1042", "FIN-LT-0142", "r.mehta", "Windows 11", "4.8.2", "At risk", 64, "1 min ago", "Mumbai HQ"],
      ["EP-1038", "ENG-MB-0311", "k.iyer", "macOS 15", "4.8.2", "Protected", 98, "2 min ago", "Bengaluru"],
      ["EP-1027", "HR-LT-0088", "p.nair", "Windows 11", "4.7.9", "Protected", 92, "6 min ago", "Remote"],
      ["EP-1019", "OPS-SRV-004", "svc-ops", "Ubuntu 24.04", "4.8.0", "Protected", 95, "9 min ago", "Data Centre"],
      ["EP-0994", "SAL-LT-0217", "l.gomez", "Windows 10", "4.6.1", "Offline", 41, "3 days ago", "Dubai"],
      ["EP-0981", "MKT-MB-0125", "t.wong", "macOS 14", "4.8.2", "Protected", 89, "14 min ago", "Singapore"],
    ];
    for (const row of seedEps) insertEp.run(...row);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM compliance_controls").get().count === 0) {
    const insertComp = db.prepare(
      `INSERT INTO compliance_controls (framework, control, requirement, status, score, evidence, reviewed)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    );
    const seedComp = [
      ["GDPR", "Art. 32", "Security of processing for personal data", "Compliant", 96, "42 classification policies mapped", "2 days ago"],
      ["PCI DSS 4.0", "Req. 3", "Protect stored account data", "Partial", 78, "1 data store pending tokenisation", "Today"],
      ["HIPAA", "164.312", "Technical safeguards for ePHI", "Compliant", 93, "Health data classifier active", "1 week ago"],
      ["ISO 27001", "A.8.12", "Data leakage prevention", "Compliant", 91, "Endpoint + network DLP enforced", "4 days ago"],
      ["DPDP Act", "Sec. 8", "Reasonable security safeguards", "Gap", 58, "Consent register not yet integrated", "Today"],
    ];
    for (const row of seedComp) insertComp.run(...row);
  }

  if (db.prepare("SELECT COUNT(*) AS count FROM monitor_events").get().count === 0) {
    const insertEvt = db.prepare(
      `INSERT INTO monitor_events (id, time, actor, action, destination, classification, verdict, risk, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const seedEvts = [
      ["EVT-90211", "10:42:18", "r.mehta", "Upload 12 MB archive", "personal-drive.com", "Payment Card Information", "Blocked", 94],
      ["EVT-90210", "10:41:55", "k.iyer", "Git push to remote", "github.com/internal", "Source Code & Secrets", "Allowed", 22],
      ["EVT-90208", "10:41:02", "p.nair", "Email with attachment", "partner-hr.example", "Employee Records", "Quarantined", 71],
      ["EVT-90205", "10:40:31", "j.alvarez", "Copy to removable media", "USB SanDisk 64GB", "Personal Identifiable Information", "Blocked", 88],
      ["EVT-90201", "10:39:47", "t.wong", "Share link created", "SharePoint external", "Internal Communications", "Alerted", 45],
    ];
    for (const row of seedEvts) insertEvt.run(...row, now);
  }
}

export function recordAuditLog(db, actorEmail, module, action, targetId, details = {}) {
  db.prepare(
    `INSERT INTO audit_logs (actor_email, module, action, target_id, details_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  ).run(actorEmail, module, action, String(targetId), JSON.stringify(details), new Date().toISOString());
}
