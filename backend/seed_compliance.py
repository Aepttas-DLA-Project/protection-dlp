"""
Idempotent Compliance Frameworks & Clean-Room Controls Seeder for AepttasShield DLP.

Licensing Policy:
- Strictly MIT / Apache-2.0 / clean-room / public-domain metadata ONLY.
- For copyrighted frameworks (ISO 27001:2022, PCI-DSS v4.0, SOC 2 TSC), only
  control IDs and clean-room paraphrased summaries are stored — NO verbatim prose.
- Outputs:
  1. backend/app/engines/compliance_catalog.json
  2. database/04_seed_compliance_controls.sql
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CATALOG_PATH = os.path.join(os.path.dirname(__file__), "app", "engines", "compliance_catalog.json")
SQL_PATH = os.path.join(ROOT_DIR, "database", "04_seed_compliance_controls.sql")

FRAMEWORKS: List[Dict[str, Any]] = [
    {
        "name": "DPDP Act",
        "version": "2023",
        "description": "India Digital Personal Data Protection Act 2023 (clean-room DLP control mapping).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "public-statute-metadata",
        "rule_tags": ["DPDP"],
    },
    {
        "name": "GDPR",
        "version": "2018",
        "description": "EU General Data Protection Regulation (clean-room DLP control mapping).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "public-statute-metadata",
        "rule_tags": ["GDPR"],
    },
    {
        "name": "HIPAA",
        "version": "1996",
        "description": "US Health Insurance Portability and Accountability Act Security Rule (public-domain metadata).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "public-domain-metadata",
        "rule_tags": ["HIPAA", "HITECH"],
    },
    {
        "name": "PCI-DSS",
        "version": "4.0",
        "description": "Payment Card Industry Data Security Standard v4.0 (clean-room IDs and paraphrased metadata only).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "clean-room-id-mapping",
        "rule_tags": ["PCI-DSS"],
    },
    {
        "name": "NIST CSF",
        "version": "2.0",
        "description": "NIST Cybersecurity Framework 2.0 (US federal public-domain metadata).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "public-domain-metadata",
        "rule_tags": ["DPDP", "GDPR", "HIPAA", "PCI-DSS", "ISO 27001", "SOC2", "SOX", "GLBA", "CCPA", "PDPL", "SAMA", "AML", "IP Protection"],
    },
    {
        "name": "ISO 27001",
        "version": "2022",
        "description": "ISO/IEC 27001:2022 Annex A (clean-room IDs and paraphrased metadata only).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "clean-room-id-mapping",
        "rule_tags": ["ISO 27001", "IP Protection"],
    },
    {
        "name": "SOC 2",
        "version": "2017/2022",
        "description": "AICPA Trust Services Criteria (clean-room IDs and paraphrased metadata only).",
        "status": "ACTIVE",
        "license": "MIT",
        "source": "clean-room-id-mapping",
        "rule_tags": ["SOC2", "ISO 27001"],
    },
]

# Format: (framework_name, control_code, control_name, description, severity, license, source)
_RAW_CONTROLS = [
    # --- DPDP Act 2023 (8 controls, public statute metadata) ---
    ("DPDP Act", "SEC-4", "Lawful Processing Basis", "Ensure personal data is processed only for lawful purposes covered by active policy rules.", "HIGH", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-6", "Consent and Purpose Limitation", "Restrict transfer of personal data outside approved channels and declared purposes.", "HIGH", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-8(4)", "Technical and Organizational Controls", "Enforce automated detection and blocking controls for Indian PII such as Aadhaar and PAN.", "CRITICAL", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-8(5)", "Reasonable Security Safeguards", "Prevent unauthorized exfiltration of personal data via USB, email, cloud, and GenAI prompts.", "CRITICAL", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-8(6)", "Personal Data Breach Audit Trail", "Maintain structured incident and policy decision logs supporting breach reporting timelines.", "HIGH", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-8(7)", "Retention and Erasure Support", "Track data locations through discovery and lineage scans to support deletion requests.", "MEDIUM", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-10", "Significant Data Fiduciary Oversight", "Apply elevated risk scoring, periodic review, and exception expiry for high-impact data flows.", "HIGH", "MIT", "public-statute-metadata"),
    ("DPDP Act", "SEC-16", "Cross-Border Transfer Restriction", "Monitor and gate outbound transfers of personal data to unapproved external destinations.", "HIGH", "MIT", "public-statute-metadata"),

    # --- GDPR 2018 (9 controls, public EU statute metadata) ---
    ("GDPR", "Art.5(1)(f)", "Integrity and Confidentiality", "Protect personal data against accidental loss, unauthorized disclosure, or alteration.", "HIGH", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.24", "Controller Accountability", "Maintain versioned DLP policies and decision audit logs demonstrating governance.", "MEDIUM", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.25", "Data Protection by Design and Default", "Enforce inline redaction, masking, and least-exposure defaults across monitored channels.", "HIGH", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.28", "Processor Transfer Controls", "Verify approved destinations and exceptions before external processor sharing.", "MEDIUM", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.30", "Processing Activity Records", "Record channel lineage, classification tags, and policy outcomes for EU personal data.", "MEDIUM", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.32", "Security of Processing", "Apply technical controls including secret/PII detection, EDM hashing, and endpoint enforcement.", "CRITICAL", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.33", "Breach Notification Readiness", "Generate timestamped SOC evidence logs supporting rapid assessment of exposure events.", "HIGH", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.44", "Cross-Border Transfer Governance", "Evaluate outbound cloud, email, and GenAI egress against approved domain lists.", "HIGH", "MIT", "public-statute-metadata"),
    ("GDPR", "Art.46", "Transfer Safeguard Enforcement", "Require time-bounded policy exceptions for authorized transfers to external recipients.", "HIGH", "MIT", "public-statute-metadata"),

    # --- HIPAA 1996 Security Rule (8 controls, US federal public domain metadata) ---
    ("HIPAA", "164.308(a)(1)", "Security Management Process", "Assess sensitive PHI exposure risks continuously and apply prioritized DLP policies.", "HIGH", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.308(a)(3)", "Workforce Security Controls", "Restrict PHI handling and exception grants to authorized principals with expiry dates.", "HIGH", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.308(a)(5)", "Security Awareness Reinforcement", "Surface policy warnings and user-facing messages when potential PHI leakage occurs.", "MEDIUM", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.308(a)(6)", "Security Incident Procedures", "Capture, escalate, and retain evidence for blocked or alerted PHI exfiltration events.", "CRITICAL", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.310(b)", "Workstation and Media Safeguards", "Monitor clipboard, print, screenshot, and removable USB transfers involving PHI.", "HIGH", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.312(a)(1)", "Access and Exfiltration Controls", "Detect and block unauthorized access or movement of clinical identifiers and MRNs.", "CRITICAL", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.312(b)", "Audit Controls", "Maintain append-only policy evaluation and compliance audit history records.", "HIGH", "MIT", "public-domain-metadata"),
    ("HIPAA", "164.312(e)(1)", "Transmission Security", "Inspect and gate outbound email, cloud upload, and GenAI transmissions carrying PHI.", "CRITICAL", "MIT", "public-domain-metadata"),

    # --- PCI-DSS v4.0 (8 clean-room paraphrased controls — NO verbatim prose) ---
    ("PCI-DSS", "Req-3.1", "Minimize Stored Payment Data", "Discover and classify cardholder data at rest to reduce unnecessary storage footprint.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-3.4", "Mask Card Number Exposure", "Redact or scrub detected payment card numbers before outbound sharing or AI prompts.", "CRITICAL", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-3.5", "Safeguard Primary Account Numbers", "Block unauthorized copies or exports of PAN/CVV patterns to removable media or cloud.", "CRITICAL", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-4.2", "Protect Card Data in Transit", "Evaluate external email and web egress to stop unapproved transmission of payment data.", "CRITICAL", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-6.2", "Secure Development Secret Hygiene", "Detect payment gateway keys, API tokens, and private keys before leaving endpoints.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-8.2", "Protect Authentication Credentials", "Flag hardcoded passwords, access tokens, and Basic Auth headers across channels.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-10.2", "Record Security Policy Events", "Log every detection and enforcement outcome to append-only audit and SIEM streams.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("PCI-DSS", "Req-12.10", "Incident Response Support", "Link policy blocks and exceptions directly to structured compliance evidence records.", "MEDIUM", "MIT", "clean-room-id-mapping"),

    # --- NIST CSF 2.0 (10 US federal public-domain metadata controls) ---
    ("NIST CSF", "GV.OC-03", "Legal and Regulatory Alignment", "Map active DLP detection rules and policies to applicable privacy and security laws.", "HIGH", "MIT", "public-domain-metadata"),
    ("NIST CSF", "GV.PO-01", "Data Protection Policy Governance", "Maintain versioned, auditable policies with defined actions, severities, and priorities.", "MEDIUM", "MIT", "public-domain-metadata"),
    ("NIST CSF", "ID.AM-05", "Data Sensitivity Classification", "Classify scanned files, prompts, and events into tiered sensitivity levels.", "HIGH", "MIT", "public-domain-metadata"),
    ("NIST CSF", "ID.AM-07", "Data and Metadata Inventory", "Track discovered sensitive data locations and cross-channel lineage metadata.", "MEDIUM", "MIT", "public-domain-metadata"),
    ("NIST CSF", "PR.DS-01", "Data-at-Rest Protection", "Scan endpoints and repositories to flag exposed PII, financial records, and secrets.", "HIGH", "MIT", "public-domain-metadata"),
    ("NIST CSF", "PR.DS-02", "Data-in-Transit Protection", "Inspect outbound email, cloud upload, and external sharing channels for restricted data.", "CRITICAL", "MIT", "public-domain-metadata"),
    ("NIST CSF", "PR.DS-10", "Data-in-Use Protection", "Enforce real-time clipboard, screenshot, print, and GenAI prompt inspection controls.", "CRITICAL", "MIT", "public-domain-metadata"),
    ("NIST CSF", "PR.AA-05", "Scoped Exception Management", "Grant policy exceptions only per principal with documented justification and expiry.", "HIGH", "MIT", "public-domain-metadata"),
    ("NIST CSF", "DE.CM-03", "User Activity Anomaly Monitoring", "Feed DLP detections into UEBA scoring to spot after-hours or chained exfiltration.", "HIGH", "MIT", "public-domain-metadata"),
    ("NIST CSF", "RS.MA-01", "Incident Evidence and Response", "Preserve structured evidence records tied to policy evaluations for incident triage.", "HIGH", "MIT", "public-domain-metadata"),

    # --- ISO 27001:2022 Annex A (9 clean-room paraphrased controls — NO verbatim prose) ---
    ("ISO 27001", "A.5.12", "Information Classification", "Apply consistent sensitivity tiers across endpoints, emails, cloud uploads, and scans.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.5.13", "Information Labeling", "Attach structured classification tags and regulatory markers to discovered assets.", "MEDIUM", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.5.14", "Information Transfer Safeguards", "Evaluate transfers across USB, email, cloud, and mobile channels against active policy.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.5.34", "Privacy and PII Protection", "Detect regional personal identifiers and enforce least-exposure transmission rules.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.8.10", "Data Deletion Readiness", "Identify residual sensitive files at rest so teams can verify controlled cleanup.", "MEDIUM", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.8.11", "Data Masking and Redaction", "Automatically redact sensitive strings before content reaches external AI tools.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.8.12", "Data Leakage Prevention", "Operate unified endpoint and server detection rules blocking unauthorized data egress.", "CRITICAL", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.8.15", "Event Logging and Audit Trail", "Record immutable policy evaluation outcomes, actors, timestamps, and explanations.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("ISO 27001", "A.8.24", "Secret and Private Key Protection", "Detect exposed private keys, cloud credentials, and database URIs with active alerts.", "CRITICAL", "MIT", "clean-room-id-mapping"),

    # --- SOC 2 TSC 2017/2022 (8 clean-room paraphrased controls — NO verbatim prose) ---
    ("SOC 2", "CC6.1", "Logical Access Boundaries", "Restrict sensitive data egress and privileged policy changes through authenticated APIs.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "CC6.6", "External Boundary Protection", "Block or quarantine sensitive payloads crossing untrusted SaaS, webmail, or AI borders.", "CRITICAL", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "CC6.7", "Transmission Data Protection", "Inspect outbound communications and strip or redact restricted secrets and PII.", "CRITICAL", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "CC7.2", "Anomaly and Event Monitoring", "Aggregate endpoint and cloud DLP alerts for UEBA anomaly detection and escalation.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "CC7.3", "Security Event Evaluation", "Evaluate every detection event against prioritized policy conditions and exceptions.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "CC7.4", "Incident Response Execution", "Generate traceable evidence and audit history rows supporting security triage.", "MEDIUM", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "C1.1", "Confidential Data Identification", "Identify confidential IP, credentials, and regulated records via regex and EDM hashing.", "HIGH", "MIT", "clean-room-id-mapping"),
    ("SOC 2", "C1.2", "Confidential Data Transfer Control", "Enforce policy actions and time-limited exceptions on outbound confidential transfers.", "HIGH", "MIT", "clean-room-id-mapping"),
]

CONTROLS: List[Dict[str, Any]] = [
    {
        "framework_name": fw,
        "control_code": code,
        "control_name": name,
        "description": desc,
        "severity": sev,
        "license": lic,
        "source": src,
    }
    for fw, code, name, desc, sev, lic, src in _RAW_CONTROLS
]


def _sql_esc(value: str) -> str:
    return value.replace("'", "''")


def build_catalog() -> Dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "license_boundary": "MIT / Apache-2.0 / clean-room / public-domain metadata only",
        "frameworks": FRAMEWORKS,
        "controls": CONTROLS,
    }


def render_sql(catalog: Dict[str, Any]) -> str:
    lines = [
        "-- AepttasShield Phase 3: Idempotent Compliance Frameworks & Controls Seed",
        "-- Strictly MIT / clean-room / public-domain metadata ONLY.",
        "-- No AGPL, no CC BY-ND, no CC-BY-SA, no verbatim ISO/PCI/SOC 2 prose.",
        "-- Safe to execute repeatedly (idempotent WHERE NOT EXISTS / ON CONFLICT).",
        "",
        "-- 1. Compliance Frameworks (preserves existing 4 + adds NIST CSF, ISO 27001, SOC 2)",
    ]
    for fw in catalog["frameworks"]:
        lines.append(
            "INSERT INTO public.compliance_frameworks (name, version, description, status)\n"
            f"SELECT '{_sql_esc(fw['name'])}', '{_sql_esc(fw['version'])}', "
            f"'{_sql_esc(fw['description'])}', '{_sql_esc(fw['status'])}'\n"
            f"WHERE NOT EXISTS (SELECT 1 FROM public.compliance_frameworks WHERE name = '{_sql_esc(fw['name'])}');"
        )
    lines.append("")
    lines.append("-- 2. Compliance Controls (idempotent per framework_id + control_code)")
    for ctrl in catalog["controls"]:
        lines.append(
            "INSERT INTO public.compliance_controls "
            "(framework_id, control_code, control_name, description, severity)\n"
            f"SELECT f.framework_id, '{_sql_esc(ctrl['control_code'])}', "
            f"'{_sql_esc(ctrl['control_name'])}', '{_sql_esc(ctrl['description'])}', "
            f"'{_sql_esc(ctrl['severity'])}'\n"
            f"FROM public.compliance_frameworks f WHERE f.name = '{_sql_esc(ctrl['framework_name'])}'\n"
            "ON CONFLICT (framework_id, control_code) DO NOTHING;"
        )
    lines.append("")
    return "\n".join(lines)


def write_artifacts() -> Dict[str, Any]:
    catalog = build_catalog()
    os.makedirs(os.path.dirname(CATALOG_PATH), exist_ok=True)
    os.makedirs(os.path.dirname(SQL_PATH), exist_ok=True)
    with open(CATALOG_PATH, "w", encoding="utf-8") as f:
        json.dump(catalog, f, indent=2)
    with open(SQL_PATH, "w", encoding="utf-8") as f:
        f.write(render_sql(catalog))
    return catalog


def seed_repository(repo: Any) -> Dict[str, int]:
    """Idempotently seed frameworks and controls into any ComplianceRepository."""
    catalog = build_catalog()
    fw_created = 0
    ctrl_created = 0
    fw_ids: Dict[str, int] = {}

    for fw in catalog["frameworks"]:
        row, created = repo.upsert_framework(
            name=fw["name"],
            version=fw["version"],
            description=fw["description"],
            status=fw["status"],
        )
        fw_ids[fw["name"]] = row["framework_id"]
        if created:
            fw_created += 1

    for ctrl in catalog["controls"]:
        _, created = repo.upsert_control(
            framework_id=fw_ids[ctrl["framework_name"]],
            control_code=ctrl["control_code"],
            control_name=ctrl["control_name"],
            description=ctrl["description"],
            severity=ctrl["severity"],
        )
        if created:
            ctrl_created += 1

    return {
        "frameworks_total": len(catalog["frameworks"]),
        "frameworks_created": fw_created,
        "controls_total": len(catalog["controls"]),
        "controls_created": ctrl_created,
    }


def compute_rule_coverage(rules_path: str | None = None) -> Dict[str, Any]:
    if rules_path is None:
        rules_path = os.path.join(os.path.dirname(__file__), "app", "engines", "compliance_rules.json")
    with open(rules_path, "r", encoding="utf-8") as f:
        rules = json.load(f)
    covered_tags = {tag.upper() for fw in FRAMEWORKS for tag in fw["rule_tags"]}
    mapped_rules = 0
    unmapped_rule_names: List[str] = []
    for r in rules:
        r_tags = {t.upper() for t in r.get("frameworks", [])}
        if r_tags & covered_tags:
            mapped_rules += 1
        else:
            unmapped_rule_names.append(r["name"])
    return {
        "total_rules": len(rules),
        "mapped_rules": mapped_rules,
        "unmapped_rules": len(unmapped_rule_names),
        "coverage_pct": round((mapped_rules / len(rules)) * 100, 1) if rules else 0.0,
        "unmapped_sample": unmapped_rule_names[:10],
    }


if __name__ == "__main__":
    cat = write_artifacts()
    cov = compute_rule_coverage()
    print(f"Wrote {len(cat['frameworks'])} frameworks and {len(cat['controls'])} controls")
    print(f"  JSON: {CATALOG_PATH}")
    print(f"  SQL : {SQL_PATH}")
    print(f"  Rule coverage: {cov['mapped_rules']}/{cov['total_rules']} ({cov['coverage_pct']}%)")
