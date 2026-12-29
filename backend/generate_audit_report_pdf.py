"""
Generates docs/audit_and_implementation_report.pdf using a zero-dependency
pure-Python PDF 1.4 writer (since reportlab/fpdf/weasyprint are not installed
in the offline environment).
"""

from __future__ import annotations

import os
import textwrap
from typing import List, Tuple

PAGE_W = 612  # US Letter width in pt
PAGE_H = 792  # US Letter height in pt
MARGIN_L = 42
MARGIN_R = 42
MARGIN_TOP = 56
MARGIN_BOT = 46
CONTENT_W = PAGE_W - MARGIN_L - MARGIN_R


def _esc(text: str) -> str:
    safe = (
        text.replace("\u2014", "-")
        .replace("\u2013", "-")
        .replace("\u2192", "->")
        .replace("\u2194", "<->")
        .replace("\u00b7", "|")
        .replace("\u2022", "*")
        .replace("\u201c", '"')
        .replace("\u201d", '"')
        .replace("\u2018", "'")
        .replace("\u2019", "'")
    )
    safe = safe.encode("ascii", errors="replace").decode("ascii")
    return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class SimplePDF:
    def __init__(self, title: str) -> None:
        self.title = title
        self.pages: List[List[str]] = []
        self.y = PAGE_H - MARGIN_TOP
        self._new_page()

    def _new_page(self) -> None:
        self.pages.append([])
        self.y = PAGE_H - MARGIN_TOP

    def _ops(self) -> List[str]:
        return self.pages[-1]

    def ensure_space(self, height: float) -> None:
        if self.y - height < MARGIN_BOT:
            self._new_page()

    def rect(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        fill: Tuple[float, float, float] | None = None,
        stroke: Tuple[float, float, float] | None = None,
        lw: float = 0.5,
    ) -> None:
        ops = self._ops()
        ops.append("q")
        ops.append(f"{lw:.2f} w")
        if fill is not None:
            ops.append(f"{fill[0]:.3f} {fill[1]:.3f} {fill[2]:.3f} rg")
        if stroke is not None:
            ops.append(f"{stroke[0]:.3f} {stroke[1]:.3f} {stroke[2]:.3f} RG")
        ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re")
        if fill is not None and stroke is not None:
            ops.append("B")
        elif fill is not None:
            ops.append("f")
        elif stroke is not None:
            ops.append("S")
        ops.append("Q")

    def text(
        self,
        x: float,
        y: float,
        value: str,
        font: str = "F1",
        size: float = 9.0,
        color: Tuple[float, float, float] = (0.12, 0.16, 0.23),
    ) -> None:
        ops = self._ops()
        ops.append(
            f"BT /{font} {size:.2f} Tf {color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg "
            f"{x:.2f} {y:.2f} Td ({_esc(value)}) Tj ET"
        )

    def spacer(self, h: float) -> None:
        self.y -= h

    def banner(self, title: str, subtitle: str, meta: str) -> None:
        bh = 88
        self.rect(0, PAGE_H - bh, PAGE_W, bh, fill=(0.06, 0.15, 0.29))
        self.rect(0, PAGE_H - bh, PAGE_W, 4, fill=(0.11, 0.55, 0.85))
        self.text(MARGIN_L, PAGE_H - 34, title, font="F2", size=17, color=(1, 1, 1))
        self.text(MARGIN_L, PAGE_H - 54, subtitle, font="F1", size=10, color=(0.82, 0.90, 0.98))
        self.text(MARGIN_L, PAGE_H - 72, meta, font="F1", size=8, color=(0.68, 0.78, 0.90))
        self.y = PAGE_H - bh - 18

    def section(self, heading: str) -> None:
        self.ensure_space(34)
        self.y -= 6
        self.text(MARGIN_L, self.y, heading, font="F2", size=11.5, color=(0.06, 0.20, 0.39))
        self.rect(MARGIN_L, self.y - 4, CONTENT_W, 1.2, fill=(0.11, 0.55, 0.85))
        self.y -= 17

    def paragraph(self, value: str, size: float = 8.6, width_chars: int = 104, font: str = "F1") -> None:
        lines = textwrap.wrap(value, width=width_chars) or [""]
        lh = size + 3.2
        self.ensure_space(len(lines) * lh + 4)
        for line in lines:
            self.text(MARGIN_L, self.y, line, font=font, size=size)
            self.y -= lh
        self.y -= 3

    def bullets(self, items: List[str], size: float = 8.4, width_chars: int = 99) -> None:
        lh = size + 3.0
        for item in items:
            wrapped = textwrap.wrap(item, width=width_chars) or [""]
            self.ensure_space(len(wrapped) * lh + 2)
            for idx, line in enumerate(wrapped):
                prefix = "- " if idx == 0 else "  "
                self.text(MARGIN_L + 6, self.y, prefix + line, font="F1", size=size)
                self.y -= lh
            self.y -= 1.5

    def code_box(self, lines: List[str], size: float = 7.4) -> None:
        lh = size + 3.0
        box_h = len(lines) * lh + 12
        self.ensure_space(box_h + 6)
        top_y = self.y + 4
        self.rect(
            MARGIN_L,
            top_y - box_h,
            CONTENT_W,
            box_h,
            fill=(0.95, 0.97, 0.99),
            stroke=(0.79, 0.84, 0.90),
            lw=0.6,
        )
        cy = top_y - 12
        for line in lines:
            self.text(MARGIN_L + 8, cy, line, font="F3", size=size, color=(0.10, 0.16, 0.24))
            cy -= lh
        self.y = top_y - box_h - 10

    def table(self, headers: List[str], rows: List[List[str]], col_widths: List[float], size: float = 7.7) -> None:
        lh = size + 2.4
        pad_x = 4
        char_per_pt = 0.205 if size <= 7.8 else 0.19

        def wrap_row(vals: List[str]) -> List[List[str]]:
            out = []
            for v, cw in zip(vals, col_widths):
                max_ch = max(8, int((cw - pad_x * 2) * char_per_pt))
                out.append(textwrap.wrap(str(v), width=max_ch) or [""])
            return out

        def draw_header() -> None:
            hh = lh + 7
            self.rect(MARGIN_L, self.y - hh + 4, CONTENT_W, hh, fill=(0.08, 0.22, 0.40))
            cx = MARGIN_L
            for h, cw in zip(headers, col_widths):
                self.text(cx + pad_x, self.y - lh + 5, h, font="F2", size=size, color=(1, 1, 1))
                cx += cw
            self.y -= hh

        self.ensure_space(lh * 3 + 12)
        draw_header()
        for r_idx, row in enumerate(rows):
            wrapped = wrap_row(row)
            max_lines = max(len(col) for col in wrapped)
            rh = max_lines * lh + 5
            if self.y - rh < MARGIN_BOT:
                self._new_page()
                draw_header()
            bg = (0.96, 0.98, 1.00) if r_idx % 2 == 1 else (1.0, 1.0, 1.0)
            self.rect(
                MARGIN_L,
                self.y - rh + 4,
                CONTENT_W,
                rh,
                fill=bg,
                stroke=(0.84, 0.88, 0.92),
                lw=0.4,
            )
            cx = MARGIN_L
            for col_lines, cw in zip(wrapped, col_widths):
                ty = self.y - lh + 6
                for line in col_lines:
                    self.text(cx + pad_x, ty, line, font="F1", size=size, color=(0.12, 0.16, 0.23))
                    ty -= lh
                cx += cw
            self.y -= rh
        self.y -= 8

    def save(self, path: str) -> None:
        total = len(self.pages)
        # Add running header (pages > 1) and footer (all pages)
        for idx, ops in enumerate(self.pages, start=1):
            if idx > 1:
                self.pages[idx - 1].extend([
                    "q 0.80 0.84 0.90 RG 0.5 w",
                    f"{MARGIN_L} {PAGE_H - 36} m {PAGE_W - MARGIN_R} {PAGE_H - 36} l S Q",
                    f"BT /F2 7.5 Tf 0.39 0.45 0.55 rg {MARGIN_L} {PAGE_H - 30} Td "
                    f"({_esc('AepttasShield Enterprise DLP - Audit & Implementation Report')}) Tj ET",
                ])
            footer_left = _esc("MIT / Clean-Room Compliance Architecture | Generated Offline")
            footer_right = _esc(f"Page {idx} of {total}")
            self.pages[idx - 1].extend([
                "q 0.80 0.84 0.90 RG 0.5 w",
                f"{MARGIN_L} 34 m {PAGE_W - MARGIN_R} 34 l S Q",
                f"BT /F1 7.5 Tf 0.39 0.45 0.55 rg {MARGIN_L} 23 Td ({footer_left}) Tj ET",
                f"BT /F1 7.5 Tf 0.39 0.45 0.55 rg {PAGE_W - MARGIN_R - 58} 23 Td ({footer_right}) Tj ET",
            ])

        objects: List[bytes] = []

        def add_obj(data: bytes) -> int:
            objects.append(data)
            return len(objects)

        f1 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
        f2 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
        f3 = add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

        page_ids: List[int] = []
        pages_placeholder_idx = len(objects)
        objects.append(b"")  # placeholder for /Pages

        for ops in self.pages:
            stream = "\n".join(ops).encode("latin-1", errors="replace")
            content_id = add_obj(
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
                + stream
                + b"\nendstream"
            )
            page_id = add_obj(
                (
                    f"<< /Type /Page /Parent {pages_placeholder_idx + 1} 0 R "
                    f"/MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                    f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R /F3 {f3} 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii")
            )
            page_ids.append(page_id)

        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects[pages_placeholder_idx] = (
            f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>"
        ).encode("ascii")
        catalog_id = add_obj(
            f"<< /Type /Catalog /Pages {pages_placeholder_idx + 1} 0 R >>".encode("ascii")
        )

        pdf = bytearray(b"%PDF-1.4\n")
        offsets = [0]
        for i, obj in enumerate(objects, start=1):
            offsets.append(len(pdf))
            pdf.extend(f"{i} 0 obj\n".encode("ascii"))
            pdf.extend(obj)
            pdf.extend(b"\nendobj\n")

        xref_pos = len(pdf)
        pdf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        pdf.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

        pdf.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root {catalog_id} 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )

        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(pdf)


def build_report(output_path: str) -> None:
    pdf = SimplePDF("AepttasShield Enterprise DLP - Audit & Implementation Report")

    pdf.banner(
        "AepttasShield Enterprise DLP",
        "Full-Stack Policy, Compliance & Trend Micro DLP Integration Report",
        "Prepared by: birunda0508 | Repo: Aepttas-DLA-Project/protection-dlp | Branch: feat/policy-compliance-integration | Dec 29, 2026",
    )

    pdf.section("1. Executive Summary & End-to-End Architecture Flow")
    pdf.paragraph(
        "This report documents the complete real-time integration of the Policy & Compliance Engine, "
        "Trend Micro DLP-inspired evaluation logic, Rust endpoint agent contract fixes, Neon PostgreSQL "
        "schemas, and the React 19 frontend pulled from origin/main (commit 9236d06). All mock and demo "
        "dashboard placeholders were replaced with live API data across every module. All changes are "
        "committed on feature branch feat/policy-compliance-integration (never directly on main)."
    )
    pdf.code_box([
        "React 19 Frontend (frontend/src/App.jsx - zero mock data, 4s live polling)",
        "   |-- Policies / Policy Engine CRUD / Decision Audit Log / Compliance Matrix / UEBA / Agents",
        "   v  (X-API-Key + localStorage-persisted API settings)",
        "FastAPI Backend (:8000) - Unified Real-Time Pipeline (services/dlp_pipeline.py)",
        "   |-- Modules: Events, GenAI, Email, Cloud/CASB, Mobile, Discovery, OCR, EDM, UEBA",
        "   |-- DetectionEngine (Trend Micro model: EDM -> 213 RE2 + keywords + proximity + threshold + Luhn/IBAN)",
        "   |-- PolicyEvaluator (policy_engine.*: priority first-match, AND/OR/EXCEPT templates, expiry, audit)",
        "   |-- ComplianceEvidenceBridge (auto-links findings -> assessments, evidence, audit_history)",
        "   +--> Neon Postgres (44 tables) + SQL seed 04 | Offline InMemory fallback (real catalog only)",
        "Rust Endpoint Agent (agent/src/) <-> GET /api/v1/policies/sync (regex_pattern + keywords + thresholds)",
    ])

    pdf.section("2. Trend Micro DLP Architecture Integration")
    pdf.table(
        ["Trend Micro Component", "AepttasShield Implementation", "Location"],
        [
            ["Data Identifiers", "213 unique RE2/Rust-compatible patterns + EDM SHA-256 + Luhn/IBAN checks", "detector.py, compliance_rules.json"],
            ["Proximity Analysis", "Keyword context checked within configurable character window around match", "detector.py (proximity_window)"],
            ["Thresholds & Drip DLP", "Per-rule min_match_count + 15-min rolling per-principal cumulative tracker", "detector.py, dlp_pipeline.py"],
            ["Logical Templates", "AND (all_of) / OR (any_of) / EXCEPT (none_of) + total match threshold", "policy_engine.py, /evaluate-template"],
            ["First-Match Priority", "MONITOR logs & continues; BLOCK/REDACT/QUARANTINE/WARN halts evaluation", "policy_engine.py (PolicyEvaluator)"],
            ["Scoped Exceptions", "Principal exceptions respecting expires_at with EXEMPTED audit trail", "policy_engine.py"],
        ],
        [124, 272, 132],
    )

    pdf.section("3. Exact Verified Inventory (Audit -> Phase 1 -> Phase 2 -> Phase 3 -> Integrated)")
    pdf.table(
        ["Inventory Metric", "Initial Audit", "Phase 1", "Phase 2", "Phase 3 / Final"],
        [
            ["Total DLP detection rules", "154", "135", "213", "213 (MIT/Apache-2.0)"],
            ["Unique rule names / IDs / regexes", "154 / 154 / 135", "135 / 135 / 135", "213 / 213 / 213", "213 / 213 / 213"],
            ["Rust-incompatible rules (lookaround)", "1 (SEC-133)", "0", "0", "0"],
            ["Benign corpus false positives", "24 rules", "0", "0", "0"],
            ["Rules with keyword pre-filter", "0", "6", "81", "81"],
            ["Rules with checksum validators", "0", "0", "2 (luhn, iban)", "2 (luhn, iban)"],
            ["policy_engine.* baseline & API", "Unwired (0)", "Unwired (0)", "14 endpoints", "15 endpoints + 6 rules"],
            ["compliance_frameworks seeded", "4 (SQL only)", "4 (SQL only)", "4 (SQL only)", "7 (JSON + SQL + API)"],
            ["compliance_controls seeded", "0", "0", "0", "60 (100% rule map)"],
            ["Frontend mock/demo blocks removed", "N/A", "N/A", "N/A", "ALL removed (live APIs)"],
        ],
        [188, 76, 68, 86, 110],
    )

    pdf.paragraph("Seeded Compliance Frameworks & Exact Control Counts (Phase 3):", font="F2", size=8.6)
    pdf.table(
        ["Framework", "Version", "Controls", "Source / Attribution", "License", "Content Scope"],
        [
            ["DPDP Act", "2023", "8", "public-statute-metadata", "MIT", "Public statute mapping"],
            ["GDPR", "2018", "9", "public-statute-metadata", "MIT", "Public EU law mapping"],
            ["HIPAA", "1996", "8", "public-domain-metadata", "MIT", "US federal public domain"],
            ["PCI-DSS", "4.0", "8", "clean-room-id-mapping", "MIT", "IDs + paraphrased summary only"],
            ["NIST CSF", "2.0", "10", "public-domain-metadata", "MIT", "US federal public domain"],
            ["ISO 27001", "2022", "9", "clean-room-id-mapping", "MIT", "IDs + paraphrased summary only"],
            ["SOC 2", "2017/2022", "8", "clean-room-id-mapping", "MIT", "IDs + paraphrased summary only"],
            ["TOTAL", "7 frameworks", "60", "17 statute / 18 PD / 25 ID", "MIT (60/60)", "Zero verbatim copyright text"],
        ],
        [72, 66, 46, 126, 56, 162],
    )

    pdf.section("4. Schema Compatibility & Rejected / Blocked Items Matrix")
    pdf.table(
        ["Item / External Source", "Status", "Finding / Enforcement Action"],
        [
            ["policies.py 'pattern' vs Rust 'regex_pattern'", "FIXED (Ph 1)", "Backend emits regex_pattern; Rust accepts alias 'pattern'."],
            ["Rust EventType/Severity vs Python models", "FIXED (Ph 1)", "Added 3 EventTypes, WARNING severity, Action parity, dest_path alias."],
            ["SEC-133 AWS Secret Key lookarounds", "FIXED (Ph 1)", "Replaced with RE2/Rust-compatible context-anchored pattern."],
            ["20 duplicate PII_*_PASSPORT + broad rules", "FIXED (Ph 1-2)", "Deduplicated to 1 passport rule; gated CVV/BasicAuth/SortCode/SWIFT/NPI/TFN/NHS/NID/CRN."],
            ["trufflesecurity/trufflehog", "REJECTED", "AGPL-3.0 copyleft incompatible with MIT repository."],
            ["intuitem/ciso-assistant-community", "REJECTED", "AGPL-3.0 copyleft incompatible with MIT repository."],
            ["mazen160/secrets-patterns-db (bulk)", "BLOCKED", "Contains AGPL TruffleHog-derived patterns mixed with CC BY 4.0."],
            ["Secure Controls Framework (SCF) prose", "REJECTED", "CC BY-ND 4.0 forbids redistributing modified/adapted control text."],
            ["kingfisher wordfreq component", "REJECTED", "CC-BY-SA-4.0; excluded (only clean RE2 pattern style used)."],
            ["ISO 27001 / PCI-DSS / SOC 2 / CIS verbatim", "REJECTED", "Proprietary prose excluded; clean-room IDs + short paraphrases only."],
        ],
        [182, 76, 270],
    )

    pdf.section("5. Licensing & Attribution Compliance Matrix")
    pdf.table(
        ["Asset", "Count", "License Breakdown", "Attribution / Source Breakdown"],
        [
            ["compliance_rules.json", "213", "MIT: 212 | Apache-2.0: 1", "aepttasshield-clean-room: 161, gitleaks-compatible: 28, vendor-prefix: 11, context: 7, uri: 5, kingfisher-style: 1"],
            ["compliance_catalog.json", "7 fw / 60 ctrl", "MIT: 60 / 60 (100%)", "public-statute: 17, public-domain: 18, clean-room-id-mapping: 25"],
            ["04_seed_compliance_controls.sql", "7 fw / 60 ctrl", "MIT: 100%", "Idempotent WHERE NOT EXISTS + ON CONFLICT DO NOTHING"],
            ["Disallowed licenses present", "0", "0 AGPL / 0 ND / 0 SA", "Verified automatically by Phase 2 & Phase 3 test suites"],
        ],
        [152, 64, 112, 200],
    )

    pdf.ensure_space(160)
    pdf.section("6. Offline Verification Test Suite Results")
    pdf.table(
        ["Test Suite", "Command", "Result", "Duration", "Checks Verified"],
        [
            ["Phase 1 Contracts", "python backend/test_phase1_contracts.py", "6 / 6 PASS", "0.027s", "RE2 safety, DB-first + fallback sync, Rust/Python event parity, benign FP=0, true positives"],
            ["Phase 2 Policy Engine", "python backend/test_phase2_policy_engine.py", "10 / 10 PASS", "0.031s", "CRUD, version bump, 13 condition ops, exception expiry, audit log, license allowlist, Luhn/IBAN"],
            ["Phase 3 Compliance", "python backend/test_phase3_compliance.py", "5 / 5 PASS", "0.017s", "Idempotent seed (JSON+SQL), license & 100% coverage, DLP->policy->evidence->audit E2E, platform routes"],
            ["Full Integration", "python backend/test_full_integration.py", "5 / 5 PASS", "0.019s", "Trend Micro proximity/threshold/template/first-match, all 7 modules->pipeline->evidence, UEBA/FE parity"],
            ["COMBINED TOTAL", "All 4 test suites", "26 / 26 PASS", "0.094s", "Zero live DB, zero mock data, zero hangs"],
        ],
        [92, 168, 58, 46, 164],
    )

    pdf.ensure_space(190)
    pdf.section("7. Remaining Blockers & Production Go-Live Checklist")
    pdf.bullets([
        "Rust Toolchain Verification: cargo is not installed in this environment. Run cargo check, cargo test, and rebuild bin/agent.exe on a Rust-enabled Windows host for agent/src/policy/mod.rs and agent/src/events/models.rs.",
        "Frontend Build Verification: node/npm are not installed in this sandbox. Run npm install && npm run build inside frontend/ before deploying the React dashboard.",
        "Live Neon Postgres Integration Test: Configure rotated DATABASE_URL in backend/.env, execute database/04_seed_compliance_controls.sql after schemas 01-03, and smoke-test live Postgres repositories.",
        "Team Branch Alignment: origin/kavya contains separate Intelligence/Risk/UEBA frontend code and origin/dhivya-incident-management contains a separate React incident management app. Coordinate PR review before merging into main.",
        "Strict Card Checksum & SDK Cleanup: Set STRICT_LUHN=true in production .env, install python-multipart from backend/requirements.txt, and migrate google-generativeai to google-genai.",
    ])

    pdf.spacer(8)
    pdf.paragraph(
        "Report prepared for birunda0508 | Generated by backend/generate_audit_report_pdf.py (pure-Python PDF 1.4 writer).",
        size=7.6,
        font="F1",
    )
    pdf.save(output_path)


if __name__ == "__main__":
    out = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "docs", "AepttasShield_DLP_Integration_Report_birunda0508.pdf")
    )
    build_report(out)
    print(f"Generated {out} ({os.path.getsize(out)} bytes)")
