from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Protocol, Tuple

from app.db.pool import db_enabled, query_all, query_one

# Maps DLP rule framework tags (in compliance_rules.json) to canonical compliance_frameworks.name
TAG_TO_FRAMEWORK: Dict[str, List[str]] = {
    "DPDP": ["DPDP Act", "NIST CSF"],
    "GDPR": ["GDPR", "NIST CSF"],
    "HIPAA": ["HIPAA", "NIST CSF"],
    "HITECH": ["HIPAA", "NIST CSF"],
    "PCI-DSS": ["PCI-DSS", "NIST CSF"],
    "ISO 27001": ["ISO 27001", "SOC 2", "NIST CSF"],
    "SOC2": ["SOC 2", "NIST CSF"],
    "IP PROTECTION": ["ISO 27001", "NIST CSF"],
    "SOX": ["NIST CSF"],
    "GLBA": ["NIST CSF"],
    "CCPA": ["NIST CSF"],
    "PDPL": ["NIST CSF"],
    "SAMA": ["NIST CSF"],
    "AML": ["NIST CSF"],
}

ENFORCED_ACTIONS = {"BLOCK", "REDACT", "QUARANTINE", "STRIP_ATTACHMENTS"}
PARTIAL_ACTIONS = {"WARN", "ALERT", "JUSTIFY", "MONITOR", "CLASSIFY"}


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def resolve_frameworks_from_findings(findings: List[Dict[str, Any]]) -> List[str]:
    names = set()
    for finding in findings:
        for raw_tag in finding.get("frameworks_violated", []):
            key = str(raw_tag).strip().upper()
            for fw_name in TAG_TO_FRAMEWORK.get(key, []):
                names.add(fw_name)
    return sorted(names)


def classify_assessment_result(decision: Dict[str, Any]) -> str:
    outcome = str(decision.get("outcome") or "").upper()
    action = str(decision.get("action") or "ALLOW").upper()
    if outcome == "EXEMPTED" or action in PARTIAL_ACTIONS:
        return "PARTIAL"
    if action in ENFORCED_ACTIONS:
        return "PASS"
    return "FAIL"


class ComplianceRepository(Protocol):
    def upsert_framework(
        self, *, name: str, version: Optional[str], description: Optional[str], status: str = "ACTIVE"
    ) -> Tuple[Dict[str, Any], bool]: ...

    def list_frameworks(self) -> List[Dict[str, Any]]: ...

    def upsert_control(
        self,
        *,
        framework_id: int,
        control_code: str,
        control_name: str,
        description: Optional[str],
        severity: str = "MEDIUM",
        policy_id: Optional[int] = None,
    ) -> Tuple[Dict[str, Any], bool]: ...

    def list_controls(self, *, framework_id: Optional[int] = None) -> List[Dict[str, Any]]: ...

    def record_assessment(
        self, *, control_id: int, result: str, assessor: str, notes: str
    ) -> Dict[str, Any]: ...

    def list_assessments(self, *, control_id: Optional[int] = None) -> List[Dict[str, Any]]: ...

    def record_evidence(
        self,
        *,
        assessment_id: int,
        evidence_type: str,
        title: str,
        description: str,
        source_ref: Optional[str],
    ) -> Dict[str, Any]: ...

    def list_evidence(self, *, limit: int = 100) -> List[Dict[str, Any]]: ...

    def record_audit_history(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: Optional[str],
        description: str,
    ) -> Dict[str, Any]: ...

    def list_audit_history(self, *, limit: int = 100) -> List[Dict[str, Any]]: ...

    def list_compliance_rules(self, *, framework: Optional[str] = None) -> List[Dict[str, Any]]: ...

    def upsert_compliance_rule(
        self,
        *,
        rule_id: str,
        name: str,
        framework: str,
        data_class: str,
        regex_pattern: Optional[str] = None,
        description: Optional[str] = None,
        is_active: bool = True,
    ) -> Dict[str, Any]: ...


class InMemoryComplianceRepository:
    """Offline repository mirroring `public.compliance_*` tables 1:1."""

    def __init__(self) -> None:
        self._next_fw_id = 1
        self._next_ctrl_id = 1
        self._next_assess_id = 1
        self._next_ev_id = 1
        self._next_hist_id = 1
        self._next_rule_id = 1

        self.frameworks: Dict[int, Dict[str, Any]] = {}
        self.controls: Dict[int, Dict[str, Any]] = {}
        self.assessments: Dict[int, Dict[str, Any]] = {}
        self.evidence: List[Dict[str, Any]] = []
        self.audit_history: List[Dict[str, Any]] = []
        self.compliance_rules: Dict[str, Dict[str, Any]] = {}

    def upsert_framework(
        self, *, name: str, version: Optional[str], description: Optional[str], status: str = "ACTIVE"
    ) -> Tuple[Dict[str, Any], bool]:
        for row in self.frameworks.values():
            if row["name"] == name:
                return dict(row), False
        fid = self._next_fw_id
        self._next_fw_id += 1
        row = {
            "framework_id": fid,
            "name": name,
            "version": version,
            "description": description,
            "status": status.upper(),
            "created_at": _utc_now().isoformat(),
        }
        self.frameworks[fid] = row
        return dict(row), True

    def list_frameworks(self) -> List[Dict[str, Any]]:
        return [dict(r) for r in sorted(self.frameworks.values(), key=lambda x: x["framework_id"])]

    def upsert_control(
        self,
        *,
        framework_id: int,
        control_code: str,
        control_name: str,
        description: Optional[str],
        severity: str = "MEDIUM",
        policy_id: Optional[int] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        for row in self.controls.values():
            if row["framework_id"] == framework_id and row["control_code"] == control_code:
                return dict(row), False
        cid = self._next_ctrl_id
        self._next_ctrl_id += 1
        row = {
            "control_id": cid,
            "framework_id": framework_id,
            "policy_id": policy_id,
            "control_code": control_code,
            "control_name": control_name,
            "description": description,
            "severity": severity.upper(),
            "created_at": _utc_now().isoformat(),
        }
        self.controls[cid] = row
        return dict(row), True

    def list_controls(self, *, framework_id: Optional[int] = None) -> List[Dict[str, Any]]:
        rows = list(self.controls.values())
        if framework_id is not None:
            rows = [r for r in rows if r["framework_id"] == framework_id]
        rows.sort(key=lambda x: x["control_id"])
        return [dict(r) for r in rows]

    def record_assessment(
        self, *, control_id: int, result: str, assessor: str, notes: str
    ) -> Dict[str, Any]:
        for row in self.assessments.values():
            if row["control_id"] == control_id:
                row["result"] = result.upper()
                row["assessor"] = assessor
                row["notes"] = notes
                row["assessed_at"] = _utc_now().isoformat()
                return dict(row)
        aid = self._next_assess_id
        self._next_assess_id += 1
        row = {
            "assessment_id": aid,
            "control_id": control_id,
            "result": result.upper(),
            "assessor": assessor,
            "notes": notes,
            "assessed_at": _utc_now().isoformat(),
        }
        self.assessments[aid] = row
        return dict(row)

    def list_assessments(self, *, control_id: Optional[int] = None) -> List[Dict[str, Any]]:
        rows = list(self.assessments.values())
        if control_id is not None:
            rows = [r for r in rows if r["control_id"] == control_id]
        rows.sort(key=lambda x: x["assessed_at"], reverse=True)
        return [dict(r) for r in rows]

    def record_evidence(
        self,
        *,
        assessment_id: int,
        evidence_type: str,
        title: str,
        description: str,
        source_ref: Optional[str],
    ) -> Dict[str, Any]:
        eid = self._next_ev_id
        self._next_ev_id += 1
        row = {
            "evidence_id": eid,
            "assessment_id": assessment_id,
            "evidence_type": evidence_type,
            "title": title,
            "description": description,
            "source_ref": source_ref,
            "collected_at": _utc_now().isoformat(),
        }
        self.evidence.append(row)
        return dict(row)

    def list_evidence(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        return [dict(r) for r in reversed(self.evidence[-limit:])]

    def record_audit_history(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: Optional[str],
        description: str,
    ) -> Dict[str, Any]:
        hid = self._next_hist_id
        self._next_hist_id += 1
        row = {
            "history_id": hid,
            "actor": actor,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "description": description,
            "timestamp": _utc_now().isoformat(),
        }
        self.audit_history.append(row)
        return dict(row)

    def list_audit_history(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        return [dict(r) for r in reversed(self.audit_history[-limit:])]

    def list_compliance_rules(self, *, framework: Optional[str] = None) -> List[Dict[str, Any]]:
        rows = list(self.compliance_rules.values())
        if framework:
            rows = [r for r in rows if r["framework"].lower() == framework.strip().lower()]
        rows.sort(key=lambda x: x["id"])
        return [dict(r) for r in rows]

    def upsert_compliance_rule(
        self,
        *,
        rule_id: str,
        name: str,
        framework: str,
        data_class: str,
        regex_pattern: Optional[str] = None,
        description: Optional[str] = None,
        is_active: bool = True,
    ) -> Dict[str, Any]:
        if rule_id in self.compliance_rules:
            row = self.compliance_rules[rule_id]
            row.update(
                {
                    "name": name,
                    "framework": framework,
                    "data_class": data_class.upper(),
                    "regex_pattern": regex_pattern,
                    "description": description,
                    "is_active": is_active,
                }
            )
            return dict(row)
        rid = self._next_rule_id
        self._next_rule_id += 1
        row = {
            "id": rid,
            "rule_id": rule_id,
            "name": name,
            "framework": framework,
            "data_class": data_class.upper(),
            "regex_pattern": regex_pattern,
            "description": description,
            "is_active": is_active,
            "created_at": _utc_now().isoformat(),
        }
        self.compliance_rules[rule_id] = row
        return dict(row)


class PostgresComplianceRepository:
    """PostgreSQL/Neon repository backed by `public.compliance_*` tables."""

    def upsert_framework(
        self, *, name: str, version: Optional[str], description: Optional[str], status: str = "ACTIVE"
    ) -> Tuple[Dict[str, Any], bool]:
        existing = query_one("SELECT * FROM public.compliance_frameworks WHERE name = %s", (name,))
        if existing:
            return existing, False
        row = query_one(
            """
            INSERT INTO public.compliance_frameworks (name, version, description, status)
            VALUES (%s, %s, %s, %s)
            RETURNING *
            """,
            (name, version, description, status.upper()),
        )
        return row or {}, True

    def list_frameworks(self) -> List[Dict[str, Any]]:
        return query_all("SELECT * FROM public.compliance_frameworks ORDER BY framework_id ASC")

    def upsert_control(
        self,
        *,
        framework_id: int,
        control_code: str,
        control_name: str,
        description: Optional[str],
        severity: str = "MEDIUM",
        policy_id: Optional[int] = None,
    ) -> Tuple[Dict[str, Any], bool]:
        existing = query_one(
            "SELECT * FROM public.compliance_controls WHERE framework_id = %s AND control_code = %s",
            (framework_id, control_code),
        )
        if existing:
            return existing, False
        row = query_one(
            """
            INSERT INTO public.compliance_controls
                (framework_id, policy_id, control_code, control_name, description, severity)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (framework_id, policy_id, control_code, control_name, description, severity.upper()),
        )
        return row or {}, True

    def list_controls(self, *, framework_id: Optional[int] = None) -> List[Dict[str, Any]]:
        if framework_id is not None:
            return query_all(
                "SELECT * FROM public.compliance_controls WHERE framework_id = %s ORDER BY control_id ASC",
                (framework_id,),
            )
        return query_all("SELECT * FROM public.compliance_controls ORDER BY control_id ASC")

    def record_assessment(
        self, *, control_id: int, result: str, assessor: str, notes: str
    ) -> Dict[str, Any]:
        existing = query_one(
            "SELECT * FROM public.compliance_assessments WHERE control_id = %s ORDER BY assessed_at DESC LIMIT 1",
            (control_id,),
        )
        if existing:
            row = query_one(
                """
                UPDATE public.compliance_assessments
                SET result = %s, assessor = %s, notes = %s, assessed_at = now()
                WHERE assessment_id = %s
                RETURNING *
                """,
                (result.upper(), assessor, notes, existing["assessment_id"]),
            )
            return row or {}
        row = query_one(
            """
            INSERT INTO public.compliance_assessments (control_id, result, assessor, notes)
            VALUES (%s, %s, %s, %s)
            RETURNING *
            """,
            (control_id, result.upper(), assessor, notes),
        )
        return row or {}

    def list_assessments(self, *, control_id: Optional[int] = None) -> List[Dict[str, Any]]:
        if control_id is not None:
            return query_all(
                "SELECT * FROM public.compliance_assessments WHERE control_id = %s ORDER BY assessed_at DESC",
                (control_id,),
            )
        return query_all("SELECT * FROM public.compliance_assessments ORDER BY assessed_at DESC")

    def record_evidence(
        self,
        *,
        assessment_id: int,
        evidence_type: str,
        title: str,
        description: str,
        source_ref: Optional[str],
    ) -> Dict[str, Any]:
        row = query_one(
            """
            INSERT INTO public.compliance_evidence
                (assessment_id, evidence_type, title, description, source_ref)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING *
            """,
            (assessment_id, evidence_type, title, description, source_ref),
        )
        return row or {}

    def list_evidence(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        return query_all(
            "SELECT * FROM public.compliance_evidence ORDER BY collected_at DESC LIMIT %s",
            (limit,),
        )

    def record_audit_history(
        self,
        *,
        actor: str,
        action: str,
        target_type: str,
        target_id: Optional[str],
        description: str,
    ) -> Dict[str, Any]:
        row = query_one(
            """
            INSERT INTO public.compliance_audit_history
                (actor, action, target_type, target_id, description)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING *
            """,
            (actor, action, target_type, target_id, description),
        )
        return row or {}

    def list_audit_history(self, *, limit: int = 100) -> List[Dict[str, Any]]:
        return query_all(
            'SELECT * FROM public.compliance_audit_history ORDER BY "timestamp" DESC LIMIT %s',
            (limit,),
        )

    def list_compliance_rules(self, *, framework: Optional[str] = None) -> List[Dict[str, Any]]:
        if framework:
            return query_all(
                "SELECT * FROM public.compliance_rules WHERE LOWER(framework) = LOWER(%s) ORDER BY id ASC",
                (framework,),
            )
        return query_all("SELECT * FROM public.compliance_rules ORDER BY id ASC")

    def upsert_compliance_rule(
        self,
        *,
        rule_id: str,
        name: str,
        framework: str,
        data_class: str,
        regex_pattern: Optional[str] = None,
        description: Optional[str] = None,
        is_active: bool = True,
    ) -> Dict[str, Any]:
        row = query_one(
            """
            INSERT INTO public.compliance_rules
                (rule_id, name, framework, data_class, regex_pattern, description, is_active)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (rule_id) DO UPDATE SET
                name = EXCLUDED.name,
                framework = EXCLUDED.framework,
                data_class = EXCLUDED.data_class,
                regex_pattern = EXCLUDED.regex_pattern,
                description = EXCLUDED.description,
                is_active = EXCLUDED.is_active
            RETURNING *
            """,
            (rule_id, name, framework, data_class.upper(), regex_pattern, description, is_active),
        )
        return row or {}


    def get_framework_summary(self) -> List[Dict[str, Any]]:
        rows = query_all(
            """
            WITH latest_assessments AS (
                SELECT DISTINCT ON (control_id)
                    assessment_id,
                    control_id,
                    UPPER(COALESCE(result, 'NOT_ASSESSED')) AS result
                FROM public.compliance_assessments
                ORDER BY control_id, assessed_at DESC, assessment_id DESC
            ),
            evidence_counts AS (
                SELECT assessment_id, COUNT(*)::int AS ev_cnt
                FROM public.compliance_evidence
                GROUP BY assessment_id
            )
            SELECT
                f.framework_id,
                f.name,
                f.version,
                COUNT(c.control_id)::int AS total_controls,
                COUNT(c.control_id) FILTER (WHERE la.result = 'PASS')::int AS pass_count,
                COUNT(c.control_id) FILTER (WHERE la.result = 'PARTIAL')::int AS partial_count,
                COUNT(c.control_id) FILTER (WHERE la.result = 'FAIL')::int AS fail_count,
                COUNT(c.control_id) FILTER (
                    WHERE la.assessment_id IS NULL OR la.result NOT IN ('PASS', 'PARTIAL', 'FAIL')
                )::int AS not_assessed_count,
                COALESCE(SUM(ec.ev_cnt), 0)::int AS evidence_count
            FROM public.compliance_frameworks f
            LEFT JOIN public.compliance_controls c ON c.framework_id = f.framework_id
            LEFT JOIN latest_assessments la ON la.control_id = c.control_id
            LEFT JOIN evidence_counts ec ON ec.assessment_id = la.assessment_id
            GROUP BY f.framework_id, f.name, f.version
            ORDER BY f.framework_id ASC
            """
        )
        return [
            {
                "framework_id": r["framework_id"],
                "name": r["name"],
                "version": r.get("version"),
                "total_controls": r["total_controls"],
                "assessments": {
                    "PASS": r["pass_count"],
                    "PARTIAL": r["partial_count"],
                    "FAIL": r["fail_count"],
                    "NOT_ASSESSED": r["not_assessed_count"],
                },
                "evidence_count": r["evidence_count"],
            }
            for r in rows
        ]


class ComplianceEvidenceBridge:
    """Connects DLP detection hits & policy_engine decisions to compliance assessments/evidence/history."""

    def __init__(self, repo: ComplianceRepository) -> None:
        self.repo = repo

    def record_policy_event(
        self,
        *,
        decision: Dict[str, Any],
        findings: List[Dict[str, Any]],
        actor: str = "policy_engine",
    ) -> Dict[str, Any]:
        fw_names = resolve_frameworks_from_findings(findings)
        if not fw_names:
            return {
                "frameworks_affected": [],
                "controls_matched": 0,
                "assessments_updated": 0,
                "evidence_created": 0,
                "audit_entries_created": 0,
            }

        result = classify_assessment_result(decision)
        fw_map = {f["name"]: f["framework_id"] for f in self.repo.list_frameworks()}
        detectors = sorted({str(f.get("detector") or "UNKNOWN") for f in findings})
        rule_ref = decision.get("rule_id") or (findings[0].get("rule_id") if findings else None)
        notes = (
            f"Auto-assessed via {actor}: outcome={decision.get('outcome')} "
            f"action={decision.get('action')} detectors={','.join(detectors)}"
        )

        controls_matched = 0
        evidence_created = 0
        audit_entries_created = 0

        for fw_name in fw_names:
            fid = fw_map.get(fw_name)
            if fid is None:
                continue
            for ctrl in self.repo.list_controls(framework_id=fid):
                controls_matched += 1
                assessment = self.repo.record_assessment(
                    control_id=ctrl["control_id"],
                    result=result,
                    assessor=actor,
                    notes=notes,
                )
                self.repo.record_evidence(
                    assessment_id=assessment["assessment_id"],
                    evidence_type="POLICY_LOG",
                    title=f"{fw_name} {ctrl['control_code']} — {decision.get('outcome', decision.get('action'))}",
                    description=decision.get("explanation") or notes,
                    source_ref=str(rule_ref) if rule_ref else None,
                )
                evidence_created += 1

        self.repo.record_audit_history(
            actor=actor,
            action=f"AUTO_ASSESS_{result}",
            target_type="compliance_evidence",
            target_id=str(rule_ref) if rule_ref else None,
            description=(
                f"Linked {controls_matched} control(s) across {','.join(fw_names)} "
                f"(outcome={decision.get('outcome')}, detectors={','.join(detectors)})."
            ),
        )
        audit_entries_created += 1

        return {
            "frameworks_affected": fw_names,
            "result": result,
            "controls_matched": controls_matched,
            "assessments_updated": controls_matched,
            "evidence_created": evidence_created,
            "audit_entries_created": audit_entries_created,
        }

    def get_framework_summary(self) -> List[Dict[str, Any]]:
        if hasattr(self.repo, "get_framework_summary"):
            return self.repo.get_framework_summary()

        assessments_by_ctrl: Dict[int, Dict[str, Any]] = {}
        for a in self.repo.list_assessments():
            assessments_by_ctrl.setdefault(a["control_id"], a)
        evidence_by_assess: Dict[int, int] = {}
        for ev in self.repo.list_evidence(limit=10000):
            aid = ev["assessment_id"]
            evidence_by_assess[aid] = evidence_by_assess.get(aid, 0) + 1

        summary: List[Dict[str, Any]] = []
        for fw in self.repo.list_frameworks():
            ctrls = self.repo.list_controls(framework_id=fw["framework_id"])
            counts = {"PASS": 0, "PARTIAL": 0, "FAIL": 0, "NOT_ASSESSED": 0}
            ev_count = 0
            for ctrl in ctrls:
                assess = assessments_by_ctrl.get(ctrl["control_id"])
                if assess:
                    res = str(assess.get("result") or "NOT_ASSESSED").upper()
                    counts[res if res in counts else "NOT_ASSESSED"] += 1
                    ev_count += evidence_by_assess.get(assess["assessment_id"], 0)
                else:
                    counts["NOT_ASSESSED"] += 1
            summary.append(
                {
                    "framework_id": fw["framework_id"],
                    "name": fw["name"],
                    "version": fw.get("version"),
                    "total_controls": len(ctrls),
                    "assessments": counts,
                    "evidence_count": ev_count,
                }
            )
        return summary


_in_memory_compliance_repo = InMemoryComplianceRepository()


def _seed_in_memory_catalog() -> None:
    """Load canonical real compliance catalog (7 frameworks, 60 controls) — zero mock events."""
    import json
    import os

    catalog_path = os.path.join(os.path.dirname(__file__), "compliance_catalog.json")
    if not os.path.exists(catalog_path):
        return
    with open(catalog_path, "r", encoding="utf-8") as f:
        catalog = json.load(f)
    fw_ids: Dict[str, int] = {}
    for fw in catalog.get("frameworks", []):
        row, _ = _in_memory_compliance_repo.upsert_framework(
            name=fw["name"],
            version=fw.get("version"),
            description=fw.get("description"),
            status=fw.get("status", "ACTIVE"),
        )
        fw_ids[fw["name"]] = row["framework_id"]
    for ctrl in catalog.get("controls", []):
        fid = fw_ids.get(ctrl["framework_name"])
        if fid is None:
            continue
        _in_memory_compliance_repo.upsert_control(
            framework_id=fid,
            control_code=ctrl["control_code"],
            control_name=ctrl["control_name"],
            description=ctrl.get("description"),
            severity=ctrl.get("severity", "MEDIUM"),
        )


_seed_in_memory_catalog()


def get_compliance_repository() -> ComplianceRepository:
    if db_enabled():
        return PostgresComplianceRepository()
    return _in_memory_compliance_repo


def get_compliance_bridge() -> ComplianceEvidenceBridge:
    return ComplianceEvidenceBridge(get_compliance_repository())
