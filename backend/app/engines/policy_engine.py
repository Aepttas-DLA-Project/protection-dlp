from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any, Dict, List, Optional, Protocol

from app.db.pool import db_enabled, execute, query_all, query_one, to_json

ALLOWED_ACTIONS = {
    "ALLOW",
    "BLOCK",
    "ALERT",
    "WARN",
    "JUSTIFY",
    "MONITOR",
    "REDACT",
    "JIT_ALLOW",
    "QUARANTINE",
    "STRIP_ATTACHMENTS",
    "CLASSIFY",
}

ALLOWED_SEVERITIES = {"INFO", "LOW", "MEDIUM", "WARNING", "HIGH", "CRITICAL"}

ALLOWED_OPERATORS = {
    "eq",
    "neq",
    "contains",
    "not_contains",
    "starts_with",
    "ends_with",
    "in",
    "not_in",
    "gt",
    "gte",
    "lt",
    "lte",
    "regex",
}


# Trend Micro-style canonical baseline policies matching database/01_core_intelligence_schema.sql
DEFAULT_POLICIES: List[Dict[str, Any]] = [
    {
        "rule_id": "POL-CRIT-001",
        "name": "Critical Data Exfiltration Prevention",
        "channel": "*",
        "data_class": "CRITICAL",
        "severity": "CRITICAL",
        "action": "BLOCK",
        "priority": 1,
        "description": "Block any unauthorized transfer of critical classified data.",
    },
    {
        "rule_id": "POL-USB-002",
        "name": "Removable Media Restricted Data Block",
        "channel": "USB",
        "data_class": "RESTRICTED",
        "severity": "HIGH",
        "action": "BLOCK",
        "priority": 5,
        "description": "Block transfer of restricted datasets to USB/removable media.",
    },
    {
        "rule_id": "POL-CLOUD-003",
        "name": "External Cloud Upload Restriction",
        "channel": "Cloud",
        "data_class": "RESTRICTED",
        "severity": "HIGH",
        "action": "BLOCK",
        "priority": 10,
        "description": "Block restricted data upload to external cloud destinations.",
    },
    {
        "rule_id": "POL-GENAI-004",
        "name": "GenAI Sensitive Prompt Redaction",
        "channel": "GenAI",
        "data_class": "*",
        "severity": "HIGH",
        "action": "REDACT",
        "priority": 15,
        "description": "Redact detected sensitive data before prompts reach external LLMs.",
    },
    {
        "rule_id": "POL-EMAIL-005",
        "name": "Confidential Data External Email Warning",
        "channel": "Email",
        "data_class": "CONFIDENTIAL",
        "severity": "MEDIUM",
        "action": "WARN",
        "priority": 20,
        "description": "Warn when confidential information is sent to external email addresses.",
    },
    {
        "rule_id": "POL-INTERNAL-006",
        "name": "Internal Operational Flow Monitoring",
        "channel": "internal_application",
        "data_class": "INTERNAL",
        "severity": "LOW",
        "action": "MONITOR",
        "priority": 100,
        "description": "Monitor normal internal application data movements.",
    },
]

NON_TERMINAL_ACTIONS = {"MONITOR", "ALLOW"}


def evaluate_template(
    findings: List[Dict[str, Any]],
    *,
    all_of: Optional[List[str]] = None,
    any_of: Optional[List[str]] = None,
    none_of: Optional[List[str]] = None,
    min_total_matches: int = 1,
) -> Dict[str, Any]:
    """Trend Micro DLP-style template condition evaluator (AND / OR / EXCEPT + threshold)."""
    present = set()
    total_matches = 0
    for f in findings:
        if f.get("detector"):
            present.add(str(f["detector"]).upper())
        if f.get("rule_id"):
            present.add(str(f["rule_id"]).upper())
        total_matches += int(f.get("match_count") or 1)

    req_all = [x.strip().upper() for x in (all_of or []) if x.strip()]
    req_any = [x.strip().upper() for x in (any_of or []) if x.strip()]
    req_none = [x.strip().upper() for x in (none_of or []) if x.strip()]

    all_ok = all(item in present for item in req_all) if req_all else True
    any_ok = any(item in present for item in req_any) if req_any else True
    none_ok = all(item not in present for item in req_none) if req_none else True
    threshold_ok = total_matches >= int(min_total_matches)

    matched = bool(findings) and all_ok and any_ok and none_ok and threshold_ok
    return {
        "matched": matched,
        "total_matches": total_matches,
        "min_total_matches": int(min_total_matches),
        "checks": {
            "all_of": all_ok,
            "any_of": any_ok,
            "none_of": none_ok,
            "threshold": threshold_ok,
        },
        "identifiers_present": sorted(present),
    }


def seed_default_policies(repo: PolicyRepository) -> int:
    existing_rule_ids = {p["rule_id"] for p in repo.list_policies()}
    created = 0
    for item in DEFAULT_POLICIES:
        if item["rule_id"] in existing_rule_ids:
            continue
        repo.create_policy(
            rule_id=item["rule_id"],
            name=item["name"],
            channel=item["channel"],
            data_class=item["data_class"],
            severity=item["severity"],
            action=item["action"],
            priority=item["priority"],
            description=item["description"],
            changed_by="system",
            change_reason="Canonical baseline policy seed",
        )
        created += 1
    return created


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_dt(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    if isinstance(value, str) and value.strip():
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
    return None


def _matches_wildcard(expected: Optional[str], actual: Optional[str]) -> bool:
    if expected is None or expected.strip() in ("", "*"):
        return True
    if actual is None:
        return False
    return expected.strip().lower() == actual.strip().lower()


def evaluate_condition(operator: str, expected_value: str, actual_value: Any) -> bool:
    op = operator.strip().lower()
    if op not in ALLOWED_OPERATORS:
        raise ValueError(f"Unsupported condition operator: {operator}")

    if actual_value is None:
        return op == "neq"

    if op in {"gt", "gte", "lt", "lte"}:
        try:
            a_num = float(actual_value)
            e_num = float(expected_value)
        except (TypeError, ValueError):
            return False
        if op == "gt":
            return a_num > e_num
        if op == "gte":
            return a_num >= e_num
        if op == "lt":
            return a_num < e_num
        return a_num <= e_num

    actual_str = str(actual_value)
    expected_str = str(expected_value)

    if op == "eq":
        return actual_str.lower() == expected_str.lower()
    if op == "neq":
        return actual_str.lower() != expected_str.lower()
    if op == "contains":
        return expected_str.lower() in actual_str.lower()
    if op == "not_contains":
        return expected_str.lower() not in actual_str.lower()
    if op == "starts_with":
        return actual_str.lower().startswith(expected_str.lower())
    if op == "ends_with":
        return actual_str.lower().endswith(expected_str.lower())
    if op in {"in", "not_in"}:
        items = {item.strip().lower() for item in expected_str.split(",") if item.strip()}
        matched = actual_str.strip().lower() in items
        return matched if op == "in" else not matched
    if op == "regex":
        try:
            return re.search(expected_str, actual_str, re.IGNORECASE) is not None
        except re.error:
            return False
    return False


def _policy_snapshot(policy: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "rule_id": policy["rule_id"],
        "name": policy["name"],
        "description": policy.get("description"),
        "channel": policy.get("channel"),
        "data_class": policy.get("data_class"),
        "action": policy["action"],
        "severity": policy["severity"],
        "priority": policy["priority"],
        "is_enabled": policy["is_enabled"],
    }


def _validate_policy_fields(action: str, severity: str) -> tuple[str, str]:
    act = action.strip().upper()
    sev = severity.strip().upper()
    if act not in ALLOWED_ACTIONS:
        raise ValueError(f"Invalid action '{action}'. Allowed: {sorted(ALLOWED_ACTIONS)}")
    if sev not in ALLOWED_SEVERITIES:
        raise ValueError(f"Invalid severity '{severity}'. Allowed: {sorted(ALLOWED_SEVERITIES)}")
    return act, sev


class PolicyRepository(Protocol):
    def create_policy(
        self,
        *,
        rule_id: str,
        name: str,
        action: str,
        severity: str = "MEDIUM",
        priority: int = 100,
        channel: str = "*",
        data_class: str = "*",
        description: Optional[str] = None,
        is_enabled: bool = True,
        changed_by: str = "system",
        change_reason: str = "Initial creation",
    ) -> Dict[str, Any]: ...

    def list_policies(self, *, enabled_only: bool = False) -> List[Dict[str, Any]]: ...
    def get_policy(self, policy_id: int) -> Optional[Dict[str, Any]]: ...

    def update_policy(
        self,
        policy_id: int,
        *,
        updates: Dict[str, Any],
        changed_by: str = "system",
        change_reason: str = "Policy updated",
    ) -> Optional[Dict[str, Any]]: ...

    def delete_policy(self, policy_id: int) -> bool: ...
    def list_versions(self, policy_id: int) -> List[Dict[str, Any]]: ...

    def add_condition(
        self, policy_id: int, *, field_name: str, operator: str, expected_value: str
    ) -> Dict[str, Any]: ...

    def list_conditions(self, policy_id: int) -> List[Dict[str, Any]]: ...
    def delete_condition(self, condition_id: int) -> bool: ...

    def add_exception(
        self,
        policy_id: int,
        *,
        principal: str,
        reason: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        created_by: str = "system",
    ) -> Dict[str, Any]: ...

    def list_exceptions(self, policy_id: int) -> List[Dict[str, Any]]: ...
    def delete_exception(self, exception_id: int) -> bool: ...

    def append_audit_log(
        self,
        *,
        policy_id: Optional[int],
        actor: Optional[str],
        rule_id: Optional[str],
        outcome: str,
        channel: Optional[str],
        data_class: Optional[str],
        destination: Optional[str],
        risk_score: Optional[float],
        explanation: str,
        event_timestamp: Optional[datetime] = None,
    ) -> Dict[str, Any]: ...

    def list_audit_logs(
        self, *, limit: int = 100, policy_id: Optional[int] = None
    ) -> List[Dict[str, Any]]: ...


class InMemoryPolicyRepository:
    """Thread-safe-enough offline repository mirroring `policy_engine.*` tables 1:1."""

    def __init__(self) -> None:
        self._next_policy_id = 1
        self._next_version_id = 1
        self._next_condition_id = 1
        self._next_exception_id = 1
        self._next_audit_id = 1

        self.policies: Dict[int, Dict[str, Any]] = {}
        self.versions: List[Dict[str, Any]] = []
        self.conditions: Dict[int, Dict[str, Any]] = {}
        self.exceptions: Dict[int, Dict[str, Any]] = {}
        self.audit_logs: List[Dict[str, Any]] = []

    def create_policy(
        self,
        *,
        rule_id: str,
        name: str,
        action: str,
        severity: str = "MEDIUM",
        priority: int = 100,
        channel: str = "*",
        data_class: str = "*",
        description: Optional[str] = None,
        is_enabled: bool = True,
        changed_by: str = "system",
        change_reason: str = "Initial creation",
    ) -> Dict[str, Any]:
        act, sev = _validate_policy_fields(action, severity)
        if any(p["rule_id"] == rule_id for p in self.policies.values()):
            raise ValueError(f"Duplicate rule_id: {rule_id}")

        now = _utc_now()
        pid = self._next_policy_id
        self._next_policy_id += 1
        policy = {
            "policy_id": pid,
            "rule_id": rule_id,
            "name": name,
            "description": description,
            "channel": channel,
            "data_class": data_class,
            "action": act,
            "severity": sev,
            "priority": int(priority),
            "is_enabled": bool(is_enabled),
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
        }
        self.policies[pid] = policy
        self._record_version(policy, changed_by=changed_by, change_reason=change_reason)
        return dict(policy)

    def _record_version(
        self, policy: Dict[str, Any], *, changed_by: str, change_reason: str
    ) -> Dict[str, Any]:
        existing = [v for v in self.versions if v["policy_id"] == policy["policy_id"]]
        version_number = max((v["version_number"] for v in existing), default=0) + 1
        vid = self._next_version_id
        self._next_version_id += 1
        entry = {
            "version_id": vid,
            "policy_id": policy["policy_id"],
            "version_number": version_number,
            "snapshot": _policy_snapshot(policy),
            "changed_by": changed_by,
            "change_reason": change_reason,
            "created_at": _utc_now().isoformat(),
        }
        self.versions.append(entry)
        return entry

    def list_policies(self, *, enabled_only: bool = False) -> List[Dict[str, Any]]:
        rows = list(self.policies.values())
        if enabled_only:
            rows = [r for r in rows if r["is_enabled"]]
        rows.sort(key=lambda r: (r["priority"], r["policy_id"]))
        return [dict(r) for r in rows]

    def get_policy(self, policy_id: int) -> Optional[Dict[str, Any]]:
        row = self.policies.get(policy_id)
        return dict(row) if row else None

    def update_policy(
        self,
        policy_id: int,
        *,
        updates: Dict[str, Any],
        changed_by: str = "system",
        change_reason: str = "Policy updated",
    ) -> Optional[Dict[str, Any]]:
        policy = self.policies.get(policy_id)
        if not policy:
            return None

        allowed_fields = {
            "rule_id",
            "name",
            "description",
            "channel",
            "data_class",
            "action",
            "severity",
            "priority",
            "is_enabled",
        }
        new_action = updates.get("action", policy["action"])
        new_severity = updates.get("severity", policy["severity"])
        act, sev = _validate_policy_fields(new_action, new_severity)

        new_rule_id = updates.get("rule_id", policy["rule_id"])
        if any(
            p["rule_id"] == new_rule_id and p["policy_id"] != policy_id
            for p in self.policies.values()
        ):
            raise ValueError(f"Duplicate rule_id: {new_rule_id}")

        for key, value in updates.items():
            if key in allowed_fields and value is not None:
                policy[key] = value
        policy["action"] = act
        policy["severity"] = sev
        policy["updated_at"] = _utc_now().isoformat()

        self._record_version(policy, changed_by=changed_by, change_reason=change_reason)
        return dict(policy)

    def delete_policy(self, policy_id: int) -> bool:
        if policy_id not in self.policies:
            return False
        del self.policies[policy_id]
        self.versions = [v for v in self.versions if v["policy_id"] != policy_id]
        self.conditions = {
            cid: c for cid, c in self.conditions.items() if c["policy_id"] != policy_id
        }
        self.exceptions = {
            eid: e for eid, e in self.exceptions.items() if e["policy_id"] != policy_id
        }
        return True

    def list_versions(self, policy_id: int) -> List[Dict[str, Any]]:
        rows = [v for v in self.versions if v["policy_id"] == policy_id]
        rows.sort(key=lambda v: v["version_number"], reverse=True)
        return [dict(v) for v in rows]

    def add_condition(
        self, policy_id: int, *, field_name: str, operator: str, expected_value: str
    ) -> Dict[str, Any]:
        if policy_id not in self.policies:
            raise KeyError(f"Policy {policy_id} not found")
        op = operator.strip().lower()
        if op not in ALLOWED_OPERATORS:
            raise ValueError(f"Unsupported condition operator: {operator}")
        cid = self._next_condition_id
        self._next_condition_id += 1
        row = {
            "condition_id": cid,
            "policy_id": policy_id,
            "field_name": field_name.strip(),
            "operator": op,
            "expected_value": str(expected_value),
            "created_at": _utc_now().isoformat(),
        }
        self.conditions[cid] = row
        return dict(row)

    def list_conditions(self, policy_id: int) -> List[Dict[str, Any]]:
        rows = [c for c in self.conditions.values() if c["policy_id"] == policy_id]
        rows.sort(key=lambda c: c["condition_id"])
        return [dict(c) for c in rows]

    def delete_condition(self, condition_id: int) -> bool:
        return self.conditions.pop(condition_id, None) is not None

    def add_exception(
        self,
        policy_id: int,
        *,
        principal: str,
        reason: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        created_by: str = "system",
    ) -> Dict[str, Any]:
        if policy_id not in self.policies:
            raise KeyError(f"Policy {policy_id} not found")
        exp = _parse_dt(expires_at)
        eid = self._next_exception_id
        self._next_exception_id += 1
        row = {
            "exception_id": eid,
            "policy_id": policy_id,
            "principal": principal.strip(),
            "reason": reason,
            "expires_at": exp.isoformat() if exp else None,
            "created_by": created_by,
            "created_at": _utc_now().isoformat(),
        }
        self.exceptions[eid] = row
        return dict(row)

    def list_exceptions(self, policy_id: int) -> List[Dict[str, Any]]:
        rows = [e for e in self.exceptions.values() if e["policy_id"] == policy_id]
        rows.sort(key=lambda e: e["exception_id"])
        return [dict(e) for e in rows]

    def delete_exception(self, exception_id: int) -> bool:
        return self.exceptions.pop(exception_id, None) is not None

    def append_audit_log(
        self,
        *,
        policy_id: Optional[int],
        actor: Optional[str],
        rule_id: Optional[str],
        outcome: str,
        channel: Optional[str],
        data_class: Optional[str],
        destination: Optional[str],
        risk_score: Optional[float],
        explanation: str,
        event_timestamp: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        aid = self._next_audit_id
        self._next_audit_id += 1
        ts = _parse_dt(event_timestamp) or _utc_now()
        entry = {
            "audit_id": aid,
            "policy_id": policy_id,
            "actor": actor,
            "rule_id": rule_id,
            "outcome": outcome,
            "channel": channel,
            "data_class": data_class,
            "destination": destination,
            "risk_score": risk_score,
            "explanation": explanation,
            "event_timestamp": ts.isoformat(),
        }
        self.audit_logs.append(entry)
        return dict(entry)

    def list_audit_logs(
        self, *, limit: int = 100, policy_id: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        rows = self.audit_logs
        if policy_id is not None:
            rows = [r for r in rows if r["policy_id"] == policy_id]
        return [dict(r) for r in reversed(rows[-limit:])]


class PostgresPolicyRepository:
    """PostgreSQL/Neon repository backed by the isolated `policy_engine.*` schema."""

    def create_policy(
        self,
        *,
        rule_id: str,
        name: str,
        action: str,
        severity: str = "MEDIUM",
        priority: int = 100,
        channel: str = "*",
        data_class: str = "*",
        description: Optional[str] = None,
        is_enabled: bool = True,
        changed_by: str = "system",
        change_reason: str = "Initial creation",
    ) -> Dict[str, Any]:
        act, sev = _validate_policy_fields(action, severity)
        row = query_one(
            """
            INSERT INTO policy_engine.policies
                (rule_id, name, description, channel, data_class, action, severity, priority, is_enabled)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (rule_id, name, description, channel, data_class, act, sev, priority, is_enabled),
        )
        if row is not None:
            self._record_version(row, changed_by=changed_by, change_reason=change_reason)
        return row or {}

    def _record_version(
        self, policy: Dict[str, Any], *, changed_by: str, change_reason: str
    ) -> None:
        max_row = query_one(
            "SELECT COALESCE(MAX(version_number), 0) AS max_v FROM policy_engine.policy_versions WHERE policy_id = %s",
            (policy["policy_id"],),
        )
        next_v = int((max_row or {}).get("max_v") or 0) + 1
        execute(
            """
            INSERT INTO policy_engine.policy_versions
                (policy_id, version_number, snapshot, changed_by, change_reason)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (policy["policy_id"], next_v, to_json(_policy_snapshot(policy)), changed_by, change_reason),
        )

    def list_policies(self, *, enabled_only: bool = False) -> List[Dict[str, Any]]:
        if enabled_only:
            return query_all(
                "SELECT * FROM policy_engine.policies WHERE is_enabled = TRUE ORDER BY priority ASC, policy_id ASC"
            )
        return query_all("SELECT * FROM policy_engine.policies ORDER BY priority ASC, policy_id ASC")

    def get_policy(self, policy_id: int) -> Optional[Dict[str, Any]]:
        return query_one("SELECT * FROM policy_engine.policies WHERE policy_id = %s", (policy_id,))

    def update_policy(
        self,
        policy_id: int,
        *,
        updates: Dict[str, Any],
        changed_by: str = "system",
        change_reason: str = "Policy updated",
    ) -> Optional[Dict[str, Any]]:
        existing = self.get_policy(policy_id)
        if not existing:
            return None
        merged = dict(existing)
        for key in (
            "rule_id",
            "name",
            "description",
            "channel",
            "data_class",
            "action",
            "severity",
            "priority",
            "is_enabled",
        ):
            if key in updates and updates[key] is not None:
                merged[key] = updates[key]
        act, sev = _validate_policy_fields(merged["action"], merged["severity"])
        row = query_one(
            """
            UPDATE policy_engine.policies SET
                rule_id = %s, name = %s, description = %s, channel = %s,
                data_class = %s, action = %s, severity = %s, priority = %s,
                is_enabled = %s, updated_at = now()
            WHERE policy_id = %s
            RETURNING *
            """,
            (
                merged["rule_id"],
                merged["name"],
                merged.get("description"),
                merged.get("channel"),
                merged.get("data_class"),
                act,
                sev,
                int(merged["priority"]),
                bool(merged["is_enabled"]),
                policy_id,
            ),
        )
        if row is not None:
            self._record_version(row, changed_by=changed_by, change_reason=change_reason)
        return row

    def delete_policy(self, policy_id: int) -> bool:
        return execute("DELETE FROM policy_engine.policies WHERE policy_id = %s", (policy_id,)) > 0

    def list_versions(self, policy_id: int) -> List[Dict[str, Any]]:
        return query_all(
            "SELECT * FROM policy_engine.policy_versions WHERE policy_id = %s ORDER BY version_number DESC",
            (policy_id,),
        )

    def add_condition(
        self, policy_id: int, *, field_name: str, operator: str, expected_value: str
    ) -> Dict[str, Any]:
        op = operator.strip().lower()
        if op not in ALLOWED_OPERATORS:
            raise ValueError(f"Unsupported condition operator: {operator}")
        row = query_one(
            """
            INSERT INTO policy_engine.policy_conditions (policy_id, field_name, operator, expected_value)
            VALUES (%s, %s, %s, %s)
            RETURNING *
            """,
            (policy_id, field_name.strip(), op, str(expected_value)),
        )
        return row or {}

    def list_conditions(self, policy_id: int) -> List[Dict[str, Any]]:
        return query_all(
            "SELECT * FROM policy_engine.policy_conditions WHERE policy_id = %s ORDER BY condition_id ASC",
            (policy_id,),
        )

    def delete_condition(self, condition_id: int) -> bool:
        return execute("DELETE FROM policy_engine.policy_conditions WHERE condition_id = %s", (condition_id,)) > 0

    def add_exception(
        self,
        policy_id: int,
        *,
        principal: str,
        reason: Optional[str] = None,
        expires_at: Optional[datetime] = None,
        created_by: str = "system",
    ) -> Dict[str, Any]:
        exp = _parse_dt(expires_at)
        row = query_one(
            """
            INSERT INTO policy_engine.policy_exceptions (policy_id, principal, reason, expires_at, created_by)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING *
            """,
            (policy_id, principal.strip(), reason, exp, created_by),
        )
        return row or {}

    def list_exceptions(self, policy_id: int) -> List[Dict[str, Any]]:
        return query_all(
            "SELECT * FROM policy_engine.policy_exceptions WHERE policy_id = %s ORDER BY exception_id ASC",
            (policy_id,),
        )

    def delete_exception(self, exception_id: int) -> bool:
        return execute("DELETE FROM policy_engine.policy_exceptions WHERE exception_id = %s", (exception_id,)) > 0

    def append_audit_log(
        self,
        *,
        policy_id: Optional[int],
        actor: Optional[str],
        rule_id: Optional[str],
        outcome: str,
        channel: Optional[str],
        data_class: Optional[str],
        destination: Optional[str],
        risk_score: Optional[float],
        explanation: str,
        event_timestamp: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        ts = _parse_dt(event_timestamp) or _utc_now()
        row = query_one(
            """
            INSERT INTO policy_engine.policy_audit_log (
                policy_id, actor, rule_id, outcome, channel, data_class,
                destination, risk_score, explanation, event_timestamp
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING *
            """,
            (
                policy_id,
                actor,
                rule_id,
                outcome,
                channel,
                data_class,
                destination,
                risk_score,
                explanation,
                ts,
            ),
        )
        return row or {}

    def list_audit_logs(
        self, *, limit: int = 100, policy_id: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        if policy_id is not None:
            return query_all(
                """
                SELECT * FROM policy_engine.policy_audit_log
                WHERE policy_id = %s
                ORDER BY event_timestamp DESC
                LIMIT %s
                """,
                (policy_id, limit),
            )
        return query_all(
            "SELECT * FROM policy_engine.policy_audit_log ORDER BY event_timestamp DESC LIMIT %s",
            (limit,),
        )


class PolicyEvaluator:
    """Evaluates enabled policies, conditions, and expiring exceptions with append-only audit logging."""

    def __init__(self, repo: PolicyRepository) -> None:
        self.repo = repo

    def evaluate(
        self,
        context: Dict[str, Any],
        *,
        now: Optional[datetime] = None,
        record_audit: bool = True,
    ) -> Dict[str, Any]:
        eval_time = _parse_dt(now) or _utc_now()
        actor = context.get("principal") or context.get("actor") or context.get("user_id")
        channel = context.get("channel")
        data_class = context.get("data_class")
        destination = context.get("destination")
        risk_score = context.get("risk_score")

        monitor_hits: List[Dict[str, Any]] = []
        for policy in self.repo.list_policies(enabled_only=True):
            if not _matches_wildcard(policy.get("channel"), channel):
                continue
            if not _matches_wildcard(policy.get("data_class"), data_class):
                continue

            conditions = self.repo.list_conditions(policy["policy_id"])
            if conditions and not all(
                evaluate_condition(c["operator"], c["expected_value"], context.get(c["field_name"]))
                for c in conditions
            ):
                continue

            # Check principal exceptions (respecting expires_at)
            matched_exception = None
            if actor:
                actor_lower = str(actor).strip().lower()
                for exc in self.repo.list_exceptions(policy["policy_id"]):
                    if exc["principal"].strip().lower() != actor_lower:
                        continue
                    exp = _parse_dt(exc.get("expires_at"))
                    if exp is None or exp > eval_time:
                        matched_exception = exc
                        break

            if matched_exception is not None:
                explanation = (
                    f"Policy {policy['rule_id']} matched but principal '{actor}' "
                    f"has active exception #{matched_exception['exception_id']}."
                )
                decision = {
                    "matched": True,
                    "policy_id": policy["policy_id"],
                    "rule_id": policy["rule_id"],
                    "policy_name": policy["name"],
                    "action": "ALLOW",
                    "severity": "INFO",
                    "outcome": "EXEMPTED",
                    "exception_id": matched_exception["exception_id"],
                    "explanation": explanation,
                }
            else:
                explanation = (
                    f"Policy {policy['rule_id']} ({policy['name']}) matched "
                    f"channel={channel} data_class={data_class} -> {policy['action']}."
                )
                decision = {
                    "matched": True,
                    "policy_id": policy["policy_id"],
                    "rule_id": policy["rule_id"],
                    "policy_name": policy["name"],
                    "action": policy["action"],
                    "severity": policy["severity"],
                    "outcome": policy["action"],
                    "exception_id": None,
                    "explanation": explanation,
                }

            if record_audit:
                self.repo.append_audit_log(
                    policy_id=decision["policy_id"],
                    actor=str(actor) if actor is not None else None,
                    rule_id=decision["rule_id"],
                    outcome=decision["outcome"],
                    channel=channel,
                    data_class=data_class,
                    destination=destination,
                    risk_score=float(risk_score) if risk_score is not None else None,
                    explanation=decision["explanation"],
                    event_timestamp=eval_time,
                )

            # Trend Micro first-match rule: MONITOR/PASS logs and continues evaluating; enforcement halts
            if decision["outcome"] in NON_TERMINAL_ACTIONS:
                monitor_hits.append(decision)
                continue

            if monitor_hits:
                decision["preceding_monitor_hits"] = [m["rule_id"] for m in monitor_hits]
            return decision

        if monitor_hits:
            return monitor_hits[-1]

        decision = {
            "matched": False,
            "policy_id": None,
            "rule_id": None,
            "policy_name": None,
            "action": "ALLOW",
            "severity": "INFO",
            "outcome": "ALLOW",
            "exception_id": None,
            "explanation": "No enabled policy matched event context; default ALLOW.",
        }
        if record_audit:
            self.repo.append_audit_log(
                policy_id=None,
                actor=str(actor) if actor is not None else None,
                rule_id=None,
                outcome="ALLOW",
                channel=channel,
                data_class=data_class,
                destination=destination,
                risk_score=float(risk_score) if risk_score is not None else None,
                explanation=decision["explanation"],
                event_timestamp=eval_time,
            )
        return decision


_in_memory_repo = InMemoryPolicyRepository()
seed_default_policies(_in_memory_repo)


def get_policy_repository() -> PolicyRepository:
    if db_enabled():
        return PostgresPolicyRepository()
    return _in_memory_repo


def get_policy_evaluator() -> PolicyEvaluator:
    return PolicyEvaluator(get_policy_repository())
