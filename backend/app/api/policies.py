import logging
from typing import Dict, List
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import verify_api_key
from app.db.pool import db_enabled, query_all
from app.engines.detector import engine

logger = logging.getLogger("policy_sync")
router = APIRouter(prefix="/policies", tags=["Endpoint Policy Sync"])


class PolicySyncResponse(BaseModel):
    version: str
    source: str
    rules: List[Dict]


def _load_rules_from_db() -> tuple[List[Dict], str] | None:
    if not db_enabled():
        return None
    try:
        rows = query_all(
            """
            SELECT rule_id, name, regex_pattern, data_class, severity, action, frameworks, version
            FROM public.endpoint_policy_rules
            WHERE is_active = TRUE
            ORDER BY id ASC
            """
        )
    except Exception as exc:
        logger.warning("Policy sync DB read failed, falling back to JSON rules: %s", exc)
        return None

    if not rows:
        return None

    version = str(rows[0].get("version") or "v2.1.0-master-spec")
    payload = [
        {
            "rule_id": row["rule_id"],
            "name": row["name"],
            "regex_pattern": row["regex_pattern"],
            "data_class": row["data_class"],
            "frameworks": row.get("frameworks") or [],
            "severity": row["severity"],
            "action": row["action"],
        }
        for row in rows
    ]
    return payload, version


@router.get("/sync", response_model=PolicySyncResponse, status_code=200)
async def sync_policies(api_key: str = Security(verify_api_key)):
    """
    Called by the Rust Endpoint Agent periodically.
    Reads active rules from `public.endpoint_policy_rules` first and falls back
    to `compliance_rules.json` in DetectionEngine memory if DB is unavailable/empty.
    """
    db_result = _load_rules_from_db()
    if db_result is not None:
        rules_payload, version = db_result
        source = "database"
    else:
        version = "v2.1.0-master-spec"
        source = "json_fallback"
        rules_payload = [
            {
                "rule_id": data["rule_id"],
                "name": name,
                "regex_pattern": data["regex"].pattern,
                "data_class": data["data_class"].value,
                "frameworks": data["frameworks"],
                "keywords": data.get("keywords") or [],
                "validator": data.get("validator"),
                "proximity_window": data.get("proximity_window"),
                "min_match_count": int(data.get("min_match_count") or 1),
                "license": data.get("license", "MIT"),
                "source": data.get("source", "aepttasshield-clean-room"),
                "severity": "CRITICAL" if data["data_class"].value in ["RESTRICTED", "CRITICAL"] else "HIGH",
                "action": "BLOCK",
            }
            for name, data in engine.detectors.items()
        ]

    print(f"[\033[94mPolicySync\033[0m] Pushed {len(rules_payload)} rules ({source}) to Endpoint Agent.")

    return PolicySyncResponse(
        version=version,
        source=source,
        rules=rules_payload,
    )
