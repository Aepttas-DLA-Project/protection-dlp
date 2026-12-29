"""
Unified Real-Time DLP Pipeline Orchestrator (Trend Micro DLP-inspired).

Connects EVERY DLP module (Endpoint, GenAI, Email, Cloud/CASB, Mobile, Discovery, OCR)
through one deterministic real-time flow:
  1. Drip-DLP cumulative finding tracker (15-minute rolling window per principal)
  2. PolicyEvaluator (policy_engine.* priority, first-match, conditions, expiring exceptions, audit_log)
  3. ComplianceEvidenceBridge (auto-updates compliance_assessments, compliance_evidence, compliance_audit_history)
"""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from typing import Any, Deque, Dict, List, Optional, Tuple

from app.engines.compliance_bridge import get_compliance_bridge
from app.engines.policy_engine import get_policy_evaluator

DRIP_WINDOW = timedelta(minutes=15)
_DRIP_TRACKER: Dict[str, Deque[Tuple[datetime, int]]] = defaultdict(deque)


def _record_drip(principal: str, match_count: int, now: datetime) -> int:
    key = principal.strip().lower() or "anonymous"
    bucket = _DRIP_TRACKER[key]
    cutoff = now - DRIP_WINDOW
    while bucket and bucket[0][0] < cutoff:
        bucket.popleft()
    bucket.append((now, max(1, int(match_count))))
    return sum(cnt for _, cnt in bucket)


def reset_drip_tracker() -> None:
    _DRIP_TRACKER.clear()


def process_detection_event(
    *,
    principal: str,
    channel: str,
    data_class: Optional[str],
    destination: Optional[str],
    findings: List[Dict[str, Any]],
    risk_score: Optional[float] = None,
    record_compliance: bool = True,
    extra_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    total_matches = sum(int(f.get("match_count") or 1) for f in findings)
    cumulative_15m = _record_drip(principal, total_matches, now) if findings else 0

    context: Dict[str, Any] = {
        "principal": principal,
        "actor": principal,
        "channel": channel,
        "data_class": data_class or "PUBLIC",
        "destination": destination or "",
        "match_count": total_matches,
        "cumulative_matches_15m": cumulative_15m,
        "risk_score": risk_score if risk_score is not None else min(100.0, float(cumulative_15m * 15)),
    }
    if extra_context:
        context.update(extra_context)

    decision = get_policy_evaluator().evaluate(context, now=now, record_audit=True)

    compliance_result: Optional[Dict[str, Any]] = None
    if record_compliance and findings:
        compliance_result = get_compliance_bridge().record_policy_event(
            decision=decision,
            findings=findings,
            actor=principal,
        )

    return {
        "decision": decision,
        "compliance": compliance_result,
        "total_matches": total_matches,
        "cumulative_matches_15m": cumulative_15m,
    }
