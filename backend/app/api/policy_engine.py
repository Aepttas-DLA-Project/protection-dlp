from datetime import datetime
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query, Security
from pydantic import BaseModel

from app.api.events import verify_api_key
from app.engines.policy_engine import (
    evaluate_template,
    get_policy_evaluator,
    get_policy_repository,
)

router = APIRouter(prefix="/policy-engine", tags=["Policy Engine"])


class PolicyCreateBody(BaseModel):
    rule_id: str
    name: str
    description: Optional[str] = None
    channel: str = "*"
    data_class: str = "*"
    action: str = "BLOCK"
    severity: str = "MEDIUM"
    priority: int = 100
    is_enabled: bool = True
    changed_by: str = "api"
    change_reason: str = "Initial creation"


class PolicyUpdateBody(BaseModel):
    rule_id: Optional[str] = None
    name: Optional[str] = None
    description: Optional[str] = None
    channel: Optional[str] = None
    data_class: Optional[str] = None
    action: Optional[str] = None
    severity: Optional[str] = None
    priority: Optional[int] = None
    is_enabled: Optional[bool] = None
    changed_by: str = "api"
    change_reason: str = "Policy updated"


class ConditionBody(BaseModel):
    field_name: str
    operator: str
    expected_value: str


class ExceptionBody(BaseModel):
    principal: str
    reason: Optional[str] = None
    expires_at: Optional[datetime] = None
    created_by: str = "api"


class EvaluateBody(BaseModel):
    context: dict[str, Any]
    record_audit: bool = True


@router.get("/policies")
def list_policies(
    enabled_only: bool = Query(False),
    _: str = Security(verify_api_key),
):
    return get_policy_repository().list_policies(enabled_only=enabled_only)


@router.get("/policies/{policy_id}")
def get_policy(policy_id: int, _: str = Security(verify_api_key)):
    row = get_policy_repository().get_policy(policy_id)
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    return row


@router.post("/policies", status_code=201)
def create_policy(payload: PolicyCreateBody, _: str = Security(verify_api_key)):
    try:
        return get_policy_repository().create_policy(
            rule_id=payload.rule_id,
            name=payload.name,
            description=payload.description,
            channel=payload.channel,
            data_class=payload.data_class,
            action=payload.action,
            severity=payload.severity,
            priority=payload.priority,
            is_enabled=payload.is_enabled,
            changed_by=payload.changed_by,
            change_reason=payload.change_reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/policies/{policy_id}")
def update_policy(
    policy_id: int,
    payload: PolicyUpdateBody,
    _: str = Security(verify_api_key),
):
    updates = payload.model_dump(exclude={"changed_by", "change_reason"}, exclude_none=True)
    try:
        row = get_policy_repository().update_policy(
            policy_id,
            updates=updates,
            changed_by=payload.changed_by,
            change_reason=payload.change_reason,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not row:
        raise HTTPException(status_code=404, detail="Policy not found")
    return row


@router.delete("/policies/{policy_id}")
def delete_policy(policy_id: int, _: str = Security(verify_api_key)):
    if not get_policy_repository().delete_policy(policy_id):
        raise HTTPException(status_code=404, detail="Policy not found")
    return {"status": "deleted", "policy_id": policy_id}


@router.get("/policies/{policy_id}/versions")
def list_policy_versions(policy_id: int, _: str = Security(verify_api_key)):
    return get_policy_repository().list_versions(policy_id)


@router.get("/policies/{policy_id}/conditions")
def list_policy_conditions(policy_id: int, _: str = Security(verify_api_key)):
    return get_policy_repository().list_conditions(policy_id)


@router.post("/policies/{policy_id}/conditions", status_code=201)
def add_policy_condition(
    policy_id: int,
    payload: ConditionBody,
    _: str = Security(verify_api_key),
):
    try:
        return get_policy_repository().add_condition(
            policy_id,
            field_name=payload.field_name,
            operator=payload.operator,
            expected_value=payload.expected_value,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/conditions/{condition_id}")
def delete_policy_condition(condition_id: int, _: str = Security(verify_api_key)):
    if not get_policy_repository().delete_condition(condition_id):
        raise HTTPException(status_code=404, detail="Condition not found")
    return {"status": "deleted", "condition_id": condition_id}


@router.get("/policies/{policy_id}/exceptions")
def list_policy_exceptions(policy_id: int, _: str = Security(verify_api_key)):
    return get_policy_repository().list_exceptions(policy_id)


@router.post("/policies/{policy_id}/exceptions", status_code=201)
def add_policy_exception(
    policy_id: int,
    payload: ExceptionBody,
    _: str = Security(verify_api_key),
):
    try:
        return get_policy_repository().add_exception(
            policy_id,
            principal=payload.principal,
            reason=payload.reason,
            expires_at=payload.expires_at,
            created_by=payload.created_by,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/exceptions/{exception_id}")
def delete_policy_exception(exception_id: int, _: str = Security(verify_api_key)):
    if not get_policy_repository().delete_exception(exception_id):
        raise HTTPException(status_code=404, detail="Exception not found")
    return {"status": "deleted", "exception_id": exception_id}


class TemplateEvaluateBody(BaseModel):
    findings: list[dict[str, Any]]
    all_of: Optional[list[str]] = None
    any_of: Optional[list[str]] = None
    none_of: Optional[list[str]] = None
    min_total_matches: int = 1


@router.post("/evaluate")
def evaluate_policy(payload: EvaluateBody, _: str = Security(verify_api_key)):
    return get_policy_evaluator().evaluate(payload.context, record_audit=payload.record_audit)


@router.post("/evaluate-template")
def evaluate_policy_template(payload: TemplateEvaluateBody, _: str = Security(verify_api_key)):
    return evaluate_template(
        payload.findings,
        all_of=payload.all_of,
        any_of=payload.any_of,
        none_of=payload.none_of,
        min_total_matches=payload.min_total_matches,
    )


@router.get("/audit-log")
def list_policy_audit_log(
    limit: int = Query(100, ge=1, le=500),
    policy_id: Optional[int] = Query(None),
    _: str = Security(verify_api_key),
):
    return get_policy_repository().list_audit_logs(limit=limit, policy_id=policy_id)
