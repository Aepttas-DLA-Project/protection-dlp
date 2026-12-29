from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query, Security
from pydantic import BaseModel

from app.api.events import verify_api_key
from app.db.persistence import safe_log_audit
from app.db.pool import db_enabled, execute, query_all, query_one, to_json
from app.engines.compliance_bridge import get_compliance_bridge, get_compliance_repository

router = APIRouter(tags=["Platform CRUD"])


# =============================================================================
# RUST ENDPOINT AGENTS CRUD
# =============================================================================

class AgentUpsert(BaseModel):
    agent_id: str
    hostname: str
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    agent_version: Optional[str] = None
    ip_address: Optional[str] = None
    status: str = "ONLINE"
    trust_level: str = "UNKNOWN"
    is_managed: bool = False
    policy_version: Optional[str] = None
    metadata: dict[str, Any] = {}


@router.get("/agents")
def list_agents(_: str = Security(verify_api_key)):
    if not db_enabled():
        return []
    return query_all("SELECT * FROM public.endpoint_agents ORDER BY last_heartbeat_at DESC NULLS LAST")


@router.get("/agents/{agent_id}")
def get_agent(agent_id: str, _: str = Security(verify_api_key)):
    row = query_one("SELECT * FROM public.endpoint_agents WHERE agent_id = %s", (agent_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Agent not found")
    return row


@router.post("/agents/register", status_code=201)
def register_agent(payload: AgentUpsert, _: str = Security(verify_api_key)):
    row = query_one(
        """
        INSERT INTO public.endpoint_agents (
            agent_id, hostname, os_name, os_version, agent_version,
            ip_address, status, trust_level, is_managed, policy_version,
            last_heartbeat_at, metadata
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now(),%s)
        ON CONFLICT (agent_id) DO UPDATE SET
            hostname = EXCLUDED.hostname,
            os_name = COALESCE(EXCLUDED.os_name, endpoint_agents.os_name),
            os_version = COALESCE(EXCLUDED.os_version, endpoint_agents.os_version),
            agent_version = COALESCE(EXCLUDED.agent_version, endpoint_agents.agent_version),
            ip_address = COALESCE(EXCLUDED.ip_address, endpoint_agents.ip_address),
            status = EXCLUDED.status,
            trust_level = EXCLUDED.trust_level,
            is_managed = EXCLUDED.is_managed,
            policy_version = COALESCE(EXCLUDED.policy_version, endpoint_agents.policy_version),
            last_heartbeat_at = now(),
            metadata = EXCLUDED.metadata
        RETURNING *
        """,
        (
            payload.agent_id, payload.hostname, payload.os_name, payload.os_version,
            payload.agent_version, payload.ip_address, payload.status, payload.trust_level,
            payload.is_managed, payload.policy_version, to_json(payload.metadata),
        ),
    )
    safe_log_audit("agent", "REGISTER", "endpoint_agent", payload.agent_id)
    return row


@router.put("/agents/{agent_id}")
def update_agent(agent_id: str, payload: AgentUpsert, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.endpoint_agents SET
            hostname = %s, os_name = %s, os_version = %s, agent_version = %s,
            ip_address = %s, status = %s, trust_level = %s, is_managed = %s,
            policy_version = %s, metadata = %s, last_heartbeat_at = now()
        WHERE agent_id = %s
        RETURNING *
        """,
        (
            payload.hostname, payload.os_name, payload.os_version, payload.agent_version,
            payload.ip_address, payload.status, payload.trust_level, payload.is_managed,
            payload.policy_version, to_json(payload.metadata), agent_id,
        ),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Agent not found")
    return row


@router.delete("/agents/{agent_id}")
def delete_agent(agent_id: str, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.endpoint_agents WHERE agent_id = %s", (agent_id,)):
        raise HTTPException(status_code=404, detail="Agent not found")
    return {"status": "deleted", "agent_id": agent_id}


# =============================================================================
# MODULE HISTORY GET / DELETE ENDPOINTS
# =============================================================================

@router.get("/db/events")
def list_db_endpoint_events(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.endpoint_events ORDER BY timestamp DESC LIMIT %s", (limit,))


@router.delete("/db/events/{event_id}")
def delete_db_endpoint_event(event_id: str, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.endpoint_events WHERE event_id = %s", (event_id,)):
        raise HTTPException(status_code=404, detail="Event not found")
    return {"status": "deleted", "event_id": event_id}


@router.get("/usb/events")
def list_usb_events(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.usb_device_events ORDER BY occurred_at DESC LIMIT %s", (limit,))


@router.delete("/usb/events/{item_id}")
def delete_usb_event(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.usb_device_events WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="USB event not found")
    return {"status": "deleted", "id": item_id}


@router.get("/genai/evaluations")
def list_genai_evaluations(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.genai_evaluations ORDER BY created_at DESC LIMIT %s", (limit,))


@router.delete("/genai/evaluations/{item_id}")
def delete_genai_evaluation(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.genai_evaluations WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Evaluation not found")
    return {"status": "deleted", "id": item_id}


@router.get("/email/evaluations")
def list_email_evaluations(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.email_evaluations ORDER BY created_at DESC LIMIT %s", (limit,))


@router.delete("/email/evaluations/{item_id}")
def delete_email_evaluation(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.email_evaluations WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Evaluation not found")
    return {"status": "deleted", "id": item_id}


@router.get("/cloud/evaluations")
def list_cloud_evaluations(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.cloud_evaluations ORDER BY created_at DESC LIMIT %s", (limit,))


@router.delete("/cloud/evaluations/{item_id}")
def delete_cloud_evaluation(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.cloud_evaluations WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Evaluation not found")
    return {"status": "deleted", "id": item_id}


@router.get("/mobile/evaluations")
def list_mobile_evaluations(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.mobile_events ORDER BY created_at DESC LIMIT %s", (limit,))


@router.delete("/mobile/evaluations/{item_id}")
def delete_mobile_evaluation(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.mobile_events WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Mobile event not found")
    return {"status": "deleted", "id": item_id}


@router.get("/discovery/scans")
def list_discovery_scans(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.discovery_scans ORDER BY scanned_at DESC LIMIT %s", (limit,))


@router.delete("/discovery/scans/{item_id}")
def delete_discovery_scan(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.discovery_scans WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Discovery scan not found")
    return {"status": "deleted", "id": item_id}


@router.get("/ocr/scans")
def list_ocr_scans(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.ocr_scans ORDER BY scanned_at DESC LIMIT %s", (limit,))


@router.delete("/ocr/scans/{item_id}")
def delete_ocr_scan(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.ocr_scans WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="OCR scan not found")
    return {"status": "deleted", "id": item_id}


@router.get("/edm/datasets")
def list_edm_datasets(_: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.edm_datasets ORDER BY uploaded_at DESC")


@router.delete("/edm/datasets/{dataset_id}")
def delete_edm_dataset(dataset_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.edm_datasets WHERE id = %s", (dataset_id,)):
        raise HTTPException(status_code=404, detail="EDM dataset not found")
    return {"status": "deleted", "id": dataset_id}


# =============================================================================
# DATA CLASSIFICATION & LINEAGE CRUD
# =============================================================================

class ClassificationBody(BaseModel):
    asset_identifier: str
    asset_type: str = "FILE"
    hostname: Optional[str] = None
    data_class: str = "CONFIDENTIAL"
    confidence: float = 1.0
    tags: list[str] = []
    frameworks: list[str] = []
    classified_by: str = "MANUAL"


@router.get("/classifications")
def list_classifications(_: str = Security(verify_api_key)):
    if not db_enabled():
        return []
    return query_all("SELECT * FROM public.data_classifications ORDER BY classified_at DESC")


@router.post("/classifications", status_code=201)
def create_classification(payload: ClassificationBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.data_classifications
            (asset_identifier, asset_type, hostname, data_class, confidence, tags, frameworks, classified_by)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
        RETURNING *
        """,
        (
            payload.asset_identifier, payload.asset_type, payload.hostname,
            payload.data_class.upper(), payload.confidence,
            to_json(payload.tags), to_json(payload.frameworks), payload.classified_by,
        ),
    )


@router.put("/classifications/{item_id}")
def update_classification(item_id: int, payload: ClassificationBody, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.data_classifications SET
            asset_identifier=%s, asset_type=%s, hostname=%s, data_class=%s,
            confidence=%s, tags=%s, frameworks=%s, classified_by=%s, classified_at=now()
        WHERE id=%s RETURNING *
        """,
        (
            payload.asset_identifier, payload.asset_type, payload.hostname,
            payload.data_class.upper(), payload.confidence,
            to_json(payload.tags), to_json(payload.frameworks), payload.classified_by, item_id,
        ),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Classification not found")
    return row


@router.delete("/classifications/{item_id}")
def delete_classification(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.data_classifications WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Classification not found")
    return {"status": "deleted", "id": item_id}


class LineageBody(BaseModel):
    correlation_id: Optional[str] = None
    asset_name: Optional[str] = None
    source_location: Optional[str] = None
    destination_location: Optional[str] = None
    channel: str
    operation: str
    actor: Optional[str] = None
    hostname: Optional[str] = None
    data_class: Optional[str] = None
    action_taken: Optional[str] = None
    metadata: dict[str, Any] = {}


@router.get("/lineage")
def list_lineage(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.data_lineage_events ORDER BY occurred_at DESC LIMIT %s", (limit,))


@router.post("/lineage", status_code=201)
def create_lineage(payload: LineageBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.data_lineage_events (
            correlation_id, asset_name, source_location, destination_location,
            channel, operation, actor, hostname, data_class, action_taken, metadata
        ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        RETURNING *
        """,
        (
            payload.correlation_id, payload.asset_name, payload.source_location,
            payload.destination_location, payload.channel, payload.operation,
            payload.actor, payload.hostname, payload.data_class,
            payload.action_taken, to_json(payload.metadata),
        ),
    )


@router.delete("/lineage/{item_id}")
def delete_lineage(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.data_lineage_events WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Lineage event not found")
    return {"status": "deleted", "id": item_id}


# =============================================================================
# ENDPOINT POLICY RULES CRUD (for Rust agent offline sync)
# =============================================================================

class PolicyRuleBody(BaseModel):
    rule_id: str
    name: str
    regex_pattern: str
    data_class: str = "CONFIDENTIAL"
    severity: str = "HIGH"
    action: str = "BLOCK"
    frameworks: list[str] = []
    is_active: bool = True
    version: str = "v2.1.0-master-spec"


@router.get("/policy-rules")
def list_policy_rules(_: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.endpoint_policy_rules ORDER BY id DESC")


@router.post("/policy-rules", status_code=201)
def create_policy_rule(payload: PolicyRuleBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.endpoint_policy_rules
            (rule_id, name, regex_pattern, data_class, severity, action, frameworks, is_active, version)
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
        RETURNING *
        """,
        (
            payload.rule_id, payload.name, payload.regex_pattern,
            payload.data_class.upper(), payload.severity.upper(), payload.action.upper(),
            to_json(payload.frameworks), payload.is_active, payload.version,
        ),
    )


@router.put("/policy-rules/{rule_id}")
def update_policy_rule(rule_id: str, payload: PolicyRuleBody, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.endpoint_policy_rules SET
            name=%s, regex_pattern=%s, data_class=%s, severity=%s,
            action=%s, frameworks=%s, is_active=%s, version=%s, updated_at=now()
        WHERE rule_id=%s RETURNING *
        """,
        (
            payload.name, payload.regex_pattern, payload.data_class.upper(),
            payload.severity.upper(), payload.action.upper(), to_json(payload.frameworks),
            payload.is_active, payload.version, rule_id,
        ),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Policy rule not found")
    return row


@router.delete("/policy-rules/{rule_id}")
def delete_policy_rule(rule_id: str, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.endpoint_policy_rules WHERE rule_id = %s", (rule_id,)):
        raise HTTPException(status_code=404, detail="Policy rule not found")
    return {"status": "deleted", "rule_id": rule_id}


# =============================================================================
# COMPLIANCE MATRIX CRUD
# =============================================================================

class FrameworkBody(BaseModel):
    name: str
    version: Optional[str] = None
    description: Optional[str] = None
    status: str = "ACTIVE"


@router.get("/compliance/frameworks")
def list_frameworks(_: str = Security(verify_api_key)):
    return get_compliance_repository().list_frameworks()


@router.post("/compliance/frameworks", status_code=201)
def create_framework(payload: FrameworkBody, _: str = Security(verify_api_key)):
    row, _ = get_compliance_repository().upsert_framework(
        name=payload.name,
        version=payload.version,
        description=payload.description,
        status=payload.status.upper(),
    )
    return row


@router.put("/compliance/frameworks/{framework_id}")
def update_framework(framework_id: int, payload: FrameworkBody, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.compliance_frameworks SET name=%s, version=%s, description=%s, status=%s
        WHERE framework_id=%s RETURNING *
        """,
        (payload.name, payload.version, payload.description, payload.status.upper(), framework_id),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Framework not found")
    return row


@router.delete("/compliance/frameworks/{framework_id}")
def delete_framework(framework_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.compliance_frameworks WHERE framework_id = %s", (framework_id,)):
        raise HTTPException(status_code=404, detail="Framework not found")
    return {"status": "deleted", "framework_id": framework_id}


class ControlBody(BaseModel):
    framework_id: int
    policy_id: Optional[int] = None
    control_code: str
    control_name: str
    description: Optional[str] = None
    severity: str = "MEDIUM"


@router.get("/compliance/controls")
def list_controls(framework_id: Optional[int] = Query(None), _: str = Security(verify_api_key)):
    return get_compliance_repository().list_controls(framework_id=framework_id)


@router.post("/compliance/controls", status_code=201)
def create_control(payload: ControlBody, _: str = Security(verify_api_key)):
    row, _ = get_compliance_repository().upsert_control(
        framework_id=payload.framework_id,
        policy_id=payload.policy_id,
        control_code=payload.control_code,
        control_name=payload.control_name,
        description=payload.description,
        severity=payload.severity.upper(),
    )
    return row


@router.put("/compliance/controls/{control_id}")
def update_control(control_id: int, payload: ControlBody, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.compliance_controls SET
            framework_id=%s, policy_id=%s, control_code=%s, control_name=%s, description=%s, severity=%s
        WHERE control_id=%s RETURNING *
        """,
        (
            payload.framework_id, payload.policy_id, payload.control_code,
            payload.control_name, payload.description, payload.severity.upper(), control_id,
        ),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Control not found")
    return row


@router.delete("/compliance/controls/{control_id}")
def delete_control(control_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.compliance_controls WHERE control_id = %s", (control_id,)):
        raise HTTPException(status_code=404, detail="Control not found")
    return {"status": "deleted", "control_id": control_id}


class AssessmentBody(BaseModel):
    control_id: int
    result: str = "NOT_ASSESSED"
    assessor: Optional[str] = None
    notes: Optional[str] = None


@router.get("/compliance/assessments")
def list_assessments(_: str = Security(verify_api_key)):
    return get_compliance_repository().list_assessments()


@router.post("/compliance/assessments", status_code=201)
def create_assessment(payload: AssessmentBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.compliance_assessments (control_id, result, assessor, notes)
        VALUES (%s,%s,%s,%s) RETURNING *
        """,
        (payload.control_id, payload.result.upper(), payload.assessor, payload.notes),
    )


@router.put("/compliance/assessments/{assessment_id}")
def update_assessment(assessment_id: int, payload: AssessmentBody, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.compliance_assessments SET control_id=%s, result=%s, assessor=%s, notes=%s, assessed_at=now()
        WHERE assessment_id=%s RETURNING *
        """,
        (payload.control_id, payload.result.upper(), payload.assessor, payload.notes, assessment_id),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return row


@router.delete("/compliance/assessments/{assessment_id}")
def delete_assessment(assessment_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.compliance_assessments WHERE assessment_id = %s", (assessment_id,)):
        raise HTTPException(status_code=404, detail="Assessment not found")
    return {"status": "deleted", "assessment_id": assessment_id}


class EvidenceBody(BaseModel):
    assessment_id: int
    evidence_type: str = "POLICY_LOG"
    title: str
    description: Optional[str] = None
    source_ref: Optional[str] = None


@router.get("/compliance/evidence")
def list_evidence(_: str = Security(verify_api_key)):
    return get_compliance_repository().list_evidence()


@router.post("/compliance/evidence", status_code=201)
def create_evidence(payload: EvidenceBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.compliance_evidence (assessment_id, evidence_type, title, description, source_ref)
        VALUES (%s,%s,%s,%s,%s) RETURNING *
        """,
        (payload.assessment_id, payload.evidence_type, payload.title, payload.description, payload.source_ref),
    )


@router.delete("/compliance/evidence/{evidence_id}")
def delete_evidence(evidence_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.compliance_evidence WHERE evidence_id = %s", (evidence_id,)):
        raise HTTPException(status_code=404, detail="Evidence not found")
    return {"status": "deleted", "evidence_id": evidence_id}


class ComplianceRuleBody(BaseModel):
    rule_id: str
    name: str
    framework: str
    data_class: str = "CONFIDENTIAL"
    regex_pattern: Optional[str] = None
    description: Optional[str] = None
    is_active: bool = True


class ComplianceEvidenceIngestBody(BaseModel):
    decision: dict[str, Any]
    findings: list[dict[str, Any]]
    actor: str = "policy_engine"


@router.get("/compliance/rules")
def list_compliance_rules(
    framework: Optional[str] = Query(None),
    _: str = Security(verify_api_key),
):
    return get_compliance_repository().list_compliance_rules(framework=framework)


@router.post("/compliance/rules", status_code=201)
def upsert_compliance_rule(payload: ComplianceRuleBody, _: str = Security(verify_api_key)):
    return get_compliance_repository().upsert_compliance_rule(
        rule_id=payload.rule_id,
        name=payload.name,
        framework=payload.framework,
        data_class=payload.data_class,
        regex_pattern=payload.regex_pattern,
        description=payload.description,
        is_active=payload.is_active,
    )


@router.get("/compliance/audit-history")
def list_compliance_audit_history(
    limit: int = Query(100, ge=1, le=500),
    _: str = Security(verify_api_key),
):
    return get_compliance_repository().list_audit_history(limit=limit)


@router.post("/compliance/evidence/ingest", status_code=201)
def ingest_compliance_evidence(
    payload: ComplianceEvidenceIngestBody,
    _: str = Security(verify_api_key),
):
    return get_compliance_bridge().record_policy_event(
        decision=payload.decision,
        findings=payload.findings,
        actor=payload.actor,
    )


@router.get("/compliance/summary")
def get_compliance_summary(_: str = Security(verify_api_key)):
    return get_compliance_bridge().get_framework_summary()


# =============================================================================
# INTEGRATIONS, SETTINGS, AUDIT LOGS & NOTIFICATIONS CRUD
# =============================================================================

class IntegrationBody(BaseModel):
    name: str
    integration_type: str
    provider: Optional[str] = None
    status: str = "DISCONNECTED"
    endpoint_url: Optional[str] = None
    config: dict[str, Any] = {}


@router.get("/integrations")
def list_integrations(_: str = Security(verify_api_key)):
    if not db_enabled():
        from app.engines.detector import engine as _det_engine
        import os
        return [
            {
                "id": 1,
                "name": "FastAPI Backend & Policy Engine",
                "integration_type": "CORE",
                "provider": "AepttasShield",
                "status": "CONNECTED",
                "endpoint_url": "/api/v1/policy-engine",
                "config": {"rules_loaded": len(_det_engine.detectors)},
            },
            {
                "id": 2,
                "name": "Neon Postgres Database",
                "integration_type": "DATABASE",
                "provider": "Neon",
                "status": "DISCONNECTED",
                "endpoint_url": None,
                "config": {"mode": "in_memory_fallback", "reason": "DATABASE_URL not set"},
            },
            {
                "id": 3,
                "name": "SIEM File Logger",
                "integration_type": "SIEM",
                "provider": "Local JSONL",
                "status": "CONNECTED",
                "endpoint_url": "dlp_events.jsonl",
                "config": {},
            },
            {
                "id": 4,
                "name": "Gemini AI Classifier / OCR",
                "integration_type": "AI_LLM",
                "provider": "Google Gemini",
                "status": "CONNECTED" if _det_engine.gemini_configured else "DISCONNECTED",
                "endpoint_url": None,
                "config": {"configured": bool(_det_engine.gemini_configured)},
            },
            {
                "id": 5,
                "name": "Google Workspace CASB",
                "integration_type": "CASB",
                "provider": "Google Drive v3",
                "status": "CONNECTED" if os.path.exists("credentials.json") else "DISCONNECTED",
                "endpoint_url": "/api/v1/cloud/casb/webhook",
                "config": {"credentials_present": os.path.exists("credentials.json")},
            },
        ]
    return query_all("SELECT * FROM public.integrations ORDER BY id ASC")


@router.post("/integrations", status_code=201)
def create_integration(payload: IntegrationBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.integrations (name, integration_type, provider, status, endpoint_url, config)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING *
        """,
        (
            payload.name, payload.integration_type.upper(), payload.provider,
            payload.status.upper(), payload.endpoint_url, to_json(payload.config),
        ),
    )


@router.put("/integrations/{item_id}")
def update_integration(item_id: int, payload: IntegrationBody, _: str = Security(verify_api_key)):
    row = query_one(
        """
        UPDATE public.integrations SET
            name=%s, integration_type=%s, provider=%s, status=%s,
            endpoint_url=%s, config=%s, updated_at=now()
        WHERE id=%s RETURNING *
        """,
        (
            payload.name, payload.integration_type.upper(), payload.provider,
            payload.status.upper(), payload.endpoint_url, to_json(payload.config), item_id,
        ),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Integration not found")
    return row


@router.delete("/integrations/{item_id}")
def delete_integration(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.integrations WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Integration not found")
    return {"status": "deleted", "id": item_id}


class SettingBody(BaseModel):
    setting_value: Any
    category: str = "GENERAL"
    description: Optional[str] = None
    updated_by: Optional[str] = None


@router.get("/settings")
def list_settings(_: str = Security(verify_api_key)):
    if not db_enabled():
        return []
    return query_all("SELECT * FROM public.system_settings ORDER BY category, setting_key")


@router.put("/settings/{setting_key}")
def upsert_setting(setting_key: str, payload: SettingBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.system_settings (setting_key, setting_value, category, description, updated_by, updated_at)
        VALUES (%s,%s,%s,%s,%s,now())
        ON CONFLICT (setting_key) DO UPDATE SET
            setting_value = EXCLUDED.setting_value,
            category = EXCLUDED.category,
            description = COALESCE(EXCLUDED.description, system_settings.description),
            updated_by = EXCLUDED.updated_by,
            updated_at = now()
        RETURNING *
        """,
        (setting_key, to_json(payload.setting_value), payload.category, payload.description, payload.updated_by),
    )


@router.delete("/settings/{setting_key}")
def delete_setting(setting_key: str, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.system_settings WHERE setting_key = %s", (setting_key,)):
        raise HTTPException(status_code=404, detail="Setting not found")
    return {"status": "deleted", "setting_key": setting_key}


@router.get("/audit-logs")
def list_audit_logs(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.audit_logs ORDER BY created_at DESC LIMIT %s", (limit,))


class NotificationBody(BaseModel):
    account_id: Optional[int] = None
    title: str
    message: str
    severity: str = "INFO"
    category: str = "SYSTEM"
    metadata: dict[str, Any] = {}


@router.get("/notifications")
def list_notifications(limit: int = Query(100, ge=1, le=500), _: str = Security(verify_api_key)):
    return query_all("SELECT * FROM public.notifications ORDER BY created_at DESC LIMIT %s", (limit,))


@router.post("/notifications", status_code=201)
def create_notification(payload: NotificationBody, _: str = Security(verify_api_key)):
    return query_one(
        """
        INSERT INTO public.notifications (account_id, title, message, severity, category, metadata)
        VALUES (%s,%s,%s,%s,%s,%s) RETURNING *
        """,
        (
            payload.account_id, payload.title, payload.message,
            payload.severity.upper(), payload.category.upper(), to_json(payload.metadata),
        ),
    )


@router.put("/notifications/{item_id}/read")
def mark_notification_read(item_id: int, _: str = Security(verify_api_key)):
    row = query_one(
        "UPDATE public.notifications SET is_read = TRUE WHERE id = %s RETURNING *",
        (item_id,),
    )
    if not row:
        raise HTTPException(status_code=404, detail="Notification not found")
    return row


@router.delete("/notifications/{item_id}")
def delete_notification(item_id: int, _: str = Security(verify_api_key)):
    if not execute("DELETE FROM public.notifications WHERE id = %s", (item_id,)):
        raise HTTPException(status_code=404, detail="Notification not found")
    return {"status": "deleted", "id": item_id}
