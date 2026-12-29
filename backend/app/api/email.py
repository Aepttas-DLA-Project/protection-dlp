from typing import List, Optional
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity, DataClass
from app.engines.detector import engine
from app.config import config
from app.db.persistence import safe_save_endpoint_event, safe_save_email_eval
from app.services.dlp_pipeline import process_detection_event

router = APIRouter(prefix="/email", tags=["Email DLP"])

class EmailEvaluationRequest(BaseModel):
    sender: str
    recipients: List[str]
    subject: str
    body_text: str
    attachment_texts: List[str] = []

class EmailEvaluationResponse(BaseModel):
    action: str
    reason: Optional[str] = None
    findings: Optional[List[dict]] = None
    stripped_attachments: Optional[List[int]] = None

@router.post("/evaluate_email", response_model=EmailEvaluationResponse, status_code=200)
async def evaluate_email(request: EmailEvaluationRequest, api_key: str = Security(verify_api_key)):
    """
    Evaluates outgoing emails for sensitive data.
    Internal emails are allowed. External emails are scanned.
    Supports intelligent routing: STRIP_ATTACHMENTS or QUARANTINE.
    """
    
    # 1. Recipient Classification (Internal vs External)
    sender_domain = request.sender.split('@')[-1] if '@' in request.sender else ""
    
    is_external = False
    external_recipients = []
    for recipient in request.recipients:
        recip_domain = recipient.split('@')[-1] if '@' in recipient else ""
        
        is_internal_domain = recip_domain in config.internal_domains or recip_domain == sender_domain
        is_authorized = recipient in config.authorized_recipients
        
        if not is_internal_domain and not is_authorized:
            is_external = True
            external_recipients.append(recipient)
            
    if not is_external:
        print(f"[\033[94mEmail DLP\033[0m] \033[92mALLOWED\033[0m internal email from {request.sender} to {request.recipients}")
        return EmailEvaluationResponse(action="ALLOW")

    # 2. External Email -> Run Detection Engine
    body_findings = engine.scan_text(request.body_text)
    
    att_findings_map = {}
    stripped_indices = []
    
    for idx, attachment_text in enumerate(request.attachment_texts):
        att_findings = engine.scan_text(attachment_text)
        if att_findings:
            stripped_indices.append(idx)
            for finding in att_findings:
                finding['source'] = f"attachment_{idx}"
            att_findings_map[idx] = att_findings

    all_findings = body_findings.copy()
    for att_findings in att_findings_map.values():
        all_findings.extend(att_findings)

    primary_finding = all_findings[0] if all_findings else {}

    # Rule 2: QUARANTINE (If body is sensitive)
    if body_findings:
        dc_val = primary_finding.get("data_class", DataClass.RESTRICTED)
        pipeline_out = process_detection_event(
            principal=request.sender,
            channel="Email",
            data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
            destination=",".join(external_recipients),
            findings=body_findings,
        )
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.SENSITIVE_EMAIL_BLOCKED, # Mapped to Quarantine in SIEM logic
            severity=Severity.CRITICAL,
            hostname=request.sender,
            process_name="MailServer",
            
            rule_id=primary_finding.get("rule_id", "DLP-002"),
            channel="Email",
            data_class=primary_finding.get("data_class", DataClass.RESTRICTED),
            detector=primary_finding.get("detector", "REGEX_ENGINE"),
            destination=",".join(external_recipients),
            action="QUARANTINE",
            
            user_message=f"Email body quarantined due to {primary_finding.get('rule_id', 'sensitive data')}.",
            soc_evidence={
                "recipients": external_recipients,
                "subject": request.subject,
                "findings": body_findings,
                "policy_decision": pipeline_out["decision"],
                "compliance": pipeline_out["compliance"],
            }
        )
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        safe_save_email_eval(
            sender=request.sender,
            recipients=request.recipients,
            external_recipients=external_recipients,
            subject=request.subject,
            action="QUARANTINE",
            reason="Sensitive data detected in email body.",
            rule_id=event.rule_id,
            data_class=event.data_class.value if event.data_class else None,
            stripped_attachments=[],
            findings=body_findings,
            endpoint_event_id=ep_id,
        )
        print(f"[\033[94mEmail DLP\033[0m] \033[91mQUARANTINED\033[0m email to {external_recipients}. Body findings: {len(body_findings)}")
        
        return EmailEvaluationResponse(
            action="QUARANTINE",
            reason="Sensitive data detected in email body.",
            findings=body_findings
        )
        
    # Rule 1: STRIP_ATTACHMENTS (If body is clean, but attachments are sensitive)
    if stripped_indices:
        dc_val = primary_finding.get("data_class", DataClass.RESTRICTED)
        pipeline_out = process_detection_event(
            principal=request.sender,
            channel="Email",
            data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
            destination=",".join(external_recipients),
            findings=all_findings,
        )
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.SENSITIVE_EMAIL_BLOCKED,
            severity=Severity.HIGH,
            hostname=request.sender,
            process_name="MailServer",
            
            rule_id=primary_finding.get("rule_id", "DLP-003"),
            channel="Email",
            data_class=primary_finding.get("data_class", DataClass.RESTRICTED),
            detector=primary_finding.get("detector", "REGEX_ENGINE"),
            destination=",".join(external_recipients),
            action="STRIP_ATTACHMENTS",
            
            user_message=f"Stripped {len(stripped_indices)} sensitive attachments. Email sent successfully.",
            soc_evidence={
                "recipients": external_recipients,
                "subject": request.subject,
                "findings": all_findings,
                "stripped_indices": stripped_indices,
                "policy_decision": pipeline_out["decision"],
                "compliance": pipeline_out["compliance"],
            }
        )
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        safe_save_email_eval(
            sender=request.sender,
            recipients=request.recipients,
            external_recipients=external_recipients,
            subject=request.subject,
            action="STRIP_ATTACHMENTS",
            reason="Sensitive attachments removed.",
            rule_id=event.rule_id,
            data_class=event.data_class.value if event.data_class else None,
            stripped_attachments=stripped_indices,
            findings=all_findings,
            endpoint_event_id=ep_id,
        )
        print(f"[\033[94mEmail DLP\033[0m] \033[93mSTRIPPED ATTACHMENTS\033[0m to {external_recipients}. Indices: {stripped_indices}")
        
        return EmailEvaluationResponse(
            action="STRIP_ATTACHMENTS",
            reason="Sensitive attachments removed.",
            findings=all_findings,
            stripped_attachments=stripped_indices
        )

    # Clean external email -> Allow
    print(f"[\033[94mEmail DLP\033[0m] \033[92mALLOWED\033[0m (Clean) external email to {external_recipients}")
    return EmailEvaluationResponse(action="ALLOW")

@router.post("/events", status_code=200)
async def ingest_email_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    for event in events:
        EVENT_STORE.appendleft(event)
        print(f"[\033[94mEmail\033[0m] [{event.severity.value}] {event.event_type.value} - Recipient: {event.metadata.get('recipient', 'N/A') if event.metadata else 'N/A'}")
    return {"status": "success", "processed": len(events), "module": "Email"}

@router.get("/events", response_model=List[EndpointEvent])
async def get_email_events(api_key: str = Security(verify_api_key)):
    return [e for e in EVENT_STORE if e.channel == "Email"]
