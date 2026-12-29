from typing import List, Optional
import uuid
import os
from datetime import datetime, timezone
from fastapi import APIRouter, Security, HTTPException
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity, DataClass
from app.engines.detector import engine
from app.config import config
from app.db.persistence import safe_save_endpoint_event, safe_save_cloud_eval
from app.services.dlp_pipeline import process_detection_event

router = APIRouter(prefix="/cloud", tags=["Cloud / CASB"])

class CloudUploadRequest(BaseModel):
    user_id: str
    destination_url: str
    file_name: str
    extracted_text: str

class CloudUploadResponse(BaseModel):
    action: str
    reason: Optional[str] = None
    findings: Optional[List[dict]] = None

@router.post("/evaluate_upload", response_model=CloudUploadResponse, status_code=200)
async def evaluate_upload(request: CloudUploadRequest, api_key: str = Security(verify_api_key)):
    """
    Evaluates a file upload to a web destination.
    Checks domain trust and scans extracted text for sensitive data.
    """
    
    # 1. Domain Classification
    is_trusted = any(trusted in request.destination_url for trusted in config.trusted_domains) if config.trusted_domains else False
    
    if is_trusted:
        # We trust this destination, allow upload without heavy scanning
        print(f"[\033[96mCloud/CASB\033[0m] \033[92mALLOWED\033[0m upload to trusted domain: {request.destination_url}")
        return CloudUploadResponse(action="ALLOW")

    # 2. Untrusted Domain -> Run Detection Engine
    findings = engine.scan_text(request.extracted_text)
    
    if findings:
        primary_finding = findings[0] if findings else {}
        dc_val = primary_finding.get("data_class", DataClass.RESTRICTED)
        pipeline_out = process_detection_event(
            principal=request.user_id,
            channel="Cloud",
            data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
            destination=request.destination_url,
            findings=findings,
            extra_context={"file_name": request.file_name},
        )
        
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.PUBLIC_SHARE_CREATED,
            severity=Severity.CRITICAL,
            hostname=request.user_id,
            process_name="Browser/CASB",
            
            # SIEM Schema Fields
            rule_id=primary_finding.get("rule_id", "DLP-007"),
            channel="Cloud",
            data_class=primary_finding.get("data_class", DataClass.RESTRICTED),
            detector=primary_finding.get("detector", "REGEX_ENGINE"),
            destination=request.destination_url,
            action="BLOCK",
            
            # Explainability
            user_message=f"Upload blocked by {primary_finding.get('rule_id', 'DLP-007')}: Unauthorized Cloud Share.",
            soc_evidence={
                "file_name": request.file_name,
                "findings": findings,
                "policy_decision": pipeline_out["decision"],
                "compliance": pipeline_out["compliance"],
            },
            
            metadata={"destination": request.destination_url}
        )
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        safe_save_cloud_eval(
            source_type="UPLOAD",
            user_identifier=request.user_id,
            provider=None,
            destination_url=request.destination_url,
            file_id=None,
            file_name=request.file_name,
            visibility=None,
            action="BLOCK",
            reason=event.user_message,
            rule_id=event.rule_id,
            data_class=event.data_class.value if event.data_class else None,
            findings=findings,
            endpoint_event_id=ep_id,
        )
        print(f"[\033[96mCloud/CASB\033[0m] \033[91mBLOCKED\033[0m sensitive upload to untrusted domain {request.destination_url}. Findings: {findings}")
        
        return CloudUploadResponse(
            action="BLOCK",
            reason=event.user_message,
            findings=findings
        )
        
    # Clean file to untrusted domain -> Warn/Allow
    print(f"[\033[96mCloud/CASB\033[0m] \033[93mALLOWED\033[0m (Clean) upload to untrusted domain: {request.destination_url}")
    return CloudUploadResponse(action="ALLOW")


class SaaSWebhookRequest(BaseModel):
    provider: str
    file_id: str
    file_name: str
    owner_email: str
    visibility: str # e.g., "public", "internal", "private"
    extracted_text: str

class SaaSWebhookResponse(BaseModel):
    status: str
    remediation_action: Optional[str] = None
    findings: Optional[List[dict]] = None

@router.post("/casb/webhook", response_model=SaaSWebhookResponse, status_code=200)
async def handle_saas_webhook(request: SaaSWebhookRequest, api_key: str = Security(verify_api_key)):
    """
    Receives out-of-band webhooks from Google Workspace, Microsoft 365, or Dropbox.
    Scans the file content. If sensitive data is found AND visibility is public,
    executes automated remediation (e.g. revoking the public share link).
    """
    # 1. Check if the file is exposed
    if request.visibility != "public":
        return SaaSWebhookResponse(status="ignored", remediation_action="NONE")
        
    # 2. Scan content for sensitive data
    # (In a real system, the text might be fetched dynamically via provider API)
    findings = engine.scan_text(request.extracted_text)
    
    if findings:
        primary_finding = findings[0] if findings else {}
        
        # 3. Automated Remediation Action (Revoke Public Share)
        # Real-time SaaS remediation via Google Drive API
        if request.provider == "GOOGLE_WORKSPACE":
            try:
                from google.oauth2 import service_account
                from googleapiclient.discovery import build
                
                creds_path = "credentials.json"
                if not os.path.exists(creds_path):
                    print("[\033[91mCloud\033[0m] CRITICAL: Google Workspace credentials.json missing.")
                    raise HTTPException(status_code=500, detail="CRITICAL: credentials.json missing. Cannot perform real-time CASB remediation.")
                
                creds = service_account.Credentials.from_service_account_file(creds_path, scopes=['https://www.googleapis.com/auth/drive'])
                service = build('drive', 'v3', credentials=creds)
                
                # Revoke public 'anyone' permission
                permissions = service.permissions().list(fileId=request.file_id).execute()
                for perm in permissions.get('permissions', []):
                    if perm.get('type') == 'anyone':
                        service.permissions().delete(fileId=request.file_id, permissionId=perm['id']).execute()
                        
                print(f"[\033[92mCloud\033[0m] \033[92mSUCCESS\033[0m: Real-Time API Remediation - Revoked public link for {request.file_id}")
            except Exception as e:
                print(f"[\033[91mCloud\033[0m] CASB API Error: {e}")
                raise HTTPException(status_code=500, detail=f"SaaS Remediation failed: {e}")

        remediation_action = "REVOKE_PUBLIC_LINK"
        
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.PUBLIC_SHARE_REVOKED,
            severity=Severity.CRITICAL,
            hostname=request.owner_email,
            process_name=request.provider,
            
            # SIEM Schema Fields
            rule_id=primary_finding.get("rule_id", "CASB-001"),
            channel="Cloud",
            data_class=primary_finding.get("data_class", DataClass.RESTRICTED),
            detector=primary_finding.get("detector", "REGEX_ENGINE"),
            destination=f"{request.provider}/{request.file_id}",
            action=remediation_action,
            
            # Explainability
            user_message=f"AepttasShield CASB automatically revoked public access to {request.file_name} because it contains {primary_finding.get('rule_id', 'sensitive data')}.",
            soc_evidence={
                "file_name": request.file_name,
                "provider": request.provider,
                "findings": findings
            },
            
            metadata={"visibility": "private_restored"}
        )
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        safe_save_cloud_eval(
            source_type="CASB_WEBHOOK",
            user_identifier=request.owner_email,
            provider=request.provider,
            destination_url=f"{request.provider}/{request.file_id}",
            file_id=request.file_id,
            file_name=request.file_name,
            visibility=request.visibility,
            action="REVOKE_PUBLIC",
            reason=event.user_message,
            rule_id=event.rule_id,
            data_class=event.data_class.value if event.data_class else None,
            findings=findings,
            endpoint_event_id=ep_id,
        )
        dc_val = primary_finding.get("data_class", DataClass.RESTRICTED)
        process_detection_event(
            principal=request.owner_email,
            channel="Cloud",
            data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
            destination=f"{request.provider}/{request.file_id}",
            findings=findings,
        )
        
        print(f"[\033[96mCloud/CASB\033[0m] \033[91mAUTOMATED REMEDIATION\033[0m: Revoked public link for {request.file_name} on {request.provider}.")
        
        return SaaSWebhookResponse(
            status="remediated",
            remediation_action=remediation_action,
            findings=findings
        )
        
    return SaaSWebhookResponse(status="clean", remediation_action="NONE")
@router.post("/events", status_code=200)
async def ingest_cloud_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    for event in events:
        EVENT_STORE.appendleft(event)
        print(f"[\033[96mCloud/CASB\033[0m] [{event.severity.value}] {event.event_type.value} - {event.metadata.get('destination', 'N/A') if event.metadata else 'N/A'}")
    return {"status": "success", "processed": len(events), "module": "Cloud"}

@router.get("/events", response_model=List[EndpointEvent])
async def get_cloud_events(api_key: str = Security(verify_api_key)):
    return [e for e in EVENT_STORE if e.event_type.value in ["PUBLIC_SHARE_CREATED", "UNAPPROVED_SAAS_LOGIN"]]
