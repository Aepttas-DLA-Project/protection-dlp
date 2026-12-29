from typing import List, Optional
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity
from app.engines.detector import engine
from app.config import config
from app.db.persistence import safe_save_endpoint_event, safe_save_mobile_eval
from app.services.dlp_pipeline import process_detection_event

router = APIRouter(prefix="/mobile", tags=["Mobile / Android DLP"])

class MobileEventRequest(BaseModel):
    device_id: str
    event_type: str # "CLIPBOARD" or "SCREENSHOT"
    app_source: str
    app_destination: Optional[str] = None # Only for CLIPBOARD
    extracted_text: str

class MobileEventResponse(BaseModel):
    action: str
    reason: Optional[str] = None
    findings: Optional[List[dict]] = None

@router.post("/evaluate_event", response_model=MobileEventResponse, status_code=200)
async def evaluate_event(request: MobileEventRequest, api_key: str = Security(verify_api_key)):
    """
    Evaluates Android Mobile MDM events (Clipboard copies and OCR'd screenshots).
    """
    
    # 1. App Boundary Classification
    is_source_managed = request.app_source in config.managed_apps if config.managed_apps else False
    is_dest_managed = request.app_destination in config.managed_apps if request.app_destination and config.managed_apps else False
    
    requires_scan = False
    
    if request.event_type == "CLIPBOARD":
        if is_source_managed and not is_dest_managed:
            # Copying from Corporate to Personal -> MUST SCAN
            requires_scan = True
        else:
            # Corporate to Corporate, or Personal to Personal -> ALLOW
            print(f"[\033[92mMobile\033[0m] \033[92mALLOWED\033[0m clipboard transfer: {request.app_source} -> {request.app_destination}")
            return MobileEventResponse(action="ALLOW")
            
    elif request.event_type == "SCREENSHOT":
        if is_source_managed:
            # Screenshot of a corporate app -> MUST SCAN OCR TEXT
            requires_scan = True
        else:
            # Screenshot of a personal app -> IGNORE
            print(f"[\033[92mMobile\033[0m] \033[92mALLOWED\033[0m screenshot of unmanaged app: {request.app_source}")
            return MobileEventResponse(action="ALLOW")
    else:
        return MobileEventResponse(action="BLOCK", reason="Invalid event_type")

    # 2. Run Detection Engine on Extracted Text (Clipboard payload or OCR Result)
    if requires_scan:
        findings = engine.scan_text(request.extracted_text)
        
        if findings:
            # Sensitive data found -> BLOCK
            target_event_type = EventType.ANDROID_CLIPBOARD_COPIED if request.event_type == "CLIPBOARD" else EventType.SCREENSHOT_BLOCKED
            
            event = EndpointEvent(
                event_id=str(uuid.uuid4()),
                timestamp=datetime.now(timezone.utc).isoformat(),
                event_type=target_event_type,
                severity=Severity.CRITICAL,
                hostname=request.device_id,
                process_name=request.app_source,
                metadata={
                    "destination_app": request.app_destination,
                    "event_category": request.event_type,
                    "findings": findings
                }
            )
            EVENT_STORE.appendleft(event)
            dc_val = findings[0].get("data_class", "RESTRICTED")
            process_detection_event(
                principal=request.device_id,
                channel="Mobile",
                data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
                destination=request.app_destination or request.app_source,
                findings=findings,
            )
            ep_id = safe_save_endpoint_event(event)
            safe_save_mobile_eval(
                device_id=request.device_id,
                event_category=request.event_type,
                app_source=request.app_source,
                app_destination=request.app_destination,
                action="BLOCK",
                reason=f"Sensitive data detected in Android {request.event_type.lower()}.",
                severity=event.severity.value,
                findings=findings,
                endpoint_event_id=ep_id,
            )
            
            action_desc = "clipboard transfer" if request.event_type == "CLIPBOARD" else "screenshot"
            print(f"[\033[92mMobile\033[0m] \033[91mBLOCKED\033[0m sensitive {action_desc} in {request.app_source}. Findings: {findings}")
            
            return MobileEventResponse(
                action="BLOCK",
                reason=f"Sensitive data detected in Android {request.event_type.lower()}.",
                findings=findings
            )

    # Clean -> Allow
    print(f"[\033[92mMobile\033[0m] \033[93mALLOWED\033[0m (Clean) mobile event in {request.app_source}")
    return MobileEventResponse(action="ALLOW")


@router.post("/events", status_code=200)
async def ingest_mobile_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    for event in events:
        EVENT_STORE.appendleft(event)
        print(f"[\033[92mMobile\033[0m] [{event.severity.value}] {event.event_type.value} - App: {event.metadata.get('app_name', 'N/A') if event.metadata else 'N/A'}")
    return {"status": "success", "processed": len(events), "module": "Mobile"}

@router.get("/events", response_model=List[EndpointEvent])
async def get_mobile_events(api_key: str = Security(verify_api_key)):
    return [e for e in EVENT_STORE if e.event_type.value in ["ANDROID_CLIPBOARD_COPIED", "SCREENSHOT_BLOCKED"]]
