from typing import List, Optional
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity, DataClass
from app.engines.detector import engine
from app.db.persistence import safe_save_endpoint_event, safe_save_discovery_scan
from app.services.dlp_pipeline import process_detection_event

router = APIRouter(prefix="/discovery", tags=["Data Discovery & OCR"])

class DiscoveryScanRequest(BaseModel):
    host_id: str
    scan_target: str
    file_path: str
    extracted_text: str

class DiscoveryScanResponse(BaseModel):
    is_sensitive: bool
    findings: Optional[List[dict]] = None
    classification_tags: Optional[List[str]] = None

@router.post("/evaluate_file", response_model=DiscoveryScanResponse, status_code=200)
async def evaluate_file(request: DiscoveryScanRequest, api_key: str = Security(verify_api_key)):
    """
    Evaluates a file at rest (Data Discovery) for sensitive information.
    Unlike active endpoints, this just scans and generates audit events.
    Applies data classification tags based on the highest data class found.
    """
    
    # 1. Run Detection Engine
    findings = engine.scan_text(request.extracted_text)
    
    if findings:
        tags = set()
        for f in findings:
            dc = f.get("data_class")
            if dc:
                tags.add(str(dc))
            frameworks = f.get("frameworks_violated", [])
            for fw in frameworks:
                tags.add(f"REG_{fw.replace(' ', '_').upper()}")
                
        # Sensitive data found at rest -> ALERT
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.SENSITIVE_DATA_FOUND,
            severity=Severity.HIGH,
            hostname=request.host_id,
            process_name="DiscoveryScanner",
            
            # SIEM Schema Fields
            rule_id=findings[0].get("rule_id", "DISC-001"),
            channel="Discovery",
            data_class=findings[0].get("data_class", DataClass.CONFIDENTIAL),
            detector=findings[0].get("detector", "REGEX_ENGINE"),
            destination="LOCAL_DISK",
            action="CLASSIFY",
            
            user_message=f"File {request.file_path} classified as {list(tags)}.",
            metadata={
                "scan_target": request.scan_target,
                "file_path": request.file_path,
                "findings": findings,
                "classification_tags": list(tags)
            }
        )
        EVENT_STORE.appendleft(event)
        dc_val = findings[0].get("data_class", "CONFIDENTIAL")
        process_detection_event(
            principal=request.host_id,
            channel="Discovery",
            data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
            destination=request.file_path,
            findings=findings,
        )
        ep_id = safe_save_endpoint_event(event)
        safe_save_discovery_scan(
            host_id=request.host_id,
            scan_target=request.scan_target,
            file_path=request.file_path,
            is_sensitive=True,
            classification_tags=list(tags),
            findings=findings,
            endpoint_event_id=ep_id,
        )
        
        print(f"[\033[93mDiscovery\033[0m] \033[91mCLASSIFIED\033[0m Sensitive data found at rest in {request.file_path}. Tags: {list(tags)}")
        
        return DiscoveryScanResponse(
            is_sensitive=True,
            findings=findings,
            classification_tags=list(tags)
        )

    # Clean file -> Ignore (do not flood the event store)
    return DiscoveryScanResponse(is_sensitive=False, classification_tags=["PUBLIC"])


@router.post("/events", status_code=200)
async def ingest_discovery_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    for event in events:
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        meta = event.metadata or {}
        evt_findings = meta.get("findings") or []
        if evt_findings:
            dc_val = evt_findings[0].get("data_class", "CONFIDENTIAL")
            process_detection_event(
                principal=event.hostname,
                channel="Discovery",
                data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
                destination=event.file_path or event.source_path or "unknown",
                findings=evt_findings,
            )
        safe_save_discovery_scan(
            host_id=event.hostname,
            scan_target=meta.get("scan_target"),
            file_path=event.file_path or event.source_path or "unknown",
            is_sensitive=True,
            classification_tags=meta.get("classification_tags") or [],
            findings=meta.get("findings") or [],
            endpoint_event_id=ep_id,
        )
        print(f"[\033[93mDiscovery/OCR\033[0m] [{event.severity.value}] {event.event_type.value} - Path: {event.source_path or 'N/A'}")
    return {"status": "success", "processed": len(events), "module": "Discovery"}

@router.get("/events", response_model=List[EndpointEvent])
async def get_discovery_events(api_key: str = Security(verify_api_key)):
    return [e for e in EVENT_STORE if e.event_type.value in ["SENSITIVE_DATA_FOUND", "SENSITIVE_IMAGE_DETECTED"]]
