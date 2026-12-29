from typing import List
import collections
import hmac
import os
from fastapi import APIRouter, Header, HTTPException, Security
from fastapi.security import APIKeyHeader
from app.models.event import EndpointEvent, Severity
from app.services.intelligence_bridge import forward_events
from app.db.persistence import safe_save_endpoint_event
from app.services.dlp_pipeline import process_detection_event

router = APIRouter()

# In-memory store for demo purposes (max 1000 events)
EVENT_STORE = collections.deque(maxlen=1000)

# Loaded from API_KEY env var when set; fallback retained for local demo compatibility.
DEFAULT_API_KEY = "aepttas-shield-secret-internship-key"
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=True)

def verify_api_key(api_key: str = Security(api_key_header)):
    expected = os.getenv("API_KEY", "").strip() or DEFAULT_API_KEY
    if not hmac.compare_digest(api_key, expected):
        raise HTTPException(status_code=401, detail="Invalid API Key")
    return api_key

import json
import logging

# Setup Real File Logger for SIEM ingestion
logger = logging.getLogger("siem_logger")
logger.setLevel(logging.INFO)
file_handler = logging.FileHandler("dlp_events.jsonl")
logger.addHandler(file_handler)

@router.post("/events", status_code=200)
async def ingest_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    """
    Ingest security events from the endpoint agent.
    """
    for event in events:
        EVENT_STORE.appendleft(event)  # Store latest first
        
        # Real Persistence for SIEM + Neon Postgres
        logger.info(event.json())
        safe_save_endpoint_event(event)

        # Feed endpoint agent detections into unified policy & compliance pipeline
        meta = event.metadata or {}
        evt_findings = meta.get("findings") or []
        if not evt_findings and event.rule_id:
            from app.engines.detector import engine as _det_engine
            for d_name, d_data in _det_engine.detectors.items():
                if d_data["rule_id"] == event.rule_id:
                    evt_findings = [{
                        "detector": d_name,
                        "rule_id": event.rule_id,
                        "frameworks_violated": d_data["frameworks"],
                        "data_class": d_data["data_class"].value,
                        "match_count": 1,
                    }]
                    break
        if evt_findings or event.event_type.value in ("FILE_TRANSFER_TO_USB", "SENSITIVE_PRINT_BLOCKED", "SCREENSHOT_BLOCKED"):
            process_detection_event(
                principal=meta.get("username") or event.hostname,
                channel=event.channel or ("USB" if "USB" in event.event_type.value else "Endpoint"),
                data_class=event.data_class.value if event.data_class else ("RESTRICTED" if event.severity in (Severity.HIGH, Severity.CRITICAL) else "INTERNAL"),
                destination=event.destination or event.dest_path or event.drive_letter or "",
                findings=evt_findings,
            )
        
        process = event.process_name or "UnknownProcess"
        print(f"[{event.severity.value}] {event.event_type.value} - {event.file_name or event.drive_letter or 'N/A'} (by {process})")
        
        if event.severity in [Severity.HIGH, Severity.CRITICAL]:
            print(f"\033[91m  !!! ALERT !!! Exfiltration detected: {event.source_path}\033[0m")

    bridge_result = await forward_events(events)
    return {
        "status": "success",
        "processed": len(events),
        "intelligence_forward": bridge_result,
    }

@router.get("/events", response_model=List[EndpointEvent])
async def get_events(api_key: str = Security(verify_api_key)):
    """
    Retrieve stored security events.
    """
    return list(EVENT_STORE)

@router.get("/stats")
async def get_stats(api_key: str = Security(verify_api_key)):
    """
    Retrieve aggregated statistics for the dashboard based on real events.
    """
    total_events = len(EVENT_STORE)
    
    # Calculate incidents and active issues (assume HIGH/CRITICAL are incidents)
    active_incidents = sum(1 for e in EVENT_STORE if e.severity in [Severity.HIGH, Severity.CRITICAL])
    
    # Calculate GenAI blocks specifically
    genai_blocks = sum(1 for e in EVENT_STORE if e.event_type.value in ["PROMPT_BLOCKED", "SENSITIVE_AI_UPLOAD"])
    
    # Calculate unique endpoints (hostnames)
    unique_endpoints = len(set(e.hostname for e in EVENT_STORE if e.hostname))
    
    # Simple dynamic risk distribution based on current EVENT_STORE
    risk_distribution = {
        "Critical": sum(1 for e in EVENT_STORE if e.severity == Severity.CRITICAL),
        "High": sum(1 for e in EVENT_STORE if e.severity == Severity.HIGH),
        "Medium": sum(1 for e in EVENT_STORE if e.severity == Severity.MEDIUM),
        "Low": sum(1 for e in EVENT_STORE if e.severity == Severity.LOW)
    }
    
    # Activity over time (simplified mock mapping just to have something dynamic from the real count, 
    # since we don't have historical hourly data in the in-memory store for a fresh start)
    # We will just divide the total events into buckets for demonstration of dynamic data.
    # In a real database, this would group by hour.
    
    return {
        "posture": max(0, 100 - active_incidents * 2), # Example dynamic calculation
        "protected_endpoints": unique_endpoints if unique_endpoints > 0 else 1, # Default 1 for the agent itself
        "active_incidents": active_incidents,
        "genai_blocks": genai_blocks,
        "risk_distribution": [
            risk_distribution["Critical"],
            risk_distribution["High"],
            risk_distribution["Medium"],
            risk_distribution["Low"]
        ]
    }
