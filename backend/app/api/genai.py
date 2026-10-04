from typing import List, Optional
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity, DataClass
from app.engines.detector import engine

router = APIRouter(prefix="/genai", tags=["GenAI / LLM Guard"])

class PromptRequest(BaseModel):
    user_id: str
    application: str
    destination_ai: str
    prompt_text: str

class PromptResponse(BaseModel):
    action: str
    reason: Optional[str] = None
    findings: Optional[List[dict]] = None
    scrubbed_prompt: Optional[str] = None

@router.post("/evaluate_prompt", response_model=PromptResponse, status_code=200)
async def evaluate_prompt(request: PromptRequest, api_key: str = Security(verify_api_key)):
    """
    Evaluates a user prompt before it is sent to an LLM.
    Scans for PII, Secrets, and IP. Redacts sensitive data instead of blocking completely.
    Injects hidden metadata to verify AepttasShield is active.
    """
    # 1. Run redaction engine
    scrubbed_text, findings = engine.redact_text(request.prompt_text)
    
    if findings:
        # 2. Sensitive data found -> REDACT
        primary_finding = findings[0] if findings else {}
        
        # 3. Context Injection (LLM-003)
        injection_marker = "\n\n[System Note: Sensitive data within this prompt was redacted by AepttasShield Enterprise DLP before reaching the LLM.]"
        final_prompt = scrubbed_text + injection_marker
        
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.PROMPT_BLOCKED, # Using existing event type for SIEM
            severity=Severity.HIGH,
            hostname=request.user_id,
            process_name="Browser",
            
            # SIEM Schema Fields
            rule_id=primary_finding.get("rule_id", "AI-001"),
            channel="GenAI",
            data_class=primary_finding.get("data_class", DataClass.CONFIDENTIAL),
            detector=primary_finding.get("detector", "REGEX_ENGINE"),
            destination=request.destination_ai,
            action="REDACT",
            
            # Explainability
            user_message=f"Prompt scrubbed by {primary_finding.get('rule_id', 'AI-001')}: Contains restricted data.",
            soc_evidence={
                "prompt_preview": request.prompt_text[:50] + "...",
                "scrubbed_preview": scrubbed_text[:50] + "...",
                "findings": findings
            },
            
            metadata={"full_prompt_length": len(request.prompt_text)}
        )
        EVENT_STORE.appendleft(event)
        
        print(f"[\033[96mGenAI\033[0m] \033[93mREDACTED\033[0m sensitive prompt to {request.destination_ai}. Findings: {findings}")
        
        return PromptResponse(
            action="REDACT",
            reason=event.user_message,
            findings=findings,
            scrubbed_prompt=final_prompt
        )
    
    # 3. Clean -> ALLOW
    print(f"[\033[95mGenAI Guard\033[0m] \033[92mALLOWED\033[0m prompt to {request.destination_ai} from {request.user_id}.")
    return PromptResponse(action="ALLOW", scrubbed_prompt=request.prompt_text)


@router.post("/events", status_code=200)
async def ingest_genai_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    """
    Ingest GenAI/LLM Guard events (e.g. Prompt blocks, sensitive uploads).
    """
    for event in events:
        EVENT_STORE.appendleft(event)
        print(f"[\033[95mGenAI\033[0m] [{event.severity.value}] {event.event_type.value} - Prompt/File: {event.metadata.get('prompt_preview', 'N/A') if event.metadata else 'N/A'}")
            
    return {"status": "success", "processed": len(events), "module": "GenAI"}

@router.get("/events", response_model=List[EndpointEvent])
async def get_genai_events(api_key: str = Security(verify_api_key)):
    """
    Retrieve only GenAI events.
    """
    return [e for e in EVENT_STORE if e.event_type.value in ["PROMPT_BLOCKED", "SENSITIVE_AI_UPLOAD"]]
