from typing import List, Optional
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Security
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity, DataClass
from app.engines.detector import engine
from app.db.persistence import safe_save_endpoint_event, safe_save_genai_eval
from app.services.dlp_pipeline import process_detection_event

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
        # 2. Sensitive data found -> Run unified Policy + Compliance pipeline
        primary_finding = findings[0] if findings else {}
        dc_val = primary_finding.get("data_class", DataClass.CONFIDENTIAL)
        dc_str = dc_val.value if hasattr(dc_val, "value") else str(dc_val)
        pipeline_out = process_detection_event(
            principal=request.user_id,
            channel="GenAI",
            data_class=dc_str,
            destination=request.destination_ai,
            findings=findings,
            extra_context={"application": request.application},
        )
        effective_action = "REDACT" if pipeline_out["decision"]["outcome"] != "EXEMPTED" else "ALLOW"
        
        # 3. Context Injection (LLM-003)
        injection_marker = "\n\n[System Note: Sensitive data within this prompt was redacted by AepttasShield Enterprise DLP before reaching the LLM.]"
        final_prompt = scrubbed_text + injection_marker if effective_action == "REDACT" else request.prompt_text
        
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.PROMPT_BLOCKED, # Using existing event type for SIEM
            severity=Severity.HIGH if effective_action == "REDACT" else Severity.INFO,
            hostname=request.user_id,
            process_name=request.application or "Browser",
            
            # SIEM Schema Fields
            rule_id=primary_finding.get("rule_id", "AI-001"),
            channel="GenAI",
            data_class=primary_finding.get("data_class", DataClass.CONFIDENTIAL),
            detector=primary_finding.get("detector", "REGEX_ENGINE"),
            destination=request.destination_ai,
            action=effective_action,
            
            # Explainability
            user_message=f"Prompt {effective_action.lower()} by {pipeline_out['decision'].get('rule_id') or primary_finding.get('rule_id', 'AI-001')}: {pipeline_out['decision'].get('explanation')}",
            soc_evidence={
                "prompt_preview": request.prompt_text[:50] + "...",
                "scrubbed_preview": scrubbed_text[:50] + "...",
                "findings": findings,
                "policy_decision": pipeline_out["decision"],
                "compliance": pipeline_out["compliance"],
            },
            
            metadata={"full_prompt_length": len(request.prompt_text), "cumulative_matches_15m": pipeline_out["cumulative_matches_15m"]}
        )
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        safe_save_genai_eval(
            user_identifier=request.user_id,
            application=request.application,
            destination_ai=request.destination_ai,
            action=effective_action,
            reason=event.user_message,
            rule_id=event.rule_id,
            data_class=event.data_class.value if event.data_class else None,
            prompt_length=len(request.prompt_text),
            prompt_preview=request.prompt_text[:100],
            scrubbed_preview=scrubbed_text[:100],
            findings=findings,
            endpoint_event_id=ep_id,
        )
        
        print(f"[\033[96mGenAI\033[0m] \033[93m{effective_action}\033[0m sensitive prompt to {request.destination_ai}. Findings: {len(findings)}")
        
        return PromptResponse(
            action=effective_action,
            reason=event.user_message,
            findings=findings,
            scrubbed_prompt=final_prompt
        )
    
    # 3. Clean -> ALLOW
    safe_save_genai_eval(
        user_identifier=request.user_id,
        application=request.application,
        destination_ai=request.destination_ai,
        action="ALLOW",
        reason=None,
        rule_id=None,
        data_class="PUBLIC",
        prompt_length=len(request.prompt_text),
        prompt_preview=request.prompt_text[:100],
        scrubbed_preview=request.prompt_text[:100],
        findings=[],
    )
    print(f"[\033[95mGenAI Guard\033[0m] \033[92mALLOWED\033[0m prompt to {request.destination_ai} from {request.user_id}.")
    return PromptResponse(action="ALLOW", scrubbed_prompt=request.prompt_text)


@router.post("/events", status_code=200)
async def ingest_genai_events(events: List[EndpointEvent], api_key: str = Security(verify_api_key)):
    """
    Ingest GenAI/LLM Guard events (e.g. Prompt blocks, sensitive uploads).
    """
    for event in events:
        EVENT_STORE.appendleft(event)
        ep_id = safe_save_endpoint_event(event)
        meta = event.metadata or {}
        safe_save_genai_eval(
            user_identifier=event.hostname,
            application=event.process_name,
            destination_ai=event.destination or "unknown",
            action=event.action.value if event.action else "BLOCK",
            reason=event.user_message,
            rule_id=event.rule_id,
            data_class=event.data_class.value if event.data_class else None,
            prompt_length=int(meta.get("full_prompt_length") or 0),
            prompt_preview=meta.get("prompt_preview"),
            scrubbed_preview=meta.get("scrubbed_preview"),
            findings=meta.get("findings") or [],
            endpoint_event_id=ep_id,
        )
        print(f"[\033[95mGenAI\033[0m] [{event.severity.value}] {event.event_type.value} - Prompt/File: {meta.get('prompt_preview', 'N/A')}")
            
    return {"status": "success", "processed": len(events), "module": "GenAI"}

@router.get("/events", response_model=List[EndpointEvent])
async def get_genai_events(api_key: str = Security(verify_api_key)):
    """
    Retrieve only GenAI events.
    """
    return [e for e in EVENT_STORE if e.event_type.value in ["PROMPT_BLOCKED", "SENSITIVE_AI_UPLOAD"]]
