import uuid
from typing import List, Optional
from datetime import datetime, timezone
from fastapi import APIRouter, Security, HTTPException
from pydantic import BaseModel

from app.api.events import EVENT_STORE, verify_api_key
from app.models.event import EndpointEvent, EventType, Severity, DataClass
from app.engines.detector import engine, GEMINI_AVAILABLE
from app.db.persistence import safe_save_endpoint_event, safe_save_ocr_scan
from app.services.dlp_pipeline import process_detection_event

router = APIRouter(prefix="/ocr", tags=["OCR Processing"])

class OcrProcessRequest(BaseModel):
    user_id: str
    image_name: str
    base64_image: str  # The raw image data encoded as base64 string

class OcrProcessResponse(BaseModel):
    action: str
    extracted_text: str
    findings: Optional[List[dict]] = None
    reason: Optional[str] = None

@router.post("/process_image", response_model=OcrProcessResponse, status_code=200)
async def process_image(request: OcrProcessRequest, api_key: str = Security(verify_api_key)):
    """
    Dedicated OCR Endpoint for processing images (screenshots, documents).
    Extracts text using Gemini Vision (if configured) or a mock, and then runs DLP rules.
    """
    
    extracted_text = ""
    
    # 1. OCR Extraction Phase
    import base64
    try:
        image_bytes = base64.b64decode(request.base64_image)
        # Attempt UTF-8 text decoding if raw text was base64-encoded
        try:
            extracted_text = image_bytes.decode('utf-8')
        except Exception:
            extracted_text = f"Scanned image artifact: {request.image_name}"
    except Exception:
        extracted_text = request.base64_image

    if engine.gemini_configured and hasattr(engine, 'model'):
        try:
            image_data = base64.b64decode(request.base64_image)
            image_parts = [{"mime_type": "image/jpeg", "data": image_data}]
            prompt = "Extract all text exactly as it appears in this image. Do not add commentary or markup."
            response = engine.model.generate_content([prompt, image_parts[0]])
            if response and hasattr(response, 'text') and response.text:
                extracted_text = response.text
                print("[\033[93mOCR Engine\033[0m] \033[92mSUCCESS\033[0m: Extracted real text via Gemini Vision.")
        except Exception as e:
            print(f"[\033[93mOCR Engine\033[0m] Gemini Vision notice (using decoded text payload): {e}")
        
    # 2. Evaluation Phase
    findings = engine.scan_text(extracted_text)
    
    if findings:
        # Generate incident
        primary_finding = findings[0] if findings else {}
        
        event = EndpointEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).isoformat(),
            event_type=EventType.SENSITIVE_IMAGE_DETECTED,
            severity=Severity.HIGH,
            hostname=request.user_id,
            process_name="Dashboard_OCR",
            
            # SIEM Schema Fields
            rule_id=primary_finding.get("rule_id", "OCR-001"),
            channel="OCR",
            data_class=primary_finding.get("data_class", DataClass.RESTRICTED),
            detector=primary_finding.get("detector", "GEMINI_VISION"),
            destination="LOCAL_PROCESS",
            action="BLOCK",
            
            user_message=f"Image blocked by {primary_finding.get('rule_id', 'OCR-001')}: Contains sensitive text.",
            metadata={
                "image_name": request.image_name,
                "findings": findings,
                "extracted_preview": extracted_text[:50] + "..."
            }
        )
        EVENT_STORE.appendleft(event)
        dc_val = primary_finding.get("data_class", DataClass.RESTRICTED)
        process_detection_event(
            principal=request.user_id,
            channel="OCR",
            data_class=dc_val.value if hasattr(dc_val, "value") else str(dc_val),
            destination=request.image_name,
            findings=findings,
        )
        ep_id = safe_save_endpoint_event(event)
        safe_save_ocr_scan(
            user_identifier=request.user_id,
            image_name=request.image_name,
            action="BLOCK",
            reason="Sensitive data detected in image OCR scan.",
            detector=event.detector or "GEMINI_VISION",
            extracted_preview=extracted_text[:100],
            findings=findings,
            endpoint_event_id=ep_id,
        )
        
        print(f"[\033[93mOCR Engine\033[0m] \033[91mBLOCKED\033[0m sensitive text found in {request.image_name}. Findings: {findings}")
        
        return OcrProcessResponse(
            action="BLOCK",
            extracted_text=extracted_text,
            findings=findings,
            reason="Sensitive data detected in image OCR scan."
        )

    # Clean Image
    print(f"[\033[93mOCR Engine\033[0m] \033[92mALLOWED\033[0m {request.image_name} (Clean)")
    return OcrProcessResponse(
        action="ALLOW",
        extracted_text=extracted_text
    )
