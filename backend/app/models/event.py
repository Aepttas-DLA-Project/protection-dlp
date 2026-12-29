from pydantic import AliasChoices, BaseModel, ConfigDict, Field
from enum import Enum
from typing import Optional, Dict

class EventType(str, Enum):
    # Core OS
    FILE_CREATED = "FILE_CREATED"
    FILE_MODIFIED = "FILE_MODIFIED"
    FILE_DELETED = "FILE_DELETED"
    FILE_RENAMED = "FILE_RENAMED"
    USB_CONNECTED = "USB_CONNECTED"
    USB_DISCONNECTED = "USB_DISCONNECTED"
    USB_STORAGE_MOUNTED = "USB_STORAGE_MOUNTED"
    USB_STORAGE_UNMOUNTED = "USB_STORAGE_UNMOUNTED"
    FILE_TRANSFER_TO_USB = "FILE_TRANSFER_TO_USB"
    FILE_TRANSFER_FROM_USB = "FILE_TRANSFER_FROM_USB"
    CLIPBOARD_COPIED = "CLIPBOARD_COPIED"
    SENSITIVE_PRINT_BLOCKED = "SENSITIVE_PRINT_BLOCKED"
    
    # GenAI / LLM Guard
    PROMPT_BLOCKED = "PROMPT_BLOCKED"
    SENSITIVE_AI_UPLOAD = "SENSITIVE_AI_UPLOAD"
    
    # Cloud / CASB
    PUBLIC_SHARE_CREATED = "PUBLIC_SHARE_CREATED"
    PUBLIC_SHARE_REVOKED = "PUBLIC_SHARE_REVOKED"
    UNAPPROVED_SAAS_LOGIN = "UNAPPROVED_SAAS_LOGIN"
    
    # Email DLP
    RESTRICTED_ATTACHMENT_SENT = "RESTRICTED_ATTACHMENT_SENT"
    SENSITIVE_EMAIL_BLOCKED = "SENSITIVE_EMAIL_BLOCKED"
    
    # Mobile / Android
    ANDROID_CLIPBOARD_COPIED = "ANDROID_CLIPBOARD_COPIED"
    SCREENSHOT_BLOCKED = "SCREENSHOT_BLOCKED"
    
    # Data Discovery & OCR
    SENSITIVE_DATA_FOUND = "SENSITIVE_DATA_FOUND"
    SENSITIVE_IMAGE_DETECTED = "SENSITIVE_IMAGE_DETECTED"

class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    WARNING = "WARNING"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class DataClass(str, Enum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    RESTRICTED = "RESTRICTED"
    CRITICAL = "CRITICAL"

class Action(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ALERT = "ALERT"
    REDACT = "REDACT"
    JIT_ALLOW = "JIT_ALLOW"
    QUARANTINE = "QUARANTINE"
    STRIP_ATTACHMENTS = "STRIP_ATTACHMENTS"
    CLASSIFY = "CLASSIFY"

class EndpointEvent(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    # Base Fields
    event_id: str
    timestamp: str
    event_type: EventType
    severity: Severity
    
    # User / Device Context
    hostname: str
    process_name: Optional[str] = None
    
    # SIEM/SOAR Export Schema (Per Master Spec)
    rule_id: Optional[str] = None         # e.g., DLP-004, DPDP-005
    channel: Optional[str] = None         # e.g., GenAI, USB, Email, Mobile
    data_class: Optional[DataClass] = None 
    detector: Optional[str] = None        # e.g., PCI_CREDIT_CARD, GEMINI_AI_CLASSIFIER
    destination: Optional[str] = None     # e.g., chatgpt.com, gmail.com
    action: Optional[Action] = Action.ALERT
    risk_score_impact: Optional[int] = 0  # UEBA Risk Score modifier
    correlation_id: Optional[str] = None  # To track channel chaining
    
    # Explainability (Per Master Spec)
    user_message: Optional[str] = None    # One-line user-facing block message
    soc_evidence: Optional[Dict] = None   # Rich SOC-facing evidence payload
    
    # Legacy specific fields
    file_path: Optional[str] = None
    file_name: Optional[str] = None
    drive_letter: Optional[str] = None
    source_path: Optional[str] = None
    dest_path: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("dest_path", "destination_path"),
    )
    metadata: Optional[Dict] = None
