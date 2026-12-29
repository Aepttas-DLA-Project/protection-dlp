use serde::{Serialize, Deserialize};
use chrono::{DateTime, Utc};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum EventType {
    #[serde(rename = "FILE_CREATED")]
    FileCreated,
    #[serde(rename = "FILE_MODIFIED")]
    FileModified,
    #[serde(rename = "FILE_DELETED")]
    FileDeleted,
    #[serde(rename = "FILE_RENAMED")]
    FileRenamed,
    
    #[serde(rename = "USB_CONNECTED")]
    UsbConnected,
    #[serde(rename = "USB_DISCONNECTED")]
    UsbDisconnected,
    #[serde(rename = "USB_STORAGE_MOUNTED")]
    UsbStorageMounted,
    #[serde(rename = "USB_STORAGE_UNMOUNTED")]
    UsbStorageUnmounted,
    
    #[serde(rename = "FILE_TRANSFER_TO_USB")]
    FileTransferToUsb,
    #[serde(rename = "FILE_TRANSFER_FROM_USB")]
    FileTransferFromUsb,
    #[serde(rename = "CLIPBOARD_COPIED")]
    ClipboardCopied,
    #[serde(rename = "SENSITIVE_PRINT_BLOCKED")]
    SensitivePrintBlocked,
    #[serde(rename = "SCREENSHOT_BLOCKED")]
    ScreenshotBlocked,
    #[serde(rename = "PUBLIC_SHARE_REVOKED")]
    PublicShareRevoked,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Severity {
    #[serde(rename = "INFO")]
    Info,
    #[serde(rename = "LOW")]
    Low,
    #[serde(rename = "MEDIUM")]
    Medium,
    #[serde(rename = "WARNING")]
    Warning,
    #[serde(rename = "HIGH")]
    High,
    #[serde(rename = "CRITICAL")]
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum Action {
    #[serde(rename = "ALLOW")]
    Allow,
    #[serde(rename = "BLOCK")]
    Block,
    #[serde(rename = "ALERT")]
    Alert,
    #[serde(rename = "REDACT")]
    Redact,
    #[serde(rename = "JIT_ALLOW")]
    JitAllow,
    #[serde(rename = "QUARANTINE")]
    Quarantine,
    #[serde(rename = "STRIP_ATTACHMENTS")]
    StripAttachments,
    #[serde(rename = "CLASSIFY")]
    Classify,
}

/// A structured security event that will be sent to the backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointEvent {
    pub event_id: String,
    pub timestamp: DateTime<Utc>,
    pub event_type: EventType,
    pub severity: Severity,
    
    // Optional Host info
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    
    // SIEM Fields
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detector: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<Action>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_score_impact: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub correlation_id: Option<String>,
    
    // File Activity Info
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", alias = "dest_path")]
    pub destination_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    
    // USB metadata
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_letter: Option<String>,
    
    // Process metadata
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,

    // Arbitrary key-value metadata (e.g., clipboard snippet, file extension)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
}

impl EndpointEvent {
    pub fn new(event_type: EventType, severity: Severity) -> Self {
        let hostname = hostname::get()
            .ok()
            .and_then(|os_str| os_str.into_string().ok());

        Self {
            event_id: uuid::Uuid::new_v4().to_string(), // Need to add uuid to cargo
            timestamp: Utc::now(),
            event_type,
            severity,
            hostname: hostname.clone(),
            agent_id: hostname,
            rule_id: None,
            channel: None,
            data_class: None,
            detector: None,
            action: None,
            risk_score_impact: None,
            correlation_id: None,
            source_path: None,
            destination_path: None,
            file_name: None,
            file_size: None,
            drive_letter: None,
            process_name: None,
            process_id: None,
            metadata: None,
        }
    }
}
