use std::collections::HashSet;
use std::sync::mpsc::Receiver;
use std::time::Duration;
use tracing::{info, warn, error};
use reqwest::blocking::Client;
use crate::events::models::{EndpointEvent, EventType, Severity};
use crate::utils::AppError;
use crate::queue::LocalQueue;

pub struct CorrelationEngine {
    rx: Receiver<EndpointEvent>,
    active_usb_volumes: HashSet<String>,
    queue: LocalQueue,
    http_client: Client,
    backend_url: String,
    api_key: String,
}

impl CorrelationEngine {
    pub fn new(rx: Receiver<EndpointEvent>, queue: LocalQueue, backend_url: String, api_key: String) -> Self {
        // Create an HTTP client with a timeout so it doesn't hang the loop forever
        let http_client = Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            rx,
            active_usb_volumes: HashSet::new(),
            queue,
            http_client,
            backend_url,
            api_key,
        }
    }

    pub fn start(&mut self) -> Result<(), AppError> {
        info!("Correlation Engine started.");

        // Loop continuously receiving events from all monitors
        for mut event in &self.rx {
            // 1. Maintain USB State
            match event.event_type {
                EventType::UsbStorageMounted => {
                    if let Some(ref drive) = event.drive_letter {
                        // Normalize drive letter to uppercase, e.g., "E:\"
                        let normalized = drive.to_uppercase();
                        info!("Correlation Engine registering active USB Volume: {}", normalized);
                        self.active_usb_volumes.insert(normalized);
                    }
                }
                EventType::UsbStorageUnmounted => {
                    if let Some(ref drive) = event.drive_letter {
                        let normalized = drive.to_uppercase();
                        info!("Correlation Engine deregistering USB Volume: {}", normalized);
                        self.active_usb_volumes.remove(&normalized);
                    }
                }
                _ => {}
            }

            // 2. Correlate File Activity
            if event.event_type == EventType::FileCreated || event.event_type == EventType::FileModified {
                if let Some(ref source_path) = event.source_path {
                    let path_upper = source_path.to_uppercase();
                    
                    // Heuristic: Does the file path start with any of our active USB drive letters?
                    for usb_drive in &self.active_usb_volumes {
                        if path_upper.starts_with(usb_drive) {
                            // High severity DLP violation!
                            event.event_type = EventType::FileTransferToUsb;
                            event.severity = Severity::High;
                            warn!("DLP VIOLATION DETECTED: File write to USB volume {}", usb_drive);
                            break;
                        }
                    }
                }
            }

            // 3. Attempt Network Transmission
            let endpoint = format!("{}/api/v1/events", self.backend_url.trim_end_matches('/'));
            // FastAPI expects a list of events
            let payload = vec![&event];

            match self.http_client.post(&endpoint)
                .header("X-API-Key", &self.api_key)
                .json(&payload)
                .send() {
                Ok(response) => {
                    if response.status().is_success() {
                        info!("Successfully transmitted event to backend: {:?}", event.event_type);
                    } else {
                        warn!("Backend returned error {}. Falling back to local spool.", response.status());
                        if let Err(e) = self.queue.push(&event) {
                            error!("CRITICAL: Failed to spool event after network error: {:?}", e);
                        }
                    }
                }
                Err(e) => {
                    warn!("Network failure (Backend down?). Falling back to local spool. Err: {}", e);
                    if let Err(e) = self.queue.push(&event) {
                        error!("CRITICAL: Failed to spool event after network error: {:?}", e);
                    }
                }
            }
        }

        Ok(())
    }
}
