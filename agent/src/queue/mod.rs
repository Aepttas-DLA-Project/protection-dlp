use std::fs::{File, OpenOptions};
use std::io::{Read, Write, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::{info, error, warn};
use crate::events::models::EndpointEvent;
use crate::utils::AppError;

#[derive(Clone)]
pub struct LocalQueue {
    file: Arc<Mutex<File>>,
    path: PathBuf,
}

impl LocalQueue {
    pub fn new<P: AsRef<Path>>(path: P) -> Result<Self, AppError> {
        let path = path.as_ref();
        info!("Initializing Local Queue at {:?}", path);

        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .read(true)
            .open(&path)
            .map_err(|e| AppError::ServiceError(format!("Failed to open spool file: {}", e)))?;

        Ok(Self { 
            file: Arc::new(Mutex::new(file)),
            path: path.to_path_buf(),
        })
    }

    pub fn push(&mut self, event: &EndpointEvent) -> Result<(), AppError> {
        // Serialize the event to a JSON string
        let mut json = serde_json::to_string(event)
            .map_err(|e| AppError::ServiceError(format!("JSON serialization failed: {}", e)))?;
        
        // Append newline for JSONL format
        json.push('\n');

        let mut file_lock = self.file.lock().unwrap();

        // Write and forcefully flush to ensure it hits disk immediately
        file_lock.write_all(json.as_bytes())
            .map_err(|e| AppError::ServiceError(format!("Failed to write to spool file: {}", e)))?;
        
        file_lock.flush()
            .map_err(|e| AppError::ServiceError(format!("Failed to flush spool file: {}", e)))?;

        Ok(())
    }

    pub fn drain_all(&self) -> Result<Vec<EndpointEvent>, AppError> {
        let mut file_lock = self.file.lock().unwrap();
        
        // Seek to beginning to read all content.
        file_lock.seek(SeekFrom::Start(0))
            .map_err(|e| AppError::ServiceError(format!("Failed to seek spool file: {}", e)))?;
            
        let mut contents = String::new();
        file_lock.read_to_string(&mut contents)
            .map_err(|e| AppError::ServiceError(format!("Failed to read spool file: {}", e)))?;

        // On Windows, set_len(0) is refused on a file handle opened with append(true).
        // Instead, we truncate by opening a second handle with write+truncate, then close it.
        // Our main append handle will be re-seeked to the new end of file (0 bytes).
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&self.path)
            .map_err(|e| AppError::ServiceError(format!("Failed to truncate spool file: {}", e)))?;
        
        // Re-seek our append handle to EOF (position 0 after truncation).
        file_lock.seek(SeekFrom::End(0))
            .map_err(|e| AppError::ServiceError(format!("Failed to re-seek spool file: {}", e)))?;

        let mut events = Vec::new();
        for line in contents.lines() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<EndpointEvent>(line) {
                Ok(event) => events.push(event),
                Err(e) => warn!("Failed to parse spooled event, discarding line: {}", e),
            }
        }
        
        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::models::{EventType, Severity};
    use tempfile::NamedTempFile;

    #[test]
    fn test_queue_push_and_drain() {
        // Create a temporary file that will be deleted automatically
        let temp_file = NamedTempFile::new().unwrap();
        let spool_path = temp_file.path().to_path_buf();
        
        let mut queue = LocalQueue::new(spool_path).unwrap();

        let event1 = EndpointEvent::new(EventType::FileCreated, Severity::Low);
        let event2 = EndpointEvent::new(EventType::FileDeleted, Severity::Low);

        // Push two events
        assert!(queue.push(&event1).is_ok());
        assert!(queue.push(&event2).is_ok());

        // Drain them
        let drained = queue.drain_all().unwrap();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].event_type, EventType::FileCreated);
        assert_eq!(drained[1].event_type, EventType::FileDeleted);

        // Drain again should be empty
        let drained_again = queue.drain_all().unwrap();
        assert_eq!(drained_again.len(), 0);
    }
}
