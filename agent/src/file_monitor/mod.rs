use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher, Config};
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};
use std::collections::HashMap;
use tracing::{info, error, debug};
use crate::events::models::{EndpointEvent, EventType, Severity};
use crate::utils::AppError;

pub struct FileMonitor {
    paths: Vec<String>,
}

impl FileMonitor {
    pub fn new(paths: Vec<String>) -> Self {
        Self { paths }
    }

    pub fn start(&self, event_tx: std::sync::mpsc::Sender<EndpointEvent>) -> Result<(), AppError> {
        info!("Initializing file monitor for paths: {:?}", self.paths);

        // Setup the crossbeam or std mpsc channel for receiving notify events
        let (tx, rx) = channel();

        // Create a watcher object, delivering debounced events.
        // We use the RecommendedWatcher which wraps ReadDirectoryChangesW on Windows.
        let mut watcher = RecommendedWatcher::new(
            tx, 
            Config::default().with_poll_interval(Duration::from_secs(2))
        ).map_err(|e| AppError::ServiceError(format!("Failed to create watcher: {}", e)))?;

        // Add all configured paths to be watched
        for path_str in &self.paths {
            let path = Path::new(path_str);
            if path.exists() {
                if let Err(e) = watcher.watch(path, RecursiveMode::Recursive) {
                    error!("Failed to watch path {}: {}", path_str, e);
                } else {
                    info!("Watching path: {}", path_str);
                }
            } else {
                error!("Path does not exist: {}", path_str);
            }
        }

        // Deduplication state: tracks (FilePath, EventType) -> Last Seen Timestamp
        let mut event_cache: HashMap<(PathBuf, EventType), Instant> = HashMap::new();
        let deduplication_window = Duration::from_millis(500);

        info!("File monitor loop started.");
        
        // This is a blocking loop. In the future, this could be moved to a dedicated thread 
        // or adapted into an async stream using tokio.
        for res in rx {
            match res {
                Ok(event) => {
                    self.process_event(event, &mut event_cache, deduplication_window, &event_tx);
                },
                Err(e) => error!("File watch error: {:?}", e),
            }
        }

        Ok(())
    }

    fn process_event(
        &self, 
        event: Event, 
        cache: &mut HashMap<(PathBuf, EventType), Instant>, 
        window: Duration,
        tx: &std::sync::mpsc::Sender<EndpointEvent>,
    ) {
        let (event_type, severity) = match event.kind {
            EventKind::Create(_) => (EventType::FileCreated, Severity::Info),
            EventKind::Modify(_) => (EventType::FileModified, Severity::Info),
            EventKind::Remove(_) => (EventType::FileDeleted, Severity::Info),
            // notify handles rename as a Modify(Name(Rename)) or as separate Remove/Create.
            // A more complex parser is needed for true Rename tracking depending on the OS.
            _ => return, // Ignore other events for now
        };

        // For simplicity, we just take the first path in the event
        let path = if let Some(p) = event.paths.first() {
            p.clone()
        } else {
            return;
        };

        let now = Instant::now();
        let cache_key = (path.clone(), event_type.clone());

        // Deduplication Logic
        if let Some(last_seen) = cache.get(&cache_key) {
            if now.duration_since(*last_seen) < window {
                debug!("Deduplicated event: {:?} for {:?}", event_type, path);
                return; // Drop duplicate
            }
        }

        // Update cache
        cache.insert(cache_key, now);

        // Generate our high-level structured event
        let mut endpoint_event = EndpointEvent::new(event_type.clone(), severity);
        if let Some(path_str) = path.to_str() {
            endpoint_event.source_path = Some(path_str.to_string());
        }
        
        if let Some(name) = path.file_name() {
            endpoint_event.file_name = Some(name.to_string_lossy().to_string());
        }

        // Populate real file size by calling the OS.
        // We use .ok() so this silently becomes None if the file was deleted before we
        // could stat it (e.g., a FileDeleted event, or a very short-lived temp file).
        // We do NOT fabricate a size — if we can't read it, we leave it as None.
        if event_type != EventType::FileDeleted {
            endpoint_event.file_size = std::fs::metadata(&path).ok().map(|m| m.len());
        }

        // Capture file extension into the metadata field for DLP classification.
        // e.g., .docx, .pdf, .zip, .exe — useful for policy rules without requiring ML.
        if let Some(ext) = path.extension() {
            let ext_str = ext.to_string_lossy().to_lowercase();
            endpoint_event.metadata = Some(serde_json::json!({ "file_extension": ext_str }));
        }

        // Placeholder for Process Tracking (Requires Kernel Minifilter for real data)
        endpoint_event.process_name = Some("UNKNOWN_USER_MODE".to_string());
        endpoint_event.process_id = Some(0);

        // Send event to the correlation engine
        if let Err(e) = tx.send(endpoint_event) {
            error!("Failed to send event to Correlation Engine: {}", e);
        }
    }
}
