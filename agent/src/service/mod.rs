use crate::config::AgentConfig;
use crate::utils::AppError;
use tracing::{info, warn};
use windows_service::{
    define_windows_service,
    service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType},
    service_control_handler::{self, ServiceControlHandlerResult},
};
use std::sync::mpsc;
use std::time::Duration;
use std::ffi::OsString;

define_windows_service!(ffi_service_main, my_service_main);

/// Entry point when running under the Windows Service Control Manager (SCM).
pub fn my_service_main(_arguments: Vec<OsString>) {
    // Resolve config path relative to the executable — works on any machine
    let config_path = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("..")
        .join("config")
        .join("agent.toml");

    let config = match AgentConfig::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Failed to load config in service: {:?}", e);
            return;
        }
    };

    let (stop_tx, stop_rx) = mpsc::channel();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = match service_control_handler::register("AepttasShield", event_handler) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("Failed to register service control handler: {:?}", e);
            return;
        }
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });

    info!("AepttasShield Service successfully started by SCM.");
    
    run_service_inner(config, stop_rx);

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    });
}

/// Public entry point called from `main()` for both console and service mode.
/// In console mode we run the inner loop directly (no SCM stop signal is wired).
/// In service mode, SCM calls `my_service_main` which calls `run_service_inner`.
pub fn run(config: AgentConfig) -> Result<(), AppError> {
    // Attempt to start as a Windows service first.
    // If this is NOT invoked by the SCM it will fail immediately with an error,
    // and we fall through to console mode.
    if windows_service::service_dispatcher::start("AepttasShield", ffi_service_main).is_ok() {
        // Returned after the service stopped — nothing more to do.
        return Ok(());
    }

    // Not running under SCM — execute as a normal console process.
    info!("Running in console mode (not under SCM).");
    let (_stop_tx, stop_rx) = mpsc::channel::<()>();
    run_service_inner(config, stop_rx);
    Ok(())
}

fn run_service_inner(config: AgentConfig, stop_rx: mpsc::Receiver<()>) {
    if !config.agent.enabled {
        warn!("Agent is disabled in configuration. Exiting.");
        return;
    }

    info!("Starting service loop...");

    // Central event bus — all monitors write here, the correlation engine reads.
    let (event_tx, event_rx) = std::sync::mpsc::channel();

    // --- File Monitor ---
    if config.file_monitor.enabled {
        let paths = config.file_monitor.paths.clone();
        let tx = event_tx.clone();
        std::thread::spawn(move || {
            let monitor = crate::file_monitor::FileMonitor::new(paths);
            if let Err(e) = monitor.start(tx) {
                tracing::error!("File Monitor terminated with error: {:?}", e);
            }
        });
    } else {
        info!("File monitor is disabled.");
    }

    // --- USB Monitor ---
    if config.usb_monitor.enabled {
        let tx = event_tx.clone();
        std::thread::spawn(move || {
            let monitor = crate::usb_monitor::UsbMonitor::new(true);
            if let Err(e) = monitor.start(tx) {
                tracing::error!("USB Monitor terminated with error: {:?}", e);
            }
        });
    } else {
        info!("USB monitor is disabled.");
    }

    // Resolve policy DB path relative to executable — works on any machine
    let policy_db_path = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("local_policies.db");
    let policy_engine = match crate::policy::PolicyEngine::new(policy_db_path) {
        Ok(engine) => {
            // Attempt to sync immediately on startup
            if let Err(e) = engine.sync_policies(&config.backend.url, &config.backend.api_key) {
                tracing::warn!("Failed initial policy sync (offline mode). Error: {:?}", e);
            }
            Some(std::sync::Arc::new(engine))
        }
        Err(e) => {
            tracing::error!("Failed to initialize PolicyEngine. Running without offline enforcement: {:?}", e);
            None
        }
    };

    // --- Clipboard Monitor ---
    if config.clipboard_monitor.enabled {
        let tx = event_tx.clone();
        let engine_clone = policy_engine.clone(); // Clone Arc
        std::thread::spawn(move || {
            let monitor = crate::clipboard_monitor::ClipboardMonitor::new(engine_clone);
            if let Err(e) = monitor.start(tx) {
                tracing::error!("Clipboard Monitor terminated with error: {:?}", e);
            }
        });
    } else {
        info!("Clipboard monitor is disabled.");
    }
    
    // --- Print Monitor ---
    let tx_print = event_tx.clone();
    std::thread::spawn(move || {
        let monitor = crate::print_monitor::PrintMonitor::new(true);
        if let Err(e) = monitor.start(tx_print) {
            tracing::error!("Print Monitor terminated with error: {:?}", e);
        }
    });

    // --- Screenshot Monitor ---
    let tx_screen = event_tx.clone();
    std::thread::spawn(move || {
        let monitor = crate::screenshot_monitor::ScreenshotMonitor::new(true);
        if let Err(e) = monitor.start(tx_screen) {
            tracing::error!("Screenshot Monitor terminated with error: {:?}", e);
        }
    });

    // Drop our own sender clone so the channel closes naturally when all monitors exit.
    drop(event_tx);

    // --- Correlation Engine (background thread) ---
    let spool_file = config.queue.spool_file.clone();
    let backend_url = config.backend.url.clone();
    let api_key = config.backend.api_key.clone();
    std::thread::spawn(move || {
        let queue = match crate::queue::LocalQueue::new(spool_file) {
            Ok(q) => q,
            Err(e) => {
                tracing::error!("Failed to initialize local queue: {:?}", e);
                return;
            }
        };

        let mut engine = crate::correlation::CorrelationEngine::new(
            event_rx, queue.clone(), backend_url, api_key,
        );
        if let Err(e) = engine.start() {
            tracing::error!("Correlation Engine terminated with error: {:?}", e);
        }
    });

    // --- Offline Queue Consumer (runs in this thread, wakes every 30 s) ---
    let consumer_queue = match crate::queue::LocalQueue::new(config.queue.spool_file.clone()) {
        Ok(q) => q,
        Err(e) => {
            tracing::error!("Failed to initialize queue for consumer: {:?}", e);
            return;
        }
    };
    
    let consumer_client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::blocking::Client::new());
    
    let consumer_backend_url = config.backend.url.clone();
    let consumer_api_key = config.backend.api_key.clone();

    loop {
        if stop_rx.try_recv().is_ok() {
            info!("Received STOP signal from OS. Shutting down gracefully...");
            break;
        }

        // Sleep for 30 seconds in 1-second ticks so we react fast to a stop signal.
        let mut interrupted = false;
        for _ in 0..30 {
            if stop_rx.try_recv().is_ok() {
                interrupted = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }

        if interrupted {
            info!("Received STOP signal from OS during heartbeat. Shutting down gracefully...");
            break;
        }
        
        match consumer_queue.drain_all() {
            Ok(events) => {
                if !events.is_empty() {
                    tracing::info!(
                        "Offline Queue Consumer: flushing {} spooled events.",
                        events.len()
                    );
                    
                    let endpoint = format!(
                        "{}/api/v1/events",
                        consumer_backend_url.trim_end_matches('/')
                    );
                    
                    match consumer_client
                        .post(&endpoint)
                        .header("X-API-Key", &consumer_api_key)
                        .json(&events)
                        .send()
                    {
                        Ok(response) if response.status().is_success() => {
                            tracing::info!(
                                "Successfully flushed {} spooled events to backend.",
                                events.len()
                            );
                        }
                        _ => {
                            tracing::warn!(
                                "Backend still unreachable. Re-spooling {} events.",
                                events.len()
                            );
                            let mut queue = consumer_queue.clone();
                            for event in events {
                                let _ = queue.push(&event);
                            }
                        }
                    }
                }
            }
            Err(e) => tracing::error!("Consumer failed to drain queue: {:?}", e),
        }
    }
}
