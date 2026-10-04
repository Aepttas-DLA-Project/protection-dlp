pub mod config;
pub mod logger;
pub mod service;
pub mod utils;
pub mod events;
pub mod file_monitor;
pub mod usb_monitor;
pub mod clipboard_monitor;
pub mod print_monitor;
pub mod screenshot_monitor;
pub mod correlation;
pub mod queue;
pub mod policy;

use crate::config::AgentConfig;
use tracing::{info, error};

fn main() {
    // Resolve config path relative to the executable location
    // This works on any machine regardless of where the repo is cloned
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
            error!("Failed to load config: {:?}", e);
            std::process::exit(1);
        }
    };

    // Initialize logger
    if let Err(e) = logger::init_logger(&config.logging.level) {
        eprintln!("Failed to initialize logger: {}", e);
        std::process::exit(1);
    }

    info!("AepttasShield Endpoint Agent starting up...");

    // Call our service entry point logic
    if let Err(e) = service::run(config) {
        error!("Agent terminated with an error: {:?}", e);
        std::process::exit(1);
    }

    info!("Agent shutdown complete.");
}
