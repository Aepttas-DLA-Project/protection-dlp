use serde::Deserialize;
use std::path::PathBuf;
use crate::utils::AppError;

#[derive(Debug, Deserialize)]
pub struct AgentConfig {
    pub agent: AgentSettings,
    pub file_monitor: FileMonitorSettings,
    pub usb_monitor: UsbMonitorSettings,
    pub clipboard_monitor: ClipboardMonitorSettings,
    pub logging: LoggingSettings,
    pub queue: QueueSettings,
    pub backend: BackendSettings,
}

#[derive(Debug, Deserialize)]
pub struct ClipboardMonitorSettings {
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct QueueSettings {
    pub spool_file: String,
}

#[derive(Debug, Deserialize)]
pub struct AgentSettings {
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct FileMonitorSettings {
    pub enabled: bool,
    pub paths: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct UsbMonitorSettings {
    pub enabled: bool,
}

#[derive(Debug, Deserialize)]
pub struct LoggingSettings {
    pub level: String,
}

/// Renamed from BackendConfig to BackendSettings to match AgentConfig field type.
#[derive(Debug, Deserialize)]
pub struct BackendSettings {
    pub url: String,
    pub api_key: String,
}

impl AgentConfig {
    /// Load configuration from an explicit file path.
    /// The caller (main.rs, service/mod.rs) decides the path, keeping this function simple.
    pub fn load(path: PathBuf) -> Result<Self, AppError> {
        let settings = config::Config::builder()
            .add_source(config::File::from(path))
            .build()
            .map_err(|e| AppError::ConfigError(e.to_string()))?;

        settings
            .try_deserialize::<AgentConfig>()
            .map_err(|e| AppError::ConfigError(e.to_string()))
    }
}
