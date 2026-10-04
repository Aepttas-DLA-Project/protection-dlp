use thiserror::Error;

/// Custom error type for the agent to consolidate various failure modes.
/// For now, we'll implement a simple enum. `anyhow` could also be used, 
/// but a custom error type is often better for a long-running service.
#[derive(Debug)]
pub enum AppError {
    ConfigError(String),
    LogError(String),
    ServiceError(String),
    // We will add more error types here as we implement File and USB monitors
}

impl std::fmt::Display for AppError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppError::ConfigError(msg) => write!(f, "Configuration error: {}", msg),
            AppError::LogError(msg) => write!(f, "Logging error: {}", msg),
            AppError::ServiceError(msg) => write!(f, "Service error: {}", msg),
        }
    }
}

impl std::error::Error for AppError {}
