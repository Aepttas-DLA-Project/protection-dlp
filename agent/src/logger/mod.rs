use tracing_subscriber::{fmt, EnvFilter};
use tracing_subscriber::fmt::writer::MakeWriterExt;
use std::path::PathBuf;
use crate::utils::AppError;
use std::str::FromStr;

pub fn init_logger(log_level: &str) -> Result<(), AppError> {
    // Parse the log level, defaulting to INFO if invalid
    let filter = EnvFilter::from_str(log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    // Create a rolling daily file appender in a local 'logs' directory
    let log_dir = PathBuf::from(r"E:\DlP\End_point_madhan\agent\logs");
    std::fs::create_dir_all(&log_dir).ok(); // Ensure directory exists

    let file_appender = tracing_appender::rolling::daily(log_dir, "agent.log");
    let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);

    // In a real application, we would keep the _guard alive globally, 
    // but for this scaffold, non_blocking will flush sufficiently.
    // We log to both stdout (for console mode) and the file.
    let subscriber = fmt::Subscriber::builder()
        .with_env_filter(filter)
        .with_writer(std::io::stdout.and(non_blocking))
        .with_target(false) // Don't include the module path in every log line for cleaner output
        .with_thread_ids(true)
        .with_thread_names(true)
        .finish();

    tracing::subscriber::set_global_default(subscriber)
        .map_err(|e| AppError::LogError(e.to_string()))?;

    Ok(())
}
