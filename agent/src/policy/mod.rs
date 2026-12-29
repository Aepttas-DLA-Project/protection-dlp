use rusqlite::{Connection, Result as SqlResult, params};
use serde::{Deserialize, Serialize};
use reqwest::blocking::Client;
use std::time::Duration;
use tracing::{info, error, warn};
use regex::Regex;
use std::path::PathBuf;

use crate::utils::AppError;
use crate::events::models::{EndpointEvent, EventType, Action, Severity};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub rule_id: String,
    pub name: String,
    #[serde(alias = "pattern")]
    pub regex_pattern: String,
    pub severity: String,
    pub action: String,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub validator: Option<String>,
    #[serde(default)]
    pub proximity_window: Option<usize>,
    #[serde(default = "default_min_match_count")]
    pub min_match_count: usize,
}

fn default_min_match_count() -> usize {
    1
}

#[derive(Debug, Deserialize)]
struct SyncResponse {
    rules: Vec<PolicyRule>,
}

pub struct PolicyEngine {
    db_path: PathBuf,
}

impl PolicyEngine {
    pub fn new(db_path: PathBuf) -> Result<Self, AppError> {
        let engine = Self { db_path };
        engine.init_db()?;
        Ok(engine)
    }

    fn init_db(&self) -> Result<(), AppError> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| AppError::ServiceError(format!("SQLite open error: {}", e)))?;
        
        conn.execute(
            "CREATE TABLE IF NOT EXISTS policies (
                id INTEGER PRIMARY KEY,
                rule_id TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                regex_pattern TEXT NOT NULL,
                severity TEXT NOT NULL,
                action TEXT NOT NULL
            )",
            [],
        ).map_err(|e| AppError::ServiceError(format!("SQLite init error: {}", e)))?;
        
        Ok(())
    }

    pub fn sync_policies(&self, backend_url: &str, api_key: &str) -> Result<(), AppError> {
        info!("Syncing Master Rulebook from backend...");
        let endpoint = format!("{}/api/v1/policies/sync", backend_url.trim_end_matches('/'));
        
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| AppError::ServiceError(format!("HTTP client init error: {}", e)))?;
        
        let response = client.get(&endpoint)
            .header("X-API-Key", api_key)
            .send();

        match response {
            Ok(res) if res.status().is_success() => {
                let sync_data: SyncResponse = res.json()
                    .map_err(|e| AppError::ServiceError(format!("JSON parse error: {}", e)))?;

                if sync_data.rules.is_empty() {
                    warn!("Policy sync returned 0 rules; retaining existing offline SQLite cache.");
                    return Ok(());
                }
                
                let mut conn = Connection::open(&self.db_path)
                    .map_err(|e| AppError::ServiceError(format!("SQLite open error: {}", e)))?;
                
                let tx = conn.transaction()
                    .map_err(|e| AppError::ServiceError(format!("SQLite tx error: {}", e)))?;
                
                // Replace cached policies atomically only when a non-empty rulebook is received
                tx.execute("DELETE FROM policies", [])
                    .map_err(|e| AppError::ServiceError(format!("SQLite delete error: {}", e)))?;
                
                let mut inserted = 0usize;
                for rule in &sync_data.rules {
                    if Regex::new(&rule.regex_pattern).is_err() {
                        warn!("Skipping invalid regex pattern for rule {}", rule.rule_id);
                        continue;
                    }
                    tx.execute(
                        "INSERT INTO policies (rule_id, name, regex_pattern, severity, action)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![rule.rule_id, rule.name, rule.regex_pattern, rule.severity, rule.action],
                    ).map_err(|e| AppError::ServiceError(format!("SQLite insert error: {}", e)))?;
                    inserted += 1;
                }
                
                tx.commit()
                    .map_err(|e| AppError::ServiceError(format!("SQLite commit error: {}", e)))?;
                    
                info!("Successfully synced and cached {} offline policies.", inserted);
                Ok(())
            },
            Ok(res) => {
                error!("Failed to sync policies. Status: {}", res.status());
                Err(AppError::ServiceError(format!("HTTP error: {}", res.status())))
            },
            Err(e) => {
                error!("Network error syncing policies: {}", e);
                Err(AppError::ServiceError(format!("Network error: {}", e)))
            }
        }
    }

    pub fn evaluate(&self, event: &mut EndpointEvent, content: &str) -> Result<bool, AppError> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| AppError::ServiceError(format!("SQLite open error: {}", e)))?;
            
        let mut stmt = conn.prepare("SELECT rule_id, regex_pattern, action FROM policies")
            .map_err(|e| AppError::ServiceError(format!("SQLite prepare error: {}", e)))?;
            
        let rule_iter = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        }).map_err(|e| AppError::ServiceError(format!("SQLite query error: {}", e)))?;

        for rule in rule_iter {
            if let Ok((rule_id, pattern, action_str)) = rule {
                if let Ok(regex) = Regex::new(&pattern) {
                    if regex.is_match(content) {
                        warn!("Offline Policy Triggered! Rule: {}", rule_id);
                        
                        event.rule_id = Some(rule_id);
                        
                        // Parse action string to Enum
                        if action_str == "BLOCK" {
                            event.action = Some(Action::Block);
                            return Ok(true); // Return true if action was BLOCK
                        } else {
                            event.action = Some(Action::Alert);
                        }
                    }
                }
            }
        }
        
        Ok(false) // No block triggered
    }
}
