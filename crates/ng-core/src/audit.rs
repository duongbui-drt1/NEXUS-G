use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use ng_protocol::types::{AuditResult, AuditSeverity};
use serde_json::Value;

use crate::error::CoreResult;

/// Rolling file audit log limit: max 5 files x 5 MiB = 25 MiB total.
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
pub const MAX_LOG_ROTATIONS: usize = 5;

const FORBIDDEN_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "recovery_key",
    "recovery",
    "entropy",
    "private_key",
    "phc",
    "credential",
    "auth_token",
];

#[derive(Debug, Clone)]
pub struct AuditInput {
    pub event_type: String,
    pub severity: AuditSeverity,
    pub actor_sid: String,
    pub actor_pid: Option<u32>,
    pub target: String,
    pub action: String,
    pub result: AuditResult,
    pub error_code: Option<String>,
    pub details: Option<Value>,
}

/// Recursively strips sensitive keys so secrets can never enter SQLite or rolling audit files.
pub fn sanitize_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut clean = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if FORBIDDEN_KEYS.iter().any(|bad| lower.contains(bad)) {
                    clean.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    clean.insert(k.clone(), sanitize_json_value(v));
                }
            }
            Value::Object(clean)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_json_value).collect()),
        other => other.clone(),
    }
}

pub fn sanitize_details_json(details: Option<&Value>) -> CoreResult<Option<String>> {
    match details {
        None => Ok(None),
        Some(v) => {
            let clean = sanitize_json_value(v);
            Ok(Some(serde_json::to_string(&clean)?))
        }
    }
}

/// Bounded rolling audit log file writer (survives SQLite corruption).
pub struct RollingAuditFile {
    path: PathBuf,
    max_bytes: u64,
    max_files: usize,
    lock: Mutex<()>,
}

impl RollingAuditFile {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            max_bytes: MAX_LOG_FILE_BYTES,
            max_files: MAX_LOG_ROTATIONS,
            lock: Mutex::new(()),
        }
    }

    pub fn with_limits(path: impl Into<PathBuf>, max_bytes: u64, max_files: usize) -> Self {
        Self {
            path: path.into(),
            max_bytes: max_bytes.max(1024),
            max_files: max_files.max(1),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append_line(
        &self,
        timestamp: DateTime<Utc>,
        input: &AuditInput,
        sanitized_details: Option<&str>,
    ) -> CoreResult<()> {
        let _guard = self.lock.lock().ok();
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        self.rotate_if_needed()?;

        let line = serde_json::json!({
            "timestamp_utc": timestamp.to_rfc3339(),
            "event_type": input.event_type,
            "severity": input.severity.as_str(),
            "actor_sid": input.actor_sid,
            "actor_pid": input.actor_pid,
            "target": input.target,
            "action": input.action,
            "result": input.result.as_str(),
            "error_code": input.error_code,
            "details": sanitized_details,
        });

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(file, "{line}")?;
        file.flush()?;
        Ok(())
    }

    fn rotate_if_needed(&self) -> CoreResult<()> {
        let Ok(meta) = fs::metadata(&self.path) else {
            return Ok(());
        };
        if meta.len() < self.max_bytes {
            return Ok(());
        }

        for idx in (1..self.max_files).rev() {
            let src = self.rotated_path(idx);
            let dst = self.rotated_path(idx + 1);
            if src.exists() {
                if dst.exists() {
                    let _ = fs::remove_file(&dst);
                }
                let _ = fs::rename(&src, &dst);
            }
        }
        let first = self.rotated_path(1);
        if first.exists() {
            let _ = fs::remove_file(&first);
        }
        fs::rename(&self.path, &first)?;
        Ok(())
    }

    fn rotated_path(&self, index: usize) -> PathBuf {
        let mut s = self.path.as_os_str().to_os_string();
        s.push(format!(".{index}"));
        PathBuf::from(s)
    }
}
