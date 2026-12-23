use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error in audit store: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error in audit store: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit entry '{0}' not found")]
    NotFound(String),
    #[error("audit entry '{0}' has no rollback snapshot")]
    NoRollbackSnapshot(String),
    #[error("audit hash chain integrity violation at line {line}: {reason}")]
    IntegrityViolation { line: usize, reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    Power,
    Startup,
    ScheduledTask,
    Service,
    Maintenance,
    RestorePoint,
    Security,
    Network,
    Thermal,
}

/// Captured pre-change state allowing reversible rollback of OS-modifying operations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RollbackSnapshot {
    PowerScheme {
        previous_guid: String,
        previous_name: String,
    },
    StartupRun {
        hive: String,
        subkey: String,
        value_name: String,
        previous_approved_bytes: Option<Vec<u8>>,
    },
    StartupFolder {
        original_path: String,
        quarantine_path: String,
    },
    ScheduledTask {
        task_path: String,
        previous_enabled: bool,
    },
    WindowsService {
        service_name: String,
        previous_start_type: u32,
        previous_running: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: String,
    pub timestamp_utc: String,
    pub category: AuditCategory,
    pub action: String,
    pub target: String,
    pub summary: String,
    pub actor: String,
    pub restore_point_seq: Option<i64>,
    pub rollback: Option<RollbackSnapshot>,
    pub rolled_back: bool,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone)]
pub struct NewAuditEntry {
    pub category: AuditCategory,
    pub action: String,
    pub target: String,
    pub summary: String,
    pub actor: String,
    pub restore_point_seq: Option<i64>,
    pub rollback: Option<RollbackSnapshot>,
}

/// Canonical payload hashed for each entry (excludes `entry_hash` itself).
#[derive(Serialize)]
struct HashableAuditPayload<'a> {
    id: &'a str,
    timestamp_utc: &'a str,
    category: &'a AuditCategory,
    action: &'a str,
    target: &'a str,
    summary: &'a str,
    actor: &'a str,
    restore_point_seq: Option<i64>,
    rollback: &'a Option<RollbackSnapshot>,
    rolled_back: bool,
    prev_hash: &'a str,
}

pub fn compute_entry_hash(record: &AuditRecord) -> Result<String, AuditError> {
    let payload = HashableAuditPayload {
        id: &record.id,
        timestamp_utc: &record.timestamp_utc,
        category: &record.category,
        action: &record.action,
        target: &record.target,
        summary: &record.summary,
        actor: &record.actor,
        restore_point_seq: record.restore_point_seq,
        rollback: &record.rollback,
        rolled_back: record.rolled_back,
        prev_hash: &record.prev_hash,
    };
    let bytes = serde_json::to_vec(&payload)?;
    let digest = Sha256::digest(&bytes);
    Ok(hex::encode(digest))
}

#[derive(Debug, Clone)]
pub struct AuditStore {
    log_path: PathBuf,
}

impl AuditStore {
    pub fn default_program_data() -> Self {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        Self::new(base.join("ApexOpt").join("audit").join("audit-log.jsonl"))
    }

    pub fn new(log_path: impl Into<PathBuf>) -> Self {
        Self {
            log_path: log_path.into(),
        }
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.log_path
    }

    fn ensure_parent(&self) -> Result<(), AuditError> {
        if let Some(parent) = self.log_path.parent() {
            fs::create_dir_all(parent)?;
        }
        Ok(())
    }

    pub fn read_all(&self) -> Result<Vec<AuditRecord>, AuditError> {
        if !self.log_path.exists() {
            return Ok(Vec::new());
        }
        let file = File::open(&self.log_path)?;
        let reader = BufReader::new(file);
        let mut records = Vec::new();
        for line in reader.lines() {
            let trimmed = line?;
            if trimmed.trim().is_empty() {
                continue;
            }
            let record: AuditRecord = serde_json::from_str(&trimmed)?;
            records.push(record);
        }
        Ok(records)
    }

    /// Reads recent records (newest first) bounded by `limit`.
    pub fn read_recent(&self, limit: usize) -> Result<Vec<AuditRecord>, AuditError> {
        let mut records = self.read_all()?;
        records.reverse();
        if limit > 0 && records.len() > limit {
            records.truncate(limit);
        }
        Ok(records)
    }

    pub fn find_by_id(&self, id: &str) -> Result<AuditRecord, AuditError> {
        self.read_all()?
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| AuditError::NotFound(id.to_string()))
    }

    /// Appends a new hash-chained record using temp-write + flush + append semantics
    /// (preserving append-only history and durable sync).
    pub fn append(&self, entry: NewAuditEntry) -> Result<AuditRecord, AuditError> {
        self.ensure_parent()?;
        let existing = self.read_all()?;
        let prev_hash = existing
            .last()
            .map(|r| r.entry_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());

        let mut record = AuditRecord {
            id: Uuid::new_v4().to_string(),
            timestamp_utc: Utc::now().to_rfc3339(),
            category: entry.category,
            action: entry.action,
            target: entry.target,
            summary: entry.summary,
            actor: entry.actor,
            restore_point_seq: entry.restore_point_seq,
            rollback: entry.rollback,
            rolled_back: false,
            prev_hash,
            entry_hash: String::new(),
        };
        record.entry_hash = compute_entry_hash(&record)?;

        let line = serde_json::to_string(&record)?;
        if !self.log_path.exists() {
            // Atomically create the initial file via temp + rename.
            let tmp = self.log_path.with_extension("jsonl.tmp");
            {
                let mut f = File::create(&tmp)?;
                f.write_all(line.as_bytes())?;
                f.write_all(b"\n")?;
                f.sync_all()?;
            }
            // Windows Defender / indexers can briefly hold a handle right after sync_all();
            // retry transient PermissionDenied during atomic creation.
            let mut last_err = None;
            for attempt in 0..6u32 {
                match fs::rename(&tmp, &self.log_path) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && attempt < 5 => {
                        last_err = Some(e);
                        std::thread::sleep(std::time::Duration::from_millis(
                            25 * u64::from(attempt + 1),
                        ));
                    }
                    Err(e) => {
                        last_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = last_err {
                return Err(e.into());
            }
        } else {
            let mut f = OpenOptions::new().append(true).open(&self.log_path)?;
            f.write_all(line.as_bytes())?;
            f.write_all(b"\n")?;
            f.sync_all()?;
        }

        Ok(record)
    }

    /// Appends a compensating rollback event linked in the hash chain without rewriting
    /// prior historical lines (preserves true append-only tamper evidence).
    pub fn append_rollback_event(
        &self,
        original_id: &str,
        actor: &str,
        summary: &str,
    ) -> Result<AuditRecord, AuditError> {
        let original = self.find_by_id(original_id)?;
        if original.rollback.is_none() {
            return Err(AuditError::NoRollbackSnapshot(original_id.to_string()));
        }
        self.append(NewAuditEntry {
            category: original.category,
            action: format!("rollback:{}", original.action),
            target: original.target,
            summary: format!("{} (original_id={})", summary, original_id),
            actor: actor.to_string(),
            restore_point_seq: original.restore_point_seq,
            rollback: None,
        })
    }

    /// Verifies the entire SHA-256 hash chain from genesis to tip.
    pub fn verify_chain(&self) -> Result<usize, AuditError> {
        let records = self.read_all()?;
        let mut expected_prev = GENESIS_HASH.to_string();
        for (idx, record) in records.iter().enumerate() {
            let line = idx + 1;
            if record.prev_hash != expected_prev {
                return Err(AuditError::IntegrityViolation {
                    line,
                    reason: format!(
                        "prev_hash mismatch: expected {}, got {}",
                        expected_prev, record.prev_hash
                    ),
                });
            }
            let recomputed = compute_entry_hash(record)?;
            if recomputed != record.entry_hash {
                return Err(AuditError::IntegrityViolation {
                    line,
                    reason: format!(
                        "entry_hash mismatch: expected {}, got {}",
                        recomputed, record.entry_hash
                    ),
                });
            }
            expected_prev = record.entry_hash.clone();
        }
        Ok(records.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_log_path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("apexopt-audit-test-{}-{}", name, Uuid::new_v4()))
            .join("audit-log.jsonl")
    }

    #[test]
    fn hash_chain_verifies_across_multiple_entries_and_rollback() {
        let path = temp_log_path("chain");
        let store = AuditStore::new(&path);

        let e1 = store
            .append(NewAuditEntry {
                category: AuditCategory::Power,
                action: "set_power_profile".into(),
                target: "high_performance".into(),
                summary: "Switched to High Performance".into(),
                actor: "local_user".into(),
                restore_point_seq: Some(42),
                rollback: Some(RollbackSnapshot::PowerScheme {
                    previous_guid: "381b4222-f694-41f0-9685-ff5bb260df2e".into(),
                    previous_name: "Balanced".into(),
                }),
            })
            .expect("append e1");
        assert_eq!(e1.prev_hash, GENESIS_HASH);

        let e2 = store
            .append_rollback_event(&e1.id, "local_user", "Restored Balanced scheme")
            .expect("append rollback");
        assert_eq!(e2.prev_hash, e1.entry_hash);

        let count = store.verify_chain().expect("verify chain");
        assert_eq!(count, 2);

        let recent = store.read_recent(1).expect("read recent");
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].id, e2.id);

        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }

    #[test]
    fn detects_tampered_log_entry() {
        let path = temp_log_path("tamper");
        let store = AuditStore::new(&path);
        store
            .append(NewAuditEntry {
                category: AuditCategory::Service,
                action: "disable_service".into(),
                target: "Fax".into(),
                summary: "Disabled Fax".into(),
                actor: "local_user".into(),
                restore_point_seq: None,
                rollback: None,
            })
            .expect("append");

        let raw = fs::read_to_string(&path).expect("read");
        let tampered = raw.replace("Disabled Fax", "Deleted Defender");
        fs::write(&path, tampered).expect("write tampered");

        let err = store.verify_chain().expect_err("must detect tamper");
        assert!(matches!(
            err,
            AuditError::IntegrityViolation { line: 1, .. }
        ));

        let _ = fs::remove_dir_all(path.parent().unwrap().parent().unwrap());
    }
}
