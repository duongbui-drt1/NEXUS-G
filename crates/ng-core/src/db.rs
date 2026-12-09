use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use ng_protocol::types::{
    AclBackupDto, AppPolicyMode, AuditEventDto, AuditResult, AuditSeverity, AuditVerifyDto,
    PolicyStatus, ProtectedAppDto, ProtectedPathDto, ProtectionMode, SettingsDto, TargetKind,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use uuid::Uuid;

use crate::audit::{sanitize_details_json, AuditInput, RollingAuditFile};
use crate::auth::{
    compute_lockout_secs, generate_recovery_key, hash_secret, normalize_recovery_key,
    validate_password_strength, verify_secret, Argon2Config,
};
use crate::error::{CoreError, CoreResult};
use crate::hmac_util::{sha256_hex, MasterKey};
use crate::MIGRATION_0001_SQL;

pub const GENESIS_AUDIT_HASH: &str = "GENESIS";

#[derive(Debug, Clone)]
pub struct AdminCredentialsRecord {
    pub password_phc: String,
    pub recovery_key_phc: String,
    pub failed_attempts: u32,
    pub locked_until_utc: Option<DateTime<Utc>>,
    pub password_updated_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub row_hmac: String,
}

#[derive(Debug, Clone)]
pub struct IntegrityBaselineRecord {
    pub id: String,
    pub component_name: String,
    pub canonical_path: String,
    pub expected_sha256: String,
    pub signature_verified: bool,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub last_status: String,
}

#[derive(Debug, Clone)]
pub struct NewAclBackup {
    pub policy_id: String,
    pub object_path: String,
    pub is_parent_dir: bool,
    pub original_owner_sid: String,
    pub original_dacl_sddl: String,
    pub dacl_protected: bool,
    pub backup_file_path: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewProtectedPath {
    pub canonical_path: String,
    pub display_path: String,
    pub target_kind: TargetKind,
    pub mode: ProtectionMode,
    pub recursive: bool,
    pub protect_parent_delete_child: bool,
    pub applied_sddl_sha256: Option<String>,
    pub created_by_sid: String,
}

#[derive(Debug, Clone)]
pub struct NewProtectedApp {
    pub display_name: String,
    pub canonical_exe_path: String,
    pub expected_sha256: Option<String>,
    pub require_valid_signature: bool,
    pub policy_mode: AppPolicyMode,
    pub created_by_sid: String,
}

#[derive(Debug, Clone)]
pub struct DbIntegrityReport {
    pub sqlite_integrity_ok: bool,
    pub hmac_integrity_ok: bool,
    pub audit_chain: AuditVerifyDto,
    pub issues: Vec<String>,
}

impl DbIntegrityReport {
    pub fn all_ok(&self) -> bool {
        self.sqlite_integrity_ok && self.hmac_integrity_ok && self.audit_chain.valid
    }
}

/// Transactional, HMAC-verified SQLite state store with fail-safe corruption handling.
pub struct StateStore {
    db_path: PathBuf,
    conn: Mutex<Connection>,
    master_key: MasterKey,
    argon2_config: Argon2Config,
    rolling_log: RollingAuditFile,
    degraded: AtomicBool,
    degraded_reason: Mutex<Option<String>>,
}

impl StateStore {
    pub fn open(
        db_path: impl Into<PathBuf>,
        audit_log_path: impl Into<PathBuf>,
        master_key: MasterKey,
        argon2_config: Argon2Config,
    ) -> CoreResult<Self> {
        let db_path = db_path.into();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let conn = Connection::open(&db_path)?;
        let store = Self {
            db_path,
            conn: Mutex::new(conn),
            master_key,
            argon2_config,
            rolling_log: RollingAuditFile::new(audit_log_path),
            degraded: AtomicBool::new(false),
            degraded_reason: Mutex::new(None),
        };

        if let Err(err) = store.configure_and_migrate() {
            store.mark_degraded(format!(
                "Database startup/migration integrity failure: {err}"
            ));
            return Err(err);
        }

        Ok(store)
    }

    /// Opens an existing DB safely even if corrupted, transitioning into fail-safe degraded mode
    /// rather than destroying active protection policies.
    pub fn open_fail_safe(
        db_path: impl Into<PathBuf>,
        audit_log_path: impl Into<PathBuf>,
        master_key: MasterKey,
        argon2_config: Argon2Config,
    ) -> CoreResult<Self> {
        let db_path = db_path.into();
        let audit_log_path = audit_log_path.into();
        match Self::open(&db_path, &audit_log_path, master_key.clone(), argon2_config) {
            Ok(store) => {
                let report = store.verify_integrity();
                if !report.all_ok() {
                    let msg = report.issues.join("; ");
                    store.mark_degraded(if msg.is_empty() {
                        "Database integrity validation failed".to_string()
                    } else {
                        msg
                    });
                }
                Ok(store)
            }
            Err(err) => {
                // Fail-safe fallback: keep an in-memory connection while marking service degraded.
                // Never delete or overwrite the potentially corrupted state.db or active NTFS ACLs.
                let mem_conn = Connection::open_in_memory()?;
                let store = Self {
                    db_path,
                    conn: Mutex::new(mem_conn),
                    master_key,
                    argon2_config,
                    rolling_log: RollingAuditFile::new(audit_log_path),
                    degraded: AtomicBool::new(true),
                    degraded_reason: Mutex::new(Some(format!(
                        "SQLite state database could not be opened safely: {err}"
                    ))),
                };
                let _ = store.rolling_log.append_line(
                    Utc::now(),
                    &AuditInput {
                        event_type: "db.corrupt_fail_safe".to_string(),
                        severity: AuditSeverity::Critical,
                        actor_sid: "NT SERVICE\\NGService".to_string(),
                        actor_pid: None,
                        target: store.db_path.display().to_string(),
                        action: "open_database".to_string(),
                        result: AuditResult::Alert,
                        error_code: Some("ERR_DB_DEGRADED".to_string()),
                        details: Some(serde_json::json!({
                            "fail_safe": "existing NTFS protections preserved",
                            "error": err.to_string(),
                        })),
                    },
                    None,
                );
                Ok(store)
            }
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn is_degraded(&self) -> bool {
        self.degraded.load(Ordering::SeqCst)
    }

    /// Flushes pending SQLite WAL frames into the main database file cleanly on shutdown.
    pub fn checkpoint_wal(&self) {
        if self.is_degraded() {
            return;
        }
        if let Ok(conn) = self.lock_conn() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    pub fn degraded_reason(&self) -> Option<String> {
        self.degraded_reason
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn mark_degraded(&self, reason: String) {
        self.degraded.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.degraded_reason.lock() {
            *guard = Some(reason);
        }
    }

    fn ensure_not_degraded(&self) -> CoreResult<()> {
        if self.is_degraded() {
            let reason = self
                .degraded_reason()
                .unwrap_or_else(|| "Database is in fail-safe degraded mode".to_string());
            return Err(CoreError::DatabaseDegraded(reason));
        }
        Ok(())
    }

    fn configure_and_migrate(&self) -> CoreResult<()> {
        let mut conn = self.lock_conn()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             PRAGMA temp_store = MEMORY;
             PRAGMA secure_delete = ON;",
        )?;

        let integrity: String = conn.query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(CoreError::DatabaseDegraded(format!(
                "SQLite PRAGMA integrity_check failed: {integrity}"
            )));
        }

        // Apply versioned transactional migration 1 if not present
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version         INTEGER PRIMARY KEY,
                name            TEXT NOT NULL,
                checksum_sha256 TEXT NOT NULL,
                applied_at      TEXT NOT NULL
            );",
        )?;

        let applied: Option<String> = tx
            .query_row(
                "SELECT checksum_sha256 FROM schema_migrations WHERE version = 1",
                [],
                |r| r.get(0),
            )
            .optional()?;

        let expected_checksum = sha256_hex(MIGRATION_0001_SQL.as_bytes());
        match applied {
            None => {
                tx.execute_batch(MIGRATION_0001_SQL)?;
                tx.execute(
                    "INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at)
                     VALUES (1, '0001_initial', ?1, ?2)",
                    params![expected_checksum, Utc::now().to_rfc3339()],
                )?;
            }
            Some(existing) => {
                if existing != expected_checksum {
                    return Err(CoreError::DatabaseDegraded(
                        "Schema migration v1 checksum mismatch".to_string(),
                    ));
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn lock_conn(&self) -> CoreResult<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| CoreError::Crypto("database mutex poisoned".to_string()))
    }

    // -----------------------------------------------------------------------
    // Admin credentials & rate limiting
    // -----------------------------------------------------------------------

    pub fn is_admin_initialized(&self) -> CoreResult<bool> {
        if self.is_degraded() {
            return Ok(true);
        }
        let conn = self.lock_conn()?;
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM admin_credentials", [], |r| r.get(0))?;
        Ok(count > 0)
    }

    pub fn initialize_admin(&self, password: &str) -> CoreResult<(String, DateTime<Utc>)> {
        self.ensure_not_degraded()?;
        validate_password_strength(password)?;

        if self.is_admin_initialized()? {
            return Err(CoreError::AlreadyInitialized);
        }

        let recovery_key = generate_recovery_key();
        let normalized_rk = normalize_recovery_key(&recovery_key);
        let password_phc = hash_secret(password.as_bytes(), self.argon2_config)?;
        let recovery_key_phc = hash_secret(normalized_rk.as_bytes(), self.argon2_config)?;
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let row_hmac = self.sign_admin_row(&password_phc, &recovery_key_phc, 0, None, &now_str)?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO admin_credentials
             (id, password_phc, recovery_key_phc, failed_attempts, locked_until_utc,
              password_updated_at, created_at, row_hmac)
             VALUES (1, ?1, ?2, 0, NULL, ?3, ?3, ?4)",
            params![password_phc, recovery_key_phc, now_str, row_hmac],
        )?;
        tx.commit()?;
        Ok((recovery_key, now))
    }

    pub fn verify_admin_credentials(
        &self,
        password: Option<&str>,
        recovery_key: Option<&str>,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        self.ensure_not_degraded()?;
        let rec = self
            .load_admin_credentials()?
            .ok_or(CoreError::NotInitialized)?;

        if let Some(locked_until) = rec.locked_until_utc {
            if locked_until > now {
                let remaining = (locked_until - now).num_seconds().max(1) as u64;
                return Err(CoreError::RateLimited {
                    retry_after_secs: remaining,
                });
            }
        }

        let verified = match (password, recovery_key) {
            (Some(pw), None) => verify_secret(pw.as_bytes(), &rec.password_phc)?,
            (None, Some(rk)) => {
                let norm = normalize_recovery_key(rk);
                verify_secret(norm.as_bytes(), &rec.recovery_key_phc)?
            }
            _ => {
                return Err(CoreError::InvalidInput(
                    "Provide either password or recovery_key, not both.".to_string(),
                ));
            }
        };

        if verified {
            self.update_admin_rate_limit(0, None)?;
            Ok(())
        } else {
            let new_failures = rec.failed_attempts.saturating_add(1);
            let lockout = compute_lockout_secs(new_failures);
            let locked_until = lockout.map(|s| now + Duration::seconds(s as i64));
            self.update_admin_rate_limit(new_failures, locked_until)?;
            if let Some(secs) = lockout {
                Err(CoreError::RateLimited {
                    retry_after_secs: secs,
                })
            } else {
                Err(CoreError::InvalidCredentials)
            }
        }
    }

    pub fn change_admin_password(
        &self,
        current_password: Option<&str>,
        recovery_key: Option<&str>,
        new_password: &str,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        self.verify_admin_credentials(current_password, recovery_key, now)?;
        validate_password_strength(new_password)?;

        let rec = self
            .load_admin_credentials()?
            .ok_or(CoreError::NotInitialized)?;
        let new_phc = hash_secret(new_password.as_bytes(), self.argon2_config)?;
        let now_str = now.to_rfc3339();
        let row_hmac = self.sign_admin_row(&new_phc, &rec.recovery_key_phc, 0, None, &now_str)?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE admin_credentials
             SET password_phc = ?1, failed_attempts = 0, locked_until_utc = NULL,
                 password_updated_at = ?2, row_hmac = ?3
             WHERE id = 1",
            params![new_phc, now_str, row_hmac],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn load_admin_credentials(&self) -> CoreResult<Option<AdminCredentialsRecord>> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT password_phc, recovery_key_phc, failed_attempts, locked_until_utc,
                        password_updated_at, created_at, row_hmac
                 FROM admin_credentials WHERE id = 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                    ))
                },
            )
            .optional()?;

        let Some((pw, rk, fails, locked_s, upd_s, cre_s, hmac)) = row else {
            return Ok(None);
        };

        let expected_ok =
            self.verify_admin_row(&pw, &rk, fails, locked_s.as_deref(), &upd_s, &hmac);
        if !expected_ok {
            self.mark_degraded("admin_credentials HMAC verification failed".to_string());
            return Err(CoreError::DatabaseDegraded(
                "admin_credentials integrity tampered".to_string(),
            ));
        }

        let locked_until_utc = locked_s.as_deref().and_then(parse_rfc3339);
        let password_updated_at = parse_rfc3339(&upd_s).unwrap_or_else(Utc::now);
        let created_at = parse_rfc3339(&cre_s).unwrap_or_else(Utc::now);

        Ok(Some(AdminCredentialsRecord {
            password_phc: pw,
            recovery_key_phc: rk,
            failed_attempts: fails,
            locked_until_utc,
            password_updated_at,
            created_at,
            row_hmac: hmac,
        }))
    }

    fn update_admin_rate_limit(
        &self,
        failed_attempts: u32,
        locked_until: Option<DateTime<Utc>>,
    ) -> CoreResult<()> {
        let locked_str = locked_until.map(|t| t.to_rfc3339());
        let mut conn = self.lock_conn()?;
        let (pw, rk, upd_s): (String, String, String) = conn.query_row(
            "SELECT password_phc, recovery_key_phc, password_updated_at FROM admin_credentials WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        let hmac = self.sign_admin_row(&pw, &rk, failed_attempts, locked_str.as_deref(), &upd_s)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE admin_credentials
             SET failed_attempts = ?1, locked_until_utc = ?2, row_hmac = ?3
             WHERE id = 1",
            params![failed_attempts, locked_str, hmac],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn sign_admin_row(
        &self,
        password_phc: &str,
        recovery_key_phc: &str,
        failed_attempts: u32,
        locked_until: Option<&str>,
        updated_at: &str,
    ) -> CoreResult<String> {
        let payload = format!(
            "{password_phc}|{recovery_key_phc}|{failed_attempts}|{}|{updated_at}",
            locked_until.unwrap_or("")
        );
        self.master_key
            .hmac_hex("NG_ADMIN_CRED_V1", payload.as_bytes())
    }

    fn verify_admin_row(
        &self,
        password_phc: &str,
        recovery_key_phc: &str,
        failed_attempts: u32,
        locked_until: Option<&str>,
        updated_at: &str,
        expected_hmac: &str,
    ) -> bool {
        let payload = format!(
            "{password_phc}|{recovery_key_phc}|{failed_attempts}|{}|{updated_at}",
            locked_until.unwrap_or("")
        );
        self.master_key
            .verify_hmac_hex("NG_ADMIN_CRED_V1", payload.as_bytes(), expected_hmac)
    }

    // -----------------------------------------------------------------------
    // Protected Paths & ACL Backups
    // -----------------------------------------------------------------------

    pub fn upsert_protected_path(&self, input: &NewProtectedPath) -> CoreResult<ProtectedPathDto> {
        self.ensure_not_degraded()?;
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let id = Uuid::new_v4().to_string();
        let status = PolicyStatus::Active;
        let hmac = self.sign_path_row(
            &id,
            &input.canonical_path,
            input.target_kind,
            input.mode,
            input.recursive,
            input.protect_parent_delete_child,
            true,
            status,
            input.applied_sddl_sha256.as_deref(),
        )?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT id FROM protected_paths WHERE canonical_path = ?1",
                params![input.canonical_path],
                |r| r.get(0),
            )
            .optional()?;

        let final_id = if let Some(eid) = existing_id {
            let upd_hmac = self.sign_path_row(
                &eid,
                &input.canonical_path,
                input.target_kind,
                input.mode,
                input.recursive,
                input.protect_parent_delete_child,
                true,
                status,
                input.applied_sddl_sha256.as_deref(),
            )?;
            tx.execute(
                "UPDATE protected_paths
                 SET display_path = ?1, target_kind = ?2, mode = ?3, recursive = ?4,
                     protect_parent_delete_child = ?5, enabled = 1, status = ?6,
                     applied_sddl_sha256 = ?7, updated_at = ?8, policy_hmac = ?9
                 WHERE id = ?10",
                params![
                    input.display_path,
                    input.target_kind.as_str(),
                    input.mode.as_str(),
                    i32::from(input.recursive),
                    i32::from(input.protect_parent_delete_child),
                    status.as_str(),
                    input.applied_sddl_sha256,
                    now_str,
                    upd_hmac,
                    eid
                ],
            )?;
            eid
        } else {
            tx.execute(
                "INSERT INTO protected_paths
                 (id, canonical_path, display_path, target_kind, mode, recursive,
                  protect_parent_delete_child, enabled, status, applied_sddl_sha256,
                  created_by_sid, created_at, updated_at, policy_hmac)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 1, ?8, ?9, ?10, ?11, ?11, ?12)",
                params![
                    id,
                    input.canonical_path,
                    input.display_path,
                    input.target_kind.as_str(),
                    input.mode.as_str(),
                    i32::from(input.recursive),
                    i32::from(input.protect_parent_delete_child),
                    status.as_str(),
                    input.applied_sddl_sha256,
                    input.created_by_sid,
                    now_str,
                    hmac
                ],
            )?;
            id
        };
        tx.commit()?;
        drop(conn);

        self.get_protected_path(&final_id)?
            .ok_or_else(|| CoreError::NotFound(final_id))
    }

    pub fn get_protected_path(&self, id: &str) -> CoreResult<Option<ProtectedPathDto>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, canonical_path, display_path, target_kind, mode, recursive,
                    protect_parent_delete_child, enabled, status, created_by_sid,
                    created_at, updated_at
             FROM protected_paths WHERE id = ?1",
            params![id],
            row_to_protected_path,
        )
        .optional()
        .map_err(CoreError::from)
    }

    pub fn list_protected_paths(&self) -> CoreResult<Vec<ProtectedPathDto>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, canonical_path, display_path, target_kind, mode, recursive,
                    protect_parent_delete_child, enabled, status, created_by_sid,
                    created_at, updated_at
             FROM protected_paths
             WHERE status != 'rolled_back'
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], row_to_protected_path)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn mark_protected_path_status(&self, id: &str, status: PolicyStatus) -> CoreResult<()> {
        self.ensure_not_degraded()?;
        let mut conn = self.lock_conn()?;
        struct PathMetaRow {
            canonical_path: String,
            target_kind: String,
            mode: String,
            recursive: i32,
            protect_parent_delete_child: i32,
            applied_sddl_sha256: Option<String>,
        }
        let row: Option<PathMetaRow> = conn
            .query_row(
                "SELECT canonical_path, target_kind, mode, recursive, protect_parent_delete_child,
                        applied_sddl_sha256
                 FROM protected_paths WHERE id = ?1",
                params![id],
                |r| {
                    Ok(PathMetaRow {
                        canonical_path: r.get(0)?,
                        target_kind: r.get(1)?,
                        mode: r.get(2)?,
                        recursive: r.get(3)?,
                        protect_parent_delete_child: r.get(4)?,
                        applied_sddl_sha256: r.get(5)?,
                    })
                },
            )
            .optional()?;

        let Some(meta) = row else {
            return Err(CoreError::NotFound(id.to_string()));
        };
        let kind = TargetKind::parse(&meta.target_kind).unwrap_or(TargetKind::File);
        let mode = ProtectionMode::parse(&meta.mode).unwrap_or(ProtectionMode::FullProtection);
        let enabled = status == PolicyStatus::Active;
        let hmac = self.sign_path_row(
            id,
            &meta.canonical_path,
            kind,
            mode,
            meta.recursive != 0,
            meta.protect_parent_delete_child != 0,
            enabled,
            status,
            meta.applied_sddl_sha256.as_deref(),
        )?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE protected_paths SET enabled = ?1, status = ?2, updated_at = ?3, policy_hmac = ?4 WHERE id = ?5",
            params![i32::from(enabled), status.as_str(), Utc::now().to_rfc3339(), hmac, id],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_path_row(
        &self,
        id: &str,
        canonical_path: &str,
        target_kind: TargetKind,
        mode: ProtectionMode,
        recursive: bool,
        protect_parent_delete_child: bool,
        enabled: bool,
        status: PolicyStatus,
        applied_sddl_sha256: Option<&str>,
    ) -> CoreResult<String> {
        let payload = format!(
            "{id}|{canonical_path}|{}|{}|{recursive}|{protect_parent_delete_child}|{enabled}|{}|{}",
            target_kind.as_str(),
            mode.as_str(),
            status.as_str(),
            applied_sddl_sha256.unwrap_or("")
        );
        self.master_key
            .hmac_hex("NG_PROTECTED_PATH_V1", payload.as_bytes())
    }

    pub fn insert_acl_backup(&self, input: &NewAclBackup) -> CoreResult<AclBackupDto> {
        self.ensure_not_degraded()?;
        let id = Uuid::new_v4().to_string();
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let snapshot_sha256 = sha256_hex(
            format!(
                "{}|{}|{}|{}",
                input.object_path,
                input.original_owner_sid,
                input.original_dacl_sddl,
                input.dacl_protected
            )
            .as_bytes(),
        );
        let row_hmac = self.sign_acl_backup_row(
            &id,
            &input.policy_id,
            &input.object_path,
            input.is_parent_dir,
            &input.original_owner_sid,
            &input.original_dacl_sddl,
            input.dacl_protected,
            &snapshot_sha256,
        )?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO acl_backups
             (id, policy_id, object_path, is_parent_dir, original_owner_sid, original_dacl_sddl,
              dacl_protected, snapshot_sha256, backup_file_path, captured_at, restored_at, row_hmac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?11)",
            params![
                id,
                input.policy_id,
                input.object_path,
                i32::from(input.is_parent_dir),
                input.original_owner_sid,
                input.original_dacl_sddl,
                i32::from(input.dacl_protected),
                snapshot_sha256,
                input.backup_file_path,
                now_str,
                row_hmac
            ],
        )?;
        tx.commit()?;

        Ok(AclBackupDto {
            id,
            policy_id: input.policy_id.clone(),
            object_path: input.object_path.clone(),
            is_parent_dir: input.is_parent_dir,
            original_owner_sid: input.original_owner_sid.clone(),
            original_dacl_sddl: input.original_dacl_sddl.clone(),
            dacl_protected: input.dacl_protected,
            snapshot_sha256,
            captured_at_utc: now,
            restored_at_utc: None,
        })
    }

    pub fn list_acl_backups(&self, policy_id: Option<&str>) -> CoreResult<Vec<AclBackupDto>> {
        let conn = self.lock_conn()?;
        let mut results = Vec::new();
        if let Some(pid) = policy_id {
            let mut stmt = conn.prepare(
                "SELECT id, policy_id, object_path, is_parent_dir, original_owner_sid,
                        original_dacl_sddl, dacl_protected, snapshot_sha256, captured_at, restored_at
                 FROM acl_backups WHERE policy_id = ?1 ORDER BY captured_at DESC",
            )?;
            for row in stmt.query_map(params![pid], row_to_acl_backup)? {
                results.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT id, policy_id, object_path, is_parent_dir, original_owner_sid,
                        original_dacl_sddl, dacl_protected, snapshot_sha256, captured_at, restored_at
                 FROM acl_backups ORDER BY captured_at DESC",
            )?;
            for row in stmt.query_map([], row_to_acl_backup)? {
                results.push(row?);
            }
        }
        Ok(results)
    }

    pub fn get_acl_backup(&self, backup_id: &str) -> CoreResult<Option<AclBackupDto>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, policy_id, object_path, is_parent_dir, original_owner_sid,
                    original_dacl_sddl, dacl_protected, snapshot_sha256, captured_at, restored_at
             FROM acl_backups WHERE id = ?1",
            params![backup_id],
            row_to_acl_backup,
        )
        .optional()
        .map_err(CoreError::from)
    }

    pub fn mark_acl_backup_restored(&self, backup_id: &str) -> CoreResult<()> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE acl_backups SET restored_at = ?1 WHERE id = ?2",
            params![Utc::now().to_rfc3339(), backup_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_acl_backup_row(
        &self,
        id: &str,
        policy_id: &str,
        object_path: &str,
        is_parent_dir: bool,
        owner_sid: &str,
        dacl_sddl: &str,
        dacl_protected: bool,
        snapshot_sha256: &str,
    ) -> CoreResult<String> {
        let payload = format!(
            "{id}|{policy_id}|{object_path}|{is_parent_dir}|{owner_sid}|{dacl_sddl}|{dacl_protected}|{snapshot_sha256}"
        );
        self.master_key
            .hmac_hex("NG_ACL_BACKUP_V1", payload.as_bytes())
    }

    // -----------------------------------------------------------------------
    // Protected Applications (ProcessGuard)
    // -----------------------------------------------------------------------

    pub fn upsert_protected_app(&self, input: &NewProtectedApp) -> CoreResult<ProtectedAppDto> {
        self.ensure_not_degraded()?;
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        let existing_id: Option<String> = tx
            .query_row(
                "SELECT id FROM protected_apps WHERE canonical_exe_path = ?1",
                params![input.canonical_exe_path],
                |r| r.get(0),
            )
            .optional()?;

        let final_id = existing_id.unwrap_or_else(|| Uuid::new_v4().to_string());
        let hmac = self.sign_app_row(
            &final_id,
            &input.display_name,
            &input.canonical_exe_path,
            input.expected_sha256.as_deref(),
            input.require_valid_signature,
            input.policy_mode,
            true,
        )?;

        tx.execute(
            "INSERT INTO protected_apps
             (id, display_name, canonical_exe_path, expected_sha256, require_valid_signature,
              policy_mode, enabled, created_by_sid, created_at, updated_at, policy_hmac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?8, ?9)
             ON CONFLICT(canonical_exe_path) DO UPDATE SET
              display_name = excluded.display_name,
              expected_sha256 = excluded.expected_sha256,
              require_valid_signature = excluded.require_valid_signature,
              policy_mode = excluded.policy_mode,
              enabled = 1,
              updated_at = excluded.updated_at,
              policy_hmac = excluded.policy_hmac",
            params![
                final_id,
                input.display_name,
                input.canonical_exe_path,
                input.expected_sha256,
                i32::from(input.require_valid_signature),
                input.policy_mode.as_str(),
                input.created_by_sid,
                now_str,
                hmac
            ],
        )?;
        tx.commit()?;
        drop(conn);

        self.list_protected_apps()?
            .into_iter()
            .find(|a| a.id == final_id)
            .ok_or_else(|| CoreError::NotFound(final_id))
    }

    pub fn list_protected_apps(&self) -> CoreResult<Vec<ProtectedAppDto>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, display_name, canonical_exe_path, expected_sha256,
                    require_valid_signature, policy_mode, enabled, created_at, updated_at
             FROM protected_apps WHERE enabled = 1 ORDER BY display_name ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_protected_app)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn remove_protected_app(&self, app_id: &str) -> CoreResult<Option<ProtectedAppDto>> {
        self.ensure_not_degraded()?;
        let existing = self
            .list_protected_apps()?
            .into_iter()
            .find(|a| a.id == app_id);
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM protected_apps WHERE id = ?1", params![app_id])?;
        tx.commit()?;
        Ok(existing)
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_app_row(
        &self,
        id: &str,
        display_name: &str,
        canonical_exe_path: &str,
        expected_sha256: Option<&str>,
        require_valid_signature: bool,
        policy_mode: AppPolicyMode,
        enabled: bool,
    ) -> CoreResult<String> {
        let payload = format!(
            "{id}|{display_name}|{canonical_exe_path}|{}|{require_valid_signature}|{}|{enabled}",
            expected_sha256.unwrap_or(""),
            policy_mode.as_str()
        );
        self.master_key
            .hmac_hex("NG_PROTECTED_APP_V1", payload.as_bytes())
    }

    // -----------------------------------------------------------------------
    // Integrity Baselines (TamperGuard)
    // -----------------------------------------------------------------------

    pub fn upsert_integrity_baseline(
        &self,
        component_name: &str,
        canonical_path: &str,
        expected_sha256: &str,
        signature_verified: bool,
    ) -> CoreResult<()> {
        self.ensure_not_degraded()?;
        let id = Uuid::new_v4().to_string();
        let now_str = Utc::now().to_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT id FROM integrity_baselines WHERE component_name = ?1",
                params![component_name],
                |r| r.get(0),
            )
            .optional()?;
        let final_id = existing_id.unwrap_or(id);
        let hmac = self.sign_baseline_row(
            &final_id,
            component_name,
            canonical_path,
            expected_sha256,
            signature_verified,
        )?;
        tx.execute(
            "INSERT INTO integrity_baselines
             (id, component_name, canonical_path, expected_sha256, signature_verified, last_checked_at, last_status, row_hmac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ok', ?7)
             ON CONFLICT(component_name) DO UPDATE SET
              canonical_path = excluded.canonical_path,
              expected_sha256 = excluded.expected_sha256,
              signature_verified = excluded.signature_verified,
              last_checked_at = excluded.last_checked_at,
              last_status = 'ok',
              row_hmac = excluded.row_hmac",
            params![
                final_id,
                component_name,
                canonical_path,
                expected_sha256,
                i32::from(signature_verified),
                now_str,
                hmac
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_integrity_baselines(&self) -> CoreResult<Vec<IntegrityBaselineRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, component_name, canonical_path, expected_sha256,
                    signature_verified, last_checked_at, last_status
             FROM integrity_baselines ORDER BY component_name ASC",
        )?;
        let rows = stmt
            .query_map([], |r| {
                let checked: Option<String> = r.get(5)?;
                Ok(IntegrityBaselineRecord {
                    id: r.get(0)?,
                    component_name: r.get(1)?,
                    canonical_path: r.get(2)?,
                    expected_sha256: r.get(3)?,
                    signature_verified: r.get::<_, i32>(4)? != 0,
                    last_checked_at: checked.as_deref().and_then(parse_rfc3339),
                    last_status: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    fn sign_baseline_row(
        &self,
        id: &str,
        component_name: &str,
        canonical_path: &str,
        expected_sha256: &str,
        signature_verified: bool,
    ) -> CoreResult<String> {
        let payload = format!(
            "{id}|{component_name}|{canonical_path}|{expected_sha256}|{signature_verified}"
        );
        self.master_key
            .hmac_hex("NG_BASELINE_V1", payload.as_bytes())
    }

    // -----------------------------------------------------------------------
    // Hash-chained Audit Log
    // -----------------------------------------------------------------------

    pub fn record_audit(&self, input: &AuditInput) -> CoreResult<AuditEventDto> {
        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let event_id = Uuid::new_v4().to_string();
        let details_json = sanitize_details_json(input.details.as_ref())?;

        // Always append to bounded rolling log file (survives DB corruption)
        let _ = self
            .rolling_log
            .append_line(now, input, details_json.as_deref());

        if self.is_degraded() {
            return Ok(AuditEventDto {
                seq_no: 0,
                event_id,
                timestamp_utc: now,
                event_type: input.event_type.clone(),
                severity: input.severity,
                actor_sid: input.actor_sid.clone(),
                actor_pid: input.actor_pid,
                target: input.target.clone(),
                action: input.action.clone(),
                result: input.result,
                error_code: input.error_code.clone(),
                details_json,
            });
        }

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let prev_hash: String = tx
            .query_row(
                "SELECT entry_hash FROM audit_events ORDER BY seq_no DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_string());

        let canonical = canonical_audit_payload(
            &prev_hash,
            &event_id,
            &now_str,
            &input.event_type,
            input.severity,
            &input.actor_sid,
            input.actor_pid,
            &input.target,
            &input.action,
            input.result,
            input.error_code.as_deref(),
            details_json.as_deref(),
        );
        let entry_hash = sha256_hex(canonical.as_bytes());
        let entry_hmac = self
            .master_key
            .hmac_hex("NG_AUDIT_ENTRY_V1", entry_hash.as_bytes())?;

        tx.execute(
            "INSERT INTO audit_events
             (event_id, timestamp_utc, event_type, severity, actor_sid, actor_pid, target,
              action, result, error_code, details_json, prev_hash, entry_hash, entry_hmac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                event_id,
                now_str,
                input.event_type,
                input.severity.as_str(),
                input.actor_sid,
                input.actor_pid.map(i64::from),
                input.target,
                input.action,
                input.result.as_str(),
                input.error_code,
                details_json,
                prev_hash,
                entry_hash,
                entry_hmac
            ],
        )?;
        let seq_no = tx.last_insert_rowid();
        tx.commit()?;

        Ok(AuditEventDto {
            seq_no,
            event_id,
            timestamp_utc: now,
            event_type: input.event_type.clone(),
            severity: input.severity,
            actor_sid: input.actor_sid.clone(),
            actor_pid: input.actor_pid,
            target: input.target.clone(),
            action: input.action.clone(),
            result: input.result,
            error_code: input.error_code.clone(),
            details_json,
        })
    }

    pub fn list_audit_events(
        &self,
        limit: u32,
        severity: Option<AuditSeverity>,
    ) -> CoreResult<Vec<AuditEventDto>> {
        let clamped = i64::from(limit.clamp(1, 500));
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(sev) = severity {
            let mut stmt = conn.prepare(
                "SELECT seq_no, event_id, timestamp_utc, event_type, severity, actor_sid,
                        actor_pid, target, action, result, error_code, details_json
                 FROM audit_events WHERE severity = ?1 ORDER BY seq_no DESC LIMIT ?2",
            )?;
            for row in stmt.query_map(params![sev.as_str(), clamped], row_to_audit_event)? {
                out.push(row?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT seq_no, event_id, timestamp_utc, event_type, severity, actor_sid,
                        actor_pid, target, action, result, error_code, details_json
                 FROM audit_events ORDER BY seq_no DESC LIMIT ?1",
            )?;
            for row in stmt.query_map(params![clamped], row_to_audit_event)? {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn count_security_events(&self) -> CoreResult<u64> {
        if self.is_degraded() {
            return Ok(0);
        }
        let conn = self.lock_conn()?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM audit_events WHERE severity IN ('warning', 'high', 'critical')",
            [],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    pub fn verify_audit_chain(&self) -> CoreResult<AuditVerifyDto> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT seq_no, event_id, timestamp_utc, event_type, severity, actor_sid,
                    actor_pid, target, action, result, error_code, details_json,
                    prev_hash, entry_hash, entry_hmac
             FROM audit_events ORDER BY seq_no ASC",
        )?;

        let mut expected_prev = GENESIS_AUDIT_HASH.to_string();
        let mut checked = 0u64;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<i64>>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, String>(9)?,
                r.get::<_, Option<String>>(10)?,
                r.get::<_, Option<String>>(11)?,
                r.get::<_, String>(12)?,
                r.get::<_, String>(13)?,
                r.get::<_, String>(14)?,
            ))
        })?;

        for row in rows {
            let (
                seq_no,
                event_id,
                ts,
                event_type,
                sev_s,
                actor_sid,
                actor_pid,
                target,
                action,
                res_s,
                error_code,
                details_json,
                prev_hash,
                entry_hash,
                entry_hmac,
            ) = row?;

            checked += 1;
            let sev = AuditSeverity::parse(&sev_s).unwrap_or(AuditSeverity::Info);
            let res = AuditResult::parse(&res_s).unwrap_or(AuditResult::Failed);

            if prev_hash != expected_prev {
                return Ok(AuditVerifyDto {
                    valid: false,
                    checked_events: checked,
                    first_broken_seq: Some(seq_no),
                    message: format!("Hash-chain prev_hash mismatch at seq_no={seq_no}"),
                });
            }

            let canonical = canonical_audit_payload(
                &prev_hash,
                &event_id,
                &ts,
                &event_type,
                sev,
                &actor_sid,
                actor_pid.and_then(|v| u32::try_from(v).ok()),
                &target,
                &action,
                res,
                error_code.as_deref(),
                details_json.as_deref(),
            );
            let computed_hash = sha256_hex(canonical.as_bytes());
            if computed_hash != entry_hash {
                return Ok(AuditVerifyDto {
                    valid: false,
                    checked_events: checked,
                    first_broken_seq: Some(seq_no),
                    message: format!("Audit row content hash mismatch at seq_no={seq_no}"),
                });
            }

            if !self.master_key.verify_hmac_hex(
                "NG_AUDIT_ENTRY_V1",
                entry_hash.as_bytes(),
                &entry_hmac,
            ) {
                return Ok(AuditVerifyDto {
                    valid: false,
                    checked_events: checked,
                    first_broken_seq: Some(seq_no),
                    message: format!("Audit row HMAC mismatch at seq_no={seq_no}"),
                });
            }

            expected_prev = entry_hash;
        }

        Ok(AuditVerifyDto {
            valid: true,
            checked_events: checked,
            first_broken_seq: None,
            message: format!("Audit hash chain verified ({checked} events)."),
        })
    }

    // -----------------------------------------------------------------------
    // Settings
    // -----------------------------------------------------------------------

    pub fn get_settings(&self) -> CoreResult<SettingsDto> {
        let conn = self.lock_conn()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT value_json, row_hmac FROM settings WHERE key = 'app_settings'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        let Some((json, hmac)) = row else {
            return Ok(SettingsDto::default());
        };
        if !self
            .master_key
            .verify_hmac_hex("NG_SETTINGS_V1", json.as_bytes(), &hmac)
        {
            return Err(CoreError::DatabaseDegraded(
                "Settings row HMAC mismatch".to_string(),
            ));
        }
        Ok(serde_json::from_str(&json)?)
    }

    pub fn update_settings(&self, settings: &SettingsDto) -> CoreResult<()> {
        self.ensure_not_degraded()?;
        let json = serde_json::to_string(settings)?;
        let hmac = self
            .master_key
            .hmac_hex("NG_SETTINGS_V1", json.as_bytes())?;
        let now_str = Utc::now().to_rfc3339();
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO settings (key, value_json, updated_at, row_hmac)
             VALUES ('app_settings', ?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET
              value_json = excluded.value_json,
              updated_at = excluded.updated_at,
              row_hmac = excluded.row_hmac",
            params![json, now_str, hmac],
        )?;
        tx.commit()?;
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Full Database & Policy Integrity Verification
    // -----------------------------------------------------------------------

    pub fn verify_integrity(&self) -> DbIntegrityReport {
        let mut issues = Vec::new();
        let mut sqlite_ok = false;
        let mut hmac_ok = true;

        let audit_chain = match self.verify_audit_chain() {
            Ok(v) => {
                if !v.valid {
                    issues.push(v.message.clone());
                }
                v
            }
            Err(e) => {
                issues.push(format!("Audit verification error: {e}"));
                AuditVerifyDto {
                    valid: false,
                    checked_events: 0,
                    first_broken_seq: None,
                    message: e.to_string(),
                }
            }
        };

        if let Ok(conn) = self.lock_conn() {
            match conn.query_row("PRAGMA integrity_check;", [], |r| r.get::<_, String>(0)) {
                Ok(res) if res == "ok" => sqlite_ok = true,
                Ok(other) => issues.push(format!("PRAGMA integrity_check returned: {other}")),
                Err(e) => issues.push(format!("PRAGMA integrity_check failed: {e}")),
            }

            // Verify admin_credentials HMAC
            if let Ok(Some((pw, rk, fails, locked_s, upd_s, hmac))) = conn
                .query_row(
                    "SELECT password_phc, recovery_key_phc, failed_attempts, locked_until_utc,
                            password_updated_at, row_hmac
                     FROM admin_credentials WHERE id = 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, u32>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                        ))
                    },
                )
                .optional()
            {
                if !self.verify_admin_row(&pw, &rk, fails, locked_s.as_deref(), &upd_s, &hmac) {
                    hmac_ok = false;
                    issues.push("admin_credentials HMAC mismatch".to_string());
                }
            }

            // Verify protected_paths HMACs
            if let Ok(mut stmt) = conn.prepare(
                "SELECT id, canonical_path, target_kind, mode, recursive,
                        protect_parent_delete_child, enabled, status, applied_sddl_sha256, policy_hmac
                 FROM protected_paths",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, i32>(5)?,
                        r.get::<_, i32>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, Option<String>>(8)?,
                        r.get::<_, String>(9)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let (id, cpath, kind_s, mode_s, rec, pdel, en, st_s, sddl_sha, hmac) = row;
                        let kind = TargetKind::parse(&kind_s).unwrap_or(TargetKind::File);
                        let mode =
                            ProtectionMode::parse(&mode_s).unwrap_or(ProtectionMode::FullProtection);
                        let st = PolicyStatus::parse(&st_s).unwrap_or(PolicyStatus::Error);
                        let expected = self.sign_path_row(
                            &id,
                            &cpath,
                            kind,
                            mode,
                            rec != 0,
                            pdel != 0,
                            en != 0,
                            st,
                            sddl_sha.as_deref(),
                        );
                        if expected.map(|e| e != hmac).unwrap_or(true) {
                            hmac_ok = false;
                            issues.push(format!("protected_paths HMAC mismatch for id={id}"));
                        }
                    }
                }
            }

            // Verify protected_apps HMACs
            if let Ok(mut stmt) = conn.prepare(
                "SELECT id, display_name, canonical_exe_path, expected_sha256,
                        require_valid_signature, policy_mode, enabled, policy_hmac
                 FROM protected_apps",
            ) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, i32>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i32>(6)?,
                        r.get::<_, String>(7)?,
                    ))
                }) {
                    for row in rows.flatten() {
                        let (id, name, path, sha, req_sig, mode_s, en, hmac) = row;
                        let mode =
                            AppPolicyMode::parse(&mode_s).unwrap_or(AppPolicyMode::MonitorOnly);
                        let expected = self.sign_app_row(
                            &id,
                            &name,
                            &path,
                            sha.as_deref(),
                            req_sig != 0,
                            mode,
                            en != 0,
                        );
                        if expected.map(|e| e != hmac).unwrap_or(true) {
                            hmac_ok = false;
                            issues.push(format!("protected_apps HMAC mismatch for id={id}"));
                        }
                    }
                }
            }
        } else {
            issues.push("Failed to acquire database lock".to_string());
        }

        if !sqlite_ok || !hmac_ok || !audit_chain.valid {
            self.mark_degraded(issues.join("; "));
        }

        DbIntegrityReport {
            sqlite_integrity_ok: sqlite_ok,
            hmac_integrity_ok: hmac_ok,
            audit_chain,
            issues,
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical_audit_payload(
    prev_hash: &str,
    event_id: &str,
    timestamp_utc: &str,
    event_type: &str,
    severity: AuditSeverity,
    actor_sid: &str,
    actor_pid: Option<u32>,
    target: &str,
    action: &str,
    result: AuditResult,
    error_code: Option<&str>,
    details_json: Option<&str>,
) -> String {
    format!(
        "{prev_hash}|{event_id}|{timestamp_utc}|{event_type}|{}|{actor_sid}|{}|{target}|{action}|{}|{}|{}",
        severity.as_str(),
        actor_pid.map(|p| p.to_string()).unwrap_or_default(),
        result.as_str(),
        error_code.unwrap_or(""),
        details_json.unwrap_or("")
    )
}

fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn row_to_protected_path(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProtectedPathDto> {
    let kind_s: String = r.get(3)?;
    let mode_s: String = r.get(4)?;
    let status_s: String = r.get(8)?;
    let created_s: String = r.get(10)?;
    let updated_s: String = r.get(11)?;
    Ok(ProtectedPathDto {
        id: r.get(0)?,
        canonical_path: r.get(1)?,
        display_path: r.get(2)?,
        target_kind: TargetKind::parse(&kind_s).unwrap_or(TargetKind::File),
        mode: ProtectionMode::parse(&mode_s).unwrap_or(ProtectionMode::FullProtection),
        recursive: r.get::<_, i32>(5)? != 0,
        protect_parent_delete_child: r.get::<_, i32>(6)? != 0,
        enabled: r.get::<_, i32>(7)? != 0,
        status: PolicyStatus::parse(&status_s).unwrap_or(PolicyStatus::Error),
        created_by_sid: r.get(9)?,
        created_at_utc: parse_rfc3339(&created_s).unwrap_or_else(Utc::now),
        updated_at_utc: parse_rfc3339(&updated_s).unwrap_or_else(Utc::now),
    })
}

fn row_to_acl_backup(r: &rusqlite::Row<'_>) -> rusqlite::Result<AclBackupDto> {
    let captured_s: String = r.get(8)?;
    let restored_s: Option<String> = r.get(9)?;
    Ok(AclBackupDto {
        id: r.get(0)?,
        policy_id: r.get(1)?,
        object_path: r.get(2)?,
        is_parent_dir: r.get::<_, i32>(3)? != 0,
        original_owner_sid: r.get(4)?,
        original_dacl_sddl: r.get(5)?,
        dacl_protected: r.get::<_, i32>(6)? != 0,
        snapshot_sha256: r.get(7)?,
        captured_at_utc: parse_rfc3339(&captured_s).unwrap_or_else(Utc::now),
        restored_at_utc: restored_s.as_deref().and_then(parse_rfc3339),
    })
}

fn row_to_protected_app(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProtectedAppDto> {
    let mode_s: String = r.get(5)?;
    let created_s: String = r.get(7)?;
    let updated_s: String = r.get(8)?;
    Ok(ProtectedAppDto {
        id: r.get(0)?,
        display_name: r.get(1)?,
        canonical_exe_path: r.get(2)?,
        expected_sha256: r.get(3)?,
        require_valid_signature: r.get::<_, i32>(4)? != 0,
        policy_mode: AppPolicyMode::parse(&mode_s).unwrap_or(AppPolicyMode::MonitorOnly),
        enabled: r.get::<_, i32>(6)? != 0,
        created_at_utc: parse_rfc3339(&created_s).unwrap_or_else(Utc::now),
        updated_at_utc: parse_rfc3339(&updated_s).unwrap_or_else(Utc::now),
    })
}

fn row_to_audit_event(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditEventDto> {
    let ts_s: String = r.get(2)?;
    let sev_s: String = r.get(4)?;
    let pid_opt: Option<i64> = r.get(6)?;
    let res_s: String = r.get(9)?;
    Ok(AuditEventDto {
        seq_no: r.get(0)?,
        event_id: r.get(1)?,
        timestamp_utc: parse_rfc3339(&ts_s).unwrap_or_else(Utc::now),
        event_type: r.get(3)?,
        severity: AuditSeverity::parse(&sev_s).unwrap_or(AuditSeverity::Info),
        actor_sid: r.get(5)?,
        actor_pid: pid_opt.and_then(|v| u32::try_from(v).ok()),
        target: r.get(7)?,
        action: r.get(8)?,
        result: AuditResult::parse(&res_s).unwrap_or(AuditResult::Failed),
        error_code: r.get(10)?,
        details_json: r.get(11)?,
    })
}
