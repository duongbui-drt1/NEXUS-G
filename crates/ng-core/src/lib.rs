#![forbid(unsafe_code)]

//! NEXUS GUARD 1.0 core domain logic, transactional SQLite state store,
//! Argon2id authentication, hash-chained audit logging, and ACL planning.

pub mod audit;
pub mod auth;
pub mod db;
pub mod error;
pub mod fileguard_policy;
pub mod hmac_util;

pub const APP_NAME: &str = "NEXUS GUARD";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Embedded SQLite initial migration (version 1).
pub const MIGRATION_0001_SQL: &str = include_str!("../../../database/migrations/0001_initial.sql");

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;

    use chrono::{Duration, Utc};
    use ng_protocol::types::{
        AuditResult, AuditSeverity, CallerIdentity, OperationScope, ProtectionMode, TargetKind,
    };
    use uuid::Uuid;

    use crate::audit::{sanitize_details_json, AuditInput, RollingAuditFile};
    use crate::auth::{
        generate_recovery_key, hash_secret, validate_password_strength, verify_secret,
        Argon2Config, ScopedTokenManager,
    };
    use crate::db::{NewProtectedPath, StateStore};
    use crate::error::CoreError;
    use crate::fileguard_policy::{build_policy_warnings, deny_access_mask, validate_target_path};
    use crate::hmac_util::MasterKey;

    use super::*;

    fn ephemeral_paths() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ng_ephemeral_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        (dir.join("state.db"), dir.join("audit.log"))
    }

    fn cleanup_ephemeral(db_path: &std::path::Path) {
        if let Some(parent) = db_path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn migration_sql_is_embedded() {
        assert!(MIGRATION_0001_SQL.contains("CREATE TABLE IF NOT EXISTS admin_credentials"));
        assert!(MIGRATION_0001_SQL.contains("CREATE TABLE IF NOT EXISTS audit_events"));
    }

    #[test]
    fn password_strength_and_argon2_bounds_work() {
        assert!(validate_password_strength("short1A!").is_err());
        assert!(validate_password_strength("alllowercaseonly").is_err());
        assert!(validate_password_strength("ValidPass!2026").is_ok());

        let hash = hash_secret(b"ValidPass!2026", Argon2Config::fast_for_tests()).expect("hash");
        assert!(verify_secret(b"ValidPass!2026", &hash).expect("verify ok"));
        assert!(!verify_secret(b"WrongPass!2026", &hash).expect("verify wrong"));

        // Tampered excessive m_cost must be rejected before executing Argon2 (DoS defense)
        let dos_hash = "$argon2id$v=19$m=9999999,t=3,p=1$c2FsdHNhbHRzYWx0$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(verify_secret(b"ValidPass!2026", dos_hash).is_err());
    }

    #[test]
    fn recovery_key_format_is_eight_groups_of_eight() {
        let rk = generate_recovery_key();
        let parts: Vec<&str> = rk.split('-').collect();
        assert_eq!(parts.len(), 8);
        for p in parts {
            assert_eq!(p.len(), 8);
        }
    }

    #[test]
    fn scoped_token_enforces_scope_caller_expiry_and_single_use() {
        let mgr = ScopedTokenManager::new();
        let now = Utc::now();
        let alice = CallerIdentity {
            sid: "S-1-5-21-1001".to_string(),
            pid: 4242,
            executable_path: Some(r"C:\Program Files\NEXUS Guard\NGTray.exe".to_string()),
            is_elevated: false,
            is_windows_admin: false,
        };
        let bob = CallerIdentity {
            sid: "S-1-5-21-1002".to_string(),
            pid: 9999,
            executable_path: None,
            is_elevated: false,
            is_windows_admin: false,
        };

        let grant = mgr
            .issue(&alice, OperationScope::FileProtectRemove, now)
            .expect("issue");
        assert!(grant.single_use);

        // Wrong scope rejected
        assert!(matches!(
            mgr.authorize(
                &grant.token,
                &alice,
                OperationScope::UninstallAuthorize,
                now
            ),
            Err(CoreError::ScopeMismatch { .. })
        ));
        // Wrong caller rejected
        assert!(matches!(
            mgr.authorize(&grant.token, &bob, OperationScope::FileProtectRemove, now),
            Err(CoreError::Unauthorized(_))
        ));
        // Valid first use succeeds
        assert!(mgr
            .authorize(&grant.token, &alice, OperationScope::FileProtectRemove, now)
            .is_ok());
        // Single-use replay rejected
        assert!(matches!(
            mgr.authorize(&grant.token, &alice, OperationScope::FileProtectRemove, now),
            Err(CoreError::Unauthorized(_))
        ));

        // Expiry rejected
        let apply_grant = mgr
            .issue(&alice, OperationScope::FileProtectApply, now)
            .expect("issue apply");
        let after_expiry = now + Duration::seconds(400);
        assert!(matches!(
            mgr.authorize(
                &apply_grant.token,
                &alice,
                OperationScope::FileProtectApply,
                after_expiry
            ),
            Err(CoreError::Unauthorized(_))
        ));
    }

    #[test]
    fn db_auth_rate_limiting_and_audit_chain_tamper_detection() {
        let (db_path, log_path) = ephemeral_paths();
        let key = MasterKey::generate();
        let store = StateStore::open(
            &db_path,
            &log_path,
            key.clone(),
            Argon2Config::fast_for_tests(),
        )
        .expect("open store");

        let (recovery_key, _) = store
            .initialize_admin("StrongAdmin!2026")
            .expect("init admin");
        let now = Utc::now();

        // Wrong password fails and triggers exponential backoff on 5th attempt
        for attempt in 1..=4 {
            let res = store.verify_admin_credentials(Some("BadPass!0000"), None, now);
            assert!(
                matches!(res, Err(CoreError::InvalidCredentials)),
                "attempt {attempt}"
            );
        }
        let locked = store.verify_admin_credentials(Some("BadPass!0000"), None, now);
        assert!(matches!(
            locked,
            Err(CoreError::RateLimited {
                retry_after_secs: 15
            })
        ));

        // Even correct password blocked during lockout window
        let still_locked = store.verify_admin_credentials(Some("StrongAdmin!2026"), None, now);
        assert!(matches!(still_locked, Err(CoreError::RateLimited { .. })));

        // Succeeds after lockout expires using either password or recovery key
        let later = now + Duration::seconds(20);
        assert!(store
            .verify_admin_credentials(Some("StrongAdmin!2026"), None, later)
            .is_ok());
        assert!(store
            .verify_admin_credentials(None, Some(&recovery_key), later)
            .is_ok());

        // Record audit events with secret redaction
        let ev1 = store
            .record_audit(&AuditInput {
                event_type: "auth.login".to_string(),
                severity: AuditSeverity::Info,
                actor_sid: "S-1-5-21-1001".to_string(),
                actor_pid: Some(1234),
                target: "admin".to_string(),
                action: "verify".to_string(),
                result: AuditResult::Success,
                error_code: None,
                details: Some(serde_json::json!({
                    "password": "MUST_NOT_APPEAR",
                    "scope": "file_protect_apply"
                })),
            })
            .expect("audit 1");
        assert!(ev1
            .details_json
            .as_deref()
            .unwrap_or("")
            .contains("[REDACTED]"));
        assert!(!ev1
            .details_json
            .as_deref()
            .unwrap_or("")
            .contains("MUST_NOT_APPEAR"));

        let _ = store
            .record_audit(&AuditInput {
                event_type: "fileguard.apply".to_string(),
                severity: AuditSeverity::High,
                actor_sid: "S-1-5-21-1001".to_string(),
                actor_pid: Some(1234),
                target: r"C:\Data\Secret.txt".to_string(),
                action: "apply_policy".to_string(),
                result: AuditResult::Success,
                error_code: None,
                details: None,
            })
            .expect("audit 2");

        let verify = store.verify_audit_chain().expect("verify chain");
        assert!(verify.valid);
        assert_eq!(verify.checked_events, 2);

        // Tamper directly with audit_events row in SQLite and prove detection
        drop(store);
        {
            let raw = rusqlite::Connection::open(&db_path).expect("raw open");
            raw.execute(
                "UPDATE audit_events SET action = 'tampered' WHERE seq_no = 1",
                [],
            )
            .expect("tamper row");
        }
        let reopened =
            StateStore::open_fail_safe(&db_path, &log_path, key, Argon2Config::fast_for_tests())
                .expect("reopen fail-safe");
        assert!(reopened.is_degraded());
        let bad_chain = reopened.verify_audit_chain().expect("verify tampered");
        assert!(!bad_chain.valid);
        assert_eq!(bad_chain.first_broken_seq, Some(1));

        cleanup_ephemeral(&db_path);
    }

    #[test]
    fn corrupt_sqlite_file_enters_fail_safe_degraded_mode_without_crashing() {
        let (db_path, log_path) = ephemeral_paths();
        let key = MasterKey::generate();
        let store = StateStore::open(
            &db_path,
            &log_path,
            key.clone(),
            Argon2Config::fast_for_tests(),
        )
        .expect("open");
        let _ = store
            .upsert_protected_path(&NewProtectedPath {
                canonical_path: r"C:\Work\Vault".to_string(),
                display_path: r"C:\Work\Vault".to_string(),
                target_kind: TargetKind::Directory,
                mode: ProtectionMode::FullProtection,
                recursive: true,
                protect_parent_delete_child: true,
                applied_sddl_sha256: Some("abc123".to_string()),
                created_by_sid: "S-1-5-21-500".to_string(),
            })
            .expect("insert path");
        drop(store);

        // Corrupt the SQLite file header
        std::fs::write(&db_path, b"NOT_A_VALID_SQLITE_DATABASE_HEADER_CORRUPTED").expect("corrupt");

        let degraded =
            StateStore::open_fail_safe(&db_path, &log_path, key, Argon2Config::fast_for_tests())
                .expect("fail-safe open");
        assert!(degraded.is_degraded());
        assert!(degraded.degraded_reason().is_some());
        // Mutating ops must fail with DatabaseDegraded
        assert!(matches!(
            degraded.initialize_admin("AnotherPass!2026"),
            Err(CoreError::DatabaseDegraded(_))
        ));
        // Rolling audit log recorded the critical alert
        let log_content = std::fs::read_to_string(&log_path).expect("read rolling log");
        assert!(log_content.contains("db.corrupt_fail_safe"));

        cleanup_ephemeral(&db_path);
    }

    #[test]
    fn audit_secret_redaction_and_rolling_log_rotation_work() {
        let details = serde_json::json!({
            "nested": {
                "recovery_key": "SECRET-RK",
                "auth_token": "tok123",
                "safe_field": "ok"
            }
        });
        let sanitized = sanitize_details_json(Some(&details))
            .expect("sanitize")
            .expect("some");
        assert!(!sanitized.contains("SECRET-RK"));
        assert!(!sanitized.contains("tok123"));
        assert!(sanitized.contains("safe_field"));

        let (db_path, log_path) = ephemeral_paths();
        let roller = RollingAuditFile::with_limits(&log_path, 1024, 3);
        let input = AuditInput {
            event_type: "test.rotation".to_string(),
            severity: AuditSeverity::Info,
            actor_sid: "S-1-5-18".to_string(),
            actor_pid: Some(1),
            target: "target".to_string(),
            action: "write".to_string(),
            result: AuditResult::Success,
            error_code: None,
            details: None,
        };
        for _ in 0..25 {
            roller
                .append_line(
                    Utc::now(),
                    &input,
                    Some("padding-payload-to-trigger-log-rotation"),
                )
                .expect("append");
        }
        let rotated1 = PathBuf::from(format!("{}.1", log_path.display()));
        assert!(rotated1.exists(), "expected rotated .1 audit file");
        cleanup_ephemeral(&db_path);
    }

    #[test]
    fn fileguard_denylist_masks_and_warnings_are_enforced() {
        assert!(validate_target_path(r"C:\").is_err());
        assert!(validate_target_path(r"C:\Windows\System32").is_err());
        assert!(validate_target_path(r"C:\Program Files").is_err());
        assert!(validate_target_path(r"C:\ProgramData\NEXUS Guard\state.db").is_err());
        assert!(validate_target_path(r"C:\Users\Alice").is_err());
        assert!(validate_target_path(r"C:\Users\Alice\AppData\Roaming").is_err());
        assert!(validate_target_path(r"\\server\share\file.txt").is_err());

        assert_eq!(
            validate_target_path(r"\\?\C:\Users\Alice\Documents\Private\").expect("valid"),
            r"C:\Users\Alice\Documents\Private"
        );

        let full_mask = deny_access_mask(ProtectionMode::FullProtection, TargetKind::Directory);
        assert_ne!(full_mask & 0x0001_0000, 0); // DELETE
        assert_ne!(full_mask & 0x0000_0040, 0); // FILE_DELETE_CHILD
        assert_ne!(full_mask & 0x0004_0000, 0); // WRITE_DAC

        let warnings = build_policy_warnings(
            r"C:\Users\Alice\Documents\Report.docx",
            TargetKind::File,
            ProtectionMode::ProtectDeleteRename,
            false,
        );
        assert!(warnings
            .iter()
            .any(|w| w.contains("couples Delete and Rename")));
        assert!(warnings.iter().any(|w| w.contains("Word/Excel")));
    }
}
