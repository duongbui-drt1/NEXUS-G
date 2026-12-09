-- NEXUS GUARD 1.0 Initial Schema (Version 1)
-- Strict transactional SQLite schema with HMAC integrity fields and hash-chained audit trail.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version         INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    checksum_sha256 TEXT NOT NULL,
    applied_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_credentials (
    id                  INTEGER PRIMARY KEY CHECK (id = 1),
    password_phc        TEXT NOT NULL,
    recovery_key_phc    TEXT NOT NULL,
    failed_attempts     INTEGER NOT NULL DEFAULT 0,
    locked_until_utc    TEXT,
    password_updated_at TEXT NOT NULL,
    created_at          TEXT NOT NULL,
    row_hmac            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS protected_paths (
    id                          TEXT PRIMARY KEY,
    canonical_path              TEXT NOT NULL UNIQUE,
    display_path                TEXT NOT NULL,
    target_kind                 TEXT NOT NULL CHECK (target_kind IN ('file', 'directory')),
    mode                        TEXT NOT NULL CHECK (mode IN (
                                    'protect_delete_rename',
                                    'protect_modify',
                                    'protect_acl',
                                    'full_protection',
                                    'block_execute'
                                )),
    recursive                   INTEGER NOT NULL DEFAULT 1,
    protect_parent_delete_child INTEGER NOT NULL DEFAULT 0,
    enabled                     INTEGER NOT NULL DEFAULT 1,
    status                      TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'rolled_back', 'error')),
    applied_sddl_sha256         TEXT,
    created_by_sid              TEXT NOT NULL,
    created_at                  TEXT NOT NULL,
    updated_at                  TEXT NOT NULL,
    policy_hmac                 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_protected_paths_status ON protected_paths(status, enabled);

CREATE TABLE IF NOT EXISTS acl_backups (
    id                 TEXT PRIMARY KEY,
    policy_id          TEXT NOT NULL REFERENCES protected_paths(id) ON DELETE RESTRICT,
    object_path        TEXT NOT NULL,
    is_parent_dir      INTEGER NOT NULL DEFAULT 0,
    original_owner_sid TEXT NOT NULL,
    original_dacl_sddl TEXT NOT NULL,
    dacl_protected     INTEGER NOT NULL,
    snapshot_sha256    TEXT NOT NULL,
    backup_file_path   TEXT,
    captured_at        TEXT NOT NULL,
    restored_at        TEXT,
    row_hmac           TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_acl_backups_policy ON acl_backups(policy_id, restored_at);

CREATE TABLE IF NOT EXISTS protected_apps (
    id                      TEXT PRIMARY KEY,
    display_name            TEXT NOT NULL,
    canonical_exe_path      TEXT NOT NULL UNIQUE,
    expected_sha256         TEXT,
    require_valid_signature INTEGER NOT NULL DEFAULT 0,
    policy_mode             TEXT NOT NULL CHECK (policy_mode IN ('monitor_only', 'alert_on_exit', 'block_execute')),
    enabled                 INTEGER NOT NULL DEFAULT 1,
    created_by_sid          TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    updated_at              TEXT NOT NULL,
    policy_hmac             TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS integrity_baselines (
    id                 TEXT PRIMARY KEY,
    component_name     TEXT NOT NULL UNIQUE,
    canonical_path     TEXT NOT NULL,
    expected_sha256    TEXT NOT NULL,
    signature_verified INTEGER NOT NULL DEFAULT 0,
    last_checked_at    TEXT,
    last_status        TEXT NOT NULL DEFAULT 'pending',
    row_hmac           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq_no        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id      TEXT NOT NULL UNIQUE,
    timestamp_utc TEXT NOT NULL,
    event_type    TEXT NOT NULL,
    severity      TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high', 'critical')),
    actor_sid     TEXT NOT NULL,
    actor_pid     INTEGER,
    target        TEXT NOT NULL,
    action        TEXT NOT NULL,
    result        TEXT NOT NULL CHECK (result IN ('success', 'denied', 'failed', 'alert')),
    error_code    TEXT,
    details_json  TEXT,
    prev_hash     TEXT NOT NULL,
    entry_hash    TEXT NOT NULL,
    entry_hmac    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_events_time ON audit_events(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_audit_events_type ON audit_events(event_type, severity);

CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    row_hmac   TEXT NOT NULL
);
