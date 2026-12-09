# NEXUS GUARD 1.0 — Database Schema & Integrity Specification

## 1. Engine & Storage Configuration

- **Engine:** Embedded SQLite (`rusqlite 0.43.0` with `bundled` SQLite, zero external DLL dependencies).
- **Production Path:** `C:\ProgramData\NEXUS Guard\state.db` (DACL: `NT SERVICE\NGService` & `SYSTEM` Full Control, `BUILTIN\Administrators` Read/Control, `Users`/`Authenticated Users` denied).
- **Local Development Sandbox Path (Untracked):** `.local-sandbox/nexus_guard_sandbox.db` (strictly excluded via `.gitignore`). Automated tests & migration drills always use uniquely named ephemeral temporary SQLite files (`ng_ephemeral_<uuid>.db`) and clean up only those ephemeral files.
- **SQLite Pragmas (applied on every open):**
  ```sql
  PRAGMA journal_mode = WAL;
  PRAGMA synchronous = FULL;
  PRAGMA foreign_keys = ON;
  PRAGMA busy_timeout = 5000;
  PRAGMA temp_store = MEMORY;
  PRAGMA secure_delete = ON;
  ```

---

## 2. Schema Versioning & Transactional Migrations

- Migrations live in `database/migrations/` and are embedded at compile time into `crates/ng-core`.
- Each migration executes inside an `IMMEDIATE` SQLite transaction and records its version, description, SHA-256 checksum, and UTC timestamp in `schema_migrations`.
- Upgrades are strictly **additive and non-destructive** — existing credentials, policies, ACL backups, and audit records are always preserved in place.

---

## 3. Version 1 Relational Schema (`0001_initial.sql`)

### 3.1 `schema_migrations`
Tracks applied schema versions.
- `version INTEGER PRIMARY KEY`
- `name TEXT NOT NULL`
- `checksum_sha256 TEXT NOT NULL`
- `applied_at TEXT NOT NULL`

### 3.2 `admin_credentials`
Stores Argon2id password & recovery key hashes (singleton row `id = 1`).
- `id INTEGER PRIMARY KEY CHECK (id = 1)`
- `password_phc TEXT NOT NULL` (Argon2id PHC string with unique salt)
- `recovery_key_phc TEXT NOT NULL` (Argon2id PHC string of 256-bit recovery key)
- `failed_attempts INTEGER NOT NULL DEFAULT 0`
- `locked_until_utc TEXT` (ISO-8601 UTC timestamp for persistent exponential backoff)
- `password_updated_at TEXT NOT NULL`
- `created_at TEXT NOT NULL`
- `row_hmac TEXT NOT NULL` (HMAC-SHA256 over canonical credential fields)

### 3.3 `protected_paths`
FileGuard protection policies.
- `id TEXT PRIMARY KEY` (UUID v4)
- `canonical_path TEXT NOT NULL UNIQUE`
- `display_path TEXT NOT NULL`
- `target_kind TEXT NOT NULL CHECK (target_kind IN ('file', 'directory'))`
- `mode TEXT NOT NULL CHECK (mode IN ('protect_delete_rename', 'protect_modify', 'protect_acl', 'full_protection', 'block_execute'))`
- `recursive INTEGER NOT NULL DEFAULT 1`
- `protect_parent_delete_child INTEGER NOT NULL DEFAULT 0`
- `enabled INTEGER NOT NULL DEFAULT 1`
- `status TEXT NOT NULL CHECK (status IN ('active', 'degraded', 'rolled_back', 'error'))`
- `applied_sddl_sha256 TEXT`
- `created_by_sid TEXT NOT NULL`
- `created_at TEXT NOT NULL`
- `updated_at TEXT NOT NULL`
- `policy_hmac TEXT NOT NULL`

### 3.4 `acl_backups`
Original NTFS security descriptor snapshots before FileGuard modifications.
- `id TEXT PRIMARY KEY` (UUID v4)
- `policy_id TEXT NOT NULL REFERENCES protected_paths(id) ON DELETE RESTRICT`
- `object_path TEXT NOT NULL`
- `is_parent_dir INTEGER NOT NULL DEFAULT 0`
- `original_owner_sid TEXT NOT NULL`
- `original_dacl_sddl TEXT NOT NULL`
- `dacl_protected INTEGER NOT NULL`
- `snapshot_sha256 TEXT NOT NULL`
- `backup_file_path TEXT`
- `captured_at TEXT NOT NULL`
- `restored_at TEXT`
- `row_hmac TEXT NOT NULL`

### 3.5 `protected_apps`
ProcessGuard application monitoring and execution control policies.
- `id TEXT PRIMARY KEY` (UUID v4)
- `display_name TEXT NOT NULL`
- `canonical_exe_path TEXT NOT NULL UNIQUE`
- `expected_sha256 TEXT`
- `require_valid_signature INTEGER NOT NULL DEFAULT 0`
- `policy_mode TEXT NOT NULL CHECK (policy_mode IN ('monitor_only', 'alert_on_exit', 'block_execute'))`
- `enabled INTEGER NOT NULL DEFAULT 1`
- `created_by_sid TEXT NOT NULL`
- `created_at TEXT NOT NULL`
- `updated_at TEXT NOT NULL`
- `policy_hmac TEXT NOT NULL`

### 3.6 `integrity_baselines`
Expected SHA-256 digests for `NGService.exe`, `ngctl.exe`, `NGTray.exe`, and critical config files.
- `id TEXT PRIMARY KEY`
- `component_name TEXT NOT NULL UNIQUE`
- `canonical_path TEXT NOT NULL`
- `expected_sha256 TEXT NOT NULL`
- `signature_verified INTEGER NOT NULL DEFAULT 0`
- `last_checked_at TEXT`
- `last_status TEXT NOT NULL DEFAULT 'pending'`
- `row_hmac TEXT NOT NULL`

### 3.7 `audit_events`
Append-only hash-chained security audit trail.
- `seq_no INTEGER PRIMARY KEY AUTOINCREMENT`
- `event_id TEXT NOT NULL UNIQUE`
- `timestamp_utc TEXT NOT NULL`
- `event_type TEXT NOT NULL`
- `severity TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'high', 'critical'))`
- `actor_sid TEXT NOT NULL`
- `actor_pid INTEGER`
- `target TEXT NOT NULL`
- `action TEXT NOT NULL`
- `result TEXT NOT NULL CHECK (result IN ('success', 'denied', 'failed', 'alert'))`
- `error_code TEXT`
- `details_json TEXT` (sanitized; never contains secrets/passwords/tokens)
- `prev_hash TEXT NOT NULL`
- `entry_hash TEXT NOT NULL` (`SHA-256(seq_no || prev_hash || canonical_fields)`)
- `entry_hmac TEXT NOT NULL` (`HMAC-SHA256(master_integrity_key, entry_hash)`)

### 3.8 `settings`
Non-sensitive operational preferences (`theme`, `integrity_interval_secs`, `alert_enabled`, `max_audit_rows`, etc.).
- `key TEXT PRIMARY KEY`
- `value_json TEXT NOT NULL`
- `updated_at TEXT NOT NULL`
- `row_hmac TEXT NOT NULL`

---

## 4. Integrity Validation & Fail-Safe Corruption Behavior

1. On startup and every `TamperGuard` integrity check cycle:
   - Execute `PRAGMA integrity_check;` (must return `"ok"`).
   - Verify `row_hmac` on `admin_credentials`, `protected_paths`, `acl_backups`, `protected_apps`, and `integrity_baselines`.
   - Verify unbroken `audit_events` hash-chain and `entry_hmac` from genesis anchor `"GENESIS"` (or last retention checkpoint).
2. **Fail-Safe Invariant:** If SQLite returns corruption (`SQLITE_CORRUPT`) or HMAC verification fails:
   - `NGService` **NEVER** removes or rolls back active NTFS ACLs automatically.
   - `NGService` marks service health as `Degraded (Database Integrity Alert)`, records a `CRITICAL` event into the rolling local file log, blocks unauthenticated policy edits, and surfaces the Recovery workflow to the administrator.
