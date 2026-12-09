# NEXUS GUARD — Product Roadmap

## Version 1.0.0 (Current Target — Local-First User-Mode Protection)
- **NGService:** Hardened Windows Service running under isolated `NT SERVICE\NGService` Virtual Account with `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` and SCM recovery actions.
- **NG FileGuard:** Handle-based NTFS ACL protection (`Protect Delete & Rename`, `Protect Modify`, `Protect ACL Changes`, `Full Protection`, `Block Execute`), Dry-Run & Policy Preview, SDDL backup & transactional rollback, symlink/junction TOCTOU defense.
- **NG ProcessGuard:** Core service DACL protection, application process crash/termination tracking with offline Authenticode + SHA-256 identity recording, NTFS `FILE_EXECUTE` app blocking for Standard Users.
- **NG Auth:** Argon2id authentication, persistent exponential backoff rate limiting, operation-scoped short-lived HMAC tokens, ECDH P-256 + AES-256-GCM encrypted Named Pipe IPC, 256-bit Recovery Key, and Safe Mode offline recovery.
- **NG TamperGuard:** Event-driven monitoring (`ReadDirectoryChangesW`, `RegNotifyChangeKeyValue`, `NotifyServiceStatusChangeW`) and fail-safe integrity checks.
- **NG Audit:** SHA-256 hash-chained SQLite audit trail + bounded rolling file logs.
- **NGTray:** Native `.NET 10` WPF Fluent UI (Light/Dark themes, MVVM, 11 screens).
- **NGSetup:** WiX `v5.0.2` MSI installer with Windows compatibility checks, safe upgrade/repair, and dual-authorized uninstall.

## Future Versions (Explicitly Deferred Post-1.0)
- **v1.1:** Optional EV Code Signing & Microsoft Store/WinGet offline package distribution; localized Vietnamese/English UI switching.
- **v1.2:** Optional signed App Control for Business (WDAC) policy export assistant for Windows Pro/Enterprise (strictly opt-in, never auto-applied).
- **v2.0 (Research Only):** Evaluation of whether a Microsoft-signed WHQL Filesystem Minifilter Driver is ever justified if separating NTFS `Delete` from `Rename` or blocking elevated Admin tampering becomes a validated requirement.
