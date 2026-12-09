# NEXUS GUARD 1.0.0 — Release Notes

**Release Version:** `1.0.0`
**Target Platforms:** Windows 11 x64 (Primary), Windows 10 x64 22H2 (Compatibility Layer) — Home, Pro, Enterprise, Education
**Distribution Model:** Local-first, 100% Offline, No Cloud Dependency, No Kernel Driver

---

## Highlights

- **NGService (`NGService.exe`):** Native Rust Windows Service running under an isolated Virtual Account (`NT SERVICE\NGService`, `SERVICE_SID_TYPE_UNRESTRICTED`) with `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`, automatic SCM crash restart (`1s -> 5s -> 15s`), and hardened Service Object DACL preventing Standard Users from stopping or reconfiguring the service.
- **NG FileGuard:** Handle-based NTFS ACL protection (`CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` + `SetSecurityInfo`) defeating symlink/junction TOCTOU attacks, hardcoded critical OS denylist, Dry-Run & Policy Preview with transparent NTFS Delete/Rename coupling & Office save advisories, transactional SDDL backup & lossless rollback.
- **NG ProcessGuard:** Core service hardening plus user-mode application monitoring (crash/unexpected exit detection, SHA-256 & offline `WinVerifyTrust` identity recording) and NTFS `FILE_EXECUTE` execution control for Standard Users across all Windows editions.
- **NG Auth & Encrypted IPC:** Argon2id password & 256-bit Recovery Key hashing with strict verification parameter bounds, persistent exponential backoff rate limiting, ephemeral ECDH NIST P-256 + HKDF-SHA256 + AES-256-GCM Named Pipe encryption (zero plaintext password transfer), pipe owner SID verification, kernel `ImpersonateNamedPipeClient`, and operation-scoped HMAC tokens.
- **NG TamperGuard & NG Audit:** Event-driven `ReadDirectoryChangesW` + `RegNotifyChangeKeyValue` monitoring, fail-safe DB corruption handling (never drops active NTFS protection), SHA-256 hash-chained + HMAC-signed SQLite audit log, and bounded 25 MB rolling file logs with automatic secret redaction.
- **NGTray (`NGTray.exe`):** Native `.NET 10 LTS` WPF Fluent UI (Light/Dark/System themes, MVVM, System Tray) with 11 functional screens communicating strictly over authenticated IPC.
- **NGSetup (`NGSetup-1.0.0-x64.msi`):** WiX Toolset v5.0.2 MSI with OS compatibility gate, additive upgrade/repair, rollback, and dual-authorized uninstall (Windows Admin UAC + NEXUS GUARD auth).

---

## Honest Security Boundaries

- Primary enforcement defends strongly against **Standard Users**.
- Against **Local Administrators**, NEXUS GUARD enforces application-level dual authentication, tamper detection, and auditable accountability, without claiming absolute invulnerability against elevated OS Administrators, `SYSTEM`, or Kernel attackers.
- Against **offline physical access**, NEXUS GUARD detects and recommends BitLocker / Device Encryption and UEFI Secure Boot read-only without modifying boot configuration.
