# NEXUS GUARD 1.0 — Threat Model

## 1. Security Scope & Honesty Statement

**NEXUS GUARD 1.0** is engineered to provide strong local protection on shared personal Windows PCs, with its **primary security boundary defending against Standard Users** while providing **application-level administrative gating, tamper detection, and auditable accountability against Local Administrators**.

> **Explicit Non-Claims:** NEXUS GUARD 1.0 does **not** claim to be invulnerable against Local Administrators with full OS elevation, `NT AUTHORITY\SYSTEM`, kernel-level attackers, or attackers with unrestricted offline physical access. It deliberately avoids kernel drivers, hidden persistence, or disabling Windows recovery tooling so Windows stability and owner sovereignty are never compromised.

---

## 2. Adversary Profiles

| ID | Adversary Class | Capabilities | Security Objective in v1.0 |
| :---: | :--- | :--- | :--- |
| **A1** | **Standard User** (primary threat) | Local interactive Windows logon without Administrator group membership; can run arbitrary user-mode binaries, PowerShell, scripts, symlinks (if Developer Mode enabled), and attempt IPC calls. | **Strong Prevention:** Cannot stop/reconfigure `NGService`, cannot delete/rename/modify/change ACLs of protected files, cannot launch blocked executables, cannot modify policies/DB/logs, cannot impersonate `NGService` pipe, cannot brute-force admin password. |
| **A2** | **Local Administrator** | Elevated UAC token (`BUILTIN\Administrators`), can take ownership (`SeTakeOwnershipPrivilege`), stop/delete services via raw SCM/registry, kill user-mode processes. | **Controlled Admin Gate + Detection & Audit:** Normal management/uninstall via `NGTray` and `NGSetup` requires NEXUS GUARD authentication in addition to Windows elevation. Out-of-band tampering (ACL edits, service registry edits, DB tampering, binary modification, unexpected service stop/crash) is detected by `TamperGuard` and recorded in hash-chained audit logs. |
| **A3** | **SYSTEM (`NT AUTHORITY\SYSTEM`)** | Unrestricted user-mode OS authority. | **Out of prevention boundary.** TamperGuard detects post-hoc artifacts (file/DB hash mismatch, broken audit hash chain) when service restarts. |
| **A4** | **Kernel-Level Attacker** | Arbitrary kernel code execution / malicious driver / BYOVD. | **Out of scope for v1.0** (no kernel driver / PPL in v1.0). Mitigated at OS level via Secure Boot, HVCI, and Driver Blocklist (reported in System Compatibility). |
| **A5** | **Offline Physical Access Attacker** | Boots live USB / WinRE / pulls NVMe drive to bypass Windows ACLs directly on raw NTFS volume. | **Out of user-mode prevention boundary.** NEXUS GUARD reports BitLocker / Device Encryption and Secure Boot status read-only and recommends enabling them. Never alters boot configuration. |

---

## 3. STRIDE Analysis & Mitigations

### 3.1 Spoofing
- **T-S1: Named Pipe Squatting (MITM)** — A Standard User creates `\\.\pipe\NexusGuard.Ipc.v1` before `NGService` starts to capture admin passwords from `NGTray`.
  - *Mitigation:* `NGService` creates the pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE`. `NGTray` inspects the pipe kernel object owner (`GetSecurityInfo(OWNER_SECURITY_INFORMATION)`) and aborts immediately unless the owner matches `NT SERVICE\NGService` (or explicit dev SID in test mode).
- **T-S2: IPC Caller Identity Spoofing** — A rogue process sends forged SID/PID fields in JSON payloads.
  - *Mitigation:* `NGService` ignores any client-claimed identity; it derives caller SID, elevation state, and Administrator membership solely from the kernel via `ImpersonateNamedPipeClient` (`SecurityIdentification`) + `OpenThreadToken` + `GetNamedPipeClientProcessId` + `QueryFullProcessImageNameW`.

### 3.2 Tampering
- **T-T1: Symlink / Junction TOCTOU Attack on FileGuard** — An attacker swaps a targeted file/folder with a junction pointing to `C:\Windows\System32` between validation and ACL update.
  - *Mitigation:* `ng-win` opens targets exclusively with `CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, ...)`, rejects reparse points (`FILE_ATTRIBUTE_REPARSE_POINT`), verifies canonical volume path (`GetFinalPathNameByHandleW`), checks NTFS filesystem, enforces critical system-path denylist, and applies DACLs strictly by handle via `SetSecurityInfo`.
- **T-T2: Direct Modification of `state.db`, Config, or Binaries** — Tampering with policies or wiping credentials.
  - *Mitigation:* `C:\ProgramData\NEXUS Guard\` and `C:\Program Files\NEXUS Guard\` have protected NTFS DACLs restricting write access from Standard Users. Policies carry HMAC-SHA256 signatures keyed by DPAPI-protected master key; binaries are checked against SHA-256 baselines and offline Authenticode; `TamperGuard` monitors install/data dirs via `ReadDirectoryChangesW` and service registry via `RegNotifyChangeKeyValue`.
- **T-T3: Database Corruption to Force Protection Bypass** — Corrupting `state.db` hoping `NGService` resets or unlocks files.
  - *Mitigation:* Fail-Safe invariant — corrupted DB transitions `NGService` into `Degraded/TamperAlert` mode while leaving all active NTFS ACLs untouched.

### 3.3 Repudiation
- **T-R1: Silent Audit Log Deletion / Row Alteration** — Removing evidence of failed logins or unauthorized tamper attempts.
  - *Mitigation:* Every row in `audit_events` includes `seq_no`, `prev_hash`, `entry_hash = SHA256(prev_hash || canonical_payload)`, and `entry_hmac = HMAC-SHA256(audit_key, entry_hash)`. `ngctl audit-verify` and `TamperGuard` validate unbroken sequence & signatures. Critical events also mirror to bounded rolling log files and Windows Application Event Log.

### 3.4 Information Disclosure
- **T-I1: Plaintext Password Capture in Pipe Buffers / Memory / Logs**
  - *Mitigation:* Passwords travel exclusively inside an ephemeral ECDH P-256 + HKDF-SHA256 + AES-256-GCM encrypted IPC channel. Memory buffers are cleared via `zeroize` (Rust) and `CryptographicOperations.ZeroMemory` (.NET). Audit & tracing filters strictly redact secrets.
- **T-I2: DPAPI Machine-Scope Decryption by Standard Users**
  - *Mitigation:* `CryptProtectData(CRYPTPROTECT_LOCAL_MACHINE)` is bound with a 256-bit random application entropy stored in `C:\ProgramData\NEXUS Guard\secrets\entropy.key` whose protected DACL grants read access strictly to `NT SERVICE\NGService` and `SYSTEM`.
- **T-I3: Offline Network Leakage**
  - *Mitigation:* `WinVerifyTrust` sets `WTD_CACHE_ONLY_URL_RETRIEVAL`; no HTTP clients, telemetry SDKs, or cloud endpoints exist anywhere in the codebase.

### 3.5 Denial of Service
- **T-D1: Password Brute-Force & Argon2id CPU/RAM Exhaustion**
  - *Mitigation:* Persistent exponential backoff rate limiting (5 failures -> 15s, 30s, 60s, 300s cooldown persisted in SQLite), bounded Argon2id verification parameters (`m_cost <= 131072 KiB`, `t_cost <= 6`, `p_cost <= 4`), and single-flight concurrency cap on verification tasks.
- **T-D2: Self-Lockout / Unrecoverable OS Instability**
  - *Mitigation:* Hardcoded system-path denylist (`C:\Windows`, `C:\Program Files`, drive roots, system profiles), mandatory Dry-Run preview, SDDL rollback backups, 256-bit Recovery Key, and Safe Mode `ngctl recovery --offline`.
- **T-D3: Audit Disk Fill**
  - *Mitigation:* Bounded rolling file logs (max 5 files × 5 MB = 25 MB) and SQLite audit retention pruning (preserving chain anchor checkpoint).

### 3.6 Elevation of Privilege
- **T-E1: Compromised `NGService` Abuse**
  - *Mitigation:* Runs under isolated `NT SERVICE\NGService` Virtual Account (`SERVICE_SID_TYPE_UNRESTRICTED`), NOT `LocalSystem` and NOT modified shared `LocalService`. `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` strips `SeTcbPrivilege`, `SeLoadDriverPrivilege`, `SeCreateTokenPrivilege`, `SeAssignPrimaryTokenPrivilege`, and `SeImpersonatePrivilege`. `SeRestorePrivilege`/`SeBackupPrivilege` are disabled when idle and enabled only inside scoped RAII guards.
- **T-E2: Token Replay Across Operations**
  - *Mitigation:* Short-lived HMAC-signed authorization tokens are bound to exact `OperationScope`, `CallerSID`, `CallerPID`, expiry timestamp, and single-use nonce for destructive/admin scopes (`UninstallAuthorize`, `FileProtectRemove`, `ChangePassword`, `RecoveryExecute`).
