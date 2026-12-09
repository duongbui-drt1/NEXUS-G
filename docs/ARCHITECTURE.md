# NEXUS GUARD 1.0 — System Architecture

## 1. Architectural Overview

**NEXUS GUARD 1.0** is a local-first, offline Windows security system designed to protect personal Windows 10 (22H2 x64) and Windows 11 (x64) computers shared with other users. It operates strictly in user mode using native Windows security primitives (Service Control Manager hardening, NTFS ACLs, Named Pipes with token identification, DPAPI, offline Authenticode verification, and SQLite transactional state) with **zero cloud dependency**, **zero telemetry**, and **no kernel driver** in version 1.0.

### Core Design Principles

1. **Security by Design:** Explicit threat boundaries, defense-in-depth across IPC, filesystem, service control, and local persistence.
2. **Least Privilege:** `NGService` executes under an isolated Windows Virtual Account (`NT SERVICE\NGService`, `SERVICE_SID_TYPE_UNRESTRICTED`) with `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` stripping unnecessary token privileges. Privileged Win32 token adjustments (`SeRestorePrivilege`, `SeBackupPrivilege`) are enabled only transiently within RAII guards during scoped ACL operations.
3. **Fail Safe:** Database corruption, service crashes, or UI termination never remove existing NTFS protection policies.
4. **Local First & Offline:** All cryptographic checks (`WinVerifyTrust` with `WTD_CACHE_ONLY_URL_RETRIEVAL`), authentication (Argon2id), policy evaluation, and audit logging execute strictly locally with zero outbound network traffic.
5. **Auditable `unsafe` Boundary:** All Win32 FFI `unsafe` code is isolated inside a single crate (`crates/ng-win`) behind safe, mockable traits. All core security, protocol, and guard orchestration crates (`ng-protocol`, `ng-core`, `ng-engine`) enforce `#![forbid(unsafe_code)]`.

---

## 2. System Topology

```mermaid
flowchart TD
    subgraph InteractiveSession["Interactive User Session (Standard User / Admin)"]
        TRAY["NGTray.exe\n(.NET 10 WPF Fluent MVVM)"]
        CTL["ngctl.exe\n(Admin, Diagnostics & Recovery CLI)"]
        MSI["NGSetup.msi\n(WiX v5.0.2 Installer)"]
    end

    subgraph IPC["Authenticated Local IPC (\\.\pipe\NexusGuard.Ipc.v1)"]
        PIPE["Owner SID Check (NT SERVICE\\NGService)\nImpersonateNamedPipeClient (SecurityIdentification)\nECDH P-256 + HKDF-SHA256 + AES-256-GCM\nOperation-Scoped HMAC Tokens"]
    end

    subgraph ServiceSession["Session 0 — NT SERVICE\\NGService (Virtual Account)"]
        SVC["NGService.exe (Rust Tokio Runtime)"]
        AUTH["NG Auth\n(Argon2id + Persistent Rate Limit + Scoped Grants)"]
        FG["NG FileGuard\n(Handle-based SetSecurityInfo + Dry-Run + SDDL Rollback)"]
        PG["NG ProcessGuard\n(SCM DACL + Failure Actions + App Tracker + Exec ACL)"]
        TG["NG TamperGuard\n(Event-driven Dir/Reg/SCM Watch + Integrity Check)"]
        AUD["NG Audit\n(SHA-256 Hash-Chained SQLite + Rolling File Log)"]
        WIN["ng-win\n(Isolated Audited Win32 FFI)"]
    end

    subgraph DataDir["Protected Local Data (C:\\ProgramData\\NEXUS Guard\\)"]
        DB["state.db (SQLite WAL + HMAC Integrity)"]
        BAK["acl-backups/ (Signed SDDL Snapshots)"]
        SEC["secrets/entropy.key (ACL: NGService + SYSTEM)"]
        LOGS["logs/ (Bounded Rolling Logs <= 25 MB)"]
    end

    TRAY <--> PIPE
    CTL <--> PIPE
    MSI -. "Install / Repair / Dual-Auth Uninstall" .-> CTL
    PIPE <--> SVC
    SVC --> AUTH
    SVC --> FG
    SVC --> PG
    SVC --> TG
    SVC --> AUD
    FG --> WIN
    PG --> WIN
    TG --> WIN
    AUTH --> DB
    AUTH --> SEC
    FG --> BAK
    AUD --> DB
    AUD --> LOGS
```

---

## 3. Component Breakdown

### 3.1 `NGService` (`apps/ng-service`)
- Native Rust Windows Service communicating with Windows Service Control Manager (`StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`).
- Independent from `NGTray`; closing or killing `NGTray` has zero effect on `NGService`.
- Hosts the async Named Pipe IPC server, `NG Auth`, `NG FileGuard`, `NG ProcessGuard`, `NG TamperGuard`, and `NG Audit`.
- Supports `--console` mode for isolated local development and automated integration tests without modifying host SCM.

### 3.2 `ngctl` (`apps/ng-cli`)
- Native Rust CLI companion invoked by `NGSetup` custom actions, administrators, and emergency recovery workflows:
  - `compat`: OS/edition/architecture/BitLocker/Secure Boot/NTFS capability report.
  - `init`: First-run administrator password & 256-bit Recovery Key initialization.
  - `status`: Service, guard module, and integrity status query via secure IPC.
  - `service install | harden | uninstall-authorize | uninstall`: Service lifecycle management with dual Windows Admin + NEXUS GUARD authorization enforcement.
  - `recovery --key | --offline`: Guided password reset and Safe Mode ACL restoration from signed SDDL backups.
  - `audit-verify`: Verifies SQLite audit hash-chain & HMAC integrity.

### 3.3 Workspace Crate Responsibilities

| Crate | `unsafe_code` Policy | Responsibilities |
| :--- | :---: | :--- |
| `crates/ng-protocol` | `#![forbid(unsafe_code)]` | IPC v1 JSON message envelopes, operation scopes, error codes, ECDH P-256 + HKDF-SHA256 + AES-256-GCM session crypto, length-prefixed framing. |
| `crates/ng-core` | `#![forbid(unsafe_code)]` | Domain models, SQLite storage + schema migrations + HMAC/integrity checks, Argon2id Auth + persistent rate limiting + scoped tokens, SHA-256 hash-chained Audit + bounded log rotation, FileGuard policy validation/denylist/dry-run planner. |
| `crates/ng-win` | Audited `unsafe` with `// SAFETY:` | All Win32 API calls: SCM service control & DACL hardening, handle-based NTFS ACL (`CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT)` + `SetSecurityInfo`), Named Pipe server (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `ImpersonateNamedPipeClient`), DPAPI + ACL entropy store, offline `WinVerifyTrust`, OS/Edition/BitLocker/Secure Boot detection, process tracking & event-driven watchers (`ReadDirectoryChangesW`, `RegNotifyChangeKeyValue`, `NotifyServiceStatusChangeW`). |
| `crates/ng-engine` | `#![forbid(unsafe_code)]` | Orchestrates `FileGuard`, `ProcessGuard`, `TamperGuard`, and IPC command dispatch over `ng-core` and `ng-win` traits. Fully unit-testable via deterministic mocks on non-Windows hosts and integration-tested on real Windows. |

### 3.4 `NGTray` (`desktop/NGTray`, `desktop/NGTray.Protocol`)
- `.NET 10 LTS` (`net10.0-windows`) WPF desktop client using native WPF Fluent Theme (`ThemeMode="System"`, Light/Dark switching) and `CommunityToolkit.Mvvm`.
- Runs in the interactive user session with Standard User privileges (never requires elevation for viewing status; never touches NTFS ACLs or `state.db` directly).
- All sensitive operations execute exclusively over the authenticated encrypted Named Pipe (`NGTray.Protocol`) using operation-scoped grants.
- Password inputs are extracted into pinned UTF-8 byte buffers and cleared immediately via `CryptographicOperations.ZeroMemory`.

### 3.5 `NGSetup` (`installer/NGSetup`)
- WiX Toolset `v5.0.2` (MS-RL) x64 per-machine MSI installer.
- Enforces x64 and Windows 10 22H2+ / Windows 11 launch conditions.
- Creates protected installation (`C:\Program Files\NEXUS Guard\`) and data (`C:\ProgramData\NEXUS Guard\`) directories, configures `NT SERVICE\NGService`, runs post-install integrity verification, supports additive MajorUpgrade/Repair, and requires **dual authorization** (Windows Administrator UAC + NEXUS GUARD admin auth or Recovery Key) for uninstall.

---

## 4. Data & Control Flow Invariants

1. **No Direct UI Enforcement:** `NGTray` cannot modify ACLs, policies, service descriptors, or SQLite directly; filesystem DACLs on `C:\ProgramData\NEXUS Guard\` deny write/read access to Standard Users.
2. **Operation-Scoped Authorization:** Every mutating IPC operation declares an explicit `OperationScope`. An authorization token granted for `FileProtectApply` is cryptographically bound to `(caller_sid, caller_pid, scope, nonce, expires_at)` and rejected if presented for any other scope (e.g., `UninstallAuthorize` or `FileProtectRemove`).
3. **Transactional ACL Safety:** Every FileGuard ACL mutation runs `Preflight -> DryRun Plan -> Persist Original SDDL Snapshot (DB + HMAC file) -> Apply via Handle -> Verify -> Audit`, with automatic rollback on partial directory failure.
4. **Fail-Safe Integrity:** If `TamperGuard` detects database corruption, policy HMAC mismatch, or unexpected binary modification, `NGService` enters `Degraded/TamperAlert` state without removing active NTFS ACL protections.
