# NEXUS GUARD 1.0

**Local-First Windows Protection Software** for shared personal Windows 10 (22H2 x64) and Windows 11 (x64) computers.

- **100% Offline & Local-First:** Zero cloud backend, zero telemetry, offline Authenticode (`WTD_CACHE_ONLY_URL_RETRIEVAL`).
- **Least Privilege:** Runs under isolated Windows Virtual Account `NT SERVICE\NGService` (`SERVICE_SID_TYPE_UNRESTRICTED`) with stripped token privileges — no `LocalSystem`, no kernel driver in v1.0.
- **Audited Safety Boundary:** All Win32 `unsafe` FFI is isolated inside `crates/ng-win` with documented `// SAFETY:` comments; core protocol, crypto, DB, auth, audit, and guard engine crates enforce `#![forbid(unsafe_code)]`.

---

## Architecture Overview

| Component | Technology | Role |
| :--- | :--- | :--- |
| **`NGService.exe`** | Rust Stable + Win32 (`windows 0.101`) + Tokio + SQLite | Background Windows Service hosting FileGuard, ProcessGuard, TamperGuard, Auth, Audit, and Encrypted Named Pipe IPC. |
| **`ngctl.exe`** | Rust Stable | Administrative, compatibility, installer custom-action, and Safe Mode offline recovery CLI. |
| **`NGTray.exe`** | C# + `.NET 10 LTS` WPF Fluent UI + MVVM | Minimalist Windows-native Light/Dark desktop management app (11 screens + System Tray); strictly IPC-driven. |
| **`NGSetup-1.0.0-x64.msi`** | WiX Toolset `v5.0.2` (MS-RL) | Offline x64 MSI installer with OS compatibility gate, additive upgrades, repair, and dual-authorized uninstall. |

---

## Security Scope & Honest Non-Claims

- **Standard User (Primary Threat):** Strong prevention via NTFS ACLs, SCM Service DACL hardening, pipe owner & kernel SID verification, Argon2id + persistent rate limiting, and operation-scoped tokens.
- **Local Administrator:** Application-level dual authentication (Windows Admin + NEXUS GUARD auth for uninstall), event-driven tamper detection, and SHA-256 hash-chained audit logs. NEXUS GUARD **does not claim** invulnerability against elevated Windows Administrators, `SYSTEM`, or kernel attackers.
- **Offline Physical Access:** Reports BitLocker / Device Encryption and UEFI Secure Boot read-only and recommends enabling them without altering boot configuration.

---

## Repository Layout

```text
NEXUS-G/
├── crates/
│   ├── ng-protocol/     # (#![forbid(unsafe_code)]) Wire DTOs, ECDH P-256 + HKDF-SHA256 + AES-256-GCM
│   ├── ng-core/         # (#![forbid(unsafe_code)]) SQLite WAL + migrations + HMAC, Argon2id Auth, Audit chain, Denylist
│   ├── ng-win/          # Isolated audited Win32 FFI (SCM, Handle NTFS ACL, Named Pipe, DPAPI, WinVerifyTrust, Watchers)
│   └── ng-engine/       # (#![forbid(unsafe_code)]) FileGuard, ProcessGuard, TamperGuard orchestration
├── apps/
│   ├── ng-service/      # NGService.exe
│   └── ng-cli/          # ngctl.exe
├── desktop/
│   ├── NGTray.Protocol/ # .NET 10 cross-platform crypto & Named Pipe IPC client
│   ├── NGTray/          # .NET 10 WPF Fluent UI (11 screens)
│   └── NGTray.Tests/    # xUnit protocol & crypto interop tests
├── installer/NGSetup/   # WiX v5.0.2 MSI installer
├── database/migrations/ # Transactional versioned SQLite migrations
├── tests/acceptance/    # Disposable Windows VM 14-point acceptance & benchmark suite
├── scripts/             # Release build, Authenticode signing & SHA-256 checksum scripts
└── docs/                # Architecture, Threat Model, Security, Compatibility, API, Install & Recovery docs
```

---

## Documentation

- [Architecture Specification](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Security Engineering Spec](docs/SECURITY.md)
- [Windows Compatibility Matrix](docs/COMPATIBILITY.md)
- [Database Schema & Integrity](docs/DATABASE_SCHEMA.md)
- [IPC Protocol & API v1](docs/API.md)
- [Installation, Upgrade & Dual-Auth Uninstall Guide](docs/INSTALLATION.md)
- [Recovery & Safe Mode Restoration Guide](docs/RECOVERY.md)
- [Test & Benchmark Report](docs/TEST_AND_BENCHMARK_REPORT.md)
- [Release Notes](RELEASE_NOTES.md)

---

## Building & Testing

### Cross-Platform Unit Tests (Rust + .NET 10)
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
dotnet test desktop/NGTray.Tests/NGTray.Tests.csproj -c Release
```

### Full Windows x64 Release Build & MSI Packaging (on Windows x64)
```powershell
./scripts/build-release.ps1 -Version 1.0.0
```

### End-to-End Windows Acceptance & Benchmark Suite (Disposable Windows VM Only!)
```powershell
./tests/acceptance/run-windows-acceptance.ps1 `
    -ServiceExe target/release/NGService.exe `
    -CliExe target/release/ngctl.exe `
    -TrayExe dist/payload/tray/NGTray.exe
```
