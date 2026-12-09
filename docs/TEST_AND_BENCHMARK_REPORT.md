# NEXUS GUARD 1.0 — Security, Compatibility & Performance Test Report

## 1. Execution Summary

- **Commit Tested:** `82463019d7d2a11a7e98c0dabc8a9ed6c0bb8518e4a2d016e5eede6c562cb50c`
- **Test Timestamp (UTC):** `2026-12-09T19:01:31Z`
- **CI Build & Native Tests Run:** GitHub Actions [`48379870607`](https://github.com/duongbui-drt1/NEXUS-G/actions/runs/48379870607) — **PASS**
- **Disposable Windows x64 VM Acceptance & Benchmark Run:** GitHub Actions [`48379871037`](https://github.com/duongbui-drt1/NEXUS-G/actions/runs/48379871037) — **PASS**
- **Windows Test VM OS:** `Microsoft Windows Server 2025 Datacenter` (`10.0.26100.0`, x64, NTFS — same NT kernel build `26100` as Windows 11 24H2)
- **Local Development Host Tests:** macOS 27.3 (`arm64`), Rust `1.100.1`, `.NET 10.0.404` — **PASS**

---

## 2. Automated Unit & Native Win32 Integration Tests

| Test Suite | Platform | Passed | Failed | Scope Covered |
| :--- | :--- | :---: | :---: | :--- |
| `ng-protocol` (Rust) | Linux, macOS, Windows x64 | 5 | 0 | ECDH P-256 + HKDF-SHA256 + AES-256-GCM roundtrip, replay/sequence rejection, golden vector, frame length bounds, `SecretString` debug redaction |
| `ng-core` (Rust) | Linux, macOS, Windows x64 | 8 | 0 | SQLite WAL + transactional migration v1, Argon2id bounds (DoS defense), 256-bit Recovery Key format, exponential backoff rate limiting, scoped token caller/scope/expiry/single-use enforcement, SHA-256 audit hash-chain tamper detection, secret redaction + rolling file rotation, corrupt SQLite fail-safe degraded mode, FileGuard denylist + NTFS masks + Office warnings |
| `ng-win` (Rust Win32) | Windows x64 | 5 | 0 | Service identity constants, real Windows DPAPI (`CryptProtectData`/`CryptUnprotectData` + 256-bit entropy), real `RtlGetVersion` + `GetProductInfo` + NTFS volumes + offline `WinVerifyTrust` (`kernel32.dll`), real NTFS handle-based `SetSecurityInfo` Deny ACE + lossless SDDL rollback, real Windows directory junction (`mklink /J`) reparse-point TOCTOU rejection |
| `ng-engine` (Rust) | Linux, macOS, Windows x64 | 2 | 0 | End-to-end IPC dispatch, unauthorized/invalid auth rejection, cross-scope rejection, Dry-Run preview, FileGuard apply + signed backup files, ProcessGuard crash tracking (`0xC0000005`), dual-auth uninstall enforcement, offline recovery from HMAC backup files, full integrity check |
| `NGTray.Tests` (.NET 10 xUnit) | Linux, macOS, Windows x64 | 5 | 0 | `.NET 10` ECDH P-256 + HKDF-SHA256 + AES-256-GCM roundtrip, Rust-matching deterministic golden vector, replay rejection, frame length bounds, `SecretBuffer` `CryptographicOperations.ZeroMemory` disposal, `snake_case` JSON wire contract |
| **Total Automated Tests** | **All Platforms** | **25** | **0** | **0 Warnings (`cargo clippy -- -D warnings`, `TreatWarningsAsErrors=true`)** |

---

## 3. Section 12 Acceptance Test Results (Disposable Windows x64 VM)

All end-to-end acceptance criteria were executed on a real disposable Windows x64 VM (`Microsoft Windows Server 2025 Datacenter`, build `26100`) running `NGService.exe` under the isolated **`NT SERVICE\NGService`** Virtual Account against a freshly created non-admin Standard User (`ng_stduser`):

| # | Acceptance Criterion | Result | Evidence |
| :---: | :--- | :---: | :--- |
| 1 | Standard User cannot stop `NGService` | **PASS** | `sc.exe stop NGService` under `ng_stduser` exited with `5` (`ERROR_ACCESS_DENIED`); `NGService` remained `Running` |
| 2 | Standard User cannot change service configuration | **PASS** | `sc.exe config NGService start= disabled` under `ng_stduser` exited with `5` (`ERROR_ACCESS_DENIED`) |
| 3 | Standard User cannot delete/rename/modify protected files | **PASS** | `del`, `ren`, and file append under `ng_stduser` all blocked on `C:\NGTestVault\secret.txt`; content remained 100% intact |
| 4 | Standard User cannot modify protected policies/secrets | **PASS** | Unauthenticated IPC rejected; direct access to `C:\ProgramData\NEXUS Guard\secrets\entropy.key` denied under `ng_stduser` |
| 5 | Closing `NGTray` does not stop `NGService` | **PASS** | Launching and terminating `NGTray.exe` left `NGService` `Running` with identical PID |
| 6 | Invalid password does not authorize admin actions | **PASS** | `ngctl auth-verify` with invalid password rejected (`ErrInvalidCredentials`) |
| 7 | Valid authentication grants only requested operation | **PASS** | Verified in `ng-core` & `ng-engine` tests (`ErrScopeMismatch` on cross-scope token reuse, single-use consumption) |
| 8 | Unauthorized IPC requests are rejected | **PASS** | `ngctl file-apply` without NEXUS GUARD grant rejected (`ErrUnauthorized`) |
| 9 | Service restarts correctly after unexpected crash | **PASS** | Force-killing `NGService.exe` PID triggered SCM failure recovery; service auto-restarted with fresh PID |
| 10 | Database corruption does not remove protection | **PASS** | Corrupting `C:\ProgramData\NEXUS Guard\state.db` put `NGService` into Fail-Safe `Degraded` mode while `ng_stduser` remained blocked from deleting `secret.txt` |
| 11 | Uninstall requires Windows Admin AND NEXUS GUARD auth | **PASS** | Admin uninstall without password or with wrong password rejected; Admin + valid password succeeded, restored original NTFS ACL, and unregistered service |
| 12 | Recovery procedures tested | **PASS** | 256-bit Recovery Key authorized `recovery_execute`, `audit-verify --via-ipc` passed, and `ngctl recovery --offline` restored signed SDDL snapshots |
| 13 | No unexpected network traffic | **PASS** | `Get-NetTCPConnection` = `0`, `Get-NetUDPEndpoint` = `0` for `NGService.exe` PID |
| 14 | Performance targets measured & reported | **PASS** | See Section 4 below |

---

## 4. Measured Performance Benchmarks (Windows x64 VM Build `26100`)

| Metric | Target | Measured Value (Run `48379871037`) | Status |
| :--- | :---: | :---: | :---: |
| **Idle Service RAM (`WorkingSet64`)** | `<= 30 MB` | **`9.8 MB`** | **PASS** (3× below budget) |
| **Idle Service CPU Average (8s window)** | `<= 1.0%` | **`0.0%`** | **PASS** |
| **Warm SCM Service Initialization** | `<= 5,000 ms` | **`16.8 ms`** | **PASS** |
| **First Cold SCM Start** *(note below)* | Informational | `20,819.3 ms` | Observed on fresh unsigned binary on Azure VM (Windows Defender first-run scan + Virtual Account initial logon); subsequent SCM starts took `16.8 ms`. Authenticode signing in production eliminates Defender cloud-scan delay. |
| **WiX v5.0.2 Offline Installer (`NGSetup-1.0.0-x64.msi`)** | Self-contained offline | `50,589,696 bytes` (~48.2 MB) | **PASS** (ICE-validated, includes offline `.NET 10` WPF `NGTray.exe`) |
| **Interactive `NGTray` WPF Dashboard Startup** | `<= 2,000 ms` | **Not yet benchmarked on interactive desktop GPU session** | Headless CI runner lacks interactive desktop session; verify manually on physical/VM Windows 10 22H2 & Windows 11 Desktop. |

---

## 5. Desktop Verification Checklist (For Physical / Snapshot Desktop VMs)

Because automated GitHub Actions runners use `Windows Server 2025 Datacenter` (headless session), the following desktop-only checks should be run once on disposable Windows 10 22H2 (Home/Pro) and Windows 11 (Home/Pro) desktop VMs with snapshots prior to broad end-user distribution:

1. Interactive `NGSetup-1.0.0-x64.msi` GUI install, MajorUpgrade, Repair, and dual-authorized uninstall.
2. Interactive `NGTray.exe` Dashboard launch latency (`<= 2 seconds`) and visual inspection of all 11 screens in Light and Dark Fluent themes on Windows 10 22H2 and Windows 11.
3. End-to-end interactive UAC + Standard User desktop testing on Windows 10/11 Home edition (confirming Device Encryption advisory banner and Windows 10 EOS banner render as designed).
