# NEXUS GUARD 1.0 — Security Engineering Specification

## 1. Service Account & Privilege Hardening

`NGService` is installed as a Windows Virtual Account:

- **Account Name:** `NT SERVICE\NGService`
- **Service SID Type:** `SERVICE_SID_TYPE_UNRESTRICTED` (`S-1-5-80-...`)
- **Required Privileges (`SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`):**
  - `SeChangeNotifyPrivilege` (standard directory traversal)
  - `SeBackupPrivilege` (read original NTFS security descriptors across user profiles; disabled at rest, enabled transiently via RAII guard)
  - `SeRestorePrivilege` (apply/restore NTFS DACLs via handle + `FILE_FLAG_BACKUP_SEMANTICS`; disabled at rest, enabled transiently via RAII guard)
- **Explicitly Excluded Privileges:** `SeTcbPrivilege`, `SeLoadDriverPrivilege`, `SeCreateTokenPrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeImpersonatePrivilege`.
- **Service Object DACL (`SetServiceObjectSecurity`):**
  - `NT AUTHORITY\SYSTEM`: `SERVICE_ALL_ACCESS`
  - `BUILTIN\Administrators`: `SERVICE_ALL_ACCESS` (so Windows OS maintenance/Safe Mode recovery remains possible; normal UI/uninstall flows still enforce NEXUS GUARD auth)
  - `NT SERVICE\NGService`: `SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | READ_CONTROL`
  - `NT AUTHORITY\Authenticated Users` / `BUILTIN\Users`: `SERVICE_QUERY_STATUS | SERVICE_INTERROGATE | READ_CONTROL` only (explicitly **no** `SERVICE_STOP`, `SERVICE_PAUSE_CONTINUE`, `SERVICE_CHANGE_CONFIG`, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`).
- **Service Recovery (`SERVICE_CONFIG_FAILURE_ACTIONS`):**
  - Action 1: `SC_ACTION_RESTART` after 1,000 ms
  - Action 2: `SC_ACTION_RESTART` after 5,000 ms
  - Action 3: `SC_ACTION_RESTART` after 15,000 ms
  - Reset period: 86,400 seconds (24 hours), `fFailureActionsOnNonCrashFailures = TRUE`.

---

## 2. Cryptographic Primitives & Key Management

| Purpose | Algorithm / Primitive | Parameters & Notes |
| :--- | :--- | :--- |
| **Admin Password Hashing** | Argon2id (`argon2 0.6.0`) | `m = 65536 KiB` (64 MiB), `t = 3`, `p = 1`, 32-byte output, unique 16-byte CSPRNG salt (`OsRng`). Verified with strict upper/lower parameter bounds to prevent DoS. |
| **Recovery Key** | 256-bit CSPRNG formatted as 8 × 8 Crockford Base32 groups | Displayed once during initialization; stored only as Argon2id hash with independent salt. |
| **IPC Key Agreement** | Ephemeral ECDH NIST P-256 (`p256` / .NET `ECDiffieHellman`) | Fresh keypair per Named Pipe connection; zeroized on disconnect. |
| **IPC Key Derivation** | HKDF-SHA256 | `salt = client_nonce (32B) || server_nonce (32B)`, `info = "NEXUS-GUARD-IPC-V1"`, derives distinct `client_to_server_key (32B)` and `server_to_client_key (32B)`. |
| **IPC Message Encryption** | AES-256-GCM (`aes-gcm` / .NET `AesGcm`) | 96-bit monotonic nonce (`direction_byte || 0x000000 || u64_counter`), AAD = `protocol_version || frame_seq || channel_id`. Protects against replay, truncation, and reordering. |
| **Scoped Session Tokens** | HMAC-SHA256 (ephemeral 256-bit in-memory service key) | Constant-time verification (`subtle::ConstantTimeEq`). Bound to `(token_id, scope, caller_sid, caller_pid, issued_at, expires_at, single_use)`. Never persisted to disk; invalidated automatically on service restart. |
| **Local Secret Protection** | DPAPI (`CryptProtectData` with `CRYPTPROTECT_LOCAL_MACHINE`) + 256-bit ACL-locked entropy file | Protects the 256-bit `master_integrity_key` used for policy HMAC and audit chain HMAC. Entropy stored at `C:\ProgramData\NEXUS Guard\secrets\entropy.key` with protected DACL allowing only `NT SERVICE\NGService` and `SYSTEM`. |
| **Integrity & Audit Chain** | SHA-256 + HMAC-SHA256 | File hash baselines, SDDL backup integrity, and tamper-evident `audit_events` chain. |
| **Code Signature Verification** | `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`) | Mandatory `WTD_CACHE_ONLY_URL_RETRIEVAL` + `WTD_UI_NONE` for 100% offline zero-network verification. |

---

## 3. Authentication vs. Windows Account Boundaries

NEXUS GUARD maintains a strict distinction between three independent security layers:

1. **Windows Account Authentication:** Identifies which Windows user SID (`S-1-5-21-...`) is calling the Named Pipe (verified via kernel `ImpersonateNamedPipeClient` at `SecurityIdentification`).
2. **Windows Elevation (UAC):** Indicates whether the caller process holds a split elevated `BUILTIN\Administrators` token (`TokenElevation`). Required by Windows for `NGSetup` MSI installation/uninstall and `ngctl recovery --offline`.
3. **NEXUS GUARD Authorization:** Proves knowledge of the NEXUS GUARD Administrator password (or 256-bit Recovery Key) and yields an **operation-scoped** token from `NGService`. Having Windows Administrator elevation does **not** bypass NEXUS GUARD authorization in `NGTray` or `NGSetup`, and knowing the NEXUS GUARD password does **not** grant Windows Administrator rights to a Standard User.

---

## 4. NTFS FileGuard Access Control Specification

### Protection Modes & Windows Access Masks

Target principals restricted by FileGuard default to non-privileged local principals (`BUILTIN\Users` plus explicitly selected Standard User SIDs), while **always preserving `NT AUTHORITY\SYSTEM`, `NT SERVICE\NGService`, and `BUILTIN\Administrators`** (avoiding self-lockout and preserving OS backup/recovery):

| Mode | Denied Access Mask (Standard Users) | Parent Directory Handling | Operational Notes |
| :--- | :--- | :--- | :--- |
| **`ProtectDeleteRename`** | `DELETE` (`0x00010000`) | Dry-Run inspects parent directory for `FILE_DELETE_CHILD` (`0x00000040`) and warns/optionally strips `FILE_DELETE_CHILD` on protected directories because NTFS allows delete/rename via EITHER object `DELETE` OR parent `FILE_DELETE_CHILD`. | NTFS couples Delete and Rename on the same rights. Dry-Run warns about Office atomic save workflows. |
| **`ProtectModify`** | `FILE_WRITE_DATA \| FILE_APPEND_DATA \| FILE_WRITE_EA \| FILE_WRITE_ATTRIBUTES` | None required. | Preserves Read & Execute. |
| **`ProtectAcl`** | `WRITE_DAC \| WRITE_OWNER` | None required. | Prevents permission tampering by non-owners; note object owner implicitly retains `WRITE_DAC` unless ownership is also reassigned to `BUILTIN\Administrators` (backed up & restored on rollback). |
| **`FullProtection`** | Union of `ProtectDeleteRename`, `ProtectModify`, `ProtectAcl` | Handles `FILE_DELETE_CHILD` on protected directory trees. | Read-only immutable protection for Standard Users. |
| **`BlockExecute`** | `FILE_EXECUTE` (`0x00000020`) | None required. | Used by Application Protection to block Standard Users from launching restricted executables across Home/Pro/Enterprise without a kernel driver. |

### Protected System-Path Denylist (Non-Overridable)
FileGuard unconditionally rejects requests targeting:
- Drive roots (e.g., `C:\`, `D:\`)
- `%WINDIR%` (`C:\Windows` and all descendants)
- `%ProgramFiles%`, `%ProgramFiles(x86)%` root directories (and `C:\Program Files\NEXUS Guard` via user API — managed internally by self-protection)
- `%ProgramData%` root, `C:\Users` root, `C:\Recovery`, `C:\System Volume Information`, `C:\$Recycle.Bin`, `C:\Boot`, `C:\EFI`
- Any non-NTFS volume (`FAT32`, `exFAT`, network UNC shares `\\server\share`)
- Any symbolic link, directory junction, or mount point (`FILE_ATTRIBUTE_REPARSE_POINT`)

---

## 5. Memory Safety, Error Handling & Audit Policy

- Every `unsafe` block in `crates/ng-win` must document a `// SAFETY:` comment explaining pointer lifetimes, handle ownership, buffer bounds, and Win32 error checking.
- Every Win32 API error is mapped into a structured `WinError` with exact `GetLastError()` / `NTSTATUS` code and logged — never silently discarded.
- Every privileged operation (auth attempt, policy apply/remove/rollback, app block/monitor change, tamper event, recovery, uninstall authorization) emits an `audit_events` record containing: `timestamp_utc`, `event_type`, `severity`, `actor_sid`, `target`, `action`, `result`, `error_code`.
- **Forbidden in logs:** passwords, password hashes, recovery keys, session tokens, private ECDH keys, DPAPI master keys, raw entropy bytes.
