# NEXUS GUARD 1.0 — IPC Protocol & API Specification (`v1`)

## 1. Transport Layer

- **Named Pipe Name:** `\\.\pipe\NexusGuard.Ipc.v1` (overridable via `--pipe-name` only in `--console` dev/test mode).
- **Server Creation Flags:** `PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE` (on initial instance) + `PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS`.
- **Pipe DACL:** Owner `NT SERVICE\NGService`, Full Control for `NT SERVICE\NGService` and `SYSTEM`, Read/Write for `Authenticated Users` (allowing `NGTray` running under Standard User to query status and initiate authenticated sessions; no remote network clients allowed).
- **Client Pipe Verification:** Client (`NGTray` / `ngctl`) connects with `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and inspects the pipe's kernel owner SID before sending any handshake bytes (prevents Named Pipe squatting MITM).
- **Server Caller Identification:** Server calls `ImpersonateNamedPipeClient` (`SecurityIdentification`), extracts `TokenUser` SID, `TokenElevation`, `BUILTIN\Administrators` membership, and `GetNamedPipeClientProcessId` -> canonical executable path.

---

## 2. Framing & Encrypted Channel (`ECDH P-256 + HKDF-SHA256 + AES-256-GCM`)

All wire frames are length-prefixed: `[u32 little-endian payload_len][payload_bytes]` with a strict max frame limit of **1 MiB** (`1_048_576` bytes) to prevent memory exhaustion.

### 2.1 Handshake Phase (Unencrypted Public Exchange)
1. Client sends `ClientHello`:
   - `protocol_version: 1`
   - `client_ephemeral_pub_spki_b64`: Uncompressed SEC1 / SPKI NIST P-256 public key
   - `client_nonce_b64`: 32 random bytes
2. Server responds `ServerHello`:
   - `protocol_version: 1`
   - `server_ephemeral_pub_spki_b64`: Uncompressed SEC1 / SPKI NIST P-256 public key
   - `server_nonce_b64`: 32 random bytes
   - `channel_id`: UUID string binding the session transcript
   - `initialized`: `bool` (whether Admin password has been initialized)
3. Key Derivation (identical in Rust `ng-protocol` and C# `NGTray.Protocol`):
   - `shared_secret` = ECDH P-256 raw x-coordinate (32 bytes)
   - `salt = client_nonce (32B) || server_nonce (32B)`
   - `okm (64B) = HKDF-SHA256(ikm=shared_secret, salt=salt, info="NEXUS-GUARD-IPC-V1:" || channel_id)`
   - `c2s_key = okm[0..32]`, `s2c_key = okm[32..64]`

### 2.2 Encrypted Message Frames
Every subsequent request/response frame is an `EncryptedEnvelope` JSON or binary packet carrying:
- `seq: u64` (strictly monotonic starting at `1`, independent per direction)
- `nonce (12B)`: `[direction (0x01 C2S | 0x02 S2C), 0x00, 0x00, 0x00, seq_be_u64]`
- `aad`: `b"NG1|" || direction || seq_be_u64 || channel_id_bytes`
- `ciphertext_with_tag`: AES-256-GCM encryption of UTF-8 JSON `IpcRequest` / `IpcResponse`.

---

## 3. Operation Scopes & Authorization Matrix

| Operation (`method`) | Auth Required | Required `OperationScope` | Single-Use Token | Windows Admin Required |
| :--- | :---: | :--- | :---: | :---: |
| `system.get_status` | No | — | — | No |
| `system.get_compatibility` | No | — | — | No |
| `fileguard.list_policies` | No | — | — | No |
| `processguard.list_apps` | No | — | — | No |
| `audit.list_events` | No (read-only sanitized) | — | — | No |
| `auth.initialize_admin` | Only when uninitialized | — | — | Recommended (first-run) |
| `auth.request_grant` | Password or Recovery Key | Requested scope | Depends on scope | No |
| `auth.revoke_grant` | Active token | Any | — | No |
| `fileguard.preview` | No (read-only dry-run) | — | — | No |
| `fileguard.apply_policy` | **Yes** | `FileProtectApply` | No (TTL 300s) | No (Service executes) |
| `fileguard.remove_policy` | **Yes** | `FileProtectRemove` | **Yes** (TTL 60s) | No |
| `fileguard.rollback_backup` | **Yes** | `RecoveryExecute` | **Yes** (TTL 60s) | No |
| `processguard.upsert_app` | **Yes** | `ProcessPolicyWrite` | No (TTL 300s) | No |
| `processguard.remove_app` | **Yes** | `ProcessPolicyWrite` | No (TTL 300s) | No |
| `tamperguard.run_integrity_check` | No (rate-limited) | — | — | No |
| `audit.verify_chain` | No | — | — | No |
| `auth.change_password` | **Yes** (current password or recovery key) | `ChangePassword` | **Yes** (TTL 60s) | No |
| `settings.update` | **Yes** | `SettingsWrite` | No (TTL 300s) | No |
| `service.authorize_uninstall` | **Yes** | `UninstallAuthorize` | **Yes** (TTL 120s) | **Yes** (`TokenElevation` + `BUILTIN\Administrators`) |

---

## 4. Standard Error Codes

| Code | Meaning |
| :--- | :--- |
| `ERR_UNAUTHORIZED` | Missing, expired, invalid, or mismatched caller SID/PID token |
| `ERR_SCOPE_MISMATCH` | Valid token presented for an operation outside its granted `OperationScope` |
| `ERR_INVALID_CREDENTIALS` | Wrong password or recovery key |
| `ERR_RATE_LIMITED` | Account temporarily locked due to repeated authentication failures (includes `retry_after_secs`) |
| `ERR_ELEVATION_REQUIRED` | Caller is not an elevated Windows Administrator (required for `service.authorize_uninstall`) |
| `ERR_PATH_FORBIDDEN` | Path matches hardcoded critical OS denylist or is a reparse point / symlink / non-NTFS volume |
| `ERR_DB_DEGRADED` | Database integrity failed; mutating policy operations blocked in fail-safe mode |
| `ERR_WIN32_API` | Underlying Win32 error (returns sanitized error code & message; logged to audit) |
| `ERR_NOT_INITIALIZED` | Administrator credentials have not been initialized yet |
| `ERR_ALREADY_INITIALIZED` | Attempted `auth.initialize_admin` after setup completed |
