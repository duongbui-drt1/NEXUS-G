# NEXUS GUARD 1.0 — Installation, Upgrade & Uninstall Guide

## 1. System Requirements

- **Operating System:** Windows 11 x64 (Home, Pro, Enterprise, Education) or Windows 10 x64 22H2 (build 19045+; note Windows 10 reached standard EOS on Oct 14, 2025).
- **Architecture:** 64-bit (`x64` / `AMD64`) only.
- **Filesystem:** `NTFS` fixed volume required for **NG FileGuard** (non-NTFS drives such as FAT32/exFAT are detected and excluded automatically).
- **Network:** **Not required** — NEXUS GUARD 1.0 installs and operates 100% offline. `NGTray` is packaged self-contained with `.NET 10` runtime inside `NGSetup-1.0.0-x64.msi`.
- **Privileges:** Windows Administrator elevation (UAC) is required to install, upgrade, repair, or uninstall.

---

## 2. Verifying Release Checksums

Before installing, verify the SHA-256 digest of `NGSetup-1.0.0-x64.msi` against `SHA256SUMS.txt`:

```powershell
Get-FileHash .\NGSetup-1.0.0-x64.msi -Algorithm SHA256
```

---

## 3. Clean Installation

### Interactive MSI Install
Double-click `NGSetup-1.0.0-x64.msi` (or run from an elevated PowerShell prompt):

```powershell
msiexec /i NGSetup-1.0.0-x64.msi /l*v install.log
```

During installation, `NGSetup` automatically:
1. Validates OS version (`>= Windows 10 22H2`), `x64` architecture, and NTFS compatibility (`ngctl compat --enforce`).
2. Installs `NGService.exe`, `ngctl.exe`, and `NGTray.exe` into `C:\Program Files\NEXUS GUARD\`.
3. Creates `C:\ProgramData\NEXUS Guard\` with locked ACLs (`secrets/`, `acl-backups/`, `logs/`).
4. Registers `NGService` under isolated Virtual Account **`NT SERVICE\NGService`** (`SERVICE_SID_TYPE_UNRESTRICTED`), applies `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO`, configures automatic crash restart (`1s -> 5s -> 15s`), and hardens the Service Object DACL so Standard Users cannot stop or reconfigure `NGService`.
5. Starts `NGService`.

### First-Run Administrator Initialization
1. Open **NEXUS GUARD** from the Start Menu or System Tray.
2. Navigate to **2. Admin Initialization** (or run `ngctl init --via-ipc` with env `NG_ADMIN_PASSWORD`).
3. Set a strong Administrator password (minimum 10 characters, at least 3 character classes).
4. **Save the displayed 256-bit Recovery Key offline** (printed or stored in an offline password manager). It is displayed only once and stored strictly as an Argon2id hash.

---

## 4. Safe Upgrade & Repair

- **Upgrade:** Running a newer `NGSetup-*.msi` performs an additive `MajorUpgrade` that preserves `C:\ProgramData\NEXUS Guard\state.db`, existing credentials, ACL backups, audit logs, and protection policies in place.
- **Repair:** Run `msiexec /fa NGSetup-1.0.0-x64.msi` (elevated) to restore binaries, service hardening, and directory ACLs without wiping policies.

---

## 5. Dual-Authorized Uninstall

Uninstalling NEXUS GUARD requires **BOTH** elevated Windows Administrator privileges (UAC) **AND** valid NEXUS GUARD Administrator authorization (password or 256-bit Recovery Key):

```powershell
# Run from an elevated Administrator PowerShell prompt:
msiexec /x NGSetup-1.0.0-x64.msi NG_ADMIN_PASSWORD="<YourNexusGuardPassword>" /qb
```

Or using the 256-bit Recovery Key:

```powershell
msiexec /x NGSetup-1.0.0-x64.msi NG_RECOVERY_KEY="<XXXX-XXXX-...>" /qb
```

*(Both `NG_ADMIN_PASSWORD` and `NG_RECOVERY_KEY` are marked `Hidden="yes" Secure="yes"` in the MSI and `CaDualAuthUninstall` sets `HideTarget="yes"`, so credentials are masked in Windows Installer logs.)*

If NEXUS GUARD credentials are missing or invalid, `CaDualAuthUninstall` aborts the uninstall immediately and leaves `NGService` and file protections intact. Upon valid dual authorization, all backed-up original NTFS ACLs are cleanly restored and `NGService` is unregistered.
