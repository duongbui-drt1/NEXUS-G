# NEXUS GUARD 1.0 — Windows Compatibility Specification

## 1. Supported Target Matrix

| Operating System | Architecture | Minimum Build | Lifecycle Status (Dec 2026) | Support Tier |
| :--- | :---: | :---: | :--- | :--- |
| **Windows 11 Home / Pro / Enterprise / Education** | `x64` (`AMD64`) | `22000` (21H2+) / recommended `22621+` / `26100+` | Actively supported (Modern Lifecycle) | **Primary Target** |
| **Windows 10 Home / Pro / Enterprise / Education** | `x64` (`AMD64`) | `19045` (**22H2**) | Standard EOS reached **Oct 14, 2025** (ESU only) | **Compatibility Layer** (supported with EOS advisory banner) |
| Windows 10 < 22H2, Windows 7/8/8.1, 32-bit `x86` | Any | `< 19045` | Unsupported | **Blocked at `NGSetup` pre-flight check** |

> **Runtime Note:** `NGTray` targets **`.NET 10 LTS` (`net10.0-windows`, supported until Nov 14, 2028)** and is published self-contained for `win-x64` inside `NGSetup.msi` so installation works 100% offline with zero external runtime downloads.

---

## 2. Capability Detection (No Hardcoded Edition Assumptions)

NEXUS GUARD dynamically probes OS capabilities at install time (`NGSetup` / `ngctl compat`) and runtime (`System Compatibility` screen in `NGTray`):

1. **OS Version & Build:** Uses `RtlGetVersion` (from `ntdll.dll`, bypassing manifest version-lie behavior of `GetVersionExW`) and reads `UBR` (Update Build Revision) + `DisplayVersion` from `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
2. **Architecture:** Uses `GetNativeSystemInfo` / `IsWow64Process2` to verify `PROCESSOR_ARCHITECTURE_AMD64`.
3. **Windows Edition:** Calls `GetProductInfo` to distinguish:
   - `PRODUCT_CORE`, `PRODUCT_CORE_SINGLELANGUAGE`, `PRODUCT_CORE_COUNTRYSPECIFIC` → **Home**
   - `PRODUCT_PROFESSIONAL`, `PRODUCT_PROFESSIONAL_N` → **Pro**
   - `PRODUCT_ENTERPRISE`, `PRODUCT_ENTERPRISE_N`, `PRODUCT_EDUCATION` → **Enterprise / Education**
   - `PRODUCT_STANDARD_SERVER`, `PRODUCT_DATACENTER_SERVER` → **Windows Server** (supported for automated CI/VM validation; labeled clearly in UI)
4. **Filesystem Capability:** Calls `GetVolumeInformationW` per fixed drive to verify `NTFS` (`FILE_PERSISTENT_ACLS` flag set). Non-NTFS volumes (`FAT32`, `exFAT`) are marked `Unsupported for FileGuard` and cannot have ACL policies applied.
5. **Offline Physical Protection Indicators (Read-Only):**
   - **Secure Boot:** Queries `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled` (read-only).
   - **BitLocker / Device Encryption:** Queries volume encryption state read-only (`manage-bde` / `Win32_EncryptableVolume` when accessible, or reports `Unavailable/Requires Elevation` gracefully without crashing on Home editions).
   - Never modifies UEFI, BCD, TPM, or BitLocker configuration automatically.

---

## 3. Edition-Specific Feature Behavior

| NEXUS GUARD Feature | Home | Pro | Enterprise / Education |
| :--- | :---: | :---: | :---: |
| **NG FileGuard (NTFS ACL + Rollback)** | Full | Full | Full |
| **NG Service Hardening (Virtual Account + SCM DACL)** | Full | Full | Full |
| **NG ProcessGuard (App Monitor + `FILE_EXECUTE` ACL)** | Full | Full | Full |
| **NG TamperGuard (Event-Driven Dir/Reg/SCM/Hash)** | Full | Full | Full |
| **NG Auth (Argon2id + Scoped IPC Tokens + Recovery)** | Full | Full | Full |
| **NG Audit (Hash-Chained SQLite + Rolling Logs)** | Full | Full | Full |
| **BitLocker Advisory** | Recommends **Device Encryption** (notes full BitLocker unavailable on Home) | Recommends **BitLocker Drive Encryption** | Recommends **BitLocker Drive Encryption** |
| **Group Policy / AppLocker / WDAC** | Not required / not assumed | Not required / optional OS hardening note | Not required / optional OS hardening note |
| **WPF Fluent UI (`ThemeMode`)** | Full on Win10 22H2 & Win11 (Win11 adds native rounded corners/Mica fallback) | Full | Full |

---

## 4. Known Windows 10 22H2 Compatibility Details

- **WPF Fluent Theme:** Works on Windows 10 22H2 via `.NET 10` `ThemeMode` (`Light`/`Dark`/`System`); Windows 11-only DWM corner rounding (`DWMWA_WINDOW_CORNER_PREFERENCE`) is treated as best-effort and gracefully ignored on Windows 10 builds `< 22000`.
- **Win10 EOS Warning:** When `build < 22000`, `ngctl compat` and the `System Compatibility` screen display a non-blocking informational warning that Windows 10 22H2 reached standard End of Support on October 14, 2025.
