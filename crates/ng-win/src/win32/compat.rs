use ng_protocol::types::{SystemCompatibilityDto, VolumeInfoDto};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::NTSTATUS;
use windows::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD,
    REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::SystemInformation::{
    GetNativeSystemInfo, GetProductInfo, OSVERSIONINFOEXW, PROCESSOR_ARCHITECTURE_AMD64,
    PROCESSOR_ARCHITECTURE_ARM64, PRODUCT_CORE, PRODUCT_CORE_COUNTRYSPECIFIC,
    PRODUCT_CORE_SINGLELANGUAGE, PRODUCT_DATACENTER_SERVER, PRODUCT_EDUCATION, PRODUCT_ENTERPRISE,
    PRODUCT_ENTERPRISE_N, PRODUCT_PROFESSIONAL, PRODUCT_PROFESSIONAL_N, PRODUCT_STANDARD_SERVER,
    SYSTEM_INFO,
};

use crate::win32::util::{from_wide_slice, to_wide_null};
use crate::WinResult;

const DRIVE_FIXED: u32 = 3;
const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;

/// Dynamically probes real Windows OS build (`RtlGetVersion`), edition (`GetProductInfo`),
/// x64 architecture, NTFS volumes, and read-only Secure Boot / BitLocker status.
pub fn detect_compatibility() -> WinResult<SystemCompatibilityDto> {
    let (major, minor, build) = query_rtl_version();
    let ubr = read_reg_dword(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "UBR").unwrap_or(0);
    let display_ver = read_reg_sz(
        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        "DisplayVersion",
    )
    .unwrap_or_else(|| format!("{major}.{minor}"));

    let arch = detect_architecture();
    let edition_code = detect_edition_code(major, minor);
    let (edition_label, is_home) = map_edition(edition_code);

    let os_name = if build >= 22000 {
        format!("Windows 11 {edition_label} ({display_ver})")
    } else if major == 10 {
        format!("Windows 10 {edition_label} ({display_ver})")
    } else {
        format!("Windows {major}.{minor} {edition_label}")
    };

    let is_x64 = arch == "x64";
    let is_supported = is_x64 && major >= 10 && build >= 19045;
    let is_windows_10_eos = major == 10 && build < 22000;

    let volumes = enumerate_fixed_volumes();
    let secure_boot_status = detect_secure_boot();
    let bitlocker_status = detect_bitlocker_readonly(is_home);

    let mut warnings = Vec::new();
    let mut recommendations = Vec::new();

    if !is_x64 {
        warnings.push(format!(
            "Unsupported CPU architecture `{arch}`; NEXUS GUARD 1.0 requires x64."
        ));
    }
    if build < 19045 {
        warnings.push(format!(
            "Windows build {build} is older than minimum supported Windows 10 22H2 (build 19045)."
        ));
    }
    if is_windows_10_eos {
        warnings.push(
            "Windows 10 22H2 reached standard End of Support on October 14, 2025 (security updates require ESU or upgrade to Windows 11).".to_string(),
        );
        recommendations.push("Upgrade to Windows 11 x64 when hardware permits.".to_string());
    }
    if volumes.iter().any(|v| !v.supports_ntfs_acls) {
        warnings.push(
            "One or more fixed volumes are non-NTFS (e.g. FAT32/exFAT) and cannot be protected by NG FileGuard.".to_string(),
        );
    }
    if secure_boot_status.starts_with("Disabled") {
        recommendations.push(
            "Enable UEFI Secure Boot in firmware settings to strengthen pre-boot integrity (NEXUS GUARD does not alter boot configuration).".to_string(),
        );
    }
    if is_home {
        recommendations.push(
            "Windows Home does not include full BitLocker; enable Windows Device Encryption in Settings to protect against offline physical disk access.".to_string(),
        );
    } else {
        recommendations.push(
            "Enable BitLocker Drive Encryption on OS and data drives to protect against offline physical access attacks.".to_string(),
        );
    }

    Ok(SystemCompatibilityDto {
        os_name,
        version: format!("{major}.{minor}.{build}.{ubr}"),
        build_number: build,
        ubr,
        edition: edition_label,
        architecture: arch,
        is_supported,
        is_windows_10_eos,
        volumes,
        secure_boot_status,
        bitlocker_status,
        warnings,
        recommendations,
    })
}

fn query_rtl_version() -> (u32, u32, u32) {
    type RtlGetVersionFn = unsafe extern "system" fn(*mut OSVERSIONINFOEXW) -> NTSTATUS;
    let ntdll = to_wide_null("ntdll.dll");
    // SAFETY: ntdll.dll is always loaded in every Win32 process; function pointer matches documented signature.
    unsafe {
        if let Ok(hmod) = GetModuleHandleW(PCWSTR(ntdll.as_ptr())) {
            if let Some(proc_addr) = GetProcAddress(hmod, PCSTR(c"RtlGetVersion".as_ptr().cast())) {
                let rtl_get_version: RtlGetVersionFn = core::mem::transmute(proc_addr);
                let mut info = OSVERSIONINFOEXW {
                    dwOSVersionInfoSize: core::mem::size_of::<OSVERSIONINFOEXW>() as u32,
                    ..Default::default()
                };
                if rtl_get_version(&mut info).0 == 0 {
                    return (info.dwMajorVersion, info.dwMinorVersion, info.dwBuildNumber);
                }
            }
        }
    }
    (10, 0, 0)
}

fn detect_architecture() -> String {
    let mut sys_info = SYSTEM_INFO::default();
    // SAFETY: GetNativeSystemInfo writes into a valid stack-allocated SYSTEM_INFO struct.
    unsafe { GetNativeSystemInfo(&mut sys_info) };
    // SAFETY: Accessing the standard Anonymous.wProcessorArchitecture union arm initialized by GetNativeSystemInfo.
    let arch = unsafe { sys_info.Anonymous.Anonymous.wProcessorArchitecture };
    if arch == PROCESSOR_ARCHITECTURE_AMD64 {
        "x64".to_string()
    } else if arch == PROCESSOR_ARCHITECTURE_ARM64 {
        "arm64".to_string()
    } else {
        format!("other({})", arch.0)
    }
}

fn detect_edition_code(major: u32, minor: u32) -> u32 {
    let mut product_type = windows::Win32::System::SystemInformation::OS_PRODUCT_TYPE(0);
    // SAFETY: GetProductInfo writes to stack-allocated OS_PRODUCT_TYPE.
    let ok = unsafe { GetProductInfo(major, minor, 0, 0, &mut product_type) };
    if ok.as_bool() {
        product_type.0
    } else {
        0
    }
}

fn map_edition(code: u32) -> (String, bool) {
    if code == PRODUCT_CORE.0
        || code == PRODUCT_CORE_SINGLELANGUAGE.0
        || code == PRODUCT_CORE_COUNTRYSPECIFIC.0
    {
        ("Home".to_string(), true)
    } else if code == PRODUCT_PROFESSIONAL.0 || code == PRODUCT_PROFESSIONAL_N.0 {
        ("Pro".to_string(), false)
    } else if code == PRODUCT_ENTERPRISE.0 || code == PRODUCT_ENTERPRISE_N.0 {
        ("Enterprise".to_string(), false)
    } else if code == PRODUCT_EDUCATION.0 {
        ("Education".to_string(), false)
    } else if code == PRODUCT_STANDARD_SERVER.0 || code == PRODUCT_DATACENTER_SERVER.0 {
        ("Server".to_string(), false)
    } else {
        (format!("Edition(0x{code:02X})"), false)
    }
}

fn enumerate_fixed_volumes() -> Vec<VolumeInfoDto> {
    let mut buf = vec![0u16; 512];
    // SAFETY: Passing writable UTF-16 buffer to GetLogicalDriveStringsW.
    let len = unsafe { GetLogicalDriveStringsW(Some(&mut buf)) } as usize;
    if len == 0 || len >= buf.len() {
        return Vec::new();
    }

    let mut volumes = Vec::new();
    let mut start = 0usize;
    while start < len {
        let Some(rel_end) = buf[start..len].iter().position(|&c| c == 0) else {
            break;
        };
        if rel_end == 0 {
            break;
        }
        let drive_slice = &buf[start..=start + rel_end];
        let root_path = from_wide_slice(drive_slice);
        // SAFETY: drive_slice is null-terminated UTF-16.
        let drive_type = unsafe { GetDriveTypeW(PCWSTR(drive_slice.as_ptr())) };
        if drive_type == DRIVE_FIXED {
            let mut fs_name = [0u16; 64];
            let mut fs_flags = 0u32;
            // SAFETY: Valid null-terminated root path and writable output buffers.
            let ok = unsafe {
                GetVolumeInformationW(
                    PCWSTR(drive_slice.as_ptr()),
                    None,
                    None,
                    None,
                    Some(&mut fs_flags),
                    Some(&mut fs_name),
                )
            };
            let filesystem = if ok.is_ok() {
                from_wide_slice(&fs_name)
            } else {
                "Unknown".to_string()
            };
            let supports_ntfs_acls =
                filesystem.eq_ignore_ascii_case("NTFS") && (fs_flags & FILE_PERSISTENT_ACLS) != 0;
            volumes.push(VolumeInfoDto {
                root_path,
                filesystem,
                supports_ntfs_acls,
            });
        }
        start += rel_end + 1;
    }
    volumes
}

fn detect_secure_boot() -> String {
    match read_reg_dword(
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    ) {
        Some(1) => "Enabled".to_string(),
        Some(0) => "Disabled".to_string(),
        _ => "Unavailable (Legacy BIOS or restricted access)".to_string(),
    }
}

fn detect_bitlocker_readonly(is_home: bool) -> String {
    // Check read-only FVE policy/state registry indicator without invoking privileged boot changes
    if let Some(val) = read_reg_dword(
        r"SYSTEM\CurrentControlSet\Control\BitLocker\Status",
        "BootStatus",
    ) {
        return format!("Detected (status=0x{val:X})");
    }
    if is_home {
        "Device Encryption only (Home edition; verify in Windows Settings -> Privacy & Security)"
            .to_string()
    } else {
        "Read-only check unavailable without elevation; verify via `manage-bde -status`".to_string()
    }
}

fn read_reg_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let sub_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();
    // SAFETY: Reading HKLM with KEY_READ into stack HKEY.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status.0 != 0 {
        return None;
    }
    let mut data: u32 = 0;
    let mut data_len = core::mem::size_of::<u32>() as u32;
    let mut val_type = REG_VALUE_TYPE(0);
    // SAFETY: Querying DWORD value into stack u32 with matching byte length, then closing hkey.
    let q = unsafe {
        let res = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some((&mut data as *mut u32).cast::<u8>()),
            Some(&mut data_len),
        );
        let _ = RegCloseKey(hkey);
        res
    };
    if q.0 == 0 && val_type == REG_DWORD {
        Some(data)
    } else {
        None
    }
}

fn read_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
    let sub_w = to_wide_null(subkey);
    let val_w = to_wide_null(value_name);
    let mut hkey = HKEY::default();
    // SAFETY: Opening HKLM read-only.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(sub_w.as_ptr()),
            Some(0),
            KEY_READ,
            &mut hkey,
        )
    };
    if status.0 != 0 {
        return None;
    }
    let mut buf = vec![0u16; 256];
    let mut byte_len = (buf.len() * 2) as u32;
    let mut val_type = REG_VALUE_TYPE(0);
    // SAFETY: Querying REG_SZ into UTF-16 buffer of exact byte_len, then closing hkey.
    let q = unsafe {
        let res = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr().cast::<u8>()),
            Some(&mut byte_len),
        );
        let _ = RegCloseKey(hkey);
        res
    };
    if q.0 == 0 && val_type == REG_SZ {
        Some(from_wide_slice(&buf))
    } else {
        None
    }
}
