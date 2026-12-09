use std::path::Path;

use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::HWND;
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_DATA_PROVIDER_FLAGS,
    WINTRUST_DATA_REVOCATION_CHECKS, WINTRUST_DATA_STATE_ACTION, WINTRUST_DATA_UICHOICE,
    WINTRUST_DATA_UICONTEXT, WINTRUST_DATA_UNION_CHOICE, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UICONTEXT_EXECUTE, WTD_UI_NONE,
};

use crate::traits::SignatureReport;
use crate::win32::util::to_wide_null;
use crate::WinResult;

/// WINTRUST_ACTION_GENERIC_VERIFY_V2 (`{00AAC56B-CD44-11d0-8CC2-00C04FC295EE}`).
const WINTRUST_ACTION_GENERIC_VERIFY_V2: GUID =
    GUID::from_u128(0x00aa_c56b_cd44_11d0_8cc2_00c0_4fc2_95ee);

/// Verifies PE Authenticode signature strictly OFFLINE (`WTD_CACHE_ONLY_URL_RETRIEVAL` +
/// `WTD_REVOCATION_CHECK_NONE`) so Windows CryptoAPI never sends outbound HTTP CRL/OCSP traffic.
pub fn verify_authenticode_offline(path: &Path) -> WinResult<SignatureReport> {
    let wide_path = to_wide_null(path.as_os_str());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: core::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: windows::Win32::Foundation::HANDLE::default(),
        pgKnownSubject: core::ptr::null_mut(),
    };

    let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut trust_data = WINTRUST_DATA {
        cbStruct: core::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WINTRUST_DATA_UICHOICE(WTD_UI_NONE.0),
        fdwRevocationChecks: WINTRUST_DATA_REVOCATION_CHECKS(WTD_REVOCATION_CHECK_NONE.0),
        dwUnionChoice: WINTRUST_DATA_UNION_CHOICE(WTD_CHOICE_FILE.0),
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WINTRUST_DATA_STATE_ACTION(WTD_STATEACTION_VERIFY.0),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(WTD_CACHE_ONLY_URL_RETRIEVAL.0),
        dwUIContext: WINTRUST_DATA_UICONTEXT(WTD_UICONTEXT_EXECUTE.0),
        ..Default::default()
    };

    // SAFETY: wide_path and file_info outlive both WinVerifyTrust calls; state is always closed.
    let status_code = unsafe {
        let res = WinVerifyTrust(
            HWND(-1isize as *mut core::ffi::c_void),
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
        trust_data.dwStateAction = WINTRUST_DATA_STATE_ACTION(WTD_STATEACTION_CLOSE.0);
        let _ = WinVerifyTrust(
            HWND(-1isize as *mut core::ffi::c_void),
            &mut action_guid,
            (&mut trust_data as *mut WINTRUST_DATA).cast(),
        );
        res
    };

    let status_u32 = status_code as u32;
    let (valid, status, detail) = match status_u32 {
        0 => (
            true,
            "trusted".to_string(),
            "Valid offline Authenticode signature chained to local trust store.".to_string(),
        ),
        0x800B_0100 => (
            false,
            "unsigned".to_string(),
            "File has no embedded Authenticode signature (TRUST_E_NOSIGNATURE).".to_string(),
        ),
        0x800B_0109 => (
            false,
            "untrusted_root".to_string(),
            "Signature is intact but chains to an untrusted/self-signed root (CERT_E_UNTRUSTEDROOT).".to_string(),
        ),
        0x8009_6010 => (
            false,
            "bad_digest".to_string(),
            "Signature digest mismatch — file has been modified (TRUST_E_BAD_DIGEST).".to_string(),
        ),
        other => (
            false,
            format!("untrusted_0x{other:08X}"),
            format!("WinVerifyTrust offline verification returned 0x{other:08X}."),
        ),
    };

    Ok(SignatureReport {
        status,
        valid,
        detail,
    })
}
