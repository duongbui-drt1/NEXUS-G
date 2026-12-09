use std::path::Path;

use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};
use zeroize::Zeroize;

use crate::stub::load_or_create_entropy_file;
use crate::win32::util::{map_windows_error, OwnedLocalMem};
use crate::WinResult;

/// Protects sensitive local key material using Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`)
/// combined with a mandatory 256-bit random entropy file stored inside the ACL-locked
/// `secrets/` directory (readable only by `NT SERVICE\NGService` and `SYSTEM`).
pub fn dpapi_protect(plaintext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>> {
    let mut entropy = load_or_create_entropy_file(entropy_path)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: plaintext.len() as u32,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    // SAFETY: Input & entropy blobs point to valid live slices for the duration of CryptProtectData;
    // output pbData is allocated by Windows via LocalAlloc and freed via OwnedLocalMem.
    let res = unsafe {
        CryptProtectData(
            &in_blob,
            windows::core::PCWSTR::null(),
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    entropy.zeroize();

    res.map_err(|e| map_windows_error("CryptProtectData", e))?;
    let _guard = OwnedLocalMem(out_blob.pbData.cast());
    // SAFETY: out_blob.pbData is non-null with cbData valid bytes upon CryptProtectData success.
    let protected =
        unsafe { core::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize) }.to_vec();
    Ok(protected)
}

pub fn dpapi_unprotect(ciphertext: &[u8], entropy_path: &Path) -> WinResult<Vec<u8>> {
    let mut entropy = load_or_create_entropy_file(entropy_path)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: ciphertext.len() as u32,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: entropy.len() as u32,
        pbData: entropy.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    // SAFETY: Input & entropy blobs point to valid slices; output pbData is freed via OwnedLocalMem
    // and zeroized prior to release.
    let res = unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            Some(&entropy_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    entropy.zeroize();

    res.map_err(|e| map_windows_error("CryptUnprotectData", e))?;
    let _guard = OwnedLocalMem(out_blob.pbData.cast());
    // SAFETY: out_blob.pbData holds cbData decrypted bytes; copy out then zeroize OS buffer.
    let slice =
        unsafe { core::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize) };
    let plain = slice.to_vec();
    slice.zeroize();
    Ok(plain)
}
