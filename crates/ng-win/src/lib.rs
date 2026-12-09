//! NEXUS GUARD 1.0 isolated Windows API boundary.
//!
//! All `unsafe` Win32 FFI calls are confined to this crate with explicit
//! `// SAFETY:` justifications and safe cross-platform trait abstractions.

use thiserror::Error;

pub const SERVICE_NAME: &str = "NGService";
pub const SERVICE_DISPLAY_NAME: &str = "NEXUS GUARD Protection Service";
pub const SERVICE_VIRTUAL_ACCOUNT: &str = r"NT SERVICE\NGService";

#[derive(Debug, Error)]
pub enum WinError {
    #[error("Win32 API `{api}` failed with code 0x{code:08X}: {message}")]
    Api {
        api: &'static str,
        code: u32,
        message: String,
    },
    #[error("operation `{0}` is only supported on Windows")]
    UnsupportedPlatform(&'static str),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

pub type WinResult<T> = Result<T, WinError>;

/// Reports whether the binary was compiled for Windows.
pub fn is_windows_build() -> bool {
    cfg!(windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_identity_constants_match_spec() {
        assert_eq!(SERVICE_NAME, "NGService");
        assert_eq!(SERVICE_VIRTUAL_ACCOUNT, r"NT SERVICE\NGService");
    }
}
