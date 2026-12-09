#![forbid(unsafe_code)]

//! NEXUS GUARD 1.0 IPC wire protocol, operation scopes, error codes, and
//! ECDH P-256 + HKDF-SHA256 + AES-256-GCM encrypted channel primitives.

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\NexusGuard.Ipc.v1";
pub const MAX_FRAME_BYTES: usize = 1_048_576; // 1 MiB hard framing cap

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_constants_are_valid() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert!(DEFAULT_PIPE_NAME.starts_with(r"\\.\pipe\"));
        assert_eq!(MAX_FRAME_BYTES, 1_048_576);
    }
}
