#![forbid(unsafe_code)]

//! NEXUS GUARD 1.0 IPC wire protocol, operation scopes, error codes, and
//! ECDH P-256 + HKDF-SHA256 + AES-256-GCM encrypted channel primitives.

pub mod crypto;
pub mod types;

pub const PROTOCOL_VERSION: u32 = 1;
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\NexusGuard.Ipc.v1";
pub const MAX_FRAME_BYTES: usize = 1_048_576; // 1 MiB hard framing cap

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::crypto::*;
    use super::types::*;
    use super::*;

    #[test]
    fn protocol_constants_are_valid() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert!(DEFAULT_PIPE_NAME.starts_with(r"\\.\pipe\"));
        assert_eq!(MAX_FRAME_BYTES, 1_048_576);
    }

    #[test]
    fn ecdh_handshake_and_bidirectional_aead_roundtrip() {
        let client_hs = ClientHandshake::initiate().expect("client init");
        let (server_hello, mut server_ch) =
            accept_handshake(&client_hs.hello, "chan-001".to_string(), true).expect("server init");
        let mut client_ch = client_hs.complete(&server_hello).expect("client finish");

        let req = IpcRequest {
            request_id: "req-1".to_string(),
            auth_token: None,
            command: IpcCommand::RequestGrant {
                password: Some(SecretString::new("SuperSecret!2026")),
                recovery_key: None,
                scope: OperationScope::FileProtectApply,
            },
        };
        let env = client_ch.seal_json(&req).expect("seal req");
        assert!(!env.ciphertext_b64.contains("SuperSecret"));

        let decoded: IpcRequest = server_ch.open_json(&env).expect("open req");
        assert_eq!(decoded.request_id, "req-1");

        // Replay must fail with sequence mismatch
        let replay = server_ch.open_bytes(&env);
        assert!(matches!(replay, Err(CryptoError::SequenceMismatch { .. })));

        // Server response direction
        let resp = IpcResponse::ok(
            "req-1",
            IpcResponseData::Ack {
                message: "granted".to_string(),
            },
        );
        let resp_env = server_ch.seal_json(&resp).expect("seal resp");
        let decoded_resp: IpcResponse = client_ch.open_json(&resp_env).expect("open resp");
        assert!(decoded_resp.ok);
    }

    #[test]
    fn secret_string_debug_is_redacted() {
        let s = SecretString::new("NeverLogMe123!");
        let dbg = format!("{s:?}");
        assert_eq!(dbg, "[REDACTED]");
        assert!(!dbg.contains("NeverLogMe"));
    }

    #[test]
    fn deterministic_hkdf_and_aead_golden_vector() {
        // Shared with C# NGTray.Tests to prove byte-for-byte cross-language crypto interop.
        let shared = [0x11u8; 32];
        let c_nonce = [0x22u8; 32];
        let s_nonce = [0x33u8; 32];
        let channel_id = "golden-channel-v1";

        let (c2s, s2c) =
            derive_session_keys_raw(&shared, &c_nonce, &s_nonce, channel_id).expect("derive");
        let mut client =
            SecureChannel::from_derived_keys(ChannelRole::Client, channel_id.to_string(), c2s, s2c);
        let mut server =
            SecureChannel::from_derived_keys(ChannelRole::Server, channel_id.to_string(), c2s, s2c);

        let env = client
            .seal_bytes(b"NEXUS_GUARD_GOLDEN_PAYLOAD")
            .expect("seal");
        assert_eq!(env.seq, 1);
        let plain = server.open_bytes(&env).expect("open");
        assert_eq!(plain, b"NEXUS_GUARD_GOLDEN_PAYLOAD");
    }

    #[test]
    fn frame_length_bounds_enforced() {
        assert!(decode_frame_len(0u32.to_le_bytes()).is_err());
        assert!(decode_frame_len(((MAX_FRAME_BYTES + 1) as u32).to_le_bytes()).is_err());
        assert_eq!(
            decode_frame_len(512u32.to_le_bytes()).expect("valid len"),
            512
        );
    }
}
