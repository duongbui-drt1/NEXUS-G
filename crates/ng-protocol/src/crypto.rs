use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use p256::{
    ecdh::EphemeralSecret,
    elliptic_curve::Generate,
    pkcs8::{DecodePublicKey, EncodePublicKey},
    PublicKey,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{MAX_FRAME_BYTES, PROTOCOL_VERSION};

pub const DIRECTION_C2S: u8 = 0x01;
pub const DIRECTION_S2C: u8 = 0x02;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u32),
    #[error("frame length {0} exceeds maximum {MAX_FRAME_BYTES}")]
    FrameTooLarge(usize),
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),
    #[error("invalid public key SPKI DER: {0}")]
    InvalidPublicKey(String),
    #[error("invalid nonce length: expected 32 bytes, got {0}")]
    InvalidNonceLength(usize),
    #[error("key derivation failed")]
    KeyDerivationFailed,
    #[error("authenticated encryption failed")]
    EncryptFailed,
    #[error("authenticated decryption failed")]
    DecryptFailed,
    #[error("sequence mismatch: expected {expected}, got {actual}")]
    SequenceMismatch { expected: u64, actual: u64 },
    #[error("serialization failed: {0}")]
    Serialization(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    pub protocol_version: u32,
    pub client_ephemeral_pub_spki_b64: String,
    pub client_nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHello {
    pub protocol_version: u32,
    pub server_ephemeral_pub_spki_b64: String,
    pub server_nonce_b64: String,
    pub channel_id: String,
    pub initialized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub seq: u64,
    pub ciphertext_b64: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChannelRole {
    Client,
    Server,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SessionKeys {
    c2s_key: [u8; 32],
    s2c_key: [u8; 32],
}

/// Stateful AES-256-GCM encrypted channel bound to an ephemeral ECDH P-256 handshake.
pub struct SecureChannel {
    role: ChannelRole,
    channel_id: String,
    keys: SessionKeys,
    send_seq: u64,
    recv_seq: u64,
}

/// Ephemeral client handshake state awaiting `ServerHello`.
pub struct ClientHandshake {
    secret: EphemeralSecret,
    client_nonce: [u8; 32],
    pub hello: ClientHello,
}

impl ClientHandshake {
    pub fn initiate() -> Result<Self, CryptoError> {
        let secret = EphemeralSecret::generate();
        let pub_der = secret
            .public_key()
            .to_public_key_der()
            .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;
        let mut client_nonce = [0u8; 32];
        rand::fill(&mut client_nonce);

        let hello = ClientHello {
            protocol_version: PROTOCOL_VERSION,
            client_ephemeral_pub_spki_b64: B64.encode(pub_der.as_bytes()),
            client_nonce_b64: B64.encode(client_nonce),
        };

        Ok(Self {
            secret,
            client_nonce,
            hello,
        })
    }

    pub fn complete(self, server_hello: &ServerHello) -> Result<SecureChannel, CryptoError> {
        if server_hello.protocol_version != PROTOCOL_VERSION {
            return Err(CryptoError::UnsupportedVersion(
                server_hello.protocol_version,
            ));
        }
        let server_pub = decode_spki_pub(&server_hello.server_ephemeral_pub_spki_b64)?;
        let server_nonce = decode_nonce32(&server_hello.server_nonce_b64)?;
        let shared = self.secret.diffie_hellman(&server_pub);
        let keys = derive_session_keys(
            shared.raw_secret_bytes().as_slice(),
            &self.client_nonce,
            &server_nonce,
            &server_hello.channel_id,
        )?;

        Ok(SecureChannel {
            role: ChannelRole::Client,
            channel_id: server_hello.channel_id.clone(),
            keys,
            send_seq: 0,
            recv_seq: 0,
        })
    }
}

/// Completes the server side of the ephemeral ECDH handshake and returns `(ServerHello, SecureChannel)`.
pub fn accept_handshake(
    client_hello: &ClientHello,
    channel_id: String,
    initialized: bool,
) -> Result<(ServerHello, SecureChannel), CryptoError> {
    if client_hello.protocol_version != PROTOCOL_VERSION {
        return Err(CryptoError::UnsupportedVersion(
            client_hello.protocol_version,
        ));
    }

    let client_pub = decode_spki_pub(&client_hello.client_ephemeral_pub_spki_b64)?;
    let client_nonce = decode_nonce32(&client_hello.client_nonce_b64)?;

    let server_secret = EphemeralSecret::generate();
    let server_pub_der = server_secret
        .public_key()
        .to_public_key_der()
        .map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))?;

    let mut server_nonce = [0u8; 32];
    rand::fill(&mut server_nonce);

    let shared = server_secret.diffie_hellman(&client_pub);
    let keys = derive_session_keys(
        shared.raw_secret_bytes().as_slice(),
        &client_nonce,
        &server_nonce,
        &channel_id,
    )?;

    let server_hello = ServerHello {
        protocol_version: PROTOCOL_VERSION,
        server_ephemeral_pub_spki_b64: B64.encode(server_pub_der.as_bytes()),
        server_nonce_b64: B64.encode(server_nonce),
        channel_id: channel_id.clone(),
        initialized,
    };

    let channel = SecureChannel {
        role: ChannelRole::Server,
        channel_id,
        keys,
        send_seq: 0,
        recv_seq: 0,
    };

    Ok((server_hello, channel))
}

/// Deterministic key derivation matching `NGTray.Protocol` (.NET `HKDF.DeriveKey`).
pub fn derive_session_keys_raw(
    shared_secret: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    channel_id: &str,
) -> Result<([u8; 32], [u8; 32]), CryptoError> {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_nonce);
    salt[32..].copy_from_slice(server_nonce);

    let mut info = Vec::with_capacity(20 + channel_id.len());
    info.extend_from_slice(b"NEXUS-GUARD-IPC-V1:");
    info.extend_from_slice(channel_id.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared_secret);
    let mut okm = [0u8; 64];
    hk.expand(&info, &mut okm)
        .map_err(|_| CryptoError::KeyDerivationFailed)?;

    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    c2s.copy_from_slice(&okm[..32]);
    s2c.copy_from_slice(&okm[32..]);
    okm.zeroize();
    Ok((c2s, s2c))
}

fn derive_session_keys(
    shared_secret: &[u8],
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    channel_id: &str,
) -> Result<SessionKeys, CryptoError> {
    let (c2s_key, s2c_key) =
        derive_session_keys_raw(shared_secret, client_nonce, server_nonce, channel_id)?;
    Ok(SessionKeys { c2s_key, s2c_key })
}

pub fn build_nonce(direction: u8, seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0] = direction;
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub fn build_aad(direction: u8, seq: u64, channel_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(13 + channel_id.len());
    aad.extend_from_slice(b"NG1|");
    aad.push(direction);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad.extend_from_slice(channel_id.as_bytes());
    aad
}

impl SecureChannel {
    /// Creates a channel directly from pre-derived keys (useful for cross-language golden vector tests).
    pub fn from_derived_keys(
        role: ChannelRole,
        channel_id: String,
        c2s_key: [u8; 32],
        s2c_key: [u8; 32],
    ) -> Self {
        Self {
            role,
            channel_id,
            keys: SessionKeys { c2s_key, s2c_key },
            send_seq: 0,
            recv_seq: 0,
        }
    }

    pub fn channel_id(&self) -> &str {
        &self.channel_id
    }

    pub fn seal_bytes(&mut self, plaintext: &[u8]) -> Result<EncryptedEnvelope, CryptoError> {
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or(CryptoError::EncryptFailed)?;
        let (dir, key) = match self.role {
            ChannelRole::Client => (DIRECTION_C2S, &self.keys.c2s_key),
            ChannelRole::Server => (DIRECTION_S2C, &self.keys.s2c_key),
        };
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::EncryptFailed)?;
        let nonce_bytes = build_nonce(dir, self.send_seq);
        let nonce = Nonce::from(nonce_bytes);
        let aad = build_aad(dir, self.send_seq, &self.channel_id);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::EncryptFailed)?;

        Ok(EncryptedEnvelope {
            seq: self.send_seq,
            ciphertext_b64: B64.encode(ciphertext),
        })
    }

    pub fn open_bytes(&mut self, envelope: &EncryptedEnvelope) -> Result<Vec<u8>, CryptoError> {
        let expected = self
            .recv_seq
            .checked_add(1)
            .ok_or(CryptoError::DecryptFailed)?;
        if envelope.seq != expected {
            return Err(CryptoError::SequenceMismatch {
                expected,
                actual: envelope.seq,
            });
        }

        let (dir, key) = match self.role {
            ChannelRole::Client => (DIRECTION_S2C, &self.keys.s2c_key),
            ChannelRole::Server => (DIRECTION_C2S, &self.keys.c2s_key),
        };
        let ciphertext = B64
            .decode(&envelope.ciphertext_b64)
            .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::DecryptFailed)?;
        let nonce_bytes = build_nonce(dir, envelope.seq);
        let nonce = Nonce::from(nonce_bytes);
        let aad = build_aad(dir, envelope.seq, &self.channel_id);
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::DecryptFailed)?;

        self.recv_seq = expected;
        Ok(plaintext)
    }

    pub fn seal_json<T: Serialize>(&mut self, value: &T) -> Result<EncryptedEnvelope, CryptoError> {
        let mut bytes =
            serde_json::to_vec(value).map_err(|e| CryptoError::Serialization(e.to_string()))?;
        let result = self.seal_bytes(&bytes);
        bytes.zeroize();
        result
    }

    pub fn open_json<T: for<'de> Deserialize<'de>>(
        &mut self,
        envelope: &EncryptedEnvelope,
    ) -> Result<T, CryptoError> {
        let mut bytes = self.open_bytes(envelope)?;
        let parsed =
            serde_json::from_slice(&bytes).map_err(|e| CryptoError::Serialization(e.to_string()));
        bytes.zeroize();
        parsed
    }
}

pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(CryptoError::FrameTooLarge(payload.len()));
    }
    let len =
        u32::try_from(payload.len()).map_err(|_| CryptoError::FrameTooLarge(payload.len()))?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_frame_len(header: [u8; 4]) -> Result<usize, CryptoError> {
    let len = u32::from_le_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(CryptoError::FrameTooLarge(len));
    }
    Ok(len)
}

fn decode_spki_pub(b64: &str) -> Result<PublicKey, CryptoError> {
    let der = B64
        .decode(b64)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    PublicKey::from_public_key_der(&der).map_err(|e| CryptoError::InvalidPublicKey(e.to_string()))
}

fn decode_nonce32(b64: &str) -> Result<[u8; 32], CryptoError> {
    let raw = B64
        .decode(b64)
        .map_err(|e| CryptoError::InvalidBase64(e.to_string()))?;
    if raw.len() != 32 {
        return Err(CryptoError::InvalidNonceLength(raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}
