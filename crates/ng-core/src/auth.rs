use std::collections::HashMap;
use std::sync::Mutex;

use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Algorithm, Argon2, Params, Version,
};
use chrono::{DateTime, Duration, Utc};
use ng_protocol::types::{AuthGrantDto, CallerIdentity, OperationScope};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{CoreError, CoreResult};
use crate::hmac_util::MasterKey;

/// Production OWASP-aligned Argon2id parameters (64 MiB, 3 iterations, 1 lane).
pub const DEFAULT_ARGON2_M_COST_KIB: u32 = 65_536;
pub const DEFAULT_ARGON2_T_COST: u32 = 3;
pub const DEFAULT_ARGON2_P_COST: u32 = 1;

/// Strict verification bounds (prevents resource-exhaustion DoS from tampered PHC strings).
pub const MIN_VERIFY_M_COST_KIB: u32 = 8_192;
pub const MAX_VERIFY_M_COST_KIB: u32 = 131_072;
pub const MIN_VERIFY_T_COST: u32 = 1;
pub const MAX_VERIFY_T_COST: u32 = 6;
pub const MIN_VERIFY_P_COST: u32 = 1;
pub const MAX_VERIFY_P_COST: u32 = 4;

/// Failure threshold before exponential backoff engages.
pub const RATE_LIMIT_THRESHOLD: u32 = 5;

#[derive(Debug, Clone, Copy)]
pub struct Argon2Config {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for Argon2Config {
    fn default() -> Self {
        Self {
            m_cost_kib: DEFAULT_ARGON2_M_COST_KIB,
            t_cost: DEFAULT_ARGON2_T_COST,
            p_cost: DEFAULT_ARGON2_P_COST,
        }
    }
}

impl Argon2Config {
    /// Lightweight bounds-compliant parameters strictly for unit tests.
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: MIN_VERIFY_M_COST_KIB,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Validates administrator password complexity.
pub fn validate_password_strength(password: &str) -> CoreResult<()> {
    if password.len() < 10 {
        return Err(CoreError::WeakPassword(
            "Password must be at least 10 characters long.".to_string(),
        ));
    }
    if password.len() > 256 {
        return Err(CoreError::WeakPassword(
            "Password must not exceed 256 characters.".to_string(),
        ));
    }
    let has_upper = password.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = password.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = password.chars().any(|c| c.is_ascii_digit());
    let has_symbol = password.chars().any(|c| !c.is_alphanumeric());
    let classes = [has_upper, has_lower, has_digit, has_symbol]
        .into_iter()
        .filter(|b| *b)
        .count();
    if classes < 3 {
        return Err(CoreError::WeakPassword(
            "Password must include at least 3 character classes (uppercase, lowercase, digits, symbols)."
                .to_string(),
        ));
    }
    Ok(())
}

/// Generates a 256-bit cryptographic Recovery Key formatted in 8 groups of 8 Crockford Base32 chars.
pub fn generate_recovery_key() -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut raw = [0u8; 32];
    rand::fill(&mut raw);

    // 256 bits -> 52 base32 chars; extend with 12 more random bytes (40B total = 320 bits = 64 base32 chars = 8x8 groups)
    let mut ext = [0u8; 40];
    ext[..32].copy_from_slice(&raw);
    rand::fill(&mut ext[32..]);
    raw.zeroize();

    let mut out = String::with_capacity(71);
    let mut bit_buf: u16 = 0;
    let mut bit_count: u8 = 0;
    let mut emitted = 0usize;
    for byte in ext {
        bit_buf = (bit_buf << 8) | u16::from(byte);
        bit_count += 8;
        while bit_count >= 5 && emitted < 64 {
            bit_count -= 5;
            let idx = ((bit_buf >> bit_count) & 0x1F) as usize;
            if emitted > 0 && emitted.is_multiple_of(8) {
                out.push('-');
            }
            out.push(ALPHABET[idx] as char);
            emitted += 1;
        }
    }
    ext.zeroize();
    out
}

pub fn normalize_recovery_key(input: &str) -> String {
    input.trim().to_ascii_uppercase().replace(['-', ' '], "")
}

pub fn hash_secret(secret: &[u8], config: Argon2Config) -> CoreResult<String> {
    let params = Params::new(config.m_cost_kib, config.t_cost, config.p_cost, Some(32))
        .map_err(|e| CoreError::Crypto(format!("invalid Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let phc = argon2
        .hash_password(secret)
        .map_err(|e| CoreError::Crypto(format!("Argon2id hashing failed: {e}")))?;
    Ok(phc.to_string())
}

pub fn verify_secret(secret: &[u8], stored_phc: &str) -> CoreResult<bool> {
    let parsed = PasswordHash::new(stored_phc)
        .map_err(|e| CoreError::Crypto(format!("corrupt password hash format: {e}")))?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err(CoreError::Crypto(
            "unsupported password hash algorithm".to_string(),
        ));
    }

    let m_cost = parsed
        .params
        .get_decimal("m")
        .ok_or_else(|| CoreError::Crypto("missing Argon2id m parameter".to_string()))?;
    let t_cost = parsed
        .params
        .get_decimal("t")
        .ok_or_else(|| CoreError::Crypto("missing Argon2id t parameter".to_string()))?;
    let p_cost = parsed
        .params
        .get_decimal("p")
        .ok_or_else(|| CoreError::Crypto("missing Argon2id p parameter".to_string()))?;

    if !(MIN_VERIFY_M_COST_KIB..=MAX_VERIFY_M_COST_KIB).contains(&m_cost)
        || !(MIN_VERIFY_T_COST..=MAX_VERIFY_T_COST).contains(&t_cost)
        || !(MIN_VERIFY_P_COST..=MAX_VERIFY_P_COST).contains(&p_cost)
    {
        return Err(CoreError::Crypto(format!(
            "Argon2id parameters outside safe bounds (m={m_cost}, t={t_cost}, p={p_cost})"
        )));
    }

    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| CoreError::Crypto(format!("invalid stored Argon2id params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    Ok(argon2.verify_password(secret, &parsed).is_ok())
}

/// Computes exponential backoff lockout duration in seconds given total consecutive failures.
pub fn compute_lockout_secs(failed_attempts: u32) -> Option<u64> {
    if failed_attempts < RATE_LIMIT_THRESHOLD {
        return None;
    }
    let exp = failed_attempts - RATE_LIMIT_THRESHOLD;
    let secs = match exp {
        0 => 15,
        1 => 30,
        2 => 60,
        3 => 120,
        _ => 300,
    };
    Some(secs)
}

#[derive(Debug, Clone)]
struct GrantRecord {
    scope: OperationScope,
    caller_sid: String,
    caller_pid: u32,
    expires_at: DateTime<Utc>,
    single_use: bool,
    mac_hex: String,
}

/// Ephemeral in-memory operation-scoped authorization token manager.
/// Tokens are signed with a per-boot random 256-bit key and invalidated automatically on restart.
pub struct ScopedTokenManager {
    signing_key: MasterKey,
    grants: Mutex<HashMap<String, GrantRecord>>,
}

impl Default for ScopedTokenManager {
    fn default() -> Self {
        Self::new()
    }
}

impl ScopedTokenManager {
    pub fn new() -> Self {
        Self {
            signing_key: MasterKey::generate(),
            grants: Mutex::new(HashMap::new()),
        }
    }

    pub fn issue(
        &self,
        caller: &CallerIdentity,
        scope: OperationScope,
        now: DateTime<Utc>,
    ) -> CoreResult<AuthGrantDto> {
        let token_id = Uuid::new_v4().to_string();
        let single_use = scope.is_single_use();
        let expires_at = now + Duration::seconds(scope.default_ttl_secs());
        let payload = Self::canonical_payload(
            &token_id,
            scope,
            &caller.sid,
            caller.pid,
            expires_at,
            single_use,
        );
        let mac_hex = self
            .signing_key
            .hmac_hex("NG_SCOPED_TOKEN_V1", payload.as_bytes())?;
        let token = format!("{token_id}.{mac_hex}");

        let record = GrantRecord {
            scope,
            caller_sid: caller.sid.clone(),
            caller_pid: caller.pid,
            expires_at,
            single_use,
            mac_hex,
        };

        let mut guard = self
            .grants
            .lock()
            .map_err(|_| CoreError::Crypto("token store lock poisoned".to_string()))?;
        guard.retain(|_, v| v.expires_at > now);
        guard.insert(token_id, record);

        Ok(AuthGrantDto {
            token,
            scope,
            single_use,
            expires_at_utc: expires_at,
        })
    }

    pub fn authorize(
        &self,
        raw_token: &str,
        caller: &CallerIdentity,
        required_scope: OperationScope,
        now: DateTime<Utc>,
    ) -> CoreResult<()> {
        let Some((token_id, provided_mac)) = raw_token.split_once('.') else {
            return Err(CoreError::Unauthorized(
                "Malformed authorization token.".to_string(),
            ));
        };

        let mut guard = self
            .grants
            .lock()
            .map_err(|_| CoreError::Crypto("token store lock poisoned".to_string()))?;
        guard.retain(|_, v| v.expires_at > now);

        let record = guard.get(token_id).cloned().ok_or_else(|| {
            CoreError::Unauthorized("Authorization token is invalid or expired.".to_string())
        })?;

        // Constant-time MAC verification
        if provided_mac.len() != record.mac_hex.len()
            || !bool::from(provided_mac.as_bytes().ct_eq(record.mac_hex.as_bytes()))
        {
            return Err(CoreError::Unauthorized(
                "Authorization token signature verification failed.".to_string(),
            ));
        }

        if record.expires_at <= now {
            guard.remove(token_id);
            return Err(CoreError::Unauthorized(
                "Authorization token has expired.".to_string(),
            ));
        }

        if record.caller_sid != caller.sid || record.caller_pid != caller.pid {
            return Err(CoreError::Unauthorized(
                "Authorization token is bound to a different Windows caller identity.".to_string(),
            ));
        }

        if record.scope != required_scope {
            return Err(CoreError::ScopeMismatch {
                required: required_scope.as_str().to_string(),
                actual: record.scope.as_str().to_string(),
            });
        }

        if record.single_use {
            guard.remove(token_id);
        }

        Ok(())
    }

    pub fn revoke(&self, raw_token: &str, caller: &CallerIdentity) -> CoreResult<bool> {
        let Some((token_id, _)) = raw_token.split_once('.') else {
            return Ok(false);
        };
        let mut guard = self
            .grants
            .lock()
            .map_err(|_| CoreError::Crypto("token store lock poisoned".to_string()))?;
        if let Some(existing) = guard.get(token_id) {
            if existing.caller_sid == caller.sid {
                guard.remove(token_id);
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn revoke_all(&self) -> CoreResult<()> {
        let mut guard = self
            .grants
            .lock()
            .map_err(|_| CoreError::Crypto("token store lock poisoned".to_string()))?;
        guard.clear();
        Ok(())
    }

    fn canonical_payload(
        token_id: &str,
        scope: OperationScope,
        caller_sid: &str,
        caller_pid: u32,
        expires_at: DateTime<Utc>,
        single_use: bool,
    ) -> String {
        format!(
            "{token_id}|{}|{caller_sid}|{caller_pid}|{}|{single_use}",
            scope.as_str(),
            expires_at.to_rfc3339()
        )
    }
}
