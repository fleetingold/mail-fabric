// RIK seed loading and detached Ed25519 helpers for the offline bundle CLI.
//
// The seed file is TEST/MANAGEMENT material: a single 32-byte Ed25519 seed
// encoded as 64 lower-case hex characters or 43 base64url characters. The
// transport (`src/transport/`) never holds a private key; only this offline CLI
// signs, and only the bundle document.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use super::key_provider::{read_seed_bytes, zero_bytes};
use super::CliError;

#[derive(Debug)]
pub struct RikKey {
    pub signing: SigningKey,
    pub key_id: String,
}

impl RikKey {
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    pub fn sign(&self, message: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(self.signing.sign(message).to_bytes())
    }
}

fn decode_seed(text: &str) -> Option<[u8; 32]> {
    let trimmed = text.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut seed = [0u8; 32];
        for index in 0..32 {
            let pair = &trimmed[index * 2..index * 2 + 2];
            seed[index] = u8::from_str_radix(pair, 16).ok()?;
        }
        return Some(seed);
    }
    if trimmed.len() != 43
        || !trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return None;
    }
    let mut decoded = URL_SAFE_NO_PAD.decode(trimmed.as_bytes()).ok()?;
    if decoded.len() != 32 {
        zero_bytes(&mut decoded);
        return None;
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&decoded);
    zero_bytes(&mut decoded);
    Some(seed)
}

/// Load a 32-byte Ed25519 seed file using the historical plaintext provider.
pub fn load_rik_key(path: &str, key_id: &str) -> Result<RikKey, CliError> {
    load_rik_key_with_provider(path, key_id, None)
}

/// Load a 32-byte Ed25519 seed through `plaintext` (default) or Windows DPAPI.
/// A malformed key never falls back to a generated or zero key.
pub fn load_rik_key_with_provider(
    path: &str,
    key_id: &str,
    provider: Option<&str>,
) -> Result<RikKey, CliError> {
    let mut raw = read_seed_bytes(path, provider)?;
    let (decoded, invalid_utf8) = match std::str::from_utf8(&raw) {
        Ok(text) => (decode_seed(text), false),
        Err(_) => (None, true),
    };
    zero_bytes(&mut raw);
    if invalid_utf8 {
        return Err(CliError::new(
            "E_PROTO",
            "rik_key_invalid",
            "RIK seed file is not valid UTF-8",
        ));
    }
    let Some(mut seed) = decoded else {
        return Err(CliError::new(
            "E_PROTO",
            "rik_key_invalid",
            "RIK seed must be 64 hex characters or 43 base64url characters",
        ));
    };
    if key_id.is_empty() || key_id.chars().count() > 128 {
        zero_bytes(&mut seed);
        return Err(CliError::new(
            "E_PROTO",
            "rik_key_id_invalid",
            "RIK key id must be 1..=128 characters",
        ));
    }
    let signing = SigningKey::from_bytes(&seed);
    zero_bytes(&mut seed);
    Ok(RikKey {
        signing,
        key_id: key_id.to_string(),
    })
}

/// Verify one detached Ed25519 signature (base64url, 64 bytes) over `message`.
pub fn verify_detached(public_key: &[u8; 32], message: &[u8], signature: &str) -> bool {
    let Ok(decoded) = URL_SAFE_NO_PAD.decode(signature.as_bytes()) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(decoded.as_slice()) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    key.verify_strict(message, &Signature::from_bytes(&bytes))
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_file_accepts_hex_and_base64url() {
        let seed = [0x22u8; 32];
        assert_eq!(decode_seed(&"22".repeat(32)), Some(seed));
        assert_eq!(
            decode_seed(&URL_SAFE_NO_PAD.encode(seed)),
            Some(seed)
        );
        assert_eq!(decode_seed("00"), None);
        assert_eq!(decode_seed(""), None);
    }

    #[test]
    fn detached_signature_round_trips() {
        let key = RikKey {
            signing: SigningKey::from_bytes(&[0x11u8; 32]),
            key_id: "rik-test".to_string(),
        };
        let signature = key.sign(b"bundle body");
        assert!(verify_detached(
            &key.verifying_key().to_bytes(),
            b"bundle body",
            &signature
        ));
        assert!(!verify_detached(
            &key.verifying_key().to_bytes(),
            b"other body",
            &signature
        ));
        assert!(!verify_detached(
            &key.verifying_key().to_bytes(),
            b"bundle body",
            "not-base64!"
        ));
    }
}
