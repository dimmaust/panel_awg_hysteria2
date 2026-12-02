use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha1::{Digest, Sha1};

type HmacSha1 = Hmac<Sha1>;

const SALT: &[u8] = b"itsdangerous.Signer";
const SIGNER_SUFFIX: &[u8] = b"signer";

/// Starlette SessionMiddleware-compatible signed client-side session codec.
/// The cookie remains signed, not encrypted, exactly as in the Python runtime.
#[derive(Debug, Clone)]
pub struct SessionCodec {
    signing_key: Vec<u8>,
    max_age: u64,
}

impl SessionCodec {
    pub fn new(secret: &str, max_age: u64) -> Self {
        let mut material = Vec::with_capacity(SALT.len() + SIGNER_SUFFIX.len() + secret.len());
        material.extend_from_slice(SALT);
        material.extend_from_slice(SIGNER_SUFFIX);
        material.extend_from_slice(secret.as_bytes());
        let signing_key = Sha1::digest(material).to_vec();
        Self {
            signing_key,
            max_age,
        }
    }

    pub fn encode(&self, session: &Value, timestamp: u64) -> Result<String, serde_json::Error> {
        let json = serde_json::to_vec(session)?;
        let payload = STANDARD.encode(json);
        let timestamp = URL_SAFE_NO_PAD.encode(timestamp.to_be_bytes().trim_start_matches_zero());
        let signed = format!("{payload}.{timestamp}");
        let mut mac =
            HmacSha1::new_from_slice(&self.signing_key).expect("HMAC accepts a key of any length");
        mac.update(signed.as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("{signed}.{signature}"))
    }

    pub fn decode(&self, cookie: &str, now: u64) -> Option<Value> {
        let (signed, signature) = cookie.rsplit_once('.')?;
        let (payload, timestamp) = signed.rsplit_once('.')?;
        let signature = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let mut mac = HmacSha1::new_from_slice(&self.signing_key).ok()?;
        mac.update(signed.as_bytes());
        mac.verify_slice(&signature).ok()?;

        let timestamp = URL_SAFE_NO_PAD.decode(timestamp).ok()?;
        if timestamp.is_empty() || timestamp.len() > 8 {
            return None;
        }
        let mut timestamp_bytes = [0_u8; 8];
        timestamp_bytes[8 - timestamp.len()..].copy_from_slice(&timestamp);
        let signed_at = u64::from_be_bytes(timestamp_bytes);
        let age = now.checked_sub(signed_at)?;
        if age > self.max_age {
            return None;
        }
        let json = STANDARD.decode(payload).ok()?;
        let session: Value = serde_json::from_slice(&json).ok()?;
        session.as_object()?;
        Some(session)
    }
}

trait TrimStartMatchesZero {
    fn trim_start_matches_zero(&self) -> &[u8];
}

impl TrimStartMatchesZero for [u8; 8] {
    fn trim_start_matches_zero(&self) -> &[u8] {
        let first = self.iter().position(|byte| *byte != 0).unwrap_or(7);
        &self[first..]
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::SessionCodec;

    const PYTHON_COOKIE: &str = "eyJhZG1pbl9pZCI6MSwiY3NyZiI6ImFiYyIsImZvcmNlX3Bhc3N3b3JkIjpmYWxzZX0=.ZVPxAA.5VCs3Kr2c3f8A8beODDtnZiDRKs";
    const PYTHON_TIMESTAMP: u64 = 1_700_000_000;

    #[test]
    fn reads_cookie_created_by_starlette_itsdangerous() {
        let codec = SessionCodec::new(&"s".repeat(32), 8 * 60 * 60);
        let session = codec.decode(PYTHON_COOKIE, PYTHON_TIMESTAMP + 10).unwrap();
        assert_eq!(
            session,
            json!({"admin_id":1,"csrf":"abc","force_password":false})
        );
    }

    #[test]
    fn emits_cookie_byte_for_byte_compatible_with_starlette() {
        let codec = SessionCodec::new(&"s".repeat(32), 8 * 60 * 60);
        let session = json!({"admin_id":1,"csrf":"abc","force_password":false});
        assert_eq!(
            codec.encode(&session, PYTHON_TIMESTAMP).unwrap(),
            PYTHON_COOKIE
        );
    }

    #[test]
    fn rejects_tampered_expired_and_future_cookies() {
        let codec = SessionCodec::new(&"s".repeat(32), 100);
        assert!(
            codec
                .decode(PYTHON_COOKIE, PYTHON_TIMESTAMP + 101)
                .is_none()
        );
        assert!(codec.decode(PYTHON_COOKIE, PYTHON_TIMESTAMP - 1).is_none());
        let tampered = PYTHON_COOKIE.replace("ZVPxAA", "ZVPxAB");
        assert!(codec.decode(&tampered, PYTHON_TIMESTAMP + 10).is_none());
    }
}
