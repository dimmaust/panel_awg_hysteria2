use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use scrypt::{Params, scrypt};
use thiserror::Error;

const SALT_LEN: usize = 16;
const DIGEST_LEN: usize = 64;
const LOG_N: u8 = 14;
const R: u32 = 8;
const P: u32 = 1;

#[derive(Debug, Error)]
pub enum PasswordError {
    #[error("secure random source failed: {0}")]
    Random(String),
    #[error("scrypt parameters are invalid")]
    InvalidParameters,
    #[error("scrypt derivation failed")]
    Derivation,
}

pub fn hash_password(password: &str) -> Result<String, PasswordError> {
    let mut salt = [0_u8; SALT_LEN];
    getrandom::fill(&mut salt).map_err(|error| PasswordError::Random(error.to_string()))?;
    let digest = derive(password.as_bytes(), &salt, DIGEST_LEN)?;
    Ok(format!(
        "scrypt${salt_b64}${digest_b64}",
        salt_b64 = STANDARD.encode(salt),
        digest_b64 = STANDARD.encode(digest)
    ))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let mut parts = stored.split('$');
    if parts.next() != Some("scrypt") {
        return false;
    }
    let (Some(salt), Some(expected), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    let Ok(salt) = STANDARD.decode(salt) else {
        return false;
    };
    let Ok(expected) = STANDARD.decode(expected) else {
        return false;
    };
    if salt.len() != SALT_LEN || expected.len() != DIGEST_LEN {
        return false;
    }
    let Ok(candidate) = derive(password.as_bytes(), &salt, expected.len()) else {
        return false;
    };
    constant_time_eq(&candidate, &expected)
}

pub fn new_csrf_token() -> Result<String, PasswordError> {
    let mut token = [0_u8; 32];
    getrandom::fill(&mut token).map_err(|error| PasswordError::Random(error.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(token))
}

pub fn verify_csrf(expected: &str, provided: &str) -> bool {
    constant_time_eq(expected.as_bytes(), provided.as_bytes())
}

fn derive(password: &[u8], salt: &[u8], output_len: usize) -> Result<Vec<u8>, PasswordError> {
    let params = Params::new(LOG_N, R, P).map_err(|_| PasswordError::InvalidParameters)?;
    let mut output = vec![0_u8; output_len];
    scrypt(password, salt, &params, &mut output).map_err(|_| PasswordError::Derivation)?;
    Ok(output)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= *left ^ *right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::{hash_password, new_csrf_token, verify_csrf, verify_password};

    const PYTHON_FIXTURE: &str = "scrypt$AAECAwQFBgcICQoLDA0ODw==$11kKyiyYAc8G7rp3KmncMc44YlkdllIqxOa7pq0fMaUtb3NvK4WtqmJiM16xEuVvAU9BejfXS+De92abLFHCng==";

    #[test]
    fn verifies_hash_created_by_python_hashlib_scrypt() {
        assert!(verify_password(
            "correct horse battery staple",
            PYTHON_FIXTURE
        ));
        assert!(!verify_password("wrong password", PYTHON_FIXTURE));
    }

    #[test]
    fn creates_hash_in_the_existing_python_storage_format() {
        let encoded = hash_password("a new long password").unwrap();
        assert!(encoded.starts_with("scrypt$"));
        assert_eq!(encoded.split('$').count(), 3);
        assert!(verify_password("a new long password", &encoded));
        assert!(!verify_password("another password", &encoded));
    }

    #[test]
    fn rejects_malformed_or_unsupported_hashes() {
        for encoded in [
            "",
            "pbkdf2$abc",
            "scrypt$bad$hash",
            "scrypt$$",
            "scrypt$AA==$AA==",
        ] {
            assert!(!verify_password("password", encoded), "{encoded}");
        }
    }

    #[test]
    fn csrf_token_is_random_url_safe_and_compared_exactly() {
        let first = new_csrf_token().unwrap();
        let second = new_csrf_token().unwrap();
        assert_eq!(first.len(), 43);
        assert_ne!(first, second);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        );
        assert!(verify_csrf(&first, &first));
        assert!(!verify_csrf(&first, &second));
    }
}
