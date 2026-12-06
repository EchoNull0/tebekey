//! Password hashing (argon2id).

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Argon2, PasswordHash};

pub fn hash_password(password: &str) -> Result<String, String> {
    let h = Argon2::default().hash_password(password.as_bytes()).map_err(|e| e.to_string())?;
    Ok(h.to_string())
}

/// Verifies against `stored`. Always does the same work, even for an unknown
/// user (`stored` = None), so timing does not reveal which names exist.
pub fn verify_password(password: &str, stored: Option<&str>) -> bool {
    let dummy = dummy_hash();
    let (hash, real) = match stored {
        Some(s) => (s.to_string(), true),
        None => (dummy, false),
    };
    let Ok(parsed) = PasswordHash::new(&hash) else { return false };
    let ok = Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok();
    ok && real
}

fn dummy_hash() -> String {
    use std::sync::OnceLock;
    static D: OnceLock<String> = OnceLock::new();
    D.get_or_init(|| hash_password("wicket-dummy-password").expect("hash")).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = hash_password("hunter2").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("hunter2", Some(&h)));
        assert!(!verify_password("hunter3", Some(&h)));
        assert!(!verify_password("hunter2", None));
        assert!(!verify_password("x", Some("garbage")));
    }
}
