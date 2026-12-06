//! Encryption of secrets at rest (signing keys, TOTP secrets) with a master
//! key that lives outside the database: a database file or backup on its own
//! then reveals none of them.
//!
//! Format: `WKv1` | 24-byte random nonce | XChaCha20-Poly1305 ciphertext+tag.
//! The row's identity is bound in as associated data, so ciphertexts cannot
//! be swapped between rows. Values without the marker are plain (databases
//! created before a key was configured) and stay readable.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

pub const MARKER: &[u8; 4] = b"WKv1";

pub struct Vault {
    cipher: XChaCha20Poly1305,
}

impl Vault {
    pub fn from_key(key: &[u8; 32]) -> Vault {
        Vault {
            cipher: XChaCha20Poly1305::new(&Key::from(*key)),
        }
    }

    /// `text` is the base64url form printed by `tebekey master-key generate`.
    pub fn from_encoded(text: &str) -> Result<Vault, String> {
        let bytes =
            crate::util::b64_decode(text.trim()).ok_or("the master key is not valid base64url")?;
        let key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "the master key must be exactly 32 bytes".to_string())?;
        Ok(Vault::from_key(&key))
    }

    pub fn generate_encoded() -> String {
        crate::util::b64(&crate::util::random_bytes::<32>())
    }

    pub fn seal(&self, aad: &str, plain: &[u8]) -> Vec<u8> {
        let nonce = crate::util::random_bytes::<24>();
        let ct = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: aad.as_bytes(),
                },
            )
            .expect("encryption cannot fail");
        let mut out = MARKER.to_vec();
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, aad: &str, stored: &[u8]) -> Result<Vec<u8>, String> {
        if stored.len() < MARKER.len() + 24 + 16 {
            return Err("encrypted value is truncated".into());
        }
        let (nonce, ct) = stored[MARKER.len()..].split_at(24);
        let nonce = XNonce::try_from(nonce).map_err(|_| "bad nonce".to_string())?;
        self.cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ct,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| {
                "cannot decrypt a stored secret: wrong master key, or the data was altered"
                    .to_string()
            })
    }
}

pub fn is_sealed(stored: &[u8]) -> bool {
    stored.starts_with(MARKER)
}

/// Seals with the vault if there is one, otherwise stores plain.
pub fn seal_opt(vault: Option<&Vault>, aad: &str, plain: &[u8]) -> Vec<u8> {
    match vault {
        Some(v) => v.seal(aad, plain),
        None => plain.to_vec(),
    }
}

pub fn open_opt(vault: Option<&Vault>, aad: &str, stored: &[u8]) -> Result<Vec<u8>, String> {
    if !is_sealed(stored) {
        return Ok(stored.to_vec());
    }
    match vault {
        Some(v) => v.open(aad, stored),
        None => Err("the data holds encrypted secrets: give the master key (--master-key-file or TEBEKEY_MASTER_KEY)".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_binding() {
        let v = Vault::from_key(&[7u8; 32]);
        let sealed = v.seal("row:a", b"secret bytes");
        assert!(is_sealed(&sealed));
        assert!(!sealed.windows(12).any(|w| w == b"secret bytes"));
        assert_eq!(v.open("row:a", &sealed).unwrap(), b"secret bytes");
        assert!(v.open("row:b", &sealed).is_err(), "bound to its row");
        assert_ne!(
            v.seal("row:a", b"x"),
            v.seal("row:a", b"x"),
            "fresh nonce every time"
        );
    }

    #[test]
    fn wrong_key_and_tampering() {
        let v = Vault::from_key(&[7u8; 32]);
        let other = Vault::from_key(&[8u8; 32]);
        let mut sealed = v.seal("r", b"data");
        assert!(other.open("r", &sealed).is_err());
        let last = sealed.len() - 1;
        sealed[last] ^= 1;
        assert!(v.open("r", &sealed).is_err());
        assert!(v.open("r", &sealed[..20]).is_err());
    }

    #[test]
    fn plain_values_pass_through_and_missing_key_is_reported() {
        assert_eq!(open_opt(None, "r", b"plain").unwrap(), b"plain");
        let v = Vault::from_key(&[1u8; 32]);
        assert_eq!(open_opt(Some(&v), "r", b"plain").unwrap(), b"plain");
        let sealed = v.seal("r", b"x");
        assert!(
            open_opt(None, "r", &sealed)
                .unwrap_err()
                .contains("master key")
        );
    }

    #[test]
    fn key_encoding() {
        let k = Vault::generate_encoded();
        assert!(Vault::from_encoded(&k).is_ok());
        assert!(Vault::from_encoded("short").is_err());
        assert!(Vault::from_encoded("!!!").is_err());
        assert_ne!(k, Vault::generate_encoded());
    }
}
