//! JWT signing (RS256) and the JWKS document.

use crate::util::b64;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::sha2::Sha256;
use rsa::signature::{RandomizedSigner, SignatureEncoding};
use rsa::traits::PublicKeyParts;
use rsa::{Generate, PrivateKey};
use serde_json::{Value, json};

pub struct SigningKeyPair {
    pub kid: String,
    key: PrivateKey,
}

impl SigningKeyPair {
    pub fn generate(kid: String) -> Self {
        SigningKeyPair {
            kid,
            key: PrivateKey::generate(),
        }
    }

    pub fn from_der(kid: String, der: &[u8]) -> Result<Self, String> {
        let key = PrivateKey::from_pkcs8_der(der).map_err(|e| e.to_string())?;
        Ok(SigningKeyPair { kid, key })
    }

    pub fn to_der(&self) -> Vec<u8> {
        self.key
            .to_pkcs8_der()
            .expect("encode key")
            .as_bytes()
            .to_vec()
    }

    pub fn jwk(&self) -> Value {
        let public = self.key.to_public_key();
        json!({
            "kty": "RSA", "use": "sig", "alg": "RS256", "kid": self.kid,
            "n": b64(&public.n().to_be_bytes_trimmed_vartime()),
            "e": b64(&public.e().to_be_bytes_trimmed_vartime()),
        })
    }

    /// RSASSA-PKCS1-v1_5 with SHA-256 over arbitrary bytes (XML signatures, certificates).
    pub fn sign_bytes(&self, data: &[u8]) -> Vec<u8> {
        let signer = SigningKey::<Sha256>::new(self.key.clone());
        signer
            .sign_with_rng(&mut rsa::rand_core::UnwrapErr(getrandom::SysRng), data)
            .to_bytes()
            .to_vec()
    }

    /// DER SubjectPublicKeyInfo.
    pub fn public_key_der(&self) -> Vec<u8> {
        use rsa::pkcs8::EncodePublicKey;
        self.key
            .to_public_key()
            .to_public_key_der()
            .expect("encode public key")
            .as_bytes()
            .to_vec()
    }

    pub fn sign(&self, claims: &Value) -> String {
        let header = json!({"alg": "RS256", "typ": "JWT", "kid": self.kid});
        let input = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let signer = SigningKey::<Sha256>::new(self.key.clone());
        let sig = signer.sign_with_rng(
            &mut rsa::rand_core::UnwrapErr(getrandom::SysRng),
            input.as_bytes(),
        );
        format!("{input}.{}", b64(&sig.to_bytes()))
    }
}

/// RSASSA-PKCS1-v1_5 / SHA-256 verification with a DER SubjectPublicKeyInfo.
pub fn verify_rsa_sha256(spki_der: &[u8], data: &[u8], sig: &[u8]) -> bool {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    let Ok(key) = rsa::PublicKey::from_public_key_der(spki_der) else {
        return false;
    };
    let Ok(sig) = Signature::try_from(sig) else {
        return false;
    };
    VerifyingKey::<Sha256>::new(key).verify(data, &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::signature::Verifier;

    #[test]
    fn sign_verify_and_reload() {
        let k = SigningKeyPair::generate("k1".into());
        let k2 = SigningKeyPair::from_der("k1".into(), &k.to_der()).unwrap();
        let jwt = k2.sign(&json!({"sub": "u1"}));
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let sig =
            Signature::try_from(crate::util::b64_decode(parts[2]).unwrap().as_slice()).unwrap();
        let vk = VerifyingKey::<Sha256>::new(k.key.to_public_key());
        vk.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .unwrap();
        let data = b"SAMLRequest=x&SigAlg=y";
        let sig = k.sign_bytes(data);
        assert!(verify_rsa_sha256(&k.public_key_der(), data, &sig));
        assert!(!verify_rsa_sha256(&k.public_key_der(), b"other", &sig));
        let jwk = k.jwk();
        assert_eq!(jwk["e"], "AQAB");
        assert_eq!(jwk["kid"], "k1");
    }
}
