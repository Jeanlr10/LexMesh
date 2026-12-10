use pqcrypto_falcon::falcon512;
use pqcrypto_traits::sign::{DetachedSignature, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub type Hash256 = [u8; 32];

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid Falcon-512 public key bytes")]
    InvalidPublicKey,
    #[error("invalid Falcon-512 signature bytes")]
    InvalidSignature,
    #[error("Falcon-512 signature verification failed")]
    VerificationFailed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyBytes(pub Vec<u8>);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureBytes(pub Vec<u8>);

pub struct Keypair {
    pk: falcon512::PublicKey,
    sk: falcon512::SecretKey,
}

impl Keypair {
    pub fn generate() -> Self {
        let (pk, sk) = falcon512::keypair();
        Self { pk, sk }
    }

    pub fn public_key_bytes(&self) -> PublicKeyBytes {
        PublicKeyBytes(self.pk.as_bytes().to_vec())
    }

    pub fn secret_key_bytes(&self) -> Vec<u8> {
        self.sk.as_bytes().to_vec()
    }

    pub fn from_bytes(pk_bytes: &[u8], sk_bytes: &[u8]) -> Result<Self, CryptoError> {
        let pk = falcon512::PublicKey::from_bytes(pk_bytes)
            .map_err(|_| CryptoError::InvalidPublicKey)?;
        let sk = falcon512::SecretKey::from_bytes(sk_bytes)
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(Self { pk, sk })
    }

    pub fn sign(&self, message: &[u8]) -> SignatureBytes {
        let sig = falcon512::detached_sign(message, &self.sk);
        SignatureBytes(sig.as_bytes().to_vec())
    }
}

pub fn verify_signature(
    message: &[u8],
    sig: &SignatureBytes,
    pk: &PublicKeyBytes,
) -> Result<(), CryptoError> {
    let pk = falcon512::PublicKey::from_bytes(&pk.0).map_err(|_| CryptoError::InvalidPublicKey)?;
    let sig = falcon512::DetachedSignature::from_bytes(&sig.0)
        .map_err(|_| CryptoError::InvalidSignature)?;
    falcon512::verify_detached_signature(&sig, message, &pk)
        .map_err(|_| CryptoError::VerificationFailed)
}

pub fn hash_bytes(data: &[u8]) -> Hash256 {
    *blake3::hash(data).as_bytes()
}

pub fn hex_short(hash: &Hash256) -> String {
    hex::encode(&hash[..6])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn falcon512_sign_and_verify() {
        let kp = Keypair::generate();
        let msg = b"lexmesh post-quantum transaction";
        let sig = kp.sign(msg);

        // Falcon-512 public keys are 897 bytes; detached signatures are ~650-690 bytes.
        assert_eq!(kp.public_key_bytes().0.len(), 897);
        assert!(sig.0.len() <= 700, "unexpectedly large Falcon-512 sig: {}", sig.0.len());

        verify_signature(msg, &sig, &kp.public_key_bytes()).expect("valid signature");
        assert!(verify_signature(b"tampered", &sig, &kp.public_key_bytes()).is_err());
    }
}
