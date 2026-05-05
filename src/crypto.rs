/// Trait that abstracts the post-quantum signing operations.
///
/// Implement this to plug in a different cryptographic backend
/// (e.g. something other than libcrux).
pub trait CryptoProvider {
    type KeyPair: KeyPair;

    /// Generate a fresh signing key pair.
    fn generate_keypair(&self) -> Result<Self::KeyPair, crate::Error>;

    /// Reconstruct a key pair from serialized key material.
    fn keypair_from_bytes(
        &self,
        signing_key: &[u8],
        verification_key: &[u8],
    ) -> Result<Self::KeyPair, crate::Error>;

    /// Sign `message` and return the raw signature bytes.
    fn sign(&self, keys: &Self::KeyPair, message: &[u8]) -> Result<Vec<u8>, crate::Error>;

    /// Return the raw public (verification) key bytes.
    fn public_key_bytes(&self, keys: &Self::KeyPair) -> Vec<u8>;
}

/// Minimal interface for a key pair so callers can persist keys.
pub trait KeyPair {
    /// Serialized signing (private) key bytes.
    fn signing_key_bytes(&self) -> Vec<u8>;

    /// Serialized verification (public) key bytes.
    fn verification_key_bytes(&self) -> Vec<u8>;
}

// ---------------------------------------------------------------------------
// Default implementation: libcrux ML-DSA-44
// ---------------------------------------------------------------------------

use libcrux_ml_dsa::ml_dsa_44;

pub struct LibcruxKeyPair {
    pub signing_key: ml_dsa_44::MLDSA44SigningKey,
    pub verification_key: ml_dsa_44::MLDSA44VerificationKey,
}

impl KeyPair for LibcruxKeyPair {
    fn signing_key_bytes(&self) -> Vec<u8> {
        self.signing_key.as_ref().to_vec()
    }

    fn verification_key_bytes(&self) -> Vec<u8> {
        self.verification_key.as_ref().to_vec()
    }
}

/// [`CryptoProvider`] backed by `libcrux-ml-dsa` (ML-DSA-44 / FIPS 204).
pub struct LibcruxProvider;

fn random_bytes<const N: usize>() -> Result<[u8; N], crate::Error> {
    let mut buf = [0u8; N];
    getrandom::getrandom(&mut buf).map_err(|_| crate::Error::Rng)?;
    Ok(buf)
}

impl CryptoProvider for LibcruxProvider {
    type KeyPair = LibcruxKeyPair;

    fn generate_keypair(&self) -> Result<Self::KeyPair, crate::Error> {
        let randomness: [u8; 32] = random_bytes()?;
        let kp = ml_dsa_44::generate_key_pair(randomness);
        Ok(LibcruxKeyPair {
            signing_key: kp.signing_key,
            verification_key: kp.verification_key,
        })
    }

    fn keypair_from_bytes(
        &self,
        signing_key: &[u8],
        verification_key: &[u8],
    ) -> Result<Self::KeyPair, crate::Error> {
        let sk: [u8; 2560] = signing_key
            .try_into()
            .map_err(|_| crate::Error::InvalidKey("signing key must be 2560 bytes"))?;
        let vk: [u8; 1312] = verification_key
            .try_into()
            .map_err(|_| crate::Error::InvalidKey("verification key must be 1312 bytes"))?;
        Ok(LibcruxKeyPair {
            signing_key: ml_dsa_44::MLDSA44SigningKey::new(sk),
            verification_key: ml_dsa_44::MLDSA44VerificationKey::new(vk),
        })
    }

    fn sign(&self, keys: &Self::KeyPair, message: &[u8]) -> Result<Vec<u8>, crate::Error> {
        let randomness: [u8; 32] = random_bytes()?;
        let sig = ml_dsa_44::sign(&keys.signing_key, message, b"", randomness)
            .map_err(|_| crate::Error::Signing)?;
        Ok(sig.as_ref().to_vec())
    }

    fn public_key_bytes(&self, keys: &Self::KeyPair) -> Vec<u8> {
        keys.verification_key.as_ref().to_vec()
    }
}
