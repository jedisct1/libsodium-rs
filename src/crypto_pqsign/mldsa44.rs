//! # ML-DSA-44 Signatures
//!
//! Lattice-based signatures, standardized in FIPS 204.
//!
//! Secret keys are large. To save space, create them from a random 32-byte seed with [`KeyPair::from_seed`], and only store the seed.
//!
//! The seed has to be kept secret, just like the key.
//!
//! ## Example
//!
//! ```rust
//! use libsodium_rs as sodium;
//! use sodium::crypto_pqsign::mldsa44;
//!
//! sodium::ensure_init().unwrap();
//!
//! let (public_key, secret_key) = mldsa44::KeyPair::generate().unwrap().into_tuple();
//!
//! let signature = mldsa44::sign_detached(b"Hello", &secret_key).unwrap();
//! assert!(mldsa44::verify_detached(&signature, b"Hello", &public_key));
//! ```

use crate::{Result, SodiumError};

/// Number of bytes in a signature (2420)
pub const BYTES: usize = libsodium_sys::crypto_pqsign_mldsa44_BYTES as usize;

/// Number of bytes in a public key (1312)
pub const PUBLICKEYBYTES: usize = libsodium_sys::crypto_pqsign_mldsa44_PUBLICKEYBYTES as usize;

/// Number of bytes in a secret key (2560)
pub const SECRETKEYBYTES: usize = libsodium_sys::crypto_pqsign_mldsa44_SECRETKEYBYTES as usize;

/// Number of bytes in a seed (32)
pub const SEEDBYTES: usize = libsodium_sys::crypto_pqsign_mldsa44_SEEDBYTES as usize;

/// Maximum number of bytes in a context (255)
pub const CONTEXTBYTES_MAX: usize = libsodium_sys::crypto_pqsign_mldsa44_CONTEXTBYTES_MAX as usize;

/// Used to verify signatures. It can be shared.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PublicKey([u8; PUBLICKEYBYTES]);

/// Used to sign messages. It is wiped from memory when dropped.
#[derive(Debug, Clone, Eq, PartialEq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct SecretKey([u8; SECRETKEYBYTES]);

pub struct KeyPair {
    pub public_key: PublicKey,
    pub secret_key: SecretKey,
}

impl_bytes_type!(PublicKey, PUBLICKEYBYTES, "public key");
impl_bytes_type!(SecretKey, SECRETKEYBYTES, "secret key");

impl KeyPair {
    pub fn generate() -> Result<Self> {
        let mut pk = [0u8; PUBLICKEYBYTES];
        let mut sk = [0u8; SECRETKEYBYTES];

        let result = unsafe {
            libsodium_sys::crypto_pqsign_mldsa44_keypair(pk.as_mut_ptr(), sk.as_mut_ptr())
        };

        if result != 0 {
            return Err(SodiumError::OperationError(
                "failed to generate ML-DSA-44 keypair".into(),
            ));
        }

        Ok(Self {
            public_key: PublicKey(pk),
            secret_key: SecretKey(sk),
        })
    }

    /// The same seed always gives the same keys.
    ///
    /// Returns an error if the seed is not [`SEEDBYTES`] bytes long.
    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        if seed.len() != SEEDBYTES {
            return Err(SodiumError::InvalidInput(format!(
                "invalid seed length: expected {}, got {}",
                SEEDBYTES,
                seed.len()
            )));
        }

        let mut pk = [0u8; PUBLICKEYBYTES];
        let mut sk = [0u8; SECRETKEYBYTES];

        let result = unsafe {
            libsodium_sys::crypto_pqsign_mldsa44_seed_keypair(
                pk.as_mut_ptr(),
                sk.as_mut_ptr(),
                seed.as_ptr(),
            )
        };

        if result != 0 {
            return Err(SodiumError::OperationError(
                "failed to generate ML-DSA-44 keypair from seed".into(),
            ));
        }

        Ok(Self {
            public_key: PublicKey(pk),
            secret_key: SecretKey(sk),
        })
    }

    pub fn into_tuple(self) -> (PublicKey, SecretKey) {
        (self.public_key, self.secret_key)
    }
}

/// Signs a message, without a context.
///
/// This can fail if the secret key is corrupted, but don't rely on it to check a key.
pub fn sign_detached(message: &[u8], secret_key: &SecretKey) -> Result<[u8; BYTES]> {
    sign_detached_ctx(message, &[], secret_key)
}

/// Signs a message that can only be verified with the same context.
///
/// Returns an error if the context is longer than [`CONTEXTBYTES_MAX`] bytes.
///
/// This can also fail if the secret key is corrupted, but don't rely on it to check a key.
pub fn sign_detached_ctx(
    message: &[u8],
    context: &[u8],
    secret_key: &SecretKey,
) -> Result<[u8; BYTES]> {
    if context.len() > CONTEXTBYTES_MAX {
        return Err(SodiumError::InvalidInput(format!(
            "context must be at most {CONTEXTBYTES_MAX} bytes, got {}",
            context.len()
        )));
    }

    let mut signature = [0u8; BYTES];

    let result = unsafe {
        libsodium_sys::crypto_pqsign_mldsa44_detached_ctx(
            signature.as_mut_ptr(),
            std::ptr::null_mut(),
            message.as_ptr(),
            message.len() as u64,
            context.as_ptr(),
            context.len(),
            secret_key.as_bytes().as_ptr(),
        )
    };

    if result != 0 {
        return Err(SodiumError::OperationError(
            "ML-DSA-44 signing failed, the secret key may be corrupted".into(),
        ));
    }

    Ok(signature)
}

/// Returns `true` if a signature made with [`sign_detached`] is valid.
#[must_use = "The signature must be rejected if this function returns false"]
pub fn verify_detached(signature: &[u8; BYTES], message: &[u8], public_key: &PublicKey) -> bool {
    verify_detached_ctx(signature, message, &[], public_key)
}

/// Returns `true` if a signature made with [`sign_detached_ctx`] is valid for that context.
#[must_use = "The signature must be rejected if this function returns false"]
pub fn verify_detached_ctx(
    signature: &[u8; BYTES],
    message: &[u8],
    context: &[u8],
    public_key: &PublicKey,
) -> bool {
    let result = unsafe {
        libsodium_sys::crypto_pqsign_mldsa44_verify_detached_ctx(
            signature.as_ptr(),
            message.as_ptr(),
            message.len() as u64,
            context.as_ptr(),
            context.len(),
            public_key.as_bytes().as_ptr(),
        )
    };

    result == 0
}

pub fn bytes() -> usize {
    unsafe { libsodium_sys::crypto_pqsign_mldsa44_bytes() }
}

pub fn publickeybytes() -> usize {
    unsafe { libsodium_sys::crypto_pqsign_mldsa44_publickeybytes() }
}

pub fn secretkeybytes() -> usize {
    unsafe { libsodium_sys::crypto_pqsign_mldsa44_secretkeybytes() }
}

pub fn seedbytes() -> usize {
    unsafe { libsodium_sys::crypto_pqsign_mldsa44_seedbytes() }
}

pub fn contextbytes_max() -> usize {
    unsafe { libsodium_sys::crypto_pqsign_mldsa44_contextbytes_max() }
}

pub fn messagebytes_max() -> usize {
    unsafe { libsodium_sys::crypto_pqsign_mldsa44_messagebytes_max() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_hash::hash_sha256;
    use crate::utils::hex2bin;

    #[test]
    fn test_sizes() {
        assert_eq!(bytes(), BYTES);
        assert_eq!(publickeybytes(), PUBLICKEYBYTES);
        assert_eq!(secretkeybytes(), SECRETKEYBYTES);
        assert_eq!(seedbytes(), SEEDBYTES);
        assert_eq!(contextbytes_max(), CONTEXTBYTES_MAX);
    }

    #[test]
    fn test_acvp_key_generation() {
        let seed =
            hex2bin("7194b13c95231010afd2c909992bd2003ba6f437c3886bdbe3f6b867a14ba161").unwrap();
        let keypair = KeyPair::from_seed(&seed).unwrap();
        assert_eq!(
            hash_sha256(keypair.public_key.as_bytes()).to_vec(),
            hex2bin("838b88b6ac41e2c60698173e08ca173d0b0d2839205806e56a8a3d53195f3a03").unwrap()
        );
        assert_eq!(
            hash_sha256(keypair.secret_key.as_bytes()).to_vec(),
            hex2bin("1c911d163cd0a5563e06f22403f7e16334fee17c2abb66f11ddf39ca6307ec58").unwrap()
        );
        assert!(KeyPair::from_seed(&seed[1..]).is_err());
    }

    #[test]
    fn test_sign_verify() {
        let (public_key, secret_key) = KeyPair::generate().unwrap().into_tuple();
        let other_public_key = KeyPair::generate().unwrap().public_key;

        let mut signature = sign_detached(b"test", &secret_key).unwrap();
        assert!(verify_detached(&signature, b"test", &public_key));
        assert!(!verify_detached(&signature, b"Test", &public_key));
        assert!(!verify_detached(&signature, b"test", &other_public_key));

        signature[0] ^= 1;
        assert!(!verify_detached(&signature, b"test", &public_key));

        let bad_secret_key = SecretKey::from([0xff; SECRETKEYBYTES]);
        assert!(sign_detached(b"test", &bad_secret_key).is_err());
    }

    #[test]
    fn test_contexts() {
        let (public_key, secret_key) = KeyPair::generate().unwrap().into_tuple();
        let message = [0x42; CONTEXTBYTES_MAX + 1]; // too long for a context, so mixing them up fails
        let context = [1; CONTEXTBYTES_MAX];
        let other_context = [2; CONTEXTBYTES_MAX];

        let signature = sign_detached_ctx(&message, &context, &secret_key).unwrap();
        assert!(verify_detached_ctx(
            &signature,
            &message,
            &context,
            &public_key
        ));
        assert!(!verify_detached_ctx(
            &signature,
            &message,
            &other_context,
            &public_key
        ));
        assert!(!verify_detached(&signature, &message, &public_key));

        assert!(matches!(
            sign_detached_ctx(b"test", &message, &secret_key),
            Err(SodiumError::InvalidInput(_))
        ));
    }
}
