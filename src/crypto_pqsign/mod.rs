//! # Post-Quantum Signatures
//!
//! Signatures that should stay secure even if someone builds a large quantum computer.
//!
//! For Ed25519 signatures, use [`crypto_sign`](crate::crypto_sign) instead.
//!
//! ## Which One to Use
//!
//! - **[`mldsa44`]**: the best choice for most applications, because signing is fast.
//!
//! - **[`slhdsa_sha2128s`]**: a good choice for software updates and root keys. Public keys are tiny, and it's secure as long as SHA-256 is. But signatures are larger, and signing is much slower.
//!
//! Both have the same functions. Sizes are in bytes:
//!
//! | Algorithm         | Public key | Secret key | Seed | Signature |
//! |-------------------|------------|------------|------|-----------|
//! | ML-DSA-44         |       1312 |       2560 |   32 |      2420 |
//! | SLH-DSA-SHA2-128s |         32 |         64 |   48 |      7856 |
//!
//! ## Contexts
//!
//! If you sign different kinds of messages with the same key, give each kind its own context.
//!
//! A signature made for one context is rejected for all the others.
//!
//! Contexts are not secret, and can be up to 255 bytes long.
//!
//! ```rust
//! use libsodium_rs as sodium;
//! use sodium::crypto_pqsign::mldsa44;
//!
//! sodium::ensure_init().unwrap();
//!
//! let (public_key, secret_key) = mldsa44::KeyPair::generate().unwrap().into_tuple();
//!
//! let signature = mldsa44::sign_detached_ctx(b"v1.2.3", b"release", &secret_key).unwrap();
//!
//! assert!(mldsa44::verify_detached_ctx(&signature, b"v1.2.3", b"release", &public_key));
//! assert!(!mldsa44::verify_detached_ctx(&signature, b"v1.2.3", b"login", &public_key));
//! ```
//!
//! ## Good to Know
//!
//! - Signing the same message again gives a different signature. This is expected, and both are valid.
//!
//! - The whole message has to be in memory. For very large messages, hash them with [`crypto_generichash`](crate::crypto_generichash) and sign the hash instead, with its own context.
//!
//! - HashML-DSA and HashSLH-DSA signatures are not supported.

macro_rules! impl_bytes_type {
    ($name:ident, $len:ident, $err:literal) => {
        impl $name {
            /// Returns an error if the slice doesn't have the right size.
            pub fn from_bytes(bytes: &[u8]) -> $crate::Result<Self> {
                if bytes.len() != $len {
                    return Err($crate::SodiumError::InvalidInput(format!(
                        concat!($err, " must be exactly {} bytes, got {}"),
                        $len,
                        bytes.len()
                    )));
                }

                let mut value = [0u8; $len];
                value.copy_from_slice(bytes);
                Ok(Self(value))
            }

            /// Same as `from`, but can be used in constants.
            pub const fn from_bytes_exact(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }
        }

        impl AsRef<[u8]> for $name {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }

        impl TryFrom<&[u8]> for $name {
            type Error = $crate::SodiumError;

            fn try_from(bytes: &[u8]) -> std::result::Result<Self, Self::Error> {
                Self::from_bytes(bytes)
            }
        }

        impl From<[u8; $len]> for $name {
            fn from(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }
        }

        impl From<$name> for [u8; $len] {
            fn from(value: $name) -> Self {
                value.0
            }
        }
    };
}

pub mod mldsa44;
pub mod slhdsa_sha2128s;

#[cfg(test)]
mod tests {
    use super::mldsa44::{PublicKey, PUBLICKEYBYTES};

    #[test]
    fn test_key_from_bytes() {
        let bytes = [0x42; PUBLICKEYBYTES];
        assert_eq!(PublicKey::from_bytes(&bytes).unwrap().as_bytes(), &bytes);
        assert!(PublicKey::from_bytes(&bytes[1..]).is_err());
    }
}
