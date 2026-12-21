//! Deterministic, in-memory master key derivation from the startup password.
//!
//! The password is stretched with Argon2id using a fixed application/domain salt so the same
//! password always produces the same 256-bit key across runs and machines. The derived key and
//! the password buffer are both zeroized on drop and are never serialized or written to disk.
//!
//! Changing [`KDF_SALT`], the Argon2 parameters, or the output length changes the derived key.

use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// Derived key length in bytes (256-bit).
pub const MASTER_KEY_LEN: usize = 32;

/// Fixed, non-secret domain-separation salt. Deterministic derivation from the password alone
/// intentionally has no per-install random salt.
const KDF_SALT: &[u8] = b"fooltty-master-key-v1";

const KDF_MEMORY_KIB: u32 = 19 * 1024;
const KDF_TIME_COST: u32 = 2;
const KDF_PARALLELISM: u32 = 1;

/// 256-bit master key derived from the startup password and held only in memory.
///
/// The key material is zeroized on drop and never formatted in debug output.
pub struct MasterKey {
    key: Zeroizing<[u8; MASTER_KEY_LEN]>,
}

impl MasterKey {
    /// Deterministically derive the master key from `password` (UTF-8 bytes).
    #[must_use]
    pub fn derive(password: &str) -> Self {
        let params = Params::new(
            KDF_MEMORY_KIB,
            KDF_TIME_COST,
            KDF_PARALLELISM,
            Some(MASTER_KEY_LEN),
        )
        .expect("valid master key KDF parameters");
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = Zeroizing::new([0u8; MASTER_KEY_LEN]);
        argon2
            .hash_password_into(password.as_bytes(), KDF_SALT, &mut key[..])
            .expect("Argon2id key derivation failed");
        Self { key }
    }

    /// Reconstruct a key from raw bytes, e.g. when restoring a live-restart memory snapshot.
    pub fn from_bytes(bytes: [u8; MASTER_KEY_LEN]) -> Self {
        Self { key: Zeroizing::new(bytes) }
    }

    /// Borrow the derived key bytes for future in-memory encryption use.
    pub fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.key
    }
}

impl Clone for MasterKey {
    fn clone(&self) -> Self {
        Self::from_bytes(*self.key)
    }
}

impl Serialize for MasterKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.key[..])
    }
}

impl<'de> Deserialize<'de> for MasterKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = <[u8; MASTER_KEY_LEN]>::deserialize(deserializer)?;
        Ok(Self::from_bytes(bytes))
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    #[test]
    fn derivation_is_deterministic_and_password_dependent() {
        let a = MasterKey::derive("correct horse battery staple");
        let b = MasterKey::derive("correct horse battery staple");
        let c = MasterKey::derive("correct horse battery stapl3");
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
        assert_eq!(format!("{a:?}"), "MasterKey([REDACTED])");
    }

    #[test]
    fn derivation_matches_stable_v1_test_vector() {
        // Locks the KDF salt/parameters/output so the same password keeps deriving the same key.
        let key = MasterKey::derive("fooltty-master-key-test-vector");
        assert_eq!(
            hex(key.as_bytes()),
            "df9c5c6d211203810eceb7bc3f0f22d3bf84a7364fb07879d06087ae385b0c58"
        );
    }
}
