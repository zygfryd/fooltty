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
