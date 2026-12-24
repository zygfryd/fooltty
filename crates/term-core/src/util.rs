//! Small shared crypto/formatting helpers.

use std::fmt::Write as _;
use std::io;

/// Lowercase hexadecimal encoding.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Read `byte_len` bytes from the OS CSPRNG and return them as lowercase hexadecimal.
pub(crate) fn random_hex(byte_len: usize) -> io::Result<String> {
    let mut bytes = vec![0u8; byte_len];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| io::Error::other(format!("OS CSPRNG unavailable: {err}")))?;
    Ok(hex_encode(&bytes))
}
