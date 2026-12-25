//! Small shared crypto/formatting helpers.

use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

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

/// Resolve an XDG base directory (`$<env_var>` if absolute, else `$HOME/.local/<fallback_subpath>`).
pub(crate) fn xdg_base_dir(env_var: &str, fallback_subpath: &str) -> io::Result<PathBuf> {
    if let Some(value) = std::env::var_os(env_var) {
        let path = PathBuf::from(value);
        if !path.as_os_str().is_empty() && path.is_absolute() {
            return Ok(path);
        }
    }
    let home = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "HOME is not set/absolute"))?;
    Ok(home.join(".local").join(fallback_subpath))
}
