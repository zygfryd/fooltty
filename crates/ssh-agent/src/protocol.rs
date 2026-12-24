//! OpenSSH agent wire protocol constants, framing, public key parsing (including RSA bit
//! length & SHA-256 fingerprint), and `SSH_AGENT_CONSTRAIN_CONFIRM` stripping.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha2::{Digest, Sha256};

// OpenSSH agent protocol message types (PROTOCOL.agent)
pub const SSH_AGENT_FAILURE: u8 = 5;
pub const SSH_AGENT_SUCCESS: u8 = 6;
pub const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub const SSH_AGENTC_ADD_IDENTITY: u8 = 17;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY: u8 = 20;
pub const SSH_AGENTC_ADD_ID_CONSTRAINED: u8 = 25;
pub const SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;

pub const SSH_AGENT_CONSTRAIN_LIFETIME: u8 = 1;
pub const SSH_AGENT_CONSTRAIN_CONFIRM: u8 = 2;
pub const SSH_AGENT_CONSTRAIN_MAXSIGN: u8 = 3;
pub const SSH_AGENT_CONSTRAIN_EXTENSION: u8 = 255;

const MAX_AGENT_MSG_LEN: usize = 256 * 1024;

/// Parsed SSH public key details displayed in the Signature Request modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshKeyDetails {
    pub key_blob: Vec<u8>,
    pub key_type: String,
    pub sha256_fingerprint: String,
    pub comment: String,
}

pub fn read_agent_frame<R: Read>(r: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_MSG_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid agent frame length"));
    }
    let mut msg_type = [0u8; 1];
    r.read_exact(&mut msg_type)?;
    let payload_len = len - 1;
    let payload = if payload_len == 0 {
        Vec::new()
    } else {
        let mut buf = vec![0u8; payload_len];
        r.read_exact(&mut buf)?;
        buf
    };
    Ok((msg_type[0], payload))
}

pub fn write_agent_frame<W: Write>(w: &mut W, msg_type: u8, payload: &[u8]) -> io::Result<()> {
    let total_len = (1 + payload.len()) as u32;
    let len_bytes = total_len.to_be_bytes();
    let header = [len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3], msg_type];
    w.write_all(&header)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    w.flush()
}

fn deadline_remaining(deadline: Instant) -> io::Result<Duration> {
    match deadline.checked_duration_since(Instant::now()) {
        Some(remaining) if !remaining.is_zero() => {
            Ok(remaining.max(Duration::from_millis(1)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "SSH agent I/O deadline expired",
        )),
    }
}

struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = deadline_remaining(self.deadline)?;
        self.stream.set_read_timeout(Some(remaining))?;
        let mut stream = self.stream;
        stream.read(buf)
    }
}

struct DeadlineWriter<'a> {
    stream: &'a UnixStream,
    deadline: Instant,
}

impl Write for DeadlineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let remaining = deadline_remaining(self.deadline)?;
        self.stream.set_write_timeout(Some(remaining))?;
        let mut stream = self.stream;
        stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Read a complete agent frame before an absolute deadline, so slow trickled bytes cannot keep a
/// connection alive indefinitely.
pub(crate) fn read_agent_frame_before(
    stream: &UnixStream,
    deadline: Instant,
) -> io::Result<(u8, Vec<u8>)> {
    let mut reader = DeadlineReader { stream, deadline };
    read_agent_frame(&mut reader)
}

/// Write and flush an agent frame before an absolute deadline.
pub(crate) fn write_agent_frame_before(
    stream: &UnixStream,
    msg_type: u8,
    payload: &[u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut writer = DeadlineWriter { stream, deadline };
    write_agent_frame(&mut writer, msg_type, payload)
}

pub(crate) struct WireReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    pub(crate) fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        let slice = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes(slice.try_into().ok()?))
    }

    pub(crate) fn read_string(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        let slice = self.data.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(slice)
    }

    pub(crate) fn read_utf8_string(&mut self) -> Option<String> {
        let bytes = self.read_string()?;
        Some(String::from_utf8_lossy(bytes).into_owned())
    }
}

pub(crate) fn parse_sign_request(payload: &[u8]) -> Option<(&[u8], &[u8], u32)> {
    let mut r = WireReader::new(payload);
    let key_blob = r.read_string()?;
    let data = r.read_string()?;
    let flags = r.read_u32()?;
    Some((key_blob, data, flags))
}

pub(crate) fn snoop_identities_answer(payload: &[u8], cache: &Mutex<HashMap<Vec<u8>, String>>) {
    let mut r = WireReader::new(payload);
    let Some(nkeys) = r.read_u32() else {
        return;
    };
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    for _ in 0..nkeys.min(1024) {
        let Some(blob) = r.read_string() else {
            break;
        };
        let Some(comment) = r.read_utf8_string() else {
            break;
        };
        map.insert(blob.to_vec(), comment);
    }
}

pub(crate) fn resolve_key_comment(
    key_blob: &[u8],
    comments: &Mutex<HashMap<Vec<u8>, String>>,
    upstream: &UnixStream,
    read_timeout: Duration,
    write_timeout: Duration,
) -> io::Result<String> {
    if let Some(c) = comments.lock().unwrap_or_else(|e| e.into_inner()).get(key_blob) {
        return Ok(c.clone());
    }
    write_agent_frame_before(
        upstream,
        SSH_AGENTC_REQUEST_IDENTITIES,
        &[],
        Instant::now() + write_timeout,
    )?;
    let (msg_type, payload) =
        read_agent_frame_before(upstream, Instant::now() + read_timeout)?;
    if msg_type == SSH_AGENT_IDENTITIES_ANSWER {
        snoop_identities_answer(&payload, comments);
    }
    Ok(comments
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(key_blob)
        .cloned()
        .unwrap_or_default())
}

/// Parse public key type (including RSA bit length) and compute standard OpenSSH SHA-256 fingerprint.
pub fn parse_public_key_details(key_blob: &[u8], comment: String) -> SshKeyDetails {
    let digest = Sha256::digest(key_blob);
    let b64 = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
    let sha256_fingerprint = format!("SHA256:{b64}");

    let mut r = WireReader::new(key_blob);
    let raw_type = r.read_utf8_string().unwrap_or_else(|| "unknown".to_string());
    let key_type = match raw_type.as_str() {
        "ssh-rsa" => {
            let _e = r.read_string();
            if let Some(n) = r.read_string() {
                let bits = mpint_bit_length(n);
                format!("ssh-rsa ({bits}-bit)")
            } else {
                raw_type
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            let _nonce = r.read_string();
            let _e = r.read_string();
            if let Some(n) = r.read_string() {
                let bits = mpint_bit_length(n);
                format!("ssh-rsa-cert-v01@openssh.com ({bits}-bit)")
            } else {
                raw_type
            }
        }
        _ => raw_type,
    };

    SshKeyDetails {
        key_blob: key_blob.to_vec(),
        key_type,
        sha256_fingerprint,
        comment,
    }
}

fn mpint_bit_length(mpint: &[u8]) -> usize {
    let Some(idx) = mpint.iter().position(|&b| b != 0) else {
        return 0;
    };
    let significant = &mpint[idx..];
    let lead_bits = 8 - (significant[0].leading_zeros() as usize);
    lead_bits + (significant.len() - 1) * 8
}

/// Strip `SSH_AGENT_CONSTRAIN_CONFIRM` (`2`) from `SSH_AGENTC_ADD_ID_CONSTRAINED` (`25`)
/// or `SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED` (`26`). Preserves all other constraints,
/// or downgrades to unconstrained `17` / `20` when no other constraints remain.
pub fn strip_confirm_constraint(msg_type: u8, payload: &[u8]) -> (u8, Vec<u8>) {
    let Some(constraints_offset) = find_constraints_offset(msg_type, payload) else {
        return (msg_type, payload.to_vec());
    };
    let prefix = &payload[..constraints_offset];
    let mut r = WireReader::new(&payload[constraints_offset..]);
    let mut kept_constraints = Vec::new();
    let mut parse_ok = true;

    while r.remaining() > 0 {
        let Some(ctype) = r.read_u8() else {
            parse_ok = false;
            break;
        };
        match ctype {
            SSH_AGENT_CONSTRAIN_CONFIRM => {}
            SSH_AGENT_CONSTRAIN_LIFETIME | SSH_AGENT_CONSTRAIN_MAXSIGN => {
                let Some(val) = r.read_u32() else {
                    parse_ok = false;
                    break;
                };
                kept_constraints.push(ctype);
                kept_constraints.extend_from_slice(&val.to_be_bytes());
            }
            SSH_AGENT_CONSTRAIN_EXTENSION => {
                let (Some(name), Some(ext_data)) = (r.read_string(), r.read_string()) else {
                    parse_ok = false;
                    break;
                };
                kept_constraints.push(ctype);
                kept_constraints.extend_from_slice(&(name.len() as u32).to_be_bytes());
                kept_constraints.extend_from_slice(name);
                kept_constraints.extend_from_slice(&(ext_data.len() as u32).to_be_bytes());
                kept_constraints.extend_from_slice(ext_data);
            }
            _ => {
                parse_ok = false;
                break;
            }
        }
    }

    if !parse_ok {
        return (msg_type, payload.to_vec());
    }

    if kept_constraints.is_empty() {
        let downgraded = match msg_type {
            SSH_AGENTC_ADD_ID_CONSTRAINED => SSH_AGENTC_ADD_IDENTITY,
            SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED => SSH_AGENTC_ADD_SMARTCARD_KEY,
            other => other,
        };
        (downgraded, prefix.to_vec())
    } else {
        let mut out = Vec::with_capacity(prefix.len() + kept_constraints.len());
        out.extend_from_slice(prefix);
        out.extend_from_slice(&kept_constraints);
        (msg_type, out)
    }
}

fn find_constraints_offset(msg_type: u8, payload: &[u8]) -> Option<usize> {
    let mut r = WireReader::new(payload);
    if msg_type == SSH_AGENTC_ADD_SMARTCARD_KEY_CONSTRAINED {
        r.read_string()?;
        r.read_string()?;
        return Some(r.pos);
    }
    if msg_type != SSH_AGENTC_ADD_ID_CONSTRAINED {
        return None;
    }

    let key_type = r.read_utf8_string()?;
    match key_type.as_str() {
        "ssh-ed25519" => {
            for _ in 0..3 {
                r.read_string()?;
            }
        }
        "ssh-ed25519-cert-v01@openssh.com" => {
            for _ in 0..4 {
                r.read_string()?;
            }
        }
        "ssh-rsa" => {
            for _ in 0..7 {
                r.read_string()?;
            }
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            for _ in 0..6 {
                r.read_string()?;
            }
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            for _ in 0..4 {
                r.read_string()?;
            }
        }
        "ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            for _ in 0..3 {
                r.read_string()?;
            }
        }
        "sk-ssh-ed25519@openssh.com" => {
            r.read_string()?;
            r.read_string()?;
            r.read_u8()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        "sk-ssh-ed25519-cert-v01@openssh.com" => {
            // cert, application, flags(u8), key_handle, reserved, comment
            r.read_string()?;
            r.read_string()?;
            r.read_u8()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
            r.read_u8()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
            // cert, application, flags(u8), key_handle, reserved, comment
            r.read_string()?;
            r.read_string()?;
            r.read_u8()?;
            r.read_string()?;
            r.read_string()?;
            r.read_string()?;
        }
        _ => return None,
    }
    Some(r.pos)
}
