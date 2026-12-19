//! Incremental OSC 7 (`ESC ] 7 ; file://host/path BEL|ST`) working directory scanner.

use std::path::PathBuf;

#[derive(Default)]
pub(crate) struct Osc7Scanner {
    state: Osc7State,
    buf: Vec<u8>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Osc7State {
    #[default]
    Ground,
    Esc,
    OscStart,
    Osc7Semi,
    Osc7Payload,
    Osc7Esc,
}

impl Osc7Scanner {
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Option<PathBuf> {
        let mut latest = None;
        for &b in bytes {
            match self.state {
                Osc7State::Ground => {
                    if b == 0x1b {
                        self.state = Osc7State::Esc;
                    }
                }
                Osc7State::Esc => {
                    if b == b']' {
                        self.state = Osc7State::OscStart;
                    } else if b == 0x1b {
                        self.state = Osc7State::Esc;
                    } else {
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::OscStart => {
                    if b == b'7' {
                        self.state = Osc7State::Osc7Semi;
                    } else {
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::Osc7Semi => {
                    if b == b';' {
                        self.buf.clear();
                        self.state = Osc7State::Osc7Payload;
                    } else {
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::Osc7Payload => {
                    if b == 0x07 {
                        if let Some(p) = parse_osc7_uri(&self.buf) {
                            latest = Some(p);
                        }
                        self.buf.clear();
                        self.state = Osc7State::Ground;
                    } else if b == 0x1b {
                        self.state = Osc7State::Osc7Esc;
                    } else if self.buf.len() < 4096 {
                        self.buf.push(b);
                    } else {
                        self.buf.clear();
                        self.state = Osc7State::Ground;
                    }
                }
                Osc7State::Osc7Esc => {
                    if b == b'\\' {
                        if let Some(p) = parse_osc7_uri(&self.buf) {
                            latest = Some(p);
                        }
                    }
                    self.buf.clear();
                    self.state = Osc7State::Ground;
                }
            }
        }
        latest
    }
}

fn parse_osc7_uri(raw: &[u8]) -> Option<PathBuf> {
    let s = std::str::from_utf8(raw).ok()?.trim();
    let rest = s.strip_prefix("file://")?;
    let slash_idx = rest.find('/')?;
    let encoded_path = &rest[slash_idx..];
    let decoded = percent_decode(encoded_path)?;
    if decoded.is_empty() { None } else { Some(PathBuf::from(decoded)) }
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
