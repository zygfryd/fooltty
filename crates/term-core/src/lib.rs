//! UI-independent terminal engine, POSIX PTY, askpass, SSH agent proxy,
//! and Linux `memfd_create` + `execve` live restart core for `fooltty`.

pub const DEFAULT_SCROLLBACK_LINES: usize = 10_000;
