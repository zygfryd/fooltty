//! UI-independent terminal engine, POSIX PTY, askpass, SSH agent proxy,
//! and Linux `memfd_create` + `execve` live restart core for `fooltty`.

pub mod askpass;
pub mod key_encode;
pub mod live_restart;
pub mod process_info;
pub mod master_key;
pub mod pty;
pub mod ssh_agent;
pub mod terminal;

pub const DEFAULT_SCROLLBACK_LINES: usize = 10_000;
