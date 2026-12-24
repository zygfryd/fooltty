//! UI-independent terminal engine, POSIX PTY, askpass, SSH agent proxy,
//! and Linux `memfd_create` + `execve` live restart core for `fooltty`.

pub mod askpass;
mod conn_limit;
pub mod key_encode;
pub mod live_restart;
pub mod process_info;
pub mod scrollback_store;
pub mod scrollback_writer;
pub mod master_key;
pub mod pty;
pub mod pty_io;
pub mod runtime;
pub mod ssh_agent;
pub mod terminal;
mod unix_socket;
mod util;

pub const DEFAULT_SCROLLBACK_LINES: usize = 10_000;
