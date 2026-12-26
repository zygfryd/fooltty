//! Per-tab isolated, shell-independent, encrypted append-only command history for `bash` and `zsh`
//! inside named sessions.
//!
//! Live shell histfiles stay ephemeral in `<runtime_dir>/h/` (`tmpfs` on Linux) while the session
//! runs, and newly executed commands are parsed into canonical shell-independent records and
//! appended as authenticated, zstd-compressed, AES-128-CTR frames to `<tab_dir>/history`:
//! - `bash`: live `<runtime_dir>/h/t<tab_id>.bash` via `--rcfile` wrapper
//! - `zsh`: live `<runtime_dir>/h/t<tab_id>.zsh` via `ZDOTDIR` wrapper
//!
//! Newly created tabs can optionally seed their history file (without overwriting an existing
//! file) from the user's global histfile (first tab of a new named session) or from the
//! currently active tab's isolated history.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use zeroize::Zeroizing;

use crate::master_key::MasterKey;
use crate::process_info::current_uid;
use crate::pty::{PtySpawnConfig, default_shell};
use crate::runtime::{verify_private_dir, write_private_file_atomic};
use crate::scrollback_store::{CMDHIST_MAX_PLAINTEXT_BYTES, load_tab_cmdhist_in};

/// Maximum tail bytes copied when seeding a new tab's history from a global or parent histfile.
const MAX_SEED_HISTORY_BYTES: usize = CMDHIST_MAX_PLAINTEXT_BYTES;
static SEED_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const ZSH_META: u8 = 0x83;

const BASH_RC_SCRIPT: &str = r#"# fooltty per-tab bash startup wrapper (emulates login shell, isolates HISTFILE)
if [ -r /etc/profile ]; then
    . /etc/profile
fi
if [ -r "$HOME/.bash_profile" ]; then
    . "$HOME/.bash_profile"
elif [ -r "$HOME/.bash_login" ]; then
    . "$HOME/.bash_login"
elif [ -r "$HOME/.profile" ]; then
    . "$HOME/.profile"
elif [ -r "$HOME/.bashrc" ]; then
    . "$HOME/.bashrc"
fi
if [ -n "${FOOLTTY_HISTFILE:-}" ]; then
    HISTFILE="$FOOLTTY_HISTFILE"
    export HISTFILE
    history -c
    shopt -s histappend
    __fooltty_hist_sync() { history -a; }
    if declare -p PROMPT_COMMAND 2>/dev/null | grep -q 'declare -a'; then
        PROMPT_COMMAND+=(__fooltty_hist_sync)
    elif [ -n "${PROMPT_COMMAND:-}" ]; then
        PROMPT_COMMAND="${PROMPT_COMMAND}"$'\n'"__fooltty_hist_sync"
    else
        PROMPT_COMMAND="__fooltty_hist_sync"
    fi
fi
unset FOOLTTY_HISTFILE
"#;

const ZSH_ENV_SCRIPT: &str = r#"# fooltty per-tab zsh .zshenv wrapper
if [[ -n "${FOOLTTY_HAD_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ORIG_ZDOTDIR"
else
    unset ZDOTDIR
fi
__fooltty_zdot="${ZDOTDIR:-$HOME}"
[[ -r "$__fooltty_zdot/.zshenv" ]] && builtin source "$__fooltty_zdot/.zshenv"
if [[ -n "${ZDOTDIR+x}" ]]; then
    export FOOLTTY_ORIG_ZDOTDIR="$ZDOTDIR"
    export FOOLTTY_HAD_ZDOTDIR=1
else
    unset FOOLTTY_ORIG_ZDOTDIR FOOLTTY_HAD_ZDOTDIR
fi
if [[ -o interactive && -n "${FOOLTTY_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ZDOTDIR"
fi
unset __fooltty_zdot
"#;

const ZSH_PROFILE_SCRIPT: &str = r#"# fooltty per-tab zsh .zprofile wrapper
if [[ -n "${FOOLTTY_HAD_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ORIG_ZDOTDIR"
else
    unset ZDOTDIR
fi
__fooltty_zdot="${ZDOTDIR:-$HOME}"
[[ -r "$__fooltty_zdot/.zprofile" ]] && builtin source "$__fooltty_zdot/.zprofile"
if [[ -o interactive && -n "${FOOLTTY_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ZDOTDIR"
fi
unset __fooltty_zdot
"#;

const ZSH_RC_SCRIPT: &str = r#"# fooltty per-tab zsh .zshrc wrapper
if [[ -n "${FOOLTTY_HAD_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ORIG_ZDOTDIR"
else
    unset ZDOTDIR
fi
__fooltty_zdot="${ZDOTDIR:-$HOME}"
[[ -r "$__fooltty_zdot/.zshrc" ]] && builtin source "$__fooltty_zdot/.zshrc"
if [[ -n "${FOOLTTY_HISTFILE:-}" ]]; then
    HISTFILE="$FOOLTTY_HISTFILE"
    (( ${SAVEHIST:-0} > 0 )) || SAVEHIST=10000
    (( ${HISTSIZE:-0} > 0 )) || HISTSIZE=10000
    setopt INC_APPEND_HISTORY
    unsetopt SHARE_HISTORY
fi
if [[ -o login && -n "${FOOLTTY_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ZDOTDIR"
else
    unset FOOLTTY_ZDOTDIR FOOLTTY_ORIG_ZDOTDIR FOOLTTY_HAD_ZDOTDIR FOOLTTY_HISTFILE
fi
unset __fooltty_zdot
"#;

const ZSH_LOGIN_SCRIPT: &str = r#"# fooltty per-tab zsh .zlogin wrapper
if [[ -n "${FOOLTTY_HAD_ZDOTDIR:-}" ]]; then
    export ZDOTDIR="$FOOLTTY_ORIG_ZDOTDIR"
else
    unset ZDOTDIR
fi
__fooltty_zdot="${ZDOTDIR:-$HOME}"
[[ -r "$__fooltty_zdot/.zlogin" ]] && builtin source "$__fooltty_zdot/.zlogin"
if [[ -n "${FOOLTTY_HISTFILE:-}" ]]; then
    HISTFILE="$FOOLTTY_HISTFILE"
    (( ${SAVEHIST:-0} > 0 )) || SAVEHIST=10000
    (( ${HISTSIZE:-0} > 0 )) || HISTSIZE=10000
    setopt INC_APPEND_HISTORY
    unsetopt SHARE_HISTORY
fi
unset FOOLTTY_ZDOTDIR FOOLTTY_ORIG_ZDOTDIR FOOLTTY_HAD_ZDOTDIR FOOLTTY_HISTFILE __fooltty_zdot
"#;

/// Shells with built-in per-tab command history isolation and encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum SupportedShell {
    Bash,
    Zsh,
}

impl SupportedShell {
    /// Ephemeral live filename stored inside `<runtime_dir>/h/`.
    #[inline]
    pub(crate) fn runtime_filename(self, tab_id: u64) -> String {
        match self {
            Self::Bash => format!("t{tab_id}.bash"),
            Self::Zsh => format!("t{tab_id}.zsh"),
        }
    }
}

/// File metadata fingerprint used to detect live shell histfile edits without re-reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStatStamp {
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub ino: u64,
}

/// Pre-spawn synchronization anchor when `live_path` was materialized from `<tab_dir>/history`,
/// enabling pure incremental appends without rewriting already-persisted frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialHistorySync {
    pub live_stamp: FileStatStamp,
    pub next_frame_seq: u64,
    pub valid_file_len: u64,
}

/// Stat a regular file without following symlinks.
pub fn stat_regular_file(path: &Path) -> Option<FileStatStamp> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    Some(FileStatStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        ino: meta.ino(),
    })
}

/// Active shell command history tracking info for a named-session tab.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TabShellHistory {
    pub shell: SupportedShell,
    /// Ephemeral live histfile used by the running shell (`<runtime_dir>/h/t<id>.{bash,zsh}`).
    pub live_path: PathBuf,
}

/// Result of configuring per-tab shell history for a spawned tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfiguredShellHistory {
    pub history: TabShellHistory,
    /// Pre-spawn sync anchor when `live_path` already matches the frames in `<tab_dir>/history`.
    pub initial_sync: Option<InitialHistorySync>,
}

/// Remove a live per-tab shell history file.
pub fn remove_live_history_file(history: &TabShellHistory) {
    let _ = fs::remove_file(&history.live_path);
}

/// Detect a supported shell from an executable path or basename.
pub fn detect_shell(program: &str) -> Option<SupportedShell> {
    let basename = Path::new(program).file_name().and_then(|s| s.to_str())?;
    match basename {
        "bash" => Some(SupportedShell::Bash),
        "zsh" => Some(SupportedShell::Zsh),
        _ => None,
    }
}

/// Path of the ephemeral live histfile inside `<runtime_dir>/h/` for `bash` and `zsh`.
pub fn runtime_command_history_path(
    runtime_dir: &Path,
    tab_id: u64,
    shell: SupportedShell,
) -> PathBuf {
    runtime_dir.join("h").join(shell.runtime_filename(tab_id))
}

/// Source used to seed a newly created tab's isolated command history file when the
/// destination file does not already exist.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HistorySeed<'a> {
    /// Do not seed (used when restoring an existing tab or starting clean).
    #[default]
    None,
    /// Seed from the user's global histfile for the detected shell (new named session's first tab).
    Global,
    /// Seed from another tab's isolated history (preferring its live runtime file if available,
    /// falling back to its encrypted `<tab_id>/history` log).
    Tab {
        tab_id: u64,
        live_path: Option<&'a Path>,
    },
}

/// Configure `cfg` to isolate command history for `bash` or `zsh` for one named-session tab.
///
/// Live files are placed inside `<runtime_dir>/h/` (`tmpfs` on Linux). Existing encrypted
/// `<tab_id>/history` logs are decoded and materialized in the target shell's native syntax; new
/// tabs seed from `seed` without overwriting existing live files or modifying the source file.
///
/// Leaves `cfg` unchanged and returns `Ok(None)` when explicit `cfg.args` are set or when the
/// resolved shell is not `bash` or `zsh`.
pub fn configure_tab_shell_history(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    state_home: &Path,
    session: &str,
    tab_id: u64,
    master: &MasterKey,
    seed: HistorySeed<'_>,
) -> io::Result<Option<ConfiguredShellHistory>> {
    if !cfg.args.is_empty() {
        return Ok(None);
    }
    let resolved_default;
    let program = match cfg.program.as_deref() {
        Some(p) => p,
        None => {
            resolved_default = default_shell();
            &resolved_default
        }
    };
    let Some(shell) = detect_shell(program) else {
        return Ok(None);
    };

    let uid = current_uid();

    // Capture global seed source BEFORE configure_{bash,zsh} mutates HISTFILE/ZDOTDIR.
    let global_seed_path = if matches!(seed, HistorySeed::Global) {
        resolve_global_history_path(cfg, shell)
    } else {
        None
    };

    verify_private_dir(runtime_dir, uid)?;
    let hist_dir = ensure_runtime_history_dir(runtime_dir, uid)?;
    let live_path = hist_dir.join(shell.runtime_filename(tab_id));
    match shell {
        SupportedShell::Bash => configure_bash(cfg, runtime_dir, &live_path)?,
        SupportedShell::Zsh => configure_zsh(cfg, runtime_dir, &live_path, uid)?,
    }

    let initial_sync = populate_live_history(
        &live_path,
        state_home,
        session,
        tab_id,
        shell,
        master,
        seed,
        global_seed_path.as_deref(),
    );

    Ok(Some(ConfiguredShellHistory {
        history: TabShellHistory { shell, live_path },
        initial_sync,
    }))
}

fn ensure_runtime_history_dir(runtime_dir: &Path, uid: u32) -> io::Result<PathBuf> {
    let dir = runtime_dir.join("h");
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    verify_private_dir(&dir, uid)?;
    Ok(dir)
}

#[allow(clippy::too_many_arguments)]
fn populate_live_history(
    live_path: &Path,
    state_home: &Path,
    session: &str,
    tab_id: u64,
    shell: SupportedShell,
    master: &MasterKey,
    seed: HistorySeed<'_>,
    global_seed_path: Option<&Path>,
) -> Option<InitialHistorySync> {
    // Never overwrite an existing live file or follow a symlink at live_path.
    if live_path.symlink_metadata().is_ok() {
        return None;
    }

    // 1. Restore from this tab's shell-independent encrypted `<tab_id>/history` log if present.
    match load_tab_cmdhist_in(state_home, session, tab_id, master) {
        Ok(Some(loaded)) => {
            if !loaded.commands.is_empty() {
                let formatted = format_shell_history(shell, &loaded.commands);
                if let Err(err) = write_history_bytes_exclusive(live_path, &formatted) {
                    crate::log::log_warn(format!(
                        "could not restore shell history for tab {tab_id}: {err}"
                    ));
                    return None;
                }
            }
            let live_stamp = stat_regular_file(live_path)?;
            return Some(InitialHistorySync {
                live_stamp,
                next_frame_seq: loaded.next_frame_seq,
                valid_file_len: loaded.valid_file_len,
            });
        }
        Ok(None) => {}
        Err(err) => {
            crate::log::log_warn(format!(
                "could not decrypt shell history for tab {tab_id}: {err}"
            ));
            return None;
        }
    }

    // 2. Otherwise, seed new tabs from parent tab or global histfile.
    match seed {
        HistorySeed::None => None,
        HistorySeed::Global => {
            if let Some(src) = global_seed_path
                && let Err(err) = seed_history_file(src, live_path, MAX_SEED_HISTORY_BYTES)
            {
                crate::log::log_warn(format!(
                    "could not seed shell history for tab {tab_id} from {}: {err}",
                    src.display()
                ));
            }
            None
        }
        HistorySeed::Tab {
            tab_id: src_id,
            live_path: src_live,
        } => {
            if let Some(src) = src_live
                && src != live_path
                && is_regular_file(src)
            {
                let res = match shell_from_runtime_path(src) {
                    Some(src_shell) if src_shell != shell => {
                        seed_history_cross_shell(src, src_shell, live_path, shell)
                    }
                    _ => seed_history_file(src, live_path, MAX_SEED_HISTORY_BYTES),
                };
                if let Err(err) = res {
                    crate::log::log_warn(format!(
                        "could not seed shell history for tab {tab_id} from {}: {err}",
                        src.display()
                    ));
                }
                return None;
            }
            if let Ok(Some(loaded)) = load_tab_cmdhist_in(state_home, session, src_id, master)
                && !loaded.commands.is_empty()
            {
                let formatted = format_shell_history(shell, &loaded.commands);
                if let Err(err) = write_history_bytes_exclusive(live_path, &formatted) {
                    crate::log::log_warn(format!(
                        "could not seed shell history for tab {tab_id} from tab {src_id}: {err}"
                    ));
                }
            }
            None
        }
    }
}

fn shell_from_runtime_path(path: &Path) -> Option<SupportedShell> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("bash") => Some(SupportedShell::Bash),
        Some("zsh") => Some(SupportedShell::Zsh),
        _ => None,
    }
}

fn seed_history_cross_shell(
    src: &Path,
    src_shell: SupportedShell,
    dst: &Path,
    dst_shell: SupportedShell,
) -> io::Result<()> {
    let Some(bytes) = read_bounded_tail(src, MAX_SEED_HISTORY_BYTES)? else {
        return Ok(());
    };
    let (commands, _) = parse_shell_history(src_shell, &bytes, true);
    if commands.is_empty() {
        return Ok(());
    }
    let formatted = format_shell_history(dst_shell, &commands);
    write_history_bytes_exclusive(dst, &formatted)
}

/// Result of reading a live shell histfile against the previously synced `(ino, offset)`.
pub(crate) enum LiveHistoryRead {
    /// File kept the same inode and grew (or stayed at `offset`); only trailing bytes were read.
    Delta {
        stamp: FileStatStamp,
        read_end: u64,
        bytes: Zeroizing<Vec<u8>>,
    },
    /// File was replaced (`ino` changed), truncated (`len < offset`), or never synced yet.
    FullRewrite {
        stamp: FileStatStamp,
        read_end: u64,
        bytes: Zeroizing<Vec<u8>>,
    },
}

/// Atomically inspect and read either the newly appended delta or a bounded full tail from a
/// regular live shell histfile (`O_NOFOLLOW | O_NONBLOCK`).
pub(crate) fn read_live_history_incremental(
    path: &Path,
    synced_ino: Option<u64>,
    synced_offset: u64,
    max_bytes: usize,
) -> io::Result<LiveHistoryRead> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "live shell history path is not a regular file",
        ));
    }
    let stamp = FileStatStamp {
        len: meta.len(),
        modified: meta.modified().ok(),
        ino: meta.ino(),
    };
    let max_u64 = max_bytes as u64;

    if synced_ino == Some(stamp.ino) && stamp.len >= synced_offset {
        let delta_len = stamp.len - synced_offset;
        if delta_len == 0 {
            return Ok(LiveHistoryRead::Delta {
                stamp,
                read_end: synced_offset,
                bytes: Zeroizing::new(Vec::new()),
            });
        }
        if delta_len <= max_u64 {
            file.seek(SeekFrom::Start(synced_offset))?;
            let mut bytes = Zeroizing::new(Vec::with_capacity(delta_len as usize));
            file.take(delta_len).read_to_end(&mut bytes)?;
            let read_end = synced_offset.saturating_add(bytes.len() as u64);
            return Ok(LiveHistoryRead::Delta {
                stamp,
                read_end,
                bytes,
            });
        }
    }

    // First sync, inode replacement, truncation, or oversized burst (> max_bytes): read bounded tail.
    if stamp.len == 0 {
        return Ok(LiveHistoryRead::FullRewrite {
            stamp,
            read_end: 0,
            bytes: Zeroizing::new(Vec::new()),
        });
    }
    let (bytes, read_end) = read_tail_with_end(file, stamp.len, max_bytes)?;
    Ok(LiveHistoryRead::FullRewrite {
        stamp,
        read_end,
        bytes,
    })
}

/// Parse newly appended (or full) shell histfile bytes into canonical raw commands, returning
/// `(commands, bytes_consumed)`. When `eof` is false, trailing incomplete lines or zsh multiline
/// continuations are left unconsumed so incremental offset tracking never splits a record.
pub(crate) fn parse_shell_history(
    shell: SupportedShell,
    bytes: &[u8],
    eof: bool,
) -> (Vec<Zeroizing<Vec<u8>>>, usize) {
    match shell {
        SupportedShell::Bash => parse_bash_history(bytes, eof),
        SupportedShell::Zsh => parse_zsh_history(bytes, eof),
    }
}

fn is_bash_timestamp_line(line: &[u8]) -> bool {
    let Some(rest) = line.strip_prefix(b"#") else {
        return false;
    };
    (9..=11).contains(&rest.len()) && rest.iter().all(u8::is_ascii_digit)
}

fn parse_bash_history(bytes: &[u8], eof: bool) -> (Vec<Zeroizing<Vec<u8>>>, usize) {
    let mut commands = Vec::new();
    let mut pos = 0usize;
    let mut pending_ts_start: Option<usize> = None;

    while pos < bytes.len() {
        let Some(rel_nl) = bytes[pos..].iter().position(|&b| b == b'\n') else {
            if eof {
                let line = &bytes[pos..];
                if !line.is_empty() && !is_bash_timestamp_line(line) {
                    commands.push(Zeroizing::new(line.to_vec()));
                }
                return (commands, bytes.len());
            }
            return (commands, pending_ts_start.unwrap_or(pos));
        };
        let line_end = pos + rel_nl;
        let line = &bytes[pos..line_end];
        let next_pos = line_end + 1;

        if is_bash_timestamp_line(line) {
            if pending_ts_start.is_none() {
                pending_ts_start = Some(pos);
            }
            pos = next_pos;
            continue;
        }
        pending_ts_start = None;
        if !line.is_empty() {
            commands.push(Zeroizing::new(line.to_vec()));
        }
        pos = next_pos;
    }

    let consumed = if eof {
        bytes.len()
    } else {
        pending_ts_start.unwrap_or(pos)
    };
    (commands, consumed)
}

fn strip_zsh_extended_prefix(raw: &[u8]) -> &[u8] {
    let Some(rest) = raw.strip_prefix(b": ") else {
        return raw;
    };
    let ts_end = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if ts_end == 0 || rest.get(ts_end) != Some(&b':') {
        return raw;
    }
    let after_colon = &rest[ts_end + 1..];
    let dur_end = after_colon.iter().take_while(|b| b.is_ascii_digit()).count();
    if dur_end == 0 || after_colon.get(dur_end) != Some(&b';') {
        return raw;
    }
    &after_colon[dur_end + 1..]
}

fn zsh_unmetafy(input: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(input.len()));
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == ZSH_META && i + 1 < input.len() {
            out.push(input[i + 1] ^ 0x20);
            i += 2;
        } else {
            out.push(input[i]);
            i += 1;
        }
    }
    out
}

fn zsh_metafy_and_escape(cmd: &[u8], out: &mut Vec<u8>) {
    for &b in cmd {
        if b == b'\n' {
            out.push(b'\\');
            out.push(b'\n');
        } else if b == 0x00 || (ZSH_META..=0xa2).contains(&b) {
            out.push(ZSH_META);
            out.push(b ^ 0x20);
        } else {
            out.push(b);
        }
    }
}

fn parse_zsh_history(bytes: &[u8], eof: bool) -> (Vec<Zeroizing<Vec<u8>>>, usize) {
    let mut commands = Vec::new();
    let mut entry_start = 0usize;
    let mut pos = 0usize;
    let mut raw_entry = Zeroizing::new(Vec::new());

    while pos < bytes.len() {
        let Some(rel_nl) = bytes[pos..].iter().position(|&b| b == b'\n') else {
            if eof {
                raw_entry.extend_from_slice(&bytes[pos..]);
                let body = strip_zsh_extended_prefix(&raw_entry);
                let cmd = zsh_unmetafy(body);
                if !cmd.is_empty() {
                    commands.push(cmd);
                }
                return (commands, bytes.len());
            }
            return (commands, entry_start);
        };
        let line_end = pos + rel_nl;
        let line = &bytes[pos..line_end];
        pos = line_end + 1;

        if let Some(without_bs) = line.strip_suffix(b"\\") {
            raw_entry.extend_from_slice(without_bs);
            raw_entry.push(b'\n');
            continue;
        }

        raw_entry.extend_from_slice(line);
        let body = strip_zsh_extended_prefix(&raw_entry);
        let cmd = zsh_unmetafy(body);
        if !cmd.is_empty() {
            commands.push(cmd);
        }
        raw_entry.clear();
        entry_start = pos;
    }

    if eof && !raw_entry.is_empty() {
        // Entry ended with trailing `\\\n` right at EOF.
        let body = strip_zsh_extended_prefix(&raw_entry);
        let cmd = zsh_unmetafy(body);
        if !cmd.is_empty() {
            commands.push(cmd);
        }
        return (commands, bytes.len());
    }

    (commands, entry_start)
}

/// Format canonical shell-independent commands into the target shell's native `HISTFILE` syntax.
pub(crate) fn format_shell_history<T: AsRef<[u8]>>(
    shell: SupportedShell,
    commands: &[T],
) -> Zeroizing<Vec<u8>> {
    match shell {
        SupportedShell::Bash => format_bash_history(commands),
        SupportedShell::Zsh => format_zsh_history(commands),
    }
}

fn line_joins_with_space_in_bash(line: &[u8]) -> bool {
    let trimmed = trim_ascii_whitespace_end(line);
    if trimmed.is_empty() {
        return true;
    }
    if matches!(trimmed.last(), Some(b';' | b'|' | b'&' | b'{' | b'(' | b'\\')) {
        return true;
    }
    let last_word = trimmed
        .rsplit(|b| b.is_ascii_whitespace() || *b == b';')
        .next()
        .unwrap_or(&[]);
    matches!(last_word, b"then" | b"do" | b"else" | b"elif" | b"in")
}

fn trim_ascii_whitespace_end(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn format_bash_history<T: AsRef<[u8]>>(commands: &[T]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for cmd in commands {
        let bytes = cmd.as_ref();
        if bytes.is_empty() {
            continue;
        }
        if !bytes.contains(&b'\n') {
            out.extend_from_slice(bytes);
            out.push(b'\n');
            continue;
        }
        let mut prev_line: Option<&[u8]> = None;
        for part in bytes.split(|&b| b == b'\n') {
            let part = part.strip_suffix(b"\r").unwrap_or(part);
            let trimmed = trim_ascii_whitespace_end(part);
            if trimmed.is_empty() {
                continue;
            }
            if let Some(prev) = prev_line {
                if line_joins_with_space_in_bash(prev) {
                    out.push(b' ');
                } else {
                    out.extend_from_slice(b"; ");
                }
                let start = part
                    .iter()
                    .position(|b| !b.is_ascii_whitespace())
                    .unwrap_or(0);
                out.extend_from_slice(&part[start..]);
            } else {
                out.extend_from_slice(part);
            }
            prev_line = Some(part);
        }
        if prev_line.is_some() {
            out.push(b'\n');
        }
    }
    out
}

fn format_zsh_history<T: AsRef<[u8]>>(commands: &[T]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::new());
    for cmd in commands {
        let bytes = cmd.as_ref();
        if bytes.is_empty() {
            continue;
        }
        // Prefix `: 0:0;` only if the command itself looks like zsh's extended-history header
        // so zsh never strips part of the user's literal command on read.
        if strip_zsh_extended_prefix(bytes).len() != bytes.len() {
            out.extend_from_slice(b": 0:0;");
        }
        zsh_metafy_and_escape(bytes, &mut out);
        // Zsh treats a line ending in `\` before `\n` as a multiline continuation; emit a
        // harmless trailing space so the next history entry is never glued onto this one.
        if bytes.ends_with(b"\\") {
            out.push(b' ');
        }
        out.push(b'\n');
    }
    out
}

fn env_path_for_cfg(cfg: &PtySpawnConfig, key: &str, allow_process_env: bool) -> Option<PathBuf> {
    if let Some(val) = cfg.env.get(key) {
        return (!val.is_empty()).then(|| PathBuf::from(val));
    }
    if allow_process_env {
        return std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
    }
    None
}

fn resolve_xdg_dir_for_cfg(
    cfg: &PtySpawnConfig,
    env_var: &str,
    fallback_subpath: &str,
    allow_process_env: bool,
) -> Option<PathBuf> {
    if let Some(path) = env_path_for_cfg(cfg, env_var, allow_process_env)
        && path.is_absolute()
    {
        return Some(path);
    }
    let home = env_path_for_cfg(cfg, "HOME", true)?;
    Some(home.join(".local").join(fallback_subpath))
}

fn is_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file())
}

fn filename_looks_like_shell(path: &Path, marker: &str) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.contains(marker))
}

fn resolve_global_history_path(cfg: &PtySpawnConfig, shell: SupportedShell) -> Option<PathBuf> {
    let allow_proc = !cfg.env.contains_key("HOME");
    let home = env_path_for_cfg(cfg, "HOME", true);

    match shell {
        SupportedShell::Bash => {
            let mut candidates = Vec::with_capacity(2);
            if let Some(hist) = env_path_for_cfg(cfg, "HISTFILE", allow_proc)
                && !filename_looks_like_shell(&hist, "zsh")
                && !filename_looks_like_shell(&hist, "zhistory")
            {
                candidates.push(hist);
            }
            if let Some(home) = home {
                candidates.push(home.join(".bash_history"));
            }
            candidates.into_iter().find(|p| is_regular_file(p))
        }
        SupportedShell::Zsh => {
            let mut candidates = Vec::with_capacity(7);
            if let Some(hist) = env_path_for_cfg(cfg, "HISTFILE", allow_proc)
                && !filename_looks_like_shell(&hist, "bash")
            {
                candidates.push(hist);
            }
            if let Some(zdot) = env_path_for_cfg(cfg, "ZDOTDIR", allow_proc) {
                candidates.push(zdot.join(".zsh_history"));
                candidates.push(zdot.join(".zhistory"));
            }
            if let Some(home) = home {
                candidates.push(home.join(".zsh_history"));
                candidates.push(home.join(".zhistory"));
            }
            if let Some(state_home) =
                resolve_xdg_dir_for_cfg(cfg, "XDG_STATE_HOME", "state", allow_proc)
            {
                candidates.push(state_home.join("zsh").join("history"));
            }
            if let Some(data_home) =
                resolve_xdg_dir_for_cfg(cfg, "XDG_DATA_HOME", "share", allow_proc)
            {
                candidates.push(data_home.join("zsh").join("history"));
            }
            candidates.into_iter().find(|p| is_regular_file(p))
        }
    }
}

fn read_tail_with_end(
    mut file: fs::File,
    file_len: u64,
    max_bytes: usize,
) -> io::Result<(Zeroizing<Vec<u8>>, u64)> {
    let max_u64 = max_bytes as u64;
    let truncated = file_len > max_u64;
    let start_offset = if truncated {
        file_len - max_u64
    } else {
        0
    };
    if truncated {
        file.seek(SeekFrom::Start(start_offset))?;
    }
    let cap = file_len.min(max_u64) as usize;
    let mut raw = Zeroizing::new(Vec::with_capacity(cap));
    file.take(max_u64).read_to_end(&mut raw)?;
    let read_end = start_offset.saturating_add(raw.len() as u64);

    let trimmed = if truncated {
        trim_seed_boundary(&raw)
    } else {
        raw.as_slice()
    };
    if trimmed.is_empty() {
        return Ok((Zeroizing::new(Vec::new()), read_end));
    }
    if trimmed.len() == raw.len() {
        Ok((raw, read_end))
    } else {
        Ok((Zeroizing::new(trimmed.to_vec()), read_end))
    }
}

fn read_tail_from_file(file: fs::File, max_bytes: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() == 0 {
        return Ok(None);
    }
    let (bytes, _) = read_tail_with_end(file, meta.len(), max_bytes)?;
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

fn read_bounded_tail(src: &Path, max_bytes: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let file = match fs::File::open(src) {
        Ok(f) => f,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    read_tail_from_file(file, max_bytes)
}

fn write_history_bytes_exclusive(dst: &Path, bytes: &[u8]) -> io::Result<()> {
    if dst.symlink_metadata().is_ok() {
        return Ok(());
    }
    if let Some(parent) = dst.parent()
        && !parent.exists()
    {
        DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    write_seed_file_exclusive(dst, bytes)
}

/// Seed `dst` from `src` (at most the newest `max_bytes` aligned to a line boundary) without
/// ever overwriting an existing `dst` or following a symlink at `dst`.
fn seed_history_file(src: &Path, dst: &Path, max_bytes: usize) -> io::Result<()> {
    if src == dst || dst.symlink_metadata().is_ok() {
        return Ok(());
    }
    let Some(bytes) = read_bounded_tail(src, max_bytes)? else {
        return Ok(());
    };
    write_history_bytes_exclusive(dst, &bytes)
}

fn trim_seed_boundary(buf: &[u8]) -> &[u8] {
    buf.iter()
        .position(|&b| b == b'\n')
        .filter(|&pos| pos + 1 < buf.len())
        .map_or(&[], |pos| &buf[pos + 1..])
}

/// Atomically create `dst` with `0o600` permissions without overwriting an existing file or
/// following a symlink at `dst`.
fn write_seed_file_exclusive(dst: &Path, content: &[u8]) -> io::Result<()> {
    let parent = dst
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seed path has no parent"))?;
    let seq = SEED_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".fooltty-seed.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(content)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }

    let link_res = fs::hard_link(&tmp, dst);
    let _ = fs::remove_file(&tmp);
    match link_res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(_) => match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dst)
        {
            Ok(mut f) => {
                f.write_all(content)?;
                f.flush()
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(err) => Err(err),
        },
    }
}

fn configure_bash(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    hist_path: &Path,
) -> io::Result<()> {
    let rc_path =
        write_private_file_atomic(runtime_dir, "bashrc", 0o600, BASH_RC_SCRIPT.as_bytes())?;
    let hist_str = hist_path.to_string_lossy().into_owned();
    cfg.env.insert("HISTFILE".into(), hist_str.clone());
    cfg.env.insert("FOOLTTY_HISTFILE".into(), hist_str);
    cfg.args = vec!["--rcfile".into(), rc_path.to_string_lossy().into_owned()];
    Ok(())
}

fn configure_zsh(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    hist_path: &Path,
    uid: u32,
) -> io::Result<()> {
    let zdot_dir = runtime_dir.join("zdot");
    match DirBuilder::new().mode(0o700).create(&zdot_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
    }
    verify_private_dir(&zdot_dir, uid)?;

    for (name, script) in [
        (".zshenv", ZSH_ENV_SCRIPT),
        (".zprofile", ZSH_PROFILE_SCRIPT),
        (".zshrc", ZSH_RC_SCRIPT),
        (".zlogin", ZSH_LOGIN_SCRIPT),
    ] {
        write_private_file_atomic(&zdot_dir, name, 0o600, script.as_bytes())?;
    }

    let zdot_str = zdot_dir.to_string_lossy().into_owned();
    let orig_zdot = cfg
        .env
        .get("ZDOTDIR")
        .cloned()
        .or_else(|| std::env::var("ZDOTDIR").ok())
        .filter(|v| v != &zdot_str);
    if let Some(orig) = orig_zdot {
        cfg.env.insert("FOOLTTY_ORIG_ZDOTDIR".into(), orig);
        cfg.env.insert("FOOLTTY_HAD_ZDOTDIR".into(), "1".into());
    }
    let hist_str = hist_path.to_string_lossy().into_owned();
    cfg.env.insert("HISTFILE".into(), hist_str.clone());
    cfg.env.insert("FOOLTTY_HISTFILE".into(), hist_str);
    cfg.env.insert("ZDOTDIR".into(), zdot_str.clone());
    cfg.env.insert("FOOLTTY_ZDOTDIR".into(), zdot_str);
    Ok(())
}

#[cfg(test)]
mod tests;
