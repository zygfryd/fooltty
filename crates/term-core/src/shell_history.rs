//! Per-tab plaintext command history isolation for `bash`, `zsh`, and `fish` inside named sessions.
//!
//! Each tab keeps its own isolated command history with no shared/global histfile writes:
//! - `bash`: `<tab_dir>/bash_history` via a `--rcfile` wrapper in `runtime_dir`
//! - `zsh`: `<tab_dir>/zsh_history` via a `ZDOTDIR` wrapper in `runtime_dir`
//! - `fish`: `$XDG_DATA_HOME/fish/fooltty_<encoded_session>__t<tab_id>_history` via `fish_history`
//!   (without touching `XDG_DATA_HOME`, cleaned up on tab close and pristine session reset).
//!
//! Newly created tabs can optionally seed their history file (without overwriting an existing
//! file) from the user's global histfile (first tab of a new named session) or from the
//! currently active tab's isolated history file.

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::process_info::current_uid;
use crate::pty::{PtySpawnConfig, default_shell};
use crate::runtime::{verify_private_dir, write_private_file_atomic};
use crate::scrollback_store::ensure_tab_history_dir;

/// Maximum tail bytes copied when seeding a new tab's history from a global or parent histfile.
const MAX_SEED_HISTORY_BYTES: usize = 16 * 1024 * 1024;
static SEED_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

/// Shells with built-in per-tab plaintext command history isolation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupportedShell {
    Bash,
    Zsh,
    Fish,
}

/// Detect a supported shell from an executable path or basename.
pub fn detect_shell(program: &str) -> Option<SupportedShell> {
    let basename = Path::new(program).file_name().and_then(|s| s.to_str())?;
    match basename {
        "bash" => Some(SupportedShell::Bash),
        "zsh" => Some(SupportedShell::Zsh),
        "fish" => Some(SupportedShell::Fish),
        _ => None,
    }
}

/// Resolve the XDG data home (`$XDG_DATA_HOME` if absolute, else `$HOME/.local/share`).
pub fn xdg_data_home() -> io::Result<PathBuf> {
    crate::util::xdg_base_dir("XDG_DATA_HOME", "share")
}

/// Encode `session` into an injective ASCII `[A-Za-z0-9_]` sequence containing no `__`.
///
/// Fish validates `fish_history` as a shell variable name (`[A-Za-z0-9_]+`). Every non-alphanumeric
/// byte (including `_`) is encoded as `_<2 lowercase hex digits>`, so `__` can never appear in the
/// encoded session and safely separates it from the tab id suffix.
fn encode_fish_session_segment(session: &str) -> String {
    let mut out = String::with_capacity(session.len());
    for b in session.as_bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(*b as char);
        } else {
            let _ = write!(&mut out, "_{b:02x}");
        }
    }
    out
}

fn fish_session_prefix(session: &str) -> String {
    format!("fooltty_{}__t", encode_fish_session_segment(session))
}

/// Valid fish variable name (`[A-Za-z0-9_]+`) used as `fish_history` for one named-session tab.
pub fn fish_history_session_id(session: &str, tab_id: u64) -> String {
    format!("{}{tab_id}", fish_session_prefix(session))
}

/// Path of fish's per-tab history file under `data_home` (`<data_home>/fish/<id>_history`).
pub fn fish_history_path_in(data_home: &Path, session: &str, tab_id: u64) -> PathBuf {
    let id = fish_history_session_id(session, tab_id);
    data_home.join("fish").join(format!("{id}_history"))
}

/// Path of the per-tab plaintext command history file inside `tab_dir` (for `bash` and `zsh`).
pub fn tab_command_history_path(tab_dir: &Path, shell: SupportedShell) -> Option<PathBuf> {
    match shell {
        SupportedShell::Bash => Some(tab_dir.join("bash_history")),
        SupportedShell::Zsh => Some(tab_dir.join("zsh_history")),
        SupportedShell::Fish => None,
    }
}

/// Remove a single tab's fish history files (`<id>_history`, `<id>_read_history`) under `data_home`.
pub fn remove_tab_fish_history_in(data_home: &Path, session: &str, tab_id: u64) {
    let fish_dir = data_home.join("fish");
    let id = fish_history_session_id(session, tab_id);
    let _ = fs::remove_file(fish_dir.join(format!("{id}_history")));
    let _ = fs::remove_file(fish_dir.join(format!("{id}_read_history")));
}

/// Remove a single tab's fish history files under the current user's XDG data home.
pub fn remove_tab_fish_history(session: &str, tab_id: u64) {
    if let Ok(data_home) = xdg_data_home() {
        remove_tab_fish_history_in(&data_home, session, tab_id);
    }
}

/// Remove all fish history files belonging to `session` under `data_home`.
pub fn remove_session_fish_history_in(data_home: &Path, session: &str) {
    let fish_dir = data_home.join("fish");
    let Ok(entries) = fs::read_dir(&fish_dir) else {
        return;
    };
    let prefix = fish_session_prefix(session);
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix(&prefix)
            && (rest.ends_with("_history") || rest.ends_with("_read_history"))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Remove all fish history files belonging to `session` under the current user's XDG data home.
pub fn remove_session_fish_history(session: &str) {
    if let Ok(data_home) = xdg_data_home() {
        remove_session_fish_history_in(&data_home, session);
    }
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
    /// Seed from another tab's isolated history file (new tab spawned from an active tab).
    Tab { tab_dir: &'a Path, tab_id: u64 },
}

/// Configure `cfg` to isolate command history for `bash`, `zsh`, or `fish` for one named-session tab.
///
/// When `seed` is [`HistorySeed::Global`] or [`HistorySeed::Tab`], copies the source history file
/// into the new tab's isolated history path if the destination does not already exist (never
/// overwriting existing tab history or modifying the source file).
///
/// Leaves `cfg` unchanged and returns `Ok(None)` when explicit `cfg.args` are set or when the
/// resolved shell is not one of `bash`, `zsh`, or `fish`.
pub fn configure_tab_shell_history(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    tab_dir: &Path,
    session: &str,
    tab_id: u64,
    seed: HistorySeed<'_>,
) -> io::Result<Option<SupportedShell>> {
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

    ensure_tab_history_dir(tab_dir)?;

    // Resolve seed source and destination before configure_{bash,zsh} mutates HISTFILE/ZDOTDIR.
    let seed_pair = resolve_seed_paths(cfg, shell, tab_dir, session, tab_id, seed);

    match shell {
        SupportedShell::Bash => {
            verify_private_dir(runtime_dir, current_uid())?;
            configure_bash(cfg, runtime_dir, tab_dir)?;
        }
        SupportedShell::Zsh => {
            let uid = current_uid();
            verify_private_dir(runtime_dir, uid)?;
            configure_zsh(cfg, runtime_dir, tab_dir, uid)?;
        }
        SupportedShell::Fish => {
            cfg.env
                .insert("fish_history".into(), fish_history_session_id(session, tab_id));
        }
    }

    if let Some((src, dst)) = seed_pair
        && let Err(err) = seed_history_file(&src, &dst, shell, MAX_SEED_HISTORY_BYTES)
    {
        eprintln!(
            "fooltty: warning: could not seed shell history for tab {tab_id} from {}: {err}",
            src.display()
        );
    }

    Ok(Some(shell))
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
        SupportedShell::Fish => {
            let data_home = resolve_xdg_dir_for_cfg(cfg, "XDG_DATA_HOME", "share", allow_proc)?;
            let path = data_home.join("fish").join("fish_history");
            is_regular_file(&path).then_some(path)
        }
    }
}

fn resolve_seed_paths(
    cfg: &PtySpawnConfig,
    shell: SupportedShell,
    tab_dir: &Path,
    session: &str,
    tab_id: u64,
    seed: HistorySeed<'_>,
) -> Option<(PathBuf, PathBuf)> {
    let allow_proc = !cfg.env.contains_key("HOME");
    let dst = match shell {
        SupportedShell::Bash => tab_dir.join("bash_history"),
        SupportedShell::Zsh => tab_dir.join("zsh_history"),
        SupportedShell::Fish => {
            let data_home = resolve_xdg_dir_for_cfg(cfg, "XDG_DATA_HOME", "share", allow_proc)?;
            fish_history_path_in(&data_home, session, tab_id)
        }
    };
    let src = match seed {
        HistorySeed::None => return None,
        HistorySeed::Global => resolve_global_history_path(cfg, shell)?,
        HistorySeed::Tab { tab_dir: src_dir, tab_id: src_id } => match shell {
            SupportedShell::Bash => src_dir.join("bash_history"),
            SupportedShell::Zsh => src_dir.join("zsh_history"),
            SupportedShell::Fish => {
                let data_home =
                    resolve_xdg_dir_for_cfg(cfg, "XDG_DATA_HOME", "share", allow_proc)?;
                fish_history_path_in(&data_home, session, src_id)
            }
        },
    };
    (src != dst).then_some((src, dst))
}

/// Seed `dst` from `src` (at most the newest `max_bytes` aligned to a record boundary) without
/// ever overwriting an existing `dst` or following a symlink at `dst`.
fn seed_history_file(
    src: &Path,
    dst: &Path,
    shell: SupportedShell,
    max_bytes: usize,
) -> io::Result<()> {
    if src == dst || dst.symlink_metadata().is_ok() {
        return Ok(());
    }
    let mut file = match fs::File::open(src) {
        Ok(f) => f,
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
            ) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() == 0 {
        return Ok(());
    }

    let file_len = meta.len();
    let max_u64 = max_bytes as u64;
    let truncated = file_len > max_u64;
    if truncated {
        file.seek(SeekFrom::Start(file_len - max_u64))?;
    }
    let cap = file_len.min(max_u64) as usize;
    let mut raw = Vec::with_capacity(cap);
    file.take(max_u64).read_to_end(&mut raw)?;

    let trimmed = if truncated {
        trim_seed_boundary(&raw, shell)
    } else {
        raw.as_slice()
    };
    if trimmed.is_empty() {
        return Ok(());
    }

    let clamped;
    let payload = if shell == SupportedShell::Fish {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Some(updated) = clamp_fish_future_timestamps(trimmed, now_secs) {
            clamped = updated;
            clamped.as_slice()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    if let Some(parent) = dst.parent()
        && !parent.exists()
    {
        DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    }
    write_seed_file_exclusive(dst, payload)
}

fn trim_seed_boundary(buf: &[u8], shell: SupportedShell) -> &[u8] {
    match shell {
        SupportedShell::Bash | SupportedShell::Zsh => buf
            .iter()
            .position(|&b| b == b'\n')
            .filter(|&pos| pos + 1 < buf.len())
            .map_or(&[], |pos| &buf[pos + 1..]),
        SupportedShell::Fish => {
            const NEEDLE: &[u8] = b"\n- cmd: ";
            if let Some(pos) = buf.windows(NEEDLE.len()).position(|w| w == NEEDLE) {
                &buf[pos + 1..]
            } else if buf.starts_with(b"- cmd: ") {
                buf
            } else {
                &[]
            }
        }
    }
}

/// Fish ignores history entries whose 1-second `when` timestamp is `>= startup_time`, so clamp
/// any same-second/future timestamps to `now_secs - 1` when seeding a fresh fish tab.
fn clamp_fish_future_timestamps(data: &[u8], now_secs: u64) -> Option<Vec<u8>> {
    const PREFIX: &[u8] = b"  when: ";
    let clamped_ts = now_secs.saturating_sub(1);
    let mut needs_clamp = false;
    for line in data.split_inclusive(|&b| b == b'\n') {
        if let Some(ts) = parse_fish_when_line(line, PREFIX)
            && ts >= now_secs
        {
            needs_clamp = true;
            break;
        }
    }
    if !needs_clamp {
        return None;
    }

    let mut out = Vec::with_capacity(data.len());
    for line in data.split_inclusive(|&b| b == b'\n') {
        if let Some(ts) = parse_fish_when_line(line, PREFIX)
            && ts >= now_secs
        {
            out.extend_from_slice(PREFIX);
            let _ = write!(&mut out, "{clamped_ts}");
            if line.ends_with(b"\r\n") {
                out.extend_from_slice(b"\r\n");
            } else if line.ends_with(b"\n") {
                out.push(b'\n');
            }
        } else {
            out.extend_from_slice(line);
        }
    }
    Some(out)
}

fn parse_fish_when_line(line: &[u8], prefix: &[u8]) -> Option<u64> {
    let rest = line.strip_prefix(prefix)?;
    let digits = rest
        .strip_suffix(b"\r\n")
        .or_else(|| rest.strip_suffix(b"\n"))
        .unwrap_or(rest);
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse::<u64>().ok()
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
    tab_dir: &Path,
) -> io::Result<()> {
    let rc_path =
        write_private_file_atomic(runtime_dir, "bashrc", 0o600, BASH_RC_SCRIPT.as_bytes())?;
    let hist_path = tab_dir.join("bash_history");
    let hist_str = hist_path.to_string_lossy().into_owned();
    cfg.env.insert("HISTFILE".into(), hist_str.clone());
    cfg.env.insert("FOOLTTY_HISTFILE".into(), hist_str);
    cfg.args = vec!["--rcfile".into(), rc_path.to_string_lossy().into_owned()];
    Ok(())
}

fn configure_zsh(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    tab_dir: &Path,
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
    let hist_path = tab_dir.join("zsh_history");
    let hist_str = hist_path.to_string_lossy().into_owned();
    cfg.env.insert("HISTFILE".into(), hist_str.clone());
    cfg.env.insert("FOOLTTY_HISTFILE".into(), hist_str);
    cfg.env.insert("ZDOTDIR".into(), zdot_str.clone());
    cfg.env.insert("FOOLTTY_ZDOTDIR".into(), zdot_str);
    Ok(())
}

#[cfg(test)]
mod tests;
