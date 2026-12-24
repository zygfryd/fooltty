//! Per-tab plaintext command history isolation for `bash`, `zsh`, and `fish` inside named sessions.
//!
//! Each tab keeps its own isolated command history with no shared/global histfile:
//! - `bash`: `<tab_dir>/bash_history` via a `--rcfile` wrapper in `runtime_dir`
//! - `zsh`: `<tab_dir>/zsh_history` via a `ZDOTDIR` wrapper in `runtime_dir`
//! - `fish`: `$XDG_DATA_HOME/fish/fooltty_<encoded_session>__t<tab_id>_history` via `fish_history`
//!   (without touching `XDG_DATA_HOME`, cleaned up on tab close and pristine session reset).

use std::fmt::Write as _;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::process_info::current_uid;
use crate::pty::{PtySpawnConfig, default_shell};
use crate::runtime::verify_private_dir;
use crate::scrollback_store::ensure_tab_history_dir;
use crate::util::random_hex;

const WRITE_ATTEMPTS: usize = 16;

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
    if let Some(value) = std::env::var_os("XDG_DATA_HOME") {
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
    Ok(home.join(".local").join("share"))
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

/// Configure `cfg` to isolate command history for `bash`, `zsh`, or `fish` for one named-session tab.
///
/// Leaves `cfg` unchanged and returns `Ok(None)` when explicit `cfg.args` are set or when the
/// resolved shell is not one of `bash`, `zsh`, or `fish`.
pub fn configure_tab_shell_history(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    tab_dir: &Path,
    session: &str,
    tab_id: u64,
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
    Ok(Some(shell))
}

fn configure_bash(
    cfg: &mut PtySpawnConfig,
    runtime_dir: &Path,
    tab_dir: &Path,
) -> io::Result<()> {
    let rc_path = write_private_runtime_file(runtime_dir, "bashrc", 0o600, BASH_RC_SCRIPT)?;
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

    write_private_runtime_file(&zdot_dir, ".zshenv", 0o600, ZSH_ENV_SCRIPT)?;
    write_private_runtime_file(&zdot_dir, ".zprofile", 0o600, ZSH_PROFILE_SCRIPT)?;
    write_private_runtime_file(&zdot_dir, ".zshrc", 0o600, ZSH_RC_SCRIPT)?;
    write_private_runtime_file(&zdot_dir, ".zlogin", 0o600, ZSH_LOGIN_SCRIPT)?;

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

fn write_private_runtime_file(
    dir: &Path,
    file_name: &str,
    mode: u32,
    content: &str,
) -> io::Result<PathBuf> {
    let target = dir.join(file_name);
    for _ in 0..WRITE_ATTEMPTS {
        let temp_path = dir.join(format!(".{file_name}-{}", random_hex(8)?));
        let mut file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let write_res = (|| -> io::Result<()> {
            file.write_all(content.as_bytes())?;
            file.flush()?;
            let rc = unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        if let Err(err) = fs::rename(&temp_path, &target) {
            let _ = fs::remove_file(&temp_path);
            return Err(err);
        }
        return Ok(target);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("could not allocate temporary runtime file for {file_name}"),
    ))
}

#[cfg(test)]
mod tests;
