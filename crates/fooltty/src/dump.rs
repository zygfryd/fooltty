//! Headless CLI dumpers for decrypting fooltty's encrypted scrollback chunks (`.fthy`) and
//! append-only command history logs (`<tab_id>/history`) to plaintext on stdout.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use term_core::master_key::MasterKey;
use term_core::scrollback_store::{
    infer_session_and_tab_from_path, list_chunks_in_dir, load_chunk_plaintext, load_cmdhist_file,
    parse_chunk_id_from_path, tab_cmdhist_path_in, tab_history_dir_in, xdg_state_home,
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DumpKind {
    Scrollback,
    History,
}

struct TermiosEchoGuard {
    fd: i32,
    orig: libc::termios,
}

impl TermiosEchoGuard {
    fn disable_echo(fd: i32) -> io::Result<Self> {
        let mut orig = std::mem::MaybeUninit::<libc::termios>::uninit();
        if unsafe { libc::tcgetattr(fd, orig.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let orig = unsafe { orig.assume_init() };
        let mut no_echo = orig;
        no_echo.c_lflag &= !libc::ECHO;
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd, orig })
    }
}

impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
        }
    }
}

fn read_password_from_stdin() -> Result<Zeroizing<String>, String> {
    let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } != 0;
    let mut password = Zeroizing::new(String::new());
    if is_tty {
        eprint!("Password: ");
        let _ = io::stderr().flush();
        let _guard = TermiosEchoGuard::disable_echo(libc::STDIN_FILENO)
            .map_err(|err| format!("failed to disable terminal echo: {err}"))?;
        let read_res = io::stdin().lock().read_line(&mut password);
        eprintln!();
        read_res.map_err(|err| format!("failed to read password: {err}"))?;
    } else {
        io::stdin()
            .lock()
            .read_line(&mut password)
            .map_err(|err| format!("failed to read password from stdin: {err}"))?;
    }
    if password.ends_with('\n') {
        password.pop();
        if password.ends_with('\r') {
            password.pop();
        }
    }
    if password.is_empty() {
        return Err("password cannot be empty".into());
    }
    Ok(password)
}

fn format_decrypt_error(context: &str, err: io::Error) -> String {
    if err.kind() == io::ErrorKind::InvalidData {
        format!("{context}: {err} (check password, --session, and --tab)")
    } else {
        format!("{context}: {err}")
    }
}

fn resolve_session_and_tab(
    path: &Path,
    explicit_session: Option<&str>,
    explicit_tab_id: Option<u64>,
) -> Result<(String, u64), String> {
    let (inferred_session, inferred_tab) = infer_session_and_tab_from_path(path);
    let session = explicit_session
        .map(str::to_string)
        .or(inferred_session)
        .ok_or_else(|| {
            format!(
                "could not infer session name from {}; pass --session <name>",
                path.display()
            )
        })?;
    let tab_id = explicit_tab_id.or(inferred_tab).ok_or_else(|| {
        format!(
            "could not infer tab id from {}; pass --tab <id>",
            path.display()
        )
    })?;
    Ok((session, tab_id))
}

fn write_or_ignore_broken_pipe(out: &mut impl Write, bytes: &[u8]) -> Result<bool, String> {
    match out.write_all(bytes) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(err) => Err(format!("failed to write plaintext output: {err}")),
    }
}

pub(crate) fn dump_scrollback_to(
    path: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_tab_id: Option<u64>,
    state_home: &Path,
    master: &MasterKey,
    out: &mut impl Write,
) -> Result<(), String> {
    match path {
        None => {
            let session = explicit_session
                .ok_or("--dump-scrollback without a path requires --session <name>")?;
            let tab_id =
                explicit_tab_id.ok_or("--dump-scrollback without a path requires --tab <id>")?;
            let dir = tab_history_dir_in(state_home, session, tab_id);
            let chunks = list_chunks_in_dir(&dir).map_err(|err| {
                format!("failed to list scrollback chunks in {}: {err}", dir.display())
            })?;
            if chunks.is_empty() {
                return Err(format!(
                    "no scrollback chunks found for session '{session}' tab {tab_id} in {}",
                    dir.display()
                ));
            }
            for (chunk_id, chunk_path) in chunks {
                let plain = load_chunk_plaintext(&chunk_path, master, session, tab_id, chunk_id)
                    .map_err(|err| {
                        format_decrypt_error(
                            &format!("failed to decrypt {}", chunk_path.display()),
                            err,
                        )
                    })?;
                if !write_or_ignore_broken_pipe(out, &plain)? {
                    return Ok(());
                }
            }
            Ok(())
        }
        Some(target) => {
            let meta = fs::symlink_metadata(target)
                .map_err(|err| format!("failed to inspect {}: {err}", target.display()))?;
            if meta.file_type().is_symlink() {
                return Err(format!("refusing to follow symlink {}", target.display()));
            }
            let (session, tab_id) =
                resolve_session_and_tab(target, explicit_session, explicit_tab_id)?;
            if meta.is_dir() {
                let chunks = list_chunks_in_dir(target).map_err(|err| {
                    format!(
                        "failed to list scrollback chunks in {}: {err}",
                        target.display()
                    )
                })?;
                if chunks.is_empty() {
                    return Err(format!(
                        "no scrollback chunks found in {}",
                        target.display()
                    ));
                }
                for (chunk_id, chunk_path) in chunks {
                    let plain =
                        load_chunk_plaintext(&chunk_path, master, &session, tab_id, chunk_id)
                            .map_err(|err| {
                                format_decrypt_error(
                                    &format!("failed to decrypt {}", chunk_path.display()),
                                    err,
                                )
                            })?;
                    if !write_or_ignore_broken_pipe(out, &plain)? {
                        return Ok(());
                    }
                }
                Ok(())
            } else {
                let chunk_id = parse_chunk_id_from_path(target).ok_or_else(|| {
                    format!(
                        "scrollback chunk filename must be <chunk_id>.fthy or <chunk_id>.<len>.fthy: {}",
                        target.display()
                    )
                })?;
                let plain = load_chunk_plaintext(target, master, &session, tab_id, chunk_id)
                    .map_err(|err| {
                        format_decrypt_error(
                            &format!("failed to decrypt {}", target.display()),
                            err,
                        )
                    })?;
                let _ = write_or_ignore_broken_pipe(out, &plain)?;
                Ok(())
            }
        }
    }
}

pub(crate) fn dump_history_to(
    path: Option<&Path>,
    explicit_session: Option<&str>,
    explicit_tab_id: Option<u64>,
    state_home: &Path,
    master: &MasterKey,
    out: &mut impl Write,
) -> Result<(), String> {
    let (file_path, session, tab_id): (PathBuf, String, u64) = match path {
        None => {
            let session = explicit_session
                .ok_or("--dump-history without a path requires --session <name>")?;
            let tab_id =
                explicit_tab_id.ok_or("--dump-history without a path requires --tab <id>")?;
            (
                tab_cmdhist_path_in(state_home, session, tab_id),
                session.to_string(),
                tab_id,
            )
        }
        Some(target) => {
            let (session, tab_id) =
                resolve_session_and_tab(target, explicit_session, explicit_tab_id)?;
            (target.to_path_buf(), session, tab_id)
        }
    };

    let loaded = load_cmdhist_file(&file_path, master, &session, tab_id).map_err(|err| {
        format_decrypt_error(&format!("failed to decrypt {}", file_path.display()), err)
    })?;
    for cmd in &loaded.commands {
        if !write_or_ignore_broken_pipe(out, cmd)? {
            return Ok(());
        }
        if !write_or_ignore_broken_pipe(out, b"\n")? {
            return Ok(());
        }
    }
    Ok(())
}

pub(crate) fn run_dump_cli(
    kind: DumpKind,
    path: Option<&Path>,
    session: Option<&str>,
    tab_id: Option<u64>,
) -> i32 {
    let state_home = if path.is_none() {
        match xdg_state_home() {
            Ok(home) => home,
            Err(err) => {
                eprintln!("fooltty: failed to locate XDG state directory: {err}");
                return 1;
            }
        }
    } else {
        PathBuf::new()
    };

    // Validate path & session/tab resolution before spending Argon2 time or prompting.
    if let Some(target) = path {
        match fs::symlink_metadata(target) {
            Ok(meta) if meta.file_type().is_symlink() => {
                eprintln!("fooltty: refusing to follow symlink {}", target.display());
                return 1;
            }
            Ok(meta) => {
                if kind == DumpKind::History && !meta.is_file() {
                    eprintln!(
                        "fooltty: {} is not a regular history file",
                        target.display()
                    );
                    return 1;
                }
                if kind == DumpKind::Scrollback
                    && !meta.is_dir()
                    && parse_chunk_id_from_path(target).is_none()
                {
                    eprintln!(
                        "fooltty: scrollback chunk filename must be <chunk_id>.fthy or <chunk_id>.<len>.fthy: {}",
                        target.display()
                    );
                    return 1;
                }
            }
            Err(err) => {
                eprintln!("fooltty: failed to inspect {}: {err}", target.display());
                return 1;
            }
        }
        if let Err(err) = resolve_session_and_tab(target, session, tab_id) {
            eprintln!("fooltty: {err}");
            return 1;
        }
    } else if let (Some(sess), Some(tid)) = (session, tab_id) {
        match kind {
            DumpKind::Scrollback => {
                let dir = tab_history_dir_in(&state_home, sess, tid);
                match list_chunks_in_dir(&dir) {
                    Ok(chunks) if chunks.is_empty() => {
                        eprintln!(
                            "fooltty: no scrollback chunks found for session '{sess}' tab {tid} in {}",
                            dir.display()
                        );
                        return 1;
                    }
                    Err(err) => {
                        eprintln!(
                            "fooltty: failed to list scrollback chunks in {}: {err}",
                            dir.display()
                        );
                        return 1;
                    }
                    Ok(_) => {}
                }
            }
            DumpKind::History => {
                let hist_path = tab_cmdhist_path_in(&state_home, sess, tid);
                if let Err(err) = fs::symlink_metadata(&hist_path) {
                    eprintln!(
                        "fooltty: failed to inspect {}: {err}",
                        hist_path.display()
                    );
                    return 1;
                }
            }
        }
    }

    let password = match read_password_from_stdin() {
        Ok(pw) => pw,
        Err(err) => {
            eprintln!("fooltty: {err}");
            return 1;
        }
    };
    let master = MasterKey::derive(&password);
    drop(password);

    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let res = match kind {
        DumpKind::Scrollback => {
            dump_scrollback_to(path, session, tab_id, &state_home, &master, &mut out)
        }
        DumpKind::History => dump_history_to(path, session, tab_id, &state_home, &master, &mut out),
    };
    if let Err(err) = res {
        eprintln!("fooltty: {err}");
        return 1;
    }
    match out.flush() {
        Ok(()) => 0,
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => 0,
        Err(err) => {
            eprintln!("fooltty: failed to flush output: {err}");
            1
        }
    }
}
