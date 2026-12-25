//! Per-window private runtime directory, askpass helper wrapper script, and tab tokens.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::process_info::current_uid;
use crate::util::random_hex;

const RUNTIME_DIR_ATTEMPTS: usize = 16;

/// Keep some room for socket names (`a`, `agent`, `s<tab-id>`) inside the 104-byte
/// macOS `UNIX_PATH_MAX` limit.
#[cfg(target_os = "linux")]
const RUNTIME_PARENT_MAX_LEN: usize = 48;

/// Confirm `path` is a real directory owned by `uid` with no group/other permissions.
pub(crate) fn verify_private_dir(path: &Path, uid: u32) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "runtime path must be a real directory, not a symlink",
        ));
    }
    if meta.uid() != uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory is not owned by the current user",
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory permissions are too broad",
        ));
    }
    Ok(())
}

pub(crate) fn create_private_runtime_dir(parent: &Path, uid: u32) -> io::Result<PathBuf> {
    let pid = std::process::id();
    for _ in 0..RUNTIME_DIR_ATTEMPTS {
        let suffix = random_hex(8)?;
        let candidate = parent.join(format!("t-{pid}-{suffix}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                let verify = (|| -> io::Result<()> {
                    let file = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                        .open(&candidate)?;
                    let meta = file.metadata()?;
                    if !meta.is_dir() || meta.uid() != uid {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "runtime directory owner mismatch",
                        ));
                    }
                    let rc = unsafe { libc::fchmod(file.as_raw_fd(), 0o700) };
                    if rc != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    let meta = file.metadata()?;
                    if meta.permissions().mode() & 0o077 != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "runtime directory permissions are too broad",
                        ));
                    }
                    Ok(())
                })();
                if let Err(err) = verify {
                    let _ = fs::remove_dir(&candidate);
                    return Err(err);
                }
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate a unique runtime directory",
    ))
}

/// Short `0700` per-window runtime directory keeping all Unix socket paths well under
/// macOS's 104-byte `UNIX_PATH_MAX`.
///
/// The directory name includes a CSPRNG random suffix and is created atomically with
/// mode `0700`, then verified via `O_NOFOLLOW | O_DIRECTORY` and `fstat`/`fchmod` so a
/// pre-created `/tmp` symlink or directory cannot redirect or hijack it.
pub fn window_runtime_dir() -> io::Result<PathBuf> {
    let uid = current_uid();
    let mut parents = Vec::new();
    #[cfg(target_os = "linux")]
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let xdg_path = PathBuf::from(&xdg);
        if !xdg.is_empty()
            && xdg.len() <= RUNTIME_PARENT_MAX_LEN
            && xdg_path.is_absolute()
            && verify_private_dir(&xdg_path, uid).is_ok()
        {
            parents.push(xdg_path);
        }
    }
    parents.push(PathBuf::from("/tmp"));

    let mut last_err = None;
    for parent in parents {
        match create_private_runtime_dir(&parent, uid) {
            Ok(dir) => return Ok(dir),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("no usable runtime directory parent")))
}

/// Generate a cryptographically random 256-bit hex capability token for a tab.
pub fn generate_tab_token() -> String {
    random_hex(32).expect("OS CSPRNG unavailable")
}

/// Atomically write a private file inside `dir` using a random temporary filename,
/// `O_NOFOLLOW`, `create_new`, explicit `fchmod(mode)`, and rename.
pub(crate) fn write_private_file_atomic(
    dir: &Path,
    file_name: &str,
    mode: u32,
    content: &[u8],
) -> io::Result<PathBuf> {
    let target = dir.join(file_name);
    for _ in 0..RUNTIME_DIR_ATTEMPTS {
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
        let write_result = (|| -> io::Result<()> {
            file.write_all(content)?;
            file.flush()?;
            let rc = unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        drop(file);
        if let Err(err) = write_result {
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
        format!("could not allocate temporary private file for {file_name}"),
    ))
}

/// Create a tiny `0700` executable wrapper script inside the `0700` runtime dir so
/// `SSH_ASKPASS`, `GIT_ASKPASS`, and `SUDO_ASKPASS` (which execute a path directly without
/// argument splitting) invoke `<current_exe> --askpass "$@"`.
pub fn ensure_askpass_helper_script(runtime_dir: &Path) -> io::Result<PathBuf> {
    verify_private_dir(runtime_dir, current_uid())?;
    let exe = crate::live_restart::resolve_upgrade_exe_path(std::env::current_exe()?);
    let exe_escaped = exe.to_string_lossy().replace('\'', "'\\''");
    let content = format!("#!/bin/sh\nexec '{exe_escaped}' --askpass \"$@\"\n");
    write_private_file_atomic(runtime_dir, "ask", 0o700, content.as_bytes())
}
