//! Private atomic filesystem helpers for scrollback state directories and files.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(super) fn read_bounded_file(path: &Path, max_len: usize) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
    }
    if meta.len() > max_len as u64 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(max_len as u64 + 1).read_to_end(&mut data)?;
    if data.len() > max_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(data)
}

pub(super) fn create_private_dir_all(path: &Path) -> io::Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "scrollback state leaf must not be a symlink",
        ));
    }
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        match fs::metadata(cur) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "non-directory in scrollback state path",
                    ));
                }
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() => cur = parent,
                    _ => break,
                }
            }
            Err(err) => return Err(err),
        }
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

pub(super) fn write_private_temp(parent: &Path, data: &[u8]) -> io::Result<PathBuf> {
    loop {
        let mut tmp_name = OsString::from(".tmp-");
        tmp_name.push(crate::util::random_hex(8)?);
        let candidate = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate)
        {
            Ok(mut file) => {
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600))?;
                let res = (|| -> io::Result<()> {
                    file.write_all(data)?;
                    file.flush()?;
                    file.sync_all()?;
                    Ok(())
                })();
                if let Err(err) = res {
                    let _ = fs::remove_file(&candidate);
                    return Err(err);
                }
                drop(file);
                return Ok(candidate);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
}

pub(super) fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    match fs::File::open(parent).and_then(|dir| dir.sync_all()) {
        Ok(()) => Ok(()),
        // Some platforms/filesystems do not permit fsync on a directory handle.
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

pub(super) fn sync_parent_dir_or_warn(parent: &Path, path: &Path) {
    if let Err(err) = sync_parent_dir(parent) {
        crate::log::log_warn(format!(
            "published {} but failed to sync parent directory: {err}",
            path.display()
        ));
    }
}

pub(super) fn write_private_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    let Some(parent) = path.parent() else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid history path"));
    };
    create_private_dir_all(parent)?;
    let tmp_path = write_private_temp(parent, data)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    // The rename has already published the file; reporting an error here would make callers
    // retry a committed write (duplicating scrollback), so only warn about directory sync.
    sync_parent_dir_or_warn(parent, path);
    Ok(())
}
