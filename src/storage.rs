//! Confined data-directory paths and crash-safe atomic writes.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn io_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

fn validate_relative(relative: &Path) -> io::Result<()> {
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err(io_error("data path must be a non-empty relative path"));
    }
    for component in relative.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(io_error("data path must not contain traversal components"));
        }
    }
    Ok(())
}

fn reject_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(io_error(format!(
            "refusing symlink in data directory: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Create the plugin data directory if needed and reject a symlinked root.
pub fn ensure_data_dir(root: &Path) -> io::Result<PathBuf> {
    if root.as_os_str().is_empty() {
        return Err(io_error("data directory is empty"));
    }
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(io_error(format!(
                "refusing symlinked data directory: {}",
                root.display()
            )));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(io_error(format!(
                "data directory is not a directory: {}",
                root.display()
            )));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir_all(root)?,
        Err(error) => return Err(error),
    }
    fs::canonicalize(root)
}

fn check_components(base: &Path, relative: &Path, create_parents: bool) -> io::Result<PathBuf> {
    validate_relative(relative)?;
    let mut current = base.to_path_buf();
    let parent = relative.parent().unwrap_or(Path::new(""));
    for component in parent.components() {
        current.push(component.as_os_str());
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io_error(format!(
                    "refusing symlinked directory in data path: {}",
                    current.display()
                )));
            }
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                return Err(io_error(format!(
                    "data path component is not a directory: {}",
                    current.display()
                )));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if create_parents {
                    fs::create_dir(&current)?;
                } else {
                    return Ok(current.join(relative.file_name().unwrap_or_default()));
                }
            }
            Err(error) => return Err(error),
        }
    }
    let target = current.join(relative.file_name().unwrap_or_default());
    reject_symlink(&target)?;
    Ok(target)
}

/// Resolve a confined existing path inside `root` without following symlinks.
pub fn confined_read_path(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    validate_relative(relative)?;
    reject_symlink(root)?;
    if !root.exists() {
        return Ok(root.join(relative));
    }
    let canonical = fs::canonicalize(root)?;
    check_components(&canonical, relative, false)
}

/// Resolve a confined writable path inside `root`, creating parent directories.
pub fn confined_write_path(root: &Path, relative: &Path) -> io::Result<PathBuf> {
    let root = ensure_data_dir(root)?;
    check_components(&root, relative, true)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        let dir = File::open(parent)?;
        dir.sync_all()?;
    }
    Ok(())
}

/// Write `bytes` through a sibling temporary file, fsync and rename.
pub fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf);
    if let Some(parent) = &parent {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io_error("target path has no valid file name"))?;
    let nonce = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));

    let result = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        sync_parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
