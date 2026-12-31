//! Reading a file that a configuration variable names: the audit sink's
//! (`audit_sink`), the admin listener's (`admin_http::config::listener`) and
//! the replay digest keys' (`replay_keys`).

use std::{
    fs::File,
    io::{ErrorKind, Read as _},
    path::Path,
};

/// The largest file a configuration variable may name, 1 MiB (a file's own
/// rules may set a smaller bound: a replay digest key's file, say).
pub(crate) const MAX_FILE_SIZE: u64 = 1024 * 1024;

/// Reads the regular file at `path`, at most one byte more than
/// [`MAX_FILE_SIZE`], so that a larger file shows: `None` when it cannot be
/// read or is not a regular file (opening a FIFO blocks until a writer
/// comes, and a device need not end). A symbolic link to a regular file is
/// read.
pub(crate) fn read_regular_file(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(MAX_FILE_SIZE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

/// [`read_regular_file`] for a secret of at most `max` bytes: at most one
/// byte more is read, so that a longer file shows, into one buffer
/// allocated at that size, so that no reallocation leaves a copy behind. A
/// failed read wipes what it had read.
pub(crate) fn read_secret_file(path: &Path, max: usize) -> Option<Vec<u8>> {
    let mut file = open_regular(path)?;
    let mut bytes = vec![0; max + 1];
    let mut length = 0;
    while length < bytes.len() {
        match file.read(&mut bytes[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => {
                bytes.fill(0);
                std::hint::black_box(&bytes);
                return None;
            }
        }
    }
    bytes.truncate(length);
    Some(bytes)
}

/// `O_NONBLOCK`, 0o4000 on x86_64, aarch64 and riscv64 Linux (the servers'
/// platforms); no flag elsewhere.
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))
))]
const O_NONBLOCK: i32 = 0;

/// The regular file at `path`, open for reading. The path is checked before
/// the open, so that no device is opened, and the open file after it, so
/// that a swap in between is refused too.
fn open_regular(path: &Path) -> Option<File> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    open_checked(path)
}

/// Opens `path` without blocking on a FIFO with no writer (`O_NONBLOCK`,
/// which changes nothing for a regular file) and gives the file only when
/// what was opened is a regular one.
fn open_checked(path: &Path) -> Option<File> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut options, O_NONBLOCK);
    let file = options.open(path).ok()?;
    file.metadata().ok()?.is_file().then_some(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A FIFO swapped in after the path's check: the open returns at once,
    /// though nothing writes to it, and the handle is refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let path = std::env::temp_dir().join(format!("skyoauth-fifo-{}", std::process::id()));
        let made = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(made.success());
        let (sender, receiver) = std::sync::mpsc::channel();
        let opened = path.clone();
        std::thread::spawn(move || sender.send(open_checked(&opened).is_none()));
        let refused = receiver.recv_timeout(std::time::Duration::from_secs(10));
        std::fs::remove_file(&path).unwrap();
        assert_eq!(refused, Ok(true));
    }

    #[test]
    fn a_secret_is_read_to_one_byte_past_its_bound_into_one_buffer() {
        let path = std::env::temp_dir().join(format!("skyoauth-secret-{}", std::process::id()));
        for (length, read) in [(0, 0), (64, 64), (65, 65), (200, 65)] {
            std::fs::write(&path, vec![7_u8; length]).unwrap();
            let bytes = read_secret_file(&path, 64).unwrap();
            assert_eq!(bytes, vec![7; read], "{length}");
            assert_eq!(bytes.capacity(), 65, "{length}");
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(read_secret_file(&path, 64), None);
        assert_eq!(read_secret_file(&std::env::temp_dir(), 64), None);
    }
}
