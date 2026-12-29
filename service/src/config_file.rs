//! Reading a file that a configuration variable names: the audit sink's
//! (`audit_sink`), the admin listener's (`admin_http::config::listener`) and
//! the replay digest keys' (`replay_keys`).

use std::{io::Read as _, path::Path};

/// The largest file a configuration variable may name, 1 MiB (a file's own
/// rules may set a smaller bound: a replay digest key's file, say).
pub(crate) const MAX_FILE_SIZE: u64 = 1024 * 1024;

/// Reads the regular file at `path`, at most one byte more than
/// [`MAX_FILE_SIZE`], so that a larger file shows: `None` when it cannot be
/// read or is not a regular file (opening a FIFO blocks until a writer
/// comes, and a device need not end). A symbolic link to a regular file is
/// read.
pub(crate) fn read_regular_file(path: &Path) -> Option<Vec<u8>> {
    if !std::fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_FILE_SIZE + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}
