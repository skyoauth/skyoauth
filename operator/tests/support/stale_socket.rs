//! A socket file that no process listens on.

use std::{
    io,
    os::unix::net::{UnixListener, UnixStream},
    path::Path,
    thread,
    time::{Duration, Instant},
};

/// How long [`leave_stale_socket`] waits for the refused connection.
const STALE_WAIT: Duration = Duration::from_secs(5);

/// Leaves a socket file at `path` that no process listens on, and returns
/// once a connection to it is refused.
///
/// The drop alone is not enough: a child process that another test of this
/// binary forks between the bind and the drop holds a duplicate of the
/// listening socket until it executes its program, and for that moment the
/// socket still accepts a connection. No later fork can hold the closed
/// listener, so the first refused connection is final.
pub fn leave_stale_socket(path: &Path) {
    drop(UnixListener::bind(path).unwrap());
    let started = Instant::now();
    loop {
        match UnixStream::connect(path) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => return,
            Ok(_) if started.elapsed() < STALE_WAIT => thread::sleep(Duration::from_millis(10)),
            other => panic!("{}: {other:?}", path.display()),
        }
    }
}
