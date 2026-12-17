//! `remote status` (`docs/proposals/operator-cli-remote.md`, S9a): the
//! instance-identity read over mutual TLS, of which this build has the
//! first part only. Its flags are checked by the parse; here the client
//! credential's files are read and checked with the library's
//! [`CertificateChain`] and [`ClientKey`], in the order of the CONN flags
//! (`--ca`, `--cert`, then `--key`), every check before any connection.
//! With no TLS client yet, the command then ends with exit 6: nothing was
//! sent, no connection made.
//!
//! A credential file that cannot be read as required is exit 3, a refused
//! content exit 1, each message the library's: the flag and the kind of the
//! failure, never a path or a byte of the file. The key is wiped when it is
//! dropped, at the end of [`check_credential`].

use skyoauth_operator::remote::{CertificateChain, ClientKey, CredentialError, CredentialFlag};

use crate::{Failure, Outcome, args::RemoteStatus};

/// The message of the exit 6 that ends every `remote status` whose
/// credential was taken.
const NOT_SENT: &str = "remote status: the credential was read and checked, but this build has \
                        no TLS client yet: no connection was made";

pub fn run(flags: &RemoteStatus) -> Outcome {
    match check_credential(flags) {
        Ok(()) => Failure::Unchanged(NOT_SENT.to_owned()).into(),
        Err(failure) => failure.into(),
    }
}

/// Reads and checks `--ca`, `--cert` and `--key`, in that order.
fn check_credential(flags: &RemoteStatus) -> Result<(), Failure> {
    let conn = &flags.conn;
    CertificateChain::load(&conn.ca, CredentialFlag::Ca).map_err(failure)?;
    CertificateChain::load(&conn.cert, CredentialFlag::Cert).map_err(failure)?;
    ClientKey::load(&conn.key).map_err(failure)?;
    Ok(())
}

/// The failure of a credential file: exit 3 for the file, 1 for its
/// contents.
fn failure(error: CredentialError) -> Failure {
    match error {
        CredentialError::Io { .. } => Failure::Io(error.to_string()),
        CredentialError::Refused { .. } => Failure::Refused(error.to_string()),
    }
}
