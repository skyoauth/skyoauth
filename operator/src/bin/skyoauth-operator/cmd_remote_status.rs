//! `remote status` (`docs/proposals/operator-cli-remote.md`, S9a): the
//! instance-identity read over mutual TLS. Its flags are checked by the
//! parse; here the client credential's files are read and checked with the
//! library's [`CertificateChain`] and [`ClientKey`], in the order of the
//! CONN flags (`--ca`, `--cert`, then `--key`), then the key is loaded and
//! matched with the first `--cert` certificate ([`ClientTls`]), every check
//! before any connection. Then [`read_instance_identity`] connects, reads
//! `GET /admin/v1/instance-identity` and compares its `instance_id` with
//! `--instance-id`.
//!
//! - Exit 0: the server's `instance_id` is `--instance-id`; printed as
//!   `instance_id: "<UUID>"` then `result: ok`, or with `--json` as one
//!   object, `{"instance_id":"<UUID>","result":"ok"}`.
//! - Exit 1: a credential's contents refused, a catalogue error the server
//!   answered (its code alone is printed), or another `instance_id` (never
//!   printed).
//! - Exit 3: a credential file that cannot be read as required.
//! - Exit 6: everything else, before the request or after it: a read
//!   changes nothing, so `remote status` never exits 5.
//!
//! Each message is the library's: a flag and the kind of a failure, never
//! a path, the endpoint, the server name or a byte of a file or of the
//! response. The key is wiped when it is dropped, in [`ClientTls::new`].
//! `--verbose` writes each step's name, as it starts, to standard error,
//! one line `skyoauth-operator: step: <name>` each (`response` with the
//! HTTP status), never a header or a body; standard output holds the
//! result alone.

use std::io::{self, Write as _};

use skyoauth_operator::remote::{
    CertificateChain, ClientKey, ClientTls, CredentialError, CredentialFlag, Step, Waits,
    read_instance_identity,
};

use crate::{Failure, Outcome, args::RemoteStatus, show::quoted};

pub fn run(flags: &RemoteStatus) -> Outcome {
    let conn = &flags.conn;
    let tls = match client(flags) {
        Ok(tls) => tls,
        Err(failure) => return failure.into(),
    };
    let waits = Waits {
        total: conn.total_wait,
        idle: conn.idle_wait,
    };
    let mut progress = |step: Step| {
        if conn.verbose {
            // Best effort: a step line that cannot be written changes
            // nothing; the result is reported on its own.
            let mut stderr = io::stderr().lock();
            let _ = stderr
                .write_all(format!("skyoauth-operator: step: {step}\n").as_bytes())
                .and_then(|()| stderr.flush());
        }
    };
    match read_instance_identity(
        &tls,
        &conn.endpoint,
        &conn.server_name,
        &conn.instance_id,
        waits,
        &mut progress,
    ) {
        Ok(identity) => Outcome {
            output: if conn.json {
                // A lowercase hyphenated UUID: nothing to escape.
                format!(
                    "{{\"instance_id\":\"{}\",\"result\":\"ok\"}}\n",
                    identity.instance_id()
                )
            } else {
                format!(
                    "instance_id: {}\nresult: ok\n",
                    quoted(identity.instance_id())
                )
            },
            result: Ok(()),
        },
        Err(error) => {
            let message = format!("remote status: {error}");
            if error.is_refusal() {
                Failure::Refused(message).into()
            } else {
                Failure::Unchanged(message).into()
            }
        }
    }
}

/// Reads and checks `--ca`, `--cert` and `--key`, in that order, and
/// builds the client's TLS configuration of them.
fn client(flags: &RemoteStatus) -> Result<ClientTls, Failure> {
    let conn = &flags.conn;
    let ca = CertificateChain::load(&conn.ca, CredentialFlag::Ca).map_err(failure)?;
    let cert = CertificateChain::load(&conn.cert, CredentialFlag::Cert).map_err(failure)?;
    let key = ClientKey::load(&conn.key).map_err(failure)?;
    ClientTls::with_system_clock(&ca, &cert, key).map_err(failure)
}

/// The failure of a credential file: exit 3 for the file, 1 for its
/// contents.
fn failure(error: CredentialError) -> Failure {
    match error {
        CredentialError::Io { .. } => Failure::Io(error.to_string()),
        CredentialError::Refused { .. } => Failure::Refused(error.to_string()),
    }
}
