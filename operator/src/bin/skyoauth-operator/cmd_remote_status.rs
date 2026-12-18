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
//!
//! The remote reads (S9b, PR 1a: `remote operations list` and `get`,
//! `remote trust-sources list` and `get`) share this file, its credential
//! checks, its step lines and its exit codes: [`run_read`] sends the
//! read's one `GET` after the instance read on the same connection
//! ([`read_route`]), checks the 200's body against the route's shape
//! ([`Object`], [`Page`]: anything else is exit 6) and prints its members,
//! in the response's order, then `result: ok`.

//!
//! The decisions on a pending operation (S9b, PR 1b-a: `remote operations
//! approve`, `cancel` and `reject`) share them too: [`run_decide`] reads
//! the operation on a first connection, shows it for review on standard
//! error (one line `skyoauth-operator: review: NAME: value` per member, in
//! the response's order), checks it (an approve's digest, revision and
//! outcome: a mismatch is exit 1, the decision not sent), then sends the
//! decision on a second connection to the same server certificate
//! ([`decide`]) and prints the answer's members then `result: applied`.
//! Exit 5 when the
//! decision was sent and its outcome is unknown, with the read that
//! reconciles it. A review that cannot be written (standard error, its
//! write or its flush) is exit 3 before the second connection: the
//! decision is not sent, and the message does not say it committed.

use std::{
    fs::File,
    io::{self, Write as _},
    os::fd::AsFd as _,
};

use skyoauth_operator::remote::{
    CertificateChain, ClientKey, ClientTls, CredentialError, CredentialFlag, Decision,
    DecisionKind, Object, Page, Remote, RemoteError, Request, Step, Waits, decide,
    read_instance_identity, read_route,
};

use crate::{
    Failure, Outcome,
    args::{Conn, Decide, Read, RemoteDecide, RemoteRead, RemoteStatus},
    show::{quoted, value_text, write_json_members, write_json_object, write_json_string},
};

pub fn run(flags: &RemoteStatus) -> Outcome {
    let conn = &flags.conn;
    let tls = match client(conn) {
        Ok(tls) => tls,
        Err(failure) => return failure.into(),
    };
    match read_instance_identity(
        &tls,
        &conn.endpoint,
        &conn.server_name,
        &conn.instance_id,
        waits(conn),
        &mut |step| progress(conn, step),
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
        Err(error) => refused("remote status", error).into(),
    }
}

/// A remote read: its one `GET` after the instance read, its body checked
/// against the route's shape, then printed.
pub fn run_read(flags: &RemoteRead) -> Outcome {
    let conn = &flags.conn;
    let read = &flags.read;
    let tls = match client(conn) {
        Ok(tls) => tls,
        Err(failure) => return failure.into(),
    };
    let request = match read {
        Read::Operations { tenant, after } => {
            Request::operations_list(tenant.as_ref(), after.as_ref())
        }
        Read::Operation { tenant, operation } => Request::operation(tenant.as_ref(), operation),
        Read::TrustSources { tenant, after } => Request::trust_sources_list(tenant, after.as_ref()),
        Read::TrustSource { tenant, source } => Request::trust_source(tenant, source),
    };
    let shown = read_route(
        &tls,
        &conn.endpoint,
        &conn.server_name,
        &conn.instance_id,
        &request,
        waits(conn),
        &mut |step| progress(conn, step),
    )
    .and_then(|body| {
        let body = body.as_bytes();
        let size = body.len();
        Ok(match read {
            Read::Operations { tenant, .. } => {
                page(&Page::operations(body, tenant.as_ref())?, conn.json, size)
            }
            Read::Operation { tenant, operation } => object(
                &Object::operation(body, tenant.as_ref(), operation)?,
                conn.json,
            ),
            Read::TrustSources { tenant, .. } => {
                page(&Page::trust_sources(body, tenant)?, conn.json, size)
            }
            Read::TrustSource { tenant, source } => {
                object(&Object::trust_source(body, tenant, source)?, conn.json)
            }
        })
    });
    match shown {
        Ok(output) => Outcome {
            output,
            result: Ok(()),
        },
        Err(error) => refused(read.name(), error).into(),
    }
}

/// A decision on a pending operation: the operation read, its review and
/// checks, then the decision on a second connection; its answer printed.
pub fn run_decide(flags: &RemoteDecide) -> Outcome {
    let conn = &flags.conn;
    let tls = match client(conn) {
        Ok(tls) => tls,
        Err(failure) => return failure.into(),
    };
    let decision = Decision {
        tenant: flags.tenant.clone(),
        operation: flags.operation.clone(),
        kind: match &flags.decide {
            Decide::Approve {
                request_digest,
                expected_revision,
            } => DecisionKind::Approve {
                request_digest: request_digest.clone(),
                expected_revision: *expected_revision,
            },
            Decide::Cancel => DecisionKind::Cancel,
            Decide::Reject => DecisionKind::Reject,
        },
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: waits(conn),
    };
    match decide(&remote, &decision, &mut review, &mut |step| {
        progress(conn, step);
    }) {
        Ok(answer) => Outcome {
            output: shown(&answer, conn.json, "applied"),
            result: Ok(()),
        },
        Err(error) => decided(&flags.decide, error).into(),
    }
}

/// The operation read before a decision, on standard error, one line per
/// member in the response's order, its strings quoted (the plan's
/// canonical text included), flushed. Its error, of the write or of the
/// flush, stops the decision before the second connection: the review is
/// required before the decision is sent (exit 3).
///
/// It is written through a [`File`] of a duplicate of standard error's
/// descriptor, taken under its lock, not through the lock itself: `std`
/// takes `EBADF` on standard error for success (a closed descriptor 2, or
/// one open read-only, would show nothing and still let the decision go),
/// and its flush does nothing. The duplicate shares the descriptor's open
/// file, so the review keeps its place among the other lines.
fn review(operation: &Object) -> Result<(), RemoteError> {
    let mut lines = String::new();
    for (name, value) in operation.members() {
        lines.push_str(&format!(
            "skyoauth-operator: review: {name}: {}\n",
            value_text(value)
        ));
    }
    let stderr = io::stderr().lock();
    stderr
        .as_fd()
        .try_clone_to_owned()
        .map(File::from)
        .and_then(|mut file| {
            file.write_all(lines.as_bytes())?;
            file.flush()
        })
        .map_err(|err| RemoteError::NotReviewed(err.kind()))
}

/// The failure of a decision: exit 1 for a refusal, with the hint of a
/// `not_approvable` or a `stale_revision`; exit 5 when it was sent and its
/// outcome is unknown, with the read that reconciles it; exit 3 when its
/// review could not be written (nothing was sent, so nothing committed);
/// else 6.
fn decided(decide: &Decide, error: RemoteError) -> Failure {
    let name = decide.name();
    let action = name.rsplit(' ').next().unwrap_or(name);
    let message = format!("{name}: {error}");
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(&format!(
            "Reconcile first: read the operation with remote operations get (the same --operation \
             and --tenant) before running this command again: an outcome of {} means the {action} \
             committed; pending means it did not: pending and unexpired, it may be run again; an \
             expired operation still reads pending: approve is refused, cancel and reject may \
             still succeed.",
            match decide {
                Decide::Approve { .. } => "applied",
                Decide::Cancel => "cancelled",
                Decide::Reject => "rejected",
            }
        ));
    }
    match error {
        RemoteError::NotReviewed(_) => Failure::Io(message),
        RemoteError::Refused("not_approvable") => Failure::Refused(message).with_line(&format!(
            "if an earlier {action} of this operation may have committed, read the operation's \
             outcome (remote operations get)"
        )),
        RemoteError::Refused("stale_revision") => Failure::Refused(message).with_line(
            "if an earlier attempt of this write may have committed, read the object and compare \
             its revision and values before writing again",
        ),
        _ => refused(name, error),
    }
}

/// A get's object: `NAME: value` per member, then `result: ok`; with
/// `json`, one object of its members and `"result":"ok"`.
fn object(object: &Object, json: bool) -> String {
    shown(object, json, "ok")
}

/// `object`'s members, `NAME: value` each, then `result: <result>`; with
/// `json`, one object of its members and `"result":"<result>"`.
fn shown(object: &Object, json: bool, result: &str) -> String {
    let mut out = String::new();
    if json {
        out.push('{');
        write_json_members(&mut out, object.members());
        if !object.members().is_empty() {
            out.push(',');
        }
        out.push_str(&format!("\"result\":\"{result}\"}}\n"));
    } else {
        for (name, value) in object.members() {
            out.push_str(&format!("{name}: {}\n", value_text(value)));
        }
        out.push_str(&format!("result: {result}\n"));
    }
    out
}

/// A list's page: `NAME: N`, each element's members as `NAME[I].MEMBER:
/// value`, `next:` and `result: ok`; with `json`, one object of the page's
/// array, its `next` and `"result":"ok"`, written into one buffer. The
/// buffer is sized for the response's body of `size` bytes: the output is
/// exactly that and `,"result":"ok"` when its strings take no more escapes
/// than the body's, so a page of 1 MiB is written once, never copied as the
/// buffer grows or into another string.
fn page(page: &Page, json: bool, size: usize) -> String {
    let name = page.name();
    if json {
        let mut out = String::with_capacity(size + RESULT_JSON.len());
        out.push('{');
        write_json_string(&mut out, name);
        out.push_str(":[");
        for (index, object) in page.objects().iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            write_json_object(&mut out, object.members());
        }
        out.push_str("],\"next\":");
        match page.next() {
            Some(next) => write_json_string(&mut out, next.as_str()),
            None => out.push_str("null"),
        }
        out.push(',');
        out.push_str(RESULT_JSON);
        out
    } else {
        let mut out = String::new();
        out.push_str(&format!("{name}: {}\n", page.objects().len()));
        for (index, object) in page.objects().iter().enumerate() {
            for (key, value) in object.members() {
                out.push_str(&format!("{name}[{index}].{key}: {}\n", value_text(value)));
            }
        }
        let next = page
            .next()
            .map_or_else(|| "null".to_owned(), |next| quoted(next.as_str()));
        out.push_str(&format!("next: {next}\nresult: ok\n"));
        out
    }
}

/// The end of a `--json` read's output.
const RESULT_JSON: &str = "\"result\":\"ok\"}\n";

/// The failure of a remote command named `command`: exit 1 for a refusal,
/// else 6, nothing changed.
fn refused(command: &str, error: RemoteError) -> Failure {
    let message = format!("{command}: {error}");
    if error.is_refusal() {
        Failure::Refused(message)
    } else {
        Failure::Unchanged(message)
    }
}

const fn waits(conn: &Conn) -> Waits {
    Waits {
        total: conn.total_wait,
        idle: conn.idle_wait,
    }
}

/// With `--verbose`, `step`'s line on standard error.
fn progress(conn: &Conn, step: Step) {
    if conn.verbose {
        // Best effort: a step line that cannot be written changes
        // nothing; the result is reported on its own.
        let mut stderr = io::stderr().lock();
        let _ = stderr
            .write_all(format!("skyoauth-operator: step: {step}\n").as_bytes())
            .and_then(|()| stderr.flush());
    }
}

/// Reads and checks `--ca`, `--cert` and `--key`, in that order, and
/// builds the client's TLS configuration of them.
fn client(conn: &Conn) -> Result<ClientTls, Failure> {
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
