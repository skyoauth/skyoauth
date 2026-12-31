//! `skyoauth-operator`: the operator command line (T13.10; the artifact
//! formats and exit codes are in `docs/proposals/operator-cli-artifacts.md`,
//! the online commands in `docs/proposals/operator-cli-online.md`).
//!
//! Four commands offline:
//!
//! - `keygen` makes a new recovery key pair: its key file (`--out`, mode
//!   0600) and its public key file (`--public-out`), neither an existing
//!   file, and prints its identity (Unix only);
//! - `verify-challenge` reads a challenge artifact (the `issue_challenge`
//!   reply line, verbatim), checks it with
//!   [`parse_challenge`](skyoauth_operator::recovery::parse_challenge) and
//!   [`check_challenge`](skyoauth_operator::recovery::check_challenge)
//!   against the flags given, and prints the restoration plan for the
//!   operator to compare, with whether the replacement was confirmed;
//! - `sign` checks a challenge artifact as `verify-challenge` does, every
//!   expectation required, signs it with the key of a seed file (the
//!   library's signing, in `cmd_sign.rs` only) and writes the response
//!   artifact to a new file (`--out`, required);
//! - `verify-response` checks a response artifact's signature over the
//!   challenge with a recovery public key, as the service's restore checks
//!   it ([`verify_response`](skyoauth_operator::recovery::verify_response)).
//!
//!
//! The offline commands read no socket. Five more are online: they talk to
//! the service over its deployment-local Unix socket, on the service's host
//! (Unix only: elsewhere they are parsed, then refused with exit 2). Three
//! write, each with one request, never repeated:
//!
//! - `bootstrap` sends the first operator and the recovery key of a new
//!   instance and prints what the service wrote;
//! - `issue-challenge` asks for a recovery challenge and writes the reply
//!   line, verbatim, to a new file (`--out`, created before the request is
//!   sent): the challenge artifact;
//! - `restore` sends a response artifact and prints the replacement it
//!   enrolled and the credential IDs it revoked;
//!
//! and two read and change nothing there:
//!
//! - `preview` sends a response artifact and prints what its restore would
//!   enroll;
//! - `status` prints the recovery state, an operation's state (every
//!   credential ID a restore revoked, page by page) and a key's
//!   enrollment, and, to reconcile a restore or a bootstrap of unknown
//!   outcome, the verdict and the next step.
//!
//! One remote command, `remote status` (Unix only), is the first of the D3
//! provisioning client (`docs/proposals/operator-cli-remote.md`, S9a): it
//! checks its connection flags and reads and checks the client credential's
//! files (`--ca`, `--cert`, and `--key`, a private key read from that file
//! only, never shown), then reads the admin listener's instance identity
//! over mutual TLS and compares it with `--instance-id`. Four more remote
//! commands read (S9b, PR 1a): `remote operations list` and `get`,
//! `remote trust-sources list` and `get`, each the instance read and then
//! its one `GET` on the same connection, its response checked against the
//! route's exact shape and printed. Two more read a keyset's versions
//! (S9b, PR 2a): `remote keyset-versions list` and `get`. A read changes
//! nothing: none exits 5.
//! Three remote commands write (S9b, PR 1b-a): `remote operations
//! approve`, `cancel` and `reject`, each a decision on a pending
//! operation, sent on a second connection after the operation was read
//! on a first one, shown for review on standard error and, for an
//! approve, checked against `--request-digest` and
//! `--expected-revision`. Three more write a trust source (S9b, PR 1b-b):
//! `remote trust-sources create`, `update` and `disable`, each the instance
//! read and then the write on one connection, the `--body` file (create,
//! update) checked for JSON syntax and sent as given; a write left pending
//! for a second approver exits 0 and says it was not applied. Three more
//! write a keyset version (S9b PR 2b): `remote keyset-versions create`,
//! `enable` and `disable`. One more reads and one writes the instance
//! security policy (S9b PR 3): `remote instance-security-policy get` and
//! `update`. Two more read the egress allowlist (S9b PR 4a): `remote
//! egress-allowlist list` and `get`; three more write it (S9b PR 4b):
//! `create`, `enable` and `disable`. Six more read the operators, an
//! operator's credentials and the role bindings (S9b PR 5a): `remote
//! operators`, `remote credentials` and `remote operator-roles`, `list`
//! and `get`; three more write a role binding (S9b PR 5b): `remote
//! operator-roles create`, `enable` and `disable`; two more narrow (S9b PR
//! 5c): `remote operators disable` and `remote credentials revoke`, never
//! gated; two more widen (S9b PR 5d): `remote operators enroll` and
//! `remote credentials add`, of an operator's public key (`--public-key`,
//! read from its file only, never shown) and its trust anchor reference.
//! Two more read the resource servers (S10b-1): `remote resource-servers
//! list` and `get`; three more write one: `create`, `update` and
//! `disable`, never gated, the `--body` file (create, update) checked for
//! JSON syntax and sent as given. Two more read a resource server's tenant
//! assignments (S10b-2): `remote tenant-assignments list` and `get`; three
//! more write one as a resource server is written: `create`, `update` and
//! `disable`. Two more read a resource server's actions (S10b-3): `remote
//! actions list` and `get`; two more write one: `create` and `update`, of
//! which an update whose body has the status `disabled` disables it (the
//! service serves no short disable). Two more read a resource server's
//! checker identities (S10b-4): `remote checkers list` and `get`; four
//! more write one: `create` and `update`, each with its key from a
//! `--public-key` file (an update without one keeps the stored key, and an
//! update with `--status disabled` disables it: no short disable either),
//! and `tenants add` and `tenants remove`, which change its tenant set.
//! Two more read the instance's tenants (S10b-5): `remote tenants list`
//! and `get`; three more write one: `create`, `update` (a full replace of
//! its name and status) and `disable`, never gated, each body built from
//! the flags (`--name`, `--status`). Two more read a tenant's workload and
//! service principals (S10b-6): `remote principals list` and `get`; three
//! more write one: `create` (of a workload principal), `update` (a full
//! replace of its name and status) and `disable`, never gated, each body
//! built from the flags, `--name` one the column stores (1 to 2048 bytes,
//! no control character). Two more read a tenant's service identities
//! (S10b-7): `remote services list` and `get`; five more write one:
//! `create` (a service principal and its service identity, one ID for
//! both) and `update` (a full replace of its name, `max_scopes`,
//! `max_resource_constraints` and status, or the short disable), each from
//! a `--body` file, `disable`, and `audiences add` and `audiences remove`,
//! which change its audiences; never gated. Two more read a tenant's
//! principal bindings (S10b-8): `remote bindings list` and `get`; four
//! more write one: `create` and `update` (a full replace of its name,
//! profile, claim policy and status, or the short disable), each from a
//! `--body` file, `disable` and `delete`; every one but a disable and a
//! disable-only update widens access, and with `--acknowledge-widening`
//! may be left pending for a second approver (exit 0, not applied). Two
//! more read a tenant's service grants (S10b-9): `remote grants list` and
//! `get`; eight more write one (S10b-10): `create` and `update` (a full
//! replace of its name, scopes, default scopes, constraints, time to
//! live, window, status and activation state, or the short disable), each
//! from a `--body` file, `disable`, `delete`, and `bindings add` and
//! `remove` and `audiences add` and `remove`, which change its lists;
//! every one but a disable, a disable-only update, a removal and the
//! create of a dormant impersonation grant widens access, and with
//! `--acknowledge-widening` may be left pending for a second approver
//! (exit 0, not applied). Two more read a tenant's trust keysets, the
//! parents of the keyset versions (IR-052): `remote keysets list` and
//! `get`; two more write one: `create` and `update` (a full replace of its
//! name and status; the service has no short disable), each body built
//! from the flags, `--name` one the column stores (1 to 2048 bytes, no
//! space, no control character); a create and an update that enables a
//! disabled keyset widen access, and with `--acknowledge-widening` may be
//! left pending for a second approver (exit 0, not applied).
//!
//! Results go to standard output, errors to standard error, both
//! deterministic for the same arguments and files (the system clock aside,
//! which `--now` replaces, and the service's answers). Nothing reads the
//! environment. The only files written are the `--out` of `sign` and of
//! `issue-challenge`, each created new; the only private keys are the seed
//! of `sign`'s `--seed-file` and the client key of `remote status`'s
//! `--key`, each read from its file only, never shown. No
//! signature is shown: `sign` writes it to `--out` only, and `preview` and
//! `restore` send it to the socket only. No message names a path, the
//! socket's included.
//!
//! Exit codes: [`EXIT_OK`], [`EXIT_REFUSED`], [`EXIT_USAGE`], [`EXIT_IO`],
//! [`EXIT_NOT_CONFIRMED`], [`EXIT_UNKNOWN`], [`EXIT_UNCHANGED`].

#![forbid(unsafe_code)]

mod args;
mod artifact;
#[cfg(unix)]
mod cmd_bootstrap;
#[cfg(unix)]
mod cmd_issue_challenge;
#[cfg(unix)]
mod cmd_preview;
#[cfg(unix)]
mod cmd_remote_status;
#[cfg(unix)]
mod cmd_restore;
mod cmd_sign;
#[cfg(unix)]
mod cmd_status;
mod cmd_verify_challenge;
mod cmd_verify_response;
mod input;
#[cfg(unix)]
mod online;
mod out_file;
mod seed_file;
mod show;

#[cfg(unix)]
use std::{fs::File, os::fd::AsFd};
use std::{
    io::{self, Write},
    process::ExitCode,
};

use args::Command;
#[cfg(unix)]
use skyoauth_operator::recovery::{RecoveryKeyAlgorithm, generate_key};
use skyoauth_operator::remote::output;

/// Every check passed (for `verify-challenge`, the replacement is
/// confirmed; for `sign`, the response is written), or the help was
/// printed.
const EXIT_OK: u8 = 0;

/// An artifact was refused: a check failed, an artifact is not what it
/// must be, `sign` refused to sign, or a seed file's bytes are not a seed;
/// for `remote status` and the remote reads, a credential's contents, a
/// catalogue error of the server, or another instance ID; for a remote
/// decision also an approve whose operation read does not match its flags,
/// a catalogue 4xx answered to it, and `auth_unavailable` with exactly one
/// `Retry-After: 1` (not applied, retry later); for a remote trust source
/// write also those refusals, and a `--body` file of another syntax than
/// one JSON object's.
const EXIT_REFUSED: u8 = 1;

/// The command line is wrong: an unknown command or flag, a flag missing,
/// repeated or without a value, a value that does not parse; an online
/// command on a platform without Unix sockets.
const EXIT_USAGE: u8 = 2;

/// A file could not be read (missing, not a regular file, too large,
/// unreadable; for a seed file also a symbolic link, or on Unix not owned
/// by the effective user or not of mode 0600), the system clock could not
/// be read, `--out` exists or could not be created or written, or the
/// output could not be written (whatever the command's result was but 5;
/// after a write that succeeded, the message says what was committed: also
/// after an issue whose `--out` cannot then be written). A remote decision
/// whose review cannot be written on standard error stops there: the
/// decision is not sent, and its message does not say it committed.
const EXIT_IO: u8 = output::EXIT_IO;

/// `verify-challenge`: every given check passed, but the replacement is not
/// confirmed, since its identity, trust anchor or new recovery key was not
/// given. Never 0: an omitted value is not a passed check.
const EXIT_NOT_CONFIRMED: u8 = 4;

/// The outcome of an online write is unknown: the service may have
/// committed it (`bootstrap`, `issue-challenge`, `restore`). Do not repeat
/// a `bootstrap` or a `restore`: the message's next line says what to run
/// first; an `issue-challenge` cannot be reconciled, so the next line says
/// to issue again. Also a write that committed but that no channel could
/// say so: its output and error output both could not be written, or an
/// issue whose `--out` could not be written and whose error output could
/// not be either. `preview`, `status`, `remote status` and the remote
/// reads never exit 5. A remote decision (`remote operations approve`,
/// `cancel`, `reject`) exits 5 once it was sent and no complete answer says
/// whether it applied (`server_error`, another `auth_unavailable`, a
/// failure or a malformed answer): the next line says to read the
/// operation's outcome first. So does a remote trust source write
/// (`remote trust-sources create`, `update`, `disable`), a remote keyset
/// version write (`remote keyset-versions create`, `enable`, `disable`),
/// the policy toggle (`remote instance-security-policy update`), an egress
/// allowlist write (`remote egress-allowlist create`, `enable`, `disable`)
/// a role binding write (`remote operator-roles create`, `enable`,
/// `disable`), a narrowing (`remote operators disable`, `remote
/// credentials revoke`), an enrollment or a credential add (`remote
/// operators enroll`, `remote credentials add`), a resource server write
/// (`remote resource-servers create`, `update`, `disable`), a tenant
/// assignment write (`remote tenant-assignments create`, `update`,
/// `disable`), an action write (`remote actions create`, `update`), a
/// checker write (`remote checkers create`, `update`, `tenants add`,
/// `tenants remove`), a tenant write (`remote tenants create`, `update`,
/// `disable`), a principal write (`remote principals create`, `update`,
/// `disable`), a service identity write (`remote services create`,
/// `update`, `disable`, `audiences add`, `audiences remove`; also any
/// answer left pending), a principal binding write (`remote bindings
/// create`, `update`, `disable`, `delete`), a service grant write
/// (`remote grants create`, `update`, `disable`, `delete`, `bindings add`,
/// `bindings remove`, `audiences add`, `audiences remove`) and a trust
/// keyset write (`remote keysets create`, `update`): the next line says
/// what to read before writing again.
const EXIT_UNKNOWN: u8 = output::EXIT_UNKNOWN;

/// Nothing was changed by this command: the request was not sent (a remote
/// decision: the decision was not sent, though its reads may have been), or
/// the reply of a `preview`, a `status`, a `remote status` or a remote read
/// cannot be believed (they change no row). The same command may be run again.
const EXIT_UNCHANGED: u8 = 6;

/// The line after the message of [`EXIT_UNCHANGED`]: what to do next.
const UNCHANGED_NEXT: &str = "Nothing was changed by this command: it may be run again.\n";

/// Why a command did not succeed, with its fixed message. The message
/// never holds a signature, a seed, a key given on the command line, a
/// file's bytes or a value of an artifact.
#[derive(Debug, PartialEq, Eq)]
enum Failure {
    /// [`EXIT_REFUSED`].
    Refused(String),
    /// [`EXIT_USAGE`].
    Usage(String),
    /// [`EXIT_IO`].
    Io(String),
    /// [`EXIT_IO`] after a write that committed: the message says what was
    /// committed (an issue whose `--out` cannot then be written); when the
    /// message cannot be written either, [`EXIT_UNKNOWN`].
    #[cfg_attr(not(unix), allow(dead_code))]
    IoAfterCommit(String),
    /// [`EXIT_NOT_CONFIRMED`].
    NotConfirmed(String),
    /// [`EXIT_UNKNOWN`].
    #[cfg_attr(not(unix), allow(dead_code))]
    Unknown(String),
    /// [`EXIT_UNCHANGED`].
    #[cfg_attr(not(unix), allow(dead_code))]
    Unchanged(String),
}

impl Failure {
    const fn code(&self) -> u8 {
        match self {
            Self::Refused(_) => EXIT_REFUSED,
            Self::Usage(_) => EXIT_USAGE,
            Self::Io(_) | Self::IoAfterCommit(_) => EXIT_IO,
            Self::NotConfirmed(_) => EXIT_NOT_CONFIRMED,
            Self::Unknown(_) => EXIT_UNKNOWN,
            Self::Unchanged(_) => EXIT_UNCHANGED,
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::Refused(message)
            | Self::Usage(message)
            | Self::Io(message)
            | Self::IoAfterCommit(message)
            | Self::NotConfirmed(message)
            | Self::Unknown(message)
            | Self::Unchanged(message) => message,
        }
    }

    /// The same failure, `line` added to its message on a line of its own.
    #[cfg(unix)]
    fn with_line(mut self, line: &str) -> Self {
        let (Self::Refused(message)
        | Self::Usage(message)
        | Self::Io(message)
        | Self::IoAfterCommit(message)
        | Self::NotConfirmed(message)
        | Self::Unknown(message)
        | Self::Unchanged(message)) = &mut self;
        message.push('\n');
        message.push_str(line);
        self
    }
}

/// What a command prints on standard output, and how it ended. The output
/// is printed in both cases: a refused challenge still shows its plan.
struct Outcome {
    output: String,
    result: Result<(), Failure>,
}

impl From<Failure> for Outcome {
    fn from(failure: Failure) -> Self {
        Self {
            output: String::new(),
            result: Err(failure),
        }
    }
}

fn run(command: Command) -> Outcome {
    match command {
        Command::Help => Outcome {
            output: args::HELP.to_owned(),
            result: Ok(()),
        },
        Command::VerifyChallenge(flags) => cmd_verify_challenge::run(&flags),
        Command::Sign(flags) => cmd_sign::run(&flags),
        #[cfg(unix)]
        Command::Keygen(flags) => match keygen(&flags) {
            Ok(output) => Outcome {
                output,
                result: Ok(()),
            },
            Err(failure) => failure.into(),
        },
        #[cfg(not(unix))]
        Command::Keygen(_) => {
            Failure::Usage("keygen needs a Unix system: the first release is Linux only".to_owned())
                .into()
        }
        Command::VerifyResponse(flags) => cmd_verify_response::run(&flags),
        #[cfg(unix)]
        Command::Bootstrap(flags) => cmd_bootstrap::run(&flags),
        #[cfg(unix)]
        Command::IssueChallenge(flags) => cmd_issue_challenge::run(&flags),
        #[cfg(unix)]
        Command::Preview(flags) => cmd_preview::run(&flags),
        #[cfg(unix)]
        Command::Restore(flags) => cmd_restore::run(&flags),
        #[cfg(unix)]
        Command::Status(flags) => cmd_status::run(&flags),
        #[cfg(not(unix))]
        online @ (Command::Bootstrap(_)
        | Command::IssueChallenge(_)
        | Command::Preview(_)
        | Command::Restore(_)
        | Command::Status(_)) => no_socket(&online),
        #[cfg(unix)]
        Command::RemoteStatus(flags) => cmd_remote_status::run(&flags),
        // The first release is Linux only, and S9a writes no other
        // platform's `--key` branch (D6 of
        // `docs/proposals/linux-only-first-release.md`): refused before
        // any file is read.
        #[cfg(not(unix))]
        Command::RemoteStatus(_) => Failure::Usage(
            "remote status needs a Unix system: the first release is Linux only".to_owned(),
        )
        .into(),
        #[cfg(unix)]
        Command::RemoteRead(flags) => cmd_remote_status::run_read(&flags),
        #[cfg(not(unix))]
        Command::RemoteRead(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.read.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteDecide(flags) => cmd_remote_status::run_decide(&flags),
        #[cfg(not(unix))]
        Command::RemoteDecide(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.decide.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteSourceWrite(flags) => cmd_remote_status::run_source_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteSourceWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteKeysetWrite(flags) => cmd_remote_status::run_keyset_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteKeysetWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemotePolicyWrite(flags) => cmd_remote_status::run_policy_write(&flags),
        #[cfg(not(unix))]
        Command::RemotePolicyWrite(_) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            args::RemotePolicyWrite::NAME
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteEgressWrite(flags) => cmd_remote_status::run_egress_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteEgressWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteRoleWrite(flags) => cmd_remote_status::run_role_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteRoleWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteOperatorWrite(flags) => cmd_remote_status::run_operator_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteOperatorWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteEnrollWrite(flags) => cmd_remote_status::run_enroll_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteEnrollWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteServerWrite(flags) => cmd_remote_status::run_server_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteServerWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteAssignmentWrite(flags) => cmd_remote_status::run_assignment_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteAssignmentWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteActionWrite(flags) => cmd_remote_status::run_action_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteActionWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteCheckerWrite(flags) => cmd_remote_status::run_checker_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteCheckerWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteTenantWrite(flags) => cmd_remote_status::run_tenant_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteTenantWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemotePrincipalWrite(flags) => cmd_remote_status::run_principal_write(&flags),
        #[cfg(not(unix))]
        Command::RemotePrincipalWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteServiceWrite(flags) => cmd_remote_status::run_service_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteServiceWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteBindingWrite(flags) => cmd_remote_status::run_binding_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteBindingWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteGrantWrite(flags) => cmd_remote_status::run_grant_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteGrantWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteKeysetParentWrite(flags) => {
            cmd_remote_status::run_keyset_parent_write(&flags)
        }
        #[cfg(not(unix))]
        Command::RemoteKeysetParentWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.name()
        ))
        .into(),
        #[cfg(unix)]
        Command::RemoteIssuerKeyWrite(flags) => cmd_remote_status::run_issuer_key_write(&flags),
        #[cfg(not(unix))]
        Command::RemoteIssuerKeyWrite(flags) => Failure::Usage(format!(
            "{} needs a Unix system: the first release is Linux only",
            flags.write.name()
        ))
        .into(),
    }
}

/// What a write that succeeded committed, said after its output could not
/// be written, so the operator does not repeat it
/// (`docs/proposals/operator-cli-online.md`, "Output and redaction").
const fn committed(command: &Command) -> Option<&'static str> {
    match command {
        Command::Bootstrap(_) => Some(
            "the bootstrap committed, but its output cannot be written: run status --reconcile \
             bootstrap",
        ),
        Command::IssueChallenge(_) => {
            Some("the challenge was issued and --out is complete, but its output cannot be written")
        }
        Command::Restore(_) => Some(
            "the restore committed, but its output cannot be written: run status --reconcile \
             restore",
        ),
        Command::Keygen(_) => Some(
            "the key file and the public key file are complete, but the output cannot be \
             written: verify-challenge prints the identity of a key once it is enrolled, or \
             remove both files and run keygen again",
        ),
        Command::RemoteDecide(_) => Some(
            "the decision committed, but its output cannot be written: read the operation's \
             outcome with remote operations get",
        ),
        // Applied or pending: the server answered the write, and this text
        // must not say which.
        Command::RemoteSourceWrite(_) => Some(
            "the server answered the trust source write, but its output cannot be written: list \
             the tenant's open operations (remote operations list) and read the trust source \
             (remote trust-sources list or get) before writing again",
        ),
        Command::RemoteKeysetWrite(_) => Some(
            "the server answered the keyset version write, but its output cannot be written: \
             list the tenant's open operations (remote operations list) and read the keyset \
             version (remote keyset-versions list or get) before writing again",
        ),
        Command::RemotePolicyWrite(_) => Some(
            "the server answered the instance security policy update, but its output cannot be \
             written: list the instance's open operations (remote operations list) and read the \
             policy (remote instance-security-policy get) before writing again",
        ),
        Command::RemoteEgressWrite(_) => Some(
            "the server answered the egress allowlist write, but its output cannot be written: \
             list the instance's open operations (remote operations list) and read the egress \
             allowlist (remote egress-allowlist list or get) before writing again",
        ),
        Command::RemoteRoleWrite(_) => Some(
            "the server answered the role binding write, but its output cannot be written: list \
             the instance's open operations (remote operations list) and read the role bindings \
             (remote operator-roles list or get) before writing again",
        ),
        // Never pending: the server applied the narrowing, or its re-read
        // after a `stale_revision` found it applied already.
        Command::RemoteOperatorWrite(_) => Some(
            "the server answered the operator or credential write, but its output cannot be \
             written: read the operator (remote operators get) or the credential (remote \
             credentials get) before writing again",
        ),
        Command::RemoteEnrollWrite(_) => Some(
            "the server answered the enrollment or credential add, but its output cannot be \
             written: list the instance's open operations (remote operations list) and read the \
             operators (remote operators list) or the operator's credentials (remote credentials \
             list) before writing again",
        ),
        // Never pending: an answer left pending is exit 5, not a success.
        Command::RemoteServerWrite(_) => Some(
            "the server answered the resource server write, but its output cannot be written: \
             read the resource servers (remote resource-servers list or get) before writing \
             again",
        ),
        // Never pending, as a resource server write.
        Command::RemoteAssignmentWrite(_) => Some(
            "the server answered the tenant assignment write, but its output cannot be written: \
             read the resource server's tenant assignments (remote tenant-assignments list or \
             get) before writing again",
        ),
        // Never pending, as a resource server write.
        Command::RemoteActionWrite(_) => Some(
            "the server answered the action write, but its output cannot be written: read the \
             resource server's actions (remote actions list or get) before writing again",
        ),
        // Never pending, as a resource server write.
        Command::RemoteCheckerWrite(_) => Some(
            "the server answered the checker write, but its output cannot be written: read the \
             resource server's checkers (remote checkers list or get) before writing again",
        ),
        // Never pending, as a resource server write. An applied create is
        // never to be repeated: a tenant's name is not unique, so a repeat
        // makes a second tenant (a resource server's audience, an action's
        // name or a checker's key refuses theirs, `conflict`).
        Command::RemoteTenantWrite(args::RemoteTenantWrite {
            write: args::TenantWriteFlags::Create { .. },
            ..
        }) => Some(
            "the tenant create applied, but its output cannot be written: do not run it again (a \
             tenant's name is not unique, so a repeat makes a second tenant); find the new \
             tenant's id with remote tenants list --json",
        ),
        Command::RemoteTenantWrite(_) => Some(
            "the server answered the tenant write, but its output cannot be written: read the \
             tenants (remote tenants list or get) before writing again",
        ),
        // Never pending, as a tenant write. An applied create is never to
        // be repeated: a name is unique among a tenant's workload
        // principals, but an update can change it, after which a repeat
        // makes a second principal. So a name match is only a candidate:
        // a rename frees a name for another principal, and a service
        // principal can have the same one.
        Command::RemotePrincipalWrite(args::RemotePrincipalWrite {
            write: args::PrincipalWriteFlags::Create { .. },
            ..
        }) => Some(
            "the principal create applied, but its output cannot be written: do not run it again \
             (a principal's name can be changed by an update, after which a repeat makes a second \
             principal); to find its id, read every page of remote principals list --json (the \
             same --tenant): a workload principal whose name equals --name as a JSON string is \
             only a candidate (an update can free a name for another principal), so get independent \
             confirmation of the id before using it",
        ),
        Command::RemotePrincipalWrite(_) => Some(
            "the server answered the principal write, but its output cannot be written: read the \
             tenant's principals (remote principals list or get, the same --tenant) before \
             writing again",
        ),
        // Never pending, as a principal write. An applied create is never
        // to be repeated: its name is unique among a tenant's service
        // identities and among its service principals, and its service
        // principal (the same id) keeps the name when an update changes
        // the identity's; once updates have changed both, a repeat makes a
        // second service. So a name match in either list is only a
        // candidate.
        Command::RemoteServiceWrite(args::RemoteServiceWrite {
            write: args::ServiceWriteFlags::Create { .. },
            ..
        }) => Some(
            "the service create applied, but its output cannot be written: do not run it again \
             (its service identity and its service principal, one id for both, each hold its \
             name until an update changes it, and once both have been changed a repeat makes a \
             second service); to find its id, read every page of remote services list --json and \
             of remote principals list --json (the same --tenant): a service identity or a \
             service principal whose name equals the body's name as a JSON string is only a \
             candidate (an update can free a name for another service), so get independent \
             confirmation of the id before using it",
        ),
        Command::RemoteServiceWrite(_) => Some(
            "the server answered the service write, but its output cannot be written: read the \
             tenant's services (remote services list or get, the same --tenant) before writing \
             again",
        ),
        // Applied (a pending answer's line is `queued`'s). An applied
        // create is never to be repeated: a name is unique among a tenant's
        // bindings, but an update can change it and a delete free it, and
        // a create under the gate reads no name, so a repeat can make a
        // second binding or queue another operation. A name match is only
        // a candidate.
        Command::RemoteBindingWrite(args::RemoteBindingWrite {
            write: args::BindingWriteFlags::Create { .. },
            ..
        }) => Some(
            "the binding create applied, but its output cannot be written: do not run it again \
             (a repeat left pending queues another operation whatever the name, and once an \
             update has changed this binding's name a repeat can make a second binding); to find \
             its id, read every page of remote bindings list --json (the same --tenant): a \
             binding whose name equals the body's name as a JSON string is only a candidate (an \
             update or a delete can free a name for another binding), so get independent \
             confirmation of the id before using it",
        ),
        Command::RemoteBindingWrite(_) => Some(
            "the binding write applied, but its output cannot be written: read the tenant's \
             bindings (remote bindings list or get, the same --tenant) before writing again",
        ),
        // Applied (a pending answer's line is `queued`'s), as a binding
        // create's: a grant's name fixes nothing, so a name match is only a
        // candidate.
        Command::RemoteGrantWrite(args::RemoteGrantWrite {
            write: args::GrantWriteFlags::Create { .. },
            ..
        }) => Some(
            "the grant create applied, but its output cannot be written: do not run it again (a \
             repeat left pending queues another operation whatever the name, and once an update \
             has changed this grant's name a repeat can make a second grant); to find its id, \
             read every page of remote grants list --json (the same --tenant): a grant whose \
             name, actor_principal_id, target_service_id and mode equal the body's, and whose \
             allowed_binding_ids and resource_server_ids hold the IDs sent, is only a candidate \
             (an update or a delete can free a name for another grant, and the list shows no \
             history), so get independent confirmation of the id before using it",
        ),
        Command::RemoteGrantWrite(_) => Some(
            "the grant write applied, but its output cannot be written: do not run it again; \
             read the tenant's grants (remote grants list or get, the same --tenant) before \
             writing again",
        ),
        // Applied (a pending answer's line is `queued`'s). An applied
        // create is never to be repeated: a name is unique among a tenant's
        // keysets, but an update can change it, and a create under the gate
        // reads no name, so a repeat can make a second keyset or queue
        // another operation. A name match is only a candidate.
        Command::RemoteKeysetParentWrite(args::RemoteKeysetParentWrite {
            keyset: None, ..
        }) => Some(
            "the keyset create applied, but its output cannot be written: do not run it again \
                 (a repeat left pending queues another operation whatever the name, and once an \
                 update has changed this keyset's name a repeat can make a second keyset); to \
                 find its id, read every page of remote keysets list --json (the same --tenant): \
                 a keyset whose name equals --name as a JSON string is only a candidate (an \
                 update can free a name for another keyset), so get independent confirmation of \
                 the id before using it",
        ),
        Command::RemoteKeysetParentWrite(_) => Some(
            "the keyset update applied, but its output cannot be written: do not run it again; \
             read the keyset (remote keysets get --json, the same --tenant and --keyset) before \
             writing again",
        ),
        // Never pending, as a resource server write. A public key is
        // enrolled once for good, so a repeated enrollment is refused
        // (`conflict`); the key's kid is found by its key.
        Command::RemoteIssuerKeyWrite(args::RemoteIssuerKeyWrite {
            write: args::IssuerKeyWriteFlags::Enroll { .. },
            ..
        }) => Some(
            "the issuer key enrollment applied, but its output cannot be written: do not run it \
             again (a repeat is refused, conflict: the public key is enrolled); find its kid with \
             remote issuer-keys list --json: the key whose public_key_der is the --public-key \
             file's key as unpadded base64url",
        ),
        Command::RemoteIssuerKeyWrite(_) => Some(
            "the server answered the issuer key write, but its output cannot be written: read the \
             key (remote issuer-keys get --json, the same --kid) before writing again",
        ),
        Command::Help
        | Command::VerifyChallenge(_)
        | Command::Sign(_)
        | Command::VerifyResponse(_)
        | Command::Preview(_)
        | Command::Status(_)
        | Command::RemoteStatus(_)
        | Command::RemoteRead(_) => None,
    }
}

/// What a write that succeeded left pending (its output that of a pending
/// answer, [`is_pending`]), said after its output could not be written in
/// place of [`committed`]'s line; none for a write that [`committed`]'s
/// line covers either way. Nothing was applied, and a repeat queues
/// another operation: a pending create reads no name, and a pending update
/// or delete leaves the binding's revision as it was.
const fn queued(command: &Command) -> Option<&'static str> {
    match command {
        Command::RemoteBindingWrite(args::RemoteBindingWrite {
            write: args::BindingWriteFlags::Create { .. },
            ..
        }) => Some(
            "the binding create was queued, pending and not applied, but its output cannot be \
             written: do not run it again (a repeat queues another pending operation); to find \
             the operation, read every page of remote operations list --tenant --json (the same \
             --tenant): an open principal_binding_create whose plan holds the body's values is \
             only a candidate (an earlier create can have queued the same), so get independent \
             confirmation of its id before deciding it",
        ),
        Command::RemoteBindingWrite(_) => Some(
            "the binding write was queued, pending and not applied, but its output cannot be \
             written: do not run it again (a repeat queues another pending operation, as the \
             binding's revision does not move until one is approved); to find the operation, \
             read every page of remote operations list --tenant --json (the same --tenant): an \
             open operation of the write's kind whose plan names --binding and whose \
             expected_revision is --expected-revision is only a candidate (an earlier write can \
             have queued the same), so get independent confirmation of its id before deciding \
             it",
        ),
        Command::RemoteGrantWrite(args::RemoteGrantWrite {
            write: args::GrantWriteFlags::Create { .. },
            ..
        }) => Some(
            "the grant create was queued, pending and not applied, but its output cannot be \
             written: do not run it again (a repeat queues another pending operation); to find \
             the operation, read every page of remote operations list --tenant --json (the same \
             --tenant): an open service_grant_create whose plan holds the body's values is only \
             a candidate (an earlier create can have queued the same), so get independent \
             confirmation of its id before deciding it",
        ),
        Command::RemoteGrantWrite(_) => Some(
            "the grant write was queued, pending and not applied, but its output cannot be \
             written: do not run it again (a repeat queues another pending operation, as the \
             grant's revision does not move until one is approved); to find the operation, read \
             every page of remote operations list --tenant --json (the same --tenant): an open \
             operation of the write's kind whose plan's grant_id is --grant and whose \
             expected_revision is --expected-revision is only a candidate (an earlier write can \
             have queued the same), so get independent confirmation of its id before deciding \
             it",
        ),
        Command::RemoteKeysetParentWrite(args::RemoteKeysetParentWrite {
            keyset: None, ..
        }) => Some(
            "the keyset create was queued, pending and not applied, but its output cannot be \
                 written: do not run it again (a repeat queues another pending operation); to \
                 find the operation, read every page of remote operations list --tenant --json \
                 (the same --tenant): an open trust_keyset_create whose plan holds --name and \
                 --status is only a candidate (an earlier create can have queued the same), so \
                 get independent confirmation of its id before deciding it",
        ),
        Command::RemoteKeysetParentWrite(_) => Some(
            "the keyset update was queued, pending and not applied, but its output cannot be \
             written: do not run it again (a repeat queues another pending operation, as the \
             keyset's revision does not move until one is approved); to find the operation, read \
             every page of remote operations list --tenant --json (the same --tenant): an open \
             trust_keyset_enable whose plan's keyset_id is --keyset and name is --name and \
             whose expected_revision is --expected-revision is only a candidate (an earlier \
             write can have queued the same), so get independent confirmation of its id before \
             deciding it",
        ),
        _ => None,
    }
}

/// Whether `output` is a pending answer's (`result: pending` first, or,
/// with `--json`, `"result":"pending"` last: `cmd_remote_status`'s
/// `pending`). An applied answer's ends with its `result: applied` line or
/// member, and a member's value is escaped, so neither is ever taken for
/// it.
fn is_pending(output: &str) -> bool {
    output.starts_with("result: pending,") || output.ends_with(",\"result\":\"pending\"}\n")
}

/// `keygen`: a new pair's key file (mode 0600) and public key file (mode
/// 0644), and the identity of the key, which alone is printed. Both outputs
/// are checked to be absent before anything is drawn.
#[cfg(unix)]
fn keygen(flags: &args::Keygen) -> Result<String, Failure> {
    const OUT: &str = "--out";
    const PUBLIC_OUT: &str = "--public-out";
    out_file::refuse_existing(OUT, &flags.out)?;
    out_file::refuse_existing(PUBLIC_OUT, &flags.public_out)?;
    let key = generate_key().map_err(|err| Failure::Refused(format!("keygen: {err}")))?;
    out_file::write_key_files(
        &out_file::KeyOutput {
            flag: OUT,
            path: &flags.out,
            mode: 0o600,
            bytes: key.key_file(),
        },
        &out_file::KeyOutput {
            flag: PUBLIC_OUT,
            path: &flags.public_out,
            mode: 0o644,
            bytes: key.public_file(),
        },
    )?;
    Ok(format!(
        "recovery_key_algorithm: {}\nrecovery_key_identity: {}\n",
        RecoveryKeyAlgorithm::MlDsa87P384.name(),
        key.identity()
    ))
}

/// An online command on a platform without Unix sockets: parsed, then
/// refused with a fixed text before any file is read
/// (`docs/proposals/operator-cli-online.md`, Q7).
#[cfg(not(unix))]
fn no_socket(command: &Command) -> Outcome {
    let name = command.online_name().unwrap_or("this command");
    Failure::Usage(format!(
        "{name} needs the deployment-local Unix socket, which this platform does not have"
    ))
    .into()
}

/// Writes `output` to standard output, flushed ([`write_locked`]).
fn write_output(output: &str) -> io::Result<()> {
    write_locked(io::stdout().lock(), output.as_bytes())
}

/// Writes `bytes` to the stream of `lock` (standard output's or standard
/// error's, held until written), flushed, through a [`File`] of a
/// duplicate of the stream's descriptor, not through the lock itself:
/// `std` takes `EBADF` on these streams for success, so a descriptor open
/// read-only would lose the result or the message without an error, and
/// its exit code would not say so. The duplicate
/// shares the descriptor's open file, so the bytes keep their place among
/// the stream's others. Its error is the write's. No bytes write nothing
/// and duplicate nothing ([`output::deliver`]), so a failure's empty output
/// can never fail (and so never changes its exit code).
///
/// The standard library reopens a closed descriptor 0, 1 or 2 as
/// `/dev/null` before `main`, so a stream closed when the command starts
/// is seen as one redirected to `/dev/null`: its writes succeed and the
/// bytes are discarded. Only a descriptor open read-only fails here
/// (`EBADF`).
#[cfg(unix)]
fn write_locked<L: Write + AsFd>(lock: L, bytes: &[u8]) -> io::Result<()> {
    output::deliver(bytes, |bytes| {
        let mut file = File::from(lock.as_fd().try_clone_to_owned()?);
        file.write_all(bytes)?;
        file.flush()
    })
}

/// Writes `bytes` through `lock`, flushed (no descriptor to duplicate).
#[cfg(not(unix))]
fn write_locked<L: Write>(mut lock: L, bytes: &[u8]) -> io::Result<()> {
    output::deliver(bytes, |bytes| {
        lock.write_all(bytes)?;
        lock.flush()
    })
}

fn main() -> ExitCode {
    let (outcome, committed) = match args::parse(std::env::args_os().skip(1)) {
        Ok(command) => {
            // A dry run changes nothing: an output it cannot write is exit
            // 3, its line never the write's.
            let (committed, queued) = if command.is_dry_run() {
                (None, None)
            } else {
                (committed(&command), queued(&command))
            };
            let outcome = run(command);
            let committed = match queued {
                Some(queued) if is_pending(&outcome.output) => Some(queued),
                _ => committed,
            };
            (outcome, committed)
        }
        Err(failure) => (failure.into(), None),
    };
    let mut code = match &outcome.result {
        Ok(()) => EXIT_OK,
        Err(failure) => failure.code(),
    };
    let mut errors = String::new();
    if let Err(failure) = &outcome.result {
        errors.push_str(&format!("skyoauth-operator: {}\n", failure.message()));
        match failure {
            Failure::Usage(_) => errors.push_str("Run `skyoauth-operator --help` for the usage.\n"),
            Failure::Unchanged(_) => errors.push_str(UNCHANGED_NEXT),
            _ => {}
        }
    }
    // The result was not delivered: exit 3, whatever it was but a 5 (an
    // unknown outcome stays one: `output::after_output`), and say why. A
    // write that committed says so on standard error, as does the message
    // of a failure after a write that committed.
    let mut says_committed = matches!(outcome.result, Err(Failure::IoAfterCommit(_)));
    let written = write_output(&outcome.output);
    code = output::after_output(code, written.is_ok());
    if let Err(err) = written {
        errors.push_str(&format!(
            "skyoauth-operator: the output cannot be written ({})\n",
            err.kind()
        ));
        if let (Ok(()), Some(committed)) = (&outcome.result, committed) {
            errors.push_str(committed);
            errors.push('\n');
            says_committed = true;
        }
    }
    if !errors.is_empty() {
        // Standard error is the last channel: its failure is reported by the
        // exit code alone. It never lowers a 5; and a write that committed,
        // which no channel could then say, is 5: its outcome is unknown to
        // the operator, who must not repeat it (`output::after_errors`).
        let written = write_locked(io::stderr().lock(), errors.as_bytes()).is_ok();
        code = output::after_errors(code, written, says_committed);
    }
    ExitCode::from(code)
}
