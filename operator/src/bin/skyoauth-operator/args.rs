//! The command line, parsed by hand: a command, then its flags, each flag
//! followed by its value as the next argument (`--flag VALUE`) or in the
//! same argument after an `=` (`--flag=VALUE`, split at the first `=`). A
//! flag is given at most once, in either form, every required flag must be
//! given, and a value may not be empty, nor begin with `--` as the next
//! argument: such a value is given as `--flag=VALUE`. No flag takes a
//! private key: `sign` takes the path of a seed file (`--seed-file`),
//! never the seed. Nothing
//! is read from the environment or a configuration file.
//!
//! A refused argument is named by its flag, or by its position when it is
//! not a flag: no message repeats a value given on the command line.
//!
//! The online commands (`bootstrap`, `issue-challenge`, `preview`,
//! `restore` and `status`) take the socket flags ([`SocketFlags`]) and are
//! parsed on every platform; only a Unix system runs them
//! (`docs/proposals/operator-cli-online.md`, "Platforms").
//!
//! The remote commands (`remote status`, the first of them) take the
//! connection flags ([`Conn`]; `docs/proposals/operator-cli-remote.md`,
//! "Commands"): the same rules, every one of their values UTF-8 (a path
//! included), and two switches that take no value, `--json` and
//! `--verbose`, each given at most once. Every remote command requires
//! `--instance-id`; there is no default endpoint. The remote reads
//! (`remote operations list` and `get`, `remote trust-sources list` and
//! `get`, `remote keysets list` and `get`, `remote keyset-versions list`
//! and `get`, `remote egress-allowlist
//! list` and `get`, `remote operators`, `remote credentials`, `remote
//! operator-roles`, `remote resource-servers list` and `get`, `remote
//! tenant-assignments list` and `get`, `remote actions list` and `get`,
//! `remote checkers list` and `get`, `remote tenants list` and `get`,
//! `remote principals list` and `get`, `remote services list` and `get`,
//! `remote bindings list` and `get`, `remote grants list` and `get` and
//! `remote issuer-keys list` and `get`) take CONN and their IDs
//! (`--tenant`, `--operation`, `--source`, `--keyset`, `--version`,
//! `--entry`, `--operator`, `--credential`, `--binding`,
//! `--resource-server`, `--assignment`, `--action`, `--checker`,
//! `--principal`, `--service`, `--grant`, `--kid`, `--after`), each a path value (`PathValue`), refused
//! here when it is not one. The decisions (`remote operations approve`, `cancel` and
//! `reject`) take CONN, `--tenant` and `--operation`, approve also
//! `--request-digest` and `--expected-revision`, each refused here when it
//! is not canonical; their waits have the minimums of their classes. The
//! trust source writes (`remote trust-sources create`, `update` and
//! `disable`) take CONN, `--tenant`, `--source` (but a create), `--body`
//! (but a disable; the file is read by the command, not here),
//! `--expected-revision` (but a create) and the switch
//! `--acknowledge-widening` (but a disable), with the write class's waits.
//! The trust keyset writes (`remote keysets create` and `update`; no
//! `disable`, the service having no short disable of a keyset) take CONN,
//! `--tenant`, `--keyset` (an update), `--name` (one the column stores,
//! `KeysetName`: 1 to 2048 bytes of UTF-8 with no space and no control
//! character, else a usage error, never echoed), `--status`,
//! `--expected-revision` (an update) and the switch
//! `--acknowledge-widening`, with the write class's waits.
//! The keyset version writes (`remote keyset-versions create`, `enable` and
//! `disable`) take CONN, `--tenant`, `--keyset`, `--body` (a create only),
//! `--version` and `--expected-revision` (but a create) and the switch
//! `--acknowledge-widening` (but a disable); a create has the keyset
//! version create class's waits, an enable and a disable the write
//! class's. The egress allowlist writes (`remote egress-allowlist create`,
//! `enable` and `disable`) take CONN, a create `--purpose` (a stored
//! name), `--exact-destination` (UTF-8, else a usage error) and `--status`
//! (`enabled` or `disabled`), an enable and a disable `--entry` and
//! `--expected-revision`, and the switch `--acknowledge-widening` (but a
//! disable), with the write class's waits. The role binding writes
//! (`remote operator-roles create`, `enable` and `disable`) take CONN, a
//! create `--operator`, `--role` (a stored name) and, optionally,
//! `--tenant` (the binding's scope, a body member, not a path segment),
//! an enable and a disable `--binding` and `--expected-revision`, and the
//! switch `--acknowledge-widening` (but a disable), with the write class's
//! waits. The two narrowings (`remote operators disable` and `remote
//! credentials revoke`) take CONN, `--operator` and, a revocation,
//! `--credential`, and no switch of their own, with the write class's
//! waits. The enrollment and the credential add (`remote operators enroll`
//! and `remote credentials add`) take CONN, `--operator` (an add only),
//! `--public-key` (a file, read by the command, not here),
//! `--trust-anchor-ref` (checked here as the service checks it, never
//! echoed) and the switch `--acknowledge-widening`, with the write class's
//! waits. The resource server writes (`remote resource-servers create`,
//! `update` and `disable`) take CONN, `--resource-server` (but a create),
//! `--body` (but a disable; the file is read by the command, not here) and
//! `--expected-revision` (but a create), and no switch of their own, with
//! the write class's waits. The tenant assignment writes (`remote
//! tenant-assignments create`, `update` and `disable`) take the same and
//! `--resource-server` always, `--assignment` (but a create) in the place
//! of a resource server write's `--resource-server`. The action writes
//! (`remote actions create` and `update`; no `disable`, the service having
//! no short disable of an action) take CONN, `--resource-server`,
//! `--body`, and for an update `--action` and `--expected-revision`, and
//! no switch of their own, with the write class's waits. The checker
//! writes (`remote checkers create` and `update`, and `remote checkers
//! tenants add` and `remove`, a group one argument deeper; no `disable`,
//! the service having no short disable of a checker) take CONN,
//! `--resource-server`, for a create `--public-key` (a file, read by the
//! command) and `--status`, for an update `--checker`, an optional
//! `--public-key`, `--status` and `--expected-revision`, for a tenant write
//! `--checker`, `--tenant` and `--expected-revision`, and no switch of
//! their own, with the write class's waits. The tenant writes (`remote
//! tenants create`, `update` and `disable`) take CONN, `--tenant` (but a
//! create), `--name` (UTF-8 and, as every value, not empty, else a usage
//! error) and `--status` (`enabled` or `disabled`) (but a disable), and
//! `--expected-revision` (but a create), and no switch of their own, with
//! the write class's waits. The principal writes (`remote principals
//! create`, of a workload principal, `update` and `disable`) take CONN,
//! `--tenant`, `--principal` (but a create), `--name` (but a disable; one
//! the column stores, `PrincipalName`: 1 to 2048 bytes of UTF-8 with no
//! control character, else a usage error, never echoed) and `--status`
//! (but a disable), and `--expected-revision` (but a create), and no switch
//! of their own, with the write class's waits. The service identity writes
//! (`remote services create`, `update` and `disable`, and `remote services
//! audiences add` and `remove`, a group one argument deeper) take CONN,
//! `--tenant`, `--service` (but a create), `--body` (a create and an
//! update; the file is read by the command, not here), `--resource-server`
//! (an audience write) and `--expected-revision` (but a create), and no
//! switch of their own, with the write class's waits. The principal
//! binding writes (`remote bindings create`, `update`, `disable` and
//! `delete`) take CONN, `--tenant`, `--binding` (but a create), `--body` (a
//! create and an update; the file is read by the command, not here),
//! `--expected-revision` (but a create) and the switch
//! `--acknowledge-widening` (but a disable), with the write class's waits.
//! The service grant writes (`remote grants create`, `update`, `disable`
//! and `delete`, and `remote grants bindings add` and `remove` and `remote
//! grants audiences add` and `remove`, two groups one argument deeper) take
//! CONN, `--tenant`, `--grant` (but a create), `--body` (a create and an
//! update; the file is read by the command, not here), `--binding` or
//! `--resource-server` (a list write), `--expected-revision` (but a
//! create) and the switch `--acknowledge-widening` (but a disable and a
//! removal), with the write class's waits. The issuer key writes (`remote
//! issuer-keys enroll`, `promote`, `retire` and `disable`, the instance's,
//! of no tenant) take CONN, for an enrollment `--algorithm` (`ES256` or
//! `ES384` exactly, else a usage error), `--public-key` (a file, read by
//! the command), `--signing-key-reference` (a plain file name,
//! `KeyReference`: else a usage error, never echoed) and an optional
//! `--valid-until` (an integer), for every other `--kid` and
//! `--expected-revision`, and no switch of their own, none being gated,
//! with the write class's waits.
//!
//! Every remote write above but a decision also takes the switch
//! `--dry-run` (T13.3, public-api API-164: `Conn::dry_run`), given at most
//! once as every switch: the write's dry run is sent instead, which changes
//! nothing. The decisions, the reads and `remote status` refuse it as a
//! flag they do not take.
//!
//! The `operator` test target compiles this file too, as a module beside
//! its own `Failure` (`operator/tests/cli/online/parse/mod.rs`), so it names
//! `Failure` as its parent's and nothing else of the binary: the parse of
//! a command line is tested there without running a command.

use std::{ffi::OsString, path::PathBuf, time::Duration};

#[cfg(feature = "ed25519-recovery")]
use skyoauth_operator::recovery::RecoveryPublicKey;
use skyoauth_operator::remote::{
    APPROVE_IDLE_WAIT, DEFAULT_TOTAL_WAIT, EgressPurpose, Endpoint, ExpectedRevision, InstanceId,
    IssuerAlgorithm, KEYSET_CREATE_IDLE_WAIT, KeyReference, KeysetName, MAX_WAIT, MIN_APPROVE_WAIT,
    MIN_KEYSET_CREATE_WAIT, MIN_READ_WAIT, MIN_WRITE_WAIT, OperatorRole, PathValue, PrincipalName,
    READ_IDLE_WAIT, RequestDigest, ServerName, TrustAnchorRef, WRITE_IDLE_WAIT,
};

use super::Failure;

// The pieces of `--help` that name the Ed25519 recovery flags (`--seed-file`
// and the HEX key flags), one text for each setting of the
// `ed25519-recovery` feature: a build without it does not list the flags
// it does not have (docs/proposals/recovery-hybrid-key.md, section 6).
// Each expands to a string literal for `concat!` in [`HELP`].

/// The usage lines of the recovery commands, with the Ed25519 flags.
#[cfg(feature = "ed25519-recovery")]
macro_rules! recovery_usage {
    () => {
        "  skyoauth-operator keygen --out FILE --public-out FILE            (Unix only)
  skyoauth-operator verify-challenge --challenge FILE --instance-id ID --epoch N
      [--replacement-identity ID] [--trust-anchor REF]
      [--new-recovery-key HEX | --new-recovery-key-file FILE] [--now MICROS]
  skyoauth-operator sign --challenge FILE (--seed-file FILE | --key-file FILE)
      --out FILE --instance-id ID --epoch N --replacement-identity ID
      --trust-anchor REF
      (--new-recovery-key HEX | --new-recovery-key-file FILE) [--now MICROS]
  skyoauth-operator verify-response --challenge FILE --response FILE
      (--key HEX | --recovery-key-file FILE)
  skyoauth-operator bootstrap SOCKET --instance-id ID --credential-spki FILE
      --trust-anchor REF
      (--recovery-key HEX | --recovery-key-file FILE)              (Unix only)
  skyoauth-operator issue-challenge SOCKET --credential-spki FILE
      --trust-anchor REF --out FILE
      (--new-recovery-key HEX | --new-recovery-key-file FILE)      (Unix only)
  skyoauth-operator preview SOCKET --response FILE                 (Unix only)
  skyoauth-operator restore SOCKET --response FILE                 (Unix only)
  skyoauth-operator status SOCKET [--challenge FILE | --response FILE]
      [--credential-spki FILE]                                     (Unix only)
  skyoauth-operator status SOCKET --reconcile restore
      (--challenge FILE | --response FILE)                         (Unix only)
  skyoauth-operator status SOCKET --reconcile bootstrap --instance-id ID
      --credential-spki FILE --trust-anchor REF
      (--recovery-key HEX | --recovery-key-file FILE)              (Unix only)
"
    };
}

/// The usage lines of the recovery commands, the pair's flags only.
#[cfg(not(feature = "ed25519-recovery"))]
macro_rules! recovery_usage {
    () => {
        "  skyoauth-operator keygen --out FILE --public-out FILE            (Unix only)
  skyoauth-operator verify-challenge --challenge FILE --instance-id ID --epoch N
      [--replacement-identity ID] [--trust-anchor REF]
      [--new-recovery-key-file FILE] [--now MICROS]
  skyoauth-operator sign --challenge FILE --key-file FILE
      --out FILE --instance-id ID --epoch N --replacement-identity ID
      --trust-anchor REF
      --new-recovery-key-file FILE [--now MICROS]
  skyoauth-operator verify-response --challenge FILE --response FILE
      --recovery-key-file FILE
  skyoauth-operator bootstrap SOCKET --instance-id ID --credential-spki FILE
      --trust-anchor REF
      --recovery-key-file FILE                                     (Unix only)
  skyoauth-operator issue-challenge SOCKET --credential-spki FILE
      --trust-anchor REF --out FILE
      --new-recovery-key-file FILE                                 (Unix only)
  skyoauth-operator preview SOCKET --response FILE                 (Unix only)
  skyoauth-operator restore SOCKET --response FILE                 (Unix only)
  skyoauth-operator status SOCKET [--challenge FILE | --response FILE]
      [--credential-spki FILE]                                     (Unix only)
  skyoauth-operator status SOCKET --reconcile restore
      (--challenge FILE | --response FILE)                         (Unix only)
  skyoauth-operator status SOCKET --reconcile bootstrap --instance-id ID
      --credential-spki FILE --trust-anchor REF
      --recovery-key-file FILE                                     (Unix only)
"
    };
}

/// The help of `verify-challenge` and `sign`, with the Ed25519 flags.
#[cfg(feature = "ed25519-recovery")]
macro_rules! offline_help {
    () => {
        "verify-challenge reads the challenge artifact (the issue_challenge reply
line, verbatim), checks it against the given values and the clock, and
prints the restoration plan to compare. The replacement is confirmed
(replacement_confirmed: yes, exit 0) only when --replacement-identity,
--trust-anchor and --new-recovery-key are all given and match; when one of
them is not given, the output names it and the exit code is 4. Signing
also needs the signer's key to differ from the plan's new recovery key,
which this command cannot check.

sign checks the challenge as verify-challenge does, with every value
required, then signs it with the recovery private key of the seed file and
writes the response artifact to --out, a new file (mode 0600 on Unix; an
existing file is never overwritten). The seed file holds the 32-byte seed
as 64 lowercase hex digits and at most one newline. On Unix it must be a
regular file, not a symbolic link, owned by the effective user, of mode
0600 exactly: run sign as the seed file's owner (not with sudo), and never
install this binary setuid or setgid. That check reads no access control
list: on macOS an ACL can let others read the seed file or a new --out file
(inherited from its directory) whatever the mode shows, so remove ACLs from
the seed file and from the --out directory (ls -le, chmod -N).
On Windows its protection is NOT checked: keep it where only you can read
it. The seed is never taken from the command line or the environment,
never printed, and wiped from this process's memory once used. That is a
best effort; not wiped are copies the system makes (swap, a core dump),
copies the compiler leaves when it moves a value, and the signing
library's intermediate values: ed25519-dalek 3.0.0 leaves the 64-byte
SHA-512 digest of the seed (the expanded key) and a copy of its first
half on the stack. Disable core dumps and use encrypted or no swap.
"
    };
}

/// The help of `verify-challenge` and `sign`, the pair's flags only.
#[cfg(not(feature = "ed25519-recovery"))]
macro_rules! offline_help {
    () => {
        "verify-challenge reads the challenge artifact (the issue_challenge reply
line, verbatim), checks it against the given values and the clock, and
prints the restoration plan to compare. The replacement is confirmed
(replacement_confirmed: yes, exit 0) only when --replacement-identity,
--trust-anchor and --new-recovery-key-file are all given and match; when
one of them is not given, the output names it and the exit code is 4.
Signing also needs the signer's key to differ from the plan's new
recovery key, which this command cannot check.

sign checks the challenge as verify-challenge does, with every value
required, then signs it with the recovery private key of the key file
(--key-file) and writes the response artifact to --out, a new file (mode
0600 on Unix; an existing file is never overwritten). On Unix the key file
must be a regular file, not a symbolic link, owned by the effective user,
of mode 0600 exactly: run sign as the key file's owner (not with sudo),
and never install this binary setuid or setgid. That check reads no
access control list: on macOS an ACL can let others read the key file or
a new --out file (inherited from its directory) whatever the mode shows,
so remove ACLs from the key file and from the --out directory (ls -le,
chmod -N). On Windows its protection is NOT checked: keep it where only
you can read it. The key is never taken from the command line or the
environment, never printed, and the file's bytes are wiped from this
process's memory once used. That is a best effort; not wiped are copies
the system makes (swap, a core dump), copies the compiler leaves when it
moves a value, and what the signing library holds while it signs.
Disable core dumps and use encrypted or no swap.
"
    };
}

/// The help of `verify-response` and of the recovery keys, with the
/// Ed25519 flags.
#[cfg(feature = "ed25519-recovery")]
macro_rules! recovery_key_help {
    () => {
        "verify-response checks the response artifact's signature over the
challenge with the recovery public key --key (64 lowercase hex digits) or
--recovery-key-file (a recovery public key file).

The recovery challenge is of the format v2 (skyoauth.recovery_challenge.v2);
a challenge of the format v1 is refused. A recovery key is an Ed25519 key
(the HEX flags and --seed-file) or the hybrid ML-DSA-87 + ECDSA P-384 pair
(mldsa87+p384): its public key file (--recovery-key-file,
--new-recovery-key-file) and its key file (--key-file, of mode 0600, read as
the seed file is). verify-challenge prints the algorithm and the identity of
the current and of the new key, never the key itself. sign signs with the
key the challenge names, of its algorithm, and checks its own signature
before it writes it; a pair signs randomized. The Ed25519 flags exist only
in a build with the ed25519-recovery feature (on by default until the
first release).
"
    };
}

/// The help of `verify-response` and of the recovery keys, the pair's
/// flags only.
#[cfg(not(feature = "ed25519-recovery"))]
macro_rules! recovery_key_help {
    () => {
        "verify-response checks the response artifact's signature over the
challenge with the recovery public key of --recovery-key-file (a recovery
public key file).

The recovery challenge is of the format v2 (skyoauth.recovery_challenge.v2);
a challenge of the format v1 is refused. A recovery key is the hybrid
ML-DSA-87 + ECDSA P-384 pair (mldsa87+p384): its public key file
(--recovery-key-file, --new-recovery-key-file) and its key file
(--key-file, of mode 0600). verify-challenge prints the algorithm and the
identity of the current and of the new key, never the key itself. sign
signs with the key the challenge names, and checks its own signature
before it writes it; a pair signs randomized. This build has no Ed25519
recovery key flags: it was built without the ed25519-recovery feature.
"
    };
}

/// The text of `--help`.
pub const HELP: &str = concat!(
    "\
skyoauth-operator: checks and signs a recovery challenge offline, and checks
its signed response; on the service's host, bootstraps the instance, issues
the challenge, restores with its signed response and reads the recovery
state over the service's deployment-local socket

Usage:
",
    recovery_usage!(),
    "  skyoauth-operator remote status CONN                             (Unix only)
  skyoauth-operator remote operations list CONN [--tenant ID]
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote operations get CONN [--tenant ID]
      --operation ID                                               (Unix only)
  skyoauth-operator remote operations approve CONN [--tenant ID]
      --operation ID --request-digest DIGEST
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote operations cancel|reject CONN [--tenant ID]
      --operation ID                                               (Unix only)
  skyoauth-operator remote trust-sources list CONN --tenant ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote trust-sources get CONN --tenant ID
      --source ID                                                  (Unix only)
  skyoauth-operator remote trust-sources create CONN --tenant ID
      --body FILE [--acknowledge-widening]                         (Unix only)
  skyoauth-operator remote trust-sources update CONN --tenant ID
      --source ID --body FILE --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote trust-sources disable CONN --tenant ID
      --source ID --expected-revision N                            (Unix only)
  skyoauth-operator remote keysets list CONN --tenant ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote keysets get CONN --tenant ID
      --keyset ID                                                  (Unix only)
  skyoauth-operator remote keysets create CONN --tenant ID
      --name NAME --status enabled|disabled
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote keysets update CONN --tenant ID
      --keyset ID --name NAME --status enabled|disabled
      --expected-revision N [--acknowledge-widening]               (Unix only)
  skyoauth-operator remote keyset-versions list CONN --tenant ID
      --keyset ID [--after ID]                                     (Unix only)
  skyoauth-operator remote keyset-versions get CONN --tenant ID
      --keyset ID --version ID                                     (Unix only)
  skyoauth-operator remote keyset-versions create CONN --tenant ID
      --keyset ID --body FILE [--acknowledge-widening]             (Unix only)
  skyoauth-operator remote keyset-versions enable CONN --tenant ID
      --keyset ID --version ID --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote keyset-versions disable CONN --tenant ID
      --keyset ID --version ID --expected-revision N               (Unix only)
  skyoauth-operator remote instance-security-policy get CONN       (Unix only)
  skyoauth-operator remote instance-security-policy update CONN
      --widening-second-approver true|false --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote egress-allowlist list CONN [--tenant ID]
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote egress-allowlist get CONN --entry ID    (Unix only)
  skyoauth-operator remote egress-allowlist create CONN
      --purpose oidc_discovery|jwks|token_review
      --exact-destination URL --status enabled|disabled
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote egress-allowlist enable CONN --entry ID
      --expected-revision N [--acknowledge-widening]               (Unix only)
  skyoauth-operator remote egress-allowlist disable CONN --entry ID
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote operators list CONN [--after ID]        (Unix only)
  skyoauth-operator remote operators get CONN --operator ID        (Unix only)
  skyoauth-operator remote operators disable CONN --operator ID    (Unix only)
  skyoauth-operator remote operators enroll CONN --public-key FILE
      --trust-anchor-ref REF [--acknowledge-widening]              (Unix only)
  skyoauth-operator remote credentials list CONN --operator ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote credentials get CONN --operator ID
      --credential ID                                              (Unix only)
  skyoauth-operator remote credentials revoke CONN --operator ID
      --credential ID                                              (Unix only)
  skyoauth-operator remote credentials add CONN --operator ID
      --public-key FILE --trust-anchor-ref REF
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote operator-roles list CONN [--after ID]   (Unix only)
  skyoauth-operator remote operator-roles get CONN --binding ID    (Unix only)
  skyoauth-operator remote operator-roles create CONN --operator ID
      --role ROLE [--tenant ID] [--acknowledge-widening]           (Unix only)
  skyoauth-operator remote operator-roles enable CONN --binding ID
      --expected-revision N [--acknowledge-widening]               (Unix only)
  skyoauth-operator remote operator-roles disable CONN --binding ID
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote resource-servers list CONN [--after ID] (Unix only)
  skyoauth-operator remote resource-servers get CONN
      --resource-server ID                                         (Unix only)
  skyoauth-operator remote resource-servers create CONN
      --body FILE                                                  (Unix only)
  skyoauth-operator remote resource-servers update CONN
      --resource-server ID --body FILE --expected-revision N       (Unix only)
  skyoauth-operator remote resource-servers disable CONN
      --resource-server ID --expected-revision N                   (Unix only)
  skyoauth-operator remote tenant-assignments list CONN
      --resource-server ID [--after ID]                            (Unix only)
  skyoauth-operator remote tenant-assignments get CONN
      --resource-server ID --assignment ID                         (Unix only)
  skyoauth-operator remote tenant-assignments create CONN
      --resource-server ID --body FILE                             (Unix only)
  skyoauth-operator remote tenant-assignments update CONN
      --resource-server ID --assignment ID --body FILE
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote tenant-assignments disable CONN
      --resource-server ID --assignment ID --expected-revision N   (Unix only)
  skyoauth-operator remote actions list CONN --resource-server ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote actions get CONN --resource-server ID
      --action ID                                                  (Unix only)
  skyoauth-operator remote actions create CONN --resource-server ID
      --body FILE                                                  (Unix only)
  skyoauth-operator remote actions update CONN --resource-server ID
      --action ID --body FILE --expected-revision N                (Unix only)
  skyoauth-operator remote checkers list CONN --resource-server ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote checkers get CONN --resource-server ID
      --checker ID                                                 (Unix only)
  skyoauth-operator remote checkers create CONN --resource-server ID
      --public-key FILE --status enabled|disabled                  (Unix only)
  skyoauth-operator remote checkers update CONN --resource-server ID
      --checker ID [--public-key FILE] --status enabled|disabled
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote checkers tenants add|remove CONN
      --resource-server ID --checker ID --tenant ID
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote tenants list CONN [--after ID]          (Unix only)
  skyoauth-operator remote tenants get CONN --tenant ID            (Unix only)
  skyoauth-operator remote tenants create CONN --name NAME
      --status enabled|disabled                                    (Unix only)
  skyoauth-operator remote tenants update CONN --tenant ID --name NAME
      --status enabled|disabled --expected-revision N              (Unix only)
  skyoauth-operator remote tenants disable CONN --tenant ID
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote principals list CONN --tenant ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote principals get CONN --tenant ID
      --principal ID                                               (Unix only)
  skyoauth-operator remote principals create CONN --tenant ID
      --name NAME --status enabled|disabled                        (Unix only)
  skyoauth-operator remote principals update CONN --tenant ID
      --principal ID --name NAME --status enabled|disabled
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote principals disable CONN --tenant ID
      --principal ID --expected-revision N                         (Unix only)
  skyoauth-operator remote services list CONN --tenant ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote services get CONN --tenant ID
      --service ID                                                 (Unix only)
  skyoauth-operator remote services create CONN --tenant ID
      --body FILE                                                  (Unix only)
  skyoauth-operator remote services update CONN --tenant ID
      --service ID --body FILE --expected-revision N               (Unix only)
  skyoauth-operator remote services disable CONN --tenant ID
      --service ID --expected-revision N                           (Unix only)
  skyoauth-operator remote services audiences add|remove CONN
      --tenant ID --service ID --resource-server ID
      --expected-revision N                                        (Unix only)
  skyoauth-operator remote bindings list CONN --tenant ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote bindings get CONN --tenant ID
      --binding ID                                                 (Unix only)
  skyoauth-operator remote bindings create CONN --tenant ID
      --body FILE [--acknowledge-widening]                         (Unix only)
  skyoauth-operator remote bindings update CONN --tenant ID
      --binding ID --body FILE --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote bindings disable CONN --tenant ID
      --binding ID --expected-revision N                           (Unix only)
  skyoauth-operator remote bindings delete CONN --tenant ID
      --binding ID --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote grants list CONN --tenant ID
      [--after ID]                                                 (Unix only)
  skyoauth-operator remote grants get CONN --tenant ID
      --grant ID                                                   (Unix only)
  skyoauth-operator remote grants create CONN --tenant ID
      --body FILE [--acknowledge-widening]                         (Unix only)
  skyoauth-operator remote grants update CONN --tenant ID
      --grant ID --body FILE --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote grants disable CONN --tenant ID
      --grant ID --expected-revision N                             (Unix only)
  skyoauth-operator remote grants delete CONN --tenant ID
      --grant ID --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote grants bindings add CONN --tenant ID
      --grant ID --binding ID --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote grants bindings remove CONN --tenant ID
      --grant ID --binding ID --expected-revision N                (Unix only)
  skyoauth-operator remote grants audiences add CONN --tenant ID
      --grant ID --resource-server ID --expected-revision N
      [--acknowledge-widening]                                     (Unix only)
  skyoauth-operator remote grants audiences remove CONN --tenant ID
      --grant ID --resource-server ID --expected-revision N        (Unix only)
  skyoauth-operator remote issuer-keys list CONN [--after ID]      (Unix only)
  skyoauth-operator remote issuer-keys get CONN --kid ID           (Unix only)
  skyoauth-operator remote issuer-keys enroll CONN
      --algorithm ES256|ES384 --public-key FILE
      --signing-key-reference NAME [--valid-until MICROS]          (Unix only)
  skyoauth-operator remote issuer-keys promote|retire|disable CONN
      --kid ID --expected-revision N                               (Unix only)
  skyoauth-operator --help

  SOCKET is: [--socket PATH] --service-uid UID
      [--trust-ancestors service-or-root|root-only]
      [--total-wait SECONDS] [--idle-wait SECONDS]
  CONN is: --endpoint HOST:PORT --ca FILE --cert FILE --key FILE
      --instance-id UUID [--server-name NAME]
      [--total-wait SECONDS] [--idle-wait SECONDS] [--json] [--verbose]
  A flag's value may also be given in the flag's argument, --flag=VALUE,
  split at the first =. That is the one way to give a value that begins
  with --, such as a request digest that does: --request-digest=--...
  CONN also takes [--key-source file|pkcs11], what holds the client's key:
  file (the default, --key), or pkcs11, a PKCS#11 token, with
      --pkcs11-module PATH --pkcs11-token LABEL --pkcs11-object LABEL
      --pkcs11-pin-file FILE
  in place of --key (see remote status below). A token is never replaced
  by a file.

",
    "keygen makes a new recovery key, the hybrid pair mldsa87+p384: its secret
to --out, a key file (mode 0600), and its public key to --public-out, a
public key file (mode 0644), and prints the key's recovery identity. Neither
file may exist (exit 3, before anything is drawn); a file that cannot be
created, written or synchronized is exit 3 too, and then neither file is
left, unless the message says that one could not be removed. The key file is
complete before the public key file is created. A key that cannot be
generated, or fails its self-test, is exit 1, and no file is created. When
both files are complete and neither standard output nor standard error can
be written, the exit code is 5.

A run that is killed (a signal, such as SIGXFSZ under a file-size limit,
ulimit -f) removes nothing: it may leave the key file, and a partial public
key file. Remove both and run keygen again.

Run keygen as the user who will sign with the key file, and keep that file
offline. keygen wipes the secret from its memory as a best effort only:
copies the system makes (swap, a core dump, a hibernation image) are not
covered. No access control list is set or read: on macOS an ACL inherited
from the --out directory can let others read the key file whatever its mode
shows, so remove the ACLs of that directory first.

",
    offline_help!(),
    "
A refused sign creates no file. A write to --out that fails (exit 3) may
leave a partial or empty file: remove it. Under a file-size limit
(ulimit -f) the process may instead be killed by SIGXFSZ, without exiting
3; the file is then partial or empty too. When only the summary on standard
output fails (exit 3), --out is complete: check it with verify-response
before signing again, since a retry at the same path fails while the file
exists.

",
    recovery_key_help!(),
    "
--now MICROS is the time to check against, in microseconds since the Unix
epoch; without it the system clock is used. The clock used is printed.

The online commands talk to the service's deployment-local Unix socket, on
the service's host, as the service UID or root; none takes a private key,
and each sends one request (status: and the pages of revoked IDs), never
repeated. --socket is the socket's path, default /run/skyoauth/local.sock
(the service's default). It is checked before the connect: every directory
on the way owned by a trusted UID and not writable by others, the socket's
own directory private, the socket owned by --service-uid (required) with
mode 0600 exactly. --trust-ancestors names the trusted UIDs:
service-or-root (the default: root and --service-uid) or root-only, which
trusts root alone with every directory, the socket's own included, so it
cannot reach the default socket of a service that is not root (that
socket's directory is the service UID's).
--total-wait (default 100) and --idle-wait (default 10) are whole seconds
over zero; the defaults fit a service with its default settings. Both
apply to each request, not to the command: preview sends one request;
status sends one, or for a restored operation with N revoked IDs
1 + ceil(N/1000) (at least 2), the pages read once more if N changes
while they are read. A command may so wait a multiple of --total-wait.

bootstrap sends the first operator's key (--credential-spki, a file of the
DER SubjectPublicKeyInfo, 1 to 4096 bytes), its trust anchor and the
recovery public key, for the instance --instance-id (given, never
generated here: give the instance_id that status prints before the
bootstrap, which the service requires once it holds one), and prints what
the service wrote: keep it, verify-challenge needs the instance ID and the
epoch. issue-challenge creates --out, a new
file (mode 0600 on Unix; an existing file is never overwritten), before it
sends the replacement's key file, trust anchor and new recovery key; it
writes the reply line to --out exactly as the service sent it, and prints
the operation, its expiry and the replacement's identity (to give
verify-challenge as --replacement-identity). Once it has created --out,
any other outcome leaves --out empty (a failed write to it is truncated
away), and the message says: --out was created and is left empty: remove
it. That is its last line, except on exit 6, where it is followed by:
Nothing was changed by this command: it may be run again. If --out cannot
be emptied, the message says it may hold part of the challenge: remove it
too. No other message says to remove --out: an --out that existed is
never touched, and when only the output on standard output fails
(exit 3), --out is complete. Under a file-size limit (ulimit -f) the
process may instead be killed by SIGXFSZ while it writes --out, before it
can empty it, with no message and no exit code of its own: the challenge
was issued, and --out is partial or empty. The signal can also come
later, when a redirected summary reaches its limit after --out was
saved: if the cause is unexplained, keep an --out that existed, and
check a nonempty new --out with verify-challenge before removing it.
After an exit 5
with no message (standard output and standard error both failed), --out
may hold the complete challenge: if it is not empty, check it with
verify-challenge first; to issue again, give a new --out path, since a
repeat with the same --out fails while the file exists (exit 3: --out
must be new). restore sends the response artifact (--response) and prints
the replacement and the revoked credential IDs of its reply, with
revoked_credential_ids_complete: yes or no (no: status --response lists
every one).

preview sends the response artifact (--response) and prints what its
restore would enroll; preview and status change nothing on the service.
status prints the recovery state, and every member of the reply (null
where the service wrote null): with --challenge or --response also the
state of that operation (for a restored one, every revoked credential ID,
read page by page: revoked_credential_ids: N is followed by N
revoked_credential_id lines), with --credential-spki also that key's
enrollment. status --reconcile restore or --reconcile bootstrap adds a
verdict: line and a next: line, the step to take after a restore or a
bootstrap whose outcome is unknown; it exits 0 whatever the verdict. On a
platform without Unix sockets, the online commands exit 2.

remote status is the first remote command: it reads the instance identity
of the admin listener over mutual TLS (TLS 1.3 only, ALPN http/1.1, --ca
alone as trust, the --cert chain sent as given) and compares it byte for
byte with --instance-id; it prints instance_id: and result: ok, or with
--json one JSON object, and with --verbose the name of each step (resolve,
connect, handshake, checks, instance read, response and its status) on
standard error. Every check of its flags and of --ca, --cert and --key, the
key matched with the first --cert certificate, comes before any
connection. --endpoint is HOST:PORT
(a DNS name, an IPv4 address or an IPv6 address in brackets, then a port
from 1 to 65535; there is no default), --server-name the name the server's
certificate must hold (default: the endpoint's host), --instance-id the
installation's instance ID as a lowercase hyphenated UUID, required and
never learnt from the server. --cert is the client's PEM certificate chain
and --ca the PEM certificates that anchor the server's: each 1 to 8
CERTIFICATE sections and nothing else, at most 64 KiB. --key is the
client's private key: one PKCS#8 PEM section (BEGIN PRIVATE KEY) and
nothing else, at most 4 KiB, of an Ed25519 or ECDSA P-256 key, in a
regular file, not a symbolic link, owned by the effective user, of mode
0600 exactly (no ACL is read). Any other key kind (P-384, P-521, RSA,
ML-DSA) or PEM form (EC PRIVATE KEY, RSA PRIVATE KEY, ENCRYPTED PRIVATE
KEY, a second section, text outside the section) is refused. The key is
never taken from the command line or the environment and never printed.
The buffers this client owns, the key file's bytes and the key's DER, are
wiped before any connection is made. Not wiped by the client: the TLS
provider's signing key, which holds the key while the command runs, and
the copies the provider makes (whether it clears them is not verified);
copies the system makes (swap, a core dump); and what a killed process
leaves. The client checks no CRL and no OCSP for the server's
certificate. No message names a path, the endpoint or the server name.
With --key-source pkcs11 the key stays on a PKCS#11 token and signs each
handshake there, never exported; --key is then refused, and a --pkcs11-*
flag without it is a usage error. --pkcs11-module is the vendor's module,
an absolute path, never searched for: a regular file, not a symbolic link
(name the file itself), owned by root or the effective user, that its
group and others cannot write. The module is loaded into this process and
runs with its privileges: name only a module you trust. --pkcs11-token is
the label of the one present token to use, --pkcs11-object the label of
its one private key object and its one public key object, an Ed25519 or
ECDSA P-256 pair whose public key must be the first --cert certificate's.
--pkcs11-pin-file is the user PIN's file, read as --key is (a regular
file, owned by the effective user, of mode 0600 exactly): one line of at
most 256 bytes, its one final newline not part of the PIN. The PIN is
never taken from the command line, the environment or a prompt, and never
printed; this client's copies of it are wiped once the key is opened (the
module's own are not covered), or left to the process's exit when the
open is given up on. A module that has not opened the key when
--total-wait runs out is exit 6, before any connection. The token signs
once at each open, to check the key pair, and once at each handshake: a
token that asks for a touch asks for each. A PIN the token refuses is not tried again,
so as not to lock the token. Each refusal names its flag: a module or PIN
file not as required is exit 3, a module, token, PIN or key object refused
exit 1, both before any connection; a token that does not sign during the
handshake exit 6.
--total-wait (default 300) and --idle-wait
(default 60) are whole seconds from 51 (over the server's 50 s deadline for
a read) to 1000000000. remote status exits 2 on a usage error (a wait out
of range included, before any file is read), 3 when a credential file
cannot be read as required (missing, unreadable, too large, a symbolic
link, not a regular file, or the key not owned by the effective user or not
of mode 0600), 1 when a credential file's contents are refused (the key
not the first --cert certificate's included), when the server answers an
error of its catalogue (printed as its code) or another instance ID (never
printed), and 6 for every other failure, before or after the read was sent
(the connection, the handshake, the client's checks, a wait run out, a
response that is malformed or outside the catalogue):
nothing was changed. It never exits 5.

remote operations list and get, remote trust-sources list and get,
remote keysets list and get, remote keyset-versions list and get,
remote egress-allowlist list
and get, remote operators list and get, remote credentials list and get,
remote operator-roles list and get, remote resource-servers list and
get, remote tenant-assignments list and get, remote actions list and get,
remote checkers list and get, remote tenants list and get, remote
principals list and get, remote services list and get, remote bindings
list and get and remote grants list and get are reads of the admin
API, as are remote issuer-keys list and get: each makes one connection
as remote status does, reads and compares the instance identity on it,
then sends its one GET on the
same connection, after the identity's response. remote operations reads
the instance's operations, or with --tenant the tenant's;
remote trust-sources reads a tenant's trust sources, so --tenant is
required; remote keysets reads a tenant's trust keysets (--tenant
required), the parents of their versions, each one's id, tenant_id, name,
status and revision, and get takes its ID as --keyset (an ID as --after
is); remote keyset-versions reads the versions of a tenant's keyset
(--tenant and --keyset required), each version's fingerprint, window,
status, provenance and revision, never its keys; remote egress-allowlist
reads the instance's egress allowlist, each entry's id, purpose,
exact_destination (as received), status and revision, and get takes the
entry's ID as --entry; list with --tenant reads the tenant's view of the
same entries instead (a tenant trust_admin's or auditor's), each entry's
id, purpose, exact_destination and status, with no revision, and get
takes no --tenant; remote operators reads the instance's
operators (no --tenant), each one's id, status and created_at, and get
takes its ID as --operator; remote credentials reads the credentials of
--operator (required), a list each one's id, admin_id, status and
revoked_at, a get (--credential) also its public_identity and
trust_anchor_ref (as received); remote operator-roles reads the role
bindings, each one's id, admin_id, role, tenant_id (null for the
instance), status and revision, and get takes its ID as --binding;
remote resource-servers reads the instance's resource servers (no
--tenant), each one's id, audience, name, allowed_profiles, scopes,
constraint_versions (null for a stored value the service cannot render),
status and revision, and get takes its ID as --resource-server (an ID as
--after is); remote tenant-assignments reads the tenant assignments of
--resource-server (required), each one's id, resource_server_id,
tenant_id, allowed_profiles, allowed_scopes, constraint_versions (as a
resource server's), status and revision, and get takes its ID as
--assignment (an ID as --after is); remote actions reads the actions of
--resource-server (required), each one's id, resource_server_id,
action_name, required_scopes, accepted_profiles,
required_resource_dimensions, live_check_required, stream_capable,
max_stream_duration_seconds, max_session_lease_seconds, status and
revision, and get takes its ID as --action (an ID as --after is); remote
checkers reads the checker identities of --resource-server (required),
each one's id, resource_server_id, public_mtls_identity, key_algorithm,
allowed_tenant_ids, status and revision (never its key), and get takes
its ID as --checker (an ID as --after is); remote tenants reads the
instance's tenants, each one's id, name, secret_namespace, status,
created_at, revision, single_actor_mode and widening_second_approver
(these two the instance security policy's, as every tenant carries them),
and get takes its ID as --tenant. remote principals reads the workload
and service principals of --tenant (required; a human principal is never
listed, and its get is the 404 of a missing one), each one's id,
tenant_id, kind, name, status, created_at and revision, and get takes its
ID as --principal (an ID as --after is). remote services reads the
service identities of --tenant (required), each one's id, tenant_id,
name, max_scopes, max_resource_constraints (null for a stored value the
service cannot render), resource_server_ids (its audiences), status and
revision, and get takes its ID as --service (an ID as --after is).
remote bindings reads the principal bindings of --tenant (required),
each one's id, tenant_id, name, trust_source_id, profile,
claim_match_policy, workload_principal_id, status and revision, and get
takes its ID as --binding (an ID as --after is).
remote grants reads the service grants of --tenant (required), each
one's id, tenant_id, name, actor_principal_id, target_service_id, mode,
scopes, default_scopes, resource_constraints (null for a stored value
the service cannot render), max_ttl (in seconds), valid_until
(microseconds since the Unix epoch, or null), status, activation_state,
allowed_binding_ids, resource_server_ids (its audiences) and revision,
and get takes its ID as --grant (an ID as --after is).
remote issuer-keys reads the instance's issuer keys, the keys that sign
its access tokens (no --tenant; retired and disabled keys too), each
one's id (its kid), algorithm, public_key_der, the name of its private
key's file, published_at, activate_after, valid_until (microseconds
since the Unix epoch, or null), signing_state, status and revision, and
get takes its ID as --kid (an ID as --after is).
--tenant, --operation, --source, --keyset, --version, --entry,
--operator, --credential, --binding and --after are IDs: 1 to 128
bytes of 0-9, a-z, _ and -, else a usage error (exit 2) before any file is
read. A list prints one page and sends no limit, the server's page size
its own: operations: N (sources: N, keysets: N, versions: N,
egress_allowlist: N, issuer_keys: N,
operators: N, credentials: N, operator_roles: N, resource_servers: N,
tenant_assignments: N, actions: N, checker_identities: N, tenants: N,
principals: N, services: N, bindings: N, grants: N),
the page's length, then each element's members as operations[I].NAME:
(sources[I].NAME: and so on, by the page's name), then
next:,
the ID to give as --after for the next page, or null after the last page
(continue only while next is non-null: a short page may carry either, and
an empty page of operations or sources too; an empty page of versions,
keysets,
entries, operators, credentials, role bindings, resource servers, tenant
assignments, actions, checkers, tenants, principals, services, bindings
or grants carries null, as does an empty page of issuer keys). A get
prints the object asked
for, NAME: each. The members are in the response's order, one per line,
strings quoted, an array or an object on one line, then result: ok; with
--json one JSON object, the response's members and \"result\":\"ok\", every
character but printable ASCII escaped. The response must be exactly its
route's shape, at most 1 MiB, its next null or such an ID (a versions
page's: its last version's, its versions' IDs strictly increasing and each
above --after, so that paging advances; a keysets, entries, operators,
credentials, role bindings, resource servers, tenant assignments,
actions, checkers, tenants, principals, services, bindings or grants
page's the same; a grants page's names each different, as a keysets
page's are; an issuer keys page's IDs as a keysets page's), and
a get's object the one asked
for, of the --tenant (and the --keyset), a credential of the --operator,
a tenant assignment, an action or a checker of the --resource-server (its
resource_server_id);
a keyset's name 1 to 2048 bytes with no space and no control character,
no member null;
a version's expires_at, when set,
after its effective_at, both in the service's range of times; an entry's
exact_destination at most 2048 bytes; an operator's created_at and a
credential's revoked_at in that range, a revoked credential disabled, a
credential's public_identity spki-sha256: and 64 lowercase hex digits,
a binding's role security_admin, trust_admin, client_admin,
provider_admin or auditor, its tenant_id null for security_admin, set
for the other three tenant roles, either for auditor; a resource server's
audience as an entry's exact_destination, its name not empty, its
allowed_profiles each wif, human_cli or human_session, its scopes each
printable ASCII but space, \" and \\, not empty; a tenant assignment's
tenant_id not empty, its allowed_profiles and allowed_scopes as a resource
server's allowed_profiles and scopes; an action's action_name as an
entry's exact_destination, its required_scopes and accepted_profiles as a
resource server's scopes and allowed_profiles, its
required_resource_dimensions each not empty, its live_check_required and
stream_capable true or false, its max_stream_duration_seconds 1 to 3600 or
null, its max_session_lease_seconds 1 to 15, no other member null; a
checker's public_mtls_identity as a
credential's public_identity, its key_algorithm ed25519 or p256, its
allowed_tenant_ids each 1 to 255 bytes without a NUL, in strictly
increasing byte order, no member null; a tenant's name not empty, its
secret_namespace 1 to 255 bytes (its form not checked), neither with a
NUL, its created_at in that range, its single_actor_mode and
widening_second_approver true or false, no member null; a principal's
tenant_id the --tenant, its kind workload or service, its name 1 to 2048
bytes with no control character, its created_at in that range, no member
null; a service's tenant_id the --tenant, its name as an entry's
exact_destination, its max_scopes as a resource server's scopes, its
max_resource_constraints an object or null, its resource_server_ids each
1 to 255 bytes without a NUL, in strictly increasing byte order; a
principal binding's tenant_id the --tenant, its name as an entry's
exact_destination, its trust_source_id and workload_principal_id each 1
to 255 bytes without a NUL, its profile github_production,
kubernetes_production or generic_production, its claim_match_policy a
non-empty object of strings in strictly increasing byte order of its
claims, without a NUL, holding each claim its profile requires with a
value that is not empty (github_production: repository_owner_id,
repository_id, event_name, ref, environment and workflow_ref;
kubernetes_production: kubernetes.io/serviceaccount/namespace,
kubernetes.io/serviceaccount/service-account.name and
kubernetes.io/serviceaccount/service-account.uid; generic_production:
sub), no member null; a service grant's tenant_id the --tenant, its name
as an entry's exact_destination, its actor_principal_id 1 to 255 bytes
without a NUL, its mode direct, delegation or impersonation, its
target_service_id null for a direct grant, else as its
actor_principal_id, its scopes as a resource server's scopes, its
default_scopes null or not empty and each one of its scopes, its
resource_constraints an object without a NUL or null, its max_ttl 1 to
300, its valid_until null or in that range, its activation_state
requires_reapproval for an impersonation grant, which is disabled, and
not_required for the others, its allowed_binding_ids not empty and with
its resource_server_ids each 1 to 255 bytes without a NUL, in strictly
increasing byte order; an issuer key's id 1 to 255 bytes, its algorithm,
public_key_der and private key's file name not empty, its published_at
and activate_after in that range, activate_after at least 420 seconds
after published_at, its valid_until null or in that range and after
activate_after, its signing_state active, standby or retired, no other
member null.
The exit codes are those of remote status: for the exchange, 1 for an error
of the server's catalogue or another instance ID, 6 for every other
failure, never 5; a usage error or a local credential failure has its own
exit, as for remote status.

remote operations approve, cancel and reject decide a pending operation
(--operation, of the instance or with --tenant of the tenant) over two
connections. The first reads the instance identity, then the operation,
and prints its members on standard error as review: NAME: VALUE lines; for
approve, the operation's request_digest recomputed from its members must
equal both its own and --request-digest (43 characters of unpadded
base64url), its expected_revision must equal --expected-revision (an
integer from 0, in its shortest form), and its outcome must be pending,
else the command exits 1 and the decision is not sent (as is any decision
with --tenant of an operation of the instance's alone: a policy update,
an egress allowlist create or enable, an operator write; and any
decision without --tenant of a principal binding, a service grant or a
trust keyset operation, a tenant's alone); a review that
cannot be written is exit 3, the decision not sent. The second
connection must show the server's same end-entity certificate, byte for
byte, else exit 6 and nothing is sent on it; it reads the instance
identity again (another instance ID or an error of the catalogue: exit 1;
any other failure: exit 6, the decision not sent), then sends the
decision, its last request (Connection: close): approve sends the digest
and the expected revision, cancel and reject an empty JSON object. The
answer must be the route's exact 200 (an approve's object, for a trust
source operation, a trust source of the tenant, for a keyset version
create or enable, a keyset version of the tenant; a create's at revision
1 from --expected-revision 0, an update's or an enable's at one past
--expected-revision from 1, an enable's enabled; for an egress allowlist
create or enable, the entry of the operation's plan, at the same
revisions; for a role binding create or enable, the binding of the
operation's plan, enabled, at the same revisions; for a principal binding
create or update, the binding of the operation's plan, of the tenant, at
the same revisions, and for its delete the binding as the plan holds it,
at --expected-revision, each plan as the service writes it for the
tenant (a create's with complete records of a trust source and a
workload principal of the tenant); for a trust keyset create or enable,
the keyset of the operation's plan, of the tenant, with the plan's name
(a create's with the plan's status, an enable's enabled), at the same
revisions; else exit 5),
printed as a read's, then
result: applied. The waits are whole seconds from 91 (cancel, reject;
--idle-wait default 100) or from 131 (approve; --idle-wait default 140) to
1000000000, and the time left must cover --idle-wait just before the
decision is sent (else exit 6). Exit 1: another instance ID, a review that
does not match, an error of the catalogue (not_approvable: refused on the
operation's stored state; it may still read pending, as an expired one
does: approve is refused, cancel and reject still work; stale_revision:
read it again), or auth_unavailable answered with Retry-After: 1 (nothing
was applied). Exit 6: the decision was not sent.
Exit 5: the decision was sent and its outcome is unknown (another 503, a
500, an answer outside the catalogue or not of its shape, a wait run out
after the send): read the operation with remote operations get before
running the command again.

remote trust-sources create, update and disable write a trust source of
--tenant over one connection: the instance identity read, then the write,
its last request (Connection: close). create sends the --body file (POST),
update sends it to --source (PATCH) with \"expected_revision\":N of
--expected-revision appended, and disable sends exactly
{\"status\":\"disabled\",\"expected_revision\":N} to --source. --body is a
regular file, not a symbolic link, of at most 65536 bytes (else exit 3),
read after the credential files; it is checked for JSON syntax only (UTF-8
without a byte order mark, one object, no member name twice in an object,
no NUL, at most 128 arrays and objects nested, nothing after it; else exit
1, naming the kind of fault) and sent as it is. A file that names
acknowledge_widening at its top level, or expected_revision with
--expected-revision, is exit 2: only the flags give them.
--expected-revision is from 1, as a stored source starts at revision 1
(0: exit 2, before any connection).
--acknowledge-widening appends \"acknowledge_widening\":true (a body over
65536 bytes with the appended members: exit 3). The answer must be the
route's: applied (201 for create, 200 for update and disable), the trust
source printed as a get prints it, then result: applied; or pending (202,
not for disable), printed as result: pending, not applied: needs a
distinct security_admin's approval, then the operation's operation_id,
request_digest, expected_revision and expires_at (with --json,
\"result\":\"pending\"): exit 0, nothing applied until it is approved; only
a create or an update with --acknowledge-widening is ever pending. The
waits are those of cancel and reject. Exit 1: another instance ID, an
error of the catalogue (widening_not_acknowledged: review the write, then
repeat it with --acknowledge-widening; stale_revision: read the source
again; conflict: find the source by its name), or auth_unavailable
answered with Retry-After: 1 (nothing was applied). Exit 6: the write was
not sent. Exit 5: the write was sent and its outcome is unknown: reconcile
as the message says before running the command again. A 2xx (success)
status, whole or failed after its status line, to a create sent without
--acknowledge-widening (the service refuses every such create before
writing), or a 202 to an update sent without it or to a disable (the
service applies those at once or refuses them, never queues them),
contradicts the service: exit 5, and the command is not run again before
the source and the tenant's open operations are read and what was
written is confirmed outside it. A create without --acknowledge-widening
whose answer was lost before any 2xx status created nothing. Otherwise
wait until the
request has settled (a minimum, not proof: repeat the reads before writing
again); with --acknowledge-widening, list the tenant's open operations
with --json (an
equivalent pending one may be an earlier command's: check its actor_id and
expires_at; decode its plan and the plan's proof_bounds, then compare the
body's members as JSON values; the text output's escapes are not JSON);
then read or find the source (a create also by its values: it may have
been given another name; as neither search is conclusive, a create is run
again only with independent confirmation outside this command). A write
with --acknowledge-widening is run again only once the original request is
confirmed settled and to have neither applied nor queued the write (a
pending proposal is listed only after its commit); if that cannot be
established, it is not run again.

remote keysets create and update write a trust keyset of --tenant, the
parent of its versions, over one connection, as the trust source writes
do, each body the command's own. create sends {\"name\":NAME,\"status\":S}
(POST to the --tenant's keysets), NAME the --name as a JSON string, S the
--status; the keyset's id is the server's, never sent. update sends
{\"name\":NAME,\"status\":S,\"expected_revision\":N} to --keyset of
--tenant (PATCH, a full replace of the name and the status: the service
has no short disable or enable of a keyset). --acknowledge-widening
appends \"acknowledge_widening\":true to either. --name is 1 to 2048
bytes of UTF-8 with no space and no control character, as the service
stores a keyset's name (else exit 2, before any connection); it is
unique among the tenant's keysets, and an update may change it. --tenant
and --keyset are IDs as --after is; --expected-revision is from 1 (0:
exit 2, before any connection). Every create, enabled or disabled, and
every update of a disabled keyset to status enabled (a re-enable, its
name changed or not) widens access: without --acknowledge-widening the
service refuses it before it writes anything (widening_not_acknowledged);
with it, the write is applied, or pending (202), not applied until a
distinct security_admin approves it. Every other update (a disable, a
new name, an enabled keyset written unchanged) is applied at once, with
the flag or without it: the service classifies an update on the stored
keyset, which the command does not read. The answer must be 201 (create)
or 200 (update) applied, the keyset printed as get prints it, then
result: applied: a created one of the --tenant with the name and status
sent at revision 1, an updated one the --keyset of the --tenant at the
revision after --expected-revision with the name and status sent; or
pending (202), printed as a trust source write's: the operation of the
--tenant of its kind (trust_keyset_create or trust_keyset_enable), its
expected_revision 0 (create) or --expected-revision, its plan the
service's four members of its kind holding the name sent (a create's
also the status sent, an enable's the --keyset); else exit 5. A 2xx,
whole or failed after its status line, to a create sent without
--acknowledge-widening, or a 202 to an update sent with --status enabled
without it or with --status disabled, contradicts the service: exit 5.
The waits are those of cancel and reject. Exit 1: another instance ID,
an error of the catalogue (widening_not_acknowledged: review the write,
then repeat it with --acknowledge-widening; stale_revision: read it
again with remote keysets get --json; conflict: another keyset of the
tenant holds the name; not_found: the tenant has no such keyset;
tenant_disabled: a disabled tenant takes only an update that keeps the
name and sets status disabled), or auth_unavailable answered with
Retry-After: 1 (nothing was applied). Exit 6: the write was not sent.
Exit 5: the write was sent and its outcome is unknown: reconcile as the
message says before running the command again. A create without
--acknowledge-widening whose answer was lost before any 2xx status
created nothing. Otherwise wait until the request has settled (a
minimum, not proof). After a write that can have been queued (a create,
or an update with --status enabled, sent with --acknowledge-widening)
read the --tenant's open operations first (remote operations list
--tenant --json, every page), then the keysets (remote keysets list
--json, every page) or, for an update, the keyset (remote keysets get
--json), and run it again only with independent confirmation that it
neither applied nor queued. After any other update read the keyset.
Compare names and statuses with those sent as JSON values. A create has
no idempotency key, and the service does not check that the name is free
before it queues one; a keyset of that
name means the name is held (by this write or another), so do not run
it again, but none is inconclusive (an update can have given an applied
create's keyset another name since, and a repeat then makes a second
keyset), so a create is run again only with independent confirmation
outside this command that it neither applied nor queued.

remote keyset-versions create, enable and disable write a version of
--keyset of --tenant over one connection, as the trust source writes do.
create sends the --body file (POST), a regular file of at most 131072
bytes (else exit 3), checked as a trust source's --body and sent as it is,
its members the server's to check; a file that names acknowledge_widening
at its top level is exit 2. --acknowledge-widening appends
\"acknowledge_widening\":true (a body over 131072 bytes with it: exit 3).
enable and disable take no --body: enable sends exactly
{\"status\":\"enabled\",\"expected_revision\":N}, with
\"acknowledge_widening\":true for --acknowledge-widening, disable exactly
{\"status\":\"disabled\",\"expected_revision\":N}, to --version (PATCH);
their --expected-revision is from 1, as a stored version starts at
revision 1 (0: exit 2, before any connection).
Every create and every enable widens access: without
--acknowledge-widening the server refuses it (widening_not_acknowledged,
exit 1, nothing applied). The answer must be the route's: applied (201 for
create, 200 for enable and disable), the version printed as a get prints
it, then result: applied; or pending (202, not for disable), printed as a
trust source write's pending. A created version, or a pending create's
plan, must have the body's status, effective_at and expires_at, else
exit 5. A 2xx (success) status, whole or failed after its status line,
to a create or an enable sent without --acknowledge-widening, or to a
create whose body lacks its status, effective_at or expires_at (or holds
one in a form the service refuses, or a window it refuses: a time out of
its range, an expires_at not after effective_at; it is sent, and the
service's 400 is exit 1), or a 202 to a disable (applied at once, never
queued), contradicts the service: exit 5, and the
command is not run again before the keyset's versions and the tenant's
open operations are read and what was written is confirmed outside it.
The waits of create
are whole seconds from 91 (--idle-wait default 100), those of enable
and disable those of cancel and reject. The exit codes are those of the
trust source writes (stale_revision: read the version again; conflict:
list the keyset's versions). Exit 5: reconcile as the message says
before running the command again. A create or an enable without
--acknowledge-widening whose answer was lost before any 2xx status did
nothing (the service refuses it before writing). Otherwise wait until
the request has settled (a minimum, not proof); with
--acknowledge-widening, list the tenant's open operations with --json
(decode the plan, and a create's public_jwks and provenance in it; the
text output's escapes are not JSON); then read the version (enable,
disable), or look for a create among the keyset's versions by its
effective_at and expires_at under either status (as neither search is
conclusive, a create is run again only with independent confirmation
outside this command; the service has no idempotency key, so a repeated
create makes another version). As for a trust source, a write with
--acknowledge-widening is run again only once the request is confirmed
to have neither applied nor queued it.

remote instance-security-policy get reads the instance security policy
(one object, no ID: instance_id, which must be --instance-id,
widening_second_approver, single_actor_mode, audit_sink_config_digest,
audit_sink_validated_at, revision) as the other gets do. update sets its
widening_second_approver over one connection, as the keyset version
writes do: it sends exactly
{\"widening_second_approver\":true|false,\"expected_revision\":N} (PATCH),
with \"acknowledge_widening\":true for --acknowledge-widening; the value
is true or false exactly, and --expected-revision is from 1 (the policy
starts at revision 1; else exit 2, before any connection). Setting it to
false always widens access: without --acknowledge-widening the server
refuses it (widening_not_acknowledged, exit 1, nothing applied). The
answer must be the route's: applied (200, under single actor mode), the
policy printed as get prints it, then result: applied; or pending (202),
printed as a trust source write's pending. A 2xx (success) status, whole
or failed after its status line, to false sent without
--acknowledge-widening contradicts the service: exit 5. The waits are
those of cancel and reject, the exit codes those of the keyset version
writes: 0 applied or pending, 1 refused (stale_revision: read the policy
again), 5 the outcome is unknown, 6 the write was not sent. Exit 5:
reconcile as the message says before running the command again. false
without --acknowledge-widening whose answer was lost before any 2xx
status did nothing. Otherwise wait until the request has settled (a
minimum, not proof), read the policy, and list the instance's open
operations (remote operations list without --tenant) with --json; the
toggle has no idempotency key, and one to the same value still raises the
revision, so a higher revision is no proof it applied. It is run again
only once the request is confirmed to have neither applied nor queued it.

remote egress-allowlist create, enable and disable write the instance's
egress allowlist (no --tenant) over one connection, as the policy update
does. create sends exactly {\"purpose\":P,\"exact_destination\":D,
\"status\":S} (POST), the destination a JSON string of --exact-destination
(UTF-8, else exit 2; its rule is the server's: its 400 is exit 1), with
\"acknowledge_widening\":true for --acknowledge-widening (a body over 65536
bytes: exit 3, before any connection); --purpose is oidc_discovery, jwks
or token_review and --status enabled or disabled (else exit 2). enable
sends exactly {\"status\":\"enabled\",\"expected_revision\":N}, with
\"acknowledge_widening\":true for --acknowledge-widening, disable exactly
{\"status\":\"disabled\",\"expected_revision\":N}, to --entry (PATCH); their
--expected-revision is from 1 (0: exit 2, before any connection). No
message repeats the destination. Every create (a disabled one too) and
every enable is refused without --acknowledge-widening
(widening_not_acknowledged, exit 1, nothing applied). The answer must be
the route's: applied (201 for create, 200 for enable and disable), the
entry printed as get prints it, then result: applied; or pending (202, not
for disable), printed as a trust source write's pending. A created entry,
or a pending create's plan, must have the purpose, exact_destination and
status sent, an enabled or disabled one the --entry, else exit 5. A 2xx
(success) status, whole or failed after its status line, to a create or an
enable sent without --acknowledge-widening, or a 202 to a disable,
contradicts the service: exit 5. The waits are those of cancel and reject,
the exit codes those of the keyset version writes (stale_revision: read
the entry again; conflict: an entry of that purpose and destination
exists, or the entry's stored destination is refused; find it with
remote egress-allowlist list). Exit 5: reconcile as the message says
before running the command again. A create or an enable without
--acknowledge-widening whose answer was lost before any 2xx status did
nothing. Otherwise wait until the request has settled (a minimum, not
proof), list the instance's open operations (remote operations list
without --tenant) with --json (decode the plan), then read the entry
(enable, disable) or look for a create among the allowlist's entries by
its purpose and exact_destination: the service has no idempotency key,
and a repeated create may be refused (conflict, when the gate applies it)
or queue another open operation (202, when it is pending), even when the
entry exists. A write with --acknowledge-widening is run again only once
the request is confirmed to have neither applied nor queued it.

remote operator-roles create, enable and disable write the role bindings
(the instance's rows, whatever their scope) over one connection, as the
egress allowlist writes do. create sends exactly {\"admin_id\":O,
\"role\":R,\"tenant_id\":T} (POST): O is --operator, R --role
(security_admin, trust_admin, client_admin, provider_admin or auditor,
else exit 2), T --tenant, the binding's scope (not a route's tenant), or
null without it, the instance's scope; whether the role takes that scope
is the server's to check (its 400 is exit 1). With --acknowledge-widening
it adds \"acknowledge_widening\":true. enable sends exactly
{\"status\":\"enabled\",\"expected_revision\":N}, with
\"acknowledge_widening\":true for --acknowledge-widening, disable exactly
{\"status\":\"disabled\",\"expected_revision\":N}, to --binding (PATCH);
their --expected-revision is from 1 (0: exit 2, before any connection).
Every create and every enable is refused without --acknowledge-widening
(widening_not_acknowledged, exit 1, nothing applied). The answer must be
the route's: applied (201 for create, 200 for enable and disable), the
binding printed as get prints it, then result: applied; or pending (202,
not for disable), printed as a trust source write's pending. A created
binding, or a pending create's plan, must have the admin_id, role and
tenant_id sent (a created one enabled at revision 1), an enabled or
disabled one the --binding, else exit 5; an enable's admin_id, role and
tenant_id are not compared. A 2xx (success) status, whole or failed after
its status line, to a create or an enable sent without
--acknowledge-widening, or a 202 to a disable, contradicts the service:
exit 5. The waits are those of cancel and reject, the exit codes those of
the egress allowlist writes (not_found: no such operator, tenant or
binding; tenant_disabled: the binding's tenant is disabled;
stale_revision: read the binding again; conflict: a create's operator,
role and scope are bound already, find it with remote operator-roles
list, or a disable would leave no active instance security_admin).
Exit 5: reconcile as the message says before running the command again.
A create or an enable without --acknowledge-widening whose answer was
lost before any 2xx status did nothing. Otherwise wait until the request
has settled (a minimum, not proof), list the instance's open operations
(remote operations list without --tenant) with --json (decode the plan),
then read the binding (enable, disable; a repeat of an applied disable is
refused stale_revision) or look for a create among the bindings by its
operator, role and scope: a create has no idempotency key, and a
repeated create may be refused (conflict, when the gate applies it) or
queue another open operation (202, when it is pending), even when the
binding exists, so a create is run again only with independent
confirmation. A write with --acknowledge-widening is run again only once
the request is confirmed to have neither applied nor queued it.

remote operators disable and remote credentials revoke narrow: each sends
exactly {\"status\":\"disabled\"} (PATCH) over one connection, as the role
binding writes do, to --operator, or to --credential of --operator; no
re-enable exists, and neither has a revision or --acknowledge-widening.
Neither is ever gated: the answer must be 200 applied, the operator (its
id --operator, disabled) or the whole credential (its id --credential,
its admin_id --operator, disabled, revoked_at a time) printed as get
prints it, then result: applied, else exit 5; created_at,
public_identity and trust_anchor_ref are not compared. A 202, whole or
failed after its status line, contradicts the service: exit 5. The waits
are those of cancel and reject, the exit codes those of the role binding
writes (not_found: no such operator or credential, or a credential of
another operator; conflict: it would leave no active instance
security_admin). Both are state-idempotent: on a refusal
stale_revision the command reads the row once more (a GET on a second
connection, as get does; the PATCH is never sent again) and prints it
as get prints it: already disabled or revoked, then result:
already_disabled (or already_revoked), exit 0; still enabled (or not
revoked), then result: unexpected_state and exit 1 with the line
unexpected state: still enabled after stale_revision (not revoked, for
a credential disabled without revoked_at), never retried; a re-read
that fails exits as a read's failure (1 refused, else 6), after the
stale_revision, never 0. Exit 5:
wait until the request has settled (a minimum, not proof), then read the
operator or the credential (remote operators get, remote credentials
get): a repeat is refused stale_revision and then reported already
disabled or revoked (exit 0), so that read is enough. If
--operator is the operator of the --cert credential, or --credential is
that credential, this CONN is refused (unauthenticated) once the write
applied, a repeat too (not stale_revision): read with another instance
security_admin's CONN; that refusal itself shows the credential is no
longer usable, as an applied write leaves it.

remote operators enroll and remote credentials add widen: an enroll
creates an operator and its first credential, an add another credential
of --operator, over one connection as the role binding writes do. Each
sends exactly {\"public_key_der\":K,\"trust_anchor_ref\":T} (POST): K is
the --public-key file's DER as unpadded base64url, T --trust-anchor-ref;
with --acknowledge-widening it adds \"acknowledge_widening\":true. The
file is DER or one PUBLIC KEY PEM section and nothing else, at most 64
KiB, else exit 3 and nothing is sent (a private key, a second section,
text around the section, an empty file, one that is not a regular file);
a --trust-anchor-ref that is not 1 to 2048 bytes with no space and no
control character is exit 2. Whether the server takes the key is its
check: a key it cannot read, whose DER is over its bound of 4096 bytes
or whose algorithm its signature algorithm policy refuses is 400 (exit
1); an approve after the policy came to refuse it is 409
not_approvable (exit 1), the operation staying pending. No message
shows the key, the file, its path or the reference. Every write is
refused without --acknowledge-widening (widening_not_acknowledged, exit
1, nothing applied). The answer must be the route's: applied (201), the
operator and its credential, or the credential, printed as get prints
it, then result: applied; or pending (202), printed as a trust source
write's pending. The credential must be of the key and the reference
sent (its public_identity spki-sha256: and the key DER's SHA-256 in
hex), enabled and unrevoked, an enroll's operator enabled and the
credential's, an add's credential of --operator; a pending operation's
plan must hold the key as sent, the reference and (an add) --operator;
else exit 5. A 2xx (success) status, whole or failed after its status
line, to a write sent without --acknowledge-widening contradicts the
service: exit 5. The waits are those of cancel and reject, the exit
codes those of the role binding writes (not_found: no such operator;
conflict: a credential of this key exists already, revoked or not, a
key's public_identity being unique). Exit 5: a retry sends the same key,
so it never registers a second credential of it, but neither write has
an idempotency key: a repeat applied at once is refused (conflict), and
a repeat with the gate on queues another operation, even when the key is
registered, whose approve is refused (not_approvable). Wait until the
request has settled (a minimum, not proof), list the instance's open
operations (remote operations list without --tenant) with --json (decode
the plan), and the operators (remote operators list) or the credentials
(remote credentials list, then get for each one not known before, to
compare its public_identity), and run the command again only once the
request is confirmed to have neither applied nor queued it.

remote resource-servers create, update and disable write a resource
server (the instance's, no --tenant) over one connection, as the role
binding writes do. create sends the --body file (POST), update sends it
to --resource-server with \"expected_revision\":N appended (PATCH, a full
replace of name, allowed_profiles, scopes, constraint_versions and
status), and disable sends exactly
{\"status\":\"disabled\",\"expected_revision\":N} to --resource-server
(as does an update whose file holds \"status\":\"disabled\" alone).
--body is checked as a trust source's (at most 65536 bytes with what is
appended, else exit 3; its syntax, else exit 1) and sent as it is, its
members the server's to check (its 400 is exit 1); a file that names
acknowledge_widening at its top level, or expected_revision on an update,
is exit 2. --expected-revision is from 1 (0: exit 2, before any
connection). None is ever gated, and none takes --acknowledge-widening.
The answer must be 201 (create) or 200 (update, disable) applied, the
resource server printed as get prints it, then result: applied; a created
one must have the audience, name, status, allowed_profiles and scopes
sent (each list in its order) and as many constraint_versions as sent at
revision 1, an updated or disabled one
the --resource-server at the revision after --expected-revision (a
disable's disabled, an update's the name, status, lists and number of
constraint_versions sent), else
exit 5. A create or full update whose file lacks a member the server
requires, or holds one in another form or one it does not take, is sent
all the same (its refusal is exit 1), and a 2xx to it is exit 5, as is
any other unknown outcome of it, whose message asks for the file to be
checked before writing again. A 202, whole or failed after its status
line, contradicts the service: exit 5. The waits are those of cancel and
reject, the exit codes those of the role binding writes (not_found: no
such resource server; stale_revision: read it again with remote
resource-servers get; conflict: a resource server of that audience
exists, find it with remote resource-servers list). Exit 5: wait until
the request has settled (a minimum, not proof), then read the resource
server (update, disable: remote resource-servers get, with --json to
compare an update's members with the body as JSON values) or look for a
create among the resource servers by its audience (remote
resource-servers list --json, every page, the audience compared as a JSON
value): a create has no idempotency key, and
a repeat after it applied is refused (conflict), so run it again only
once no resource server of that audience exists.

remote tenant-assignments create, update and disable write a tenant
assignment of --resource-server (required; a create's tenant is a member
of its body, not a flag) over one connection, as resource server writes do.
create sends the --body file (POST to the resource server's
tenant-assignments), update sends it to --assignment with
\"expected_revision\":N appended (PATCH, a full replace of
allowed_profiles, allowed_scopes, constraint_versions and status), and
disable sends exactly {\"status\":\"disabled\",\"expected_revision\":N} to
--assignment (as does an update whose file holds \"status\":\"disabled\"
alone). --body, --expected-revision, the gate (none), the waits and the
answer are as for a resource server write: a created assignment must be
of the --resource-server and have the tenant_id, status, allowed_profiles
and allowed_scopes sent (each list in its order) and as many
constraint_versions as sent at revision 1, an updated or disabled one the
--assignment of the --resource-server at the revision after
--expected-revision (a disable's disabled, an update's the status, lists
and number of constraint_versions sent), else exit 5; a file the server
refuses (a member left out, in another form or one it does not take,
tenant_id on an update) is sent all the same, and a 2xx to it is exit 5,
as is any other unknown outcome of it (check the file before writing
again). The exit codes are those of the role binding writes (not_found:
no such resource server, assignment of it or tenant; tenant_disabled:
the tenant is disabled, where only a disable applies; stale_revision:
read it again with remote tenant-assignments get; conflict: an
assignment of that tenant to the resource server exists, find it with
remote tenant-assignments list). Exit 5: wait until the request has
settled (a minimum, not proof), then read the assignment (update,
disable: remote tenant-assignments get, with --json for an update, as
for a resource server) or look for a create among the --resource-server's
assignments by its tenant_id (remote tenant-assignments list --json,
every page, as for a resource server): a create has no idempotency key,
and a repeat after it applied is
refused (conflict), so run it again only once no assignment of that
tenant to the resource server exists.

remote actions create and update write an action of --resource-server
(required; a create's action_name is a member of its body, not a flag)
over one connection, as tenant assignment writes do. create sends the
--body file (POST to the resource server's actions), and update sends it
to --action with \"expected_revision\":N appended (PATCH, a full replace of
required_scopes, accepted_profiles, required_resource_dimensions,
live_check_required, stream_capable, max_stream_duration_seconds,
max_session_lease_seconds and status). There is no disable: the service
has no short disable of an action, so an action is disabled by an update
whose file holds all eight members: status \"disabled\", and the other
seven at their current values, as remote actions get --json shows them.
--body, --expected-revision, the gate (none), the waits and the answer are
as for a resource server write: a created action must be of the
--resource-server and have the action_name and every member sent (each
list in its order) at revision 1, an updated one the --action of the
--resource-server at the revision after --expected-revision with every
member sent, else exit 5; a file the server refuses (a member left out, in
another form or one it does not take, action_name on an update, the
status alone, or a value its database refuses: an action_name with a
space or a control character or over 2048 bytes, a scope outside the
scope syntax, an empty dimension, a duration or lease outside its range,
a duration on an action that is not stream_capable) is sent all the same,
and a 2xx to it is exit 5, as is any other unknown outcome of it (check
the file before writing again). The
exit codes are those of the role binding writes (not_found: no such
resource server or action of it; stale_revision: read it again with
remote actions get; conflict: an action of that action_name exists on the
resource server, find it with remote actions list). Exit 5: wait until
the request has settled (a minimum, not proof), then read the action
(update: remote actions get --json, to compare its members with the body
as JSON values) or look for a create among the --resource-server's actions
by its action_name (remote actions list --json, every page, as for a
resource server): a create has no
idempotency key, and a repeat after it applied is refused (conflict), so
run it again only once no action of that action_name exists on the
resource server.

remote checkers create, update, tenants add and tenants remove write a
checker identity of --resource-server (required) over one connection, as
action writes do, each body the command's own. create sends
{\"public_key_der\":K,\"status\":S} (POST to the resource server's
checker-identities), K the --public-key file's DER as unpadded base64url,
read as an enrollment's (DER or one PUBLIC KEY PEM section, at most 64
KiB, else exit 3 and nothing is sent), S the --status. update sends
{\"public_key_der\":K,\"status\":S,\"expected_revision\":N} to --checker
(PATCH), K null without --public-key (the stored key kept) or the new key
(a rotation); there is no disable: the service has no short disable of a
checker, so a checker is disabled by an update with --status disabled and
no --public-key. tenants add sends
{\"tenant_id\":T,\"expected_revision\":N} (POST to the checker's tenants),
T the --tenant, and tenants remove sends {\"expected_revision\":N} to the
--tenant of the checker's tenants (DELETE); each changes the checker's
tenant set, which only these two write. --checker and --tenant are IDs as
--after is; --expected-revision is from 1 (0: exit 2, before any
connection). None is ever gated, and none takes --acknowledge-widening.
The answer must be 201 (create) or 200 (the others) applied, the checker
printed as get prints it, then result: applied: a created one of the
--resource-server with the status sent, no tenant and revision 1, an
updated one the --checker at the revision after --expected-revision with
the status sent, a tenant write's the --checker at that revision with
the --tenant in its allowed_tenant_ids, at most 1,024 of them (add), or
not (remove), and where a
key was sent, its public_mtls_identity the key's (spki-sha256: and the
key DER's SHA-256 in lowercase hex) and its key_algorithm the key's
(ed25519 or p256), else exit 5. The server takes a key only as the 44
bytes of an Ed25519 SubjectPublicKeyInfo or the 91 of a P-256 one with
an uncompressed point, a valid point either way, and an algorithm its
signature algorithm policy takes; a key of another form is sent all the
same, and a 2xx to it is exit 5, as is any other unknown outcome of it
(check the --public-key file before writing again); a key that cannot be
checked (the cryptographic provider fails) is exit 6, before any
connection, nothing sent. The exit codes are
those of the role binding writes (not_found: no such resource server,
checker of it or tenant, or, for remove, the tenant is not in the
checker's set; invalid_request: a key the server does not take;
stale_revision: read it again with remote checkers get --json;
tenant_disabled: tenants add of a disabled tenant; conflict: the key is
registered to a checker already, of any resource server, enabled or not
(a create or a rotation), or (tenants add) the tenant is in the set
already, has no assignment of the resource server, or the set holds
1,024 tenants). Exit 5: wait until the request has settled (a minimum,
not proof), then read the checker (remote checkers get --json, to compare
its revision, status, tenant set and key with what was sent as JSON
values) or, after a create, look for the key's public_mtls_identity among
the --resource-server's checkers (remote checkers list --json, every
page): a create has no idempotency key; a checker holding the key means
the key is registered (by this write or another, a create or a rotation),
so do not run it again, but none is inconclusive (an
update can have replaced an applied create's key since, and a repeat then
makes a second checker), so also review each checker of that list not
known before and get independent confirmation outside this command (from
the instance's other operators) that no checker was created by this write
before running it again.

remote tenants create, update and disable write one of the instance's
tenants over one connection, as resource server writes do, each body the
command's own. create sends {\"name\":NAME,\"status\":S} (POST to the
instance's tenants), NAME the --name as a JSON string, S the --status;
the tenant's id and secret_namespace are the server's, never sent. update
sends {\"name\":NAME,\"status\":S,\"expected_revision\":N} to --tenant
(PATCH, a full replace of the name and the status), and disable sends
exactly {\"status\":\"disabled\",\"expected_revision\":N} to --tenant.
--name is UTF-8 and not empty (else exit 2), any other text: a name may
repeat another tenant's, and an update may change it; a body over 65536
bytes is exit 3, nothing sent. So is a create, or an update with
--status disabled, whose --name the widest update could not carry within
65536 bytes (disabled, at --expected-revision 2^63 - 1: at most 65465
bytes of name as JSON writes it): a disabled tenant takes no new name and
the service has no short enable, so such a tenant could never be enabled
again. An update with --status enabled is held to its own body only, so
that the enable of a stored name its body fits is never refused here.
--tenant is an ID as --after is; --expected-revision is from 1 (0: exit
2, before any connection). None
is ever gated, and none takes --acknowledge-widening. The answer must be
201 (create) or 200 (update, disable) applied, the tenant printed as get
prints it, then result: applied: a created one with the name and status
sent at revision 1, an updated one the --tenant at the revision after
--expected-revision with the name and status sent, a disabled one the
--tenant at that revision, disabled, else exit 5. A 202, whole or failed
after its status line, contradicts the service: exit 5. The waits are
those of cancel and reject, the exit codes those of the role binding
writes (not_found: no such tenant; stale_revision: read it again with
remote tenants get --json; tenant_disabled: an update that changes a
disabled tenant's name, where only a write keeping the name applies).
Exit 5: wait until the request has settled (a minimum, not proof), then
read the tenant (update, disable: remote tenants get --json, to compare
an update's name and status with those sent as JSON values) or, after a
create, read the instance's tenants (remote tenants list --json, every
page): a create has no idempotency key, and a name is neither unique nor
fixed, so neither a tenant of that name nor none is proof; review each
tenant of that list not known before and get independent confirmation
outside this command (from the instance's other operators) that no
tenant was created by this write before running it again.

remote principals create, update and disable write one of a tenant's
principals over one connection, as tenant writes do, each body the
command's own. create sends {\"name\":NAME,\"status\":S} (POST to the
--tenant's principals): a workload principal, the one kind it makes (a
service principal comes with its service identity, and no command makes a
human one); the principal's id is the server's, never sent. update sends
{\"name\":NAME,\"status\":S,\"expected_revision\":N} to --principal of
--tenant (PATCH, a full replace of the name and the status, of a workload
or a service principal), and disable sends exactly
{\"status\":\"disabled\",\"expected_revision\":N} to it. --name is 1 to
2048 bytes of UTF-8 with no control character, as the service stores a
principal's name (else exit 2, before any connection); it is unique among
the tenant's principals of one kind, and an update may change it.
--tenant and --principal are IDs as --after is; --expected-revision is
from 1 (0: exit 2, before any connection). None is ever gated, and none
takes --acknowledge-widening. The answer must be 201 (create) or 200
(update, disable) applied, the principal printed as get prints it, then
result: applied: a created one a workload principal of the --tenant with
the name and status sent at revision 1, an updated one the --principal of
the --tenant at the revision after --expected-revision with the name and
status sent, a disabled one the --principal of the --tenant at that
revision, disabled, else exit 5. A 202, whole or failed after its status
line, contradicts the service: exit 5. The waits are those of cancel and
reject, the exit codes those of the tenant writes (not_found: no such
tenant or principal, a human principal included; conflict: another
principal of the same kind in the tenant holds the name; stale_revision:
read it again with remote principals get --json; tenant_disabled: a
disabled tenant takes no create, and of an update only one keeping the
name and leaving the principal disabled).
Exit 5: wait until the request has settled (a minimum, not proof), then
read the principal (update, disable: remote principals get --json, to
compare an update's name and status with those sent as JSON values) or,
after a create, read the --tenant's principals (remote principals list
--json, every page): a create has no idempotency key; a workload
principal of that name means the name is held (by this write or another),
so do not run it again, but none is inconclusive (an update can have
given an applied create's principal another name since, and a repeat then
makes a second principal), so also review each principal of that list
not known before and get independent confirmation outside this command
(from the tenant's other operators) that no principal was created by this
write before running it again.

remote services create, update, disable, audiences add and audiences
remove write a service identity of --tenant (required) over one
connection, as principal writes do. create sends the --body file (POST to
the --tenant's services): a service principal and its service identity,
one id for both, the server's, never sent; the body holds exactly name,
max_scopes, max_resource_constraints (an object), resource_server_ids
(its first audiences, at most 1,024) and status. update sends the file to
--service with \"expected_revision\":N appended (PATCH, a full replace of
name, max_scopes, max_resource_constraints and status; the audiences
change only by audiences add and remove, and the service principal keeps
its name), or, a file of {\"status\":\"disabled\"} alone, the short
disable; disable sends exactly
{\"status\":\"disabled\",\"expected_revision\":N} to --service. audiences
add sends {\"resource_server_id\":R,\"expected_revision\":N} (POST to the
service's audiences), R the --resource-server, and audiences remove sends
{\"expected_revision\":N} to the --resource-server of the service's
audiences (DELETE). --body is read and sent as for a resource server
write. The service has no short enable: a disabled service is enabled by
an update with status enabled, which may change its name, max_scopes and
max_resource_constraints at once. --tenant,
--service and --resource-server are IDs as --after is;
--expected-revision is from 1 (0: exit 2, before any connection). None is
ever gated, and none takes --acknowledge-widening. The answer must be 201
(create) or 200 (the others) applied, the service printed as get prints
it, then result: applied: a created one of the --tenant with the name,
status and max_scopes sent (in order), the max_resource_constraints sent
as a JSON value (members in any order, a number by its value) and the
resource_server_ids sent, sorted, at revision 1; an updated one the
--service of the --tenant at the revision after --expected-revision with
the name, status, max_scopes and max_resource_constraints sent (the short
disable: disabled); a disabled one the --service at that revision,
disabled; an audience write's the --service at that revision with the
--resource-server among its resource_server_ids, at most 1,024 of them
(add), or not (remove); else exit 5. A file the server refuses (a member
left out, in another form or one it does not take, resource_server_ids
on an update, or a value it or its database refuses: a name empty, over
2048 bytes or holding a space or a control character, a scope outside
the scope syntax, an audience empty, over 255 bytes or listed twice, over
1,024 audiences, constraints nested over 126 deep or holding a number
out of range) is sent all the same, and a 2xx to it is exit 5, as is any
other unknown outcome of it (check the file before writing again). A
202, whole or failed after its status line, contradicts the service: exit
5. The waits are those of cancel and reject, the exit codes those of the
principal writes (not_found: no such tenant or service, or, for remove,
the resource server is not among its audiences; conflict: another service
identity or service principal of the tenant holds the name (create), or
another service identity does (update), or an audience is not assigned to
the tenant or only by a disabled assignment, is listed already or twice,
or the service holds 1,024 audiences (create, add); stale_revision: read
it again with remote services get --json; tenant_disabled: a disabled
tenant takes no create and no audience add, and of an update only one
that changes nothing but the status to disabled). Exit 5: wait until the
request has settled (a minimum, not proof), then read the service (all
but a create: remote services get --json, to compare what was sent with
it as JSON values) or, after a create, read the --tenant's services
(remote services list --json, every page) and its principals (remote
principals list --json, every page): a create has no idempotency key; a
service or a service principal of that name means the name is held (by
this write or another), so do not run it again, but none is inconclusive
(an applied create's service identity and its service principal can each
have been given another name since, and once both have, a repeat makes a
second service), so also review each service of
that list not known before and get independent confirmation outside this
command (from the tenant's other operators) that no service was created
by this write before running it again.

remote bindings create, update, disable and delete write a principal
binding of --tenant (required) over one connection, as service writes do.
create sends the --body file (POST to the --tenant's bindings), its body
exactly name, trust_source_id, profile, claim_match_policy (an object of
strings) and workload_principal_id and status; the binding's id is the
server's, never sent. update sends the file to --binding with
\"expected_revision\":N appended (PATCH, a full replace of name, profile,
claim_match_policy and status; the trust source and the workload
principal never change), or, a file of {\"status\":\"disabled\"} alone
without --acknowledge-widening, the short disable; disable sends exactly
{\"status\":\"disabled\",\"expected_revision\":N} to --binding; delete sends
{\"expected_revision\":N} to --binding (DELETE). --acknowledge-widening
appends \"acknowledge_widening\":true to the body of a create, an update
or a delete (a body over 65536 bytes with the appended members: exit 3);
disable takes none. --body is read and checked as a trust source's.
The service has no short enable: a disabled binding is enabled by an
update with status enabled. --tenant and --binding are IDs as --after
is; --expected-revision is from 1 (0: exit 2, before any connection).
Every create, every delete and every update but a disable-only one
(status disabled, every other member the stored one) widens access:
without --acknowledge-widening the service refuses each of them before
it writes anything (widening_not_acknowledged; the delete of an enabled
binding is conflict first); with it, the write is applied, or pending
(202), not applied until a distinct security_admin approves it. A
disable, and a disable-only update, is applied at once, with the flag or
without it, in a disabled tenant too. The answer must be 201 (create) or
200 (the others) applied, the binding printed as get prints it, then
result: applied: a created one of the --tenant with the name,
trust_source_id, profile, claim_match_policy (the same claims and values,
in any order), workload_principal_id and status sent, at revision 1; an
updated one the --binding at the revision after --expected-revision with
the name, profile, claim_match_policy and status sent (the short disable:
disabled); a disabled one the --binding at that revision, disabled; a
deleted one the --binding as it was, at --expected-revision, disabled; or
pending (202, never for disable), printed as a trust source write's: the
operation of the --tenant of its kind (principal_binding_create, _update
or _delete), its expected_revision 0 (create) or --expected-revision, its
plan the service's members of its kind holding what was sent (a
create's: with complete records of a trust source and a workload
principal of the --tenant; an update's: never one that only disables,
which the service applies at once; a delete's: the --binding of the
--tenant at --expected-revision); else exit 5. A file the server
refuses (a member left out, in another form or one it does not take, or
a value it or its database refuses: a name empty, over 2048 bytes or
holding a space or a control character, a profile other than
github_production, kubernetes_production and generic_production, a
claim_match_policy that is not a non-empty object of strings or lacks a
claim its profile requires or holds it empty, a trust_source_id or
workload_principal_id empty or over 255 bytes; an update file of status
alone with --acknowledge-widening) is sent all the same, and a 2xx to it
is exit 5, as is any other unknown outcome of it (check the file before
writing again). A 2xx, whole or failed after its status line, to a
create or a delete sent without --acknowledge-widening or to an update
to status enabled sent without it, a 202 to any other update sent
without it, or a 202 to a disable or to the short disable, contradicts
the service: exit 5. The waits are those of cancel and reject. Exit 1:
another instance ID, an error of the catalogue (widening_not_acknowledged:
review the write, then repeat it with --acknowledge-widening;
stale_revision: read it again with remote bindings get --json; conflict:
another binding of the tenant holds the name, or the trust source or the
workload principal is not one of the tenant's (create), or the binding is
enabled (disable it first) or a service grant or a pending operation
names it (delete); not_found: no such tenant or binding; tenant_disabled:
a disabled tenant takes only a disable), or auth_unavailable answered
with Retry-After: 1 (nothing was applied). Exit 6: the write was not
sent. Exit 5: the write was sent and its outcome is unknown: reconcile
as the message says before running the command again. A create has no
idempotency key, and the service checks no name before it queues one: a
create run again with --acknowledge-widening may queue a second pending
operation (whose approve is refused, not_approvable, once the name is
taken), or apply a second binding once the first one's name has been
changed; a binding or a pending operation found by the name or the
members sent is only a candidate, so a create is run again only with
independent confirmation outside this command that it neither applied
nor queued.

remote grants create, update, disable and delete, and remote grants
bindings add and remove and remote grants audiences add and remove,
write a service grant of --tenant (required) over one connection, as
binding writes do. create sends the --body file (POST to the --tenant's
grants), its body exactly name, actor_principal_id, target_service_id
(null for a direct grant), mode (direct, delegation or impersonation),
scopes, default_scopes (or null), resource_constraints (an object),
max_ttl (1 to 300 seconds), valid_until (microseconds since the Unix
epoch, or null), status, activation_state, allowed_binding_ids (at least
one) and resource_server_ids; the grant's id is the server's, never sent.
update sends the file to --grant with \"expected_revision\":N appended
(PATCH, a full replace of name, scopes, default_scopes,
resource_constraints, max_ttl, valid_until, status and activation_state;
the actor, the target, the mode and the two lists never change here),
or, a file of {\"status\":\"disabled\"} alone without
--acknowledge-widening, the short disable; disable sends exactly
{\"status\":\"disabled\",\"expected_revision\":N} to --grant; delete sends
{\"expected_revision\":N} to --grant (DELETE); bindings add sends
{\"binding_id\":\"<--binding>\",\"expected_revision\":N} (POST to the
grant's bindings), audiences add
{\"resource_server_id\":\"<--resource-server>\",\"expected_revision\":N}
(POST to its audiences), and bindings remove and audiences remove send
{\"expected_revision\":N} to the binding or the audience under the grant
(DELETE). --acknowledge-widening appends \"acknowledge_widening\":true to
the body of a create, an update, a delete or an add (a body over 65536
bytes with the appended members: exit 3); disable and the removals take
none. --body is read and checked as a trust source's. The service has
no short enable: a disabled grant is enabled by an update with status
enabled. --tenant, --grant, --binding and --resource-server are IDs as
--after is; --expected-revision is from 1 (0: exit 2, before any
connection). Every create, every update but a disable-only one (status
disabled, every other member the stored one), every delete and every add
widens access: without --acknowledge-widening the service refuses each
of them before it writes anything (widening_not_acknowledged; some
refusals come first: an impersonation grant's update, delete or list
write, or the delete of an enabled grant, is conflict); with it, the
write is applied, or pending (202), not applied until a distinct
security_admin approves it. The create of a dormant impersonation grant
(mode impersonation, status disabled, activation_state
requires_reapproval) is applied at once, flag or not; so are a disable,
a disable-only update and a removal. The answer must be 201 (create) or
200 (the others) applied, the grant printed as get prints it, then
result: applied: a created one of the --tenant with the members sent
(its two lists the IDs sent, sorted; resource_constraints the same
members and values, in any order), at revision 1; an updated one the
--grant at the revision after --expected-revision with the members sent
(the short disable: disabled); a disabled one the --grant at that
revision, disabled; a deleted one the --grant as it was, at
--expected-revision, disabled; an added to or removed from one the
--grant at the revision after --expected-revision, its list with or
without the ID; or pending (202, never for a disable, a removal or a
dormant impersonation grant create), printed as a trust source write's:
the operation of the --tenant of its kind (service_grant_create,
_update, _delete, _binding_add or _audience_add), its expected_revision
0 (create) or --expected-revision, its plan the service's members of its
kind holding what was sent, each record it carries complete (a
create's: the bindings, the resource servers and the target service
principal named; an update's: never one that only disables, which the
service applies at once; a delete's and an add's: the --grant of the
--tenant at --expected-revision, an add's with the binding or the
tenant's enabled assignment of the resource server added); else exit 5.
A file the server refuses (a member left out, in another form or one it
does not take, or a value it or its database refuses: a name empty, over
2048 bytes or holding a space or a control character, a scope that is
not a scope token, default_scopes empty or naming a scope the grant does
not, max_ttl outside 1 to 300 or not an integer, a target for a direct
grant or none for another mode, requires_reapproval for a mode other
than impersonation or not for impersonation, an enabled impersonation
grant, an ID empty or over 255 bytes, an ID listed twice, no binding,
more than 1,024 of either list; an update file of status alone with
--acknowledge-widening, or with activation_state requires_reapproval) is
sent all the same, and a 2xx to it is exit 5, as is any other unknown
outcome of it (check the file before writing again). A 2xx, whole or
failed after its status line, to a create (but a dormant impersonation
grant's), a delete or an add sent without --acknowledge-widening or to
an update to status enabled sent without it, a 202 to any other update
sent without it, or a 202 to a disable, the short disable, a removal or
a dormant impersonation grant create, contradicts the service: exit 5.
The waits are those of cancel and reject. Exit 1: another instance ID,
an error of the catalogue (widening_not_acknowledged: review the write,
then repeat it with --acknowledge-widening; stale_revision: read it
again with remote grants get --json; conflict: a name held, a reference
that is not the tenant's (an actor's binding, a target service, an
audience not assigned to the tenant by an enabled assignment) or no
binding (create), an enabled or impersonation grant (delete), an
impersonation grant's update, disable or list write, an ID listed
already or a full list (add), the grant's last binding (bindings
remove); not_found: no such tenant or grant, or the ID is not listed
(remove); tenant_disabled: a disabled tenant takes only a disable, a
disable-only update and a removal), or auth_unavailable answered
with Retry-After: 1 (nothing was applied). Exit 6: the write was not
sent. Exit 5: the write was sent and its outcome is unknown: reconcile
as the message says before running the command again. A create has no
idempotency key, and the service checks no name before it queues one: a
grant or a pending operation found by the name or the members sent is
only a candidate, so a create is run again only with independent
confirmation outside this command that it neither applied nor queued.

remote issuer-keys enroll, promote, retire and disable write one of the
instance's issuer keys, the keys that sign its access tokens (no
--tenant), over one connection, as checker writes do, each body the
command's own. enroll sends {\"algorithm\":A,\"public_key_der\":K,REF:R}
(POST to the issuer keys), with ,\"valid_until\":T before its } when
--valid-until is given: A the --algorithm (ES256 or ES384 exactly, else
exit 2), K the --public-key file's DER as unpadded base64url, read as a
checker's, R the --signing-key-reference as a JSON string under REF, the
member the flag names (its hyphens underscores), T the --valid-until
(whole microseconds since the Unix epoch, an integer in its shortest
form, else exit 2); the kid is the server's, never sent. The key is
enrolled as an enabled standby, published at once and promotable 450
seconds later. --signing-key-reference is the plain name of the private
key's file on the service's host: 1 to 255 bytes, neither . nor .., with
no /, \\ or NUL (else exit 2, before any file is read; the refusal does
not echo it).
promote sends {\"signing_state\":\"active\",\"expected_revision\":N} to
--kid (PATCH): the key becomes the active one, and the key that was
active is retired. retire sends
{\"signing_state\":\"retired\",\"expected_revision\":N}, of a standby key,
and disable {\"status\":\"disabled\",\"expected_revision\":N}, of a key in
any state (the service enables no key again). --kid is an ID as --after
is; --expected-revision is from 1 (0: exit 2, before any connection).
None is ever gated, and none takes --acknowledge-widening. The answer
must be 201 (enroll) or 200 (the others) applied, the key printed as get
prints it, then result: applied: an enrolled one with the algorithm, the
key, the file name and the valid_until sent (null without
--valid-until), an enabled standby at revision 1; a changed one the
--kid at the revision after --expected-revision, a promoted one active
and enabled, a retired one retired, a disabled one disabled; else exit
5. The server takes a key only as the 91 bytes of a P-256
SubjectPublicKeyInfo for ES256 or the 120 of a P-384 one for ES384, the
named curve, its point uncompressed and on the curve, and a valid_until
in its range of times only; a key or a time it does not take is sent all
the same, and a 2xx to it is exit 5, as is any other unknown outcome of
it (check the flags and the --public-key file before writing again).
The exit codes are those of the checker writes (invalid_request: a key,
a file name or a valid_until the server does not take, a valid_until not
after the key's activation included; not_found: no key of that kid;
stale_revision: read it again with remote issuer-keys get --json;
conflict: for enroll, one of three causes the server does not tell
apart, so the message names each: the instance has no audit sink set and
validated, the service's audit forwarder failed to start, or an issuer
key holds this public key already, in any state; for promote, the key is
not an enabled standby inside its window, from its activate_after until
before its valid_until; for retire, the key is not a standby). Exit 5:
wait until the request has settled (a minimum, not proof), then read the
key (remote issuer-keys get --json, to compare its revision and state
with what was sent as JSON values) or, after enroll, look for the key
among the instance's issuer keys (remote issuer-keys list --json, every
page), comparing each public_key_der with the --public-key file's DER as
unpadded base64url: a public key is held by at most one issuer key,
never changed and never deleted, so a key holding it means an enrollment
of it committed, and none means none did.

--dry-run, a switch of every remote write above but approve, cancel and
reject (which refuse it, as do the reads and remote status): the same
checks and the same request, sent to the write's dry run
(/admin/v1/dry-run/...), which runs the write and rolls it back, so
nothing is changed. --acknowledge-widening is not needed for it: the
service runs the dry run as acknowledged, and acknowledgement_required
says whether the write itself needs the flag. The answer is printed
after result: dry run, not applied: nothing was changed, then the write
would apply now or would be left pending: mode, acknowledgement_required,
events (its audit actions), changes (each change's kind, id, before and
after: what a create makes, what an update changes, what a delete
removes; a promote's lists the retirement of the key that was active, if
any, before the --kid's change), not_shown (request members no object
shows) and generated (the paths of IDs the write would generate, null
here); or, when pending, the
operation it would store (tenant_id, kind, expected_revision, expires_at,
plan); with --json, one object of the answer and \"result\":\"dry_run\".
Exit 0 either way; 1 refused, as the write would be (auth_unavailable:
the object changed while the dry run ran; run it again); 6 any other
failure, a 200 lost or cut off and a 204 included, since nothing was
changed; 5 only for an answer that is not a dry run's, which may be the
write's own: another 2xx (a 201 or 202), whole or cut off, or a 200 whose
body is not a dry run's.

Exit codes: 0 every check passed (verify-challenge: the replacement is
confirmed; sign: the response is written; bootstrap, restore: committed;
issue-challenge: issued and --out written; preview, status: the service
answered; remote status: the instance ID read is --instance-id; a remote
read: also its response of its shape; a remote decision or an issuer
key write: applied; a
remote trust source write: applied, or pending and not applied; a remote
keyset version, policy, egress allowlist, role binding or principal
binding write, an enrollment or a credential add: the same; a service
grant write: the same; a trust keyset write: the same; a resource
server, tenant assignment, action, checker, tenant, principal or service
write: applied; an operator disable or a credential revocation: applied,
or already so after stale_revision),
or the help was printed; 1 refused
(keygen: the key cannot be generated or fails its self-test;
sign: also a seed file of at most 128 bytes that is not a seed; online:
also refused by the service, or
a response whose signature is not 64 bytes or a request over 64 KiB, before
anything is sent); 2 usage error; 3 a file, the clock or the output could
not be read or written (sign: also a seed file that is not protected as
above or is larger than 128 bytes; sign, issue-challenge: also an --out
that exists; after a write that succeeded, the message says what was
committed, as does an issue whose --out cannot then be written; a 5 stays
5, and such a write whose standard error cannot be written either is 5);
4 (verify-challenge) every given check passed, but the replacement is not
confirmed; 5 the outcome of a write (bootstrap, issue-challenge, restore,
a remote decision, a remote trust source, trust keyset, keyset version,
policy, egress
allowlist, role binding, principal binding or service grant write, an
operator disable or a credential revocation, an enrollment or
a credential add, an issuer key write, a
resource server, tenant assignment, action, checker, tenant, principal
or service write)
is unknown: do not repeat a bootstrap, a restore or a remote write,
reconcile first as the message says; an issue-challenge cannot be
reconciled: issue again;
6 nothing was changed: the request was not sent (a remote decision: the
decision was not sent; a remote trust source, trust keyset, keyset
version, policy,
egress allowlist, role binding or principal binding write, an operator
disable or a credential revocation, an enrollment or a credential add,
an issuer key write, a
resource server, tenant assignment, action, checker, tenant, principal
or service write: the write was not sent; a service grant write: the
same), or the reply of
preview, status, remote status or a remote read cannot be believed; the
same command may be run again.
For keygen, 5 means that both files are complete, but neither standard
output nor standard error can be written.
"
);

/// A command and its flags.
pub enum Command {
    /// `--help`, `-h` or `help` alone, or `--help` or `-h` where a flag of
    /// a command is expected.
    Help,
    /// `verify-challenge`.
    VerifyChallenge(VerifyChallenge),
    /// `sign`.
    Sign(Sign),
    /// `keygen`.
    Keygen(Keygen),
    /// `verify-response`.
    VerifyResponse(VerifyResponse),
    /// `bootstrap` (its flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    Bootstrap(Bootstrap),
    /// `issue-challenge` (its flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    IssueChallenge(IssueChallenge),
    /// `preview` (its flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    Preview(Preview),
    /// `restore` (its flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    Restore(Restore),
    /// `status` (its flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    Status(Status),
    /// `remote status` (its flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteStatus(RemoteStatus),
    /// `remote operations list` or `get`, `remote trust-sources list` or
    /// `get` (their flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteRead(RemoteRead),
    /// `remote operations approve`, `cancel` or `reject` (their flags are
    /// read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteDecide(RemoteDecide),
    /// `remote trust-sources create`, `update` or `disable` (their flags
    /// are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteSourceWrite(RemoteSourceWrite),
    /// `remote keyset-versions create`, `enable` or `disable` (their flags
    /// are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteKeysetWrite(RemoteKeysetWrite),
    /// `remote instance-security-policy update` (its flags are read on
    /// Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemotePolicyWrite(RemotePolicyWrite),
    /// `remote egress-allowlist create`, `enable` or `disable` (their flags
    /// are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteEgressWrite(RemoteEgressWrite),
    /// `remote operator-roles create`, `enable` or `disable` (their flags
    /// are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteRoleWrite(RemoteRoleWrite),
    /// `remote operators disable` or `remote credentials revoke` (their
    /// flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteOperatorWrite(RemoteOperatorWrite),
    /// `remote operators enroll` or `remote credentials add` (their flags
    /// are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteEnrollWrite(RemoteEnrollWrite),
    /// `remote resource-servers create`, `update` or `disable` (their flags
    /// are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteServerWrite(RemoteServerWrite),
    /// `remote tenant-assignments create`, `update` or `disable` (their
    /// flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteAssignmentWrite(RemoteAssignmentWrite),
    /// `remote actions create` or `update` (their flags are read on Unix
    /// only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteActionWrite(RemoteActionWrite),
    /// `remote checkers create`, `update`, `tenants add` or `tenants
    /// remove` (their flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteCheckerWrite(RemoteCheckerWrite),
    /// `remote tenants create`, `update` or `disable` (their flags are read
    /// on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteTenantWrite(RemoteTenantWrite),
    /// `remote principals create`, `update` or `disable` (their flags are
    /// read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemotePrincipalWrite(RemotePrincipalWrite),
    /// `remote services create`, `update`, `disable`, `audiences add` or
    /// `audiences remove` (their flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteServiceWrite(RemoteServiceWrite),
    /// `remote bindings create`, `update`, `disable` or `delete` (their
    /// flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteBindingWrite(RemoteBindingWrite),
    /// `remote grants create`, `update`, `disable` or `delete`, or `remote
    /// grants bindings` or `audiences` `add` or `remove` (their flags are
    /// read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteGrantWrite(RemoteGrantWrite),
    /// `remote keysets create` or `update` (their flags are read on Unix
    /// only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteKeysetParentWrite(RemoteKeysetParentWrite),
    /// `remote issuer-keys enroll`, `promote`, `retire` or `disable` (their
    /// flags are read on Unix only).
    #[cfg_attr(not(unix), allow(dead_code))]
    RemoteIssuerKeyWrite(RemoteIssuerKeyWrite),
}

/// A recovery public key as the command line gives it: its HEX (Ed25519,
/// only where the `ed25519-recovery` switch is on) or the path of a public
/// key file (`skyoauth-recovery-public-key-v1 mldsa87+p384`), which the
/// command reads (`input::recovery_key`). The key is boxed: a
/// `RecoveryPublicKey` holds room for a pair's encoding.
pub enum KeyInput {
    #[cfg(feature = "ed25519-recovery")]
    Hex(Box<RecoveryPublicKey>),
    File(PathBuf),
}

/// The signing key of `sign`: a seed file (Ed25519, only where the switch
/// is on) or a key file (the pair), each read by the command.
pub enum SignerFile {
    #[cfg(feature = "ed25519-recovery")]
    Seed(PathBuf),
    Pair(PathBuf),
}

/// The flags of `verify-challenge`.
pub struct VerifyChallenge {
    pub challenge: PathBuf,
    pub instance_id: String,
    pub epoch: i64,
    pub replacement_identity: Option<String>,
    pub trust_anchor: Option<String>,
    /// `--new-recovery-key` or `--new-recovery-key-file`, at most one.
    pub new_recovery_key: Option<KeyInput>,
    pub now: Option<i64>,
}

/// The flags of `sign`: those of `verify-challenge`, the replacement's
/// three values required, the signing key and the output file (required:
/// the response is never written to standard output, where a closed or
/// redirected descriptor would lose it or bypass the new file's checks).
pub struct Sign {
    pub challenge: PathBuf,
    /// `--seed-file` or `--key-file`, exactly one.
    pub signer_file: SignerFile,
    pub instance_id: String,
    pub epoch: i64,
    pub replacement_identity: String,
    pub trust_anchor: String,
    /// `--new-recovery-key` or `--new-recovery-key-file`, exactly one.
    pub new_recovery_key: KeyInput,
    pub now: Option<i64>,
    pub out: PathBuf,
}

/// The flags of `keygen`.
pub struct Keygen {
    /// `--out`: the key file, secret.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub out: PathBuf,
    /// `--public-out`: the public key file.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub public_out: PathBuf,
}

/// The flags of `verify-response`.
pub struct VerifyResponse {
    pub challenge: PathBuf,
    pub response: PathBuf,
    /// `--key` or `--recovery-key-file`, exactly one.
    pub key: KeyInput,
}

/// Whom the client trusts with the directories on the way to the socket
/// (`--trust-ancestors`; the library's `AncestorTrust`, which is Unix
/// only).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrustAncestors {
    /// `service-or-root`, the default.
    ServiceOrRoot,
    /// `root-only`.
    RootOnly,
}

/// The socket flags of every online command (unread off Unix, where the
/// command ends once they are parsed).
#[cfg_attr(not(unix), allow(dead_code))]
pub struct SocketFlags {
    /// `--socket`, default [`DEFAULT_SOCKET`].
    pub socket: PathBuf,
    /// `--service-uid`, required: the socket's expected owner.
    pub service_uid: u32,
    /// `--trust-ancestors`, default `service-or-root`.
    pub trust_ancestors: TrustAncestors,
    /// `--total-wait`, whole seconds over zero, default 100: the total
    /// limit of each request, not of the command.
    pub total_wait: Duration,
    /// `--idle-wait`, whole seconds over zero, default 10, of each request.
    pub idle_wait: Duration,
}

/// The flags of `bootstrap`: the four values of its request, each given
/// (the instance ID too, the one `status` prints before the bootstrap:
/// never generated, so a rerun with the same flags is the same request,
/// which `status --reconcile bootstrap` compares).
#[cfg_attr(not(unix), allow(dead_code))]
pub struct Bootstrap {
    pub socket: SocketFlags,
    pub instance_id: String,
    pub credential_spki: PathBuf,
    pub trust_anchor: String,
    /// `--recovery-key` or `--recovery-key-file`, exactly one.
    pub recovery_key: KeyInput,
}

/// The flags of `issue-challenge`: the three values of its request and the
/// output file (required: the challenge artifact is written to a new file
/// only).
#[cfg_attr(not(unix), allow(dead_code))]
pub struct IssueChallenge {
    pub socket: SocketFlags,
    pub credential_spki: PathBuf,
    pub trust_anchor: String,
    /// `--new-recovery-key` or `--new-recovery-key-file`, exactly one.
    pub new_recovery_key: KeyInput,
    pub out: PathBuf,
}

/// The flags of `preview`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct Preview {
    pub socket: SocketFlags,
    pub response: PathBuf,
}

/// The flags of `restore`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct Restore {
    pub socket: SocketFlags,
    pub response: PathBuf,
}

/// The artifact that names an operation for `status`: `--challenge` or
/// `--response`, its operation ID read from it.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum OperationArtifact {
    Challenge(PathBuf),
    Response(PathBuf),
}

/// What `status` asks.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum StatusQuery {
    /// `status`, with an operation, a key, both or neither.
    Read {
        operation: Option<OperationArtifact>,
        credential_spki: Option<PathBuf>,
    },
    /// `status --reconcile restore`: the operation alone.
    ReconcileRestore(OperationArtifact),
    /// `status --reconcile bootstrap`: the bootstrap's four values.
    ReconcileBootstrap {
        instance_id: String,
        credential_spki: PathBuf,
        trust_anchor: String,
        recovery_key: KeyInput,
    },
}

/// The flags of `status`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct Status {
    pub socket: SocketFlags,
    pub query: StatusQuery,
}

/// The connection flags of every remote command (CONN), unread off Unix,
/// where the command ends once they are parsed.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct Conn {
    /// `--endpoint HOST:PORT`, required.
    pub endpoint: Endpoint,
    /// `--server-name`, the endpoint's host when not given.
    pub server_name: ServerName,
    /// `--instance-id`, required.
    pub instance_id: InstanceId,
    /// `--ca`, required: the PEM certificates that anchor the server's
    /// chain.
    pub ca: PathBuf,
    /// `--cert`, required: the client's PEM certificate chain.
    pub cert: PathBuf,
    /// What holds the client's key (`--key-source`): `--key`'s file, or a
    /// PKCS#11 token.
    pub key: KeySource,
    /// `--total-wait`, whole seconds from the command class's minimum (51
    /// for a read) to `MAX_WAIT`, default 300: the whole command's
    /// deadline.
    pub total_wait: Duration,
    /// `--idle-wait`, whole seconds from the command class's minimum (51
    /// for a read) to `MAX_WAIT`, default the command class's (60 for a
    /// read).
    pub idle_wait: Duration,
    /// `--json`.
    pub json: bool,
    /// `--verbose`.
    pub verbose: bool,
    /// `--dry-run`, which only a write that has a dry run takes (every
    /// remote write but a decision): send the write's dry run instead,
    /// which changes nothing (public-api API-164).
    pub dry_run: bool,
}

/// What holds the client's key (`--key-source`, S9c;
/// docs/proposals/operator-cli-pkcs11.md). No file is read by the parse.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub enum KeySource {
    /// `--key-source file`, the default: `--key`, required, the client's
    /// PKCS#8 PEM private key file.
    File(PathBuf),
    /// `--key-source pkcs11`: the key of a PKCS#11 token, `--key` refused.
    Pkcs11(Pkcs11Flags),
}

/// The flags of `--key-source pkcs11`, each required.
#[cfg_attr(not(unix), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub struct Pkcs11Flags {
    /// `--pkcs11-module`: the module, an absolute path, never searched for.
    pub module: PathBuf,
    /// `--pkcs11-token`: the token's label, 1 to 32 bytes.
    pub token: String,
    /// `--pkcs11-object`: the label of the key objects.
    pub object: String,
    /// `--pkcs11-pin-file`: the user PIN's file.
    pub pin_file: PathBuf,
}

/// The flags of `remote status`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteStatus {
    pub conn: Conn,
}

/// The flags of a remote read.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteRead {
    pub conn: Conn,
    pub read: Read,
}

/// What a remote read asks for, each ID a path value.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum Read {
    /// `remote operations list`: the instance's operations, or with
    /// `--tenant` the tenant's, the page after `--after`.
    Operations {
        tenant: Option<PathValue>,
        after: Option<PathValue>,
    },
    /// `remote operations get`: `--operation`, of the instance or of
    /// `--tenant`.
    Operation {
        tenant: Option<PathValue>,
        operation: PathValue,
    },
    /// `remote trust-sources list`: `--tenant`'s trust sources, the page
    /// after `--after`.
    TrustSources {
        tenant: PathValue,
        after: Option<PathValue>,
    },
    /// `remote trust-sources get`: `--source` of `--tenant`.
    TrustSource {
        tenant: PathValue,
        source: PathValue,
    },
    /// `remote keyset-versions list`: the versions of `--keyset` of
    /// `--tenant`, the page after `--after`.
    KeysetVersions {
        tenant: PathValue,
        keyset: PathValue,
        after: Option<PathValue>,
    },
    /// `remote keyset-versions get`: `--version` of `--keyset` of
    /// `--tenant`.
    KeysetVersion {
        tenant: PathValue,
        keyset: PathValue,
        version: PathValue,
    },
    /// `remote instance-security-policy get`: the instance's policy.
    Policy,
    /// `remote egress-allowlist list`: the instance's egress allowlist
    /// entries, or with `--tenant` the tenant's view of them, the page
    /// after `--after`.
    EgressEntries {
        tenant: Option<PathValue>,
        after: Option<PathValue>,
    },
    /// `remote egress-allowlist get`: the entry `--entry`.
    EgressEntry { entry: PathValue },
    /// `remote operators list`: the instance's operators, the page after
    /// `--after`.
    Operators { after: Option<PathValue> },
    /// `remote operators get`: the operator `--operator`.
    Operator { operator: PathValue },
    /// `remote credentials list`: the credentials of `--operator`, the
    /// page after `--after`.
    Credentials {
        operator: PathValue,
        after: Option<PathValue>,
    },
    /// `remote credentials get`: `--credential` of `--operator`.
    Credential {
        operator: PathValue,
        credential: PathValue,
    },
    /// `remote operator-roles list`: the role bindings, the page after
    /// `--after`.
    OperatorRoles { after: Option<PathValue> },
    /// `remote operator-roles get`: the role binding `--binding`.
    OperatorRole { binding: PathValue },
    /// `remote resource-servers list`: the resource servers, the page
    /// after `--after`.
    ResourceServers { after: Option<PathValue> },
    /// `remote resource-servers get`: the resource server
    /// `--resource-server`.
    ResourceServer { server: PathValue },
    /// `remote tenant-assignments list`: the tenant assignments of
    /// `--resource-server`, the page after `--after`.
    TenantAssignments {
        server: PathValue,
        after: Option<PathValue>,
    },
    /// `remote tenant-assignments get`: `--assignment` of
    /// `--resource-server`.
    TenantAssignment {
        server: PathValue,
        assignment: PathValue,
    },
    /// `remote actions list`: the actions of `--resource-server`, the page
    /// after `--after`.
    Actions {
        server: PathValue,
        after: Option<PathValue>,
    },
    /// `remote actions get`: `--action` of `--resource-server`.
    Action {
        server: PathValue,
        action: PathValue,
    },
    /// `remote checkers list`: the checker identities of
    /// `--resource-server`, the page after `--after`.
    Checkers {
        server: PathValue,
        after: Option<PathValue>,
    },
    /// `remote checkers get`: `--checker` of `--resource-server`.
    Checker {
        server: PathValue,
        checker: PathValue,
    },
    /// `remote tenants list`: the instance's tenants, the page after
    /// `--after`.
    Tenants { after: Option<PathValue> },
    /// `remote tenants get`: `--tenant`.
    Tenant { tenant: PathValue },
    /// `remote principals list`: the workload and service principals of
    /// `--tenant`, the page after `--after`.
    Principals {
        tenant: PathValue,
        after: Option<PathValue>,
    },
    /// `remote principals get`: `--principal` of `--tenant`.
    Principal {
        tenant: PathValue,
        principal: PathValue,
    },
    /// `remote services list`: the service identities of `--tenant`, the
    /// page after `--after`.
    Services {
        tenant: PathValue,
        after: Option<PathValue>,
    },
    /// `remote services get`: `--service` of `--tenant`.
    Service {
        tenant: PathValue,
        service: PathValue,
    },
    /// `remote bindings list`: the principal bindings of `--tenant`, the
    /// page after `--after`.
    Bindings {
        tenant: PathValue,
        after: Option<PathValue>,
    },
    /// `remote bindings get`: `--binding` of `--tenant`.
    Binding {
        tenant: PathValue,
        binding: PathValue,
    },
    /// `remote grants list`: the service grants of `--tenant`, the page
    /// after `--after`.
    Grants {
        tenant: PathValue,
        after: Option<PathValue>,
    },
    /// `remote grants get`: `--grant` of `--tenant`.
    Grant { tenant: PathValue, grant: PathValue },
    /// `remote keysets list`: the trust keysets of `--tenant`, the page
    /// after `--after`.
    Keysets {
        tenant: PathValue,
        after: Option<PathValue>,
    },
    /// `remote keysets get`: `--keyset` of `--tenant`.
    Keyset {
        tenant: PathValue,
        keyset: PathValue,
    },
    /// `remote issuer-keys list`: the instance's issuer keys, the page
    /// after `--after`.
    IssuerKeys { after: Option<PathValue> },
    /// `remote issuer-keys get`: `--kid`.
    IssuerKey { kid: PathValue },
}

impl Read {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Operations { .. } => "remote operations list",
            Self::Operation { .. } => "remote operations get",
            Self::TrustSources { .. } => "remote trust-sources list",
            Self::TrustSource { .. } => "remote trust-sources get",
            Self::KeysetVersions { .. } => "remote keyset-versions list",
            Self::KeysetVersion { .. } => "remote keyset-versions get",
            Self::Policy => "remote instance-security-policy get",
            Self::EgressEntries { .. } => "remote egress-allowlist list",
            Self::EgressEntry { .. } => "remote egress-allowlist get",
            Self::Operators { .. } => "remote operators list",
            Self::Operator { .. } => "remote operators get",
            Self::Credentials { .. } => "remote credentials list",
            Self::Credential { .. } => "remote credentials get",
            Self::OperatorRoles { .. } => "remote operator-roles list",
            Self::OperatorRole { .. } => "remote operator-roles get",
            Self::ResourceServers { .. } => "remote resource-servers list",
            Self::ResourceServer { .. } => "remote resource-servers get",
            Self::TenantAssignments { .. } => "remote tenant-assignments list",
            Self::TenantAssignment { .. } => "remote tenant-assignments get",
            Self::Actions { .. } => "remote actions list",
            Self::Action { .. } => "remote actions get",
            Self::Checkers { .. } => "remote checkers list",
            Self::Checker { .. } => "remote checkers get",
            Self::Tenants { .. } => "remote tenants list",
            Self::Tenant { .. } => "remote tenants get",
            Self::Principals { .. } => "remote principals list",
            Self::Principal { .. } => "remote principals get",
            Self::Services { .. } => "remote services list",
            Self::Service { .. } => "remote services get",
            Self::Bindings { .. } => "remote bindings list",
            Self::Binding { .. } => "remote bindings get",
            Self::Grants { .. } => "remote grants list",
            Self::Grant { .. } => "remote grants get",
            Self::Keysets { .. } => "remote keysets list",
            Self::Keyset { .. } => "remote keysets get",
            Self::IssuerKeys { .. } => "remote issuer-keys list",
            Self::IssuerKey { .. } => "remote issuer-keys get",
        }
    }
}

/// The flags of `remote operations approve`, `cancel` or `reject`: a
/// decision on the pending operation `--operation`, of the instance or of
/// `--tenant`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteDecide {
    pub conn: Conn,
    pub tenant: Option<PathValue>,
    pub operation: PathValue,
    pub decide: Decide,
}

/// Which decision, with what an approve echoes.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum Decide {
    /// `approve`: `--request-digest` and `--expected-revision`.
    Approve {
        request_digest: RequestDigest,
        expected_revision: ExpectedRevision,
    },
    /// `cancel`.
    Cancel,
    /// `reject`.
    Reject,
}

impl Decide {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Approve { .. } => "remote operations approve",
            Self::Cancel => "remote operations cancel",
            Self::Reject => "remote operations reject",
        }
    }
}

/// The flags of `remote trust-sources create`, `update` or `disable`: a
/// write of a trust source of `--tenant`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteSourceWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    pub write: SourceWriteFlags,
}

/// Which trust source write, with its flags. The `--body` file is read by
/// the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum SourceWriteFlags {
    /// `create`: `--body`, `--acknowledge-widening`.
    Create {
        body: PathBuf,
        acknowledge_widening: bool,
    },
    /// `update`: `--source`, `--body`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Update {
        source: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `disable`: `--source`, `--expected-revision`.
    Disable {
        source: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl SourceWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote trust-sources create",
            Self::Update { .. } => "remote trust-sources update",
            Self::Disable { .. } => "remote trust-sources disable",
        }
    }
}

/// The flags of `remote keyset-versions create`, `enable` or `disable`: a
/// write of a version of `--keyset` of `--tenant`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteKeysetWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    pub keyset: PathValue,
    pub write: KeysetWriteFlags,
}

/// Which keyset version write, with its flags. The `--body` file is read
/// by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum KeysetWriteFlags {
    /// `create`: `--body`, `--acknowledge-widening`.
    Create {
        body: PathBuf,
        acknowledge_widening: bool,
    },
    /// `enable`: `--version`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Enable {
        version: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `disable`: `--version`, `--expected-revision`.
    Disable {
        version: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl KeysetWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote keyset-versions create",
            Self::Enable { .. } => "remote keyset-versions enable",
            Self::Disable { .. } => "remote keyset-versions disable",
        }
    }
}

/// The flags of `remote instance-security-policy update`: the policy's
/// `widening_second_approver` set to `--widening-second-approver` from
/// `--expected-revision`, acknowledged for `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemotePolicyWrite {
    pub conn: Conn,
    pub widening_second_approver: bool,
    pub expected_revision: ExpectedRevision,
    pub acknowledge_widening: bool,
}

impl RemotePolicyWrite {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const NAME: &'static str = "remote instance-security-policy update";
}

/// The flags of `remote egress-allowlist create`, `enable` or `disable`: a
/// write of the instance's egress allowlist (no `--tenant`).
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteEgressWrite {
    pub conn: Conn,
    pub write: EgressWriteFlags,
}

/// Which egress allowlist write, with its flags.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum EgressWriteFlags {
    /// `create`: `--purpose`, `--exact-destination` (any UTF-8 text, the
    /// service's to check), `--status` (`enabled`), `--acknowledge-widening`.
    Create {
        purpose: EgressPurpose,
        exact_destination: String,
        enabled: bool,
        acknowledge_widening: bool,
    },
    /// `enable`: `--entry`, `--expected-revision`, `--acknowledge-widening`.
    Enable {
        entry: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `disable`: `--entry`, `--expected-revision`.
    Disable {
        entry: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl EgressWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote egress-allowlist create",
            Self::Enable { .. } => "remote egress-allowlist enable",
            Self::Disable { .. } => "remote egress-allowlist disable",
        }
    }
}

/// The flags of `remote operator-roles create`, `enable` or `disable`: a
/// write of a role binding, a row of the instance's whatever its scope.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteRoleWrite {
    pub conn: Conn,
    pub write: RoleWriteFlags,
}

/// Which role binding write, with its flags.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum RoleWriteFlags {
    /// `create`: `--operator`, `--role`, `--tenant` (the binding's scope,
    /// `None` for the instance's), `--acknowledge-widening`.
    Create {
        operator: PathValue,
        role: OperatorRole,
        tenant: Option<PathValue>,
        acknowledge_widening: bool,
    },
    /// `enable`: `--binding`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Enable {
        binding: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `disable`: `--binding`, `--expected-revision`.
    Disable {
        binding: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl RoleWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote operator-roles create",
            Self::Enable { .. } => "remote operator-roles enable",
            Self::Disable { .. } => "remote operator-roles disable",
        }
    }
}

/// The flags of `remote operators disable` or `remote credentials revoke`:
/// a narrowing of an operator's row, the instance's.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteOperatorWrite {
    pub conn: Conn,
    pub write: OperatorWriteFlags,
}

/// Which narrowing, with its flags.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum OperatorWriteFlags {
    /// `remote operators disable`: `--operator`.
    Disable { operator: PathValue },
    /// `remote credentials revoke`: `--operator`, `--credential`.
    Revoke {
        operator: PathValue,
        credential: PathValue,
    },
}

impl OperatorWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Disable { .. } => "remote operators disable",
            Self::Revoke { .. } => "remote credentials revoke",
        }
    }
}

/// The flags of `remote operators enroll` or `remote credentials add`: a
/// widening write of an operator's key, the instance's.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteEnrollWrite {
    pub conn: Conn,
    /// `--operator` of an add, `None` for an enrollment.
    pub operator: Option<PathValue>,
    /// `--public-key`, read by the command.
    pub public_key: PathBuf,
    pub trust_anchor_ref: TrustAnchorRef,
    pub acknowledge_widening: bool,
}

impl RemoteEnrollWrite {
    /// The command, as messages name it.
    pub const fn name(&self) -> &'static str {
        if self.operator.is_some() {
            "remote credentials add"
        } else {
            "remote operators enroll"
        }
    }
}

/// The flags of `remote resource-servers create`, `update` or `disable`: a
/// write of a resource server, the instance's (no `--tenant`). None is
/// gated, so none takes `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteServerWrite {
    pub conn: Conn,
    pub write: ServerWriteFlags,
}

/// Which resource server write, with its flags. The `--body` file is read
/// by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum ServerWriteFlags {
    /// `create`: `--body`.
    Create { body: PathBuf },
    /// `update`: `--resource-server`, `--body`, `--expected-revision`.
    Update {
        server: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
    },
    /// `disable`: `--resource-server`, `--expected-revision`.
    Disable {
        server: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl ServerWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote resource-servers create",
            Self::Update { .. } => "remote resource-servers update",
            Self::Disable { .. } => "remote resource-servers disable",
        }
    }
}

/// The flags of `remote tenant-assignments create`, `update` or `disable`:
/// a write of a tenant assignment of `--resource-server` (a create's tenant
/// a member of its body, not a flag). None is gated, so none takes
/// `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteAssignmentWrite {
    pub conn: Conn,
    pub server: PathValue,
    pub write: AssignmentWriteFlags,
}

/// Which tenant assignment write, with its flags beside
/// `--resource-server`. The `--body` file is read by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum AssignmentWriteFlags {
    /// `create`: `--body`.
    Create { body: PathBuf },
    /// `update`: `--assignment`, `--body`, `--expected-revision`.
    Update {
        assignment: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
    },
    /// `disable`: `--assignment`, `--expected-revision`.
    Disable {
        assignment: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl AssignmentWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote tenant-assignments create",
            Self::Update { .. } => "remote tenant-assignments update",
            Self::Disable { .. } => "remote tenant-assignments disable",
        }
    }
}

/// The flags of `remote actions create` or `update`: a write of an action
/// of `--resource-server` (a create's `action_name` a member of its body,
/// not a flag). Neither is gated, so neither takes
/// `--acknowledge-widening`; there is no disable (the service has no short
/// disable of an action: an update's body sets the status).
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteActionWrite {
    pub conn: Conn,
    pub server: PathValue,
    pub write: ActionWriteFlags,
}

/// Which action write, with its flags beside `--resource-server`. The
/// `--body` file is read by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum ActionWriteFlags {
    /// `create`: `--body`.
    Create { body: PathBuf },
    /// `update`: `--action`, `--body`, `--expected-revision`.
    Update {
        action: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
    },
}

impl ActionWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote actions create",
            Self::Update { .. } => "remote actions update",
        }
    }
}

/// The flags of `remote checkers create`, `update`, `tenants add` or
/// `tenants remove`: a write of a checker identity of `--resource-server`.
/// None is gated, so none takes `--acknowledge-widening`; there is no
/// disable (the service has no short disable of a checker: an update sets
/// the status).
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteCheckerWrite {
    pub conn: Conn,
    pub server: PathValue,
    pub write: CheckerWriteFlags,
}

/// Which checker write, with its flags beside `--resource-server`. The
/// `--public-key` file is read by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum CheckerWriteFlags {
    /// `create`: `--public-key`, `--status` (`enabled`: true).
    Create { public_key: PathBuf, enabled: bool },
    /// `update`: `--checker`, `--public-key` (none: the stored key kept),
    /// `--status`, `--expected-revision`.
    Update {
        checker: PathValue,
        public_key: Option<PathBuf>,
        enabled: bool,
        expected_revision: ExpectedRevision,
    },
    /// `tenants add` (`added`) or `tenants remove`: `--checker`,
    /// `--tenant`, `--expected-revision`.
    Tenant {
        checker: PathValue,
        tenant: PathValue,
        added: bool,
        expected_revision: ExpectedRevision,
    },
}

impl CheckerWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote checkers create",
            Self::Update { .. } => "remote checkers update",
            Self::Tenant { added: true, .. } => "remote checkers tenants add",
            Self::Tenant { added: false, .. } => "remote checkers tenants remove",
        }
    }
}

/// The flags of `remote tenants create`, `update` or `disable`: a write of
/// one of the instance's tenants. None is gated, so none takes
/// `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteTenantWrite {
    pub conn: Conn,
    pub write: TenantWriteFlags,
}

/// Which tenant write, with its flags.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum TenantWriteFlags {
    /// `create`: `--name`, `--status` (`enabled`: true).
    Create { name: String, enabled: bool },
    /// `update`: `--tenant`, `--name`, `--status`, `--expected-revision`
    /// (the service's full replace).
    Update {
        tenant: PathValue,
        name: String,
        enabled: bool,
        expected_revision: ExpectedRevision,
    },
    /// `disable`: `--tenant`, `--expected-revision` (the service's short
    /// disable).
    Disable {
        tenant: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl TenantWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote tenants create",
            Self::Update { .. } => "remote tenants update",
            Self::Disable { .. } => "remote tenants disable",
        }
    }
}

/// The flags of `remote principals create`, `update` or `disable`: a write
/// of one of the principals of `--tenant`. None is gated, so none takes
/// `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemotePrincipalWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    pub write: PrincipalWriteFlags,
}

/// Which principal write, with its flags.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum PrincipalWriteFlags {
    /// `create`: `--name`, `--status` (`enabled`: true); a workload
    /// principal.
    Create { name: PrincipalName, enabled: bool },
    /// `update`: `--principal`, `--name`, `--status`,
    /// `--expected-revision` (the service's full replace).
    Update {
        principal: PathValue,
        name: PrincipalName,
        enabled: bool,
        expected_revision: ExpectedRevision,
    },
    /// `disable`: `--principal`, `--expected-revision` (the service's
    /// short disable).
    Disable {
        principal: PathValue,
        expected_revision: ExpectedRevision,
    },
}

impl PrincipalWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote principals create",
            Self::Update { .. } => "remote principals update",
            Self::Disable { .. } => "remote principals disable",
        }
    }
}

/// The flags of `remote services create`, `update`, `disable`, `audiences
/// add` or `audiences remove`: a write of one of the service identities of
/// `--tenant`. None is gated, so none takes `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteServiceWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    pub write: ServiceWriteFlags,
}

/// Which service identity write, with its flags beside `--tenant`. The
/// `--body` file is read by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum ServiceWriteFlags {
    /// `create`: `--body`.
    Create { body: PathBuf },
    /// `update`: `--service`, `--body`, `--expected-revision`.
    Update {
        service: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
    },
    /// `disable`: `--service`, `--expected-revision` (the service's short
    /// disable).
    Disable {
        service: PathValue,
        expected_revision: ExpectedRevision,
    },
    /// `audiences add` (`added`) or `audiences remove`: `--service`,
    /// `--resource-server`, `--expected-revision`.
    Audience {
        service: PathValue,
        server: PathValue,
        added: bool,
        expected_revision: ExpectedRevision,
    },
}

impl ServiceWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote services create",
            Self::Update { .. } => "remote services update",
            Self::Disable { .. } => "remote services disable",
            Self::Audience { added: true, .. } => "remote services audiences add",
            Self::Audience { added: false, .. } => "remote services audiences remove",
        }
    }
}

/// The flags of `remote bindings create`, `update`, `disable` or `delete`:
/// a write of one of the principal bindings of `--tenant`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteBindingWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    pub write: BindingWriteFlags,
}

/// Which principal binding write, with its flags beside `--tenant`. The
/// `--body` file is read by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum BindingWriteFlags {
    /// `create`: `--body`, `--acknowledge-widening`.
    Create {
        body: PathBuf,
        acknowledge_widening: bool,
    },
    /// `update`: `--binding`, `--body`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Update {
        binding: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `disable`: `--binding`, `--expected-revision` (the service's short
    /// disable, never gated).
    Disable {
        binding: PathValue,
        expected_revision: ExpectedRevision,
    },
    /// `delete`: `--binding`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Delete {
        binding: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
}

impl BindingWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote bindings create",
            Self::Update { .. } => "remote bindings update",
            Self::Disable { .. } => "remote bindings disable",
            Self::Delete { .. } => "remote bindings delete",
        }
    }
}

/// The flags of `remote grants create`, `update`, `disable` or `delete`,
/// or `remote grants bindings` or `audiences` `add` or `remove`: a write of
/// one of the service grants of `--tenant`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteGrantWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    pub write: GrantWriteFlags,
}

/// Which service grant write, with its flags beside `--tenant`. The
/// `--body` file is read by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum GrantWriteFlags {
    /// `create`: `--body`, `--acknowledge-widening`.
    Create {
        body: PathBuf,
        acknowledge_widening: bool,
    },
    /// `update`: `--grant`, `--body`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Update {
        grant: PathValue,
        body: PathBuf,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `disable`: `--grant`, `--expected-revision` (the service's short
    /// disable, never gated).
    Disable {
        grant: PathValue,
        expected_revision: ExpectedRevision,
    },
    /// `delete`: `--grant`, `--expected-revision`,
    /// `--acknowledge-widening`.
    Delete {
        grant: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `bindings add` or `audiences add`: `--grant`, `--binding` or
    /// `--resource-server` (`member`), `--expected-revision`,
    /// `--acknowledge-widening`.
    Add {
        grant: PathValue,
        list: GrantList,
        member: PathValue,
        expected_revision: ExpectedRevision,
        acknowledge_widening: bool,
    },
    /// `bindings remove` or `audiences remove`: `--grant`, `--binding` or
    /// `--resource-server` (`member`), `--expected-revision` (never gated).
    Remove {
        grant: PathValue,
        list: GrantList,
        member: PathValue,
        expected_revision: ExpectedRevision,
    },
}

/// Which list of a service grant a list-set write changes.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub enum GrantList {
    /// `bindings`: its allowed principal bindings, by `--binding`.
    Bindings,
    /// `audiences`: its resource servers, by `--resource-server`.
    Audiences,
}

impl GrantWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Create { .. } => "remote grants create",
            Self::Update { .. } => "remote grants update",
            Self::Disable { .. } => "remote grants disable",
            Self::Delete { .. } => "remote grants delete",
            Self::Add {
                list: GrantList::Bindings,
                ..
            } => "remote grants bindings add",
            Self::Add {
                list: GrantList::Audiences,
                ..
            } => "remote grants audiences add",
            Self::Remove {
                list: GrantList::Bindings,
                ..
            } => "remote grants bindings remove",
            Self::Remove {
                list: GrantList::Audiences,
                ..
            } => "remote grants audiences remove",
        }
    }
}

/// The flags of `remote keysets create` or `update`: a write of one of the
/// trust keysets of `--tenant`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteKeysetParentWrite {
    pub conn: Conn,
    pub tenant: PathValue,
    /// The keyset's `--name`, one the column stores.
    pub name: KeysetName,
    /// `--status`: `enabled` (true) or `disabled`.
    pub enabled: bool,
    /// `--keyset` and `--expected-revision` of an update; `None` for a
    /// create.
    pub keyset: Option<(PathValue, ExpectedRevision)>,
    /// `--acknowledge-widening`.
    pub acknowledge_widening: bool,
}

impl RemoteKeysetParentWrite {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        if self.keyset.is_some() {
            "remote keysets update"
        } else {
            "remote keysets create"
        }
    }
}

/// The flags of `remote issuer-keys enroll`, `promote`, `retire` or
/// `disable`: a write of one of the instance's issuer keys (no `--tenant`).
/// None is gated, so none takes `--acknowledge-widening`.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct RemoteIssuerKeyWrite {
    pub conn: Conn,
    pub write: IssuerKeyWriteFlags,
}

/// Which issuer key write, with its flags. The `--public-key` file is read
/// by the command, not here.
#[cfg_attr(not(unix), allow(dead_code))]
pub enum IssuerKeyWriteFlags {
    /// `enroll`: `--algorithm`, `--public-key`, `--signing-key-reference`
    /// and, optionally, `--valid-until` (whole microseconds since the Unix
    /// epoch, its range the service's to check).
    Enroll {
        algorithm: IssuerAlgorithm,
        public_key: PathBuf,
        reference: KeyReference,
        valid_until: Option<i64>,
    },
    /// `promote`, `retire` or `disable` (`change`): `--kid`,
    /// `--expected-revision`.
    Change {
        change: IssuerKeyChange,
        kid: PathValue,
        expected_revision: ExpectedRevision,
    },
}

/// The change of an issuer key's state a `PATCH` sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
pub enum IssuerKeyChange {
    /// `promote`: the key becomes the active one, the active one retired.
    Promote,
    /// `retire`: a standby key is retired.
    Retire,
    /// `disable`: the key is disabled, whatever its state.
    Disable,
}

impl IssuerKeyWriteFlags {
    /// The command, as messages name it.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Enroll { .. } => "remote issuer-keys enroll",
            Self::Change {
                change: IssuerKeyChange::Promote,
                ..
            } => "remote issuer-keys promote",
            Self::Change {
                change: IssuerKeyChange::Retire,
                ..
            } => "remote issuer-keys retire",
            Self::Change {
                change: IssuerKeyChange::Disable,
                ..
            } => "remote issuer-keys disable",
        }
    }
}

impl Command {
    /// The name of an online command, which needs the Unix socket.
    #[cfg_attr(unix, allow(dead_code))]
    pub const fn online_name(&self) -> Option<&'static str> {
        match self {
            Self::Bootstrap(_) => Some(BOOTSTRAP),
            Self::IssueChallenge(_) => Some(ISSUE_CHALLENGE),
            Self::Preview(_) => Some(PREVIEW),
            Self::Restore(_) => Some(RESTORE),
            Self::Status(_) => Some(STATUS),
            Self::Help
            | Self::VerifyChallenge(_)
            | Self::Sign(_)
            | Self::VerifyResponse(_)
            | Self::Keygen(_)
            | Self::RemoteStatus(_)
            | Self::RemoteRead(_)
            | Self::RemoteDecide(_)
            | Self::RemoteSourceWrite(_)
            | Self::RemoteKeysetWrite(_)
            | Self::RemotePolicyWrite(_)
            | Self::RemoteEgressWrite(_)
            | Self::RemoteRoleWrite(_)
            | Self::RemoteOperatorWrite(_)
            | Self::RemoteEnrollWrite(_)
            | Self::RemoteServerWrite(_)
            | Self::RemoteAssignmentWrite(_)
            | Self::RemoteActionWrite(_)
            | Self::RemoteCheckerWrite(_)
            | Self::RemoteTenantWrite(_)
            | Self::RemotePrincipalWrite(_)
            | Self::RemoteServiceWrite(_)
            | Self::RemoteBindingWrite(_)
            | Self::RemoteGrantWrite(_)
            | Self::RemoteKeysetParentWrite(_)
            | Self::RemoteIssuerKeyWrite(_) => None,
        }
    }

    /// Whether the command is a remote write's dry run (`--dry-run`),
    /// which changes nothing: no output of it may say that it committed or
    /// queued anything.
    pub const fn is_dry_run(&self) -> bool {
        let conn = match self {
            Self::RemoteSourceWrite(flags) => &flags.conn,
            Self::RemoteKeysetWrite(flags) => &flags.conn,
            Self::RemotePolicyWrite(flags) => &flags.conn,
            Self::RemoteEgressWrite(flags) => &flags.conn,
            Self::RemoteRoleWrite(flags) => &flags.conn,
            Self::RemoteOperatorWrite(flags) => &flags.conn,
            Self::RemoteEnrollWrite(flags) => &flags.conn,
            Self::RemoteServerWrite(flags) => &flags.conn,
            Self::RemoteAssignmentWrite(flags) => &flags.conn,
            Self::RemoteActionWrite(flags) => &flags.conn,
            Self::RemoteCheckerWrite(flags) => &flags.conn,
            Self::RemoteTenantWrite(flags) => &flags.conn,
            Self::RemotePrincipalWrite(flags) => &flags.conn,
            Self::RemoteServiceWrite(flags) => &flags.conn,
            Self::RemoteBindingWrite(flags) => &flags.conn,
            Self::RemoteGrantWrite(flags) => &flags.conn,
            Self::RemoteKeysetParentWrite(flags) => &flags.conn,
            Self::RemoteIssuerKeyWrite(flags) => &flags.conn,
            Self::Help
            | Self::VerifyChallenge(_)
            | Self::Sign(_)
            | Self::Keygen(_)
            | Self::VerifyResponse(_)
            | Self::Bootstrap(_)
            | Self::IssueChallenge(_)
            | Self::Preview(_)
            | Self::Restore(_)
            | Self::Status(_)
            | Self::RemoteStatus(_)
            | Self::RemoteRead(_)
            | Self::RemoteDecide(_) => return false,
        };
        conn.dry_run
    }
}

const VERIFY_CHALLENGE: &str = "verify-challenge";
const VERIFY_RESPONSE: &str = "verify-response";
const SIGN: &str = "sign";
const KEYGEN: &str = "keygen";
const PUBLIC_OUT: &str = "--public-out";
const KEYGEN_FLAGS: &[&str] = &[OUT, PUBLIC_OUT];
const BOOTSTRAP: &str = "bootstrap";
const ISSUE_CHALLENGE: &str = "issue-challenge";
const PREVIEW: &str = "preview";
const RESTORE: &str = "restore";
const STATUS: &str = "status";
const REMOTE: &str = "remote";
/// `remote status`, as messages name it.
const REMOTE_STATUS: &str = "remote status";
const OPERATIONS: &str = "operations";
const TRUST_SOURCES: &str = "trust-sources";
const KEYSET_VERSIONS: &str = "keyset-versions";
const INSTANCE_SECURITY_POLICY: &str = "instance-security-policy";
const EGRESS_ALLOWLIST: &str = "egress-allowlist";
const OPERATORS: &str = "operators";
const CREDENTIALS: &str = "credentials";
const OPERATOR_ROLES: &str = "operator-roles";
const RESOURCE_SERVERS: &str = "resource-servers";
const TENANT_ASSIGNMENTS: &str = "tenant-assignments";
const ACTIONS: &str = "actions";
const CHECKERS: &str = "checkers";
/// `tenants`, the family of `remote tenants`, and the group of `remote
/// checkers tenants add` and `remove`.
const TENANTS: &str = "tenants";
const PRINCIPALS: &str = "principals";
const SERVICES: &str = "services";
/// `audiences`, the group of `remote services audiences add` and `remove`.
const AUDIENCES: &str = "audiences";
const BINDINGS: &str = "bindings";
const GRANTS: &str = "grants";
const KEYSETS: &str = "keysets";
const ISSUER_KEYS: &str = "issuer-keys";
const LIST: &str = "list";
const GET: &str = "get";
const APPROVE: &str = "approve";
const CANCEL: &str = "cancel";
const REJECT: &str = "reject";
const CREATE: &str = "create";
const UPDATE: &str = "update";
const ENABLE: &str = "enable";
const DISABLE: &str = "disable";
const REVOKE: &str = "revoke";
const ENROLL: &str = "enroll";
const ADD: &str = "add";
const REMOVE: &str = "remove";
const DELETE: &str = "delete";
const PROMOTE: &str = "promote";
const RETIRE: &str = "retire";

const CHALLENGE: &str = "--challenge";
const INSTANCE_ID: &str = "--instance-id";
const EPOCH: &str = "--epoch";
const REPLACEMENT_IDENTITY: &str = "--replacement-identity";
const TRUST_ANCHOR: &str = "--trust-anchor";
const NEW_RECOVERY_KEY: &str = "--new-recovery-key";
const NEW_RECOVERY_KEY_FILE: &str = "--new-recovery-key-file";
const KEY_FILE: &str = "--key-file";
const RECOVERY_KEY_FILE: &str = "--recovery-key-file";
const NOW: &str = "--now";
const RESPONSE: &str = "--response";
const KEY: &str = "--key";
const KEY_SOURCE: &str = "--key-source";
const PKCS11_MODULE: &str = "--pkcs11-module";
const PKCS11_TOKEN: &str = "--pkcs11-token";
const PKCS11_OBJECT: &str = "--pkcs11-object";
const PKCS11_PIN_FILE: &str = "--pkcs11-pin-file";
/// The flags of `--key-source pkcs11`, taken with it alone.
const PKCS11_FLAGS: [&str; 4] = [PKCS11_MODULE, PKCS11_TOKEN, PKCS11_OBJECT, PKCS11_PIN_FILE];
/// The longest token label: `CK_TOKEN_INFO`'s 32 bytes.
const MAX_TOKEN_LABEL_BYTES: usize = 32;
const SEED_FILE: &str = "--seed-file";
const OUT: &str = "--out";
const SOCKET: &str = "--socket";
const SERVICE_UID: &str = "--service-uid";
const TRUST_ANCESTORS: &str = "--trust-ancestors";
const TOTAL_WAIT: &str = "--total-wait";
const IDLE_WAIT: &str = "--idle-wait";
const CREDENTIAL_SPKI: &str = "--credential-spki";
const RECONCILE: &str = "--reconcile";
const RECOVERY_KEY: &str = "--recovery-key";
const ENDPOINT: &str = "--endpoint";
const CA: &str = "--ca";
const CERT: &str = "--cert";
const SERVER_NAME: &str = "--server-name";
const JSON: &str = "--json";
const VERBOSE: &str = "--verbose";
/// A remote write's switch: send the write's dry run instead
/// (public-api API-164), which changes nothing.
const DRY_RUN: &str = "--dry-run";
const TENANT: &str = "--tenant";
const AFTER: &str = "--after";
const OPERATION: &str = "--operation";
const SOURCE: &str = "--source";
const KEYSET: &str = "--keyset";
const VERSION: &str = "--version";
const ENTRY: &str = "--entry";
const OPERATOR: &str = "--operator";
const CREDENTIAL: &str = "--credential";
const BINDING: &str = "--binding";
const RESOURCE_SERVER: &str = "--resource-server";
const ASSIGNMENT: &str = "--assignment";
const ACTION: &str = "--action";
const CHECKER: &str = "--checker";
const PRINCIPAL: &str = "--principal";
const SERVICE: &str = "--service";
const GRANT: &str = "--grant";
const REQUEST_DIGEST: &str = "--request-digest";
const EXPECTED_REVISION: &str = "--expected-revision";
const BODY: &str = "--body";
const ACKNOWLEDGE_WIDENING: &str = "--acknowledge-widening";
const WIDENING_SECOND_APPROVER: &str = "--widening-second-approver";
const PURPOSE: &str = "--purpose";
const EXACT_DESTINATION: &str = "--exact-destination";
const STATUS_FLAG: &str = "--status";
const NAME_FLAG: &str = "--name";
const ROLE: &str = "--role";
const PUBLIC_KEY: &str = "--public-key";
const TRUST_ANCHOR_REF: &str = "--trust-anchor-ref";
const KID: &str = "--kid";
const ALGORITHM: &str = "--algorithm";
const KEY_REFERENCE: &str = "--signing-key-reference";
const VALID_UNTIL: &str = "--valid-until";

/// The defaults of `--total-wait` and `--idle-wait`, in seconds: the
/// library's `DEFAULT_TOTAL_WAIT` and `DEFAULT_IDLE_WAIT`, which are Unix
/// only, so repeated here; on Unix the assertions below fail the build when
/// they disagree, and `the_default_waits_are_the_librarys`
/// (`operator/tests/cli/online/unix.rs`) checks the help states the
/// library's.
const DEFAULT_TOTAL_WAIT_SECONDS: u64 = 100;
const DEFAULT_IDLE_WAIT_SECONDS: u64 = 10;
#[cfg(unix)]
const _: () =
    assert!(DEFAULT_TOTAL_WAIT_SECONDS == skyoauth_operator::local::DEFAULT_TOTAL_WAIT.as_secs());
#[cfg(unix)]
const _: () =
    assert!(DEFAULT_IDLE_WAIT_SECONDS == skyoauth_operator::local::DEFAULT_IDLE_WAIT.as_secs());

/// The default of `--socket`: the service's own default socket path (its
/// `DEFAULT_SOCKET_PATH`, used when `SKYOAUTH_LOCAL_SOCKET` is unset or
/// empty). The operator does not depend on the service, so the two are
/// compared through the fixture's `default_socket_path`
/// (`tests/conformance/fixtures/_wire/socket_path.v1.json`): with this one
/// on the parse by `operator/tests/cli/online/parse/`, with the service's
/// by the `pg` target's harness. The help states it. Parsed, never used,
/// off Unix.
const DEFAULT_SOCKET: &str = "/run/skyoauth/local.sock";

/// The flags of each command. The Ed25519 flags (`--seed-file` and the
/// HEX key flags) are known only in a build with the `ed25519-recovery`
/// switch: without it they are unknown flags, a usage error
/// (docs/proposals/recovery-hybrid-key.md, sections 6 and 7).
const VERIFY_CHALLENGE_FLAGS: &[&str] = &[
    CHALLENGE,
    INSTANCE_ID,
    EPOCH,
    REPLACEMENT_IDENTITY,
    TRUST_ANCHOR,
    #[cfg(feature = "ed25519-recovery")]
    NEW_RECOVERY_KEY,
    NEW_RECOVERY_KEY_FILE,
    NOW,
];
const SIGN_FLAGS: &[&str] = &[
    CHALLENGE,
    #[cfg(feature = "ed25519-recovery")]
    SEED_FILE,
    KEY_FILE,
    OUT,
    INSTANCE_ID,
    EPOCH,
    REPLACEMENT_IDENTITY,
    TRUST_ANCHOR,
    #[cfg(feature = "ed25519-recovery")]
    NEW_RECOVERY_KEY,
    NEW_RECOVERY_KEY_FILE,
    NOW,
];
const VERIFY_RESPONSE_FLAGS: &[&str] = &[
    CHALLENGE,
    RESPONSE,
    #[cfg(feature = "ed25519-recovery")]
    KEY,
    RECOVERY_KEY_FILE,
];
const BOOTSTRAP_FLAGS: &[&str] = &[
    SOCKET,
    SERVICE_UID,
    TRUST_ANCESTORS,
    TOTAL_WAIT,
    IDLE_WAIT,
    INSTANCE_ID,
    CREDENTIAL_SPKI,
    TRUST_ANCHOR,
    #[cfg(feature = "ed25519-recovery")]
    RECOVERY_KEY,
    RECOVERY_KEY_FILE,
];
const ISSUE_CHALLENGE_FLAGS: &[&str] = &[
    SOCKET,
    SERVICE_UID,
    TRUST_ANCESTORS,
    TOTAL_WAIT,
    IDLE_WAIT,
    CREDENTIAL_SPKI,
    TRUST_ANCHOR,
    #[cfg(feature = "ed25519-recovery")]
    NEW_RECOVERY_KEY,
    NEW_RECOVERY_KEY_FILE,
    OUT,
];
/// The flags of `preview` and of `restore`.
const RESPONSE_FLAGS: [&str; 6] = [
    SOCKET,
    SERVICE_UID,
    TRUST_ANCESTORS,
    TOTAL_WAIT,
    IDLE_WAIT,
    RESPONSE,
];
const STATUS_FLAGS: &[&str] = &[
    SOCKET,
    SERVICE_UID,
    TRUST_ANCESTORS,
    TOTAL_WAIT,
    IDLE_WAIT,
    CHALLENGE,
    RESPONSE,
    CREDENTIAL_SPKI,
    RECONCILE,
    INSTANCE_ID,
    TRUST_ANCHOR,
    #[cfg(feature = "ed25519-recovery")]
    RECOVERY_KEY,
    RECOVERY_KEY_FILE,
];
/// The connection flags of every remote command that take a value (CONN).
const CONN_FLAGS: [&str; 13] = [
    ENDPOINT,
    CA,
    CERT,
    KEY,
    INSTANCE_ID,
    SERVER_NAME,
    TOTAL_WAIT,
    IDLE_WAIT,
    KEY_SOURCE,
    PKCS11_MODULE,
    PKCS11_TOKEN,
    PKCS11_OBJECT,
    PKCS11_PIN_FILE,
];
/// The connection switches of every remote command, which take no value.
const CONN_SWITCHES: [&str; 2] = [JSON, VERBOSE];
/// The switches of every remote write that has a dry run (all but a
/// decision, public-api API-164): the connection's and [`DRY_RUN`].
const WRITE_SWITCHES: [&str; 3] = [JSON, VERBOSE, DRY_RUN];

/// The position of a remote command's first flag: after `remote` and its
/// command.
const REMOTE_FIRST_POSITION: usize = 3;

/// The position of a remote read's first flag: after `remote`, its family
/// and its command.
const REMOTE_READ_FIRST_POSITION: usize = 4;

fn usage(message: impl Into<String>) -> Failure {
    Failure::Usage(message.into())
}

/// Whether `argument` asks for the help.
fn is_help(argument: &OsString) -> bool {
    argument == "--help" || argument == "-h"
}

/// The command line after the program name.
///
/// # Errors
///
/// [`Failure::Usage`] for anything but a known command with valid flags.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, Failure> {
    let arguments: Vec<OsString> = arguments.into_iter().collect();
    let Some((command, flags)) = arguments.split_first() else {
        return Err(usage("no command given"));
    };
    if is_help(command) || command == "help" {
        return if flags.is_empty() {
            Ok(Command::Help)
        } else {
            Err(usage("the help takes no other argument"))
        };
    }
    match command.to_str() {
        Some(VERIFY_CHALLENGE) => {
            let Some(mut given) = Given::read(VERIFY_CHALLENGE, VERIFY_CHALLENGE_FLAGS, flags)?
            else {
                return Ok(Command::Help);
            };
            Ok(Command::VerifyChallenge(VerifyChallenge {
                challenge: given.required_path(CHALLENGE)?,
                instance_id: given.required_text(INSTANCE_ID)?,
                epoch: given
                    .integer(EPOCH)?
                    .ok_or_else(|| usage(format!("{EPOCH} is required")))?,
                replacement_identity: given.text(REPLACEMENT_IDENTITY)?,
                trust_anchor: given.text(TRUST_ANCHOR)?,
                new_recovery_key: given.key_input(NEW_RECOVERY_KEY, NEW_RECOVERY_KEY_FILE)?,
                now: given.integer(NOW)?,
            }))
        }
        Some(VERIFY_RESPONSE) => {
            let Some(mut given) = Given::read(VERIFY_RESPONSE, VERIFY_RESPONSE_FLAGS, flags)?
            else {
                return Ok(Command::Help);
            };
            Ok(Command::VerifyResponse(VerifyResponse {
                challenge: given.required_path(CHALLENGE)?,
                response: given.required_path(RESPONSE)?,
                key: given.required_key_input(KEY, RECOVERY_KEY_FILE)?,
            }))
        }
        Some(KEYGEN) => {
            let Some(mut given) = Given::read(KEYGEN, KEYGEN_FLAGS, flags)? else {
                return Ok(Command::Help);
            };
            Ok(Command::Keygen(Keygen {
                out: given.required_path(OUT)?,
                public_out: given.required_path(PUBLIC_OUT)?,
            }))
        }
        Some(SIGN) => {
            let Some(mut given) = Given::read(SIGN, SIGN_FLAGS, flags)? else {
                return Ok(Command::Help);
            };
            // Every expectation is required: `sign` signs only a confirmed
            // replacement, and which value is missing is known from the
            // command line alone, before anything is read.
            Ok(Command::Sign(Sign {
                challenge: given.required_path(CHALLENGE)?,
                signer_file: given.signer_file()?,
                out: given.required_path(OUT)?,
                instance_id: given.required_text(INSTANCE_ID)?,
                epoch: given
                    .integer(EPOCH)?
                    .ok_or_else(|| usage(format!("{EPOCH} is required")))?,
                replacement_identity: given.required_text(REPLACEMENT_IDENTITY)?,
                trust_anchor: given.required_text(TRUST_ANCHOR)?,
                new_recovery_key: given
                    .required_key_input(NEW_RECOVERY_KEY, NEW_RECOVERY_KEY_FILE)?,
                now: given.integer(NOW)?,
            }))
        }
        Some(BOOTSTRAP) => {
            let Some(mut given) = Given::read(BOOTSTRAP, BOOTSTRAP_FLAGS, flags)? else {
                return Ok(Command::Help);
            };
            let socket = given.socket_flags()?;
            let BootstrapValues {
                instance_id,
                credential_spki,
                trust_anchor,
                recovery_key,
            } = given.bootstrap_values()?;
            Ok(Command::Bootstrap(Bootstrap {
                socket,
                instance_id,
                credential_spki,
                trust_anchor,
                recovery_key,
            }))
        }
        Some(ISSUE_CHALLENGE) => {
            let Some(mut given) = Given::read(ISSUE_CHALLENGE, ISSUE_CHALLENGE_FLAGS, flags)?
            else {
                return Ok(Command::Help);
            };
            Ok(Command::IssueChallenge(IssueChallenge {
                socket: given.socket_flags()?,
                credential_spki: given.required_path(CREDENTIAL_SPKI)?,
                trust_anchor: given.required_text(TRUST_ANCHOR)?,
                new_recovery_key: given
                    .required_key_input(NEW_RECOVERY_KEY, NEW_RECOVERY_KEY_FILE)?,
                out: given.required_path(OUT)?,
            }))
        }
        Some(PREVIEW) => {
            let Some(mut given) = Given::read(PREVIEW, &RESPONSE_FLAGS, flags)? else {
                return Ok(Command::Help);
            };
            Ok(Command::Preview(Preview {
                socket: given.socket_flags()?,
                response: given.required_path(RESPONSE)?,
            }))
        }
        Some(RESTORE) => {
            let Some(mut given) = Given::read(RESTORE, &RESPONSE_FLAGS, flags)? else {
                return Ok(Command::Help);
            };
            Ok(Command::Restore(Restore {
                socket: given.socket_flags()?,
                response: given.required_path(RESPONSE)?,
            }))
        }
        Some(STATUS) => {
            let Some(mut given) = Given::read(STATUS, STATUS_FLAGS, flags)? else {
                return Ok(Command::Help);
            };
            let socket = given.socket_flags()?;
            let query = status_query(&mut given)?;
            Ok(Command::Status(Status { socket, query }))
        }
        Some(REMOTE) => remote(flags),
        _ => Err(usage("unknown command (argument 1)")),
    }
}

/// A remote command, from the arguments after `remote`: its command (where
/// the help may also be asked for), then its flags.
fn remote(arguments: &[OsString]) -> Result<Command, Failure> {
    let Some((command, flags)) = arguments.split_first() else {
        return Err(usage("remote needs a command (argument 2)"));
    };
    if is_help(command) || command == "help" {
        return if flags.is_empty() {
            Ok(Command::Help)
        } else {
            Err(usage("the help takes no other argument"))
        };
    }
    match command.to_str() {
        Some(STATUS) => {
            let Some(mut given) = Given::read_at(
                REMOTE_STATUS,
                &CONN_FLAGS,
                &CONN_SWITCHES,
                flags,
                REMOTE_FIRST_POSITION,
            )?
            else {
                return Ok(Command::Help);
            };
            Ok(Command::RemoteStatus(RemoteStatus {
                conn: given.conn(READ_IDLE_WAIT, MIN_READ_WAIT)?,
            }))
        }
        Some(OPERATIONS) => remote_read(OPERATIONS, flags),
        Some(TRUST_SOURCES) => remote_read(TRUST_SOURCES, flags),
        Some(KEYSET_VERSIONS) => remote_read(KEYSET_VERSIONS, flags),
        Some(INSTANCE_SECURITY_POLICY) => remote_read(INSTANCE_SECURITY_POLICY, flags),
        Some(EGRESS_ALLOWLIST) => remote_read(EGRESS_ALLOWLIST, flags),
        Some(OPERATORS) => remote_read(OPERATORS, flags),
        Some(CREDENTIALS) => remote_read(CREDENTIALS, flags),
        Some(OPERATOR_ROLES) => remote_read(OPERATOR_ROLES, flags),
        Some(RESOURCE_SERVERS) => remote_read(RESOURCE_SERVERS, flags),
        Some(TENANT_ASSIGNMENTS) => remote_read(TENANT_ASSIGNMENTS, flags),
        Some(ACTIONS) => remote_read(ACTIONS, flags),
        Some(CHECKERS) => remote_read(CHECKERS, flags),
        Some(TENANTS) => remote_read(TENANTS, flags),
        Some(PRINCIPALS) => remote_read(PRINCIPALS, flags),
        Some(SERVICES) => remote_read(SERVICES, flags),
        Some(BINDINGS) => remote_read(BINDINGS, flags),
        Some(GRANTS) => remote_read(GRANTS, flags),
        Some(KEYSETS) => remote_read(KEYSETS, flags),
        Some(ISSUER_KEYS) => remote_read(ISSUER_KEYS, flags),
        _ => Err(usage("unknown remote command (argument 2)")),
    }
}

/// A remote read of `family` (`operations`, `trust-sources`,
/// `keyset-versions`, `instance-security-policy`, whose `get` takes no
/// ID, `egress-allowlist`, `operators`, `credentials`, `operator-roles`,
/// `resource-servers`, `tenant-assignments`, `actions`, `checkers`,
/// `tenants`, `principals`, `services`, `bindings`, `grants`, `keysets`
/// or `issuer-keys`), from the arguments after the family: its
/// command, `list` or `get` (where the help may also be asked for), then
/// its flags, the connection flags first and the IDs after them, each a
/// path value.
/// Nothing here reads a file.
fn remote_read(family: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let Some((command, flags)) = arguments.split_first() else {
        return Err(usage(format!(
            "remote {family} needs a command (argument 3)"
        )));
    };
    if is_help(command) || command == "help" {
        return if flags.is_empty() {
            Ok(Command::Help)
        } else {
            Err(usage("the help takes no other argument"))
        };
    }
    if let (OPERATIONS, Some(decision @ (APPROVE | CANCEL | REJECT))) = (family, command.to_str()) {
        return remote_decide(decision, flags);
    }
    if let (TRUST_SOURCES, Some(write @ (CREATE | UPDATE | DISABLE))) = (family, command.to_str()) {
        return remote_source_write(write, flags);
    }
    if let (KEYSET_VERSIONS, Some(write @ (CREATE | ENABLE | DISABLE))) = (family, command.to_str())
    {
        return remote_keyset_write(write, flags);
    }
    if let (INSTANCE_SECURITY_POLICY, Some(UPDATE)) = (family, command.to_str()) {
        return remote_policy_write(flags);
    }
    if let (EGRESS_ALLOWLIST, Some(write @ (CREATE | ENABLE | DISABLE))) =
        (family, command.to_str())
    {
        return remote_egress_write(write, flags);
    }
    if let (OPERATOR_ROLES, Some(write @ (CREATE | ENABLE | DISABLE))) = (family, command.to_str())
    {
        return remote_role_write(write, flags);
    }
    if let (OPERATORS, Some(DISABLE)) | (CREDENTIALS, Some(REVOKE)) = (family, command.to_str()) {
        return remote_operator_write(family, flags);
    }
    if let (OPERATORS, Some(ENROLL)) | (CREDENTIALS, Some(ADD)) = (family, command.to_str()) {
        return remote_enroll_write(family, flags);
    }
    if let (RESOURCE_SERVERS, Some(write @ (CREATE | UPDATE | DISABLE))) =
        (family, command.to_str())
    {
        return remote_server_write(write, flags);
    }
    if let (TENANT_ASSIGNMENTS, Some(write @ (CREATE | UPDATE | DISABLE))) =
        (family, command.to_str())
    {
        return remote_assignment_write(write, flags);
    }
    if let (ACTIONS, Some(write @ (CREATE | UPDATE))) = (family, command.to_str()) {
        return remote_action_write(write, flags);
    }
    if let (CHECKERS, Some(write @ (CREATE | UPDATE))) = (family, command.to_str()) {
        return remote_checker_write(write, flags, REMOTE_READ_FIRST_POSITION);
    }
    if let (CHECKERS, Some(TENANTS)) = (family, command.to_str()) {
        return remote_checker_tenants(flags);
    }
    if let (TENANTS, Some(write @ (CREATE | UPDATE | DISABLE))) = (family, command.to_str()) {
        return remote_tenant_write(write, flags);
    }
    if let (PRINCIPALS, Some(write @ (CREATE | UPDATE | DISABLE))) = (family, command.to_str()) {
        return remote_principal_write(write, flags);
    }
    if let (SERVICES, Some(write @ (CREATE | UPDATE | DISABLE))) = (family, command.to_str()) {
        return remote_service_write(write, flags, REMOTE_READ_FIRST_POSITION);
    }
    if let (SERVICES, Some(AUDIENCES)) = (family, command.to_str()) {
        return remote_service_audiences(flags);
    }
    if let (BINDINGS, Some(write @ (CREATE | UPDATE | DISABLE | DELETE))) =
        (family, command.to_str())
    {
        return remote_binding_write(write, flags);
    }
    if let (GRANTS, Some(write @ (CREATE | UPDATE | DISABLE | DELETE))) = (family, command.to_str())
    {
        return remote_grant_write(write, None, flags, REMOTE_READ_FIRST_POSITION);
    }
    if let (GRANTS, Some(list @ (BINDINGS | AUDIENCES))) = (family, command.to_str()) {
        return remote_grant_lists(list, flags);
    }
    if let (KEYSETS, Some(write @ (CREATE | UPDATE))) = (family, command.to_str()) {
        return remote_keyset_parent_write(write, flags);
    }
    if let (ISSUER_KEYS, Some(write @ (ENROLL | PROMOTE | RETIRE | DISABLE))) =
        (family, command.to_str())
    {
        return remote_issuer_key_write(write, flags);
    }
    let verb = command.to_str();
    let (name, ids): (&str, &[&'static str]) = match (family, verb) {
        (OPERATIONS, Some(LIST)) => ("remote operations list", &[TENANT, AFTER]),
        (OPERATIONS, Some(GET)) => ("remote operations get", &[TENANT, OPERATION]),
        (TRUST_SOURCES, Some(LIST)) => ("remote trust-sources list", &[TENANT, AFTER]),
        (TRUST_SOURCES, Some(GET)) => ("remote trust-sources get", &[TENANT, SOURCE]),
        (KEYSET_VERSIONS, Some(LIST)) => ("remote keyset-versions list", &[TENANT, KEYSET, AFTER]),
        (KEYSET_VERSIONS, Some(GET)) => ("remote keyset-versions get", &[TENANT, KEYSET, VERSION]),
        (INSTANCE_SECURITY_POLICY, Some(GET)) => ("remote instance-security-policy get", &[]),
        (EGRESS_ALLOWLIST, Some(LIST)) => ("remote egress-allowlist list", &[TENANT, AFTER]),
        (EGRESS_ALLOWLIST, Some(GET)) => ("remote egress-allowlist get", &[ENTRY]),
        (OPERATORS, Some(LIST)) => ("remote operators list", &[AFTER]),
        (OPERATORS, Some(GET)) => ("remote operators get", &[OPERATOR]),
        (CREDENTIALS, Some(LIST)) => ("remote credentials list", &[OPERATOR, AFTER]),
        (CREDENTIALS, Some(GET)) => ("remote credentials get", &[OPERATOR, CREDENTIAL]),
        (OPERATOR_ROLES, Some(LIST)) => ("remote operator-roles list", &[AFTER]),
        (OPERATOR_ROLES, Some(GET)) => ("remote operator-roles get", &[BINDING]),
        (RESOURCE_SERVERS, Some(LIST)) => ("remote resource-servers list", &[AFTER]),
        (RESOURCE_SERVERS, Some(GET)) => ("remote resource-servers get", &[RESOURCE_SERVER]),
        (TENANT_ASSIGNMENTS, Some(LIST)) => {
            ("remote tenant-assignments list", &[RESOURCE_SERVER, AFTER])
        }
        (TENANT_ASSIGNMENTS, Some(GET)) => (
            "remote tenant-assignments get",
            &[RESOURCE_SERVER, ASSIGNMENT],
        ),
        (ACTIONS, Some(LIST)) => ("remote actions list", &[RESOURCE_SERVER, AFTER]),
        (ACTIONS, Some(GET)) => ("remote actions get", &[RESOURCE_SERVER, ACTION]),
        (CHECKERS, Some(LIST)) => ("remote checkers list", &[RESOURCE_SERVER, AFTER]),
        (CHECKERS, Some(GET)) => ("remote checkers get", &[RESOURCE_SERVER, CHECKER]),
        (TENANTS, Some(LIST)) => ("remote tenants list", &[AFTER]),
        (TENANTS, Some(GET)) => ("remote tenants get", &[TENANT]),
        (PRINCIPALS, Some(LIST)) => ("remote principals list", &[TENANT, AFTER]),
        (PRINCIPALS, Some(GET)) => ("remote principals get", &[TENANT, PRINCIPAL]),
        (SERVICES, Some(LIST)) => ("remote services list", &[TENANT, AFTER]),
        (SERVICES, Some(GET)) => ("remote services get", &[TENANT, SERVICE]),
        (BINDINGS, Some(LIST)) => ("remote bindings list", &[TENANT, AFTER]),
        (BINDINGS, Some(GET)) => ("remote bindings get", &[TENANT, BINDING]),
        (GRANTS, Some(LIST)) => ("remote grants list", &[TENANT, AFTER]),
        (GRANTS, Some(GET)) => ("remote grants get", &[TENANT, GRANT]),
        (KEYSETS, Some(LIST)) => ("remote keysets list", &[TENANT, AFTER]),
        (KEYSETS, Some(GET)) => ("remote keysets get", &[TENANT, KEYSET]),
        (ISSUER_KEYS, Some(LIST)) => ("remote issuer-keys list", &[AFTER]),
        (ISSUER_KEYS, Some(GET)) => ("remote issuer-keys get", &[KID]),
        _ => {
            return Err(usage(format!(
                "unknown remote {family} command (argument 3)"
            )));
        }
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &CONN_SWITCHES,
        flags,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(READ_IDLE_WAIT, MIN_READ_WAIT)?;
    // On the command as given (matched above to a list or a get of the
    // family), never on the flags or their order.
    let read = match (family, verb == Some(LIST)) {
        (OPERATIONS, true) => Read::Operations {
            tenant: given.path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (OPERATIONS, false) => Read::Operation {
            tenant: given.path_value(TENANT)?,
            operation: given.required_path_value(OPERATION)?,
        },
        (TRUST_SOURCES, true) => Read::TrustSources {
            tenant: given.required_path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (TRUST_SOURCES, false) => Read::TrustSource {
            tenant: given.required_path_value(TENANT)?,
            source: given.required_path_value(SOURCE)?,
        },
        (INSTANCE_SECURITY_POLICY, _) => Read::Policy,
        (EGRESS_ALLOWLIST, true) => Read::EgressEntries {
            tenant: given.path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (EGRESS_ALLOWLIST, false) => Read::EgressEntry {
            entry: given.required_path_value(ENTRY)?,
        },
        (OPERATORS, true) => Read::Operators {
            after: given.path_value(AFTER)?,
        },
        (OPERATORS, false) => Read::Operator {
            operator: given.required_path_value(OPERATOR)?,
        },
        (CREDENTIALS, true) => Read::Credentials {
            operator: given.required_path_value(OPERATOR)?,
            after: given.path_value(AFTER)?,
        },
        (CREDENTIALS, false) => Read::Credential {
            operator: given.required_path_value(OPERATOR)?,
            credential: given.required_path_value(CREDENTIAL)?,
        },
        (OPERATOR_ROLES, true) => Read::OperatorRoles {
            after: given.path_value(AFTER)?,
        },
        (OPERATOR_ROLES, false) => Read::OperatorRole {
            binding: given.required_path_value(BINDING)?,
        },
        (RESOURCE_SERVERS, true) => Read::ResourceServers {
            after: given.path_value(AFTER)?,
        },
        (RESOURCE_SERVERS, false) => Read::ResourceServer {
            server: given.required_path_value(RESOURCE_SERVER)?,
        },
        (TENANT_ASSIGNMENTS, true) => Read::TenantAssignments {
            server: given.required_path_value(RESOURCE_SERVER)?,
            after: given.path_value(AFTER)?,
        },
        (TENANT_ASSIGNMENTS, false) => Read::TenantAssignment {
            server: given.required_path_value(RESOURCE_SERVER)?,
            assignment: given.required_path_value(ASSIGNMENT)?,
        },
        (ACTIONS, true) => Read::Actions {
            server: given.required_path_value(RESOURCE_SERVER)?,
            after: given.path_value(AFTER)?,
        },
        (ACTIONS, false) => Read::Action {
            server: given.required_path_value(RESOURCE_SERVER)?,
            action: given.required_path_value(ACTION)?,
        },
        (CHECKERS, true) => Read::Checkers {
            server: given.required_path_value(RESOURCE_SERVER)?,
            after: given.path_value(AFTER)?,
        },
        (CHECKERS, false) => Read::Checker {
            server: given.required_path_value(RESOURCE_SERVER)?,
            checker: given.required_path_value(CHECKER)?,
        },
        (TENANTS, true) => Read::Tenants {
            after: given.path_value(AFTER)?,
        },
        (TENANTS, false) => Read::Tenant {
            tenant: given.required_path_value(TENANT)?,
        },
        (PRINCIPALS, true) => Read::Principals {
            tenant: given.required_path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (PRINCIPALS, false) => Read::Principal {
            tenant: given.required_path_value(TENANT)?,
            principal: given.required_path_value(PRINCIPAL)?,
        },
        (SERVICES, true) => Read::Services {
            tenant: given.required_path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (SERVICES, false) => Read::Service {
            tenant: given.required_path_value(TENANT)?,
            service: given.required_path_value(SERVICE)?,
        },
        (BINDINGS, true) => Read::Bindings {
            tenant: given.required_path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (BINDINGS, false) => Read::Binding {
            tenant: given.required_path_value(TENANT)?,
            binding: given.required_path_value(BINDING)?,
        },
        (GRANTS, true) => Read::Grants {
            tenant: given.required_path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (GRANTS, false) => Read::Grant {
            tenant: given.required_path_value(TENANT)?,
            grant: given.required_path_value(GRANT)?,
        },
        (KEYSETS, true) => Read::Keysets {
            tenant: given.required_path_value(TENANT)?,
            after: given.path_value(AFTER)?,
        },
        (KEYSETS, false) => Read::Keyset {
            tenant: given.required_path_value(TENANT)?,
            keyset: given.required_path_value(KEYSET)?,
        },
        (ISSUER_KEYS, true) => Read::IssuerKeys {
            after: given.path_value(AFTER)?,
        },
        (ISSUER_KEYS, false) => Read::IssuerKey {
            kid: given.required_path_value(KID)?,
        },
        (_, true) => Read::KeysetVersions {
            tenant: given.required_path_value(TENANT)?,
            keyset: given.required_path_value(KEYSET)?,
            after: given.path_value(AFTER)?,
        },
        (_, false) => Read::KeysetVersion {
            tenant: given.required_path_value(TENANT)?,
            keyset: given.required_path_value(KEYSET)?,
            version: given.required_path_value(VERSION)?,
        },
    };
    Ok(Command::RemoteRead(RemoteRead { conn, read }))
}

/// A decision on a pending operation (`approve`, `cancel` or `reject`,
/// `decision`), from its flags: CONN, `--tenant` and `--operation`, and
/// for an approve `--request-digest` and `--expected-revision`, each
/// checked here; its waits are its class's (an approve's 131 s at least,
/// 140 s idle by default; a cancel's and a reject's 91 s and 100 s).
/// Nothing here reads a file.
fn remote_decide(decision: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let approve = decision == APPROVE;
    let (name, ids): (&str, &[&'static str]) = match decision {
        APPROVE => (
            "remote operations approve",
            &[TENANT, OPERATION, REQUEST_DIGEST, EXPECTED_REVISION],
        ),
        CANCEL => ("remote operations cancel", &[TENANT, OPERATION]),
        _ => ("remote operations reject", &[TENANT, OPERATION]),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    // A decision has no dry run (public-api API-164): `--dry-run` is
    // refused as any flag the command does not take.
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &CONN_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = if approve {
        given.conn(APPROVE_IDLE_WAIT, MIN_APPROVE_WAIT)?
    } else {
        given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?
    };
    let tenant = given.path_value(TENANT)?;
    let operation = given.required_path_value(OPERATION)?;
    let decide = match decision {
        APPROVE => Decide::Approve {
            request_digest: RequestDigest::parse(&given.required_text(REQUEST_DIGEST)?)
                .map_err(|err| usage(format!("{REQUEST_DIGEST} is refused: {err}")))?,
            expected_revision: given.expected_revision()?,
        },
        CANCEL => Decide::Cancel,
        _ => Decide::Reject,
    };
    Ok(Command::RemoteDecide(RemoteDecide {
        conn,
        tenant,
        operation,
        decide,
    }))
}

/// A trust source write (`create`, `update` or `disable`, `write`), from
/// its flags: CONN and `--tenant`; `--source` for an update and a disable;
/// `--body` for a create and an update; `--expected-revision` for an
/// update and a disable, from 1 ([`Given::stored_revision`]); the switch
/// `--acknowledge-widening` for a create and an update. Its waits are the
/// write class's (91 s at least, 100 s idle by default). Nothing here reads
/// a file: the `--body` file is read by the command, after the credential
/// files.
fn remote_source_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote trust-sources create", &[TENANT, BODY]),
        UPDATE => (
            "remote trust-sources update",
            &[TENANT, SOURCE, BODY, EXPECTED_REVISION],
        ),
        _ => (
            "remote trust-sources disable",
            &[TENANT, SOURCE, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let widening: &[&'static str] = if write == DISABLE {
        &[]
    } else {
        &[ACKNOWLEDGE_WIDENING]
    };
    let switches: Vec<&'static str> = WRITE_SWITCHES.iter().chain(widening).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let tenant = given.required_path_value(TENANT)?;
    // Each field in the order of its flag's check: `--source`, `--body`,
    // `--expected-revision`.
    let write = match write {
        CREATE => SourceWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        UPDATE => SourceWriteFlags::Update {
            source: given.required_path_value(SOURCE)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        _ => SourceWriteFlags::Disable {
            source: given.required_path_value(SOURCE)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteSourceWrite(RemoteSourceWrite {
        conn,
        tenant,
        write,
    }))
}

/// A principal binding write (`create`, `update`, `disable` or `delete`,
/// `write`), from its flags: CONN and `--tenant`; `--binding` for all but a
/// create; `--body` for a create and an update; `--expected-revision` for
/// all but a create, from 1 ([`Given::stored_revision`]); the switch
/// `--acknowledge-widening` for all but a disable (never gated). Its waits
/// are the write class's (91 s at least, 100 s idle by default). Nothing
/// here reads a file: the `--body` file is read by the command, after the
/// credential files.
fn remote_binding_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote bindings create", &[TENANT, BODY]),
        UPDATE => (
            "remote bindings update",
            &[TENANT, BINDING, BODY, EXPECTED_REVISION],
        ),
        DISABLE => (
            "remote bindings disable",
            &[TENANT, BINDING, EXPECTED_REVISION],
        ),
        _ => (
            "remote bindings delete",
            &[TENANT, BINDING, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let widening: &[&'static str] = if write == DISABLE {
        &[]
    } else {
        &[ACKNOWLEDGE_WIDENING]
    };
    let switches: Vec<&'static str> = WRITE_SWITCHES.iter().chain(widening).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let tenant = given.required_path_value(TENANT)?;
    // Each field in the order of its flag's check: `--binding`, `--body`,
    // `--expected-revision`.
    let write = match write {
        CREATE => BindingWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        UPDATE => BindingWriteFlags::Update {
            binding: given.required_path_value(BINDING)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        DISABLE => BindingWriteFlags::Disable {
            binding: given.required_path_value(BINDING)?,
            expected_revision: given.stored_revision()?,
        },
        _ => BindingWriteFlags::Delete {
            binding: given.required_path_value(BINDING)?,
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
    };
    Ok(Command::RemoteBindingWrite(RemoteBindingWrite {
        conn,
        tenant,
        write,
    }))
}

/// `remote grants bindings add` or `remove`, or `remote grants audiences
/// add` or `remove` (`list`), from the arguments after the group: the
/// command (where the help may also be asked for), then its flags, one
/// position later than a grant write's.
fn remote_grant_lists(list: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let Some((command, flags)) = arguments.split_first() else {
        return Err(usage(format!(
            "remote grants {list} needs a command (argument 4)"
        )));
    };
    if is_help(command) || command == "help" {
        return if flags.is_empty() {
            Ok(Command::Help)
        } else {
            Err(usage("the help takes no other argument"))
        };
    }
    let list = if list == BINDINGS {
        GrantList::Bindings
    } else {
        GrantList::Audiences
    };
    match command.to_str() {
        Some(write @ (ADD | REMOVE)) => {
            remote_grant_write(write, Some(list), flags, REMOTE_READ_FIRST_POSITION + 1)
        }
        _ => Err(usage(match list {
            GrantList::Bindings => "unknown remote grants bindings command (argument 4)",
            GrantList::Audiences => "unknown remote grants audiences command (argument 4)",
        })),
    }
}

/// A service grant write (`create`, `update`, `disable` or `delete`, or
/// `add` or `remove` of the list `list`, `write`), from its flags, the
/// first at `first_position`: CONN; `--tenant`; `--grant` but for a
/// create; `--body` for a create and an update (the file is read by the
/// command, after the credential files, not here); `--binding` or
/// `--resource-server` for a list write; `--expected-revision` but for a
/// create, from 1 ([`Given::stored_revision`]); the switch
/// `--acknowledge-widening` for a create, an update, a delete and an add
/// (a disable and a removal are never gated). Its waits are the write
/// class's.
fn remote_grant_write(
    write: &str,
    list: Option<GrantList>,
    arguments: &[OsString],
    first_position: usize,
) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match (list, write) {
        (None, CREATE) => ("remote grants create", &[TENANT, BODY]),
        (None, UPDATE) => (
            "remote grants update",
            &[TENANT, GRANT, BODY, EXPECTED_REVISION],
        ),
        (None, DISABLE) => ("remote grants disable", &[TENANT, GRANT, EXPECTED_REVISION]),
        (None, _) => ("remote grants delete", &[TENANT, GRANT, EXPECTED_REVISION]),
        (Some(GrantList::Bindings), ADD) => (
            "remote grants bindings add",
            &[TENANT, GRANT, BINDING, EXPECTED_REVISION],
        ),
        (Some(GrantList::Bindings), _) => (
            "remote grants bindings remove",
            &[TENANT, GRANT, BINDING, EXPECTED_REVISION],
        ),
        (Some(GrantList::Audiences), ADD) => (
            "remote grants audiences add",
            &[TENANT, GRANT, RESOURCE_SERVER, EXPECTED_REVISION],
        ),
        (Some(GrantList::Audiences), _) => (
            "remote grants audiences remove",
            &[TENANT, GRANT, RESOURCE_SERVER, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let widening: &[&'static str] = if write == DISABLE || write == REMOVE {
        &[]
    } else {
        &[ACKNOWLEDGE_WIDENING]
    };
    let switches: Vec<&'static str> = WRITE_SWITCHES.iter().chain(widening).copied().collect();
    let Some(mut given) = Given::read_at(name, &allowed, &switches, arguments, first_position)?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--tenant`, `--grant`,
    // `--body`, `--binding` or `--resource-server`, `--expected-revision`.
    let tenant = given.required_path_value(TENANT)?;
    let member_flag = match list {
        Some(GrantList::Bindings) => BINDING,
        _ => RESOURCE_SERVER,
    };
    let write = match (list, write) {
        (None, CREATE) => GrantWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        (None, UPDATE) => GrantWriteFlags::Update {
            grant: given.required_path_value(GRANT)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        (None, DISABLE) => GrantWriteFlags::Disable {
            grant: given.required_path_value(GRANT)?,
            expected_revision: given.stored_revision()?,
        },
        (None, _) => GrantWriteFlags::Delete {
            grant: given.required_path_value(GRANT)?,
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        (Some(list), ADD) => GrantWriteFlags::Add {
            grant: given.required_path_value(GRANT)?,
            list,
            member: given.required_path_value(member_flag)?,
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        (Some(list), _) => GrantWriteFlags::Remove {
            grant: given.required_path_value(GRANT)?,
            list,
            member: given.required_path_value(member_flag)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteGrantWrite(RemoteGrantWrite {
        conn,
        tenant,
        write,
    }))
}

/// A resource server write (`create`, `update` or `disable`, `write`),
/// from its flags: CONN; `--resource-server` for an update and a disable;
/// `--body` for a create and an update; `--expected-revision` for an
/// update and a disable, from 1 ([`Given::stored_revision`]); no switch of
/// its own (none is gated). Its waits are the write class's (91 s at least,
/// 100 s idle by default). Nothing here reads a file: the `--body` file is
/// read by the command, after the credential files.
fn remote_server_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote resource-servers create", &[BODY]),
        UPDATE => (
            "remote resource-servers update",
            &[RESOURCE_SERVER, BODY, EXPECTED_REVISION],
        ),
        _ => (
            "remote resource-servers disable",
            &[RESOURCE_SERVER, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--resource-server`,
    // `--body`, `--expected-revision`.
    let write = match write {
        CREATE => ServerWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
        },
        UPDATE => ServerWriteFlags::Update {
            server: given.required_path_value(RESOURCE_SERVER)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
        },
        _ => ServerWriteFlags::Disable {
            server: given.required_path_value(RESOURCE_SERVER)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteServerWrite(RemoteServerWrite {
        conn,
        write,
    }))
}

/// A tenant assignment write (`create`, `update` or `disable`, `write`),
/// from its flags: CONN; `--resource-server` always; `--assignment` for an
/// update and a disable; `--body` for a create and an update;
/// `--expected-revision` for an update and a disable, from 1
/// ([`Given::stored_revision`]); no switch of its own (none is gated). Its
/// waits are the write class's. Nothing here reads a file: the `--body`
/// file is read by the command, after the credential files.
fn remote_assignment_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote tenant-assignments create", &[RESOURCE_SERVER, BODY]),
        UPDATE => (
            "remote tenant-assignments update",
            &[RESOURCE_SERVER, ASSIGNMENT, BODY, EXPECTED_REVISION],
        ),
        _ => (
            "remote tenant-assignments disable",
            &[RESOURCE_SERVER, ASSIGNMENT, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--resource-server`,
    // `--assignment`, `--body`, `--expected-revision`.
    let server = given.required_path_value(RESOURCE_SERVER)?;
    let write = match write {
        CREATE => AssignmentWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
        },
        UPDATE => AssignmentWriteFlags::Update {
            assignment: given.required_path_value(ASSIGNMENT)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
        },
        _ => AssignmentWriteFlags::Disable {
            assignment: given.required_path_value(ASSIGNMENT)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteAssignmentWrite(RemoteAssignmentWrite {
        conn,
        server,
        write,
    }))
}

/// An action write (`create` or `update`, `write`), from its flags: CONN;
/// `--resource-server` and `--body` always; `--action` and
/// `--expected-revision` (from 1: [`Given::stored_revision`]) for an
/// update; no switch of its own (none is gated). There is no disable: the
/// service serves none, so an action is disabled by an update whose body
/// has the status `disabled`. Its waits are the write class's. Nothing here
/// reads a file: the `--body` file is read by the command, after the
/// credential files.
fn remote_action_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote actions create", &[RESOURCE_SERVER, BODY]),
        _ => (
            "remote actions update",
            &[RESOURCE_SERVER, ACTION, BODY, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--resource-server`,
    // `--action`, `--body`, `--expected-revision`.
    let server = given.required_path_value(RESOURCE_SERVER)?;
    let write = match write {
        CREATE => ActionWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
        },
        _ => ActionWriteFlags::Update {
            action: given.required_path_value(ACTION)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteActionWrite(RemoteActionWrite {
        conn,
        server,
        write,
    }))
}

/// `remote checkers tenants add` or `remove`, from the arguments after
/// `tenants`: the command (where the help may also be asked for), then its
/// flags, one position later than a checker write's.
fn remote_checker_tenants(arguments: &[OsString]) -> Result<Command, Failure> {
    let Some((command, flags)) = arguments.split_first() else {
        return Err(usage(
            "remote checkers tenants needs a command (argument 4)",
        ));
    };
    if is_help(command) || command == "help" {
        return if flags.is_empty() {
            Ok(Command::Help)
        } else {
            Err(usage("the help takes no other argument"))
        };
    }
    match command.to_str() {
        Some(write @ (ADD | REMOVE)) => {
            remote_checker_write(write, flags, REMOTE_READ_FIRST_POSITION + 1)
        }
        _ => Err(usage(
            "unknown remote checkers tenants command (argument 4)",
        )),
    }
}

/// A checker write (`create`, `update`, `add` or `remove` of `tenants`,
/// `write`), from its flags, the first at `first_position`: CONN,
/// `--resource-server`; for a create `--public-key` (a file, read by the
/// command, not here) and `--status` (`enabled` or `disabled` exactly, else
/// exit 2); for an update `--checker`, an optional `--public-key`,
/// `--status` and `--expected-revision` (from 1: [`Given::stored_revision`]);
/// for a tenant add or removal `--checker`, `--tenant` (a path value) and
/// `--expected-revision`. No switch of its own: none is gated. Its waits
/// are the write class's.
fn remote_checker_write(
    write: &str,
    arguments: &[OsString],
    first_position: usize,
) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => (
            "remote checkers create",
            &[RESOURCE_SERVER, PUBLIC_KEY, STATUS_FLAG],
        ),
        UPDATE => (
            "remote checkers update",
            &[
                RESOURCE_SERVER,
                CHECKER,
                PUBLIC_KEY,
                STATUS_FLAG,
                EXPECTED_REVISION,
            ],
        ),
        ADD => (
            "remote checkers tenants add",
            &[RESOURCE_SERVER, CHECKER, TENANT, EXPECTED_REVISION],
        ),
        _ => (
            "remote checkers tenants remove",
            &[RESOURCE_SERVER, CHECKER, TENANT, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) =
        Given::read_at(name, &allowed, &WRITE_SWITCHES, arguments, first_position)?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--resource-server`,
    // `--checker`, `--public-key` or `--tenant`, `--status`,
    // `--expected-revision`.
    let server = given.required_path_value(RESOURCE_SERVER)?;
    let write = match write {
        CREATE => CheckerWriteFlags::Create {
            public_key: given.required_text(PUBLIC_KEY)?.into(),
            enabled: checker_status(&mut given)?,
        },
        UPDATE => CheckerWriteFlags::Update {
            checker: given.required_path_value(CHECKER)?,
            public_key: given.text(PUBLIC_KEY)?.map(PathBuf::from),
            enabled: checker_status(&mut given)?,
            expected_revision: given.stored_revision()?,
        },
        _ => CheckerWriteFlags::Tenant {
            checker: given.required_path_value(CHECKER)?,
            tenant: given.required_path_value(TENANT)?,
            added: write == ADD,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteCheckerWrite(RemoteCheckerWrite {
        conn,
        server,
        write,
    }))
}

/// A checker's, a tenant's, a principal's or a trust keyset's `--status`:
/// `enabled` (true) or `disabled` exactly, else a usage error.
fn checker_status(given: &mut Given) -> Result<bool, Failure> {
    match given.required_text(STATUS_FLAG)?.as_str() {
        "enabled" => Ok(true),
        "disabled" => Ok(false),
        _ => Err(usage(format!("{STATUS_FLAG} must be enabled or disabled"))),
    }
}

/// A tenant write (`create`, `update` or `disable`, `write`), from its
/// flags: CONN; `--tenant` for an update and a disable; `--name` (UTF-8,
/// else exit 2; any other text, the service's to take) and `--status` for
/// a create and an update; `--expected-revision` for an update and a
/// disable, from 1 ([`Given::stored_revision`]); no switch of its own
/// (none is gated). Its waits are the write class's. Nothing here reads a
/// file.
fn remote_tenant_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote tenants create", &[NAME_FLAG, STATUS_FLAG]),
        UPDATE => (
            "remote tenants update",
            &[TENANT, NAME_FLAG, STATUS_FLAG, EXPECTED_REVISION],
        ),
        _ => ("remote tenants disable", &[TENANT, EXPECTED_REVISION]),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--tenant`, `--name`,
    // `--status`, `--expected-revision`.
    let write = match write {
        CREATE => TenantWriteFlags::Create {
            name: given.required_text(NAME_FLAG)?,
            enabled: checker_status(&mut given)?,
        },
        UPDATE => TenantWriteFlags::Update {
            tenant: given.required_path_value(TENANT)?,
            name: given.required_text(NAME_FLAG)?,
            enabled: checker_status(&mut given)?,
            expected_revision: given.stored_revision()?,
        },
        _ => TenantWriteFlags::Disable {
            tenant: given.required_path_value(TENANT)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteTenantWrite(RemoteTenantWrite {
        conn,
        write,
    }))
}

/// A principal write (`create`, `update` or `disable`, `write`), from its
/// flags: CONN; `--tenant`; `--principal` for an update and a disable;
/// `--name` (one the column stores, [`PrincipalName`]: else exit 2, the
/// value never echoed) and `--status` for a create and an update;
/// `--expected-revision` for an update and a disable, from 1
/// ([`Given::stored_revision`]); no switch of its own (none is gated). Its
/// waits are the write class's. Nothing here reads a file.
fn remote_principal_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => (
            "remote principals create",
            &[TENANT, NAME_FLAG, STATUS_FLAG],
        ),
        UPDATE => (
            "remote principals update",
            &[TENANT, PRINCIPAL, NAME_FLAG, STATUS_FLAG, EXPECTED_REVISION],
        ),
        _ => (
            "remote principals disable",
            &[TENANT, PRINCIPAL, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--tenant`,
    // `--principal`, `--name`, `--status`, `--expected-revision`.
    let tenant = given.required_path_value(TENANT)?;
    let write = match write {
        CREATE => PrincipalWriteFlags::Create {
            name: principal_name(&mut given)?,
            enabled: checker_status(&mut given)?,
        },
        UPDATE => PrincipalWriteFlags::Update {
            principal: given.required_path_value(PRINCIPAL)?,
            name: principal_name(&mut given)?,
            enabled: checker_status(&mut given)?,
            expected_revision: given.stored_revision()?,
        },
        _ => PrincipalWriteFlags::Disable {
            principal: given.required_path_value(PRINCIPAL)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemotePrincipalWrite(RemotePrincipalWrite {
        conn,
        tenant,
        write,
    }))
}

/// `remote services audiences add` or `remove`, from the arguments after
/// `audiences`: the command (where the help may also be asked for), then
/// its flags, one position later than a service write's.
fn remote_service_audiences(arguments: &[OsString]) -> Result<Command, Failure> {
    let Some((command, flags)) = arguments.split_first() else {
        return Err(usage(
            "remote services audiences needs a command (argument 4)",
        ));
    };
    if is_help(command) || command == "help" {
        return if flags.is_empty() {
            Ok(Command::Help)
        } else {
            Err(usage("the help takes no other argument"))
        };
    }
    match command.to_str() {
        Some(write @ (ADD | REMOVE)) => {
            remote_service_write(write, flags, REMOTE_READ_FIRST_POSITION + 1)
        }
        _ => Err(usage(
            "unknown remote services audiences command (argument 4)",
        )),
    }
}

/// A service identity write (`create`, `update`, `disable`, or `add` or
/// `remove` of `audiences`, `write`), from its flags, the first at
/// `first_position`: CONN; `--tenant`; `--service` but for a create;
/// `--body` for a create and an update (the file is read by the command,
/// after the credential files, not here); `--resource-server` for an
/// audience write; `--expected-revision` but for a create, from 1
/// ([`Given::stored_revision`]); no switch of its own (none is gated). Its
/// waits are the write class's.
fn remote_service_write(
    write: &str,
    arguments: &[OsString],
    first_position: usize,
) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote services create", &[TENANT, BODY]),
        UPDATE => (
            "remote services update",
            &[TENANT, SERVICE, BODY, EXPECTED_REVISION],
        ),
        DISABLE => (
            "remote services disable",
            &[TENANT, SERVICE, EXPECTED_REVISION],
        ),
        ADD => (
            "remote services audiences add",
            &[TENANT, SERVICE, RESOURCE_SERVER, EXPECTED_REVISION],
        ),
        _ => (
            "remote services audiences remove",
            &[TENANT, SERVICE, RESOURCE_SERVER, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) =
        Given::read_at(name, &allowed, &WRITE_SWITCHES, arguments, first_position)?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--tenant`, `--service`,
    // `--body` or `--resource-server`, `--expected-revision`.
    let tenant = given.required_path_value(TENANT)?;
    let write = match write {
        CREATE => ServiceWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
        },
        UPDATE => ServiceWriteFlags::Update {
            service: given.required_path_value(SERVICE)?,
            body: given.required_text(BODY)?.into(),
            expected_revision: given.stored_revision()?,
        },
        DISABLE => ServiceWriteFlags::Disable {
            service: given.required_path_value(SERVICE)?,
            expected_revision: given.stored_revision()?,
        },
        _ => ServiceWriteFlags::Audience {
            service: given.required_path_value(SERVICE)?,
            server: given.required_path_value(RESOURCE_SERVER)?,
            added: write == ADD,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteServiceWrite(RemoteServiceWrite {
        conn,
        tenant,
        write,
    }))
}

/// A principal's `--name`: UTF-8 and one the column stores
/// ([`PrincipalName`]), else a usage error that names the flag and the
/// rule, never the value.
fn principal_name(given: &mut Given) -> Result<PrincipalName, Failure> {
    PrincipalName::parse(&given.required_text(NAME_FLAG)?)
        .map_err(|err| usage(format!("{NAME_FLAG} is refused: {err}")))
}

/// A trust keyset write (`create` or `update`, `write`), from its flags:
/// CONN; `--tenant`; `--keyset` for an update; `--name` (one the column
/// stores, [`KeysetName`]: else exit 2, the value never echoed) and
/// `--status`; `--expected-revision` for an update, from 1
/// ([`Given::stored_revision`]); the switch `--acknowledge-widening` for
/// both (every create widens, and so does an update that re-enables a
/// disabled keyset, which the client cannot tell from its flags). Its
/// waits are the write class's. Nothing here reads a file.
fn remote_keyset_parent_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote keysets create", &[TENANT, NAME_FLAG, STATUS_FLAG]),
        _ => (
            "remote keysets update",
            &[TENANT, KEYSET, NAME_FLAG, STATUS_FLAG, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let switches: Vec<&'static str> = WRITE_SWITCHES
        .iter()
        .chain(&[ACKNOWLEDGE_WIDENING])
        .copied()
        .collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--tenant`, `--keyset`,
    // `--name`, `--status`, `--expected-revision`.
    let tenant = given.required_path_value(TENANT)?;
    let keyset = if write == CREATE {
        None
    } else {
        Some(given.required_path_value(KEYSET)?)
    };
    let name = KeysetName::parse(&given.required_text(NAME_FLAG)?)
        .map_err(|err| usage(format!("{NAME_FLAG} is refused: {err}")))?;
    let enabled = checker_status(&mut given)?;
    let keyset = match keyset {
        Some(keyset) => Some((keyset, given.stored_revision()?)),
        None => None,
    };
    Ok(Command::RemoteKeysetParentWrite(RemoteKeysetParentWrite {
        conn,
        tenant,
        name,
        enabled,
        keyset,
        acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
    }))
}

/// An issuer key write (`enroll`, `promote`, `retire` or `disable`,
/// `write`), from its flags: CONN; for an enrollment `--algorithm`
/// (`ES256` or `ES384` exactly, else exit 2), `--public-key` (a file, read
/// by the command, not here), `--signing-key-reference` (a plain file
/// name, [`KeyReference`]: else exit 2, the value never echoed) and an
/// optional `--valid-until` (an integer in its shortest decimal form, its
/// range the service's to check); for every other `--kid` and
/// `--expected-revision` (from 1: [`Given::stored_revision`]). No switch
/// of its own: none is gated. Its waits are the write class's.
fn remote_issuer_key_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        ENROLL => (
            "remote issuer-keys enroll",
            &[ALGORITHM, PUBLIC_KEY, KEY_REFERENCE, VALID_UNTIL],
        ),
        PROMOTE => ("remote issuer-keys promote", &[KID, EXPECTED_REVISION]),
        RETIRE => ("remote issuer-keys retire", &[KID, EXPECTED_REVISION]),
        _ => ("remote issuer-keys disable", &[KID, EXPECTED_REVISION]),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    // Each field in the order of its flag's check: `--algorithm`,
    // `--public-key`, `--signing-key-reference`, `--valid-until`; `--kid`,
    // `--expected-revision`.
    let change = match write {
        ENROLL => None,
        PROMOTE => Some(IssuerKeyChange::Promote),
        RETIRE => Some(IssuerKeyChange::Retire),
        _ => Some(IssuerKeyChange::Disable),
    };
    let write = match change {
        None => {
            let algorithm = IssuerAlgorithm::parse(&given.required_text(ALGORITHM)?)
                .ok_or_else(|| usage(format!("{ALGORITHM} must be ES256 or ES384")))?;
            let public_key = given.required_text(PUBLIC_KEY)?.into();
            let reference = KeyReference::parse(&given.required_text(KEY_REFERENCE)?)
                .map_err(|err| usage(format!("{KEY_REFERENCE} is refused: {err}")))?;
            IssuerKeyWriteFlags::Enroll {
                algorithm,
                public_key,
                reference,
                valid_until: given.integer(VALID_UNTIL)?,
            }
        }
        Some(change) => IssuerKeyWriteFlags::Change {
            change,
            kid: given.required_path_value(KID)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteIssuerKeyWrite(RemoteIssuerKeyWrite {
        conn,
        write,
    }))
}

/// The instance security policy's toggle, from its flags: CONN,
/// `--widening-second-approver` (`true` or `false` exactly, else exit 2),
/// `--expected-revision` (from 1: [`Given::stored_revision`]) and the
/// switch `--acknowledge-widening`. Its waits are the write class's (91 s
/// at least, 100 s idle by default). Nothing here reads a file.
fn remote_policy_write(arguments: &[OsString]) -> Result<Command, Failure> {
    let allowed: Vec<&'static str> = CONN_FLAGS
        .iter()
        .chain(&[WIDENING_SECOND_APPROVER, EXPECTED_REVISION])
        .copied()
        .collect();
    let switches: Vec<&'static str> = WRITE_SWITCHES
        .iter()
        .chain(&[ACKNOWLEDGE_WIDENING])
        .copied()
        .collect();
    let Some(mut given) = Given::read_at(
        RemotePolicyWrite::NAME,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let widening_second_approver = match given.required_text(WIDENING_SECOND_APPROVER)?.as_str() {
        "true" => true,
        "false" => false,
        _ => {
            return Err(usage(format!(
                "{WIDENING_SECOND_APPROVER} must be true or false"
            )));
        }
    };
    Ok(Command::RemotePolicyWrite(RemotePolicyWrite {
        conn,
        widening_second_approver,
        expected_revision: given.stored_revision()?,
        acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
    }))
}

/// An egress allowlist write (`create`, `enable` or `disable`, `write`),
/// from its flags: CONN; for a create `--purpose` (a stored name),
/// `--exact-destination` (UTF-8, checked by the service alone) and
/// `--status` (`enabled` or `disabled`); for an enable and a disable
/// `--entry` and `--expected-revision` (from 1: [`Given::stored_revision`]);
/// the switch `--acknowledge-widening` for a create and an enable, never a
/// disable. Its waits are the write class's (91 s at least, 100 s idle by
/// default). Nothing here reads a file.
fn remote_egress_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => (
            "remote egress-allowlist create",
            &[PURPOSE, EXACT_DESTINATION, STATUS_FLAG],
        ),
        ENABLE => (
            "remote egress-allowlist enable",
            &[ENTRY, EXPECTED_REVISION],
        ),
        _ => (
            "remote egress-allowlist disable",
            &[ENTRY, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let widening: &[&'static str] = if write == DISABLE {
        &[]
    } else {
        &[ACKNOWLEDGE_WIDENING]
    };
    let switches: Vec<&'static str> = WRITE_SWITCHES.iter().chain(widening).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let write = match write {
        CREATE => {
            let purpose =
                EgressPurpose::parse(&given.required_text(PURPOSE)?).ok_or_else(|| {
                    usage(format!(
                        "{PURPOSE} must be oidc_discovery, jwks or token_review"
                    ))
                })?;
            let exact_destination = given.required_text(EXACT_DESTINATION)?;
            let enabled = match given.required_text(STATUS_FLAG)?.as_str() {
                "enabled" => true,
                "disabled" => false,
                _ => {
                    return Err(usage(format!("{STATUS_FLAG} must be enabled or disabled")));
                }
            };
            EgressWriteFlags::Create {
                purpose,
                exact_destination,
                enabled,
                acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
            }
        }
        ENABLE => EgressWriteFlags::Enable {
            entry: given.required_path_value(ENTRY)?,
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        _ => EgressWriteFlags::Disable {
            entry: given.required_path_value(ENTRY)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteEgressWrite(RemoteEgressWrite {
        conn,
        write,
    }))
}

/// A role binding write (`create`, `enable` or `disable`, `write`), from
/// its flags: CONN; for a create `--operator`, `--role` (a stored name) and
/// optionally `--tenant` (the binding's scope, a body member); for an
/// enable and a disable `--binding` and `--expected-revision` (from 1:
/// [`Given::stored_revision`]); the switch `--acknowledge-widening` for a
/// create and an enable, never a disable. Each ID is a path value. Its
/// waits are the write class's. Nothing here reads a file.
fn remote_role_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote operator-roles create", &[OPERATOR, ROLE, TENANT]),
        ENABLE => (
            "remote operator-roles enable",
            &[BINDING, EXPECTED_REVISION],
        ),
        _ => (
            "remote operator-roles disable",
            &[BINDING, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let widening: &[&'static str] = if write == DISABLE {
        &[]
    } else {
        &[ACKNOWLEDGE_WIDENING]
    };
    let switches: Vec<&'static str> = WRITE_SWITCHES.iter().chain(widening).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let write = match write {
        CREATE => RoleWriteFlags::Create {
            operator: given.required_path_value(OPERATOR)?,
            role: OperatorRole::parse(&given.required_text(ROLE)?).ok_or_else(|| {
                usage(format!(
                    "{ROLE} must be security_admin, trust_admin, client_admin, provider_admin \
                     or auditor"
                ))
            })?,
            tenant: given.path_value(TENANT)?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        ENABLE => RoleWriteFlags::Enable {
            binding: given.required_path_value(BINDING)?,
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        _ => RoleWriteFlags::Disable {
            binding: given.required_path_value(BINDING)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteRoleWrite(RemoteRoleWrite { conn, write }))
}

/// A narrowing of `family` (`operators`: its `disable`; `credentials`: its
/// `revoke`), from its flags: CONN, `--operator` and, for a revocation,
/// `--credential`, each a path value; no switch of its own (nothing is
/// acknowledged). Its waits are the write class's. Nothing here reads a
/// file.
fn remote_operator_write(family: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = if family == OPERATORS {
        ("remote operators disable", &[OPERATOR])
    } else {
        ("remote credentials revoke", &[OPERATOR, CREDENTIAL])
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &WRITE_SWITCHES,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let operator = given.required_path_value(OPERATOR)?;
    let write = if family == OPERATORS {
        OperatorWriteFlags::Disable { operator }
    } else {
        OperatorWriteFlags::Revoke {
            operator,
            credential: given.required_path_value(CREDENTIAL)?,
        }
    };
    Ok(Command::RemoteOperatorWrite(RemoteOperatorWrite {
        conn,
        write,
    }))
}

/// An enrollment (`operators`: its `enroll`) or a credential add
/// (`credentials`: its `add`) of `family`, from its flags: CONN,
/// `--operator` (an add only, a path value), `--public-key` (a path: the
/// file is read by the command, after the credential files) and
/// `--trust-anchor-ref` ([`TrustAnchorRef`]: a value the service refuses is
/// exit 2 here, the value never echoed), and the switch
/// `--acknowledge-widening`. Its waits are the write class's.
fn remote_enroll_write(family: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = if family == OPERATORS {
        ("remote operators enroll", &[PUBLIC_KEY, TRUST_ANCHOR_REF])
    } else {
        (
            "remote credentials add",
            &[OPERATOR, PUBLIC_KEY, TRUST_ANCHOR_REF],
        )
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let switches: Vec<&'static str> = WRITE_SWITCHES
        .iter()
        .chain(&[ACKNOWLEDGE_WIDENING])
        .copied()
        .collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?;
    let operator = if family == OPERATORS {
        None
    } else {
        Some(given.required_path_value(OPERATOR)?)
    };
    let public_key = given.required_text(PUBLIC_KEY)?.into();
    let trust_anchor_ref = TrustAnchorRef::parse(&given.required_text(TRUST_ANCHOR_REF)?)
        .map_err(|err| usage(format!("{TRUST_ANCHOR_REF} is refused: {err}")))?;
    Ok(Command::RemoteEnrollWrite(RemoteEnrollWrite {
        conn,
        operator,
        public_key,
        trust_anchor_ref,
        acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
    }))
}

/// A keyset version write (`create`, `enable` or `disable`, `write`), from
/// its flags: CONN, `--tenant` and `--keyset`; `--body` for a create;
/// `--version` and `--expected-revision` for an enable and a disable (from
/// 1: [`Given::stored_revision`]); the switch `--acknowledge-widening` for
/// a create and an enable, never a disable. A create's waits are the
/// keyset version create class's (91 s at least, 100 s idle by default),
/// an enable's and a disable's the write class's. Nothing here reads a
/// file.
fn remote_keyset_write(write: &str, arguments: &[OsString]) -> Result<Command, Failure> {
    let (name, ids): (&str, &[&'static str]) = match write {
        CREATE => ("remote keyset-versions create", &[TENANT, KEYSET, BODY]),
        ENABLE => (
            "remote keyset-versions enable",
            &[TENANT, KEYSET, VERSION, EXPECTED_REVISION],
        ),
        _ => (
            "remote keyset-versions disable",
            &[TENANT, KEYSET, VERSION, EXPECTED_REVISION],
        ),
    };
    let allowed: Vec<&'static str> = CONN_FLAGS.iter().chain(ids).copied().collect();
    let widening: &[&'static str] = if write == DISABLE {
        &[]
    } else {
        &[ACKNOWLEDGE_WIDENING]
    };
    let switches: Vec<&'static str> = WRITE_SWITCHES.iter().chain(widening).copied().collect();
    let Some(mut given) = Given::read_at(
        name,
        &allowed,
        &switches,
        arguments,
        REMOTE_READ_FIRST_POSITION,
    )?
    else {
        return Ok(Command::Help);
    };
    let conn = if write == CREATE {
        given.conn(KEYSET_CREATE_IDLE_WAIT, MIN_KEYSET_CREATE_WAIT)?
    } else {
        given.conn(WRITE_IDLE_WAIT, MIN_WRITE_WAIT)?
    };
    let tenant = given.required_path_value(TENANT)?;
    let keyset = given.required_path_value(KEYSET)?;
    let write = match write {
        CREATE => KeysetWriteFlags::Create {
            body: given.required_text(BODY)?.into(),
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        ENABLE => KeysetWriteFlags::Enable {
            version: given.required_path_value(VERSION)?,
            expected_revision: given.stored_revision()?,
            acknowledge_widening: given.take(ACKNOWLEDGE_WIDENING).is_some(),
        },
        _ => KeysetWriteFlags::Disable {
            version: given.required_path_value(VERSION)?,
            expected_revision: given.stored_revision()?,
        },
    };
    Ok(Command::RemoteKeysetWrite(RemoteKeysetWrite {
        conn,
        tenant,
        keyset,
        write,
    }))
}

/// What `status` asks, from its flags but the socket's: a selector
/// (`--challenge` or `--response`, at most one), a key, or a reconcile
/// with exactly the flags it takes.
fn status_query(given: &mut Given) -> Result<StatusQuery, Failure> {
    let reconcile = given.text(RECONCILE)?;
    let challenge = given.take(CHALLENGE).map(PathBuf::from);
    let response = given.take(RESPONSE).map(PathBuf::from);
    let operation = match (challenge, response) {
        (Some(_), Some(_)) => {
            return Err(usage(format!(
                "{CHALLENGE} and {RESPONSE} cannot both be given"
            )));
        }
        (Some(path), None) => Some(OperationArtifact::Challenge(path)),
        (None, Some(path)) => Some(OperationArtifact::Response(path)),
        (None, None) => None,
    };
    match reconcile.as_deref() {
        None => {
            given.refuse(BOOTSTRAP_ONLY_FLAGS, |flag| {
                format!("{flag} is only for {RECONCILE} bootstrap")
            })?;
            Ok(StatusQuery::Read {
                operation,
                credential_spki: given.take(CREDENTIAL_SPKI).map(PathBuf::from),
            })
        }
        Some("restore") => {
            given.refuse(&[CREDENTIAL_SPKI], |flag| {
                format!("{flag} is not for {RECONCILE} restore")
            })?;
            given.refuse(BOOTSTRAP_ONLY_FLAGS, |flag| {
                format!("{flag} is only for {RECONCILE} bootstrap")
            })?;
            let operation = operation.ok_or_else(|| {
                usage(format!(
                    "{RECONCILE} restore needs {CHALLENGE} or {RESPONSE}"
                ))
            })?;
            Ok(StatusQuery::ReconcileRestore(operation))
        }
        Some("bootstrap") => {
            if operation.is_some() {
                return Err(usage(format!(
                    "{CHALLENGE} and {RESPONSE} are not for {RECONCILE} bootstrap"
                )));
            }
            let BootstrapValues {
                instance_id,
                credential_spki,
                trust_anchor,
                recovery_key,
            } = given.bootstrap_values()?;
            Ok(StatusQuery::ReconcileBootstrap {
                instance_id,
                credential_spki,
                trust_anchor,
                recovery_key,
            })
        }
        Some(_) => Err(usage(format!("{RECONCILE} is not restore or bootstrap"))),
    }
}

/// The flags given to a command, by name, each once.
struct Given {
    values: Vec<(&'static str, OsString)>,
}

/// The flags of `status` that only `--reconcile bootstrap` takes.
const BOOTSTRAP_ONLY_FLAGS: &[&str] = &[
    INSTANCE_ID,
    TRUST_ANCHOR,
    #[cfg(feature = "ed25519-recovery")]
    RECOVERY_KEY,
    RECOVERY_KEY_FILE,
];

/// The values of a bootstrap, which `bootstrap` sends and `status
/// --reconcile bootstrap` compares.
struct BootstrapValues {
    instance_id: String,
    credential_spki: PathBuf,
    trust_anchor: String,
    recovery_key: KeyInput,
}

impl Given {
    /// The values of a bootstrap, all required, read by the one parser of
    /// both commands, so that what one takes the other takes: the recovery
    /// key by exactly one of `--recovery-key HEX` (where the Ed25519 switch
    /// is on) and `--recovery-key-file FILE`.
    fn bootstrap_values(&mut self) -> Result<BootstrapValues, Failure> {
        Ok(BootstrapValues {
            instance_id: self.required_text(INSTANCE_ID)?,
            credential_spki: self.required_path(CREDENTIAL_SPKI)?,
            trust_anchor: self.required_text(TRUST_ANCHOR)?,
            recovery_key: self.required_key_input(RECOVERY_KEY, RECOVERY_KEY_FILE)?,
        })
    }

    /// A recovery public key given by `hex_flag` (64 lowercase hexadecimal
    /// digits, Ed25519; read only where the Ed25519 switch is on: without
    /// it the flag is unknown and refused before this) or by `file_flag`
    /// (a public key file, read by the command). `None` when neither is
    /// given.
    ///
    /// # Errors
    ///
    /// [`Failure::Usage`] when both are given, or for a HEX that is not a
    /// key.
    #[cfg_attr(not(feature = "ed25519-recovery"), allow(clippy::unnecessary_wraps))]
    fn key_input(&mut self, hex_flag: &str, file_flag: &str) -> Result<Option<KeyInput>, Failure> {
        let file = self.take(file_flag).map(PathBuf::from);
        #[cfg(feature = "ed25519-recovery")]
        if let Some(key) = self.key(hex_flag)? {
            if file.is_some() {
                return Err(usage(format!(
                    "{hex_flag} and {file_flag} cannot both be given"
                )));
            }
            return Ok(Some(KeyInput::Hex(Box::new(key))));
        }
        #[cfg(not(feature = "ed25519-recovery"))]
        let _ = hex_flag;
        Ok(file.map(KeyInput::File))
    }

    /// [`Given::key_input`], required: exactly one of the two flags.
    fn required_key_input(&mut self, hex_flag: &str, file_flag: &str) -> Result<KeyInput, Failure> {
        self.key_input(hex_flag, file_flag)?.ok_or_else(|| {
            if cfg!(feature = "ed25519-recovery") {
                usage(format!("{hex_flag} or {file_flag} is required"))
            } else {
                usage(format!("{file_flag} is required"))
            }
        })
    }

    /// The signing key of `sign`: exactly one of `--seed-file` (Ed25519,
    /// where the switch is on) and `--key-file` (the pair).
    fn signer_file(&mut self) -> Result<SignerFile, Failure> {
        let pair = self.take(KEY_FILE).map(PathBuf::from);
        #[cfg(feature = "ed25519-recovery")]
        if let Some(seed) = self.take(SEED_FILE).map(PathBuf::from) {
            if pair.is_some() {
                return Err(usage(format!(
                    "{SEED_FILE} and {KEY_FILE} cannot both be given"
                )));
            }
            return Ok(SignerFile::Seed(seed));
        }
        pair.map(SignerFile::Pair).ok_or_else(|| {
            if cfg!(feature = "ed25519-recovery") {
                usage(format!("{SEED_FILE} or {KEY_FILE} is required"))
            } else {
                usage(format!("{KEY_FILE} is required"))
            }
        })
    }

    /// Reads `arguments` as pairs of a flag of `allowed` and its value.
    /// `None` when `--help` or `-h` comes where a flag is expected (never
    /// as a value: `--challenge -h` names a file `-h`).
    fn read(
        command: &str,
        allowed: &[&'static str],
        arguments: &[OsString],
    ) -> Result<Option<Self>, Failure> {
        Self::read_at(command, allowed, &[], arguments, 2)
    }

    /// [`Given::read`], with `switches`, flags that take no value (each
    /// given at most once too), and the position of the first argument,
    /// counted from 1 at the first command. A flag of `allowed` may also
    /// be given with its value in one argument, `--flag=value` ([`joined`]),
    /// whose value may begin with `--`; a value given as the next argument
    /// may not.
    fn read_at(
        command: &str,
        allowed: &[&'static str],
        switches: &[&'static str],
        arguments: &[OsString],
        first_position: usize,
    ) -> Result<Option<Self>, Failure> {
        let mut values: Vec<(&'static str, OsString)> = Vec::new();
        let mut rest = arguments.iter().enumerate();
        while let Some((index, argument)) = rest.next() {
            let position = index + first_position;
            if is_help(argument) {
                return Ok(None);
            }
            let joined = joined(argument, allowed)?;
            let switch = switches.iter().copied().find(|flag| argument == *flag);
            let Some(flag) = joined
                .as_ref()
                .map(|(flag, _)| *flag)
                .or_else(|| allowed.iter().copied().find(|flag| argument == *flag))
                .or(switch)
            else {
                return Err(usage(match argument.to_str() {
                    Some(text) if text.starts_with("--") && is_flag_shaped(text) => {
                        format!("{command} has no flag {text}")
                    }
                    _ => format!("argument {position} is not a flag of {command}"),
                }));
            };
            if values.iter().any(|(given, _)| *given == flag) {
                return Err(usage(format!("{flag} is given more than once")));
            }
            if switch.is_some() {
                values.push((flag, OsString::new()));
                continue;
            }
            if let Some((_, value)) = joined {
                if value.is_empty() {
                    return Err(usage(format!("{flag} has an empty value")));
                }
                values.push((flag, value));
                continue;
            }
            let value = match rest.next() {
                None => return Err(usage(format!("{flag} needs a value"))),
                Some((_, value)) if value.is_empty() => {
                    return Err(usage(format!("{flag} has an empty value")));
                }
                // The argument's own bytes (the platform's encoding, of
                // which ASCII is a subset), before any conversion to
                // UTF-8: a value that is not UTF-8 is refused too.
                Some((_, value)) if value.as_encoded_bytes().starts_with(b"--") => {
                    return Err(usage(format!("{flag} needs a value")));
                }
                Some((_, value)) => value.clone(),
            };
            values.push((flag, value));
        }
        Ok(Some(Self { values }))
    }

    /// The value of `flag`, taken out, if given.
    fn take(&mut self, flag: &str) -> Option<OsString> {
        let at = self.values.iter().position(|(given, _)| *given == flag)?;
        Some(self.values.swap_remove(at).1)
    }

    fn required_path(&mut self, flag: &str) -> Result<PathBuf, Failure> {
        self.take(flag)
            .map(PathBuf::from)
            .ok_or_else(|| usage(format!("{flag} is required")))
    }

    fn text(&mut self, flag: &str) -> Result<Option<String>, Failure> {
        self.take(flag)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| usage(format!("{flag} is not UTF-8")))
            })
            .transpose()
    }

    fn required_text(&mut self, flag: &str) -> Result<String, Failure> {
        self.text(flag)?
            .ok_or_else(|| usage(format!("{flag} is required")))
    }

    fn integer(&mut self, flag: &str) -> Result<Option<i64>, Failure> {
        self.text(flag)?
            .map(|text| {
                decimal(&text).ok_or_else(|| {
                    usage(format!(
                        "{flag} is not an integer in its shortest decimal form"
                    ))
                })
            })
            .transpose()
    }

    /// Refuses the first of `flags` that was given, with `message` of it.
    fn refuse(&self, flags: &[&str], message: impl Fn(&str) -> String) -> Result<(), Failure> {
        match flags
            .iter()
            .find(|flag| self.values.iter().any(|(given, _)| given == *flag))
        {
            Some(flag) => Err(usage(message(flag))),
            None => Ok(()),
        }
    }

    /// The socket flags, `--service-uid` required, `--socket`
    /// [`DEFAULT_SOCKET`] when not given.
    fn socket_flags(&mut self) -> Result<SocketFlags, Failure> {
        let socket = self
            .take(SOCKET)
            .map_or_else(|| PathBuf::from(DEFAULT_SOCKET), PathBuf::from);
        let service_uid = self
            .text(SERVICE_UID)?
            .ok_or_else(|| usage(format!("{SERVICE_UID} is required")))?;
        let service_uid = decimal(&service_uid)
            .and_then(|uid| u32::try_from(uid).ok())
            .ok_or_else(|| {
                usage(format!(
                    "{SERVICE_UID} is not a UID: an integer from 0 to 4294967295 in its shortest \
                     decimal form"
                ))
            })?;
        let trust_ancestors = match self.text(TRUST_ANCESTORS)?.as_deref() {
            None | Some("service-or-root") => TrustAncestors::ServiceOrRoot,
            Some("root-only") => TrustAncestors::RootOnly,
            Some(_) => {
                return Err(usage(format!(
                    "{TRUST_ANCESTORS} is not service-or-root or root-only"
                )));
            }
        };
        Ok(SocketFlags {
            socket,
            service_uid,
            trust_ancestors,
            total_wait: self.seconds(TOTAL_WAIT, DEFAULT_TOTAL_WAIT_SECONDS)?,
            idle_wait: self.seconds(IDLE_WAIT, DEFAULT_IDLE_WAIT_SECONDS)?,
        })
    }

    /// The connection flags of a remote command, `--idle-wait`
    /// `idle_default` when not given (the command class's), and both waits
    /// `min_wait` (the command class's, over its request deadline) to
    /// `MAX_WAIT`. Every value must be UTF-8, the paths' included
    /// (`docs/proposals/operator-cli-remote.md`, "HTTP", "Arguments",
    /// "Timeouts"). The flags are read in a fixed order, so the first one
    /// missing or refused in that order is the one named. Nothing here
    /// reads a file.
    fn conn(&mut self, idle_default: Duration, min_wait: Duration) -> Result<Conn, Failure> {
        // What holds the key (S9c, the signer seam): `--key`'s file, or a
        // PKCS#11 token (docs/proposals/operator-cli-pkcs11.md). Decided
        // first, before any other flag is asked for; the flags of the
        // other source are refused, and a token is never replaced by a
        // file.
        let pkcs11 = match self.text(KEY_SOURCE)?.as_deref() {
            None | Some("file") => false,
            Some("pkcs11") => true,
            Some(_) => return Err(usage(format!("{KEY_SOURCE} is not file or pkcs11"))),
        };
        if pkcs11 {
            self.refuse(&[KEY], |flag| {
                format!("{flag} is not taken with {KEY_SOURCE} pkcs11: the key stays on the token")
            })?;
        } else {
            self.refuse(&PKCS11_FLAGS, |flag| {
                format!("{flag} is taken only with {KEY_SOURCE} pkcs11")
            })?;
        }
        let endpoint = Endpoint::parse(&self.required_text(ENDPOINT)?)
            .map_err(|err| usage(format!("{ENDPOINT} is refused: {err}")))?;
        let ca = self.required_text(CA)?.into();
        let cert = self.required_text(CERT)?.into();
        let key = if pkcs11 {
            KeySource::Pkcs11(self.pkcs11_flags()?)
        } else {
            KeySource::File(self.required_text(KEY)?.into())
        };
        let instance_id = InstanceId::parse(&self.required_text(INSTANCE_ID)?)
            .map_err(|err| usage(format!("{INSTANCE_ID} is refused: {err}")))?;
        let server_name = match self.text(SERVER_NAME)? {
            Some(text) => ServerName::parse(&text)
                .map_err(|err| usage(format!("{SERVER_NAME} is refused: {err}")))?,
            None => ServerName::of_host(endpoint.host()),
        };
        Ok(Conn {
            total_wait: self.remote_wait(TOTAL_WAIT, DEFAULT_TOTAL_WAIT, min_wait)?,
            idle_wait: self.remote_wait(IDLE_WAIT, idle_default, min_wait)?,
            json: self.take(JSON).is_some(),
            verbose: self.take(VERBOSE).is_some(),
            dry_run: self.take(DRY_RUN).is_some(),
            endpoint,
            server_name,
            instance_id,
            ca,
            cert,
            key,
        })
    }

    /// The flags of `--key-source pkcs11`, each required, in the order
    /// `--pkcs11-module` (an absolute path), `--pkcs11-token` (at most
    /// [`MAX_TOKEN_LABEL_BYTES`]), `--pkcs11-object`, `--pkcs11-pin-file`.
    /// No file is read here.
    fn pkcs11_flags(&mut self) -> Result<Pkcs11Flags, Failure> {
        let module = PathBuf::from(self.required_text(PKCS11_MODULE)?);
        if !module.is_absolute() {
            return Err(usage(format!(
                "{PKCS11_MODULE} is not an absolute path: the module is never searched for"
            )));
        }
        let token = self.required_text(PKCS11_TOKEN)?;
        if token.len() > MAX_TOKEN_LABEL_BYTES {
            return Err(usage(format!(
                "{PKCS11_TOKEN} is longer than {MAX_TOKEN_LABEL_BYTES} bytes, a token label's \
                 most"
            )));
        }
        Ok(Pkcs11Flags {
            module,
            token,
            object: self.required_text(PKCS11_OBJECT)?,
            pin_file: self.required_text(PKCS11_PIN_FILE)?.into(),
        })
    }

    /// A wait of whole seconds over zero, `default` when not given.
    fn seconds(&mut self, flag: &str, default: u64) -> Result<Duration, Failure> {
        let Some(text) = self.text(flag)? else {
            return Ok(Duration::from_secs(default));
        };
        decimal(&text)
            .and_then(|seconds| u64::try_from(seconds).ok())
            .filter(|seconds| *seconds > 0)
            .map(Duration::from_secs)
            .ok_or_else(|| {
                usage(format!(
                    "{flag} is not a whole number of seconds over zero in its shortest decimal \
                     form"
                ))
            })
    }

    /// A remote command's wait: whole seconds over zero, `default` when
    /// not given, and from `min` to [`MAX_WAIT`] ("a wait out of range" is
    /// a usage error).
    fn remote_wait(
        &mut self,
        flag: &str,
        default: Duration,
        min: Duration,
    ) -> Result<Duration, Failure> {
        let wait = self.seconds(flag, default.as_secs())?;
        if wait < min || wait > MAX_WAIT {
            return Err(usage(format!(
                "{flag} is out of range: {} to {} seconds for this command",
                min.as_secs(),
                MAX_WAIT.as_secs()
            )));
        }
        Ok(wait)
    }

    /// An ID of a remote read's path or query, if given: a [`PathValue`].
    fn path_value(&mut self, flag: &str) -> Result<Option<PathValue>, Failure> {
        self.text(flag)?
            .map(|text| {
                PathValue::parse(&text).map_err(|err| usage(format!("{flag} is refused: {err}")))
            })
            .transpose()
    }

    fn required_path_value(&mut self, flag: &str) -> Result<PathValue, Failure> {
        self.path_value(flag)?
            .ok_or_else(|| usage(format!("{flag} is required")))
    }

    /// `--expected-revision`, required: an [`ExpectedRevision`].
    fn expected_revision(&mut self) -> Result<ExpectedRevision, Failure> {
        ExpectedRevision::parse(&self.required_text(EXPECTED_REVISION)?)
            .map_err(|err| usage(format!("{EXPECTED_REVISION} is refused: {err}")))
    }

    /// `--expected-revision` of a direct update, enable or disable: an
    /// [`ExpectedRevision`] of a stored object
    /// ([`ExpectedRevision::is_stored`]), so that 0 is refused before any
    /// connection.
    fn stored_revision(&mut self) -> Result<ExpectedRevision, Failure> {
        let revision = self.expected_revision()?;
        if revision.is_stored() {
            Ok(revision)
        } else {
            Err(usage(format!(
                "{EXPECTED_REVISION} must be at least 1 for an update, enable or disable: \
                 a stored object starts at revision 1"
            )))
        }
    }

    #[cfg(feature = "ed25519-recovery")]
    fn key(&mut self, flag: &str) -> Result<Option<RecoveryPublicKey>, Failure> {
        self.text(flag)?
            .map(|text| {
                RecoveryPublicKey::from_hex(&text)
                    .map_err(|err| usage(format!("{flag} is refused: {err}")))
            })
            .transpose()
    }
}

/// `argument` as `--flag=value`, split at its first `=`, when what comes
/// before it is a flag of `allowed` (one that takes a value): the flag and
/// the value, which may be empty (refused by the caller, as an empty
/// value is) or begin with `--` (the one way to give such a value, a
/// request digest's say). `None` when it is not of that form: the caller
/// reads it as a flag, or refuses it as today.
///
/// # Errors
///
/// [`Failure::Usage`] when the argument is not UTF-8: the value is split
/// from the argument's text. The message names no other form: only a
/// file's path that is not UTF-8 is taken as the argument after its flag,
/// and any other value that is not UTF-8 is refused there too.
fn joined(
    argument: &OsString,
    allowed: &[&'static str],
) -> Result<Option<(&'static str, OsString)>, Failure> {
    // The argument's own bytes, of which ASCII (each flag's name and `=`)
    // is a subset.
    let bytes = argument.as_encoded_bytes();
    let Some(at) = bytes.iter().position(|byte| *byte == b'=') else {
        return Ok(None);
    };
    let Some(flag) = allowed
        .iter()
        .copied()
        .find(|flag| flag.as_bytes() == &bytes[..at])
    else {
        return Ok(None);
    };
    let Some(text) = argument.to_str() else {
        return Err(usage(format!("{flag}=VALUE is not UTF-8")));
    };
    // `at` is the byte offset of an ASCII `=`, a character boundary.
    Ok(Some((flag, OsString::from(&text[at + 1..]))))
}

/// Whether `text` looks like a flag name, `--` and lowercase letters,
/// digits and hyphens, short enough to repeat in a message.
fn is_flag_shaped(text: &str) -> bool {
    text.len() <= 40
        && text[2..]
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// A 64-bit integer in its shortest decimal form: an optional minus, then
/// `0` or a nonzero digit and more digits; not `-0`, no plus, no
/// whitespace.
fn decimal(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let shortest = match digits.as_bytes() {
        [b'0'] => text == "0",
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    if shortest { text.parse().ok() } else { None }
}
