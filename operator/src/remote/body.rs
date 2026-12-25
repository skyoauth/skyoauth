//! The `--body` file of `remote trust-sources create` and `update`, of
//! `remote keyset-versions create` (`docs/proposals/operator-cli-remote.md`,
//! "HTTP", JSON bodies, and "Commands"), of `remote resource-servers
//! create` and `update` (S10b-1), of `remote tenant-assignments create`
//! and `update` (S10b-2), of `remote actions create` and `update`
//! (S10b-3) and of `remote services create` and `update` (S10b-7): checked
//! for JSON syntax only, sent
//! as given, the flags' members appended to it as text. The file is read by
//! the caller (at most its route's cap, as the credential files are read);
//! nothing here reads a file. The cap is the route's: [`MAX_BODY_BYTES`]
//! for a trust source write ([`create_body`], [`update_body`]), a
//! resource server write ([`server_create_body`], [`server_update_body`]),
//! a tenant assignment write ([`assignment_create_body`],
//! [`assignment_update_body`]), an action write
//! ([`action_create_body`], [`action_update_body`]) and a service identity
//! write ([`service_create_body`], [`service_update_body`]),
//! [`MAX_KEYSET_BODY_BYTES`] for a keyset version's create
//! ([`keyset_body`]), each counted on the file and again on the body sent.
//!
//! # The syntax check
//!
//! The server's schema is the one check of the members (public-api
//! API-157: a member or a value it refuses is its 400 `invalid_request`),
//! so the client checks only that the file is UTF-8 without a byte order
//! mark, exactly one JSON object (RFC 8259, whitespace around its tokens
//! included), no member name twice in one object at any depth (compared
//! after unescaping), no NUL in a string or a member name (`\u0000`), at
//! most [`MAX_BODY_DEPTH`] arrays and objects nested, a `\u` escape of a
//! surrogate only as a pair, and nothing but whitespace after the object.
//! A fault is [`BodyError::Syntax`] (exit 1), whose message names its kind,
//! never a member, a value, an offset or the path.
//!
//! # The flags' members
//!
//! A top-level `acknowledge_widening` is refused whether or not
//! `--acknowledge-widening` is given: only the flag acknowledges a
//! widening. A top-level `expected_revision` is refused when
//! `--expected-revision` gives it. Each is [`BodyError::FlagMember`] (exit
//! 2), nothing sent. Then, when a flag gives a member, the file's trailing
//! whitespace and its final `}` are taken off, `,"expected_revision":N`
//! and `,"acknowledge_widening":true` appended as their flags give them
//! (no comma after the `{` of an empty object), then `}`; the result must
//! still be at most the route's cap ([`BodyError::TooLarge`], exit 3).
//! The file itself is held to that cap first, before any scan
//! ([`BodyError::FileTooLarge`], exit 3), whoever read it.
//! A body to which no flag adds a member is the file's bytes, unchanged.

use std::{collections::BTreeMap, fmt, ops::Range, str};

use super::{config::ExpectedRevision, json::Value, reads};

/// The largest `--body` file, and the largest body sent from one: 65,536
/// bytes, the server's bound of a write's body (public-api API-157).
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// The largest `--body` file of a keyset version's create, and the largest
/// body sent from one: 131,072 bytes, the server's bound of that route's
/// raw body (public-api, the `/keysets/{keyset}/versions` row).
pub const MAX_KEYSET_BODY_BYTES: usize = 128 * 1024;

/// The most arrays and objects nested in a `--body` file, its top-level
/// object included: 128, one more than the service's reader takes
/// (`serde_json`'s recursion limit of 128 refuses the 128th array or
/// object nested, so it reads at most 127, its top-level object included),
/// so that every body the service reads can be sent; a body nested exactly
/// 128 deep is sent, and the service's 400 is its answer. The scan recurses
/// once per array or object nested, at most this many times.
pub const MAX_BODY_DEPTH: usize = 128;

/// A syntax fault of a `--body` file (exit 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Syntax {
    /// Not UTF-8.
    NotUtf8,
    /// A byte order mark first.
    ByteOrderMark,
    /// The value is not an object (or there is none).
    NotAnObject,
    /// Not JSON.
    NotJson,
    /// A member name twice in one object.
    DuplicateMember,
    /// A NUL in a string or a member name.
    Nul,
    /// More than [`MAX_BODY_DEPTH`] arrays and objects nested.
    TooDeep,
    /// Something but whitespace after the object.
    AfterValue,
}

/// A member of the file that a flag gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FlagMember {
    /// `expected_revision`, given by `--expected-revision`.
    ExpectedRevision,
    /// `acknowledge_widening`, given only by `--acknowledge-widening`.
    AcknowledgeWidening,
}

/// Why a `--body` file is not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyError {
    /// A syntax fault: exit 1.
    Syntax(Syntax),
    /// The file names a member a flag gives: exit 2.
    FlagMember(FlagMember),
    /// The body with the flags' members is larger than the route's cap,
    /// the bytes held: exit 3.
    TooLarge(usize),
    /// The file itself is larger than the route's cap, the bytes held,
    /// checked before it is scanned (whoever read it): exit 3.
    FileTooLarge(usize),
    /// A service identity's create or disabling full replace (S10b-7) fits
    /// the route's cap, the bytes held, but the widest update that carries
    /// its `name`, `max_scopes` and `max_resource_constraints` back would
    /// not (written with no whitespace, the fewest escapes and each number
    /// in its shortest form, `disabled`, at revision 2^63 - 1): exit 3.
    NoRoomToEnable(usize),
}

impl fmt::Display for BodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("--body: ")?;
        match self {
            Self::Syntax(syntax) => f.write_str(match syntax {
                Syntax::NotUtf8 => "the file is not UTF-8",
                Syntax::ByteOrderMark => "the file begins with a byte order mark",
                Syntax::NotAnObject => "the file is not one JSON object",
                Syntax::NotJson => "the file is not JSON",
                Syntax::DuplicateMember => "the file names a member twice in one object",
                Syntax::Nul => "the file holds a NUL in a string or a member name",
                Syntax::TooDeep => "the file nests more than 128 arrays and objects",
                Syntax::AfterValue => "the file has more than whitespace after its object",
            }),
            Self::FlagMember(FlagMember::ExpectedRevision) => f.write_str(
                "the file names expected_revision, which --expected-revision gives: take it out \
                 of the file",
            ),
            Self::FlagMember(FlagMember::AcknowledgeWidening) => f.write_str(
                "the file names acknowledge_widening, which only --acknowledge-widening gives: \
                 take it out of the file",
            ),
            Self::TooLarge(cap) => write!(
                f,
                "with the members its flags add, the body is larger than {cap} bytes"
            ),
            Self::FileTooLarge(cap) => write!(f, "the file is larger than {cap} bytes"),
            Self::NoRoomToEnable(cap) => write!(
                f,
                "an update that sends back the file's name, max_scopes and \
                 max_resource_constraints (the one way to enable a disabled service) could be \
                 larger than {cap} bytes even with no whitespace, so a service written so could \
                 not be enabled again with these values once disabled"
            ),
        }
    }
}

impl std::error::Error for BodyError {}

/// The body sent for the `--body` file `file` of a trust source write:
/// checked, then with `"expected_revision":N` when `expected_revision` is
/// given and `"acknowledge_widening":true` when `acknowledge_widening`,
/// appended (the module docs), at most [`MAX_BODY_BYTES`]: the tests'
/// entry, the writes taking [`create_body`] and [`update_body`].
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
#[cfg(test)]
pub(crate) fn source_body(
    file: &[u8],
    expected_revision: Option<ExpectedRevision>,
    acknowledge_widening: bool,
) -> Result<Vec<u8>, BodyError> {
    scanned_body(
        file,
        MAX_BODY_BYTES,
        expected_revision,
        acknowledge_widening,
    )
    .map(|(body, _)| body)
}

/// The string members of a trust source write's `--body` file that the
/// service copies into the source it writes (`CreateBody::into_new` and
/// `UpdateBody::into_changes`, `service/src/admin_http/sources.rs`), so an
/// applied answer holds them as sent, as does a pending create's plan
/// (`CreateSourcePlan::new`, `service/src/operation/source_plan.rs`): each
/// name with the file's string, escapes decoded, from the one scan
/// ([`sent_strings`]). A member the file leaves out, or holds as no
/// string, is not among them (the service refuses such a body, 400: its
/// own answer), and none other is compared: `proof_bounds` (stored JSON
/// rendered again: member order and number forms may differ), `audiences`
/// and `algorithms` (stored order and duplicates not verified), nor a
/// pending update's plan.
pub(crate) type Sent = Vec<(&'static str, String)>;

/// The body sent for the `--body` file `file` of a trust source create:
/// checked, then with `"acknowledge_widening":true` appended when
/// `acknowledge_widening` (the module docs), at most [`MAX_BODY_BYTES`];
/// with what it sends of `name`, `kind`, `exact_issuer` and `status`
/// ([`Sent`]).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn create_body(
    file: &[u8],
    acknowledge_widening: bool,
) -> Result<(Vec<u8>, Sent), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, None, acknowledge_widening)?;
    let names = ["name", "kind", "exact_issuer", "status"];
    Ok((body, sent_strings(file, &members, &names)))
}

/// [`create_body`] for a trust source update, `"expected_revision":N`
/// appended before the acknowledgement, with what it sends of
/// `name`, `exact_issuer` and `status` ([`Sent`]; `kind` is immutable) and
/// whether the body sent is the service's short disable (`DisableBody` in
/// `service/src/admin_http/sources.rs`: exactly `status` `"disabled"` and
/// `expected_revision`, no other member, `acknowledge_widening` included):
/// the file's one top-level member `status`, the string `disabled`, and no
/// `--acknowledge-widening`. Only that body's answer may hold
/// `proof_bounds` `null` (the service's full replacement answers the
/// bounds it stored).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn update_body(
    file: &[u8],
    expected_revision: ExpectedRevision,
    acknowledge_widening: bool,
) -> Result<(Vec<u8>, bool, Sent), BodyError> {
    let (body, members) = scanned_body(
        file,
        MAX_BODY_BYTES,
        Some(expected_revision),
        acknowledge_widening,
    )?;
    let sent = sent_strings(file, &members, &["name", "exact_issuer", "status"]);
    let short = !acknowledge_widening
        && members.len() == 1
        && sent.contains(&("status", "disabled".to_owned()));
    Ok((body, short, sent))
}

/// The members of a workload write's body: a resource server's (S10b-1)
/// or a tenant assignment's (S10b-2).
struct Layout {
    /// The create's members, each required, and no other taken (`CreateBody`
    /// in `service/src/admin_http/resource_servers.rs` and
    /// `service/src/admin_http/assignments.rs`, `deny_unknown_fields`). The
    /// first is immutable: a full update's members are the others
    /// (`UpdateBody`, its `expected_revision` appended by the command).
    members: &'static [&'static str],
    /// The members the service reads as strings.
    strings: &'static [&'static str],
    /// The list of scopes: `scopes` or `allowed_scopes`.
    scopes: &'static str,
}

/// A resource server's body: `audience` immutable.
const SERVER: Layout = Layout {
    members: &[
        "audience",
        "name",
        "allowed_profiles",
        "scopes",
        "constraint_versions",
        "status",
    ],
    strings: &["audience", "name", "status"],
    scopes: "scopes",
};

/// A tenant assignment's body: `tenant_id` immutable.
const ASSIGNMENT: Layout = Layout {
    members: &[
        "tenant_id",
        "allowed_profiles",
        "allowed_scopes",
        "constraint_versions",
        "status",
    ],
    strings: &["tenant_id", "status"],
    scopes: "allowed_scopes",
};

/// What a workload write's `--body` file sends, as the service reads it: a
/// resource server's (S10b-1) or a tenant assignment's (S10b-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkloadBody {
    /// An update's short disable (`PatchBody::Disable`, as a trust
    /// source's: exactly `status` `"disabled"` and `expected_revision`):
    /// the file's one top-level member `status`, the string `disabled`.
    /// Only its answer may hold `constraint_versions` `null` (the service's
    /// full replacement answers the list it stored).
    ShortDisable,
    /// A body the service takes, with what it copies into the object it
    /// writes ([`WorkloadCopied`]).
    Copied(WorkloadCopied),
    /// A body the service never applies as sent (its schema refuses it): a
    /// member it requires left out or held in another form, or a member it
    /// does not take. It is sent all the same: the service's refusal is the
    /// caller's answer.
    Unaccepted,
}

/// What a workload create or full update copies into the object it writes
/// (`CreateBody`, `UpdateBody`), so an applied answer holds it as sent: the
/// string members (a resource server's `audience`, a create's, `name` and
/// `status`; a tenant assignment's `tenant_id`, a create's, and `status`),
/// decoded ([`Sent`]); the lists `allowed_profiles` and `scopes` (a
/// resource server's) or `allowed_scopes` (a tenant assignment's), each
/// element decoded, in the file's order with its duplicates; and the number
/// of `constraint_versions`' elements. The service stores each list as
/// given, as `jsonb` (`service/src/persistence/registry/audience.rs`, the
/// creates and updates of a resource server and of a tenant assignment),
/// which keeps an array's elements, their order and their number; each
/// version's own JSON is not compared: stored and rendered again, its
/// member order and number forms may differ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkloadCopied {
    pub(crate) strings: Sent,
    pub(crate) allowed_profiles: Vec<String>,
    pub(crate) scopes: Vec<String>,
    pub(crate) versions: usize,
}

/// The body sent for the `--body` file `file` of a resource server create
/// (S10b-1): checked, sent as given (the create is never gated, so no flag
/// adds a member), at most [`MAX_BODY_BYTES`]; with what the service reads
/// of it ([`WorkloadBody::Copied`] or [`WorkloadBody::Unaccepted`]).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn server_create_body(file: &[u8]) -> Result<(Vec<u8>, WorkloadBody), BodyError> {
    workload_create_body(file, &SERVER)
}

/// [`server_create_body`] for a resource server update,
/// `"expected_revision":N` appended; the short disable is
/// [`WorkloadBody::ShortDisable`], any other body read as a full
/// replacement (`audience` is immutable, so not among its members).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn server_update_body(
    file: &[u8],
    expected_revision: ExpectedRevision,
) -> Result<(Vec<u8>, WorkloadBody), BodyError> {
    workload_update_body(file, expected_revision, &SERVER)
}

/// [`server_create_body`] for a tenant assignment create (S10b-2).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn assignment_create_body(file: &[u8]) -> Result<(Vec<u8>, WorkloadBody), BodyError> {
    workload_create_body(file, &ASSIGNMENT)
}

/// [`server_update_body`] for a tenant assignment update (S10b-2):
/// `tenant_id` is immutable, so not among a full replacement's members.
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn assignment_update_body(
    file: &[u8],
    expected_revision: ExpectedRevision,
) -> Result<(Vec<u8>, WorkloadBody), BodyError> {
    workload_update_body(file, expected_revision, &ASSIGNMENT)
}

/// A workload create's body of `layout`.
fn workload_create_body(
    file: &[u8],
    layout: &Layout,
) -> Result<(Vec<u8>, WorkloadBody), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, None, false)?;
    Ok((body, workload_body(file, &members, layout, layout.members)))
}

/// A workload update's body of `layout`.
fn workload_update_body(
    file: &[u8],
    expected_revision: ExpectedRevision,
    layout: &Layout,
) -> Result<(Vec<u8>, WorkloadBody), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, Some(expected_revision), false)?;
    let short = members.len() == 1
        && sent_strings(file, &members, &["status"]) == [("status", "disabled".to_owned())];
    let read = if short {
        WorkloadBody::ShortDisable
    } else {
        workload_body(file, &members, layout, &layout.members[1..])
    };
    Ok((body, read))
}

/// What the service reads of a workload body of `layout` and the top-level
/// `members`, whose members must be exactly `names` (the layout's, or its
/// update's): each string member a string, `status` `enabled` or
/// `disabled` (its `status` reader), `allowed_profiles` an array of the
/// stored profile names (its `stored_list` reader), the scopes an array of
/// strings and `constraint_versions` an array; else
/// [`WorkloadBody::Unaccepted`]. The values the database refuses (an empty
/// name, a scope that is not a token, an unknown tenant) are the service's
/// to check.
fn workload_body(
    file: &[u8],
    members: &Members,
    layout: &Layout,
    names: &[&'static str],
) -> WorkloadBody {
    workload_copied(file, members, layout, names)
        .map_or(WorkloadBody::Unaccepted, WorkloadBody::Copied)
}

/// [`workload_body`]'s [`WorkloadCopied`], if the service takes the body.
fn workload_copied(
    file: &[u8],
    members: &Members,
    layout: &Layout,
    names: &[&'static str],
) -> Option<WorkloadCopied> {
    if members.len() != names.len() || !names.iter().all(|name| members.contains_key(*name)) {
        return None;
    }
    let value = |name: &str| &file[members[name].clone()];
    let wanted: Vec<&'static str> = names
        .iter()
        .copied()
        .filter(|name| layout.strings.contains(name))
        .collect();
    let strings = sent_strings(file, members, &wanted);
    let status = strings.iter().find(|(name, _)| *name == "status");
    if strings.len() != wanted.len()
        || !status.is_some_and(|(_, status)| matches!(status.as_str(), "enabled" | "disabled"))
    {
        return None;
    }
    let allowed_profiles = string_array(value("allowed_profiles"))?;
    if !allowed_profiles
        .iter()
        .all(|profile| reads::PROFILES.contains(&profile.as_str()))
    {
        return None;
    }
    let scopes = string_array(value(layout.scopes))?;
    let versions = array_len(value("constraint_versions"))?;
    Some(WorkloadCopied {
        strings,
        allowed_profiles,
        scopes,
        versions,
    })
}

/// The number of elements of `bytes`, a top-level member's value of a file
/// that passed the syntax check, when it is an array.
fn array_len(bytes: &[u8]) -> Option<usize> {
    let mut scanner = Scanner { bytes, at: 0 };
    scanner.expect(b'[').ok()?;
    scanner.whitespace();
    if scanner.peek() == Some(b']') {
        return Some(0);
    }
    let mut count = 0;
    loop {
        scanner.whitespace();
        // An element of the top-level object's member: the second array or
        // object nested, as the syntax check counted it.
        scanner.value(2).ok()?;
        count += 1;
        scanner.whitespace();
        match scanner.next().ok()? {
            b',' => {}
            b']' => return Some(count),
            _ => return None,
        }
    }
}

/// The strings of `bytes`, a value of a file that passed the syntax check,
/// each decoded, in order, when it is an array of strings only.
fn string_array(bytes: &[u8]) -> Option<Vec<String>> {
    let mut scanner = Scanner { bytes, at: 0 };
    scanner.expect(b'[').ok()?;
    let mut strings = Vec::new();
    scanner.whitespace();
    if scanner.peek() == Some(b']') {
        return Some(strings);
    }
    loop {
        scanner.whitespace();
        if scanner.peek() != Some(b'"') {
            return None;
        }
        strings.push(scanner.string().ok()?);
        scanner.whitespace();
        match scanner.next().ok()? {
            b',' => {}
            b']' => return Some(strings),
            _ => return None,
        }
    }
}

/// The members `names` of `file` that `members`, its top-level members as
/// its one scan found them, holds as strings, each decoded ([`Sent`]).
fn sent_strings(file: &[u8], members: &Members, names: &[&'static str]) -> Sent {
    let string = |name: &'static str| {
        let mut scanner = Scanner {
            bytes: &file[members.get(name)?.clone()],
            at: 0,
        };
        let text = (scanner.peek() == Some(b'"')).then(|| scanner.string().ok());
        Some((name, text.flatten()?))
    };
    names.iter().copied().filter_map(string).collect()
}

/// An action create's members (S10b-3; `CreateBody` in
/// `service/src/admin_http/actions.rs`, `deny_unknown_fields`), each
/// required, and no other taken. The first, `action_name`, is immutable: a
/// full update's members are the others (`UpdateBody`, its
/// `expected_revision` appended by the command).
const ACTION_MEMBERS: [&str; 6] = [
    "action_name",
    "required_scopes",
    "accepted_profiles",
    "required_resource_dimensions",
    "live_check_required",
    "status",
];

/// The lists of an action's body, each an array of strings the service
/// copies as sent: `required_scopes`, `accepted_profiles` (each element a
/// stored profile name, its `stored_list` reader) and
/// `required_resource_dimensions`, in [`ACTION_MEMBERS`]' order.
const ACTION_LISTS: [&str; 3] = [
    "required_scopes",
    "accepted_profiles",
    "required_resource_dimensions",
];

/// What an action write's `--body` file sends, as the service reads it
/// (S10b-3). The service has no short disable of an action: an update's
/// body is always the full replacement (`UpdateBody`), and
/// `{"status":"disabled"}` alone is [`ActionBody::Unaccepted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ActionBody {
    /// A body the service takes, with what it copies into the action it
    /// writes ([`ActionCopied`]).
    Copied(ActionCopied),
    /// A body the service never applies as sent (its schema or a database
    /// check refuses it): a member it requires left out or held in another
    /// form, a member it does not take, or a value the table refuses. It is
    /// sent all the same: the service's refusal is the caller's answer,
    /// which need not be about the body (a missing resource server or a
    /// stale revision is answered before a value the table refuses).
    Unaccepted,
}

/// What an action create or full update copies into the action it writes
/// (`CreateBody::into_create`, `UpdateBody::into_changes`), so an applied
/// answer holds it as sent: the string members (`action_name`, a create's,
/// and `status`), decoded ([`Sent`]); each list of [`ACTION_LISTS`], each
/// element decoded, in the file's order with its duplicates; and
/// `live_check_required`. The service stores each list as given, as `jsonb`
/// (`service/src/persistence/registry/audience.rs`, the create and update of
/// a resource action, each list bound as `Json`), which keeps an array's
/// elements, their order and their number, and renders it again as the
/// strings stored. No member is free-form JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionCopied {
    pub(crate) strings: Sent,
    pub(crate) lists: Vec<(&'static str, Vec<String>)>,
    pub(crate) live_check_required: bool,
}

/// The body sent for the `--body` file `file` of an action create
/// (S10b-3): checked, sent as given (the create is never gated, so no flag
/// adds a member), at most [`MAX_BODY_BYTES`]; with what the service reads
/// of it ([`ActionBody`]).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn action_create_body(file: &[u8]) -> Result<(Vec<u8>, ActionBody), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, None, false)?;
    Ok((body, action_body(file, &members, &ACTION_MEMBERS)))
}

/// [`action_create_body`] for an action update, `"expected_revision":N`
/// appended: always a full replacement (`action_name` is immutable, so not
/// among its members).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn action_update_body(
    file: &[u8],
    expected_revision: ExpectedRevision,
) -> Result<(Vec<u8>, ActionBody), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, Some(expected_revision), false)?;
    Ok((body, action_body(file, &members, &ACTION_MEMBERS[1..])))
}

/// What the service reads of an action body whose top-level members are
/// `members`, which must be exactly `names` (a create's, or an update's):
/// `action_name` (when named) a string, `status` `enabled` or `disabled`
/// (its `status` reader), each list of [`ACTION_LISTS`] an array of
/// strings, `accepted_profiles`' each a stored profile name (its
/// `stored_list` reader), and `live_check_required` `true` or `false`;
/// and each value one the table takes (`service/migrations/
/// 0003_resource_servers.sql`, `resource_action` and its list domains,
/// which the service checks only once it writes): `action_name` not
/// empty, at most 2048 bytes and without whitespace or a control character
/// ([`reads::is_destination`]), each scope a scope token
/// ([`reads::is_scope_token`]), each dimension not empty
/// ([`reads::is_name`]; a NUL the syntax check refuses before); else
/// [`ActionBody::Unaccepted`].
fn action_body(file: &[u8], members: &Members, names: &[&'static str]) -> ActionBody {
    action_copied(file, members, names).map_or(ActionBody::Unaccepted, ActionBody::Copied)
}

/// [`action_body`]'s [`ActionCopied`], if the service takes the body.
fn action_copied(file: &[u8], members: &Members, names: &[&'static str]) -> Option<ActionCopied> {
    if members.len() != names.len() || !names.iter().all(|name| members.contains_key(*name)) {
        return None;
    }
    let value = |name: &str| &file[members[name].clone()];
    let wanted: Vec<&'static str> = names
        .iter()
        .copied()
        .filter(|name| matches!(*name, "action_name" | "status"))
        .collect();
    let strings = sent_strings(file, members, &wanted);
    let status = strings.iter().find(|(name, _)| *name == "status");
    if strings.len() != wanted.len()
        || !status.is_some_and(|(_, status)| matches!(status.as_str(), "enabled" | "disabled"))
        || !(strings.iter())
            .all(|(name, text)| *name != "action_name" || reads::is_destination(text))
    {
        return None;
    }
    let mut lists = Vec::new();
    for name in ACTION_LISTS {
        let list = string_array(value(name))?;
        let stored: fn(&str) -> bool = match name {
            "required_scopes" => reads::is_scope_token,
            "accepted_profiles" => |profile| reads::PROFILES.contains(&profile),
            _ => reads::is_name,
        };
        if !list.iter().all(|element| stored(element)) {
            return None;
        }
        lists.push((name, list));
    }
    let live_check_required = match value("live_check_required") {
        b"true" => true,
        b"false" => false,
        _ => return None,
    };
    Some(ActionCopied {
        strings,
        lists,
        live_check_required,
    })
}

/// A service identity create's members (S10b-7; `CreateBody` in
/// `service/src/admin_http/services.rs`, `deny_unknown_fields`), each
/// required, and no other taken.
const SERVICE_CREATE_MEMBERS: [&str; 5] = [
    "name",
    "max_scopes",
    "max_resource_constraints",
    "resource_server_ids",
    "status",
];

/// A service identity full replace's members (`UpdateBody`, its
/// `expected_revision` appended by the command): a create's but
/// `resource_server_ids`, which only the audience routes change.
const SERVICE_UPDATE_MEMBERS: [&str; 4] =
    ["name", "max_scopes", "max_resource_constraints", "status"];

/// The most audiences a service identity create takes: a copy of the
/// service's `MAX_LIST_SET_MEMBERS` (`service/src/admin/workload.rs`; more
/// is `ListSetTooLarge`, 400), which the client cannot import. An audience
/// add's answer holds at most as many too (`super::service_write`).
pub(crate) const MAX_SERVICE_AUDIENCES: usize = 1_024;

/// The most arrays and objects nested that the service's reader takes, its
/// top-level object included: 127, one fewer than [`MAX_BODY_DEPTH`]
/// (`serde_json`'s recursion limit of 128 refuses the 128th).
const SERVICE_READ_DEPTH: usize = MAX_BODY_DEPTH - 1;

/// The widest `expected_revision` an update can send: 2^63 - 1, 19 digits.
const WIDEST_REVISION: i64 = i64::MAX;

/// What a service identity write's `--body` file sends, as the service
/// reads it (S10b-7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServiceBody {
    /// An update's short disable (`PatchBody::Disable`, as a resource
    /// server's: exactly `status` `"disabled"` and `expected_revision`): the
    /// file's one top-level member `status`, the string `disabled`. Only
    /// its answer (and an audience removal's, or a read) may hold
    /// `max_resource_constraints` `null`.
    ShortDisable,
    /// A body the service takes, with what it copies into the identity it
    /// writes ([`ServiceCopied`]).
    Copied(ServiceCopied),
    /// A body the service never applies as sent (its schema, its list-set
    /// bound or a database check refuses it): a member it requires left out
    /// or held in another form, a member it does not take, or a value it or
    /// the database refuses. It is sent all the same: the service's refusal
    /// is the caller's answer, which need not be about the body (a missing
    /// tenant or service, or a stale revision, is answered before a value
    /// the database refuses).
    Unaccepted,
}

/// What a service identity create or full replace copies into the identity
/// it writes (`CreateBody`, `UpdateBody::into_changes`), so an applied
/// answer holds it as sent: `name` and `status`, decoded; `max_scopes`, each
/// element decoded, in the file's order with its duplicates (stored as
/// given, as `jsonb`); `max_resource_constraints` as a JSON value, its
/// strings decoded and its numbers as written (stored as `jsonb`, which
/// orders an object's members its own way and renders a number again, so
/// it is compared member by member and a number by its value,
/// `super::service_write`); and a create's `resource_server_ids`, sorted
/// byte-wise, as the service answers them (one row each, read in that
/// order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ServiceCopied {
    pub(crate) name: String,
    pub(crate) status: String,
    pub(crate) max_scopes: Vec<String>,
    pub(crate) max_resource_constraints: Value,
    pub(crate) resource_server_ids: Option<Vec<String>>,
}

/// The body sent for the `--body` file `file` of a service identity create
/// (S10b-7): checked, sent as given (the create is never gated, so no flag
/// adds a member), at most [`MAX_BODY_BYTES`]; with what the service reads
/// of it ([`ServiceBody::Copied`] or [`ServiceBody::Unaccepted`]).
///
/// The service has no short enable: a disabled service identity is enabled
/// by a full replace, which carries its `name`, `max_scopes` and
/// `max_resource_constraints` back. So a body the service takes is refused
/// here when the widest such update could not fit the route's bound
/// ([`widest_update`]), or a service written so could not be enabled again
/// with those values once disabled.
///
/// # Errors
///
/// [`BodyError`]: the file is not sent; [`BodyError::NoRoomToEnable`] for
/// a body that leaves no room for that update.
pub(crate) fn service_create_body(file: &[u8]) -> Result<(Vec<u8>, ServiceBody), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, None, false)?;
    let read = service_body(file, &members, &SERVICE_CREATE_MEMBERS);
    if let ServiceBody::Copied(copied) = &read {
        room_to_enable(copied)?;
    }
    Ok((body, read))
}

/// [`service_create_body`] for a service identity update,
/// `"expected_revision":N` appended; the short disable is
/// [`ServiceBody::ShortDisable`], any other body read as a full replace
/// (`resource_server_ids` is not among its members). A full replace that
/// disables is held to the widest update as a create is; one that enables
/// is held to its own body only, so that the enable of stored values its
/// body fits is never refused here.
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn service_update_body(
    file: &[u8],
    expected_revision: ExpectedRevision,
) -> Result<(Vec<u8>, ServiceBody), BodyError> {
    let (body, members) = scanned_body(file, MAX_BODY_BYTES, Some(expected_revision), false)?;
    let short = members.len() == 1
        && sent_strings(file, &members, &["status"]) == [("status", "disabled".to_owned())];
    let read = if short {
        ServiceBody::ShortDisable
    } else {
        service_body(file, &members, &SERVICE_UPDATE_MEMBERS)
    };
    if let ServiceBody::Copied(copied) = &read
        && copied.status == "disabled"
    {
        room_to_enable(copied)?;
    }
    Ok((body, read))
}

/// What the service reads of a service identity body whose top-level
/// members are `members`, which must be exactly `names` (a create's or a
/// full replace's): `name` and `status` strings, `status` `enabled` or
/// `disabled` (its `status` reader), `max_scopes` an array of strings,
/// `max_resource_constraints` an object, and a create's
/// `resource_server_ids` an array of strings; and each value one the
/// service and its tables take (`service/migrations/
/// 0004_trust_binding_grant.sql`, `service_identity` and
/// `service_identity_resource_server`, checked only once it writes):
/// `name` not empty, at most 2048 bytes and without whitespace or a
/// control character ([`reads::is_destination`]), each scope a scope token
/// ([`reads::is_scope_token`]), `max_resource_constraints` nested at most
/// as deep as the service's reader takes, with each number in its range
/// ([`Scanner::service_value`]), and at most [`MAX_SERVICE_AUDIENCES`]
/// audiences, each 1 to 255 bytes (its column's bound; an empty one is no
/// assigned resource server's) and none twice (the table's primary key);
/// else [`ServiceBody::Unaccepted`]. Whether each audience is assigned to
/// the tenant, and whether the name is free, are the service's to decide.
fn service_body(file: &[u8], members: &Members, names: &[&'static str]) -> ServiceBody {
    service_copied(file, members, names).map_or(ServiceBody::Unaccepted, ServiceBody::Copied)
}

/// [`service_body`]'s [`ServiceCopied`], if the service takes the body.
fn service_copied(file: &[u8], members: &Members, names: &[&'static str]) -> Option<ServiceCopied> {
    if members.len() != names.len() || !names.iter().all(|name| members.contains_key(*name)) {
        return None;
    }
    let value = |name: &str| &file[members[name].clone()];
    let strings = sent_strings(file, members, &["name", "status"]);
    let [(_, name), (_, status)] = <[_; 2]>::try_from(strings).ok()?;
    if !reads::is_destination(&name) || !matches!(status.as_str(), "enabled" | "disabled") {
        return None;
    }
    let max_scopes = string_array(value("max_scopes"))?;
    if !max_scopes.iter().all(|scope| reads::is_scope_token(scope)) {
        return None;
    }
    let mut scanner = Scanner {
        bytes: value("max_resource_constraints"),
        at: 0,
    };
    let max_resource_constraints = scanner
        .service_value(1)
        .filter(|value| matches!(value, Value::Object(_)))?;
    let resource_server_ids = match members.get("resource_server_ids") {
        None => None,
        Some(range) => {
            let mut ids = string_array(&file[range.clone()])?;
            ids.sort_unstable();
            let distinct = ids.windows(2).all(|pair| pair[0] != pair[1]);
            let stored = ids
                .iter()
                .all(|id| reads::is_stored_id(id, reads::MAX_ID_BYTES));
            if !distinct || !stored || ids.len() > MAX_SERVICE_AUDIENCES {
                return None;
            }
            Some(ids)
        }
    };
    Some(ServiceCopied {
        name,
        status,
        max_scopes,
        max_resource_constraints,
        resource_server_ids,
    })
}

/// The bytes of the widest full replace that carries `copied`'s `name`,
/// `max_scopes` and `max_resource_constraints` back: `{"name":...,
/// "max_scopes":...,"max_resource_constraints":...,"status":"enabled",
/// "expected_revision":9223372036854775807}`, each value written with no
/// whitespace, each string with the fewest escapes JSON allows (only `"`,
/// `\` and the control characters escaped, each as `\n` and the like where
/// JSON has a short escape, else as `\u00XX`) and each number as short as
/// the service reads it the same ([`number_len`]): the smallest body that
/// update can send.
fn widest_update(copied: &ServiceCopied) -> usize {
    const FRAME: &str = "{\"name\":,\"max_scopes\":,\"max_resource_constraints\":,\"status\":\
                         \"enabled\",\"expected_revision\":}";
    let scopes = Value::Array(
        copied
            .max_scopes
            .iter()
            .map(|scope| Value::String(scope.clone()))
            .collect(),
    );
    FRAME.len()
        + WIDEST_REVISION.to_string().len()
        + string_len(&copied.name)
        + encoded_len(&scopes)
        + encoded_len(&copied.max_resource_constraints)
}

/// [`BodyError::NoRoomToEnable`] when [`widest_update`] of `copied` is over
/// [`MAX_BODY_BYTES`].
fn room_to_enable(copied: &ServiceCopied) -> Result<(), BodyError> {
    if widest_update(copied) > MAX_BODY_BYTES {
        Err(BodyError::NoRoomToEnable(MAX_BODY_BYTES))
    } else {
        Ok(())
    }
}

/// The integer the number written `text` is, when the service's reader
/// (`serde_json` without `arbitrary_precision`) keeps it whole: written
/// with no fraction and no exponent, and from 0 to 2^64 - 1 or from -2^63
/// to -1 (it reads `-0` as the binary64 -0.0). It reads any other number
/// as a binary64, correctly rounded.
pub(crate) fn whole_number(text: &str) -> Option<i128> {
    if text.contains(['.', 'e', 'E']) {
        return None;
    }
    let integer = text.parse::<i128>().ok()?;
    let kept = if text.starts_with('-') {
        integer != 0 && i64::try_from(integer).is_ok()
    } else {
        u64::try_from(integer).is_ok()
    };
    kept.then_some(integer)
}

/// The fewest bytes of a JSON number the service reads as it reads the
/// number written `text` (of a file that passed [`Scanner::service_value`]):
/// an integer it keeps whole ([`whole_number`]) as written (JSON writes an
/// integer one way, and any other form is read as a binary64); any other
/// as the shortest of the file's text and the forms with the fewest
/// significant digits that read back as the same binary64 (`d.ddde-5`,
/// `ddde-7`, `0.0000ddd`, `ddd.dd`, `ddd00.0`).
fn number_len(text: &str) -> usize {
    if whole_number(text).is_some() {
        return text.len();
    }
    let Ok(value) = text.parse::<f64>() else {
        return text.len();
    };
    // Rust's `{:e}` writes the fewest digits that read back as the value.
    let scientific = format!("{:e}", value.abs());
    let Some((mantissa, exponent)) = scientific.split_once('e') else {
        return text.len();
    };
    let Ok(exponent) = exponent.parse::<i64>() else {
        return text.len();
    };
    let digits =
        i64::try_from(mantissa.bytes().filter(u8::is_ascii_digit).count()).unwrap_or(i64::MAX / 4);
    let written = |number: i64| i64::try_from(number.to_string().len()).unwrap_or(i64::MAX / 4);
    // The value is `ddd` times ten to `scale`.
    let scale = exponent - (digits - 1);
    let positional = if scale >= 0 {
        digits + scale + 2
    } else if -scale < digits {
        digits + 1
    } else {
        2 - scale
    };
    let undotted = digits + 1 + written(scale);
    let dotted = if digits > 1 {
        digits + 2 + written(exponent)
    } else {
        undotted
    };
    let shortest = positional.min(undotted).min(dotted);
    let sign = usize::from(value.is_sign_negative());
    usize::try_from(shortest).map_or(text.len(), |shortest| (shortest + sign).min(text.len()))
}

/// The bytes of `value` written with no whitespace, each string as
/// [`string_len`] counts it, each number as [`number_len`] counts it.
fn encoded_len(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(true) => 4,
        Value::Bool(false) => 5,
        Value::Number(text) => number_len(text),
        Value::String(text) => string_len(text),
        Value::Array(elements) => {
            2 + elements.iter().map(encoded_len).sum::<usize>() + elements.len().saturating_sub(1)
        }
        Value::Object(members) => {
            2 + members
                .iter()
                .map(|(name, value)| string_len(name) + 1 + encoded_len(value))
                .sum::<usize>()
                + members.len().saturating_sub(1)
        }
    }
}

/// The bytes of `text` as a JSON string with the fewest escapes: its
/// quotes, `"` and `\` as two bytes each, a control character as two
/// (`\b`, `\f`, `\n`, `\r`, `\t`) or six (`\u00XX`), any other character
/// as its UTF-8.
fn string_len(text: &str) -> usize {
    2 + text
        .chars()
        .map(|character| match character {
            '"' | '\\' | '\u{8}' | '\u{c}' | '\n' | '\r' | '\t' => 2,
            '\0'..='\u{1f}' => 6,
            other => other.len_utf8(),
        })
        .sum::<usize>()
}

/// The members of a keyset version create's body that the service copies
/// into the version ([`copied_members`]): `status`, `effective_at` and
/// `expires_at`, in that order.
pub(crate) type Copied = [(&'static str, Value); 3];

/// The body sent for the `--body` file `file` of a keyset version's
/// create: checked, then with `"acknowledge_widening":true` appended when
/// `acknowledge_widening` (the module docs), at most
/// [`MAX_KEYSET_BODY_BYTES`]. The create takes no `expected_revision`.
/// With it, the members the service copies into the version, taken from
/// the same scan ([`copied_members`]): `None` when the file lacks one or
/// holds one in a form the service refuses (it is still sent: the
/// service's 400 is the caller's answer).
///
/// # Errors
///
/// [`BodyError`]: the file is not sent.
pub(crate) fn keyset_body(
    file: &[u8],
    acknowledge_widening: bool,
) -> Result<(Vec<u8>, Option<Copied>), BodyError> {
    let (body, members) = scanned_body(file, MAX_KEYSET_BODY_BYTES, None, acknowledge_widening)?;
    Ok((body, copied_members(file, &members)))
}

/// The trust source writes' bodies and [`keyset_body`], with the route's
/// `cap`: the body, and the file's top-level members, each with where its
/// value is.
fn scanned_body(
    file: &[u8],
    cap: usize,
    expected_revision: Option<ExpectedRevision>,
    acknowledge_widening: bool,
) -> Result<(Vec<u8>, Members), BodyError> {
    // The file's own cap, before any scan: the reader caps what it reads,
    // but a caller of the library may hand over any bytes.
    if file.len() > cap {
        return Err(BodyError::FileTooLarge(cap));
    }
    let names = top_level_names(file).map_err(BodyError::Syntax)?;
    if names.contains_key("acknowledge_widening") {
        return Err(BodyError::FlagMember(FlagMember::AcknowledgeWidening));
    }
    if expected_revision.is_some() && names.contains_key("expected_revision") {
        return Err(BodyError::FlagMember(FlagMember::ExpectedRevision));
    }
    let mut added = Vec::new();
    if let Some(revision) = expected_revision {
        added.push(format!("\"expected_revision\":{}", revision.get()));
    }
    if acknowledge_widening {
        added.push("\"acknowledge_widening\":true".to_owned());
    }
    if added.is_empty() {
        return Ok((file.to_vec(), names));
    }
    // The object's final `}`, after which only whitespace follows.
    let close = file.trim_ascii_end().len() - 1;
    let mut body = file[..close].to_vec();
    for (at, member) in added.iter().enumerate() {
        if at > 0 || !names.is_empty() {
            body.push(b',');
        }
        body.extend_from_slice(member.as_bytes());
    }
    body.push(b'}');
    if body.len() > cap {
        return Err(BodyError::TooLarge(cap));
    }
    Ok((body, names))
}

/// The members of a keyset version create's `--body` file that the service
/// copies into the version it creates (`service/src/admin_http/keysets.rs`,
/// `create`): `status`, `effective_at` and `expires_at`, each as the
/// service's answer writes it (`enabled` or `disabled`; an integer of 64
/// bits in its shortest form; `null` for no expiry), from `members`, the
/// file's top-level members as its one scan found them. The service
/// requires all three (`CreateBody`): `None` when the file leaves one out
/// or holds one in another form (another type or status, `-0`, a fraction,
/// an exponent, an integer beyond 64 bits), which the service refuses (400
/// `invalid_request`, its schema), or when the two times are a window it
/// refuses (400 `invalid_request`, its `window`: a time outside its range,
/// an `expires_at` not after `effective_at`; [`reads::is_window`], the
/// version read's own rule). The values are compared with the answer
/// only, never shown.
fn copied_members(file: &[u8], members: &Members) -> Option<Copied> {
    let member = |name: &'static str| {
        let text = str::from_utf8(&file[members.get(name)?.clone()]).ok()?;
        copied(name, text).map(|value| (name, value))
    };
    let copied = [
        member("status")?,
        member("effective_at")?,
        member("expires_at")?,
    ];
    reads::is_window(&copied[1].1, &copied[2].1).then_some(copied)
}

/// The value `text` of the copied member `name` ([`copied_members`]), as
/// the service's answer writes it, if the service takes it: a status is
/// the string `enabled` or `disabled` (its `status` reader), escapes
/// decoded.
fn copied(name: &str, text: &str) -> Option<Value> {
    if name == "status" {
        let mut scanner = Scanner {
            bytes: text.as_bytes(),
            at: 0,
        };
        return (scanner.peek() == Some(b'"'))
            .then(|| scanner.string().ok())
            .flatten()
            .filter(|status| matches!(status.as_str(), "enabled" | "disabled"))
            .map(Value::String);
    }
    if name == "expires_at" && text == "null" {
        return Some(Value::Null);
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    let shortest = text == "0"
        || digits.starts_with(|digit: char| matches!(digit, '1'..='9'))
            && digits.bytes().all(|byte| byte.is_ascii_digit());
    (shortest && text.parse::<i64>().is_ok()).then(|| Value::Number(text.to_owned()))
}

/// An object's member names, each with where its value is in the file.
type Members = BTreeMap<String, Range<usize>>;

/// The top-level member names of `file`, once it passed the syntax check,
/// each with where its value is in it.
fn top_level_names(file: &[u8]) -> Result<Members, Syntax> {
    let text = str::from_utf8(file).map_err(|_| Syntax::NotUtf8)?;
    if text.starts_with('\u{feff}') {
        return Err(Syntax::ByteOrderMark);
    }
    let mut scanner = Scanner {
        bytes: text.as_bytes(),
        at: 0,
    };
    scanner.whitespace();
    if scanner.peek() != Some(b'{') {
        return Err(Syntax::NotAnObject);
    }
    let names = scanner.object(1)?;
    scanner.whitespace();
    if scanner.at != scanner.bytes.len() {
        return Err(Syntax::AfterValue);
    }
    Ok(names)
}

/// A position in a file that is UTF-8.
struct Scanner<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Scanner<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    /// The next byte, stepped over.
    fn next(&mut self) -> Result<u8, Syntax> {
        let byte = self.peek().ok_or(Syntax::NotJson)?;
        self.at += 1;
        Ok(byte)
    }

    /// Steps over `byte`, which must be next.
    fn expect(&mut self, byte: u8) -> Result<(), Syntax> {
        if self.next()? == byte {
            Ok(())
        } else {
            Err(Syntax::NotJson)
        }
    }

    /// Steps over JSON's whitespace: SP, HTAB, LF and CR.
    fn whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    /// A value, inside `depth` arrays and objects.
    fn value(&mut self, depth: usize) -> Result<(), Syntax> {
        match self.peek() {
            Some(b'{') => self.object(depth + 1).map(drop),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(drop),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b't') => self.word(b"true"),
            Some(b'f') => self.word(b"false"),
            Some(b'n') => self.word(b"null"),
            _ => Err(Syntax::NotJson),
        }
    }

    /// The value next, of a file that passed the syntax check, as a
    /// [`Value`] (strings decoded, numbers as written), when the service's
    /// reader takes it inside `depth` arrays and objects: at most
    /// [`SERVICE_READ_DEPTH`] nested in all, and each number finite as a
    /// binary64 (`serde_json`, without `arbitrary_precision`, reads a number
    /// that is not an integer of 64 bits as one, correctly rounded, and
    /// refuses one out of its range, 400; Rust's parse rounds the same way);
    /// else `None`.
    fn service_value(&mut self, depth: usize) -> Option<Value> {
        match self.peek()? {
            open @ (b'{' | b'[') => {
                if depth >= SERVICE_READ_DEPTH {
                    return None;
                }
                self.at += 1;
                let close = if open == b'{' { b'}' } else { b']' };
                let mut members = Vec::new();
                let mut elements = Vec::new();
                self.whitespace();
                if self.peek() != Some(close) {
                    loop {
                        self.whitespace();
                        if open == b'{' {
                            let name = self.string().ok()?;
                            self.whitespace();
                            self.expect(b':').ok()?;
                            self.whitespace();
                            members.push((name, self.service_value(depth + 1)?));
                        } else {
                            elements.push(self.service_value(depth + 1)?);
                        }
                        self.whitespace();
                        if self.peek() != Some(b',') {
                            break;
                        }
                        self.at += 1;
                    }
                }
                self.expect(close).ok()?;
                Some(if open == b'{' {
                    Value::Object(members)
                } else {
                    Value::Array(elements)
                })
            }
            b'"' => self.string().ok().map(Value::String),
            b't' => self.word(b"true").ok().map(|()| Value::Bool(true)),
            b'f' => self.word(b"false").ok().map(|()| Value::Bool(false)),
            b'n' => self.word(b"null").ok().map(|()| Value::Null),
            _ => {
                let start = self.at;
                self.number().ok()?;
                let text = str::from_utf8(&self.bytes[start..self.at]).ok()?;
                let finite = text.parse::<f64>().is_ok_and(f64::is_finite);
                finite.then(|| Value::Number(text.to_owned()))
            }
        }
    }

    fn word(&mut self, word: &[u8]) -> Result<(), Syntax> {
        if self.bytes[self.at..].starts_with(word) {
            self.at += word.len();
            Ok(())
        } else {
            Err(Syntax::NotJson)
        }
    }

    /// An object, the `depth`th array or object nested: its member names,
    /// each with where its value is in the file.
    fn object(&mut self, depth: usize) -> Result<Members, Syntax> {
        if depth > MAX_BODY_DEPTH {
            return Err(Syntax::TooDeep);
        }
        self.expect(b'{')?;
        let mut names = Members::new();
        self.whitespace();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(names);
        }
        loop {
            self.whitespace();
            let name = self.string()?;
            if names.contains_key(&name) {
                return Err(Syntax::DuplicateMember);
            }
            self.whitespace();
            self.expect(b':')?;
            self.whitespace();
            let start = self.at;
            self.value(depth)?;
            names.insert(name, start..self.at);
            self.whitespace();
            match self.next()? {
                b',' => {}
                b'}' => return Ok(names),
                _ => return Err(Syntax::NotJson),
            }
        }
    }

    /// An array, the `depth`th array or object nested.
    fn array(&mut self, depth: usize) -> Result<(), Syntax> {
        if depth > MAX_BODY_DEPTH {
            return Err(Syntax::TooDeep);
        }
        self.expect(b'[')?;
        self.whitespace();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(());
        }
        loop {
            self.whitespace();
            self.value(depth)?;
            self.whitespace();
            match self.next()? {
                b',' => {}
                b']' => return Ok(()),
                _ => return Err(Syntax::NotJson),
            }
        }
    }

    /// A string, unescaped.
    fn string(&mut self) -> Result<String, Syntax> {
        self.expect(b'"')?;
        // The text is UTF-8, and each escape is a whole character: the
        // bytes collected are UTF-8.
        let mut out = Vec::new();
        loop {
            match self.next()? {
                b'"' => return String::from_utf8(out).map_err(|_| Syntax::NotJson),
                b'\\' => {
                    let escaped = match self.next()? {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => self.unicode()?,
                        _ => return Err(Syntax::NotJson),
                    };
                    if escaped == '\0' {
                        return Err(Syntax::Nul);
                    }
                    out.extend_from_slice(escaped.encode_utf8(&mut [0; 4]).as_bytes());
                }
                0x00..=0x1f => return Err(Syntax::NotJson),
                byte => out.push(byte),
            }
        }
    }

    /// The character of a `\u` escape (its `u` read): four hexadecimal
    /// digits, a high surrogate only with a `\u` low surrogate after it.
    fn unicode(&mut self) -> Result<char, Syntax> {
        let high = self.code_unit()?;
        let code = match high {
            0xd800..=0xdbff => {
                self.expect(b'\\')?;
                self.expect(b'u')?;
                let low = self.code_unit()?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return Err(Syntax::NotJson);
                }
                0x1_0000 + ((high - 0xd800) << 10) + (low - 0xdc00)
            }
            code => code,
        };
        // A lone low surrogate is no character.
        char::from_u32(code).ok_or(Syntax::NotJson)
    }

    /// Four hexadecimal digits, of either case.
    fn code_unit(&mut self) -> Result<u32, Syntax> {
        let mut unit = 0;
        for _ in 0..4 {
            let digit = char::from(self.next()?)
                .to_digit(16)
                .ok_or(Syntax::NotJson)?;
            unit = unit << 4 | digit;
        }
        Ok(unit)
    }

    /// `-`? (`0` | a nonzero digit and digits), then `.` and digits, then
    /// `e` or `E`, a sign and digits, each part but the integer optional.
    fn number(&mut self) -> Result<(), Syntax> {
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.next()? {
            b'0' => {}
            b'1'..=b'9' => self.digits(),
            _ => return Err(Syntax::NotJson),
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            self.some_digits()?;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.some_digits()?;
        }
        Ok(())
    }

    /// Steps over the digits next, if any.
    fn digits(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.at += 1;
        }
    }

    /// Steps over the digits next, at least one.
    fn some_digits(&mut self) -> Result<(), Syntax> {
        let start = self.at;
        self.digits();
        if self.at > start {
            Ok(())
        } else {
            Err(Syntax::NotJson)
        }
    }
}

#[cfg(test)]
mod tests;
