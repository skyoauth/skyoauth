//! The remote client's HTTP/1.1, by hand and bounded
//! (`docs/proposals/operator-cli-remote.md`, "HTTP"): the bytes of a
//! request, and a strict parser of one response, on bytes the caller
//! received. No I/O here.
//!
//! # The request
//!
//! `GET <target> HTTP/1.1` (a read), `POST`, `PATCH` or `DELETE <target>
//! HTTP/1.1` (a write, each with a JSON body), then `Host` (the server name
//! and the port), `Accept: application/json`, for a write `Content-Type:
//! application/json` and `Content-Length` (its body follows the head) and,
//! on the connection's last request,
//! `Connection: close`; no `Expect`, no `Transfer-Encoding`, no
//! `Accept-Encoding`, no cookie, no proxy. The target ([`Request`]) is
//! built from the client's constants ([`INSTANCE_IDENTITY_PATH`], the
//! route's segments, a query's names) and path values that passed their
//! allowlist ([`PathValue`]), never from raw text of the command line or
//! of a response. A list sends no `limit`: its query is `after` alone, or
//! none.
//!
//! # The response
//!
//! Anything but the grammar below is [`Malformed`]:
//!
//! - the status line `HTTP/1.1 SP 3DIGIT SP reason CRLF`, the reason
//!   printable ASCII, SP or HTAB (it may be empty), the line at most
//!   [`MAX_STATUS_LINE_BYTES`] with its CRLF; every other version is
//!   refused, and so are a status below 200 (1xx included), every 3xx (no
//!   redirect is followed) and 204;
//! - header fields `name ":" OWS value OWS CRLF`, the name a token compared
//!   case-insensitively, the value visible ASCII, SP and HTAB; no obs-fold
//!   (a line that begins with SP or HTAB), no bare LF or CR, no NUL; at most
//!   [`MAX_HEADER_FIELDS`] fields, each line at most
//!   [`MAX_HEADER_LINE_BYTES`] with its CRLF, the whole block, status line
//!   and final empty line included, at most [`MAX_HEADER_BLOCK_BYTES`];
//! - `Content-Length` exactly once, ASCII digits only (no sign, no list, no
//!   whitespace inside), at most the body cap: the route's for a 2xx, else
//!   [`MAX_ERROR_BODY_BYTES`]; `Content-Type` exactly once,
//!   `application/json` with no parameter, compared case-insensitively;
//! - no `Transfer-Encoding` (so no chunked framing) and no
//!   `Content-Encoding`;
//! - the body: exactly `Content-Length` bytes. The parser says how many
//!   bytes the response took, and the caller refuses any byte it already
//!   received after them.
//!
//! `Connection` and `Retry-After` are kept: whether a `Connection` field's
//! token list held `close` (`keep-alive, close` does), which refuses a
//! response that is not its connection's last, and every `Retry-After`
//! value, for the writes whose exit code it decides (it decides nothing
//! for a read). Other fields are ignored. An error carries no byte of the
//! response.

use std::fmt;

use super::config::PathValue;

/// The instance-identity read's path (public-api §7.1, OQ-API-16).
pub const INSTANCE_IDENTITY_PATH: &str = "/admin/v1/instance-identity";

/// The longest status line, its CRLF included.
pub const MAX_STATUS_LINE_BYTES: usize = 256;

/// The longest header field line, its CRLF included.
pub const MAX_HEADER_LINE_BYTES: usize = 1024;

/// The most header fields.
pub const MAX_HEADER_FIELDS: usize = 32;

/// The largest header block: the status line, the fields and the empty
/// line that ends them, with their CRLFs.
pub const MAX_HEADER_BLOCK_BYTES: usize = 8 * 1024;

/// The largest body of a response that is not a 2xx (an error body; the
/// longest of the catalogue is under 50 bytes).
pub const MAX_ERROR_BODY_BYTES: usize = 256;

/// The largest body of the instance-identity read's 2xx.
pub const MAX_INSTANCE_IDENTITY_BODY_BYTES: usize = 1024;

/// The largest 2xx body of a single object read (an operation's, a trust
/// source's): 1 MiB (the lead's ruling of 2026-12-17, "Caps per route": a
/// source written from a 64 KiB body can read back longer, and an
/// operation's `plan` is a JSON string whose escapes can double it).
pub const MAX_OBJECT_BODY_BYTES: usize = 1024 * 1024;

/// The largest 2xx body of a list page, of every list: 1 MiB, the server's
/// page budget. The service trims a page to it (`page_body::trim`) in the
/// operations, the trust sources, the keysets, the keyset versions and
/// every workload list this client reads (the resource servers, tenant
/// assignments, actions, checker identities, tenants, principals, service
/// identities, principal bindings and service grants). Each holds a page
/// to it except a page of one element, listed alone whatever its size: an
/// envelope and cursor can push a one-element page over the cap. The other
/// lists (the egress allowlist, the operators, the credentials and the
/// role bindings) do not trim, so their pages are held to it only by this
/// client's refusal. Any page over it, such a page included, is refused.
pub const MAX_PAGE_BODY_BYTES: usize = 1024 * 1024;

/// The largest 2xx body of a write (an approve's, a cancel's, a reject's, a
/// trust source's create, update or disable): 1 MiB (the lead's ruling of
/// 2026-12-17, "Caps per route": a write answers the object it applied,
/// which can read back longer than the 64 KiB body that wrote it).
pub const MAX_WRITE_BODY_BYTES: usize = 1024 * 1024;

/// The largest 2xx body of a dry run (public-api API-164): 2 MiB and 64
/// KiB. A dry run answers up to two renderings of what its write changes,
/// each one as long as the write's own answer
/// ([`MAX_WRITE_BODY_BYTES`]): the `before` and the `after` of an update's
/// changed members, or the two objects of a create that makes two (an
/// operator enroll, a service create); the rest of the answer (its mode,
/// events, member names and paths) is a few hundred bytes. A pending
/// write's preview is an operation without its ID and digest, under an
/// operation read's 1 MiB.
pub const MAX_DRY_RUN_BODY_BYTES: usize = 2 * MAX_WRITE_BODY_BYTES + 64 * 1024;

/// The prefix of every admin path.
const ADMIN_PREFIX: &str = "/admin/v1";

/// The prefix of every dry run's path, in place of [`ADMIN_PREFIX`]
/// (public-api API-164).
const DRY_RUN_PREFIX: &str = "/admin/v1/dry-run";

/// A request's method.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Method {
    /// `GET`: a read.
    Get,
    /// `POST` with a JSON body: a write.
    Post,
    /// `PATCH` with a JSON body: a write.
    Patch,
    /// `DELETE` with a JSON body: a write (S10b-4, a checker's tenant
    /// removal, whose body carries the revision; OQ-WR-8).
    Delete,
}

/// A segment of a path under `/admin/v1`.
pub(crate) enum Segment<'a> {
    /// A constant of the client's.
    Fixed(&'static str),
    /// A path value, checked by its allowlist.
    Value(&'a PathValue),
}

/// One request: its method, its target (the path, built only from the
/// client's constants and [`PathValue`]s, never from raw text, then the
/// query, whose names are constants and whose values are path values, so
/// nothing in it needs percent-encoding), its body (a write's JSON, built
/// by the client; none for a read), and the cap of its 2xx body. `Debug`
/// prints the method alone: never the target, which holds the command
/// line's IDs, or the body.
pub struct Request {
    method: Method,
    target: String,
    body: Vec<u8>,
    success_cap: usize,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Request({:?} ..)", self.method)
    }
}

impl Request {
    /// A `GET` of `/admin/v1` and `segments`, with `query` (each name and
    /// its value, in order; none: no `?`), whose 2xx body is at most
    /// `success_cap` bytes.
    pub(crate) fn get(
        segments: &[Segment<'_>],
        query: &[(&'static str, &PathValue)],
        success_cap: usize,
    ) -> Self {
        Self {
            method: Method::Get,
            target: target(segments, query),
            body: Vec::new(),
            success_cap,
        }
    }

    /// A `POST` of `/admin/v1` and `segments` with the JSON `body`, whose
    /// 2xx body is at most `success_cap` bytes.
    pub(crate) fn post(segments: &[Segment<'_>], body: Vec<u8>, success_cap: usize) -> Self {
        Self::write(Method::Post, segments, body, success_cap)
    }

    /// A `PATCH` of `/admin/v1` and `segments` with the JSON `body`, whose
    /// 2xx body is at most `success_cap` bytes.
    pub(crate) fn patch(segments: &[Segment<'_>], body: Vec<u8>, success_cap: usize) -> Self {
        Self::write(Method::Patch, segments, body, success_cap)
    }

    /// A `DELETE` of `/admin/v1` and `segments` with the JSON `body`, sent
    /// as a `PATCH` is, whose 2xx body is at most `success_cap` bytes.
    pub(crate) fn delete(segments: &[Segment<'_>], body: Vec<u8>, success_cap: usize) -> Self {
        Self::write(Method::Delete, segments, body, success_cap)
    }

    fn write(method: Method, segments: &[Segment<'_>], body: Vec<u8>, success_cap: usize) -> Self {
        Self {
            method,
            target: target(segments, &[]),
            body,
            success_cap,
        }
    }

    /// The instance-identity read.
    pub(crate) fn instance_identity() -> Self {
        Self {
            method: Method::Get,
            target: INSTANCE_IDENTITY_PATH.to_owned(),
            body: Vec::new(),
            success_cap: MAX_INSTANCE_IDENTITY_BODY_BYTES,
        }
    }

    /// The dry run of this write (public-api API-164): the same method and
    /// body, its target's `/admin/v1` prefix replaced by
    /// `/admin/v1/dry-run`, and its 2xx body at most
    /// [`MAX_DRY_RUN_BODY_BYTES`]. Every target begins with the prefix
    /// ([`target`]), so nothing else of it changes. A read has no dry run,
    /// and is returned as it is: only a write's request is given here.
    pub(crate) fn dry_run(self) -> Self {
        if self.method == Method::Get {
            return self;
        }
        let path = self
            .target
            .strip_prefix(ADMIN_PREFIX)
            .unwrap_or(&self.target);
        Self {
            target: format!("{DRY_RUN_PREFIX}{path}"),
            success_cap: MAX_DRY_RUN_BODY_BYTES,
            ..self
        }
    }

    /// The request's method.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// The cap of the 2xx body.
    pub(crate) const fn success_cap(&self) -> usize {
        self.success_cap
    }

    /// The request's bytes on `host` (the server name and the port, as
    /// `Host` takes them), with `Connection: close` when `last`: a write's
    /// head then its body.
    pub(crate) fn bytes(&self, host: &str, last: bool) -> Vec<u8> {
        let method = match self.method {
            Method::Get => return get_request(host, &self.target, last),
            Method::Post => "POST",
            Method::Patch => "PATCH",
            Method::Delete => "DELETE",
        };
        let mut request = format!(
            "{method} {} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n",
            self.target,
            self.body.len()
        );
        if last {
            request.push_str("Connection: close\r\n");
        }
        request.push_str("\r\n");
        let mut request = request.into_bytes();
        request.extend_from_slice(&self.body);
        request
    }
}

/// The target of `/admin/v1`, `segments` and `query`.
fn target(segments: &[Segment<'_>], query: &[(&'static str, &PathValue)]) -> String {
    let mut target = ADMIN_PREFIX.to_owned();
    for segment in segments {
        target.push('/');
        target.push_str(match segment {
            Segment::Fixed(text) => text,
            Segment::Value(value) => value.as_str(),
        });
    }
    for (at, (name, value)) in query.iter().enumerate() {
        target.push(if at == 0 { '?' } else { '&' });
        target.push_str(name);
        target.push('=');
        target.push_str(value.as_str());
    }
    target
}

/// The admin API's error catalogue
/// (`tests/conformance/fixtures/_wire/errors.v1.json`): each code with its
/// one HTTP status.
pub const ERROR_CODES: [(&str, u16); 11] = [
    ("unauthenticated", 401),
    ("forbidden", 403),
    ("not_found", 404),
    ("invalid_request", 400),
    ("stale_revision", 409),
    ("conflict", 409),
    ("not_approvable", 409),
    ("tenant_disabled", 409),
    ("widening_not_acknowledged", 422),
    ("server_error", 500),
    ("auth_unavailable", 503),
];

/// Why a response is not the response it must be. Carries no byte of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Malformed {
    /// The status line is not `HTTP/1.1 SP 3DIGIT SP reason`.
    StatusLine,
    /// Another HTTP version than 1.1.
    Version,
    /// A status the client never takes: 1xx, 3xx (a redirect) or 204.
    Status,
    /// A header line is not `name ":" OWS value OWS` of the allowed bytes.
    HeaderLine,
    /// A header line begins with SP or HTAB (obs-fold).
    ObsFold,
    /// A line ends with a bare LF, or holds a bare CR.
    LineEnding,
    /// A line, or the header block, is over its cap; or there are more
    /// header fields than the cap.
    HeaderTooLarge,
    /// No `Content-Length`, a second one, or one that is not digits.
    ContentLength,
    /// `Content-Length` over the body's cap.
    BodyTooLarge,
    /// No `Content-Type`, a second one, or another type than
    /// `application/json`.
    ContentType,
    /// A `Transfer-Encoding` field.
    TransferEncoding,
    /// A `Content-Encoding` field.
    ContentEncoding,
    /// Bytes after the body.
    TrailingBytes,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::StatusLine => "its status line is not HTTP/1.1 with a three-digit status",
            Self::Version => "it is not HTTP/1.1",
            Self::Status => "its status is 1xx, 3xx or 204, which the client never takes",
            Self::HeaderLine => "a header field is not well formed",
            Self::ObsFold => "a header field is folded over lines",
            Self::LineEnding => "a line does not end with CRLF",
            Self::HeaderTooLarge => "its header is over the client's caps",
            Self::ContentLength => "it has no single Content-Length of digits",
            Self::BodyTooLarge => "its body is over the client's cap",
            Self::ContentType => "it has no single Content-Type of application/json",
            Self::TransferEncoding => "it has a Transfer-Encoding",
            Self::ContentEncoding => "it has a Content-Encoding",
            Self::TrailingBytes => "bytes follow its body",
        })
    }
}

/// A complete response. Its `Debug` prints the status and the body's
/// length only: never the body or a field's value.
#[derive(PartialEq, Eq)]
pub(crate) struct Response<'a> {
    /// The status, 200 to 999 but 204 and 3xx.
    pub(crate) status: u16,
    /// The body.
    pub(crate) body: &'a [u8],
    /// How many bytes of the input the response took.
    pub(crate) length: usize,
    /// Whether a `Connection` field's token list held `close`.
    pub(crate) close: bool,
    /// Every `Retry-After` value, as given, its OWS removed.
    pub(crate) retry_after: Vec<&'a [u8]>,
}

impl fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Response(status {}, body of {} bytes)",
            self.status,
            self.body.len()
        )
    }
}

/// The bytes of a `GET` of `path` on `host` (the server name and the port,
/// as `Host` takes them), with `Connection: close` when `last`.
pub(crate) fn get_request(host: &str, path: &str, last: bool) -> Vec<u8> {
    let mut request =
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: application/json\r\n");
    if last {
        request.push_str("Connection: close\r\n");
    }
    request.push_str("\r\n");
    request.into_bytes()
}

/// The fields the parser keeps.
#[derive(Default)]
struct Fields<'a> {
    content_length: Option<usize>,
    content_type: bool,
    close: bool,
    retry_after: Vec<&'a [u8]>,
}

/// Parses the response at the start of `input`, whose 2xx body is at most
/// `success_cap` bytes: `None` while it is not complete. A response that
/// cannot become valid is refused as soon as it can be told: a line or the
/// header block over its cap without waiting for its end, a body over its
/// cap without waiting for it.
///
/// # Errors
///
/// [`Malformed`] for anything outside the grammar of the module docs but
/// [`Malformed::TrailingBytes`], which is the caller's to tell.
pub(crate) fn parse_response(
    input: &[u8],
    success_cap: usize,
) -> Result<Option<Response<'_>>, Malformed> {
    let mut at = 0;
    let mut status = None;
    let mut count = 0;
    let mut fields = Fields::default();
    loop {
        let rest = &input[at..];
        let cap = if status.is_none() {
            MAX_STATUS_LINE_BYTES
        } else {
            MAX_HEADER_LINE_BYTES
        };
        let Some(lf) = rest.iter().position(|byte| *byte == b'\n') else {
            // An incomplete line: over its cap, or over the block's, already.
            if rest.len() >= cap || input.len() >= MAX_HEADER_BLOCK_BYTES {
                return Err(Malformed::HeaderTooLarge);
            }
            return Ok(None);
        };
        if lf + 1 > cap || at + lf + 1 > MAX_HEADER_BLOCK_BYTES {
            return Err(Malformed::HeaderTooLarge);
        }
        let line = rest[..lf]
            .strip_suffix(b"\r")
            .ok_or(Malformed::LineEnding)?;
        if line.contains(&b'\r') {
            return Err(Malformed::LineEnding);
        }
        at += lf + 1;
        match status {
            None => status = Some(status_line(line)?),
            Some(_) if line.is_empty() => break,
            Some(_) => {
                count += 1;
                if count > MAX_HEADER_FIELDS {
                    return Err(Malformed::HeaderTooLarge);
                }
                field(line, &mut fields)?;
            }
        }
    }
    let status = status.unwrap_or_default();
    let length = fields.content_length.ok_or(Malformed::ContentLength)?;
    if !fields.content_type {
        return Err(Malformed::ContentType);
    }
    let cap = if (200..300).contains(&status) {
        success_cap
    } else {
        MAX_ERROR_BODY_BYTES
    };
    if length > cap {
        return Err(Malformed::BodyTooLarge);
    }
    let end = at + length;
    if input.len() < end {
        return Ok(None);
    }
    Ok(Some(Response {
        status,
        body: &input[at..end],
        length: end,
        close: fields.close,
        retry_after: fields.retry_after,
    }))
}

/// What a write's response showed of its status before it failed
/// ([`seen_status`]), or a whole response's ([`Seen::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Seen {
    /// No 2xx (success) status: another class, or nothing of the status.
    Other,
    /// A 2xx status other than 202, or one cut off before its digits tell
    /// whether it is 202 (`HTTP/1.1 2`, `HTTP/1.1 20`).
    Success,
    /// The 202 (pending) status: its three digits received.
    Pending,
}

impl Seen {
    /// The status `status` of a whole response.
    pub(crate) const fn of(status: u16) -> Self {
        match status {
            202 => Self::Pending,
            200..=299 => Self::Success,
            _ => Self::Other,
        }
    }
}

/// [`Seen`] of `received`, a response read in part or whole: a 2xx status
/// ([`success_status`]) is [`Seen::Pending`] once its digits `202` were
/// received, else [`Seen::Success`].
pub(crate) fn seen_status(received: &[u8]) -> Seen {
    if !success_status(received) {
        Seen::Other
    } else if received.starts_with(b"HTTP/1.1 202") {
        Seen::Pending
    } else {
        Seen::Success
    }
}

/// Whether `received`, a response read in part or whole, begins with a 2xx
/// (success) status: `HTTP/1.1 SP 2DD SP`, its status line complete or
/// not, whatever follows it (a 204, which [`parse_response`] refuses,
/// included), or cut off inside that status once its `2` was received
/// (`HTTP/1.1 2`, `HTTP/1.1 20`, `HTTP/1.1 201`: no other class begins
/// so). A cut-off before the status's first digit is not one. A write's
/// response that fails after it was a success to the server
/// ([`super::client::Session::write_seen`]).
pub(crate) fn success_status(received: &[u8]) -> bool {
    let Some(status) = received.strip_prefix(b"HTTP/1.1 ") else {
        return false;
    };
    // `2`, two digits and a space, as far as they were received.
    let expected = |at: usize, byte: &u8| match at {
        0 => *byte == b'2',
        1 | 2 => byte.is_ascii_digit(),
        _ => *byte == b' ',
    };
    !status.is_empty()
        && status
            .iter()
            .take(4)
            .enumerate()
            .all(|(at, byte)| expected(at, byte))
}

/// The status of a status line, without its CRLF.
fn status_line(line: &[u8]) -> Result<u16, Malformed> {
    let Some(rest) = line.strip_prefix(b"HTTP/1.1 ") else {
        return Err(if line.starts_with(b"HTTP/") {
            Malformed::Version
        } else {
            Malformed::StatusLine
        });
    };
    let [
        a @ b'1'..=b'9',
        b @ b'0'..=b'9',
        c @ b'0'..=b'9',
        b' ',
        reason @ ..,
    ] = rest
    else {
        return Err(Malformed::StatusLine);
    };
    if !reason
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'!'..=b'~'))
    {
        return Err(Malformed::StatusLine);
    }
    let status = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
    if status < 200 || (300..400).contains(&status) || status == 204 {
        return Err(Malformed::Status);
    }
    Ok(status)
}

/// Whether `byte` may be in a token (RFC 9110 section 5.6.2).
const fn is_tchar(byte: u8) -> bool {
    matches!(byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
        | b'`' | b'|' | b'~' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z')
}

/// Reads one header field line, without its CRLF, into `fields`.
fn field<'a>(line: &'a [u8], fields: &mut Fields<'a>) -> Result<(), Malformed> {
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err(Malformed::ObsFold);
    }
    let colon = line
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(Malformed::HeaderLine)?;
    let (name, value) = (&line[..colon], &line[colon + 1..]);
    if name.is_empty() || !name.iter().copied().all(is_tchar) {
        return Err(Malformed::HeaderLine);
    }
    if !value
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'!'..=b'~'))
    {
        return Err(Malformed::HeaderLine);
    }
    let value = value.trim_ascii();
    let is = |known: &str| name.eq_ignore_ascii_case(known.as_bytes());
    if is("content-length") {
        if fields.content_length.is_some() || value.is_empty() {
            return Err(Malformed::ContentLength);
        }
        let length = value.iter().try_fold(0_usize, |length, byte| {
            let digit = usize::from(byte.checked_sub(b'0').filter(|digit| *digit <= 9)?);
            length.checked_mul(10)?.checked_add(digit)
        });
        fields.content_length = Some(length.ok_or(Malformed::ContentLength)?);
    } else if is("content-type") {
        if fields.content_type || !value.eq_ignore_ascii_case(b"application/json") {
            return Err(Malformed::ContentType);
        }
        fields.content_type = true;
    } else if is("transfer-encoding") {
        return Err(Malformed::TransferEncoding);
    } else if is("content-encoding") {
        return Err(Malformed::ContentEncoding);
    } else if is("connection") {
        fields.close |= says_close(value);
    } else if is("retry-after") {
        fields.retry_after.push(value);
    }
    Ok(())
}

/// Whether a `Connection` field's value, a comma-separated list of tokens
/// (RFC 9110 section 7.6.1, empty elements and the OWS around each
/// allowed), holds `close`, compared case-insensitively: `keep-alive,
/// close` does, `closed` and `x-close` do not.
fn says_close(value: &[u8]) -> bool {
    value
        .split(|byte| *byte == b',')
        .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"close"))
}

/// The value of a body that is exactly `{"<member>":"<value>"}`, `value`
/// holding no `"` or `\`.
pub(crate) fn single_string_member<'a>(body: &'a [u8], member: &str) -> Option<&'a [u8]> {
    let value = body
        .strip_prefix(b"{\"")?
        .strip_prefix(member.as_bytes())?
        .strip_prefix(b"\":\"")?
        .strip_suffix(b"\"}")?;
    (!value.iter().any(|byte| matches!(byte, b'"' | b'\\'))).then_some(value)
}

/// The catalogue code of an error response: its body is exactly
/// `{"error":"<code>"}` with a code of [`ERROR_CODES`] whose status is
/// `status`.
///
/// # Errors
///
/// [`ErrorBody::Shape`] when the body is not that shape or names no code
/// of the catalogue, [`ErrorBody::Status`] when its code's status is not
/// `status`.
pub(crate) fn catalogue_error(status: u16, body: &[u8]) -> Result<&'static str, ErrorBody> {
    let code = single_string_member(body, "error").ok_or(ErrorBody::Shape)?;
    let (code, expected) = ERROR_CODES
        .iter()
        .find(|(known, _)| known.as_bytes() == code)
        .ok_or(ErrorBody::Shape)?;
    if *expected == status {
        Ok(code)
    } else {
        Err(ErrorBody::Status)
    }
}

/// Why an error response is not one of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ErrorBody {
    /// Not `{"error":"<code>"}` with a code of the catalogue.
    Shape,
    /// A code of the catalogue with another status than its own.
    Status,
}

#[cfg(test)]
mod tests;
