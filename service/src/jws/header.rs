//! The protected header of an inbound proof (see the module docs of
//! [`crate::jws`], "Header").

use serde_json::{Map, Value};

use super::{JwsError, Part};
use crate::jwk::Algorithm;
use crate::jwk::base64url;

/// The header members refused whatever their value: `jku`, `x5u` and `jwk`
/// (TP-015, design section 5.4, ADR-005 item 8: no token-supplied key URL
/// or embedded key), `x5c` (inferred: an embedded certificate chain is an
/// embedded key) and `crit` (inferred: this verifier understands no
/// extension, so RFC 7515 section 4.1.11 requires refusing any critical
/// one, and an empty or absent list is all it could accept). Checked
/// first, in this order.
pub const REFUSED_HEADER_MEMBERS: [&str; 5] = ["jku", "x5u", "jwk", "x5c", "crit"];

/// The header members accepted (inferred allowlist): `alg` and `kid`
/// (required), `typ` (absent or `JWT`), and the certificate thumbprints
/// `x5t` and `x5t#S256`, which some issuers send and which are checked for
/// form and otherwise unused. Any other member is refused, unnamed.
pub const HEADER_MEMBERS: [&str; 5] = ["alg", "kid", "typ", "x5t", "x5t#S256"];

/// The one `typ` accepted besides its absence (inferred: RFC 7519 section
/// 5.1 recommends `JWT`; any other value, `at+jwt` and SkyOAuth's own
/// `skyoauth-access+jwt` and `skyoauth-internal+jwt` included, is refused,
/// matched exactly).
pub const ACCEPTED_TYP: &str = "JWT";

/// What the verifier takes from a checked header.
pub(super) struct Header {
    pub(super) alg: Algorithm,
    pub(super) kid: String,
}

/// The string value of `member`, if present.
fn string<'a>(
    header: &'a Map<String, Value>,
    member: &'static str,
) -> Result<Option<&'a str>, JwsError> {
    match header.get(member) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(JwsError::HeaderMemberType(member)),
    }
}

/// Checks the parsed header against the rules, `allowed` being the
/// selected source's algorithm list.
pub(super) fn check(value: Value, allowed: &[Algorithm]) -> Result<Header, JwsError> {
    let Value::Object(header) = value else {
        return Err(JwsError::NotAnObject(Part::Header));
    };
    if let Some(member) = REFUSED_HEADER_MEMBERS
        .into_iter()
        .find(|member| header.contains_key(*member))
    {
        return Err(JwsError::RefusedHeaderMember(member));
    }
    if header
        .keys()
        .any(|member| !HEADER_MEMBERS.contains(&member.as_str()))
    {
        return Err(JwsError::UnexpectedHeaderMember);
    }
    let name = string(&header, "alg")?.ok_or(JwsError::MissingHeaderMember("alg"))?;
    let alg = match Algorithm::from_name(name) {
        Some(alg) => alg,
        None if name == "none" => return Err(JwsError::AlgorithmNone),
        None if name.starts_with("HS") => return Err(JwsError::SymmetricAlgorithm),
        None => return Err(JwsError::UnsupportedAlgorithm),
    };
    if !allowed.contains(&alg) {
        return Err(JwsError::AlgorithmNotAllowed(alg));
    }
    if string(&header, "typ")?.is_some_and(|typ| typ != ACCEPTED_TYP) {
        return Err(JwsError::Type);
    }
    // Certificate thumbprints (RFC 7515 sections 4.1.7 and 4.1.8), checked
    // as such so they carry nothing else, as `crate::jwk` checks them in a
    // key (inferred).
    for (member, len) in [("x5t", 20), ("x5t#S256", 32)] {
        if let Some(text) = string(&header, member)?
            && !base64url::decode(text).is_ok_and(|octets| octets.len() == len)
        {
            return Err(JwsError::HeaderMemberForm(member));
        }
    }
    let kid = string(&header, "kid")?.ok_or(JwsError::MissingHeaderMember("kid"))?;
    Ok(Header {
        alg,
        kid: kid.to_owned(),
    })
}
