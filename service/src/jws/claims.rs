//! The claims of an inbound proof, checked after its signature (see the
//! module docs of [`crate::jws`], "Claims").

use serde_json::{Map, Value};

use super::{JwsError, Part, ProofRules};

/// The largest `exp`, `nbf` or `iat` accepted: 9999-12-31T23:59:59Z
/// (inferred: a bound under which a time in seconds, times a million,
/// fits an `i64` of microseconds, the core's `Microseconds`).
pub const MAX_NUMERIC_DATE: u64 = 253_402_300_799;

/// The registered claims the verifier reads, checked and kept apart; every
/// claim, these included, stays in [`super::VerifiedProof::claims`].
pub(super) struct Checked {
    pub(super) audiences: Vec<String>,
    pub(super) subject: Option<String>,
    pub(super) jti: Option<String>,
    pub(super) issued_at: u64,
    pub(super) not_before: Option<u64>,
    pub(super) expires_at: u64,
    pub(super) claims: Map<String, Value>,
}

/// The value of the optional string claim `name`: a nonempty JSON string
/// when present (inferred for `sub`; for `jti`, OQ-TP-12's reading and
/// the nonempty `jti` of a single-use source, ADR-016 item 6).
fn optional_string(
    claims: &Map<String, Value>,
    name: &'static str,
) -> Result<Option<String>, JwsError> {
    match claims.get(name) {
        None => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Err(JwsError::ClaimValue(name)),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(JwsError::ClaimType(name)),
    }
}

/// The required NumericDate `name`: a JSON integer from 0 to
/// [`MAX_NUMERIC_DATE`]; a fraction, an exponent or a sign is refused
/// (inferred: RFC 7519 section 2 allows a fraction, which no issuer of the
/// sources sends).
fn numeric_date(claims: &Map<String, Value>, name: &'static str) -> Result<u64, JwsError> {
    let value = claims.get(name).ok_or(JwsError::MissingClaim(name))?;
    let seconds = value.as_u64().ok_or(JwsError::ClaimType(name))?;
    if seconds > MAX_NUMERIC_DATE {
        return Err(JwsError::ClaimValue(name));
    }
    Ok(seconds)
}

/// The token's audiences: a string, or a nonempty array of distinct
/// strings, each one of the source's (inferred: every audience the token
/// names, not only one of them).
fn audiences(claims: &Map<String, Value>, allowed: &[String]) -> Result<Vec<String>, JwsError> {
    let audiences = match claims.get("aud").ok_or(JwsError::MissingClaim("aud"))? {
        Value::String(audience) => vec![audience.clone()],
        Value::Array(items) => {
            let mut audiences = Vec::with_capacity(items.len());
            for item in items {
                let Value::String(audience) = item else {
                    return Err(JwsError::ClaimType("aud"));
                };
                if audiences.contains(audience) {
                    return Err(JwsError::ClaimValue("aud"));
                }
                audiences.push(audience.clone());
            }
            if audiences.is_empty() {
                return Err(JwsError::ClaimValue("aud"));
            }
            audiences
        }
        _ => return Err(JwsError::ClaimType("aud")),
    };
    if !audiences.iter().all(|audience| allowed.contains(audience)) {
        return Err(JwsError::Audience);
    }
    Ok(audiences)
}

/// Checks the parsed claims against `rules` at `now`, whole seconds since
/// the Unix epoch.
pub(super) fn check(value: Value, rules: &ProofRules<'_>, now: u64) -> Result<Checked, JwsError> {
    let Value::Object(claims) = value else {
        return Err(JwsError::NotAnObject(Part::Payload));
    };
    match claims.get("iss") {
        None => return Err(JwsError::MissingClaim("iss")),
        Some(Value::String(issuer)) if issuer == rules.issuer => {}
        Some(Value::String(_)) => return Err(JwsError::Issuer),
        Some(_) => return Err(JwsError::ClaimType("iss")),
    }
    let audiences = audiences(&claims, rules.audiences)?;
    let subject = optional_string(&claims, "sub")?;
    let jti = optional_string(&claims, "jti")?;
    let expires_at = numeric_date(&claims, "exp")?;
    // `nbf` is optional (lead ruling on #641): issuers omit it.
    let not_before = claims
        .contains_key("nbf")
        .then(|| numeric_date(&claims, "nbf"))
        .transpose()?;
    let issued_at = numeric_date(&claims, "iat")?;
    if issued_at >= expires_at || not_before.is_some_and(|nbf| nbf >= expires_at) {
        return Err(JwsError::EmptyLifetime);
    }
    if expires_at - issued_at > rules.max_lifetime.seconds() {
        return Err(JwsError::LifetimeTooLong);
    }
    let skew = rules.skew.seconds();
    // `now < exp + skew`, `nbf - skew <= now` and `iat - skew <= now`, in
    // whole seconds: for an integer bound, comparing the floor of `now` is
    // exact. `exp + skew` cannot overflow (`exp` is at most
    // `MAX_NUMERIC_DATE`, the skew at most its ceiling); `now + skew`
    // saturates.
    let latest_start = now.saturating_add(skew);
    if now >= expires_at + skew {
        return Err(JwsError::Expired);
    }
    if not_before.is_some_and(|nbf| nbf > latest_start) {
        return Err(JwsError::NotYetValid);
    }
    if issued_at > latest_start {
        return Err(JwsError::IssuedInFuture);
    }
    Ok(Checked {
        audiences,
        subject,
        jti,
        issued_at,
        not_before,
        expires_at,
        claims,
    })
}
