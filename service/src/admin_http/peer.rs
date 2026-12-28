//! The verified peer identity of an admin request (D5): a typed request
//! extension that only the rustls acceptor sets, never a header, and the
//! anchored check of every admin request ([`AdminPeer::check_anchor`]).

use std::{collections::BTreeSet, fmt};

use axum::{extract::FromRequestParts, http::request::Parts};
use sqlx::PgConnection;

use super::AdminHttpError;
use super::error::ErrorCode;
use super::write::failed;
use crate::algorithm_enforcement::{
    ADMIN_REQUEST_SURFACE, CredentialKey, credential_key, warn_blocked,
};
use crate::identity::{IdentityError, canonical_public_identity};
use crate::persistence::registry::RegistryError;

/// The canonical public identity (`spki-sha256:<64 lowercase hex>`) of the
/// client certificate's key that the in-process rustls acceptor verified
/// (D5), and the trust anchor references the certificate's chain verified
/// under, carried as a request extension.
///
/// Nothing outside this crate can make one, and inside it only two
/// constructors exist: the acceptor's, which computes the identity from the
/// peer's DER `SubjectPublicKeyInfo` ([`canonical_public_identity`]), never
/// from a client-supplied string, takes the names of the configured trust
/// anchor references whose CA bundle the chain verified under, and is
/// visible only within `crate::admin_http`, where the acceptor lives;
/// and, under the `test-support` feature only, the `#[doc(hidden)]`
/// `admin_http::test_support::with_admin_peer` (whose peer's anchor is not
/// checked) and `with_admin_peer_anchored` of the integration tests' fake
/// acceptor. The fields are private, and there is no `Default`,
/// `Deserialize`, `From` or `FromStr`, so neither the router, a handler, a
/// header nor a request body yields one.
///
/// As an extractor it reads only the extension: a request without one is
/// 401 `unauthenticated` ([`AdminHttpError::UNAUTHENTICATED`]), whatever its
/// headers say (`X-Client-Cert`, `X-Forwarded-Client-Cert` and the like are
/// never read). `Debug` leaves the identity and the references out.
#[derive(Clone)]
pub struct AdminPeer {
    public_identity: String,
    anchors: Anchors,
}

/// The trust anchor references a peer's chain verified under, which
/// [`AdminPeer::check_anchor`] compares with its credential's
/// `trust_anchor_ref` (D5; the S7 note, items 7 and 12).
#[derive(Clone)]
enum Anchors {
    /// The names of the configured trust anchor references (each names a CA
    /// bundle in the listener's deployment configuration) whose bundle the
    /// client certificate's chain verified under: the acceptor's. An empty
    /// set holds no credential's reference, so it refuses every one.
    Verified(BTreeSet<String>),
    /// No anchor check: the peer of the tests' fake acceptor
    /// (`test_support::with_admin_peer`), whose requests answer as before
    /// the check existed. Compiled only into a test build or under
    /// `test-support`, so no build that ships can make or hold one.
    #[cfg(any(test, feature = "test-support"))]
    Unchecked,
}

/// The anchored check's one statement: the ID, stored `trust_anchor_ref`
/// and stored `key_algorithm` of the credential with the peer's identity,
/// with the instance security policy row's `signature_algorithm_policy`
/// (`NULL` without the row; the table holds at most one row, `0002`), in
/// one snapshot. `public_identity` is `UNIQUE` (`0005_operator.sql`), so
/// at most one row; `trust_anchor_ref` and `key_algorithm` are immutable
/// (the `admin_credential_immutable` trigger), and a missing row is
/// refused, so one check per request binds the credential every later
/// statement of the request finds by the same identity, also in a `READ
/// COMMITTED` write whose later statements see rows committed after this
/// one. It reads every credential, a disabled or revoked
/// one included: whether the credential is usable is
/// [`authenticate_operator`](crate::persistence::registry::authenticate_operator)'s
/// question, asked after this one. It takes no row lock, the policy row's
/// included.
const CREDENTIAL_ANCHOR: &str = "SELECT c.id, c.trust_anchor_ref, c.key_algorithm, \
     p.signature_algorithm_policy \
     FROM admin_credential c LEFT JOIN instance_security_policy p ON true \
     WHERE c.public_identity = $1";

impl AdminPeer {
    /// The peer identity of a verified client certificate's
    /// `SubjectPublicKeyInfo` (DER), with `refs`, the names of the
    /// configured trust anchor references whose CA bundle the certificate's
    /// chain verified under: the acceptor's constructor. There is no
    /// production constructor without them, so every peer that a build
    /// that ships makes is checked ([`Self::check_anchor`]).
    ///
    /// Refuses, as [`canonical_public_identity`] does, every key but a valid
    /// Ed25519 or ECDSA P-256 key in its one accepted `SubjectPublicKeyInfo`
    /// form ([`crate::identity`], "One form per accepted algorithm" and "Key
    /// validity"), so a key has one peer identity and a small-order key
    /// none.
    ///
    /// Called only by the rustls acceptor (`serve::tls`, S7b-3), with the
    /// leaf's `SubjectPublicKeyInfo` once its chain verified, and the
    /// references of the bundles the chain verified under (never an empty
    /// set); the edge then requires the credential's `trust_anchor_ref` to
    /// be one of them (D5). The admin listener (`admin_http::listen`,
    /// S7b-4) serves through that acceptor.
    pub(in crate::admin_http) fn from_peer_spki(
        spki_der: &[u8],
        refs: impl IntoIterator<Item = String>,
    ) -> Result<Self, IdentityError> {
        Ok(Self {
            public_identity: canonical_public_identity(spki_der)?,
            anchors: Anchors::Verified(refs.into_iter().collect()),
        })
    }

    /// The identity, compared byte-wise with
    /// `admin_credential.public_identity`.
    pub fn public_identity(&self) -> &str {
        &self.public_identity
    }

    /// The anchored check of one admin request (D5; the S7 note, item 7),
    /// in the request's transaction (`connection`), before the caller's
    /// credential is authenticated or authorized: the stored
    /// `trust_anchor_ref` of the credential with the peer's identity
    /// ([`CREDENTIAL_ANCHOR`]) must be one of the peer's references,
    /// compared byte for byte (no case folding, trimming or prefix match);
    /// otherwise 401 `unauthenticated`, the bytes of no peer, so a binding
    /// that would answer 200 or 403 is never reached. The registry stores
    /// the reference as opaque text and never resolves it; only this edge
    /// compares it with the listener's configured names.
    ///
    /// A peer with no credential row is refused too, the same 401 bytes as
    /// a mismatched one and as a credential that authenticates no one (the
    /// caller's own check, which would answer it so). It must be: a `READ
    /// COMMITTED` write ([`run_write`](super::write::run_write)) takes a new
    /// snapshot per statement, so a credential committed between this check
    /// and the caller's `authenticate_operator` would otherwise be
    /// authenticated without its anchor ever being compared. The fake
    /// acceptor's unchecked peer (tests and `test-support` only) passes
    /// without a statement. A store failure maps as [`RegistryError`]: a
    /// wait past the transaction's bounds (`55P03`, `57014`, behind a table
    /// lock: the statement takes no row lock) is 503 `auth_unavailable`
    /// with `Retry-After: 1`. The caller rolls back on any `Err`.
    ///
    /// Then, for a credential whose anchor matched, the signature algorithm
    /// policy's `blocked` state (`docs/proposals/signature-algorithm-policy.md`,
    /// slice 4), read in the same statement: a credential whose stored
    /// `key_algorithm` is `blocked` in the row's policy is refused, 401
    /// `unauthenticated`, the same bytes as a mismatched anchor or a
    /// credential that authenticates no one (the lead's ruling, against the
    /// proposal's 403), after a WARN `signature_algorithm.blocked` naming
    /// the credential's ID. A connection already established is refused at
    /// its next request, not closed. A policy that cannot be read (no row,
    /// or a stored text that is not canonical, its `CHECK` dropped) refuses
    /// the request as a missing policy is refused elsewhere: 503
    /// `auth_unavailable` with `Retry-After: 1`, never read as every key
    /// `allowed`. Every admin read, write and dry run runs this check
    /// ([`bounded_read`](super::operations::bounded_read) and
    /// [`open_write`](super::write)), so a credential on a blocked key
    /// reaches no route; the handshake reads no policy.
    pub(in crate::admin_http) async fn check_anchor(
        &self,
        connection: &mut PgConnection,
    ) -> Result<(), AdminHttpError> {
        // Without the fake acceptor the match has one arm.
        #[cfg_attr(
            not(any(test, feature = "test-support")),
            expect(
                clippy::infallible_destructuring_match,
                reason = "the unchecked arm exists in test and test-support builds only"
            )
        )]
        let refs = match &self.anchors {
            Anchors::Verified(refs) => refs,
            #[cfg(any(test, feature = "test-support"))]
            Anchors::Unchecked => return Ok(()),
        };
        let stored: Option<(String, String, String, Option<String>)> =
            sqlx::query_as(CREDENTIAL_ANCHOR)
                .bind(&self.public_identity)
                .fetch_optional(connection)
                .await
                .map_err(|err| failed(&RegistryError::from(err)))?;
        // A missing row is refused, not passed on (see above).
        let Some((credential_id, anchor, key_algorithm, policy)) = stored else {
            return Err(AdminHttpError::UNAUTHENTICATED);
        };
        if !refs.contains(anchor.as_str()) {
            return Err(AdminHttpError::UNAUTHENTICATED);
        }
        match credential_key(&key_algorithm, policy.as_deref()) {
            CredentialKey::Usable => Ok(()),
            CredentialKey::Blocked(key) => {
                warn_blocked(ADMIN_REQUEST_SURFACE, &credential_id, key);
                Err(AdminHttpError::UNAUTHENTICATED)
            }
            CredentialKey::Unavailable => Err(AdminHttpError::retry(ErrorCode::AuthUnavailable)),
        }
    }
}

impl fmt::Debug for AdminPeer {
    /// Leaves out the identity and the references.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AdminPeer").finish_non_exhaustive()
    }
}

impl<S: Send + Sync> FromRequestParts<S> for AdminPeer {
    type Rejection = AdminHttpError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Self>()
            .cloned()
            .ok_or(AdminHttpError::UNAUTHENTICATED)
    }
}

/// The integration tests' fake acceptor (`test-support` only).
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support {
    use axum::http::Request;

    use super::{AdminPeer, Anchors};

    /// `request` with the peer identity `public_identity` set as the
    /// acceptor sets it, for the tests' fake acceptor, whose anchor is not
    /// checked: every request answers as it did before the anchored check
    /// (`AdminPeer::check_anchor`) existed. The identity is taken as given
    /// (the registry's test operators have plain strings as their
    /// `public_identity`).
    pub fn with_admin_peer<B>(request: Request<B>, public_identity: &str) -> Request<B> {
        with_peer(request, public_identity, Anchors::Unchecked)
    }

    /// `request` with the peer identity `public_identity` whose chain
    /// verified under the trust anchor references `refs`, as the acceptor
    /// sets it: the anchored check runs, as for a peer of the acceptor's.
    pub fn with_admin_peer_anchored<B>(
        request: Request<B>,
        public_identity: &str,
        refs: &[&str],
    ) -> Request<B> {
        let refs = refs.iter().map(|name| (*name).to_owned()).collect();
        with_peer(request, public_identity, Anchors::Verified(refs))
    }

    /// The fake acceptor's one constructor of an [`AdminPeer`] besides the
    /// acceptor's.
    fn with_peer<B>(
        mut request: Request<B>,
        public_identity: &str,
        anchors: Anchors,
    ) -> Request<B> {
        request.extensions_mut().insert(AdminPeer {
            public_identity: public_identity.to_owned(),
            anchors,
        });
        request
    }
}

#[cfg(test)]
mod tests {
    use axum::http::Request;

    use super::*;

    /// The DER `SubjectPublicKeyInfo` of an Ed25519 key and its identity,
    /// as in `service/tests/admin_workload.rs`.
    const ED25519_SPKI: [u8; 44] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x51, 0xf4, 0x58,
        0x9a, 0x4c, 0xc7, 0x8f, 0xa1, 0xb0, 0xb8, 0xb6, 0x2c, 0x23, 0xeb, 0x53, 0x90, 0x68, 0x97,
        0x4c, 0x29, 0xee, 0x0c, 0x6a, 0x22, 0x94, 0x40, 0x51, 0x8d, 0x91, 0x63, 0xf0, 0xe4,
    ];
    const ED25519_IDENTITY: &str =
        "spki-sha256:280292eab9838fde657039d990410c3525af3bcf2882b2cbee438d905d6e877f";

    /// The unit tests' view of a peer's references, in a test build only:
    /// the acceptor's tests (`serve::tls`) assert them on the peer the
    /// acceptor built, not on a set computed again beside it.
    impl AdminPeer {
        /// The references of an acceptor's peer, `None` for the fake
        /// acceptor's unchecked one.
        pub(in crate::admin_http) fn references(&self) -> Option<&BTreeSet<String>> {
            match &self.anchors {
                Anchors::Verified(refs) => Some(refs),
                Anchors::Unchecked => None,
            }
        }
    }

    async fn extract(request: Request<()>) -> Result<AdminPeer, AdminHttpError> {
        let (mut parts, ()) = request.into_parts();
        AdminPeer::from_request_parts(&mut parts, &()).await
    }

    #[test]
    fn the_acceptors_constructor_computes_the_identity() {
        let peer = AdminPeer::from_peer_spki(&ED25519_SPKI, []).unwrap();
        assert_eq!(peer.public_identity(), ED25519_IDENTITY);
        assert!(matches!(
            AdminPeer::from_peer_spki(&[], []),
            Err(IdentityError::Empty)
        ));
        assert!(matches!(
            AdminPeer::from_peer_spki(ED25519_IDENTITY.as_bytes(), []),
            Err(IdentityError::NotDer | IdentityError::NotSpki | IdentityError::Truncated)
        ));
        // The same key with NULL parameters: not the one Ed25519 form.
        let mut null_parameters = vec![
            0x30, 0x2c, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00,
        ];
        null_parameters.extend_from_slice(&ED25519_SPKI[9..]);
        assert!(matches!(
            AdminPeer::from_peer_spki(&null_parameters, []),
            Err(IdentityError::UnsupportedKey)
        ));
        assert_eq!(format!("{peer:?}"), "AdminPeer { .. }");
    }

    /// The acceptor's constructor takes the references the chain verified
    /// under (a signature without them does not compile), and its peer is
    /// always checked: an empty set is an empty checked set, never the
    /// unchecked peer of the tests' fake acceptor.
    #[test]
    fn the_acceptors_constructor_requires_the_references() {
        let constructor: fn(&[u8], Vec<String>) -> Result<AdminPeer, IdentityError> =
            AdminPeer::from_peer_spki;
        let refs = |peer: &AdminPeer| match &peer.anchors {
            Anchors::Verified(refs) => Some(refs.iter().cloned().collect::<Vec<_>>()),
            Anchors::Unchecked => None,
        };
        let peer = constructor(&ED25519_SPKI, Vec::new()).unwrap();
        assert_eq!(refs(&peer), Some(Vec::new()));
        let peer =
            AdminPeer::from_peer_spki(&ED25519_SPKI, ["ca-b", "ca-a", "ca-b"].map(str::to_owned))
                .unwrap();
        assert_eq!(
            refs(&peer),
            Some(vec!["ca-a".to_owned(), "ca-b".to_owned()])
        );
        assert_eq!(peer.public_identity(), ED25519_IDENTITY);
        assert_eq!(format!("{peer:?}"), "AdminPeer { .. }");
    }

    /// Only the extension yields a peer: every header that a proxy or a
    /// client might use to claim a certificate is ignored, also when it
    /// holds a real identity.
    #[tokio::test]
    async fn a_header_never_yields_a_peer() {
        let mut request = Request::builder();
        for name in [
            "x-client-cert",
            "x-ssl-client-cert",
            "x-forwarded-client-cert",
            "x-client-verify",
            "x-admin-peer",
            "ssl-client-cert",
            "authorization",
            "admin-peer",
        ] {
            request = request.header(name, ED25519_IDENTITY);
        }
        let err = extract(request.body(()).unwrap()).await.unwrap_err();
        assert_eq!(err, AdminHttpError::UNAUTHENTICATED);

        let mut request = Request::new(());
        // Another extension type with the same content is not a peer.
        request.extensions_mut().insert(ED25519_IDENTITY.to_owned());
        assert_eq!(
            extract(request).await.unwrap_err(),
            AdminHttpError::UNAUTHENTICATED
        );

        let mut request = Request::new(());
        request
            .extensions_mut()
            .insert(AdminPeer::from_peer_spki(&ED25519_SPKI, []).unwrap());
        let peer = extract(request).await.unwrap();
        assert_eq!(peer.public_identity(), ED25519_IDENTITY);
    }
}
