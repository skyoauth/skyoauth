//! The opaque byte strings the decisions take, one type for each identity
//! (AIP-0001, "Keep identities distinct"), so that one cannot be passed for
//! another. They are compared byte for byte and hold whatever the caller
//! read; no constructor checks their content.
//!
//! A claim's value is a value:
//!
//! ```
//! use skyoauth_core::opaque::{ClaimName, ClaimValue};
//! let _: ClaimValue = ClaimValue::new(Vec::new());
//! let _: ClaimName = ClaimName::new(Vec::new());
//! ```
//!
//! and cannot be passed for its name:
//!
//! ```compile_fail,E0308
//! use skyoauth_core::opaque::{ClaimName, ClaimValue};
//! let _: ClaimName = ClaimValue::new(Vec::new());
//! ```

use core::marker::PhantomData;

use vstd::prelude::*;

use crate::bytes::equal;

verus! {

/// A byte string of one `Kind`. Two kinds are two types.
pub struct Opaque<Kind> {
    pub bytes: Vec<u8>,
    pub kind: PhantomData<Kind>,
}

impl<Kind> Opaque<Kind> {
    /// `bytes` as a string of this kind.
    pub fn new(bytes: Vec<u8>) -> (opaque: Self)
        ensures
            opaque.bytes@ == bytes@,
    {
        Opaque { bytes, kind: PhantomData }
    }
}

/// The kind of [`AdminId`].
pub struct AdminKind;

/// The kind of [`BindingId`].
pub struct BindingKind;

/// The kind of [`ClaimName`].
pub struct ClaimNameKind;

/// The kind of [`ClaimValue`].
pub struct ClaimValueKind;

/// The kind of [`Digest`].
pub struct DigestKind;

/// The kind of [`GrantId`].
pub struct GrantKind;

/// The kind of [`GrantName`].
pub struct GrantNameKind;

/// The kind of [`OperationId`].
pub struct OperationIdKind;

/// The kind of [`PrincipalId`].
pub struct PrincipalKind;

/// The kind of [`ResourceServerId`].
pub struct ResourceServerKind;

/// The kind of [`ScopeToken`].
pub struct ScopeKind;

/// The kind of [`TenantId`].
pub struct TenantKind;

/// An operator's (an administrator's) ID.
pub type AdminId = Opaque<AdminKind>;

/// A principal binding's ID.
pub type BindingId = Opaque<BindingKind>;

/// The name of a claim.
pub type ClaimName = Opaque<ClaimNameKind>;

/// The value of a claim.
pub type ClaimValue = Opaque<ClaimValueKind>;

/// A pending operation's request digest, as stored, echoed or recomputed.
pub type Digest = Opaque<DigestKind>;

/// A service grant's ID.
pub type GrantId = Opaque<GrantKind>;

/// A service grant's name.
pub type GrantName = Opaque<GrantNameKind>;

/// An administrative operation's ID.
pub type OperationId = Opaque<OperationIdKind>;

/// A principal's ID: a workload, or the principal of a service identity,
/// which has the identity's ID.
pub type PrincipalId = Opaque<PrincipalKind>;

/// A resource server's ID.
pub type ResourceServerId = Opaque<ResourceServerKind>;

/// A scope as a request or a ceiling gives it. Resolution checks the grammar.
pub type ScopeToken = Opaque<ScopeKind>;

/// A tenant's ID.
pub type TenantId = Opaque<TenantKind>;

/// The kind of [`Audience`].
pub struct AudienceKind;

/// The kind of [`DimensionName`].
pub struct DimensionNameKind;

/// The kind of [`DimensionValue`].
pub struct DimensionValueKind;

/// The kind of [`Issuer`].
pub struct IssuerKind;

/// The kind of [`Jti`].
pub struct JtiKind;

/// The kind of [`PolicyRevisionId`].
pub struct PolicyRevisionKind;

/// A registered audience.
pub type Audience = Opaque<AudienceKind>;

/// The name of a constraint dimension.
pub type DimensionName = Opaque<DimensionNameKind>;

/// One value of a constraint dimension.
pub type DimensionValue = Opaque<DimensionValueKind>;

/// An issuer's identifier.
pub type Issuer = Opaque<IssuerKind>;

/// An issued credential's `jti`.
pub type Jti = Opaque<JtiKind>;

/// A policy revision's ID.
pub type PolicyRevisionId = Opaque<PolicyRevisionKind>;

/// The kind of [`AssignmentId`].
pub struct AssignmentKind;

/// The kind of [`Fingerprint`].
pub struct FingerprintKind;

/// The kind of [`HumanPolicyId`].
pub struct HumanPolicyKind;

/// The kind of [`KeysetId`].
pub struct KeysetKind;

/// The kind of [`KeyVersionId`].
pub struct KeyVersionKind;

/// The kind of [`SourceId`].
pub struct SourceKind;

/// An audience tenant assignment's ID.
pub type AssignmentId = Opaque<AssignmentKind>;

/// An uploaded trust keyset version's fingerprint, as stored.
pub type Fingerprint = Opaque<FingerprintKind>;

/// A human access policy's ID.
pub type HumanPolicyId = Opaque<HumanPolicyKind>;

/// An uploaded trust keyset's ID.
pub type KeysetId = Opaque<KeysetKind>;

/// An uploaded trust keyset version's ID.
pub type KeyVersionId = Opaque<KeyVersionKind>;

/// A trust source's ID.
pub type SourceId = Opaque<SourceKind>;

/// The revision of a stored object.
pub struct Revision(pub i64);

/// A time, in whole seconds since the Unix epoch, as a token's claims hold
/// it.
pub struct Seconds(pub i64);

/// A time, in whole microseconds since the Unix epoch.
pub struct Microseconds(pub i64);

/// The strings of a list.
pub open spec fn views<Kind>(list: Seq<Opaque<Kind>>) -> Seq<Seq<u8>> {
    list.map_values(|item: Opaque<Kind>| item.bytes@)
}

/// Whether `list` holds `item`.
pub(crate) fn contains<Kind>(list: &[Opaque<Kind>], item: &[u8]) -> (found: bool)
    ensures
        found == views(list@).contains(item@),
{
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            forall|i: int| 0 <= i < at ==> #[trigger] views(list@)[i] != item@,
        decreases list@.len() - at,
    {
        if equal(list[at].bytes.as_slice(), item) {
            assert(views(list@)[at as int] == item@);
            return true;
        }
        at += 1;
    }
    false
}

/// A copy of `item`.
pub(crate) fn copy<Kind>(item: &Opaque<Kind>) -> (copied: Opaque<Kind>)
    ensures
        copied.bytes@ == item.bytes@,
{
    Opaque::new(vstd::slice::slice_to_vec(item.bytes.as_slice()))
}

/// A copy of each string of `list`, in its order.
pub(crate) fn copy_all<Kind>(list: &[Opaque<Kind>]) -> (copied: Vec<Opaque<Kind>>)
    ensures
        views(copied@) == views(list@),
{
    let mut copied: Vec<Opaque<Kind>> = Vec::new();
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            copied@.len() == at,
            views(copied@) == views(list@).take(at as int),
        decreases list@.len() - at,
    {
        let item = copy(&list[at]);
        let ghost before = copied@;
        copied.push(item);
        assert forall|i: int|
            0 <= i <= at implies #[trigger] views(copied@)[i] == views(list@)[i] by {
            if i < at {
                assert(copied@[i] == before[i]);
                assert(views(before)[i] == views(list@).take(at as int)[i]);
            }
        }
        assert(views(copied@) =~= views(list@).take(at + 1));
        at += 1;
    }
    assert(views(list@).take(list@.len() as int) =~= views(list@));
    copied
}

/// Whether no string is twice in `list`.
pub(crate) fn all_distinct<Kind>(list: &[Opaque<Kind>]) -> (distinct: bool)
    ensures
        distinct == views(list@).no_duplicates(),
{
    let mut at: usize = 0;
    while at < list.len()
        invariant
            at <= list@.len(),
            forall|i: int, j: int|
                0 <= i < j < list@.len() && i < at ==> #[trigger] views(list@)[i]
                    != #[trigger] views(list@)[j],
        decreases list@.len() - at,
    {
        let mut other: usize = at + 1;
        while other < list.len()
            invariant
                at < list@.len(),
                at < other <= list@.len(),
                forall|j: int|
                    at < j < other ==> views(list@)[at as int] != #[trigger] views(list@)[j],
            decreases list@.len() - other,
        {
            if equal(list[at].bytes.as_slice(), list[other].bytes.as_slice()) {
                assert(views(list@)[at as int] == views(list@)[other as int]);
                return false;
            }
            other += 1;
        }
        at += 1;
    }
    true
}

} // verus!
