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

/// The kind of [`BindingId`].
pub struct BindingKind;

/// The kind of [`ClaimName`].
pub struct ClaimNameKind;

/// The kind of [`ClaimValue`].
pub struct ClaimValueKind;

/// The kind of [`ScopeToken`].
pub struct ScopeKind;

/// A principal binding's ID.
pub type BindingId = Opaque<BindingKind>;

/// The name of a claim.
pub type ClaimName = Opaque<ClaimNameKind>;

/// The value of a claim.
pub type ClaimValue = Opaque<ClaimValueKind>;

/// A scope as a request or a ceiling gives it. Resolution checks the grammar.
pub type ScopeToken = Opaque<ScopeKind>;

/// The revision of a stored object.
pub struct Revision(pub i64);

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
