//! The authorization decisions of SkyOAuth that are verified with Verus
//! (`docs/aip-0001-verus.md`, "The first three proof obligations"): scope
//! resolution, binding selection and required predicates. Each module keeps
//! its specification beside the executable code. [`approval`] holds the
//! decisions of the pilot's grant approval ("Grant approval on the existing
//! service"), [`exchange`] the workload exchange's decision, [`finish`]
//! the finalizer of a reusable exchange, and [`issuance`] the last guard
//! before a token is signed.
//!
//! The crate is pure: it reads nothing and writes nothing. IDs, claim names,
//! claim values and scope tokens are byte strings, each its own type
//! ([`opaque`]), compared byte for byte.
//! Every public function is total: none has a precondition, so an unverified
//! caller cannot call one outside its specification.
//!
//! No production route takes a decision from it yet. The service's token
//! signer (`skyoauth_service::signer`), which no route uses yet either,
//! signs only an [`issuance::Signable`].
#![forbid(unsafe_code)]

pub mod approval;
pub mod binding;
pub mod bytes;
pub mod exchange;
pub mod finish;
pub mod issuance;
pub mod opaque;
pub mod predicate;
pub mod scope;
#[cfg(test)]
mod tests;
