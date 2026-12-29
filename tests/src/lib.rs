//! Shared helpers of the conformance scenario tests
//! (docs/testing/conformance-layout.md §1.2). The tests themselves are the
//! package's test targets, one per execution environment; each target root
//! declares its scenario modules from the layer directories (`security/`,
//! `conformance/`, `integration/`) with `#[path]`.
//!
//! The package is not part of the Rust coverage gate and is excluded from
//! the `rust` job's tests: its targets need their environment and fail
//! loudly without it.
//! A `#[test]` or doctest in this library would run in no CI job: the
//! `rust` job excludes the package, and `scenarios-hermetic` and
//! `scenarios-pg` run only `--test hermetic` and `--test pg`.
//!
//! The provider mocks of M2 (layout §2, harnesses `GH` and `TRm`) are
//! `github_oidc` and `token_review`, on the loopback server of `mock_http`
//! with the RS256 signer of `jws` and the fixture reader of `fixtures`.
//! Their self-tests are `harness::github_oidc_mock`,
//! `harness::token_review_mock` and `harness::mock_http_parser` in the
//! `hermetic` target.

pub mod fixtures;
pub mod github_oidc;
pub mod jwk;
pub mod jws;
pub mod mock_http;
pub mod pg;
pub mod rep;
pub mod token_review;
