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
//!
//! `log_scan` judges a log for credentials and token or key bytes, with
//! `secret_scan`'s encodings; its self-test is `harness::log_scan` in the
//! `hermetic` target.

pub mod fixtures;
pub mod github_oidc;
pub mod jwk;
pub mod jws;
pub mod log_scan;
pub mod mock_http;
pub mod pg;
pub mod rep;
// The operator package's secret scan: one copy, shared with its `operator`
// and `recovery_offline` targets and `harness::secret_scan` of the `pg`
// target. Its own tests run in those, so here the helpers only they call
// are unused. Its doc comments were written for test targets, which rustdoc
// does not document: `<name>` and links to private constants.
#[allow(dead_code)]
#[allow(rustdoc::broken_intra_doc_links, rustdoc::invalid_html_tags)]
#[allow(rustdoc::private_intra_doc_links)]
#[path = "../../operator/tests/support/secret_scan.rs"]
pub mod secret_scan;
pub mod token_review;
