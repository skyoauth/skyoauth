//! Target `hermetic`: conformance scenario tests of execution environment
//! `hermetic` (docs/testing/conformance-layout.md §1.1): no network, no
//! database, in-process code, fixtures and fixed inputs only. Run by the
//! `scenarios-hermetic` CI job, on x86_64 and on aarch64, as
//! `cargo nextest run -p skyoauth-scenarios --test hermetic`.
//!
//! No test here reads `SKYOAUTH_IT_DATABASE_URL` or the process
//! environment, and none opens a socket other than to a loopback port of an
//! in-process mock of this package (layout §1.1 and §4: in-process mocks,
//! servers bound to port 0 on loopback, no egress): a test that needs a
//! database belongs to the `pg` target. Modules come from the layer directories, so a test's full
//! name is module-qualified, for example
//! `security::a65_hermetic::a65_neg_a_malformed_setting_is_refused_naming_only_the_variable`,
//! and its registry test ID is `nextest:skyoauth-scenarios/hermetic/<that
//! name>` (layout §3). The stages' `tests` in the registry
//! (`tests/conformance/scenarios.toml`) are the source, and each module's
//! docs say what its tests cover. `security::rsa_fixture` is a
//! helper module of `security::a65_hermetic`, shared with the `pg` target's
//! `security::a65`, and `security::a05_keys` (the A05 key vectors and the
//! builders of keys and sets) one of `security::a05_hermetic`, shared with
//! the `pg` target's `security::a05` and `security::a05_wire`; neither has
//! tests of its own.
//!
//! The `harness` modules test the provider mocks of the package's library
//! (`skyoauth_scenarios::github_oidc`, `skyoauth_scenarios::token_review`,
//! harnesses `GH` and `TRm` of layout §2) rather than the service:
//! `harness::github_oidc_mock` and `harness::token_review_mock`, with
//! `harness::mock_client`, their blocking HTTP client (no tests of its
//! own), and `harness::mock_http_parser`, the limits of their server's
//! request parser. No name in them matches `a\d\d_`, and the registry does not list
//! them.

mod security {
    #[path = "a05_hermetic.rs"]
    mod a05_hermetic;
    #[path = "a05_keys.rs"]
    mod a05_keys;
    #[path = "a64_hermetic.rs"]
    mod a64_hermetic;
    #[path = "a65_hermetic.rs"]
    mod a65_hermetic;
    #[path = "rsa_fixture.rs"]
    mod rsa_fixture;
}

mod harness {
    #[path = "github_oidc_mock.rs"]
    mod github_oidc_mock;
    #[path = "mock_client.rs"]
    mod mock_client;
    #[path = "mock_http_parser.rs"]
    mod mock_http_parser;
    #[path = "token_review_mock.rs"]
    mod token_review_mock;
}
