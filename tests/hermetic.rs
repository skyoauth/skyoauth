//! Target `hermetic`: conformance scenario tests of execution environment
//! `hermetic` (docs/testing/conformance-layout.md §1.1): no network, no
//! database, in-process code, fixtures and fixed inputs only. Run by the
//! `scenarios-hermetic` CI job, on x86_64 and on aarch64, as
//! `cargo nextest run -p skyoauth-scenarios --test hermetic`.
//!
//! No test here reads `SKYOAUTH_IT_DATABASE_URL`, opens a socket or reads
//! the process environment: a test that needs a database belongs to the
//! `pg` target. Modules come from the layer directories, so a test's full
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
