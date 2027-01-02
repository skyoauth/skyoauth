//! Target `pg`: conformance scenario tests of execution environment `pg`
//! (docs/testing/conformance-layout.md §1.1), run by the `scenarios-pg` CI
//! job as `cargo nextest run -p skyoauth-scenarios --test pg`.
//!
//! Every test that uses a database needs `SKYOAUTH_IT_DATABASE_URL` and
//! fails without it ([`skyoauth_scenarios::pg::TestDb`]); the tests that
//! use none (several harness tests, most `demo::runner` and
//! `demo::redaction` tests) run without it, and the job always sets it. The two binary tests of
//! `harness::local_client_round_trip` also need `SKYOAUTH_OPERATOR_BIN`, the
//! absolute path of the built `skyoauth-operator`, and fail loudly without
//! it, and `security::a48_server_start`, `security::a53_server_start`,
//! `security::a64_remote`, `security::a65_server_start` and
//! `security::a65_served` also need `SKYOAUTH_SERVICE_BIN`, the built
//! `skyoauth-service` (`security::a64_remote` and `security::a65_served` need
//! both variables). Modules come from the layer
//! directories, so a test's full name is module-qualified, for example
//! `security::a29::a29_neg_binding_on_other_tenants_source`, and its
//! registry test ID is `nextest:skyoauth-scenarios/pg/<that name>`
//! (layout §3). `security::grant_fixture` is a helper module of the A38 and
//! A53 tests (its `github_policy` also of the A26, A29 and A43 tests and of
//! `security::selection_fixture`), `security::selection_fixture` one of the
//! A02, A25 and A50 tests, `security::source_rows` (the expected row of a
//! trust-source write and a stored source's unchanged mutable columns) one
//! of the A54 tests and of `demo::m1a_8` and `demo::m1a_9`,
//! `security::consume_fixture` (the
//! `single_use` source, the consumed proofs, their stored rows and the
//! winners of a race) one of the A24 tests and of `demo::m1a_8`, and
//! `security::egress_fixture`
//! one of every test
//! that writes trust sources through the bare registry writers (A02, A22,
//! A24, A25, A26, A29, A37, A38, A43, A50, A53 and A54). The egress fixture
//! bootstraps the instance, or adopts one the test bootstrapped, and writes
//! the sources' egress allowlist entries through the audited egress
//! allowlist writer. `security::wire_fixture` is a helper module of the A22
//! and A49 wire tests, of `security::a32_binary_forged`, of
//! `security::a49` and `security::a65_served` (its SPKI encoder) and of `demo::m1a_6`,
//! `demo::m1a_4`, `demo::m1a_1` and `demo::m1a_2`: the wire error catalogue
//! reader, requests through the admin router, the keys and the operation
//! seeding. `security::ledger` is a helper module of the A22 and A49 wire and TLS tests,
//! of the A48 and A65 tests, of `security::a64_remote`, of the A43 tests of
//! the admin writers (`security::a43_admin`) and of the served routes
//! (`security::a43_wire`, `security::a43_wire_recheck`), of `demo::m1a_1` to
//! `demo::m1a_6` (and `demo::m1a_9`,
//! which reads the audit head only) with their helpers, of the A32 tests over
//! the local socket (`security::a32_local`, `security::binary_local_fixture`
//! and the `security::a32_binary*` modules) and of
//! `harness::local_client_round_trip`: every table's rows and the audit chain
//! head, which a refusal must leave as they were. `security::a22_dry_run` (the
//! dry runs of the admin writes) is on the stage and cases of
//! `security::a22_tls_write_refusals`, its body references on that of
//! `security::a49_workload_wire`. `security::rsa_fixture`
//! (the unpadded base64url encoder and the RSA JWK builder) is a helper
//! module of the A65 tests, here and in the `hermetic` target.
//! `security::logged_ids` (the `SequentialIds` generator that records each
//! ID it gives with its kind) is a helper module of `security::a49` and
//! `security::a49_services`.
//! `security::tls_fixture`
//! is a helper module of the A22, A32, A43, A48, A49, A53 and A65 tests over real mutual TLS
//! (`security::a22_tls`, `security::binary_local_fixture`, `security::a22_tls_writes`,
//! `security::a22_tls_write_refusals`, `security::a22_tls_claims`,
//! `security::a43_wire`, `security::a43_wire_recheck`, `security::a48_tls`,
//! `security::a48_grants_tls`, `security::a53_wire`,
//! `security::a48_chain`, `security::a49_tls`) and of the A05 and A54
//! tests of the write routes (`security::a05_wire` and `security::a54_wire`,
//! on the stage of `security::a22_tls_write_refusals`, in process and over
//! TLS), and of `demo::m1a_1`, `demo::m1a_2`, `demo::m1a_4`,
//! `demo::m1a_5` and `demo::m1a_6`: the admin
//! listener started
//! through the service's serve entry point on a test's database, the
//! enrollment of a fixture leaf's identity, requests over one TLS
//! connection, and the comparison of a TLS answer with the oneshot one;
//! its listener variables and private directory are also the environment
//! of the built server's starts (`security::a48_server_start`,
//! `security::a53_server_start`, `security::a65_server_start`, and through
//! it `security::a65_served` and `security::a64_remote`).
//! `security::a53_server_start` (the same targets as
//! `security::a48_server_start`, whose start it shares, and
//! `security::a65_server_start`'s stop) runs on the stage of
//! `security::a48_grants_fixture`, as `security::a53_wire` does.
//! `security::a65_server_start` (Linux on x86_64, aarch64 and riscv64
//! only) starts the built server as `security::a48_server_start` does,
//! whose start it shares, and is the stage of `security::a65_served` and
//! of `security::a64_remote` (the same targets), whose installation it
//! lends: A64's remote scoped write by the built operator against that
//! server, its log kept whole, on `security::a22_binary`'s workstations;
//! `security::a64_remote_approve` (the same targets) approves a pending
//! write with that operator on the stage of `security::a64_remote`;
//! `security::a65_issue` (the same targets) runs the deployment-local
//! socket server of `security::a65`, whose recovery stage it shares.
//! `security::local_fixture` (Linux on x86_64, aarch64 and riscv64 only) is
//! a helper module of the A32 tests over the real local socket
//! (`security::a32_local`, `security::binary_local_fixture`) and of the A48
//! chain with the built operator (`security::a48_chain`, whose stage,
//! `security::a48_chain_fixture`, `security::a48_chain_policy` shares, both
//! needing `SKYOAUTH_OPERATOR_BIN`, as `security::a48_chain_workload`, on
//! the same stage, and `security::a48_server_start` do) and of
//! `demo::m1a_1`, `demo::m1a_2`,
//! `demo::m1a_4`, `demo::m1a_5` and `demo::m1a_6`: the
//! service's `LocalTransport` served
//! on a Unix socket in a private directory on a test's database, the
//! `skyoauth-operator` library's checked `LocalClient` of it and the key and
//! raw-exchange helpers of the A32 modules; a copy, not a
//! move, of the socket-server fixture of `harness::local_client_round_trip`.
//! `security::binary_local_fixture` (the same targets) is the stage of the
//! A32 tests with the built `skyoauth-operator` (`security::a32_binary`,
//! `_bootstrap`, `_recovery` and `_forged`): the transport and the admin
//! listener on one database, the operator's workstation for the local
//! commands and the stored-state checks.
//! `security::a32_pair_fixture` (the same targets) holds the helpers of
//! the A32 tests of the hybrid recovery pair (`security::a32_pair`, on
//! `security::binary_local_fixture`'s stage, and `security::a32_pair_served`,
//! on `security::a48_server_start`'s start): the TEST-ONLY pairs of
//! `_recovery/recovery_pair.test-key.json`, their key and public key files,
//! the binary's steps with either algorithm and the stored key history.
//! `security::binary_tenant_fixture` (the same targets) is the stage of the
//! A22 tests of a tenant's writes with the built `skyoauth-operator`
//! (`security::a22_binary_writes_tenant`, `_tenant_keysets`, `_direct`,
//! `_policy`, `_conflicts`, `_tenant_modes`, `security::a22_binary_egress`,
//! `security::a22_binary_egress_tenant` and
//! `security::a22_binary_keyset_reads`), of the A04 tests with it
//! (`security::a04_binary` and `security::a04_binary_refusals`, which add
//! the records of a rotation) and of the A05 tests with the same binary
//! (`security::a05_binary` and `security::a05_binary_sources`, which also
//! use the bodies and keys of `security::a05_wire`): the tenants, the
//! seeded egress entry and keyset, the operators' workstations and the gate
//! turned on through the binaries. None of them is a scenario.
//! `security::a49_services` takes its fixture (with its generator, a
//! `security::logged_ids::LoggedIds`) and assertions from the scenario
//! module `security::a49`, and
//! `security::a49_services_probe` its stage from `security::a49_services`;
//! `security::a49_workload_wire` builds its stage on the fixture of
//! `security::a49_wire`, and `security::a49_workload_refs` and
//! `security::a49_workload_instance` take that stage and its requests from
//! it.
//! A scenario's tests
//! may be in more than one module: a `security::aNN_wire` module drives the
//! admin read router of `skyoauth_service::admin_http` with an
//! already-verified peer, next to `security::aNN`. Some modules hold
//! partial tests, registered on a planned stage and counting for nothing;
//! this comment does not list which: the stages' `tests` in the registry
//! (`tests/conformance/scenarios.toml`) are the source, layout §2
//! "Partial tests" is generated from them, and each module's docs say what
//! its tests cover.
//! `harness::pg_teardown`
//! tests the harness's own database teardown (`src/pg.rs`),
//! `harness::pg_runtime_role` its runtime role (one per test database,
//! reaching no other database, the runtime pool's inheriting login and the
//! database URL of a server process's login),
//! `harness::wire_errors` the wire error catalogue
//! `tests/conformance/fixtures/_wire/errors.v1.json` against the service's
//! `admin_http::ErrorCode` (no server needed),
//! `harness::wire_fixture_keys` pins `security::wire_fixture::key` to
//! known answers (no database needed), `harness::recovery_key_fixture`
//! feeds the cases of `tests/conformance/fixtures/_recovery/key.v1.json`
//! to the service's recovery key checks (through bootstrap and the
//! challenge issue, on a database), `harness::public_identity_fixture`
//! those of `_recovery/public_identity.v1.json` to its
//! `canonical_public_identity` (no database needed),
//! `harness::recovery_challenge_fixture` checks the vectors of
//! `_recovery/challenge.v2.json` against its `DigestEnvelope` (no database
//! needed) and its `issue_recovery_challenge` (on a database), and that
//! `_recovery/challenge.v1.json` is no longer issued or read,
//! `harness::local_transport_wire` checks `_wire/local_transport.v2.json`
//! against its `local_transport` (constants and golden request lines with
//! no database, the golden exchanges of Ed25519 and `mldsa87+p384` recovery
//! keys on one) and that the golden writes of
//! `_wire/local_transport.v1.json` are refused, and
//! `harness::recovery_signature_fixture` checks the cases of
//! `_recovery/signature.v2.json` (and refuses those of `signature.v1.json`),
//! signed with the test keys of `_recovery/recovery.test-key.json` and
//! `_recovery/recovery_pair.test-key.json`, against its
//! `preview_recovery_response` and `restore_operator` (on a database): the
//! cases the `skyoauth-operator` tests check against the workstation's
//! copies; `harness::remote_bounds_drift` holds the remote client's copies
//! of the egress destination bound and the keyset version window (read from
//! `operator/src/remote/reads.rs`) to the service's (no database needed);
//! `harness::socket_path_fixture` (Unix only) builds the trees of
//! `_wire/socket_path.v1.json` and binds its `local_transport` in each, as
//! the operator's socket path checks are run on the same trees (no
//! database needed; the cases that need root, or as root the peer user
//! `SKYOAUTH_IT_PEER_USER`, print a notice); `harness::local_client_round_trip`
//! (Unix only) runs the `skyoauth-operator` library's `LocalClient`
//! against the service's `LocalTransport` on a socket in a private
//! directory (on a database): the bootstrap, a signed restore and their
//! reconcile, the page walk over more than a page with a tie, and every
//! operation state; `harness::admin_tls` is the client side of the A22
//! and A49 stages over real mutual TLS (its fixture and leaf identity also
//! serve the built server's starts of A48 and A65): the reader of
//! `_tls/tls.test-key.json` by entry name, a blocking `rustls` client at
//! the fixture's clock, sockets with read and write timeouts, a
//! hand-written HTTP/1.1 client and a leaf's credential identity, with
//! tests that need no server and no database; `harness::secret_scan` is the
//! `skyoauth-operator` tests' scan of bytes for secrets
//! (`operator/tests/support/secret_scan.rs`, declared here by `#[path]`,
//! one copy for both packages): the encodings of a secret it looks for and
//! the secrets of an Ed25519 seed, a P-256 scalar, a compact JWS and a
//! JWK's private members, with tests that pin them to published vectors
//! (no database needed). Their tests are not scenario tests, no name in them matches `a\d\d_`, and the registry
//! (`tests/conformance/scenarios.toml`) does not list them.
//!
//! The `_token` modules (`security::a04_token`, `a23_token`, `a25_token`,
//! `a26_token`, `a29_token`, `a38_token` and `a50_token`; Linux on x86_64,
//! aarch64 and riscv64) are tests of their scenarios' M2 stages at `POST
//! /oauth/token` of the built server, on `security::token_fixture`; those of
//! A23 and A38 cover part of their stage only.
//!
//! The `demo` layer (`tests/demo/`) holds the demo walk-through journeys
//! (docs/proposals/demo-walkthroughs.md §2): `demo::runner`, the journey
//! runner (the typed transcript, its format check, the copy to
//! `SKYOAUTH_DEMO_OUT`, the golden comparison under `tests/demo/golden/` and
//! its `SKYOAUTH_DEMO_BLESS=1` rewrite), `demo::redaction`, the redaction
//! check every transcript passes before it is written (the rules of
//! `scripts/demo/transcript.mjs`, mirrored and pinned), and one module per
//! journey, today `demo::m1a_1` (M1a-1, provision an empty installation
//! with no SQL, over the wire: the built `skyoauth-operator` bootstraps on
//! the local socket, then creates and reads back an egress entry, a tenant,
//! its `trust_admin`, an audience, a workload, a service, a trust source, a
//! binding and a grant through the admin listener over mutual TLS; a source
//! write by an operator without a `trust_admin` binding refused),
//! `demo::m1a_2` (M1a-2, two tenants, the same labels, crossed references,
//! over the wire in the same way: the same names get distinct generated
//! IDs, and each write by one tenant naming the other tenant's object is
//! refused with the bytes the same write naming an ID never written gives;
//! tenant B can neither write on nor grant tenant A's audience; its reads
//! and refusals are `demo::m1a_2_denials`, and the installation of this
//! journey, M1a-1, M1a-4, M1a-5 and M1a-6 `demo::installation`; M1a-1 and M1a-2 on Linux
//! on x86_64, aarch64 and riscv64 only), `demo::m1a_3` (M1a-3,
//! several grants for one audience:
//! each grant ID the S3b grant write generated selects its own actor,
//! target and binding; another mode, the grant's name or the wrong tenant
//! selects nothing, with one error), `demo::m1a_4` (M1a-4, a widening
//! write needs a second approver, over the wire: the toggle, a gated keyset
//! version and a gated trust source each pending, changing no target, until
//! a distinct instance `security_admin` approves it; the requester and an
//! operator without that role refused as approvers; a reject and a cancel;
//! the built operator against the served listener, so Linux on x86_64,
//! aarch64 and riscv64 only; its gated keyset version and trust source are
//! `demo::m1a_4_gated`, what its steps share `demo::m1a_4_wire`, and what
//! the CLI cannot show, at library level on every platform,
//! `demo::m1a_4_library`),
//! `demo::m1a_5` (M1a-5, recovery: the built `skyoauth-operator` on the
//! service's local socket and, offline, as the workstation that makes a
//! recovery key with `keygen` and checks and signs the challenge, the
//! restore and its replay refused; its recovery keys and `keygen` step are
//! its child module `keys`, `tests/demo/m1a_5_keys.rs`; Linux on x86_64,
//! aarch64 and riscv64 only), `demo::m1a_6` (M1a-6, fail closed, over the wire: a missing role,
//! a certificate no operator holds, a chain the listener does not trust, a
//! token or claim in place of a registered credential and a second
//! bootstrap, each refused with nothing written; Linux on x86_64, aarch64
//! and riscv64 only),
//! `demo::m1a_8` (M1a-8, the replay primitive: one single-use proof, two
//! replicas, one consumption) and `demo::m1a_9` (M1a-9, `single_use`
//! refused; its test recovery key is shared with `demo::m1a_1`,
//! `demo::m1a_2`, `demo::m1a_3`, `demo::m1a_4`, `demo::m1a_5`,
//! `demo::m1a_6` and `demo::m1a_8`). `demo::helpers`
//! holds what several journeys each had a copy of (a sequential ID, string lists and JSON objects, the
//! fixed clock of `demo::m1a_3` and `demo::m1a_9`, the
//! "nothing written" line after a refusal, the bare-writer operator, an
//! admin write's request, and a grant's input and the bindings' `sub`; and the
//! committed transaction probed usable first, now `security::a43_admin`'s
//! and `security::a49`'s);
//! it is a helper module, whose one test pins that probe. A journey's
//! tests run it on fresh databases and compare its transcript with its
//! golden and across two runs. They are not scenario tests either: no name
//! matches `a\d\d_`, and the registry does not list them.

mod security {
    #[path = "a02.rs"]
    mod a02;
    #[path = "a03.rs"]
    mod a03;
    #[path = "a04.rs"]
    mod a04;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a04_token.rs"]
    mod a04_token;
    // Runs the built operator binary, as `a22_binary` does.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a04_binary.rs"]
    mod a04_binary;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a04_binary_refusals.rs"]
    mod a04_binary_refusals;
    #[path = "a05.rs"]
    mod a05;
    // Run the built operator binary on the stage of
    // `binary_tenant_fixture`: the same targets as `a22_binary`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a05_binary.rs"]
    mod a05_binary;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a05_binary_sources.rs"]
    mod a05_binary_sources;
    #[path = "a05_wire.rs"]
    mod a05_wire;
    #[path = "a22.rs"]
    mod a22;
    #[path = "a22_dry_run.rs"]
    mod a22_dry_run;
    #[path = "a22_tls.rs"]
    mod a22_tls;
    #[path = "a22_tls_claims.rs"]
    mod a22_tls_claims;
    // Runs the built operator binary: the same targets as
    // `harness::local_client_round_trip`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary.rs"]
    mod a22_binary;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_dry_run.rs"]
    mod a22_binary_dry_run;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_egress.rs"]
    mod a22_binary_egress;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_egress_tenant.rs"]
    mod a22_binary_egress_tenant;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_keyset_reads.rs"]
    mod a22_binary_keyset_reads;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_operators.rs"]
    mod a22_binary_operators;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_operators_drift.rs"]
    mod a22_binary_operators_drift;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_operators_enroll.rs"]
    mod a22_binary_operators_enroll;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_operators_narrow.rs"]
    mod a22_binary_operators_narrow;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_operators_roles.rs"]
    mod a22_binary_operators_roles;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes.rs"]
    mod a22_binary_writes;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes_conflicts.rs"]
    mod a22_binary_writes_conflicts;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes_direct.rs"]
    mod a22_binary_writes_direct;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes_policy.rs"]
    mod a22_binary_writes_policy;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes_tenant.rs"]
    mod a22_binary_writes_tenant;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes_tenant_keysets.rs"]
    mod a22_binary_writes_tenant_keysets;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a22_binary_writes_tenant_modes.rs"]
    mod a22_binary_writes_tenant_modes;
    #[path = "a22_tls_write_refusals.rs"]
    mod a22_tls_write_refusals;
    #[path = "a22_tls_writes.rs"]
    mod a22_tls_writes;
    #[path = "a22_wire.rs"]
    mod a22_wire;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a23_token.rs"]
    mod a23_token;
    #[path = "a24.rs"]
    mod a24;
    #[path = "a25.rs"]
    mod a25;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a25_token.rs"]
    mod a25_token;
    #[path = "a26.rs"]
    mod a26;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a26_token.rs"]
    mod a26_token;
    #[path = "a29.rs"]
    mod a29;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a29_token.rs"]
    mod a29_token;
    #[path = "a32.rs"]
    mod a32;
    // Run the built operator binary against the local transport and the
    // admin listener: the same targets as `harness::local_client_round_trip`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_binary.rs"]
    mod a32_binary;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_binary_bootstrap.rs"]
    mod a32_binary_bootstrap;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_binary_forged.rs"]
    mod a32_binary_forged;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_binary_recovery.rs"]
    mod a32_binary_recovery;
    // Binds the service's local transport on a socket: the same targets as
    // `harness::local_client_round_trip`, below.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_local.rs"]
    mod a32_local;
    // The hybrid recovery pair with the built operator binary, on
    // `binary_local_fixture`'s stage: the same targets.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_pair.rs"]
    mod a32_pair;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_pair_fixture.rs"]
    mod a32_pair_fixture;
    // The pair between the built server and the built operator, on
    // `a48_server_start`'s start: the same targets.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a32_pair_served.rs"]
    mod a32_pair_served;
    #[path = "a37.rs"]
    mod a37;
    #[path = "a38.rs"]
    mod a38;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a38_token.rs"]
    mod a38_token;
    #[path = "a43.rs"]
    mod a43;
    #[path = "a43_admin.rs"]
    mod a43_admin;
    // A43 over the served resource server, assignment, service and grant
    // routes, over real mutual TLS, on `a48_grants_fixture`'s stage; the
    // recheck module reuses `a43_wire`'s provisioning.
    #[path = "a43_wire.rs"]
    mod a43_wire;
    #[path = "a43_wire_recheck.rs"]
    mod a43_wire_recheck;
    #[path = "a48.rs"]
    mod a48;
    // The A48 chain with the built operator over the socket and the admin
    // listener: the same targets as `security::local_fixture`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a48_chain.rs"]
    mod a48_chain;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a48_chain_fixture.rs"]
    mod a48_chain_fixture;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a48_chain_policy.rs"]
    mod a48_chain_policy;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a48_chain_workload.rs"]
    mod a48_chain_workload;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a48_server_start.rs"]
    mod a48_server_start;
    // The A48 grant chain over the served workload routes, over real mutual
    // TLS; its stage is `a48_grants_fixture`, a helper module with no tests.
    #[path = "a48_grants_fixture.rs"]
    mod a48_grants_fixture;
    #[path = "a48_grants_tls.rs"]
    mod a48_grants_tls;
    #[path = "a48_tls.rs"]
    mod a48_tls;
    #[path = "a49.rs"]
    mod a49;
    #[path = "a49_reads.rs"]
    mod a49_reads;
    #[path = "a49_services.rs"]
    mod a49_services;
    #[path = "a49_services_probe.rs"]
    mod a49_services_probe;
    #[path = "a49_tls.rs"]
    mod a49_tls;
    #[path = "a49_trust_ids.rs"]
    mod a49_trust_ids;
    #[path = "a49_wire.rs"]
    mod a49_wire;
    #[path = "a49_workload_instance.rs"]
    mod a49_workload_instance;
    #[path = "a49_workload_labels.rs"]
    mod a49_workload_labels;
    #[path = "a49_workload_refs.rs"]
    mod a49_workload_refs;
    #[path = "a49_workload_wire.rs"]
    mod a49_workload_wire;
    #[path = "a50.rs"]
    mod a50;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a50_token.rs"]
    mod a50_token;
    #[path = "a53.rs"]
    mod a53;
    #[path = "a53_migration.rs"]
    mod a53_migration;
    // A53 over the served grant routes, over real mutual TLS on the A48
    // grant stage; and across restarts of the built server: the same targets
    // as `security::a48_server_start`, whose start it shares.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a53_server_start.rs"]
    mod a53_server_start;
    #[path = "a53_wire.rs"]
    mod a53_wire;
    #[path = "a54.rs"]
    mod a54;
    #[path = "a54_wire.rs"]
    mod a54_wire;
    // The built operator's remote writes to the built server's start: the
    // same targets as `security::a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a64_remote.rs"]
    mod a64_remote;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a64_remote_approve.rs"]
    mod a64_remote_approve;
    #[path = "a65.rs"]
    mod a65;
    // The A65 issue on the local socket, and the built server's start and
    // served routes: the same targets as `security::local_fixture`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a65_issue.rs"]
    mod a65_issue;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a65_served.rs"]
    mod a65_served;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "a65_server_start.rs"]
    mod a65_server_start;
    // The stage of the `a32_binary*` modules: the same targets.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "binary_local_fixture.rs"]
    mod binary_local_fixture;
    // The stage of the `a22_binary_writes*` and `a22_binary_egress` modules:
    // the same targets.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "binary_tenant_fixture.rs"]
    mod binary_tenant_fixture;
    #[path = "consume_fixture.rs"]
    pub(crate) mod consume_fixture;
    #[path = "egress_fixture.rs"]
    mod egress_fixture;
    #[path = "grant_fixture.rs"]
    mod grant_fixture;
    #[path = "ledger.rs"]
    pub(crate) mod ledger;
    // The transport `security::a32_local` binds: the same targets.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "local_fixture.rs"]
    pub(crate) mod local_fixture;
    #[path = "logged_ids.rs"]
    pub(crate) mod logged_ids;
    #[path = "rsa_fixture.rs"]
    mod rsa_fixture;
    #[path = "selection_fixture.rs"]
    mod selection_fixture;
    #[path = "source_rows.rs"]
    pub(crate) mod source_rows;
    #[path = "tls_fixture.rs"]
    pub(crate) mod tls_fixture;
    // The built server's starts: the same targets as `a48_server_start`.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "token_fixture.rs"]
    mod token_fixture;
    #[path = "wire_fixture.rs"]
    pub(crate) mod wire_fixture;
}

mod harness {
    #[path = "admin_tls.rs"]
    pub(crate) mod admin_tls;
    // Where the service binds (Linux on x86_64, aarch64 and riscv64: the
    // same targets as `BINDS_SUPPORTED` in `socket_path_fixture.rs`); on
    // other targets there is no transport to talk to, so the module is not
    // compiled.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "local_client_round_trip.rs"]
    pub(crate) mod local_client_round_trip;
    #[cfg(unix)]
    #[path = "local_transport_wire.rs"]
    mod local_transport_wire;
    #[path = "pg_runtime_role.rs"]
    mod pg_runtime_role;
    #[path = "pg_teardown.rs"]
    mod pg_teardown;
    #[path = "public_identity_fixture.rs"]
    mod public_identity_fixture;
    #[path = "recovery_challenge_fixture.rs"]
    mod recovery_challenge_fixture;
    #[path = "recovery_key_fixture.rs"]
    mod recovery_key_fixture;
    #[path = "recovery_signature_fixture.rs"]
    mod recovery_signature_fixture;
    #[path = "remote_bounds_drift.rs"]
    mod remote_bounds_drift;
    // The operator package's secret scan: one copy, shared with its
    // `operator` and `recovery_offline` targets.
    #[path = "../../operator/tests/support/secret_scan.rs"]
    pub(crate) mod secret_scan;
    #[cfg(unix)]
    #[path = "socket_path_fixture.rs"]
    mod socket_path_fixture;
    #[path = "wire_errors.rs"]
    mod wire_errors;
    #[path = "wire_fixture_keys.rs"]
    mod wire_fixture_keys;
}

mod demo {
    #[path = "helpers.rs"]
    pub(crate) mod helpers;
    // M1a-1, M1a-2, M1a-4 and M1a-6 bind the local transport and run the built
    // operator: the same targets as M1a-5, below.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "installation.rs"]
    mod installation;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_1.rs"]
    mod m1a_1;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_2.rs"]
    mod m1a_2;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_2_denials.rs"]
    mod m1a_2_denials;
    #[path = "m1a_3.rs"]
    mod m1a_3;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_4.rs"]
    mod m1a_4;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_4_gated.rs"]
    mod m1a_4_gated;
    #[path = "m1a_4_library.rs"]
    mod m1a_4_library;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_4_wire.rs"]
    mod m1a_4_wire;
    // M1a-5 binds the service's local transport on a socket and runs the built
    // operator: the same targets as `harness::local_client_round_trip`, above.
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_5.rs"]
    mod m1a_5;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "riscv64"
        )
    ))]
    #[path = "m1a_6.rs"]
    mod m1a_6;
    #[path = "m1a_8.rs"]
    mod m1a_8;
    #[path = "m1a_9.rs"]
    mod m1a_9;
    #[path = "redaction.rs"]
    mod redaction;
    #[path = "runner.rs"]
    mod runner;
}
