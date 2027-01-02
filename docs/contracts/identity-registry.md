# Identity, audience and authorization registry

- **Status:** reviewed, M0 (T00.4). The ADRs it cites are ratified directionally (maintainer, 2026-11-24; [status values](../adr/README.md#status-values)): its lead decisions and provisional lead picks are implementation choices that ordinary review can change, and its open questions stay open. What is implemented is tracked per conformance stage ([tests/conformance](../../tests/conformance/README.md)), not by this line.
- **Tasks covered:** T00.4.
- **Derived from:** [design](../skyoauth-design.md) §1, §2 (C01, C03, C08,
  C09), §3.1, §4, §4.1, §5.1.1, §5.2, §5.2.1, §5.2.2, §5.3, §5.6, §5.7, §6,
  §6.1, §6.1.1, §7.1, §7.2, §7.4; [tasks](../skyoauth-tasks.md) §2 "Endpoint
  matrix", §2 "Exchange selection and scope", §3 (logical model,
  "Ownership", "Policy revisions", "IDs/names", "Source kinds", "Egress and
  secret namespaces", "Instance security policy"), T12.8–T12.9, T14.1–T14.7,
  §8 (A13, A29, A30, A43, A44, A45, A49), §11 (ADR-001, ADR-005, ADR-008,
  ADR-014, ADR-016, ADR-018, ADR-019, ADR-022);
  [threat model](../threat-model.md) OQ-TM-7, OQ-TM-12, OQ-TM-13.
- **Related contracts:** [token-profiles.md](token-profiles.md),
  [public-api.md](public-api.md).

This document freezes the issuer, identifier rules, principal kinds, the
instance-owned audience registry, scopes, the SkyOAuth claim and parameter
namespace, the constraint schemas, action-to-scope rules and the
"unknown means deny" rule. It restates the sources; open details are listed
under [Open questions](#open-questions). Items marked **Decided** there record
lead decisions that the normative text already reflects.

The key words MUST, MUST NOT, SHOULD and MAY are used as in BCP 14 (RFC 2119,
RFC 8174) when they appear in capitals. Requirement IDs use `IR-nnn`.

## 1. Authority split

| Authority                   | Owns                                                                                                                                                                                                                                                                                                                       | Source                          |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------- |
| Instance (`security_admin`) | Issuer and signing keys, tenants, operators and roles, `ResourceServer` audiences, `AudienceTenantAssignment`, `ResourceServerChecker`, `ResourceAction`, application-origin ownership, the egress-destination allowlist (`EgressAllowlistEntry`), the instance security policy (`InstanceSecurityPolicy`; IR-052, IR-053) | design §1, §7.1, §7.2; tasks §3 |
| Tenant (scoped roles)       | Trust sources, keysets, bindings, workload and service principals, grants, OAuth clients, origin and route versions, `HumanAccessPolicy`, human providers and links                                                                                                                                                        | design §7.1, §7.2               |
| Replaceable human IdP       | Upstream human authentication only; none of the above                                                                                                                                                                                                                                                                      | design §1, §2 C08               |
| Backend (resource server)   | Canonical resource ownership and resource RBAC                                                                                                                                                                                                                                                                             | design §1, §3.1, §6             |

- **IR-001** Issuer, signing keys, tenants, audience authority, clients and
  origins, principals, trust and policy, and operator authority MUST NOT be
  owned by the human IdP and MUST survive a human-provider switch. (design §1,
  §2 C03–C06)

## 2. Issuer

- **IR-010** There MUST be one stable canonical HTTPS issuer, independent of
  every human provider. (design §2 C01; tasks ADR-001)
- **IR-011** The SkyOAuth issuer MUST be distinct from upstream IdPs.
  Protected services MUST NOT need to trust GitHub, Kubernetes or Zitadel
  directly. (design §2 C08)
- **IR-012** A human-provider switch MUST NOT change the issuer or rotate
  signing keys. (design §6; tasks T51.10)
- **IR-013** Native authorization and its upstream callback are served on the
  issuer origin; browser auth routes are served on the registered application
  origin. (design §3)
- **IR-014** The audience a WIF proof is minted for (for example
  `https://identity.example.com` in a trust source's `audiences`) is the proof
  audience at the external source. It is distinct from the API audience in the
  issued token, which the instance audience assignment governs. (design §5.7
  example; tasks T22.1)

## 3. Identifiers and names

- **IR-020** All object IDs and public OAuth `client_id` values MUST be
  server-generated opaque random identifiers. A client MUST NOT choose a global
  ID on initial create. (design §7.4; tasks T10.2)
- **IR-021** `name` is a tenant-local label, unique only within its entity type
  and tenant. For a principal the entity type is its kind (human, workload or
  service), so principal names are unique per (tenant, kind); tenant names are
  non-unique labels. Names MUST NOT be accepted as exchange selectors and are
  not globally reserved. (design §7.4; tasks A49, §13 D2; the user, 2026-11-27, relayed by the lead)
- **IR-022** Creation omits the ID and returns the generated ID and revision.
  Updates MUST specify the existing ID and expected revision within the
  authorized tenant. (design §7.4)
- **IR-023** ID prefixes indicate type, not authority. A verifier MUST NOT
  derive a profile, role or authorization from a prefix. (design §6, §7.4)
- **IR-024** IDs are opaque strings compared exactly (byte for byte). The
  prefixes and the length seen in examples are not part of a frozen ID format;
  clients and verifiers MUST NOT parse IDs or rely on a prefix or length.
  (design §7.4; lead decision, OQ-IR-4)

Prefixes seen in the design's examples (illustrative only; see IR-024). The
authoritative prefix table is `service/src/ids.rs`, not this one:

| Prefix               | Object                         | Source            |
| -------------------- | ------------------------------ | ----------------- |
| `ten_`               | Tenant                         | design §5.7, §6   |
| `usr_`               | Human principal                | design §6         |
| `wld_`               | Workload principal             | design §5.7, §6   |
| `svc_`               | Service principal              | design §5.7, §6   |
| `adm_`               | Operator identity              | design §3.1, §7.2 |
| `client_`            | OAuth client ID                | design §5.2.1, §6 |
| `trust_`             | Trust source                   | design §5.7       |
| `keyset_`, `keyver_` | Trust keyset and version       | design §5.7       |
| `binding_`           | Principal binding              | design §5.7       |
| `grant_`             | Service grant                  | design §5.7       |
| `polrev_`            | Policy revision                | design §6         |
| `hauth_`             | Human authentication reference | design §6         |
| `jti_`               | Token ID                       | design §6         |
| `cluster_`           | Kubernetes cluster ID          | design §5.7       |

## 4. Tenants

- **IR-030** Every installation MUST have explicit tenants. Tenant IDs,
  audience ownership and isolation checks apply even to a single-tenant
  installation. (design §1.3)
- **IR-031** Tenant-owned objects MUST use composite tenant/object references
  so that no cross-tenant reference can exist. (design §7.1; tasks §3
  "Ownership")
- **IR-032** External issuer strings MUST NOT be treated as unique. Different
  tenants may register the same issuer, and independently keyed clusters may
  share one. (design §5.4, §7.1; tasks A29)
- **IR-033** The tenant of a browser request MUST come from the registered
  origin; the tenant of a native request MUST come from the registered
  `client_id`; the tenant of a WIF request MUST come from the selected source
  and grant, which MUST belong to the same tenant. (design §4, §5.2, §5.7)
- **IR-034** `Tenant.secret_namespace` MUST be unique, non-null, immutable and
  a server-generated opaque value; no operator chooses or changes it.
  `TrustSource.ca_bundle_ref`, `TrustSource.reviewer_credential_ref` and the
  human provider `credential_ref` MUST resolve only within the owning tenant's
  `secret_namespace`, so a reference cannot name a secret provisioned for
  another tenant. The audit sink configuration is instance deployment
  configuration, not a tenant secret namespace (IR-053). A newly generated
  value is a DNS-1123 label (an existing value, of whatever form, is kept
  by reads and updates): a lowercase prefix, `-`, and 26 lowercase Crockford
  base32 characters of 128 random bits, so the value can name a Kubernetes
  namespace or Secret prefix; it is opaque and never parsed. The prefix
  is `tns` (lead, 2026-12-24, S10a-6): a new value is `tns-` and 26
  lowercase Crockford base32 characters of 128 random bits, 30 characters
  in all. `POST /admin/v1/tenants` generates it with the tenant's ID
  (S10a-6), and no request names it; until S10a-6 no HTTP route created a
  tenant (lead interim, 2026-11-24). (design §5.4; tasks
  §3 "Egress and secret namespaces", T11.8, T23.2; lead decision, OQ-TM-13;
  lead ruling, 2026-12-19, OQ-WR-2 of
  `docs/proposals/workload-admin-routes.md`)

## 5. Principals

### 5.1 Principal kinds

| Kind     | Example prefix | Created by                                                                                      | Established by                                              | Appears in tokens as                                | Source                           |
| -------- | -------------- | ----------------------------------------------------------------------------------------------- | ----------------------------------------------------------- | --------------------------------------------------- | -------------------------------- |
| Human    | `usr_`         | `provider_admin` verified enrollment and linking, or `auto_create` at first login when opted in | Verified link of tenant, provider, exact issuer and subject | `sub` of `human_cli` and `human_session`            | design §5.1.1, §7.2; tasks T12.1 |
| Workload | `wld_`         | Tenant `trust_admin`                                                                            | Verified WIF evidence matched by a `PrincipalBinding`       | `sub` of direct `wif`; `act.sub` of delegated `wif` | design §5.6, §7.2                |
| Service  | `svc_`         | Tenant `trust_admin`, atomically with its `ServiceIdentity`                                     | Never authenticates; target of a delegation grant           | `sub` of delegated `wif`                            | design §5.6, §7.2; tasks §3      |

- **IR-040** Local principals MUST be distinct from upstream subjects. (design
  §3.1)
- **IR-041** Human resolution MUST use tenant, provider, exact issuer and
  subject. Email equality MUST NOT link or merge identities. (design §2,
  §5.1.1; tasks T12.1, A22)
- **IR-042** A newly created human principal MUST start with no backend
  resource privileges. (design §5.1.1)
- **IR-043** `trust_admin` MUST NOT create human principals. (design §7.2)
- **IR-044** A `ServiceIdentity` is a possible token subject, not an API
  receiver. It MUST NOT carry checker credentials and MUST NOT become checker
  authority by its audiences. (design §7.1; tasks §3 "Ownership", T14.3)
- **IR-045** A direct grant MUST have a null target service; a delegation grant
  MUST name a same-tenant service. (tasks §3 "Ownership")

Grant modes (design §5.6):

| Mode          | v0.1 status                                                                                   | Token `skyoauth_mode` |
| ------------- | --------------------------------------------------------------------------------------------- | --------------------- |
| `direct`      | Required                                                                                      | `direct`              |
| `delegation`  | Required                                                                                      | `delegation`          |
| Impersonation | Stored only with `status: disabled` and `activation_state: requires_reapproval`; never issued | Not issued            |

A stored impersonation grant never changes after the transaction that
creates it: no update of the grant, and no change of its allowed bindings or
audiences (lead decision, 2026-11-21; ADR-006 items 7 and 8 and Consequences (C06);
design §5.6; T10.11). Since migration
`0009` the database enforces this, and since `0006` such a grant is never
deleted (`service/migrations/README.md`, "What 0009 adds").

### 5.2 Operator identities and roles

Operators are independent `adm_*` identities with registered mTLS public
credentials (identity form and accepted key algorithms: §7.3). They are not
`Principal` records and never appear in issued
tokens. (design §3.1, §7.2) Only an active local credential and role grant
operator authority; OIDC roles, groups, emails, human sessions and WIF
credentials never do. That rule is
[public-api.md API-002](public-api.md#1-listener-classes), which is canonical;
**IR-050** is withdrawn as a duplicate of it.

| Role             | Scope              | Explicit rights (summary)                                                                                                                                                                                                                                                                                                                                                                                                                | Source      |
| ---------------- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------- |
| `security_admin` | Instance           | Tenants; operators and roles; resource servers, assignments, checkers, actions; origin ownership; signer and recovery policy; egress-destination allowlist; instance security policy (`widening_second_approver` online; `single_actor_mode` and the audit sink configuration are deployment configuration, read-only online); capacity ceiling; controller and provisioner identities; protection-scope registry; route-bundle approval | design §7.2 |
| `trust_admin`    | Tenant             | Workload and service principals; sources, keysets, bindings, grants within instance audience ceilings                                                                                                                                                                                                                                                                                                                                    | design §7.2 |
| `client_admin`   | Tenant             | OAuth clients, origin and route versions, route bundles and preparation, `HumanAccessPolicy`, origin capacity                                                                                                                                                                                                                                                                                                                            | design §7.2 |
| `provider_admin` | Tenant             | Inactive providers, enrollment policy and hold, verified links, credential-only rotation, switch and rollback plans                                                                                                                                                                                                                                                                                                                      | design §7.2 |
| `auditor`        | Tenant or Instance | Redacted configuration and audit reads; instance audit reads only through an instance-scoped `auditor` assignment (ADR-013 OQ-ADR013-3)                                                                                                                                                                                                                                                                                                  | design §7.2 |

- **IR-051** Withdrawn as a duplicate. Role non-inheritance follows
  [public-api.md API-120](public-api.md#72-approval-boundaries), which is
  canonical.

Operator authorization in the registry follows these lead picks (lead
decision, 2026-11-21, provisional until the maintainer ratifies the ADRs,
T00.8–T00.17 and Gate M0):

- **Reserved actor IDs.** Bootstrap acts for the deployment operator and
  break-glass recovery for the holder of the offline recovery key, neither
  of which is an operator identity (design §7.2). Their actor IDs are the
  reserved `deployment_operator` and `recovery_key:<epoch>`, where
  `<epoch>` is the key's `recovery_key_epoch` in decimal (the decimal form
  is inferred), recorded with the audit actor type `operator`; a distinct
  actor type may come later without a migration. No operator identity may
  take a reserved ID: creating one with `deployment_operator` or with an ID
  that begins with `recovery_key:` is rejected, so a real operator cannot
  act as either. The comparison is exact and byte-wise. The registry checks
  it before writing, and since migration `0009` the database refuses such
  an identity too (`admin_identity_id_not_reserved_check`, inferred).
- **Fail-closed scope.** A role assignment satisfies a request only for
  its own scope: an instance-scoped `auditor` assignment does not satisfy a
  tenant request, a tenant `auditor` assignment does not satisfy an
  instance request, and a tenant request needs an assignment of exactly
  that tenant. With API-120, only an enabled assignment of exactly the
  requested role counts, held by an enabled operator through an enabled,
  unrevoked credential. Tenant status is not part of the lookup: ADR-014
  item 11 lists issuance, live checks, admission and refresh as what a
  disabled tenant denies and does not name operator writes, so T14 must
  check the tenant's status where an operator write needs it. The lookup
  stays so: a tenant role binding of a disabled tenant still satisfies a
  request. The write refuses instead: creating or re-enabling a tenant
  role binding in a disabled tenant is refused, and disabling one is not
  (the lead, 2026-12-04, R5; `service/src/admin/operator.rs`).
- **Point in time or locked.** The plain lookup takes no row locks: a
  revocation, a disable or a binding change can commit between it and the
  write it authorizes, even in one transaction. A decision that must hold
  until the write commits uses the locked lookup, in the write's
  transaction: on a hit it locks the operator identity, the credential and
  the role assignment `FOR SHARE` by ID, one row and one statement each, in
  the `0005` lock order of `service/migrations/README.md` (identity,
  credential, assignment), repeats the lookup and denies unless the repeat
  gives the same answer. A change to those rows then waits until the
  write's transaction ends, for locks taken in that transaction itself:
  locks taken inside a savepoint are released when that savepoint is
  rolled back. A miss on the first lookup locks nothing; a miss on the
  repeat keeps the locks until the transaction ends. The lock strength and the deny on any change
  are inferred.
- **Explicit time.** In the operator registry slice, time is always an
  explicit `now` argument, never the database's `now()`. Tenant and
  principal inserts (`create_tenant` and `create_principal` in
  `service/src/persistence/registry/tenant.rs`) keep the database default
  for `created_at`; this divergence is an inferred convention, with no
  migration to unify it.
- **Status changes.** Only credential revocation is one-way in the
  database. The registry has no setter that enables or otherwise updates an
  operator identity or a credential, and no way to disable a credential
  without revoking it: public-api §7.1 names enrollment and disable only, so
  after it is created an identity can only be disabled and a credential only
  revoked. The database does not forbid re-enabling either, and no guard is
  added for it. The lead ruling that re-enabling is a plain status change
  applies to the tables the registry updates, such as role assignments,
  which are re-enabled rather than assigned twice. The registry's original
  writers disable an identity and revoke a credential unconditionally and
  idempotently, with no expected revision; the audited online writes use
  status compare-and-sets instead, so a repeat is refused (OQ-IR-16,
  resolved). Both are lead decisions (2026-11-21), provisional
  until the maintainer ratifies the ADRs (T00.8–T00.17, Gate M0).
- **Online operator writes.** The audited, authorized operator writes
  (`service/src/admin/operator.rs`, S5b; served since S5d by the
  `/admin/v1/operators` and `/admin/v1/operator-roles` routes, public-api
  section 7.1; see IR-052) are
  writes of instance `security_admin` only, for every role a binding
  grants, a tenant role's included. An enrollment creates an enabled
  identity and its first credential in one transaction, with two audit
  events (`admin_identity.create`, `admin_credential.create`); a
  rotation adds a credential to an existing identity; there is no online
  write of an identity without a credential. The credential's key is its
  DER `SubjectPublicKeyInfo`, from which the registry derives
  `public_identity` (§7.3) and the credential's immutable `key_algorithm`,
  `ed25519` or `p256` (bootstrap the same way; a restoration copies the
  algorithm its challenge recorded, below); `trust_anchor_ref` is checked for its format
  only (the lead, 2026-12-04, R1). An identity disable, a credential
  revocation (audited as `admin_credential.disable`) and a role binding
  disable that would leave no active instance `security_admin` are refused
  and write nothing (the user, 2026-12-04). Active is what the lookup
  above accepts for an instance `security_admin` request: an enabled
  identity with an enabled, unrevoked credential and an enabled
  `security_admin` binding with no tenant, and a credential whose
  `key_algorithm` the signature algorithm policy does not mark `blocked`
  (an operator on a blocked key cannot sign in; the lead's ruling,
  2026-12-28). The write reads the policy without a lock before its write
  (a policy that cannot be read, or no policy row, refuses it with
  `PolicyUnavailable`, 503 `auth_unavailable`). Online the requester is
  itself a usable `security_admin` (the admin API refuses a blocked one,
  401), so the rule always applies there. Only a write that finds no
  usable `security_admin` before it, which an online request meets only
  when a start blocks the requester's key between its sign-in and the
  write's read of the policy, cannot remove the last one and is not
  refused by this rule. The check locks the operator it
  finds `FOR SHARE` until the write's transaction ends, so two concurrent
  writes cannot each remove the other's requester (one of them then waits
  and is refused, or is aborted as a deadlock and retried). Break-glass
  restoration (API-152) stays the way back from a lockout that this
  refusal does not prevent. Which of these writes the second-approver gate
  covers is in IR-052.
- **Bootstrap event.** Bootstrap (T13.4) is one atomic transaction with one
  audit event, `recovery_state.create`, whose `object_id` is the
  `instance_id` (IR-057), actor the reserved `deployment_operator` and
  `new_revision` the new `RecoveryState` revision, 1. The event also
  records the `InstanceSecurityPolicy` row when bootstrap inserts it, so
  bootstrap does not write `instance_security_policy.create`, which the
  startup policy mirror writes when it creates the row (IR-059). A distinct
  bootstrap action name may replace `recovery_state.create` later
  without changing the hash of any stored event. Bootstrap writes no
  `AdministrativeOperation` row (inferred).
- **Adopting the policy row.** A policy row found without a `RecoveryState`
  row, the state of a service started before bootstrap, is adopted:
  bootstrap keeps its stored `instance_id` and writes nothing to the row.
  A bootstrap request with another `instance_id` is refused, naming
  neither value, and writes nothing; bootstrap stays open. The
  deployment-local `status` reports the stored `instance_id` before
  bootstrap ("Reading the recovery state" below), so the operator learns
  from the service the ID a bootstrap must name. This is the lead's
  ruling on IR-053 and IR-057 read together: the startup mirror of IR-053
  creates the row, with a generated `instance_id`, at the first start
  that finds none, and bootstrap adopts it (IR-057, amended for the
  startup mirror). A policy row that bootstrap inserts itself, when no
  start has created one, takes the column defaults (`single_actor_mode`
  and `widening_second_approver` false, no audit sink) until the next
  start's mirror writes the configured values. A policy row another
  writer commits while bootstrap waits to insert its own is adopted the
  same way under `READ COMMITTED`, not refused as closed; under
  `REPEATABLE READ` or `SERIALIZABLE` bootstrap cannot see it and asks for
  a retry. Any writer that creates the row, the startup mirror included,
  must store a lowercase hyphenated UUIDv7, since a stored `instance_id`
  that no valid request can equal makes bootstrap impossible, failing
  closed; and a startup insert racing a bootstrap on an empty database is
  adopted by it, not a false closure.
- **Recovery key at bootstrap.** The offline recovery public key enrolled
  at bootstrap is of the algorithm the caller names, never inferred
  (`docs/proposals/recovery-hybrid-key.md`, T13.11; amended in its PR 2):
  `mldsa87+p384`, the hybrid pair's 2695-byte public encoding with its
  checks (the proposal, section 2), or `ed25519`, the raw 32-byte key,
  only in a build with the `ed25519-recovery` switch (on by default until
  the release-time change). The registry refuses a key of another length
  before writing, and an Ed25519 key that does not decode to a curve
  point, is not canonically encoded or is of small order (ADR-013 item 7;
  the user, 2026-11-24; the checks of every recovery-key enrollment
  point). The key enters the recovery key history at epoch 1 with the
  recovery state, in one transaction. `bootstrap_instance` takes the
  operator credential's DER key and derives `public_identity` from it itself (§7.3; tasks §13 "Canonical public
  identity"), refusing any key that derivation refuses; the registry trusts
  the deployment-local bootstrap caller for the rest, while the recovery
  challenge canonicalization and signing are in `operator/src/recovery/`
  (`skyoauth-operator`); the signing is pinned by
  `tests/conformance/fixtures/_recovery/signature.v2.json`, the identity
  derivation by `tests/conformance/fixtures/_recovery/public_identity.v1.json`
  and the challenge by
  `tests/conformance/fixtures/_recovery/challenge.v2.json` (T13.1, T13.10,
  T13.11; ADR-013 items 6 and 7). Besides the key, the registry checks only that
  `trust_anchor_ref`, naming the configured trust anchor of the mTLS chain,
  has the `0005` format (1 to 2048 bytes, no space or control character;
  the one check of every enrollment; the lead, 2026-12-04: a trust anchor
  reference is validated for format only, never resolved; only the admin
  listener's edge compares the stored string, byte for byte, with the
  names of the configured references the peer's chain verified under,
  public-api API-157), and that `now`
  is in the audit event's years `0000` to `9999` (IR-056), before writing.
  Bootstrap is closed exactly when the `RecoveryState` row exists; no
  configuration, environment or restart is an input, so none can reopen
  it. A `RecoveryState` row whose `bootstrap_closed` is false, which only
  a write by other means can leave, still counts as closed (inferred).
  When the commit's outcome is unknown, the bootstrap caller keeps all the
  request's material until it has reconnected and reconciled the durable
  state, then retries the same request, which is refused as closed if the
  first attempt committed. The same rule applies to `restore_operator`
  too.

  These three are provisional lead picks (2026-11-21), recorded with the
  first registry bootstrap (`service/src/persistence/registry/bootstrap.rs`).

Break-glass operator restoration (design §7.2; T13.5) is recorded with the
recovery registry (`service/src/persistence/registry/recovery.rs`). Each
point below says whether it is a lead pick or ruling (2026-11-21) or
inferred. ADR-013 items 7 and 8 state the library-side signature check, the
single-use durable consume and the key rotation; every other point stays a
lead pick or inferred, an implementation choice that ordinary review can
change (ADRs ratified directionally, maintainer, 2026-11-24):

- **Recovery actors.** Bootstrap and recovery act under the reserved IDs
  `deployment_operator` and `recovery_key:<epoch>` with the audit actor
  type `operator` (lead pick; IR-058). Issuing a recovery challenge is
  recorded with `deployment_operator`, the deployment-local caller who asks
  for it (inferred). The restoration is recorded with
  `recovery_key:<epoch>`, where `<epoch>` is the epoch of the key that
  signed the challenge, the one before the restoration rotates it
  (inferred). The consume writes no event of its own: the restoration's
  events, in the same savepoint, record it (inferred).
- **The plan.** The challenge's immutable plan carries the instance and
  the recovery key epoch it is bound to, and the replacement the signer
  approves: `admin_id`, `credential_id`, `binding_id`, `public_identity`,
  `trust_anchor_ref` and `new_recovery_public_key` (the new key as 64
  lowercase hexadecimal digits). The issue checks their types; the
  restoration takes the replacement from the consumed plan, never from its
  caller, whose request carries only the audit event IDs and `now`, and
  checks it as the issue does (lead ruling).
- **The replacement key's algorithm.** The issue derives the replacement
  key's algorithm with its identity and records it on the operation row
  (`credential_key_algorithm`), outside the plan and the signed message, so
  neither changes; the column is `NULL` on every other kind and
  immutable. The restoration reads it from the locked row and enrolls the
  credential with it; a `NULL` one is refused as `not_restorable`
  (`NotRestorableReason::KeyAlgorithm`) and writes nothing, and the preview
  refuses it the same way (`docs/proposals/signature-algorithm-policy.md`,
  "Restore: the replacement key's algorithm", its pick under L5, built in
  slice 1b). Since slice 2 the issue refuses a replacement key whose
  algorithm the signature algorithm policy refuses (`invalid_request` on
  the local socket), and the restoration and the preview, reading the
  policy row again, refuse such a recorded algorithm as `not_restorable`
  with the same reason as a `NULL` one (§7.3).
- **Single use.** The consume statement is the only single-use
  mechanism, and only the restoration runs it (lead ruling: no consume
  function of its own). One statement marks the challenge consumed only
  while it is unconsumed, unrevoked, still `issued`, of no tenant,
  unexpired at the caller's `now` (`now < expires_at`) and bound to the
  request digest, the challenge hash, the instance (byte-wise), the
  recovery key epoch and the `RecoveryState` revision of a closed
  `RecoveryState` (lead ruling for the closed state, the tenant and the
  byte-wise comparison; the binding to the revision is inferred); the
  database guards of `0005` refuse a second consume and a consume after a
  revocation even from a statement without those predicates. Every miss
  is the same refusal, naming no reason. The registry verifies the recovery
  signature itself, inside `restore_operator` and before the consume (ADR-013
  item 7; user ruling, 2026-11-24). The response is only the operation's ID
  and the signature, of the length of the stored key's algorithm (64 bytes
  for `ed25519`, 4729 for `mldsa87+p384`; T13.11): the restoration reads
  the challenge row
  under its locks, rebuilds the signed challenge from it, requires that it
  hashes to the row's stored request digest and challenge hash, and checks
  the signature over it against the current recovery public key, which it
  then rotates, so never over a hash or a value taken from the response or
  from the operator. The registry also hashes: it computes both at the issue,
  no caller supplies either, and the consume compares them byte-wise with the
  stored ones, with the instance, the epoch and the revision. The offline
  signing, and the operator's checks of a challenge before it signs, are in
  the operator crate (`skyoauth-operator`), which does not depend on the
  service; the bytes are in the challenge and signature bullet below. The
  recovery read never returns the operation row: beside the restoration's
  own check of the row, two registry functions read it, one returning only
  the closed state of a recovery challenge and the projection of "Reading
  the recovery state", the other, for the restoration's own reply, only the
  count and first page of the credentials a restoration revoked, by the
  same predicate (lead ruling, 2026-11-27). The registry's operation getters,
  `get_administrative_operation` (by the kinds its caller names) and
  `lock_administrative_operation` (by ID), return the full row; no caller
  exposes an `operator_restoration` row (the D4 reads name only the five
  gated-write kinds; the approval paths refuse that kind via
  `OperationKind::from_name`). The restoration runs the consume inside the
  same savepoint as its writes (inferred), so a failed restoration leaves
  the challenge unconsumed.
- **The challenge and the signature.** The challenge the service issues, the
  bytes the recovery key signs and the signature are defined by
  `service/src/persistence/registry/recovery.rs` ("What is signed") and
  `operator/src/recovery/`, and pinned, on both sides, by
  `tests/conformance/fixtures/_recovery/challenge.v2.json` and
  `tests/conformance/fixtures/_recovery/signature.v2.json` (the format v2,
  T13.11; the v1 files are kept as challenges and signatures both sides
  refuse); they are not restated here (ADR-013 items 7 and 8; provisional lead pick, 2026-11-24, as
  `recovery.rs` records it).
- **Restoration.** One transaction enrolls the replacement instance
  `security_admin` (identity, credential and role assignment, under IDs that
  are not reserved), revokes every unrevoked operator credential, the
  replaced operators' included, in one statement, and rotates the recovery
  key to a new one at the next epoch. It disables no identity and no role
  assignment and changes no workload registry row. It refuses a new key
  equal to the current one, and (T13.11) a replacement that is no longer
  acceptable: an Ed25519 key replacing a pair (no downgrade), an Ed25519
  key in a build without the `ed25519-recovery` switch, or a key, or a
  half of a pair, already in `recovery_key_history`, which keeps every
  key the instance has had, append-only, one row per epoch; the issue
  refuses the same keys first. The rotation appends the new key to that
  history in the same transaction. It appends two events
  last but the flagged-use event (lead ruling): `admin_identity.restore`
  with the new operator's ID as `object_id` and no revisions, then
  `recovery_state.rotate_key` with the `instance_id` as `object_id` and the
  `RecoveryState` revisions before and after (inferred: the envelope has no
  member for the operation); when the signature algorithm policy flags the
  replacement key's algorithm, `admin_credential.use_flagged_algorithm`
  with the new credential's ID as `object_id` follows them, by the same
  actor (`docs/proposals/signature-algorithm-policy.md`, section 4). The
  local transport's reply carries the number of revoked credentials and a
  bounded number of their IDs (the transport's page size, pinned by the
  wire fixture), the first in byte order; `status` returns the rest. Both
  select the credentials whose `revoked_at` equals the operation's
  `consumed_at`: membership is by timestamp, so a clock that repeats a
  microsecond can add another revocation's credentials.
- **Concurrent operator writes.** The operator writes that can add
  enabled access (creating an identity, a credential or a role assignment,
  and re-enabling a role assignment) lock the `RecoveryState` row
  `FOR SHARE`, so they and a restoration wait for each other: the
  restoration revokes a credential whose enrollment committed while it
  waited, and a caller whose write waited for the restoration sees the
  revocation when it looks its operator up again before committing
  (inferred lock and order). Both hold only at the `READ COMMITTED`
  isolation level, and a restoration runs only there: at any other level,
  `READ UNCOMMITTED` included (which PostgreSQL runs as `READ COMMITTED`
  but reports by its own name), `REPEATABLE READ` and `SERIALIZABLE`, it
  is refused with an error of its own (`UnsupportedIsolation`, not
  retryable as is), before its first lock, writing nothing and leaving the
  challenge unconsumed (lead ruling). At `REPEATABLE READ` or
  `SERIALIZABLE` a restoration would read a snapshot older than an
  enrollment it waited for and leave that credential active. One wait
  cycle remains and fails closed (accepted, lead ruling): a caller that
  looks up and locks a credential enrolled after the restoration locked
  the credentials, and then writes, waits for the restoration while the
  restoration waits to revoke that credential; the database aborts one of
  them as a deadlock, which is a retry. A restoration that is aborted
  leaves nothing and its challenge unconsumed; a writer that is aborted
  denies. Taking the recovery-state lock before the lookup would close the
  cycle; it changes the lock order and is a follow-up.
- **Errors and uncertain commits.** Issue and restoration each run inside
  a savepoint of their own and roll it back on every error, so a caller
  that commits after an error commits none of their rows. Inserts are
  plain, and a taken caller-supplied key is reported as that key's
  constraint (lead ruling). The uncertain-commit rule of bootstrap applies
  to `restore_operator` too: when a commit's outcome is unknown, the
  caller keeps the request's material (IDs, the signed response,
  the replacement's credential, the new recovery key), reconnects,
  reconciles the durable state and retries the same request; a
  restoration that committed is then refused as not restorable, with the
  operation `restored` and the recovery state at the new epoch, and one
  that did not commit restores. If the challenge expired before the retry,
  the retry is refused as well and the service issues a new challenge.
- **Reading the recovery state.** The deployment-local transport serves
  one operation, `status`, that changes no row, under the peer check of
  bootstrap and restoration. It appends no audit event, and consumes,
  extends and grants nothing. It reports the `RecoveryState` (instance,
  key epoch, revision, current recovery public key) and, while there is
  none, the `instance_id` of the `InstanceSecurityPolicy` row if there is
  one (IR-057), with no key epoch, revision or key: bootstrap is still
  open while there is no recovery state, whatever instance is reported
  (lead decision, 2026-12-03, Q7 of
  `docs/proposals/local-socket-binding.md`); for a named
  operation ID, the state of an `operator_restoration` challenge (not
  found, restored, revoked, retired, issued, expiring or expired), its
  expiry and restoration time, and, once restored, the replacement's
  IDs and the credentials the restoration revoked, a bounded number at
  a time (the transport's page size, pinned by the wire fixture); and,
  for a named mTLS key, whether a credential with its public identity
  exists, its operator, its state and the SHA-256 of its trust anchor
  reference. It returns no challenge, no plan member other than the
  replacement's IDs, no request digest, challenge hash or signature,
  and does not distinguish another kind of operation from a missing
  one. A challenge reported expired is not final (see
  "Challenge TTL and time"). It is the reconcile step of the
  uncertain-commit rule above.
- **Challenge TTL and time.** A challenge lives 5 minutes by default and at
  most 15 (OQ-LT-17, LT-107), and at least 1 second (lead ruling). The
  caller of the registry takes `now` from its own clock immediately before
  the call, never from the response or from the operator, and bounds its
  lock waits
  with `lock_timeout` and `statement_timeout`, which bound how long after
  the expiry a restoration that waited can consume (inferred). The
  registry reads no clock and compares the expiry with that `now` only: a
  `now` earlier than the issue is accepted, and a refusal for expiry
  writes nothing and is not final, since a later call with an earlier
  `now` can still consume (lead ruling, provisional). LT-107's expiry
  therefore rests on the caller's clock, which A64's hermetic leg tests
  with injected clocks and A32's local-verifier leg tests end to end. The
  issue event is `administrative_operation.create`, with the operation's ID as
  `object_id` and `new_revision` 1 (inferred name, proposed with the
  recovery registry); later T13.3 operations will use the same name, and a
  consumer tells them apart by the operation's `kind`.

The instance security policy is one `InstanceSecurityPolicy` row per instance
(`widening_second_approver`, `single_actor_mode`, `audit_sink_config_digest`,
`audit_sink_validated_at`, `signature_algorithm_policy`, `revision`). (tasks
§3; `signature_algorithm_policy`: `docs/proposals/signature-algorithm-policy.md`,
slice 1a)

- **IR-052** `widening_second_approver` is off by default. When it is on, a
  trust-source, keyset, binding or grant write that the server detects as
  widening, and adding or re-enabling an `EgressAllowlistEntry` (IR-152),
  MUST NOT take effect until an `approve` operation (IR-054) by a distinct
  `security_admin` applies it, or one actor when `single_actor_mode` is on,
  who MUST also hold instance `security_admin` (otherwise the write stays
  pending for a `security_admin` to approve). When it is off, the widening
  flag, the expected revision and the atomic audit record suffice. Turning
  the setting on or off is the only online write to `InstanceSecurityPolicy`:
  an audited, revision-checked write by instance `security_admin` that MUST
  have a distinct second `security_admin` approver (IR-054), or one actor
  when `single_actor_mode` is on, who holds `security_admin` as the
  requester. Turning it off is a widening write: the request MUST carry
  `acknowledge_widening`, whatever the current value, with or without a
  second approver and under `single_actor_mode` too; turning it on does not
  need it. (design §7.2; tasks §3 "Instance security policy"; ADR-008 item
  12 and OQ-ADR008-3, Q4 of `docs/proposals/second-approver-gated-writes.md` (the user, 2026-11-23) and the toggle-off
  ruling (the user, 2026-11-24, relayed by the lead; ADR-008 item 12); Decided (lead decision, 2026-11-20), OQ-IR-12;
  public-api API-156)
  - *Operator writes* (the user, 2026-12-04, relayed by the lead): while
    the setting is on, an operator enrollment, a credential rotation, a
    role binding create and the re-enable of a disabled role binding are
    gated as widening writes; an identity disable, a credential revocation
    and a role binding disable never are. Each gated one is an instance
    operation (R9): a gated operator write that is not single-actor is
    pending as `operator_enroll`, `operator_credential_add`,
    `operator_role_binding_create` or `operator_role_binding_enable` (S5c),
    whose plan holds the IDs it creates and the public key, never a secret,
    until a distinct instance `security_admin` approves it (IR-054); the
    approval applies the plan through the direct write's checks, a tenant
    binding's tenant read again (a disabled one refuses it), and a refusal
    leaves it pending. With the setting off it applies with outcome
    `success_widening`, and single-actor with `success_single_actor`
    (`service/src/admin/operator.rs`). The routes are S5d
    (`/admin/v1/operators`, `/admin/v1/operator-roles` and their credential
    and binding sub-paths, public-api section 7.1; the pending operations
    are approved, cancelled and rejected on `/admin/v1/operations/{operation}`).
  - *Grant and binding writes* (D3, the user, 2026-11-27; R1): while the
    setting is on, a principal binding create, a binding update that is
    not disable-only (an enable included), a binding delete, a grant
    create that is not a dormant impersonation grant, a grant update that
    is not disable-only (an enable included), a grant delete, and adding
    a binding or an audience to a grant are gated as widening writes; a
    binding or grant disable, a list removal and a dormant impersonation
    grant create never are. Each gated one is a tenant operation requested
    by the tenant's `trust_admin`: a gated write that is not single-actor
    is pending as `principal_binding_create`, `principal_binding_update`,
    `principal_binding_delete`, `service_grant_create`,
    `service_grant_update`, `service_grant_delete`,
    `service_grant_binding_add` or `service_grant_audience_add` (S3c-3a,
    S3c-3b), whose plan holds the stored objects it relies on, until a
    distinct instance `security_admin` approves it at
    `/admin/v1/tenants/{tenant}/operations/{operation}/approve` (IR-054).
    The approval reads the tenant row `FOR SHARE` (a disabled one refuses
    it and leaves it pending), then those objects again under their locks
    (one moved since the request refuses it), then applies the plan
    through the direct write's checks. With the setting off it applies
    with outcome `success_widening`, and single-actor, only for a
    `trust_admin` that also holds instance `security_admin`, with
    `success_single_actor` (`service/src/admin/workload.rs`). The service
    identity writes, an assignment create, enable or raise, the checker
    and action writes, and a principal, tenant or resource server enable
    are D3's open group: not gated, so
    they apply at once while the setting is on; they need no second
    approver (the owner, 2026-12-27; OQ-WR-10 of
    `docs/proposals/workload-admin-routes.md`). The routes are served (S10a-8 for bindings, S10a-9 for grants;
    public-api section 7.1 and API-163).
  - *Keyset parent writes* (T11.9; the lead's rulings on A1 and A2): a
    keyset create, enabled or disabled, and the re-enable of a disabled
    keyset (renamed in the same write or not) are gated as widening
    writes; a rename, a disable, a rename with a disable and an update
    that changes nothing never are, and apply directly with outcome
    `success`, without the acknowledgement and with no policy row. A gated
    one is a tenant operation requested by the tenant's `trust_admin`: one
    that is not single-actor is pending as `trust_keyset_create` (its plan
    the new keyset's ID, name and status) or `trust_keyset_enable` (its
    plan the keyset's ID, the requested name and the stored name it
    replaces) until a distinct instance `security_admin` approves it at
    `/admin/v1/tenants/{tenant}/operations/{operation}/approve` (IR-054),
    which reads the tenant row `FOR SHARE` (a disabled one refuses it and
    leaves it pending), then for a re-enable the keyset at the operation's
    revision (one moved since refuses it). With the setting off it applies
    with outcome `success_widening`, and single-actor with
    `success_single_actor` (`service/src/trust/keyset_parent.rs`). In a
    disabled tenant only a disable-only update (the status `disabled`, the
    name the stored one) applies; a create, a re-enable and any other
    update are refused, at the request and at the approve. A version or
    trust source write does not check a keyset's status; the M2 verifier
    (T24.2) MUST treat a disabled parent's keys as unusable (the lead's
    ruling), as the `uploaded_jwks` verifier does. The routes are served
    (`/admin/v1/tenants/{tenant}/keysets` and
    `/admin/v1/tenants/{tenant}/keysets/{keyset}`; public-api section 7.1).
- **IR-053** `single_actor_mode` (default false) is the explicit audited
  instance policy that lets one actor act where a distinct second approver is
  otherwise required: public-api API-142, API-148, API-155 and API-156,
  gateway-containment GW-116 and IR-052. In IR-052, API-156, GW-116 and
  API-142 that actor MUST hold instance `security_admin` (Q4 of `docs/proposals/second-approver-gated-writes.md`
  for the gated-write flow of IR-052 and API-156; for GW-116 and API-142, the
  lead decision extending Q4's rule to this flow, user-confirmed 2026-11-27;
  ADR-008 item 12); whether the condition extends to the provider paths
  API-148 and API-155 (M1b) is open (public-api OQ-API-15). It, the audit
  sink configuration and the signature algorithm policy
  (`SKYOAUTH_SIGNATURE_ALGORITHMS`, mirrored as `signature_algorithm_policy`;
  `docs/proposals/signature-algorithm-policy.md`) are instance deployment
  configuration, read-only online; an online operator
  write MUST NOT change them. The signature algorithm policy does not
  govern the recovery key, which stays exempt (the owner, 2026-12-12,
  relayed by the lead). Each start logs one WARN per flagged key of
  the signature algorithm policy with the counts of enabled keyset
  versions, operator credentials and checkers on it, the last two read
  from their stored `key_algorithm` (§5.2, §7.3), and one WARN
  `signature_algorithm.blocked` per blocked key with the same counts; a
  count that fails is a WARN, never a refusal. The policy's refusals are
  slices 2 and 4 of that proposal. `single_actor_mode` is set at install, and the
  row mirrors it. A change is deployment configuration, applied at restart
  and recorded in an audit event at startup; it is not an online write, and
  setting it is not a break-glass kind (OQ-IR-13, Decided: the interim
  reading of the lead, 2026-11-20, confirmed by the user, 2026-11-24;
  ADR-008 item 12; public-api API-152). The sink endpoint, protocol and TLS
  trust or credential reference are not stored in the database: the row holds
  only `audit_sink_config_digest` and `audit_sink_validated_at`, and observed sink
  health is a metric and health signal, not a revisioned row. A sink
  configuration change takes effect only on restart. The sink-changed record
  is the `instance_security_policy.change_sink` event (IR-059) written by the
  mirror's digest change (not the `change_sink` event `record_validation`
  appends with a validation result): when the sink changes from one sink to
  another (also through a restart with none), the new sink's stream MUST start
  with that event, and the events before it are not sent to the new sink;
  those the old sink had not received stay in the database chain (IR-055;
  inferred). With more than one such change after the acknowledged sequence,
  the stream starts with the earliest (the lead, 2026-12-25): the earliest
  sink-changed record not yet sent, which may be a renewal's (more events,
  never fewer; lead decision, 2026-12-29). A sink is
  identified by its endpoint (host and port) and effective server name: a
  configuration with the same two and other TLS material, such as a renewed
  CA or client certificate, is the same sink, so the forwarder keeps its
  position and nothing is skipped, and a new or emptied receiver at that
  endpoint and name gets only what was not yet acknowledged (lead decision,
  2026-12-29, #583). Only when the deployment supplies the previous sink's settings
  (`SKYOAUTH_AUDIT_SINK_PREVIOUS_*`) is the old sink drained, best-effort, so
  it may never receive that event. The forwarder sends periodic heartbeat
  frames carrying the chain's head sequence and hash, so that a receiver
  notices a sink that stopped (the user, 2026-12-04, relayed by the lead:
  option (ii) of `docs/proposals/audit-sink-forwarder.md`, D6d). A first
  configuration, with no earlier sink, forwards from the chain's first event,
  with no handover (inferred, from that proposal's "Transitions the handover must cover"). "Configured" means set
  and validated at startup: the endpoint is set and the current configuration
  passed validation, and `audit_sink_validated_at` MUST correspond to the
  current `audit_sink_config_digest`, so an endpoint that is present but
  failed validation, or a changed configuration not yet validated, is not
  configured (the digest correspondence is inferred from "validated at
  startup" and restart-only changes). Public-signer key enrollment, which
  publishes the key, MUST be refused while no sink is configured. A key is
  activated only by the promotion of a standby, the first key included;
  promotion and emergency disable MUST NOT be refused for a missing,
  unvalidated or unavailable sink, which raises an alert and a local
  append-only record (lead decision, 2026-12-30). If the sink configuration
  is removed while keys are
  published, the instance starts degraded with an alert, and disable still
  works (public-api API-153). (design §7, §7.2; tasks §3 "Instance security
  policy", Gate M1a; ADR-002 item 4; lead decision, OQ-TM-7, OQ-TM-12,
  OQ-ADR008-3)
- **IR-054** A second-approver approval covers the operations that need a
  distinct second `security_admin` approver: the IR-052 toggle, widening
  writes while `widening_second_approver` is on (IR-052, IR-152; ADR-008 item 12) and other security-domain toggles. It is a second
  `AdministrativeOperation` of kind `approve` whose `approves_operation_id`
  names the pending operation and whose `actor_id` differs from that
  operation's `actor_id`, and the approver MUST hold `security_admin`; it is
  submitted through the public-api `/approve` operation endpoints (lead
  decision, OQ-API-13). It does not change other approval boundaries: a
  route-bundle approval is a `kind=route_bundle_approval` operation under
  gateway-containment GW-130 and GW-131, where one person MAY hold both the
  preparer and approver roles by explicit assignment, and the second
  approvers of public-api API-148 and API-155 (`security_admin` or another
  `provider_admin`) keep their own rules (their wire form is public-api
  OQ-API-15). (design §4.2; tasks §3 "Instance
  security policy"; ADR-008 item 12; lead decision, OQ-ADR008-3)
- **IR-055** Audit events form one hash chain per instance.
  `AuditEvent.sequence` is assigned in the same transaction as the audited
  write and strictly increases; `prev_hash` links each event to the previous
  one; the chain head lives in the database, whose audit stays authoritative.
  The external sink receives the chain as an append-only JSONL stream over
  syslog-over-TLS or OTLP logs. (design §7; tasks §3 "Instance security
  policy", Gate M1a; lead decision, OQ-TM-12)
- **IR-056** The audit event `hash` is SHA-256 over the concatenation of:
  1. the ASCII bytes `skyoauth.audit.v1` followed by one zero byte;
  2. `prev_hash` as 32 raw bytes, or zero bytes for the first event of a
     chain, whose stored `prev_hash` is null;
  3. the RFC 8785 (JCS) canonical JSON of the event envelope without the
     `hash` and `prev_hash` fields.

  The database stores the raw 32-byte digest (`bytea`); lowercase hex is only
  its output form in the JSONL stream and the API. Conformance scenarios MUST NOT assert
  hash values, only chain linkage and verification outcomes. Provisional
  until the maintainer ratifies the ADRs (T00.8–T00.17, Gate M0), not final
  when the audit writer merges. (lead decision, 2026-11-20, OQ-IR-14)

  The details OQ-IR-15 left open are decided as follows (lead decision,
  2026-11-21, provisional until the maintainer ratifies the ADRs,
  T00.8–T00.17 and Gate M0):
  - The envelope is a JSON object with one member per `AuditEvent` field of
    tasks §3 but `prev_hash`: `id`, `tenant_id`, `sequence`, `timestamp`,
    `actor`, `action`, `object_id`, `previous_revision`, `new_revision` and
    `outcome`, serialized as RFC 8785 canonical JSON in UTF-8. Every member
    is always present: an absent value is an explicit JSON `null`, so an
    absent and a present value hash differently.
  - `timestamp` is RFC 3339 in UTC with `Z` and exactly six fractional
    digits, the stored microseconds, from `0000-01-01T00:00:00.000000Z` to
    `9999-12-31T23:59:59.999999Z`. Another year, which RFC 3339 cannot write
    but the stored range allows, is rejected: the writer refuses it before
    any statement, and verification reports a stored event with one as
    unencodable (lead decision, 2026-11-21, provisional).
  - `actor` is the IR-058 object.
  - Item 2's "zero bytes" for the first event means no bytes at all, the
    empty input, not 32 zero-valued bytes (lead decision, 2026-11-21,
    provisional).
  - `sequence` and the revisions are JSON integers. RFC 8785 writes numbers
    as IEEE 754 doubles, exact only up to `2^53 - 1`, so the writer rejects a
    larger value (inferred).
  - No column stores an event's own hash: verification recomputes it from the
    stored columns and compares it with the next event's `prev_hash` and, for
    the last event, `audit_chain_head.head_hash`.

- **IR-057** `instance_id` is a UUIDv7 in lowercase hyphenated form. It is
  generated once, when the `InstanceSecurityPolicy` row is created, and
  stored immutably on that row: by the startup mirror (IR-053) at the
  first start that finds no row, or, where bootstrap finds no row, taken
  from the bootstrap request. Bootstrap adopts a stored row's
  `instance_id`, and the deployment-local `status` reports it before
  bootstrap. Instance-scope audit events use it as `object_id`.
  Provisional until the maintainer ratifies the ADRs (T00.8–T00.17, Gate
  M0). (lead decision, 2026-11-20, OQ-IR-14; amended 2026-12-03, the
  startup mirror)
  Amended by M2 WP19 part 5b (`docs/proposals/issuance-log.md`, accepted
  by the owner on 2027-01-01): the instance-scope event
  `issuance_record.seal` names its batch instead. Its `object_id` is the
  lowercase hex of the batch's digest.
- **IR-058** Events that the service writes on its own, with no
  administrator acting (such as the startup event of IR-053), record the
  fixed reserved actor `{"type": "system", "id": "system"}`. The system actor
  is never a principal or an operator identity. Provisional until the
  maintainer ratifies the ADRs (T00.8–T00.17, Gate M0). (lead decision,
  2026-11-20, OQ-IR-14) The `actor` text column stores the canonical
  (RFC 8785) JSON text of the same `{type, id}` object the IR-056 envelope
  carries, so column and envelope agree byte for byte; the system actor is
  stored as `{"id":"system","type":"system"}`. (lead decision, 2026-11-21,
  provisional until the maintainer ratifies the ADRs, T00.8–T00.17 and
  Gate M0; OQ-IR-15)
  An operator identity acting is `{"type": "operator", "id": <its ID>}`
  (inferred type name). Bootstrap and break-glass recovery, which are not
  operator identities, are recorded with the actor type `operator` and the
  reserved IDs `deployment_operator` and `recovery_key:<epoch>` (lead pick,
  2026-11-21, provisional until the maintainer ratifies the ADRs,
  T00.8–T00.17 and Gate M0). The writer's `AuditActor` cannot yet express
  them as actors of their own: it has no variant for them, so they are
  written as operator actors with those IDs. Adding such a variant would
  not change the hash of an existing event, since the actor JSON of
  existing events is unchanged. The break-glass recovery challenge is signed
  with Ed25519 (ADR-013 item 7), with the raw 32-byte public key in
  `recovery_state.recovery_public_key` (lead pick, 2026-11-21; provisional).
  Amended by T13.11 (`docs/proposals/recovery-hybrid-key.md`, PR 2): the
  key is of the algorithm `recovery_state.recovery_key_algorithm` names,
  the hybrid pair `mldsa87+p384` (its 2695-byte public encoding), or
  `ed25519` (the raw 32-byte key) only in a build with the
  `ed25519-recovery` switch; every key the instance has had is kept in
  `recovery_key_history`. The registry stores and rotates that key and verifies the signature in
  `restore_operator` (section 5.2); the offline signing is in the operator
  crate (`skyoauth-operator`).
- **IR-059** `AuditEvent.action` is a dotted lowercase `<resource>.<verb>`
  name, such as `tenant.create`. `<resource>` is the audited entity's name
  in lowercase snake case: `Tenant` gives `tenant`,
  `InstanceSecurityPolicy` gives `instance_security_policy` and
  `EgressAllowlistEntry` gives `egress_allowlist_entry` (inferred). The
  decision fixes only this syntax. The table below gives examples; the
  closed set of action names is `AUDIT_ACTIONS` (below). Provisional until
  the maintainer ratifies the ADRs (T00.8–T00.17, Gate M0). (lead decision,
  2026-11-20, OQ-IR-14)

  | Action                            | Event                                               |
  | --------------------------------- | --------------------------------------------------- |
  | `tenant.create`                   | Tenant created                                      |
  | `instance_security_policy.update` | The online IR-052 `widening_second_approver` toggle |
  | `egress_allowlist_entry.enable`   | `EgressAllowlistEntry` enabled or re-enabled        |

  The action names form one closed table, `AUDIT_ACTIONS` in
  `service/src/persistence/registry/event_actions.rs`, and the audit writer
  rejects a name with another syntax or not in the table (lead decision,
  2026-11-21, provisional until the maintainer ratifies the ADRs,
  T00.8–T00.17 and Gate M0; OQ-IR-15). Beyond the three names above, every
  name in it is inferred: the startup mirror of
  IR-053 is `instance_security_policy.mirror`, the sink-change event
  `instance_security_policy.change_sink` and the signature algorithm policy
  change `instance_security_policy.change_algorithms`, written after the
  other two when one start writes several (all three write the
  `InstanceSecurityPolicy` row); first bootstrap writes one event,
  `recovery_state.create` with the `instance_id` as `object_id`, also when
  it inserts the `InstanceSecurityPolicy` row (the section 5.2 pick, which
  supersedes the earlier pair of a policy and a recovery state event), and
  `instance_security_policy.create` is written by the startup policy mirror
  when it creates the row; a recovery
  key rotation is `recovery_state.rotate_key`, the break-glass operator
  restoration writes `admin_identity.restore` and then
  `recovery_state.rotate_key` (section 5.2), and the issue of its
  challenge is `administrative_operation.create`, a name later operation
  inserts share; the IR-152 egress entry writes are
  `egress_allowlist_entry.create`, `.enable` and `.disable`; and the T13.3
  administrative events of M1a are the verbs each table's writes allow (see
  `AUDIT_ACTIONS`) among `create`, `update`, `enable`, `disable` and, for a
  binding or grant, `delete`, on the operator and workload registry
  entities, plus `administrative_operation.approve` (IR-054); the
  revocations of a pending gated write are
  `administrative_operation.cancel`, by its requester, and
  `administrative_operation.reject`, by an approver, each with the revoked
  operation as `object_id` (`docs/proposals/second-approver-gated-writes.md`
  section 7; inferred verbs, provisional lead pick, 2026-11-23). The seal
  of a batch of signature issuance records is `issuance_record.seal`, which
  the server writes on its own (IR-058) with no tenant and no revisions
  (IR-057 says what its `object_id` is). `<verb>` is
  lowercase snake case too (inferred). Human, gateway, key and provider
  actions are added with their writers. The stored `key_algorithm` of a
  credential or checker, and a recovery challenge's
  `credential_key_algorithm` (§5.2, §7.3), add no action name and no
  envelope member: the events of those writes are unchanged (inferred).
  A write that enrolls or enables a key whose algorithm the signature
  algorithm policy flags appends one more event after its own,
  `<entity>.use_flagged_algorithm`, `<entity>` the object that now uses
  the key: `admin_credential`, `resource_server_checker`,
  `trust_keyset_version` and `trust_source`, with the write's actor and
  object and no revisions; bootstrap writes none
  (`docs/proposals/signature-algorithm-policy.md`, section 4, its picks;
  slice 2).

## 6. Scopes

- **IR-060** A `scope` value is a space-separated list of scope tokens. The
  canonical scope string is the space-joined, bytewise ASCII-sorted unique
  tokens. For comparison v1, and therefore for the `/oauth/authorize` request
  whose comparison value it derives, duplicate and invalid tokens MUST be
  rejected. Elsewhere, a token repeated within one WIF `scope` value is
  removed: the value is taken as the set of its tokens (OQ-IR-11, decided).
  A duplicated request parameter is still rejected. (design §5.2.1)
- **IR-066** A scope token MUST match the RFC 6749 §3.3 `scope-token` grammar,
  `1*( %x21 / %x23-5B / %x5D-7E )`; scope tokens are case-sensitive. A token
  outside this grammar is invalid. (lead decision, OQ-IR-3)
- **IR-061** Scopes MUST be explicit in every issued credential. (design §6)
- **IR-062** Every scope a credential carries MUST lie within every applicable
  ceiling:

| Credential       | Ceilings that MUST all contain the issued scopes                                                                        | Source                         |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------- | ------------------------------ |
| `wif` direct     | `ResourceServer.scopes`, `AudienceTenantAssignment.allowed_scopes`, `ServiceGrant.scopes`                               | design §5.7, §7.1; tasks T21.5 |
| `wif` delegation | The above plus the target `ServiceIdentity.max_scopes`                                                                  | design §5.7; tasks §3, T21.5   |
| `human_cli`      | Approved requested scopes, `OAuthClient.allowed_scopes`, `HumanAccessPolicy.allowed_scopes`, assignment                 | design §6; tasks §3            |
| `human_session`  | Origin `HumanAccessPolicy` for the audience selected by the active pinned `ApplicationRouteVersion`, and the assignment | design §4.1, §6                |

- **IR-063** An omitted WIF scope MUST use only the grant's explicit nonempty
  `default_scopes`, which MUST be a subset of every applicable ceiling;
  otherwise `invalid_scope`. Explicit empty or excessive scopes MUST be
  denied, not trimmed or widened. This requirement is canonical; public-api
  API-016 refers to it. (design §5.7; tasks T12.8, A26)
- **IR-064** Native refresh with omitted scope MUST keep the previous scope set
  only while it is still allowed. Explicit narrowing MAY succeed. Refresh MUST
  NOT exceed the originally approved scopes. (design §5.2.2)
- **IR-065** Browser-supplied identity or scope headers, cookies, query
  parameters and JSON bodies MUST NOT select a scope, audience or policy.
  (design §4.1, §6)

## 7. Audience registry

### 7.1 Resource servers

- **IR-070** A `ResourceServer` MUST be created only by instance
  `security_admin`, with one globally unique exact audience. (design §7.1;
  tasks T14.1)
  An audience, registered on a `ResourceServer` or named in a trust source's
  `audiences`, is 1 to 2048 bytes, each a printable ASCII character from
  0x21 to 0x7E: the space is excluded, which is tighter than "printable
  ASCII", as is every other control and non-ASCII character. Audiences are
  compared byte for byte, with no case folding, trimming or normalization.
  Any other value is refused with 400 `invalid_request`. (owner decision,
  2026-12-27, OQ-IR-9; the space and the length bound by lead ruling)
- **IR-071** Audience strings are not tenant-controlled. Tenants MUST NOT
  self-assign an existing audience or create a competing registration.
  (design §7.1; tasks A43)
- **IR-072** Issued credentials MUST carry exactly one registered API audience.
  (design §5.7, §6)

`ResourceServer(id, audience, name, allowed_profiles, scopes,
constraint_versions, status, revision)` (tasks §3).

### 7.2 Tenant assignments

`AudienceTenantAssignment(id, resource_server_id, tenant_id, allowed_profiles,
allowed_scopes, constraint_versions, status, revision)` (tasks §3).

- **IR-080** Service ceilings, WIF grants, OAuth clients, application origins
  and `HumanAccessPolicy` records MUST reference registered audience IDs and
  MUST be refused unless an active same-tenant assignment exists. (design
  §7.1; tasks T14.2)
- **IR-081** The assignment MUST be rechecked at issuance and at every live
  policy check. (design §7.1; tasks T14.2)
- **IR-082** A matching project name, scope or audience alone MUST NOT be
  sufficient authorization. (design §2 C09; tasks A43)
- **IR-083** A `ServiceGrant` (and a `ServiceIdentity`) MAY hold several
  resource servers in `resource_server_ids`. Each exchange MUST select exactly
  one through its `audience` parameter; the selected audience MUST be in the
  grant's set, in the target service's set for delegation, and covered by an
  active same-tenant assignment. (tasks §3 model; design §5.7; lead decision,
  OQ-IR-7)

### 7.3 Checkers

`ResourceServerChecker(id, resource_server_id, public_mtls_identity,
key_algorithm, allowed_tenant_ids, status, revision)` (tasks §3).

`key_algorithm` is the checker key's algorithm, `ed25519` or `p256`, which
the checker writers derive with the identity
(`canonical_public_identity_with_algorithm`) at a create and rewrite with
every key rotation; a status-only update keeps it. An operator credential
stores its key's algorithm the same way (§5.2). The signature algorithm
policy reads it (`docs/proposals/signature-algorithm-policy.md`, slice 1b;
inferred column picks).

`public_mtls_identity`, like an operator credential's `public_identity`
(§5.2), is `spki-sha256:<hex>`: the prefix and the 64 lowercase hexadecimal
digits of the SHA-256 of the key's exact DER `SubjectPublicKeyInfo`.

- The service MUST derive it from the DER key, at enrollment and at the mTLS
  handshake, and MUST NOT accept a precomputed identity string from a client
  (`service/src/identity.rs`, `service/src/admin_http/peer.rs`; tasks §13
  "Canonical public identity").
- The identity names one DER encoding, so the service MUST accept exactly one
  DER SPKI form per accepted algorithm, and MUST accept only Ed25519
  (parameters absent) and ECDSA P-256 (`id-ecPublicKey`, named curve,
  uncompressed point). It MUST refuse RSA, other curves and Ed448, at
  enrollment and at the handshake (the user, 2026-11-27, relayed by the
  lead).
- A deployment's signature algorithm policy MAY refuse either accepted
  algorithm, or both (the user, 2026-12-04, U1;
  `docs/proposals/signature-algorithm-policy.md`, slice 2a). A refused
  algorithm refuses new use only (U2): an operator enrollment, credential
  add or bootstrap, a checker create, a checker key rotation or re-enable,
  and the issue and restore of a recovery challenge whose replacement key
  has it. Credentials and checkers already enrolled with it keep working,
  and the handshake does not read the policy. A `blocked` algorithm
  (slice 4) refuses new use as a refused one does, and an operator
  credential already enrolled with it no longer authenticates an admin
  request: every request is 401 `unauthenticated`, on an established
  connection too (public-api API-157), and the approve of an operation
  that credential requested is refused as a disabled requester's is (409
  `conflict`). The handshake still does not read the policy (a handshake
  alert is not built). A checker on a `blocked` algorithm is not refused
  yet: checker authentication is not built (T11.7). A flagged algorithm is
  accepted with a `use_flagged_algorithm` event (IR-059) and a WARN line,
  except at bootstrap and at the issue of a recovery challenge, which, like
  a pending request, write the WARN line only (no credential exists yet). The policy only narrows: it never makes an identity
  accept another algorithm.
- Enforced by `canonical_public_identity` (`service/src/identity.rs`) before
  the hash: exactly one DER SPKI form each, Ed25519 with its parameters absent
  and a 32-octet key, P-256 with the `prime256v1` named curve and a 65-octet
  uncompressed point, and every other algorithm and form refused. The key MUST
  also be valid: an Ed25519 key canonically encoded, decodable and not of small
  order, a P-256 point with both coordinates below the field prime and on the
  curve (ADR-013 item 7; the user, 2026-11-24, applied to every enrolled key
  by the lead, 2026-11-27; the user, 2026-11-27: contract edits on the lead's
  recommendation authorized). The server derives the identity: the checker
  writers, `bootstrap_instance` and the operator credential writer
  (`create_admin_credential`) take the DER key and call
  `canonical_public_identity` themselves, so no caller passes an identity
  string (S5); a restoration's replacement is enrolled with the identity of
  the signed plan, which `issue_recovery_challenge` derives from the DER key
  it takes and writes into the plan. `AdminPeer::from_peer_spki` is called
  by the admin listener's rustls acceptor (S7b, into which S6 is folded),
  on a client certificate whose chain verified.

- **IR-090** A checker identity MUST be bound to one resource server and an
  explicit tenant set, registered by instance `security_admin`, and MUST NOT
  be usable for another audience. (design §6.1, §7.1; tasks A45)

### 7.4 Actions (action-to-scope rules)

`ResourceAction(id, resource_server_id, action_name, required_scopes,
accepted_profiles, required_resource_dimensions, live_check_required,
stream_capable, max_stream_duration_seconds?, stream_class,
max_session_lease_seconds, status, revision)` (tasks §3).

| Field                          | Meaning                                                       | Milestone | Source                     |
| ------------------------------ | ------------------------------------------------------------- | --------- | -------------------------- |
| `action_name`                  | Canonical action coordinate sent by the checker               | M1a       | design §6.1; tasks T14.4   |
| `required_scopes`              | Scopes the credential must all carry for this action (IR-104) | M1a       | design §6.1                |
| `accepted_profiles`            | Profiles that may perform this action                         | M1a       | design §6.1                |
| `required_resource_dimensions` | Resource dimensions that must be present and matched          | M1a       | design §6.1                |
| `live_check_required`          | Whether a live check is mandatory                             | M1a       | design §6.1                |
| `stream_capable`               | Whether a browser stream continuation may be admitted         | M1b       | design §6.1.1; tasks T14.4 |
| `max_stream_duration_seconds`  | Optional stream duration bound                                | M1b       | tasks §3, T14.4            |
| `stream_class`                 | Stream classification (values: OQ-IR-8)                       | M1b       | tasks §3, T14.4            |
| `max_session_lease_seconds`    | Ceiling for continuation leases; default 15                   | M1b       | design §6.1.1; tasks T14.4 |

- **IR-100** Action rules MUST be persisted per resource server and
  administered only by instance `security_admin`. (design §7.1; tasks T14.4)
- **IR-101** `max_session_lease_seconds` defaults to 15. Only an action
  explicitly classified noncritical read-only MAY exceed 15, up to 300.
  Critical or mutating actions MUST stay at 15 seconds or less. (design
  §6.1.1)
- **IR-102** A route's `session_lease_seconds` (default 15) MUST NOT exceed the
  action ceiling. Tenant route editors MUST NOT exceed receiver ceilings.
  (design §6.1.1; tasks T14.4)
- **IR-103** Out-of-range or contradictory action configuration MUST be
  rejected, not silently widened. (design §6.1.1; tasks T14.4)
- **IR-104** A credential MUST carry every scope in the action's
  `required_scopes` for the action to be allowed. (design §6.1; combination:
  lead decision, OQ-IR-2)

### 7.5 Profile acceptance

A profile is usable for a request only if every layer below allows it.

| Layer                         | Field                                       | Source          |
| ----------------------------- | ------------------------------------------- | --------------- |
| Resource-server registration  | `ResourceServer.allowed_profiles`           | design §6, §7.1 |
| Tenant assignment             | `AudienceTenantAssignment.allowed_profiles` | design §7.1     |
| Cookie route (pinned version) | `ApplicationRouteVersion.allowed_profiles`  | design §4.1     |
| Action                        | `ResourceAction.accepted_profiles`          | design §6.1     |

- **IR-110** A profile that any applicable layer does not allow MUST be
  denied. (design §4.1, §6, §6.1)

## 8. Constraints

`skyoauth_constraints` is a signed object with a `version` and an
`authorization` mode. v0.1 defines version `1` with two modes.

- **IR-141** The v1 envelope, the members `version` and `authorization`, is
  fixed for every resource server. Allowlist dimension names and their value
  rules are defined per resource server by a versioned constraint schema (the
  versions listed in `ResourceServer.constraint_versions` and
  `AudienceTenantAssignment.constraint_versions`). A dimension that the
  applicable schema version does not define is an unknown field (IR-140).
  How the schema version relates to the `version` member is OQ-TP-7. (tasks §3
  model; lead decision, OQ-IR-1)

  The form of `constraint_versions` (lead decision, 2026-12-29,
  `docs/proposals/m2-decision-record.md`, "For the lead", item 1):
  `ResourceServer.constraint_versions` is a nonempty list of schemas, each
  exactly `{"version":<positive integer>,"dimensions":{<name>:{"required":<bool>}}}`,
  the versions strictly increasing and including 1; `dimensions` may be
  empty, and a dimension name is 1 to 255 bytes (the bound inferred) and
  neither `version` nor `authorization`. `AudienceTenantAssignment.constraint_versions` lists the
  schema versions the assignment admits: positive integers, strictly
  increasing and including 1. The admin writers refuse any other value
  (400 `invalid_request`); whether a server's schema defines an
  assignment's versions is not checked. Every enabled action's
  `required_resource_dimensions` names only dimensions that version 1 of
  its server's schema defines (inferred: how the schema version relates to
  a request's `version` member is OQ-TP-7; until then a newly required
  dimension goes into version 1): an action create or update that is not
  disable-only refuses another name, enabling an action checks again, and a
  server update refuses a schema that leaves out a dimension an enabled
  action requires (409 `conflict`). Both lock the resource server row for
  the check, so neither passes it against the other's old state. A disable,
  short or status-only, checks neither the form nor the dimensions, and
  writes only the status, never the submitted versions. The
  registry writers and the database do not check the form, so a value
  written outside the admin writers may not be in it; such a schema defines
  no dimension.

| Mode           | Profiles                     | Shape                                                                         | Source    |
| -------------- | ---------------------------- | ----------------------------------------------------------------------------- | --------- |
| `allowlist`    | `wif` only                   | `{"version":1,"authorization":"allowlist", <dimension>: [<value>, ...], ...}` | design §6 |
| `backend_rbac` | `human_cli`, `human_session` | Exactly `{"version":1,"authorization":"backend_rbac"}`                        | design §6 |

### 8.1 Allowlists (`wif`)

Design example: `{"version":1,"authorization":"allowlist","projects":["platform-production"],"environments":["production"]}`.
The `projects` and `environments` dimensions are those of the example's
resource server, not a global set (IR-141).

- **IR-120** Values within one dimension are alternatives. Different
  dimensions are ANDed with each other and with tenant, audience, scope and
  RBAC checks. (design §6)
- **IR-121** A missing or empty required dimension MUST deny. (design §6)
- **IR-122** A grant ID alone MUST NOT be sufficient. (design §6)
- **IR-123** The issued constraints MUST be the profile-appropriate narrowed
  constraints within the grant's `resource_constraints` and, for delegation,
  the service's `max_resource_constraints`. (tasks §3, T21.5)

### 8.2 `backend_rbac` (human profiles)

- **IR-130** Human constraints MUST make no project or environment membership
  claim. (design §6)
- **IR-131** `backend_rbac` is explicit authorization by the backend, not an
  exemption and not an automatic allow. The WIF profile MUST NOT use it.
  (design §3.1, §6)

### 8.3 Common constraint rules

- **IR-140** Unknown constraint fields, unknown versions and the wrong
  authorization mode for the profile MUST deny. (design §6; tasks T00.4, A30)

## 9. Backend authorization order

For every protected request the backend MUST perform these steps
(**IR-150**). (design §3.1, §6, §7.1; tasks A13, A43)

1. Validate the credential profile for its own registered audience
   ([token-profiles.md §8](token-profiles.md#8-verifier-obligations)).
2. Resolve the resource's canonical SkyOAuth tenant. A missing mapping MUST
   deny.
3. Compare that tenant with signed `skyoauth_tenant`, and the signed audience
   with its own. A mismatch MUST deny.
4. Check that the credential carries every scope the action requires
   (IR-104).
5. Evaluate the backend's current RBAC for the principal and resource, for
   every profile; no membership or permission MUST deny. `backend_rbac` makes
   this the only resource authorization for human profiles. For `allowlist`
   (`wif`), additionally check every required dimension; the dimensions are
   ANDed with tenant, audience, scope and RBAC (IR-120).
6. Where the action requires a live check, call `/internal/v1/policy/check`;
   unavailable is not an allow, and the backend still applies steps 2–5.

## 10. Registry allowlists

Other allowlists in the registry, each with the rule its source states:

| Allowlist                                       | Owner                                                           | Rule                                                                                                                                                                                                                                                                          | Source                                                                                                              |
| ----------------------------------------------- | --------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| `ServiceGrant.allowed_binding_ids`              | Tenant `trust_admin`                                            | Nonempty; only these bindings of the grant actor are eligible; cross-actor references rejected                                                                                                                                                                                | design §5.7; tasks §2 "Exchange selection and scope"                                                                |
| `ApplicationOriginVersion.allowed_return_paths` | Tenant `client_admin`                                           | Normalized same-origin relative paths only                                                                                                                                                                                                                                    | design §4                                                                                                           |
| `ApplicationOriginVersion.resource_server_ids`  | Tenant `client_admin` within assignment                         | Approved API audiences for the origin                                                                                                                                                                                                                                         | design §4; tasks §3                                                                                                 |
| `ApplicationRouteVersion.methods`               | Tenant `client_admin`                                           | Nonempty method allowlist; unknown method denies                                                                                                                                                                                                                              | design §4.1                                                                                                         |
| `OAuthClient.redirect_rules`                    | Tenant `client_admin`                                           | IP-loopback redirect rules: each fixes scheme `http`, the IP literal (`127.0.0.1` and/or `[::1]`) and the path; the port varies per request and is bound exactly per transaction; `localhost` rejected (public-api API-031)                                                   | design §5.2, §10.3; tasks T40.1; lead decision (OQ-TM-5)                                                            |
| `TrustSource.audiences`, `algorithms`           | Tenant `trust_admin`                                            | Exact proof audiences and algorithm allowlist                                                                                                                                                                                                                                 | design §5.4                                                                                                         |
| `EgressAllowlistEntry`                          | Instance `security_admin`; tenant operators only choose from it | Exact discovery, JWKS and TokenReview destinations, unique per purpose and immutable; matched by value on create or change of `discovery_url` and `token_review_endpoint`, at fetch for a discovered `jwks_uri`; disable fails closed and degrades dependent sources (IR-152) | design §5.4, §7.2; tasks §3 "Egress and secret namespaces", T11.2, T11.8, T23.2; lead decision (OQ-TM-13, OQ-IR-12) |
| `ResourceServerChecker.allowed_tenant_ids`      | Instance `security_admin`                                       | Explicit tenant set                                                                                                                                                                                                                                                           | design §6.1                                                                                                         |
| `PrincipalBinding` match predicates             | Tenant `trust_admin`                                            | ANDed exact strings; a configured claim absent from evidence is a non-match; omitted optional predicates are unconstrained; required production predicates cannot be omitted                                                                                                  | design §5.3                                                                                                         |

A binding's `profile` MUST fit its trust source (ADR-016 item 4; #588). A
source is a **GitHub source** when its `exact_issuer` is
`https://token.actions.githubusercontent.com`, with or without a path, is
`https://token.actions.<subdomain>.ghe.com`, with or without a path, or ends
in `/_services/token` (GitHub Enterprise Server). A source is a
**Kubernetes source** when its `kind` is `kubernetes_token_review` or its
`assertion_profile` is `projected_service_account`. A GitHub source takes
only `github_production` bindings; a Kubernetes source takes only
`kubernetes_production` bindings; a source that is both takes no binding; a
source that is neither takes all three profiles. A binding create, a binding
update that is not disable-only, and a source update that moves
`exact_issuer` or `assertion_profile` are refused when they would leave a
binding that does not fit; a disable never is. A binding stored before the
check may not fit: it is not rewritten, and the exchange MUST NOT issue
through it (not yet built; tasks T12.2). On a GitHub source a binding
matches only evidence that carries `job_workflow_ref`, and, when that differs
from `workflow_ref`, only if the binding pins it. A binding MAY pin
`runner_environment`.

- **IR-151** `TrustSource.kind` is `oidc_discovery`, `uploaded_jwks` or
  `kubernetes_token_review`; there is no fourth kind. Kubernetes local JWT
  validation is an `uploaded_jwks` or `oidc_discovery` source with
  `assertion_profile` `projected_service_account` and
  `stale_revocation_acknowledged` set. `stale_revocation_acknowledged` MUST be
  set for `projected_service_account` on `uploaded_jwks` or `oidc_discovery`
  and MUST be rejected on every other source; `kubernetes_token_review`
  performs a live review and does not take it. (tasks §3 "Source kinds";
  ADR-005; lead decision, OQ-ADR005-1)
- **IR-152** `EgressAllowlistEntry` records are instance-global and owned by
  instance `security_admin`; tenant operators only choose from them and read
  them through a read-only tenant view that lists every entry, an accepted
  v0.1 property (public-api §7.1; served since T11.2, `GET
  /admin/v1/tenants/{tenant}/egress-allowlist`, to the tenant's
  `trust_admin` or `auditor`). `purpose` is `oidc_discovery`, `jwks` or
  `token_review`; `exact_destination` is an exact URL (scheme, host, port and
  path); (`purpose`, `exact_destination`) MUST be unique, and both are
  immutable: a PATCH changes only `status`, and entries are not deleted.
  - On create, and on a write that changes `TrustSource.discovery_url` or
    `token_review_endpoint`, the new `discovery_url` MUST exactly match an
    enabled `oidc_discovery` entry and the new `token_review_endpoint` an
    enabled `token_review` entry, or the write is rejected. A disable, or a
    write that leaves both fields unchanged, MUST NOT be rejected for a
    missing or disabled entry, so a whole-plan import that carries a degraded
    source is not rejected for it (ADR-008 items 10 and 11). Write-time
    matching covers only these two fields; a dry run MAY offer a network
    check, which is not part of the write path.
  - A discovered `jwks_uri` is enforced at fetch and never followed unless it
    exactly matches an enabled `jwks` entry; otherwise no JWKS fetch is made,
    the source is degraded and an alert is raised.
  - Disabling an entry fails closed for new fetches: no new discovery or JWKS
    fetch through it, and a TokenReview call through it is denied with no
    fallback. Cached JWKS stay usable until their bounded expiry. Dependent
    sources are degraded. For an `oidc_discovery` source that expiry is the
    refresh age of its cached keys, never the longer window in which they
    serve while the issuer cannot be reached. Keys past their refresh age are
    served only after a reading, at most 10 seconds old, that found both
    entries enabled, whether or not the caller waited for the refresh, so a
    disabled entry's keys can serve up to 10 seconds past that age, and none
    past it are served while the allowlist cannot be read.
  - An RSA key of a fetched JWK Set is used only where it names its `alg`:
    each key is bound to one algorithm (RFC 8725 section 3.1), and none is
    guessed. A proof signed with any other RSA key is refused, so an issuer
    that publishes no `alg` for its RSA keys is not supported in v0.1.
  - Degraded is a derived health signal, not a stored `TrustSource.status`
    value: source reads show it with a reason, it is a metric with an alert,
    and the audit event of the entry write lists the affected source IDs.
    Re-enabling the entry clears it, since nothing is stored.
  - Adding or re-enabling an entry is widening-class and needs an IR-054
    approval when `widening_second_approver` is on; disabling is not
    widening.
  - *Gated operation kinds* (lead ruling on the owner's recommendations,
    2026-12-13): while the setting is on, an entry create (enabled or
    disabled) and an enable (a re-enable and an enable of an enabled entry
    included) that are not single-actor are pending as the instance
    operations (`tenant_id` null) `egress_allowlist_entry_create` and
    `egress_allowlist_entry_enable`, requested by an instance
    `security_admin` and applied only when a distinct instance
    `security_admin` approves them (IR-054). A create's plan holds the
    entry's ID, generated at the request, its `purpose`,
    `exact_destination` and `status`; an enable's plan holds the entry's ID
    and its stored `purpose`, `exact_destination` and `status` at the
    expected revision; no plan holds a secret. The approval writes the plan
    through the direct write's checks, reads no tenant, and refuses an
    entry whose revision moved or a pair that exists at the approval (taken
    since the request, or already present at the request, which a create
    does not refuse), leaving the operation pending. A disable is never gated, and entries
    have no delete. (`docs/proposals/egress-gated-operation-kinds.md`)

  (design §5.4, §7.2; tasks §3 "Egress and secret namespaces", T11.2, T11.8,
  T23.2; ADR-008 item 12; lead decision, OQ-TM-13; Decided (lead decision,
  2026-11-20), OQ-IR-12)
- **IR-153** `TrustSource.proof_bounds` is a JSON object, either empty or
  holding the one member `max_lifetime_seconds`: the longest lifetime
  (`exp` minus `iat`) of a proof the source accepts, an integer from 1 to
  86400, 3600 when the member is absent. Verification against a source
  whose `proof_bounds` is anything else MUST be refused, with a reason of
  its own. A `kubernetes_token_review` source's `proof_bounds` MUST be
  empty: a TokenReview proof has no lifetime for the service to bound. A
  write that creates a source, or changes one but by a disable-only update,
  MUST refuse any other value, at the request and again at the approval
  that applies it; a disable-only update is never refused for it. Migration
  `0018` checks once that the stored sources hold the shape; the database
  has no constraint, so verification keeps refusing another writer's value.
  One follow-up: for a `single_use` source `max_lifetime_seconds` is at
  most the replay keys' `max_proof_ttl_seconds` (WP9). (lead decision,
  2026-12-30)

## 11. Claim and parameter namespace

- **IR-160** SkyOAuth private JWT claims, OAuth request parameters and wire
  names MUST use the `skyoauth` namespace shown below. Adding, renaming or
  removing one MUST update the design, tasks, these contracts and the shared
  fixtures together. (design §12; tasks T00.4)

| Kind                     | Names                                                                                                                                                                                                                                                                                                  | Source                                                             |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Private JWT claims       | `skyoauth_tenant`, `skyoauth_profile`, `skyoauth_profile_version`, `skyoauth_policy_revision`, `skyoauth_constraints`, `skyoauth_mode`, `skyoauth_grant`, `skyoauth_authentication`, `skyoauth_application_origin`, `skyoauth_session`, `skyoauth_route`, `skyoauth_route_version`, `skyoauth_request` | design §4.1, §6; `skyoauth_route_version`: lead decision (OQ-TP-1) |
| Standard JWT claims used | `iss`, `sub`, `aud`, `iat`, `nbf`, `exp`, `jti`, `scope`, `act`, `client_id`, `auth_time`                                                                                                                                                                                                              | design §6                                                          |
| Protected `typ` values   | `skyoauth-access+jwt`, `skyoauth-internal+jwt`                                                                                                                                                                                                                                                         | design §6                                                          |
| Profile values           | `wif`, `human_cli`, `human_session`                                                                                                                                                                                                                                                                    | design §6                                                          |
| OAuth parameters         | `skyoauth_trust_source`, `skyoauth_grant_id`, `skyoauth_refresh_request_id`                                                                                                                                                                                                                            | design §5.2.2, §5.7                                                |
| Private grant type       | `urn:skyoauth:params:oauth:grant-type:service-delegation`                                                                                                                                                                                                                                              | design §5.7                                                        |
| Cookies                  | `__Host-skyoauth_login`, `__Host-skyoauth_session`, `__Host-skyoauth_native`                                                                                                                                                                                                                           | design §5.1, §5.2                                                  |
| Request headers          | `X-SkyOAuth-CSRF` (browser to SkyOAuth); `X-SkyOAuth-Assertion` (Envoy to backend, `human_session` assertion)                                                                                                                                                                                          | design §4, §5.1; `X-SkyOAuth-Assertion`: lead decision (OQ-API-10) |
| App-origin path prefix   | `/_skyoauth/`                                                                                                                                                                                                                                                                                          | design §4                                                          |
| Comparison domain label  | `skyoauth-native-confirm-v1`                                                                                                                                                                                                                                                                           | design §5.2.1                                                      |

## 12. Unknown means deny

| Unknown, missing or contradictory input                           | Result                                | Source                     |
| ----------------------------------------------------------------- | ------------------------------------- | -------------------------- |
| Profile value, profile version, contradictory claim set           | Reject                                | design §6                  |
| Constraint field, constraint version, wrong authorization mode    | Deny                                  | design §6                  |
| Missing or empty required allowlist dimension                     | Deny                                  | design §6                  |
| Action, resource or checker caller                                | Deny                                  | design §6.1                |
| Wrong tenant or audience at live check                            | Deny                                  | design §6.1                |
| Audience with no active same-tenant assignment                    | Refuse at write and at issuance       | design §7.1                |
| Canonical resource tenant mapping                                 | Deny                                  | design §6, §7.1            |
| Any principal without backend permission for the resource         | Deny                                  | design §2 C09, §6          |
| Route, method, policy, assignment or profile for a cookie request | Deny; no fallback to a broader route  | design §4.1                |
| Application origin, or spoofed Host or Forwarded value            | Deny before redirect                  | design §4                  |
| OAuth client                                                      | Reject                                | design §5.2.2              |
| Trust source, or token-supplied key URL or embedded key           | Reject                                | design §5.4                |
| Out-of-range or contradictory action or lease configuration       | Reject the write                      | design §6.1.1; tasks T14.4 |
| Unsupported grant mode (impersonation) at issuance                | Deny; never fall back to another mode | design §5.6                |
| Internal assertion kid still unknown after one bounded refetch    | Deny                                  | design §6.2                |
| Configured binding predicate absent from verified evidence        | Non-match                             | design §5.3                |
| Superseded or invalidated policy revision                         | Deny                                  | design §6.1                |

- **IR-170** Store or cache failure MUST NOT expand privilege. (design §7)

## Open questions

Items marked **Decided** record a lead decision; the normative text above
already reflects it, and the design and tasks documents still need the
follow-up. All other items are not resolved by this contract.

- **OQ-IR-1 — Constraint dimension catalogue.** **Decided** (lead decision,
  2026-11-19): each resource server has a versioned constraint schema that
  defines its dimensions; the v1 envelope (`version`, `authorization`) is fixed
  (IR-141). Original question: whether dimension names are a fixed global set
  for v1 or are defined per resource server.
- **OQ-IR-2 — `required_scopes` combination.** **Decided** (lead decision,
  2026-11-19): a credential needs all of an action's `required_scopes`
  (IR-104). Original question: all or any one.
- **OQ-IR-3 — Scope token grammar.** **Decided** (lead decision, 2026-11-19):
  the RFC 6749 §3.3 `scope-token` grammar (IR-066). Original question:
  comparison v1 rejects "invalid tokens", but the valid syntax was not given.
- **OQ-IR-4 — Normative ID format.** **Decided** (lead decision, 2026-11-19):
  IDs are opaque strings compared exactly; prefix and length are not frozen
  (IR-024). Original question: whether the `<prefix>_` plus 32 hex characters
  seen in examples is part of the frozen format.
- **OQ-IR-5 — `Principal.kind` values.** The logical model has
  `Principal.kind`, and the design names human, workload and service
  principals, but the literal enum values are not given.
- **OQ-IR-6 — Export field names versus the logical model (source
  contradiction).** The design §5.7 export fragment and the tasks §3 logical
  model name the same fields differently, and the sources do not say whether
  the export schema intentionally differs from the storage model or which
  names are frozen. The differences are:

  | Design §5.7 export           | Tasks §3 model                           |
  | ---------------------------- | ---------------------------------------- |
  | `issuer`                     | `TrustSource.exact_issuer`               |
  | `allowed_algs`               | `TrustSource.algorithms`                 |
  | `api_server`                 | `TrustSource.token_review_endpoint`      |
  | `keyset_id`                  | `TrustSource.jwks_keyset_id`             |
  | `versions[].public_jwks_ref` | `TrustKeysetVersion.public_jwks`         |
  | `source_id`                  | `PrincipalBinding.trust_source_id`       |
  | `match`                      | `PrincipalBinding.claim_match_policy`    |
  | `principal_id`               | `PrincipalBinding.workload_principal_id` |
  | `actor`                      | `ServiceGrant.actor_principal_id`        |
  | `act_as`                     | `ServiceGrant.target_service_id`         |
  | `audience` (one string)      | `ServiceGrant.resource_server_ids`       |
  | `constraints`                | `ServiceGrant.resource_constraints`      |
  | `max_lifetime_seconds`       | `ServiceGrant.max_ttl`                   |

  The `audience` row is also a contradiction in kind, not only in name: design
  §7.1 says grants and other records "reference registered audience IDs",
  while the export shows the audience string `control-plane-api`. Whether an
  export carries audience strings or `ResourceServer` IDs is not stated.

- **OQ-IR-7 — Grants with several audiences.** **Decided** (lead decision,
  2026-11-19): a grant may hold several resource servers and each request
  selects one through `audience` (IR-083). The design §5.7 export fragment
  shows a grant with a single `audience: control-plane-api`; that is one
  grant whose set happens to hold one resource server, not a rule that grants
  hold exactly one (its field name and value kind are OQ-IR-6). Follow-up: the
  design should describe the fragment that way. Original question: whether a
  grant may span several audiences.
- **OQ-IR-8 — Action criticality and `stream_class`.** Lease ceilings depend on
  whether an action is "critical", "mutating" or "noncritical read-only", but
  the `ResourceAction` model has no explicit field for that classification,
  and the values of `stream_class` are not defined. Open. Until it is
  answered (lead decision, 2026-12-28), `max_session_lease_seconds` is 1 to 15
  for every action, so the opt-in of IR-101 above 15 is not available, and
  `ResourceAction` stores no `stream_class`. Reading recorded with it:
  `max_stream_duration_seconds` is null or 1 to 3600, the one-hour context
  deadline of design §6.1.1, and is null on an action that is not
  `stream_capable` (IR-103).
- **OQ-IR-9 — Audience string syntax.** Decided (owner decision,
  2026-12-27): printable ASCII without the space, compared byte for byte
  (IR-070). No URI form is required.
- **OQ-IR-10 — `human_session` constraint source for streams.** Human
  constraints carry no dimensions, while actions may list
  `required_resource_dimensions`. Whether required dimensions apply to human
  profiles (checked by backend RBAC) or only to `wif` allowlists is not stated.
- **OQ-IR-11 — Duplicate scope tokens outside comparison v1.** **Decided for
  WIF** (docs/proposals/m2-decision-record.md, M2 WP4): a token repeated within one
  WIF `scope` value is removed, as the verified core's sorted unique answer
  already does (IR-060). A duplicated request parameter is still rejected
  (design §5.7, §5.2.2), and duplicate tokens are still rejected for
  comparison v1 (design §5.2.1). Design §5.2.1 rejects duplicate and invalid
  scope tokens only when computing comparison v1; design §5.7 and §5.2.2 deny
  duplicate request parameters and excessive scopes at `/oauth/token`.

  A refresh `scope` parameter is still open. Lead lean (not decided): keep
  duplicate scope tokens tolerated there unless a source says otherwise.
  (triage: spec-amendments PR)

- **OQ-IR-12 — Degraded trust sources after an egress entry is disabled.**
  **Decided** (lead decision, 2026-11-20): degraded is a derived health
  signal, not a stored `TrustSource.status` value: shown with a reason on
  source reads, a metric with an alert, and the affected source IDs listed in
  the audit event of the entry write; cached JWKS stay usable until their
  bounded expiry. Re-enabling the entry clears it, since nothing is stored. A
  discovered `jwks_uri` is enforced at fetch and never followed: it must
  exactly match an enabled `jwks` entry, otherwise no JWKS fetch is made, the
  source is degraded and an alert is raised. Write-time matching covers only
  `discovery_url` and `token_review_endpoint`; a dry run may offer the network
  check, outside the write path. Adding or re-enabling an entry is
  widening-class, disabling is not, and the second-approver requirement
  applies only when `widening_second_approver` is on (IR-052, IR-152; ADR-008 item 12).
  Original question: tasks §3 says disabling an `EgressAllowlistEntry` "marks
  dependent sources degraded", but `TrustSource.status` has no `degraded`
  value; whether degraded is a status value, a derived health signal or an
  audit-only mark, whether re-enabling clears it, whether a discovered
  `jwks_uri` with no enabled `jwks` entry is rejected at write or degraded at
  fetch, and whether adding an entry is a widening write were not stated.
- **OQ-IR-13 — How `single_actor_mode` changes after install.** **Decided**
  (the interim reading below, confirmed by the user, 2026-11-24, relayed by
  the lead; ADR-008 item 12; tasks §3 "Instance security policy"):
  `single_actor_mode` changes only by deployment configuration applied at
  restart and audited at startup (IR-053); it is not an online write and not
  a break-glass kind (public-api API-152). Original question: tasks §3 and
  ADR-008 item 12, as merged in #22, said `single_actor_mode` is set at install or by "the local
  signed recovery transaction", but public-api API-152, design §7.2 and T13.5
  limit break-glass transactions to operator restoration and the provider
  switch or rollback. Not stated: whether setting `single_actor_mode` is a
  third break-glass kind; whether that transaction also enrolls a replacement
  recovery key and retires the used one (OQ-TM-8); and whether a
  deployment-configuration change applied at restart alone can flip the
  value. Interim reading (lead, 2026-11-20): deployment configuration,
  applied at restart and audited at startup (IR-053).
- **OQ-IR-14 — Identity of instance-scope audit events.** **Decided** (lead
  decision, 2026-11-20; provisional until the maintainer ratifies the ADRs,
  T00.8–T00.17 and Gate M0): the event hash (IR-056), `instance_id`
  (IR-057), the reserved system actor (IR-058) and the `action` syntax
  (IR-059). Already decided before that (lead
  decision, 2026-11-20; `service/migrations/README.md`): the T10.1 schema
  records the startup event that mirrors `single_actor_mode` (IR-053) and the
  sink-change event with `tenant_id` null, the `InstanceSecurityPolicy`
  `instance_id` as `object_id`, and the row's revisions before and after the
  write. Original question: where `instance_id` comes from and its format;
  which reserved system actor records events that the service writes on its
  own; and the namespace and syntax of `AuditEvent.action`.
- **OQ-IR-15 — Audit hash details left open by the IR-056 to IR-059
  decision.** **Decided provisionally** (lead decision, 2026-11-21,
  provisional until the maintainer ratifies the ADRs, T00.8–T00.17 and
  Gate M0): no own-hash column; the `actor` column stores the canonical
  JSON of the IR-058 object (IR-058); the envelope members, the timestamp
  format and explicit `null` for absent values (IR-056); the closed action
  table (IR-059); "zero bytes" for the first event's `prev_hash` as no bytes,
  the empty input (IR-056, lead decision 2026-11-21); and timestamps only in
  the years `0000` to `9999`, any other year rejected (IR-056, lead decision
  2026-11-21). The original question:
  - **No own-hash column.** `audit_event` has no column for an event's own
    hash. The hash is visible only as the next event's `prev_hash` or as
    `audit_chain_head.head_hash`, so verification recomputes it from the
    event. (Raw `bytea` storage with lowercase hex as the JSONL and API output
    form is not a conflict: IR-056.)
  - **Actor form.** IR-058 gives the actor as an object `{type, id}`, but
    `AuditEvent.actor` is a text column. Not stated: the text serialization
    of an object actor, in the column and in the envelope.
  - **Envelope.** Not stated: the exact member names (the `AuditEvent` fields
    of tasks §3 are the evident candidates); how `timestamp` is serialized
    (format and precision); whether an absent value is a JSON `null` or an
    omitted member. `service/migrations/README.md` requires only that absent
    and present values hash differently.
  - **Action names.** IR-059 fixes only the `<resource>.<verb>` syntax, and
    its table is incomplete. Not stated: the full set of action names,
    including those of the startup event that mirrors `single_actor_mode`,
    of the sink-change event, of the IR-152 egress entry writes other than
    enabling and of the T13.3 administrative events. The audit writer PR
    names them.
- **OQ-IR-16 — Revision checks on operator identities and credentials.**
  public-api API-003 requires an optimistic revision check (an expected
  revision, or the counters the endpoint defines) on every write of the
  operator API, but the logical model gives `AdminIdentity` and
  `AdminCredential` no revision, and `0005` adds none. Disabling an
  identity and revoking a credential are therefore unconditional and
  idempotent: a repeated disable changes nothing, and a repeated revocation
  keeps the first `revoked_at`. This is an explicit exception (lead
  decision, 2026-11-21), provisional until the maintainer ratifies the ADRs
  (T00.8–T00.17, Gate M0). Not stated: whether the two tables
  get a `revision` column, whether `/admin/v1/operators` checks another
  counter instead, or whether API-003 names them as an exception.
  *Resolved for the audited writes (the lead, 2026-12-04, R7):* no
  `revision` column is added; the status is the counter. The online
  identity disable changes the row only while it is `enabled`, and the
  online revocation only while `revoked_at` is unset, each in one
  compare-and-set. A repeated disable or revocation is the stale-revision
  refusal (`StaleRevision`) and writes nothing, appends no event and keeps
  the first `revoked_at`; a missing row is `NotFound`. The registry's
  original unconditional writers remain, for tests.
