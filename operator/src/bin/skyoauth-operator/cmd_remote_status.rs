//! `remote status` (`docs/proposals/operator-cli-remote.md`, S9a): the
//! instance-identity read over mutual TLS. Its flags are checked by the
//! parse; here the client credential's files are read and checked with the
//! library's [`CertificateChain`] and [`ClientKey`], in the order of the
//! CONN flags (`--ca`, `--cert`, then `--key`), then the key is loaded and
//! matched with the first `--cert` certificate ([`ClientTls`]), every check
//! before any connection. Then [`read_instance_identity`] connects, reads
//! `GET /admin/v1/instance-identity` and compares its `instance_id` with
//! `--instance-id`.
//!
//! - Exit 0: the server's `instance_id` is `--instance-id`; printed as
//!   `instance_id: "<UUID>"` then `result: ok`, or with `--json` as one
//!   object, `{"instance_id":"<UUID>","result":"ok"}`.
//! - Exit 1: a credential's contents refused, a catalogue error the server
//!   answered (its code alone is printed), or another `instance_id` (never
//!   printed).
//! - Exit 3: a credential file that cannot be read as required.
//! - Exit 6: everything else, before the request or after it: a read
//!   changes nothing, so `remote status` never exits 5.
//!
//! Each message is the library's: a flag and the kind of a failure, never
//! a path, the endpoint, the server name or a byte of a file or of the
//! response. The key is wiped when it is dropped, in [`ClientTls::new`].
//! With `--key-source pkcs11` the key stays on the token
//! ([`Pkcs11Key`], [`ClientTls::with_pkcs11`]): the module and PIN files
//! are checked after `--cert`, then the token is opened, every refusal
//! before any connection.
//! `--verbose` writes each step's name, as it starts, to standard error,
//! one line `skyoauth-operator: step: <name>` each (`response` with the
//! HTTP status), never a header or a body; standard output holds the
//! result alone.
//!
//! The remote reads (S9b, PR 1a: `remote operations list` and `get`,
//! `remote trust-sources list` and `get`) share this file, its credential
//! checks, its step lines and its exit codes: [`run_read`] sends the
//! read's one `GET` after the instance read on the same connection
//! ([`read_route`]), checks the 200's body against the route's shape
//! ([`Object`], [`Page`]: anything else is exit 6) and prints its members,
//! in the response's order, then `result: ok`. The keyset version reads
//! (S9b PR 2a: `remote keyset-versions list` and `get`) are two more of
//! them, printed the same way.

//!
//! The decisions on a pending operation (S9b, PR 1b-a: `remote operations
//! approve`, `cancel` and `reject`) share them too: [`run_decide`] reads
//! the operation on a first connection, shows it for review on standard
//! error (one line `skyoauth-operator: review: NAME: value` per member, in
//! the response's order), checks it (an approve's digest, revision and
//! outcome: a mismatch is exit 1, the decision not sent), then sends the
//! decision on a second connection to the same server certificate
//! ([`decide`]) and prints the answer's members then `result: applied`.
//! Exit 5 when the
//! decision was sent and its outcome is unknown, with the read that
//! reconciles it. A review that cannot be written (standard error, its
//! write or its flush) is exit 3 before the second connection: the
//! decision is not sent, and the message does not say it committed.
//!
//! The trust source writes (S9b, PR 1b-b: `remote trust-sources create`,
//! `update` and `disable`) share them too: [`run_source_write`] reads the
//! `--body` file after the credential files ([`read_body`]: exit 3 for the
//! file; its syntax refused, exit 1; a member a flag gives in it, exit 2;
//! over 64 KiB with the flags' members, exit 3), then sends the write after
//! the instance read on one connection ([`write_source`]). Applied: the
//! source's members, then `result: applied`. Pending (202): `result:
//! pending, not applied: ...` first, then the operation's ID, digest,
//! expected revision and expiry; exit 0. Exit 5 when the write was sent and
//! its outcome is unknown, with the reads that reconcile it.
//!
//! The keyset version writes (S9b PR 2b: `remote keyset-versions create`,
//! `enable` and `disable`) share them too: [`run_keyset_write`] reads a
//! create's `--body` file as a trust source's ([`read_keyset_body`], to
//! the route's 128 KiB), builds an enable's or a disable's body itself,
//! then sends the write as [`run_source_write`] does ([`write_keyset`])
//! and prints its answer the same way; its exit 5 names its own reads.
//!
//! The instance security policy (S9b PR 3): `remote
//! instance-security-policy get` is one more read, and `update` one more
//! write, [`run_policy_write`] ([`write_policy`], its body the client's
//! own), printed as a keyset version write's; its exit 5 names the policy
//! read and the instance's open operations.
//!
//! The egress allowlist reads (S9b PR 4a: `remote egress-allowlist list`
//! and `get`) are two more reads, printed the same way; `list --tenant`
//! (T11.2) reads the tenant's view of the entries instead, on the tenant's
//! path, printed the same way. Its writes (S9b PR
//! 4b: `create`, `enable` and `disable`) are [`run_egress_write`]
//! ([`write_egress`], each body the client's own), printed as a keyset
//! version write's; its exit 5 names the allowlist read and the instance's
//! open operations, and no message holds the destination.
//!
//! The operator, credential and role binding reads (S9b PR 5a: `remote
//! operators`, `remote credentials` and `remote operator-roles`, `list` and
//! `get`) are six more reads, printed the same way. The role binding writes
//! (S9b PR 5b: `remote operator-roles create`, `enable` and `disable`) are
//! [`run_role_write`] ([`write_role`]), printed as an egress allowlist
//! write's; its exit 5 names the bindings' read and the instance's open
//! operations. The two narrowings (S9b PR 5c: `remote operators disable`
//! and `remote credentials revoke`) are [`run_operator_write`]
//! ([`write_operator`]), printed the same way; never gated, their exit 5
//! names the row's read alone. The enrollment and the credential add (S9b
//! PR 5d: `remote operators enroll` and `remote credentials add`) are
//! [`run_enroll_write`] ([`write_enroll`]): the `--public-key` file is read
//! after the credential files ([`read_public_key`]: exit 3; a key over the
//! service's bound is sent, its 400 exit 1), printed as a role binding
//! write's.
//!
//! The resource servers (S10b-1: `remote resource-servers list` and `get`)
//! are two more reads, printed the same way. Their writes (`create`,
//! `update` and `disable`) are [`run_server_write`]
//! ([`write_resource_server`]): a create's or an update's `--body` file is
//! read as a trust source's ([`read_body`]), and the answer printed as a
//! narrowing's; never gated, a 202 is exit 5, and their exit 5 names the
//! resource server's read alone (a create's: the list, by its audience).
//!
//! The tenant assignments (S10b-2: `remote tenant-assignments list` and
//! `get`, of `--resource-server`) are two more reads, and their writes are
//! [`run_assignment_write`] ([`write_tenant_assignment`]), run and printed
//! as a resource server write's; their exit 5 names the assignment's read
//! alone (a create's: the resource server's list, by its tenant).
//!
//! The actions (S10b-3: `remote actions list` and `get`, of
//! `--resource-server`) are two more reads, and their writes (`create` and
//! `update`; the service serves no short disable) are [`run_action_write`]
//! ([`write_action`]), run and printed as a resource server write's; their
//! exit 5 names the action's read alone (a create's: the resource server's
//! list, by its `action_name`).
//!
//! The checker identities (S10b-4: `remote checkers list` and `get`, of
//! `--resource-server`) are two more reads, and their writes (`create`,
//! `update`, `tenants add` and `tenants remove`; the service serves no
//! short disable) are [`run_checker_write`] ([`write_checker`]): a create's
//! or a rotation's `--public-key` file is read as an enrollment's
//! ([`read_public_key`]), every body is the command's own, and the answer
//! is printed as an action write's; their exit 5 names the checker's read
//! alone (a create's: the resource server's list, by the key's
//! `public_mtls_identity`).
//!
//! The tenants (S10b-5: `remote tenants list` and `get`) are two more
//! reads, and their writes (`create`, `update` and `disable`) are
//! [`run_tenant_write`] ([`write_tenant`]): every body is the command's
//! own, built from `--name` and `--status`, and the answer is printed as a
//! resource server write's; their exit 5 names the tenant's read alone (a
//! create's: the instance's list, reviewed, since a tenant's name is
//! neither unique nor fixed, with independent confirmation).
//!
//! The principals (S10b-6: `remote principals list` and `get`, of
//! `--tenant`) are two more reads, and their writes (`create`, of a
//! workload principal, `update` and `disable`) are [`run_principal_write`]
//! ([`write_principal`]): every body is the command's own, built from
//! `--name` and `--status`, and the answer is printed as a tenant write's;
//! their exit 5 names the principal's read alone (a create's: the tenant's
//! list, where a workload principal of that name shows the name held, and
//! none is reviewed with independent confirmation, since an update can have
//! given an applied create's principal another name).
//!
//! The service identities (S10b-7: `remote services list` and `get`, of
//! `--tenant`) are two more reads, and their writes (`create`, `update`,
//! `disable`, `audiences add` and `audiences remove`) are
//! [`run_service_write`] ([`write_service`]): a create's or an update's
//! `--body` file is read as a resource server's ([`read_body`]), the
//! other bodies are the command's own, and the answer is printed as a
//! resource server write's; their exit 5 names the service's read alone (a
//! create's: the tenant's lists of service identities and of principals,
//! where either of that name shows the name held, and none is reviewed with
//! independent confirmation, since updates can have given an applied
//! create's identity and its service principal other names).
//!
//! The principal bindings (S10b-8: `remote bindings list` and `get`, of
//! `--tenant`) are two more reads, and their writes (`create`, `update`,
//! `disable` and `delete`) are [`run_binding_write`] ([`write_binding`]): a
//! create's or an update's `--body` file is read as a trust source's
//! ([`read_body`]), the other bodies are the command's own, and the answer
//! is printed as a trust source write's, applied or pending; their exit 5
//! names the tenant's open operations (a write with
//! `--acknowledge-widening`) and the binding's read (a create's: the
//! tenant's list, where a binding of that name is only a candidate).
//!
//! The service grants (S10b-9: `remote grants list` and `get`, of
//! `--tenant`) are two more reads, and their writes (S10b-10: `create`,
//! `update`, `disable`, `delete`, `bindings add` and `remove`, `audiences
//! add` and `remove`) are [`run_grant_write`] ([`write_grant`]): a create's
//! or an update's `--body` file is read as a trust source's
//! ([`read_body`]), the other bodies are the command's own, and the answer
//! is printed as a principal binding write's, applied or pending; their
//! exit 5 names the tenant's open operations (a write with
//! `--acknowledge-widening`) and the grant's read (a create's: the tenant's
//! list, where a grant of that name is only a candidate, its references
//! compared).
//!
//! The trust keysets (IR-052: `remote keysets list` and `get`, of
//! `--tenant`, the parents of the keyset versions) are two more reads, and
//! their writes (`create` and `update`; the service serves no short
//! disable) are [`run_keyset_parent_write`] ([`write_keyset_parent`]):
//! every body is the command's own, built from `--name` and `--status`,
//! and the answer is printed as a principal binding write's, applied or
//! pending; their exit 5 names the tenant's open operations (a write with
//! `--acknowledge-widening`) and the keyset's read (a create's: the
//! tenant's list, where a keyset of that name shows the name held, and none
//! is inconclusive, since an update can have given an applied create's
//! keyset another name).
//!
//! The issuer keys (the M2 decision record, "Operator CLI commands for
//! issuer keys": `remote issuer-keys list` and `get`, the instance's, of no
//! tenant) are two more reads, and their writes (`enroll`, `promote`,
//! `retire` and `disable`) are [`run_issuer_key_write`]
//! ([`write_issuer_key`]): an enrollment's `--public-key` file is read as
//! an operator enrollment's ([`read_public_key`]), every body is the
//! command's own, and the answer is printed as a checker write's; never
//! gated, their exit 5 names the key's read alone (an enrollment's: the
//! instance's list, by the key's `public_key_der`), and an enrollment's
//! `conflict` names the three causes the service does not tell apart.
//!
//! `--dry-run` (T13.3, public-api API-164), on every remote write above but
//! a decision: the same checks and the same request, sent to the write's
//! dry run after the instance read ([`dry_run_outcome`]). Every write
//! runner reaches the server through one function, [`sent`], which alone
//! reads `--dry-run` and sends either the dry run or the write. The service runs
//! the write and rolls it back, so nothing is changed, and its answer is
//! printed with `result: dry run, not applied: ...` first, then its
//! members, in its order (`changes` one line per member of each change,
//! `operation` one per member); with `--json`, one object of its members
//! and `"result":"dry_run"`. Exit 0 whether the write would apply or be
//! left pending. A refusal is exit 1; every other failure is exit 6, a
//! lost answer included (nothing was changed), but an answer that is not a
//! dry run's, which may be the write's own: exit 5 ([`DRY_RUN_UNKNOWN`]).

use std::{
    io::{self, Write as _},
    ops::ControlFlow,
    time::Instant,
};

use skyoauth_operator::remote::{
    ActionWrite, AssignmentWrite, BindingWrite, BodyError, CertificateChain, CheckerWrite,
    ClientKey, ClientTls, CommandDeadline, CredentialError, CredentialFlag, Decision, DecisionKind,
    EgressWrite, EnrollWrite, GrantWrite, IssuerKeyWrite, KeysetParentWrite, KeysetWrite, Object,
    OperatorWrite, Page, Pkcs11Key, PolicyWrite, Preview, PrincipalWrite, ReadFailure, Remote,
    RemoteError, Request, Reread, RoleWrite, ServerWrite, ServiceWrite, SourceWrite, Step,
    TenantWrite, Value, Written, decide, read_body, read_instance_identity, read_keyset_body,
    read_public_key, read_route, reread_operator, write_action, write_binding, write_checker,
    write_egress, write_enroll, write_grant, write_issuer_key, write_keyset, write_keyset_parent,
    write_operator, write_policy, write_principal, write_resource_server, write_role,
    write_service, write_source, write_tenant, write_tenant_assignment,
};

use crate::{
    Failure, Outcome,
    args::{
        ActionWriteFlags, AssignmentWriteFlags, BindingWriteFlags, CheckerWriteFlags, Conn, Decide,
        EgressWriteFlags, GrantList, GrantWriteFlags, IssuerKeyChange, IssuerKeyWriteFlags,
        KeySource, KeysetWriteFlags, OperatorWriteFlags, PrincipalWriteFlags, Read,
        RemoteActionWrite, RemoteAssignmentWrite, RemoteBindingWrite, RemoteCheckerWrite,
        RemoteDecide, RemoteEgressWrite, RemoteEnrollWrite, RemoteGrantWrite, RemoteIssuerKeyWrite,
        RemoteKeysetParentWrite, RemoteKeysetWrite, RemoteOperatorWrite, RemotePolicyWrite,
        RemotePrincipalWrite, RemoteRead, RemoteRoleWrite, RemoteServerWrite, RemoteServiceWrite,
        RemoteSourceWrite, RemoteStatus, RemoteTenantWrite, RoleWriteFlags, ServerWriteFlags,
        ServiceWriteFlags, SourceWriteFlags, TenantWriteFlags,
    },
    show::{quoted, value_text, write_json_members, write_json_object, write_json_string},
};

pub fn run(flags: &RemoteStatus) -> Outcome {
    let conn = &flags.conn;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    match read_instance_identity(
        &tls,
        &conn.endpoint,
        &conn.server_name,
        &conn.instance_id,
        deadline.waits(),
        &mut |step| progress(conn, step),
    ) {
        Ok(identity) => Outcome {
            output: if conn.json {
                // A lowercase hyphenated UUID: nothing to escape.
                format!(
                    "{{\"instance_id\":\"{}\",\"result\":\"ok\"}}\n",
                    identity.instance_id()
                )
            } else {
                format!(
                    "instance_id: {}\nresult: ok\n",
                    quoted(identity.instance_id())
                )
            },
            result: Ok(()),
        },
        Err(error) => refused("remote status", error).into(),
    }
}

/// A remote read: its one `GET` after the instance read, its body checked
/// against the route's shape, then printed.
pub fn run_read(flags: &RemoteRead) -> Outcome {
    let conn = &flags.conn;
    let read = &flags.read;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let request = match read {
        Read::Operations { tenant, after } => {
            Request::operations_list(tenant.as_ref(), after.as_ref())
        }
        Read::Operation { tenant, operation } => Request::operation(tenant.as_ref(), operation),
        Read::TrustSources { tenant, after } => Request::trust_sources_list(tenant, after.as_ref()),
        Read::TrustSource { tenant, source } => Request::trust_source(tenant, source),
        Read::KeysetVersions {
            tenant,
            keyset,
            after,
        } => Request::keyset_versions_list(tenant, keyset, after.as_ref()),
        Read::KeysetVersion {
            tenant,
            keyset,
            version,
        } => Request::keyset_version(tenant, keyset, version),
        Read::Policy => Request::instance_security_policy(),
        Read::EgressEntries {
            tenant: None,
            after,
        } => Request::egress_allowlist_list(after.as_ref()),
        Read::EgressEntries {
            tenant: Some(tenant),
            after,
        } => Request::tenant_egress_allowlist_list(tenant, after.as_ref()),
        Read::EgressEntry { entry } => Request::egress_allowlist_entry(entry),
        Read::Operators { after } => Request::operators_list(after.as_ref()),
        Read::Operator { operator } => Request::operator(operator),
        Read::Credentials { operator, after } => {
            Request::credentials_list(operator, after.as_ref())
        }
        Read::Credential {
            operator,
            credential,
        } => Request::credential(operator, credential),
        Read::OperatorRoles { after } => Request::operator_roles_list(after.as_ref()),
        Read::OperatorRole { binding } => Request::operator_role(binding),
        Read::ResourceServers { after } => Request::resource_servers_list(after.as_ref()),
        Read::ResourceServer { server } => Request::resource_server(server),
        Read::TenantAssignments { server, after } => {
            Request::tenant_assignments_list(server, after.as_ref())
        }
        Read::TenantAssignment { server, assignment } => {
            Request::tenant_assignment(server, assignment)
        }
        Read::Actions { server, after } => Request::actions_list(server, after.as_ref()),
        Read::Action { server, action } => Request::action(server, action),
        Read::Checkers { server, after } => Request::checkers_list(server, after.as_ref()),
        Read::Checker { server, checker } => Request::checker(server, checker),
        Read::Tenants { after } => Request::tenants_list(after.as_ref()),
        Read::Tenant { tenant } => Request::tenant(tenant),
        Read::Principals { tenant, after } => Request::principals_list(tenant, after.as_ref()),
        Read::Principal { tenant, principal } => Request::principal(tenant, principal),
        Read::Services { tenant, after } => Request::services_list(tenant, after.as_ref()),
        Read::Service { tenant, service } => Request::service(tenant, service),
        Read::Bindings { tenant, after } => Request::bindings_list(tenant, after.as_ref()),
        Read::Binding { tenant, binding } => Request::binding(tenant, binding),
        Read::Grants { tenant, after } => Request::grants_list(tenant, after.as_ref()),
        Read::Grant { tenant, grant } => Request::grant(tenant, grant),
        Read::Keysets { tenant, after } => Request::keysets_list(tenant, after.as_ref()),
        Read::Keyset { tenant, keyset } => Request::keyset(tenant, keyset),
        Read::IssuerKeys { after } => Request::issuer_keys_list(after.as_ref()),
        Read::IssuerKey { kid } => Request::issuer_key(kid),
    };
    let shown = read_route(
        &tls,
        &conn.endpoint,
        &conn.server_name,
        &conn.instance_id,
        &request,
        deadline.waits(),
        &mut |step| progress(conn, step),
    )
    .and_then(|body| {
        let body = body.as_bytes();
        let size = body.len();
        Ok(match read {
            Read::Operations { tenant, .. } => {
                page(&Page::operations(body, tenant.as_ref())?, conn.json, size)
            }
            Read::Operation { tenant, operation } => object(
                &Object::operation(body, tenant.as_ref(), operation)?,
                conn.json,
            ),
            Read::TrustSources { tenant, .. } => {
                page(&Page::trust_sources(body, tenant)?, conn.json, size)
            }
            Read::TrustSource { tenant, source } => {
                object(&Object::trust_source(body, tenant, source)?, conn.json)
            }
            Read::KeysetVersions {
                tenant,
                keyset,
                after,
            } => page(
                &Page::keyset_versions(body, tenant, keyset, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::KeysetVersion {
                tenant,
                keyset,
                version,
            } => object(
                &Object::keyset_version(body, tenant, keyset, version)?,
                conn.json,
            ),
            Read::Policy => object(&Object::policy(body, &conn.instance_id)?, conn.json),
            Read::EgressEntries {
                tenant: None,
                after,
            } => page(
                &Page::egress_allowlist(body, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::EgressEntries {
                tenant: Some(_),
                after,
            } => page(
                &Page::tenant_egress_allowlist(body, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::EgressEntry { entry } => object(&Object::egress_entry(body, entry)?, conn.json),
            Read::Operators { after } => {
                page(&Page::operators(body, after.as_ref())?, conn.json, size)
            }
            Read::Operator { operator } => object(&Object::operator(body, operator)?, conn.json),
            Read::Credentials { operator, after } => page(
                &Page::credentials(body, operator, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Credential {
                operator,
                credential,
            } => object(&Object::credential(body, operator, credential)?, conn.json),
            Read::OperatorRoles { after } => page(
                &Page::operator_roles(body, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::OperatorRole { binding } => {
                object(&Object::operator_role(body, binding)?, conn.json)
            }
            Read::ResourceServers { after } => page(
                &Page::resource_servers(body, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::ResourceServer { server } => {
                object(&Object::resource_server(body, server)?, conn.json)
            }
            Read::TenantAssignments { server, after } => page(
                &Page::tenant_assignments(body, server, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::TenantAssignment { server, assignment } => object(
                &Object::tenant_assignment(body, server, assignment)?,
                conn.json,
            ),
            Read::Actions { server, after } => page(
                &Page::actions(body, server, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Action { server, action } => {
                object(&Object::action(body, server, action)?, conn.json)
            }
            Read::Checkers { server, after } => page(
                &Page::checkers(body, server, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Checker { server, checker } => {
                object(&Object::checker(body, server, checker)?, conn.json)
            }
            Read::Tenants { after } => page(&Page::tenants(body, after.as_ref())?, conn.json, size),
            Read::Tenant { tenant } => object(&Object::tenant(body, tenant)?, conn.json),
            Read::Principals { tenant, after } => page(
                &Page::principals(body, tenant, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Principal { tenant, principal } => {
                object(&Object::principal(body, tenant, principal)?, conn.json)
            }
            Read::Services { tenant, after } => page(
                &Page::services(body, tenant, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Service { tenant, service } => {
                object(&Object::service(body, tenant, service)?, conn.json)
            }
            Read::Bindings { tenant, after } => page(
                &Page::bindings(body, tenant, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Binding { tenant, binding } => {
                object(&Object::binding(body, tenant, binding)?, conn.json)
            }
            Read::Grants { tenant, after } => page(
                &Page::grants(body, tenant, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Grant { tenant, grant } => {
                object(&Object::grant(body, tenant, grant)?, conn.json)
            }
            Read::Keysets { tenant, after } => page(
                &Page::keysets(body, tenant, after.as_ref())?,
                conn.json,
                size,
            ),
            Read::Keyset { tenant, keyset } => {
                object(&Object::keyset(body, tenant, keyset)?, conn.json)
            }
            Read::IssuerKeys { after } => {
                page(&Page::issuer_keys(body, after.as_ref())?, conn.json, size)
            }
            Read::IssuerKey { kid } => object(&Object::issuer_key(body, kid)?, conn.json),
        })
    });
    match shown {
        Ok(output) => Outcome {
            output,
            result: Ok(()),
        },
        Err(error) => refused(read.name(), error).into(),
    }
}

/// A decision on a pending operation: the operation read, its review and
/// checks, then the decision on a second connection; its answer printed.
pub fn run_decide(flags: &RemoteDecide) -> Outcome {
    let conn = &flags.conn;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let decision = Decision {
        tenant: flags.tenant.clone(),
        operation: flags.operation.clone(),
        kind: match &flags.decide {
            Decide::Approve {
                request_digest,
                expected_revision,
            } => DecisionKind::Approve {
                request_digest: request_digest.clone(),
                expected_revision: *expected_revision,
            },
            Decide::Cancel => DecisionKind::Cancel,
            Decide::Reject => DecisionKind::Reject,
        },
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    match decide(&remote, &decision, &mut review, &mut |step| {
        progress(conn, step);
    }) {
        Ok(answer) => Outcome {
            output: shown(&answer, conn.json, "applied"),
            result: Ok(()),
        },
        Err(error) => decided(&flags.decide, error).into(),
    }
}

/// A trust source write: the credential files, then the `--body` file
/// (read and checked, its flags' members appended), then the instance read
/// and the write on one connection; its answer printed, applied or pending.
pub fn run_source_write(flags: &RemoteSourceWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let tenant = flags.tenant.clone();
    let built = match &flags.write {
        SourceWriteFlags::Create {
            body,
            acknowledge_widening,
        } => read_body(body).map_err(failure).and_then(|file| {
            SourceWrite::create(tenant, &file, *acknowledge_widening)
                .map_err(|error| body_failure(name, error))
        }),
        SourceWriteFlags::Update {
            source,
            body,
            expected_revision,
            acknowledge_widening,
        } => read_body(body).map_err(failure).and_then(|file| {
            SourceWrite::update(
                tenant,
                source.clone(),
                &file,
                *expected_revision,
                *acknowledge_widening,
            )
            .map_err(|error| body_failure(name, error))
        }),
        SourceWriteFlags::Disable {
            source,
            expected_revision,
        } => Ok(SourceWrite::disable(
            tenant,
            source.clone(),
            *expected_revision,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_source(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(source)) => Outcome {
            output: shown(&source, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => source_written(&flags.write, error).into(),
    }
}

/// The failure of a `--body` file whose contents the client refuses: exit
/// 1 for its syntax, 2 for a member a flag gives, 3 when it is too large
/// with the flags' members.
fn body_failure(name: &str, error: BodyError) -> Failure {
    let message = format!("{name}: {error}");
    match error {
        BodyError::Syntax(_) => Failure::Refused(message),
        BodyError::FlagMember(_) => Failure::Usage(message),
        // `BodyError::TooLarge`, and any kind the library adds: the file,
        // as a file over its limit is.
        _ => Failure::Io(message),
    }
}

/// A pending write's output (D3): `result: pending, not applied: ...`
/// first, then the operation's `operation_id`, `request_digest`,
/// `expected_revision` and `expires_at`; with `json`, one object of those
/// four and `"result":"pending"`. Never "applied" or "created".
fn pending(operation: &Object, json: bool) -> String {
    let members: Vec<(String, Value)> = operation
        .members()
        .iter()
        .filter_map(|(name, value)| {
            let name = match name.as_str() {
                "id" => "operation_id",
                "request_digest" | "expected_revision" | "expires_at" => name,
                _ => return None,
            };
            Some((name.to_owned(), value.clone()))
        })
        .collect();
    let mut out = String::new();
    if json {
        out.push('{');
        write_json_members(&mut out, &members);
        out.push_str(",\"result\":\"pending\"}\n");
    } else {
        out.push_str("result: pending, not applied: needs a distinct security_admin's approval\n");
        for (name, value) in &members {
            out.push_str(&format!("{name}: {}\n", value_text(value)));
        }
    }
    out
}

/// The first step of a reconcile that reads: a lost answer can leave the
/// request in flight, and each read is its own snapshot, so the reads wait
/// until it has settled. The write class's request deadline is the S7
/// listener's (90 s at its default bounds; the remote client proposal,
/// "Timeouts"), and `--idle-wait` the client's own wait for an answer.
/// The wait is a minimum, not proof: past the deadline the listener drops
/// the request, but a `COMMIT` the database already received is not
/// bounded by it (`service/src/admin_http/serve.rs`, the deadlines), so the
/// reads are repeated before a retry. A keyset version create's class has
/// its own deadline, 90 s at the default bounds too (`settled!("90 s")`).
macro_rules! settled {
    () => {
        settled!("90 s")
    };
    ($deadline:literal) => {
        concat!(
            "Reconcile first: wait until the request has settled, at least the write's request \
             deadline (",
            $deadline,
            " at the listener's default bounds, longer where they are raised) plus --idle-wait \
             after this command ended. That wait is a minimum, not proof: a COMMIT the database \
             already received can still complete after the deadline, so repeat the reads below \
             after a further wait, and run this command again only if both rounds agree. Then "
        )
    };
}

/// How a pending operation's plan is compared with the body: `plan` is a
/// JSON string holding the plan's JSON text, and its `proof_bounds` is
/// JSON text again where the body has an object (`{}` against `"{}"`), so
/// both are decoded and the body's members compared as JSON values. Each
/// body member is the plan's member of the same name
/// (`docs/proposals/second-approver-gated-writes.md`, "The plan"); the
/// plan adds `$adds`. The list is read with `--json`: its text output
/// escapes a character outside printable ASCII as `\u{fc}`, which is not
/// JSON, so only `--json`'s `plan` (`\u00fc`) decodes.
macro_rules! matched {
    ($adds:literal) => {
        concat!(
            "To match a plan, list with --json (the text output escapes other characters than \
             printable ASCII in a form that is not JSON), decode plan (a JSON string) into an \
             object, then its proof_bounds (JSON text again, where the body has an object), and \
             compare each member of this body with the plan's member of the same name as JSON \
             values, not as text (the plan adds ",
            $adds,
            "). "
        )
    };
}

/// Why a create's search by name settles nothing alone: an applied create
/// can be renamed before the reconcile (no proposal open, its name free
/// again), and the list shows no history, so the source is also looked
/// for by its values. An issuer is not unique (tenants and sources may
/// share one), so a match is reviewed, not assumed. (The text says "given
/// another name": the binary's sources may not name the file operation.)
macro_rules! other_name {
    () => {
        " An empty search by name is inconclusive: an applied create can since have been given \
         another name by an update (the list shows no history), so also look in that list for a \
         source with this body's kind, exact_issuer and audiences under another name: it may be \
         this create (an issuer is not unique): review it before writing."
    };
}

/// Why no search settles a create: one update can change both its name
/// and its audiences, so an applied create matches neither search, on every
/// round. What is left is a confirmation the command cannot give (the
/// client has no read of the history or the audit trail), then
/// [`unqueued!`]'s.
macro_rules! unconfirmed {
    () => {
        " Neither search is conclusive: an applied create that a later update changed in both \
         its name and its audiences matches neither, so get independent confirmation outside \
         this command (from the tenant's other operators and approvers) that no such source was \
         created."
    };
}

/// The last words of every acknowledged write's reconcile (a trust source
/// create or update, a keyset version create or enable; round 5 of the
/// exit-5 text): its reads cannot rule out a write still in flight. Each
/// read is its own snapshot and the settle wait is a minimum, so the
/// operations list and the object read can both precede a delayed
/// `COMMIT`; a pending proposal is listed only once committed, and until
/// approved it leaves no trace on the object (`$left`: a pending create
/// leaves no row, a pending update or enable the revision unchanged).
macro_rules! unqueued {
    ($left:literal) => {
        concat!(
            " Before running this command again, confirm that the original request has settled \
             and that it neither applied nor queued the write: these reads can each precede a \
             delayed commit, and a pending proposal appears in the operations list only after \
             its commit (",
            $left,
            "). If that cannot be established, do not run this command again."
        )
    };
}

/// What the open operations list prints of each operation, enough to
/// compare it with the write without `remote operations get`.
macro_rules! listed {
    () => {
        "list the tenant's open operations with remote operations list --tenant, every page \
         (follow next), which prints each operation's actor_id, expected_revision, expires_at \
         and plan: "
    };
}

/// What an equivalent pending proposal means: perhaps an earlier
/// acknowledged command's, so its origin is checked before it is relied on
/// or cancelled.
macro_rules! equivalent {
    () => {
        "is an equivalent proposal, perhaps of an earlier command: check its actor_id and \
         expires_at before you rely on it or cancel it, and do not run this command again while \
         it is pending. "
    };
}

/// What a source found by a create's name means.
macro_rules! found {
    () => {
        "A source of that name with the values of this body means a create committed: do not \
         run it again; with other values, another write made it: review before writing."
    };
}

/// What to run, after a trust source write's exit 5, before it is run
/// again ("Reconcile first"): never run by the command itself. Without
/// `--acknowledge-widening` the service refuses every create before it
/// writes anything (`widening_not_acknowledged`) and leaves no update
/// pending (it applies a disable-only one and refuses any other), so a
/// create without the flag created nothing when no 2xx status was received
/// for it (one that was is [`SOURCE_CONTRADICTED`]'s, and a 202 to an
/// update without the flag or to a disable [`SOURCE_PENDING`]'s), and only
/// a write with the flag can have left a pending operation, and even then
/// an equivalent one may be an earlier command's.
const fn reconcile(write: &SourceWriteFlags) -> &'static str {
    match write {
        SourceWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every trust source create before \
             it writes anything, so nothing was created by this command and no operation is \
             pending from it. If the create is intended, review it, then run it with \
             --acknowledge-widening."
        }
        SourceWriteFlags::Create { .. } => concat!(
            settled!(),
            listed!(),
            "a pending trust_source_create whose plan holds the values of this body ",
            equivalent!(),
            matched!("id, tenant_id, cluster_id and requester_credential_id"),
            "Then find the source by its name in remote trust-sources list --tenant, every \
             page. ",
            found!(),
            other_name!(),
            unconfirmed!(),
            unqueued!("a pending create leaves no source")
        ),
        SourceWriteFlags::Update {
            acknowledge_widening: false,
            ..
        } => concat!(
            settled!(),
            "read the source with remote trust-sources get (the same --tenant and --source). \
             Without --acknowledge-widening the service applies only a disable-only update, \
             refuses any other and leaves none pending, so no pending operation is from this \
             command. Its revision still --expected-revision means the update was not applied \
             and may be run again; past it with the values sent, it committed: do not run it \
             again; past it with other values, another write intervened: review before writing."
        ),
        SourceWriteFlags::Update { .. } => concat!(
            settled!(),
            listed!(),
            "a pending trust_source_update whose expected_revision is --expected-revision and \
             whose plan holds --source (as source_id) and the values of this body ",
            equivalent!(),
            matched!("source_id, changed and requester_credential_id"),
            "Then read the source with remote trust-sources get (the same --tenant and \
             --source): its revision still --expected-revision with no equivalent proposal \
             means the update had not applied when read; past it with the values sent, it \
             committed: do not run it again; past it with other values, another write \
             intervened: review before writing.",
            unqueued!("a pending update leaves the revision unchanged")
        ),
        SourceWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the source with remote trust-sources get (the same --tenant and --source): \
             its revision still --expected-revision means the disable was not applied and may \
             be run again; past it and disabled, the source is disabled (by this disable or by \
             another write): do not run it again; past it and not disabled, another write \
             intervened: review before writing. A disable is never gated: no pending operation \
             is from it."
        ),
    }
}

/// The failure of a trust source write: exit 1 for a refusal, with the
/// hint of a `widening_not_acknowledged` (a create or an update sent
/// without `--acknowledge-widening`), a `stale_revision` or (a create)
/// a `conflict`; exit 5 when it was sent and its outcome is unknown, with
/// the reads that reconcile it (a status the service never answers to a
/// write sent without `--acknowledge-widening`, which contradicts it, with
/// [`SOURCE_CONTRADICTED`] for any 2xx to a create,
/// [`SOURCE_ENABLE_CONTRADICTED`] for any 2xx to an update to `enabled`
/// and [`SOURCE_PENDING`] for the 202 to another update; and the 202 to a
/// disable, which takes no flag, with [`SOURCE_DISABLE_PENDING`]); else 6.
fn source_written(write: &SourceWriteFlags, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::Unacknowledged) => {
            let text = if matches!(write, SourceWriteFlags::Update { .. }) {
                SOURCE_ENABLE_CONTRADICTED
            } else {
                SOURCE_CONTRADICTED
            };
            return Failure::Unknown(message).with_line(text);
        }
        RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending) => {
            return Failure::Unknown(message).with_line(SOURCE_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(SOURCE_DISABLE_PENDING);
        }
        _ => {}
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(reconcile(write));
    }
    let create = matches!(write, SourceWriteFlags::Create { .. });
    let disable = matches!(write, SourceWriteFlags::Disable { .. });
    // The widening hint repeats with the flag: never once it was given.
    let acknowledged = matches!(
        write,
        SourceWriteFlags::Create {
            acknowledge_widening: true,
            ..
        } | SourceWriteFlags::Update {
            acknowledge_widening: true,
            ..
        }
    );
    // The `!disable && !acknowledged` and `!create` guards are kept as
    // defence, though no answer the service gives reaches them (so no test
    // drives them): it answers no `widening_not_acknowledged` to a disable
    // or to a write with the flag, and no `stale_revision` to a create.
    match error {
        RemoteError::Refused("widening_not_acknowledged") if !disable && !acknowledged => {
            Failure::Refused(message).with_line(
                "this write widens access: review it, then repeat with --acknowledge-widening",
            )
        }
        RemoteError::Refused("stale_revision") if !create => Failure::Refused(message).with_line(
            "if an earlier attempt of this write may have committed, read the object and compare \
             its revision and values before writing again (remote trust-sources get)",
        ),
        RemoteError::Refused("conflict") if create => Failure::Refused(message).with_line(
            "if an earlier create may have committed, find it by its natural key (its name, in \
             remote trust-sources list --tenant)",
        ),
        _ => refused(name, error),
    }
}

/// A keyset version write: the credential files, then (a create) the
/// `--body` file, read and checked, the acknowledgement appended for its
/// flag; then the instance read and the write on one connection; its
/// answer printed as a trust source write's.
pub fn run_keyset_write(flags: &RemoteKeysetWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let (tenant, keyset) = (flags.tenant.clone(), flags.keyset.clone());
    let write = match &flags.write {
        KeysetWriteFlags::Create {
            body,
            acknowledge_widening,
        } => match read_keyset_body(body).map_err(failure).and_then(|file| {
            KeysetWrite::create(tenant, keyset, &file, *acknowledge_widening)
                .map_err(|error| body_failure(name, error))
        }) {
            Ok(write) => write,
            Err(failure) => return failure.into(),
        },
        KeysetWriteFlags::Enable {
            version,
            expected_revision,
            acknowledge_widening,
        } => KeysetWrite::enable(
            tenant,
            keyset,
            version.clone(),
            *expected_revision,
            *acknowledge_widening,
        ),
        KeysetWriteFlags::Disable {
            version,
            expected_revision,
        } => KeysetWrite::disable(tenant, keyset, version.clone(), *expected_revision),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_keyset(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(version)) => Outcome {
            output: shown(&version, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => keyset_written(&flags.write, error).into(),
    }
}

/// How an acknowledged keyset version create is looked for among its
/// keyset's versions, and why no search settles it. A version has no
/// natural key, and the client cannot compute its fingerprint (the
/// server's, of the keys it projects), so a lost answer is matched by the
/// body's window (`effective_at`, `expires_at`) only: its status may have
/// changed since (a later enable or disable). Two creates can share a
/// window, a create can still commit after the reads (the settle wait is a
/// minimum), and the service has no idempotency key, so a repeated create
/// makes another version: what is left is a confirmation the command
/// cannot give (the client has no read of the history or the audit
/// trail), then [`unqueued!`]'s.
macro_rules! version_searched {
    () => {
        "find the version in remote keyset-versions list (the same --tenant and --keyset), \
         every page: a version has no natural key and the client cannot compute its \
         fingerprint, so a lost answer is matched on this body's window (effective_at and \
         expires_at) only, not on its status, which a later enable or disable may have \
         changed since. Neither search is conclusive: a version of this window may be another \
         write's (two creates can share a window), and an empty search does not show that no \
         create commits later, so get independent confirmation outside this command (from the \
         tenant's other operators and approvers) that no such version was created. The \
         service has no idempotency key: running this create again makes another version \
         even if this one was created."
    };
}

/// How a pending operation's plan is read before it is compared: the list
/// is read with `--json` (its text output escapes a character outside
/// printable ASCII as `\u{fc}`, which is not JSON), then `plan` decoded.
macro_rules! decoded {
    () => {
        "To match a plan, list with --json (the text output escapes other characters than \
         printable ASCII in a form that is not JSON), decode plan (a JSON string) into an \
         object"
    };
}

/// What `remote keyset-versions get` settles after an enable's or a
/// disable's exit 5, `$status` the status written; `$still` what the
/// revision unchanged means (by default, for a write that leaves nothing
/// pending, that it may be run again).
macro_rules! version_read {
    ($status:literal) => {
        version_read!(
            $status,
            "means the write was not applied and may be run again"
        )
    };
    ($status:literal, $still:literal) => {
        concat!(
            "read the version with remote keyset-versions get (the same --tenant, --keyset and \
             --version): its revision still --expected-revision ",
            $still,
            "; past it and ",
            $status,
            ", the version is ",
            $status,
            " (by this write or by another): do not run it again; past it and not ",
            $status,
            ", another write intervened: review before writing."
        )
    };
}

/// The hint of a write whose response had a status the service never
/// answers to it (whole, or failed after its status line): `$why` says
/// why, `$read` what to read of the written object (by default, the
/// keyset's versions), `$scope` whose open operations are listed (by
/// default the tenant's, with `--tenant`; the instance's without it). The
/// answer contradicts the service, so the outcome is unknown; unlike
/// [`keyset_reconcile`]'s and [`reconcile`]'s, this hint does not say the
/// write did nothing, nor that it queued nothing, and it advises no retry
/// before the reads.
macro_rules! contradicted {
    ($why:literal) => {
        contradicted!(
            $why,
            "the keyset's versions with remote keyset-versions list (the same --tenant and \
             --keyset, every page)"
        )
    };
    ($why:literal, $read:literal) => {
        contradicted!($why, $read, "tenant's", " --tenant")
    };
    ($why:literal, $read:literal, $scope:literal, $flag:literal) => {
        concat!(
            "Reconcile first: the service answered ",
            $why,
            ", so its outcome is unknown. Do not run this command again now: read ",
            $read,
            " and the ",
            $scope,
            " open operations with remote operations list",
            $flag,
            " --json (every page), and get independent confirmation outside this command (from \
             the ",
            $scope,
            " other operators and approvers) of what was applied or queued before any retry."
        )
    };
}

/// [`contradicted!`] for a create or an enable sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]).
const CONTRADICTED: &str = contradicted!(
    "this write, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged keyset version create and enable)"
);

/// [`contradicted!`] for the 202 (pending) status to a keyset version
/// disable, which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const DISABLE_PENDING: &str = contradicted!(
    "this disable with a pending (202) status, which it never does (it applies every keyset \
     version disable at once)"
);

/// [`contradicted!`] for a trust source create sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]).
const SOURCE_CONTRADICTED: &str = contradicted!(
    "this create, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged trust source create)",
    "the tenant's sources with remote trust-sources list --tenant (every page, for this \
     body's name)"
);

/// [`contradicted!`] for a trust source update to the status `enabled`
/// sent without `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]):
/// the service takes every such update for a widening.
const SOURCE_ENABLE_CONTRADICTED: &str = contradicted!(
    "this update to the status enabled, sent without --acknowledge-widening, with a 2xx \
     (success) status, which it never does (it refuses every unacknowledged trust source update \
     to enabled)",
    "the source with remote trust-sources get (the same --tenant and --source)"
);

/// [`contradicted!`] for the 202 (pending) status to a trust source update
/// sent without `--acknowledge-widening`
/// ([`ReadFailure::UnacknowledgedPending`]).
const SOURCE_PENDING: &str = contradicted!(
    "this write, sent without --acknowledge-widening, with a pending (202) status, which it \
     never does (it applies a disable and a disable-only update at once and refuses any other \
     unacknowledged update)",
    "the source with remote trust-sources get (the same --tenant and --source)"
);

/// [`contradicted!`] for the 202 (pending) status to a trust source
/// disable, which takes no flag and which the service applies at once and
/// never queues ([`ReadFailure::NeverPending`]).
const SOURCE_DISABLE_PENDING: &str = contradicted!(
    "this disable with a pending (202) status, which it never does (it applies every trust \
     source disable at once)",
    "the source with remote trust-sources get (the same --tenant and --source)"
);

/// [`contradicted!`] for a create whose body lacks a member the service
/// requires, or holds one in a form it refuses, or a window it refuses
/// ([`ReadFailure::Unaccepted`]).
const UNACCEPTED: &str = contradicted!(
    "this create with a 2xx (success) status, but its body lacks a status, effective_at or \
     expires_at in the form the service takes, or a window it refuses (it answers such a body \
     400 invalid_request)"
);

/// What to run, after a keyset version write's exit 5, before it is run
/// again ("Reconcile first"), as [`reconcile`] for a trust source write.
/// The service refuses every create and every enable without
/// `--acknowledge-widening` (its gate, `service/src/trust/keyset.rs`)
/// before it writes anything, so a create or an enable without the flag
/// did nothing when no 2xx status was received for it (one that was is
/// [`CONTRADICTED`]'s), and only a write with the flag can have left a
/// pending operation.
const fn keyset_reconcile(write: &KeysetWriteFlags) -> &'static str {
    match write {
        KeysetWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every keyset version create \
             before it writes anything, so nothing was created by this command and no \
             operation is pending from it. If the create is intended, review it, then run it \
             with --acknowledge-widening."
        }
        KeysetWriteFlags::Create { .. } => concat!(
            settled!("90 s"),
            listed!(),
            "a pending trust_keyset_version_create whose plan holds --keyset (as keyset_id) and \
             the values of this body ",
            equivalent!(),
            decoded!(),
            ", then its public_jwks and provenance (JSON text again, where the body has \
             objects), and compare as JSON values, not as text: this body's effective_at and \
             expires_at with the plan's effective_at_us and expires_at_us, its status and \
             provenance with the plan's members of the same name, its public_jwks with the \
             plan's, which is the server's projection of it (its keys sorted by kid, each with \
             only its alg, crv, e, n, x, y, kid and kty) (the plan adds version_id, keyset_id, \
             fingerprint, allowed_algorithms and requester_credential_id). Then ",
            version_searched!(),
            unqueued!("a pending create leaves no version")
        ),
        KeysetWriteFlags::Enable {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every keyset version enable \
             before it writes anything, so nothing was enabled by this command and no \
             operation is pending from it. If the enable is intended, review it, then run it \
             with --acknowledge-widening."
        }
        KeysetWriteFlags::Enable { .. } => concat!(
            settled!(),
            listed!(),
            "a pending trust_keyset_version_enable whose expected_revision is \
             --expected-revision and whose plan holds --version (as version_id) and --keyset \
             (as keyset_id) ",
            equivalent!(),
            decoded!(),
            " and compare its version_id and keyset_id with --version and --keyset (the plan \
             adds fingerprint and requester_credential_id). Then ",
            version_read!(
                "enabled",
                "with no equivalent proposal means the enable had not applied when read"
            ),
            unqueued!("a pending enable leaves the revision unchanged")
        ),
        KeysetWriteFlags::Disable { .. } => concat!(
            settled!(),
            version_read!("disabled"),
            " A disable is never gated: no pending operation is from it."
        ),
    }
}

/// The failure of a keyset version write, as [`source_written`]'s: exit 1
/// for a refusal, with the hint of a `widening_not_acknowledged` (a create,
/// an enable, sent without `--acknowledge-widening`), a `stale_revision`
/// (an enable, a disable) or a `conflict`
/// (a create); exit 5 when it was sent and its outcome is unknown, with
/// the reads that reconcile it (a 2xx status, whole or failed after its
/// status line, to a write the service refuses, which contradicts it,
/// with [`CONTRADICTED`] for an unacknowledged create or enable and
/// [`UNACCEPTED`] for a create of an incomplete body); else 6.
fn keyset_written(write: &KeysetWriteFlags, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::Unacknowledged) => {
            return Failure::Unknown(message).with_line(CONTRADICTED);
        }
        RemoteError::WriteFailed(ReadFailure::Unaccepted) => {
            return Failure::Unknown(message).with_line(UNACCEPTED);
        }
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(DISABLE_PENDING);
        }
        _ => {}
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(keyset_reconcile(write));
    }
    let create = matches!(write, KeysetWriteFlags::Create { .. });
    let disable = matches!(write, KeysetWriteFlags::Disable { .. });
    // The widening hint repeats with the flag: never once it was given.
    let acknowledged = matches!(
        write,
        KeysetWriteFlags::Create {
            acknowledge_widening: true,
            ..
        } | KeysetWriteFlags::Enable {
            acknowledge_widening: true,
            ..
        }
    );
    // The `!disable && !acknowledged` and `!create` guards are kept as
    // defence, though no answer the service gives reaches them (so no test
    // drives them): it answers no `widening_not_acknowledged` to a disable
    // or to a write with the flag, and no `stale_revision` to a create.
    match error {
        RemoteError::Refused("widening_not_acknowledged") if !disable && !acknowledged => {
            Failure::Refused(message).with_line(
                "this write widens access: review it, then repeat with --acknowledge-widening",
            )
        }
        RemoteError::Refused("stale_revision") if !create => Failure::Refused(message).with_line(
            "if an earlier attempt of this write may have committed, read the object and compare \
             its revision and values before writing again (remote keyset-versions get)",
        ),
        RemoteError::Refused("conflict") if create => Failure::Refused(message).with_line(
            "if an earlier create may have committed, find it by its window (its effective_at \
             and expires_at, in remote keyset-versions list --tenant --keyset)",
        ),
        _ => refused(name, error),
    }
}

/// The instance security policy's toggle: the credential files, then the
/// instance read and the write on one connection; its answer printed as a
/// keyset version write's, the applied policy as `get` prints it.
pub fn run_policy_write(flags: &RemotePolicyWrite) -> Outcome {
    let conn = &flags.conn;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let write = PolicyWrite::update(
        flags.widening_second_approver,
        flags.expected_revision,
        flags.acknowledge_widening,
    );
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        RemotePolicyWrite::NAME,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_policy(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(policy)) => Outcome {
            output: shown(&policy, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => policy_written(&write, error).into(),
    }
}

/// [`contradicted!`] for the toggle to `false` sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]): the
/// instance's operations, listed without `--tenant`.
const POLICY_CONTRADICTED: &str = contradicted!(
    "this toggle to false, sent without --acknowledge-widening, with a 2xx (success) status, \
     which it never does (it refuses every unacknowledged toggle to false)",
    "the policy with remote instance-security-policy get",
    "instance's",
    ""
);

/// What to run, after the toggle's exit 5, before it is run again
/// ("Reconcile first"), as [`keyset_reconcile`] for a keyset version
/// write. The service refuses the toggle to `false` without
/// `--acknowledge-widening` before it writes anything
/// (`service/src/operation/toggle.rs`), so such a toggle did nothing when no
/// 2xx status was received for it (one that was is
/// [`POLICY_CONTRADICTED`]'s). Any other toggle can have applied or left a
/// pending operation: the policy and the instance's open operations are
/// read. The toggle has no idempotency key, and one to the value the policy
/// holds still raises its revision, so a higher revision proves nothing of
/// this request.
const fn policy_reconcile(write: &PolicyWrite) -> &'static str {
    if write.is_unacknowledged() {
        return "Without --acknowledge-widening the service refuses every toggle of \
                widening_second_approver to false before it writes anything, so nothing was \
                changed by this command and no operation is pending from it. If the toggle is \
                intended, review it, then run it with --acknowledge-widening.";
    }
    concat!(
        settled!(),
        "read the policy with remote instance-security-policy get and compare its revision and \
         widening_second_approver with --expected-revision and --widening-second-approver; and \
         list the instance's open operations with remote operations list --json (without \
         --tenant), every page (follow next), which prints each operation's actor_id, \
         expected_revision, expires_at and plan: a pending instance_security_policy_update \
         whose expected_revision is --expected-revision and whose plan holds \
         --widening-second-approver (as widening_second_approver) ",
        equivalent!(),
        decoded!(),
        " and compare its widening_second_approver with --widening-second-approver (the plan \
         adds requester_credential_id). The toggle has no idempotency key, and one to the value \
         the policy already holds still raises its revision by one, so a revision past \
         --expected-revision does not prove that this request applied. Its revision still \
         --expected-revision with no equivalent proposal means the toggle had not applied when \
         read; past it with the value sent, the value is set (by this toggle or by another \
         write): do not run it again; past it with the other value, another write intervened: \
         review before writing.",
        unqueued!("a pending toggle leaves the revision unchanged")
    )
}

/// The failure of the toggle, as [`keyset_written`]'s: exit 1 for a
/// refusal, with the hint of a `widening_not_acknowledged` (the toggle to
/// `false` sent without `--acknowledge-widening` only: the toggle to `true`
/// needs no acknowledgement, and the flag given is not repeated) or a
/// `stale_revision`; exit 5 when it was sent and its outcome is unknown,
/// with the reads that reconcile it ([`POLICY_CONTRADICTED`] for a 2xx to
/// the unacknowledged toggle to `false`); else 6.
fn policy_written(write: &PolicyWrite, error: RemoteError) -> Failure {
    let name = RemotePolicyWrite::NAME;
    let message = format!("{name}: {error}");
    if error == RemoteError::WriteFailed(ReadFailure::Unacknowledged) {
        return Failure::Unknown(message).with_line(POLICY_CONTRADICTED);
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(policy_reconcile(write));
    }
    // The `is_unacknowledged` guard is kept as defence, though no answer
    // the service gives reaches it (so no test drives it): it answers no
    // `widening_not_acknowledged` to the toggle to `true` or to one with
    // the flag.
    match error {
        RemoteError::Refused("widening_not_acknowledged") if write.is_unacknowledged() => {
            Failure::Refused(message).with_line(
                "this write widens access: review it, then repeat with --acknowledge-widening",
            )
        }
        RemoteError::Refused("stale_revision") => Failure::Refused(message).with_line(
            "if an earlier attempt of this write may have committed, read the policy and compare \
             its revision and widening_second_approver before writing again (remote \
             instance-security-policy get)",
        ),
        _ => refused(name, error),
    }
}

/// An egress allowlist write: its body built from the flags first (a
/// create's over 64 KiB is exit 3 before any file is read), then the
/// credential files, then the instance read and the write on one
/// connection; its answer printed as a keyset version write's, the applied
/// entry as `get` prints it.
pub fn run_egress_write(flags: &RemoteEgressWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let write = match &flags.write {
        EgressWriteFlags::Create {
            purpose,
            exact_destination,
            enabled,
            acknowledge_widening,
        } => {
            match EgressWrite::create(*purpose, exact_destination, *enabled, *acknowledge_widening)
            {
                Ok(write) => write,
                Err(error) => return Failure::Io(format!("{name}: {error}")).into(),
            }
        }
        EgressWriteFlags::Enable {
            entry,
            expected_revision,
            acknowledge_widening,
        } => EgressWrite::enable(entry.clone(), *expected_revision, *acknowledge_widening),
        EgressWriteFlags::Disable {
            entry,
            expected_revision,
        } => EgressWrite::disable(entry.clone(), *expected_revision),
    };
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_egress(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(entry)) => Outcome {
            output: shown(&entry, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => egress_written(&flags.write, error).into(),
    }
}

/// [`contradicted!`] for an egress allowlist create or enable sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]): the
/// instance's allowlist and operations, listed without `--tenant`. A
/// complete 2xx answer to such a create whose destination the column
/// cannot hold has the message of an answer not of the route's shape
/// ([`ReadFailure::Shape`]) and this text after it; one cut after its
/// status line is [`ReadFailure::Unacknowledged`], as any.
const EGRESS_CONTRADICTED: &str = contradicted!(
    "this write, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged egress allowlist create and enable)",
    "the egress allowlist with remote egress-allowlist list (every page)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to an egress allowlist
/// disable, which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const EGRESS_DISABLE_PENDING: &str = contradicted!(
    "this disable with a pending (202) status, which it never does (it applies every egress \
     allowlist disable at once)",
    "the entry with remote egress-allowlist get (the same --entry)",
    "instance's",
    ""
);

/// The instance's open operations, listed as [`listed!`] lists a tenant's.
macro_rules! instance_listed {
    () => {
        "list the instance's open operations with remote operations list --json (without \
         --tenant), every page (follow next), which prints each operation's actor_id, \
         expected_revision, expires_at and plan: "
    };
}

/// What `remote egress-allowlist get` settles after an enable's or a
/// disable's exit 5, as [`version_read!`] for a keyset version.
macro_rules! entry_read {
    ($status:literal) => {
        entry_read!(
            $status,
            "means the write was not applied and may be run again"
        )
    };
    ($status:literal, $still:literal) => {
        concat!(
            "read the entry with remote egress-allowlist get (the same --entry): its revision \
             still --expected-revision ",
            $still,
            "; past it and ",
            $status,
            ", the entry is ",
            $status,
            " (by this write or by another): do not run it again; past it and not ",
            $status,
            ", another write intervened: review before writing."
        )
    };
}

/// What to run, after an egress allowlist write's exit 5, before it is run
/// again ("Reconcile first"), as [`keyset_reconcile`]. The service refuses
/// every create (a disabled one too) and every enable without
/// `--acknowledge-widening` before it reads or writes an entry
/// (`service/src/admin/egress.rs`, its `widening_mode`), so such a write
/// did nothing when no 2xx status was received for it (one that was is
/// [`EGRESS_CONTRADICTED`]'s, whole or cut, and so is a complete 2xx to a
/// create of a destination the column cannot hold, whose message is the
/// route's shape's). An entry's `purpose` and
/// `exact_destination` are unique together, but the service has no
/// idempotency key and queues a pending create before it reads the pair:
/// a repeat applied at once is refused (`conflict`), and a repeat with the
/// gate on (a second approver, not single-actor) queues another open
/// operation (202), even when the entry exists, whose approve is then
/// refused (`not_approvable`). No text names the destination: the flags
/// are named, never their values.
const fn egress_reconcile(write: &EgressWriteFlags) -> &'static str {
    match write {
        EgressWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every egress allowlist create \
             before it writes anything, so nothing was created by this command and no \
             operation is pending from it. If the create is intended, review it, then run it \
             with --acknowledge-widening."
        }
        EgressWriteFlags::Create { .. } => concat!(
            settled!(),
            instance_listed!(),
            "a pending egress_allowlist_entry_create whose plan holds --purpose, \
             --exact-destination and --status ",
            equivalent!(),
            decoded!(),
            " and compare its purpose, exact_destination and status with the flags (the plan \
             adds entry_id and requester_credential_id). Then find the entry by its purpose and \
             exact_destination in remote egress-allowlist list --json, every page (compare the \
             decoded strings, not the text output): the pair is unique, so such an entry means a \
             create committed (this one or another write's; its status may have changed since): \
             do not run it again. The service has no idempotency key: a repeated create may be \
             refused (conflict) or queue another open operation (202), even when the entry \
             exists, so find the entry and the open operations first and do not run it again \
             until the first create's outcome is established.",
            unqueued!("a pending create leaves no entry")
        ),
        EgressWriteFlags::Enable {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every egress allowlist enable \
             before it writes anything, so nothing was enabled by this command and no \
             operation is pending from it. If the enable is intended, review it, then run it \
             with --acknowledge-widening."
        }
        EgressWriteFlags::Enable { .. } => concat!(
            settled!(),
            instance_listed!(),
            "a pending egress_allowlist_entry_enable whose expected_revision is \
             --expected-revision and whose plan holds --entry (as entry_id) ",
            equivalent!(),
            decoded!(),
            " and compare its entry_id with --entry (the plan adds purpose, exact_destination, \
             status and requester_credential_id). Then ",
            entry_read!(
                "enabled",
                "with no equivalent proposal means the enable had not applied when read"
            ),
            unqueued!("a pending enable leaves the revision unchanged")
        ),
        EgressWriteFlags::Disable { .. } => concat!(
            settled!(),
            entry_read!("disabled"),
            " A disable is never gated: no pending operation is from it."
        ),
    }
}

/// The failure of an egress allowlist write, as [`keyset_written`]'s: exit
/// 1 for a refusal, with the hint of a `widening_not_acknowledged` (a
/// create or an enable sent without `--acknowledge-widening`), a
/// `stale_revision` (an enable, a disable) or a `conflict` (a create: its
/// purpose and destination, never printed, are another entry's); exit 5
/// when it was sent and its outcome is unknown, with the reads that
/// reconcile it ([`EGRESS_CONTRADICTED`] for a 2xx to an unacknowledged
/// create or enable, the route's shape's message included,
/// [`EGRESS_DISABLE_PENDING`] for a 202 to a disable); else 6.
fn egress_written(write: &EgressWriteFlags, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::Unacknowledged) => {
            return Failure::Unknown(message).with_line(EGRESS_CONTRADICTED);
        }
        // A complete 2xx to an unacknowledged create of a destination the
        // column cannot hold: the route's shape's message, the same reads.
        RemoteError::WriteFailed(ReadFailure::Shape)
            if matches!(
                write,
                EgressWriteFlags::Create {
                    acknowledge_widening: false,
                    ..
                }
            ) =>
        {
            return Failure::Unknown(message).with_line(EGRESS_CONTRADICTED);
        }
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(EGRESS_DISABLE_PENDING);
        }
        _ => {}
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(egress_reconcile(write));
    }
    let create = matches!(write, EgressWriteFlags::Create { .. });
    // The widening hint repeats with the flag: never once it was given, and
    // never to a disable.
    let unacknowledged = matches!(
        write,
        EgressWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } | EgressWriteFlags::Enable {
            acknowledge_widening: false,
            ..
        }
    );
    // The `unacknowledged` and `!create` guards are kept as defence, though
    // no answer the service gives reaches them (so no test drives them): it
    // answers no `widening_not_acknowledged` to a disable or to a write
    // with the flag, and no `stale_revision` to a create.
    match error {
        RemoteError::Refused("widening_not_acknowledged") if unacknowledged => Failure::Refused(
            message,
        )
        .with_line("this write widens access: review it, then repeat with --acknowledge-widening"),
        RemoteError::Refused("stale_revision") if !create => Failure::Refused(message).with_line(
            "if an earlier attempt of this write may have committed, read the entry and compare \
             its revision and status before writing again (remote egress-allowlist get)",
        ),
        RemoteError::Refused("conflict") if create => Failure::Refused(message).with_line(
            "if an earlier create may have committed, find it by its purpose and \
             exact_destination (remote egress-allowlist list)",
        ),
        _ => refused(name, error),
    }
}

/// A role binding write: the credential files, then the instance read and
/// the write on one connection; its answer printed as an egress allowlist
/// write's, the applied binding as `get` prints it.
pub fn run_role_write(flags: &RemoteRoleWrite) -> Outcome {
    let conn = &flags.conn;
    let write = match &flags.write {
        RoleWriteFlags::Create {
            operator,
            role,
            tenant,
            acknowledge_widening,
        } => RoleWrite::create(
            operator.clone(),
            *role,
            tenant.clone(),
            *acknowledge_widening,
        ),
        RoleWriteFlags::Enable {
            binding,
            expected_revision,
            acknowledge_widening,
        } => RoleWrite::enable(binding.clone(), *expected_revision, *acknowledge_widening),
        RoleWriteFlags::Disable {
            binding,
            expected_revision,
        } => RoleWrite::disable(binding.clone(), *expected_revision),
    };
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        flags.write.name(),
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_role(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(binding)) => Outcome {
            output: shown(&binding, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => role_written(&flags.write, error).into(),
    }
}

/// [`contradicted!`] for a role binding create or enable sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]): the role
/// bindings and the instance's operations, listed without `--tenant`.
const ROLE_CONTRADICTED: &str = contradicted!(
    "this write, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged role binding create and enable)",
    "the role bindings with remote operator-roles list (every page)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to a role binding
/// disable, which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const ROLE_DISABLE_PENDING: &str = contradicted!(
    "this disable with a pending (202) status, which it never does (it applies every role \
     binding disable at once)",
    "the binding with remote operator-roles get (the same --binding)",
    "instance's",
    ""
);

/// What `remote operator-roles get` settles after an enable's or a
/// disable's exit 5, as [`entry_read!`] for an egress allowlist entry.
macro_rules! binding_read {
    ($status:literal, $still:literal) => {
        concat!(
            "read the binding with remote operator-roles get (the same --binding): its revision \
             still --expected-revision ",
            $still,
            "; past it and ",
            $status,
            ", the binding is ",
            $status,
            " (by this write or by another): do not run it again; past it and not ",
            $status,
            ", another write intervened: review before writing."
        )
    };
}

/// What to run, after a role binding write's exit 5, before it is run
/// again ("Reconcile first"), as [`egress_reconcile`]. The service refuses
/// every create and every enable without `--acknowledge-widening` before
/// it reads or writes a row (`service/src/admin/operator.rs`, its
/// `widening_mode`), so such a write did nothing when no 2xx status was
/// received for it (one that was is [`ROLE_CONTRADICTED`]'s). A binding's
/// operator, role and scope are unique together, but the service has no
/// idempotency key and queues a pending create without reading the
/// bindings (`create_role_binding`: the scope alone is checked): a repeat
/// applied at once is refused (`conflict`), and a repeat with the gate on
/// (a second approver, not single-actor) queues another open operation
/// (202), even when the binding exists, whose approve is then refused
/// (`not_approvable`). A repeated enable is checked against the stored
/// revision: after an applied one it is refused (`stale_revision`), after
/// a pending one (the revision unchanged) it queues another operation, so
/// its reconcile lists the open operations before it reads the binding. A
/// disable is never gated, and a
/// repeat of an applied one is refused (`stale_revision`): the binding's
/// read settles it.
const fn role_reconcile(write: &RoleWriteFlags) -> &'static str {
    match write {
        RoleWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every role binding create before \
             it writes anything, so nothing was created by this command and no operation is \
             pending from it. If the create is intended, review it, then run it with \
             --acknowledge-widening."
        }
        RoleWriteFlags::Create { .. } => concat!(
            settled!(),
            instance_listed!(),
            "a pending operator_role_binding_create whose plan holds --operator (as admin_id), \
             --role (as role) and --tenant (as tenant_id, null without --tenant) ",
            equivalent!(),
            decoded!(),
            " and compare its admin_id, role and tenant_id with the flags (the plan adds \
             binding_id and requester_credential_id). Then find the binding by its operator, role \
             and scope in remote operator-roles list --json, every page (admin_id, role and \
             tenant_id, null for the instance's scope): the three are unique together, so such a \
             binding means a create committed (this one or another write's; its status may have \
             changed since): do not run it again. A create has no idempotency key: a repeated \
             create may be refused (conflict) or queue another open operation (202), even when \
             the binding exists, so find the binding and the open operations first and do not run \
             it again until the first create's outcome is established. With neither, get \
             independent confirmation outside this command (from the instance's other operators \
             and approvers) that no such binding was created.",
            unqueued!("a pending create leaves no binding")
        ),
        RoleWriteFlags::Enable {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every role binding enable before \
             it writes anything, so nothing was enabled by this command and no operation is \
             pending from it. If the enable is intended, review it, then run it with \
             --acknowledge-widening."
        }
        RoleWriteFlags::Enable { .. } => concat!(
            settled!(),
            instance_listed!(),
            "a pending operator_role_binding_enable whose expected_revision is \
             --expected-revision and whose plan holds --binding (as binding_id) ",
            equivalent!(),
            decoded!(),
            " and compare its binding_id with --binding (the plan adds admin_id, role, tenant_id \
             and requester_credential_id). Then ",
            binding_read!(
                "enabled",
                "with no equivalent proposal means the enable had not applied when read"
            ),
            unqueued!("a pending enable leaves the revision unchanged")
        ),
        RoleWriteFlags::Disable { .. } => concat!(
            settled!(),
            binding_read!(
                "disabled",
                "means the write was not applied and may be run again"
            ),
            " A disable is never gated: no pending operation is from it, and a repeat of an \
             applied disable is refused (stale_revision), so this read is enough."
        ),
    }
}

/// The failure of a role binding write, as [`egress_written`]'s: exit 1
/// for a refusal, with the hint of a `widening_not_acknowledged` (a create
/// or an enable sent without `--acknowledge-widening`), a `stale_revision`
/// (an enable, a disable) or a `conflict` (a create: its operator, role and
/// scope are bound already; a disable: it would leave no active instance
/// `security_admin`); exit 5 when it was sent and its outcome is unknown,
/// with the reads that reconcile it ([`ROLE_CONTRADICTED`],
/// [`ROLE_DISABLE_PENDING`]); else 6. No hint repeats an ID.
fn role_written(write: &RoleWriteFlags, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::Unacknowledged) => {
            return Failure::Unknown(message).with_line(ROLE_CONTRADICTED);
        }
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(ROLE_DISABLE_PENDING);
        }
        _ => {}
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(role_reconcile(write));
    }
    // The widening hint repeats with the flag: never once it was given, and
    // never to a disable.
    let unacknowledged = matches!(
        write,
        RoleWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } | RoleWriteFlags::Enable {
            acknowledge_widening: false,
            ..
        }
    );
    // The `unacknowledged` guard and the restrictions of the conflict and
    // stale arms by kind are kept as defence, though no answer the service
    // gives tells some of them apart (so no test drives those): it answers
    // no `widening_not_acknowledged` to a disable or to a write with the
    // flag, no `conflict` to an enable and no `stale_revision` to a create.
    // The create restriction of the first conflict arm also keeps a
    // disable's `conflict` (no active admin left) from the duplicate hint.
    let hint = match (write, &error) {
        (_, RemoteError::Refused("widening_not_acknowledged")) if unacknowledged => {
            "this write widens access: review it, then repeat with --acknowledge-widening"
        }
        (RoleWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "the operator holds this role in this scope already, enabled or not (a disabled \
             binding is enabled, not created again); if an earlier create may have committed, \
             find it by its operator, role and scope (remote operator-roles list)"
        }
        (RoleWriteFlags::Disable { .. }, RemoteError::Refused("conflict")) => {
            "the write would leave no active instance security_admin, which the service refuses: \
             give that role to another operator first"
        }
        (
            RoleWriteFlags::Enable { .. } | RoleWriteFlags::Disable { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the binding and compare \
             its revision and status before writing again (remote operator-roles get)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// An operator disable or a credential revocation: the credential files,
/// then the instance read and the write on one connection; its answer
/// printed as a role binding write's, the applied row as `get` prints it.
/// A `stale_revision` re-reads the row ([`stale_reread`]).
pub fn run_operator_write(flags: &RemoteOperatorWrite) -> Outcome {
    let conn = &flags.conn;
    let write = match &flags.write {
        OperatorWriteFlags::Disable { operator } => OperatorWrite::disable(operator.clone()),
        OperatorWriteFlags::Revoke {
            operator,
            credential,
        } => OperatorWrite::revoke(operator.clone(), credential.clone()),
    };
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        flags.write.name(),
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_operator(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(row)) => Outcome {
            output: shown(&row, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a narrowing (its 202 is an error,
        // `OperatorWrite::answer`): if it were, it is the same contradiction.
        Ok(Written::Pending(_)) => operator_written(
            &flags.write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(RemoteError::Refused("stale_revision")) => {
            // The re-read's transport has what is left now.
            let remote = Remote {
                waits: deadline.waits(),
                ..remote
            };
            stale_reread(conn, &remote, &write, &flags.write)
        }
        Err(error) => operator_written(&flags.write, error).into(),
    }
}

/// A narrowing refused `stale_revision` (lead, 2026-12-11): both writes
/// are state-idempotent, so the row is re-read on a second connection
/// ([`reread_operator`], a `GET`: the `PATCH` is never sent again) and
/// its current state reported. Already disabled (or revoked): the row as
/// `get` prints it, `result: already_disabled` (`already_revoked`), exit
/// 0. Not so: the row, `result: unexpected_state` and exit 1 with the
/// unexpected state's line, no retry. A re-read that fails is a read's
/// failure (1 refused, else 6), after the `stale_revision`, never a
/// success; no message holds a byte of the answer.
fn stale_reread(
    conn: &Conn,
    remote: &Remote<'_>,
    write: &OperatorWrite,
    flags: &OperatorWriteFlags,
) -> Outcome {
    let name = flags.name();
    let stale = format!("{name}: refused by the server: stale_revision");
    match reread_operator(remote, write, &mut |step| progress(conn, step)) {
        Ok((row, Reread::Narrowed)) => {
            let result = match flags {
                OperatorWriteFlags::Disable { .. } => "already_disabled",
                OperatorWriteFlags::Revoke { .. } => "already_revoked",
            };
            Outcome {
                output: shown(&row, conn.json, result),
                result: Ok(()),
            }
        }
        Ok((row, state)) => Outcome {
            output: shown(&row, conn.json, "unexpected_state"),
            result: Err(
                Failure::Refused(stale).with_line(if state == Reread::Unrevoked {
                    "unexpected state: not revoked after stale_revision"
                } else {
                    "unexpected state: still enabled after stale_revision"
                }),
            ),
        },
        Err(error) => refused(&format!("{stale}; its re-read"), error).into(),
    }
}

/// [`contradicted!`] for the 202 (pending) status to an operator disable,
/// which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const OPERATOR_DISABLE_PENDING: &str = contradicted!(
    "this disable with a pending (202) status, which it never does (it applies every operator \
     disable at once)",
    "the operator with remote operators get --operator=ID (the same --operator)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to a credential
/// revocation, as [`OPERATOR_DISABLE_PENDING`].
const CREDENTIAL_REVOKE_PENDING: &str = contradicted!(
    "this revocation with a pending (202) status, which it never does (it applies every \
     credential revocation at once)",
    "the credential with remote credentials get --operator=ID --credential=ID (the same \
     --operator and --credential)",
    "instance's",
    ""
);

/// What to run, after a narrowing's exit 5, before it is run again
/// ("Reconcile first"), as a role binding disable's: neither write is ever
/// gated, so none is queued, and the service refuses a repeat of an
/// applied one (`stale_revision`: the row has no revision, its status is
/// what moved), so the row's read settles it. A narrowing of the caller's
/// own `--cert` credential (its operator disabled, or that credential
/// revoked) leaves it unusable: the service answers its next
/// instance-identity read `unauthenticated` (401), so that read is made
/// with another instance `security_admin`'s credential.
const fn operator_reconcile(write: &OperatorWriteFlags) -> &'static str {
    match write {
        OperatorWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the operator with remote operators get --operator=ID (the same --operator): \
             its status disabled means the operator is disabled (by this write or by another): \
             do not run it again; enabled means the write was not applied and may be run again. \
             A disable is never gated: it is never queued, so no operations list is needed, and \
             a repeat of an applied disable is refused (stale_revision) and then reported \
             already_disabled (exit 0), so this read is enough. \
             If --operator is the operator of the --cert credential, this CONN is refused \
             (unauthenticated) once the disable applied, a repeat too (not stale_revision): read \
             with another instance security_admin's CONN; that refusal itself shows the \
             credential is no longer usable, as an applied disable leaves it."
        ),
        OperatorWriteFlags::Revoke { .. } => concat!(
            settled!(),
            "read the credential with remote credentials get --operator=ID --credential=ID (the \
             same --operator and --credential): a revoked_at (its status disabled) means the \
             credential is revoked (by this write or by another): do not run it again; revoked_at \
             null means the write was not applied and may be run again. A revocation is never \
             gated: it is never queued, so no operations list is needed, and a repeat of an \
             applied revocation is refused (stale_revision) and then reported already_revoked \
             (exit 0), so this read is enough. If \
             --credential is the --cert credential, this CONN is refused (unauthenticated) once \
             the revocation applied, a repeat too (not stale_revision): read with another \
             instance security_admin's CONN; that refusal itself shows the credential is no \
             longer usable, as an applied revocation leaves it."
        ),
    }
}

/// The failure of a narrowing, as [`role_written`]'s: exit 1 for a
/// refusal, with the hint of a `conflict` (it would leave no active
/// instance `security_admin`; a `stale_revision` is [`stale_reread`]'s);
/// exit 5 when it was sent and its outcome is unknown, with the read that
/// reconciles it ([`OPERATOR_DISABLE_PENDING`],
/// [`CREDENTIAL_REVOKE_PENDING`] for a 202); else 6. No hint repeats an
/// ID, and none is of a widening: nothing here is acknowledged.
fn operator_written(write: &OperatorWriteFlags, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    let disable = matches!(write, OperatorWriteFlags::Disable { .. });
    if error == RemoteError::WriteFailed(ReadFailure::NeverPending) {
        let text = if disable {
            OPERATOR_DISABLE_PENDING
        } else {
            CREDENTIAL_REVOKE_PENDING
        };
        return Failure::Unknown(message).with_line(text);
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(operator_reconcile(write));
    }
    let hint = match (disable, &error) {
        (true, RemoteError::Refused("conflict")) => {
            "the write would leave no active instance security_admin, which the service refuses: \
             give that role to another operator first"
        }
        (false, RemoteError::Refused("conflict")) => {
            "the write would leave no active instance security_admin, which the service refuses: \
             give that role to another operator, or another credential to this one, first"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// An enrollment or a credential add: the credential files, then the
/// `--public-key` file (no byte of it, nor its path, is ever shown), then
/// the instance read and the write on one connection; its answer printed
/// as a role binding write's, the applied object as `get` prints it.
pub fn run_enroll_write(flags: &RemoteEnrollWrite) -> Outcome {
    let conn = &flags.conn;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let key = match read_public_key(&flags.public_key) {
        Ok(key) => key,
        Err(error) => return failure(error).into(),
    };
    let anchor = flags.trust_anchor_ref.clone();
    let write = match &flags.operator {
        None => EnrollWrite::enroll(&key, anchor, flags.acknowledge_widening),
        Some(operator) => {
            EnrollWrite::add(operator.clone(), &key, anchor, flags.acknowledge_widening)
        }
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        flags.name(),
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_enroll(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(object)) => Outcome {
            output: shown(&object, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => enroll_written(flags, error).into(),
    }
}

/// [`contradicted!`] for an enrollment sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]).
const ENROLL_CONTRADICTED: &str = contradicted!(
    "this enrollment, sent without --acknowledge-widening, with a 2xx (success) status, which \
     it never does (it refuses every unacknowledged enrollment)",
    "the operators with remote operators list (every page)",
    "instance's",
    ""
);

/// [`contradicted!`] for a credential add sent without
/// `--acknowledge-widening`.
const ADD_CONTRADICTED: &str = contradicted!(
    "this credential add, sent without --acknowledge-widening, with a 2xx (success) status, \
     which it never does (it refuses every unacknowledged credential add)",
    "the operator's credentials with remote credentials list (the same --operator, every page)",
    "instance's",
    ""
);

/// How a committed enrollment or credential add is found: by its key, the
/// one thing a lost answer leaves to match (the IDs are the server's).
macro_rules! key_searched {
    ($where:literal) => {
        concat!(
            "Then look for a credential of this key: ",
            $where,
            " read each credential not known before with remote credentials get --operator=ID \
             --credential=ID: one whose public_identity is the key's (spki-sha256: and the \
             SHA-256 of the --public-key file's DER in lowercase hexadecimal) means the key is \
             registered (by this write or by another: an earlier or concurrent request can send \
             the same key and reference): do not run it again, and get independent confirmation \
             before taking it as this write's. A key registered to any credential, revoked or not, \
             is unique, and a retry sends the same key, so a retry never registers a second \
             credential of it: once the first applied, a repeat applied at once is refused \
             (conflict); but neither write has an idempotency key, and a pending request does \
             not check the key's uniqueness, so a repeat with the gate on queues another open \
             operation (202), even when the key is registered, whose approve is then refused \
             (not_approvable) and which stays pending until it is cancelled, rejected or \
             expires. With neither \
             such a credential nor an equivalent proposal, get independent confirmation outside \
             this command (from the instance's other operators and approvers) that no such \
             credential was created."
        )
    };
}

/// What to run, after an enrollment's or a credential add's exit 5, before
/// it is run again ("Reconcile first"), as [`role_reconcile`]. The service
/// refuses either without `--acknowledge-widening` before it reads a row
/// or checks the key (`service/src/admin/operator.rs`, `enroll_operator`
/// and `add_operator_credential`: `widening_mode` first), so such a write
/// did nothing when no 2xx status was received for it (one that was is
/// [`ENROLL_CONTRADICTED`]'s or [`ADD_CONTRADICTED`]'s). No text shows the
/// key, the file or the reference: the flags are named, never their
/// values.
const fn enroll_reconcile(flags: &RemoteEnrollWrite) -> &'static str {
    match (flags.acknowledge_widening, &flags.operator) {
        (false, _) => {
            "Without --acknowledge-widening the service refuses every enrollment and every \
             credential add before it reads a row or checks the key, so nothing was created by \
             this command and no operation is pending from it. If the write is intended, review \
             it, then run it with --acknowledge-widening."
        }
        (true, None) => concat!(
            settled!(),
            instance_listed!(),
            "a pending operator_enroll whose plan holds the --public-key file's DER as this \
             command sent it (public_key_der, unpadded base64url) and --trust-anchor-ref \
             (trust_anchor_ref) ",
            equivalent!(),
            decoded!(),
            " and compare its public_key_der and trust_anchor_ref (the plan adds admin_id, \
             credential_id, credential_event_id, created_at_us and requester_credential_id). ",
            key_searched!(
                "list the operators with remote operators list --json, every page, then, for \
                 each operator not known before, its credentials with remote credentials list \
                 (that operator's --operator, every page), and"
            ),
            unqueued!("a pending enrollment leaves no operator")
        ),
        (true, Some(_)) => concat!(
            settled!(),
            instance_listed!(),
            "a pending operator_credential_add whose plan holds --operator (as admin_id), the \
             --public-key file's DER as this command sent it (public_key_der, unpadded \
             base64url) and --trust-anchor-ref (trust_anchor_ref) ",
            equivalent!(),
            decoded!(),
            " and compare its admin_id, public_key_der and trust_anchor_ref (the plan adds \
             credential_id and requester_credential_id). ",
            key_searched!(
                "list the operator's credentials with remote credentials list (the same \
                 --operator, every page), and"
            ),
            unqueued!("a pending add leaves no credential")
        ),
    }
}

/// The failure of an enrollment or a credential add, as [`role_written`]'s:
/// exit 1 for a refusal, with the hint of a `widening_not_acknowledged`
/// (sent without `--acknowledge-widening`) or a `conflict` (the key is
/// registered already); exit 5 when it was sent and its outcome is
/// unknown, with the reads that reconcile it ([`ENROLL_CONTRADICTED`],
/// [`ADD_CONTRADICTED`]); else 6. No hint repeats a value.
fn enroll_written(flags: &RemoteEnrollWrite, error: RemoteError) -> Failure {
    let name = flags.name();
    let message = format!("{name}: {error}");
    if let RemoteError::WriteFailed(ReadFailure::Unacknowledged) = error {
        let text = if flags.operator.is_some() {
            ADD_CONTRADICTED
        } else {
            ENROLL_CONTRADICTED
        };
        return Failure::Unknown(message).with_line(text);
    }
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(enroll_reconcile(flags));
    }
    let hint = match &error {
        // The widening hint repeats with the flag: never once it was given.
        // The guard is kept as defence, though no answer the service gives
        // reaches it (so no test drives it): it answers no
        // `widening_not_acknowledged` to a write with the flag.
        RemoteError::Refused("widening_not_acknowledged") if !flags.acknowledge_widening => {
            "this write widens access: review it, then repeat with --acknowledge-widening"
        }
        RemoteError::Refused("conflict") => {
            "a credential of this key exists already, revoked or not (a key's public_identity is \
             unique); if an earlier attempt may have committed, find it (remote credentials list \
             and get)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A resource server write: the credential files, then (a create, an
/// update) the `--body` file, read and checked as a trust source's, then
/// the instance read and the write on one connection; its answer printed
/// as a role binding write's, the applied resource server as `get` prints
/// it.
pub fn run_server_write(flags: &RemoteServerWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let built = match &flags.write {
        ServerWriteFlags::Create { body } => read_body(body)
            .map_err(failure)
            .and_then(|file| ServerWrite::create(&file).map_err(|error| body_failure(name, error))),
        ServerWriteFlags::Update {
            server,
            body,
            expected_revision,
        } => read_body(body).map_err(failure).and_then(|file| {
            ServerWrite::update(server.clone(), &file, *expected_revision)
                .map_err(|error| body_failure(name, error))
        }),
        ServerWriteFlags::Disable {
            server,
            expected_revision,
        } => Ok(ServerWrite::disable(server.clone(), *expected_revision)),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_resource_server(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(server)) => Outcome {
            output: shown(&server, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a resource server write (its 202 is an error,
        // `ServerWrite::answer`): if it were, it is the same contradiction.
        Ok(Written::Pending(_)) => server_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => server_written(&flags.write, &write, error).into(),
    }
}

/// [`contradicted!`] for a resource server create or full update whose
/// body lacks a member the service requires, holds one in a form it
/// refuses or holds one it does not take ([`ReadFailure::UnacceptedBody`]).
const SERVER_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its body lacks a member the service requires, \
     or holds one in a form it refuses or one it does not take (it cannot apply such a body as \
     sent)",
    "the resource servers with remote resource-servers list (every page)",
    "instance's",
    ""
);

/// What to do after the unknown outcome of a resource server, tenant
/// assignment or action create or full update whose body the service refuses
/// (`sends_unaccepted_body`) when no 2xx was seen (the answer lost before
/// its status, or another failure that leaves the outcome unknown): the
/// service never applies such a body as sent, so the body is to be checked
/// before any write. It names no member of the body (the natural key a
/// create's reconcile reads may be the member it lacks) and claims no
/// answer: which refusal comes first depends on more than the body (a
/// missing resource server or a stale revision is answered before a value
/// the database refuses).
const REFUSED_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                            requires, or holds one in a form it refuses or one it does not take; \
                            the service cannot apply such a body as sent, so check and correct \
                            the body before writing again.";

/// [`contradicted!`] for the 202 (pending) status to a resource server
/// write, which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const SERVER_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every resource \
     server write at once)",
    "the resource servers with remote resource-servers list (every page)",
    "instance's",
    ""
);

/// What to run, after a resource server write's exit 5, before it is run
/// again ("Reconcile first"), as a role binding disable's: no write is ever
/// gated, so none is queued and no operations list is needed. A create's
/// `audience` is unique and immutable (public-api API-163, the natural key
/// of a lost create), so a resource server of that audience in the list
/// (read with `--json` and compared as a JSON value: the default output
/// escapes characters outside printable ASCII) means a create committed;
/// its absence, once the request has settled, means none did. An update or
/// a disable is checked against the stored revision: a repeat of an
/// applied one is refused (`stale_revision`), so the resource server's
/// read settles it. A stored revision below `--expected-revision` means the
/// flag was too high: the service refused the write (`stale_revision`, its
/// answer lost), and a repeat would be refused the same way, so the text
/// asks for a fresh write at the stored revision once the target and its
/// state are checked. A full update replaces five members, so all five are
/// compared, each as a JSON value, so read with `--json` (the default
/// output's `\u{..}` escapes are not JSON); an update that is the short
/// disable (`short_disable`, [`ServerWrite::is_short_disable`]) sends no
/// name or list, so it is reconciled as a disable.
const fn server_reconcile(write: &ServerWriteFlags, short_disable: bool) -> &'static str {
    match write {
        ServerWriteFlags::Create { .. } => concat!(
            settled!(),
            "find the resource server by this body's audience in remote resource-servers list \
             --json, every page, comparing each audience with the body's as a JSON value (the \
             default output's escapes are not JSON): an audience is unique and never changes, so \
             a resource server of that audience means a create committed (this one or another \
             write's; its other values may have changed since): do not run it again; none means \
             no create of it committed, and it may be run again. A create is never gated: no \
             pending operation is from it."
        ),
        ServerWriteFlags::Update { .. } if !short_disable => concat!(
            settled!(),
            "read the resource server with remote resource-servers get --json (the same \
             --resource-server): its revision still --expected-revision means the update was not \
             applied and may be run again; below it, --expected-revision was too high, so the \
             update was not applied (the service refuses it, stale_revision), but do not simply \
             run it again: check that --resource-server is the resource server intended, review \
             its current state and write afresh at its actual revision; past it, compare its \
             name, allowed_profiles, scopes, constraint_versions and status with the body sent, \
             each as a JSON value: all five equal, it holds what was sent (this write or another \
             committed it): do not run it again; any differing, another write intervened: review \
             before writing. An update is never gated: no pending operation is from it, and a \
             repeat of an applied update is refused (stale_revision), so this read is enough."
        ),
        ServerWriteFlags::Update { .. } | ServerWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the resource server with remote resource-servers get (the same \
             --resource-server): its revision still --expected-revision means the disable was not \
             applied and may be run again; below it, --expected-revision was too high, so the \
             disable was not applied (the service refuses it, stale_revision), but do not simply \
             run it again: check that --resource-server is the resource server intended, review \
             its current state and write afresh at its actual revision; past it and disabled, \
             the write committed (this one or another): do not run it again; past it otherwise, \
             another write intervened: review before writing. A disable is never gated: no \
             pending operation is from it, and a repeat of an applied disable is refused \
             (stale_revision), so this read is enough."
        ),
    }
}

/// The failure of a resource server write, as [`role_written`]'s: exit 1
/// for a refusal, with the hint of a `stale_revision` (an update, a
/// disable) or a `conflict` (a create: a resource server of that audience
/// exists; an update: an enabled action requires a dimension that the new
/// schema leaves out); exit 5 when it was sent and its outcome is unknown, with the
/// reads that reconcile it ([`SERVER_PENDING`] for a 202,
/// [`SERVER_UNACCEPTED`] for a 2xx to a body the service refuses,
/// [`REFUSED_BODY`] for any other unknown outcome of such a body; else
/// [`server_reconcile`], by whether `sent` is the short disable); else 6.
/// No hint repeats an ID or a value, and none is of a widening: nothing
/// here is acknowledged.
fn server_written(write: &ServerWriteFlags, sent: &ServerWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(SERVER_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(SERVER_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_BODY
        } else {
            server_reconcile(write, sent.is_short_disable())
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence: the service answers no
    // `stale_revision` to a create, and no `conflict` to a short disable.
    let hint = match (write, &error) {
        (ServerWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "a resource server of this audience exists already, enabled or not; if an earlier \
             create may have committed, find it by its natural key (its audience, in remote \
             resource-servers list)"
        }
        (ServerWriteFlags::Update { .. }, RemoteError::Refused("conflict")) => {
            "an enabled action of this resource server requires a dimension that version 1 of \
             the new constraint_versions does not define (remote actions list --json)"
        }
        (
            ServerWriteFlags::Update { .. } | ServerWriteFlags::Disable { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the resource server and \
             compare its revision and values before writing again (remote resource-servers get)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A tenant assignment write: the credential files, then (a create, an
/// update) the `--body` file, read and checked as a resource server's,
/// then the instance read and the write on one connection; its answer
/// printed as a resource server write's, the applied assignment as `get`
/// prints it.
pub fn run_assignment_write(flags: &RemoteAssignmentWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let server = &flags.server;
    let built = match &flags.write {
        AssignmentWriteFlags::Create { body } => {
            read_body(body).map_err(failure).and_then(|file| {
                AssignmentWrite::create(server.clone(), &file)
                    .map_err(|error| body_failure(name, error))
            })
        }
        AssignmentWriteFlags::Update {
            assignment,
            body,
            expected_revision,
        } => read_body(body).map_err(failure).and_then(|file| {
            AssignmentWrite::update(
                server.clone(),
                assignment.clone(),
                &file,
                *expected_revision,
            )
            .map_err(|error| body_failure(name, error))
        }),
        AssignmentWriteFlags::Disable {
            assignment,
            expected_revision,
        } => Ok(AssignmentWrite::disable(
            server.clone(),
            assignment.clone(),
            *expected_revision,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_tenant_assignment(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(assignment)) => Outcome {
            output: shown(&assignment, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a tenant assignment write (its 202 is an
        // error, `AssignmentWrite::answer`): if it were, it is the same
        // contradiction.
        Ok(Written::Pending(_)) => assignment_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => assignment_written(&flags.write, &write, error).into(),
    }
}

/// [`contradicted!`] for a tenant assignment create or full update whose
/// body lacks a member the service requires, holds one in a form it
/// refuses or holds one it does not take ([`ReadFailure::UnacceptedBody`]).
const ASSIGNMENT_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its body lacks a member the service requires, \
     or holds one in a form it refuses or one it does not take (it cannot apply such a body as \
     sent)",
    "the resource server's tenant assignments with remote tenant-assignments list (the same \
     --resource-server, every page)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to a tenant assignment
/// write, which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const ASSIGNMENT_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every tenant \
     assignment write at once)",
    "the resource server's tenant assignments with remote tenant-assignments list (the same \
     --resource-server, every page)",
    "instance's",
    ""
);

/// What to run, after a tenant assignment write's exit 5, before it is run
/// again, as [`server_reconcile`]: no write is ever gated. A create's
/// natural key is its tenant and its resource server (the table's
/// `UNIQUE (tenant_id, resource_server_id)`, and the service's `conflict`
/// to a second assignment of a tenant to a resource server), so an
/// assignment of the body's `tenant_id` in the `--resource-server`'s list
/// (read with `--json`, as for a resource server: `tenant.id` has no
/// syntax of its own, `0002`) means a create committed; its absence, once the request has settled,
/// means none did. An update or a disable is checked against the stored
/// revision, one below `--expected-revision` read as for a resource server
/// (not applied, written afresh at the stored revision, never repeated as
/// it is); a full update replaces four members, so all four are
/// compared, each as a JSON value, read with `--json`; an update that is
/// the short disable is reconciled as a disable.
const fn assignment_reconcile(write: &AssignmentWriteFlags, short_disable: bool) -> &'static str {
    match write {
        AssignmentWriteFlags::Create { .. } => concat!(
            settled!(),
            "find the assignment by this body's tenant_id in remote tenant-assignments list --json \
             (the same --resource-server), every page, comparing each tenant_id with the body's \
             as a JSON value (the default output's escapes are not JSON): a tenant has at most \
             one assignment to a resource server, and its tenant_id never changes, so an \
             assignment of that tenant means a create committed (this one or another write's; \
             its other values may have changed since): do not run it again; none means no create \
             of it committed, and it may be run again. A create is never gated: no pending \
             operation is from it."
        ),
        AssignmentWriteFlags::Update { .. } if !short_disable => concat!(
            settled!(),
            "read the assignment with remote tenant-assignments get --json (the same \
             --resource-server and --assignment): its revision still --expected-revision means \
             the update was not applied and may be run again; below it, --expected-revision was \
             too high, so the update was not applied (the service refuses it, stale_revision), \
             but do not simply run it again: check that --resource-server and --assignment name \
             the assignment intended, review its current state and write afresh at its actual \
             revision; past it, compare its allowed_profiles, allowed_scopes, \
             constraint_versions and status with the body sent, each as a JSON value: all four \
             equal, it holds what was sent (this write or another committed it): do not run it \
             again; any differing, another write intervened: review before writing. An update is \
             never gated: no pending operation is from it, and a repeat of an applied update is \
             refused (stale_revision), so this read is enough."
        ),
        AssignmentWriteFlags::Update { .. } | AssignmentWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the assignment with remote tenant-assignments get (the same --resource-server \
             and --assignment): its revision still --expected-revision means the disable was not \
             applied and may be run again; below it, --expected-revision was too high, so the \
             disable was not applied (the service refuses it, stale_revision), but do not simply \
             run it again: check that --resource-server and --assignment name the assignment \
             intended, review its current state and write afresh at its actual revision; past it \
             and disabled, the write committed (this one or another): do not run it again; past \
             it otherwise, another write intervened: review before writing. A disable is never \
             gated: no pending operation is from it, and a repeat of an applied disable is \
             refused (stale_revision), so this read is enough."
        ),
    }
}

/// The failure of a tenant assignment write, as [`server_written`]'s: exit
/// 1 for a refusal, with the hint of a `stale_revision` (an update, a
/// disable) or a `conflict` (a create: an assignment of that tenant to the
/// resource server exists); exit 5 when it was sent and its outcome is
/// unknown, with the reads that reconcile it ([`ASSIGNMENT_PENDING`],
/// [`ASSIGNMENT_UNACCEPTED`], [`REFUSED_BODY`] for another unknown outcome
/// of a body the service refuses, else [`assignment_reconcile`]); else 6.
/// No hint repeats an ID or a value.
fn assignment_written(
    write: &AssignmentWriteFlags,
    sent: &AssignmentWrite,
    error: RemoteError,
) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(ASSIGNMENT_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(ASSIGNMENT_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_BODY
        } else {
            assignment_reconcile(write, sent.is_short_disable())
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence, as a resource server
    // write's: the service answers no `stale_revision` to a create and no
    // `conflict` to an update.
    let hint = match (write, &error) {
        (AssignmentWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "an assignment of this tenant to the resource server exists already, enabled or not; \
             if an earlier create may have committed, find it by its tenant_id (remote \
             tenant-assignments list)"
        }
        (
            AssignmentWriteFlags::Update { .. } | AssignmentWriteFlags::Disable { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the assignment and \
             compare its revision and values before writing again (remote tenant-assignments get)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// An action write: the credential files, then the `--body` file, read and
/// checked as a resource server's, then the instance read and the write on
/// one connection; its answer printed as a resource server write's, the
/// applied action as `get` prints it. There is no disable: an update whose
/// body has the status `disabled` is one.
pub fn run_action_write(flags: &RemoteActionWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let server = &flags.server;
    let built = match &flags.write {
        ActionWriteFlags::Create { body } => read_body(body).map_err(failure).and_then(|file| {
            ActionWrite::create(server.clone(), &file).map_err(|error| body_failure(name, error))
        }),
        ActionWriteFlags::Update {
            action,
            body,
            expected_revision,
        } => read_body(body).map_err(failure).and_then(|file| {
            ActionWrite::update(server.clone(), action.clone(), &file, *expected_revision)
                .map_err(|error| body_failure(name, error))
        }),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_action(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(action)) => Outcome {
            output: shown(&action, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for an action write (its 202 is an error,
        // `ActionWrite::answer`): if it were, it is the same contradiction.
        Ok(Written::Pending(_)) => action_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => action_written(&flags.write, &write, error).into(),
    }
}

/// [`contradicted!`] for an action create or full update whose body lacks
/// a member the service requires, holds one in a form it refuses or holds
/// one it does not take ([`ReadFailure::UnacceptedBody`]).
const ACTION_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its body lacks a member the service requires, \
     or holds one in a form it refuses or one it does not take (it cannot apply such a body as \
     sent)",
    "the resource server's actions with remote actions list (the same --resource-server, every \
     page)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to an action write, which
/// the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const ACTION_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every action write \
     at once)",
    "the resource server's actions with remote actions list (the same --resource-server, every \
     page)",
    "instance's",
    ""
);

/// What to run, after an action write's exit 5, before it is run again, as
/// [`server_reconcile`]: no write is ever gated. A create's natural key is
/// its `action_name` on its resource server (the table's
/// `UNIQUE (resource_server_id, action_name)`, the service's `conflict` to
/// a second action of that name, and an `action_name` no update changes),
/// so an action of the body's `action_name` in the `--resource-server`'s
/// list (read with `--json`, as for a resource server) means a create
/// committed; its absence, once the request has settled, means none did.
/// An update is checked against the stored
/// revision, one below `--expected-revision` read as for a resource server
/// (not applied, written afresh at the stored revision, never repeated as
/// it is); it replaces eight members, so all eight are compared, each as a
/// JSON value, read with `--json`. There is no short disable: a disable is
/// an update, reconciled as one.
const fn action_reconcile(write: &ActionWriteFlags) -> &'static str {
    match write {
        ActionWriteFlags::Create { .. } => concat!(
            settled!(),
            "find the action by this body's action_name in remote actions list --json (the same \
             --resource-server), every page, comparing each action_name with the body's as a \
             JSON value (the default output's escapes are not JSON): an action_name is unique on \
             its resource server and never changes, so an action of that name means a create \
             committed (this one or another write's; its other values may have changed since): \
             do not run it again; none means no create of it committed, and it may be run again. \
             A create is never gated: no pending operation is from it."
        ),
        ActionWriteFlags::Update { .. } => concat!(
            settled!(),
            "read the action with remote actions get --json (the same --resource-server and \
             --action): its revision still --expected-revision means the update was not applied \
             and may be run again; below it, --expected-revision was too high, so the update was \
             not applied (the service refuses it, stale_revision), but do not simply run it \
             again: check that --resource-server and --action name the action intended, review \
             its current state and write afresh at its actual revision; past it, compare its \
             required_scopes, accepted_profiles, required_resource_dimensions, \
             live_check_required, stream_capable, max_stream_duration_seconds, \
             max_session_lease_seconds and status with the body sent, each as a JSON value: all \
             eight equal, it holds what was sent (this write or another committed it): do not \
             run it \
             again; any differing, another write intervened: review before writing. An update is \
             never gated: no pending operation is from it, and a repeat of an applied update is \
             refused (stale_revision), so this read is enough."
        ),
    }
}

/// The failure of an action write, as [`server_written`]'s: exit 1 for a
/// refusal, with the hint of a `stale_revision` (an update) or a
/// `conflict` (a create: an action of that `action_name` exists on the
/// resource server, or a required dimension is not defined; an update: a
/// required dimension is not defined); exit 5 when it was sent and its outcome is unknown,
/// with the reads that reconcile it ([`ACTION_PENDING`],
/// [`ACTION_UNACCEPTED`], [`REFUSED_BODY`] for another unknown outcome of a
/// body the service refuses, else [`action_reconcile`]); else 6. No hint
/// repeats an ID or a value.
fn action_written(write: &ActionWriteFlags, sent: &ActionWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(ACTION_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(ACTION_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_BODY
        } else {
            action_reconcile(write)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restriction by kind is kept as defence: the service answers no
    // `stale_revision` to a create.
    let hint = match (write, &error) {
        (ActionWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "an action of this action_name exists on the resource server already, enabled or \
             not (if an earlier create may have committed, find it by its action_name in every \
             page of remote actions list --json), or required_resource_dimensions names a dimension that version 1 of \
             the resource server's constraint_versions does not define (remote \
             resource-servers get --json)"
        }
        (ActionWriteFlags::Update { .. }, RemoteError::Refused("conflict")) => {
            "required_resource_dimensions names a dimension that version 1 of the resource \
             server's constraint_versions does not define (remote resource-servers get --json)"
        }
        (ActionWriteFlags::Update { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the action and compare \
             its revision and values before writing again (remote actions get)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A checker identity write: the credential files, then (a create, a
/// rotation) the `--public-key` file, read as an enrollment's (no byte of
/// it, nor its path, is ever shown), then the instance read and the write
/// on one connection; its answer printed as an action write's, the applied
/// checker as `get` prints it. There is no disable: an update with the
/// status `disabled` and no key is one.
pub fn run_checker_write(flags: &RemoteCheckerWrite) -> Outcome {
    let conn = &flags.conn;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let server = &flags.server;
    // A key file that cannot be read is exit 3 or 1 (`failure`); a key that
    // cannot be checked builds no write, so nothing is sent: exit 6.
    let built = match &flags.write {
        CheckerWriteFlags::Create {
            public_key,
            enabled,
        } => read_public_key(public_key)
            .map_err(failure)
            .and_then(|key| {
                CheckerWrite::create(server.clone(), &key, *enabled)
                    .map_err(|error| refused(flags.write.name(), error))
            }),
        CheckerWriteFlags::Update {
            checker,
            public_key,
            enabled,
            expected_revision,
        } => public_key
            .as_deref()
            .map(read_public_key)
            .transpose()
            .map_err(failure)
            .and_then(|key| {
                CheckerWrite::update(
                    server.clone(),
                    checker.clone(),
                    key.as_ref(),
                    *enabled,
                    *expected_revision,
                )
                .map_err(|error| refused(flags.write.name(), error))
            }),
        CheckerWriteFlags::Tenant {
            checker,
            tenant,
            added,
            expected_revision,
        } => Ok(CheckerWrite::tenant(
            server.clone(),
            checker.clone(),
            tenant.clone(),
            *added,
            *expected_revision,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        flags.write.name(),
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_checker(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(checker)) => Outcome {
            output: shown(&checker, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a checker write (its 202 is an error,
        // `CheckerWrite::answer`): if it were, it is the same contradiction.
        Ok(Written::Pending(_)) => checker_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => checker_written(&flags.write, &write, error).into(),
    }
}

/// How the `--public-key` file's key is found among the checkers: by the
/// `public_mtls_identity` the service derives from it, compared as a JSON
/// value, the list read with `--json`, page by page.
macro_rules! key_listed {
    () => {
        "remote checkers list --json (the same --resource-server), every page (run it again with \
         --after set to each page's next until next is null), comparing each public_mtls_identity \
         as a JSON value with the key's (spki-sha256: and the SHA-256 of the --public-key file's \
         DER in lowercase hexadecimal)"
    };
}

/// [`contradicted!`] for a create or a rotation whose key the service
/// never takes ([`ReadFailure::UnacceptedBody`]).
const CHECKER_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but the --public-key file holds a key the service \
     never takes (it cannot apply such a key as sent)",
    "the resource server's checkers with remote checkers list --json (the same --resource-server, \
     every page, following next with --after)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to a checker write, which
/// the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const CHECKER_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every checker \
     write at once)",
    "the resource server's checkers with remote checkers list --json (the same --resource-server, \
     every page, following next with --after)",
    "instance's",
    ""
);

/// What to do after the unknown outcome of a create or a rotation whose key
/// the service never takes (`sends_unaccepted_body`) when no 2xx was seen,
/// as [`REFUSED_BODY`]: the service never applies such a key as sent, so
/// the file is to be checked before any write. It claims no answer: which
/// refusal comes first depends on more than the key (a missing resource
/// server is answered before it).
const REFUSED_KEY: &str = "Reconcile first: the --public-key file holds a key the service never \
                           takes (only the 44 bytes of an Ed25519 SubjectPublicKeyInfo or the \
                           91 of a P-256 one with an uncompressed point, a valid point either \
                           way); the \
                           service cannot apply such a key as sent, so check and correct the \
                           --public-key file before writing again.";

/// What to run, after a checker write's exit 5, before it is run again, as
/// [`action_reconcile`]: no write is ever gated. A create's natural key is
/// its key: the service derives the `public_mtls_identity` from it, unique
/// across the instance (a second checker of it is refused, `conflict`), so
/// a checker of that identity in the `--resource-server`'s list (read with
/// `--json`, every page) means the key is registered (by a create or a
/// rotation, this write's or another's); its absence is not
/// proof, since a later update can rotate the key away, so the checkers
/// not known before are reviewed and independent confirmation is asked
/// for. Every other write is checked against the stored revision, one
/// below `--expected-revision` read as for an action (not applied, written
/// afresh at the stored revision, never repeated as it is); past it, what
/// the write sets is compared as JSON values, read with `--json`: an
/// update's status and, with `--public-key`, its identity and algorithm; a
/// tenant write's `--tenant` in `allowed_tenant_ids` or not. A repeat of an
/// applied one is refused (`stale_revision`: the service checks the
/// revision before the tenant set), so the read is enough.
const fn checker_reconcile(write: &CheckerWriteFlags) -> &'static str {
    match write {
        CheckerWriteFlags::Create { .. } => concat!(
            settled!(),
            "find the checker by its key in ",
            key_listed!(),
            ": a key is held by at most one checker across the instance, so a checker of the \
             resource server holding it means the key is registered (by this write or another, a \
             create or a rotation): do not run it again. None is inconclusive: \
             an applied create's key can since have been replaced by an update (the list shows no \
             history), so also review each checker of that list not known before, and get \
             independent confirmation outside this command (from the instance's other operators) \
             that no checker was created by this write before running it again. A create is \
             never gated: no pending operation is from it."
        ),
        CheckerWriteFlags::Update {
            public_key: Some(_),
            ..
        } => concat!(
            settled!(),
            "read the checker with remote checkers get --json (the same --resource-server and \
             --checker): its revision still --expected-revision means the update was not applied \
             and may be run again; below it, --expected-revision was too high, so the update was \
             not applied (the service refuses it, stale_revision), but do not simply run it \
             again: check that --resource-server and --checker name the checker intended, review \
             its current state and write afresh at its actual revision; past it, compare its \
             status with --status, its public_mtls_identity with the key's (spki-sha256: and the \
             SHA-256 of the --public-key file's DER in lowercase hexadecimal) and its \
             key_algorithm with the key's (ed25519 or p256), each as a JSON value: all three \
             equal, it holds what was sent (this write or another committed it): do not run it \
             again; any differing, another write intervened: review before writing. An update is \
             never gated: no pending operation is from it, and a repeat of an applied update is \
             refused (stale_revision), so this read is enough."
        ),
        CheckerWriteFlags::Update {
            public_key: None, ..
        } => concat!(
            settled!(),
            "read the checker with remote checkers get --json (the same --resource-server and \
             --checker): its revision still --expected-revision means the update was not applied \
             and may be run again; below it, --expected-revision was too high, so the update was \
             not applied (the service refuses it, stale_revision), but do not simply run it \
             again: check that --resource-server and --checker name the checker intended, review \
             its current state and write afresh at its actual revision; past it, compare its \
             status with --status as a JSON value: equal, it holds what was sent (this write or \
             another committed it; an update without --public-key keeps the key): do not run it \
             again; differing, another write intervened: review before writing. An update is \
             never gated: no pending operation is from it, and a repeat of an applied update is \
             refused (stale_revision), so this read is enough."
        ),
        CheckerWriteFlags::Tenant { added: true, .. } => concat!(
            settled!(),
            "read the checker with remote checkers get --json (the same --resource-server and \
             --checker): its revision still --expected-revision means the add was not applied and \
             may be run again; below it, --expected-revision was too high, so the add was not \
             applied (the service refuses it, stale_revision), but do not simply run it again: \
             check that --resource-server and --checker name the checker intended, review its \
             current state and write afresh at its actual revision; past it, look for --tenant in \
             its allowed_tenant_ids, comparing each with it as a JSON string: there, the tenant is \
             in the set (this write or another added it): do not run it again; absent, another \
             write intervened: review before writing. A tenant add is never gated: no pending \
             operation is from it, and a repeat of an applied add is refused (stale_revision), so \
             this read is enough."
        ),
        CheckerWriteFlags::Tenant { added: false, .. } => concat!(
            settled!(),
            "read the checker with remote checkers get --json (the same --resource-server and \
             --checker): its revision still --expected-revision means the removal was not applied \
             and may be run again; below it, --expected-revision was too high, so the removal was \
             not applied (the service refuses it, stale_revision), but do not simply run it \
             again: check that --resource-server and --checker name the checker intended, review \
             its current state and write afresh at its actual revision; past it, look for \
             --tenant in its allowed_tenant_ids, comparing each with it as a JSON string: absent, \
             the tenant is out of the set (this write or another removed it): do not run it \
             again; there, another write intervened: review before writing. A tenant removal is \
             never gated: no pending operation is from it, and a repeat of an applied removal is \
             refused (stale_revision: the service checks the revision before the set), so this \
             read is enough."
        ),
    }
}

/// The failure of a checker write, as [`action_written`]'s: exit 1 for a
/// refusal, with the hint of a `stale_revision` (all but a create), a
/// `conflict` (a create or a rotation: another checker holds the key; a
/// tenant add: the tenant is in the set, has no assignment of the resource
/// server, or the set is full) or a removal's `not_found`; exit 5 when it
/// was sent and its outcome is unknown, with the reads that reconcile it
/// ([`CHECKER_PENDING`], [`CHECKER_UNACCEPTED`], [`REFUSED_KEY`] for
/// another unknown outcome of a key the service refuses, else
/// [`checker_reconcile`]); else 6. No hint repeats an ID or a value.
fn checker_written(write: &CheckerWriteFlags, sent: &CheckerWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(CHECKER_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(CHECKER_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_KEY
        } else {
            checker_reconcile(write)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence, as an action write's:
    // the service answers no `stale_revision` to a create and no `conflict`
    // to an update without a key or to a removal.
    let hint = match (write, &error) {
        (CheckerWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => concat!(
            "a checker of this key exists already, of this or another resource server, enabled or \
             not (a key is held by at most one checker across the instance); if an earlier create \
             may have committed, find it by its key: ",
            key_listed!()
        ),
        (
            CheckerWriteFlags::Update {
                public_key: Some(_),
                ..
            },
            RemoteError::Refused("conflict"),
        ) => concat!(
            "another checker holds this key already, of this or another resource server, enabled \
             or not (a key is held by at most one checker across the instance), so the rotation \
             cannot apply while it does; to look for it among this resource server's checkers: ",
            key_listed!()
        ),
        (
            CheckerWriteFlags::Update {
                public_key: Some(_),
                ..
            },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the checker with remote \
             checkers get --json (the same --resource-server and --checker) and compare its \
             revision with --expected-revision, its status with --status, and its \
             public_mtls_identity and key_algorithm with the key's, each as a JSON value, before \
             writing again"
        }
        (
            CheckerWriteFlags::Update {
                public_key: None, ..
            },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the checker with remote \
             checkers get --json (the same --resource-server and --checker) and compare its \
             revision with --expected-revision and its status with --status as a JSON value (an \
             update without --public-key keeps the key) before writing again"
        }
        (CheckerWriteFlags::Tenant { added: true, .. }, RemoteError::Refused("conflict")) => {
            "the tenant is in the checker's set already, has no assignment of the resource \
             server, or the set holds 1,024 tenants: read the checker with remote checkers get \
             --json (the same --resource-server and --checker) and look for --tenant in its \
             allowed_tenant_ids, and the tenant's assignment with remote tenant-assignments list \
             --json (the same --resource-server), every page (run it again with --after set to \
             each page's next until next is null), comparing each tenant_id with --tenant as a \
             JSON string"
        }
        (CheckerWriteFlags::Tenant { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the checker with remote \
             checkers get --json (the same --resource-server and --checker) and compare its \
             revision with --expected-revision and look for --tenant in its allowed_tenant_ids, \
             comparing each with it as a JSON string, before writing again"
        }
        (CheckerWriteFlags::Tenant { added: false, .. }, RemoteError::Refused("not_found")) => {
            "no such resource server, checker of it or tenant, or the tenant is not in the \
             checker's set: read the checker with remote checkers get --json (the same \
             --resource-server and --checker) and look for --tenant in its allowed_tenant_ids, \
             comparing each with it as a JSON string"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A tenant write: the body built from the flags (one over the route's
/// bound is exit 3, nothing sent), then the credential files, then the
/// instance read and the write on one connection; its answer printed as a
/// resource server write's, the applied tenant as `get` prints it.
pub fn run_tenant_write(flags: &RemoteTenantWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let built = match &flags.write {
        TenantWriteFlags::Create {
            name: tenant_name,
            enabled,
        } => TenantWrite::create(tenant_name, *enabled),
        TenantWriteFlags::Update {
            tenant,
            name: tenant_name,
            enabled,
            expected_revision,
        } => TenantWrite::update(tenant.clone(), tenant_name, *enabled, *expected_revision),
        TenantWriteFlags::Disable {
            tenant,
            expected_revision,
        } => Ok(TenantWrite::disable(tenant.clone(), *expected_revision)),
    };
    let write = match built {
        Ok(write) => write,
        Err(error) => return Failure::Io(format!("{name}: {error}")).into(),
    };
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_tenant(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(tenant)) => Outcome {
            output: shown(&tenant, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a tenant write (its 202 is an error,
        // `TenantWrite::answer`): if it were, it is the same contradiction.
        Ok(Written::Pending(_)) => tenant_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => tenant_written(&flags.write, &write, error).into(),
    }
}

/// How the instance's tenants are read whole: with `--json`, page by page.
macro_rules! tenants_listed {
    () => {
        "remote tenants list --json, every page (run it again with --after set to each page's \
         next until next is null)"
    };
}

/// [`contradicted!`] for a tenant create or update whose name the service
/// never stores ([`ReadFailure::UnacceptedBody`]). The command line sends
/// none (a flag's value is never empty, and an argument holds no NUL): it
/// and [`REFUSED_NAME`] are kept as defence, so that every failure of
/// [`write_tenant`] has its reconcile.
const TENANT_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its name is one the service never stores (an \
     empty one, or one holding a NUL; it cannot apply such a body as sent)",
    "the instance's tenants with remote tenants list --json (every page, following next with \
     --after)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to a tenant write, which
/// the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const TENANT_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every tenant write \
     at once)",
    "the instance's tenants with remote tenants list --json (every page, following next with \
     --after)",
    "instance's",
    ""
);

/// What to do after the unknown outcome of a tenant create or update whose
/// name the service never stores (`sends_unaccepted_body`) when no 2xx was
/// seen, as [`REFUSED_BODY`]: the name is to be corrected before any write.
/// It claims no answer: which refusal comes first depends on more than the
/// name (a missing tenant or a stale revision is answered before a name the
/// database refuses).
const REFUSED_NAME: &str = "Reconcile first: this write's name is one the service never stores \
                            (an empty one, or one holding a NUL); the service cannot apply such \
                            a body as sent, so correct --name before writing again.";

/// What to run, after a tenant write's exit 5, before it is run again, as
/// [`server_reconcile`]: no write is ever gated. A create has no natural
/// key: a tenant's name is neither unique (two tenants may share one) nor
/// fixed (an update changes it), and its ID and `secret_namespace` are the
/// service's, so neither a tenant of that name in the list nor none is
/// proof; the tenants not known before are reviewed and independent
/// confirmation is asked for, as for a checker create. An update or a
/// disable is checked against the stored revision, one below
/// `--expected-revision` read as for a resource server (not applied,
/// written afresh at the stored revision, never repeated as it is); past
/// it, an update's name and status are compared as JSON values, read with
/// `--json` (the default output's `\u{..}` escapes are not JSON), a
/// disable's status. A repeat of an applied one is refused
/// (`stale_revision`), so the read is enough.
const fn tenant_reconcile(write: &TenantWriteFlags) -> &'static str {
    match write {
        TenantWriteFlags::Create { .. } => concat!(
            settled!(),
            "read the instance's tenants with ",
            tenants_listed!(),
            ". A create has no idempotency key, and a tenant's name is neither unique (another \
             tenant may hold the same) nor fixed (an update can change it), so neither a tenant \
             whose name equals --name as a JSON string nor none is proof of what this create \
             did: review each tenant of that list not known before (its id, name, status and \
             created_at, against when this command ran), and get independent confirmation \
             outside this command (from the instance's other operators) that no tenant was \
             created by this write before running it again. A create is never gated: no pending \
             operation is from it."
        ),
        TenantWriteFlags::Update { .. } => concat!(
            settled!(),
            "read the tenant with remote tenants get --json (the same --tenant): its revision \
             still --expected-revision means the update was not applied and may be run again; \
             below it, --expected-revision was too high, so the update was not applied (the \
             service refuses it, stale_revision), but do not simply run it again: check that \
             --tenant is the tenant intended, review its current state and write afresh at its \
             actual revision; past it, compare its name with --name and its status with \
             --status, each as a JSON value: both equal, it holds what was sent (this write or \
             another committed it): do not run it again; either differing, another write \
             intervened: review before writing. An update is never gated: no pending operation \
             is from it, and a repeat of an applied update is refused (stale_revision), so this \
             read is enough."
        ),
        TenantWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the tenant with remote tenants get (the same --tenant): its revision still \
             --expected-revision means the disable was not applied and may be run again; below \
             it, --expected-revision was too high, so the disable was not applied (the service \
             refuses it, stale_revision), but do not simply run it again: check that --tenant is \
             the tenant intended, review its current state and write afresh at its actual \
             revision; past it and disabled, the write committed (this one or another): do not \
             run it again; past it otherwise, another write intervened: review before writing. \
             A disable is never gated: no pending operation is from it, and a repeat of an \
             applied disable is refused (stale_revision), so this read is enough."
        ),
    }
}

/// The failure of a tenant write, as [`server_written`]'s: exit 1 for a
/// refusal, with the hint of a `stale_revision` (an update, a disable) or a
/// `tenant_disabled` (an update that changes a disabled tenant's name);
/// exit 5 when it was sent and its outcome is unknown, with the reads that
/// reconcile it ([`TENANT_PENDING`], [`TENANT_UNACCEPTED`], [`REFUSED_NAME`]
/// for another unknown outcome of a name the service refuses, else
/// [`tenant_reconcile`]); else 6. No hint repeats an ID or a value.
fn tenant_written(write: &TenantWriteFlags, sent: &TenantWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(TENANT_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(TENANT_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_NAME
        } else {
            tenant_reconcile(write)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence, as a resource server
    // write's: the service answers no `stale_revision` to a create and no
    // `tenant_disabled` but to a full replace.
    let hint = match (write, &error) {
        (TenantWriteFlags::Update { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the tenant with remote \
             tenants get --json (the same --tenant) and compare its revision with \
             --expected-revision, its name with --name and its status with --status, each as a \
             JSON value, before writing again: equal values show what the tenant holds now, not \
             which write set them"
        }
        (TenantWriteFlags::Disable { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the tenant with remote \
             tenants get (the same --tenant) and compare its revision with --expected-revision \
             and its status with disabled before writing again: a disabled tenant shows its \
             state now, not which write disabled it"
        }
        (TenantWriteFlags::Update { .. }, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and a disabled tenant takes only a write that keeps its \
             name (a disable, or an update naming its stored name, which may enable it): read it \
             with remote tenants get --json (the same --tenant) and compare its name with --name \
             as a JSON value"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A principal write: the body built from the flags (one over the route's
/// bound is exit 3, nothing sent; no name the column stores reaches it),
/// then the credential files, then the instance read and the write on one
/// connection; its answer printed as a tenant write's, the applied
/// principal as `get` prints it.
pub fn run_principal_write(flags: &RemotePrincipalWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let tenant = flags.tenant.clone();
    let built = match &flags.write {
        PrincipalWriteFlags::Create {
            name: principal_name,
            enabled,
        } => PrincipalWrite::create(tenant, principal_name.as_str(), *enabled),
        PrincipalWriteFlags::Update {
            principal,
            name: principal_name,
            enabled,
            expected_revision,
        } => PrincipalWrite::update(
            tenant,
            principal.clone(),
            principal_name.as_str(),
            *enabled,
            *expected_revision,
        ),
        PrincipalWriteFlags::Disable {
            principal,
            expected_revision,
        } => Ok(PrincipalWrite::disable(
            tenant,
            principal.clone(),
            *expected_revision,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(error) => return Failure::Io(format!("{name}: {error}")).into(),
    };
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_principal(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(principal)) => Outcome {
            output: shown(&principal, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a principal write (its 202 is an error,
        // `PrincipalWrite::answer`): if it were, it is the same
        // contradiction.
        Ok(Written::Pending(_)) => principal_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => principal_written(&flags.write, &write, error).into(),
    }
}

/// How a tenant's principals are read whole: with `--json`, page by page.
macro_rules! principals_listed {
    () => {
        "remote principals list --json (the same --tenant), every page (run it again with --after \
         set to each page's next until next is null)"
    };
}

/// [`contradicted!`] for a principal create or update whose name the
/// column never stores ([`ReadFailure::UnacceptedBody`]). The command line
/// sends none (it refuses such a `--name` before any connection): it and
/// [`REFUSED_PRINCIPAL_NAME`] are kept as defence, so that every failure of
/// [`write_principal`] has its reconcile.
const PRINCIPAL_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its name is one the service never stores (an \
     empty one, one over 2048 bytes, or one holding a control character; it cannot apply such a \
     body as sent)",
    "the tenant's principals with remote principals list --json (the same --tenant, every page, \
     following next with --after)"
);

/// [`contradicted!`] for the 202 (pending) status to a principal write,
/// which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const PRINCIPAL_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every principal \
     write at once)",
    "the tenant's principals with remote principals list --json (the same --tenant, every page, \
     following next with --after)"
);

/// What to do after the unknown outcome of a principal create or update
/// whose name the column never stores (`sends_unaccepted_body`) when no 2xx
/// was seen, as [`REFUSED_NAME`]: the name is to be corrected before any
/// write. It claims no answer: which refusal comes first depends on more
/// than the name (a missing tenant or principal, a stale revision or a
/// disabled tenant is answered before a name the database refuses).
const REFUSED_PRINCIPAL_NAME: &str = "Reconcile first: this write's name is one the service never \
                                      stores (an empty one, one over 2048 bytes, or one holding \
                                      a control character); the service cannot apply such a \
                                      body as sent, so correct --name before writing again.";

/// What to run, after a principal write's exit 5, before it is run again,
/// as [`tenant_reconcile`]: no write is ever gated. A create's ID is the
/// service's; its name is unique among the tenant's workload principals
/// (`principal_tenant_id_kind_name_key`) but not fixed (an update changes
/// it), so a workload principal of that name shows the name held (by this
/// create or another write: not which), and none is inconclusive: an
/// update can have given an applied create's principal another name, and a
/// repeat would then make a second principal, so the principals not known
/// before are reviewed and independent confirmation is asked for, as for a
/// checker create. An update or a disable is checked against the stored
/// revision, one below `--expected-revision` read as for a tenant (not
/// applied, written afresh at the stored revision, never repeated as it
/// is); past it, an update's name and status are compared as JSON values,
/// read with `--json` (the default output's `\u{..}` escapes are not JSON),
/// a disable's status. A repeat of an applied one is refused
/// (`stale_revision`), so the read is enough.
const fn principal_reconcile(write: &PrincipalWriteFlags) -> &'static str {
    match write {
        PrincipalWriteFlags::Create { .. } => concat!(
            settled!(),
            "read the tenant's principals with ",
            principals_listed!(),
            ". A create has no idempotency key. A principal's name is unique among the tenant's \
             principals of one kind, so a workload principal whose name equals --name as a JSON \
             string means the name is held (by this create or another write; the list does not \
             show which): do not run this create again. None is inconclusive: an update can have \
             given another name to a principal this create made (the list shows no history), and \
             a repeat would then make a second principal; so review each principal of that list \
             not known before (its id, kind, name, status and created_at, against when this \
             command ran), and get independent confirmation outside this command (from the \
             tenant's other operators) that no principal was created by this write before \
             running it again. A create is never gated: no pending operation is from it."
        ),
        PrincipalWriteFlags::Update { .. } => concat!(
            settled!(),
            "read the principal with remote principals get --json (the same --tenant and \
             --principal): its revision still --expected-revision means the update was not \
             applied and may be run again; below it, --expected-revision was too high, so the \
             update was not applied (the service refuses it, stale_revision), but do not simply \
             run it again: check that --tenant and --principal name the principal intended, \
             review its current state and write afresh at its actual revision; past it, compare \
             its name with --name and its status with --status, each as a JSON value: both \
             equal, it holds what was sent (this write or another committed it): do not run it \
             again; either differing, another write intervened: review before writing. An \
             update is never gated: no pending operation is from it, and a repeat of an applied \
             update is refused (stale_revision), so this read is enough."
        ),
        PrincipalWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the principal with remote principals get (the same --tenant and --principal): \
             its revision still --expected-revision means the disable was not applied and may be \
             run again; below it, --expected-revision was too high, so the disable was not \
             applied (the service refuses it, stale_revision), but do not simply run it again: \
             check that --tenant and --principal name the principal intended, review its current \
             state and write afresh at its actual revision; past it and disabled, the write \
             committed (this one or another): do not run it again; past it otherwise, another \
             write intervened: review before writing. A disable is never gated: no pending \
             operation is from it, and a repeat of an applied disable is refused \
             (stale_revision), so this read is enough."
        ),
    }
}

/// The failure of a principal write, as [`tenant_written`]'s: exit 1 for a
/// refusal, with the hint of a `conflict` (a create, an update: the name is
/// held), a `stale_revision` (an update, a disable) or a `tenant_disabled`
/// (a create, an update); exit 5 when it was sent and its outcome is
/// unknown, with the reads that reconcile it ([`PRINCIPAL_PENDING`],
/// [`PRINCIPAL_UNACCEPTED`], [`REFUSED_PRINCIPAL_NAME`] for another unknown
/// outcome of a name the column refuses, else [`principal_reconcile`]);
/// else 6. No hint repeats an ID or a value.
fn principal_written(
    write: &PrincipalWriteFlags,
    sent: &PrincipalWrite,
    error: RemoteError,
) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(PRINCIPAL_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(PRINCIPAL_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_PRINCIPAL_NAME
        } else {
            principal_reconcile(write)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence, as a tenant write's:
    // the service answers no `conflict` to a disable (it keeps the name),
    // no `stale_revision` to a create, and no `tenant_disabled` to a
    // disable (the short disable applies in a disabled tenant).
    let hint = match (write, &error) {
        (PrincipalWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "a workload principal of this name exists in the tenant already, enabled or not (a \
             name is unique among a tenant's principals of one kind); if an earlier create may \
             have committed, look for it in remote principals list --json (the same --tenant, \
             every page), comparing each name with --name as a JSON string: the principal \
             holding the name now does not show which write created it"
        }
        (PrincipalWriteFlags::Update { .. }, RemoteError::Refused("conflict")) => {
            "another principal of the same kind in the tenant holds this name, enabled or not: \
             find it in remote principals list --json (the same --tenant, every page), comparing \
             each name with --name as a JSON string, before choosing another --name"
        }
        (PrincipalWriteFlags::Update { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the principal with \
             remote principals get --json (the same --tenant and --principal) and compare its \
             revision with --expected-revision, its name with --name and its status with \
             --status, each as a JSON value, before writing again: equal values show what the \
             principal holds now, not which write set them"
        }
        (PrincipalWriteFlags::Disable { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the principal with \
             remote principals get (the same --tenant and --principal) and compare its revision \
             with --expected-revision and its status with disabled before writing again: a \
             disabled principal shows its state now, not which write disabled it"
        }
        (PrincipalWriteFlags::Create { .. }, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and a disabled tenant takes no new principal: read it with \
             remote tenants get (the same --tenant)"
        }
        (PrincipalWriteFlags::Update { .. }, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and in a disabled tenant a principal takes only a write that \
             keeps its name and leaves it disabled (a disable, or an update naming its stored \
             name with --status disabled): read the principal with remote principals get --json \
             (the same --tenant and --principal) and compare its name with --name as a JSON \
             value"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A service identity write: the credential files, then (a create, an
/// update) the `--body` file, read and checked as a resource server's,
/// then the instance read and the write on one connection; its
/// answer printed as a resource server write's, the applied service
/// identity as `get` prints it.
pub fn run_service_write(flags: &RemoteServiceWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let tenant = flags.tenant.clone();
    let built = match &flags.write {
        ServiceWriteFlags::Create { body } => read_body(body).map_err(failure).and_then(|file| {
            ServiceWrite::create(tenant, &file).map_err(|error| body_failure(name, error))
        }),
        ServiceWriteFlags::Update {
            service,
            body,
            expected_revision,
        } => read_body(body).map_err(failure).and_then(|file| {
            ServiceWrite::update(tenant, service.clone(), &file, *expected_revision)
                .map_err(|error| body_failure(name, error))
        }),
        ServiceWriteFlags::Disable {
            service,
            expected_revision,
        } => Ok(ServiceWrite::disable(
            tenant,
            service.clone(),
            *expected_revision,
        )),
        ServiceWriteFlags::Audience {
            service,
            server,
            added,
            expected_revision,
        } => Ok(ServiceWrite::audience(
            tenant,
            service.clone(),
            server.clone(),
            *added,
            *expected_revision,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_service(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(service)) => Outcome {
            output: shown(&service, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for a service identity write (its 202 is an
        // error, `ServiceWrite::answer`): if it were, it is the same
        // contradiction.
        Ok(Written::Pending(_)) => service_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => service_written(&flags.write, &write, error).into(),
    }
}

/// How a tenant's service identities are read whole: with `--json`, page
/// by page.
macro_rules! services_listed {
    () => {
        "remote services list --json (the same --tenant), every page (run it again with --after \
         set to each page's next until next is null)"
    };
}

/// [`contradicted!`] for a service identity create or full replace whose
/// body the service never applies as sent ([`ReadFailure::UnacceptedBody`]).
const SERVICE_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its body lacks a member the service requires, \
     holds one it does not take, or holds one in a form or of a value the service or its \
     database refuses (it cannot apply such a body as sent)",
    "the tenant's service identities with remote services list --json (the same --tenant, every \
     page, following next with --after)"
);

/// [`contradicted!`] for the 202 (pending) status to a service identity
/// write, which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const SERVICE_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every service \
     identity write at once)",
    "the tenant's service identities with remote services list --json (the same --tenant, every \
     page, following next with --after)"
);

/// What to do after the unknown outcome of a service identity create or
/// full replace whose body the service never applies as sent
/// (`sends_unaccepted_body`) when no 2xx was seen, as [`REFUSED_BODY`]: the
/// body is to be checked before any write. It names no member's value and
/// claims no answer: which refusal comes first depends on more than the
/// body (a missing tenant or service, or a stale revision, is answered
/// before a value the database refuses).
const REFUSED_SERVICE_BODY: &str = "Reconcile first: this write's body lacks a member the \
                                    service requires, holds one it does not take, or holds one \
                                    in a form or of a value the service or its database refuses \
                                    (a name, a scope or an audience it never stores, an audience \
                                    twice, more than 1,024 audiences, or constraints nested \
                                    deeper or holding a number larger than it reads); the \
                                    service cannot apply such a body as sent, so check and \
                                    correct the body before writing again.";

/// What to run, after a service identity write's exit 5, before it is run
/// again, as [`principal_reconcile`]: no write is ever gated. A create's ID
/// is the service's; the name it sends is unique among the tenant's
/// service identities and among its service principals, but fixed in
/// neither (an update changes the identity's, a principal update the
/// principal's), so an identity or a service principal of that name shows
/// the name held (by this create or another write: not which), and none is
/// inconclusive: the identities not known before are reviewed and
/// independent confirmation is asked for. Every other write is checked
/// against the stored revision, one below `--expected-revision` read as for
/// a principal (not applied, written afresh at the stored revision, never
/// repeated as it is); past it, what the write sets is compared as JSON
/// values, read with `--json`: a full replace's `name`, `status`,
/// `max_scopes` and `max_resource_constraints`; the short disable's
/// (`short`, a disable or an update of `status` `disabled` alone) status;
/// an audience write's `--resource-server` in `resource_server_ids` or
/// not. A repeat of an applied one is refused (its revision has moved), so
/// the read is enough.
const fn service_reconcile(write: &ServiceWriteFlags, short: bool) -> &'static str {
    match write {
        ServiceWriteFlags::Create { .. } => concat!(
            settled!(),
            "read the tenant's service identities with ",
            services_listed!(),
            ", and its service principals with remote principals list --json (the same --tenant, \
             every page). A create has no idempotency key. A name is unique among a tenant's \
             service identities and among its service principals, so a service identity, or a \
             service principal, whose name equals the body's name as a JSON string means the \
             name is held (by this create or another write; the lists do not show which): do not \
             run this create again. None is inconclusive: updates can have given other names to \
             the service identity and the service principal this create made (the lists show no \
             history), and a repeat would then make a second service; so review each service \
             identity of that list not known before (its id, name, status and revision, against \
             when this command ran), and get independent confirmation outside this command (from \
             the tenant's other operators) that no service was created by this write before \
             running it again. A create is \
             never gated: no pending operation is from it."
        ),
        ServiceWriteFlags::Update { .. } if !short => concat!(
            settled!(),
            "read the service with remote services get --json (the same --tenant and --service): \
             its revision still --expected-revision means the update was not applied and may be \
             run again; below it, --expected-revision was too high, so the update was not \
             applied (the service refuses it, stale_revision), but do not simply run it again: \
             check that --tenant and --service name the service intended, review its current \
             state and write afresh at its actual revision; past it, compare its name, status, \
             max_scopes (element for element, in order) and max_resource_constraints with the \
             body's, each as a JSON value (an object's members in any order, a number by its \
             value): all equal, it holds what was sent (this write or another committed it): do \
             not run it again; any differing, another write intervened: review before writing. \
             An update is never gated: no pending operation is from it, and a repeat of an \
             applied update is refused (its revision has moved), so this read is enough."
        ),
        ServiceWriteFlags::Update { .. } | ServiceWriteFlags::Disable { .. } => concat!(
            settled!(),
            "read the service with remote services get (the same --tenant and --service): its \
             revision still --expected-revision means the disable was not applied and may be run \
             again; below it, --expected-revision was too high, so the disable was not applied \
             (the service refuses it, stale_revision), but do not simply run it again: check \
             that --tenant and --service name the service intended, review its current state and \
             write afresh at its actual revision; past it and disabled, the write committed \
             (this one or another): do not run it again; past it otherwise, another write \
             intervened: review before writing. A disable is never gated: no pending operation \
             is from it, and a repeat of an applied disable is refused (its revision has moved), \
             so this read is enough."
        ),
        ServiceWriteFlags::Audience { added: true, .. } => concat!(
            settled!(),
            "read the service with remote services get --json (the same --tenant and --service): \
             its revision still --expected-revision means the add was not applied and may be run \
             again; below it, --expected-revision was too high, so the add was not applied (the \
             service refuses it, stale_revision), but do not simply run it again: check that \
             --tenant and --service name the service intended, review its current state and \
             write afresh at its actual revision; past it, look for --resource-server in its \
             resource_server_ids, comparing each with it as a JSON string: there, the audience is \
             listed (this write or another added it): do not run it again; absent, another write \
             intervened: review before writing. An audience add is never gated: no pending \
             operation is from it, and a repeat of an applied add is refused (its revision has \
             moved), so this read is enough."
        ),
        ServiceWriteFlags::Audience { added: false, .. } => concat!(
            settled!(),
            "read the service with remote services get --json (the same --tenant and --service): \
             its revision still --expected-revision means the removal was not applied and may be \
             run again; below it, --expected-revision was too high, so the removal was not \
             applied (the service refuses it, stale_revision), but do not simply run it again: \
             check that --tenant and --service name the service intended, review its current \
             state and write afresh at its actual revision; past it, look for --resource-server \
             in its resource_server_ids, comparing each with it as a JSON string: absent, the \
             audience is out of the set (this write or another removed it): do not run it again; \
             there, another write intervened: review before writing. An audience removal is \
             never gated: no pending operation is from it, and a repeat of an applied removal is \
             refused (its revision has moved, or the audience is not listed), so this read is \
             enough."
        ),
    }
}

/// The failure of a service identity write, as [`principal_written`]'s:
/// exit 1 for a refusal, with the hint of a `conflict` (a create: the name
/// is held, or, where it sends audiences, one cannot be listed; a full
/// replace: the name is held; an add: the audience cannot be listed), a
/// `stale_revision` (all but a create), a `tenant_disabled` (a create, a
/// full replace, an add) or a removal's `not_found`; exit 5 when it was
/// sent and its outcome is unknown, with the reads that reconcile it
/// ([`SERVICE_PENDING`], [`SERVICE_UNACCEPTED`], [`REFUSED_SERVICE_BODY`]
/// for another unknown outcome of a body the service refuses, else
/// [`service_reconcile`]); else 6. No hint repeats an ID or a value.
fn service_written(write: &ServiceWriteFlags, sent: &ServiceWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(SERVICE_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(SERVICE_UNACCEPTED);
        }
        _ => {}
    }
    let short = sent.is_short_disable();
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_SERVICE_BODY
        } else {
            service_reconcile(write, short)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence, as a principal
    // write's: the service answers no `stale_revision` to a create, no
    // `conflict` to the short disable or a removal, and no
    // `tenant_disabled` to the short disable or a removal (both apply in a
    // disabled tenant).
    let hint = match (write, &error) {
        (ServiceWriteFlags::Create { .. }, RemoteError::Refused("conflict"))
            if sent.sends_audiences() =>
        {
            "a service identity of the tenant, or a principal of the tenant of kind service, \
             holds the body's name already, enabled or not (a name is unique among the tenant's \
             service identities and among its principals of one kind), or an audience the body \
             lists is not assigned to the tenant, is assigned by a disabled assignment, or is \
             listed twice: look for the name in remote services list --json and, among the \
             principals of kind service, in remote principals list --json (the same --tenant, \
             every page), comparing each name with the body's as a JSON string, and for each \
             audience's assignment in remote \
             tenant-assignments list --json (--resource-server set to the audience, every page), \
             comparing each tenant_id with --tenant as a JSON string and reading its status: the \
             service holding the name now does not show which write created it"
        }
        (ServiceWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "a service identity of the tenant, or a principal of the tenant of kind service, \
             holds the body's name already, enabled or not (a name is unique among the tenant's \
             service identities and among its principals of one kind); if an earlier create may \
             have committed, look for it in remote services list --json and, among the \
             principals of kind service, in remote principals list --json (the same --tenant, \
             every page), comparing each name with the body's as a JSON string: the service \
             holding the name now does not show which write created it"
        }
        (ServiceWriteFlags::Update { .. }, RemoteError::Refused("conflict")) if !short => {
            "another service identity of the tenant holds the body's name, enabled or not: find \
             it in remote services list --json (the same --tenant, every page), comparing each \
             name with the body's as a JSON string, before choosing another name"
        }
        (ServiceWriteFlags::Update { .. }, RemoteError::Refused("stale_revision")) if !short => {
            "if an earlier attempt of this write may have committed, read the service with remote \
             services get --json (the same --tenant and --service) and compare its revision with \
             --expected-revision, and its name, status, max_scopes and max_resource_constraints \
             with the body's, each as a JSON value, before writing again: equal values show what \
             the service holds now, not which write set them"
        }
        (
            ServiceWriteFlags::Update { .. } | ServiceWriteFlags::Disable { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the service with remote \
             services get (the same --tenant and --service) and compare its revision with \
             --expected-revision and its status with disabled before writing again: a disabled \
             service shows its state now, not which write disabled it"
        }
        (ServiceWriteFlags::Audience { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the service with remote \
             services get --json (the same --tenant and --service) and compare its revision with \
             --expected-revision and look for --resource-server in its resource_server_ids, \
             comparing each with it as a JSON string, before writing again"
        }
        (ServiceWriteFlags::Create { .. }, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and a disabled tenant takes no new service: read it with \
             remote tenants get (the same --tenant)"
        }
        (ServiceWriteFlags::Update { .. }, RemoteError::Refused("tenant_disabled")) if !short => {
            "the tenant is disabled, and in a disabled tenant a service takes only a write that \
             changes nothing but its status to disabled (a disable, or an update whose name, \
             max_scopes and max_resource_constraints equal the stored ones, with status \
             disabled): read the service with remote services get --json (the same --tenant and \
             --service) and compare those members with the body's as JSON values"
        }
        (ServiceWriteFlags::Audience { added: true, .. }, RemoteError::Refused("conflict")) => {
            "the resource server is among the service's audiences already, is not assigned to the \
             tenant or only by a disabled assignment, or the service holds 1,024 audiences: read \
             the service with remote services get --json (the same --tenant and --service) and \
             look for --resource-server in its resource_server_ids, and the tenant's assignment \
             with remote tenant-assignments list --json (the same --resource-server), every page \
             (run it again with --after set to each page's next until next is null), comparing \
             each tenant_id with --tenant as a JSON string and reading its status"
        }
        (
            ServiceWriteFlags::Audience { added: true, .. },
            RemoteError::Refused("tenant_disabled"),
        ) => {
            "the tenant is disabled, and a disabled tenant's services take no new audience: read \
             it with remote tenants get (the same --tenant)"
        }
        (ServiceWriteFlags::Audience { added: false, .. }, RemoteError::Refused("not_found")) => {
            "no such tenant or service of it, or the resource server is not among the service's \
             audiences: read the service with remote services get --json (the same --tenant and \
             --service) and look for --resource-server in its resource_server_ids, comparing \
             each with it as a JSON string"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A principal binding write: the credential files, then (a create, an
/// update) the `--body` file, read and checked as a trust source's, its
/// flags' members appended, then the instance read and the write on one
/// connection; its answer printed as a trust source write's, applied (the
/// binding as `get` prints it) or pending.
pub fn run_binding_write(flags: &RemoteBindingWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let tenant = flags.tenant.clone();
    let built = match &flags.write {
        BindingWriteFlags::Create {
            body,
            acknowledge_widening,
        } => read_body(body).map_err(failure).and_then(|file| {
            BindingWrite::create(tenant, &file, *acknowledge_widening)
                .map_err(|error| body_failure(name, error))
        }),
        BindingWriteFlags::Update {
            binding,
            body,
            expected_revision,
            acknowledge_widening,
        } => read_body(body).map_err(failure).and_then(|file| {
            BindingWrite::update(
                tenant,
                binding.clone(),
                &file,
                *expected_revision,
                *acknowledge_widening,
            )
            .map_err(|error| body_failure(name, error))
        }),
        BindingWriteFlags::Disable {
            binding,
            expected_revision,
        } => Ok(BindingWrite::disable(
            tenant,
            binding.clone(),
            *expected_revision,
        )),
        BindingWriteFlags::Delete {
            binding,
            expected_revision,
            acknowledge_widening,
        } => Ok(BindingWrite::delete(
            tenant,
            binding.clone(),
            *expected_revision,
            *acknowledge_widening,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_binding(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(binding)) => Outcome {
            output: shown(&binding, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => binding_written(&flags.write, &write, error).into(),
    }
}

/// How a tenant's principal bindings are read whole: with `--json`, page
/// by page.
macro_rules! bindings_listed {
    () => {
        "remote bindings list --json (the same --tenant), every page (run it again with --after \
         set to each page's next until next is null)"
    };
}

/// What a stored revision below `--expected-revision` means for a binding
/// write (`$verb`): not applied, never repeated as it is.
macro_rules! binding_below {
    ($verb:literal) => {
        concat!(
            "below it, --expected-revision was too high, so the ",
            $verb,
            " was not applied (the service refuses it at that revision), but do not simply run \
             it again: check that --tenant and --binding name the binding intended, review its \
             current state and write afresh at its actual revision"
        )
    };
}

/// How a pending binding operation's plan is compared with a create's or a
/// full replace's body: the plan holds each body member under its name,
/// `claim_match_policy` an object of strings.
macro_rules! binding_matched {
    ($members:literal, $adds:literal) => {
        concat!(
            decoded!(),
            ", then compare its ",
            $members,
            " with the body's as JSON strings and its claim_match_policy with the body's as an \
             object of strings (the same claims and values, in any order); the plan adds ",
            $adds,
            ". "
        )
    };
}

/// [`contradicted!`] for a principal binding create or delete sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]).
const BINDING_CONTRADICTED: &str = contradicted!(
    "this write, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged principal binding create and delete)",
    "the tenant's bindings with remote bindings list --json (the same --tenant, every page, \
     following next with --after)"
);

/// [`contradicted!`] for a principal binding update to the status
/// `enabled` sent without `--acknowledge-widening`
/// ([`ReadFailure::Unacknowledged`]): every such update widens.
const BINDING_ENABLE_CONTRADICTED: &str = contradicted!(
    "this update to the status enabled, sent without --acknowledge-widening, with a 2xx \
     (success) status, which it never does (it refuses every unacknowledged principal binding \
     update to enabled)",
    "the binding with remote bindings get --json (the same --tenant and --binding)"
);

/// [`contradicted!`] for the 202 (pending) status to another principal
/// binding update sent without `--acknowledge-widening`
/// ([`ReadFailure::UnacknowledgedPending`]).
const BINDING_PENDING: &str = contradicted!(
    "this update, sent without --acknowledge-widening, with a pending (202) status, which it \
     never does (it applies a disable-only update at once and refuses any other unacknowledged \
     update)",
    "the binding with remote bindings get --json (the same --tenant and --binding)"
);

/// [`contradicted!`] for the 202 (pending) status to a principal binding
/// disable or short disable, which the service applies at once and never
/// queues ([`ReadFailure::NeverPending`]).
const BINDING_DISABLE_PENDING: &str = contradicted!(
    "this disable with a pending (202) status, which it never does (it applies every principal \
     binding disable at once)",
    "the binding with remote bindings get (the same --tenant and --binding)"
);

/// [`contradicted!`] for a principal binding create or full replace whose
/// body the service never applies or queues as sent
/// ([`ReadFailure::UnacceptedBody`]).
const BINDING_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its body lacks a member the service requires, \
     holds one it does not take, or holds one in a form or of a value the service or its \
     database refuses (it cannot apply or queue such a body as sent)",
    "the tenant's bindings with remote bindings list --json (the same --tenant, every page, \
     following next with --after)"
);

/// What to do after the unknown outcome of a principal binding create or
/// full replace whose body the service never applies or queues as sent
/// (`sends_unaccepted_body`) when no 2xx was seen, as [`REFUSED_BODY`]. It
/// names no member's value and claims no answer: which refusal comes first
/// depends on more than the body.
const REFUSED_BINDING_BODY: &str = "Reconcile first: this write's body lacks a member the \
                                    service requires, holds one it does not take, or holds one \
                                    in a form or of a value the service or its database refuses \
                                    (a name, a profile, a claim policy or an id it never stores, \
                                    a claim policy without a claim its profile requires, or, \
                                    with --acknowledge-widening, an update of the status alone); \
                                    the service cannot apply or queue such a body as sent, so \
                                    check and correct the body before writing again.";

/// What to run, after the exit 5 of a principal binding disable or short
/// disable (never gated, applied in a disabled tenant too), before it is
/// run again.
const BINDING_DISABLE_RECONCILE: &str = concat!(
    settled!(),
    "read the binding with remote bindings get (the same --tenant and --binding): its revision \
     still --expected-revision means the disable was not applied and may be run again; ",
    binding_below!("disable"),
    "; past it and disabled, the write committed (this one or another): do not run it again; \
     past it otherwise, another write intervened: review before writing; no such binding, \
     another write deleted it: review before writing. A disable is never gated: no pending \
     operation is from it, and a repeat of an applied disable is refused (its revision has \
     moved), so this read is enough."
);

/// What to run, after a principal binding write's exit 5, before it is run
/// again ("Reconcile first"), as [`reconcile`] for a trust source write:
/// never run by the command itself. Without `--acknowledge-widening` the
/// service refuses every create and every delete before it writes anything
/// and leaves no update pending (it applies a disable-only one and refuses
/// any other), so only a write with the flag can have left a pending
/// operation, and even then an equivalent one may be an earlier command's.
/// A create's name is unique among the tenant's bindings but fixed by
/// nothing (an update changes it, a delete frees it), and a create under
/// the gate reads no name, so a repeat queues another operation whatever
/// the name: a match is only a candidate. Every other write is checked
/// against the stored revision: at, below and past `--expected-revision`,
/// and a binding no longer found.
const fn binding_reconcile(write: &BindingWriteFlags, short: bool) -> &'static str {
    match write {
        BindingWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every principal binding create \
             before it writes anything, so nothing was created by this command and no operation \
             is pending from it. If the create is intended, review it, then run it with \
             --acknowledge-widening."
        }
        BindingWriteFlags::Create { .. } => concat!(
            settled!(),
            listed!(),
            "a pending principal_binding_create whose plan holds the values of this body ",
            equivalent!(),
            binding_matched!(
                "name, profile, status, trust_source_id and workload_principal_id",
                "binding_id, requester_credential_id, trust_source and workload_principal"
            ),
            "Then read the tenant's bindings with ",
            bindings_listed!(),
            ": a binding whose name equals the body's name as a JSON string may be this \
             create's or another write's (the list shows neither which nor its history). Compare \
             its trust_source_id and workload_principal_id with the body's as JSON strings: no \
             write changes them, so either differing rules it out (it is not this create's \
             binding: read on as for none). Both equal, compare its profile and status with the \
             body's as JSON strings and its claim_match_policy \
             with the body's as an object of strings (the same claims and values, in any order): \
             all equal, it holds what was sent (this write or another committed it): do not run \
             this create again; any differing, another write intervened (on this create's \
             binding or another's): review before writing. None is inconclusive: an update can \
             have given another name to a binding this create made, or a delete removed it, and \
             a create left pending reads no name, so a repeat queues another operation whatever \
             the name. So in every case, before running this create again, get independent \
             confirmation outside this command (from the tenant's other operators and approvers) \
             that no binding was created and no operation queued by this write.",
            unqueued!("a pending create leaves no binding")
        ),
        BindingWriteFlags::Update { .. } if short => BINDING_DISABLE_RECONCILE,
        BindingWriteFlags::Disable { .. } => BINDING_DISABLE_RECONCILE,
        BindingWriteFlags::Update {
            acknowledge_widening: false,
            ..
        } => concat!(
            settled!(),
            "read the binding with remote bindings get --json (the same --tenant and --binding). \
             Without --acknowledge-widening the service applies only a disable-only update, \
             refuses any other and leaves none pending, so no pending operation is from this \
             command. Its revision still --expected-revision means the update was not applied \
             and may be run again; ",
            binding_below!("update"),
            "; past it, compare its name, profile and status with the body's as JSON strings and \
             its claim_match_policy with the body's as an object of strings (the same claims and \
             values, in any order): all equal, it holds what was sent (this write or another \
             committed it): do not run it again; any differing, another write intervened: review \
             before writing; no such binding, another write deleted it: review before writing."
        ),
        BindingWriteFlags::Update { .. } => concat!(
            settled!(),
            listed!(),
            "a pending principal_binding_update whose expected_revision is --expected-revision \
             and whose plan holds --binding (as binding_id) and the values of this body ",
            equivalent!(),
            binding_matched!(
                "name, profile and status",
                "binding_id, changed, prior and requester_credential_id"
            ),
            "Then read the binding with remote bindings get --json (the same --tenant and \
             --binding): its revision still --expected-revision with no equivalent proposal \
             means the update had not applied when read; ",
            binding_below!("update"),
            "; past it, compare its name, profile and status with the body's as JSON strings and \
             its claim_match_policy with the body's as an object of strings (the same claims and \
             values, in any order): all equal, it holds what was sent (this write or another \
             committed it, perhaps another operator's equivalent proposal approved): do not run \
             it again; any differing, another write intervened: review before writing; no such \
             binding, another write deleted it: review before writing. Run it again only with \
             independent confirmation outside this command (from the tenant's other operators \
             and approvers) that this write neither applied nor queued the update.",
            unqueued!("a pending update leaves the revision unchanged")
        ),
        BindingWriteFlags::Delete {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every principal binding delete \
             before it writes anything, so nothing was deleted by this command and no operation \
             is pending from it. If the delete is intended, review it, then run it with \
             --acknowledge-widening."
        }
        BindingWriteFlags::Delete { .. } => concat!(
            settled!(),
            listed!(),
            "a pending principal_binding_delete whose expected_revision is --expected-revision \
             and whose plan's binding_id is --binding ",
            equivalent!(),
            "Then read the binding with remote bindings get (the same --tenant and --binding): \
             no such binding means it is deleted (by this delete or by another write; the read \
             does not show which), or that --tenant and --binding name none: do not run it \
             again; its revision still --expected-revision with no equivalent proposal means the \
             delete had not applied when read; ",
            binding_below!("delete"),
            "; past it, another write intervened: review before writing.",
            unqueued!("a pending delete leaves the binding as it was")
        ),
    }
}

/// The failure of a principal binding write: exit 1 for a refusal, with
/// the hint of a `widening_not_acknowledged` (a write that widens, sent
/// without `--acknowledge-widening`), a `stale_revision` (all but a
/// create), a `conflict` (a create, a full replace, a delete) or a
/// `tenant_disabled` (a create, a full replace, a delete); exit 5 when it
/// was sent and its outcome is unknown, with the reads that reconcile it
/// (a status the service never answers to the write as sent, which
/// contradicts it: [`BINDING_CONTRADICTED`], [`BINDING_ENABLE_CONTRADICTED`],
/// [`BINDING_PENDING`], [`BINDING_DISABLE_PENDING`]; a 2xx to a body it
/// refuses, [`BINDING_UNACCEPTED`]; [`REFUSED_BINDING_BODY`] for another
/// unknown outcome of such a body, else [`binding_reconcile`]); else 6. No
/// hint repeats an ID or a value.
fn binding_written(write: &BindingWriteFlags, sent: &BindingWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    let contradiction = match (&error, write) {
        (
            RemoteError::WriteFailed(ReadFailure::Unacknowledged),
            BindingWriteFlags::Update { .. },
        ) => Some(BINDING_ENABLE_CONTRADICTED),
        (RemoteError::WriteFailed(ReadFailure::Unacknowledged), _) => Some(BINDING_CONTRADICTED),
        (RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending), _) => Some(BINDING_PENDING),
        (RemoteError::WriteFailed(ReadFailure::NeverPending), _) => Some(BINDING_DISABLE_PENDING),
        (RemoteError::WriteFailed(ReadFailure::UnacceptedBody), _) => Some(BINDING_UNACCEPTED),
        _ => None,
    };
    if let Some(text) = contradiction {
        return Failure::Unknown(message).with_line(text);
    }
    let short = sent.is_short_disable();
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_BINDING_BODY
        } else {
            binding_reconcile(write, short)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The widening hint repeats with the flag: never once it was given, and
    // never for a disable, which the service applies without it.
    let acknowledged = matches!(
        write,
        BindingWriteFlags::Create {
            acknowledge_widening: true,
            ..
        } | BindingWriteFlags::Update {
            acknowledge_widening: true,
            ..
        } | BindingWriteFlags::Delete {
            acknowledge_widening: true,
            ..
        }
    );
    // The restrictions by kind are kept as defence: the service answers no
    // `stale_revision` to a create, and no `conflict` or `tenant_disabled`
    // to a disable (it applies in a disabled tenant too).
    let hint = match (write, &error) {
        (_, RemoteError::Refused("widening_not_acknowledged")) if !acknowledged && !short => {
            "this write widens access: review it, then repeat with --acknowledge-widening"
        }
        (BindingWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "another binding of the tenant holds the body's name, enabled or not, or the body's \
             trust_source_id or workload_principal_id names no trust source or no workload \
             principal of the tenant: if an earlier create may have committed, look for the name \
             in remote bindings list --json (the same --tenant, every page), comparing each name \
             with the body's as a JSON string: the binding holding the name now does not show \
             which write created it"
        }
        (BindingWriteFlags::Update { .. }, RemoteError::Refused("conflict")) if !short => {
            "another binding of the tenant holds the body's name, enabled or not: find it in \
             remote bindings list --json (the same --tenant, every page), comparing each name \
             with the body's as a JSON string, before choosing another name"
        }
        (BindingWriteFlags::Delete { .. }, RemoteError::Refused("conflict")) => {
            "the binding is enabled (the service deletes only a disabled binding: disable it \
             first), or a service grant, or an open operation on one, names it: read it with \
             remote bindings get (the same --tenant and --binding)"
        }
        (BindingWriteFlags::Update { .. }, RemoteError::Refused("stale_revision")) if !short => {
            "if an earlier attempt of this write may have committed, read the binding with remote \
             bindings get --json (the same --tenant and --binding) and compare its revision with \
             --expected-revision, and its name, profile, status and claim_match_policy with the \
             body's, each as a JSON value, before writing again: equal values show what the \
             service holds now, not which write set them"
        }
        (
            BindingWriteFlags::Update { .. } | BindingWriteFlags::Disable { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the binding with remote \
             bindings get (the same --tenant and --binding) and compare its revision with \
             --expected-revision and its status with disabled before writing again: a disabled \
             binding shows its state now, not which write disabled it"
        }
        (BindingWriteFlags::Delete { .. }, RemoteError::Refused("stale_revision")) => {
            "the binding is not at --expected-revision: read it with remote bindings get (the \
             same --tenant and --binding) and review its current state before deleting it at its \
             actual revision"
        }
        (BindingWriteFlags::Create { .. }, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and a disabled tenant takes no new binding: read it with \
             remote tenants get (the same --tenant)"
        }
        (
            BindingWriteFlags::Update { .. } | BindingWriteFlags::Delete { .. },
            RemoteError::Refused("tenant_disabled"),
        ) if !short => {
            "the tenant is disabled, and in a disabled tenant a binding takes only a disable (or \
             an update whose name, profile and claim_match_policy equal the stored ones, with \
             status disabled): read it with remote tenants get (the same --tenant)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A service grant write: the credential files, then (a create, an update)
/// the `--body` file, read and checked as a trust source's, its flags'
/// members appended, then the instance read and the write on one
/// connection; its answer printed as a principal binding write's, applied
/// (the grant as `get` prints it) or pending.
pub fn run_grant_write(flags: &RemoteGrantWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.write.name();
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let tenant = flags.tenant.clone();
    let built = match &flags.write {
        GrantWriteFlags::Create {
            body,
            acknowledge_widening,
        } => read_body(body).map_err(failure).and_then(|file| {
            GrantWrite::create(tenant, &file, *acknowledge_widening)
                .map_err(|error| body_failure(name, error))
        }),
        GrantWriteFlags::Update {
            grant,
            body,
            expected_revision,
            acknowledge_widening,
        } => read_body(body).map_err(failure).and_then(|file| {
            GrantWrite::update(
                tenant,
                grant.clone(),
                &file,
                *expected_revision,
                *acknowledge_widening,
            )
            .map_err(|error| body_failure(name, error))
        }),
        GrantWriteFlags::Disable {
            grant,
            expected_revision,
        } => Ok(GrantWrite::disable(
            tenant,
            grant.clone(),
            *expected_revision,
        )),
        GrantWriteFlags::Delete {
            grant,
            expected_revision,
            acknowledge_widening,
        } => Ok(GrantWrite::delete(
            tenant,
            grant.clone(),
            *expected_revision,
            *acknowledge_widening,
        )),
        GrantWriteFlags::Add {
            grant,
            list: GrantList::Bindings,
            member,
            expected_revision,
            acknowledge_widening,
        } => Ok(GrantWrite::binding_add(
            tenant,
            grant.clone(),
            member.clone(),
            *expected_revision,
            *acknowledge_widening,
        )),
        GrantWriteFlags::Add {
            grant,
            list: GrantList::Audiences,
            member,
            expected_revision,
            acknowledge_widening,
        } => Ok(GrantWrite::audience_add(
            tenant,
            grant.clone(),
            member.clone(),
            *expected_revision,
            *acknowledge_widening,
        )),
        GrantWriteFlags::Remove {
            grant,
            list: GrantList::Bindings,
            member,
            expected_revision,
        } => Ok(GrantWrite::binding_remove(
            tenant,
            grant.clone(),
            member.clone(),
            *expected_revision,
        )),
        GrantWriteFlags::Remove {
            grant,
            list: GrantList::Audiences,
            member,
            expected_revision,
        } => Ok(GrantWrite::audience_remove(
            tenant,
            grant.clone(),
            member.clone(),
            *expected_revision,
        )),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_grant(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(grant)) => Outcome {
            output: shown(&grant, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => grant_written(&flags.write, &write, error).into(),
    }
}

/// How a tenant's service grants are read whole: with `--json`, page by
/// page.
macro_rules! grants_listed {
    () => {
        "remote grants list --json (the same --tenant), every page (run it again with --after set \
         to each page's next until next is null)"
    };
}

/// What a stored revision below `--expected-revision` means for a service
/// grant write (`$verb`): not applied, never repeated as it is.
macro_rules! grant_below {
    ($verb:literal) => {
        concat!(
            "below it, --expected-revision was too high, so the ",
            $verb,
            " was not applied (the service refuses it at that revision), but do not simply run \
             it again: check that --tenant and --grant name the grant intended, review its \
             current state and write afresh at its actual revision"
        )
    };
}

/// How a grant found by a create's name in the tenant's list is weighed: a
/// name is unique among the tenant's grants but fixed by nothing (an update
/// changes it, a delete frees it), so the grant holding it is only a
/// candidate. Its actor, target and mode no write changes, so any of them
/// differing rules it out; every other member sent, both lists of
/// reference IDs included, is compared before it is taken to hold what was
/// sent.
macro_rules! grant_candidate {
    () => {
        ": a grant whose name equals the body's name as a JSON string may be this create's or \
         another write's (the list shows neither which nor its history). Compare its \
         actor_principal_id, target_service_id and mode with the body's as JSON values: no write \
         changes them, so any differing rules it out (it is not this create's grant: read on as \
         for none). All equal, compare its allowed_binding_ids and resource_server_ids with the \
         body's as sets of JSON strings (the same IDs, in any order), and its scopes, \
         default_scopes, resource_constraints, max_ttl, valid_until, status and activation_state \
         with the body's as JSON values (an array element for element, in order; an object's \
         members in any order; a number by its value): all equal, it holds what was sent (this \
         write or another committed it): do not run this create again; any differing, another \
         write intervened (on this create's grant or another's): review before writing. None is \
         inconclusive: an update can have given another name to a grant this create made, or a \
         delete removed it"
    };
}

/// What `remote grants get --json` settles after the unknown outcome of a
/// list-set write (`$verb`, an addition or a removal) of `$flag` in the
/// grant's `$member`, `$still` what the revision unchanged means, `$there`
/// and `$absent` what the ID listed or not means.
macro_rules! grant_list_read {
    ($verb:literal, $flag:literal, $member:literal, $still:literal, $there:literal, $absent:literal) => {
        concat!(
            "read the grant with remote grants get --json (the same --tenant and --grant): its \
             revision still --expected-revision ",
            $still,
            "; ",
            grant_below!($verb),
            "; past it, look for ",
            $flag,
            " in its ",
            $member,
            ", comparing each with it as a JSON string: there, ",
            $there,
            "; absent, ",
            $absent,
            "; no such grant, another write deleted it: review before writing."
        )
    };
}

/// [`contradicted!`] for a service grant create (but a dormant
/// impersonation grant's), delete or addition sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]).
const GRANT_CONTRADICTED: &str = contradicted!(
    "this write, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged service grant create but a dormant \
     impersonation grant's, every unacknowledged delete and every unacknowledged addition)",
    "the tenant's grants with remote grants list --json (the same --tenant, every page, \
     following next with --after)"
);

/// [`contradicted!`] for a service grant update to the status `enabled`
/// sent without `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]):
/// every such update widens.
const GRANT_ENABLE_CONTRADICTED: &str = contradicted!(
    "this update to the status enabled, sent without --acknowledge-widening, with a 2xx \
     (success) status, which it never does (it refuses every unacknowledged service grant update \
     to enabled)",
    "the grant with remote grants get --json (the same --tenant and --grant)"
);

/// [`contradicted!`] for the 202 (pending) status to another service grant
/// update sent without `--acknowledge-widening`
/// ([`ReadFailure::UnacknowledgedPending`]).
const GRANT_PENDING: &str = contradicted!(
    "this update, sent without --acknowledge-widening, with a pending (202) status, which it \
     never does (it applies a disable-only update at once and refuses any other unacknowledged \
     update)",
    "the grant with remote grants get --json (the same --tenant and --grant)"
);

/// [`contradicted!`] for the 202 (pending) status to a service grant
/// disable, short disable or removal, which the service applies at once and
/// never queues ([`ReadFailure::NeverPending`]).
const GRANT_NEVER_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every service grant \
     disable and every removal from a grant's lists at once)",
    "the grant with remote grants get --json (the same --tenant and --grant)"
);

/// [`contradicted!`] for the 202 (pending) status to the create of a
/// dormant impersonation grant, which the service applies at once, flag or
/// not, and never queues ([`ReadFailure::NeverPending`]).
const GRANT_DORMANT_PENDING: &str = contradicted!(
    "this create of a dormant impersonation grant with a pending (202) status, which it never \
     does (it applies such a create at once, with --acknowledge-widening or without it)",
    "the tenant's grants with remote grants list --json (the same --tenant, every page, \
     following next with --after)"
);

/// [`contradicted!`] for a service grant create or full replace whose body
/// the service never applies or queues as sent
/// ([`ReadFailure::UnacceptedBody`]).
const GRANT_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its body lacks a member the service requires, \
     holds one it does not take, or holds one in a form or of a value the service or its \
     database refuses (it cannot apply or queue such a body as sent)",
    "the tenant's grants with remote grants list --json (the same --tenant, every page, \
     following next with --after)"
);

/// What to do after the unknown outcome of a service grant create or full
/// replace whose body the service never applies or queues as sent
/// (`sends_unaccepted_body`) when no 2xx was seen, as [`REFUSED_BODY`]. It
/// names no member's value and claims no answer: which refusal comes first
/// depends on more than the body.
const REFUSED_GRANT_BODY: &str = "Reconcile first: this write's body lacks a member the service \
                                  requires, holds one it does not take, or holds one in a form or \
                                  of a value the service or its database refuses (a name, a \
                                  scope, a mode, a status, an activation state or an ID it never \
                                  stores, default_scopes empty or naming a scope the grant does \
                                  not, a max_ttl outside 1 to 300, a target for a direct grant or \
                                  none for another mode, an enabled impersonation grant, an ID \
                                  listed twice, no binding, more than 1,024 of either list, or, \
                                  with --acknowledge-widening, an update of the status alone); \
                                  the service cannot apply or queue such a body as sent, so check \
                                  and correct the body before writing again.";

/// What to run, after the exit 5 of a service grant disable or short
/// disable (never gated, applied in a disabled tenant too), before it is
/// run again.
const GRANT_DISABLE_RECONCILE: &str = concat!(
    settled!(),
    "read the grant with remote grants get (the same --tenant and --grant): its revision still \
     --expected-revision means the disable was not applied and may be run again; ",
    grant_below!("disable"),
    "; past it and disabled, the write committed (this one or another): do not run it again; \
     past it otherwise, another write intervened: review before writing; no such grant, another \
     write deleted it: review before writing. A disable is never gated: no pending operation is \
     from it, and a repeat of an applied disable is refused (its revision has moved), so this \
     read is enough."
);

/// What to run, after a service grant write's exit 5, before it is run
/// again ("Reconcile first"), as [`binding_reconcile`]: never run by the
/// command itself. Without `--acknowledge-widening` the service refuses
/// every create but a dormant impersonation grant's, every delete and every
/// addition before it writes anything, and leaves no update pending (it
/// applies a disable-only one and refuses any other), so only a write with
/// the flag can have left a pending operation, and even then an equivalent
/// one may be an earlier command's. The create of a dormant impersonation
/// grant (`dormant`) is applied at once, flag or not, and never queued. A
/// create's name is unique among the tenant's grants but fixed by nothing,
/// and a create under the gate reads no name, so a grant found by it is
/// only a candidate ([`grant_candidate!`]). Every other write is checked
/// against the stored revision: at, below and past `--expected-revision`,
/// and a grant no longer found.
const fn grant_reconcile(write: &GrantWriteFlags, short: bool, dormant: bool) -> &'static str {
    match write {
        GrantWriteFlags::Create { .. } if dormant => concat!(
            settled!(),
            "read the tenant's grants with ",
            grants_listed!(),
            grant_candidate!(),
            ". The create of a dormant impersonation grant (mode impersonation, status disabled, \
             activation_state requires_reapproval) is applied at once, with \
             --acknowledge-widening or without it, and never gated: no pending operation is from \
             it. So in every case, before running this create again, get independent \
             confirmation outside this command (from the tenant's other operators) that no grant \
             was created by this write; the service has no idempotency key, and a repeat after an \
             applied create is refused only while the name is still held."
        ),
        GrantWriteFlags::Create {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every service grant create but a \
             dormant impersonation grant's before it writes anything, so nothing was created by \
             this command and no operation is pending from it. If the create is intended, review \
             it, then run it with --acknowledge-widening."
        }
        GrantWriteFlags::Create { .. } => concat!(
            settled!(),
            listed!(),
            "a pending service_grant_create whose plan holds the values of this body ",
            equivalent!(),
            decoded!(),
            ", then compare its name, actor_principal_id, target_service_id, mode, status and \
             activation_state with the body's as JSON values, its allowed_binding_ids and \
             resource_server_ids with the body's as lists of JSON strings (the plan lists them as \
             sent), its scopes, default_scopes, max_ttl and valid_until with the body's as JSON \
             values, and its resource_constraints (JSON text again: decode it) with the body's \
             as a JSON value (an object's members in any order); the plan adds bindings, \
             grant_id, requester_credential_id, resource_servers and service_principal. Then \
             read the tenant's grants with ",
            grants_listed!(),
            grant_candidate!(),
            ", and a create left pending reads no name, so a repeat queues another operation \
             whatever the name. So in every case, before running this create again, get \
             independent confirmation outside this command (from the tenant's other operators \
             and approvers) that no grant was created and no operation queued by this write.",
            unqueued!("a pending create leaves no grant")
        ),
        GrantWriteFlags::Update { .. } if short => GRANT_DISABLE_RECONCILE,
        GrantWriteFlags::Disable { .. } => GRANT_DISABLE_RECONCILE,
        GrantWriteFlags::Update {
            acknowledge_widening: false,
            ..
        } => concat!(
            settled!(),
            "read the grant with remote grants get --json (the same --tenant and --grant). \
             Without --acknowledge-widening the service applies only a disable-only update, \
             refuses any other and leaves none pending, so no pending operation is from this \
             command. Its revision still --expected-revision means the update was not applied \
             and may be run again; ",
            grant_below!("update"),
            "; past it, compare its name, scopes, default_scopes, resource_constraints, max_ttl, \
             valid_until, status and activation_state with the body's as JSON values (an array \
             element for element, in order; an object's members in any order; a number by its \
             value): all equal, it holds what was sent (this write or another committed it): do \
             not run it again; any differing, another write intervened: review before writing; \
             no such grant, another write deleted it: review before writing."
        ),
        GrantWriteFlags::Update { .. } => concat!(
            settled!(),
            listed!(),
            "a pending service_grant_update whose expected_revision is --expected-revision and \
             whose plan holds --grant (as grant_id) and the values of this body ",
            equivalent!(),
            decoded!(),
            ", then compare its name, scopes, default_scopes, max_ttl, valid_until, status and \
             activation_state with the body's as JSON values, and its resource_constraints (JSON \
             text again: decode it) with the body's as a JSON value; the plan adds changed, \
             grant_id, prior and requester_credential_id. Then read the grant with remote grants \
             get --json (the same --tenant and --grant): its revision still --expected-revision \
             with no equivalent proposal means the update had not applied when read; ",
            grant_below!("update"),
            "; past it, compare its name, scopes, default_scopes, resource_constraints, max_ttl, \
             valid_until, status and activation_state with the body's as JSON values (an array \
             element for element, in order; an object's members in any order; a number by its \
             value): all equal, it holds what was sent (this write or another committed it, \
             perhaps another operator's equivalent proposal approved): do not run it again; any \
             differing, another write intervened: review before writing; no such grant, another \
             write deleted it: review before writing. Run it again only with independent \
             confirmation outside this command (from the tenant's other operators and approvers) \
             that this write neither applied nor queued the update.",
            unqueued!("a pending update leaves the revision unchanged")
        ),
        GrantWriteFlags::Delete {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every service grant delete \
             before it writes anything, so nothing was deleted by this command and no operation \
             is pending from it. If the delete is intended, review it, then run it with \
             --acknowledge-widening."
        }
        GrantWriteFlags::Delete { .. } => concat!(
            settled!(),
            listed!(),
            "a pending service_grant_delete whose expected_revision is --expected-revision and \
             whose plan's grant_id is --grant ",
            equivalent!(),
            "Then read the grant with remote grants get (the same --tenant and --grant): no such \
             grant means it is deleted (by this delete or by another write; the read does not \
             show which), or that --tenant and --grant name none: do not run it again; its \
             revision still --expected-revision with no equivalent proposal means the delete had \
             not applied when read; ",
            grant_below!("delete"),
            "; past it, another write intervened: review before writing.",
            unqueued!("a pending delete leaves the grant as it was")
        ),
        GrantWriteFlags::Add {
            acknowledge_widening: false,
            ..
        } => {
            "Without --acknowledge-widening the service refuses every addition to a service \
             grant's bindings or audiences before it writes anything, so nothing was added by \
             this command and no operation is pending from it. If the addition is intended, \
             review it, then run it with --acknowledge-widening."
        }
        GrantWriteFlags::Add {
            list: GrantList::Bindings,
            ..
        } => concat!(
            settled!(),
            listed!(),
            "a pending service_grant_binding_add whose expected_revision is --expected-revision \
             and whose plan's grant_id is --grant and binding_id --binding ",
            equivalent!(),
            "Then ",
            grant_list_read!(
                "addition",
                "--binding",
                "allowed_binding_ids",
                "with no equivalent proposal means the addition had not applied when read",
                "the binding is listed (this write or another added it): do not run it again",
                "another write intervened: review before writing"
            ),
            unqueued!("a pending addition leaves the revision unchanged")
        ),
        GrantWriteFlags::Add {
            list: GrantList::Audiences,
            ..
        } => concat!(
            settled!(),
            listed!(),
            "a pending service_grant_audience_add whose expected_revision is --expected-revision \
             and whose plan's grant_id is --grant and resource_server_id --resource-server ",
            equivalent!(),
            "Then ",
            grant_list_read!(
                "addition",
                "--resource-server",
                "resource_server_ids",
                "with no equivalent proposal means the addition had not applied when read",
                "the audience is listed (this write or another added it): do not run it again",
                "another write intervened: review before writing"
            ),
            unqueued!("a pending addition leaves the revision unchanged")
        ),
        GrantWriteFlags::Remove {
            list: GrantList::Bindings,
            ..
        } => concat!(
            settled!(),
            grant_list_read!(
                "removal",
                "--binding",
                "allowed_binding_ids",
                "means the removal was not applied and may be run again",
                "another write intervened: review before writing",
                "the binding is out of the list (this write or another removed it): do not run \
                 it again"
            ),
            " A removal is never gated: no pending operation is from it, and a repeat of an \
             applied removal is refused (its revision has moved, or the binding is not listed), \
             so this read is enough."
        ),
        GrantWriteFlags::Remove {
            list: GrantList::Audiences,
            ..
        } => concat!(
            settled!(),
            grant_list_read!(
                "removal",
                "--resource-server",
                "resource_server_ids",
                "means the removal was not applied and may be run again",
                "another write intervened: review before writing",
                "the audience is out of the list (this write or another removed it): do not run \
                 it again"
            ),
            " A removal is never gated: no pending operation is from it, and a repeat of an \
             applied removal is refused (its revision has moved, or the audience is not \
             listed), so this read is enough."
        ),
    }
}

/// The failure of a service grant write: exit 1 for a refusal, with the
/// hint of a `widening_not_acknowledged` (a write that widens, sent without
/// `--acknowledge-widening`), a `stale_revision` (all but a create), a
/// `conflict` (by kind: a name held or a reference not the tenant's, an
/// impersonation grant, an enabled grant's delete, an ID listed already or
/// a full list, a grant's last binding), a `tenant_disabled` (a create, a
/// full replace, a delete, an addition) or a removal's `not_found`; exit 5
/// when it was sent and its outcome is unknown, with the reads that
/// reconcile it (a status the service never answers to the write as sent,
/// which contradicts it: [`GRANT_CONTRADICTED`],
/// [`GRANT_ENABLE_CONTRADICTED`], [`GRANT_PENDING`],
/// [`GRANT_NEVER_PENDING`], [`GRANT_DORMANT_PENDING`]; a 2xx to a body it
/// refuses, [`GRANT_UNACCEPTED`]; [`REFUSED_GRANT_BODY`] for another
/// unknown outcome of such a body, else [`grant_reconcile`]); else 6. No
/// hint repeats an ID or a value.
fn grant_written(write: &GrantWriteFlags, sent: &GrantWrite, error: RemoteError) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    let contradiction = match (&error, write) {
        (RemoteError::WriteFailed(ReadFailure::Unacknowledged), GrantWriteFlags::Update { .. }) => {
            Some(GRANT_ENABLE_CONTRADICTED)
        }
        (RemoteError::WriteFailed(ReadFailure::Unacknowledged), _) => Some(GRANT_CONTRADICTED),
        (RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending), _) => Some(GRANT_PENDING),
        (RemoteError::WriteFailed(ReadFailure::NeverPending), GrantWriteFlags::Create { .. }) => {
            Some(GRANT_DORMANT_PENDING)
        }
        (RemoteError::WriteFailed(ReadFailure::NeverPending), _) => Some(GRANT_NEVER_PENDING),
        (RemoteError::WriteFailed(ReadFailure::UnacceptedBody), _) => Some(GRANT_UNACCEPTED),
        _ => None,
    };
    if let Some(text) = contradiction {
        return Failure::Unknown(message).with_line(text);
    }
    let short = sent.is_short_disable();
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_GRANT_BODY
        } else {
            grant_reconcile(write, short, sent.is_dormant_create())
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The widening hint repeats with the flag: never once it was given, and
    // never for a disable, a removal or a dormant impersonation grant's
    // create, which the service applies without it (the first two take no
    // flag).
    let acknowledged = sent.is_dormant_create()
        || match write {
            GrantWriteFlags::Create {
                acknowledge_widening,
                ..
            }
            | GrantWriteFlags::Update {
                acknowledge_widening,
                ..
            }
            | GrantWriteFlags::Delete {
                acknowledge_widening,
                ..
            }
            | GrantWriteFlags::Add {
                acknowledge_widening,
                ..
            } => *acknowledge_widening,
            GrantWriteFlags::Disable { .. } | GrantWriteFlags::Remove { .. } => true,
        };
    // The restrictions by kind are kept as defence: the service answers no
    // `stale_revision` to a create, and no `tenant_disabled` to a disable
    // or a removal (both apply in a disabled tenant too).
    let hint = match (write, &error) {
        (_, RemoteError::Refused("widening_not_acknowledged")) if !acknowledged && !short => {
            "this write widens access: review it, then repeat with --acknowledge-widening"
        }
        (GrantWriteFlags::Create { .. }, RemoteError::Refused("conflict")) => {
            "another grant of the tenant holds the body's name, enabled or not; or a reference \
             the body names is not the tenant's (its actor_principal_id no workload principal of \
             the tenant, its target_service_id no service identity of the tenant, an \
             allowed_binding_ids entry no binding of the tenant and of that actor, a \
             resource_server_ids entry not assigned to the tenant or only by a disabled \
             assignment); or the body lists no binding: if an earlier create may have committed, \
             look for the name in remote grants list --json (the same --tenant, every page), \
             comparing each name with the body's as a JSON string: the grant holding the name now \
             does not show which write created it"
        }
        (GrantWriteFlags::Update { .. }, RemoteError::Refused("conflict")) if !short => {
            "the grant is an impersonation grant, which the service never changes, or another \
             grant of the tenant holds the body's name, enabled or not: read the grant with \
             remote grants get (the same --tenant and --grant), and find the name in remote \
             grants list --json (the same --tenant, every page), comparing each name with the \
             body's as a JSON string, before choosing another name"
        }
        (
            GrantWriteFlags::Update { .. } | GrantWriteFlags::Disable { .. },
            RemoteError::Refused("conflict"),
        ) => {
            "the grant is an impersonation grant, which the service never changes (it is stored \
             disabled already): read it with remote grants get (the same --tenant and --grant)"
        }
        (GrantWriteFlags::Delete { .. }, RemoteError::Refused("conflict")) => {
            "the grant is enabled (the service deletes only a disabled grant: disable it first) \
             or is an impersonation grant, which the service never deletes: read it with remote \
             grants get (the same --tenant and --grant)"
        }
        (
            GrantWriteFlags::Add {
                list: GrantList::Bindings,
                ..
            },
            RemoteError::Refused("conflict"),
        ) => {
            "the binding is among the grant's allowed bindings already, is no binding of the \
             tenant and of the grant's actor, the grant holds 1,024 bindings, or the grant is an \
             impersonation grant, whose lists never change: read the grant with remote grants get \
             --json (the same --tenant and --grant) and look for --binding in its \
             allowed_binding_ids, comparing each with it as a JSON string, and the binding with \
             remote bindings get --json (the same --tenant and --binding), comparing its \
             workload_principal_id with the grant's actor_principal_id as a JSON string"
        }
        (
            GrantWriteFlags::Add {
                list: GrantList::Audiences,
                ..
            },
            RemoteError::Refused("conflict"),
        ) => {
            "the resource server is among the grant's audiences already, is not assigned to the \
             tenant or only by a disabled assignment, the grant holds 1,024 audiences, or the \
             grant is an impersonation grant, whose lists never change: read the grant with remote \
             grants get --json (the same --tenant and --grant) and look for --resource-server in \
             its resource_server_ids, comparing each with it as a JSON string, and the tenant's \
             assignment with remote tenant-assignments list --json (the same --resource-server), \
             every page (run it again with --after set to each page's next until next is null), \
             comparing each tenant_id with --tenant as a JSON string and reading its status"
        }
        (
            GrantWriteFlags::Remove {
                list: GrantList::Bindings,
                ..
            },
            RemoteError::Refused("conflict"),
        ) => {
            "the binding is the grant's last (a grant keeps at least one: add another first), or \
             the grant is an impersonation grant, whose lists never change: read the grant with \
             remote grants get --json (the same --tenant and --grant)"
        }
        (GrantWriteFlags::Remove { .. }, RemoteError::Refused("conflict")) => {
            "the grant is an impersonation grant, whose lists never change: read it with remote \
             grants get (the same --tenant and --grant)"
        }
        (GrantWriteFlags::Update { .. }, RemoteError::Refused("stale_revision")) if !short => {
            "if an earlier attempt of this write may have committed, read the grant with remote \
             grants get --json (the same --tenant and --grant) and compare its revision with \
             --expected-revision, and its name, scopes, default_scopes, resource_constraints, \
             max_ttl, valid_until, status and activation_state with the body's, each as a JSON \
             value, before writing again: equal values show what the service holds now, not \
             which write set them"
        }
        (
            GrantWriteFlags::Update { .. } | GrantWriteFlags::Disable { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the grant with remote \
             grants get (the same --tenant and --grant) and compare its revision with \
             --expected-revision and its status with disabled before writing again: a disabled \
             grant shows its state now, not which write disabled it"
        }
        (GrantWriteFlags::Delete { .. }, RemoteError::Refused("stale_revision")) => {
            "the grant is not at --expected-revision: read it with remote grants get (the same \
             --tenant and --grant) and review its current state before deleting it at its actual \
             revision"
        }
        (
            GrantWriteFlags::Add {
                list: GrantList::Bindings,
                ..
            }
            | GrantWriteFlags::Remove {
                list: GrantList::Bindings,
                ..
            },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the grant with remote \
             grants get --json (the same --tenant and --grant) and compare its revision with \
             --expected-revision and look for --binding in its allowed_binding_ids, comparing \
             each with it as a JSON string, before writing again"
        }
        (
            GrantWriteFlags::Add { .. } | GrantWriteFlags::Remove { .. },
            RemoteError::Refused("stale_revision"),
        ) => {
            "if an earlier attempt of this write may have committed, read the grant with remote \
             grants get --json (the same --tenant and --grant) and compare its revision with \
             --expected-revision and look for --resource-server in its resource_server_ids, \
             comparing each with it as a JSON string, before writing again"
        }
        (GrantWriteFlags::Create { .. }, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and a disabled tenant takes no new grant: read it with \
             remote tenants get (the same --tenant)"
        }
        (
            GrantWriteFlags::Update { .. }
            | GrantWriteFlags::Delete { .. }
            | GrantWriteFlags::Add { .. },
            RemoteError::Refused("tenant_disabled"),
        ) if !short => {
            "the tenant is disabled, and in a disabled tenant a grant takes only a disable (or an \
             update whose members but status equal the stored ones, with status disabled) and a \
             removal from its lists: read it with remote tenants get (the same --tenant)"
        }
        (
            GrantWriteFlags::Remove {
                list: GrantList::Bindings,
                ..
            },
            RemoteError::Refused("not_found"),
        ) => {
            "no such tenant or grant of it, or the binding is not among the grant's allowed \
             bindings: read the grant with remote grants get --json (the same --tenant and \
             --grant) and look for --binding in its allowed_binding_ids, comparing each with it \
             as a JSON string"
        }
        (GrantWriteFlags::Remove { .. }, RemoteError::Refused("not_found")) => {
            "no such tenant or grant of it, or the resource server is not among the grant's \
             audiences: read the grant with remote grants get --json (the same --tenant and \
             --grant) and look for --resource-server in its resource_server_ids, comparing each \
             with it as a JSON string"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// A trust keyset write: the body built from the flags (one over the
/// route's bound is exit 3, nothing sent; no name the column stores reaches
/// it), then the credential files, then the instance read and the write on
/// one connection; its answer printed as a principal binding write's,
/// applied (the keyset as `get` prints it) or pending.
pub fn run_keyset_parent_write(flags: &RemoteKeysetParentWrite) -> Outcome {
    let conn = &flags.conn;
    let name = flags.name();
    let tenant = flags.tenant.clone();
    let built = match &flags.keyset {
        None => KeysetParentWrite::create(
            tenant,
            flags.name.as_str(),
            flags.enabled,
            flags.acknowledge_widening,
        ),
        Some((keyset, expected_revision)) => KeysetParentWrite::update(
            tenant,
            keyset.clone(),
            flags.name.as_str(),
            flags.enabled,
            *expected_revision,
            flags.acknowledge_widening,
        ),
    };
    let write = match built {
        Ok(write) => write,
        Err(error) => return Failure::Io(format!("{name}: {error}")).into(),
    };
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        name,
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_keyset_parent(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(keyset)) => Outcome {
            output: shown(&keyset, conn.json, "applied"),
            result: Ok(()),
        },
        Ok(Written::Pending(operation)) => Outcome {
            output: pending(&operation, conn.json),
            result: Ok(()),
        },
        Err(error) => keyset_parent_written(flags, &write, error).into(),
    }
}

/// How a tenant's trust keysets are read whole: with `--json`, page by
/// page.
macro_rules! keysets_listed {
    () => {
        "remote keysets list --json (the same --tenant), every page (run it again with --after \
         set to each page's next until next is null)"
    };
}

/// What a stored revision below `--expected-revision` means for a trust
/// keyset update: not applied, never repeated as it is.
macro_rules! keyset_below {
    () => {
        "below it, --expected-revision was too high, so the update was not applied (the service \
         refuses it at that revision), but do not simply run it again: check that --tenant and \
         --keyset name the keyset intended, review its current state and write afresh at its \
         actual revision"
    };
}

/// What a keyset read past `--expected-revision` shows of an update.
macro_rules! keyset_past {
    () => {
        "past it, compare its name with --name and its status with --status, each as a JSON \
         value: both equal, it holds what was sent (this write or another committed it): do not \
         run it again; either differing, another write intervened: review before writing"
    };
}

/// [`contradicted!`] for a trust keyset create sent without
/// `--acknowledge-widening` ([`ReadFailure::Unacknowledged`]).
const KEYSET_PARENT_CONTRADICTED: &str = contradicted!(
    "this create, sent without --acknowledge-widening, with a 2xx (success) status, which it \
     never does (it refuses every unacknowledged trust keyset create)",
    "the tenant's keysets with remote keysets list --json (the same --tenant, every page, \
     following next with --after)"
);

/// [`contradicted!`] for the 202 (pending) status to a trust keyset update
/// to the status `enabled` sent without `--acknowledge-widening`
/// ([`ReadFailure::UnacknowledgedPending`]).
const KEYSET_PARENT_PENDING: &str = contradicted!(
    "this update, sent without --acknowledge-widening, with a pending (202) status, which it \
     never does (it refuses an unacknowledged re-enable and applies every other update at once)",
    "the keyset with remote keysets get --json (the same --tenant and --keyset)"
);

/// [`contradicted!`] for the 202 (pending) status to a trust keyset update
/// to the status `disabled`, which the service applies at once and never
/// queues ([`ReadFailure::NeverPending`]).
const KEYSET_PARENT_DISABLE_PENDING: &str = contradicted!(
    "this update to the status disabled with a pending (202) status, which it never does (it \
     applies at once every update that does not enable a disabled keyset)",
    "the keyset with remote keysets get --json (the same --tenant and --keyset)"
);

/// [`contradicted!`] for a trust keyset write whose name the column never
/// stores ([`ReadFailure::UnacceptedBody`]). The command line sends none
/// (it refuses such a `--name` before any connection): it and
/// [`REFUSED_KEYSET_NAME`] are kept as defence, so that every failure of
/// [`write_keyset_parent`] has its reconcile.
const KEYSET_PARENT_UNACCEPTED: &str = contradicted!(
    "this write with a 2xx (success) status, but its name is one the service never stores (an \
     empty one, one over 2048 bytes, or one holding a space or a control character; it cannot \
     apply or queue such a body as sent)",
    "the tenant's keysets with remote keysets list --json (the same --tenant, every page, \
     following next with --after)"
);

/// What to do after the unknown outcome of a trust keyset write whose name
/// the column never stores (`sends_unaccepted_body`) when no 2xx was seen,
/// as [`REFUSED_PRINCIPAL_NAME`]. It claims no answer: which refusal comes
/// first depends on more than the name.
const REFUSED_KEYSET_NAME: &str = "Reconcile first: this write's name is one the service never \
                                   stores (an empty one, one over 2048 bytes, or one holding a \
                                   space or a control character); the service cannot apply or \
                                   queue such a body as sent, so correct --name before writing \
                                   again.";

/// The reconcile of a trust keyset update that can have left no pending
/// operation: `$why`, then the stored revision's cases.
macro_rules! keyset_direct {
    ($why:literal) => {
        concat!(
            settled!(),
            "read the keyset with remote keysets get --json (the same --tenant and --keyset). ",
            $why,
            " Its revision still --expected-revision means the update was not applied and may \
             be run again; ",
            keyset_below!(),
            "; ",
            keyset_past!(),
            ". A repeat of an applied update is refused (stale_revision), so this read is enough."
        )
    };
}

/// What to run, after a trust keyset write's exit 5, before it is run
/// again ("Reconcile first"), as [`binding_reconcile`]: never run by the
/// command itself. Without `--acknowledge-widening` the service refuses
/// every create before it writes anything, and of the updates refuses a
/// re-enable and applies every other at once, and it never queues an update
/// to `disabled`, so only a create, or an update to `enabled`, sent with
/// the flag can have left a pending operation, and even then an equivalent
/// one may be an earlier command's. A create's name is unique among the
/// tenant's keysets but fixed by nothing (an update changes it), and a
/// create under the gate reads no name, so a keyset of that name shows the
/// name held and none is inconclusive. An update is checked against the
/// stored revision: at, below and past `--expected-revision`.
const fn keyset_parent_reconcile(flags: &RemoteKeysetParentWrite) -> &'static str {
    match (&flags.keyset, flags.acknowledge_widening) {
        (None, false) => {
            "Without --acknowledge-widening the service refuses every trust keyset create before \
             it writes anything, so nothing was created by this command and no operation is \
             pending from it. If the create is intended, review it, then run it with \
             --acknowledge-widening."
        }
        (None, true) => concat!(
            settled!(),
            listed!(),
            "a pending trust_keyset_create whose plan holds --name and --status ",
            equivalent!(),
            decoded!(),
            ", then compare its name with --name and its status with --status as JSON strings \
             (the plan adds keyset_id and requester_credential_id). Then read the tenant's \
             keysets with ",
            keysets_listed!(),
            ": a keyset whose name equals --name as a JSON string means the name is held (by this \
             create or another write; the list does not show which): do not run this create \
             again. None is inconclusive: an update can have given another name to a keyset this \
             create made (the list shows no history), and a create left pending reads no name, so \
             a repeat makes or queues a second keyset whatever the name. So before running this \
             create again, get independent confirmation outside this command (from the tenant's \
             other operators and approvers) that no keyset was created and no operation queued \
             by this write.",
            unqueued!("a pending create leaves no keyset")
        ),
        (Some(_), false) => keyset_direct!(
            "Without --acknowledge-widening the service refuses a re-enable and applies every \
             other update at once, leaving none pending, so no pending operation is from this \
             command."
        ),
        (Some(_), true) if !flags.enabled => keyset_direct!(
            "The service applies an update with --status disabled at once and never queues it, \
             so no pending operation is from this command."
        ),
        (Some(_), true) => concat!(
            settled!(),
            listed!(),
            "a pending trust_keyset_enable whose expected_revision is --expected-revision and \
             whose plan holds --keyset (as keyset_id) and --name ",
            equivalent!(),
            decoded!(),
            ", then compare its name with --name as a JSON string (the plan adds prior_name and \
             requester_credential_id; only an update to enabled of a disabled keyset is ever \
             pending). Then read the keyset with remote keysets get --json (the same --tenant \
             and --keyset): its revision still --expected-revision with no equivalent proposal \
             means the update had not applied when read; ",
            keyset_below!(),
            "; ",
            keyset_past!(),
            " (perhaps another operator's equivalent proposal approved).",
            unqueued!("a pending enable leaves the revision unchanged")
        ),
    }
}

/// The failure of a trust keyset write: exit 1 for a refusal, with the hint
/// of a `widening_not_acknowledged` (a write sent without
/// `--acknowledge-widening`), a `conflict` (the name is held), a
/// `stale_revision` (an update) or a `tenant_disabled`; exit 5 when it was
/// sent and its outcome is unknown, with the reads that reconcile it (a
/// status the service never answers to the write as sent, which
/// contradicts it: [`KEYSET_PARENT_CONTRADICTED`],
/// [`KEYSET_PARENT_PENDING`], [`KEYSET_PARENT_DISABLE_PENDING`]; a 2xx to a
/// name the column never stores, [`KEYSET_PARENT_UNACCEPTED`];
/// [`REFUSED_KEYSET_NAME`] for another unknown outcome of such a name, else
/// [`keyset_parent_reconcile`]); else 6. No hint repeats an ID or a value.
fn keyset_parent_written(
    flags: &RemoteKeysetParentWrite,
    sent: &KeysetParentWrite,
    error: RemoteError,
) -> Failure {
    let name = flags.name();
    let message = format!("{name}: {error}");
    let contradiction = match &error {
        RemoteError::WriteFailed(ReadFailure::Unacknowledged) => Some(KEYSET_PARENT_CONTRADICTED),
        RemoteError::WriteFailed(ReadFailure::UnacknowledgedPending) => Some(KEYSET_PARENT_PENDING),
        RemoteError::WriteFailed(ReadFailure::NeverPending) => Some(KEYSET_PARENT_DISABLE_PENDING),
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => Some(KEYSET_PARENT_UNACCEPTED),
        _ => None,
    };
    if let Some(text) = contradiction {
        return Failure::Unknown(message).with_line(text);
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_KEYSET_NAME
        } else {
            keyset_parent_reconcile(flags)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    let create = flags.keyset.is_none();
    // The widening hint repeats with the flag: never once it was given. The
    // restrictions by kind are kept as defence: the service answers no
    // `stale_revision` to a create.
    let hint = match (create, &error) {
        (_, RemoteError::Refused("widening_not_acknowledged")) if !flags.acknowledge_widening => {
            "this write widens access (a create, or an update that enables a disabled keyset): \
             review it, then repeat with --acknowledge-widening"
        }
        (true, RemoteError::Refused("conflict")) => {
            "a keyset of this name exists in the tenant already, enabled or not (a name is unique \
             among a tenant's keysets); if an earlier create may have committed, look for it in \
             remote keysets list --json (the same --tenant, every page), comparing each name with \
             --name as a JSON string: the keyset holding the name now does not show which write \
             created it"
        }
        (false, RemoteError::Refused("conflict")) => {
            "another keyset of the tenant holds this name, enabled or not: find it in remote \
             keysets list --json (the same --tenant, every page), comparing each name with --name \
             as a JSON string, before choosing another --name"
        }
        (false, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the keyset with remote \
             keysets get --json (the same --tenant and --keyset) and compare its revision with \
             --expected-revision, its name with --name and its status with --status, each as a \
             JSON value, before writing again: equal values show what the keyset holds now, not \
             which write set them"
        }
        (true, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and a disabled tenant takes no new keyset: read it with \
             remote tenants get (the same --tenant)"
        }
        (false, RemoteError::Refused("tenant_disabled")) => {
            "the tenant is disabled, and in a disabled tenant a keyset takes only an update that \
             keeps its name with --status disabled: read the keyset with remote keysets get \
             --json (the same --tenant and --keyset) and compare its name with --name as a JSON \
             value"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// An issuer key write (the M2 decision record, "Operator CLI commands for
/// issuer keys"): the credential files, then (an enrollment) the
/// `--public-key` file, read as an operator enrollment's (no byte of it, nor
/// its path, is ever shown), then the instance read and the write on one
/// connection; its answer printed as a checker write's, the applied key as
/// `get` prints it. Every body is the command's own, and none is gated.
pub fn run_issuer_key_write(flags: &RemoteIssuerKeyWrite) -> Outcome {
    let conn = &flags.conn;
    let (tls, deadline) = match client(conn) {
        Ok(opened) => opened,
        Err(failure) => return failure.into(),
    };
    // A key file that cannot be read is exit 3 or 1 (`failure`); a key the
    // service refuses is still sent, its 400 the answer.
    let built = match &flags.write {
        IssuerKeyWriteFlags::Enroll {
            algorithm,
            public_key,
            reference,
            valid_until,
        } => read_public_key(public_key)
            .map_err(failure)
            .map(|key| IssuerKeyWrite::enroll(*algorithm, &key, reference.clone(), *valid_until)),
        IssuerKeyWriteFlags::Change {
            change,
            kid,
            expected_revision,
        } => Ok(match change {
            IssuerKeyChange::Promote => IssuerKeyWrite::promote(kid.clone(), *expected_revision),
            IssuerKeyChange::Retire => IssuerKeyWrite::retire(kid.clone(), *expected_revision),
            IssuerKeyChange::Disable => IssuerKeyWrite::disable(kid.clone(), *expected_revision),
        }),
    };
    let write = match built {
        Ok(write) => write,
        Err(failure) => return failure.into(),
    };
    let remote = Remote {
        tls: &tls,
        endpoint: &conn.endpoint,
        server_name: &conn.server_name,
        instance_id: &conn.instance_id,
        waits: deadline.waits(),
    };
    let written = match sent(
        flags.write.name(),
        conn,
        |steps| write.dry_run(&remote, steps),
        |steps| write_issuer_key(&remote, &write, steps),
    ) {
        ControlFlow::Break(previewed) => return previewed,
        ControlFlow::Continue(written) => written,
    };
    match written {
        Ok(Written::Applied(key)) => Outcome {
            output: shown(&key, conn.json, "applied"),
            result: Ok(()),
        },
        // Never returned for an issuer key write (its 202 is an error,
        // `IssuerKeyWrite::answer`): if it were, it is the same
        // contradiction.
        Ok(Written::Pending(_)) => issuer_key_written(
            &flags.write,
            &write,
            RemoteError::WriteFailed(ReadFailure::NeverPending),
        )
        .into(),
        Err(error) => issuer_key_written(&flags.write, &write, error).into(),
    }
}

/// How the `--public-key` file's key is found among the issuer keys: by
/// its `public_key_der`, compared as a JSON string, the list read with
/// `--json`, page by page.
macro_rules! issuer_key_listed {
    () => {
        "remote issuer-keys list --json, every page (run it again with --after set to each page's \
         next until next is null), comparing each public_key_der as a JSON string with the \
         --public-key file's DER as unpadded base64url"
    };
}

/// [`contradicted!`] for an enrollment the service never takes
/// ([`ReadFailure::UnacceptedBody`]).
const ISSUER_KEY_UNACCEPTED: &str = contradicted!(
    "this enrollment with a 2xx (success) status, but the --public-key file holds a key the \
     service never takes for --algorithm, or --valid-until is outside the range it stores (it \
     cannot apply such an enrollment as sent)",
    "the instance's issuer keys with remote issuer-keys list --json (every page, following next \
     with --after)",
    "instance's",
    ""
);

/// [`contradicted!`] for the 202 (pending) status to an issuer key write,
/// which the service applies at once and never queues
/// ([`ReadFailure::NeverPending`]).
const ISSUER_KEY_PENDING: &str = contradicted!(
    "this write with a pending (202) status, which it never does (it applies every issuer key \
     write at once)",
    "the instance's issuer keys with remote issuer-keys list --json (every page, following next \
     with --after)",
    "instance's",
    ""
);

/// What to do after the unknown outcome of an enrollment the service never
/// takes (`sends_unaccepted_body`) when no 2xx was seen, as [`REFUSED_KEY`]:
/// the flags are to be checked before any write. It claims no answer.
const REFUSED_ISSUER_KEY: &str = "Reconcile first: the --public-key file holds a key the service \
                                  never takes for --algorithm (only the 91 bytes of a P-256 \
                                  SubjectPublicKeyInfo for ES256 or the 120 of a P-384 one for \
                                  ES384, the named curve, its point uncompressed and on the \
                                  curve), or --valid-until is outside the range the service \
                                  stores; the service cannot apply such an enrollment as sent, so \
                                  check and correct --algorithm, the --public-key file and \
                                  --valid-until before writing again.";

/// The reconciliation of a change of an issuer key's state: its read, by
/// the stored revision (`$unapplied` saying what an unchanged one allows),
/// then, past it, `$compare`.
macro_rules! issuer_key_changed {
    ($write:literal, $unapplied:literal, $compare:literal) => {
        concat!(
            settled!(),
            "read the key with remote issuer-keys get --json (the same --kid): its revision still \
             --expected-revision means the ",
            $write,
            " was not applied",
            $unapplied,
            "; below it, --expected-revision was too high, \
             so the ",
            $write,
            " was not applied (the service refuses it, stale_revision), but do not simply run it \
             again: check that --kid names the key intended, review its current state and write \
             afresh at its actual revision; past it, ",
            $compare,
            ". An issuer key write is never gated: no pending operation is from it, and a repeat \
             of an applied ",
            $write,
            " is refused (stale_revision), so this read is enough."
        )
    };
}

/// What to run, after an issuer key write's exit 5, before it is run
/// again, as [`checker_reconcile`]: no write is ever gated. An enrollment's
/// natural key is its public key: unique across the instance's keys,
/// whatever their state, never changed and never deleted, so a key holding
/// it means an enrollment of it committed and none that none did. Every
/// other write is checked against the stored revision, one below
/// `--expected-revision` read as for a checker (not applied, written afresh
/// at the stored revision, never repeated as it is); past it, the state the
/// write sets is compared as a JSON value, read with `--json`. An unchanged
/// revision does not by itself allow a promotion again: it retires whichever
/// key is active when it runs, and promoting another since leaves this key's
/// revision as it was.
const fn issuer_key_reconcile(write: &IssuerKeyWriteFlags) -> &'static str {
    match write {
        IssuerKeyWriteFlags::Enroll { .. } => concat!(
            settled!(),
            "find the key in ",
            issuer_key_listed!(),
            ": a public key is held by at most one issuer key across the instance, whatever its \
             state, and the service never changes a key's public_key_der nor deletes a key, so a \
             key holding it means an enrollment of it committed (this one or another write's): do \
             not run it again; none means no enrollment of it committed, and it may be run again. \
             An enrollment is never gated: no pending operation is from it."
        ),
        IssuerKeyWriteFlags::Change {
            change: IssuerKeyChange::Promote,
            ..
        } => issuer_key_changed!(
            "promotion",
            ", but before running it again see with remote issuer-keys list --json which key is \
             active now and confirm that retiring it is still intended: a promotion retires \
             whichever key is active when it runs, and one promoted since leaves this key's \
             revision as it was",
            "compare its signing_state with \"active\" and its status with \"enabled\", each as a \
             JSON value: both equal, the key is the active one (this write or another promoted \
             it; the key that was active is retired, as remote issuer-keys list --json shows): do \
             not run it again; either differing, another write intervened: review before writing"
        ),
        IssuerKeyWriteFlags::Change {
            change: IssuerKeyChange::Retire,
            ..
        } => issuer_key_changed!(
            "retirement",
            " and may be run again",
            "compare its signing_state with \"retired\" as a JSON value: equal, the key is retired \
             (this write or another retired it): do not run it again; differing, another write \
             intervened: review before writing"
        ),
        IssuerKeyWriteFlags::Change {
            change: IssuerKeyChange::Disable,
            ..
        } => issuer_key_changed!(
            "disable",
            " and may be run again",
            "compare its status with \"disabled\" as a JSON value: equal, the key is disabled \
             (this write or another disabled it; the service never enables a key again): do not \
             run it again; differing, another write intervened: review before writing"
        ),
    }
}

/// The hint of an enrollment's `conflict`: the service answers it for
/// three causes it does not tell apart (`enroll_issuer_key`,
/// `service/src/admin/issuer_key.rs`, and its route), so each is named.
const ISSUER_KEY_ENROLL_CONFLICT: &str = concat!(
    "the service answers this conflict for three causes it does not tell apart, so check each: \
     (1) the instance has no audit sink set and validated, which an enrollment requires: read \
     remote instance-security-policy get --json, whose audit_sink_config_digest and \
     audit_sink_validated_at are both non-null only when it has; (2) the service's audit \
     forwarder failed to start, though the sink is set: see the service's logs, and restart it \
     once the sink is reachable; (3) an issuer key holds this public key already, enabled or \
     not, in any signing state (a public key is held by at most one key across the instance; if \
     an earlier enrollment may have committed, it is that key): find it in ",
    issuer_key_listed!()
);

/// The failure of an issuer key write, as [`checker_written`]'s: exit 1
/// for a refusal, with the hint of a `conflict` (an enrollment: the three
/// causes, [`ISSUER_KEY_ENROLL_CONFLICT`]; a promotion: not an enabled
/// standby inside its window; a retirement: not a standby), a
/// `stale_revision` or a `not_found` (all but an enrollment); exit 5 when
/// it was sent and its outcome is unknown, with the reads that reconcile it
/// ([`ISSUER_KEY_PENDING`], [`ISSUER_KEY_UNACCEPTED`],
/// [`REFUSED_ISSUER_KEY`] for another unknown outcome of an enrollment the
/// service refuses, else [`issuer_key_reconcile`]); else 6. No hint repeats
/// an ID or a value.
fn issuer_key_written(
    write: &IssuerKeyWriteFlags,
    sent: &IssuerKeyWrite,
    error: RemoteError,
) -> Failure {
    let name = write.name();
    let message = format!("{name}: {error}");
    match error {
        RemoteError::WriteFailed(ReadFailure::NeverPending) => {
            return Failure::Unknown(message).with_line(ISSUER_KEY_PENDING);
        }
        RemoteError::WriteFailed(ReadFailure::UnacceptedBody) => {
            return Failure::Unknown(message).with_line(ISSUER_KEY_UNACCEPTED);
        }
        _ => {}
    }
    if error.is_unknown() {
        let hint = if sent.sends_unaccepted_body() {
            REFUSED_ISSUER_KEY
        } else {
            issuer_key_reconcile(write)
        };
        return Failure::Unknown(message).with_line(hint);
    }
    // The restrictions by kind are kept as defence: the service answers no
    // `stale_revision` or `not_found` to an enrollment and no `conflict` to
    // a disable.
    let hint = match (write, &error) {
        (IssuerKeyWriteFlags::Enroll { .. }, RemoteError::Refused("conflict")) => {
            ISSUER_KEY_ENROLL_CONFLICT
        }
        (
            IssuerKeyWriteFlags::Change {
                change: IssuerKeyChange::Promote,
                ..
            },
            RemoteError::Refused("conflict"),
        ) => {
            "only an enabled standby key is promoted, and only inside its window (from its \
             activate_after, until before its valid_until, if any): read the key with remote \
             issuer-keys get --json (the same --kid) and compare its signing_state, status, \
             activate_after and valid_until"
        }
        (
            IssuerKeyWriteFlags::Change {
                change: IssuerKeyChange::Retire,
                ..
            },
            RemoteError::Refused("conflict"),
        ) => {
            "only a standby key is retired (an active one is retired only by the promotion of \
             another): read the key with remote issuer-keys get --json (the same --kid) and \
             compare its signing_state"
        }
        (IssuerKeyWriteFlags::Change { .. }, RemoteError::Refused("stale_revision")) => {
            "if an earlier attempt of this write may have committed, read the key with remote \
             issuer-keys get --json (the same --kid) and compare its revision with \
             --expected-revision and its signing_state and status with what this write sets, each \
             as a JSON value, before writing again"
        }
        (IssuerKeyWriteFlags::Change { .. }, RemoteError::Refused("not_found")) => {
            "no issuer key has this --kid: find the key in remote issuer-keys list --json, every \
             page (run it again with --after set to each page's next until next is null)"
        }
        _ => return refused(name, error),
    };
    Failure::Refused(message).with_line(hint)
}

/// The operation read before a decision, on standard error, one line per
/// member in the response's order, its strings quoted (the plan's
/// canonical text included), flushed. Its error, of the write or of the
/// flush, stops the decision before the second connection: the review is
/// required before the decision is sent (exit 3).
///
/// It is written through a duplicate of standard error's descriptor,
/// taken under its lock ([`crate::write_locked`]), not through the lock
/// itself: `std` takes `EBADF` on standard error for success (a
/// descriptor 2 open read-only would show nothing and still let the
/// decision go; a closed one is reopened as `/dev/null` before `main`, so
/// the review is discarded as with `2>/dev/null`), and its flush does
/// nothing. An operation always has members, so the review is never empty
/// ([`skyoauth_operator::remote::output::deliver`] skips an empty one).
fn review(operation: &Object) -> Result<(), RemoteError> {
    let mut lines = String::new();
    for (name, value) in operation.members() {
        lines.push_str(&format!(
            "skyoauth-operator: review: {name}: {}\n",
            value_text(value)
        ));
    }
    crate::write_locked(io::stderr().lock(), lines.as_bytes())
        .map_err(|err| RemoteError::NotReviewed(err.kind()))
}

/// The failure of a decision: exit 1 for a refusal, with the hint of a
/// `not_approvable` or a `stale_revision`; exit 5 when it was sent and its
/// outcome is unknown, with the read that reconciles it; exit 3 when its
/// review could not be written (nothing was sent, so nothing committed);
/// else 6.
fn decided(decide: &Decide, error: RemoteError) -> Failure {
    let name = decide.name();
    let action = name.rsplit(' ').next().unwrap_or(name);
    let message = format!("{name}: {error}");
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(&format!(
            "Reconcile first: read the operation with remote operations get (the same --operation \
             and --tenant) before running this command again: an outcome of {} means the {action} \
             committed; pending means it did not: pending and unexpired, it may be run again; an \
             expired operation still reads pending: approve is refused, cancel and reject may \
             still succeed.",
            match decide {
                Decide::Approve { .. } => "applied",
                Decide::Cancel => "cancelled",
                Decide::Reject => "rejected",
            }
        ));
    }
    match error {
        RemoteError::NotReviewed(_) => Failure::Io(message),
        RemoteError::Refused("not_approvable") => Failure::Refused(message).with_line(&format!(
            "if an earlier {action} of this operation may have committed, read the operation's \
             outcome (remote operations get)"
        )),
        RemoteError::Refused("stale_revision") => Failure::Refused(message).with_line(
            "if an earlier attempt of this write may have committed, read the object and compare \
             its revision and values before writing again",
        ),
        _ => refused(name, error),
    }
}

/// A get's object: `NAME: value` per member, then `result: ok`; with
/// `json`, one object of its members and `"result":"ok"`.
fn object(object: &Object, json: bool) -> String {
    shown(object, json, "ok")
}

/// `object`'s members, `NAME: value` each, then `result: <result>`; with
/// `json`, one object of its members and `"result":"<result>"`.
fn shown(object: &Object, json: bool, result: &str) -> String {
    let mut out = String::new();
    if json {
        out.push('{');
        write_json_members(&mut out, object.members());
        if !object.members().is_empty() {
            out.push(',');
        }
        out.push_str(&format!("\"result\":\"{result}\"}}\n"));
    } else {
        for (name, value) in object.members() {
            out.push_str(&format!("{name}: {}\n", value_text(value)));
        }
        out.push_str(&format!("result: {result}\n"));
    }
    out
}

/// A list's page: `NAME: N`, each element's members as `NAME[I].MEMBER:
/// value`, `next:` and `result: ok`; with `json`, one object of the page's
/// array, its `next` and `"result":"ok"`, written into one buffer. The
/// buffer is sized for the response's body of `size` bytes: the output is
/// exactly that and `,"result":"ok"` when its strings take no more escapes
/// than the body's, so a page of 1 MiB is written once, never copied as the
/// buffer grows or into another string.
fn page(page: &Page, json: bool, size: usize) -> String {
    let name = page.name();
    if json {
        let mut out = String::with_capacity(size + RESULT_JSON.len());
        out.push('{');
        write_json_string(&mut out, name);
        out.push_str(":[");
        for (index, object) in page.objects().iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            write_json_object(&mut out, object.members());
        }
        out.push_str("],\"next\":");
        match page.next() {
            Some(next) => write_json_string(&mut out, next.as_str()),
            None => out.push_str("null"),
        }
        out.push(',');
        out.push_str(RESULT_JSON);
        out
    } else {
        let mut out = String::new();
        out.push_str(&format!("{name}: {}\n", page.objects().len()));
        for (index, object) in page.objects().iter().enumerate() {
            for (key, value) in object.members() {
                out.push_str(&format!("{name}[{index}].{key}: {}\n", value_text(value)));
            }
        }
        let next = page
            .next()
            .map_or_else(|| "null".to_owned(), |next| quoted(next.as_str()));
        out.push_str(&format!("next: {next}\nresult: ok\n"));
        out
    }
}

/// The end of a `--json` read's output.
const RESULT_JSON: &str = "\"result\":\"ok\"}\n";

/// What to do after a dry run's exit 5: its answer was not a dry run's
/// ([`ReadFailure::NotDryRun`]), so it may have been the write's own.
const DRY_RUN_UNKNOWN: &str = "Reconcile first: the server answered this dry run as it answers \
                               the write itself, which a dry run never is, so the write may \
                               have been applied. Read what it changes with the family's get \
                               or list reads (and, for a write that can be left pending, the \
                               open operations with remote operations list) before running \
                               any write again.";

/// The one way every remote write runner reaches the server, so that none
/// can send its write when `--dry-run` was given: with it, `preview` (the
/// write's dry run), its outcome ([`dry_run_outcome`]) for the runner to
/// return as it is; else `send` (the write), its result for the runner to
/// print. Each is told the steps as they start (`--verbose`).
fn sent(
    name: &str,
    conn: &Conn,
    preview: impl FnOnce(&mut dyn FnMut(Step)) -> Result<Preview, RemoteError>,
    send: impl FnOnce(&mut dyn FnMut(Step)) -> Result<Written, RemoteError>,
) -> ControlFlow<Outcome, Result<Written, RemoteError>> {
    let mut steps = |step| progress(conn, step);
    if conn.dry_run {
        return ControlFlow::Break(dry_run_outcome(name, preview(&mut steps), conn.json));
    }
    ControlFlow::Continue(send(&mut steps))
}

/// A remote write's `--dry-run` outcome, the write named `name`: the
/// preview ([`previewed`]), exit 0; or [`dry_run_failed`].
fn dry_run_outcome(name: &str, result: Result<Preview, RemoteError>, json: bool) -> Outcome {
    match result {
        Ok(preview) => Outcome {
            output: previewed(&preview, json),
            result: Ok(()),
        },
        Err(error) => dry_run_failed(name, error).into(),
    }
}

/// The failure of the dry run of the write named `name`, as the write's
/// but for what a dry run cannot leave: exit 1 for a refusal (a 503
/// `auth_unavailable` with what it means for a dry run), exit 5 only for
/// an answer that is not a dry run's ([`DRY_RUN_UNKNOWN`]), else 6: a dry
/// run changes nothing, so no lost answer leaves an outcome unknown.
fn dry_run_failed(name: &str, error: RemoteError) -> Failure {
    let message = format!("{name} --dry-run: {error}");
    if error.is_unknown() {
        return Failure::Unknown(message).with_line(DRY_RUN_UNKNOWN);
    }
    match error {
        RemoteError::Refused("auth_unavailable") => Failure::Refused(message).with_line(
            "Nothing was changed. The object the dry run read changed while it ran, or the \
             service could not check the request: run the dry run again.",
        ),
        _ if error.is_refusal() => Failure::Refused(message),
        _ => Failure::Unchanged(message),
    }
}

/// A dry run's output: `result: dry run, not applied: ...` first, then
/// each member of the answer as `NAME: value`, in its order: `changes` as
/// `changes: N` and each change's `changes[I].kind`, `id`, `before` and
/// `after`; `operation` as `operation.NAME: value` per member. With `json`,
/// one object of the answer's members and `"result":"dry_run"`.
fn previewed(preview: &Preview, json: bool) -> String {
    let mut out = String::new();
    if json {
        out.push('{');
        write_json_members(&mut out, preview.members());
        out.push_str(",\"result\":\"dry_run\"}\n");
        return out;
    }
    out.push_str(if preview.is_pending() {
        "result: dry run, not applied: nothing was changed; the write would be left pending for a \
         distinct security_admin's approval\n"
    } else {
        "result: dry run, not applied: nothing was changed; the write would apply now\n"
    });
    for (name, value) in preview.members() {
        match (name.as_str(), value) {
            ("changes", Value::Array(changes)) => {
                out.push_str(&format!("changes: {}\n", changes.len()));
                for (index, change) in changes.iter().enumerate() {
                    for member in ["kind", "id", "before", "after"] {
                        let shown = change.member(member).map_or_else(String::new, value_text);
                        out.push_str(&format!("changes[{index}].{member}: {shown}\n"));
                    }
                }
            }
            ("operation", Value::Object(members)) => {
                for (member, value) in members {
                    out.push_str(&format!("operation.{member}: {}\n", value_text(value)));
                }
            }
            _ => out.push_str(&format!("{name}: {}\n", value_text(value))),
        }
    }
    out
}

/// The failure of a remote command named `command`: exit 1 for a refusal,
/// else 6, nothing changed.
fn refused(command: &str, error: RemoteError) -> Failure {
    let message = format!("{command}: {error}");
    if error.is_refusal() {
        Failure::Refused(message)
    } else {
        Failure::Unchanged(message)
    }
}

/// With `--verbose`, `step`'s line on standard error.
fn progress(conn: &Conn, step: Step) {
    if conn.verbose {
        // Best effort: a step line that cannot be written changes
        // nothing; the result is reported on its own.
        let mut stderr = io::stderr().lock();
        let _ = stderr
            .write_all(format!("skyoauth-operator: step: {step}\n").as_bytes())
            .and_then(|()| stderr.flush());
    }
}

/// Reads and checks `--ca`, `--cert` and the key's source, in that order,
/// and builds the client's TLS configuration of them: `--key`'s file, or
/// with `--key-source pkcs11` the token's key (`--pkcs11-module`, then
/// `--pkcs11-pin-file`, then the token, its login and the key objects).
/// With it, the command's deadline: `--total-wait` is one deadline from
/// here, before the credential is read, so the token's open (bounded by
/// it), the command's preparation and the connections share it.
fn client(conn: &Conn) -> Result<(ClientTls, CommandDeadline), Failure> {
    let deadline = CommandDeadline::starting(Instant::now(), conn.total_wait, conn.idle_wait);
    let ca = CertificateChain::load(&conn.ca, CredentialFlag::Ca).map_err(failure)?;
    let cert = CertificateChain::load(&conn.cert, CredentialFlag::Cert).map_err(failure)?;
    let tls = match &conn.key {
        KeySource::File(path) => {
            let key = ClientKey::load(path).map_err(failure)?;
            ClientTls::with_system_clock(&ca, &cert, key).map_err(failure)?
        }
        KeySource::Pkcs11(flags) => {
            let key = Pkcs11Key::open(
                &flags.module,
                &flags.token,
                &flags.object,
                &flags.pin_file,
                deadline.end(),
            )
            .map_err(failure)?;
            ClientTls::with_pkcs11(&ca, &cert, key).map_err(failure)?
        }
    };
    Ok((tls, deadline))
}

/// The failure of a credential file: exit 3 for the file, 1 for its
/// contents; 6 for a token not opened within `--total-wait` (nothing was
/// sent).
fn failure(error: CredentialError) -> Failure {
    match error {
        CredentialError::Io { .. } => Failure::Io(error.to_string()),
        CredentialError::Refused { .. } => Failure::Refused(error.to_string()),
        CredentialError::TotalWait { .. } => Failure::Unchanged(error.to_string()),
    }
}
