-- The human-login anchors of tasks section 3 (B1 PR 1): ApplicationOrigin,
-- OAuthClient, HumanAccessPolicy, HumanProvider, TenantLoginState and
-- HumanAuthentication. The tables and their repositories only: no route,
-- handler or command writes them yet, and the provider transition (T13.9)
-- that alone moves the login-state pointer and the epochs is later work.
-- The conventions of 0002 to 0013 apply. "(inferred)" marks a choice the
-- sources do not dictate; "(open)" marks a rule the sources leave open,
-- which the schema does not enforce; README.md "What 0014 adds" lists both.
--
-- Every reference to a tenant-owned row is a composite same-tenant foreign
-- key (IR-031). An audience reference goes through the tenant's
-- audience_tenant_assignment, as the 0004 audience lists do, and the 0010
-- guard refuses one whose assignment is not enabled (IR-080). Nothing
-- cascades (design section 7: WIF, audience, client, origin and operator
-- records never cascade-delete through a HumanProvider), every table keeps
-- its rows (no DELETE, no TRUNCATE) but the audience list, which keeps
-- DELETE as the other list tables do, and each counter only increases.

-- Rejects an UPDATE that lowers any column named in the trigger arguments,
-- a bigint counter that must never go back: a provider's auth_epoch and
-- credential_revision and a tenant's auth_generation (ADR-003 items 14
-- and 15: monotonic, never reset). It does not require an advance: only
-- their own writers advance them. As for skyoauth_reject_immutable_change(),
-- an argument that names no column of the table is an error. It resolves
-- no table, so it pins only pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_reject_decrease() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
DECLARE
    old_row jsonb := to_jsonb(OLD);
    new_row jsonb := to_jsonb(NEW);
    col text;
BEGIN
    FOREACH col IN ARRAY TG_ARGV LOOP
        IF NOT old_row ? col THEN
            RAISE EXCEPTION 'monotonic-column guard on % names unknown column %',
                TG_TABLE_NAME, col;
        END IF;
        IF (new_row ->> col)::numeric < (old_row ->> col)::numeric THEN
            RAISE EXCEPTION 'column %.% cannot decrease', TG_TABLE_NAME, col
                USING ERRCODE = 'SK001';
        END IF;
    END LOOP;
    RETURN NEW;
END;
$$;

-- The security state of an application origin (design section 4.2,
-- "Protected scope" and "Incident disable"; lifetimes section 4): a new origin starts disabled
-- with security_reason not_enrolled at security_revision 1, and every
-- UPDATE advances security_revision by exactly 1. Only the security state
-- of an origin changes after insert (application_origin_immutable), so
-- every UPDATE is a security change: the first enablement, an incident
-- disable or a re-enable. security_revision is the origin's
-- compare-and-set counter; the model gives the origin no other revision.
-- Once an origin has left not_enrolled it never returns there: otherwise a
-- disabled origin could be enabled again as if for the first time, without
-- a named re-enable target (T14.5; tasks section 3).
-- It resolves no table, so it pins only pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_check_origin_security() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.security_revision <> 1 THEN
            RAISE EXCEPTION '% rows start at security_revision 1, not %',
                TG_TABLE_NAME, NEW.security_revision
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.security_status IS DISTINCT FROM 'disabled'
            OR NEW.security_reason IS DISTINCT FROM 'not_enrolled' THEN
            RAISE EXCEPTION '% rows start disabled and not_enrolled', TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
    ELSIF NEW.security_revision IS DISTINCT FROM OLD.security_revision + 1 THEN
        RAISE EXCEPTION 'an update of % must advance security_revision % by 1, not to %',
            TG_TABLE_NAME, OLD.security_revision, NEW.security_revision
            USING ERRCODE = 'SK001';
    ELSIF NEW.security_reason = 'not_enrolled'
        AND OLD.security_reason IS DISTINCT FROM 'not_enrolled' THEN
        RAISE EXCEPTION 'a row of % never returns to not_enrolled', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NEW;
END;
$$;

-- ApplicationOrigin (tasks section 3; design section 4; ADR-014 item 4;
-- ADR-020 item 1): one canonical HTTPS origin bound to one tenant. Its
-- global ownership is enrolled (assigned, not claimed) by instance
-- security_admin; a tenant cannot claim another tenant's host, and a
-- client_admin cannot reassign the host or the tenant. The configuration
-- versions (ApplicationOriginVersion: callback, return paths, audiences)
-- are later work.
CREATE TABLE application_origin (
    id                 text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT application_origin_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id          text COLLATE "C" NOT NULL
        CONSTRAINT application_origin_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT application_origin_tenant_id_fkey REFERENCES tenant (id),
    -- Globally unique (tasks section 3 "Ownership"). Scheme https, then a
    -- host and an optional port, nothing else (design section 4: "one
    -- canonical HTTPS origin"). The host is a lower-case ASCII name
    -- (an internationalized one in its punycode form) or a bracketed IPv6
    -- literal. The rest of the canonical form (the default port omitted, a
    -- well-formed name or address) is the writing service's.
    canonical_origin   text COLLATE "C" NOT NULL
        CONSTRAINT application_origin_canonical_origin_key UNIQUE
        CONSTRAINT application_origin_canonical_origin_https_check
        CHECK (canonical_origin
            ~ '^https://([a-z0-9._-]+|\[[0-9a-f:.]+\])(:[0-9]{1,5})?$')
        CONSTRAINT application_origin_canonical_origin_octet_length_check
        CHECK (octet_length(canonical_origin) <= 2048),
    security_status    text COLLATE "C" NOT NULL
        CHECK (security_status IN ('enabled', 'disabled')),
    -- not_enrolled or incident while disabled, empty (NULL) while enabled
    -- (design section 4.2, "Protected scope").
    security_reason    text COLLATE "C"
        CHECK (security_reason IN ('not_enrolled', 'incident')),
    security_revision  bigint NOT NULL DEFAULT 1 CHECK (security_revision >= 1),
    created_at         timestamptz NOT NULL DEFAULT now()
        CONSTRAINT application_origin_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    UNIQUE (tenant_id, id),
    CONSTRAINT application_origin_security_reason_status_check
        CHECK ((security_reason IS NOT NULL) = (security_status = 'disabled'))
);

-- OAuthClient (tasks section 3; design section 5.2; ADR-004): a
-- registered native client of SkyOAuth. client_id is the public,
-- generated, globally unique selector (IR-020; tasks section 3
-- "Ownership", "IDs/names"); name is a tenant-local label.
CREATE TABLE oauth_client (
    id                 text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT oauth_client_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id          text COLLATE "C" NOT NULL
        CONSTRAINT oauth_client_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT oauth_client_tenant_id_fkey REFERENCES tenant (id),
    client_id          text COLLATE "C" NOT NULL CHECK (client_id <> '')
        CONSTRAINT oauth_client_client_id_key UNIQUE
        CONSTRAINT oauth_client_client_id_no_space_check
        CHECK ((client_id COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oauth_client_client_id_octet_length_check
        CHECK (octet_length(client_id) <= 255),
    name               text        NOT NULL CHECK (name <> '')
        CONSTRAINT oauth_client_name_no_space_check
        CHECK ((name COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oauth_client_name_octet_length_check
        CHECK (octet_length(name) <= 2048),
    -- The name the confirmation page shows (design section 5.2), so it may
    -- hold spaces but no control character (inferred, as principal.name).
    display_name       text        NOT NULL CHECK (display_name <> '')
        CONSTRAINT oauth_client_display_name_no_control_check
        CHECK ((display_name COLLATE "C") !~ '[[:cntrl:]]')
        CONSTRAINT oauth_client_display_name_octet_length_check
        CHECK (octet_length(display_name) <= 2048),
    -- The registered loopback redirect rules (design section 5.2: scheme
    -- http, the IP literal 127.0.0.1 and/or [::1], a fixed path, the port
    -- varying per request, localhost rejected; OQ-TM-5). A JSON array; the
    -- shape of a rule and those checks are the writing service's (open: the
    -- sources fix no encoding).
    redirect_rules     jsonb       NOT NULL CHECK (jsonb_typeof(redirect_rules) = 'array'),
    allowed_scopes     skyoauth_scope_list NOT NULL,
    status             text COLLATE "C" NOT NULL CHECK (status IN ('enabled', 'disabled')),
    revision           bigint      NOT NULL DEFAULT 1 CHECK (revision >= 1),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- OAuthClient.resource_server_ids, one row per audience, as the 0004
-- audience lists of service identities and grants: the composite reference
-- to the tenant's assignment proves it exists, and the 0010 guard below
-- that it is enabled (IR-080).
CREATE TABLE oauth_client_resource_server (
    oauth_client_id     text COLLATE "C"
        CONSTRAINT oauth_client_resource_server_client_id_octet_length_check
        CHECK (octet_length(oauth_client_id) <= 255),
    tenant_id           text COLLATE "C" NOT NULL
        CONSTRAINT oauth_client_resource_server_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255),
    resource_server_id  text COLLATE "C"
        CONSTRAINT oauth_client_resource_server_server_id_octet_length_check
        CHECK (octet_length(resource_server_id) <= 255),
    PRIMARY KEY (oauth_client_id, resource_server_id),
    CONSTRAINT oauth_client_resource_server_client_id_fkey
        FOREIGN KEY (tenant_id, oauth_client_id) REFERENCES oauth_client (tenant_id, id),
    CONSTRAINT oauth_client_resource_server_assignment_fkey
        FOREIGN KEY (tenant_id, resource_server_id)
        REFERENCES audience_tenant_assignment (tenant_id, resource_server_id)
);

-- HumanAccessPolicy (tasks section 3; design section 6): a tenant- and
-- audience-scoped, provider-independent record for exactly one OAuth
-- client or application origin, unique per consumer and audience, within
-- the tenant's assignment of the audience (IR-080).
CREATE TABLE human_access_policy (
    id                               text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT human_access_policy_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id                        text COLLATE "C" NOT NULL
        CONSTRAINT human_access_policy_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT human_access_policy_tenant_id_fkey REFERENCES tenant (id),
    resource_server_id               text COLLATE "C" NOT NULL
        CONSTRAINT human_access_policy_server_id_octet_length_check
        CHECK (octet_length(resource_server_id) <= 255),
    oauth_client_id                  text COLLATE "C"
        CONSTRAINT human_access_policy_client_id_octet_length_check
        CHECK (octet_length(oauth_client_id) <= 255),
    application_origin_id            text COLLATE "C"
        CONSTRAINT human_access_policy_origin_id_octet_length_check
        CHECK (octet_length(application_origin_id) <= 255),
    allowed_scopes                   skyoauth_scope_list NOT NULL,
    -- Seconds (inferred, as service_grant.max_ttl). At most the 300 s
    -- human_cli access-token maximum, and for an origin's policy the 30 s
    -- human_session assertion maximum (token-profiles section 7): the
    -- policy may only shorten them.
    max_ttl                          integer NOT NULL CHECK (max_ttl BETWEEN 1 AND 300),
    -- The authentication requirements of the policy, as a JSON object; its
    -- members are the writing service's (open: the sources name the field
    -- only).
    required_authentication          jsonb   NOT NULL
        CHECK (jsonb_typeof(required_authentication) = 'object'),
    -- Seconds; NULL takes the defaults, 12 hours absolute and 1 hour idle
    -- (design section 5.2.2; tasks section 3 "One-time state"). Positive,
    -- at most 7 days and 24 hours, idle within absolute, and only for a
    -- native client's policy.
    refresh_absolute_limit_seconds   integer
        CHECK (refresh_absolute_limit_seconds BETWEEN 1 AND 604800),
    refresh_idle_timeout_seconds     integer
        CHECK (refresh_idle_timeout_seconds BETWEEN 1 AND 86400),
    status                           text COLLATE "C" NOT NULL
        CHECK (status IN ('enabled', 'disabled')),
    revision                         bigint  NOT NULL DEFAULT 1 CHECK (revision >= 1),
    UNIQUE (tenant_id, id),
    -- One policy per consumer and audience; the consumer's tenant is the
    -- policy's, so the tenant in the key changes nothing but lets the key
    -- serve the consumer's foreign key.
    CONSTRAINT human_access_policy_client_audience_key
        UNIQUE (tenant_id, oauth_client_id, resource_server_id),
    CONSTRAINT human_access_policy_origin_audience_key
        UNIQUE (tenant_id, application_origin_id, resource_server_id),
    CONSTRAINT human_access_policy_assignment_fkey
        FOREIGN KEY (tenant_id, resource_server_id)
        REFERENCES audience_tenant_assignment (tenant_id, resource_server_id),
    CONSTRAINT human_access_policy_client_id_fkey
        FOREIGN KEY (tenant_id, oauth_client_id) REFERENCES oauth_client (tenant_id, id),
    CONSTRAINT human_access_policy_origin_id_fkey
        FOREIGN KEY (tenant_id, application_origin_id)
        REFERENCES application_origin (tenant_id, id),
    CONSTRAINT human_access_policy_consumer_check
        CHECK (num_nonnulls(oauth_client_id, application_origin_id) = 1),
    CONSTRAINT human_access_policy_origin_max_ttl_check
        CHECK (application_origin_id IS NULL OR max_ttl <= 30),
    CONSTRAINT human_access_policy_refresh_native_only_check
        CHECK (oauth_client_id IS NOT NULL
            OR num_nonnulls(refresh_absolute_limit_seconds, refresh_idle_timeout_seconds) = 0),
    -- The effective limits, a NULL standing for its default (LT-006: no
    -- contradictory values; lifetimes section 2: idle within absolute).
    CONSTRAINT human_access_policy_refresh_idle_within_absolute_check
        CHECK (coalesce(refresh_idle_timeout_seconds, 3600)
            <= coalesce(refresh_absolute_limit_seconds, 43200))
);

-- HumanProvider (tasks section 3; design sections 5.1 and 7.3; ADR-021):
-- an upstream OIDC provider of a tenant. It has no writable active flag:
-- tenant_login_state.active_provider_id is the sole pointer (tasks
-- section 3 "Provider pointer/enrollment").
CREATE TABLE human_provider (
    id                   text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT human_provider_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id            text COLLATE "C" NOT NULL
        CONSTRAINT human_provider_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT human_provider_tenant_id_fkey REFERENCES tenant (id),
    name                 text        NOT NULL CHECK (name <> '')
        CONSTRAINT human_provider_name_no_space_check
        CHECK ((name COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT human_provider_name_octet_length_check
        CHECK (octet_length(name) <= 2048),
    -- The exact upstream issuer (bounded as trust_source.exact_issuer).
    issuer               text COLLATE "C" NOT NULL CHECK (issuer <> '')
        CONSTRAINT human_provider_issuer_no_space_check
        CHECK ((issuer COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT human_provider_issuer_octet_length_check
        CHECK (octet_length(issuer) <= 2048),
    upstream_client_id   text COLLATE "C" NOT NULL CHECK (upstream_client_id <> '')
        CONSTRAINT human_provider_upstream_client_id_no_space_check
        CHECK ((upstream_client_id COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT human_provider_upstream_client_id_octet_length_check
        CHECK (octet_length(upstream_client_id) <= 2048),
    -- The upstream client-authentication method; which methods are
    -- accepted is the writing service's (open: the sources name none).
    client_auth_method   text COLLATE "C" NOT NULL CHECK (client_auth_method <> '')
        CONSTRAINT human_provider_client_auth_method_no_space_check
        CHECK ((client_auth_method COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT human_provider_client_auth_method_octet_length_check
        CHECK (octet_length(client_auth_method) <= 255),
    -- A reference that resolves only within the tenant's secret_namespace
    -- (tasks section 3 "Egress and secret namespaces"; OQ-TM-13), never
    -- secret bytes; resolving it is the service's, as for the trust
    -- source references.
    credential_ref       text COLLATE "C" NOT NULL CHECK (credential_ref <> '')
        CONSTRAINT human_provider_credential_ref_no_space_check
        CHECK ((credential_ref COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT human_provider_credential_ref_octet_length_check
        CHECK (octet_length(credential_ref) <= 2048),
    -- Advanced by credential-only rotation (design section 7.3), which
    -- keeps the epochs; never lowered.
    credential_revision  bigint      NOT NULL DEFAULT 1 CHECK (credential_revision >= 1),
    -- Discovery metadata and the app-callback configuration, JSON objects
    -- whose members are the writing service's (open).
    metadata             jsonb       NOT NULL CHECK (jsonb_typeof(metadata) = 'object'),
    app_callback_config  jsonb       NOT NULL CHECK (jsonb_typeof(app_callback_config) = 'object'),
    -- The issuer callback the provider is registered with: the fixed
    -- /oauth/callback, or the server-generated /oauth/callback/{id} for a
    -- provider without RFC 9207 iss (design section 5.2; OQ-TM-4). Never
    -- tenant-supplied; which form, and whether it is a path or a full URI,
    -- is the writing service's (open).
    native_callback_uri  text COLLATE "C" NOT NULL CHECK (native_callback_uri <> '')
        CONSTRAINT human_provider_native_callback_uri_no_space_check
        CHECK ((native_callback_uri COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT human_provider_native_callback_uri_octet_length_check
        CHECK (octet_length(native_callback_uri) <= 2048),
    -- Monotonic, never reset (ADR-003 items 14 and 15): only the T13.9
    -- transition advances it.
    auth_epoch           bigint      NOT NULL DEFAULT 1 CHECK (auth_epoch >= 1),
    status               text COLLATE "C" NOT NULL CHECK (status IN ('enabled', 'disabled')),
    revision             bigint      NOT NULL DEFAULT 1 CHECK (revision >= 1),
    UNIQUE (tenant_id, id),
    UNIQUE (tenant_id, name)
);

-- TenantLoginState (tasks section 3 "Provider pointer/enrollment"; design
-- section 7.3; ADR-021, ADR-023): the authoritative active-provider
-- pointer, the tenant's authentication generation and its enrollment
-- hold. One row per tenant at most; a tenant without one has no active
-- provider. Only the T13.9 transition writes it, so the runtime role has
-- SELECT alone until that writer lands.
CREATE TABLE tenant_login_state (
    tenant_id           text COLLATE "C" PRIMARY KEY
        CONSTRAINT tenant_login_state_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT tenant_login_state_tenant_id_fkey REFERENCES tenant (id),
    active_provider_id  text COLLATE "C"
        CONSTRAINT tenant_login_state_active_provider_id_octet_length_check
        CHECK (octet_length(active_provider_id) <= 255),
    -- Monotonic, never reset (ADR-003 items 14 and 15; OQ-TM-14).
    auth_generation     bigint  NOT NULL DEFAULT 1 CHECK (auth_generation >= 1),
    enrollment_hold     boolean NOT NULL DEFAULT false,
    revision            bigint  NOT NULL DEFAULT 1 CHECK (revision >= 1),
    CONSTRAINT tenant_login_state_active_provider_id_fkey
        FOREIGN KEY (tenant_id, active_provider_id) REFERENCES human_provider (tenant_id, id)
);

-- HumanAuthentication (tasks section 3 "One-time state"; design section
-- 5.1 step 5; ADR-003 item 14): one verified login of a human principal,
-- linked to the provider's auth_epoch and the tenant's auth_generation at
-- login. Fixed at insert but for revoked_at, which is set once.
CREATE TABLE human_authentication (
    id                      text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT human_authentication_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id               text COLLATE "C" NOT NULL
        CONSTRAINT human_authentication_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT human_authentication_tenant_id_fkey REFERENCES tenant (id),
    principal_id            text COLLATE "C" NOT NULL
        CONSTRAINT human_authentication_principal_id_octet_length_check
        CHECK (octet_length(principal_id) <= 255),
    provider_id             text COLLATE "C" NOT NULL
        CONSTRAINT human_authentication_provider_id_octet_length_check
        CHECK (octet_length(provider_id) <= 255),
    provider_auth_epoch     bigint NOT NULL CHECK (provider_auth_epoch >= 1),
    tenant_auth_generation  bigint NOT NULL CHECK (tenant_auth_generation >= 1),
    auth_time               timestamptz NOT NULL
        CONSTRAINT human_authentication_auth_time_range_check
        CHECK (auth_time >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND auth_time <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The verified authentication context (assurance claims), a JSON
    -- object whose members are the writing service's (open).
    verified_auth_context   jsonb  NOT NULL
        CHECK (jsonb_typeof(verified_auth_context) = 'object'),
    -- The approved assurance or refresh-family bound, not the access
    -- token's (tasks section 3 "One-time state"). How long a browser
    -- authentication lives is open (lifetimes section 3).
    expires_at              timestamptz NOT NULL
        CONSTRAINT human_authentication_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    revoked_at              timestamptz
        CONSTRAINT human_authentication_revoked_at_range_check
        CHECK (revoked_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND revoked_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    principal_kind          text COLLATE "C" NOT NULL DEFAULT 'human'
        CONSTRAINT human_authentication_principal_kind_check
        CHECK (principal_kind = 'human'),
    UNIQUE (tenant_id, id),
    CONSTRAINT human_authentication_principal_id_fkey
        FOREIGN KEY (tenant_id, principal_id, principal_kind)
        REFERENCES principal (tenant_id, id, kind),
    CONSTRAINT human_authentication_provider_id_fkey
        FOREIGN KEY (tenant_id, provider_id) REFERENCES human_provider (tenant_id, id),
    CONSTRAINT human_authentication_validity_check
        CHECK (expires_at > auth_time)
);

-- The referencing-side indexes of the foreign keys no key above leads
-- (the 0007 rule). oauth_client_resource_server_client_id_fkey needs none:
-- the primary key leads with oauth_client_id, which identifies the client
-- on its own, as for the 0004 lists.
CREATE INDEX oauth_client_resource_server_tenant_id_resource_server_id_idx
    ON oauth_client_resource_server (tenant_id, resource_server_id);
CREATE INDEX human_access_policy_tenant_id_resource_server_id_idx
    ON human_access_policy (tenant_id, resource_server_id);
CREATE INDEX tenant_login_state_tenant_id_active_provider_id_idx
    ON tenant_login_state (tenant_id, active_provider_id);
CREATE INDEX human_authentication_tenant_id_principal_id_principal_kind_idx
    ON human_authentication (tenant_id, principal_id, principal_kind);
CREATE INDEX human_authentication_tenant_id_provider_id_idx
    ON human_authentication (tenant_id, provider_id);

-- Refuses disabling the tenant's active provider by an ordinary write
-- (design section 7.3: "deletion/disable of the active provider ... must
-- reject"; ADR-021 item 2). The T13.9 transition clears or moves the
-- pointer first, in its own transaction, and may then disable the
-- provider. The check is check_violation (23514) naming
-- human_provider_active_enabled, so the registry maps it to a typed error.
--
-- It reads tenant_login_state without a lock: the runtime role holds
-- SELECT alone there, and a FOR SHARE lock needs UPDATE. The provider's
-- UPDATE holds the row lock of the provider while the trigger runs, so a
-- transition that takes a FOR SHARE lock on the provider it activates
-- (and checks that it is enabled) serializes with it: that is the T13.9
-- writer's obligation. Both transactions must run at READ COMMITTED (the
-- default): there the guard's query sees a transition that committed while
-- the UPDATE waited for the row lock, whereas a REPEATABLE READ or
-- SERIALIZABLE snapshot taken earlier would not. The function reads a table, so it is created as
-- the 0010 guard is, the table named with the migration's schema and
-- search_path pinned to pg_catalog, pg_temp; it is SECURITY INVOKER.
DO $migration$
DECLARE
    schema_name constant text := current_schema();
BEGIN
    EXECUTE format('CREATE FUNCTION %I() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = pg_catalog, pg_temp
    AS %L', 'skyoauth_reject_active_provider_disable',
        replace($body$
BEGIN
    IF NEW.status = 'disabled' AND OLD.status IS DISTINCT FROM 'disabled'
        AND EXISTS (SELECT 1 FROM @schema@.tenant_login_state s
                    WHERE s.tenant_id = NEW.tenant_id AND s.active_provider_id = NEW.id) THEN
        RAISE EXCEPTION 'the active provider of a tenant cannot be disabled'
            USING ERRCODE = 'check_violation', CONSTRAINT = 'human_provider_active_enabled',
                  TABLE = TG_TABLE_NAME, SCHEMA = TG_TABLE_SCHEMA;
    END IF;
    RETURN NEW;
END;
$body$, '@schema@', quote_ident(schema_name)));
END;
$migration$;

-- Immutable columns: IDs and ownership everywhere (tasks section 3
-- "IDs/names"); an origin's canonical origin and creation time (design
-- section 4: the host and tenant are not reassigned); a client's
-- client_id (an immutable selector, tasks section 3 "IDs/names"); a
-- policy's consumer and audience (inferred: the identity of the policy,
-- unique per consumer and audience); a login state's tenant; every column
-- of an authentication but revoked_at; and every column of a list row (as
-- for the 0004 lists). Which other provider columns an ordinary write may
-- change (ADR-021 item 2 refuses changes to the active provider's issuer,
-- client and callbacks) is left to the T13.9 writer (open).
CREATE TRIGGER application_origin_immutable
    BEFORE UPDATE ON application_origin
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'tenant_id', 'canonical_origin', 'created_at');
ALTER TABLE application_origin ENABLE ALWAYS TRIGGER application_origin_immutable;

CREATE TRIGGER oauth_client_immutable
    BEFORE UPDATE ON oauth_client
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'tenant_id', 'client_id');
ALTER TABLE oauth_client ENABLE ALWAYS TRIGGER oauth_client_immutable;

CREATE TRIGGER oauth_client_resource_server_immutable
    BEFORE UPDATE ON oauth_client_resource_server
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'oauth_client_id', 'tenant_id', 'resource_server_id');
ALTER TABLE oauth_client_resource_server
    ENABLE ALWAYS TRIGGER oauth_client_resource_server_immutable;

CREATE TRIGGER human_access_policy_immutable
    BEFORE UPDATE ON human_access_policy
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'tenant_id', 'resource_server_id', 'oauth_client_id', 'application_origin_id');
ALTER TABLE human_access_policy ENABLE ALWAYS TRIGGER human_access_policy_immutable;

CREATE TRIGGER human_provider_immutable
    BEFORE UPDATE ON human_provider
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change('id', 'tenant_id');
ALTER TABLE human_provider ENABLE ALWAYS TRIGGER human_provider_immutable;

CREATE TRIGGER tenant_login_state_immutable
    BEFORE UPDATE ON tenant_login_state
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change('tenant_id');
ALTER TABLE tenant_login_state ENABLE ALWAYS TRIGGER tenant_login_state_immutable;

CREATE TRIGGER human_authentication_immutable
    BEFORE UPDATE ON human_authentication
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'tenant_id', 'principal_id', 'provider_id', 'provider_auth_epoch',
        'tenant_auth_generation', 'auth_time', 'verified_auth_context', 'expires_at',
        'principal_kind');
ALTER TABLE human_authentication ENABLE ALWAYS TRIGGER human_authentication_immutable;

-- revoked_at is set once and never cleared or moved.
CREATE TRIGGER human_authentication_revoked_once
    BEFORE UPDATE ON human_authentication
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('revoked_at');
ALTER TABLE human_authentication ENABLE ALWAYS TRIGGER human_authentication_revoked_once;

-- Counters that never go back.
CREATE TRIGGER human_provider_monotonic
    BEFORE UPDATE ON human_provider
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_decrease('auth_epoch', 'credential_revision');
ALTER TABLE human_provider ENABLE ALWAYS TRIGGER human_provider_monotonic;

CREATE TRIGGER tenant_login_state_monotonic
    BEFORE UPDATE ON tenant_login_state
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_decrease('auth_generation');
ALTER TABLE tenant_login_state ENABLE ALWAYS TRIGGER tenant_login_state_monotonic;

CREATE TRIGGER human_provider_active_enabled
    BEFORE UPDATE ON human_provider
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_active_provider_disable();
ALTER TABLE human_provider ENABLE ALWAYS TRIGGER human_provider_active_enabled;

-- Revisions: 1 at insert, then exactly one more on each UPDATE.
CREATE TRIGGER application_origin_security_revision
    BEFORE INSERT OR UPDATE ON application_origin
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_origin_security();
ALTER TABLE application_origin ENABLE ALWAYS TRIGGER application_origin_security_revision;

CREATE TRIGGER oauth_client_revision
    BEFORE INSERT OR UPDATE ON oauth_client
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_revision();
ALTER TABLE oauth_client ENABLE ALWAYS TRIGGER oauth_client_revision;

CREATE TRIGGER human_access_policy_revision
    BEFORE INSERT OR UPDATE ON human_access_policy
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_revision();
ALTER TABLE human_access_policy ENABLE ALWAYS TRIGGER human_access_policy_revision;

CREATE TRIGGER human_provider_revision
    BEFORE INSERT OR UPDATE ON human_provider
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_revision();
ALTER TABLE human_provider ENABLE ALWAYS TRIGGER human_provider_revision;

CREATE TRIGGER tenant_login_state_revision
    BEFORE INSERT OR UPDATE ON tenant_login_state
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_revision();
ALTER TABLE tenant_login_state ENABLE ALWAYS TRIGGER tenant_login_state_revision;

-- The 0010 assignment guard (IR-080) on the two new audience references.
-- AFTER INSERT ... FOR EACH ROW, named to sort after "RI_" as 0010
-- requires; only INSERT is guarded, as in 0010, since the audience columns
-- are immutable above.
CREATE TRIGGER oauth_client_resource_server_assignment_active
    AFTER INSERT ON oauth_client_resource_server
    FOR EACH ROW EXECUTE FUNCTION skyoauth_require_active_assignment();
ALTER TABLE oauth_client_resource_server
    ENABLE ALWAYS TRIGGER oauth_client_resource_server_assignment_active;

CREATE TRIGGER human_access_policy_assignment_active
    AFTER INSERT ON human_access_policy
    FOR EACH ROW EXECUTE FUNCTION skyoauth_require_active_assignment();
ALTER TABLE human_access_policy ENABLE ALWAYS TRIGGER human_access_policy_assignment_active;

-- Rows are kept: soft status, revocation or the pointer, never DELETE or
-- TRUNCATE (the 0006 guards).
CREATE TRIGGER application_origin_no_delete
    BEFORE DELETE ON application_origin
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE application_origin ENABLE ALWAYS TRIGGER application_origin_no_delete;
CREATE TRIGGER application_origin_no_truncate
    BEFORE TRUNCATE ON application_origin
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE application_origin ENABLE ALWAYS TRIGGER application_origin_no_truncate;

CREATE TRIGGER oauth_client_no_delete
    BEFORE DELETE ON oauth_client
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE oauth_client ENABLE ALWAYS TRIGGER oauth_client_no_delete;
CREATE TRIGGER oauth_client_no_truncate
    BEFORE TRUNCATE ON oauth_client
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE oauth_client ENABLE ALWAYS TRIGGER oauth_client_no_truncate;

-- No DELETE guard on the audience list: a list table's rows are its
-- members, removed by its writer (none yet, so the runtime role holds no
-- DELETE).
CREATE TRIGGER oauth_client_resource_server_no_truncate
    BEFORE TRUNCATE ON oauth_client_resource_server
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE oauth_client_resource_server
    ENABLE ALWAYS TRIGGER oauth_client_resource_server_no_truncate;

CREATE TRIGGER human_access_policy_no_delete
    BEFORE DELETE ON human_access_policy
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE human_access_policy ENABLE ALWAYS TRIGGER human_access_policy_no_delete;
CREATE TRIGGER human_access_policy_no_truncate
    BEFORE TRUNCATE ON human_access_policy
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE human_access_policy ENABLE ALWAYS TRIGGER human_access_policy_no_truncate;

CREATE TRIGGER human_provider_no_delete
    BEFORE DELETE ON human_provider
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE human_provider ENABLE ALWAYS TRIGGER human_provider_no_delete;
CREATE TRIGGER human_provider_no_truncate
    BEFORE TRUNCATE ON human_provider
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE human_provider ENABLE ALWAYS TRIGGER human_provider_no_truncate;

CREATE TRIGGER tenant_login_state_no_delete
    BEFORE DELETE ON tenant_login_state
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE tenant_login_state ENABLE ALWAYS TRIGGER tenant_login_state_no_delete;
CREATE TRIGGER tenant_login_state_no_truncate
    BEFORE TRUNCATE ON tenant_login_state
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE tenant_login_state ENABLE ALWAYS TRIGGER tenant_login_state_no_truncate;

CREATE TRIGGER human_authentication_no_delete
    BEFORE DELETE ON human_authentication
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE human_authentication ENABLE ALWAYS TRIGGER human_authentication_no_delete;
CREATE TRIGGER human_authentication_no_truncate
    BEFORE TRUNCATE ON human_authentication
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE human_authentication ENABLE ALWAYS TRIGGER human_authentication_no_truncate;
