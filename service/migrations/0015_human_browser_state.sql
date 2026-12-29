-- The browser login and session state of tasks section 3 (B1 PR 2):
-- BrowserFlowBinding, OIDCTransaction and Session. The tables and their
-- repositories only: no route, handler or command writes them yet. The
-- conventions of 0002 to 0014 apply. "(inferred)" marks a choice the
-- sources do not dictate; "(open)" marks a rule the sources leave open,
-- which the schema does not enforce; README.md "What 0015 adds" lists both.
--
-- No secret is stored (tasks section 3 "One-time state"; ADR-003 item 2;
-- T10.3). The flow cookie, the state, the nonce and the session ticket are
-- kept as keyed hashes, bytea of 32 to 64 bytes as consumed_assertion's
-- digest, computed by the service under the versioned keyed-hash key of
-- OQ-ADR003-1. Each row records that key's version in hash_key_version,
-- one version for every hash of the row (inferred): a lookup matches the
-- version and the bytes, and a service holding several versions tries each.
-- The PKCE context is kept protected, as opaque bytes and a reference to
-- the key that protects them; which key that is stays open (OQ-ADR003-3),
-- and the schema neither encrypts nor reads it. The session's CSRF verifier
-- is opaque bytes too.
--
-- Every reference to a tenant-owned row is a composite same-tenant foreign
-- key (IR-031). Nothing cascades. No row is deleted or truncated: pruning
-- expired state is a later job, which brings its own delete rule and grant.
-- A consumption or revocation time is set once, and a session's deadlines
-- only move by a touch of a live session (session_touch below).

-- Rejects a touch of a session that is not live: an UPDATE that changes
-- last_seen_at or idle_expires_at of a revoked session, or of one past
-- either deadline, and one that moves last_seen_at back or past the
-- statement's time. The deadlines are compared with clock_timestamp(): the
-- row is locked when this runs, and an UPDATE that waited for the lock
-- must not be judged by the time its statement started. With the checks of
-- the session table (the idle deadline within last_seen_at plus the idle
-- timeout and within the absolute deadline, which is immutable), a delayed
-- or coalesced last-seen write can neither revive an expired session nor
-- extend it beyond what a touch now would give (T10.10, T31.2; design
-- section 5.1).
-- It resolves no table, so it pins only pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_check_session_touch() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF NEW.last_seen_at IS DISTINCT FROM OLD.last_seen_at
        OR NEW.idle_expires_at IS DISTINCT FROM OLD.idle_expires_at THEN
        IF OLD.revoked_at IS NOT NULL
            OR OLD.idle_expires_at <= clock_timestamp()
            OR OLD.absolute_expires_at <= clock_timestamp() THEN
            RAISE EXCEPTION 'a revoked or expired row of % is not touched', TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.last_seen_at < OLD.last_seen_at OR NEW.last_seen_at > statement_timestamp() THEN
            RAISE EXCEPTION 'last_seen_at of % moves forward to at most the current time',
                TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- Refuses an inserted row dated after the statement's time: its created_at
-- and, of a session, its last_seen_at. The lifetime ceilings count from
-- created_at and the idle deadline from last_seen_at, so a future one would
-- move them past what a row made now may have (inferred). The repositories
-- write the statement's time. It resolves no table, so it pins only
-- pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_reject_future_row() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF NEW.created_at > statement_timestamp() THEN
        RAISE EXCEPTION 'created_at of % is not in the future', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF TG_TABLE_NAME = 'session' THEN
        IF NEW.last_seen_at > statement_timestamp() THEN
            RAISE EXCEPTION 'last_seen_at of % is not in the future', TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- BrowserFlowBinding (tasks section 3; design section 5.1 step 2; ADR-003
-- items 4 to 8): the keyed hash of a server-generated browser-flow secret,
-- the app-origin __Host-skyoauth_login cookie (flow_kind app) or the
-- issuer-origin __Host-skyoauth_native cookie (flow_kind native; T40.12).
-- Consumed once, at the callback or when a new flow in the same cookie
-- slot replaces it (design section 5.1 step 5); the slot is the browser's
-- cookie, so a handler that starts a new flow consumes the binding of the
-- cookie it was sent (the schema holds no slot).
CREATE TABLE browser_flow_binding (
    id_hash                bytea NOT NULL
        CONSTRAINT browser_flow_binding_id_hash_octet_length_check
        CHECK (octet_length(id_hash) BETWEEN 32 AND 64),
    -- The keyed-hash key version (an opaque identifier, bounded as
    -- consumed_assertion.digest_key_version).
    hash_key_version       text COLLATE "C" NOT NULL CHECK (hash_key_version <> '')
        CONSTRAINT browser_flow_binding_hash_key_version_octet_length_check
        CHECK (octet_length(hash_key_version) <= 255),
    tenant_id              text COLLATE "C" NOT NULL
        CONSTRAINT browser_flow_binding_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT browser_flow_binding_tenant_id_fkey REFERENCES tenant (id),
    -- app or native: the two bindings are never interchangeable (ADR-003
    -- item 6; the value names are inferred).
    flow_kind              text COLLATE "C" NOT NULL CHECK (flow_kind IN ('app', 'native')),
    -- The origin the cookie was set on, in the form of
    -- application_origin.canonical_origin: the application origin of an app
    -- flow, the issuer origin of a native one. That an app binding's value
    -- is its origin's canonical origin is the writing service's (open).
    canonical_origin       text COLLATE "C" NOT NULL
        CONSTRAINT browser_flow_binding_canonical_origin_https_check
        CHECK (canonical_origin
            ~ '^https://([a-z0-9._-]+|\[[0-9a-f:.]+\])(:[0-9]{1,5})?$')
        CONSTRAINT browser_flow_binding_canonical_origin_octet_length_check
        CHECK (octet_length(canonical_origin) <= 2048),
    -- Set exactly for an app flow (inferred: a native flow runs on the
    -- issuer origin, which is no ApplicationOrigin).
    application_origin_id  text COLLATE "C"
        CONSTRAINT browser_flow_binding_origin_id_octet_length_check
        CHECK (octet_length(application_origin_id) <= 255),
    created_at             timestamptz NOT NULL DEFAULT now()
        CONSTRAINT browser_flow_binding_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    expires_at             timestamptz NOT NULL
        CONSTRAINT browser_flow_binding_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    consumed_at            timestamptz
        CONSTRAINT browser_flow_binding_consumed_at_range_check
        CHECK (consumed_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND consumed_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    PRIMARY KEY (id_hash, hash_key_version),
    -- The target of a transaction's binding reference: the tenant and the
    -- flow kind travel with the hash.
    CONSTRAINT browser_flow_binding_tenant_flow_key
        UNIQUE (tenant_id, id_hash, hash_key_version, flow_kind),
    CONSTRAINT browser_flow_binding_origin_id_fkey
        FOREIGN KEY (tenant_id, application_origin_id)
        REFERENCES application_origin (tenant_id, id),
    CONSTRAINT browser_flow_binding_origin_kind_check
        CHECK ((application_origin_id IS NOT NULL) = (flow_kind = 'app')),
    -- Default 10 minutes, ceiling 15 (OQ-LT-1; lifetimes section 3); the
    -- default is the configuration's, the ceiling is checked here.
    CONSTRAINT browser_flow_binding_lifetime_check
        CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes')
);

-- OIDCTransaction (tasks section 3; design section 5.1 steps 2 and 4;
-- ADR-003 items 4, 5 and 8): one upstream login, bound to the browser-flow
-- binding (browser_flow_hash, under the row's hash_key_version), its flow
-- kind, origin, tenant, provider and epochs, the exact issuer and callback
-- and the validated return path. A state alone is not browser
-- authentication: it is consumed only together with its binding. tasks
-- section 3 lists no created_at; the row has one (inferred) so that its
-- own 15-minute ceiling is checked here, beside its binding's.
CREATE TABLE oidc_transaction (
    state_hash              bytea NOT NULL
        CONSTRAINT oidc_transaction_state_hash_octet_length_check
        CHECK (octet_length(state_hash) BETWEEN 32 AND 64),
    hash_key_version        text COLLATE "C" NOT NULL CHECK (hash_key_version <> '')
        CONSTRAINT oidc_transaction_hash_key_version_octet_length_check
        CHECK (octet_length(hash_key_version) <= 255),
    tenant_id               text COLLATE "C" NOT NULL
        CONSTRAINT oidc_transaction_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT oidc_transaction_tenant_id_fkey REFERENCES tenant (id),
    flow_kind               text COLLATE "C" NOT NULL CHECK (flow_kind IN ('app', 'native')),
    browser_flow_hash       bytea NOT NULL
        CONSTRAINT oidc_transaction_browser_flow_hash_octet_length_check
        CHECK (octet_length(browser_flow_hash) BETWEEN 32 AND 64),
    provider_id             text COLLATE "C" NOT NULL
        CONSTRAINT oidc_transaction_provider_id_octet_length_check
        CHECK (octet_length(provider_id) <= 255),
    provider_auth_epoch     bigint NOT NULL CHECK (provider_auth_epoch >= 1),
    tenant_auth_generation  bigint NOT NULL CHECK (tenant_auth_generation >= 1),
    -- The exact upstream issuer and the exact registered callback (bounded
    -- as human_provider.issuer and native_callback_uri).
    expected_issuer         text COLLATE "C" NOT NULL CHECK (expected_issuer <> '')
        CONSTRAINT oidc_transaction_expected_issuer_no_space_check
        CHECK ((expected_issuer COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oidc_transaction_expected_issuer_octet_length_check
        CHECK (octet_length(expected_issuer) <= 2048),
    expected_callback_uri   text COLLATE "C" NOT NULL CHECK (expected_callback_uri <> '')
        CONSTRAINT oidc_transaction_expected_callback_uri_no_space_check
        CHECK ((expected_callback_uri COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oidc_transaction_expected_callback_uri_octet_length_check
        CHECK (octet_length(expected_callback_uri) <= 2048),
    -- Set exactly for an app flow, as on the binding (inferred).
    application_origin_id   text COLLATE "C"
        CONSTRAINT oidc_transaction_origin_id_octet_length_check
        CHECK (octet_length(application_origin_id) <= 255),
    nonce_hash              bytea NOT NULL
        CONSTRAINT oidc_transaction_nonce_hash_octet_length_check
        CHECK (octet_length(nonce_hash) BETWEEN 32 AND 64),
    -- The protected PKCE context (T10.3: "protect CSRF/PKCE"): opaque
    -- bytes the service protects and recovers with the key
    -- pkce_context_key_ref names (OQ-ADR003-3, open). The bound is
    -- inferred.
    protected_pkce_context  bytea NOT NULL
        CONSTRAINT oidc_transaction_protected_pkce_context_octet_length_check
        CHECK (octet_length(protected_pkce_context) BETWEEN 1 AND 1024),
    pkce_context_key_ref    text COLLATE "C" NOT NULL CHECK (pkce_context_key_ref <> '')
        CONSTRAINT oidc_transaction_pkce_context_key_ref_no_space_check
        CHECK ((pkce_context_key_ref COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oidc_transaction_pkce_context_key_ref_octet_length_check
        CHECK (octet_length(pkce_context_key_ref) <= 255),
    -- The relative return location the service validated against the
    -- origin's registration (design section 5.1 step 1); its form is the
    -- writing service's (open), the bound and the character rule are
    -- inferred.
    validated_return_path   text COLLATE "C" CHECK (validated_return_path <> '')
        CONSTRAINT oidc_transaction_validated_return_path_no_space_check
        CHECK ((validated_return_path COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oidc_transaction_validated_return_path_octet_length_check
        CHECK (octet_length(validated_return_path) <= 2048),
    -- The native authorization request a native login belongs to. Its
    -- table (OAuthAuthorizationRequest) is later work, which adds the
    -- foreign key and decides whether a native transaction requires it
    -- (open); only a native transaction may name one (inferred).
    native_request_id       text COLLATE "C" CHECK (native_request_id <> '')
        CONSTRAINT oidc_transaction_native_request_id_octet_length_check
        CHECK (octet_length(native_request_id) <= 255),
    created_at              timestamptz NOT NULL DEFAULT now()
        CONSTRAINT oidc_transaction_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    expires_at              timestamptz NOT NULL
        CONSTRAINT oidc_transaction_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    consumed_at             timestamptz
        CONSTRAINT oidc_transaction_consumed_at_range_check
        CHECK (consumed_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND consumed_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    PRIMARY KEY (state_hash, hash_key_version),
    -- The binding of the same tenant and flow kind, under the same key
    -- version.
    CONSTRAINT oidc_transaction_browser_flow_fkey
        FOREIGN KEY (tenant_id, browser_flow_hash, hash_key_version, flow_kind)
        REFERENCES browser_flow_binding (tenant_id, id_hash, hash_key_version, flow_kind),
    CONSTRAINT oidc_transaction_provider_id_fkey
        FOREIGN KEY (tenant_id, provider_id) REFERENCES human_provider (tenant_id, id),
    CONSTRAINT oidc_transaction_origin_id_fkey
        FOREIGN KEY (tenant_id, application_origin_id)
        REFERENCES application_origin (tenant_id, id),
    CONSTRAINT oidc_transaction_origin_kind_check
        CHECK ((application_origin_id IS NOT NULL) = (flow_kind = 'app')),
    CONSTRAINT oidc_transaction_native_request_kind_check
        CHECK (native_request_id IS NULL OR flow_kind = 'native'),
    -- As the binding's: default 10 minutes, ceiling 15 (OQ-LT-1).
    CONSTRAINT oidc_transaction_lifetime_check
        CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes')
);

-- A session reference names the authentication together with its
-- principal and provider, so the session's principal and provider are its
-- authentication's (the target of session_human_authentication_id_fkey).
ALTER TABLE human_authentication
    ADD CONSTRAINT human_authentication_principal_provider_key
    UNIQUE (tenant_id, id, principal_id, provider_id);

-- Session (tasks section 3; design section 5.1 steps 5 to 7; ADR-003
-- items 9 to 16): an opaque browser session on its registered application
-- origin. id_hash is the keyed hash of the __Host-skyoauth_session ticket;
-- internal_ref is the opaque reference a backend sees, never the cookie
-- hash (ADR-003 item 2; T10.3). Fixed at insert but for the touch
-- (last_seen_at, idle_expires_at) and revoked_at, which is set once.
CREATE TABLE session (
    internal_ref              text COLLATE "C" PRIMARY KEY CHECK (internal_ref <> '')
        CONSTRAINT session_internal_ref_octet_length_check
        CHECK (octet_length(internal_ref) <= 255),
    id_hash                   bytea NOT NULL
        CONSTRAINT session_id_hash_octet_length_check
        CHECK (octet_length(id_hash) BETWEEN 32 AND 64),
    hash_key_version          text COLLATE "C" NOT NULL CHECK (hash_key_version <> '')
        CONSTRAINT session_hash_key_version_octet_length_check
        CHECK (octet_length(hash_key_version) <= 255),
    tenant_id                 text COLLATE "C" NOT NULL
        CONSTRAINT session_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT session_tenant_id_fkey REFERENCES tenant (id),
    application_origin_id     text COLLATE "C" NOT NULL
        CONSTRAINT session_origin_id_octet_length_check
        CHECK (octet_length(application_origin_id) <= 255),
    -- A human principal and a provider of the tenant, through the
    -- authentication (human_authentication_principal_id_fkey and
    -- human_authentication_provider_id_fkey).
    principal_id              text COLLATE "C" NOT NULL
        CONSTRAINT session_principal_id_octet_length_check
        CHECK (octet_length(principal_id) <= 255),
    human_authentication_id   text COLLATE "C" NOT NULL
        CONSTRAINT session_human_authentication_id_octet_length_check
        CHECK (octet_length(human_authentication_id) <= 255),
    provider_id               text COLLATE "C" NOT NULL
        CONSTRAINT session_provider_id_octet_length_check
        CHECK (octet_length(provider_id) <= 255),
    -- The verified upstream subject and optional session ID, the selectors
    -- of a verified logout (design section 5.1 step 7; T30.6). Bounded as
    -- an OIDC sub (255 ASCII characters); the sid bound is inferred.
    upstream_sub              text COLLATE "C" NOT NULL CHECK (upstream_sub <> '')
        CONSTRAINT session_upstream_sub_octet_length_check
        CHECK (octet_length(upstream_sub) <= 255),
    upstream_sid              text COLLATE "C" CHECK (upstream_sid <> '')
        CONSTRAINT session_upstream_sid_octet_length_check
        CHECK (octet_length(upstream_sid) <= 255),
    created_at                timestamptz NOT NULL DEFAULT now()
        CONSTRAINT session_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    last_seen_at              timestamptz NOT NULL
        CONSTRAINT session_last_seen_at_range_check
        CHECK (last_seen_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND last_seen_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- Seconds: default 8 hours, ceiling 24 (OQ-LT-2; lifetimes section 3);
    -- the default is the configuration's.
    idle_timeout_seconds      integer NOT NULL CHECK (idle_timeout_seconds BETWEEN 1 AND 86400),
    idle_expires_at           timestamptz NOT NULL
        CONSTRAINT session_idle_expires_at_range_check
        CHECK (idle_expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND idle_expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- Default 24 hours, ceiling 7 days (OQ-LT-2); never extended.
    absolute_expires_at       timestamptz NOT NULL
        CONSTRAINT session_absolute_expires_at_range_check
        CHECK (absolute_expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND absolute_expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    revoked_at                timestamptz
        CONSTRAINT session_revoked_at_range_check
        CHECK (revoked_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND revoked_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The verifier of the session-bound CSRF token (design section 5.1
    -- steps 5 and 6): opaque bytes the service computes and compares
    -- (bounded as a digest, inferred).
    csrf_verifier             bytea NOT NULL
        CONSTRAINT session_csrf_verifier_octet_length_check
        CHECK (octet_length(csrf_verifier) BETWEEN 32 AND 64),
    CONSTRAINT session_id_hash_key UNIQUE (id_hash, hash_key_version),
    UNIQUE (tenant_id, internal_ref),
    CONSTRAINT session_origin_id_fkey
        FOREIGN KEY (tenant_id, application_origin_id)
        REFERENCES application_origin (tenant_id, id),
    CONSTRAINT session_human_authentication_id_fkey
        FOREIGN KEY (tenant_id, human_authentication_id, principal_id, provider_id)
        REFERENCES human_authentication (tenant_id, id, principal_id, provider_id),
    -- The absolute ceiling, in hours so that no time zone's daylight-saving
    -- change makes it longer or shorter than 7 days.
    CONSTRAINT session_absolute_lifetime_check
        CHECK (absolute_expires_at > created_at
            AND absolute_expires_at <= created_at + interval '168 hours'),
    CONSTRAINT session_last_seen_check CHECK (last_seen_at >= created_at),
    -- The idle deadline is at most the idle timeout after the last seen
    -- time, and never after the absolute deadline: a coalesced touch may
    -- end a session early, never late (design section 5.1).
    CONSTRAINT session_idle_deadline_check
        CHECK (idle_expires_at <= absolute_expires_at
            AND idle_expires_at <= last_seen_at + idle_timeout_seconds * interval '1 second')
);

-- The referencing-side indexes of the foreign keys no key above leads
-- (the 0007 rule), and the verified-logout selector (T10.10; T30.6). The
-- tenant keys are served by the indexes that lead with tenant_id.
CREATE INDEX browser_flow_binding_tenant_id_application_origin_id_idx
    ON browser_flow_binding (tenant_id, application_origin_id);
CREATE INDEX oidc_transaction_tenant_id_browser_flow_hash_idx
    ON oidc_transaction (tenant_id, browser_flow_hash, hash_key_version, flow_kind);
CREATE INDEX oidc_transaction_tenant_id_provider_id_idx
    ON oidc_transaction (tenant_id, provider_id);
CREATE INDEX oidc_transaction_tenant_id_application_origin_id_idx
    ON oidc_transaction (tenant_id, application_origin_id);
CREATE INDEX session_tenant_id_application_origin_id_idx
    ON session (tenant_id, application_origin_id);
CREATE INDEX session_tenant_id_human_authentication_id_idx
    ON session (tenant_id, human_authentication_id, principal_id, provider_id);
CREATE INDEX session_tenant_id_provider_id_upstream_sub_upstream_sid_idx
    ON session (tenant_id, provider_id, upstream_sub, upstream_sid);

-- Immutable columns: every column of a binding and of a transaction but
-- consumed_at; every column of a session but last_seen_at, idle_expires_at
-- and revoked_at. The absolute deadline, the idle timeout and the CSRF
-- verifier are fixed with the session (design section 5.1; the timeout and
-- the verifier inferred).
CREATE TRIGGER browser_flow_binding_immutable
    BEFORE UPDATE ON browser_flow_binding
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id_hash', 'hash_key_version', 'tenant_id', 'flow_kind', 'canonical_origin',
        'application_origin_id', 'created_at', 'expires_at');
ALTER TABLE browser_flow_binding ENABLE ALWAYS TRIGGER browser_flow_binding_immutable;

CREATE TRIGGER oidc_transaction_immutable
    BEFORE UPDATE ON oidc_transaction
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'state_hash', 'hash_key_version', 'tenant_id', 'flow_kind', 'browser_flow_hash',
        'provider_id', 'provider_auth_epoch', 'tenant_auth_generation', 'expected_issuer',
        'expected_callback_uri', 'application_origin_id', 'nonce_hash', 'protected_pkce_context',
        'pkce_context_key_ref', 'validated_return_path', 'native_request_id', 'created_at',
        'expires_at');
ALTER TABLE oidc_transaction ENABLE ALWAYS TRIGGER oidc_transaction_immutable;

CREATE TRIGGER session_immutable
    BEFORE UPDATE ON session
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'internal_ref', 'id_hash', 'hash_key_version', 'tenant_id', 'application_origin_id',
        'principal_id', 'human_authentication_id', 'provider_id', 'upstream_sub',
        'upstream_sid', 'created_at', 'idle_timeout_seconds', 'absolute_expires_at',
        'csrf_verifier');
ALTER TABLE session ENABLE ALWAYS TRIGGER session_immutable;

-- One-time consumption and revocation: set once, never cleared or moved.
CREATE TRIGGER browser_flow_binding_consumed_once
    BEFORE UPDATE ON browser_flow_binding
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('consumed_at');
ALTER TABLE browser_flow_binding ENABLE ALWAYS TRIGGER browser_flow_binding_consumed_once;

CREATE TRIGGER oidc_transaction_consumed_once
    BEFORE UPDATE ON oidc_transaction
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('consumed_at');
ALTER TABLE oidc_transaction ENABLE ALWAYS TRIGGER oidc_transaction_consumed_once;

CREATE TRIGGER session_revoked_once
    BEFORE UPDATE ON session
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('revoked_at');
ALTER TABLE session ENABLE ALWAYS TRIGGER session_revoked_once;

-- Only a live session is touched (function above).
CREATE TRIGGER session_touch
    BEFORE UPDATE ON session
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_session_touch();
ALTER TABLE session ENABLE ALWAYS TRIGGER session_touch;

-- No row is dated in the future (function above).
CREATE TRIGGER browser_flow_binding_not_future
    BEFORE INSERT ON browser_flow_binding
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_row();
ALTER TABLE browser_flow_binding ENABLE ALWAYS TRIGGER browser_flow_binding_not_future;

CREATE TRIGGER oidc_transaction_not_future
    BEFORE INSERT ON oidc_transaction
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_row();
ALTER TABLE oidc_transaction ENABLE ALWAYS TRIGGER oidc_transaction_not_future;

CREATE TRIGGER session_not_future
    BEFORE INSERT ON session
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_row();
ALTER TABLE session ENABLE ALWAYS TRIGGER session_not_future;

-- Rows are kept: consumption, expiry and revocation instead, never DELETE
-- or TRUNCATE (the 0006 guards) until the pruning job.
CREATE TRIGGER browser_flow_binding_no_delete
    BEFORE DELETE ON browser_flow_binding
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE browser_flow_binding ENABLE ALWAYS TRIGGER browser_flow_binding_no_delete;
CREATE TRIGGER browser_flow_binding_no_truncate
    BEFORE TRUNCATE ON browser_flow_binding
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE browser_flow_binding ENABLE ALWAYS TRIGGER browser_flow_binding_no_truncate;

CREATE TRIGGER oidc_transaction_no_delete
    BEFORE DELETE ON oidc_transaction
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE oidc_transaction ENABLE ALWAYS TRIGGER oidc_transaction_no_delete;
CREATE TRIGGER oidc_transaction_no_truncate
    BEFORE TRUNCATE ON oidc_transaction
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE oidc_transaction ENABLE ALWAYS TRIGGER oidc_transaction_no_truncate;

CREATE TRIGGER session_no_delete
    BEFORE DELETE ON session
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE session ENABLE ALWAYS TRIGGER session_no_delete;
CREATE TRIGGER session_no_truncate
    BEFORE TRUNCATE ON session
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE session ENABLE ALWAYS TRIGGER session_no_truncate;
