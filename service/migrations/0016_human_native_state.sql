-- The native login and refresh state of tasks section 3 (B1 PR 3):
-- OAuthAuthorizationRequest, OAuthAuthorizationCode, CLIRefreshFamily and
-- CLIRefreshCredential, and the foreign key 0015 left open from
-- oidc_transaction.native_request_id. The tables and their repositories
-- only: no route, handler or command writes them yet. The conventions of
-- 0002 to 0015 apply. "(inferred)" marks a choice the sources do not
-- dictate; "(open)" marks a rule the sources leave open, which the schema
-- does not enforce; README.md "What 0016 adds" lists both.
--
-- No secret is stored (tasks section 3 "One-time state"; ADR-003 item 2;
-- T10.3). A request handle, a code, a refresh token, a retry request ID and
-- a retry payload are kept as keyed hashes, bytea of 32 to 64 bytes under
-- the versioned keyed-hash key of OQ-ADR003-1, one version for every hash
-- of a row (inferred, as in 0015). The native request's client state is
-- kept protected, as opaque bytes and a reference to the key that protects
-- them (OQ-ADR003-3, open). The refresh-retry response envelope is opaque
-- bytes the service encrypted, with a reference to its own separate key
-- (design section 5.2.2; which key, and its lifecycle, is OQ-ADR004-1,
-- open): the schema neither encrypts nor reads either.
--
-- Every reference to a tenant-owned row is a composite same-tenant foreign
-- key (IR-031). Nothing cascades. No row is deleted or truncated: pruning
-- is a later job, which brings its own delete rule and grant. A
-- consumption, an approval or a revocation is set once; a request moves
-- pending, authenticated, then approved or denied; a family's deadlines
-- are only narrowed, but for the idle deadline of a live family.

-- Rejects a change of a native authorization request but its callback
-- (the verified human stored and the flow binding rotated together, once),
-- its approval or denial and its consumption: no change of a consumed
-- request; the binding rotated only in the update that stores the
-- authentication (T40.12: "bind the replacement to that request before
-- confirmation"); the status moving pending to authenticated, pending or
-- authenticated to denied, and authenticated to approved; and no
-- authentication or approval once the request has expired, compared with
-- clock_timestamp() because the row is locked when this runs (as
-- skyoauth_check_session_touch in 0015). It resolves no table, so it pins
-- only pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_check_authorization_request() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL
        AND ROW(NEW.browser_flow_hash, NEW.principal_id, NEW.human_authentication_id,
                NEW.confirmation_status, NEW.approved_at)
            IS DISTINCT FROM ROW(OLD.browser_flow_hash, OLD.principal_id,
                OLD.human_authentication_id, OLD.confirmation_status, OLD.approved_at) THEN
        RAISE EXCEPTION 'a consumed row of % is not changed', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF NEW.browser_flow_hash IS DISTINCT FROM OLD.browser_flow_hash
        AND NOT (OLD.human_authentication_id IS NULL
            AND NEW.human_authentication_id IS NOT NULL) THEN
        RAISE EXCEPTION 'the flow binding of % is rotated only with its authentication',
            TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF OLD.human_authentication_id IS NULL
        AND NEW.human_authentication_id IS NOT NULL
        AND NEW.browser_flow_hash IS NOT DISTINCT FROM OLD.browser_flow_hash THEN
        RAISE EXCEPTION 'the authentication of % is stored with a rotated flow binding',
            TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF NEW.confirmation_status IS DISTINCT FROM OLD.confirmation_status THEN
        IF (OLD.confirmation_status, NEW.confirmation_status) NOT IN (
            ('pending', 'authenticated'), ('pending', 'denied'),
            ('authenticated', 'approved'), ('authenticated', 'denied')) THEN
            RAISE EXCEPTION 'confirmation_status of % does not move from % to %',
                TG_TABLE_NAME, OLD.confirmation_status, NEW.confirmation_status
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.confirmation_status IN ('authenticated', 'approved')
            AND OLD.expires_at <= clock_timestamp() THEN
            RAISE EXCEPTION 'an expired row of % is not authenticated or approved',
                TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

-- Rejects a change of a refresh family but its rotation, its narrowing and
-- its revocation: no change of a revoked family's deadlines or generation;
-- current_generation moving up by exactly one; last_issued_at changed only
-- with it, never back and never past now; a rotation or an advance of
-- the idle deadline only for a live family (not revoked, before both
-- deadlines), to at most the idle timeout after now; the absolute deadline
-- and the idle timeout never raised (LT-005, LT-010, LT-011: limits are
-- snapshotted at approval, tightening narrows, nothing extends). The
-- deadlines are compared with clock_timestamp(): the row is locked when this
-- runs, and a write that waited for the lock must not be judged by the time
-- its statement started. Which events advance the idle deadline is open
-- (OQ-LT-3): this allows any write that keeps these rules; the repository
-- advances it only at rotation. It resolves no table, so it pins only
-- pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_check_refresh_family() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL
        AND ROW(NEW.current_generation, NEW.idle_expires_at, NEW.absolute_expires_at,
                NEW.idle_timeout_seconds, NEW.last_issued_at)
            IS DISTINCT FROM ROW(OLD.current_generation, OLD.idle_expires_at,
                OLD.absolute_expires_at, OLD.idle_timeout_seconds, OLD.last_issued_at) THEN
        RAISE EXCEPTION 'a revoked row of % is not changed', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF NEW.current_generation <> OLD.current_generation
        AND NEW.current_generation <> OLD.current_generation + 1 THEN
        RAISE EXCEPTION 'current_generation of % moves up by one', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF NEW.last_issued_at <> OLD.last_issued_at
        AND (NEW.current_generation = OLD.current_generation
            OR NEW.last_issued_at < OLD.last_issued_at
            OR NEW.last_issued_at > clock_timestamp()) THEN
        RAISE EXCEPTION 'last_issued_at of % moves forward, with the generation, up to now',
            TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    IF NEW.current_generation <> OLD.current_generation
        OR NEW.idle_expires_at > OLD.idle_expires_at THEN
        IF OLD.revoked_at IS NOT NULL
            OR OLD.idle_expires_at <= clock_timestamp()
            OR OLD.absolute_expires_at <= clock_timestamp() THEN
            RAISE EXCEPTION 'a revoked or expired row of % is not rotated or extended',
                TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
        IF NEW.idle_expires_at
            > clock_timestamp() + NEW.idle_timeout_seconds * interval '1 second' THEN
            RAISE EXCEPTION 'idle_expires_at of % is at most the idle timeout after now',
                TG_TABLE_NAME
                USING ERRCODE = 'SK001';
        END IF;
    END IF;
    IF NEW.absolute_expires_at > OLD.absolute_expires_at
        OR NEW.idle_timeout_seconds > OLD.idle_timeout_seconds THEN
        RAISE EXCEPTION 'the limits of % are narrowed, never extended', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NEW;
END;
$$;

-- Rejects a retry receipt or response envelope written other than in the
-- update that consumes the credential: a credential consumed without a
-- receipt never gains one, so a replay cannot add a request ID to switch
-- from plain rotation to the retry path (design section 5.2.2; tasks
-- section 3 "One-time state"). The envelope and its key reference may then
-- only be cleared (purged at expiry), never set again or changed. The
-- receipt itself is set once (the 0005 set-once guard below). It resolves
-- no table, so it pins only pg_catalog and pg_temp.
CREATE FUNCTION skyoauth_check_refresh_receipt() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF OLD.consumed_at IS NOT NULL
        AND ((NEW.retry_request_id_hash IS NOT NULL AND OLD.retry_request_id_hash IS NULL)
            OR (NEW.encrypted_retry_response IS NOT NULL
                AND NEW.encrypted_retry_response IS DISTINCT FROM OLD.encrypted_retry_response)
            OR (NEW.retry_encryption_key_ref IS NOT NULL
                AND NEW.retry_encryption_key_ref IS DISTINCT FROM OLD.retry_encryption_key_ref))
        THEN
        RAISE EXCEPTION 'the retry receipt of % is written only when it is consumed',
            TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NEW;
END;
$$;

-- Refuses an inserted row issued after the current time: the issued_at of
-- a code or a refresh credential, from which their ceilings count (as
-- skyoauth_reject_future_row of 0015 for created_at; inferred). Compared
-- with clock_timestamp(), not the statement's time: a rotation issues at
-- the time it read after waiting for its family's lock, which is later than
-- its statement's start. It resolves no table, so it pins only pg_catalog
-- and pg_temp.
CREATE FUNCTION skyoauth_reject_future_issue() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF NEW.issued_at > clock_timestamp() THEN
        RAISE EXCEPTION 'issued_at of % is not in the future', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NEW;
END;
$$;

-- A refresh family names its authentication with its principal (the
-- target of cli_refresh_family_authentication_fkey), and a code its policy
-- with the policy's client and audience (the target of
-- oauth_authorization_code_policy_fkey).
ALTER TABLE human_authentication
    ADD CONSTRAINT human_authentication_principal_key UNIQUE (tenant_id, id, principal_id);
ALTER TABLE human_access_policy
    ADD CONSTRAINT human_access_policy_id_client_audience_key
    UNIQUE (tenant_id, id, oauth_client_id, resource_server_id);

-- OAuthAuthorizationRequest (tasks section 3; design section 5.2; ADR-004
-- items 1 to 5; T40.1, T40.12): one native loopback authorization of a
-- registered client, created at /oauth/authorize and bound to the native
-- flow binding (__Host-skyoauth_native, browser_flow_hash under the row's
-- hash_key_version). The issuer callback stores the verified human and
-- rotates the binding (pending to authenticated); explicit confirmation
-- approves it, which issues one code, or denies it; a new native start
-- supersedes it. Approval, denial and supersession consume it.
--
-- tasks section 3 keys the request by id_hash and references it as
-- native_request_id and request_id: the row has an opaque internal id
-- (inferred, as session.internal_ref), which the references name, and
-- id_hash is the keyed hash of the request handle the browser carries to
-- the confirmation page (which value the handler hashes is open). tasks
-- section 3 lists no created_at; the row has one (inferred) so that its
-- 15-minute ceiling is checked here.
CREATE TABLE oauth_authorization_request (
    id                       text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT oauth_authorization_request_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    id_hash                  bytea NOT NULL
        CONSTRAINT oauth_authorization_request_id_hash_octet_length_check
        CHECK (octet_length(id_hash) BETWEEN 32 AND 64),
    hash_key_version         text COLLATE "C" NOT NULL CHECK (hash_key_version <> '')
        CONSTRAINT oauth_authorization_request_hash_key_version_octet_length_check
        CHECK (octet_length(hash_key_version) <= 255),
    tenant_id                text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_request_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT oauth_authorization_request_tenant_id_fkey REFERENCES tenant (id),
    -- Always native: it carries the binding's kind into the binding's
    -- foreign key (inferred).
    flow_kind                text COLLATE "C" NOT NULL DEFAULT 'native'
        CHECK (flow_kind = 'native'),
    oauth_client_id          text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_request_client_id_octet_length_check
        CHECK (octet_length(oauth_client_id) <= 255),
    -- The current native flow binding: the one /oauth/authorize set, then
    -- the replacement the callback rotated in (T40.12).
    browser_flow_hash        bytea NOT NULL
        CONSTRAINT oauth_authorization_request_flow_hash_octet_length_check
        CHECK (octet_length(browser_flow_hash) BETWEEN 32 AND 64),
    -- Set together, once, by the callback: a human principal and an
    -- authentication of the request's provider (through
    -- human_authentication_principal_provider_key).
    principal_id             text COLLATE "C"
        CONSTRAINT oauth_authorization_request_principal_id_octet_length_check
        CHECK (octet_length(principal_id) <= 255),
    human_authentication_id  text COLLATE "C"
        CONSTRAINT oauth_authorization_request_auth_id_octet_length_check
        CHECK (octet_length(human_authentication_id) <= 255),
    provider_id              text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_request_provider_id_octet_length_check
        CHECK (octet_length(provider_id) <= 255),
    provider_auth_epoch      bigint NOT NULL CHECK (provider_auth_epoch >= 1),
    tenant_auth_generation   bigint NOT NULL CHECK (tenant_auth_generation >= 1),
    -- The exact loopback redirect (OQ-TM-5, decided): scheme http, an IP
    -- literal and an explicit port, never localhost. The pattern requires a
    -- path after the port (inferred); that it matches a registered rule of
    -- the client is the writing service's.
    redirect_uri             text COLLATE "C" NOT NULL CHECK (redirect_uri <> '')
        CONSTRAINT oauth_authorization_request_redirect_uri_loopback_check
        CHECK (redirect_uri ~ '^http://(127\.0\.0\.1|\[::1\]):[0-9]{1,5}/')
        CONSTRAINT oauth_authorization_request_redirect_uri_no_space_check
        CHECK ((redirect_uri COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oauth_authorization_request_redirect_uri_octet_length_check
        CHECK (octet_length(redirect_uri) <= 2048),
    -- S256 only (design section 5.2): the challenge is the unpadded
    -- base64url SHA-256 of the verifier, 43 characters (RFC 7636 section
    -- 4.2).
    pkce_challenge           text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_request_pkce_challenge_check
        CHECK (pkce_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    pkce_method              text COLLATE "C" NOT NULL CHECK (pkce_method = 'S256'),
    -- One audience of the tenant's assignment (the 0010 guard below: an
    -- enabled one at insert); that it is one of the client's audiences, and
    -- the scopes within the client's, is the writing service's.
    resource_server_id       text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_request_server_id_octet_length_check
        CHECK (octet_length(resource_server_id) <= 255),
    scopes                   skyoauth_scope_list NOT NULL,
    -- The client's OAuth state, returned to the loopback listener: opaque
    -- bytes the service protects and recovers with the key
    -- client_state_key_ref names (OQ-ADR003-3, open). The bound is
    -- inferred, as for the PKCE context of 0015.
    protected_client_state   bytea NOT NULL
        CONSTRAINT oauth_authorization_request_client_state_octet_length_check
        CHECK (octet_length(protected_client_state) BETWEEN 1 AND 1024),
    client_state_key_ref     text COLLATE "C" NOT NULL CHECK (client_state_key_ref <> '')
        CONSTRAINT oauth_authorization_request_state_key_ref_no_space_check
        CHECK ((client_state_key_ref COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oauth_authorization_request_state_key_ref_octet_length_check
        CHECK (octet_length(client_state_key_ref) <= 255),
    -- The digest the confirmation POST must echo (design section 5.2), and
    -- the verifier of its CSRF token: opaque bytes the service computes and
    -- compares (bounded as a digest, inferred).
    request_digest           bytea NOT NULL
        CONSTRAINT oauth_authorization_request_request_digest_octet_length_check
        CHECK (octet_length(request_digest) BETWEEN 32 AND 64),
    csrf_verifier            bytea NOT NULL
        CONSTRAINT oauth_authorization_request_csrf_verifier_octet_length_check
        CHECK (octet_length(csrf_verifier) BETWEEN 32 AND 64),
    -- The value names are inferred.
    confirmation_status      text COLLATE "C" NOT NULL DEFAULT 'pending'
        CHECK (confirmation_status IN ('pending', 'authenticated', 'approved', 'denied')),
    created_at               timestamptz NOT NULL DEFAULT now()
        CONSTRAINT oauth_authorization_request_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    approved_at              timestamptz
        CONSTRAINT oauth_authorization_request_approved_at_range_check
        CHECK (approved_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND approved_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- Never moved, by the callback's rotation either (LT-024).
    expires_at               timestamptz NOT NULL
        CONSTRAINT oauth_authorization_request_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    consumed_at              timestamptz
        CONSTRAINT oauth_authorization_request_consumed_at_range_check
        CHECK (consumed_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND consumed_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    CONSTRAINT oauth_authorization_request_id_hash_key UNIQUE (id_hash, hash_key_version),
    UNIQUE (tenant_id, id),
    -- One request per binding: a native cookie slot holds one request.
    CONSTRAINT oauth_authorization_request_browser_flow_key
        UNIQUE (tenant_id, browser_flow_hash, hash_key_version, flow_kind),
    -- The target of a code's request reference: the client, audience,
    -- principal and authentication travel with the ID.
    CONSTRAINT oauth_authorization_request_code_key
        UNIQUE (tenant_id, id, oauth_client_id, resource_server_id, principal_id,
            human_authentication_id),
    CONSTRAINT oauth_authorization_request_client_id_fkey
        FOREIGN KEY (tenant_id, oauth_client_id) REFERENCES oauth_client (tenant_id, id),
    CONSTRAINT oauth_authorization_request_assignment_fkey
        FOREIGN KEY (tenant_id, resource_server_id)
        REFERENCES audience_tenant_assignment (tenant_id, resource_server_id),
    -- A native binding of the same tenant, under the same key version.
    CONSTRAINT oauth_authorization_request_browser_flow_fkey
        FOREIGN KEY (tenant_id, browser_flow_hash, hash_key_version, flow_kind)
        REFERENCES browser_flow_binding (tenant_id, id_hash, hash_key_version, flow_kind),
    CONSTRAINT oauth_authorization_request_provider_id_fkey
        FOREIGN KEY (tenant_id, provider_id) REFERENCES human_provider (tenant_id, id),
    CONSTRAINT oauth_authorization_request_authentication_fkey
        FOREIGN KEY (tenant_id, human_authentication_id, principal_id, provider_id)
        REFERENCES human_authentication (tenant_id, id, principal_id, provider_id),
    -- Both or neither, so that the foreign key above is never skipped.
    CONSTRAINT oauth_authorization_request_principal_check
        CHECK ((principal_id IS NULL) = (human_authentication_id IS NULL)),
    -- Each status with what it records: no human before the callback, a
    -- human once authenticated, an approval only with its consumption, and
    -- a denial consumed too.
    CONSTRAINT oauth_authorization_request_status_check
        CHECK (CASE confirmation_status
            WHEN 'pending' THEN human_authentication_id IS NULL AND approved_at IS NULL
            WHEN 'authenticated' THEN human_authentication_id IS NOT NULL AND approved_at IS NULL
            WHEN 'approved' THEN human_authentication_id IS NOT NULL
                AND approved_at IS NOT NULL AND consumed_at IS NOT NULL
            WHEN 'denied' THEN approved_at IS NULL AND consumed_at IS NOT NULL
            ELSE false END),
    CONSTRAINT oauth_authorization_request_approval_check
        CHECK (approved_at >= created_at AND approved_at < expires_at),
    -- Default 10 minutes, ceiling 15 (OQ-LT-1, decided; lifetimes section
    -- 3); the default is the configuration's, the ceiling is checked here.
    CONSTRAINT oauth_authorization_request_lifetime_check
        CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes')
);

-- The native authorization request a native login belongs to (0015 left
-- this key to the request's table). Whether a native transaction requires
-- one stays open: design section 5.2 has the native cookie bind the request
-- and the transaction, but no source says the column is required, so a
-- native transaction may still name none.
ALTER TABLE oidc_transaction
    ADD CONSTRAINT oidc_transaction_native_request_id_fkey
    FOREIGN KEY (tenant_id, native_request_id)
    REFERENCES oauth_authorization_request (tenant_id, id);

-- OAuthAuthorizationCode (tasks section 3; design section 5.2; ADR-004
-- item 5; T40.3): the one-time code an approval issues, bound to the exact
-- client, redirect, S256 challenge, audience, scopes and authentication of
-- its request, and the client's policy for that audience at the revision
-- the human approved (LT-010; ADR-004 item 12: the refresh limits are
-- snapshotted at approval). The request's foreign key fixes the client,
-- audience, principal and authentication; the trigger below holds the
-- redirect, the challenge and the scopes to the request's, and the request
-- to an approved one (a trigger, not the key: the values could exceed an
-- index row). One code per request (inferred: approval issues one code).
-- Fixed at insert but consumed_at, which is set once.
CREATE TABLE oauth_authorization_code (
    code_hash                bytea NOT NULL
        CONSTRAINT oauth_authorization_code_code_hash_octet_length_check
        CHECK (octet_length(code_hash) BETWEEN 32 AND 64),
    hash_key_version         text COLLATE "C" NOT NULL CHECK (hash_key_version <> '')
        CONSTRAINT oauth_authorization_code_hash_key_version_octet_length_check
        CHECK (octet_length(hash_key_version) <= 255),
    tenant_id                text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT oauth_authorization_code_tenant_id_fkey REFERENCES tenant (id),
    request_id               text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_request_id_octet_length_check
        CHECK (octet_length(request_id) <= 255),
    oauth_client_id          text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_client_id_octet_length_check
        CHECK (octet_length(oauth_client_id) <= 255),
    principal_id             text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_principal_id_octet_length_check
        CHECK (octet_length(principal_id) <= 255),
    human_authentication_id  text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_auth_id_octet_length_check
        CHECK (octet_length(human_authentication_id) <= 255),
    -- As the request's.
    redirect_uri             text COLLATE "C" NOT NULL CHECK (redirect_uri <> '')
        CONSTRAINT oauth_authorization_code_redirect_uri_loopback_check
        CHECK (redirect_uri ~ '^http://(127\.0\.0\.1|\[::1\]):[0-9]{1,5}/')
        CONSTRAINT oauth_authorization_code_redirect_uri_no_space_check
        CHECK ((redirect_uri COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT oauth_authorization_code_redirect_uri_octet_length_check
        CHECK (octet_length(redirect_uri) <= 2048),
    pkce_challenge           text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_pkce_challenge_check
        CHECK (pkce_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    pkce_method              text COLLATE "C" NOT NULL CHECK (pkce_method = 'S256'),
    resource_server_id       text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_server_id_octet_length_check
        CHECK (octet_length(resource_server_id) <= 255),
    scopes                   skyoauth_scope_list NOT NULL,
    human_access_policy_id   text COLLATE "C" NOT NULL
        CONSTRAINT oauth_authorization_code_policy_id_octet_length_check
        CHECK (octet_length(human_access_policy_id) <= 255),
    human_access_policy_revision bigint NOT NULL CHECK (human_access_policy_revision >= 1),
    issued_at               timestamptz NOT NULL DEFAULT now()
        CONSTRAINT oauth_authorization_code_issued_at_range_check
        CHECK (issued_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND issued_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    expires_at               timestamptz NOT NULL
        CONSTRAINT oauth_authorization_code_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    consumed_at              timestamptz
        CONSTRAINT oauth_authorization_code_consumed_at_range_check
        CHECK (consumed_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND consumed_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    PRIMARY KEY (code_hash, hash_key_version),
    CONSTRAINT oauth_authorization_code_request_key UNIQUE (tenant_id, request_id),
    CONSTRAINT oauth_authorization_code_request_fkey
        FOREIGN KEY (tenant_id, request_id, oauth_client_id, resource_server_id, principal_id,
            human_authentication_id)
        REFERENCES oauth_authorization_request (tenant_id, id, oauth_client_id,
            resource_server_id, principal_id, human_authentication_id),
    -- The policy of the code's client for the code's audience.
    CONSTRAINT oauth_authorization_code_policy_fkey
        FOREIGN KEY (tenant_id, human_access_policy_id, oauth_client_id, resource_server_id)
        REFERENCES human_access_policy (tenant_id, id, oauth_client_id, resource_server_id),
    -- Default 60 seconds, ceiling 5 minutes (OQ-LT-1, decided).
    CONSTRAINT oauth_authorization_code_lifetime_check
        CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '5 minutes')
);

-- CLIRefreshFamily (tasks section 3; design section 5.2.2; ADR-004 items
-- 10 to 17; T40.5): the rotating refresh state of one native
-- authentication, client and audience, at most one per tuple. Its limits
-- are snapshotted when it is created (LT-010): only narrowed afterwards,
-- and its idle deadline advanced only while it is live (function above).
CREATE TABLE cli_refresh_family (
    id                       text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT cli_refresh_family_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id                text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_family_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT cli_refresh_family_tenant_id_fkey REFERENCES tenant (id),
    oauth_client_id          text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_family_client_id_octet_length_check
        CHECK (octet_length(oauth_client_id) <= 255),
    principal_id             text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_family_principal_id_octet_length_check
        CHECK (octet_length(principal_id) <= 255),
    human_authentication_id  text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_family_authentication_id_octet_length_check
        CHECK (octet_length(human_authentication_id) <= 255),
    resource_server_id       text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_family_server_id_octet_length_check
        CHECK (octet_length(resource_server_id) <= 255),
    -- The approved scope ceiling; a refresh never exceeds it.
    approved_scopes          skyoauth_scope_list NOT NULL,
    created_at               timestamptz NOT NULL DEFAULT now()
        CONSTRAINT cli_refresh_family_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- Default 12 hours, ceiling 7 days (design section 5.2.2; lifetimes
    -- section 2); never extended, by rotation either (LT-011).
    absolute_expires_at      timestamptz NOT NULL
        CONSTRAINT cli_refresh_family_absolute_expires_at_range_check
        CHECK (absolute_expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND absolute_expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- Seconds: default 1 hour, ceiling 24 (design section 5.2.2).
    idle_timeout_seconds     integer NOT NULL CHECK (idle_timeout_seconds BETWEEN 1 AND 86400),
    idle_expires_at          timestamptz NOT NULL
        CONSTRAINT cli_refresh_family_idle_expires_at_range_check
        CHECK (idle_expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND idle_expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The generation of the one current credential.
    current_generation       bigint NOT NULL DEFAULT 1 CHECK (current_generation >= 1),
    -- The issue of that credential, kept on the row a narrowing writes: a
    -- narrowing that waited for a rotation reads this from the new row,
    -- while its snapshot does not show the successor.
    last_issued_at           timestamptz NOT NULL DEFAULT now()
        CONSTRAINT cli_refresh_family_last_issued_at_range_check
        CHECK (last_issued_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND last_issued_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    revoked_at              timestamptz
        CONSTRAINT cli_refresh_family_revoked_at_range_check
        CHECK (revoked_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND revoked_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    UNIQUE (tenant_id, id),
    CONSTRAINT cli_refresh_family_authentication_client_audience_key
        UNIQUE (tenant_id, human_authentication_id, oauth_client_id, resource_server_id),
    CONSTRAINT cli_refresh_family_authentication_fkey
        FOREIGN KEY (tenant_id, human_authentication_id, principal_id)
        REFERENCES human_authentication (tenant_id, id, principal_id),
    -- The client's policy for the audience, whose refresh limits the
    -- family's snapshot comes from; through it, a client and an assignment
    -- of the tenant.
    CONSTRAINT cli_refresh_family_policy_fkey
        FOREIGN KEY (tenant_id, oauth_client_id, resource_server_id)
        REFERENCES human_access_policy (tenant_id, oauth_client_id, resource_server_id),
    -- In hours, so that no daylight-saving change makes it longer than 7
    -- days.
    CONSTRAINT cli_refresh_family_absolute_lifetime_check
        CHECK (absolute_expires_at > created_at
            AND absolute_expires_at <= created_at + interval '168 hours'),
    -- The idle deadline never passes the absolute one.
    CONSTRAINT cli_refresh_family_idle_deadline_check
        CHECK (idle_expires_at > created_at AND idle_expires_at <= absolute_expires_at)
);

-- CLIRefreshCredential (tasks section 3; design section 5.2.2; ADR-004
-- items 13 to 15): one refresh token of a family, kept as its keyed hash.
-- Rotation consumes the current one and inserts its one successor at the
-- next generation in one statement. tasks section 3 names the parent by
-- parent_id: the row has an opaque internal id (inferred, as the request),
-- which the parent reference names, so a token hash is never a reference.
-- An attempt that opts into skyoauth_refresh_request_id records a retry
-- receipt on the credential it consumes (the keyed hashes of the request ID
-- and the canonical payload, the 30-second deadline, the successor's
-- generation and the issued policy revision) and the encrypted response
-- envelope with its key reference; a plain rotation leaves them all null.
-- Fixed at insert but consumed_at and the receipt, set once in the
-- consuming update, and the envelope, which is then only purged.
CREATE TABLE cli_refresh_credential (
    id                          text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT cli_refresh_credential_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    token_hash                  bytea NOT NULL
        CONSTRAINT cli_refresh_credential_token_hash_octet_length_check
        CHECK (octet_length(token_hash) BETWEEN 32 AND 64),
    hash_key_version            text COLLATE "C" NOT NULL CHECK (hash_key_version <> '')
        CONSTRAINT cli_refresh_credential_hash_key_version_octet_length_check
        CHECK (octet_length(hash_key_version) <= 255),
    tenant_id                   text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_credential_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT cli_refresh_credential_tenant_id_fkey REFERENCES tenant (id),
    family_id                   text COLLATE "C" NOT NULL
        CONSTRAINT cli_refresh_credential_family_id_octet_length_check
        CHECK (octet_length(family_id) <= 255),
    generation                  bigint NOT NULL CHECK (generation >= 1),
    parent_id                   text COLLATE "C"
        CONSTRAINT cli_refresh_credential_parent_id_octet_length_check
        CHECK (octet_length(parent_id) <= 255),
    -- Within the family's approved scopes (the repository checks it).
    scopes                      skyoauth_scope_list NOT NULL,
    issued_at                   timestamptz NOT NULL DEFAULT now()
        CONSTRAINT cli_refresh_credential_issued_at_range_check
        CHECK (issued_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND issued_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The family's idle deadline when it was issued (inferred); the family's
    -- deadlines and revocation still decide whether it is live.
    expires_at                  timestamptz NOT NULL
        CONSTRAINT cli_refresh_credential_expires_at_range_check
        CHECK (expires_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND expires_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    consumed_at                 timestamptz
        CONSTRAINT cli_refresh_credential_consumed_at_range_check
        CHECK (consumed_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND consumed_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The retry receipt, under the row's key version (inferred).
    retry_request_id_hash       bytea
        CONSTRAINT cli_refresh_credential_retry_id_hash_octet_length_check
        CHECK (octet_length(retry_request_id_hash) BETWEEN 32 AND 64),
    retry_payload_hash          bytea
        CONSTRAINT cli_refresh_credential_retry_payload_hash_octet_length_check
        CHECK (octet_length(retry_payload_hash) BETWEEN 32 AND 64),
    retry_until                 timestamptz
        CONSTRAINT cli_refresh_credential_retry_until_range_check
        CHECK (retry_until >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND retry_until <= timestamptz '294247-01-10 04:00:54.775806+00'),
    retry_successor_generation  bigint,
    retry_policy_revision       bigint CHECK (retry_policy_revision >= 1),
    -- The authenticated-encrypted response envelope: opaque bytes the
    -- service sealed (bound inferred: an access JWT and a refresh token).
    encrypted_retry_response    bytea
        CONSTRAINT cli_refresh_credential_retry_response_octet_length_check
        CHECK (octet_length(encrypted_retry_response) BETWEEN 1 AND 16384),
    retry_encryption_key_ref    text COLLATE "C" CHECK (retry_encryption_key_ref <> '')
        CONSTRAINT cli_refresh_credential_retry_key_ref_no_space_check
        CHECK ((retry_encryption_key_ref COLLATE "C") !~ '[[:space:][:cntrl:]]')
        CONSTRAINT cli_refresh_credential_retry_key_ref_octet_length_check
        CHECK (octet_length(retry_encryption_key_ref) <= 255),
    CONSTRAINT cli_refresh_credential_token_hash_key UNIQUE (token_hash, hash_key_version),
    CONSTRAINT cli_refresh_credential_family_generation_key UNIQUE (family_id, generation),
    -- The target of the parent reference, within the family.
    CONSTRAINT cli_refresh_credential_family_key UNIQUE (tenant_id, family_id, id),
    -- One successor per credential.
    CONSTRAINT cli_refresh_credential_parent_key UNIQUE (tenant_id, family_id, parent_id),
    CONSTRAINT cli_refresh_credential_family_id_fkey
        FOREIGN KEY (tenant_id, family_id) REFERENCES cli_refresh_family (tenant_id, id),
    CONSTRAINT cli_refresh_credential_parent_id_fkey
        FOREIGN KEY (tenant_id, family_id, parent_id)
        REFERENCES cli_refresh_credential (tenant_id, family_id, id),
    -- The first generation has no parent; every later one has one.
    CONSTRAINT cli_refresh_credential_parent_check
        CHECK ((parent_id IS NULL) = (generation = 1)),
    -- Within the family's 7-day ceiling (inferred).
    CONSTRAINT cli_refresh_credential_lifetime_check
        CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '168 hours'),
    -- The receipt is whole or absent, and only on a consumed credential.
    CONSTRAINT cli_refresh_credential_retry_receipt_check
        CHECK (num_nonnulls(retry_request_id_hash, retry_payload_hash, retry_until,
                retry_successor_generation, retry_policy_revision) IN (0, 5)
            AND (retry_request_id_hash IS NULL OR consumed_at IS NOT NULL)),
    -- A non-sliding window of at most 30 seconds from the consumption
    -- (lifetimes section 2), for the next generation.
    CONSTRAINT cli_refresh_credential_retry_window_check
        CHECK (retry_until > consumed_at AND retry_until <= consumed_at + interval '30 seconds'),
    CONSTRAINT cli_refresh_credential_retry_successor_check
        CHECK (retry_successor_generation = generation + 1),
    -- The envelope and its key reference together, only with a receipt;
    -- purging clears both and keeps the receipt.
    CONSTRAINT cli_refresh_credential_retry_envelope_check
        CHECK ((encrypted_retry_response IS NULL) = (retry_encryption_key_ref IS NULL)
            AND (encrypted_retry_response IS NULL OR retry_request_id_hash IS NOT NULL))
);

-- The referencing-side indexes of the foreign keys no key above leads
-- (the 0007 rule). The tenant keys are served by the indexes that lead
-- with tenant_id.
CREATE INDEX oidc_transaction_tenant_id_native_request_id_idx
    ON oidc_transaction (tenant_id, native_request_id);
CREATE INDEX oauth_authorization_request_tenant_id_oauth_client_id_idx
    ON oauth_authorization_request (tenant_id, oauth_client_id);
CREATE INDEX oauth_authorization_request_tenant_id_resource_server_id_idx
    ON oauth_authorization_request (tenant_id, resource_server_id);
CREATE INDEX oauth_authorization_request_tenant_id_provider_id_idx
    ON oauth_authorization_request (tenant_id, provider_id);
CREATE INDEX oauth_authorization_request_tenant_id_authentication_id_idx
    ON oauth_authorization_request (tenant_id, human_authentication_id, principal_id, provider_id);
CREATE INDEX oauth_authorization_code_tenant_id_request_id_idx
    ON oauth_authorization_code (tenant_id, request_id, oauth_client_id, resource_server_id,
        principal_id, human_authentication_id);
CREATE INDEX oauth_authorization_code_tenant_id_policy_id_idx
    ON oauth_authorization_code (tenant_id, human_access_policy_id, oauth_client_id,
        resource_server_id);
CREATE INDEX cli_refresh_family_tenant_id_human_authentication_id_idx
    ON cli_refresh_family (tenant_id, human_authentication_id, principal_id);
CREATE INDEX cli_refresh_family_tenant_id_oauth_client_id_idx
    ON cli_refresh_family (tenant_id, oauth_client_id, resource_server_id);

-- Immutable columns: every column of a request but the callback's
-- (browser_flow_hash, principal_id, human_authentication_id), the status,
-- approved_at and consumed_at; every column of a code but consumed_at;
-- every column of a family but its deadlines, idle timeout, generation and
-- revoked_at; every column of a credential but consumed_at, the receipt and
-- the envelope.
CREATE TRIGGER oauth_authorization_request_immutable
    BEFORE UPDATE ON oauth_authorization_request
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'id_hash', 'hash_key_version', 'tenant_id', 'flow_kind', 'oauth_client_id',
        'provider_id', 'provider_auth_epoch', 'tenant_auth_generation', 'redirect_uri',
        'pkce_challenge', 'pkce_method', 'resource_server_id', 'scopes',
        'protected_client_state', 'client_state_key_ref', 'request_digest', 'csrf_verifier',
        'created_at', 'expires_at');
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_immutable;

CREATE TRIGGER oauth_authorization_code_immutable
    BEFORE UPDATE ON oauth_authorization_code
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'code_hash', 'hash_key_version', 'tenant_id', 'request_id', 'oauth_client_id',
        'principal_id', 'human_authentication_id', 'redirect_uri', 'pkce_challenge',
        'pkce_method', 'resource_server_id', 'scopes', 'human_access_policy_id',
        'human_access_policy_revision', 'issued_at', 'expires_at');
ALTER TABLE oauth_authorization_code ENABLE ALWAYS TRIGGER oauth_authorization_code_immutable;

CREATE TRIGGER cli_refresh_family_immutable
    BEFORE UPDATE ON cli_refresh_family
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'tenant_id', 'oauth_client_id', 'principal_id', 'human_authentication_id',
        'resource_server_id', 'approved_scopes', 'created_at');
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_immutable;

CREATE TRIGGER cli_refresh_credential_immutable
    BEFORE UPDATE ON cli_refresh_credential
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'token_hash', 'hash_key_version', 'tenant_id', 'family_id', 'generation',
        'parent_id', 'scopes', 'issued_at', 'expires_at');
ALTER TABLE cli_refresh_credential ENABLE ALWAYS TRIGGER cli_refresh_credential_immutable;

-- Set once, never cleared or moved: the request's human and approval, its
-- consumption; a code's consumption; a family's revocation; a credential's
-- consumption and receipt.
CREATE TRIGGER oauth_authorization_request_set_once
    BEFORE UPDATE ON oauth_authorization_request
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set(
        'principal_id', 'human_authentication_id', 'approved_at', 'consumed_at');
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_set_once;

CREATE TRIGGER oauth_authorization_code_consumed_once
    BEFORE UPDATE ON oauth_authorization_code
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('consumed_at');
ALTER TABLE oauth_authorization_code
    ENABLE ALWAYS TRIGGER oauth_authorization_code_consumed_once;

CREATE TRIGGER cli_refresh_family_revoked_once
    BEFORE UPDATE ON cli_refresh_family
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('revoked_at');
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_revoked_once;

CREATE TRIGGER cli_refresh_credential_set_once
    BEFORE UPDATE ON cli_refresh_credential
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set(
        'consumed_at', 'retry_request_id_hash', 'retry_payload_hash', 'retry_until',
        'retry_successor_generation', 'retry_policy_revision');
ALTER TABLE cli_refresh_credential ENABLE ALWAYS TRIGGER cli_refresh_credential_set_once;

-- The transitions (functions above).
CREATE TRIGGER oauth_authorization_request_transition
    BEFORE UPDATE ON oauth_authorization_request
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_authorization_request();
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_transition;

CREATE TRIGGER cli_refresh_family_transition
    BEFORE UPDATE ON cli_refresh_family
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_refresh_family();
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_transition;

CREATE TRIGGER cli_refresh_credential_receipt
    BEFORE UPDATE ON cli_refresh_credential
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_refresh_receipt();
ALTER TABLE cli_refresh_credential ENABLE ALWAYS TRIGGER cli_refresh_credential_receipt;

-- No row is dated in the future (0015's function for created_at, the one
-- above for issued_at).
CREATE TRIGGER oauth_authorization_request_not_future
    BEFORE INSERT ON oauth_authorization_request
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_row();
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_not_future;

CREATE TRIGGER oauth_authorization_code_not_future
    BEFORE INSERT ON oauth_authorization_code
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_issue();
ALTER TABLE oauth_authorization_code ENABLE ALWAYS TRIGGER oauth_authorization_code_not_future;

CREATE TRIGGER cli_refresh_family_not_future
    BEFORE INSERT ON cli_refresh_family
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_row();
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_not_future;

CREATE TRIGGER cli_refresh_credential_not_future
    BEFORE INSERT ON cli_refresh_credential
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_future_issue();
ALTER TABLE cli_refresh_credential ENABLE ALWAYS TRIGGER cli_refresh_credential_not_future;

-- The 0010 assignment guard (IR-080) on the three new audience
-- references: an enabled assignment when a request, a code or a family is
-- written. AFTER INSERT ... FOR EACH ROW, named to sort after "RI_" as
-- 0010 requires; the audience columns are immutable above.
CREATE TRIGGER oauth_authorization_request_assignment_active
    AFTER INSERT ON oauth_authorization_request
    FOR EACH ROW EXECUTE FUNCTION skyoauth_require_active_assignment();
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_assignment_active;

CREATE TRIGGER oauth_authorization_code_assignment_active
    AFTER INSERT ON oauth_authorization_code
    FOR EACH ROW EXECUTE FUNCTION skyoauth_require_active_assignment();
ALTER TABLE oauth_authorization_code
    ENABLE ALWAYS TRIGGER oauth_authorization_code_assignment_active;

CREATE TRIGGER cli_refresh_family_assignment_active
    AFTER INSERT ON cli_refresh_family
    FOR EACH ROW EXECUTE FUNCTION skyoauth_require_active_assignment();
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_assignment_active;

-- A code is inserted only for an approved request (approval consumes it),
-- with that request's redirect, challenge and scopes. AFTER INSERT, named
-- to sort after "RI_" so that a missing request is the foreign key's
-- refusal. It reads oauth_authorization_request, so it is created as the
-- 0010 guard is, with the schema resolved at migrate time and search_path
-- pinned.
DO $migration$
DECLARE
    schema_name constant text := current_schema();
BEGIN
    EXECUTE format('CREATE FUNCTION %I() RETURNS trigger
    LANGUAGE plpgsql
    SECURITY INVOKER
    SET search_path = pg_catalog, pg_temp
    AS %L', 'skyoauth_check_code_request',
        replace($body$
BEGIN
    IF NOT EXISTS (SELECT FROM @schema@.oauth_authorization_request r
        WHERE r.tenant_id = NEW.tenant_id AND r.id = NEW.request_id
            AND r.confirmation_status = 'approved'
            AND r.redirect_uri = NEW.redirect_uri
            AND r.pkce_challenge = NEW.pkce_challenge
            AND r.scopes = NEW.scopes) THEN
        RAISE EXCEPTION 'a row of % is its approved request''s', TG_TABLE_NAME
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NULL;
END;
$body$, '@schema@', quote_ident(schema_name)));
END
$migration$;

CREATE TRIGGER oauth_authorization_code_of_approved_request
    AFTER INSERT ON oauth_authorization_code
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_code_request();
ALTER TABLE oauth_authorization_code
    ENABLE ALWAYS TRIGGER oauth_authorization_code_of_approved_request;

-- Rows are kept: consumption, expiry and revocation instead, never DELETE
-- or TRUNCATE (the 0006 guards) until the pruning job.
CREATE TRIGGER oauth_authorization_request_no_delete
    BEFORE DELETE ON oauth_authorization_request
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_no_delete;
CREATE TRIGGER oauth_authorization_request_no_truncate
    BEFORE TRUNCATE ON oauth_authorization_request
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE oauth_authorization_request
    ENABLE ALWAYS TRIGGER oauth_authorization_request_no_truncate;

CREATE TRIGGER oauth_authorization_code_no_delete
    BEFORE DELETE ON oauth_authorization_code
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE oauth_authorization_code ENABLE ALWAYS TRIGGER oauth_authorization_code_no_delete;
CREATE TRIGGER oauth_authorization_code_no_truncate
    BEFORE TRUNCATE ON oauth_authorization_code
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE oauth_authorization_code ENABLE ALWAYS TRIGGER oauth_authorization_code_no_truncate;

CREATE TRIGGER cli_refresh_family_no_delete
    BEFORE DELETE ON cli_refresh_family
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_no_delete;
CREATE TRIGGER cli_refresh_family_no_truncate
    BEFORE TRUNCATE ON cli_refresh_family
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE cli_refresh_family ENABLE ALWAYS TRIGGER cli_refresh_family_no_truncate;

CREATE TRIGGER cli_refresh_credential_no_delete
    BEFORE DELETE ON cli_refresh_credential
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE cli_refresh_credential ENABLE ALWAYS TRIGGER cli_refresh_credential_no_delete;
CREATE TRIGGER cli_refresh_credential_no_truncate
    BEFORE TRUNCATE ON cli_refresh_credential
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE cli_refresh_credential ENABLE ALWAYS TRIGGER cli_refresh_credential_no_truncate;
