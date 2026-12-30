-- The life cycle of the public access-token signer's keys (M2 WP5, part 5b;
-- tasks T20.2; ADR-002; the M2 decision record, "Public key life cycle"):
-- what 0013 left to the writing service and the database now holds too.
-- "(inferred)" marks a choice the sources do not dictate; README.md "What
-- 0019 adds" has the details.

-- At most one key is the active one, enabled or disabled: a promotion
-- retires it in the same transaction, before it activates another.
CREATE UNIQUE INDEX issuer_key_version_one_active_key
    ON issuer_key_version (signing_state) WHERE signing_state = 'active';

-- A public key is one row for good, so that a retired or disabled key does
-- not come back under another kid (inferred). The index is over the SHA-256
-- of the bytes: a key of 8192 bytes is over the btree entry limit.
CREATE UNIQUE INDEX issuer_key_version_public_key_key
    ON issuer_key_version (sha256(public_key));

-- A key is published for the JWKS cache time (300 s) and the clock skew's
-- ceiling (120 s) before it may sign (lead decision, 2026-12-30).
ALTER TABLE issuer_key_version
    ADD CONSTRAINT issuer_key_version_publication_wait_check
    CHECK (activate_after - published_at >= interval '420 seconds');

-- A row starts as an enabled standby, only an enabled key becomes active,
-- retired is final, an active key never becomes standby again, and a
-- disabled key is never enabled again (lead decisions, 2026-12-30). A value
-- no CHECK accepts is left to the CHECK. A restore of a dump loads the rows
-- before it creates the triggers.
CREATE FUNCTION skyoauth_check_issuer_key_transition() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.signing_state IN ('active', 'retired') OR NEW.status = 'disabled' THEN
            RAISE EXCEPTION 'issuer_key_version: a key starts as an enabled standby'
                USING ERRCODE = 'SK001';
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.signing_state = 'active' AND OLD.signing_state <> 'active'
        AND NEW.status <> 'enabled' THEN
        RAISE EXCEPTION 'issuer_key_version.signing_state: only an enabled key becomes active'
            USING ERRCODE = 'SK001';
    END IF;
    IF OLD.signing_state = 'retired' AND NEW.signing_state <> 'retired' THEN
        RAISE EXCEPTION 'issuer_key_version.signing_state: a retired key stays retired'
            USING ERRCODE = 'SK001';
    END IF;
    IF OLD.signing_state = 'active' AND NEW.signing_state = 'standby' THEN
        RAISE EXCEPTION 'issuer_key_version.signing_state: an active key does not become standby'
            USING ERRCODE = 'SK001';
    END IF;
    IF OLD.status = 'disabled' AND NEW.status <> 'disabled' THEN
        RAISE EXCEPTION 'issuer_key_version.status: a disabled key stays disabled'
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER issuer_key_version_transition
    BEFORE INSERT OR UPDATE ON issuer_key_version
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_issuer_key_transition();
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_transition;
