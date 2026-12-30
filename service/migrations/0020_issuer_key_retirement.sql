-- When an issuer key was retired (M2 WP5, part 5c; TP-061): the JWKS keeps a
-- retired key published for an overlap counted from this time, which no row
-- held before. README.md "What 0020 adds" has the details.
ALTER TABLE issuer_key_version ADD COLUMN retired_at timestamptz
    CONSTRAINT issuer_key_version_retired_at_range_check
    CHECK (retired_at >= timestamptz '4714-11-24 00:00:00+00 BC'
        AND retired_at <= timestamptz '294247-01-10 04:00:54.775806+00');

-- The database stamps the time, from its own clock, when a row becomes
-- retired: no writer chooses it, and it never changes after. The stamp is
-- taken at the UPDATE, so after the row locks its transaction holds, and
-- every issuance that signed with the key, which holds the row FOR SHARE,
-- has ended by then. A restore of a dump loads the rows before it creates
-- the triggers.
CREATE FUNCTION skyoauth_stamp_issuer_key_retirement() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog, pg_temp
    AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.retired_at IS NOT NULL THEN
            RAISE EXCEPTION 'issuer_key_version.retired_at: set by the database alone'
                USING ERRCODE = 'SK001';
        END IF;
    ELSIF OLD.retired_at IS NOT NULL THEN
        IF NEW.retired_at IS DISTINCT FROM OLD.retired_at THEN
            RAISE EXCEPTION 'issuer_key_version.retired_at: never changes once set'
                USING ERRCODE = 'SK001';
        END IF;
    ELSIF NEW.signing_state = 'retired' THEN
        NEW.retired_at := pg_catalog.clock_timestamp();
    ELSIF NEW.retired_at IS NOT NULL THEN
        RAISE EXCEPTION 'issuer_key_version.retired_at: set by the database alone'
            USING ERRCODE = 'SK001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER issuer_key_version_retirement
    BEFORE INSERT OR UPDATE ON issuer_key_version
    FOR EACH ROW EXECUTE FUNCTION skyoauth_stamp_issuer_key_retirement();
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_retirement;

-- A key retired before this migration: its time is unknown, so it is stamped
-- now, which keeps it published longer, never shorter.
UPDATE issuer_key_version SET revision = revision + 1 WHERE signing_state = 'retired';

ALTER TABLE issuer_key_version
    ADD CONSTRAINT issuer_key_version_retired_at_check
    CHECK ((retired_at IS NOT NULL) = (signing_state = 'retired'));
