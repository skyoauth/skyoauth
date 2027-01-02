-- The authority guards of `0021` on `issuer_key_version`, which the finalize
-- transaction reads to learn whether its loaded key may still sign. A key is
-- the instance's, so a write holds the instance key exclusive: the row
-- trigger takes no argument. No function is new.

CREATE TRIGGER issuer_key_version_authority_key
    BEFORE INSERT OR UPDATE OR DELETE ON issuer_key_version
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_take_authority_key();

CREATE TRIGGER issuer_key_version_authority_lock
    BEFORE INSERT OR UPDATE OR DELETE ON issuer_key_version
    FOR EACH ROW EXECUTE FUNCTION skyoauth_require_authority_key();

ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_authority_key;
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_authority_lock;
