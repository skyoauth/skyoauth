-- The public access-token signer's public-key metadata (tasks section 3,
-- IssuerKeyVersion; ADR-002 item 3): M1a defines the table, M2/T20 the
-- signer, the JWKS and the /admin/v1/issuer-keys routes that write it. The
-- conventions of 0002 to 0012 apply. "(inferred)" marks a choice the
-- sources do not dictate; README.md "What 0013 adds" has the details.
--
-- The row holds public material and a reference to where the signing key is
-- held. It never holds private key bytes.
CREATE TABLE issuer_key_version (
    kid                    text COLLATE "C" PRIMARY KEY CHECK (kid <> '')
        CONSTRAINT issuer_key_version_kid_octet_length_check
        CHECK (octet_length(kid) <= 255),
    -- The signature algorithm's name; which names are accepted is the
    -- writing service's check (inferred).
    algorithm              text COLLATE "C" NOT NULL CHECK (algorithm <> ''),
    -- DER SubjectPublicKeyInfo (inferred), bounded so that a row stays
    -- small; the longest public key of a known algorithm is under 3 KiB.
    public_key             bytea NOT NULL
        CHECK (octet_length(public_key) BETWEEN 1 AND 8192),
    signing_key_reference  text COLLATE "C" NOT NULL
        CHECK (signing_key_reference <> ''),
    published_at           timestamptz NOT NULL
        CONSTRAINT issuer_key_version_published_at_range_check
        CHECK (published_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND published_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    activate_after         timestamptz NOT NULL
        CONSTRAINT issuer_key_version_activate_after_range_check
        CHECK (activate_after >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND activate_after <= timestamptz '294247-01-10 04:00:54.775806+00'),
    -- The issuing role of tasks section 3, "Key separation": standby is
    -- published but must not sign, retired signs no more. It is not the
    -- verification status.
    signing_state          text COLLATE "C" NOT NULL
        CHECK (signing_state IN ('active', 'standby', 'retired')),
    -- The model's "validity" (inferred, as trust_binding.valid_until): the
    -- end of the key's validity, NULL for none.
    valid_until            timestamptz
        CONSTRAINT issuer_key_version_valid_until_range_check
        CHECK (valid_until >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND valid_until <= timestamptz '294247-01-10 04:00:54.775806+00'),
    status                 text COLLATE "C" NOT NULL
        CHECK (status IN ('enabled', 'disabled')),
    revision               bigint NOT NULL,
    -- A key is published before it may sign.
    CONSTRAINT issuer_key_version_activation_check
        CHECK (activate_after >= published_at),
    CONSTRAINT issuer_key_version_validity_check
        CHECK (valid_until > activate_after)
);

-- Everything but signing_state, status and revision is fixed at insert, so
-- an activate_after is never brought forward (ADR-002 item 12).
CREATE TRIGGER issuer_key_version_immutable
    BEFORE UPDATE ON issuer_key_version
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'kid', 'algorithm', 'public_key', 'signing_key_reference',
        'published_at', 'activate_after', 'valid_until');
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_immutable;

CREATE TRIGGER issuer_key_version_revision
    BEFORE INSERT OR UPDATE ON issuer_key_version
    FOR EACH ROW EXECUTE FUNCTION skyoauth_check_revision();
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_revision;

-- Key status and provenance are kept (ADR-002 item 14): a key is disabled or
-- retired, never deleted, so its kid cannot be used again.
CREATE TRIGGER issuer_key_version_no_delete
    BEFORE DELETE ON issuer_key_version
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_no_delete;

CREATE TRIGGER issuer_key_version_no_truncate
    BEFORE TRUNCATE ON issuer_key_version
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE issuer_key_version ENABLE ALWAYS TRIGGER issuer_key_version_no_truncate;
