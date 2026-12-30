-- A one-time check of the stored trust_source.proof_bounds (identity-registry
-- IR-153): the migration fails when a source holds a value the service no
-- longer writes, so that it is mended before /oauth/token is served. It adds
-- no constraint and changes nothing: the column still admits any object
-- (0004), and verification refuses another writer's other shapes.
--
-- The shape: the empty object; or, but for a kubernetes_token_review source,
-- the one member max_lifetime_seconds, an integer from 1 to 86400 written
-- without a fraction or an exponent. CASE keeps the cast behind the pattern.
DO $$
DECLARE
    offending text;
BEGIN
    SELECT jsonb_agg(id ORDER BY id COLLATE "C")::text
    INTO offending
    FROM (
        SELECT id
        FROM trust_source
        WHERE CASE
            WHEN proof_bounds = '{}'::jsonb THEN false
            WHEN kind = 'kubernetes_token_review' THEN true
            WHEN proof_bounds - 'max_lifetime_seconds' <> '{}'::jsonb THEN true
            WHEN jsonb_typeof(proof_bounds -> 'max_lifetime_seconds') <> 'number' THEN true
            WHEN proof_bounds ->> 'max_lifetime_seconds' !~ '^[1-9][0-9]{0,4}$' THEN true
            ELSE (proof_bounds ->> 'max_lifetime_seconds')::integer > 86400
        END
        ORDER BY id COLLATE "C"
        LIMIT 10
    ) AS first_ones;
    IF offending IS NOT NULL THEN
        -- The IDs go in the message itself: `skyoauth-service migrate`
        -- prints neither a DETAIL nor a HINT.
        RAISE EXCEPTION 'a trust source holds proof_bounds of an unsupported shape; the first such sources by ID: %', offending
            USING HINT = 'Set each to {} or {"max_lifetime_seconds": 1 to 86400} '
                         '({} for kubernetes_token_review) with revision = revision + 1, '
                         'then migrate again.';
    END IF;
END
$$;
