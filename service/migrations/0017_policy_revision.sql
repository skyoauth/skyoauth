-- The PolicyRevision of tasks section 3 ("Policy revisions"; M2 WP1): the
-- immutable snapshot of one issuance decision, whose ID a credential signs
-- as skyoauth_policy_revision (TP-035; design section 6). The table and its
-- grants only: no writer, route or command writes it yet. The conventions
-- of 0002 to 0016 apply. "(inferred)" marks a choice the sources do not
-- dictate; README.md "What 0017 adds" lists them.
--
-- A row records the tenant, the profile, the audience, the typed dependency
-- references (entity kind, ID and revision; their form is the writer's),
-- the WIF binding and grant or the HumanAccessPolicy the decision used, the
-- effective scopes and constraints, and snapshot_digest, the 32-byte digest
-- of the snapshot by which an issuance reuses the live row of the same
-- snapshot instead of inserting another (inferred). Every reference to a
-- tenant-owned row is a composite same-tenant foreign key (IR-031), and the
-- audience goes through the tenant's audience_tenant_assignment, as every
-- audience reference does. Nothing cascades.
--
-- Fixed at insert but invalidated_at, which is set once. No row is deleted
-- or truncated. A binding, a grant or a human access policy that a row
-- names can therefore no longer be deleted: its foreign key here refuses
-- the delete (23503), so it is retired by disabling only (ADR-008,
-- Context).

-- PolicyRevision (tasks section 3; design section 6; TP-035).
CREATE TABLE policy_revision (
    id                       text COLLATE "C" PRIMARY KEY CHECK (id <> '')
        CONSTRAINT policy_revision_id_octet_length_check
        CHECK (octet_length(id) <= 255),
    tenant_id                text COLLATE "C" NOT NULL
        CONSTRAINT policy_revision_tenant_id_octet_length_check
        CHECK (octet_length(tenant_id) <= 255)
        CONSTRAINT policy_revision_tenant_id_fkey REFERENCES tenant (id),
    -- The signed skyoauth_profile (token-profiles section 3).
    profile                  text COLLATE "C" NOT NULL
        CHECK (profile IN ('wif', 'human_cli', 'human_session')),
    resource_server_id       text COLLATE "C" NOT NULL
        CONSTRAINT policy_revision_server_id_octet_length_check
        CHECK (octet_length(resource_server_id) <= 255),
    -- The typed immutable set of entity-kind, ID and revision references
    -- (tasks section 3 "Policy revisions"): a nonempty JSON array, whose
    -- members are the writer's.
    dependency_revisions     jsonb NOT NULL
        CONSTRAINT policy_revision_dependency_revisions_check
        CHECK (jsonb_typeof(dependency_revisions) = 'array'
            AND dependency_revisions <> '[]'::jsonb),
    -- The WIF binding and grant, or the human access policy (the shape
    -- check below).
    selected_binding_id      text COLLATE "C"
        CONSTRAINT policy_revision_selected_binding_id_octet_length_check
        CHECK (octet_length(selected_binding_id) <= 255),
    grant_id                 text COLLATE "C"
        CONSTRAINT policy_revision_grant_id_octet_length_check
        CHECK (octet_length(grant_id) <= 255),
    human_access_policy_id   text COLLATE "C"
        CONSTRAINT policy_revision_human_access_policy_id_octet_length_check
        CHECK (octet_length(human_access_policy_id) <= 255),
    effective_scopes         skyoauth_scope_list NOT NULL,
    -- The signed skyoauth_constraints, as a JSON object.
    effective_constraints    jsonb NOT NULL
        CONSTRAINT policy_revision_effective_constraints_check
        CHECK (jsonb_typeof(effective_constraints) = 'object'),
    -- A SHA-256-sized digest of the snapshot (inferred), which the writer
    -- computes.
    snapshot_digest          bytea NOT NULL
        CONSTRAINT policy_revision_snapshot_digest_octet_length_check
        CHECK (octet_length(snapshot_digest) = 32),
    created_at               timestamptz NOT NULL DEFAULT statement_timestamp()
        CONSTRAINT policy_revision_created_at_range_check
        CHECK (created_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND created_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    invalidated_at           timestamptz
        CONSTRAINT policy_revision_invalidated_at_range_check
        CHECK (invalidated_at >= timestamptz '4714-11-24 00:00:00+00 BC'
            AND invalidated_at <= timestamptz '294247-01-10 04:00:54.775806+00'),
    UNIQUE (tenant_id, id),
    CONSTRAINT policy_revision_assignment_fkey
        FOREIGN KEY (tenant_id, resource_server_id)
        REFERENCES audience_tenant_assignment (tenant_id, resource_server_id),
    CONSTRAINT policy_revision_selected_binding_id_fkey
        FOREIGN KEY (tenant_id, selected_binding_id)
        REFERENCES principal_binding (tenant_id, id),
    CONSTRAINT policy_revision_grant_id_fkey
        FOREIGN KEY (tenant_id, grant_id) REFERENCES service_grant (tenant_id, id),
    CONSTRAINT policy_revision_human_access_policy_id_fkey
        FOREIGN KEY (tenant_id, human_access_policy_id)
        REFERENCES human_access_policy (tenant_id, id),
    -- A WIF decision names its binding and grant and no human policy; a
    -- human one its policy and neither (tasks section 3: no fake WIF grant,
    -- no missing or contradictory dependency).
    CONSTRAINT policy_revision_profile_shape_check
        CHECK (CASE profile
            WHEN 'wif' THEN selected_binding_id IS NOT NULL AND grant_id IS NOT NULL
                AND human_access_policy_id IS NULL
            WHEN 'human_cli' THEN human_access_policy_id IS NOT NULL
                AND selected_binding_id IS NULL AND grant_id IS NULL
            WHEN 'human_session' THEN human_access_policy_id IS NOT NULL
                AND selected_binding_id IS NULL AND grant_id IS NULL
            ELSE false END),
    -- Not invalidated before it was created (inferred).
    CONSTRAINT policy_revision_invalidated_at_check
        CHECK (invalidated_at >= created_at)
);

-- One live row per snapshot of a tenant: an issuance with the same
-- snapshot reuses it, and once it is invalidated a new row may take the
-- digest (inferred). A unique index, not a constraint, because it is
-- partial.
CREATE UNIQUE INDEX policy_revision_live_snapshot_key
    ON policy_revision (tenant_id, snapshot_digest) WHERE invalidated_at IS NULL;

-- The referencing-side indexes of the foreign keys no key above leads
-- (the 0007 rule); the binding, grant and policy ones also serve the
-- foreign-key check of a delete of the referenced row. The tenant key is
-- served by the index of (tenant_id, id).
CREATE INDEX policy_revision_tenant_id_resource_server_id_idx
    ON policy_revision (tenant_id, resource_server_id);
CREATE INDEX policy_revision_tenant_id_selected_binding_id_idx
    ON policy_revision (tenant_id, selected_binding_id);
CREATE INDEX policy_revision_tenant_id_grant_id_idx
    ON policy_revision (tenant_id, grant_id);
CREATE INDEX policy_revision_tenant_id_human_access_policy_id_idx
    ON policy_revision (tenant_id, human_access_policy_id);

-- Immutable columns: every column but invalidated_at.
CREATE TRIGGER policy_revision_immutable
    BEFORE UPDATE ON policy_revision
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_immutable_change(
        'id', 'tenant_id', 'profile', 'resource_server_id', 'dependency_revisions',
        'selected_binding_id', 'grant_id', 'human_access_policy_id', 'effective_scopes',
        'effective_constraints', 'snapshot_digest', 'created_at');
ALTER TABLE policy_revision ENABLE ALWAYS TRIGGER policy_revision_immutable;

-- Set once, never cleared or moved: a disable/re-enable cycle cannot
-- revive old evidence (tasks section 3 "Policy revisions").
CREATE TRIGGER policy_revision_invalidated_once
    BEFORE UPDATE ON policy_revision
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_change_once_set('invalidated_at');
ALTER TABLE policy_revision ENABLE ALWAYS TRIGGER policy_revision_invalidated_once;

-- Rows are kept: a credential's signed ID must keep naming its snapshot,
-- never DELETE or TRUNCATE (the 0006 guards).
CREATE TRIGGER policy_revision_no_delete
    BEFORE DELETE ON policy_revision
    FOR EACH ROW EXECUTE FUNCTION skyoauth_reject_delete();
ALTER TABLE policy_revision ENABLE ALWAYS TRIGGER policy_revision_no_delete;
CREATE TRIGGER policy_revision_no_truncate
    BEFORE TRUNCATE ON policy_revision
    FOR EACH STATEMENT EXECUTE FUNCTION skyoauth_reject_truncate();
ALTER TABLE policy_revision ENABLE ALWAYS TRIGGER policy_revision_no_truncate;
