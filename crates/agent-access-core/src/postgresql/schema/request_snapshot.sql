-- One opaque change stamp and seven per-domain monotonic counters for a
-- complete request snapshot. This control row is local to the PostgreSQL
-- installation. Never import it from SQLite.
CREATE TABLE main.request_snapshot_revision (
    singleton boolean PRIMARY KEY CHECK (singleton),
    revision bigint NOT NULL CHECK (revision >= 0),
    tag uuid NOT NULL CHECK (tag <> '00000000-0000-0000-0000-000000000000'),
    identities_revision bigint NOT NULL DEFAULT 0 CHECK (identities_revision >= 0),
    attested_revision bigint NOT NULL DEFAULT 0 CHECK (attested_revision >= 0),
    oauth_revision bigint NOT NULL DEFAULT 0 CHECK (oauth_revision >= 0),
    imports_revision bigint NOT NULL DEFAULT 0 CHECK (imports_revision >= 0),
    resources_revision bigint NOT NULL DEFAULT 0 CHECK (resources_revision >= 0),
    credentials_revision bigint NOT NULL DEFAULT 0 CHECK (credentials_revision >= 0),
    limits_revision bigint NOT NULL DEFAULT 0 CHECK (limits_revision >= 0)
);
INSERT INTO main.request_snapshot_revision VALUES (
    true, 0, pg_catalog.gen_random_uuid(), 0, 0, 0, 0, 0, 0, 0
);

-- Compile one static trigger function per covered relation at installation.
-- Include every key in its projection so a missing side of the full join is
-- always a change. Compare filtered old and new rows to catch eligibility
-- transitions, ignore empty statements (including the unused arm of ON
-- CONFLICT), and keep usage stamps and encrypted identity-token material out
-- of the comparison. Every change advances both the global (revision, tag)
-- stamp and every snapshot domain whose projection queries read from that
-- relation. No dynamic SQL runs on a write.
CREATE FUNCTION main.install_request_snapshot_revision() RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $install$
DECLARE
    spec record;
    hook text;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        -- Direct and application-issued agent tokens obey the same admission.
        -- Timestamp-only use and browser or administrative tokens stay out.
        ('broker_tokens', 'token_id',
         'token_id,token_hash,principal_id,token_class,scopes_json,expires_at,revoked_at,paused_at,paused_by,application_access_id,application_grant_id',
         'token_class = ''agent_invoke''',
         'identities_revision = identities_revision + 1'),
        ('principals', 'principal_id',
         'principal_id,kind,status,role,self_service_enabled,external_subject', 'true',
         'identities_revision = identities_revision + 1, attested_revision = attested_revision + 1, oauth_revision = oauth_revision + 1, credentials_revision = credentials_revision + 1, limits_revision = limits_revision + 1'),
        -- Any OIDC method affects Entra identity eligibility, even if disabled.
        ('principal_login_methods', 'login_method_id',
         'login_method_id,principal_id,method,external_provider,external_subject,status',
         'method = ''oidc''',
         'identities_revision = identities_revision + 1'),
        ('groups', 'group_id', 'group_id,status', 'true',
         'identities_revision = identities_revision + 1, attested_revision = attested_revision + 1'),
        ('principal_groups', 'principal_id,group_id', 'principal_id,group_id', 'true',
         'identities_revision = identities_revision + 1'),
        ('oidc_provider_state', 'provider_id',
         'provider_id,enabled,external_membership_ttl_s,directory_applied', 'true',
         'identities_revision = identities_revision + 1'),
        ('external_group_bindings', 'binding_id',
         'binding_id,external_group_id,group_id,status', 'true',
         'identities_revision = identities_revision + 1'),
        ('external_principal_groups', 'login_method_id,binding_id',
         'login_method_id,binding_id,valid_until,directory_confirmed,transition_until', 'true',
         'identities_revision = identities_revision + 1'),
        ('oidc_membership_refresh_state', 'login_method_id',
         'login_method_id,groups_received,valid_until', 'true',
         'identities_revision = identities_revision + 1'),
        ('oidc_membership_renewals', 'login_method_id',
         'login_method_id,token_version,state,next_attempt_after', 'true',
         'identities_revision = identities_revision + 1'),
        ('principal_identity_access', 'principal_id',
         'principal_id,incarnation,paused,version', 'true',
         'attested_revision = attested_revision + 1'),
        -- Exclude encrypted token material (key_id, nonce, ciphertext) and
        -- updated_at so key rewraps never churn the snapshot. Keep enabled=0
        -- rows in scope so a disabled identity token can never fall back to an
        -- application key.
        ('principal_identity_tokens', 'principal_id',
         'principal_id,fingerprint,revision,enabled,read_only', 'true',
         'attested_revision = attested_revision + 1'),
        ('principal_username_bindings', 'binding_id',
         'binding_id,principal_id,namespace,username,enabled,read_only,version', 'true',
         'attested_revision = attested_revision + 1'),
        -- Forwarded application keys depend on access policy and version in
        -- addition to the application link. Usage and audit timestamps stay out.
        ('application_access', 'access_id',
         'access_id,principal_id,application_id,enabled,read_only,version', 'true',
         'identities_revision = identities_revision + 1, attested_revision = attested_revision + 1'),
        -- Only non-rotating confidential application grants back forwarded
        -- application keys. Rotating refresh grants and usage stamps stay out.
        ('application_grants', 'grant_id',
         'grant_id,access_id,rotates,client_id',
         'rotates = 0 AND client_id IS NULL',
         'attested_revision = attested_revision + 1'),
        -- Only Broker-tools forwarded application keys enter the request
        -- snapshot. Portal/admin keys and usage stamps stay out.
        ('access_keys', 'key_id',
         'key_id,principal_id,origin,username_incarnation,created_at,expires_at,revoked_at,revoked_by,application_access_id,broker_tools_fingerprint,application_grant_id',
         'origin = ''application'' AND broker_tools_fingerprint IS NOT NULL',
         'attested_revision = attested_revision + 1'),
        ('account_usernames', 'account_username',
         'account_username,principal_id,holder_kind,incarnation,origin,confirmed_at', 'true',
         'attested_revision = attested_revision + 1'),
        ('principal_access_key_types', 'principal_id,access_key_type',
         'principal_id,access_key_type,decision', 'true',
         'attested_revision = attested_revision + 1'),
        ('group_access_key_types', 'group_id,access_key_type',
         'group_id,access_key_type', 'true',
         'attested_revision = attested_revision + 1'),
        ('oauth_registrations', 'registration_id', 'registration_id,fingerprint', 'true',
         'oauth_revision = oauth_revision + 1'),
        ('oauth_slots', 'owner_principal_id,registration_id',
         'owner_principal_id,registration_id,generation,config_fingerprint,payload_version,key_id,nonce,ciphertext', 'true',
         'oauth_revision = oauth_revision + 1'),
        ('imported_services', 'service',
         'service,definition_json,status,version,accepted_metadata_json', 'true',
         'imports_revision = imports_revision + 1'),
        ('imported_secret_material', 'service,purpose',
         'service,purpose,credential_kind,material_version,key_id,nonce,ciphertext', 'true',
         'imports_revision = imports_revision + 1'),
        ('resources', 'resource_id',
         'resource_id,resource_type,selector_kind,selector_value,allowed_execution_contexts_json,enabled,version', 'true',
         'resources_revision = resources_revision + 1'),
        ('resource_secret_material', 'resource_id,attribute_name',
         'resource_id,attribute_name,material_version,key_id,nonce,ciphertext', 'true',
         'resources_revision = resources_revision + 1'),
        ('credentials', 'credential_id',
         'credential_id,owner_principal_id,owner_kind,service,name,profile,credential_kind,metadata_json,secret_backend,secret_ref,material_version,status', 'true',
         'credentials_revision = credentials_revision + 1'),
        ('credential_secret_material', 'secret_ref',
         'secret_ref,credential_id,backend,secret_ciphertext,secret_nonce,key_id', 'true',
         'credentials_revision = credentials_revision + 1'),
        ('principal_service_limits', 'principal_id,service',
         'principal_id,service,requests,window_seconds,created_at,created_by,updated_at,updated_by', 'true',
         'limits_revision = limits_revision + 1')
    ) AS projections(relation, keys, columns, eligible, domain_updates)
    LOOP
        hook := 'request_snapshot_' || spec.relation;
        EXECUTE format($ddl$
            CREATE FUNCTION main.%1$I() RETURNS trigger
            LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $body$
            DECLARE
                changed boolean;
            BEGIN
                IF TG_OP = 'UPDATE' THEN
                    SELECT EXISTS (
                        SELECT FROM (SELECT %3$s FROM prior_rows WHERE %4$s) AS a
                        FULL JOIN (SELECT %3$s FROM later_rows WHERE %4$s) AS b USING (%5$s)
                        WHERE ROW(a.*) IS DISTINCT FROM ROW(b.*)
                    ) INTO changed;
                ELSIF TG_OP = 'TRUNCATE' THEN
                    SELECT EXISTS (SELECT FROM main.%2$I WHERE %4$s) INTO changed;
                ELSE
                    SELECT EXISTS (SELECT FROM affected_rows WHERE %4$s) INTO changed;
                END IF;
                IF changed THEN
                    UPDATE main.request_snapshot_revision
                       SET revision = revision + 1,
                           tag = pg_catalog.gen_random_uuid(),
                           %6$s
                     WHERE singleton;
                    IF NOT FOUND THEN
                        RAISE EXCEPTION 'missing request snapshot revision' USING ERRCODE = '23514';
                    END IF;
                END IF;
                RETURN NULL;
            END
            $body$
        $ddl$, hook, spec.relation, spec.columns, spec.eligible, spec.keys, spec.domain_updates);
        EXECUTE format('CREATE TRIGGER request_snapshot_insert AFTER INSERT ON main.%I
            REFERENCING NEW TABLE AS affected_rows FOR EACH STATEMENT EXECUTE FUNCTION main.%I()',
            spec.relation, hook);
        EXECUTE format('CREATE TRIGGER request_snapshot_delete AFTER DELETE ON main.%I
            REFERENCING OLD TABLE AS affected_rows FOR EACH STATEMENT EXECUTE FUNCTION main.%I()',
            spec.relation, hook);
        EXECUTE format('CREATE TRIGGER request_snapshot_update AFTER UPDATE ON main.%I
            REFERENCING OLD TABLE AS prior_rows NEW TABLE AS later_rows
            FOR EACH STATEMENT EXECUTE FUNCTION main.%I()', spec.relation, hook);
        EXECUTE format('CREATE TRIGGER request_snapshot_truncate BEFORE TRUNCATE ON main.%I
            FOR EACH STATEMENT EXECUTE FUNCTION main.%I()', spec.relation, hook);
    END LOOP;
END
$install$;
SELECT main.install_request_snapshot_revision();
DROP FUNCTION main.install_request_snapshot_revision();
