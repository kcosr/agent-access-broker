-- Extend the existing projection without resetting the revision or replacing
-- business data. Compile comparisons over the transition tables so cascades,
-- bulk updates and token-class transitions all advance the same stamp.
CREATE FUNCTION main.install_request_snapshot_coverage() RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $install$
DECLARE
    spec record;
    hook text;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        -- MCP needs the client application bound to a token. Activity
        -- timestamps and access policy are not part of that lookup.
        ('application_access', 'access_id', 'access_id,application_id', 'true'),
        -- Direct and application-issued agent tokens obey the same admission.
        -- Timestamp-only use and browser or administrative tokens stay out.
        ('broker_tokens', 'token_id',
         'token_id,token_hash,principal_id,token_class,scopes_json,expires_at,revoked_at,paused_at,paused_by,application_access_id,application_grant_id',
         'token_class = ''agent_invoke'''),
        ('principal_login_methods', 'login_method_id',
         'login_method_id,principal_id,method,external_provider,external_subject,status',
         'method = ''oidc'''),
        ('oidc_provider_state', 'provider_id',
         'provider_id,enabled,external_membership_ttl_s,directory_applied', 'true'),
        ('external_group_bindings', 'binding_id',
         'binding_id,external_group_id,group_id,status', 'true'),
        ('external_principal_groups', 'login_method_id,binding_id',
         'login_method_id,binding_id,valid_until,directory_confirmed,transition_until', 'true'),
        ('oidc_membership_refresh_state', 'login_method_id',
         'login_method_id,groups_received,valid_until', 'true'),
        ('oidc_membership_renewals', 'login_method_id',
         'login_method_id,token_version,state,next_attempt_after', 'true'),
        ('oauth_registrations', 'registration_id', 'registration_id,fingerprint', 'true'),
        ('oauth_slots', 'owner_principal_id,registration_id',
         'owner_principal_id,registration_id,generation,config_fingerprint,payload_version,key_id,nonce,ciphertext', 'true'),
        ('imported_services', 'service',
         'service,definition_json,status,version,accepted_metadata_json', 'true'),
        ('imported_secret_material', 'service,purpose',
         'service,purpose,credential_kind,material_version,key_id,nonce,ciphertext', 'true'),
        ('resources', 'resource_id',
         'resource_id,resource_type,selector_kind,selector_value,allowed_execution_contexts_json,enabled,version', 'true'),
        ('resource_secret_material', 'resource_id,attribute_name',
         'resource_id,attribute_name,material_version,key_id,nonce,ciphertext', 'true')
    ) AS projections(relation, keys, columns, eligible)
    LOOP
        hook := 'request_snapshot_' || spec.relation;
        EXECUTE format($ddl$
            CREATE OR REPLACE FUNCTION main.%1$I() RETURNS trigger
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
                       SET revision = revision + 1, tag = pg_catalog.gen_random_uuid()
                     WHERE singleton;
                    IF NOT FOUND THEN
                        RAISE EXCEPTION 'missing request snapshot revision' USING ERRCODE = '23514';
                    END IF;
                END IF;
                RETURN NULL;
            END
            $body$
        $ddl$, hook, spec.relation, spec.columns, spec.eligible, spec.keys);
        EXECUTE format('CREATE OR REPLACE TRIGGER request_snapshot_insert AFTER INSERT ON main.%I
            REFERENCING NEW TABLE AS affected_rows FOR EACH STATEMENT EXECUTE FUNCTION main.%I()',
            spec.relation, hook);
        EXECUTE format('CREATE OR REPLACE TRIGGER request_snapshot_delete AFTER DELETE ON main.%I
            REFERENCING OLD TABLE AS affected_rows FOR EACH STATEMENT EXECUTE FUNCTION main.%I()',
            spec.relation, hook);
        EXECUTE format('CREATE OR REPLACE TRIGGER request_snapshot_update AFTER UPDATE ON main.%I
            REFERENCING OLD TABLE AS prior_rows NEW TABLE AS later_rows
            FOR EACH STATEMENT EXECUTE FUNCTION main.%I()', spec.relation, hook);
        EXECUTE format('CREATE OR REPLACE TRIGGER request_snapshot_truncate BEFORE TRUNCATE ON main.%I
            FOR EACH STATEMENT EXECUTE FUNCTION main.%I()', spec.relation, hook);
    END LOOP;
END
$install$;
SELECT main.install_request_snapshot_coverage();
DROP FUNCTION main.install_request_snapshot_coverage();
