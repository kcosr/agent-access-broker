-- One opaque change stamp for a complete request snapshot. This control row
-- is local to the PostgreSQL installation. Never import it from SQLite.
CREATE TABLE main.request_snapshot_revision (
    singleton boolean PRIMARY KEY CHECK (singleton),
    revision bigint NOT NULL CHECK (revision >= 0),
    tag uuid NOT NULL CHECK (tag <> '00000000-0000-0000-0000-000000000000')
);
INSERT INTO main.request_snapshot_revision VALUES (true, 0, pg_catalog.gen_random_uuid());

-- Compile one static trigger function per relation at installation. Include
-- every key in its projection so a missing side of the full join is always a
-- change. Compare filtered old and new rows to catch eligibility transitions,
-- ignore empty statements (including the unused arm of ON CONFLICT), and
-- keep usage stamps out of the comparison. No dynamic SQL runs on a write.
CREATE FUNCTION main.install_request_snapshot_revision() RETURNS void
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $install$
DECLARE
    spec record;
    hook text;
BEGIN
    FOR spec IN SELECT * FROM (VALUES
        ('broker_tokens', 'token_id',
         'token_id,token_hash,principal_id,token_class,scopes_json,expires_at,revoked_at,paused_at,paused_by,application_access_id,application_grant_id',
         'token_class = ''agent_invoke'' AND application_access_id IS NULL AND application_grant_id IS NULL'),
        ('principals', 'principal_id',
         'principal_id,kind,status,role,self_service_enabled,external_subject', 'true'),
        -- Any OIDC method excludes the principal, even if currently disabled.
        -- External membership evidence cannot affect a local-only principal.
        ('principal_login_methods', 'login_method_id',
         'login_method_id,principal_id,method', 'method = ''oidc'''),
        ('groups', 'group_id', 'group_id,status', 'true'),
        ('principal_groups', 'principal_id,group_id', 'principal_id,group_id', 'true'),
        ('principal_service_limits', 'principal_id,service',
         'principal_id,service,requests,window_seconds,created_at,created_by,updated_at,updated_by', 'true'),
        ('credentials', 'credential_id',
         'credential_id,owner_principal_id,owner_kind,service,name,profile,credential_kind,metadata_json,secret_backend,secret_ref,material_version,status', 'true'),
        ('credential_secret_material', 'secret_ref',
         'secret_ref,credential_id,backend,secret_ciphertext,secret_nonce,key_id', 'true'),
        -- Existence alone excludes native personal credentials for this service.
        ('imported_services', 'service', 'service', 'true')
    ) AS projections(relation, keys, columns, eligible)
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
