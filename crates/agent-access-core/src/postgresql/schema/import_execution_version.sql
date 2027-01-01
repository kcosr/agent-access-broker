-- Offline only. No prepared operation crosses an upgrade or SQLite import.
-- Backfill under the 001 projection so the existing revision and tag survive.
ALTER TABLE main.imported_services ADD COLUMN execution_version bigint;

UPDATE main.imported_services SET execution_version = version;

ALTER TABLE main.imported_services
    ALTER COLUMN execution_version SET NOT NULL,
    ADD CONSTRAINT imported_services_execution_version_check
        CHECK (execution_version BETWEEN 1 AND version);

-- Keep the statement triggers, grants and security settings installed by 001.
-- The projection now includes the service-wide execution stamp.
CREATE OR REPLACE FUNCTION main.request_snapshot_imported_services() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $body$
DECLARE
    changed boolean;
BEGIN
    IF TG_OP = 'UPDATE' THEN
        SELECT EXISTS (
            SELECT FROM (SELECT service,definition_json,status,version,accepted_metadata_json,execution_version FROM prior_rows WHERE true) AS a
            FULL JOIN (SELECT service,definition_json,status,version,accepted_metadata_json,execution_version FROM later_rows WHERE true) AS b USING (service)
            WHERE ROW(a.*) IS DISTINCT FROM ROW(b.*)
        ) INTO changed;
    ELSIF TG_OP = 'TRUNCATE' THEN
        SELECT EXISTS (SELECT FROM main.imported_services WHERE true) INTO changed;
    ELSE
        SELECT EXISTS (SELECT FROM affected_rows WHERE true) INTO changed;
    END IF;
    IF changed THEN
        UPDATE main.request_snapshot_revision
           SET revision = revision + 1,
               tag = pg_catalog.gen_random_uuid(),
               imports_revision = imports_revision + 1
         WHERE singleton;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'missing request snapshot revision' USING ERRCODE = '23514';
        END IF;
    END IF;
    RETURN NULL;
END
$body$;
