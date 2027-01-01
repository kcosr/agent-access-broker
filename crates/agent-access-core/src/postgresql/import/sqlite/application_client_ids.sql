-- Grants can record the typed ID or address of an unlisted client as well
-- as a listed client's address. The existing addresses stay in place.
ALTER TABLE application_grants RENAME COLUMN client_id_url TO client_id;

-- No application ever wrote the description-fetch fields.
ALTER TABLE application_grants DROP COLUMN client_name;
ALTER TABLE application_authorization_codes DROP COLUMN client_name;
ALTER TABLE application_authorization_requests DROP COLUMN description_name;
ALTER TABLE application_authorization_requests DROP COLUMN description_attempts;
