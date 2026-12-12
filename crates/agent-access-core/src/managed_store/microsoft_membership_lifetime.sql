-- NULL is an explicit absence of a token deadline. Keep every existing
-- observation and deadline, including those already on a mode transition.
ALTER TABLE oidc_provider_state ALTER COLUMN external_membership_ttl_s DROP NOT NULL;
ALTER TABLE oidc_membership_refresh_state ALTER COLUMN valid_until DROP NOT NULL;
ALTER TABLE external_principal_groups ALTER COLUMN valid_until DROP NOT NULL;
