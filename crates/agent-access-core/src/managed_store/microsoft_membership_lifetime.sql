-- NULL is an explicit absence of a token deadline. Keep every existing
-- observation and deadline, including those already on a mode transition.
ALTER TABLE oidc_provider_state ALTER COLUMN external_membership_ttl_s DROP NOT NULL;
ALTER TABLE oidc_membership_refresh_state ALTER COLUMN valid_until DROP NOT NULL;
ALTER TABLE external_principal_groups ALTER COLUMN valid_until DROP NOT NULL;

-- Keep ordering when renewal is unavailable or turned off. Older sign-ins
-- without a renewal row retained only min(iat, now), a lower bound.
ALTER TABLE principal_login_methods ADD COLUMN microsoft_observation_iat INTEGER;
UPDATE principal_login_methods AS m
SET microsoft_observation_iat = coalesce(
  (SELECT observation_iat FROM oidc_membership_renewals WHERE login_method_id = m.login_method_id),
  (SELECT unixepoch(evidence_at) FROM oidc_membership_refresh_state WHERE login_method_id = m.login_method_id)
)
WHERE method = 'oidc' AND external_provider = 'microsoft';
