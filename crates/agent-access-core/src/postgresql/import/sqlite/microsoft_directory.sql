ALTER TABLE oidc_provider_state ADD COLUMN directory_applied INTEGER NOT NULL DEFAULT 0 CHECK (directory_applied IN (0, 1));
ALTER TABLE oidc_membership_refresh_state ADD COLUMN groups_received INTEGER NOT NULL DEFAULT 1 CHECK (groups_received IN (0, 1));
ALTER TABLE external_principal_groups ADD COLUMN directory_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (directory_confirmed IN (0, 1));
ALTER TABLE external_principal_groups ADD COLUMN transition_until TEXT;
ALTER TABLE external_group_bindings ADD COLUMN directory_name TEXT CHECK (directory_name IS NULL OR length(directory_name) BETWEEN 1 AND 256);
ALTER TABLE external_group_bindings ADD COLUMN directory_refreshed_at TEXT;
ALTER TABLE external_group_bindings ADD COLUMN directory_read_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE external_group_bindings ADD COLUMN directory_error TEXT CHECK (directory_error IS NULL OR directory_error IN
  ('directory_unavailable','directory_object_not_found','directory_not_security_group','directory_too_large'));
ALTER TABLE principals ADD COLUMN microsoft_blocked_at TEXT;
ALTER TABLE principals ADD COLUMN microsoft_lifts_disable INTEGER NOT NULL DEFAULT 0 CHECK (microsoft_lifts_disable IN (0, 1));
ALTER TABLE principals ADD COLUMN previous_account_username TEXT;
