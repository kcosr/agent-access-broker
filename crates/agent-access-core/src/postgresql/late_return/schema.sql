CREATE TABLE main.oauth_refresh_permits (
    attempt_id uuid PRIMARY KEY,
    deployment_id uuid NOT NULL,
    holder_id uuid NOT NULL,
    generation bigint NOT NULL CHECK (generation > 0),
    owner_principal_id text COLLATE "C" NOT NULL CHECK (owner_principal_id <> ''),
    registration_id text COLLATE "C" NOT NULL CHECK (registration_id <> ''),
    config_fingerprint text COLLATE "C" NOT NULL CHECK (config_fingerprint <> ''),
    slot_generation text COLLATE "C" NOT NULL CHECK (slot_generation <> ''),
    connection_id text COLLATE "C" NOT NULL CHECK (connection_id <> ''),
    family_id text COLLATE "C" NOT NULL CHECK (family_id <> ''),
    permission_profile text COLLATE "C" NOT NULL CHECK (permission_profile <> ''),
    material_version text COLLATE "C" NOT NULL CHECK (material_version <> ''),
    successor_material_version uuid NOT NULL,
    successor_access_version uuid NOT NULL,
    issued_key_id text COLLATE "C" NOT NULL CHECK (issued_key_id <> ''),
    capability_hash bytea NOT NULL CHECK (octet_length(capability_hash) = 32),
    issued_at timestamptz NOT NULL CHECK (isfinite(issued_at)),
    attempt_until timestamptz NOT NULL CHECK (attempt_until = issued_at + interval '45 seconds'),
    accept_until timestamptz NOT NULL CHECK (accept_until = issued_at + interval '5 minutes')
);
CREATE INDEX oauth_refresh_permits_attempt_until_idx
    ON main.oauth_refresh_permits (attempt_until, attempt_id);
CREATE INDEX oauth_refresh_permits_accept_until_idx
    ON main.oauth_refresh_permits (accept_until, attempt_id);

CREATE TABLE main.oauth_refresh_results (
    attempt_id uuid PRIMARY KEY REFERENCES main.oauth_refresh_permits(attempt_id) ON DELETE CASCADE,
    payload_version integer NOT NULL CHECK (payload_version = 1),
    key_id text COLLATE "C" NOT NULL CHECK (key_id <> ''),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) BETWEEN 17 AND 135168),
    received_at timestamptz NOT NULL CHECK (isfinite(received_at))
);
CREATE INDEX oauth_refresh_results_received_at_idx
    ON main.oauth_refresh_results (received_at, attempt_id);
