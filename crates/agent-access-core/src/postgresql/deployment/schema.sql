CREATE TABLE main.deployment_approval (
    singleton boolean PRIMARY KEY CHECK (singleton),
    deployment_id uuid NOT NULL CHECK (deployment_id <> '00000000-0000-0000-0000-000000000000'),
    configuration_revision bigint NOT NULL CHECK (configuration_revision > 0),
    key_set_revision bigint NOT NULL CHECK (key_set_revision > 0),
    settings_digest bytea NOT NULL CHECK (octet_length(settings_digest) = 32),
    admission_revision bigint NOT NULL CHECK (admission_revision > 0),
    allowed_builds jsonb NOT NULL CHECK (
        jsonb_typeof(allowed_builds) = 'array'
        AND jsonb_array_length(allowed_builds) BETWEEN 1 AND 2
        AND jsonb_typeof(allowed_builds -> 0) = 'object'
        AND (jsonb_array_length(allowed_builds) = 1 OR (
            jsonb_typeof(allowed_builds -> 1) = 'object'
            AND allowed_builds -> 0 <> allowed_builds -> 1
        ))
    ),
    pending boolean NOT NULL CHECK (NOT pending OR jsonb_array_length(allowed_builds) = 1)
);
