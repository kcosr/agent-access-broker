-- Created before any user rows. An empty ledger is never eligible for service.
CREATE TABLE main.schema_migrations (
    version text COLLATE "C" PRIMARY KEY,
    checksum text COLLATE "C" NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    catalog_digest bytea NOT NULL CHECK (octet_length(catalog_digest) = 32),
    operation_id uuid NOT NULL UNIQUE,
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(applied_at))
);

-- Last exclusive business writer's receipt, independent of the migration
-- operation. A new deployment and a copied one both start with no receipt.
CREATE TABLE main.broker_mutation (
    singleton boolean PRIMARY KEY CHECK (singleton),
    holder_id uuid NOT NULL,
    generation bigint NOT NULL,
    operation_id uuid NOT NULL
);
