-- Installed only by the audit schema owner. Each writer verifies the
-- configured identity and this ledger in its own database transaction.
CREATE TABLE broker_audit.schema_migrations (
    version text COLLATE "C" PRIMARY KEY,
    store_id uuid NOT NULL CHECK (store_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    checksum text COLLATE "C" NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    catalog_digest bytea NOT NULL CHECK (octet_length(catalog_digest) = 32),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(applied_at))
);

-- Preserve the exact UTF-8 JSON. The remaining columns are derived once
-- from the same redacted record as the SQLite query columns.
CREATE TABLE broker_audit.events (
    audit_id uuid PRIMARY KEY,
    node_id text COLLATE "C" NOT NULL,
    ts_us bigint NOT NULL,
    broker_request_id text COLLATE "C" NOT NULL,
    agent_request_id text COLLATE "C" NOT NULL,
    principal text COLLATE "C" NOT NULL,
    service text COLLATE "C" NOT NULL,
    scope_service text COLLATE "C",
    action text COLLATE "C" NOT NULL,
    decision text COLLATE "C" NOT NULL CHECK (decision IN ('allow', 'deny', 'error')),
    reason_code text COLLATE "C",
    phase text COLLATE "C",
    token_id text COLLATE "C",
    token_class text COLLATE "C",
    grant_id text COLLATE "C",
    execution_context text COLLATE "C",
    upstream_status bigint,
    upstream_duration_ms bigint,
    remote text COLLATE "C" NOT NULL,
    record_json text COLLATE "C" NOT NULL CHECK (record_json IS JSON OBJECT),
    record_bytes integer GENERATED ALWAYS AS (octet_length(record_json)) STORED,
    search_text text COLLATE "C" NOT NULL,
    CHECK (octet_length(record_json) <= 16777216)
);

-- Page by event time and stable ID. A retiring node may commit a late
-- event after another node has taken over or served a page.
CREATE INDEX events_time ON broker_audit.events (ts_us, audit_id);
CREATE INDEX events_scope ON broker_audit.events (scope_service, ts_us, audit_id);
CREATE INDEX events_principal ON broker_audit.events (principal, ts_us, audit_id);
CREATE INDEX events_service ON broker_audit.events (service, ts_us, audit_id);
CREATE INDEX events_action ON broker_audit.events (action, ts_us, audit_id);
CREATE INDEX events_decision ON broker_audit.events (decision, ts_us, audit_id);
CREATE INDEX events_reason ON broker_audit.events (reason_code, ts_us, audit_id) WHERE reason_code IS NOT NULL;
CREATE INDEX events_token ON broker_audit.events (token_id, ts_us, audit_id) WHERE token_id IS NOT NULL;
CREATE INDEX events_grant ON broker_audit.events (grant_id, ts_us, audit_id) WHERE grant_id IS NOT NULL;
CREATE INDEX events_broker_request ON broker_audit.events (broker_request_id, ts_us, audit_id);
CREATE INDEX events_agent_request ON broker_audit.events (agent_request_id, ts_us, audit_id);
REVOKE ALL ON ALL TABLES IN SCHEMA broker_audit FROM PUBLIC;
