# PostgreSQL audit history

Choose `[audit] type = "postgresql"` to keep one queryable history across
Brokers. A successor can read committed events from a previous owner and a
draining writer can finish appending its own events after it loses ownership.
Each process still owns its in-memory queue. Failover cannot recover pending
records from a failed process.

Configure exactly one audit destination. There is no fallback to a local
file, dual write or automatic import of earlier history. Keep previous
archives for their retention period. [Managed access](postgresql-commands.md)
has its own schema, credentials, connection pools and `store` commands.
Provision, migrate and back up audit history separately.

## Prepare an audit database

Use PostgreSQL 16 or later with UTF-8 server and client encodings. Route
all connections, including readers, to the authoritative writable database.
Use a dedicated database and separate roles for schema changes, serving and
retention. The managed and audit logins must differ on the same server,
even across databases. Give no audit role access to managed secrets. If both
databases share infrastructure, allow for a common outage and budget
connections for each candidate's audit writer and up to four readers in
addition to managed access, maintenance commands and reconnects.

For a new database, run the following in `psql` as the database administrator.
Use a separate secure login for each role. Configure client certificate
authentication or set passwords interactively with `\password role_name`
and provision protected password files. Keep the schema owner and retention
credentials off the serving hosts.

```sql
CREATE ROLE aab_audit_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE aab_audit_service LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE aab_audit_retention LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE DATABASE aab_audit ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE aab_audit FROM PUBLIC;
GRANT CONNECT ON DATABASE aab_audit
    TO aab_audit_owner, aab_audit_service, aab_audit_retention;
\connect aab_audit
CREATE SCHEMA broker_audit AUTHORIZATION aab_audit_owner;
REVOKE ALL ON SCHEMA broker_audit FROM PUBLIC;
SELECT gen_random_uuid();
```

Keep the generated nonzero UUID as the identity of this audit store.
Use it on every candidate and in all administration commands. This identity
is independent of the managed deployment UUID. Use a fresh one for a new
history and preserve the original ledger when restoring the same history.

## Configure the endpoint

Replace the existing audit section of a complete Broker configuration.
Substitute your UUID, host and protected files. This example is for the
serving process in `/etc/agent-access/broker.toml`.

```toml
[audit]
type = "postgresql"
store_id = "e5a41420-83d6-49b5-b1ee-ffa9ba9705ad"
retention_days = 30

[audit.postgresql]
host = "audit-db.example.test"
port = 5432
database = "aab_audit"
user = "aab_audit_service"
tls = "verify"
ca_file = "/run/broker/audit/ca.pem"
password_file = "/run/broker/audit/password"
```

Follow the [PostgreSQL endpoint and TLS rules](postgresql-commands.md#prepare-the-endpoint).
Production requires `verify`. To use platform roots, omit `ca_file`.
Use both `client_cert_file` and `client_key_file` for a client certificate.
Omit `password_file` for certificate-only authentication. On Unix keep each
password or private key in a regular, single-link file owned by the command
or service user with mode `0400` or `0600`. Do not supply
inline passwords, connection strings, managed pool or snapshot settings,
`path`, `durability` or `rotate_bytes`. The usual [queue limits](configuration.md#audit)
apply.

Prepare two more complete configurations for the commands below. Use
`aab_audit_owner` in `audit-owner.toml` and `aab_audit_retention` in
`audit-retention.toml`, with the corresponding credential files. Keep the
same store identity and retention policy in each. The commands validate
the Broker configuration but only connect to the audit database. They
neither start the service nor acquire managed ownership.

## Initialize and check access

Run once against an empty schema as its non-superuser owner. Only the owner
may have `CREATE` there. Alternatively, the owner can create the schema
during initialization if it has database `CREATE`.

```sh
agent-access-broker --config /etc/agent-access/audit-owner.toml audit init
```

Connect to `aab_audit` as `aab_audit_owner` and grant only the following
access. Keep the service and retention roles out of the owner role. Check
inherited and column grants too. Broker rejects excess privileges such as
event updates, service deletes, retention inserts or ledger changes.

```sql
GRANT USAGE ON SCHEMA broker_audit TO aab_audit_service, aab_audit_retention;
GRANT SELECT ON broker_audit.schema_migrations, broker_audit.events
    TO aab_audit_service, aab_audit_retention;
GRANT INSERT ON broker_audit.events TO aab_audit_service;
GRANT DELETE ON broker_audit.events TO aab_audit_retention;
```

Verify from each candidate using its serving credentials before enabling
traffic. Verification is also safe while serving. It checks the endpoint,
role, schema version, migration checksum, catalog digest and UUID. The owner
can verify too. This check does not attest to the completeness or integrity
of individual events.

```sh
agent-access-broker --config /etc/agent-access/broker.toml audit verify
```

Enabling, disabling or changing the audit type or store UUID requires a
restart. For managed deployments, include the type, UUID, retention and
queue policy in the [deployment approval](postgresql-commands.md#migrate-or-approve-a-stopped-installation).
When changing an existing approval, advance the configuration revision,
review the candidate report, stop all candidates and approve the change
before restarting. Endpoint, login and TLS settings are local. Verify that
every route leads to the intended history even when UUIDs match, especially
after a restore. Never serve from independent writable copies of one store.

## Check delivery and history

After starting, exercise a safe audited operation and check both delivery
and the resulting history with an authorized client.

```sh
agent-access admin config status
agent-access admin audit events list --since 1h
```

On the serving Broker, monitor `result.audit.delivery` independently of
ownership. Collect delivery logs on every host. Readiness and ownership
provide no assurance of audit delivery. Connection or privilege failures
can surface on use. Ordinary requests continue during an audit outage.
Bounded queues can lose records and an unanswered commit may have succeeded.
Administrative identity-token and private resource attribute reveals require
confirmation of an attempt within one second. Otherwise they withhold the
secret. See [delivery guidance](operator-guide.md#writer-health-and-recovery)
for recovery counters and the `audit.gap` summary.

Keep the database close to the serving hosts. Each deferred write attempt
has a 750 ms budget. A reveal has one second total, including time in the
queue. Connection setup, several sequential schema and privilege checks,
the insert and the commit must fit within the applicable deadline. Test both
cold connections and sustained traffic over the actual network path.

A writer uses `synchronous_commit = on` and retries the original event ID.
An existing ID only counts as success for the identical serialized event.
A separate reader can still return committed events if the writer loses
`INSERT`. A failed history read returns `503 audit_store_unavailable` when
the store cannot be used. Refresh from the first page to include late
commits. Search and visibility follow the [HTTP contract](http-api.md#audit-queries).

## Schedule retention

Schedule this command with the retention login. The server does not prune
PostgreSQL history automatically. Each call reports how many records it
removed, up to 2,000 expired events, oldest first. Expiry uses the event
time, the database clock and the command configuration's `retention_days`
(default 30). It can run during service. If a batch fills, repeat within a
bounded maintenance window and monitor the backlog. Confirm that the
retention policy and backup plan meet your obligations before enabling it.

```sh
agent-access-broker --config /etc/agent-access/audit-retention.toml audit prune
```

## Migrate, restore or roll back

Back up the whole audit schema including the migration ledger and rehearse
a restore with the required roles and grants. Stop all writers, scheduled
pruning and automatic restarts before schema changes. Audit uses a separate
transaction lock and refuses conflicting work promptly. For an existing
store use the owner for migrations, then verify with each service login.
The current `001_audit` baseline is the only supported version.
`audit migrate` verifies this baseline without rewriting stored events.

```sh
agent-access-broker --config /etc/agent-access/audit-owner.toml audit migrate
agent-access-broker --config /etc/agent-access/broker.toml audit verify
```

If commit confirmation is lost, inspect the result and verify the store
before repeating any administrative operation. Never repair a mismatch
by editing the ledger. For rollback, stop candidates, restore a compatible
backup if necessary and verify the intended history and credentials. A
switch back to a previous destination needs its own restart and, for a
managed deployment, approval under a fresh revision. Preserve records
written to the other destination separately. A restore can lose later
events and delivery counters cannot reconstruct them.
