# PostgreSQL setup and store commands

Use a dedicated PostgreSQL database for managed access. Every Broker for a
deployment uses the same writable endpoint and deployment UUID. A static
installation can omit both `[managed_store]` and `[postgresql]`. Keep upload
spools and any SQLite or JSONL audit files private to each host. For
[shared PostgreSQL audit history](postgresql-audit.md), provision the
audit roles separately and use `agent-access-broker audit` for the schema. The
`store` commands operate only on managed data.

| Task | Command under `agent-access-broker store` | May a Broker be serving? |
| --- | --- | --- |
| Create an empty deployment | `init` | No |
| Check a SQLite backup without contacting PostgreSQL | `verify --source FILE` | Yes, using an independent copy |
| Transfer a stopped SQLite backup | `import-sqlite --source FILE` | No |
| Check schema, retained material and approval | `verify` | Yes |
| Inspect proposed settings or a staged build | `verify --candidate --report FILE` | Yes |
| Apply supported schema changes | `migrate` | No |
| Approve a restart-only change | `approve --expected-approval FILE` | No |
| Abandon OAuth returns after an emergency key retirement | `abandon-oauth-returns` | No |
| Prepare an exact build admission or retirement | `plan-release` | Yes, an active owner applies it separately |

For a stopped operation, stop all instances and inhibit automatic starts
and restarts first. Include scheduled jobs, standby services and replacement
Pods. Keep them stopped until verification succeeds. The database guard
prevents conflicting operations and rejects a live lease during an offline
approval or migration. It cannot disable external supervisors.

## Prepare the endpoint

Use PostgreSQL 16 or later with UTF-8 server and client encodings. Provide
a non-superuser owner for provisioning. This role needs permission to create
the `main` schema or must own an empty `main` schema where nobody else can
create objects. Initialization revokes public access to the managed objects.
Grant the service role `USAGE` on `main`, `SELECT`, `INSERT`, `UPDATE` and
`DELETE` on its tables, `USAGE` and `SELECT` on its sequences and `EXECUTE`
on its functions. Reserve `CREATE` for the owner. Rehearse with the exact
service credentials and permissions before cutover.

Route every transaction to the same authoritative writable database,
including reads. If a pooler terminates TLS, Broker verifies that endpoint.
Configure the pooler's onward TLS and authentication independently. Bound
its queues and reserve capacity for ownership control. Configure finite
role or database defaults for `statement_timeout`, `lock_timeout` and
`idle_in_transaction_session_timeout`. They cover work before transaction
settings apply and an aborted transaction that has lost its local settings.
Check effective values on the actual route, including an import rehearsal.
A local client timeout cannot immediately release a remote backend's locks.

Budget up to **14 simultaneous database connections per Broker** at the
default `[postgresql].max_data_connections = 8` (or `max_data_connections + 6`
when tuned, up to 64 data connections). Each
process has its ordinary data pool plus one connection each for ownership
control, snapshot export, integrity checks, standby offers and request snapshot
loading. A fresh connection
probe can temporarily add one. Pools open on demand. A standby normally
uses fewer connections and can retain idle ones after it stops serving.
Allow for all candidates, replacement connections during outages, service
rollouts and independent administrative commands. For example, budget
28 connections for two Brokers at the default setting before adding that
extra capacity. Budget [audit connections](postgresql-audit.md#prepare-an-audit-database)
separately if audit history also uses PostgreSQL.

Add these sections to the complete Broker configuration. The
[production sample](../agent-access-broker.production.sample.toml) includes
the other required settings, including `[credential_encryption]`.

```toml
[managed_store]
type = "postgresql"
configuration_revision = 1
key_set_revision = 1
# Set deployment_id to the printed UUID after init or import-sqlite.

[postgresql]
host = "db.example.test"
port = 5432
database = "broker"
user = "broker_service"
tls = "verify"
ca_file = "/run/broker/database/ca.pem"
password_file = "/run/broker/database/password"
request_snapshot_poll_interval = "5s"
```

The [snapshot and policy timings](configuration.md#request-snapshot-checks) and
`max_data_connections` are local settings. Changing them requires a restart
on that host. Candidates can use different local values under one shared approval.

Specify one hostname or IP address and separate database and user names.
The port defaults to 5432. Broker rejects connection strings, inline
passwords, startup options and the old managed SQLite path and migration
switch. Preserve your existing `require_registered_principal_for_invocation`
policy.

- `verify` is the default and is mandatory in production. Broker requires a
  trusted server certificate for the configured host. Omit `ca_file` to
  use platform roots.
- To send a client certificate, configure both `client_cert_file` and
  `client_key_file` in PEM format. Supply the certificate chain leaf first.
  The server's authentication rule determines whether it checks the
  certificate, a password or both. Check the role mapping with that rule.
- Use `password_file` when password authentication is needed. Broker
  removes one final LF or CRLF and preserves spaces. It rereads explicit
  credential and trust files (`password_file`, `ca_file`, `client_cert_file`
  and `client_key_file`) for every physical connection; when `ca_file` is
  omitted, cleanly loaded platform roots are cached in-process for up to five
  minutes (or until `SSL_CERT_FILE` / `SSL_CERT_DIR` changes). During rotation,
  check a new connection with `store verify` under the service identity.
- Limit password files to 64 KiB including any line ending. At least one
  password byte must remain. PEM private keys may be at most 1 MiB. The CA
  and client certificate files may each be at most 4 MiB. On Unix, use
  regular, single-link files owned by the service user with mode `0400` or
  `0600` for the password and private key. Broker rejects symlinks for those
  files. Stage mounted secrets as protected files if the volume uses links.
- **Use `on` or `off` only in an isolated non-production environment.**
  `on` encrypts traffic without authenticating the server. `off` disables
  TLS. A server can request a plaintext password. With `off` that password
  travels unencrypted. Neither mode accepts a CA file, and `off` rejects
  client identities.

Use the same executable, enabled modules, command artifacts, portal,
trust settings, proxy environment and shared key set as the intended
service. Supply the same listener flags **before the store subcommand**.
For instance, a service with the additional plaintext gateway listener
uses the following verification command.

```sh
export AGENT_ACCESS_BROKER_CONFIG=/etc/agent-access/broker.toml
agent-access-broker store --gateway-listen 127.0.0.1:8788 verify
```

Also match public and gateway TLS flags, `--local-socket` and
`--max-http-body-hard-cap-bytes` when used. Store commands measure the
listener modes without binding ports, resolving listener path variables or
reading TLS files for the listeners. Either [path option](configuration.md#listener-transport)
for each file selects the same TLS mode. Test those files during service startup. The remaining examples
assume default listener settings.

## Initialize an empty deployment

For a fresh installation, omit `deployment_id` or provide a new, nonzero
UUID. Run the following command once with the provisioning role.

```sh
agent-access-broker store init
```

The command prints the requested `deployment_id` before changing the
database so you can investigate an interrupted operation. Save that line
under `[managed_store]` on every host and check the exit status. The line
alone does not confirm a commit. Rehearsals and independent deployments
need different IDs. Never copy a sample ID into a live deployment.

Switch to the intended service credentials and
[verify the deployment](#verify-a-deployment). An empty database remains
unusable until explicit initialization or a complete import.

## Check credential dates before upgrading

Run the applicable read-only query before cutover and repeat it on the
final stopped data. Older Brokers could save a number, boolean, array or
object in `metadata.expiresAt`. These rows remain readable after upgrade
but the Broker refuses to use the token and returns `credential_invalid`.
Missing and null dates alone remain valid. The check needs access only to
`credentials.metadata_json`. Keep the counts private. Both queries include
disabled and retained rows and print no token values or identifiers.

For an existing PostgreSQL deployment, use a read-only session in the
managed database.

```sql
WITH dates AS (
  SELECT metadata_json::json -> 'expiresAt' AS cutoff
  FROM main.credentials
)
SELECT count(*) FILTER (WHERE json_typeof(cutoff) NOT IN ('null', 'string')) AS bad_type,
       count(*) FILTER (WHERE json_typeof(cutoff) = 'string'
                         AND cutoff::text ~ '[.][0-9]{10}') AS excess_precision,
       count(*) FILTER (WHERE left(cutoff::text, 5) IN ('"0000', '"9999')) AS boundary_year
FROM dates;
```

For a standalone v0.4.0 SQLite backup through
`046_microsoft_membership_lifetime`, use a private read-only copy and a
SQLite client with JSON support. The source writer could never declare
`neverExpires`. Any such top-level field, including a null value, blocks
import. Investigate the source and make a new backup if
`unsupported_declaration` is nonzero.

```sql
WITH dates AS (
  SELECT json_type(metadata_json, '$.expiresAt') AS kind,
         json_extract(metadata_json, '$.expiresAt') AS cutoff,
         json_type(metadata_json, '$.neverExpires') AS declaration
  FROM credentials
)
SELECT count(*) FILTER (WHERE kind NOT IN ('null', 'text')) AS bad_type,
       count(*) FILTER (WHERE kind = 'text' AND substr(cutoff, 20, 1) = '.'
                         AND length(cutoff) >= 30
                         AND substr(cutoff, 21, 10) NOT GLOB '*[^0-9]*') AS excess_precision,
       count(*) FILTER (WHERE kind = 'text' AND substr(cutoff, 1, 4) IN ('0000', '9999')) AS boundary_year,
       count(declaration) AS unsupported_declaration
FROM dates;
```

`bad_type` counts non-null values of the wrong type. For date strings
written by the Broker, `excess_precision` counts more than nine fractional
digits. Both conditions require replacement. Review `boundary_year` values
for offsets that move the UTC date outside years 0000 through 9999. Counts
can overlap. These checks assume valid JSON in the writer's format. They
do not validate arbitrary date strings or duplicate keys. A query error
leaves the result unknown.

Arrange a full credential replacement through the authorized owner or
administrator for affected tokens. Use the provider's cutoff or an earlier
time when known. Preserve the backup and avoid direct metadata updates.
The upgrade uses the existing `002_import_execution_version` schema.
Stage the matching CLI everywhere before activating the Broker and portal.

## Import a stopped SQLite copy

This is a one-way transfer of managed data. Leave local audit history in
place. **Choose import instead of initializing the target first.**

Rehearse several days before the outage. Run a source check on a standalone
copy, then complete a full import and verification in an isolated database
that will never serve requests. Match the intended PostgreSQL version,
settings and role permissions. Source checks alone cannot predict every
target constraint, such as the maximum size of an index entry. Each page
has a 20-second budget including checkout and lock waits. After acquiring
the guard the loader sets a 10-second statement timeout and a 5-second
idle transaction timeout. Rehearse over the intended network and pooler
route with a representative copy of the data. Repeat the procedure with
a fresh backup and a separate empty target at cutover.

1. Confirm the source has the complete SQLite ledger through
   `046_microsoft_membership_lifetime`. If the ledger ends earlier, such as
   `031` in v0.2.0, first use Broker v0.4.0, the final SQLite release,
   and follow its
   [SQLite upgrade instructions](https://github.com/kcosr/agent-access-broker/blob/v0.4.0/docs/operator-guide.md#upgrade-and-rollback).
   Protect the original backup. Upgrade a separate copy in isolation using
   the v0.4.0 SQLite configuration. Keep the execution-context registry unchanged while
   migration `034` seeds token issuance policies. Verify the resulting
   schema with `admin store status` and stop the SQLite Broker. The
   PostgreSQL executable cannot perform those SQLite migrations.

   The backup must be UTF-8 and
   match the expected schema. Even an extra user-defined index or trigger
   can prevent admission. Collect the original Broker token
   hash key and every key needed to read retained material. Preserve key
   IDs, secret references and shared security settings.
2. Make a consistent standalone SQLite backup. For early rehearsal, use
   SQLite's backup mechanism on a separate destination. For final cutover
   first stop every source writer. Never take only the main file from
   a running WAL database. Use a private directory with mode `0700`.
   Supply a closed, checkpointed, regular, single-link file owned by the
   effective user with mode `0600` or `0400` on Unix. Symlinks and any
   `-wal`, `-shm` or `-journal` sidecar prevent import. Never discard
   sidecars to satisfy this check. Make a new consistent standalone backup.
3. [Check credential dates](#check-credential-dates-before-upgrading).
   Run the source check with the new Broker configuration and the original
   credential keys. It loads the typed configuration and keys and does not
   connect to the target. The optional report contains sensitive row counts
   and per-table fingerprints. Use a new filename in a protected directory.

   ```sh
   agent-access-broker store verify --source /private/copy.sqlite \
     --report /private/source.json
   ```

4. Resolve every reported blocker on the source installation and make a
   new consistent backup. Invalid text, literal NUL in text, inconsistent
   records, missing keys and unsupported schemas stop the transfer.
   Historical text such as `rights.reason` or `principals.external_subject`
   can contain a NUL byte. Inspect sensitive values only on the protected
   source. Broker does not repair the backup or discard incompatible values.
5. With starts still inhibited, import the final stopped copy into a fresh
   target. Provide a new deployment UUID or omit it for this step.

   ```sh
   agent-access-broker store import-sqlite --source /private/copy.sqlite \
     --report /private/copied.json
   ```

6. Retain the deployment ID, set it on all hosts and check the exit status.
   Compare the reports' `tables` and `counters` for the same final copy.
   The target report also contains the completed schema and operation ID.
   Verify the installation with the service identity before starting it.

If PostgreSQL rejects a page of rows, the error identifies the table and the
inclusive range of rows in full primary-key order. The range locates the
page in the exact backup used for that run. It does not identify a single
bad row. Keep the backup unchanged for diagnosis.

The report is written after the database operation. If the output file
cannot be created, the database can already contain a completed deployment.
Use the printed deployment UUID and `store verify` to establish the result
before attempting another import.

If import fails, preserve the source and target for investigation. A partial
copy is ineligible for service. Never run `init` or `migrate` to complete
it. After a lost reply, verify the intended target before deciding what
happened. Use a separate empty target for a fresh import. After PostgreSQL
accepts changes, returning to an earlier SQLite copy can revive revoked
access. See [backup and recovery](database.md#backup-and-recovery).

## Verify a deployment

```sh
agent-access-broker config validate
agent-access-broker store verify
```

Configuration validation is offline. Target verification checks the named
deployment, schema and recorded migration, retained encrypted material and
the exact local settings and build against approval. It runs without claiming
the serving lease, starting workers or publishing configuration. Each
verification is a point-in-time check. Use the actual service readiness
probe to determine whether to route requests.

`store verify --report FILE` writes a protected comparison. The `expected`
object captures the complete existing approval. The `candidate` object
captures the locally measured target. A normal verification rejects an
unapproved target. Add `--candidate` with `--report` for an explicit staging
check. In that mode a successful check with `candidate admitted = false`
allows review only. It never makes the candidate eligible to serve.

After writing the candidate report, the command prints a comparison with
current approval. Use the service environment and put the same listener
flags as `serve` between `store` and `verify`. This measures the staged files.
It cannot check a running standby, prove a change is reloadable or detect
different secret bytes at the same version. The active owner checks again
on reload. See [managed configuration changes](configuration.md#managed-configuration-changes)
for the restart and stopped approval procedures.

Reports and requests use new files up to 4 MiB and never overwrite
existing paths. Keep them in operator-controlled directories. On Unix
the user reading an approval must own the regular file. Use mode `0600`
or `0400`, with a single link and no symlink. Store output and protected
reports are for local administration. Keep them out of client responses
and telemetry.

### Test a PostgreSQL restore

Restore into an isolated database with no old or new Broker running
against it. Restore roles and privileges, including restrictions on public
function execution. Options such as `pg_restore --no-privileges` can leave
a database that loads successfully but fails Broker admission. Preserve
the database contents, sequences and ownership records. Rehearse the
specific server and client versions you will use. For a logical transfer,
test `pg_dump` matched to the source and `pg_restore` matched to the
destination. Keep the exact tool versions in the rehearsal record.
The server's rendering of schema objects participates in the catalog check.

Using the restored deployment ID and the matching executable, settings
and keys, run `store verify` with the service role before directing clients
to the restored database. Also rehearse activation with a separate,
isolated copy and the intended runtime configuration. For example, an
imported access key can be intact while the configuration lacks its saved
key type. The offline check can pass and runtime activation still refuse
that configuration. Keep outbound traffic isolated during rehearsal.
An earlier backup can undo revocations. Follow
the [operator's recovery procedure](operator-guide.md#upgrade-and-rollback)
before restoring access.

## Migrate or approve a stopped installation

For a Confluence permission catalog change, complete the
[policy preflight](operator-guide.md#confluence-policy-preflight) before
approval. On `002_import_execution_version` this change requires only
stopped approval, with no additional DDL.

Back up the [database and required keys](database.md#backup-and-recovery).
Stop all processes and disable restarts for the change.
[Check credential dates](#check-credential-dates-before-upgrading)
before activating stricter expiration enforcement.

```sh
agent-access-broker store migrate
```

Run this command as the schema owner with the original deployment ID.
The new binary upgrades an intact `001_managed_postgresql` store to
`002_import_execution_version` in one transaction. The migration records
each imported service's current version in `main.imported_services.execution_version`
and updates its request-snapshot trigger. It preserves the existing policy,
catalog and request revisions, the request tag and all per-domain counters.
Fresh initialization and SQLite import install both ledger entries in the
final transaction.

Keep every candidate stopped until approval and verification finish. The
two schema versions require different binaries and cannot serve a rolling
upgrade. Run `store migrate` again after an interrupted upgrade. It checks
the ledger and catalog before applying a missing migration, and verifies
an already upgraded database without changing its operation ID. Confirm the
reported schema is `002_import_execution_version`. The command refuses an
uninitialized, unrecognized, incomplete, active or pending deployment.

Ensure service-role grants cover the schema objects when the schema owner and
service account differ. For column-level grants, include `SELECT`, `INSERT`
and `UPDATE` on `main.imported_services.execution_version`. The trigger
functions need the writer to have `SELECT` on `main.request_snapshot_revision`
(including `singleton`)
and `UPDATE` on `revision`, `tag`, `identities_revision`, `attested_revision`,
`oauth_revision`, `imports_revision`, `resources_revision`,
`credentials_revision`, and `limits_revision`, along with function execution
rights and appropriate default privileges.

For an incompatible executable upgrade or a restart-only managed settings
change (outside a [compatible patch rollout](#roll-out-a-compatible-patch) or
an online reloadable settings change), follow the stopped approval procedure
below with the next configuration revision, even if the only change is the
executable. Use the new binary on every candidate. Rollback requires the
pre-upgrade backup, matching files and earlier binary. Keep starts disabled
until verification and approval succeed.

**Upgrading to deferred audit delivery requires stopped approval.** Remove
`audit.enqueue_timeout_ms` from every copied configuration or template.
The measured audit policy changes even when a configuration with auditing
enabled relied on the old default. Use the same staged Broker and portal on
every candidate and the next configuration revision. The compatible patch
procedure cannot admit this change. The SQLite audit schema stays intact.
Back up each host's history separately. Switching to shared PostgreSQL
history also requires stopped approval. Provision and verify the audit store
before cutover. Its UUID is measured with the audit policy. The endpoint and
credentials are local. See the [upgrade and rollback guide](operator-guide.md#upgrade-and-rollback).

For a restart-only settings change, use exactly the next
`configuration_revision`. Keep `key_set_revision` monotonic and increment
it for shared secret changes. Stage the new configuration, key set and
executable on every host. Run the following commands with the proposed
target settings.

```sh
agent-access-broker store verify --candidate --report /private/change.json
agent-access-broker store approve --expected-approval /private/change.json
agent-access-broker store verify
```

Review the measured predecessor and target before approval. The approval
command remeasures the actual candidate and checks the exact predecessor
under the database guard. A stale report or changed candidate fails. An
offline change admits only that target build. Confirm every host before
enabling starts. If the outcome is uncertain, inspect the current state
before generating a new plan.

## Abandon OAuth returns in an emergency

Ordinary key rotation preserves the [late OAuth returns](database.md#delegated-oauth-state).
Keep old keys loaded until all references have been rewrapped or settled.
Use the following command only if a retired key makes outstanding returns
untrustworthy. The operation permanently discards matching permits and
returns. A provider may still have a valid token. Arrange provider-side
review and revocation for affected accounts.

1. Approve and activate the replacement key with the retired key still in
   the ring. Rewrap retained material. Complete reconciliation and verify
   the approved configuration.
2. Stop all Brokers, inhibit restarts and back up the deployment and key
   material under the incident recovery procedure.
3. Identify the retained **inactive** key by its configured ID. Review the
   loss of revocation evidence before confirming.

   ```sh
   agent-access-broker store abandon-oauth-returns \
     --retired-key-id old-key --confirm-abandonment
   agent-access-broker store verify
   ```

4. Record the returned count of discarded permits. Affected refreshes
   remain uncertain. The count says nothing about provider revocation.
   Check all remaining key references before approving any key removal.
   If the outcome is unknown, inspect the deployment before proceeding.

## Roll out a compatible patch

Use this procedure only for a specific pair tested in **both** directions
with the same storage, security semantics, settings and key set. Freeze
shared configuration changes until the rollout finishes. Use a stopped
upgrade for incompatible changes.

When the portal is enabled, stage each executable with its matching static
files in a separate directory. Keep both directories intact throughout the
rollback window. Approval of two releases covers those exact pairs. Mixing
one executable with the other release's assets fails verification.
[Check the client impact](availability.md#what-clients-experience) when the
two portals have different script names.

1. Configure the serving process with a fixed private request path such as
   `serve --release-approval /private/release.json` before the rollout.
   Keep the path absent during ordinary operation. Only an explicit process
   reload on the active owner applies a request. Starting a process,
   changing files or observing a candidate cannot approve a build.
2. Use the exact staged patch executable to measure and prepare admission.

   ```sh
   /staged/agent-access-broker store verify --candidate --report /private/patch.json
   /staged/agent-access-broker store plan-release \
     --expected-approval /private/patch.json \
     --action admit-bidirectional-patch-v1 --output /private/release.json
   ```

3. If staging elsewhere, securely install the complete request file at
   the active host's fixed path. On Unix, signal that process with
   `SIGUSR2`. When the file is present, the signal handles only the release
   request. It neither reloads settings nor deletes the file. Invalid or
   stale input rejects the request. Check the admission revision and both
   exact builds with a fresh protected report. Remove the delivered file
   after confirmation so subsequent reloads resume normal processing.
4. Upgrade the standby, verify its eligibility and stop the former owner
   normally. Wait for the upgraded process to become ready. Upgrade the
   remaining host. Both approved images remain eligible during this window.
5. With the retained build active and verified on every host, prepare a
   fresh retirement request using that build.

   ```sh
   agent-access-broker store verify --report /private/mixed.json
   agent-access-broker store plan-release \
     --expected-approval /private/mixed.json \
     --action retire-other-build --output /private/release.json
   ```

6. Deliver and signal the active owner as above. Verify the new admission
   revision, the single retained build and every host's eligibility.
   Remove the delivered file after confirmation. A missing reply calls for
   a fresh inspection before any further change.

## Readiness and recovery

See [managed Broker availability](availability.md) for deployment,
warm standby routing, planned handoff and recovery exercises.

Route business traffic to a process returning HTTP 200 from `/v1/readyz`.
A standby can return 200 from `/v1/healthz` while returning 503 from
readiness. Keep the standby running. A clean stop can release ownership
early. After a crash, an eligible standby can claim an expired lease once
the database is reachable and any conflicting locks have cleared. No
application quorum or site inventory is required.

Use the authenticated `GET /v1/admin/config/status` response to check
the serving owner. Its `result.ownership` object reports `role` as
`serving`, the lease `generation`, `approvedConfigurationRevision`,
`appliedConfigurationRevision`, `keySetRevision`, `admissionRevision`,
`lastRenewalAgeMs` and `reconciliation`. A serving owner reports completed
reconciliation. Static deployments return `null` for ownership. A parked
standby has no serving status. Check its readiness and use `store verify`
to check admission.

Check `result.audit.delivery` separately when auditing is enabled. An audit
outage does not withdraw readiness or prevent lease renewal. Pending audit
writes cannot delay a clean surrender. After a handoff, check each host's
local history or refresh the shared history for late commits. See
[audit delivery](availability.md#audit-delivery).

During a database endpoint switch an interrupted request can fail. Later
operations use replacement connections to the same endpoint. Confirm a
write's outcome before repeating it, particularly for token issuance,
rotation and credential changes. An apparent disconnection cannot establish
whether the server applied a commit.

Store commands use exit code 0 for success, 1 for operational or verification
failure, 2 for usage errors and 3 for invalid Broker configuration. Keep
starts inhibited when a stopped change returns an uncertain outcome.
