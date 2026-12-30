# Reconcile managed policy on a SQLite recovery copy

Use this only to return from managed PostgreSQL to the matching SQLite
Broker with schema `046_microsoft_membership_lifetime`. The utility runs
on Unix with Python 3.11+ and the standard library. It calls the management
APIs of the two Brokers. It never opens either database. You need a clean
pre-cutover backup, matching SQLite executable, configuration, portal and
keys. Preserve the originals. The tool checks both managed schema checksums.
It supports PostgreSQL `002_import_execution_version`. Directory group mappings
(including empty ones) and anonymous grant subjects are outside its scope and
block automated recovery. Rehearse on a disposable copy before relying on it.

**Keep the recovery copy isolated even after a successful verify.** The
tool can reconcile the policy below. It cannot authorize a cutover, restore
history, or prove that restored passwords, sessions or credentials are safe.

## Before cutover and while PostgreSQL is available

1. Test local password login for a recovery administrator who will remain
   active and an admin on both sides. Retain a protected way to sign in
   without the directory. An admin bearer issued after cutover will be absent
   from the backup. Plan to issue a fresh short-lived admin bearer locally
   from the isolated copy. Keep the two bearers separate.
2. Use a private host or network namespace. The client uses plain HTTP on
   **127.0.0.1 only**. Use a trusted authenticated tunnel to the PostgreSQL
   Broker's management listener if needed. Verify endpoints before sending
   credentials. Put a global auditor or admin bearer for the source in a
   private file, with just the token and an optional newline. Use an admin
   bearer on the target. Use owned, single-link files with mode `0600`.
3. Take protected exports regularly and after restricting access. For a
   planned rollback, fence ingress and all writers, including background
   changes and reloads, drain work and make a final export. Keep the
   PostgreSQL Broker accessible for management reads only. Two agreeing
   inventory reads detect many changes but do not form a transaction.

Run the following Bash examples in this directory. Keep files and terminal
output private. The snapshot contains sensitive policy and identity metadata,
including selectors, names of resource groups and identifiers. Protect the
directory, encrypt backups and store the printed SHA-256 receipt separately
in a trusted record with the deployment ID, capture time and backup identity.
The digest detects changes only if the receipt is trusted.

```bash
umask 077
d=/private/recovery
source_args=(--source-port 18080 --source-token "$d/pg.token")
python3 -B rollback.py export "${source_args[@]}" --file "$d/final.json"
```

Use a new filename each time. The export includes the managed grant export
and additional inventories. A bare grant export alone cannot establish
identity state. Use only complete, unedited output from this utility.

## Compare and approve

1. Inhibit normal starts. **Before the first SQLite start**, fence all
   inbound traffic except the recovery operator and block outbound network
   access, including through proxies and helpers. Isolate sockets, gateway,
   command imports, spool and audit destinations. Startup workers can refresh
   memberships and attempt OAuth revocations. Even an account disable can
   queue remote revocations against families still used by the other system.
   Never reconnect a rehearsal copy.
2. Start the matching SQLite Broker on a disposable copy of the stopped
   backup. Keep directory integration and automated writes off. Confirm the
   absolute managed path and the backup's provenance. SQLite has no deployment
   ID. A path match cannot prove ancestry. Supply exclusive management access
   until verification ends. Revoke stale tokens that reference obsolete
   resources before applying. Repeat this preparation for every clean copy.
3. Set `receipt` from the trusted export record. Check the source deployment,
   age, administrator, copy path, all before/after differences, ordered
   requests and manual items. Compare and verify perform reads and POST
   previews only. The Brokers may record audit events.

```bash
read -r receipt
target=(--target-port 18081 --target-token "$d/sqlite.token" --sqlite-path "$d/copy.sqlite")
args=(--file "$d/final.json" --sha256 "$receipt" "${target[@]}" "${source_args[@]}")
python3 -B rollback.py compare "${args[@]}"
```

If PostgreSQL is unavailable, replace `source_args` with
`source_args=(--offline)` before constructing `args`. The saved snapshot can
miss every later disable, removal or revocation. Establish the last write
through independent evidence or recover a current PostgreSQL backup in
isolation and export again. **Any gap blocks service.** Offline apply is
only for isolated staging. Live mode checks the source against the export
again, including after apply.

Resolve every `BLOCKED` finding and compare again. No approval is issued
for a blocked or unchanged plan. Only after review, paste the complete
`Approval` value into `read`. The approval expires in 15 minutes and binds
the snapshot receipt, live/offline choice, target port, actor, inventory
and ordered operations. The bearer supplies authentication.

```bash
read -r approval
python3 -B rollback.py apply "${args[@]}" --approve "$approval" --isolated
python3 -B rollback.py verify "${args[@]}"
```

Apply recomputes the plan. Versioned mutations use the copy's current
versions. Local membership, role and other management operations lack
conditional writes, so enforce exclusive access outside the utility.
A sequence can expose intermediate permissions. Apply revokes first,
updates dependencies, stages changed grants disabled, removes obsolete
catalog entries after unlinking, checks staged state before enabling grants
and reads the result back. **On any error, timeout, interruption or uncertain
write, stop.** Preserve private diagnostics, discard the working copy,
restore a clean copy, repeat preparation and review a fresh plan. Never
resume partway or assume that a lost reply means no commit.

## Coverage and remaining gates

A zero exit indicates success of the requested operation only. Any error
or unresolved verification difference exits nonzero. Repeating compare
after successful apply should report no policy writes.

- **Principals and identity groups** include kind, status, role,
  self-service, issuance contexts, access-key types, auto-enrollment,
  local membership, configured service overrides and service managers.
  Creation initially produces active accounts. Inspect new accounts for
  generated identity tokens. Disable stale authentication before use.
  New identity mappings, directory evidence, automatic reactivation and
  conflicting sign-in or binding records need separate resolution. A
  missing Microsoft login link stays absent. Review the person by ID,
  restore the link separately and check first-login auto-enrollment before
  enabling sign-in. A stale link on the copy blocks approval. The tool
  refuses external group mappings. It never converts directory membership
  into permanent local membership. On a disabled account that the directory
  could reactivate, it reapplies the local disable and verifies the result.
  Before removing a limit override or creating a principal it checks that
  required service defaults are observable and match on the copy.
- **Rights** match by principal, right, service, credential name and absolute
  expiry. Revoke by ID, exclude expired and revoked history and allow new
  IDs. Missing rights and manager assignments for disabled owners are
  reported as dormant exclusions. Review these before any reactivation.
- **Resources and resource groups** preserve typed selectors, enabled
  state, contexts and both included and excluded IDs. A disabled exclusion
  can still deny access. Selector collisions, incompatible service catalogs,
  unprepared private attributes and token references can block recovery.
  **Grants** retain IDs, relative order, subjects, actions, contexts,
  resource selections, priority, credential mode and status. Deleted grants
  are terminal. A tombstone absent from the backup remains absent. Missing
  authoritative history or a conflicting version requires investigation.
  Profile text, grant descriptions, browser links, historical metadata and
  numeric sequence values are outside the reconstruction.
- **Verification** compares the reconciled fields and both read-only and
  full agent-token previews for every active principal in all configured
  contexts. A preview digest represents the returned policy clauses. Empty
  access is significant. Disabled principals are checked by status because
  the preview can still show their underlying grants. Complex unverified
  projections block. Previews cannot test actual login, a real token's
  caveats, provider permissions, runtime visibility or upstream effects.
  Independently exercise representative expected allows and denials on
  isolated fixtures, including exclusions and previously revoked paths.

### Mandatory manual recovery before any traffic

- Reconcile all writes since capture. Verify exact provider destinations,
  policy defaults, imported definitions and guarded paths, execution
  contexts, static configuration, dormant limits and role assignments.
  Imported services must match, including any retained document checksum.
  For each gateway, separately verify guards for removed and unaccepted
  paths. Management reads cannot reveal all retained guards. Preserve
  audit history separately and investigate uncertain upstream work.
- Review the target-only manual inventory. Token and credential identifiers
  are metadata for disposal. No token scopes, passwords or credential values
  are copied. OAuth entries show registration, disconnect availability
  and remote revocation status. Review pending cleanup for every registration.
  Revoke restored Broker tokens including paused tokens and browser sessions.
  Rotate the Broker token hash key as part of a coordinated reissue. Review
  application access, application grants and refresh families separately.
  The admin token list omits application tokens. Revoke access keys including
  forwarded keys, check usernames, and remove or rotate identity tokens.
  Recheck pause gates, enabled and read-only settings and trusted username
  bindings. The tool only tightens supported identity controls. It removes identity-token
  inventory when absent at the source. For new accounts it checks the initial
  revision immediately after creation before tightening settings.
- Reset local passwords and recovery access. Revalidate login methods,
  pending enrollments, Microsoft subjects, directory disable state, mappings,
  renewal material and enrollment history with the identity owner. Never
  replay saved proofs, membership evidence, cookies or one-time codes.
- Revoke or rotate personal, shared, lookup, imported and static credentials.
  Re-enter secrets and private resource attributes from trusted sources.
  Equal names or revisions cannot prove equal secret values. Review OAuth
  connections, pending consents, cleanup queues and remote revocation outcomes
  before permitting egress. Arrange fresh owner consent and reconnect.
- Stop the former deployment and inhibit restarts. Retire recovery tokens.
  Require independent operator sign-off on all manual items and isolation
  changes. If any result is unverifiable, keep the copy offline.

Run the focused tests here with `python3 -B -m unittest -v`.
See [managed backup and recovery](../../docs/database.md#backup-and-recovery)
and [management contracts](../../docs/http-api.md#admin-policy-management).
