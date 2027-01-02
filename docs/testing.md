# Testing Guide

This document is the canonical testing guide for Agent Access Broker. CLI command
syntax is documented in `docs/cli.md`; provider behavior is documented in
`docs/providers.md` and the linked provider-specific references.

## Local PostgreSQL fixtures

For managed-store tests, install PostgreSQL 16 or later with its server
tools and OpenSSL. Run as an ordinary user with a writable temporary
directory and loopback networking. The Rust fixtures look for `initdb`,
`pg_ctl` and `postgres` on `PATH` or in `AGENT_ACCESS_TEST_PG_BIN`. Set
that variable to the absolute directory containing all three tools.
If they are already on `PATH`, this checks the version and exercises a
private server through the real schema checks.

```bash
export AGENT_ACCESS_TEST_PG_BIN="$(dirname "$(command -v postgres)")"
"$AGENT_ACCESS_TEST_PG_BIN/postgres" --version
cargo test --locked -p agent-access-core --lib postgresql::schema::tests::fresh_store_is_explicit_once_and_refuses_a_live_migration -- --exact
```

For [request snapshots](availability.md#request-snapshots), exercise both
the live and preloaded paths against private databases. The worker tests
hold a commit in PostgreSQL, cancel the calling future and verify that
only an ordered receipt check permits a new publication. Receipt tests
drop the encrypted commit reply, exercise rollback and replacement of the
receipt, and check recovery across reload and takeover. Dispatch tests
hold the live lookup tables while making requests. Other tests disconnect
the private PostgreSQL server after publishing a snapshot. They exercise
Microsoft group evidence, native lookups and invocation, delegated access,
imported HTTP operations and credential changes. The corresponding live
controls still require PostgreSQL.

```bash
cargo test --locked -p agent-access-core --lib request_snapshot
cargo test --locked -p agent-access-core --lib managed_store::query::receipt_tests
cargo test --locked -p agent-access-core --lib dispatch_tests
cargo test --locked -p agent-access-core --lib native_snapshot_tests
cargo test --locked -p agent-access-broker-host --lib snapshot
cargo test --locked -p agent-access-core --lib postgresql::schema::tests
```

If available, `pg_config --bindir` can help locate the directory.
A client-only installation can have `pg_config` without the server
executables. Each managed fixture owns its temporary server and
credentials. No installed service, persistent database or login is needed.

### Optional transaction pool tests

With PgBouncer 1.25.1 on `PATH` or `AGENT_ACCESS_TEST_PGBOUNCER_BIN` set to
its executable, run the five private transaction pool tests after the workspace
suite. Use the same target and profile as the suite to reuse its library builds.

```bash
cargo test --locked --workspace --lib postgresql::driver::tests::pgbouncer:: -- --ignored --test-threads=1
```

Check that the core library reports five passes. Other libraries report zero
matching tests. The fixtures start their own pooler and database.

### Portal and other PostgreSQL fixtures

The real-Broker portal specs, listener TLS smoke and local demo launchers
use Python 3 and [the PostgreSQL helper](../scripts/local_postgresql.py).
It also checks `pg_config --bindir` when the tools are missing from `PATH`.
Install the `libpq` client library for the portal lookup fault, demo audit
seeder and release preflight. The fixtures generate a trust root, TLS
certificate, SCRAM password and deployment UUID. The harness runs
`store init` with the listener settings used by `serve`, then waits for
`/v1/readyz`. Mocked API specs can use their static asset servers. Local
SQLite audit and SQLite import tests still use isolated files.

Core `postgresql::schema::tests` covers explicit initialization, schema and
ledger drift, constraints, integrity and restricted runtime permissions.
`postgresql::import::tests` exercises a stopped SQLite source, including
rejection of unsupported ledgers, uncheckpointed WAL and broken links.
It verifies that partially imported targets stay ineligible to serve.
For operator rehearsals use the [database command guide](postgresql-commands.md).

## Test Taxonomy

The repository uses seven test categories:

- Deterministic local tests run with nextest and a separate Cargo doctest pass,
  or with ordinary `cargo test`, and require no live upstream credentials.
- The Unix process-signal smoke is deterministic and local but explicitly
  `#[ignore]`-gated because it sends real signals to isolated child processes.
  It is required separately on Unix and not applicable on non-Unix platforms.
- The native listener TLS smoke starts a separately built production Broker
  executable on isolated loopback ports. It requires Node.js and the
  [PostgreSQL fixtures](#local-postgresql-fixtures) on Unix,
  uses synthetic certificates, and does not obtain protocol features from Cargo
  test dependencies.
- The portal Playwright e2e harness is deterministic and local, but it runs
  separately from Cargo. It combines real-service integration fixtures with
  mocked API contracts for UI behavior. Real-service fixtures start a Broker
  with a temporary managed store and drive desktop Chromium through the
  same-origin portal. The `chromium-phone` project runs the `*.phone.ts`
  specs with touch and mobile emulation. `tests/phone-layout.phone.ts` uses
  mocked API contracts at 360, 412 and 480px portrait and 915x412 landscape.
  It checks that the bar's controls are on screen and on top, every section
  of both spaces and Sign out are reachable, row drawers open (covering the
  screen below 900px) and close, tables and settings rows fit or scroll in
  their own wrapper, the Bastion brand mark and SVG favicon render, and
  `CloseWatcher` dismisses open overlays one layer at a time without leaving
  the page. Select it with
  `npm --prefix apps/portal run test:e2e -- --project chromium-phone`.
  The harness builds the React app and both Rust binaries locally by
  default. `BUILD_SERVICE_ENABLED=true` selects the optional build service
  for those binaries. Setting both
  `AAB_BROKER_BIN` and `AAB_CLI_BIN` to freshly built executables from the
  selected revision skips Cargo; one override builds the remaining executable.
  The independent OAuth fixture is skipped without `OAUTH_STUB_REPO`.
  The main journeys fail on
  any Content Security Policy violation or uncaught page error, one test checks
  that every page and top-bar control fits a 1024px window, and the specs
  select by role and accessible name rather than CSS classes.
- The Android client Gradle checks under `apps/android` require JDK 17+ and
  Android SDK 36 (separate from Cargo and Node). Run
  `./gradlew :app:lintDebug :app:testDebugUnitTest :app:assembleDebugAndroidTest :app:assembleDebug`
  from `apps/android` for lint, JVM unit tests (`ConnectionSettingsTest`), and
  APK + instrumentation compilation. With a connected device or emulator, run
  `./gradlew :app:connectedDebugAndroidTest` to exercise `ConnectionRoutingTest`
  against live WebView and SOCKS5 loopback fixtures. See
  [apps/android/README.md](../apps/android/README.md).
- Live smoke tests are `#[ignore]`-gated integration tests that drive the real
  `agent-access` binary against a live broker and real upstream services.
- Conformance smoke tests are `#[ignore]`-gated, manifest-driven live tests that
  collect focused evidence about provider compatibility.

Live tests can be read-only or mutating. Mutating tests create comments, pages,
attachments, updates, webhook deliveries, reviews or commits in the configured
Jira, Confluence or GitLab tenant. Always run live tests with an exact test-name
filter.

Do not run a live-smoke binary broadly with `-- --ignored`. For example,
`cargo test -p agent-access --test real_confluence_smoke -- --ignored` runs both
the read smoke and the mutating write/download/verify smoke in that binary.

## Local Deterministic Suite

Jira workflow-transition tests use the production HTTP backend against a local
synthetic Jira server to check credential selection, immutable issue identity,
status/destination guards, bounded field discovery, exact transition POSTs,
private rejection messages and uncertain-write/readback receipts. The CLI smoke
runs a real isolated Broker with a recording backend across typed commands,
invoke, send, direct HTTP and both MCP transports, checking independent action
grants, project denial and service/personal credentials. These tests do not
contact a live Jira tenant or validate a particular production workflow.

Jira worklog tests exercise the production HTTP backend with synthetic
responses. Run `cargo test --locked -p agent-access-jira worklog` and
`cargo test --locked -p agent-access --test jira_smoke worklogs::`. Check
moved issues, page boundaries, note limits, companion permissions, sensitive
delivery and audit omissions. For separately authorized Cloud qualification,
use a disposable project, visible and restricted entries, and two accounts.
Verify offset, width and total on empty, short, filtered and past-end pages.
Check that counts do not reveal hidden entries and verify time boundaries,
role and group identifiers, optional timestamps and granular OAuth scopes
before relying on a tenant's results.

Use synthetic mutation tests for identity drift, stale edits, permission
failures, exact payloads, delegated recovery, timeout stages and receipts.
For authorized live qualification, verify own versus all permissions,
default audience, role and group round trips, note preservation on a
duration-only edit, time precision and both estimate modes on all three
writes. Reconcile any uncertain result before continuing.

Worklog search fixtures check the separate grammar and grant, project
exclusions, returned keys, token binding and value-free diagnostics. Verify
query indexing and date interpretation separately on an authorized tenant.

Jira watcher provider tests cover issue identity, project checks before
each write, deadline handling and per-account receipts. The `jira_smoke`
watcher and comment-body tests share the local Atlassian gateway fixture in
`jira_smoke/gateway.rs`. The watcher smoke drives an isolated Broker through
typed CLI, HTTP, JSON send and MCP to check grants, partial results, a move
out of the granted project, and preservation of the provider result during
an audit outage. It runs a ten-account batch at 750 ms per Jira request through both
typed CLI and stdio MCP under the default 30-second client timeout. The
host OAuth fixture exercises a missing candidate-search scope and recovery
for a concurrent Jira read. Run these tests from the repository root.

```bash
cargo test --locked -p agent-access-jira --lib watcher
cargo test --locked -p agent-access-broker-host --lib watcher_search_missing_scope
cargo test --locked -p agent-access --test jira_smoke watchers::
```

Jira `issue.update` tests use a local HTTP fixture for the production provider
to check the custom-field policy, explicit clears, JSON value preservation,
content limits, immutable issue guards, one PUT for a multi-field edit, credential
selection, and mutation receipts. The `jira_smoke::update_fields` tests drive an
isolated Broker with the real CLI to check the project-scoped update grant,
catalog, OpenAPI and send projections, typed and generic invocations, HTTP and
stdio MCP, omission and size denial, and value-free audit. Jira create and
update smokes also check the response to a denied field under the default-allow
policy. These tests use synthetic Jira responses.

Username and access-key tests run against the managed store alone
(`managed_store::account_usernames::tests`, `managed_store::access_keys::tests`).
They cover names derived at account creation, preserved through email edits
and mode switches, or set and removed manually. Local or Microsoft sign-in
can assign a missing name in `from_email` mode
(`managed_store::tests::microsoft_sign_in_names_a_person_at_creation_and_whenever_they_hold_no_name`).
Tests cover bounded batches even when nobody can be named, the first holder
keeping a name under concurrent creation across two connections, collisions
between a person's name and a service-account ID in either order, reserved
and listed names, confirmation of one account, and incarnation changes. Token
tests cover the secret's shape and stored hash, portal and administrator
mints with every refusal, listing and revocation, the active and inactive
resolution answers, access key type lifetime and eligibility under changed
configuration, the five-minute last-used interval with a refused write, and
that no broker-token path accepts an access key, including planted matching
hashes in live Broker/browser rows and in the static identity map
(`runtime::access_keys::tests`). Key list tests traverse tied timestamps and
empty filtered pages, and check bounded work against a large expired history.
Concurrent portal/administrator mints share the 100-live-key account cap,
revocation releases a slot, and expired history does not consume it. They also cover a person's paused identity access, both
reservation lists against service accounts, and refusal of the access-key
prefix by the identity-token inventory, static principal tokens and trusted
caller credentials. Times are passed to the resolution under test; nothing
sleeps. Host `tests::account_usernames` drives the
production router and checks the audit facts of a name derived at principal
creation, by an email change and at a local sign-in, that a sign-in whose
waiter is cancelled at a barrier before its store completion still commits
and audits, and that a sign-in held across a reload is refused instead of
deriving under the retired settings. `tests::microsoft_oidc::enrollment` checks the same audit fact and
cancellation for Microsoft sign-in. Host `tests::access_key_resolve` drives
`POST /v1/access-keys/resolve` through the production router using this
repository's [resolution conformance examples](../tests/fixtures/access-key-resolution/).
A resolving service can run its parser against the same answer fixtures using
[`index.json`](../tests/fixtures/access-key-resolution/index.json), which lists
valid requests and requests expected to return 400, the endpoint's inactive
answer forms, and expected caller outcomes for the answer fixtures.
The host tests check that each indexed 400 case receives that status and that
each 200 answer satisfies the form for its credential kind: active, bare
inactive, or stored inactive with owner and reason (and `keyId` only for access
keys). Identity-token requests
use fingerprints, require their own capability and share account-standing
checks. Cases cover both/neither request members, capability refusals in both
directions, and stored inactive tokens staying outside the unknown-value rate. It also covers a
caller without the capability, the refused headers, inactive state reasons,
the route's own pool and per-caller rate beside saturated shared capacity
and a small sign-in budget, a stalled and an oversized body, and a
failing audit store, which changes no resolution answer. The rate cases spend a
caller's rate with keys no store holds and show, across three rate windows,
that stored keys in every state are still answered many times over, that
unknown keys, malformed requests, invalid request IDs and failed lookups
share the rate, and that a request refused by the rate or turned away by
the pool leaves no audit record. Further cases hold a lookup at a barrier
inside its blocking task, cancel its request and check that the pool's slot
stays taken until the lookup returns and that an unknown key is counted by
the lookup itself; stall one caller's request bodies up to its share of the
pool and show that its next request is turned away unread and unaudited
while a second resolving caller is served, and that a peer address without
a credential has the same share; abandon a request while its body is being
read and show that it spent one of the caller's rate, while a body read to
its end or its deadline is counted once; refuse callers with no credential, an unknown credential and
no capability while the shared pool is full, and show that their refusals are
bounded by the route's own windows at the unauthenticated number and leave
the sign-in budget unspent;
refuse a forbidden header only inside the pool and the caller's rate; refuse
every body that is not an object with exactly one `key` or
`identityTokenFingerprint` member, an array included,
without a lookup; and
answer 503 with no part of an answer that exceeds a
lowered size limit. Active and inactive answers, unknown keys, malformed
requests, caller refusals, limits and failed lookups leave no audit records.
A trigger that rejects every audit insert proves that active, stored-key
inactive and unknown-key answers, malformed input and caller refusals do not
depend on audit availability. A store test checks that a key no store holds is one
search of the hash's index and changes nothing. `tests::the_largest_resolution_answer_the_limits_admit_fits`
in core checks, against an answer written out independently, that the
largest answer the limits admit is inside the limit and both permitted
null-expiry forms are smaller, so no configuration needs refusing for answer
size.

Access key types are covered in core by
`managed_store::access_key_types::tests`: each access key type decided alone
by the account's deny, the account's allow, or an active group held by local
membership; disabled groups and Microsoft group evidence contributing
nothing; the complete-object and configured-access-key-type rules; and startup
refusing a saved reference to an access key type that is not configured. Host `tests::access_key_types` drives the production router:
the access PATCH and group create and update, the configured and resolved
values on principal detail and every group route (checked against the
catalog's group schema), refused shapes writing nothing, the audit record of
every change, a token that stops resolving when its owner's access is
withdrawn and resumes when it is restored, a reload refused while a saved
setting names a removed access key type, and a write admitted before a reload
refused instead of saving a reference to a retired access key type. CLI unit
tests (`access_key_types_tests`) check the flags and the complete
payloads.

Objects are read from maps only. Core `object_only::tests` shows a derived
struct reading a positional sequence and the same struct refusing it at the
root, as a member, as an element and as a TOML table, with its own member
rules unchanged. `tests::access_key_type_and_account_username_tables_are_never_read_from_arrays`
covers the two configuration tables, the access tests cover both settings
from text and from a value tree, and host
`tests::access_key_types::a_positional_array_is_never_read_as_a_setting_or_as_the_body_that_carries_it`
sends the positional forms, nested and at the root, to the principal access
PATCH and to group create and update and checks that nothing changed. The
resolution request has its own cases in `tests::access_key_resolve`.
Host `tests::object_bodies` sends the positional form of its body to every
other management route and to sign-in and password change, at the root and
for token restrictions and resource selections, and checks that each is
refused with the route's usual invalid-body answer and changes nothing; it
also refuses a positional audit list cursor and positional cursor filters.
`tests::access_key_types_and_account_usernames_validate_their_settings_and_prerequisites`
and `tests::access_key_resolution_capability_and_limits_validate` check that an
access key type, a username setting and the resolution capability are each
refused under TOML identity authority with the message that says why.

The management routes for usernames and access keys are covered by host
`tests::access_key_management`, through the production router, with every
successful result checked against the result schema the catalog publishes
for its operation. The cases cover an administrator viewing a person's
name, setting its mode, setting it by hand and taking it away, with each
typed refusal and audit target; a profile change preserving an assignment and its keys, including a conflicting email candidate; the
fill after a reload naming existing accounts two at a time through its
audit records, a failed fill audited without stopping the Broker, and a
removed domain taking no name away; confirmation of one account; a person's
own tokens from a browser session (options, the
CSRF header, a bearer token refused, each mint refusal, listing status,
revocation, access withdrawn and restored, and a rename that ends tokens);
a request for the mode a person already follows after their domain is
delisted, which keeps the name, its incarnation and the person's token; the
fill resuming after an imported service change publishes between two of its
batches; a mode given as an object or anything but one of the two strings,
refused with nothing changed;
an administrator issuing for a service account only where its access allows,
and listing and revoking any token; an administrator issuing for a person a
type people cannot create themselves, with the administrator as audit actor
and the person as owner, the token in the person's own list and revoked by
them, each refusal, and the three facts a person's options carry. Check that
a mint returns one usable key when its record cannot be written. A cancelled
mint still commits and submits its outcome. Shutdown waits for the mutation
owners, including a cancelled name change, before the bounded writer drain.
The tests also check a mint held across a reload and refused, what the
catalog lists for an administrator, an auditor and a person, with the
personal routes offered only while an access key type is configured; and every
route that reads a body refusing the positional array form without changing
anything. A Broker secret sent as the principal, group or token ID of every
other management route that takes one is refused, leaves every token as it
was, and appears in no response, audit record or log event, also beside a
principal and a group with other IDs in that namespace. Such a principal and
group, written to the store directly, are inspected, updated, joined and left,
and their access keys listed page by page, under their IDs; under TOML
identity authority a configured group with such an ID is read, and so is a
stored one on its binding routes; and a failed lookup refuses an existing one
without recording it. In core,
`managed_store::account_usernames::tests` covers the fill and its per-request
limit, `managed_store::access_keys::tests` the token listing and a
person's options, and
`managed_store::tests::directory_evidence_membership_is_neither_returned_nor_counted_for_access_key_types`
that a group held only by Microsoft group evidence is neither returned by a
resolution nor counted for access. `crates/agent-access/tests/access_key_admin.rs`
runs the real `agent-access` binary against an isolated Broker: existing
accounts named after startup, confirmation, a name set by hand and taken
away, the two modes, a stable assignment after an email change, the access flags, a
service account's token from issue through resolution to revocation, and a
token issued for a person.

Further access key and username cases: in core,
`managed_store::account_usernames::tests::two_connections_racing_for_one_name_give_it_to_exactly_one_holder`
runs concurrent transactions against the same PostgreSQL deployment,
people against people and a person against a service
account's ID, at creation and by hand;
`managed_store::access_keys::tests` covers each type a listed key carries
and whether the key still holds it, the account-level problem that is the
status of every key of an account, a person's own request being refused
alike for an unconfigured type and for one they may not hold, the session
conditions of a portal mint, a key of the application origin, the cost of a key no
store holds, and that neither way of issuing gives a key to an account
whose keys could not resolve, for each such state of a person and of a
service account, with the code the account's keys list and before any
type is judged; and `runtime::tests::access_key_credential_tests` covers the
refusal, at startup and at reload, of a configuration without a type that
saved settings name. Host `tests::access_key_management` adds the email
edits that keep or end a person's keys, the mode switch and the reuse of a
released username; that a mint's advertised sensitive pointer is where its
response carries the key; both issue routes refusing an account whose keys
could not resolve, with the code principal detail and the person's options
report, while the keys already held stay as they are; and the shutdown
drain of a cancelled access key type change. Username-fill shutdown tests stop
between batches and check the committed batch's record after drain. Resolution
failure telemetry asserts the store cause and absence of key material. Host `tests::access_key_types` starts a stopped Broker on a
configuration without a type that settings name, through the production
startup. Host `tests::access_key_resolve` also resolves an administrator's
key for a person as the shared administrator-user answer, refuses every
configured identity carrier and every method but `POST`, and judges an
invalid request ID inside the route's admission.

The portal's `unit/access-keys.test.ts` covers when a person sees access
keys, how listed keys, the issue form, usernames and access key type
settings are presented from the server's members; `unit/access-key-pages.test.ts`
covers single-page API queries and opaque cursors. Browser cases cover next,
previous and first pages, page-local filters, empty-page continuation and retry
recovery. Unit tests also cover unavailable-type lifetime hints, navigation
and routes.
`tests/access-keys.spec.ts` drives the pages against mocked Broker
contracts: a person's keys, failing closed when what decides issuing cannot
be read, issuing for oneself, an administrator's Keys tab, each reason the
account detail gives why no key of an account can work, one account seen
from both sides, usernames and the type settings; configured lifetime
intersections and preselection, preserving a valid manual choice, blocking
issuance without a common option, Never labels, expiry sorting in both
directions with two Never keys, hints for unavailable selected types, and
refreshed lifetime refusals preserving a still-offered choice or clearing the
error when preselection replaces it. `unit/table-sort.test.ts` checks total
numeric comparisons for unbounded values and places missing values last. `tests/access-keys-live.spec.ts`
starts a real Broker: a person issues, lists and revokes a key, an
administrator's per-type setting changes what the person may issue, an
administrator issues for a person and for a service account, an email
change reports what happened to the username and the keys, and an account
without a username shows that reason until a name is set. Personal and
administrator forms also issue non-expiring keys that the real Broker lists
as active with null expiry.

OpenAPI anonymous-import tests exercise both Swagger and OpenAPI through real
Broker/CLI, HTTP MCP and stdio MCP fixtures: credential-free setup, grant denials,
service-only execution, source-security quarantine and offline restart. Adapter
tests cover security inheritance, malformed declarations, declared credential
parameters, independent private-document authentication and no authenticated
fallback. The portal's `imports-openapi-anonymous-live.spec.ts` uses a real Broker
and upstream recorder to verify onboarding and a query-parameter invocation with
no upstream Authorization header.

Security regressions cover pre-body concurrency/source admission, independent
control-plane/metadata caps, anonymous and verified-principal body isolation,
probe availability, idle
and total receive deadlines, supported large GitLab inline HTTP/CLI inputs, and a Linux subprocess
with a 512 MiB address-space limit measuring bounded body-buffer memory. Password
fixtures pause real/dummy verification while resolving an existing token, race
resets/disables, preserve administrative hashing under login load, and verify
hash admission survives reload. CLI redirect tests
use two origins for JSON, upload, and download requests. Gateway caching tests
combine a real TLS upstream and two Broker tokens with an RFC-aware cache-storage
fixture. Management tests assert no-store on each token issuance route and
exercise a real managed-store failure without exposing its diagnostic in HTTP output.
Snapshot tests confirm prepared operations may finish after revocation while
fresh requests fail; delegated OAuth/private-resource fences retain separate
coverage.

Rate-wait scheduler tests (`ingress::invocation_limits::scheduler::tests`) use a
controlled clock to cover FIFO forecasts, actual admission charges, cancellation,
deadlines, managed-limit changes, and runtime publication. Host `tests::rate_wait`,
`tests::discovery_limits`, and `tests::mcp::rate_wait` exercise the production router
with local provider fixtures: queued REST requests do not read bodies, and pending
admission does not invoke providers; discovery remains available at invocation
capacity, exposes only the
caller's nonmutating snapshot, and fails closed on observation errors. Request
lifetime tests cover handler and streaming-response drops. Real local connections
verify HTTP/1 close detection and that resetting one HTTP/2 stream cancels only
its request. Host `tests::lingering_close` covers uploads and Git pushes
refused after admission: over real connections, a client that writes a
multi-MiB body first still reads the denial and reuses the connection, for a
push refused before its body is read, after its command prefix, or when
forwarding fails, and `tests::managed_identity` checks the same for a
read-only push. Local HTTPS origins answer a push before the whole pack has
arrived: after a refusal, the rest is discarded once the upstream request
lets go, without forwarding, the connection is reused and the permits are
released; an origin that refuses but keeps reading receives nothing after the
lingering deadline, when the permits are released; one whose client then
sends nothing more gives the body up at that deadline, ending the client's
connection, and graceful shutdown does not wait past it; and an origin that
answers 200 early receives the whole pack past that deadline. A remainder over
the lingering cap closes the connection, graceful shutdown waits for a
lingering body to finish and closes the connection in order, and forced
shutdown ends the lingering task before its timeout and releases its permits;
through the router, lingering bodies hold their global and per-principal slots
until they finish or time out, and rate-limited uploads and pushes still never
read their bodies. Unit tests fix the 8 MiB allowance, including the frame that
crosses it, and a body still held at an unsuccessful response: discarded once
handed over, stopped at the deadline that releases the permits so its holder's
read fails, waking a holder that waits for a frame, dropped unread when handed
over later, and releasing them at once when it ends; after a successful
response it stays with its holder. These tests do not use live upstream
services.
Core `runtime::input_explanation` tests cover the message for each JSON Schema
error kind, alternative forms, path rendering, the three-problem cap, the
provider-message fallback and secret-like values that must never appear.
`native_schemas_fit_the_diagnostic_profile` holds shipped native action
schemas (Jira, Confluence, GitLab, CloudBees CI, SonarQube Server, Gmail and Teams), including
representative optional-feature and content/search configurations, to the
diagnostic profile and budget. `native_schema_cases_cover_optional_actions_and_content_formats`
checks coverage of those configuration classes. `native_schemas_have_plain_roots`
rejects root combinators for every native provider and requires upload locators
in root properties. It also checks GitLab position and line-range objects and
Teams content for visible fields without object combinators. Teams extension
fields remain open across Microsoft payload variants. Native provider tests
preserve locator, content-format and null-handling behavior, including
Confluence's separate shape and content-preparation stages, GitLab's
configuration-dependent search routes, and CloudBees' categorized input errors.
`native_documentation_preserves_every_spec_and_tool_projection` reuses the same
configuration enumerator to compare provider documentation with capabilities,
catalog, OpenAPI and JSON-send projections. It checks the fixture's service
and catalog sizes against 16 MiB separately from the 64 MiB tool-projection
budget. It covers both MCP modes and views, including that documentation
growth leaves initial tool definitions unchanged. For every action/configuration it serializes
the actual SDK action-detail result, including `mcpTool`, structured content and
the escaped text copy, and requires it plus HTTP's framing reserve to fit the
minimum 64 KiB response setting. These are descriptor and projection tests;
they do not establish live provider access or runtime credential availability.
The CLI's `published_typed_commands_match_clap_paths_and_usage` test resolves
every native and OAuth fixture action's documented help path through the actual
Clap command tree and compares its published Usage template with Clap's output.
Optional action families are enabled. The CLI's `account_view` tests exercise
personal account reads against synthetic upstreams across CLI, HTTP and MCP
and check that shared grants are rejected.
Budget tests check that large inputs and
schemas with thousands of failing branches keep the provider's message
without being validated. Command-authority tests check that imported and
command-backed denials keep the adapter's message, including for schemas
crafted to make evaluation explode, without compiling them. A credential
discovery test checks that a native denial in scope resolution is explained
only when caller discovery lists the action: not under a token whose
resources miss every grant, nor once the winning grant's credential is
unusable. Host
`tests::input_explanations` drives the production Jira and Confluence providers
through HTTP and HTTP MCP to denials in scope resolution and invocation, before
any upstream request, and checks that responses, service logs and audit records
carry no supplied value and that a caller without a grant keeps the provider's
message. Host `tests::jira_plain_schemas`, `tests::confluence_plain_schemas`,
`tests::gitlab_plain_schemas` and `tests::cloudbees_plain_schemas` check
projections through stdio MCP, HTTP MCP, JSON send and OpenAPI, and confirm that
providers still refuse invalid relationships accepted by published schemas.

Confluence read tests use synthetic storage and ADF, with no tenant credentials.
Content tests cover migrated documents, visibility, table shapes, rendering
limits and strict storage inspection. Provider `tests::page_properties` and
`tests::mention_resolution` cover all eligible reads, native fidelity, body
limits, ordered batches and whole-result fallback. `backend::directory`
exercises the single bulk request, access checks and response limits.

The SDK and core containment tests use a synthetic service to check bindings,
same-mode permission proofs, missing lineage, preview and token restrictions.
Host `tests::confluence_page_mentions` and OAuth fixtures cover automatic
resolution, access denials, missing consent, discovery and final location
checks. CLI `confluence_smoke::page_properties` checks automatic lookup,
native storage and direct-call refusals. For an upgrade also rehearse
[policy loading and rollback](operator-guide.md#confluence-policy-preflight)
on an isolated restore.

The `confluence_smoke::plain_inputs` CLI fixture also drives real stdio MCP,
generic invocation and JSON send, including omitted inputs, locator alternatives,
nullable locators and local request files. The `gitlab_smoke::plain_inputs`
fixture covers the same interfaces with GitLab's strict null handling, generated
upload metadata, local secret injection and unchanged relationship denials after
policy. Its successful webhook calls use only the synthetic backend. Host GitLab
search tests preserve route and regex denials before any upstream request; the
existing search smoke covers successful requests against a local HTTP fixture.
The `cloudbees_smoke::plain_inputs` fixture checks stdio MCP, generic invocation
and JSON send with missing locators, build conflicts, log modes, cursor handling
and retained scalar constraints. Categorized result fields survive denials;
invalid relationships make no controller request. Successful URL-based log
reads use a local HTTP fixture. The `teams_smoke::plain_inputs` fixture checks
catalog, OpenAPI, send and both MCP projections against managed destinations. It
exercises format-specific denials and retained schema explanations over HTTP,
both MCP transports, invoke and send. Cross-variant MessageCard and Adaptive
Card extension values execute unchanged through the production parser and the
offline transport. Teams audit remains destination-only; no Microsoft endpoint
is contacted.
Core import-limit tests use a real temporary managed store to verify startup,
reload, unrelated catalog edits, managed-rate changes/removal, retained disabled
and retired imports, and rejection of unknown configured service names.

CLI `request_timeout_tests` use local HTTP fixtures to check configuration,
JSON/upload/header deadlines, download idle behavior, and timeout messages without
automatic retries. The `mcp_stdio` integration test's `rate_wait` module runs the
real CLI and both aggregate and scoped stdio subprocesses against an isolated
Broker with a synthetic provider. It checks live describe calls while invocation
capacity is full and mutation-uncertainty messages after short configured timeouts.

The SDK `gateway` tests exercise bounded prefix retention, wire-order replay,
complete-body proofs and rejection of invalid local protocol outcomes. Host
`handlers::gateway::contract_tests` use a separate HTTP protocol to check sanitized
classification, no-credential dispatch, malformed forwarding plans, response-header
selection and terminal auditing. Core registry tests check linked gateway selection
and reason ownership; the independent downstream consumer compiles an SDK-only
gateway and explicitly selects Git in its assembly.

Host `tests::openapi_gateway` drives real local Broker HTTP listeners and synthetic
upstreams through uploaded/remote discovery, acceptance, credentials and grants.
It covers both supported document dialects, raw JSON/form/binary transfers,
conditional/range/HEAD replies, encoded bytes, upstream authentication failures,
limits, no-replay failures and transfer ownership. It extracts the marked setup
guide document directly from `docs/http-gateway-setup.md` for import and native
client requests. These tests do not contact a live vendor or prove application-
specific client compatibility.

Response-media regressions cover concrete and wildcard declarations in both
dialects, preserved binary bytes and `Content-Type`, and a changed declaration's
quarantine/reacceptance followed by configuration reload and Broker restart.
Compiler and restored-plan tests keep request-body wildcards unsupported and
preserve the historical V1 plan/hash fixtures.

The same suite checks retained route guards, quarantine, binding reloads,
unsupported verification, trusted identity/context, and audit/event/span privacy.
Deterministic barriers exercise publication, personal credential replacement and
identity revocation before forwarding, queued cancellation and original-snapshot
completion after forwarding starts. Generated gateways require final current-
authority checks before sending; ordinary invocation snapshot behavior above is
unchanged. Separate response and cleanup deadlines verify early responses without
releasing retained upload/disposal ownership prematurely.

Portal `imports-gateway-live.spec.ts` drives a real Broker through approved binding
selection, uploaded-source review, shared Basic credential setup and the grant
editor. It issues a Broker token through the management API and sends native HTTP
to the dedicated gateway listener, checking credential separation and denial of
an unaccepted literal route that shadows a template. Other gateway UI tests use
mocked API contracts to cover editor states and errors.

The `git_http_gateway` integration test requires Git, including `git http-backend`,
and `ssh-keygen` for its isolated signed-tag fixture.
It drives real protocol-v2 clone, fetch, and push commands through an in-process
Broker gateway to a disposable Git repository behind a local TLS origin. Both
repository URL forms, with and without `.git`, must reach canonical `.git`
upstream paths. Small pushes send one receive-pack POST; a push larger than
Git's default `http.postBuffer` must forward Git's flush-only probe POST and
then the streamed pack. It also checks upstream credential selection, repository
denial before forwarding, and disabled redirect following. Tag cases cover
separate repository-scoped push/tag grants, explicit push-only/tag-only/both-action
and follow-grants tokens, lightweight, annotated, blob-target and SSH-signed tags,
many tags with a branch in one counted POST, and native no-op pushes. Refused
replacement, deletion, deny-pattern and mixed-repository cases assert Git exit
status and unchanged origin refs. Signatures are opaque to Broker; the fixture
does not test signature verification. Git configuration, tokens,
repositories, and certificate trust are isolated from the user's environment.
The workspace suite includes this test in the Broker assembly. A Host-only
test run omits it. To run it separately, use
`cargo test --locked -p agent-access-broker --test git_http_gateway`.
This command builds the Broker executable with test support. Run
`cargo build --locked -p agent-access-broker` before using that executable
as a normal development build.

The ignored `git_http_gateway_child`
test is invoked by the parent with isolated proxy settings, as with the outbound
TLS child fixture below. This fixture uses real Git smart HTTP, not a live GitLab
deployment or an external ingress proxy.

Local action-output coverage checks JSON/multipart send-schema eligibility and
destination dependencies, CLI body-format versus destination flags, saved JSON,
private atomic replacement, compact receipts, and local stdio MCP output. Reads,
writes, and uploads can save supported responses; HTTP MCP rejects local paths
and raw downloads retain their transfer contract. A forced local save failure
after a successful mutation must report separate operation/output outcomes with
exactly one invocation and no response-payload retention. Denied or malformed
responses preserve the destination, while failures after replacement report that
it already changed. Invalid destinations must cause zero invocations, abandoned
reservations must be removed, and `applied_unverified` outcomes must retain their
status through successful and failed response/metadata saves. Tests use local
stubbed brokers/providers.

Grant UI tests cover conservative read-only classification, searchable two-column
selection, independent All/None controls, preservation of hidden selections,
explicit saved actions, and derived Write-capable indicators. Browser coverage
exercises distinct accessible bulk-action names, keyboard access, and the
desktop layout.

Command-palette unit tests cover word matching, relevance order, explicit safe
metadata fields, and role-specific destinations. Mocked browser contracts cover
resource/user groups, nested navigation, service actions, imports, personal
credentials, audit-search links, keyboard expansion, loading, and retry. A
real-broker browser regression creates a resource group, searches its name and
member selector, and opens its persisted details.

The portal's `portal.spec.ts` and `token-page.spec.ts` cover explicit
supplemental permission selection, independent action controls, a
permission-only selection and a read-only token combining the permission
with a read. The picker presents one choice across page and blog scopes.

Portal unit and mocked browser tests preserve supplemental Git action metadata,
tag-only staged token selections and editable resource restrictions when compound
coverage is unknown. My Access reads the effective preview separately from token
choices, hides proven empty tag reach and retains `too_complex` entries alongside
other actions. The audit drawer tests show supplemental winning-grant/mode evidence
beside the primary grant. These mocked contracts do not validate Git transport.

Audit filter tests cover raw service filtering, canonical broker suggestions on
empty history, visibility tiers, editable prefixes, and dropdown alignment in
both themes and viewport sizes. Cookie tests distinguish absent or invalid
broker sessions while allowing unrelated malformed cookies.

`apps/portal/tests/credentials.spec.ts` covers the Credentials list with mocked
responses: one row per credential connection naming its entitled services and
counting the others, verification through a Git gateway service with a
repository, one row per OAuth registration whose disconnect confirmation names
the affected services and whose status shows a failed or unconfirmed remote
revocation beside the connection status, an administered user's OAuth status
and connected account with administrator disconnect and auditor read-only
access, unavailable OAuth state, and deletion of a retained stored credential
by ID. The host's OAuth administration tests cover role and CSRF admission,
target isolation, disabled self-service, retained connection cleanup and
administrator/target audit attribution. It also covers
token types: a connection accepting one type keeps its plain form; one accepting
several asks for a **Token type** with none preselected, marks the select invalid
when left empty, shows the chosen type's fields, and sends the chosen `profile`;
a replacement starts on the stored type and may change it; labels name stored
and retained types; and an administrator chooses a service account's type. The
unit suite (`unit/credential-token-types.test.ts`) checks the same form states
and labels. The real-broker `portal.spec.ts` and `my-access-metadata.spec.ts`
store, verify and delete connection tokens for a user and for an administered
principal. The real-broker `credential-token-types.spec.ts` gives a Git gateway
connection two token types: a user saves one, replaces it with the other, sees
it become a **Not used** row when a reload stops accepting its type and active
again when the type is accepted again, and an administrator saves a service
account's token of a chosen type.

To exercise the SonarQube personal credential journey, run
`npm --prefix apps/portal run test:e2e -- sonarqube-credentials-live.spec.ts`.
The scenario runs a real Broker and portal with a synthetic SonarQube endpoint.
It signs in as the owner, saves a **SonarQube User token**, uses
**Verify project access** on a granted private project, and invokes
`project.view` with the owner's agent token.

The CloudBees CI cases in `apps/portal/tests/credentials.spec.ts` use mocked
Broker responses to exercise the server-provided controller choices, exact
job path submission, and credential status for owner and administrator flows.

`apps/portal/tests/resource-audit.spec.ts` uses a real temporary Broker and
SQLite audit store, with no mocked API responses or seeded audit rows. Its
resource/group journey creates a named repository, includes it in a group, and
renames it. Assertions cover correlated preflight/success records, recorded
names and exact membership changes, search by the historical name, links to
current details, and back navigation preserving audit filters. Duplicate
creation must identify the existing resource, offer its detail link, create no
second entry, and emit no success record.

The core `outbound_tls` integration test uses private test CAs and loopback TLS
servers to check system, custom, and combined trust, hostname verification,
CloudBees downloads, and trust changes across reloads. Its parent test re-executes
the test binary with isolated `SSL_CERT_FILE`/`SSL_CERT_DIR` settings and proxy
variables removed, so it does not depend on the host trust store or change the
environment of concurrent tests. The ignored `outbound_tls_child` test is only
intended to run through that parent; do not invoke it with `--include-ignored`.
Run the harness with `cargo test -p agent-access-core --test outbound_tls`.

Provider and Broker unit tests share the `test-support` feature of
`agent-access-provider`. Its `TestHost` lends a provider build context with a
deterministic, offline upstream client factory: clients trust only a disposable
test CA embedded in that package, never read proxy environment variables, use a
configured service proxy only when it has no credential references, and record
each requested label, base URL, profile and route in `built_clients()`. Core's
own network tests cover proxy precedence, credential resolution and the
literal-loopback caller categories against the real host factory.

Broker acceptance tests use the `test-support` feature of
`agent-access-broker-host`. Its `test_support::IsolatedBroker` starts an
assembly's composition and identity on one real configuration file, either a
TOML document written privately (`0600` in a `0700` fixture directory) or a
test-owned path, through the same startup as `serve`: configuration validation,
state locks, readiness, reload publication, and listener, HTTP MCP session,
operation, command-process and audit drain. Its
loopback listeners are bound to ephemeral ports when the fixture is created, so
a configuration can name their addresses, such as `[mcp] public_url`. It
installs no process signal handler or global log subscriber. The lifecycle's
tasks, reloads and connections report to the dispatcher of the task that
starts the broker; tasks that request handlers spawn themselves report to the
default dispatcher. `RunningBroker::reload` and `shutdown` stand in for SIGUSR2
and SIGTERM. As in the process, connections still open at the shutdown deadline
are cut off and HTTP MCP sessions a client left open are closed. `join` returns
a drain report (unfinished operations and command processes, a forced cut-off,
an audit drain failure) once every state lock is released, so a test can restart
on the same state. `ProviderFixture` is a fixture control, not an
embedding API: it supplies the provider of a selected native kind that the
configuration configures, built for each generation, while configuration
validation, admission and generation ownership still apply.
`RunningBroker::audit` and `managed_store` give read-only views of the
fixture's stores; the views keep the fixture directory and stay readable after
`join`. A response does not flush the audit writer. For eventual assertions,
wait with a bounded deadline for the specific operation, request ID and
expected phases, or inspect the store after a successful drain. Before a
negative assertion on sensitive fields, require the exercised request's records
with `AuditStoreView::require_request` or `require_action` (host unit tests use
`require_audit_request` and `require_audit_action`). This avoids a false pass
when nothing was recorded. `portal_service_catalog` exports the grant catalog that the portal
conformance fixture records. The feature adds construction and control APIs
only. Release builds must not enable it, and test binaries into which Cargo
unifies it keep production semantics.

Outside the host, tests start an in-process broker only through
`IsolatedBroker`; process-level tests, such as the assembly's `state_locks` and
`exit_status`, run the built executable. The host exports no router, reload
state or runtime state, and the `agent-access-broker` library exports only
`composition()` and `build_identity()`, which the CLI smokes and the assembly's
acceptance tests pass to `IsolatedBroker::new`. They compare a served status
with `BrokerApplication::status()` for the same composition and identity, and
CLI unit tests read route specifications and configured service descriptors
from the composition's read-only projection rather than rebuilding the backend
registry. Host unit tests under `crates/agent-access-broker-host/src/tests/`
run inside the crate and may also drive its internal routers and runtime
snapshots directly.

Tests that assert `tracing` events call
`install_trace_capture()`, which installs one capturing dispatcher as the test
binary's global default, then start a capture and run the observed work through
`TraceCapture::run` or `in_scope`. A capture records only the events inside its
span, including owned work carried by `InvocationScope` or another instrumented
future, so concurrent tests need no lock. Events on uninstrumented tasks,
blocking closures, or plain threads are not captured. A test binary that uses it
must not install another global subscriber.

Reload behavior fixtures use the production admission and shutdown budgets.
Runtime construction loads the host CA store and performs local filesystem work,
which can exceed a one-second deadline under parallel test load. Tests that
exercise timeout validation keep explicit timeout values.

Run these checks before submitting code changes with the pinned Rust/Cargo 1.99.1
toolchain in `rust-toolchain.toml`; the workspace crates declare
`rust-version = "1.99"`. The tested portal toolchain is Node.js 24.18.0
and npm 11.16.0; these pins record reproducible validation, not minimum supported
versions. Commands below run locally. An available configured
[build service](../AGENTS.md#build-service) can wrap the Cargo commands instead.

Set up the [local PostgreSQL fixtures](#local-postgresql-fixtures) before
running the Rust workspace or real-service browser suite.

Install the tested cargo-nextest version before running the Rust suite:

```bash
cargo install --locked --version 0.9.150 cargo-nextest
```

The minimum supported nextest version is 0.9.150. The repository's
[nextest configuration](../.config/nextest.toml) runs up to sixteen tests across
all test binaries, with no retries and no fail-fast. A test is reported as slow
after one minute and times out after five minutes; the tests' own assertions
about deadlines and shutdown still apply. Each test gets its own process;
fixtures retain private directories, ports, and subprocess cleanup.

The development profile optimizes `sha2` for measuring large debug executables
and `argon2`, `blake2` and `libsqlite3-sys` for logins and database operations.
The test profile inherits these settings, so Rust tests and the development
Broker used by browser tests share the optimizations. Password tests still
use the production Argon2id parameters of 64 MiB and three passes. SQLite
keeps its normal durability and actual-database schema and integrity checks,
and workspace crates retain debug assertions.

```bash
cargo fmt --check
python3 -B scripts/check-advisories.py
npm --prefix apps/portal audit --offline=false --package-lock-only --ignore-scripts \
  --include=dev --include=optional --include=peer --audit-level=low
cargo nextest run --locked --workspace
cargo test --locked --workspace --doc --no-fail-fast
cargo build --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo run --locked -p agent-access-broker -- --config agent-access-broker.sample.toml config validate
cargo run --locked -p agent-access-broker -- --config agent-access-broker.production.sample.toml config validate
cargo run --locked -p agent-access -- --config agent-access.sample.toml config validate
npm --prefix apps/portal ci
npm --prefix apps/portal run check:workbench
npm --prefix apps/portal run build
npm --prefix apps/portal run test:unit
npm --prefix apps/portal run test:e2e
node --test scripts/*.test.mjs
node scripts/check-crate-boundaries.mjs
node scripts/public-api.mjs check
python3 scripts/generate-rust-notices.test.py
python3 scripts/local-broker-process.test.py
python3 demo/seed-audit-showcase.test.py
python3 crates/agent-access/tests/fixtures/command-imports/ticketing.test.py
node scripts/check-doc-links.mjs
node scripts/check-changelog.mjs
```

Install the tested advisory tool with
`cargo install --locked --version 0.22.2 cargo-audit`. The audit refreshes the
RustSec advisory database, checks the committed lockfile including yanked
crates, and fails on warnings. It needs network access. Dated exceptions and
their review conditions live in [`.cargo/audit.toml`](../.cargo/audit.toml).
Use `python3 -B scripts/check-advisories.py` to enforce those review deadlines
before the audit, as described in [release readiness](release-readiness.md#qualify-the-candidate).
The separate npm audit checks the full portal lockfile, including build and
test tools. Review findings of low severity or higher before proceeding.
GitHub Actions runs both audits on pushes, pull requests and weekly.
[Release qualification](release-readiness.md#qualify-the-candidate) requires both.

Nextest does not run doctests, so the separate `cargo test --doc` command is
required. Plain Cargo remains supported and covers both test binaries and
doctests in one command:

```bash
cargo test --locked --workspace --no-fail-fast -- --test-threads=4
```

For a focused nextest run, use a package and test-name filter, for example
`cargo nextest run --locked -p agent-access --test gitlab_search_smoke`.
The separately required Unix signal parent fixture below remains a plain-Cargo
command. Do not include ignored tests broadly in either runner.

Every workspace crate declares one role in its manifest:

```toml
[package.metadata.agent-access]
role = "native"
```

The roles are `sdk` (`agent-access-provider`), `core`, `host`
(`agent-access-broker-host`), `assembly` (`agent-access-broker`), `cli`
(`agent-access`), `native` (backend and OAuth dialect crates, including
`agent-access-atlassian`, whose helpers Jira and Confluence also use),
`reference` (`agent-access-conformance`), `adapter` (the MCP and OpenAPI
import adapters), `gateway` (`agent-access-git-http`), and `helper`
(`agent-access-content`).
`node scripts/check-crate-boundaries.mjs` reads
`cargo metadata --locked --format-version 1 --all-features` and fails when a
workspace member has no known role or when a resolved dependency edge crosses
these boundaries:

- The SDK has no dependency of any kind on another workspace crate.
- Native, reference, and helper crates have no normal, build, or development
  dependency on core, host, assembly, CLI, adapter, or gateway crates.
- Gateway dependencies of every kind reach only SDK and helper crates.
  Adapters cannot depend on a gateway, including through development edges.
- Adapter normal and build dependencies reach only SDK, helper, and core crates.
- The transitive normal and build dependency closures of core and the host
  contain no native, adapter, reference, or gateway crate. Development dependencies may
  link real backends for tests.
- The CLI's normal and build closure contains no host, assembly, native,
  adapter, reference, or gateway crate. Its core dependency is reported as allowed.

It also scans the Rust sources (`src`, `tests`, `benches`, `examples` and
`build.rs`) of native, adapter, reference, helper, and gateway crates and fails on any
use, under any import path or alias, of the host-only items: the SDK's
`host::authorize_host_request`, which returns a request carrying a credential,
and `host::token_as_basic`, which presents a token as HTTP Basic under a
host-configured username, and core's `gateway_upstream_authorization`, which
presents a gateway's credential and which adapters could otherwise reach
through their core dependency. Those crates present credentials only through
the upstream client's send methods.
The same fence covers `host::gateway_body`, `host::gateway_body_stream` and
`host::gateway_request_head`, so gateway modules cannot replace the admitted
request body or sanitized head. Protocol tests use the separate synthetic
constructors and replay observer in SDK `test_support`.

Its unit tests use synthetic metadata and sources and run with the other script
tests.

`node scripts/public-api.mjs check` regenerates the supported public API
inventory and fails when it differs from the checked-in `api/` files. It covers
the SDK and host with and without `test-support`, the assembly library, the
reviewed selection entry points of the native, gateway, and import adapter crates the
assembly links, and the workspace and third-party types those signatures expose.
After an intended and reviewed API change, run `node scripts/public-api.mjs
update` and commit the `api/` diff. The check requires the `nightly-2026-07-13`
Rust toolchain, installed with rustup, and `cargo-public-api` 0.52.0 on `PATH`.
Set `AGENT_ACCESS_PUBLIC_API_RUSTUP_HOME` when the nightly is in a different
rustup home from the active one:

```bash
rustup toolchain install nightly-2026-07-13 --profile minimal
cargo install cargo-public-api --version 0.52.0 --locked
AGENT_ACCESS_PUBLIC_API_RUSTUP_HOME="$HOME/.rustup" node scripts/public-api.mjs check
```

It runs the nightly's rustdoc by absolute path, so `rust-toolchain.toml` does
not select the toolchain, and builds only in `target/public-api`. A missing or
mismatched tool fails with exit status 2; the check never skips. Its unit tests
use synthetic rustdoc JSON and Cargo metadata, check the reviewed entry points
against the repository's own metadata, and run with the other script tests. See the [inventory guide](../api/README.md) for the file format and review
rules.

The independent downstream consumer check stages a separately owned provider
repository and a downstream Broker distribution from a clean commit and builds
them as another team would, with their own manifests, lockfiles and
full-revision Git pins. Run it from a clean checkout with a new evidence
directory outside the checkout:

```bash
node scripts/verify-downstream-consumer.mjs --commit "$(git rev-parse HEAD)" \
  --evidence-dir /absolute/new/evidence/directory
```

It builds with `--locked --offline` from the shared Cargo download cache and
never downloads crates; populate the cache with `cargo fetch --locked` first.
No Cargo configuration may apply to its stage under `$TMPDIR` other than the
private one it writes. The provider repository runs the conformance crate's
unit tests, and the assembly's executable is started against a synthetic
CloudBees CI controller and exercised through the candidate's CLI, which the
driver builds in the stage. The same stage builds and tests the provider SDK
and downstream assembly guides' [code blocks](#guide-code-blocks). SIGINT or
SIGTERM stops its child processes and removes the stage. The
[fixture README](../tests/downstream-consumer/README.md) describes the templates,
pin rules, lockfile review, offline dependency source and evidence. The pure
functions of the driver are tested with the other script tests.

### Native listener TLS

On Unix, build the Broker executable without test features and run:

```bash
cargo build --locked --target-dir target -p agent-access-broker --bin agent-access-broker
node scripts/verify-listener-tls.mjs \
  --broker "$PWD/target/debug/agent-access-broker" \
  --output-dir /absolute/new-or-empty/listener-tls-evidence
```

The `--broker` path is required and `--output-dir` is optional. Use a freshly built
executable from the candidate revision. The harness uses Node.js built-ins,
`openssl`, Python 3 and PostgreSQL 16+ server tools to create temporary
identities and a private database. It needs no npm packages, external services
or live credentials. Its signal
tests require Unix and it rejects Windows instead of silently skipping them.

The smoke covers the independent main/gateway HTTP and HTTPS combinations,
TLS 1.2/1.3, HTTP/1.1 and HTTP/2 ALPN, issuer and hostname verification, route isolation,
invalid TLS startup, occupied-listener failure, certificate-only rotation with
unchanged TOML through signal and admin reload, rejected candidates preserving
both identities, connections surviving rotation, bounded handshakes, throttled
capacity warnings and shutdown.
A managed browser-auth fixture checks the canonical HTTPS origin, Secure cookies
and CSRF over both HTTP/1.1 and HTTP/2; the HTTP/2 requests use `:authority`
without `Host` and send the session and an unrelated cookie as separate fields.
It does not render the portal in a browser. The smoke also invokes the fake
service over both protocols, including an authenticated HTTP/2 POST without
`Content-Length`, uses HTTP MCP sessions, forwards Git requests to a synthetic
upstream, and checks HTTP/2 stream cancellation.
This executable-level check is required because a Cargo test's development
dependencies can enable HTTP/2 that a production dependency graph lacks.
Host unit tests separately cover strict material loading, connection task
ownership and request/stream cancellation. The harness terminates its own
processes and removes temporary state.

### Unix process signals

On Unix, run the real-signal parent fixture after the workspace suite. Keep
the same target and profile. Selecting workspace libraries reuses the suite's
dependency features and leaves the development executables in place.

```bash
cargo test --locked --workspace --lib lifecycle::tests::unix_signal_smoke_in_isolated_child_processes -- --ignored --exact
```

Check for one passing parent in the host library. Other libraries report zero
matches. The parent starts guarded child fixtures for SIGTERM/SIGINT shutdown
and SIGUSR2 reload. Never invoke the child entrypoint
`lifecycle::tests::unix_signal_smoke_child_harness` directly.
Do not broaden this command to all ignored tests,
which include separately authorized live-provider smokes. Record the signal
fixture as not applicable on non-Unix platforms.

Playwright additionally needs its matching Chromium installation
(`npx --prefix apps/portal playwright install chromium`). Use an already provisioned browser/runtime on hosts where
downloading it or installing OS dependencies is unavailable; record that a skipped
browser suite was not validated.

Record the exact source revision, toolchain, local or remote build mode, commands,
exit codes, and check results. A release build must use the checked-in lockfile;
do not silently update dependencies to make validation pass. Keep live-provider
smoke results separate from deterministic checks. After candidate edits, run the
complete release gate against the final clean commit and its freshly built
Broker, CLI, and portal; earlier passing results do not validate a newer revision.
Follow [release readiness](release-readiness.md) for distribution notice checks.

Portal builds generate and check `dist/licenses/THIRD-PARTY-NOTICES.txt` and its
manifest from emitted JavaScript dependencies, alongside the Broker, font and icon
licenses. Check the actual copied portal directory before distributing it:

```bash
npm --prefix apps/portal run check:notices -- /absolute/path/to/packaged/portal
```

The check validates notice and emitted-chunk digests. Preserve the entire
`dist/licenses` directory with the portal assets. Generate and check the separate
Rust executable notices as described in the release distribution checklist.

Confirmed core-dump hard-limit or nested-sandbox mount/hostname restrictions in
the container are environment-limited failures. Identify the affected test and
restriction, continue independent checks, and retain the exception in release
evidence. Other failures need investigation; a passing build does not validate a
skipped test or live upstream compatibility.

On a shared host, adjust nextest's global concurrency with
`cargo nextest run --locked --workspace --test-threads=4` when fewer concurrent
fixtures are appropriate. With plain Cargo, use `-- --test-threads=4`; this
limits tests within each binary, while nextest schedules across binaries.
The invocation ownership and webhook-policy fixtures allow ten seconds for
provider startup
or reload setup involving real audit, filesystem, and worker activity. Tests
of shutdown and timeout behavior retain their explicit budgets.

To offload the portal harness's Rust binary builds to the configured build
service while still running the TypeScript build and browser tests locally:

```bash
BUILD_SERVICE_ENABLED=true \
BUILD_SERVICE_ENDPOINT=http://build-host.example:6680 \
npm --prefix apps/portal run test:e2e
```

To run the portal harness against prebuilt binaries instead (for example an
unpacked release archive whose source matches the checkout), point the harness
at them; no Cargo build runs:

```bash
AAB_BROKER_BIN=/path/to/release/bin/agent-access-broker \
AAB_CLI_BIN=/path/to/release/bin/agent-access \
npm --prefix apps/portal run test:e2e
```

The prebuilt broker must include every server change the portal under test
relies on; use a fresh build when a change touches both.

The session outage cases in `portal.spec.ts` exercise real login and recovery.
One test temporarily revokes the PostgreSQL role's token update permission
on its private server. Seven more intercept the outage interval to simulate
empty and HTML responses with HTTP 502, 503 and 504, and a structured
Broker 503 error. They check that the browser keeps its original
cookie, sends the failed change once and retries only the session read when
the user chooses **Retry**. The simulated responses cover the portal's
behavior without starting a load balancer or switching between Brokers.

Each real-Broker spec keeps its Broker state in a private `aab-*` directory
under the OS temporary directory (`TMPDIR`). Treat retained directories as
sensitive because they include the private database and credential files.
Teardown stops the Broker, the private PostgreSQL server and the
spec's fixture servers, then deletes the directory if setup and the spec's tests
passed. After a failure it keeps the directory, prints the path, and writes the
Broker's output to its `broker.log` where the spec records that output. If the
directory cannot be deleted or the log cannot be written, teardown prints a
warning naming the path and leaves the test results unchanged. To keep the
directories after passing runs too:

```bash
AAB_KEEP_TEST_ROOTS=1 npm --prefix apps/portal run test:e2e
```

The offline smoke harnesses live in `crates/agent-access/tests/`:

- `fake_smoke.rs`
- `jira_smoke.rs` includes project issue-type discovery through typed CLI,
  invoke, send, and direct HTTP, catalog/OpenAPI/send/MCP projections, explicit
  pagination, project denial before backend dispatch, and passing a discovered
  issue-type ID into issue creation. It also covers renamed project keys:
  previous-key issue keys and browser URLs resolve to the current issue when
  the current project is granted, and deny without content on every issue
  path when only the previous key is. Embedded issue links exercise real
  Broker token admission: unrestricted same-mode coverage includes links in
  JSON with selected bodies, a project-restricted token omits them, and upstream absent
  versus empty lists stay distinct without linked-issue requests. This uses a
  stub Jira backend; live upstream permissions and embedded field behavior
  require the [manual link checks](manual-live-smoke.md#jira-embedded-link-checks).
  Project-view discovery uses the production Jira HTTP transport against a
  synthetic Jira server through typed CLI, invoke, send, direct HTTP, and
  stdio/HTTP MCP. It covers service and personal execution credentials,
  metadata selection, name/ID filtering, identity-only reads, JSON output,
  catalog/documentation/OpenAPI/send projections, offline local discovery,
  project-ID-bound autocomplete, and project-constrained custom-field JQL.
  Scope/action denials and removal of the selected credential exercise the
  authorization boundary. These fixtures do not validate a live Jira tenant.
- `confluence_smoke.rs`
- `gitlab_smoke.rs`
- `gitlab_search_smoke.rs` drives repository discovery and all six native
  content-search categories through the real CLI and HTTP MCP, using the
  production assembly against a synthetic GitLab HTTP server. It covers service
  tokens, stored personal tokens, and browser-established GitLab OAuth; namespace
  holes and token restrictions; action independence; confidential empty-page
  continuations and their carried expiry; current project identity, ownership,
  unavailable confirmations, engine-header failures, supported comment parents,
  and project-only wiki projection. Policy narrowing, OAuth refresh/reconnection,
  and token revocation exercise continuation reauthorization. Public results,
  rendering and audit are checked for excluded-candidate and credential leakage.
  Run it directly with
  `cargo test --locked -p agent-access --test gitlab_search_smoke`.
  This deterministic fixture does not qualify a deployed GitLab search engine,
  index completeness, or the documented timing/progress side channels.
- `cloudbees_smoke.rs`
- `sonarqube_smoke.rs` runs the production Broker assembly against a synthetic
  SonarQube Server HTTP endpoint. It checks project grant admission before
  outbound requests, exact and all selectors, group exclusions, project
  proof denials, and metadata projection through the real CLI, HTTP, and stdio
  MCP. It also checks pull request reads, MQR issue projection, issue ownership
  and ref denials, cursor binding and reauthorization, OpenAPI projection,
  upstream failure mapping, and configuration reload refusal when a grant
  lacks its service credential. Write cases cover grant separation, issue
  ownership before POST, availability checks, form encoding, response
  verification, and mutation receipts. Use the `credentials` case to check
  the advertised personal token profile and project verification input,
  owner-only credential storage, and private-project verification through
  both owner and administrator routes under the owner's grant. Exercise
  verification metadata after credential denials and invalid project proof,
  missing-token denial, selection of personal or shared credentials by the
  winning grant, and audit attribution. These fixtures model
  Enterprise `2026.4.0.125744` in MQR mode. See the
  [deployment fixture checks](providers-sonarqube.md#verification).
  Run it with
  `cargo test --locked -p agent-access --test sonarqube_smoke`.
- `command_import_smoke.rs` imports the reference command through the real CLI
  and broker; see [command imports](#command-imports).
- `rate_limit_errors.rs` answers the real CLI with synthetic broker 429
  responses (`rate_limited`, `upstream_rate_limited`, `concurrency_limited`) and
  checks exit 7, the single stderr `rate limited: ` line, the unchanged stdout
  envelope and `--output` destinations, and that nothing is retried across
  generic invoke, typed commands, JSON `send`, and downloads.
- `audit_commands.rs` answers the real CLI with wiremock audit query
  responses: each filter flag as its query parameter, `--since` resolved to an
  absolute UTC `from`, cursor continuation with only `--cursor` and `--limit`,
  rejection of filters beside `--cursor` and of `--principal` on the
  self-service listing, timeline routes, and error exit codes.
- `teams_smoke.rs` uses managed encrypted destinations and an offline transport
  to exercise the real typed/generic CLI, JSON send, admin attribute files/reveal,
  and stdio MCP `requestFile`, including grant narrowing and secret redaction.
- `mcp_stdio.rs` drives the real local MCP process against the real broker,
  covering action discovery, edited request files, resource denials, token
  rotation, stale tools, error recovery, named unsupported-argument errors, and
  EOF shutdown. MCP unit tests also cover bounded framing, pagination, uploads,
  verified downloads, and secret sources. Discovery coverage includes all six
  fixed helpers, caller-only access summaries, resource-access
  summaries and registered-reference pages, targeted action names, exact native
  schemas, malformed helper arguments,
  broker denials, and recovery. Shared client tests cover inconsistent/failing
  detail fetches and token-class catalog visibility. Core and HTTP tests cover
  exclusions, token/context boundaries, broad grants, stale/foreign cursors,
  managed label revisions, and visibility before query validation.
  `mcp_stdio::documentation` preserves nested/escaped documentation through a
  real Broker and stdio subprocess, and checks the largest effective Jira
  document over both real MCP transports in aggregate and service views with
  HTTP's minimum 64 KiB response setting. No provider is invoked. Host fixtures
  also cover JSON, upload and download documentation through raw discovery,
  catalog, OpenAPI, send and HTTP action details. Initial tool lists and returned
  `mcpTool` objects exclude extended documentation, including across byte-bound
  pages. Size tests serialize the actual SDK structured result and its escaped
  text copy, include the host's framing reserve, and test exact budget boundaries.
  The synthetic OAuth fixture's three action documents have separate projection
  and minimum-budget checks. Initialization tests keep the calling rule on the
  first physical line, including scoped and read-only connections.
  Text-copy tests exercise the default/true and false modes on HTTP and stdio,
  strict query/CLI parsing, composition with output-content preferences, helper
  and error results, and exact serialized-size boundaries. Structured outcomes,
  metadata and nested imported content must survive omission of the outer copy;
  HTTP settings remain per request without changing discovery cursors.
  See [local MCP](mcp.md).

They use in-process or stubbed components and require no upstream credentials.

Teams unit tests cover simple/native payloads, size/depth limits, supported URLs,
exact-origin allowlists, redirects, response/status handling, and safe errors.
Core resource-attribute tests cover PostgreSQL storage, encryption/AAD, atomic rollback,
version races, disabled-secret readiness, and rewrap. Broker management tests cover
admin-only reveal, CSRF, no-store, and audit failure before decryption. These tests
make no live Workflow calls; rendering and final delivery need a separately
authorized dedicated Workflow test.

Core stored-format golden tests use rows written by an earlier release. Per-user
credential rows and imported execution slots must still resolve to the same
material with fixed AAD bytes. Imported service definitions, including credential
bindings, accepted action definitions and hashes, and discovery previews keep their
exact JSON. A failure means stored credentials or imports would need reentry or
change identity; fix the change rather than regenerating the vectors.

The backend-contract acceptance suite (`cargo test -p agent-access-broker-host
conformance`) registers the test-only `agent-access-conformance` backend beside
the linked backends and exercises it through TOML configuration and
validation, discovery, the catalog/OpenAPI/send-schema projections, JSON with
selected rich-text fields, raw-download and multipart-upload invocation against a stubbed
upstream, and MCP. A managed-policy fixture enables its endpoints and checks
private resource attributes end to end: the admin API's attribute rules,
encrypted storage, reveal, replacement, and that a key reaches the upstream
only for an authorized invocation of its endpoint. It also checks
`apps/portal/unit/conformance.fixture.json`, which the portal's unit tests
(`npm --prefix apps/portal run test:unit`) use to exercise resource labels,
namespace coverage, grant choices, and private attribute fields for a backend
the portal was not written for; its grant catalog comes from
`test_support::portal_service_catalog`. After changing the conformance backend
or the policy catalog shape, regenerate the fixture with
`UPDATE_PORTAL_FIXTURES=1 cargo test -p agent-access-broker-host conformance_portal_fixture`.
CloudBees `job.list` tests cover bounded depth-first traversal, denied parents and
independent allows, exclusions, empty and multibranch containers, byte/depth/range
limits, exact continuation offsets, stable-key restart, original expiry, and
context/credential/input bindings. The real Broker/CLI smoke exercises service
and personal Basic credentials through typed CLI, invoke/send, HTTP and both MCP
transports, with metadata/audit filtering and no credential fallback. A managed
Broker-token fixture checks action and resource ceilings against the production
provider; it does not exercise CloudBees OAuth. No external tenant is required.

Run `cargo test --locked -p agent-access --test cloudbees_smoke credentials::`
to exercise CloudBees CI job verification using a synthetic controller.
The suite checks the credential owner's exact job grant on the self-service
and administrator routes, authenticated identity before job proof, and
verification status and timestamps after upstream denials or invalid proofs.

CloudBees CI coverage includes deterministic provider, policy/config,
managed-store persistence, typed CLI parser/lowering, and an in-process Broker
smoke with a stubbed controller and the real CLI. The smoke drives artifact,
console-log, and test-report downloads through typed CLI, JSON send, direct
HTTP, and stdio MCP, including raw metadata and local output files. It verifies
that downloads for an ungranted job make no upstream requests and leave an
existing destination unchanged. HTTP MCP lists the new JSON reads and excludes
raw downloads. Console reads exercise head, tail, and literal search on the
reported 4,590,015-byte log through actual HTTP and stdio MCP handlers, including
escaped JSON wire limits. Provider tests cover cursor replay, changed prefixes,
caller/context/configuration binding, Unicode and malformed bytes, bounded
search context, scan ceilings, timeouts, and cancellation. Revoked-grant
continuation makes no upstream request. Coverage also includes trigger receipts,
redirect rejection, and audit redaction of log text, queries, and cursors. A throttled controller checks
`upstream_rate_limited` end to end: exit 7 and the stderr line from typed CLI
and JSON send, and the Broker's message as the stdio MCP tool error text. There
is no live CloudBees CI smoke without a configured tenant.
GitLab project-upload coverage includes real CLI typed/JSON-send HTML transfers,
HTTP multipart to a stub upstream, canonical repository/action/token denials,
caller-filtered catalog/OpenAPI/send metadata, file count/integrity and configured
byte/MIME bounds, audit/error redaction of contents, credentials and upload
link secrets, and repeated 4 MiB uploads whose denial envelope the CLI must
receive every time. No live upload is performed by the deterministic suite.
The hermetic GitLab core, Broker, and CLI suites cover the webhook vertical
surface: all ten action routes and typed wrappers, caller-filtered catalog/
OpenAPI/send parity, default-deny and allowed destination policy, existing
out-of-policy behavior, HTTP/TLS gates, secret-source handling and leak checks,
event mapping/redaction/truncation, and ambiguous mutation recovery.

Build-provenance parser, exact status-shape, authentication, request-ID,
execution-context independence, cache-control, runtime-spec parity, CLI parsing,
and status-command tests run in the ordinary deterministic suite. The verifier's
status comparison also has a Node unit test:

```bash
node --test scripts/verify-release-provenance.test.mjs
```

To smoke-test a production release binary end to end, use a clean checkout at
the expected immutable commit or exact tag:

```bash
node scripts/verify-release-provenance.mjs <full-commit-or-exact-tag>
```

The verifier first rejects a release dependency graph (normal and build units of
`agent-access-broker` and `agent-access`) whose resolved features include
`test-support` on any package, or that links a `reference` crate. It then builds
Broker and CLI release executables locally with locked dependencies and required
provenance. It starts the Broker on loopback with a temporary minimal identity and
asserts that `/v1/broker/status` names the `agent-access-broker` assembly at the
expected package version, with the expected commit as evidence-backed provenance
for the assembly, host, SDK and every module, and that each of those packages
resolves to exactly one tracked path package in the checkout. It checks CLI
startup with `--help` and fails if the checkout is dirty or `HEAD` changes. It
does not publish artifacts or perform the source release. Its script tests run
`cargo tree` on small generated workspaces to show that test support enabled
through a release package's default features is rejected while a dev-only
activation is allowed, and that a second module origin from a local Git
repository is ignored when only a development feature selects it but rejected
when production selects it.

To opt into a configured remote build service explicitly:

```bash
BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
node scripts/verify-release-provenance.mjs <full-commit-or-exact-tag> --build-service
```

The service must allowlist `AGENT_ACCESS_BUILD_COMMIT`,
`AGENT_ACCESS_BUILD_PROVENANCE`, and `AGENT_ACCESS_REQUIRE_BUILD_PROVENANCE`.
The verifier forwards all three and checks the copied-back Broker using the
same status assertions. Inherited `BUILD_SERVICE_ENABLED` does not select this
mode. Both modes use the repository's `target` directory.

Credential-helper tests exercise `auth git-credential get`, `store`, `erase`,
and `capability` through the real CLI binary. They cover every supported token
source and precedence, disabled identity, blank-line and EOF input termination,
malformed and forward-compatible fields, fail-closed `quit=true` output, and
token redaction from diagnostics. A temporary URL-scoped Git configuration also
proves that the matching gateway host receives the fixed `agent-access` username
and fake token while a different host receives no credentials from the helper.
That integration test requires a local `git` executable on `PATH`.

### MCP presentation defaults

The deterministic HTTP MCP tests cover Broker `[mcp]` defaults, explicit query
overrides in both views, schema-bound cursors across reload, and in-flight
text-copy selection. The stdio subprocess suite covers separate client TOML
defaults, explicit flags, discovery, success/error/file results and local
configuration errors. Rewriting the client defaults leaves the running process's
selection fixed; Broker defaults do not change it. Config tests reject malformed
values, including when HTTP MCP is disabled. Existing content-format and
identity/security-reload tests remain part of the full suite.

### Result schema conformance

Tests check result payloads strictly against the declared
[result schemas](provider-sdk.md#result-schemas): an object schema that
declares `properties` without `additionalProperties` is treated as closed, so
every emitted field must be declared. The advertised schemas stay open.

- Provider unit tests invoke through a local helper that calls the SDK
  `test-support` `assert_result_conforms`, so stub-driven successes, receipts and
  failures are checked. Each native provider's tests also require a bundle entry
  for every action that any supported configuration publishes, and no other.
  The MCP, OpenAPI and command import adapters check their outcomes strictly
  against their wrapper schemas the same way.
- Core's `test-support` feature, which the host's enables, checks every
  invocation of an action with result schemas twice: the provider outcome after
  its hook contract check, and the final `result`, after presentation and the
  host's failure details, against the composed payload union. A mismatch writes
  the service, action, stage and validator locations to stderr and aborts the
  process. Invocations run in tasks whose panics become ordinary failure
  responses, so the abort fails the enclosing test whatever outcome it expected;
  nextest runs each test in its own process, so only that test fails. Host
  tests, isolated-broker acceptance tests and the CLI smokes are covered.
  Release builds contain no check.
- `runtime::result_conformance::tests::mismatches_abort_the_enclosing_test_process`
  in `agent-access-core` proves the abort for both stages by re-running its test
  binary on the ignored, guarded `conformance_abort_child`, which does nothing
  unless the parent selects a stage. Never run the child directly or include
  ignored tests broadly.
- MCP delivery checks validate `structuredContent` from listed or projected
  tools against their advertised `outputSchema`, as advertised rather than strictly: the host's
  HTTP MCP fixture (`tests::mcp`) and the stdio subprocess harnesses of the
  `mcp_stdio` test and the Jira, Confluence, GitLab and CloudBees CI smokes.
  They select output schemas explicitly (`?outputSchemas=on`,
  `--output-schemas on`), since connections omit them by default. Each check
  states its connection's selection: with `on` every helper must advertise a
  schema and an ordinary result for a tool never listed or projected fails,
  and with `off` no tool may advertise one; neither skips validation silently or
  substitutes another selection's schema. Independently of the selection, the
  HTTP MCP fixture checks a successful discovery helper result strictly against
  its typed schema. `crates/agent-access/src/output.rs` checks every local
  receipt and save failure against the stdio schemas.
- The selection's own suites (`tests::mcp::advertisement`, the
  `mcp_stdio` `advertisement` module and the core `output_schema` and native
  projection matrix tests) cover on, off and the omitted default on both
  transports and views, helpers, native and imported actions, the strict query
  parser, concurrent connections with different selections, complete pagination
  and cross-selection cursor refusal, action details and identical invocation
  results.
- Core `output_schema` tests cover composition, each transport's delivery
  shapes, helper schemas and the catalog, detail and OpenAPI projections. Each
  provider schema pair is at most 8,192 bytes (descriptor validation), and the
  assembly projection test requires every advertised `outputSchema` to be at
  most 16,384 bytes and free of `$ref`.

Advertised-schema validation, including captured results checked with Ajv,
establishes envelope, receipt and failure-shape compatibility. It cannot prove
native payload-schema accuracy: the composed result union's open, all-optional
shared-failure alternative can accept object payloads independently of their
success schema. Use the separate strict provider-outcome and final-result
conformance checks above to verify native
payload fields, with fixtures covering each emitted shape.

Set `AGENT_ACCESS_TEST_MCP_CAPTURE` to an absolute file path to append tool
definitions and results from these checks as JSON lines. Pair each result with
the preceding definition for its `name`, `pid`, `transport`, `connection`, `view`
and `outputSchemas` (`on` or `off`). HTTP also binds
`preferredOutputContentFormat` (a concrete format or null). Stdio uses its latest
prior listing; its configuration can reload without listing again, so capture
records omit preference. `view` is the HTTP endpoint path or the stdio service
ID (`aggregate` for its combined view). `includeTextCopy` records the expected
text-copy setting and does not change schema identity.

Tool records include `outputSchemaAdvertised` and `definitionSource`:
`tools/list` is an actual listing, `static_helper` a stdio helper projection,
and `runtime_projection` an HTTP runtime projection pinned before dispatch
without an extra request. Response checks use that pinned or actually listed
definition. Projected definitions do not prove the client listed that tool. Result records include `contentCount`
and `resultWireBytes`, the serialized tool result size, not the full JSON-RPC
frame. If an unavailable scoped service fails discovery before any definition
exists, the explicit error check records `kind: "unadvertised_error"`,
`unadvertisedReason: "discovery_unavailable"` and the failed `discoveryError`.
It checks the structured local error and text-copy shape separately from
advertised-schema conformance; ordinary missing definitions still fail.
Unset, nothing is captured.

### Guide code blocks

The [provider SDK guide](provider-sdk.md) and the
[downstream assembly guide](downstream-assembly.md) show code that the
downstream consumer check builds and tests. Each fenced block says in its info
string, after the language and a space, what the check does with it:

| Info string | Meaning |
| --- | --- |
| `rust check` | Self-contained items using only the SDK and the standard library. Each block compiles as its own module of a generated crate. Only the provider SDK guide has these. |
| `rust file=<crate>/<path>` | Part of a file of an example crate: `src/...`, `tests/...` or `build.rs`. Blocks naming one file are joined in document order, one blank line apart. |
| `toml file=<crate>/Cargo.toml` | The example crate's manifest: exactly one per crate, declaring the package `<crate>`, with each Git pin written as the canonical URL and a placeholder such as `rev = "<full 40-character commit>"`. |
| `rust fragment` | Deliberately incomplete code, never compiled. |

Every `rust` block in the two guides carries exactly one of these markers. An
unmarked block, an unknown marker or a comma-joined info string such as
`rust,ignore` fails the check, so leaving code out of it is always explicit.
Other blocks, such as configuration `toml` and `bash`, are not compiled. A
guide code block must start at the top level or be indented under a list item;
one opened inside a blockquote or on a list item's marker line fails the check.
Markdown elsewhere in the repository may contain only `rust fragment` blocks,
wherever they appear.

The check reads both guides from the candidate commit. The provider guide's
example crates and the generated crate for its `rust check` blocks become
members of the staged provider repository, pinned to the candidate like the
conformance crate. The assembly guide's single example crate is staged as its
own workspace, with its provider repository URL mapped to that staged provider
repository. Their placeholder pins are mapped like the fixture's sentinel pins,
their lockfiles are reviewed with the fixture's, and they build in the fixture
templates' development profile. It runs `rustfmt --check` on the code the
guides show and `cargo test --locked --offline` on every example crate. Cargo
compiles only the files a target's module tree reaches, so the check then reads
the build's dep-info and fails if any staged Rust file, such as a marked
`src/extra.rs` that no `mod` declares, was not compiled.

Where the assembly guide says its example shares a file with the fixture's
assembly template, the check holds it to that: the guide's `src/main.rs` must
equal the fixture's with the crate name changed, and the example's `build.rs`
is the fixture's with the renames the guide states (`ASSEMBLY_GUIDE_SHARED_FILES`
in the driver). Change those statements and the list together. The evidence's
`guides/` directory holds every staged guide file and `blocks.json`, which maps
each block to the file and line it was staged at.

The script tests check the markers of the checked-in guides and the files they
share with the fixture without building them:

```bash
node --test scripts/verify-downstream-consumer.test.mjs
```

### Execution-context matrix

Context changes must cover config-neutral `default`, configured default, and
strict required-header modes. Exercise missing, duplicate, comma-joined,
malformed, unknown, allowed, and token-denied headers; prove the stable
`execution_context_required`, `execution_context_invalid`, and
`execution_context_denied` codes. For invoke, Git gateway,
capabilities, services, catalog, OpenAPI, and send schema,
verify context-specific visibility and that a mismatch performs no metadata
lookup, credential load/decrypt, or upstream connection. Also verify `/v1/me`,
health, browser/OIDC, and management routes remain context-independent, while
admin `visibility=all` omits context metadata.

Contract tests must cover TOML and managed grants, supported schema admission
and forward migrations, grant CRUD/filter/export, one-or-more self and admin token context caveats,
options endpoints, unknown/duplicate caveat rejection, denial of stored tokens
without valid context caveats or `readOnly`, CLI flags, portal choices, audit fields, spec `Vary`, and non-forwarding of the
trusted header by provider and Git gateway transports.

### Agent-token issuance and read-only matrix

For agent-token issuance changes, verify the configured object and per-context
projection across the store, HTTP catalog/OpenAPI/send schemas, CLI, sessions and
portal. Exercise mixed-group policies, explicit overrides, winning group
provenance, disabled groups, expired evidence and TOML identity. Cover empty,
duplicate, malformed, unknown, wrong-type and invalid mode/list combinations;
whole-object replacement, omission/defaults, set-reordering no-ops and upserts
that preserve existing pairs.

For a SQLite import, verify configured-order registries, the absent-registry
`default`, inactive owners, principals with no grants and preservation of
token rows. Use a complete source ledger through
`046_microsoft_membership_lifetime`. Earlier ledgers must fail the source
check before any transfer. Test staged introduction
of an explicit registry; retirement must check all principals and, under managed
identity, disabled as well as active groups. TOML dormant groups must not block
retirement. Switching back must reject both startup and reload until the
restore-context/switch/edit/retire recovery succeeds; failed reload retains the
active runtime and aggregate limiter policy/history.

Exercise all three issuance routes, transaction-current membership/policy races,
registry fencing, ordered refusal categories and unchanged prerequisite errors.
Administrative issuance bypasses all personal policy limits; administrator use
of the personal route does not. Verify authentication projection failures roll
back successful-login/password/session changes. Check captured creation and
edit receipts, cancellation ownership, no-op reporting and completion failures.
Policy-only writes must preserve existing token bytes, MCP owners, grants-based
invocation, preview/lifecycle behavior and queued/shared invocation capacity.
Retain explicit Boolean validation, read-only Follow current grants, denial
before credentials/provider work and distinct identity provenance.

Run real Broker/CLI and JSON-send policy/issuance journeys. Portal coverage must
include dynamic registry order, unchecked additions, retained removed selections,
empty-set validation, TOML account overrides and disabled TOML group writes.
Check dirty drafts across changed-record refetch, Keep/Discard and pre-save
comparison. During a contexts-only edit, a concurrent role/self-service change
must update unedited fields and remain absent from PATCH, with no accidental
revocation or assignment removal. Role warnings use the latest saved role.

For personal forms, control both initial refresh orders: no cached or placeholder
metadata may initialize a fresh draft. Check conservative per-context session/
options intersection, mixed selections, single-context text, required Read-only
text, explicit stale-Boolean correction and stale-context removal. Refresh errors
and refusals preserve name/TTL/resources and one-time secret custody. Existing
tokens and My Access remain usable after policy denial. Admin forms ignore owner
policy validity as a ceiling but still require valid lifetime/permission metadata
and target options. Use real local Broker browser fixtures for mixed policy and
reload journeys alongside focused mocked contracts, and identify those scopes.
Run the updated demo/capture flow against fresh Broker and portal artifacts.

### Broker-token pause matrix

Store tests cover the fresh schema and incompatible-schema rejection, paired pause metadata,
idempotent pause/resume, status precedence, wrong-owner and wrong-class
concealment, terminal-state conflicts, and independently opened-store races in
which revocation wins. Invocation tests prove a token succeeds, fails exactly
with `broker_token_paused` after pause, and succeeds with the same secret after
resume; denial must not update `last_used_at`, load credentials, evaluate
provider policy, or contact upstream. Current grants and groups are re-resolved
after resume, including grants added while paused.

HTTP and runtime-contract tests cover owner, principal-admin, and general-admin
routes, CSRF, audit redaction, catalog/OpenAPI/send-schema parity, and rejection
of non-agent and browser-session tokens. CLI tests cover all four pause/resume
commands. Portal unit and Playwright tests cover state precedence and badge
tones, derived active counts, Pause/Resume controls, revoke-while-paused, pause
metadata, and parity in the managed-user admin view. An invocation admitted
before pause commits may complete; all later admissions must fail.

### Agent-token action/resource boundary matrix

Core caveat tests cover canonical reference sorting and round-trip, strict
unknown-field handling, duplicate IDs, absent versus present-empty restrictions,
and rejection of noncanonical scope shapes. Management token classes reject
agent-only caveats.

Resource-policy tests cover exact/all/nested namespace matching, selector
uniqueness, unregistered wildcard targets, mixed groups, live membership,
grant-local exclusion precedence, separate-grant authority, and token
intersection. Disabled or context-ineligible excluded entries must keep excluding.
Search tests exercise finite/all-except query composition before pagination and
returned-object containment checks.

Management tests cover global-admin catalog mutation, filtered options/Used by,
manual referenced-delete conflicts, token issuance/deletion races, and atomic
policy generations across updates. Paused token references remain live;
revoked/expired tokens do not block deletion. Effective access retains symbolic
exceptions and accepts a selection with no current access. Portal and CLI checks
exercise resource/group selection for the existing Jira, Confluence, GitLab REST,
and Git HTTP surfaces. CloudBees CI's new resource type has policy, typed CLI,
and broker-and-CLI smoke tests.

Service-account lifecycle tests cover portal/API creation, principal-kind
projection, absence of generated passwords and login controls,
administrator-managed agent tokens, and managed-store rejection of local
password, Microsoft login, admin role, browser-session, `user_manage`, and
`admin` issuance. Retained login and management-token rows are also exercised
after a user is changed to `service_account` to prove request-time fail-closed
behavior.

Runtime tests prove action denial precedes provider lookup, credential access,
upload consumption, and upstream work; canonical finite resources are enforced
after resolution across Jira, Confluence, GitLab REST, and Git gateway
paths. Jira/Confluence search tests verify policy/token intersection is injected
before the upstream query and an empty intersection performs no search. Catalog,
OpenAPI, and send projections hide token-disallowed actions. Grant removal
denies without mutating the boundary, restoration re-enables only stored values,
later grants cannot expand a finite ceiling, and an omitted scope deliberately
follows later grants.

Portal unit and Playwright coverage exercises self/admin issuance, action and
resource selection, wildcard free-form exact values, typed repository selectors,
immutable review/reveal, existing coarse-token display, unavailable-value
warnings and restoration, and lifecycle orthogonality. The portal fixture enables
loopback HTTP MCP, so the reveal journeys also copy the MCP client setup and check
that client snippets omit the token; unit tests cover each client's
snippets and the Cursor install link, including internationalized and escaped
URLs, and that a failing setup section leaves the token reveal intact. Host
tests cover when token options report the endpoint and its parsed URL. Audit
assertions require canonical safe boundary metadata and forbid raw secrets.
Deployment smoke covers one fine-grained token and one existing coarse token;
no database migration or configuration change is expected.

### Service policy management matrix

Store and API tests cover explicit manager roles with direct assignments to
multiple services, idempotent assignment/revocation, dormant services, disabling
and re-enabling accounts, and assignment removal on role change. Roles are not
derived from groups. Auditor reads, safe POST previews, denied mutations and
secret reveals, credential classes, and self-service on/off are covered across
API, runtime specs, and portal. Role changes revoke admin tokens while no-op and
flag-only updates retain them. Upgrade tests preserve identity data and reject
unexpected pre-upgrade manager assignments transactionally.

Cross-service inspect and mutation must be indistinguishable from an unknown
grant and must never reveal `version_conflict`. Create and create-shaped
validation reject unauthorized services; patch-shaped validation follows the
same not-found collapse, and scoped managers cannot move grants between
services. Assignment management and administrative identity, credential, token,
and configuration mutations remain global-admin-only. Auditors can read permitted
metadata, exports and status, and use safe previews, but cannot reveal secrets or
mutate. Independent self-service rights remain separate from these admin gates.

CLI tests cover manager list/grant/revoke, subject add/remove, and exact
grant-list filters. Portal unit and Playwright tests cover global-admin
assignment controls, direct principal holders, the scoped Policies-only admin
navigation, locked service edits, retained normal self-service areas, CSRF on
writes, and assignment/membership revocation. Token tests confirm an assignment
alone does not satisfy the effective-grant prerequisite for self-issued
`agent_invoke` tokens.

The local identity-token suites exercise kernel peer credentials separately
from TCP connection metadata, UID/name round trips, exact username matching,
user-only retrieval, account-standing refusals, missing inventory, body limits,
audit outcomes and helper output discipline. They also check per-UID connection
and completed-request limits, bounded limiter state, unaudited incomplete intake,
accept-error recovery, global overload and forged identity headers on a served
peer. Peer tests derive the current OS account at run time. The real-executable
socket smoke covers `serve --local-socket`, production listener wiring, override
persistence through SIGUSR2 reload, own-UID refusal and shutdown cleanup:

```bash
cargo test --locked -p agent-access-broker --test local_socket
```

Its Broker and client share a UID, so successful retrieval and store refusals
are exercised by the host wire fixtures with a test-only simulated Broker UID,
not by the production executable smoke. Portal `access-roles.spec.ts` checks the **Broker tools**
label/help and unchanged revision-bearing writes with mocked HTTP responses;
`portal.spec.ts` covers the control through its isolated real Broker fixture.
These tests do not validate deployment mounts or a production OS-account setup.

Trusted username acceptance is Broker standalone coverage using controlled callers:
exercise direct and relayed aggregate/service MCP, strict field parsing and route
rejection, binding and shared-gate administration, import preservation, and
session/final-admission races. Include username operation without inventory,
fingerprint and ordinary-token regressions, all MCP trailer rejection, stale
session pruning at the cap, and completion of already admitted work. Path-control
coverage exercises per-binding Enabled and identity-token Broker tools (`enabled`)
and Read-only settings on
every surface each path reaches, including filtered discovery, refused writes
before provider work, Git push refusal, unchanged grant precedence and session
invalidation. These
fixtures establish Broker's contract; they do not validate an external attester or
cross-product ingress implementation. For a deployment test, select freshly built
components explicitly and record that integration separately.

For rollout smoke, register the test proxy as a [named trusted caller](trusted-callers.md)
for both governed listeners. An asserted proxy injects its private
`X-Agent-Access-Caller-Authorization` credential and replaces incoming context
headers with the approved test value. A fixed caller sends only its credential
and omits the context header. Run discovery and an action through each selected
context, and confirm the catalog `executionContext`. Test missing-credential denial
and missing-context denial independently on an isolated listener. Keep test caller
credentials out of CLI configurations and agent workloads.

Microsoft OIDC coverage is also fully deterministic and does not contact
Microsoft. Core tests exercise strict single-tenant configuration and secret
loading, OIDC store schema admission, provider reconciliation, durable flow
capacity/claim/replay behavior, subject watermarks, atomic JIT completion,
binding and link conflicts, authoritative empty membership, expiry and
source-aware effective-membership projection, and unlink session revocation.

Broker tests use a local fake Microsoft provider with real discovery, token,
JWKS, RSA signature, nonce, and PKCE processing. They cover the browser start
and callback happy path; state, binding-cookie, replay, signature, duplicate
claim, and malformed claim failures; group overage versus complete empty groups;
admission of linked and pending accounts on overage, rejection of stale renewal results, and refusal to create an unprepared account without a list;
profile email changes, stable username allocations, login audit and the caller's key notice;
unknown-key refresh; and provider-scoped discovery, token, and JWKS outages.
Management tests cover the mapping and direct-link routes, authorization, CSRF,
auditing, runtime catalog/OpenAPI/send parity, and membership provenance.

`fake_smoke.rs` verifies the typed Microsoft mapping/link CLI commands use the
canonical routes and JSON bodies and reject malformed UUIDs before making a
request. Portal Vitest tests cover the Microsoft login/link-control helper, and
the Playwright suite covers Microsoft login availability, provider-outage
presentation, sanitized return paths, and start redirects.

The upgrade test from 043 and 044 to 045 preserves existing group evidence and checks that a
username notice starts with the first recorded release. The Microsoft enrollment
Playwright fixture covers the notice on portal entry and after affected keys are gone.

Microsoft precreation tests use these same deterministic fixtures. Core
`managed_store/microsoft_enrollment_tests.rs` covers canonical matching,
CRUD/version conflicts,
disabled reservations, atomic creation and login rollback, preserved account
state, display-name refresh, initial-group assignment and competing identities.
`group_auto_enrollment_tests.rs` covers the first-Microsoft-sign-in rule for
Object-ID-linked accounts and accounts previously used through local login.
Host `tests/microsoft_enrollments.rs` covers management authorization/CSRF,
paused-provider preparation, configuration metadata, audit boundaries and
conflicts. Principal creation tests require ID omission for Microsoft enrollment
(including rejecting explicit null/empty IDs) and explicit IDs otherwise. They
check UUIDv4 generation, response/store/audit ID agreement, identity rows,
authorization, CSRF, rollback and preservation of the committed outcome
when audit delivery fails. The API test
`principal_creation_id_contract_projects_into_catalog_openapi_and_send` checks
the same conditional input contract across all three projections.
Application access is covered at four levels. Core
`managed_store/application_access_tests.rs` exercises the request, code,
refresh and revocation transactions, the
settings version, the principal-disable trigger, idle expiry, the live-token
bound, retention and that no raw secret reaches the database or `Debug`
output; `lib_tests.rs` covers `[applications]` validation and client-secret
loading. Host `tests/applications.rs` drives the authorization, token and
revocation endpoints and the consent, personal and administrative routes
through the router, including the RFC 6749 error contract for refusals made
before the handlers, expired requests and codes, levels `none` and
`read_only`, a person without self-service or issuance permission, reloads
that remove and restore a registration, and mint success during an audit outage. CLI
`tests/application_access.rs` runs the whole flow over HTTP against the real
assembly, invokes a service with the minted token through the `agent-access`
binary and administers the access with
`admin principals application-access`, including listing and deleting a
grant through the admin CLI.
Its `tests/application_access/mcp_sign_in.rs` scenario starts a real Broker
and discovers sign-in from an MCP address. It follows the 401's resource
pointer, checks the issuer in metadata and on the browser return, then drives
approval, code exchange and tool calls. It also exercises MCP session
reinitialization after renewal and the effect of refresh-token reuse after
the retry window. It reads the sign-in's recorded MCP address from the
person's application list, removes that sign-in and checks that the Broker
token stops working. The fixture covers registration IDs and listed client
addresses, with queries on aggregate and service MCP addresses.
The unlisted scenario in the same file reuses `ScriptedClient` against
the production assembly. It discovers sign-in from the MCP endpoint for
both a client address and a typed ID, approves, calls tools, renews, and
removes each sign-in through the signed-in account routes. With unlisted
applications switched off, it verifies the authorization refusal and
audit record. The client address appears in both. The unknown typed ID
appears in neither.
Host `tests/applications_discovery.rs` checks the exact 401 challenge,
public metadata and query handling, and the configuration changes that
enable or withdraw discovery and authorization server capabilities.

Host `tests/applications_public_clients.rs` covers installed client
identification, local return matching, issuer and state, MCP resources,
one-use code exchange, and separate grants for MCP addresses.
`tests/applications_installed_lifecycle.rs` covers refresh classification,
concurrent renewal, the retry window, reuse, the per-grant token bound,
one rotation despite attempt or completion delivery failure, and revocation
by the client that owns the grant. `tests/application_lapse_tests.rs` covers
the effect of idle expiry on connection status and the grant limit, and
exchange of outstanding codes after existing grants lapse. These use
synthetic OAuth clients and Broker routes.
Host `tests/applications_grant_management.rs` covers personal and admin
grant listings, lapsed and confidential grants, removal of one grant or the
last one, retained restrictions, ownership, CSRF, bearer refusal on the
personal route, auditor reads, invalid IDs and both audit actions.
`tests/applications_unlisted.rs` checks the shared client's lifecycle and
isolation and uses a connection trap to check for outbound attempts.
`tests/applications_unlisted_configuration.rs` covers validation, discovery,
client IDs that become listed, and idle retention while unlisted sign-in
is off. `tests/applications_mcp_defaults.rs` checks precedence across
query, application and Broker settings. `tests/mcp/trusted_user.rs` checks
the distinct defaults for a relayed application token and forwarded
identities.

Core `managed_store/application_grants_tests.rs` checks re-approval,
immutable credential links and grant checks in status and key resolution
alongside normal Broker-token admission.
`managed_store/application_access_key_tests.rs` covers both resource choices,
mint ordering, fixed expiry and dynamic type deadlines,
independent key caps under concurrent inserts, lifecycle and retention,
client-owned status and revocation, and fingerprints only on Broker-tools
keys. Host `tests/application_keys.rs` checks the resource and status wire
contracts through the production router, all username/group standing failures
without invalidating the refresh connection, delivery of the committed key
despite audit failure, the combined live credential count on personal and
administrator reads, reload changes and the consent type list. Core
`managed_store/application_key_identity_tests.rs` checks identity-token-first lookup,
full active-state revalidation and proof identity. Host
`tests/application_identity*.rs` and
`tests/openapi_gateway/application_identity.rs` exercise invocation, discovery,
native Git and generated HTTP gateways with application limits, ordinary-credential
precedence, HTTP MCP/management refusals, path-neutral denials, changed proofs
and unchanged waits. These use synthetic local fixtures, not a live ingress or
external provider.

The portal's `unit/applications.test.ts` covers the request-ID, redirect
address and state helpers, the API client and the rendered approval card,
**Account > Applications** table and **Access paths** row. Consent assertions
include ordered type IDs/display names, the empty list and the administrator's
ability to change it for confidential clients, and the installed application's
return details and sign-in rows with their removal controls. Unlisted cases
check the plain-text client ID and its unverified label at approval and
in the **Unlisted applications** row. Listings use server-provided counts.
`tests/applications-live.spec.ts` starts a real Broker with synthetic
confidential and installed applications. It plays the application side of
OAuth over HTTP and answers the applications' redirect addresses. It checks
consent's configured key types and **None** for an empty confidential
registration without requiring key eligibility, then sign-in returning to the
request, the approval ending in a top-level navigation that carries the code, cancel, an answered request, the
**Account** list for a person without self-service changing only at the code
exchange, an administrator's **Read-only**, **Enabled** and **Remove**
against the refresh token, a restriction surviving the person's **Remove** and
being reused by the next approval, the auditor's view, a second account
signing in under an open request (nothing is sent for the account that is no
longer shown, and neither the Broker's CSRF refusal nor its `principalId`
conflict is replayed), and a reload from the
**System** page that narrows a registration: the notice naming the ended
tokens, and pending requests answering as invalid for **Approve** and
**Cancel** once their redirect address is removed. It asserts that
the portal document is served with `Referrer-Policy: no-referrer` and that no
`Referer`, on assets, API calls or the navigation to the application, carries
the request ID. Installed-app cases exercise the local and HTTPS return text,
a listed client address, two sign-ins on **Account** with individual and
last-sign-in removal, and the administrator and auditor views of the sign-ins.
Unlisted-app cases use both a client address and a typed ID at approval,
check the unverified label and local return, and exercise the shared sign-in
row in **Account** and **Access paths**. They remove one or the last sign-in
and check the named row with retained sign-ins after switching off. They
also check the empty application section when only unlisted applications
are configured.
`tests/applications.spec.ts`
uses mocked browser contracts for what a real Broker does not reach
deterministically: each denial reason, a refused approval, expiry between read
and decision, the double-submit guard, a rotated CSRF token, a request read
for another account than the portal's session, the Microsoft sign-in start, a session
ending on the page, phone width, the list's empty and hidden states, stale
versions, an unregistered application and a failed token step after a reload.
The `microsoft_oidc` enrollment cases use `OidcBrowserFixture` for
validated-email binding, claim fallback and refusals, immutable precedence,
callback/admin/reload races and session rollback; no live Microsoft tenant is
used. CLI `tests/microsoft_enrollment_admin.rs` exercises ID omission with
Microsoft creation, explicit IDs for local/service creation, invalid ID/option
combinations rejected before dispatch, the generated ID in typed and generic
`send` responses, canonical routes/bodies, required revision fences and real
local Broker CRUD with a paused provider. Portal `tests/microsoft-enrollment.spec.ts`,
`tests/local-sign-in.spec.ts` and `tests/portal.spec.ts` exercise Microsoft-first
creation, explicit local creation, service-account creation,
pending display, edit/cancel, stale conflicts and paused/unavailable preparation
using mocked management contracts. Creation coverage checks omission of the
Microsoft principal ID, use of the returned ID for groups, password setup and
navigation, acknowledgement reset when switching modes, and group-only retry
after a group CSRF failure. It does not authenticate a Microsoft user.

Microsoft membership renewal coverage is deterministic and does not contact
Microsoft. Configuration cases cover omitted settings, explicit opt-out,
the finite bounds and `"never"`. Core store tests cover the last-quarter
renewal point over several periods, the distinction between overage and a
complete list without expiry, and deadlines across mode changes and restarts.
Core store tests
(`managed_store/oidc_membership_renewal_tests.rs`) decrypt a frozen golden renewal record
whose every bound column fails readiness when tampered with; never regenerate
it. They also cover sign-in recording (token or `not_issued`, keeping the
attempt interval, and a JIT account's record committed or rolled back with its
group auto-enrollment), raw-`iat` evidence ordering in both completion orders with
incomplete and superseded observations, lifecycle deletions, key readiness,
inventory and rewrap, corrupt payloads, the renewal hint, attempt-start
eligibility, success and failure writes, and fence failures. Core protocol tests
(`microsoft_oidc/renewal_tests.rs`) cover `Retry-After` in seconds and all
three HTTP-date forms, the bounded body reader, the classification precedence, the
logged `error` allowlist and code limit, stale `iat`, backoff and jitter, next
attempts that never shorten `Retry-After`, the throttle default and the
refresh request, the reference comparison and the nonce rule.

Host unit tests use the fake Microsoft provider's scripted refresh responses.
`src/tests/microsoft_oidc.rs` checks that sign-in with renewal active requests `offline_access` and
records the refresh token, records missing and oversized tokens as not issued,
keeps newer evidence while still signing in, and deletes tokens when renewal is
turned off. `src/tests/membership_renewal.rs` renews expired evidence once through
HTTP invocation (token and forwarded identity), MCP `tools/list` and
`tools/call`, Git Basic and forwarded fetches and cookie discovery; renews
speculatively inside the window; shares one redemption among concurrent expired
requests; keeps the attempt interval across reload and sign-in; never shortens
the provider throttle; writes the row and audit of every classification;
rechecks identity after a wait; supersedes renewals on sign-in, reload and
unlink; keeps a renewal running past the request's wait; covers cancellation,
graceful drain and forced shutdown reporting; asserts with sentinel values that
logs and audit never carry tokens or Microsoft's error text; and applies group
changes Microsoft reports. `src/tests/state_lock_lifetime.rs` cancels the
waiting task while each managed operation is in progress and checks that
only the operation's completion releases its local state locks. Portal Vitest tests (`unit/microsoft-membership.test.ts`) cover the
administrator status line and the person's own Account line for every renewal
state, missing credentials and nullable deadlines. The mocked Playwright
Account test in `tests/local-sign-in.spec.ts` checks the upgrade reminder at
360px and the no-expiry message.

### Audit store and viewer matrix

Use temporary databases and files. For delivery changes, exercise PostgreSQL,
SQLite and JSONL under a blocked writer, full queues, broken storage and
blocked diagnostics. Verify the following independently of query timing.

- Compare provider invocation counts, response bodies, errors, cookies and
  stored state with healthy delivery. Include sign-in, logout, token and key
  issuance, local release, gateway forwarding and streams. Confirm the local
  operation still refuses an absent destination. Force a lost start and check
  that completion is still submitted.
- For each administrative plaintext reveal, check authorization and CSRF
  first, confirmation before decryption, immediate failure during known
  outages and a single one-second budget. Exercise an expired queued attempt
  and a late in-flight write. Verify 503 `audit_unavailable` without plaintext
  and that any late attempt cannot be mistaken for a release. Also cover
  disabled auditing.
- Check readiness independently from delivery health. Verify pending bytes,
  class and cause counters, uncertain writes, retry IDs and redacted recovery
  summaries. Restore storage without issuing traffic or probes. Exercise
  writer reuse on reload, path changes with queued work, a bounded shutdown
  and loss of pending records on abrupt termination. Rehearse upgrade and
  rollback with existing SQLite history.
- For managed deployments, stop all candidates and rehearse [approval](postgresql-commands.md#migrate-or-approve-a-stopped-installation)
  at the next configuration revision. On isolated nodes, interrupt
  audit delivery while the managed store remains healthy. Check both cached
  and live requests, activation, approved reload, lease renewal, readiness
  and planned handoff. Verify a stalled writer cannot hold the lease once
  operations drain. Check the local histories independently for file stores.
  With shared history, continue a cursor on the successor, refresh to see
  late writes from the old writer, then try the cursor with a different UUID.
- In the portal, refresh a partial timeline after a delayed completion.
  Distinguish unavailable history, unsupported queries and empty pages.
  Preserve visibility checks on every read.

For PostgreSQL, rehearse [audit provisioning](postgresql-audit.md) with real
owner, service and retention logins in a disposable database. Verify after
initialization and migration, reject a mismatched ID and overprivileged
service login, and confirm only the retention login can prune. Run these
focused suites with the private PostgreSQL test binaries configured.

```sh
cargo test --locked -p agent-access-core --lib postgresql::audit
cargo test --locked -p agent-access-core --lib audit_postgresql
cargo test --locked -p agent-access-broker-host shared_audit_survives_takeover_during_writer_outage
```

The audit store and viewer suites cover these components.

- Core config tests (`lib_tests.rs`) cover mutually exclusive audit
  destinations, endpoint validation, unknown fields, JSONL-only rotation
  and offline node validation. `node_identity.rs` covers the host-name default.
- `postgresql/audit/tests.rs` covers schema, identity and privilege checks,
  bounded retention and separation from the managed pools and locks.
  `runtime/audit_postgresql/` exercises search parity, visibility, writer
  faults, late commits, lost replies, recovery and bounded reveals.
  The host takeover fixture uses separate PostgreSQL servers for managed
  and audit data.
- Backend-neutral writer tests in `runtime/tests.rs` exercise capacity,
  shutdown, health tracking, UUIDv7 `auditId` and `nodeId`. JSONL retention
  tests keep the state lock file and other non-rotated files.
- `runtime/audit_sqlite/tests.rs` covers file and sidecar permissions, symlink
  refusal, migration from empty, unknown migrations, catalog-only open checks,
  `database_id` persistence, batching limits (257 records, the 16 MiB split, an
  oversized record), commit behavior, and `audit verify`. A lock
  probe (`sqlite_support/lock_probe.rs`) re-runs the test binary to read SQLite's
  `-shm` dead-man-switch and database shared locks with `fcntl(F_GETLK)` from
  another process, proving that startup, reload admission beside a live
  generation, and recovery's permission repair keep them. An online
  backup from another process while the writer appends leaves the live database
  intact. Use commit-failure injection and `max_page_count` to simulate
  storage failures and verify that ordinary dispatch continues. Maintenance
  tests cover chunked deletes with their full-text rows, writes between
  slices, a checkpoint deferred by a reader and persistent optional-slice
  failures that leave readiness unchanged.
- `runtime/audit_sqlite/query_tests.rs` covers each filter, action prefixes,
  time bounds, literal full-text terms, phrases, and prefixes, ordering and
  cursor paging, query plans that use each filter's index, and the reader
  pool: deadlines while waiting and executing, admission overflow, disconnect
  interrupts that cannot reach the next query, generation drain, and no read
  transaction left open.
- The broker suite `crates/agent-access-broker-host/src/tests/audit_query.rs`
  (`cargo test -p agent-access-broker-host audit_query`) covers route availability
  with SQLite, JSONL, and disabled audit or management across the catalog,
  OpenAPI, and send schema; `auditQueryable`; CSRF-free browser reads; the
  admin, service-manager, and self visibility tiers; timelines; cursor
  continuation and binding, including a path-changing reload; successes that
  are neither audited nor logged; audited denials; busy and slow queries; and
  queries while audit writes fail.
  `crates/agent-access-broker-host/src/tests/management_read_audit.rs`
  (`cargo test -p agent-access-broker-host management_read_audit`) calls every
  read route in the runtime catalog and checks that it answers with its
  classified operation and leaves an audit record exactly when it is an
  audited read, denied, or failed; that the portal page-load reads and
  representative admin reads and policy dry runs write no records; and that
  they keep working while audit writes fail. The unit test
  `every_management_read_route_has_an_audit_classification` requires every
  catalog read route to be classified as an unaudited or audited read. Broker
  reload tests cover
  restart-only type and node ID changes and path changes, `login_lockout.rs`
  covers the failed-login principal, and `tests/state_locks.rs` covers the
  `audit verify` lock and usage errors.
- Portal unit tests cover navigation gating and URL filter state. Playwright
  covers the admin Audit page, the service-manager view, user Activity and
  hidden navigation with JSONL. Mocked responses exercise a PostgreSQL
  destination in System and distinguish unavailable history from no results.

Ignored SQLite scale tests measure performance on developer hardware. They
are separate from CI gates and PostgreSQL performance measurements. Use
a release build with optimized SQLite. Record the results in the pull request.

```bash
cargo test --release -p agent-access-core --lib scale_ -- --ignored --nocapture
cargo test --release -p agent-access-core --lib audit_query_scale -- --ignored --nocapture
```

The targets are at least 2,000 acknowledged records per second with
`durability = "write"`, a 100,000-row retention prune that delays no
acknowledgement by more than 250 ms, and, over 1,000,000 records spread across
30 days, a first page filtered by any single indexed column in under 250 ms and
a single-term search in under 500 ms.

## Live Smoke Setup

Live smoke tests require a live broker that is already configured with suitable
provider credentials and policy grants. Keep live credentials, token files, env
files, customer hostnames, page IDs, issue keys, and site-specific manifests
outside the repository.

For the manual operator workflow around starting a live smoke broker, preparing
managed grants and tokens, enabling attribution, and running targeted mutating
CLI commands, see `docs/manual-live-smoke.md`.

Use the CLI's normal token resolution for live tests:

```bash
export AGENT_ACCESS_TOKEN_FILE=/secure/path/agent-access-token
# or:
export AGENT_ACCESS_TOKEN=broker-identity-token
# or:
export AGENT_ACCESS_CONFIG=/secure/path/agent-access.toml
```

`AGENT_ACCESS_TOKEN_FILE` may use a leading `~/` for the current user's home
directory. Keep smoke-test token files outside the repository and avoid
world-readable locations.

Do not use `--token-value` in live smoke documentation or conformance commands.
Do not send identity tokens to a remote plaintext HTTP broker. Plain HTTP is only
appropriate for local loopback development unless `agent-access` is explicitly
run with the insecure-HTTP override for a controlled development case.

The examples below use placeholder paths and resource identifiers. Replace them
with values from your external test setup.

## Jira Live Smokes

### Read Smoke

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_ISSUE=PROJ-123 \
AGENT_ACCESS_REAL_JIRA_PROJECT=PROJ \
AGENT_ACCESS_REAL_JIRA_COMMENT_ID=10042 \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_read_smoke -- --ignored --exact
```

The read smoke exercises representative Jira descriptions in selected Markdown,
text and ADF formats, checking a single tagged body with structured JSON metadata.
It also checks that body-free searches/lists remain body-free and that content
sentinels stay out of audit. The command above is a live-provider test; ordinary
unit and isolated-Broker fixtures do not establish live-tenant validation.

### Create-field metadata qualification

Before releasing `issue_type.fields.list`, check one representative Jira
Cloud project and issue type with a known required select field. Use an
authorized read-only smoke or a sanitized Cloud response supplied by the
operator. Confirm the `fields` page shape, required and default flags, and
choice IDs. Keep the qualification record outside the public repository.
Use synthetic data in committed fixtures. A live create check uses an
explicitly authorized disposable project and a known approved field.

### Write, Download, And Verify Smoke

This mutates the configured issue.

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_ISSUE=PROJ-123 \
AGENT_ACCESS_REAL_JIRA_COMMENT_CONTENT_FILE=/secure/path/comment.md \
AGENT_ACCESS_REAL_JIRA_COMMENT_CONTENT_FORMAT=markdown \
AGENT_ACCESS_REAL_JIRA_ATTACHMENT_FILE=/secure/path/attachment.txt \
AGENT_ACCESS_REAL_JIRA_ATTACHMENT_CONTENT_TYPE=text/markdown \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_write_stream_verify_smoke -- --ignored --exact
```

The mutating Jira smoke creates a top-level Markdown or plain-text comment with
`jira issue comment add`, creates a threaded reply with `jira issue comment
reply`, updates comments
with `notifyUsers=false`, sets/gets/deletes an
`agent-access.real-smoke` comment property, uploads/downloads an attachment,
verifies the created objects, and deletes the created reply and parent comment.

Issue summary/description update has a separate ignored live smoke because it
mutates issue fields. Use a throwaway issue and an explicitly formatted content
file:

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_UPDATE_ISSUE=PROJ-123 \
AGENT_ACCESS_REAL_JIRA_UPDATE_CONTENT_FILE=/secure/path/description.md \
AGENT_ACCESS_REAL_JIRA_UPDATE_CONTENT_FORMAT=markdown \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_issue_update_smoke -- --ignored --exact
```

The smoke reads the original summary and current description, updates the
summary, restores the original summary, updates the description from normalized
content,
and asserts sanitized issue metadata, changed field names, browser URLs, and
description-bearing readback.

Issue create has a separate ignored live smoke because it creates new issues in
the approved project. Use a throwaway approved project and an issue type that
does not require custom fields beyond project, issue type, summary, and optional
rich-content description. Grant `issue_type.list` as well as `issue.create` and
obtain the selected type ID from discovery using the same Jira credential:

```bash
agent-access --url https://broker.example jira issue-type list --project PROJ
```

Follow `nextStartAt` by passing `--start-at` until `isLast` is true. Copy a
returned non-subtask `id` into `AGENT_ACCESS_REAL_JIRA_CREATE_ISSUE_TYPE_ID`;
the value below is only an example:

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_CREATE_PROJECT=PROJ \
AGENT_ACCESS_REAL_JIRA_CREATE_ISSUE_TYPE_ID=10001 \
AGENT_ACCESS_REAL_JIRA_CREATE_CONTENT_FILE=/secure/path/description.md \
AGENT_ACCESS_REAL_JIRA_CREATE_CONTENT_FORMAT=markdown \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_issue_create_smoke -- --ignored --exact
```

The smoke first walks the project's issue-type metadata pages (at most 100),
checks names, decimal-string IDs, descriptions and subtask flags, and requires
the selected ID to be present before any creation. It then creates one
summary-only issue and one issue with normalized content,
then asserts key/project, browser URL, summary, status, issue type, description
readback, and that the broker returns readback metadata rather than the raw Jira
create response. If Jira rejects the create because the project or issue type
requires additional fields, choose a throwaway project/type that matches the
broker-owned create contract before rerunning.

Issue child create has a separate ignored live smoke because it creates new
parented issues. Configure a standard-child-under-Epic case, a
subtask-under-parent case, or both. When only one case is configured, the smoke
prints which case it exercised:

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_CHILD_STANDARD_PROJECT=PROJ \
AGENT_ACCESS_REAL_JIRA_CHILD_STANDARD_ISSUE_TYPE_ID=10001 \
AGENT_ACCESS_REAL_JIRA_CHILD_EPIC_ISSUE=PROJ-100 \
AGENT_ACCESS_REAL_JIRA_CHILD_SUBTASK_PROJECT=PROJ \
AGENT_ACCESS_REAL_JIRA_CHILD_SUBTASK_ISSUE_TYPE_ID=10003 \
AGENT_ACCESS_REAL_JIRA_CHILD_SUBTASK_PARENT_ISSUE=PROJ-124 \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_issue_child_create_smoke -- --ignored --exact
```

The smoke calls `jira issue child create`, then asserts
`verification.status=matched`, matching parent issue keys, and that the broker
returns readback metadata rather than the raw Jira create response.

Issue parent assignment has a separate ignored live smoke because it mutates
existing child issues. Configure a standard-issue-to-Epic case, a
subtask-to-parent case, or both. When only one case is configured, the smoke
prints which case it exercised:

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_PARENT_STANDARD_ISSUE=PROJ-124 \
AGENT_ACCESS_REAL_JIRA_PARENT_EPIC_ISSUE=PROJ-100 \
AGENT_ACCESS_REAL_JIRA_PARENT_SUBTASK_ISSUE=PROJ-125 \
AGENT_ACCESS_REAL_JIRA_PARENT_SUBTASK_PARENT_ISSUE=PROJ-126 \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_issue_parent_smoke -- --ignored --exact
```

The smoke calls `jira issue parent set`, then asserts
`verification.status=matched` and matching child/parent issue keys in each
broker response.

Issue dependency linking has a separate ignored live smoke because it mutates
relationships between two issues. Use disposable issues that the broker policy
authorizes, preferably before they have any dependency link between them:

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_DEPENDENCY_BLOCKING_ISSUE=PROJ-123 \
AGENT_ACCESS_REAL_JIRA_DEPENDENCY_BLOCKED_ISSUE=PROJ-124 \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_issue_dependency_smoke -- --ignored --exact
```

The smoke calls `jira issue dependency add`, then asserts `status=present`,
`verification.status=matched`, and matching blocking/blocked issue keys in the
broker response.

Deterministic output-content coverage checks exact `outputContentFormat` and
soft `preferredOutputContentFormat` across catalog v3, send v2, OpenAPI, typed
CLI, generic invoke, send, multipart/direct HTTP and both MCP transports. It must
cover Markdown preference, service/client overrides, unsupported-preference
native fallback without lower-tier cascade, strict unsupported selections,
invalid/null values, body-free actions and configuration reload. Capability
checks occur after identity/token admission and action resolution, before policy
and provider lookup; tests assert no provider call for rejected exact formats.

Typed commands and `invoke` perform a fresh catalog/version check. Tests distinguish
ordinary JSON stdout's permitted missing-catalog-action path from I/O-dependent
and exact-selector refusals. Old/new version mismatch, rejected retired
controls/settings/environment, and unchanged spec JSON export are required.

Custom-field JQL parser cases cover stable numeric `cf[ID]` references, supported
operators, quoted text operands, bounded lists, canonicalization, and project
scope composition. Malformed IDs, field-name aliases, custom-field functions,
and sorting are rejected. Project-view fixtures intersect upstream operators
with that grammar and distinguish omitted, empty and truncated metadata sections.
Text-negation cases cover `summary`, `description`, and `cf[ID]` `!~`, reject
aggregate `text !~`, and preserve quoted operands, diagnostic hashes and the
narrow exclusion-only guard. Search fixtures verify that custom-field searches
need no metadata lookup and preserve `upstream_failed` for an incompatible
searcher. Continuation cases reject changed text polarity or operands before
dispatch and separately cover changes to the composed authorization constraint.

Jira descriptor completeness tests enumerate every declared issue-description
and comment-body result path, including mutation readbacks, and the issue-view
custom-field owner path `/result/customFields/*`. They assert that
selected Markdown/text/ADF replaces the native field with one tagged object,
distinguishes missing/null from
present-empty bodies, never guesses similarly named or arbitrary property
fields, and keeps body-free search/list results body-free. Golden and
adversarial ADF tests cover every supported node and mark, safe and unsafe
links, unknown-container and unknown-leaf fallbacks, malformed roots, Unicode,
depth/node/work/output boundaries, deterministic LF output, no truncation, no
panic, and no network access.

Deterministic Jira issue-view fixtures cover the expanded issue fetch with
`fields=*all,-comment,-attachment,-worklog` and `expand=names,schema`, adding
`-subtasks,-parent,-issuelinks` without universal same-mode access.
They check the unchanged three-request Broker flow (two metadata checks and
one authorized issue fetch), both reference-disclosure modes, unsolicited-data
containment, identity mismatches, and renamed-project handling. Projection cases cover
canonical numeric-ID ordering, duplicate/missing names, every allowlisted type,
null/empty sentinels, stripped option/user properties, unsupported app/reference
data, malformed values marked `withheld`, and sanitized metadata-map failures.
Search and create/update readbacks retain their surrounding metadata and apply
selected content only to their declared body fields.

Standard-context cases cover resolution, dates, components, fix/affected
versions, status category, nullable names, missing/null/empty values, ordered
duplicates, stripped properties, and malformed nested containers. Custom Labels
require the exact implementation and array/string schema; invalid members
withhold the complete field. Hierarchy cases use the existing universal-access
proof for links, parent, and subtasks together, including exclusions, restored
same-mode unions, competing modes and token restrictions. Both HTTP projection
and provider output must suppress unsolicited references without that proof.
Eligible missing/null parents normalize to null; missing subtasks stay absent.
Assertions distinguish null and absent parents from empty subtasks, preserve IDs
when names are null, and keep malicious Markdown-looking metadata as literal JSON
strings. Audit permits only reference disclosure statuses and counts, not hierarchy
or context content.

Presentation fixtures retain custom names, explicit statuses and empty versus
missing values. Only supported non-null ADF custom fields get selected tagged
values, while the outer custom-field `type` remains `adf`. Large synthetic results
exercise native and converted content and both MCP copies under transport caps.
Separate cases exhaust shared complexity, per-document bytes and the HTTP MCP
response cap. CLI fixtures use typed commands, generic invoke, send and direct
HTTP. These fixtures use synthetic Jira responses, not a live tenant.

Comment-body acceptance fixtures use a discussion longer than the default body
page to exercise issue inclusion, list continuation, flat reply parent IDs and
selected individual reads. They require one collection request per batch with
no individual-comment fanout, preserve metadata-only defaults, compare
selected ADF, text and Markdown, and exercise typed CLI, JSON send and
stdio MCP. Missing companion grants and a different winning credential mode
must deny body inclusion before content requests while ordinary reads remain
usable. Separate core tests cover exact resources, precedence, caller ceilings,
snapshot use, independent direct companion proofs and their preservation
across SDK request cloning and reconstruction.

Capability projection tests require `outputContentFormats` and matching
`bodyFields` for exactly the ten Jira body actions. No-body actions expose no
output-body capabilities. All 64 body-capable action families across Jira,
Confluence and GitLab must be covered, including conditional and compound paths,
custom-field predicates, source configuration combinations and optional/null rules.

Clients validate the selected object/tag/value only at declared fields. Exact
requests require an exact tag; preference-selected responses remain valid after
reload expands supported sources. Test both enabling a native Confluence source
between discovery and invocation, and disabling sources so optional bodies vanish.
Stdio exercises inline and saved responses; invalid successful selected bodies
produce bounded `response_content_invalid` receipts without rejected data or replay.
CLI/send writes that receipt on stderr and exits 5; MCP returns it as an error
with structured content and its text copy when enabled.

Successful recovery-receipt coverage must mechanically match all 31 body-bearing
native mutations: five Jira, ten Confluence and sixteen GitLab actions. Each case
runs its real native implementation against a synthetic upstream and verifies a
provider-authored completed receipt. Forced conversion and final-size failures
must preserve the original error code, upstream/audit facts, `mutationStatus:
"applied"`, `retrySafe: false`, and the fixed completion message in both `reason`
and `error.message`, with no rejected body. Existing uncertain/unverified outcomes
remain distinct. Exercise delivery over HTTP, CLI and both MCP transports.

HTTP MCP cases cover strict preference query parsing, service/aggregate views,
session isolation and cross-preference cursor rejection. Stdio cases cover process
preference precedence, startup exit 3 before protocol output for retired settings,
and normal tool errors on invalid later configuration reloads. JSON stdout/file
results and unchanged binary download bytes, multipart handling and local-output
failure receipts remain separate acceptance surfaces.

Bounds and observability tests apply Jira `max_body_bytes` to every declared
native source and selected body, plus traversal, render, aggregate and final-result
limits. Include a read whose native output succeeds while default Markdown exceeds
the same output cap; conversion must fail without falling back. Malformed or oversized Jira
description/comment content returns sanitized `upstream_protocol_failed`/502
without partial stdout or a second provider request. Invalid custom values or
malformed custom ADF are explicitly withheld; byte or complexity exhaustion
fails the complete request. Unique native/rendered/property/pagination/link
sentinels and custom-field names/values must remain absent from audit JSONL,
tracing/log captures, errors, object identifiers, and metric labels.

Deterministic Confluence normalized-read coverage uses the same top-level
protocol and capability checks. Descriptor tests enumerate exactly 26 body-capable
actions across page/blog/draft views, body-bearing comment/reply collections,
comment views, and mutation readbacks. They cover root, wrapped and collection
placement, native blog-storage normalization, empty or missing representation
maps, disabled sources and present-empty bodies. For `page.view`, check
the v2 request's single `body-format` against the admitted output format.
Markdown and text request ADF when enabled, otherwise storage. Metadata-only
reads omit `body-format`. Bound serialized ADF bytes before parsing. Missing
or malformed ADF must never trigger another request for storage.

Confluence storage golden/adversarial tests cover standard HTML, namespaced
`ac:`/`ri:` references, macros, active-content suppression, entities, unknown
nodes, safe/unsafe links, malformed fragments, depth/event/work/output limits,
determinism, and secrecy of macro parameters and internal identifiers.
Body-free actions remain body-free, collection bodies are replaced in place,
and verification errors preserve their original outcome. Confluence exact ADF and
storage selections must return the requested configured source, omitting optional
bodies when that source is absent; required draft/comment source absence remains
an error. Retain blog/draft storage reads when blog writes are disabled.

Confluence CLI tests derive output-content flags from capabilities, reject
unsupported selections and retain JSON output. Source and selected-body bounds,
aggregate and final-result limits apply; failures contain no partial output or
body-derived diagnostics. PR #122 content-location/reparenting cases must still
fail at the same authorization boundary before releasing selected content.

Deterministic GitLab normalized-read coverage enumerates the declared embedded
action families: issue view/search/create/update and note list/add/update;
merge-request view/search/create/update and note list/add/update; discussion
list/view/general-add/inline-add/note-add/note-update/resolve/reopen; and draft
note list/view/add/update. Contract tests cover singleton and
collection descriptions, note bodies, every nested discussion note, mutation
readbacks, missing/null/present-empty values, byte-exact selected Markdown,
bounded text extraction, raw-HTML suppression, and non-guessing of file,
commit, job, or similarly named fields.

GitLab surrounding metadata retains exact identifiers, timestamps, pagination,
positions, suggestions, commit messages and file text as structured JSON. Summary projections remain body-free and keep their existing
continuation semantics. Raw file, diff and trace streams stay binary contracts.

Review-context parser coverage uses one positioned multiline text discussion
to assert note type, exact path/line-range association, normalized suggestion
fields, and fail-closed handling of a malformed present position. HTTP-backend
tests assert the exact reviewer-list, discussion-list, structured-diff,
diff-version-view, and raw-diff routes and their implemented query parameters;
reviewer and discussion fixtures exercise
upstream next-page headers. The real-broker/stub-backend smoke invokes all
eight merge-request review-context read actions, checks commit ID,
SHA/path/line association and resolution
time on a discussion, follows a reviewer continuation token through page two,
checks caller-visible policy narrowing, streams raw diff through the typed CLI,
and asserts that note/suggestion/patch/raw bytes and page tokens stay out of
audit output. Presentation snapshots cover review positions, suggestions,
review readiness, structured diffs, and diff-version literals.

Provider-contract and smoke tests compare native and formatted calls for the
same endpoint, query, filters, page inputs, and upstream call count. CLI tests
derive GitLab flags from the shared capability registry and exercise typed,
generic invoke, send, and HTTP behavior plus config/environment precedence.
Bounds cover every native body in all modes, parsing work, per-body/aggregate
selected output, and GitLab's common final serialized
result cap. Unique description/note/rendered/base64/pagination sentinels remain
absent from audit, tracing, logs, errors, object IDs, and metric labels; all
limit or parse failures are fixed sanitized
`upstream_protocol_failed`/502 without partial output or an extra provider
request.

Deterministic Jira write coverage spans all six normalized actions:
`issue.create`, `issue.child.create`, `issue.update`, `comment.add`,
`comment.reply`, and `comment.update`. Contract tests assert catalog,
OpenAPI/send-schema, typed CLI, and provider parity for `adf`, `markdown`, and
`plain_text`; exact-one-of inline/file source handling; required/optional
pairing; config-aware comment action omission; conversion and attribution
ordering; source/conversion/final byte bounds; `body_size_denied`/413 and
`body_format_unsupported`/415; no upstream call on validation failure; and
absence of unique source/native sentinels from audit and tracing.

Deterministic Confluence normalized-write coverage spans all twenty current
page/blog, draft, footer-comment, inline-comment-update, and reply mutations.
Contract tests assert exact catalog/OpenAPI/send-schema parity; canonical
`content`/`contentFormat` typing; typed inline/file handling; native storage and
ADF plus normalized Markdown/plain-text conversion; config-aware format enums
and action omission; conversion/attribution/final-validation ordering; source,
conversion, and final byte bounds; 413/415 failures without upstream calls; and
content exclusion from audit, tracing, errors, and object identifiers. The
512 MiB CLI file ceiling is tested separately from lower provider limits.

Deterministic GitLab normalized-write coverage spans all sixteen issue/MR
description, note, discussion, and draft mutations that accept body content or
an optional summary. Contract tests assert exact
catalog/OpenAPI/send-schema and typed CLI parity; required/optional pairing;
Markdown identity; literal plain-text escaping for CommonMark punctuation, raw
HTML, mentions, issue/MR references, autolinks, and GitLab extensions;
conversion/attribution/final-limit ordering; the twelve-action attribution
boundary (with all note updates and draft-note update excluded); source and
final 413 failures without upstream calls; and
source/native sentinel exclusion from audit, tracing, errors, and object IDs.
Repository-file actions remain outside the rich-content matrix.
Quick-action tests reject the fixed command-line grammar outside fences before
upstream work while preserving commands in fenced code and suggestion blocks,
inline prose, URLs, Unix paths, and slash-containing Markdown. The review
attribution subset is exactly direct inline add, reply add, draft add,
publish-all summary, and review-submit summary.

Merge-request review mutation coverage exercises current text, multiline,
file, and image positions; complete non-null base/start/head SHA triplets;
expected-head conflicts and stale coordinates; multiline patch proof and the
safe `coordinates_unresolved`/`patch_unavailable` categories; replies to
outdated discussions; current-owner draft list/view/add/update/delete and
single/all publication; and per-user versus shared service-account ownership.
Draft-list fixtures model GitLab's one non-paginated array and prove Broker-
local slicing without sending pagination query parameters upstream. Generic
signed-pagination tests prove token scope and cap binding; there are no
draft-specific response-cap or concurrent-mutation tests.
Image fixtures accept nonnegative integer x/y and reject fractional, negative,
or otherwise invalid values before mutation. Diff-version
`overflow`/`without_files` states assert
`patch_unavailable` without upstream mutation.
It proves that `review.submit` checks GitLab 19.2 or newer before mutation,
maps an unassigned reviewer to `version_conflict`, rejects formal approval or
reviewer state `approved`, permits a zero-draft
summary, distinguishes `requested_changes` from approval, and verifies the
acting user's final reviewer state.
Tests and examples must not treat `requested_changes` as proof that merging is
blocked; that outcome is Premium/Ultimate and project-configuration dependent.

Formal-approval coverage checks free-tier summary fields and edition-dependent
aggregate semantics, Premium/Ultimate state/rule fields and tier failures,
actor lookup, exact-head and collected-diff readiness, hard null-`patchIdSha`
blocking, and the unchanged empty/legacy-diff limitation. Approve/unapprove
readback proves the acting user through `approvedBy` and
`userHasApproved` when present; aggregate `approved` alone is never accepted as
proof.

Suggestion coverage proves scoped discussion/note/suggestion association,
applicability and expected position head, unique batch size `1..=100`, bounded
commit-message template input and GitLab placeholder/default-trailer behavior,
and no implicit discussion resolution or commit metadata. It exercises stale
`applied = false` mutation responses followed by successful scoped reread, plus
missing/contradictory/still-unapplied readback as
`mutation_verification_failed`. Same-project scope deduplication and fork
target+source authorization require one all-covering grant; tests prove grants
cannot be combined and that hidden/changed source identity fails before the
global endpoint.

Every review mutation is checked with a post-write readback and is never retried
automatically. Tests force accepted-but-unverifiable writes to return HTTP 409,
`decision = error`, `reasonCode = mutation_verification_failed`, CLI exit 2,
`retrySafe = false`, and only closed safe locators in `result`. Body, summary,
patch, line-code, token, and attribution sentinels must remain absent from audit,
tracing, logs, errors, object IDs, and metric labels.
For direct and single-item mutations, an upstream 5xx after the request is
asserted as the same applied-unverified 409 outcome. Publish-all and
review-submit tests also cover their readback branch: an ordinary sanitized
upstream failure is permitted only when the draft snapshot and reviewer state
prove unchanged; any possible effect remains applied-unverified. Approval,
suggestion-apply and publish-all tests also assert that a definitive rejection
of the write (a 4xx or throttling) keeps its ordinary error without a receipt
or readback, even when that readback would fail, while a redirect, like a 5xx,
is read back and stays applied-unverified when the readback fails.

### Per-User Smoke

This requires a per-user grant and credential, and mutates the configured issue.
Supply the per-user agent token through a smoke-specific token source. The test
passes that source to the CLI as `--token-env` or `--token-file`, never as a
literal token value. `--token-file` may use a leading `~/` if the smoke runner's
home directory is the intended secret location.

```bash
PER_USER_AGENT_TOKEN=broker-identity-token \
AGENT_ACCESS_REAL_JIRA_PER_USER_TOKEN_ENV=PER_USER_AGENT_TOKEN \
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_JIRA_PER_USER_ISSUE=PROJ-123 \
AGENT_ACCESS_REAL_JIRA_PER_USER_PROJECT=PROJ \
AGENT_ACCESS_REAL_JIRA_PER_USER_COMMENT_CONTENT_FILE=/secure/path/comment.md \
AGENT_ACCESS_REAL_JIRA_PER_USER_COMMENT_CONTENT_FORMAT=markdown \
AGENT_ACCESS_REAL_JIRA_PER_USER_ATTACHMENT_FILE=/secure/path/attachment.txt \
AGENT_ACCESS_REAL_JIRA_PER_USER_ATTACHMENT_CONTENT_TYPE=text/markdown \
cargo test -p agent-access --test real_jira_smoke \
  real_broker_jira_per_user_smoke -- --ignored --exact
```

Alternatively, set `AGENT_ACCESS_REAL_JIRA_PER_USER_TOKEN_FILE` to a token file
path instead of `AGENT_ACCESS_REAL_JIRA_PER_USER_TOKEN_ENV`.

## GitLab Live Smokes

`real_gitlab_smoke` contains exactly ten ignored, exact-filtered live tests.
Use a broker already configured with the necessary GitLab credential, repository
scope, per-action grants, and normal CLI identity-token resolution described in
[Live Smoke Setup](#live-smoke-setup). The complementary operator walkthrough is
the [GitLab Smoke Matrix](manual-live-smoke.md#gitlab-smoke-matrix).

Never run this binary with a broad `-- --ignored`. Supply the variables listed
for the one exact test being run; the test does not infer alternate
`AGENT_ACCESS_REAL_GITLAB_*` variables.

| Variable | Used by | Meaning |
| --- | --- | --- |
| `AGENT_ACCESS_REAL_GITLAB_PROJECT` | context/approval reads | Canonical repository path containing the configured review MR. |
| `AGENT_ACCESS_REAL_GITLAB_MERGE_REQUEST_IID` | context/approval reads | Positive IID of that MR. |
| `AGENT_ACCESS_REAL_GITLAB_POSITIONED_DISCUSSION_ID` | context read | Discussion ID whose returned notes contain a valid positioned text note. |
| `AGENT_ACCESS_REAL_GITLAB_APPROVAL_RULE_ID` | approval-rule read | Positive ID of a configured rule on the Premium/Ultimate MR. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_PROJECT` | mutation target and suggestion read | Canonical target-project repository path for the explicitly disposable MR. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_MERGE_REQUEST_IID` | mutation target and suggestion read | Positive IID of the explicitly disposable MR. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_SOURCE_BRANCH` | mutation target and suggestion read | Exact throwaway source branch; broker preflight must match it. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_EXPECTED_HEAD_SHA` | mutation target and suggestion read | Current full 40-character head SHA; preflight requires both MR `sha` and `diffRefs.headSha` to match. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_SOURCE_PROJECT` | suggestion apply | Canonical repository path that owns the throwaway MR source branch. |
| `AGENT_ACCESS_REAL_GITLAB_SUGGESTION_DISCUSSION_ID` | suggestion read/apply | Exact discussion containing the configured unapplied suggestion. |
| `AGENT_ACCESS_REAL_GITLAB_SUGGESTION_NOTE_ID` | suggestion read/apply | Positive note ID containing that suggestion. |
| `AGENT_ACCESS_REAL_GITLAB_SUGGESTION_ID` | suggestion read/apply | Positive applicable, unapplied suggestion ID. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_OLD_PATH` | positioned mutations | Current diff position's old path. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_NEW_PATH` | positioned mutations | Current diff position's new path. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_NEW_LINE` | positioned mutations | Positive current new-side line that accepts a positioned note. |
| `AGENT_ACCESS_REAL_GITLAB_MUTATION_CONTENT_FILE` | positioned mutations | Readable, nonempty UTF-8 Markdown file of at most 4096 bytes. |
| `AGENT_ACCESS_REAL_GITLAB_INLINE_REPLY_CONFIRM` | inline/reply | Must equal the exact sentinel `throwaway-inline-reply`. |
| `AGENT_ACCESS_REAL_GITLAB_DRAFT_REVIEW_CONFIRM` | draft/review | Must equal the exact sentinel `throwaway-draft-review`. |
| `AGENT_ACCESS_REAL_GITLAB_REVIEWER_STATE` | draft/review | Exactly `reviewed` or protocol value `requestedChanges`. |
| `AGENT_ACCESS_REAL_GITLAB_APPROVE_UNAPPROVE_CONFIRM` | approve/unapprove | Must equal the exact sentinel `throwaway-approve-unapprove`. |
| `AGENT_ACCESS_REAL_GITLAB_SUGGESTION_APPLY_CONFIRM` | suggestion apply | Must equal the exact sentinel `throwaway-single-suggestion`. |
| `AGENT_ACCESS_REAL_GITLAB_WEBHOOK_PROJECT` | webhook read | Canonical repository path containing the configured existing webhook. |
| `AGENT_ACCESS_REAL_GITLAB_WEBHOOK_ID` | webhook read | Positive ID of the configured existing webhook. |
| `AGENT_ACCESS_REAL_GITLAB_WEBHOOK_MUTATION_PROJECT` | webhook lifecycle | Canonical repository path of the explicitly disposable webhook project. |
| `AGENT_ACCESS_REAL_GITLAB_WEBHOOK_RECEIVER_URL` | webhook lifecycle | Explicit HTTP(S) receiver URL allowed by Broker TOML and safe for test plus duplicate resend delivery. |
| `AGENT_ACCESS_REAL_GITLAB_WEBHOOK_LIFECYCLE_CONFIRM` | webhook lifecycle | Must equal the exact sentinel `throwaway-webhook-lifecycle`. |

`AGENT_ACCESS_REAL_BROKER_URL` is also required by all ten tests, but is the
common live-broker variable rather than a GitLab-specific one.

### Job trace read qualification

Before releasing `job.trace.read`, run the typed `gitlab job trace-read`
command against an authorized CI job with synthetic output on a representative
deployment, or verify a sanitized capture of its upstream trace response.
Check that the job's trace uses HTTP 200, `text/plain`, identity or absent
content encoding, and complete response framing without a content range.
For HTTP/1.x, confirm a declared length or chunked framing.
Include a known-length trace and, where available, a running job with unknown
length. Keep the version, ingress, and framing record outside the public
repository. Use synthetic hosts, headers, projects, and log text in
committed fixtures.

### Review-Context Read Smoke

The configured MR must have complete current `diffRefs`, at least one stored
diff and diff version, and a discussion containing a valid positioned note.
The smoke reads the MR, current diffs, exact latest diff version, and discussion
and checks full SHA/path/line association.

```bash
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_merge_request_review_context_read_smoke -- --ignored --exact
```

### Approval Read Smokes

The safe summary smoke works with approval API access and performs no mutation.
The rule smoke additionally requires a Premium/Ultimate MR and a configured
rule whose positive ID is supplied exactly:

```bash
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_merge_request_approval_read_smoke -- --ignored --exact

export AGENT_ACCESS_REAL_GITLAB_APPROVAL_RULE_ID=<approval-rule-id>
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_merge_request_approval_rule_read_smoke -- --ignored --exact
```

### Configured Suggestion Read Smoke

Configure the disposable mutation MR/head plus exact suggestion discussion,
note, and suggestion IDs from the table. The suggestion must be applicable,
unapplied, and associated with the configured expected source-branch head. This
test only reads:

```bash
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_merge_request_suggestion_read_smoke -- --ignored --exact
```

### Throwaway Inline And Reply Smoke

This test permanently creates one current positioned discussion and one reply.
The project, MR, source branch, expected head, path tuple, and line must all name
an explicitly disposable target. The preflight requires a prepared MR
(`preparedAt` present and `detailedMergeStatus` not `preparing`) and refuses a
stale head, wrong MR, or wrong source branch. Set the confirmation exactly:

```bash
export AGENT_ACCESS_REAL_GITLAB_INLINE_REPLY_CONFIRM=throwaway-inline-reply
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_throwaway_inline_reply_smoke -- --ignored --exact
```

### Throwaway Draft And Review-Submit Smoke

This test creates and publishes one positioned draft, creates a second, then
submits it while changing reviewer state. Use a truly throwaway project, MR,
and source branch on GitLab 19.2 or newer. The selected credential owner must be
an assigned reviewer without a formal approval or reviewer state `approved`.
Set both guards exactly; choose one supported state:

```bash
export AGENT_ACCESS_REAL_GITLAB_DRAFT_REVIEW_CONFIRM=throwaway-draft-review
export AGENT_ACCESS_REAL_GITLAB_REVIEWER_STATE=requestedChanges
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_throwaway_draft_review_submit_smoke -- --ignored --exact
```

### Throwaway Formal Approve And Unapprove Smoke

This test approves and then unapproves only an explicitly disposable MR. The
configured execution user must not already have approved and GitLab must not
report `userCanApprove = false`. Set the destructive confirmation exactly:

```bash
export AGENT_ACCESS_REAL_GITLAB_APPROVE_UNAPPROVE_CONFIRM=throwaway-approve-unapprove
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_throwaway_formal_approve_unapprove_smoke -- --ignored --exact
```

### Throwaway Single-Suggestion Apply Smoke

This test permanently commits one configured suggestion to the disposable
source branch. Configure the mutation target, canonical source project, and
exact suggestion locators, then set the confirmation exactly:

```bash
export AGENT_ACCESS_REAL_GITLAB_SUGGESTION_APPLY_CONFIRM=throwaway-single-suggestion
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_throwaway_single_suggestion_apply_smoke -- --ignored --exact
```

All five mutation tests independently enforce their exact test name plus the
test harness `--exact` flag before they invoke the broker. Request bodies are
written to mode-0600 temporary JSON files, and failure diagnostics intentionally
suppress response content.

### Project Webhook Live Verification

The read smoke lists and views one configured existing hook without mutation:

```bash
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_webhook_read_smoke -- --ignored --exact
```

The lifecycle smoke creates one push hook, sets a generated disposable custom
header, triggers and inspects a delivery, resends that exact event, and deletes
the header and hook. Its cleanup guard makes a best-effort hook deletion after
an intermediate assertion failure. Use only a disposable project and receiver
that can safely accept the initial and duplicate deliveries. Configure the
Broker destination allowlist before startup; do not widen a shared deployment
solely for a smoke. Grant the required `webhook.*` actions explicitly and set
the destructive confirmation exactly:

```bash
export AGENT_ACCESS_REAL_GITLAB_WEBHOOK_LIFECYCLE_CONFIRM=throwaway-webhook-lifecycle
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
build-cli build cargo -- test -p agent-access --test real_gitlab_smoke \
  real_broker_gitlab_throwaway_webhook_lifecycle_smoke -- --ignored --exact
```

Verify create/view/update with an HTTPS receiver, then set a masked custom
header from an env/file/stdin source. Confirm the value never appears in CLI
output, audit, or service logs. Test one supported event, list recent delivery
events, and resend only a delivery whose receiver can safely accept a duplicate.
Event rows must omit the upstream URL, redact sensitive/custom-header values,
and mark any bounded truncation. Exercise HTTP or disabled TLS only in an
isolated deployment whose TOML explicitly permits it.

For existing-hook behavior, temporarily remove that destination from an
isolated Broker's allowlist and reload. Confirm list/view, URL-preserving
update, test, event list/resend, and delete remain governed only by their
grants, while create and URL change fail with
`webhook_destination_denied`. Restore configuration after the smoke. Delete
the disposable hook last and retain request IDs plus sanitized results; never
record receiver secrets or delivery bodies in evidence.

## Confluence Live Smokes

### Read Smoke

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_CONFLUENCE_PAGE_ID=123456 \
AGENT_ACCESS_REAL_CONFLUENCE_SPACE=ENG \
cargo test -p agent-access --test real_confluence_smoke \
  real_broker_confluence_read_smoke -- --ignored --exact
```

Optional inputs:

- `AGENT_ACCESS_REAL_CONFLUENCE_CQL`
- `AGENT_ACCESS_REAL_CONFLUENCE_PAGE_URL`
- `AGENT_ACCESS_REAL_CONFLUENCE_TENANT_HOST` to assert the returned
  `webUrl`/`spaceUrl` host exactly.

The read smoke asserts page view and page search return browser-shaped
`webUrl` and `spaceUrl` values. It exercises selected Markdown/text and supported
native body formats with one tagged `body`, while search remains body-free and
selection makes no additional request. Configure CQL to return at least one page
in the target space.

To check a personal space, use its exact key, for example
`AGENT_ACCESS_REAL_CONFLUENCE_SPACE='~alice'`, a page ID inside that space, and
`AGENT_ACCESS_REAL_CONFLUENCE_CQL='space = "~alice"'`. Set
`AGENT_ACCESS_REAL_CONFLUENCE_PAGE_URL` to that page's modern
`https://example.atlassian.net/wiki/spaces/~alice/pages/123456/...` URL to exercise
the personal-space locator too. The Broker grant and selected upstream
credential must both permit that space. Use dedicated throwaway content for
write smokes.

### Write, Download, And Verify Smoke

This mutates the configured space and update page.

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_CONFLUENCE_SPACE=ENG \
AGENT_ACCESS_REAL_CONFLUENCE_CREATE_TITLE='Agent Access Smoke Page' \
AGENT_ACCESS_REAL_CONFLUENCE_CREATE_CONTENT_FILE=/secure/path/page.md \
AGENT_ACCESS_REAL_CONFLUENCE_CREATE_CONTENT_FORMAT=markdown \
AGENT_ACCESS_REAL_CONFLUENCE_UPDATE_PAGE_ID=123456 \
AGENT_ACCESS_REAL_CONFLUENCE_UPDATE_BASE_VERSION=7 \
AGENT_ACCESS_REAL_CONFLUENCE_UPDATE_CONTENT_FILE=/secure/path/update.md \
AGENT_ACCESS_REAL_CONFLUENCE_UPDATE_CONTENT_FORMAT=markdown \
AGENT_ACCESS_REAL_CONFLUENCE_ATTACHMENT_FILE=/secure/path/attachment.txt \
AGENT_ACCESS_REAL_CONFLUENCE_ATTACHMENT_CONTENT_TYPE=text/markdown \
cargo test -p agent-access --test real_confluence_smoke \
  real_broker_confluence_write_stream_verify_smoke -- --ignored --exact
```

Optional input:

- `AGENT_ACCESS_REAL_CONFLUENCE_TENANT_HOST` to assert the returned
  `webUrl`/`spaceUrl` host exactly.

The write smoke asserts page create and update return browser-shaped `webUrl`
and `spaceUrl` values. The deterministic `confluence_smoke` and provider tests
cover space-homepage and same-space parent placement, ID and URL locators,
`page.move` before/after/append mutations, hierarchy and `childPosition`
readback, and rejection of mixed/missing locators, self-targeting, cross-space
placement, cycles, and unsupported hierarchy operations.
The manual live-smoke runbook describes optional throwaway-page checks for those
parent-placement flows; the ignored automated live write smoke does not yet run
them.

Confluence comment list/view/add/reply/update/delete coverage is included in
the deterministic `confluence_smoke` test that runs with ordinary `cargo test`.
Before relying on live-tenant behavior for comment mutation endpoints, run a
throwaway-comment broker smoke that updates and deletes page/blog footer and
inline replies without recording comment body text.

Confluence draft unit coverage is deterministic and runs with ordinary
`cargo test`. It covers stable draft-handle signing and binding, draft attachment
pagination token binding, and fail-closed staged-draft attachment/discard gates.
Before enabling draft grants broadly in a live tenant, exercise a throwaway page
and blog through draft create, staged draft creation, view, update, publish,
verify, discard for new drafts, and new-draft attachment upload/list/download.
Exercise page-draft creation both under the default space homepage and under a
same-space parent.
Do not use staged draft attachments, staged discard, attachment delete,
cross-credential draft visibility assumptions, or draft comments as supported
behavior until separate live proof and tests are added.

Content-attribution unit coverage is deterministic and runs with ordinary
`cargo test -p agent-access-core attribution`. It covers provider action glob
resolution, configured-provider validation failures, unconfigured-provider
ignore behavior, ADF footer append/dedupe, Confluence storage marker and visible
footer dedupe, and GitLab Markdown append/dedupe. Provider smoke fixtures that
enable attribution should assert the upstream body includes the broker footer
while CLI request payloads remain unchanged.

### Blog Smoke

This mutates the configured space and update blog post.

```bash
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_REAL_CONFLUENCE_SPACE=ENG \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_ID=222222 \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_CREATE_TITLE='Agent Access Smoke Blog' \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_CREATE_CONTENT_FILE=/secure/path/blog.md \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_CREATE_CONTENT_FORMAT=markdown \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_UPDATE_BASE_VERSION=4 \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_UPDATE_CONTENT_FILE=/secure/path/blog-update.md \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_UPDATE_CONTENT_FORMAT=markdown \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_ATTACHMENT_FILE=/secure/path/blog-attachment.txt \
AGENT_ACCESS_REAL_CONFLUENCE_BLOG_ATTACHMENT_CONTENT_TYPE=text/plain \
cargo test -p agent-access --test real_confluence_smoke \
  real_broker_confluence_blog_smoke -- --ignored --exact
```

Optional inputs:

- `AGENT_ACCESS_REAL_CONFLUENCE_BLOG_CQL`
- `AGENT_ACCESS_REAL_CONFLUENCE_TENANT_HOST` to assert the returned
  `webUrl`/`spaceUrl` host exactly.
- `AGENT_ACCESS_REAL_CONFLUENCE_PROBE_BROWSER_URLS=1` to make the smoke perform
  an unauthenticated browser request to the constructed blog
  `viewpage.action?pageId=...` URL. Use this only with a tenant/page visibility
  setup where browser requests can resolve without an interactive login.

The blog smoke asserts blog search, view, create, and update return
browser-shaped `webUrl` and `spaceUrl` values. It also constructs
`https://{tenant_host}/wiki/pages/viewpage.action?pageId={blogId}` from the
returned blog URL and verifies that `confluence blog view --blog-url` and
`confluence blog attachment list --blog-url` resolve the configured blog post.
The deterministic CLI smoke also covers modern
`/wiki/spaces/{space}/blog/{YYYY}/{MM}/{DD}/{blogId}/...` blog URL locators.
When `AGENT_ACCESS_REAL_CONFLUENCE_PROBE_BROWSER_URLS=1` is set, the smoke also
confirms the constructed browser URL resolves successfully on the configured
tenant. If a tenant does not resolve blog IDs through that `viewpage.action` URL
family, the smoke should fail and blog URL locator/fallback behavior must be
revisited before release.

## Confluence stable content identity checks

Deterministic provider/SDK/core tests cover site/kind/ID selectors, observed
ancestor/container consistency, cross-space relocation between invocations,
whole-operation move exclusions and precise protected failed-root diagnostics.
Search tests distinguish the scalar-only indexed path from content-participating
fresh proofs, including content-only token/exclusion triggers, stale indexed space,
initial/final failures without partial results, and proof-reservation progress.
Action URL key-or-alias checks and signed draft/owner-cursor placement remain
independent of the stable grant identity.

The provider owns
`crates/agent-access-confluence/tests/fixtures/location-normalization.json`.
Rust normalizer tests assert the expected outcomes and export these vectors;
portal unit tests consume the same file to check local recognition, invalid URL
versus unsupported coverage, origin normalization and date/path boundaries.
To regenerate the tracked fixture after updating its independently specified
expected cases, run this exact test:

```bash
cargo test --locked -p agent-access-confluence --lib locations::tests::export_location_normalization_fixture -- --ignored --exact
```

The exporter writes the tracked JSON file; review and commit that change with
the normalizer tests.

Portal browser coverage exercises the normalize-then-save flow, stale-response and
version protection, standalone space-key/all editing and saved-identity edits.
Browser URL tests additionally cover saving the original content link, correcting
or clearing it without changing identity or coverage, and rejecting a different
target. Core and real management-route tests cover persistence,
version conflicts, unchanged metadata on rejection and omission of URL/title
values from audit snapshots. CLI tests verify set, preserve and clear request
bodies. These are offline checks; no saved-link test verifies a live redirect.
These fixtures do not qualify live Confluence lifecycle, index convergence,
request-length acceptance or throughput.

## Confluence CQL Conformance Smoke

The Confluence CQL conformance smoke is read-only and manifest-driven. It proves
that real Confluence Cloud accepts the broker-emitted CQL field/operator subset
through the public CLI and broker surface.

Coverage includes `space` and `id`/`content.id` inequality and list exclusions,
plus `title` and `text` negation (`!~`), including negative-leading caller clauses
and nested groups. These cases expect successful upstream acceptance of the
broker's type-first composition. The existing `parent IN` case separately records
its documented upstream limitation; do not mark the exclusion or text-negation
cases as expected failures.

This live harness invokes page search with explicit spaces. The ordinary
`jira_smoke::search_exclusions` and `confluence_smoke::search_exclusions` suites
exercise the production providers against synthetic HTTP servers through real
Broker startup, typed CLI, generic invoke, JSON send, HTTP and stdio MCP. They
cover omitted scopes, grant/token intersection, all-except grants, grouped `OR`,
text negation, wildcard text versus invalid wildcard scope keys, local
no-dispatch denials, and whole-response containment rejection. Confluence's
offline fixtures cover both pages and blogs. These deterministic checks do not
establish live upstream compatibility, and a skipped live harness is not passing
conformance evidence.

The checked-in example manifest is shape documentation only:

```text
crates/agent-access/tests/fixtures/confluence-cql-conformance.example.json
```

Copy that file outside the repository, replace fake values with stable tenant
fixtures, and keep the live manifest outside git.
External manifests must declare all current required coverage tags, including
the title/text negation cases and negative-leading groups. Add those cases to
an existing manifest before running it with this version; missing coverage fails
validation before a live search. The checked-in example and its non-ignored
self-check track the required tags together.

```bash
AGENT_ACCESS_RUN_CONFORMANCE_SMOKE=1 \
AGENT_ACCESS_REAL_BROKER_URL=https://broker.example \
AGENT_ACCESS_CONFLUENCE_CQL_CONFORMANCE_CASES=/secure/path/confluence-cql-cases.json \
AGENT_ACCESS_CONFLUENCE_CQL_CONFORMANCE_REPORT=/secure/path/confluence-cql-report.json \
cargo test -p agent-access --test confluence_cql_conformance_smoke \
  confluence_cql_conformance_smoke -- --ignored --exact
```

Required variables:

| Variable | Meaning |
| --- | --- |
| `AGENT_ACCESS_RUN_CONFORMANCE_SMOKE` | Must be exactly `1`; otherwise the ignored test exits early without failure. |
| `AGENT_ACCESS_REAL_BROKER_URL` | Live broker URL. |
| `AGENT_ACCESS_CONFLUENCE_CQL_CONFORMANCE_CASES` | External JSON manifest path. |

Optional:

| Variable | Meaning |
| --- | --- |
| `AGENT_ACCESS_CONFLUENCE_CQL_CONFORMANCE_REPORT` | JSON report path. Defaults under Cargo's test target temp directory. |

The report is credential-sanitized but not automatically public. It records raw
tenant values only through SHA-256 digests, but case descriptions can still reveal
site-specific intent if the external manifest uses private wording.

A run without `AGENT_ACCESS_RUN_CONFORMANCE_SMOKE=1` only verifies that the
ignored test is safely gated. It does not produce conformance evidence.

The conformance test passes `AGENT_ACCESS_REAL_BROKER_URL` to the child CLI with
`--url` so it overrides any configured `service.url`. This intentionally places
the broker URL in child process arguments; the broker URL is not credential
material, and the durable report still stores only `brokerUrlSha256`.

## Manifest Cases

Manifest shape:

| Field | Required | Meaning |
| --- | --- | --- |
| `version` | yes | Must be `1`. |
| `description` | yes | Non-sensitive suite description. |
| `defaults.spaces` | yes | Default Confluence spaces for cases that omit `spaces`; non-empty. |
| `defaults.maxResults` | yes | Default max result count; greater than `0`. |
| `cases` | yes | Non-empty case array. |
| `cases[].id` | yes | Stable lowercase kebab-case identifier. |
| `cases[].description` | yes | Non-sensitive explanation of what the case proves. |
| `cases[].cql` | yes | Raw caller CQL passed to `confluence page search --cql`. |
| `cases[].spaces` | no | Case-specific spaces; defaults to `defaults.spaces`. |
| `cases[].maxResults` | no | Case-specific max results; defaults to `defaults.maxResults`. |
| `cases[].covers` | yes | Canonical coverage tags declared by this case. |
| `cases[].expect.minPages` | no | Minimum returned page count; default `0`. |
| `cases[].expect.containsPageIds` | no | Page IDs expected in the first result page; default empty. |
| `cases[].expect.expectedUpstreamFailure` | no | Non-sensitive reason for a documented upstream syntax case that is accepted by the broker but currently returns `upstream_failed` from live Confluence Cloud. |

Every conformance case requires:

- `id`: stable lowercase kebab-case identifier
- `description`: non-sensitive explanation of what the case proves
- `cql`: raw caller CQL passed to `confluence page search --cql`
- `covers`: canonical coverage tags satisfied by the case

Optional expectations:

- `minPages`: minimum returned page count
- `containsPageIds`: page IDs expected in the first result page
- `expectedUpstreamFailure`: marks a documented upstream syntax case as an
  accepted live incompatibility when Confluence Cloud currently rejects it

`containsPageIds` cases must use a narrow CQL predicate and a large enough
`maxResults` value for the expected page IDs to appear in the first response
page. The broker clamps the effective search size to
`providers.confluence.search.max_results`, so `minPages` and `containsPageIds`
expectations must stay within that configured cap. The conformance harness does
not paginate.

`expectedUpstreamFailure` is only for Atlassian-published CQL syntax that the
broker accepts and passes through without rewriting, but that the current live
Confluence Cloud endpoint rejects. The case passes only when the child CLI
returns a broker `error` decision with `reasonCode = "upstream_failed"`. If
Atlassian fixes the endpoint and the case starts returning an `allow` decision,
the case becomes a normal pass. Do not use this field for undocumented syntax.

## Artifacts And Evidence

The live manifest plus the sanitized report form the local evidence set. Reports
include:

- manifest and broker URL hashes
- required, declared, and passing-case declared coverage tags
- accepted upstream incompatibility coverage tags
- per-case status, decision, reason code, page count, and page ID hashes
- sanitized setup or case failure summaries

Coverage tags are declared by the manifest author and reviewed as part of the
external fixture. The harness validates that tags are known and that all required
tags are declared, but it does not parse CQL to prove each tag's field/operator
mapping. The report field `passedDeclaredCoverage` therefore means "declared
coverage tags on cases that passed."

When a case uses `expectedUpstreamFailure`, its declared tags appear in
`acceptedUpstreamIncompatibilityCoverage` instead of `passedDeclaredCoverage`.
A suite with only passed cases and expected upstream incompatibilities reports
`status = "passed-with-upstream-incompatibilities"` and exits successfully.

Reports must not include raw tokens, authorization headers, credential usernames,
raw broker URLs, manifest paths, raw spaces, raw CQL, page titles, page bodies,
attachment data, raw stdout, raw stderr, or full command arguments.

## GitLab provisioning smoke

`cargo test -p agent-access --test gitlab_smoke provisioning_` exercises the real
CLI, Broker authorization/catalog, and HTTP GitLab backend against a local
stub server. Coverage includes both provisioning paths, private file delivery,
metadata filtering, issuance caps, ownership denials, pagination, and uncertain
mutation results. It creates no live GitLab accounts or credentials.

## Credential expiration and access reminders

The workspace tests exercise the opt-in identity read, both MCP transports
and personal credential discovery. The host's `atlassian_connections`
fixture compares a browser owner with a Jira-only caller sharing the same
credential. `service_limits` covers anonymous, static and management callers,
missing context and unchanged invocation charges. `access_key_management`
checks key visibility when credential self-service is disabled.

The host report tests use fixed UTC instants for reminder boundaries, stable
IDs, hidden services, truncation and sign-in renewal. Core tests cover live
and warm PostgreSQL selection, replacement during transfer or command
launch, invalid saved metadata and the stopped SQLite import.

Portal unit tests cover calendar transitions, long timers and retry behavior.
Playwright covers the banner, Account list, key and token issuance, mobile
layout and the credential form. The live token-type and application fixtures
exercise the Broker. The reminder timing scenarios use controlled API responses.

## Prepared stdio discovery

- `cargo test --locked -p agent-access --bin agent-access mcp::` checks bounded
  pages, opaque cursors, token changes, old Broker replies and invalid targets.
- `cargo test --locked -p agent-access --test mcp_stdio wire::` drives the CLI
  subprocess against a recording mock Broker. It checks a scoped call without
  prior listing, one invocation, refusal before local file access and no
  full-catalog retry against an incompatible Broker.
- `cargo test --locked -p agent-access-broker-host --lib tests::discovery::`
  exercises the Broker router. Service summaries retain the full list's
  visibility and credential checks. Action detail tests cover HTTP MCP
  disabled, hidden actions, naming conflicts and catalog visibility.

## Optional live Codex discovery smoke

After building, run an isolated `codex exec` client against `agent-access mcp
serve` and a temporary local development broker with fake-provider grants. Use
per-process MCP configuration overrides, preserving permanent client settings.
Exercise all six helpers. Check that `broker_whoami` reports the current
caller and honors the connection's service scope. Test resource pagination,
an unregistered broadly allowed
locator, an excluded locator, exact action schema discovery, and native fake
invocation. Check recovery after a helper argument error and a broker denial.
Inspect the recorded tool-call results rather than relying only on the model's
summary. This validates a real agent client and broker without upstream calls;
it does not establish connectivity to a deployed broker or provider. Remove
temporary tokens/configuration and stop the local broker after the run.

## Gateway discovery boundary

Gateway discovery regressions cover HTTP lists and direct lookups, the real CLI
and stdio MCP process against an isolated Broker, and HTTP MCP helpers. They
assert that Git gateways are absent from ordinary service/action discovery while
explicit resource-access inspection retains granted repository scopes. Core
checks retain the gateway's management and token-option metadata; existing Git
credential verification, OAuth and protocol tests cover the independent native
client path.

The focused tests are
`tests::discovery::gateway_agent_discovery_matches_missing_services_and_keeps_explicit_access`
and `tests::mcp::mcp_gateway_discovery_is_hidden_but_known_resource_access_remains_available`
in the host library, and
`cli_and_stdio_hide_gateway_discovery_but_retain_known_resource_access` in the
CLI's `mcp_stdio` integration test. The HTTP regression also retains gateway
allowances in `/v1/me.serviceLimits` under the caller's token restrictions.

## Downstream HTTP MCP

`cargo test -p agent-access-broker-host --lib tests::mcp::` exercises the real public
router and SDK transport: initialization, helpers, native JSON calls, resource
denials, current bearer authentication, session ownership, reload/expiry,
protocol errors, and request/response bounds. Core ownership tests and Broker
operation-supervisor tests cover explicit cancellation, dropped waiters, retained
execution permits, unknown outcomes, and terminal audit finalization.
Wire regressions also cover policy reloads preserving sessions, security reloads
draining admitted work, cancellation and DELETE after minute quotas are exhausted,
authentication-failure budgets, and short session-idle keepalives. Request-span
tests distinguish the MCP HTTP status from the Broker tool outcome; shutdown
tests allow already accepted JSON request bodies to finish before dispatch.

For native-client validation, run a disposable broker with the development
`fake` backend (`deployment.enable_fake_service = true` plus `[providers.fake]`),
a static bearer token file, one exact TEST resource grant, a private
audit directory, and `/mcp` enabled. Use native HTTPS or place a streaming
loopback TLS reverse proxy in front. Issue a leaf certificate for localhost
from a disposable CA and trust that CA in the clients (never disable certificate
verification). Use isolated
client configuration and temporary credentials, with the documented HTTP MCP
settings. Have each client discover `services_list`, invoke the discovered
`fake.echo` tool for TEST, and invoke it for an ungranted project. Verify one
allow and one deny audit for each client. The synthetic action can be
preauthorized in the client's tool approval policy. No real provider mutation
is needed. Clean up the clients, broker, any proxy, tokens, and CA after the run.

## Trusted ingress and managed identity

Broker's deterministic tests exercise the trusted-caller contract without an
external proxy executable or another repository. These commands run a focused
subset of HTTP/MCP/Git admission and shared-runtime caller tests:

```sh
cargo test --locked -p agent-access-broker-host --lib tests::managed_identity
cargo test --locked -p agent-access-core --lib trusted_caller
```

The full deterministic suite (nextest plus Cargo doctests, or plain
`cargo test --locked --workspace`) is the complete Broker-side check; it also
includes MCP caller/session binding, pre-dispatch admission envelopes, ordinary
principal authentication alongside caller attestation, and forwarded-identity
fallback rejection tests outside the filters above.

Coverage includes ordinary browser sessions, direct Broker tokens, and HTTP MCP
on the public listener, plus Git on the separate gateway listener; mandatory
caller attestation for protected
headers; malformed/duplicate credentials; explicit-token precedence; conservative
direct defaults versus required asserted context; fingerprint inventory lifecycle;
and forwarding capabilities. Git checks also cover gateways with token-free
identity disabled. Configure ingress forwarding for each public and gateway
destination separately. Broker's configured caller admission applies on both;
each Git gateway additionally controls its token-free identity opt-in.

These tests establish Broker behavior, not a proxy's identity verification or
header stripping. Deployment acceptance must verify the selected ingress's
identity source, trusted context assignment, caller-credential injection,
untrusted-header/trailer handling, authenticated transport, and identity rotation.
Client-address forwarding separately requires configured `network.trusted_proxies`
and verified `Forwarded`/`X-Forwarded-For` values. Optional product-specific
end-to-end harnesses are separate from this repository's build and test suite.

## Development OAuth test provider

The shared-core `oauth::tests` select the `stub` dialect and `oauth_stub`
records backend from `agent-access-fake` explicitly; `cargo test -p
agent-access-fake` covers the dialect's protocol units and the records
backend's configuration. Those and the managed-store OAuth tests cover encrypted
storage, consent/session/grant and binding fences, refresh concurrency/cancellation,
restart, rotation and disconnect races. Personal setup tests cover direct/group
`per_user` grants without credential rights, rights-only denial, current
membership expiry, owner cleanup after grant loss and denied-flow retry behavior.
Resource/context availability remains independent of setup authorization.
The separate `oauth-provider-stub` repository contains provider protocol tests and `scripts/broker_e2e.py`, which drives the
real Broker and CLI. Its generated configuration points both
`[providers.oauth_stub] base_url` and the `stub` registration at the same test
server. With built binaries and portal assets, run the harness and
the optional `OAUTH_STUB_REPO` Playwright test as described in [oauth.md](oauth.md).

## Gmail

`cargo test -p agent-access-gmail` covers Gmail routes, MIME limits, errors and
search continuations: envelope round trips, rejection of changed settings, caller,
context, connection, purpose, expiry and instance, the upstream token cap, access
refresh and the single 401 recovery. Core OAuth tests cover reusable refresh
recovery and account pinning; Broker Gmail tests cover managed browser linking,
invocation, and continuations that survive a committed refresh but not a
reconnect. Test doubles never reach Google. The
[Gmail live smoke](providers-gmail.md#validation-and-live-smoke) requires an
operator-owned Google client, browser consent and disposable test messages.

## GitLab OAuth

`cargo test -p agent-access-gitlab --lib oauth::` covers the `gitlab` dialect
against a stubbed GitLab instance: registration rules and target normalization,
the consumer authority check, the authorization URL, code exchange with and
without a response `scope` (reading token info, and failing when it fails),
refresh with and without `scope`, identity mapping, token-response bounds,
error classification, and revocation through `/oauth/revoke` with its outcome
classification. The Broker host's `tests::oauth::gitlab_dialect` drives
browser consent and a delegated lease through the OAuth manager against a
stubbed instance, including a token-info failure that stores nothing and a
refresh that keeps the granted scopes, and validates full configurations in
which GitLab REST and a Git gateway share one GitLab OAuth connection. Its
`revocation` tests drive remote revocation through the management API against
a stubbed `/oauth/revoke`: `revoked`, `failed` and `pending` disconnect results
and connection rows, cleanup-only rows that keep a `pending`, `failed` or
`unconfirmed` revocation listed after grant loss and disconnect (OAuth list,
own credentials list and an administrator's principal view), the serving
broker's revocation worker completing a pending revocation, principal
disablement, and a restarted broker resuming a revocation the stopped one left
pending.

Core's `oauth::tests::revocation_lifecycle` uses a fixture dialect speaking the
stub wire with GitLab-style revocation: the fence before the encrypted pending
revocation, bounded retries that never restore access, including rejected
client authentication, already invalid and finally rejected tokens, each
token's own retry deadline (a throttled predecessor that a late successor or an
awaited refresh's expiry does not retry early), restart recovery, lost and late
refresh responses (`unconfirmed`, or a late successor that is never installed
and is revoked), late successors that two managers on one store deliver after
the other presumed the refresh lost or finished its revocation, a dead
process's refresh attempt, replacing consent, principal disablement, changed or
disabled registrations, and dialects that report `not_requested`.
`managed_store::oauth_revocation::tests` cover key readiness, the
used-key inventory and rewrap, and the frozen golden revocation record.

`cargo test -p agent-access-gitlab --lib access::` covers GitLab REST with
delegated test leases: access pinned to the instance and `gitlab` audience
before each request, a lookup 401 spending the operation's one recovery, a
second 401 failing as `credential_invalid`, access refreshed between requests,
writes and uploads repeated once after a 401, page tokens across a refresh,
and static tokens presented as before. The Broker host's
`tests::oauth::gitlab_rest` runs the real GitLab provider and dialect against
one stubbed instance: a project read and a lookup-backed issue read, a request
in flight across a refresh that revokes its access recovering once with the
successor, a lost refresh response requiring reconnect, token-only actions
refused for OAuth, and GitLab REST alone validating on an OAuth connection.
Core's `oauth::tests::a_second_process_reports_refresh_busy_while_another_refreshes`
covers a second process on the same store; the Broker fixture cannot start a
second Broker on one store.

`tests::oauth::gitlab_gateway` connects a person through browser consent and
drives the Git gateway against a fake GitLab instance over TLS, whose token
endpoint revokes earlier tokens on every refresh and whose Git routes accept
only current access as Basic `oauth2:<token>`: fetch and push presentation and
audit, ref discovery's one recovery, pack POSTs that are never replayed,
refreshes racing in-flight requests, a shared refresh, unknown refresh outcomes
and throttling, a service account's stored token, and a real `git` clone whose
rejection Git reports without asking its credential helper to erase the Broker
token (it requires `git` and `git http-backend`). No test reaches a real GitLab
instance.

## Atlassian OAuth

`cargo test -p agent-access-atlassian --lib` covers the `atlassian` dialect
against stubbed Atlassian endpoints: registration rules, including the
cloud-ID target, required scopes and one profile; the consumer check that
requires the gateway on the profile's cloud ID, which a provider's cloud ID
gives it whatever its allowlist says; the authorization URL's
audience, consent prompt and PKCE; JSON code exchange and refresh with and
without a response `scope` (an exchange without it fails, a refresh keeps the
granted scopes); identity mapping; token-response bounds and error
classification, including Atlassian's 403 `invalid_grant`; and site discovery,
which merges a site's product entries, adds `read:me` only when granted, keeps
extra scopes and reports grants for other sites. It also covers the route
each token type takes and the one route classifier: a classic API token on
the site, a scoped API token (Basic) and a bearer token on the gateway, kind
defaults without a profile, and unknown profiles, profile/kind mismatches and
a gateway credential without a cloud ID refused before anything is sent; the
labeled route-bound profiles a site declares, the gateway ones only with a
cloud ID; route-coverage validation of every credential source, with narrow
and wildcard patterns accepted and wrong-product, wrong-cloud, wrong-port and
unrelated-path patterns reported by source, secret stores on the site route,
and the `cloud_id` UUID rule; the route fingerprint, which no longer depends
on the allowlist; continuation bindings, where classic, bearer and OAuth
bindings keep their encoding and a classic and a scoped token never open each
other's; and the credential Jira and Confluence present: unroutable tokens
never presented, delegated access pinned to the gateway route's cloud ID and
audience, one recovery per operation, a second 401 as `credential_invalid`,
downloads that present a scoped or classic Basic token only within its route's
site across the tenant, media, product and cloud boundaries, and
`mutation_verification_failed` receipts for read-backs the connection stopped.

`cargo test -p agent-access-jira --lib access_tests` and
`cargo test -p agent-access-confluence --lib access_tests` run each provider
with delegated doubles against a stub serving both routes: OAuth through the
gateway on the configured site and refused for another site, static tokens
routed by token type (a scoped API token through the gateway as Basic for the
lookups, execution, verification and downloads, and unroutable tokens refused
before sending), one recovery across the lookups and execution, a second 401 as
`credential_invalid` with reconnect, read-back failures after an accepted write
reported applied but unverified and failures before it passed through
unchanged. For Jira, they also cover uploads and downloads repeated once after
a 401, a renamed project key resolved and read through the gateway, a moved
issue denied after the gateway recheck before any read or write, and
`issue.view`'s embedded links disclosed with universal reach. For Confluence,
they cover a personal-space (`~key`) page read and search, a page read by its
space alias and a search keeping aliased links on the site, and comment, reply,
ancestor and direct-child lists following Confluence's site-relative `next`
links below the gateway's site path, including a two-page comment list, while
links naming another resource, cloud ID or origin fail closed. Browser links
in every result name the site, never `api.atlassian.com`.

The Broker host's `tests::oauth::atlassian_dialect` drives browser consent and
a delegated lease through the OAuth manager with a test consumer that acts
through the gateway on one site: the merged site target, the pinned cloud ID and
`api.atlassian.com` audience, a refresh without `scope` that keeps the granted
scopes and rereads the sites, and a 403 `invalid_grant` that requires reconnect.
Installation stores nothing for an exchange without `scope`, a grant for another
site, or a site without one of the shared profile's products. It also validates
full configurations for every row of the Atlassian connection table, including
people on OAuth beside service accounts' classic and service-account tokens,
simultaneous classic or bearer service credentials, an allowlist that does not
cover OAuth's gateway route, and per-product registrations.

`tests::oauth::atlassian_products` runs the real Jira and Confluence providers
and dialect against one stub serving the OAuth endpoints and, in place of
`api.atlassian.com`, the gateway routes (the providers' `test-support`
`provider_with_gateway`): a Jira issue read and a lookup-backed comment list, a
personal-space (`~alice`) page read and search, audited with the connection; a
request in flight across another request's refresh recovering once with the
stored successor; a refresh response lost in transit requiring reconnect for
both products; a service account's bearer token through the gateway beside
people's OAuth; and a consent for another site or without Confluence, or a
refresh that drops Confluence, leaving both products unusable (option A). No
test reaches Atlassian.

## Imported MCP services

The import suites use synthetic servers and credentials; no Grafana, Prometheus,
or production write target is required. `agent-access-provider` tests the bounded
import contract, `agent-access-core` tests store/key lifecycle and stable naming,
and broker `imports_foundation`, `imports_mcp`, and `imports_management` suites
exercise restart, publication cancellation, normal authorization/limits/audit,
credential isolation, and the administrator lifecycle. The foundation suites load
a development-only synthetic import adapter from the broker host's test tree;
only test registries select it, and the broker binary never links it.
`agent-access-mcp-upstream` uses the pinned SDK's real HTTP server plus raw
protocol fixtures. Two-version
regression coverage must include:

- `2026-07-28`, `2025-11-25` and dual-version servers, current-version preference,
  JSON and finite SSE lists/calls, pagination, safe server identity projection
  and the actual selected version in discovery and audit metadata.
- Legacy initialize/initialized ordering, version validation before notification,
  202/204/empty-200 acknowledgements, sessionless and stateful servers, correct
  headers, invalid/duplicate session IDs, and ignored later session headers.
- Startup rejection classification for each allowed and forbidden HTTP status,
  legacy-only or contradictory version lists, malformed evidence, middleware
  rejection IDs, strict success correlation, and a failed legacy initialization
  retaining its own authentication or rate-limit outcome. Startup is bounded to
  one discovery probe and at most one initialize attempt.
- Private sessions across concurrent users and discovery/execution operations,
  cleanup-only probe IDs, distinct-ID deduplication and at most two DELETEs under
  one two-second budget. Cancellation, expired deadlines and invalid leases stop
  cleanup; cleanup failure or a deadline during cleanup preserves a known result.
  Exercise the real HTTP MCP supervisor deadline during cleanup, a final poll that
  stays pending, and the existing forced-shutdown unknown-outcome contract.
- Exactly one tool dispatch when its response is an authentication/session error,
  timeout, malformed result or server error; cancellation races before dispatch;
  unsupported legacy `ping` and SSE closure after priming; no stream resumption;
  preserved uncertain-write receipts after dispatch.
- Static and delegated credentials, lease revocation/replacement between phases,
  protocol rejection preserving an OAuth connection, normal-operation 401
  rejecting only the sent token version, and cleanup 401 leaving it intact.
  Logs/traces must exclude credentials, session IDs, raw upstream errors,
  instructions, notifications, tool arguments and results.

The real Broker/CLI imported-service fixtures must exercise discovery and
downstream HTTP/stdio invocation against a legacy upstream through an existing
personal OAuth connection. The same fixtures retain header-encoding, schema,
content-preservation and single-dispatch assertions for the current version.
The imported OAuth suites add synthetic protected-resource and issuer metadata,
PKCE/issuer fencing, explicit client registration, refresh omission/rotation,
per-destination egress, unknown-identity replacement, canceled consent recovery,
semantic discovery revisions, and delegated no-replay tests. The portal
`tests/imports-oauth.spec.ts` drives an administrator's draft discovery Connect and
personal agent read/write invocation against local fixtures. Separate-tab
coverage checks opener isolation, unchanged original document and unsaved edits,
blocked pop-ups, failed Connect requests, consent denial, status refresh,
automatic tab closure, the Authorized fallback when closure is blocked, manual
closure of canceled consent, manual-closure instructions, neutral reloads,
callback errors, and explicit replacement confirmation. Backend tests distinguish
provider errors from denied consent and verify neutral reloads do not create
consent audit records or bypass authentication. Unit tests cover preserving an in-flight
authorization after view cleanup, actual tab closure, late API failures,
exact callback-path detection and focus/visibility refresh.
`tests/imports-oauth-server-default.spec.ts` covers server-default authorization
through administrator discovery and a separate ordinary user's personal
connection, including scope omission on consent, code exchange and refresh,
known/unknown scope display, credential isolation and action-grant enforcement.
The Gmail regression suite retains its stricter initial refresh-token requirement.

## Imported OpenAPI and Swagger services

The adapter suite uses synthetic OpenAPI 3.1 and Swagger 2.0 documents and HTTP servers to test
bounded references, scheme selection, security/server overrides, serialization,
response validation and single-attempt write outcomes. The shared imported-service
CLI smoke exercises both adapter kinds through management, direct invoke, JSON
send with file output, downstream HTTP MCP and local stdio MCP. The OpenAPI case
checks shared/personal credential isolation, missing-personal-token denial and
operator removal of the document destination on offline restart.

The adapter's `tests/unified.rs` preserves captured pre-change OpenAPI plan and
manifest bytes, compiles the reduced 15-operation Swagger fixture, and compares
both readers' schemas and actual JSON/form requests. It tests typed local
references, draft-4 numeric bounds, duplicate JSON members, strict frozen form
plans, percent-encoding expansion, and independent Basic definition/API origins.
Form values include long strings, Unicode and control characters; field names
and URL parameters retain their separate restrictions.

The adapter's `tests/uploads.rs` runs both dialects through URL and uploaded
sources, compares their compiled output, and exercises relative/default server
resolution against the API endpoint. Uploaded discovery and accepted-plan builds
make no document HTTP request. Source-mode validation, duplicate members, UTF-8,
depth/size limits and refused external references retain the shared bounds.

The shared CLI fixture's `mcp_stdio/imports/openapi.rs` journeys use a real
isolated Broker and synthetic HTTP API. They check service/personal Basic
credentials, form POST reads, unaccepted-write refusal, CLI and aggregate/scoped
HTTP/stdio MCP, revision checks before stdin reads, offline restart, and separate
write-enabled JSON-array/form DELETE receipts. Core and host tests cover invalid
encrypted material, contract publication, and both orderings of a first personal
save racing an empty-draft delivery change.

The paired upload lifecycle in `mcp_stdio/imports/openapi/uploaded.rs` uses the
real CLI upload command and Broker with only the API endpoint allowlisted. It
checks exact-byte filename/length/digest receipts, Basic/form calls through
CLI and HTTP/stdio MCP, rejected malformed/duplicate/oversized replacements,
changed-action quarantine, stale acceptance, and retained-source discovery after
restart and deletion of the caller's file. Core storage tests cover PostgreSQL
transaction rollback, stale preparation, source retention and empty-draft source
changes; host router tests cover administrator/CSRF admission and request caps.

The portal OpenAPI fixture covers public/private definition discovery, the
security-scheme picker, reviewed actions, refresh and invocation. The ordinary
MCP and OAuth fixtures remain regression checks. `imports-swagger.spec.ts` adds a
real-service Basic/form journey, including shared, personal and administered
credential entry. Descriptor rendering and unavailable guidance also have
mocked browser contracts; those do not establish upstream integration.
`imports-openapi-upload.spec.ts` uses mocked browser contracts for late
settings, draft recovery across refreshes, administrator changes, source switching, browse/drop selection, local file checks, document replacement, and
recovery of the created draft after an upload response is lost.
`imports-openapi-upload-live.spec.ts` runs the upload journey against the
isolated Broker, checking saved metadata and review behavior. The mocked tests
do not establish real-service validation.

## Command imports

The reference command,
`crates/agent-access/tests/fixtures/command-imports/ticketing.py`, implements the
[command contract](command-imports.md) in Python's standard library with
deterministic data and alternative manifests. Its triggers cover every
contract error code (with `retryAfterSeconds` on `upstream_rate_limited`),
each failure receipt status, some contract violations (an unknown receipt
field, a nested locator, a locator holding a supplied credential or proxy
password, an unknown code, a control character in a message, a wrong shape,
an output schema mismatch, invalid, trailing or empty JSON and oversized
output) and process failures (a non-zero exit, a signal, a process that never
answers, a delay and a stderr flood). It has no trigger for pipes held open by
a descendant, credentials or proxy secrets in a message or verification
stage, an invalid `retryAfterSeconds` or a receipt on a read; the adapter's
own tests in `crates/agent-access-command-import` cover those, with shell
fixtures for the process cases. Its own check runs it as the Broker would, as
separate processes with a cleared environment, and checks the manifest rules
and the request shapes it accepts:

```bash
python3 crates/agent-access/tests/fixtures/command-imports/ticketing.test.py
```

Run it whenever the reference command or the contract it documents changes.

Download coverage also runs in the standard Rust suites. The adapter's download
module tests strict response parsing, metadata and byte limits, base64 and hash
validation, ordinary errors, and worker cancellation. Core registry and host
tests cover retained process/worker budgets, owned invocations and raw-response
permit/header handling. The host's `tests/imports_command_contract/downloads.rs`
exercises opt-in limits, persisted declarations, quarantine, dispatch fences,
disconnects and undrained responses.

`crates/agent-access/tests/command_import_smoke/downloads.rs` uses a synthetic
local command through the real Broker and CLI for generic invoke, JSON `send`,
direct HTTP and an actual stdio MCP subprocess. This is independent of the
reference Python command. It checks the local file/receipt boundary and download
errors; native generic-invoke regression coverage also lives in the CloudBees
smoke. Run the adapter and host tests plus both client suites when changing
download behavior:

```bash
cargo test --locked -p agent-access-command-import
cargo test --locked -p agent-access-broker-host
cargo test --locked -p agent-access --test command_import_smoke --test cloudbees_smoke
```

These fixtures require no live upstream service. Record actual test results and
any skipped cases separately; a synthetic command does not validate the resource
filtering or semantic completeness of an operator's own export command.

The command manifest and core metadata tests cover the default-true
`supportsExclusions` capability, strict boolean parsing and persisted opt-outs.
Core resource-management tests reject unsupported exclusions without grant
references, including disabled resources and unused mixed-type groups, and
check transaction rollback and restart validation. Core type-change tests cover
retained and restored declarations and their acceptance plans. The host's
`tests/imports_command_types.rs` covers opt-out preview blockers, exclusions
added after preview, concurrent acceptance and group edits, and incompatible
attribute changes that keep the entire
accepted type. Portal unit tests and the mocked browser specs
`resource-exclusions.spec.ts` and `imports-command-review.spec.ts` cover
capability-aware choices, removable stale selections, version conflicts and
blocking-group links.

`crates/agent-access/tests/command_import_smoke.rs`, part of `cargo test`,
approves the reference command in a real broker and drives the shipped CLI
and HTTP API: `describe` discovery and acceptance, the `username_token`
service credential, resources of the imported type, a personal credential
verified by the command's `verify`, and Broker-checked and command-checked
reads and writes with their receipts. It checks that the Broker's own denial
of an uncovered project, for a read and a write, starts no process (the
audit's `spawned` fact) and carries no write receipt, while the command's
refusal of a write starts one and reports `not_applied`. It maps command
answers to statuses and reasons: an error code, `upstream_rate_limited` with
`retryAfterSeconds` and `Retry-After`, `applied_unverified` with its stage
and locators, and as contract violations a malformed receipt, a locator
echoing the service credential (absent from the response) and oversized
output. A same-subject, same-priority pair of `issue.search` grants in
personal and service modes, with distinct boundaries and a group exclusion
arriving as `except`, is compared with the catalog, MCP listing and resource
discovery, also under a token restricted to one resource and after the
personal credential is removed. Refreshes that remove one attribute and then
the last one are accepted and the next call, without a reload, carries
exactly the remaining attributes. It also checks the caller block (kind,
groups and token ID), the request's `network` object under
`network = "inherit"` without a configured proxy, and the absence of
supplied secrets from responses and the audit log. After a refresh to the
`v2` profile it invokes `issue.comment` and checks that the record's
`auditInputs` holds the declared project and issue and no comment text. Both it and the portal's
real-service spec run the command through `python3`; a missing interpreter
fails them rather than skipping them.

```bash
cargo test --locked -p agent-access --test command_import_smoke
```

The portal's `tests/imports-command.spec.ts` runs the same reference command
under a real Broker in the browser: importing it by its approved name, the
preview's command metadata and "Resources checked by", the service credential
with its username, the grant editor, the personal `username-token`
credential form and its verification, HTTP invocation in both authorization
modes with write receipts, the Broker's denial of an uncovered project
(its audit record shows no process started) beside the command's refusal of
a write (which started one and applied nothing), the HTTP MCP listing, the
Actions tab and audit records, and a refresh after the command is upgraded
(reloaded with its `v2` manifest) with a resource type change and confirmed
grants.

The rest of the portal's command import coverage uses explicit API fixtures
shaped like an import of the reference command
(`apps/portal/unit/command-import.fixture.ts`) and starts no Broker and no
command. `unit/import-command.test.ts` covers the approved-name picker and
credential modes, stdin bindings, "Resources checked by" in the review and the
grant editor, the preview's command metadata and resource type decisions,
Broker type ID choices (including IDs already registered), the credential
modes the manifest declares, metadata-only acceptance, the structured lists
of a refused acceptance (`target.affectedGrants`, with links only for
resolvable grant references, and `target.resources`) and removed types.
`tests/imports-command-review.spec.ts` drives the same flows in the browser:
draft creation with and without credentials, discovery and refresh review,
acceptance bodies and refusals, the Actions tab, the username-and-token and
token-only execution credentials and resource creation without removed types.
`tests/token-page.spec.ts` covers a command service's resource restrictions on
the token page.

### Local password method transitions

Password reset must reject absent or disabled local methods; explicit enable
requires acknowledgment and rejects an already active method. Verify these
boundaries through the store, HTTP handlers, CLI, and portal, including stale
reset/change operations racing with disable or another password write. Check
that local and Microsoft methods coexist, principal disablement remains
independent, source lockout does not change method status, and changing a local
password from a Microsoft session preserves that session while revoking local
sessions. CLI smoke tests cover distinct reset/enable payloads, required
acknowledgment, and rejection of unsupported password commands. Runtime
projection tests cover both routes and their schemas in catalog, OpenAPI, and
JSON send.
