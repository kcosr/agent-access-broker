# Running a managed Broker with or without standbys

Run one Broker for the simplest setup. Add one or more warm standbys when
clients need a route around a failed process or site. **At most one Broker
serves a managed deployment at a time.** Each process can become that owner.
Adding standbys increases the number of recovery options. Size each possible
owner to carry the full load.

This guide covers the PostgreSQL managed store. A static configuration
without a managed store has no database election.

## Start one process

1. Provide one writable PostgreSQL authority. Every candidate must reach
   the same database, including after database failover. Keep acknowledged
   commits and prevent concurrent writable primaries. The Broker cannot
   coordinate separate database copies. A read replica cannot replace the
   primary. Plan PostgreSQL failover, backup and restore separately. Stop
   all candidates before restoring a database to an earlier point in time.
2. Follow [PostgreSQL setup and store commands](postgresql-commands.md)
   once for the deployment. Protect its UUID, configured security settings,
   approved build, encryption keys and token hash key. Verify with the exact
   executable and effective listener settings that will serve. Startup
   cannot initialize, migrate or approve an unknown target.
3. Give the process a private upload spool. Use private paths for SQLite
   or JSONL, or [verify a shared PostgreSQL audit store](postgresql-audit.md).
   On Linux choose a distinct local socket path if enabled. Set a useful diagnostic
   `deployment.node_id`. The database grants ownership to a fresh random
   process identity and increasing generation. Reusing a name never grants
   ownership.
4. Start the [supervised service](operator-guide.md#service-supervision-example).
   Check the public listener's `GET /v1/healthz` for life and
   `GET /v1/readyz` for service. A listening process can wait through a
   database outage and recover in place. Even a sole instance must confirm
   its authority before serving. No peer list, proxy or route marker is
   required.

## Add one or more warm standbys

Start each additional process with the same approved settings, keys and
build, its own local state and access to the same database. Keep the public
origin and trusted identity settings consistent. Test each site's database
trust and credentials, outbound access, audit storage and secret files.
Use the [candidate report](postgresql-commands.md) to confirm eligibility.
Allow connection capacity for all processes, including parked candidates
and their control traffic.

One public listener should return 200 for readiness. The rest normally
return 503 for readiness and 200 for liveness. Confirm each standby logs
`broker_ownership_waiting` with the current generation. A live but
ineligible standby cannot take over. Fix its approval or local prerequisites
before counting it as coverage. The active process has no inventory of
other candidates.

To remove a standby, stop it normally. To move service deliberately, verify
coverage, then stop the active process with `SIGTERM`. It closes admission,
drains existing work and can surrender a still-confirmed lease after a
clean drain. Pending audit writes do not hold the lease. Wait for a new
ready owner and test through the client route.
Restarting the original process makes it a candidate again. There is no
automatic move back to the previous site. With several eligible standbys
any of them can win.

## Request snapshots

A Broker can answer an agent’s first request without opening
a transaction for it. After preflight, each eligible process loads a
consistent view from PostgreSQL. Only the current owner can use that view.
A standby cannot answer requests, run providers or report usage. After it
wins ownership and reconciles the configuration it checks the staged
revision, random tag, deployment and age before publishing. A missing,
incomplete or outdated view leaves normal database lookups available
while the owner rebuilds. Promotion still requires the normal startup
checks, including a full integrity scan.

| Work | Where the owner looks |
| --- | --- |
| Direct or application-issued `agent_invoke` token | Keyed hash, account, token scopes, local groups, Microsoft Entra group evidence and service limits in memory. |
| Forwarded identity fingerprint or trusted username | Non-secret identity-token metadata (never encrypted secrets), Broker-tools application key metadata with active access, grant, username and access-key-type standing, enabled username bindings, human identity-access gates, local and Microsoft Entra group evidence and service limits in memory. A disabled identity token never falls back to an application key; a missing gate fails closed to live. |
| Native services and Git HTTP | Provider policy still applies. The owner can use a service or personal credential and any required encrypted resource attributes, such as a Teams destination. This covers reads and upstream writes, including Git push and Jira issue creation, when the caller has permission. |
| Imported MCP, OpenAPI and HTTP gateways | The owner checks the published service, adapter, authentication mode and applicable execution and transport material. An unavailable personal credential never falls back to a shared one. |
| Delegated OAuth | A ready, validated access version can be used while its connection and configuration match. Refresh, consent, rejection after a 401 and recovery need live coordination. |
| HTTP MCP and the CLI's stdio MCP bridge | Each discovery and invocation request uses these same rules. A catalog containing a service with a live dependency can still need PostgreSQL. |
| Unknown hash, missing view, pending edit or expired evidence needing renewal | Live lookup or renewal. An absent token hash or fingerprint alone cannot establish that the identity is invalid. |
| Browser sign-in, management, external access-key or identity-token resolution endpoints, command execution and changes to Broker state | Keep their existing live checks. |

For example, an Entra user who has already signed in can make a first
Jira request during a short database interruption if their agent token,
group evidence and credential are current. Signing in or refreshing an
expired grant during that same interruption still needs the database.
A Microsoft membership can expire even when the snapshot revision has
not changed. A separate local assignment or another valid mapping can
still grant the same group. Broker checks deadlines on use, including
after queue waits. A required membership renewal needs live storage.

Eligible requests need no database exchange. Background ownership,
health, snapshot, renewal and usage tasks still run. Each request presents
its own token. The view holds keyed hashes and encrypted material. Broker
decrypts selected secrets only for use. Each physical send, including
redirects and retries, checks the operation's identity and the selected
credential. A rotation cannot silently substitute different material for
an in-flight operation. A new operation may select the replacement.

### Refresh and size

Set the [snapshot timings](configuration.md#request-snapshot-checks) in
`[postgresql]` and restart the affected instance. The default poll interval
is `5s`. After a failure the worker waits at most 30 seconds before retrying,
even with a long poll interval. Election, lease and proxy timing are independent.

The owner sets aside affected records before submitting a change for
commit. It uses live lookups for these records until a fresh read succeeds.
A failed or interrupted commit cannot republish an older view. Under
sustained narrow edits, a strictly newer view may publish while carrying
forward post-load narrow invalidations so affected records continue using
live lookups until covered by a later read. The owner coalesces edit
notifications, paces routine narrow rebuilds when the current view is
healthy, skips reloads for expired-history retention sweeps, and requires
current schema verification at startup, on adoption and after admission
or pool changes. A revision change of unknown origin invalidates the
entire view. Use Broker APIs for updates. Direct SQL edits bypass the normal
publication and audit mechanisms.

Matching revisions skip routine data reloads. Standbys normally space
background reloads of a warm view at least thirty seconds apart.
An earlier scheduled full read or schema check takes precedence.
At promotion the current revision and tag must match. A fully verified
candidate retains its schema evidence for up to five minutes from the
check, including across a pool change. The next check uses the new pool.
By default each process schedules a full replacement after four to four
and a half minutes and stops using the view at five minutes from read
start. A slow or failed refresh never extends a token, credential, view,
or ownership deadline. Budget for the old and new view during replacement.
Broker rejects an incomplete view or a projection
exceeding 250,000 rows, 128 MiB of input or 2 MiB in one row. Decoded
values, indexes, transient allocations and request work add memory beyond
those input limits.

Monitor `broker_request_snapshot_loaded` for role, revision, row and byte
counts, load duration, `full_catalog`, `incremental`, `reloaded_domains`,
`carried_dirty`, `previous_dirty_keys`, `previous_oldest_dirty_ms`,
`carried_oldest_dirty_ms`, and per-ownership-term publication counters
(attempts, published, published_carried, fast_header, reload_incremental,
adopted, discarded, failed, and cancelled), and watch
`broker_request_snapshot_discarded` for loads discarded before publication
along with active dirty-key count and age. Fast header verification stays
bound to the current ownership admission, driver pool epoch, and an
independent schema verification deadline (four to four and a half minutes).
Schema verification alone can leave unchanged data in place. Write-triggered
owner reloads can read just the domains whose counters advanced and preserve
the original full-read lifetime. Debug logging adds per-ownership-term
lookup counters (separating initial identity admissions from internal rechecks,
per-reason fallbacks, live identity-source lookups, and dirty-key state) on
`broker_request_snapshot_checked`. Monitor [audit delivery](#audit-delivery)
separately. Investigate
`broker_request_snapshot_unavailable` (which also reports dirty-key count and
age during repeated failures or sustained publication conflicts) and
`broker_standby_snapshot_unavailable` alongside database load and authorization
latency. A ready Broker can be using the live lookup path.

### Policy confirmation

Portal edits publish locally as part of the management operation. Each
instance observes PostgreSQL independently using the existing request
snapshot poll. A standby still has to win ownership and validate its view
before it can serve. Never edit tables directly to propagate a change.

When the policy generation or import revision advances, the owner reads
grants, groups, resources and subjects from one checked database snapshot.
For an import change that same read includes the full catalog and encrypted
transport slots. The owner closes the transaction before building the
replacement. It validates the combined graph with the activation checks.
For an unchanged import in the same configuration, the owner can reuse its
descriptor and executable after comparing the full stored record and
credential contract. It still checks the transport material from the new
snapshot. The owner prepares discovery data before publishing the graph in
one operation. This keeps the same owner, listener, queues and configuration.
No configuration file is reread.

The last confirmed policy stays eligible within its original freshness
limit while a replacement is prepared. A grant removal observed through
PostgreSQL takes effect at publication. A grant edit alone keeps the
request cache warm. Credential, resource and import evidence is checked
independently. A disabled service or changed credential can therefore stop
a particular send before the new policy is published.

A later local edit cannot be overwritten by an older read. During a burst
the owner may install a validated intermediate generation and proceed to
the next one. A management operation needing a newer basis may wait for
catch-up before any effect. It keeps its authority, version conditions and
deadline. A conflicting client version still fails. An import creation can use
the updated catalog. A prepared edit or discovery result retains its
original preconditions. Never assume a grant
deletion took effect without a successful response. Account disable and
token revocation remain available independently of the refresh queue.

A deferred write rechecks the token, any browser sign-in and the manager's
authority before it changes data. A delegated manager must retain the full
set of services admitted with the operation. Losing a delegation during
the wait can therefore refuse a write targeting another service.

The owner retries failed reads and operational build failures with backoff.
A build that takes longer than the configured age cannot be installed.
Allow enough time for a full catalog load and validation as well as polling.
With no `[postgresql].policy_max_age`, stale grants can remain usable indefinitely
during a persistent read failure. Set a limit to bound that risk. Age is
measured from the start of the last successful check or installed
candidate read. Detecting a change, retrying it or publishing a local edit
does not reset the clock. Replacing a connection or reopening admission on the same
ownership term does not erase a completed check. A read spanning either
change is discarded. A new term starts without evidence. Broker checks
elapsed time locally. With a limit set, Broker
refuses new work requiring managed policy before initial confirmation
and after expiry until a check succeeds. This includes imported services
and gateways.

A request that waited for admission, membership or scope resolution uses
the current managed policy at its final decision. A grant removal before
that decision takes effect. A compatible label or rate edit keeps the
original request, queue deadline and rate history. If a change invalidates
the selected account, action, route or material, the Broker refuses that
selection before dispatch. It never substitutes another credential or
automatically replays a write. Authorized transfers keep their independent
ownership and credential safeguards.

The request view can lag a portal update, or be unavailable during a
reload. An imported HTTP or gateway send then proves its selected contract
and material alongside the live ownership check. Command launch and
credential verification also check the selected service at launch.
These checks never give an older secret extra time to run.

A cancelled or interrupted validation supplies no proof about the graph.
The owner retries an operational failure under the original age limit.
If two checked reads of the same authoritative graph fail validation,
the owner refuses managed decisions even with no age limit. Inspect
`broker_policy_refresh_invalid` for the rejected generation, import revision,
reason and, where known, service ID. A missing encryption key or a transport
slot that cannot be decrypted can invalidate the entire candidate. Distribute
and approve the required keys on every instance before using a new key.
Correct the underlying configuration or data through supported management
operations and verify that a validated replacement installs. A broken graph can prevent even an unrelated grant
edit. Use the stopped recovery procedure if a valid repair cannot be
published. A confirmed regression, lost authority, contradictory write
receipt or uncertain publication still requires fresh activation. Do not
replay a write whose outcome is uncertain.

A ready Broker can return HTTP 503 for affected requests. Expiry alone does
not change readiness, release ownership or trigger takeover. Inspect
[`result.managedStorage`](http-api.md#admin-config-reload-and-status) on
the serving Broker. Check `policyConfirmation.available` even when a check
is pending or delayed. Watch `broker_policy_confirmation` events for delays,
expiry and recovery. Use `broker_policy_refresh_failed` and
`broker_policy_refresh_installed` to track retries and progress. A
`candidate_expired` failure means preparation exceeded the permitted age.
Investigate `broker_policy_refresh_validation_panicked` immediately. An
interrupted validator never confirms a new policy or extends its deadline.
Check PostgreSQL connectivity, slow snapshot reads and
data pool contention.

### Usage times

Token and personal credential `lastUsedAt` values are approximate for
snapshot hits. Broker combines reports in a bounded, in-memory queue and
normally updates an active record at most once per five minutes. It
checks the exact credential version before writing. Contention, outages,
queue pressure, shutdown or takeover can lose a report. The worker gives
each batch half a second. It discards failed reports and lets the next
use submit a fresh timestamp. A reporting failure does not fail the
original request. Stored audit events can provide additional detail on
individual operations. Both sources can have gaps. Usage reporting does
not advance the snapshot
revision or change the expiry and rotation rules for application grants.

### Audit delivery

With SQLite or JSONL, startup validates private files, schema where applicable
and locks. For shared PostgreSQL history, run `audit verify` on each candidate
with its service login. The type and store UUID are approved together.
Endpoint and credential files can differ. Delivery is independent
of activation, configuration publication, snapshot use, lease renewal and
readiness. A delivery fault alone cannot cause a handoff. Ordinary operations
continue during an outage. With auditing enabled, two administrative
plaintext reveals require a confirmed attempt before decryption. See
[audit operations](operator-guide.md#audit-operations).

Use the serving host's `config.status` to monitor `result.audit.delivery`
separately from `result.ownership`. Collect diagnostics on every host.
The old owner can finish a bounded writer drain after releasing the lease.
Its queue and counters stay with that process. A crash can lose pending
events. Compare node IDs, timestamps and request IDs across a handoff.

- For local files, collect each host's history separately. Restart a SQLite
  search on the new host if its database rejects a previous cursor.
- With PostgreSQL, the new owner can read the same committed history.
  A draining writer can add events that sort before the current page.
  Refresh without a cursor to check for late commits. Separate pools isolate
  readers and writers from managed traffic, but a shared database host or
  network outage can still affect both services.

## Route and monitor traffic

Use an ordinary public-listener readiness check on **each backend**, even
while it returns 503. Forward client and gateway traffic only to the
corresponding backend with HTTP 200 readiness. Check gateway reachability
separately. A TCP accept or a successful liveness check alone cannot
select a serving backend. Disable transparent retries of interrupted
operations. Keep the load balancer from serving a backend solely because
all its peers failed their checks.

**Readiness means this owner can accept eligible requests.** During a
database outage, a request using a verified snapshot can succeed
while an operation requiring live storage returns 503 on the same host.
Monitor database connectivity separately from the load balancer.

* Every readiness request checks the local role, stop state, admission
  generation and lease reserve. A standby returns 503 without doing
  storage work for the probe. The active owner can share successful spool
  and local credential checks for one second. Probes never check the audit
  writer, start a database query or wait for an integrity scan.
* Every new ownership term requires a fresh PostgreSQL login. The active
  owner checks again about every five seconds using current credentials
  and trust files. It also checks approval, ownership and the schema
  ledger through the ordinary data pool. A successful check normally
  covers up to 20 seconds.
* The owner can refresh contact if a **new** TCP connection is refused, times
  out or reports the host or network as unreachable. PostgreSQL's explicit
  connection limit at login (SQLSTATE `53300`) also qualifies. The same
  driver must already have completed a fresh login in this term. The
  owner must still confirm authority through its regular data pool and
  pass all local dependency checks. Fresh login probes continue on
  schedule. This never extends the lease. Investigate
  `broker_postgresql_connection_limit` or
  `broker_postgresql_probe_dial_unavailable` even while traffic is flowing.
* A handshake timeout or a read-only server during promotion cannot
  refresh contact. A rejected login, invalid TLS material or a protocol
  violation withdraws readiness immediately and requires a fresh
  successful login. PgBouncer 1.25.1 can report `08P01` for both exhausted
  client slots and an incorrect password. Reserve client slots for probes
  and replacement connections.
* During a possible shared outage, a timeout, transport failure or
  read-only server can leave the route ready while the same owner can
  still admit new requests. This requires valid local dependencies and
  integrity evidence. It allows up to 25 extra seconds for previously
  valid contact evidence in that admission generation. No failed check
  refreshes a timestamp. The lease reserve still closes admission.
* To distinguish a data-only outage, the Broker waits for a confirmed
  renewal that **started after** the first transient failure. A subsequent
  failed data check then counts against the owner. Two such failures
  withdraw readiness and four cause the process to drain and yield. A
  successful check resets its failure count. A failed local check or
  invalid material cannot use this grace period.
* A new owner requires a full managed integrity and key check. The active
  owner schedules the next pass about a minute after completion on a
  separate reader. A pass has up to ten minutes. When the same process
  reconfirms the same live ownership term, it repeats schema admission and
  checks contact and local dependencies. It can reuse the last completed
  scan of the same loaded settings and keys. A catalog-only import edit or
  confirmed compatible patch approval also preserves that scan. It still
  expires 675 seconds after its original completion.
* Before closing admission for a reload, the owner checks whether the
  candidate is missing a referenced encryption key or has changed the
  bytes under a referenced key ID. Fix a refused candidate while the
  previous configuration keeps serving. After approval and reconciliation
  the owner checks the resulting store again before publication. A
  transient database failure during that final read permits one more
  check within the remaining reload admission budget. This does not
  repeat reconciliation writes. Only the published configuration can
  use the result. The endpoint and login cannot change on reload, so unexpired
  contact evidence still applies. A long reload may require a new contact
  check. A key change, rewrap or known integrity failure requires a
  new scan. A failed release approval requires a fresh contact and
  authority check. Readiness requests never start full scans. Test the
  largest retained store over the actual network and allow for scan time
  during activation and reload.

Readiness controls routing. A failed dependency check can turn it off
while the lease is still confirmed. A request already routed to that
backend can still finish if it needs none of the failed dependencies.
The Broker checks authority independently of probe results, including on
persistent connections. Evidence of displacement or incompatible approval
can stop admission before the normal deadline.

### Optional handoff when the proxy loses the owner

A backend can lose its path to clients while continuing to renew through
PostgreSQL. Ordinarily the owner stays in place. Restore the path or stop
that owner when a healthy alternative exists. For automatic handoff on
this particular failure, configure [trusted route checks](configuration.md#deployment)
on every candidate. Use these only if probes identify the **traffic-serving**
proxy and traverse the same backend paths as client traffic.

1. Protect the backend network and allowlist the actual socket peers.
   Strip `X-Broker-Route-Check` from client traffic at every ingress.
   A forwarded address is insufficient. The marker is a routing signal
   and does not grant data access.
2. About every two seconds, send an unmarked `GET /v1/readyz` to each
   backend. After receiving 200 **or 503**, send another
   `GET /v1/readyz` to that same backend with exactly one
   `X-Broker-Route-Check: confirmed` header. Require 200 on this second
   exchange to route traffic. Omit the second request if the first times
   out. This also detects a broken return path. A balancer supporting
   [sequential HTTP checks](https://docs.haproxy.org/3.2/configuration.html#4.2-http-check%20connect)
   can implement the sequence.
3. Verify that the owner and standbys receive confirmations. Three
   confirmations spaced one to four seconds apart can qualify a compatible
   standby to offer takeover. After at least 20 seconds of ownership and
   20 seconds without confirmations, an owner can drain and yield to an
   eligible candidate with a recent offer. PostgreSQL still arbitrates
   the claim. With no recent offer the owner keeps renewing.

An idle proxy that can still reach the owner can mask a failure of the
serving path. A failure between clients and the proxy can leave all
backend checks healthy. Test from outside the proxy and alarm on route
loss even when optional handoff is enabled.

## What clients experience

| Event | Expected behavior |
| --- | --- |
| Clean owner stop | A gap while work drains, an eligible candidate claims, the new runtime starts and probes pass. |
| Owner loses PostgreSQL | Calls needing live storage can fail immediately. Eligible operations can continue until the lease reserve. Once the database lease expires an eligible candidate can take over, even if nobody can contact the previous site. |
| All sites lose PostgreSQL | No candidate can acquire fresh authority. The same process can recover a still-live term or retire it and win a new generation after expiry. |
| Owner loses only its ingress path | Clients may see an outage while the owner continues renewing. Use the optional route signal or intervene as described above. |
| Former owner returns | It must confirm its exact term or retire it. A later generation supersedes every earlier one. A returning process cannot clear its successor's lease. |

The lease lasts 30 seconds. Renewal normally starts every five seconds.
After a connection failure or a read-only response, the owner waits
roughly a second between attempts within the existing local deadline.
It must lock the ownership row, verify the schema and deployment approval
again and confirm the same unexpired term. Only a confirmed renewal
extends the local deadline. This recovery never resubmits a business
operation.

Times below run from **before the last confirmed exchange**, including
the time spent waiting for the database. A cut shortly after renewal can
leave about 22 seconds for eligible requests. A cut just before the next
renewal can leave about 17 seconds. Slow exchanges can leave less.

| Elapsed | If renewal has not succeeded |
| --- | --- |
| About 22 seconds | Withdraw readiness and refuse new work and outbound sends. Reserve the final three seconds of local authority for in-flight transfers. A timely confirmation can reopen admission. |
| About 25 seconds | Suspend and interrupt remaining transfers. Preserve a five-second safety margin before database expiry. Even the same term requires fresh checks and a new admission generation after suspension. |
| Database expiry | An eligible candidate can claim a new generation. Even a sole Broker must win a new term and pass activation checks to serve again. |

Eligible standbys usually poll every 4.5 to 5.5 seconds. After retiring
because of a local failure the former owner waits six seconds to give
other candidates a poll before trying again. These are internal timings.
**There is no fixed recovery time.** In isolated exercises a clean switch
took seconds and a site partition took tens of seconds. A long drain, database recovery,
conflicting locks, slow integrity checks or probe thresholds can add
substantially more. Measure last successful response through first
successful response on the actual client path.

Monitor time on every possible primary and Broker host. Expiry uses the
[PostgreSQL clock](https://www.postgresql.org/docs/16/functions-datetime.html#FUNCTIONS-DATETIME-CURRENT)
and the Broker measures elapsed time locally. It uses a
[monotonic clock](https://doc.rust-lang.org/std/time/struct.Instant.html)
and, on Linux, [`CLOCK_BOOTTIME`](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)
to include time spent suspended. A forward wall-clock step can shorten
local validity. A backward step cannot extend it. The Broker checks time
at use and runs an idle watchdog about once a second.

A database clock jump forward can consume the safety margin. A jump
backward can delay takeover. Restoring a VM with all guest clocks stale
can let an old process act after another owner takes over. Stop the
Broker before suspending or restoring a host. Start a fresh process after
resumption and keep saved process images out of the deployment.

* A client can receive 502, 503, 504, a disconnect or a partial stream.
  Broker sends `Connection: close` when refusing an HTTP/1 upload before
  routing it. Reconnect before the next request on that hop. A proxy can
  keep the client connection open while the selected backend changes.
  Keep valid browser cookies during transient failures. A session
  retained in the shared store can be checked by the successor. Ordinary
  expiration, revocation and reauthentication rules still apply.
* During a [compatible patch rollout](postgresql-commands.md#roll-out-a-compatible-patch),
  a browser can fetch the page from one build and request its script after
  another takes over. If the script name changed, the browser can receive
  HTML in place of JavaScript and show an empty page. Reload the page when
  the new owner is ready. A tab already running the portal can keep its
  session. Verify the outcome of an interrupted save before submitting again.
* Reinitialize HTTP MCP sessions and start fresh transfers when appropriate.
  The successor never resumes a stream, forwards a stranded request or
  replays an operation. A command or upstream request already dispatched
  can still have effects after takeover. Database ownership cannot terminate
  a remote process or undo an external action.
* A [Broker refusal before routing](http-api.md#unavailable-during-a-change-of-owner)
  with `executionState: "not_dispatched"` and `retrySafe: true` covers
  only the attempt that received that reply. Respect `Retry-After: 1`
  and apply increasing delays on repeated refusals. Another attempt
  through the proxy or on a previous owner may still have executed.
* For an uncertain write, keep request IDs, inspect durable state and check
  shared history or records on the original host and the upstream result.
  Missing records leave the outcome unknown. Use a supported
  idempotency mechanism or establish the outcome before trying again.
  A proxy error or a lost response alone cannot prove that nothing ran.

If a PostgreSQL commit reply is lost, the owner checks the
[mutation receipt](database.md) under the exclusive writer guard. Its own
receipt confirms the write. The exact previous receipt confirms rollback.
An empty table counts as a match only if it was empty before the write.
If the check fails, the Broker keeps affected cache entries invalid and can
retry the check without a new request. A conflicting receipt or an
unexpectedly missing row logs `broker_mutation_receipt_mismatch` and
requires a fresh activation through the normal election. The Broker never
replays the mutation. A successor cannot use this single receipt to settle
the previous owner's outstanding requests.

## Process supervision

**systemd.** Use one unit per process and preserve local state across
restarts. Give the service a finite drain budget with
`--shutdown-timeout-ms`. Allow the runtime's additional blocking-task
shutdown period and a scheduler margin in
[`TimeoutStopSec`](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#TimeoutStopSec=).
For the default 30-second Broker budget allow more than 60 seconds.
Keep a planned stop stopped until the successor is ready. Restarting an
unready standby in a loop removes recovery capacity.

**Kubernetes.** Keep every candidate's local audit files, spool, socket and
identity separate. Run the Broker as the process that receives termination
signals. Allow enough [termination grace](https://kubernetes.io/docs/concepts/workloads/pods/pod-lifecycle/#pod-termination)
for the same shutdown budget plus any hooks. Point
[startup and liveness probes](https://kubernetes.io/docs/tasks/configure-pod-container/configure-liveness-readiness-startup-probes/)
at `/v1/healthz` and the Service readiness probe at `/v1/readyz`.
Check that only the elected pod receives new Service traffic. Configure
adequate startup time and distribute candidates across failure domains.

Only one pod normally becomes Ready. A controller waiting for every
replica to become Ready can stall a [rolling deployment](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/).
Use independent candidate lifecycles or a rollout procedure that explicitly
checks standby eligibility, moves the owner and verifies the route before
retiring old candidates. Avoid a disruption policy requiring multiple
simultaneously Ready Brokers. Leave optional proxy markers disabled where
ordinary platform probes cannot establish the serving route.

## Changes and incident response

* Stage the exact target settings and keys on a standby. On Unix,
  `SIGUSR2` there validates and stages local files. The standby cannot
  approve them. If a release request is present at the configured approval
  path, the standby rejects the signal. A candidate staged ahead of approval
  is temporarily ineligible. Keep another aligned spare if that interval
  matters.
* Use [authorized reload](operator-guide.md#config-reload-operations)
  on the owner. Verify approved and applied revisions and completed
  reconciliation in authenticated `GET /v1/admin/config/status`.
  A pending revision requires the exact approved files and successful
  reconciliation before serving. Align the remaining standbys. Follow
  [compatible patch admission](postgresql-commands.md#roll-out-a-compatible-patch)
  separately. A release request at the configured path changes the
  meaning of the active owner's process reload signal.
* Monitor external route success, per-node readiness, last confirmed
  renewal, generation changes and each standby's waiting events. Investigate
  frequent elections, pending approval, stale or absent summaries,
  `broker_ownership_ineligible`, `broker_renewal_retry`, `broker_renewal_failed`,
  `broker_readiness_check_failed` and `broker_ownership_drain_incomplete`.
  Collect each host's delivery diagnostics. Rate counters and process-local
  sessions do not transfer between hosts.
* If no backend is ready, check primary reachability, role, TLS,
  credentials, schema and deployment approval with the exact staged
  build. Check local files, storage and the proxy's view of each path.
  Allow conflicting transactions to settle. Never clear the lease row
  by hand. If distinct processes appear ready concurrently, stop routing,
  verify that there is just one writable authority and reconcile durable
  and external outcomes before restoring service.
