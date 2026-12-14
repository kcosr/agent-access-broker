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
3. Give the process private writable audit and upload-spool paths. On Linux
   choose a distinct local socket path if enabled. Set a useful diagnostic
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
clean drain. Wait for a new ready owner and test through the client route.
Restarting the original process makes it a candidate again. There is no
automatic move back to the previous site. With several eligible standbys
any of them can win.

## Route and monitor traffic

Use an ordinary public-listener readiness check on **each backend**, even
while it returns 503. Forward client and gateway traffic only to the
corresponding backend with HTTP 200 readiness. Check gateway reachability
separately. A TCP accept or a successful liveness check alone cannot
select a serving backend. Disable transparent retries of interrupted
operations. Keep the load balancer from serving a backend solely because
all its peers failed their checks.

* The Broker checks the local role, stop state, admission generation and
  conservative lease deadline on every readiness request. A standby skips
  storage work. Healthy lightweight dependency results can be shared for
  one second. These checks cover audit, spool, credentials and a managed
  schema read.
* Each new ownership term requires a successful fresh PostgreSQL login.
  The active Broker checks again about every five seconds using the
  current credentials and trust files. Contact evidence lasts at most
  20 seconds. Persistent failures withdraw readiness and can cause the
  process to yield ownership.
* An owner can stay ready if a **new** TCP connection is refused, times
  out or reports the host or network as unreachable. PostgreSQL's explicit
  connection limit at login (SQLSTATE `53300`) also qualifies. The same
  driver must already have completed a fresh login in this term. The
  owner must still confirm authority through its regular data pool and
  pass all local dependency checks. A stalled or failed dependency check
  counts against readiness and cannot refresh contact. Once the dependency
  recovers, the owner can use its previously verified login for the next
  check in the same term. Fresh login probes continue on schedule. This
  never extends the lease. DNS failures, TLS or login timeouts, credential
  and role errors, a read-only server and ambiguous protocol failures
  require a successful fresh login before the exception
  can apply again. PgBouncer 1.25.1 can report `08P01` for both exhausted
  client slots and an incorrect password. Reserve client slots for probes
  and replacement connections. Investigate
  `broker_postgresql_connection_limit` or
  `broker_postgresql_probe_dial_unavailable` even while traffic is flowing.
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
Once authority becomes uncertain the process rejects new business work,
including requests on persistent connections. The Broker rechecks managed
authority independently of probe results.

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
| Owner loses PostgreSQL | Storage calls can fail immediately. A missed renewal can suspend new work before expiry. If the lease expires an eligible candidate can take over, even if nobody can contact the previous site. |
| All sites lose PostgreSQL | No candidate can acquire fresh authority. The same process can recover a still-live term or retire it and win a new generation after expiry. |
| Owner loses only its ingress path | Clients may see an outage while the owner continues renewing. Use the optional route signal or intervene as described above. |
| Former owner returns | It must confirm its exact term or retire it. A later generation supersedes every earlier one. A returning process cannot clear its successor's lease. |

The lease lasts 30 seconds. Renewal normally starts every ten seconds,
with a five-second local safety margin. If the renewal connection breaks,
the owner can make one fresh attempt within the existing local deadline.
It must lock the ownership row, verify the schema and deployment approval
again and confirm the same unexpired term. Only a confirmed renewal extends
the local deadline. This recovery never resubmits a business operation.

Eligible standbys usually poll every 4.5 to 5.5 seconds. After retiring
because of a local failure the former owner waits six seconds to give
other candidates a poll before trying again. These are internal timings.
**There is no fixed recovery time.** In isolated exercises a clean switch
took seconds and a site partition took tens of seconds. A long drain, database recovery,
conflicting locks, slow integrity checks or probe thresholds can add
substantially more. Measure last successful response through first
successful response on the actual client path.

Monitor time on every potential primary. Expiry uses the
[PostgreSQL clock](https://www.postgresql.org/docs/16/functions-datetime.html#FUNCTIONS-DATETIME-CURRENT)
and the Broker estimates remaining time with a local
[monotonic clock](https://doc.rust-lang.org/std/time/struct.Instant.html).
A database clock jump forward can consume the safety margin. A jump
backward can delay takeover. System suspend can leave local timers behind.
Stop the Broker before suspending a host. Start a fresh process after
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
  the original host's audit and the upstream result. Use a supported
  idempotency mechanism or establish the outcome before trying again.
  A proxy error or a lost response alone cannot prove that nothing ran.

## Process supervision

**systemd.** Use one unit per process and preserve local state across
restarts. Give the service a finite drain budget with
`--shutdown-timeout-ms`. Allow the runtime's additional blocking-task
shutdown period and a scheduler margin in
[`TimeoutStopSec`](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#TimeoutStopSec=).
For the default 30-second Broker budget allow more than 60 seconds.
Keep a planned stop stopped until the successor is ready. Restarting an
unready standby in a loop removes recovery capacity.

**Kubernetes.** Keep every candidate's audit storage, spool, socket and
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
  `broker_ownership_ineligible`, `broker_renewal_failed`,
  `broker_readiness_check_failed` and `broker_ownership_drain_incomplete`.
  Collect each host's audit separately. Rate counters and process-local
  sessions do not transfer between hosts.
* If no backend is ready, check primary reachability, role, TLS,
  credentials, schema and deployment approval with the exact staged
  build. Check local files, storage and the proxy's view of each path.
  Allow conflicting transactions to settle. Never clear the lease row
  by hand. If distinct processes appear ready concurrently, stop routing,
  verify that there is just one writable authority and reconcile durable
  and external outcomes before restoring service.
