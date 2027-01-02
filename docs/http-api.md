# HTTP API reference

Ordinary runtime catalogs use `agent-access.catalog.v3`. Every service includes
`scopedMcpReady`; every action includes `scopedMcpName` as an exact name or null.
These fields describe service-specific MCP projection only; canonical action IDs,
grants, invoke routes, and send envelopes are independent of that projection.
Catalog-dependent clients must support `agent-access.catalog.v3`. Missing required
metadata is a contract error.

This document describes the Agent Access Broker's HTTP surface: the listeners
and routes, the request-id requirement, the response envelopes, decision
semantics, the full reason-code table, the HTTP-status to outcome to CLI-exit
mapping, and raw-download negotiation.

The broker is the only component that holds upstream credentials; the HTTP
responses do not return broker-held execution credentials. Deliberate GitLab
token issuance/rotation actions return the newly issued token under explicit
sensitive-output contracts; see [issued credentials](#deliberately-issued-gitlab-credentials). For the
request lifecycle, identity, policy, credential, and audit models, see
[design.md](design.md). For the CLI that calls these endpoints, see
[cli.md](cli.md).

## Listeners and route surface

The broker always runs one public listener. It can also bind an optional
gateway listener with `agent-access-broker serve --gateway-listen <addr>` for
host-matched protocol traffic. Each independently supports HTTP or native HTTPS
without changing its routes. HTTPS uses TLS 1.2/1.3 and negotiates HTTP/1.1 or
HTTP/2 through ALPN; see [listener TLS](operator-guide.md#listener-tls).

```mermaid
flowchart TB
    subgraph Public["Public listener (--listen, default 127.0.0.1:8787)"]
        direction TB
        H["Health/discovery/spec: /v1/healthz, /v1/readyz, /v1/me, /v1/capabilities, /v1/services, /v1/spec/*"]
        I["Invoke: POST /v1/invoke/{service}/{action}"]
        M["Downstream MCP: /mcp, /mcp/{service}, protected resource metadata"]
        B["Browser auth + portal: /v1/auth/*, /ui"]
        O["Applications: /.well-known/oauth-authorization-server, /v1/applications/*"]
        S["Self-service: /v1/credentials/*, /v1/tokens/*, /v1/audit/*"]
        A["Admin management: /v1/admin/principals, /rights, /tokens, /credentials, /store/status, /audit/*"]
        C["Admin config operations: /v1/admin/config/status, /reload"]
    end
    BodyCap["Pre-body admission, route byte caps, idle and total receive deadlines"] --> Public
    McpCap["MCP streamed request and complete-message response limits"] --> M
    AdminAuth["Management auth\n(admin changes; admin/auditor status reads; explicit classless admin)"] --> C
    Sig["SIGUSR2 (Unix)"] -. same reload admission path .-> C
    subgraph Gateway["Gateway listener (--gateway-listen, optional)"]
        direction TB
        G["Host-matched gateway dispatch only"]
    end
```

*The public listener carries both the data-management routes and config
reload/status routes; Unix `SIGUSR2` is the non-HTTP reload trigger for
service-manager integration.*

### Public listener

The public listener serves health, discovery, authenticated runtime specs,
invoke, self-service credential and token management, and the entire
admin-management family under `/v1`. Portal assets use `/ui`; the independently
enabled downstream MCP interface uses `/mcp` and `/mcp/{service}`. A
pre-extraction admission layer holds the global concurrency permit through the
request, except for health/readiness probes, bodiless portal assets, and MCP's
independent admission. Anonymous control-plane bodies use at most one quarter of
global capacity (minimum one); verified management callers bypass that pool and
its source slots, with a per-principal body limit before extraction instead. Bodiless writes
skip body slots, including owner token pause/revoke. Browser-auth bodies are capped at 16 KiB and control-plane
JSON/management bodies at 1 MiB. Authenticated imported-document uploads allow
4 MiB; anonymous requests to that route retain the 1 MiB cap. All are additionally
bounded by the configured transfer and startup hard caps. Invocation JSON retains the transfer cap for supported
inline content. Auth and other control-plane bodies have five- and fifteen-second
receive ceilings, including fifteen seconds for document uploads; a smaller
configured deadline still applies. Their timeouts
return HTTP 408 with a deadline message. Invocation timeouts retain
`body_malformed` with `request body receive deadline exceeded`. When the Broker
answers an admitted invocation before reading all of its body, such as an upload
refused after its metadata part, an HTTP/1.1 connection keeps reading and
discarding the rest after the response. It stops once 8 MiB have been read (the
received frame that crosses 8 MiB is read whole), after five seconds, at the body
cap or at the receive deadline, whichever comes first, and the request keeps its
global and per-principal concurrency slots until then. When the rest of the body
arrives within those bounds, a client still sending can read the response and
the connection stays open. Otherwise the connection closes with the body unread,
and such a client can still see a transport error instead of the response. A
body that already failed, including one over the body cap or past the receive
deadline, is not read further. Refusals before admission, including
authentication, concurrency and rate limits, never read the body; a large one
can end in a closed connection before the client reads the response. Management responses
include `Cache-Control: no-store`; internal store diagnostics stay in server logs.
MCP additionally
bounds streamed request intake and serialized protocol responses directly around
the SDK transport.

### Broker token and browser session availability

When the managed store cannot verify a Broker token or browser session, the
Broker stops the request before the protected action. This applies at initial
lookup and when the original credential is checked again after membership
renewal or a rate-limit wait. A failed recheck keeps any invocation charge
already made. A new request with the same credential can succeed after
recovery if it is still valid.

On the public API this failure returns HTTP 503 `identity_unavailable`.
Invocation and discovery errors use `broker` / `request.admit` and
`decision = "error"`. Authentication and management routes retain their
own operation and submit an anonymous denial. Admission limits can still
return 429.
Logout retains its specific store error if lookup or revocation fails.

| `GET /v1/auth/session` | HTTP | Cookie | Audit |
| --- | --- | --- | --- |
| No session cookie | 200, `authenticated=false` | Unchanged | None |
| Verified session | 200, `authenticated=true` | Unchanged | None |
| Malformed or rejected session | 200, `authenticated=false` | Cleared | Anonymous |
| Verification unavailable | 503, `ok=false`, no result | Unchanged | Anonymous failure |

The portal offers Retry when the initial session check fails. A 503 during
use leaves the session in place. Keeping the cookie does not extend its
lifetime or authorize a request from cached information.

### Downstream HTTP MCP

Enable `[mcp]` with a canonical public URL such as `https://broker.example.com/mcp`.
The same public listener serves the endpoint using native HTTPS or trusted HTTPS ingress. It is
reserved and returns 404 when disabled; there is no `/v1/mcp` alias or separate
MCP port. Existing local stdio MCP remains the interface for local request files,
uploads, downloads and environment/file secret sources.

`/mcp/{service}` selects one canonical service ID and exposes raw provider names.
All routes share the same endpoint, quotas and admission machinery. Paths must
use the exact canonical spelling: encoded aliases, trailing slashes and extra
segments are rejected without redirects. Supported query parameters are literal
`preferredOutputContentFormat=markdown|text|adf|storage`,
`includeTextCopy=true|false` and `outputSchemas=on|off`, each at most once in any
order. Empty values or segments, malformed values, encoded aliases, repeated
keys and unknown keys return HTTP 400. Trusted-username ingress retains its
audited `identity_assertion_invalid` admission envelope. `includeTextCopy=false`
returns tool results
with `content: []` and complete `structuredContent`, preserving `isError` and
`_meta`. All three settings apply per request, independently of the session.
For each setting, use the query value when present, then the issuing
application's setting when one of its Broker tokens authenticates the
request, then the normal fallback. This includes a Broker token relayed
by a trusted caller. The Broker fallbacks are `[mcp].output_schemas`
(built-in `"off"`) and `[mcp].include_text_copy` (built-in `true`). For
content format, the fallback is the service preference, then Markdown.
The application lookup affects presentation only. OpenAPI shows the Broker
configuration's fallback values from the admitted snapshot. See
[application MCP defaults](mcp.md#application-presentation-defaults),
[output schemas](mcp.md#output-schemas) and
[text copies](mcp.md#tool-result-text-copies).
Unknown, hidden,
disabled, unready and gateway targets receive the same unavailable diagnostic
after authentication. Session bindings include the selected view; cross-view
POST/cancellation/DELETE cannot use or close the original session. Existing
authenticated sessions retain ping, cancellation and DELETE after a service
becomes unavailable; list/call/helper requests use current authorization.

While [MCP sign-in](mcp.md#sign-in-from-an-mcp-client) is available,
every 401 on either MCP endpoint carries a Bearer challenge with
`resource_metadata` set to the corresponding metadata URL. This applies
before method and protocol checks, including for unauthenticated `GET` and
`HEAD`. It preserves the ordinary 401 body and other headers.

| Method | Route | Result |
| --- | --- | --- |
| GET | `/.well-known/oauth-protected-resource/mcp` | Protected resource document for `[mcp].public_url` |
| GET | `/.well-known/oauth-protected-resource/mcp/{service}` | Document for `[mcp].public_url` with the service path appended, for any syntactically valid service name |

The routes are unauthenticated and outside the catalog and OpenAPI. The
documents contain `resource`, `authorization_servers` with the one issuer,
`bearer_methods_supported: ["header"]` and `scopes_supported: ["broker"]`.
They use `Cache-Control: max-age=300` and return 404 when sign-in is
unavailable. The 401 challenge and metadata `resource` preserve an accepted
MCP query verbatim. An invalid query returns 400 on the metadata routes and
is omitted from an MCP 401's pointer. See the
[header and document examples](mcp.md#protected-resource-metadata).

The HTTP endpoint uses MCP `2025-11-25` Streamable HTTP. POST handles
initialization, discovery, tool calls and cancellation notifications. DELETE
closes the caller's session and returns 202 without a response body; it does not
roll back admitted operations. GET returns
405 with `Allow: POST, DELETE`; there is no standalone notification stream or
response replay. Successful messages use JSON-RPC JSON or request-scoped SSE;
notifications receive 202 without a response body. They are not REST broker
envelopes. Provider envelopes are carried inside MCP tool results.

Every request authenticates an invocation identity using either
`Authorization: Bearer <token>` from a configured machine-identity source or
[managed workspace identity](managed-identity.md) through a named trusted caller.
Trusted username mode uses `X-Agent-Access-User` plus either a direct caller bearer
in `Authorization` or a relayed caller bearer in
`X-Agent-Access-Caller-Authorization`. The caller selects the namespace; an enabled
exact-name binding selects an active unpaused human. The user header selects this
mode before ordinary credentials and is rejected outside HTTP MCP. Both fields
must be repeated on every request. All request trailer declarations and actual
trailers are rejected before dispatch; see [MCP](mcp.md#request-header-and-body-restrictions).
Managed `agent_invoke` tokens and static bearer principals are supported; browser cookies and management token classes
are not MCP identities. Missing/invalid credentials return 401. Unknown, expired,
and wrong-owner sessions return the same 404. Session IDs are routing state,
not bearer authority. Clients should send the negotiated `MCP-Protocol-Version`
after initialization; a conflicting supplied version is rejected. A session-bound
request may omit the version header because the selected profile is known.

Only JSON provider actions are executable tools on this transport, alongside the
six discovery helpers. Discovery may describe other Broker capabilities, but
multipart/raw actions have no HTTP `mcpTool`. Resource grants are checked again
on invocation. Each action tool call counts once against the caller's
[service invocation limit](#rate-limits); protocol messages and discovery
helpers do not count. MCP generates Broker correlation IDs when the caller does not
supply `X-Agent-Access-Request-Id`.

Native MCP operations retain their originating `http.request` span through
admission and terminal audit, including service/action, principal and Broker
correlation fields. The span's `http.statusCode` describes the MCP HTTP carrier
(200 for delivered tool outcomes); `broker.statusCode` separately describes the
canonical Broker outcome, such as 403 for a denied invocation. The shared core
`invoke_completed` event continues to report the canonical Broker status.

Caller-visible OpenAPI describes `/mcp` and `/mcp/{service}` when enabled. The REST action catalog's
route list and JSON `send` schema intentionally exclude it: use an MCP client,
not a generic REST response-envelope operation. See [MCP setup](mcp.md) for client
configuration, file-workflow boundaries, sensitive inputs and response budgets.

### Trusted execution-context ingress

`X-Agent-Access-Context` is an attested attribute supplied by a configured
[trusted caller](trusted-callers.md), authenticated with
`X-Agent-Access-Caller-Authorization: Bearer <credential>`. Any context or
`X-AW-Identity-Token-SHA256` assertion requires a valid caller. Every supplied
caller credential is validated, including alongside ordinary Broker tokens and
on public/browser routes. It never supplies a principal by itself. Transport-aware
matching rejects a direct-only caller secret in this dedicated header on every
route. Direct username MCP callers use fixed context and omit the context header.

Asserted callers must provide one approved context on governed requests; fixed
callers receive their configured context and must omit the context header.
Header-free direct clients retain the configured direct default (or built-in
`default` if the section is absent). Context is never inferred as `internal`.

The [pre-dispatch failure contract](trusted-callers.md#http-failures-before-provider-dispatch)
defines correlated `broker/caller.authenticate`, `broker/identity.authenticate`,
`broker/context.authorize`, and `broker/request.admit` responses. Only the exact
documented decision/status/reason combinations prove that provider dispatch did
not occur; an arbitrary HTTP 401, 429 or 503 does not. Service ID `broker` is
reserved against provider, imported-service and Git gateway registration.

Execution context is resolved for invoke, HTTP MCP, the Git gateway,
`/v1/capabilities`, all `/v1/services` discovery routes, and caller-visible runtime
specs. It is deliberately not resolved for health/readiness, browser
auth/OIDC, `/v1/broker/status`, portal assets, ordinary credential/token/admin
management, or admin `visibility=all` specs. `/v1/me` never requires it: it
resolves the context only to filter `serviceLimits`, which is empty when the
context is missing, invalid, or denied by the caller's token. Policy-dependent
management helpers use a context-independent union of the target principal's
active grants.

### Gateway listener

The optional gateway listener serves only gateway dispatch for configured
`gateways.<service>.broker_hosts`. It does not mount `/v1`, `/ui`, browser
auth, self-service, or admin management routes. Unknown gateway hosts and
matched hosts whose paths do not classify to a gateway action return plain-text
gateway errors rather than `ResponseEnvelope` JSON.

The gateway listener does not expose gateway-local health or readiness routes.
There is no `/gateway-healthz` or `/gateway-readyz`; use the public
`/v1/healthz` and `/v1/readyz` endpoints for process/runtime state and TCP or
edge-proxy checks for gateway-port reachability.

Gateway requests may omit `X-Agent-Access-Request-Id`; the broker generates a
synthetic agent request id when it is absent. If the header is present, it must
use the same request-id grammar as public invoke requests. Gateway responses
include `X-Agent-Access-Broker-Request-Id`; broker-denied gateway errors also
include `X-Agent-Access-Reason-Code` when a stable reason code is available.
Audited gateway operations include `source.agentRequestIdGenerated` to
distinguish caller-provided request IDs from broker-generated request IDs.
Git HTTP gateway authentication uses Basic auth with the configured sentinel
username and a broker `agent_invoke` token as the password.
When a gateway cannot verify a Basic or Bearer Broker token, it returns
503 with `X-Agent-Access-Reason-Code: identity_unavailable` and no
`WWW-Authenticate` challenge. This also applies to a generated gateway's
final identity check before sending upstream.
The gateway listener is a distinct trusted-ingress surface and resolves
`X-Agent-Access-Context` before Basic-token lookup or Git policy planning. Its
edge proxy must be a [named trusted caller](trusted-callers.md): an asserted
caller supplies its private `X-Agent-Access-Caller-Authorization` credential and
replaces client context values with one approved assertion. A fixed caller supplies
its credential and omits the context header. Configure gateway ingress separately
from public-listener ingress. Broker consumes caller/context headers locally and
never forwards them to the upstream Git server.
For `git_http`, `GET /<repo>.git/info/refs?service=git-upload-pack` and
`POST /<repo>.git/git-upload-pack` are authorized as `repo.fetch`, forwarded to
the configured upstream base URL after final allowlist validation, and returned
as bounded raw Git smart HTTP responses. Omitted gateway body, response, and
idle-timeout settings inherit the global broker limits. Git discovery `GET`
requests with bodies are rejected before upstream forwarding. Upload-pack POSTs
may forward a single canonical `Content-Encoding: gzip` header while preserving
the body as opaque bytes; other encodings and duplicate encoding headers are
rejected. For `repo.push`, push discovery uses
`GET /<repo>.git/info/refs?service=git-receive-pack`, and
`POST /<repo>.git/git-receive-pack` parses the receive-pack command prefix
before resolving upstream credentials. Receive-pack `Content-Encoding` and all
gateway `Trailer` headers are rejected before credential resolution. Malformed
pkt-lines, denied capabilities, tag replacement/deletion, forbidden ordinary-ref
deletion, and configured denied ref patterns return plain-text gateway errors
without opening a credentialed upstream request. Creating tags additionally
requires `repo.tag.create` on the same repository, with the same independently
winning credential mode as `repo.push`; missing authority remains HTTP 403.
See [Git push validation](git-http-gateway.md#push-validation).

All four routes also accept repository paths without `.git`. The broker uses
the same canonical repository for authorization and adds `.git` when building
the upstream path, preserving any configured base path prefix. Upstreams must
serve `.git` smart HTTP endpoints; redirects are not followed. See
[Git gateway paths](git-http-gateway.md#paths-queries-and-scopes).

Credentialed gateway forwarding submits a start with `decision = allow` and
`providerAudit.gateway.phase = "started"` before sending upstream credentials.
A separate terminal submission carries upstream status, duration and
response-byte metadata. Neither submission waits for storage. Either phase
can be missing. Classifier denials for matched gateway hosts use synthetic
`action = "gateway.classify"`. This action
is not grantable policy and exists only to classify pre-auth gateway denials.
Authenticated gateway header denials after a Git action is known, including
`Content-Encoding` and `Trailer` representation-header denials, use the resolved
principal and real gateway action such as `repo.fetch` or `repo.push` with
`reasonCode = "gateway_header_denied"`.
Gateway classifier traffic is source-rate-gated before those denial audits are
enqueued, so malformed unauthenticated floods cannot bypass the source-rate
window by forcing audit appends. Every upload-pack and receive-pack POST is
charged once to the caller's [service invocation limit](#rate-limits) for the
gateway service after authentication and before policy or credential work,
including protocol v2 `ls-refs` POSTs, additional fetch negotiation rounds, and
a push's probe POST, so one fetch or clone typically costs two or more; ref
discovery `GET`s are not charged. A limit of 1 makes protocol v2 fetches
impossible. A limited pack POST returns 429 with `Retry-After` and the
rejection message as the plain-text body. An upstream 429 is passed through to
the Git client with a bounded whole-second `Retry-After`, and that request's
terminal audit record reports `upstream_rate_limited`.

After search authorization succeeds, broker audit records include
`searchAuthorization`, even when credential resolution fails before upstream
dispatch. Scalar search records contain `scopeType`, `credentialMode`,
`matchedGrants`, and `scope`. The scope is a union of clauses, each with
`included` and `excluded` resource selectors. For example, `{"clauses":[{"included":[{"kind":"all"}],
"excluded":[{"kind":"namespace","value":"engineering/private"}]}]}` permits
all repositories except descendants of that namespace. Exclusions apply only to
their own clause; a separate clause can restore an exact repository. An empty
clause list denies all resources. Selectors use `exact`, `namespace`, or `all`;
exact and namespace selectors carry `value`.

Location search records use `scope: "location"`, `scopeType`, `resourceTypes`,
`domain`, `evidenceLevel`, `credentialMode`, `matchedGrants`, `authorityDigest`,
`grantBoundaries`, and `tokenBoundary` (null when unrestricted).
Each boundary has `included` and `excluded` arrays of
`{resourceType, selector}`. `matchedGrants` and `grantBoundaries` retain all
grants from the consecutive bands selected for the collection, including the
authored exclusions and any boundary already covered by another grant. The
token boundary independently intersects the union. The digest binds the
effective authority. The evidence level (`container_only` or `complete_lineage`)
describes the checks required by that authority. Ordinary agent discovery omits
this protected audit shape.

For scalar searches, the envelope's descriptive `resourceScopes` summary is
`["*"]` if any normalized clause has an all or namespace positive selector.
Otherwise it contains sorted,
deduplicated exact values accepted by the complete predicate. A wildcard summary
can still have exclusions and never authorizes a resource. Audit retains the
complete clauses. Historical audit records remain their original stored JSON.
Command audit authority retains its separate exact resources/any-except shape.
Confluence location searches report positive space coverage in `space` and
disclosable canonical content roots in `page_location` or `blog_location`,
omitting roots provably disjoint from the token. These summaries are not a complete authorization
predicate and do not name exclusions or hidden competing roots.

Health and discovery:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/healthz` | Liveness probe (no request-id, no auth) |
| `GET` | `/v1/readyz` | Readiness probe (no request-id, no auth) |
| `GET` | `/v1/me` | Resolved identity summary and the caller's service invocation limits |
| `GET` | `/v1/broker/status` | Immutable assembly, host, SDK and compiled module identity, and contract versions |
| `GET` | `/v1/resource-types` | Registered resource types, labels, examples, supported selectors, and exclusion capability |
| `GET` | `/v1/capabilities` | Capability bundle (identity summary plus visible services) |
| `GET` | `/v1/services` | Visible services or [compact summaries](#compact-service-summaries) |
| `GET` | `/v1/services/{service}` | One service's visible capabilities |
| `GET` | `/v1/services/{service}/resource-access` | Effective local access per action/type, paginated registered references, and explicit live-listing hints |
| `GET` | `/v1/services/{service}/actions` | Action names, optionally filtered to one concrete resource |

`GET /v1/me` returns the identity summary (`principal`, `groups`,
`policyGroups` when non-empty, `authenticated`, and `readOnlyAccess` for an
attested identity, or `brokerToken: {readOnly: boolean}` for an admitted issued
`agent_invoke` token) plus `serviceLimits`: the
caller's effective [service invocation limit](#rate-limits) for each service
permitted by the request's identity, agent-token caveats, grants and execution
context, ordered by service. This policy visibility includes gateways, whose
configured allowances remain available even though ordinary discovery omits them:

```json
{
  "principal": "alice",
  "groups": ["agent-users"],
  "authenticated": true,
  "systemAttention": false,
  "serviceLimits": [
    {"service": "jira", "requests": 20, "windowSeconds": 60}
  ]
}
```

It does not say whether a value comes from a principal override or a default.
It is returned for every caller that can use `/v1/me`, including browser
sessions and anonymous callers, under both identity authorities, and `/v1/me`
is not counted as an invocation. If the [policy confirmation limit](availability.md#policy-confirmation)
has expired, `/v1/me` returns an empty `serviceLimits` list. New requests
that need managed policy for discovery or invocation can return HTTP 503
`managed_store_unavailable` until confirmation succeeds.

Authenticated callers can also request an [access summary](#access-summary).
Bare `/v1/me` skips the credential and reminder collection.

Every authenticated `/v1/me` response includes the boolean `systemAttention`.
A true value means the system needs an operator’s attention. Anonymous responses omit it. A person who must change their
password sees the notice after doing so, because `/v1/me` returns
`403 password_change_required` until then.

`accountUsernameNotice` is null unless the caller has a recorded released username
and unrevoked, unexpired personal keys from an older username allocation. The
notice gives `previousName`, `currentName` (null if no name is held) and `endedKeys`.
`previousName` is the most recently recorded release. `endedKeys` counts
unrevoked, unexpired personal keys from **all** earlier username allocations.
Application-origin keys are excluded. Names released before migration 045 were never recorded.

When the caller's principal has a Microsoft login method, the response also
includes `microsoftMembership`.

| Field | Meaning |
| --- | --- |
| `directory` | True while Graph supplies membership. Token renewal is paused. |
| `renewalEnabled` | True when the provider is enabled and configured for renewal, including while paused. |
| `groupsReceived` | True for a complete token list (including an empty list), false after overage, null without token evidence or in directory mode. |
| `validUntil` | Earliest applicable membership deadline, including any group awaiting confirmation after a change of source. Null with `groupsReceived: true` means no scheduled expiry. Null alone does not establish access. |
| `renewal` | The login method's [renewal status](#microsoft-membership-renewal), or null without a record. When renewal is enabled and directory integration is off, a missing record means a Microsoft sign-in to the Broker is needed for automatic renewal. |

With directory integration off, `/v1/me` can wait for renewal of expired
evidence and report the resulting deadline. This example shows that mode.

```json
{
  "principal": "alice",
  "groups": ["agent-users"],
  "authenticated": true,
  "serviceLimits": [],
  "systemAttention": false,
  "accountUsernameNotice": null,
  "microsoftMembership": {
    "groupsReceived": true,
    "directory": false,
    "renewalEnabled": true,
    "validUntil": "2026-10-21T18:00:00Z",
    "renewal": {
      "state": "active",
      "lastRenewedAt": "2026-10-21T10:00:00Z",
      "nextAttemptAfter": null,
      "lastFailure": null
    }
  }
}
```

`readOnlyAccess` appears only for a [trusted fingerprint identity](managed-identity.md),
the attested path REST accepts, including a forwarded application key. `true` means the path is
[read-only](managed-identity.md#read-only-paths): discovery lists only actions
classified as reads, and a write returns 403 `service_action_denied` with reason
`identity access is read-only`. Issued Broker tokens, browser sessions and other
identity sources omit it. The identity summaries in `/v1/capabilities` and the
caller-filtered runtime catalog carry the same field.

Issued invocation tokens instead report `brokerToken: {"readOnly": true}` or
`{"readOnly": false}`, using their stored restriction. The object appears only
for a strictly parsed `agent_invoke` token with an issued token ID; management
tokens, browser sessions and trusted paths omit it, including paths with
synthetic token caveats. True filters discovery to reads and refuses writes
with 403 `service_action_denied`, message `broker token is read-only`. False
adds no read-only ceiling and grants no access. `/v1/capabilities`, the caller
catalog and `agent-access auth status` expose the same distinction. Neither
summary member replaces ordinary authorization.

`GET /v1/resource-types` requires an authenticated caller (anonymous callers
receive `identity_required`, as on the spec routes) and a valid
`X-Agent-Access-Request-Id`, but no admin right, provider grant, or execution
context. It returns `{"resourceTypes":[...]}` in registration order. Every entry
includes the resolved `supportsExclusions` boolean, which defaults to `true`.
When `false`, resources of that type cannot be excluded by resource groups;
see [resource groups](resources.md#groups-and-exclusions). A type a
command import declares carries its `importedService`; one that import no
longer declares, kept for its remaining resources, is marked `removed: true`
and accepts no new resources.

`GET /v1/broker/status` requires normal Broker identity and a valid
`X-Agent-Access-Request-Id`, but no admin right, provider grant, or execution
context. Its successful response is raw JSON with `Cache-Control: no-store`
describing the running executable. This example is a release build; the module
list is shortened:

```json
{
  "assembly": {
    "name": "agent-access-broker",
    "version": "0.1.0",
    "qualification": "unqualified",
    "source": {"revision": "3c14665eb32caf14e21373a762da328ea78b79a2", "provenance": "evidence"}
  },
  "host": {
    "crate": "agent-access-broker-host",
    "version": "0.1.0",
    "source": {"revision": "3c14665eb32caf14e21373a762da328ea78b79a2", "provenance": "evidence"}
  },
  "sdk": {
    "crate": "agent-access-provider",
    "version": "0.1.0",
    "source": {"revision": "3c14665eb32caf14e21373a762da328ea78b79a2", "provenance": "evidence"}
  },
  "modules": [
    {
      "crate": "agent-access-gmail",
      "version": "0.1.0",
      "roles": [{"role": "native", "id": "gmail"}, {"role": "oauth", "id": "google"}],
      "source": {"revision": "3c14665eb32caf14e21373a762da328ea78b79a2", "provenance": "evidence"}
    },
    {
      "crate": "agent-access-mcp-upstream",
      "version": "0.1.0",
      "roles": [{"role": "oauth", "id": "mcp_oauth"}, {"role": "import", "id": "mcp_http"}],
      "source": {"revision": "3c14665eb32caf14e21373a762da328ea78b79a2", "provenance": "evidence"}
    }
  ],
  "inventoryFingerprint": "sha256:6f1c9d0e2b7a4c58e93d1f60a2b4c7e8d9f0a1b2c3d4e5f60718293a4b5c6d7e",
  "catalogVersion": "agent-access.catalog.v3",
  "sendSchemaVersion": "agent-access.send.v2"
}
```

- `assembly` is the executable that links the Broker host: its `name` and
  `version`, the `qualification` label its assembler declares (`unqualified`
  when it declares none; linking a qualified upstream host never confers that
  label), and its own `source`.
- `host` and `sdk` are the linked `agent-access-broker-host` and
  `agent-access-provider` packages, each with its `crate` name, `version` and
  `source`.
- `modules` lists every compiled module package, sorted by `crate` and
  `version`. It is the compiled inventory, not the current configuration: a
  module is listed whether or not any provider, OAuth registration or import
  uses it. `roles` lists what the package registers, sorted: a `native`
  provider kind, an `oauth` dialect ID (including an import's companion
  dialect), or an `import` adapter kind.
- Every `source` has a `revision` and a `provenance`. `provenance` is
  `evidence` when the assembler's recorded build evidence backs the revision,
  `declared` when the assembler only states it, or `unavailable` with
  `revision: null` when none was supplied. The Broker never infers a revision.
  A revision is a full lowercase 40- or 64-hex Git object ID. Revisions are the
  assembler's labels, not cryptographic attestation.
- `inventoryFingerprint` is `sha256:` and the hexadecimal SHA-256 of a
  length-delimited encoding of the host and SDK packages and the module
  inventory, including each revision and provenance. The assembly fields are
  not part of it. The same value appears in the `broker_starting` log event.
- `catalogVersion` and `sendSchemaVersion` are the runtime contract versions.

A local or otherwise unstamped build of the upstream `agent-access-broker`
reports every `source` as `{"revision": null, "provenance": "unavailable"}`;
the shape is otherwise the same. The status never changes while the process
runs, including across configuration reloads. It contains no secret
references, credentials, local paths, branch, dirty state, build time or host
name. The route records the ordinary request-span operation `broker.status`,
but does not create a provider or management audit event. Liveness and
readiness remain the minimal, unauthenticated probes documented below.

Authenticated runtime specs:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/spec/catalog` | Broker-specific caller-filtered catalog for actions, HTTP routes, I/O hints, response kinds, registered `resourceTypes`, and CLI `send` metadata |
| `GET` | `/v1/spec/openapi.json` | OpenAPI 3.1 projection for direct HTTP clients |
| `GET` | `/v1/spec/send-schema.json` | JSON Schema projection for the `agent-access send` envelope |

Spec routes require normal identity admission and the normal
`X-Agent-Access-Request-Id`; anonymous callers receive the generic
identity-required envelope. Success responses are raw JSON, not
`ResponseEnvelope`, and set `Cache-Control: no-store` plus `Vary` over the
configured identity source headers, `Authorization`, `Cookie`, and
`X-Agent-Access-Context`.

The Broker prepares action schemas at startup, reload and import publication.
It selects the caller's visible actions and routes for each request and sends
the resulting JSON with an exact `Content-Length`. A discovery request waiting
through both a catalog replacement and a file reload may be unable to match
its catalog to the final policy of its configuration. In that case the Broker
returns HTTP 409 `version_conflict` before starting the document. Request a
fresh view.

These specs, `GET /v1/services`, `GET /v1/services/{service}` and
`GET /v1/capabilities` stream their JSON. A reader holds global and
per-principal slots until HTTP takes the last byte, the reader disconnects
or the transport goes `limits.streaming_idle_timeout_ms` without taking a
new chunk. Even a reader making slow network progress can hit this timeout
if the transport cannot request the next chunk in time. On a timeout the
Broker releases both slots and the unread document. A client may receive
already buffered bytes before the stream fails.
Discard any incomplete document and request a fresh view. A `HEAD` response
includes the length and has no body to drain.

The ordinary spec routes accept `auth=include|omit`, `visibility=caller|all`
and `format=json` (default). Only `/v1/spec/catalog` also accepts
[`format=stdio-v1`](#prepared-stdio-discovery). Each option may appear once.
Ordinary JSON ignores unrelated query parameters. Supplying stdio options
without `format=stdio-v1` returns HTTP 400. The stdio format rejects
malformed encoding, unknown fields, empty values and options for the wrong
operation with HTTP 400 `input_invalid`.

For ordinary JSON, `auth=omit` removes rendered auth descriptions but does not
make the route public. `visibility=caller` is the default and filters provider
actions and HTTP routes to what the caller can invoke or manage, including
token class, broker-token service allowlists, non-invoke surface exclusion,
broker-token action restrictions, provider policy visibility, and management access. Finite token resource restrictions remain
request-time authorization and do not rewrite input schemas.
`visibility=all` permits admins and auditors with administrative read access and emits a structured security log entry.
Caller-visible catalogs include the resolved canonical `executionContext`; all
advertised services and actions are filtered through it. Administrative
`visibility=all` is context-independent and omits `executionContext`, so it is
configuration inventory rather than proof of caller authorization.
Gateway services and gateway broker hosts are not included in invoke/send specs.
Each HTTP route includes Boolean `bodyRequired`, independently of `bodyAllowed`
and the request-body schema. OpenAPI `requestBody.required` and the send schema
use it to require a body only where the handler requires one. Credential
verification bodies remain optional; a supplied body still follows its schema.
Routes with `requestBodyKind: "raw_json"` require the original UTF-8 JSON bytes.
OpenAPI retains their `application/json` schema and marks the operation with
`x-agent-access-request-body-kind: "raw_json"`. They are excluded from the JSON
`send` schema, and generic `agent-access send` rejects them. Use the dedicated
document-upload command for imported sources.
Provider action capabilities and catalog entries may include `documentation`, a
provider-owned JSON object containing extended usage guidance. It is metadata,
never an invocation input. Runtime OpenAPI operations and action-specific send
schema variants expose it as `x-agent-access-documentation`. MCP action details
return it while initial MCP tool definitions include only concise guidance.
Native actions with optional companion reads advertise `companionReadActions`
in capabilities, service detail and the catalog. OpenAPI and send-schema variants
use `x-agent-access-companion-read-actions`. This static list names possible
same-scope reads. Action documentation identifies which reads each inclusion
requires. The host proves same-mode access to each read at invocation time. See [companion reads](provider-sdk.md#companion-reads).

[Supplemental read permissions](provider-sdk.md#supplemental-read-permissions)
are visible to management clients. They add no action, invocation parameter,
send operation or MCP tool, even in administrative discovery. For example,
[Confluence reads](providers-confluence.md#page-properties-and-mentions)
can return an optional sensitive `result.mentionResolution`. Clients cannot
request a lookup by ID or supply conversion hints.

Jira JQL and Confluence CQL syntax, unsupported fields/operators/functions, and
query complexity limits return `input_invalid`. Scope resolution and returned
resource containment failures remain scope errors.

Configured body-capable actions advertise `outputContentFormats`,
`nativeOutputContentFormat`, `defaultOutputContentFormat` and `bodyFields`.
The default resolves the service preference with native fallback; CLI/MCP action
detail applies the effective client/connection preference without changing the
canonical catalog. The OpenAPI invoke body and action-specific send-schema
variant expose common format controls beside `inputs`.

`bodyFields` describes envelope-rooted owner paths and literal terminal fields.
Each entry requires `ownerPath`, `optionalOwnerPrefixes`, `nullableOwnerPrefixes`,
`field`, `optional` and `nullable`; optional `ownerEquals` contains direct string
predicates that must all match before that body's terminal field is inspected.
Only array elements use `*`, for example `/result/comments/*`. Missing or null
owners are skipped only at declared prefixes. Missing/null terminal fields obey
their flags. Arbitrary JSON fields elsewhere are not treated as rich text.
Clients validate selected `{format,value}` objects only at these locations.
An exact request also requires the selected tag to match; preference-selected
responses may use a newly enabled format after a configuration reload.
Catalog actions with declared payload schemas also carry `resultSchemas`, from
which OpenAPI types their invoke responses; see
[result schemas and typed responses](#result-schemas-and-typed-responses).

Sensitive input metadata applies to provider actions and management routes:

- An input schema can mark a value with `x-agent-access-sensitive: true`.
  OpenAPI request schemas preserve that annotation. Provider catalog actions
  expose the derived `sensitiveInputPointers`; route entries expose
  `sensitiveRequestPointers`. These are JSON pointers into the corresponding
  request envelope, such as `/inputs/headers/X-Api-Key` or `/body/token`.
  Pointer segments escape `~` as `~0` and `/` as `~1`. A sensitive array item
  marks the whole array, so clients do not need an index-specific catalog.
- Generated JSON-send variants expose these request pointers as
  `x-agent-access-sensitive-pointers` and offer `secretSources` when the
  operation has sensitive inputs. `agent-access send --request-json` rejects
  inline values at declared sensitive locations; use local environment, file
  or stdin sources instead. Source bindings may address a declared pointer or
  its descendants and are resolved locally before sending the HTTP request.
  `secretSources` is CLI metadata, not a field of the direct HTTP API.
- Actions and routes advertise sensitive result locations through
  `sensitiveOutputPointers` and `sensitiveResponsePointers`, respectively.
  OpenAPI operations and JSON-send variants expose
  `x-agent-access-sensitive-output-pointers`, with pointers into the response
  envelope. These markers also cover private imported data; they are not
  limited to credentials or token issuance.

Jira `issue.view` marks `/result/timeTracking` and `/result/worklogPage`
sensitive even when a value is null or absent. Worklog list and view mark
`/result/worklogs` and `/result/worklog` respectively. Candidate search
(`worklog.search`) marks `/result/issues` sensitive. HTTP responses use
`Cache-Control: no-store`. These markers also affect MCP metadata and saved
file receipts. They do not redact data returned to authorized callers.

Clients should use the current caller-filtered metadata to locate sensitive
fields. Direct HTTP clients supply required secret values in the protected
request body; the annotations do not replace authentication or authorization.
See [JSON send](cli.md#send-json-envelope) for local secret-source syntax.

Browser authentication and same-origin portal:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/auth/session` | Inspect the browser cookie session, if present |
| `POST` | `/v1/auth/local/login` | Local principal/password login; sets an HttpOnly browser-session cookie |
| `POST` | `/v1/auth/local/password/change` | Change the current principal's local password and rotate the browser session |
| `GET` | `/v1/auth/oidc/microsoft/start` | Start single-tenant Microsoft login and redirect to Microsoft |
| `GET` | `/v1/auth/oidc/microsoft/callback` | Complete the Microsoft authorization-code callback and set the browser-session cookie |
| `POST` | `/v1/auth/logout` | Revoke the browser session and clear the cookie |
| `GET` | `/ui` | Portal static app entrypoint when `[portal]` is enabled |
| `GET` | `/ui/{*path}` | Portal static asset or app fallback |

Authenticated browser-session responses include `authenticated`, the immutable
`principal`, nullable profile attributes `displayName` and `email`, `groups`,
`role`, `selfServiceEnabled`, `tokenClass = "user_manage"`, `loginMethod`, `expiresAt`,
`passwordChangeRequired`, `csrfHeader`, `csrfToken`, the caller-filtered
`tokenIssuancePolicy`, and `auditQueryable` (true with management enabled
and `audit.type` set to `sqlite` or `postgresql`). This indicates support for
[audit queries](#audit-queries) independent of current database health.
They also include sorted `policyManagementServices` for
a manager's currently configured direct service assignments; admins and auditors
receive an empty list because the global role already conveys their unrestricted
scope. Profile attributes are presentation data and never replace
the principal for identity or authorization. The raw browser-session token is
never returned in JSON; it is only set as an HttpOnly cookie scoped to `/v1`.

Authenticated session responses and managed principal records include
`signInMethods: {"localPassword":"active","microsoft":"absent"}`. Each value is
`absent`, `active`, or `disabled`, derived from the configured method records.
This summary does not contain hashes or secrets and is separate from the
current session's `loginMethod`, principal status, source lockout, and provider
availability. Password self-service requires an active local method and its
current password, including when the current session uses Microsoft. Changing
the local password preserves a current Microsoft session and revokes local
sessions; a local caller receives a replacement local session.

Both authenticated and unauthenticated `GET /v1/auth/session` responses include
`loginOptions`. `localPassword.enabled` reports whether local-password login is
enabled. `microsoft` contains `enabled`, current runtime `available`, the fixed
`displayName = "Microsoft"`, and
`startPath = "/v1/auth/oidc/microsoft/start"`. It does not disclose tenant or
client IDs, endpoints, secret references, or provider errors. A configured but
temporarily unreachable provider is enabled but unavailable; this does not
disable local login or make the broker unready.

Failed local-password logins return 401 with `local_login_failed`, or
`local_login_locked` once the caller's source has reached
`browser_auth.local_password.max_failed_attempts` for that principal. Password
changes count against the same source lockout, but preserve the generic
401 `local_login_failed` response for both incorrect passwords and locked
sources. Both authentication failures use the message `login failed`.
Password-change store, schema, and key failures retain their classified error
status and reason but return the fixed message `password change is unavailable`;
input validation errors remain actionable. Login store-operation failures retain
their classified status and reason with the fixed message `login is unavailable`,
rather than masquerading as incorrect credentials. Missing store, password-hasher,
or token-hash-key configuration returns its own sanitized availability message.
Password verification and session issuance share one store transaction, so administrator
password reset or disable cannot race an old password into a new session.

All browser-authentication JSON envelopes, including session reads and errors,
set `Cache-Control: no-store`. Password change and authenticated logout submit
an attempt (`providerAudit.auth.phase = "preflight"`) before the store change
and a separate `phase = "success"` on success. Sign-in, session issuance,
password changes, logout and cookie handling proceed independently of
audit delivery. A logout store failure retains the cookie and returns the
classified reason with `browser session could not be revoked`.

Lockout is tracked per `(principal, source)`, where the source is the resolved
client IPv4 address or IPv6 /64 prefix (IPv4-mapped and `64:ff9b::/96` NAT64
addresses use their embedded IPv4 address), so a lockout at one source does not
block login from another. Once failures for a principal are recorded from 256
sources, further sources share one overflow counter that locks them together.
Both reason codes use the same envelope and the message `login failed`;
unknown principal IDs lock out the same way, and responses never name the
locked sources. Password-change responses report
`local_login_failed` in both cases.

`GET /v1/auth/oidc/microsoft/start` accepts at most one bounded `returnTo`
parameter and ignores other bounded query keys. A disallowed return path is
sanitized to the configured fallback; a duplicate or oversized `returnTo`, or
an oversized query, returns `oidc_flow_invalid`. The broker creates a durable
one-use flow protected by state, nonce, a browser-binding cookie, and PKCE S256,
then returns HTTP 303 to the tenant-specific Microsoft authorization endpoint.

The callback requires exactly one valid `state` plus exactly one nonempty
`code` or `error`. Duplicate `state`/`code`/`error`, both result fields, or an
invalid value produce the fixed failure redirect
`/ui/login?error=oidc_flow_invalid&requestId={requestId}`; other bounded keys are
ignored. A successful callback validates the ID token and returns HTTP 303 to
the stored return path after setting the normal browser-session cookie. Other
callback failures use the same fixed portal path with their sanitized reason
code. Start failures use the normal JSON error envelope. Both routes synthesize
a request ID when the header is absent; a supplied malformed request ID is the
exception that returns HTTP 400 JSON before callback processing. Both set
`Cache-Control: no-store` and are intentionally outside the authenticated
runtime action catalog. The callback does not use the ordinary same-origin CSRF
header; the single-use state and browser-binding cookie protect that
cross-origin navigation.

With directory integration off, Broker consumes group claims only from the
validated ID token of a sign-in or [membership renewal](#microsoft-membership-renewal).
With integration on, Graph decides linked-group membership and Broker ignores
token group claims. Broker never follows distributed-claim URLs.
The Microsoft directory feature registers three administrator-only, audited reads and one administrator-only refresh action.
Enable the routes with `[browser_auth.oidc.microsoft].directory_enabled`.
The caller catalog, OpenAPI and send schema omit the routes while it is disabled.

With directory integration on, `POST /v1/admin/principals` accepts
`microsoftUserObjectId` and account settings. Omit `principalId`, `displayName`,
`email`, `externalSubject` and `microsoftEnrollment`. The result includes the
generated principal ID and `microsoftBlockedAt`. A disabled Microsoft user is
created blocked, with the timestamp of that block.
`PUT /v1/admin/principals/{principal}/login-methods/oidc/microsoft` takes
`userObjectId` and returns the method with `accountUsernameChange`. Both requests
verify the user before writing. Repeating a link to the same active Microsoft
identity returns 200 without reading Graph or changing the account. A conflict
names the owner in `target.conflict.principal`.
A sign-in that needs a person read, an add or a link returns
`directory_unavailable` if Microsoft cannot be reached, the read times out,
or all four person reads are in use. The busy failure audit includes
`userObjectId` and `directoryRead: "busy"`. Graph read failures also include
the validated ID. If the person matched mappings that were eligible when the
read began and none still qualifies at the write, Broker returns
`directory_unavailable` so the caller can retry. If some eligible matches
survive, Broker applies those memberships.
A failed read, missing person or retry response saves nothing. Cancel a pending email enrollment
before linking its principal. Creating or editing an email reservation returns
`microsoft_object_id_required` while this feature is on.

| GET route | Result |
| --- | --- |
| `/v1/admin/directory/microsoft/users?q=…` | Up to 20 results with `objectId`, `displayName`, `mail`, `userPrincipalName`, `accountEnabled` and `linkedPrincipalId`. The boolean `accountEnabled` reflects Microsoft’s status at search time. An email reservation in the configured tenant counts as linked. |
| `/v1/admin/directory/microsoft/groups?q=…` | Up to 20 security groups with `objectId`, `displayName` and `mappedGroupId`. Text search omits groups that Microsoft reports as non-security groups. A response from Microsoft with more than 20 rows fails the search before filtering. |
| `/v1/admin/directory/microsoft/groups/{object_id}/members` | `group`, `count` and live transitive `members`, each with `objectId`, `displayName`, `mail`, `accountEnabled` and `principalId`. The preview uses the linked object ID first, then a pending reservation for the same email in the configured tenant. Unmatched members have a null `principalId`. |

`POST /v1/admin/groups/{group}/directory-refresh` accepts no body. It returns
HTTP 200 and an array of all the group's mappings, including their status,
`directoryName`, `directoryRefreshedAt` and `directoryError`. Only active
mappings are read. One preflight audit records the number read, the number
failed, and the first ten failures. Each changed mapping separately records
counts and up to 20 principal IDs added and 20 removed.

Group list, detail, create and update responses include `linked`,
`localMemberCount` and `failingMappingCount`. If the post-write read fails or
the row disappears, group and mapping writes return the committed record with
directory fields absent or null. With the switch on, either manual membership
PUT and enabling auto-enrollment on a linked group return HTTP 409
`group_membership_managed_by_microsoft`. A group create may include
`externalGroupId` to create the group and verified mapping together. With the
switch on, combining it with `autoEnrollNewMicrosoftUsers: true` returns HTTP
409 `group_membership_managed_by_microsoft`.

The administrator principal list, detail and create responses include `microsoftBlockedAt`, a timestamp
or null. For a blocked account, the detail response also includes the boolean
`microsoftLiftsDisable`. When true, lifting the Microsoft block restores the account.
A PATCH with `{"status":"disabled"}` sets this flag to false and leaves the block in
place, so the account stays disabled even after Microsoft restores access.
While directory integration is enabled, a profile PATCH returns
`input_invalid` for a linked account’s display name or email or a pending
account’s email. Enabling a blocked account returns HTTP 409
`principal_blocked_by_microsoft`. Config status exposes `microsoftDirectory.enabled` and the number of active mappings reporting a directory error in `microsoftDirectory.failingMappings`.

Searches accept 2–100 characters. A GUID identifies one object exactly. Successful
searches and member reads submit one audit event without the query or any results.
A malformed page or missing enabled state fails the complete read.

With directory integration off and an explicit group overage marker, an existing or matching email-prepared
account signs in without Microsoft groups. A usable renewal credential permits retry. JIT returns
`oidc_group_claims_incomplete`. In this mode malformed group claims, including
lists with more than 200 entries, return that error for every account. An absent groups claim with no overage marker
is a valid, authoritative empty set.
For an already-bound or matching email-prepared principal, a complete empty or
unmapped set still permits login and removes prior Microsoft-derived
contributions; local memberships, roles, and direct grants remain. The immutable
subject is resolved first;
disabled bindings/accounts refuse login without trying pending enrollment.
For an unknown subject, a matching pending tenant/email enrollment binds and
consumes the reservation on the existing principal without JIT or mapped-group
admission. A disabled pending owner refuses login. Missing, unusable or unmatched
token email leaves pending accounts unchanged. An unmatched subject can be
JIT-created only when JIT is enabled and at least one Microsoft group has an
eligible active mapping to an active Broker group. With integration off the group
comes from the token. With integration on it comes from the one-person directory
read. All token group fields are ignored in directory mode.

With directory integration off, every successful Microsoft sign-in refreshes the display name from sanitized
`name`, `preferred_username`, then token `email`; no usable value leaves it
unchanged. A usable token email updates the profile and can supply a missing
username in `from_email` mode. Existing allocations and their keys stay in
place. The login audit includes `emailUpdated` and the username
change details in `accountUsername` when applicable. With integration on, an
existing linked account's sign-in leaves its name and email alone. The timer,
and the directory read when creating or first linking an account, supply its
profile. When the durable initial-assignment
marker is false, login inserts missing memberships in active groups with
`autoEnrollNewMicrosoftUsers = true` and sets the marker true, even for zero
groups. With integration on, groups with a Microsoft mapping are excluded from
auto-enrollment. This covers prepared, Object-ID-linked and JIT principals created after
migration `036_microsoft_enrollments`; all pre-existing principals are marked
processed at migration without backfill. Existing memberships retain their attribution.
Later sign-ins, unlink/relink and replacement enrollment never restore removed
memberships. Local login and membership renewal do not perform either initial
assignment or name refresh. Binding, enrollment consumption, name refresh,
memberships, marker and browser session share one login transaction.

Successful login audit includes `jitCreated` (true only for a new principal),
`enrollmentId` and `tenantId` only when pending enrollment was consumed,
`displayNameUpdated` (true only for a changed existing principal name, false for
JIT initialization),
and sorted `autoEnrolledGroupIds` containing only memberships actually inserted.
It records no name or raw claim. Local memberships persist independently of
Microsoft evidence expiry or removal.
OIDC logout is broker-local: `/v1/auth/logout`
revokes the broker session but does not end the user's Microsoft SSO session.

When `[broker_tokens]` is configured, `tokenIssuancePolicy.selfAgentInvoke` is
present for every authenticated session, including an `access` projection of
personal issuance permission. Without it the policy is `{}` and issuance is
unavailable; no missing-member fallback enables issuance. Admin sessions
additionally receive `tokenIssuancePolicy.administered`
with `agentInvoke`, `userManage`, and `admin` policies; that object is omitted
for non-admins. Personal forms require valid current access projections in both
session and token options. Administrative forms display the owner's policy but
do not use it as a ceiling; missing/malformed owner policy is display-only.
Both forms still require valid lifetime/permission metadata and target options,
and failed metadata requests block issuance. Each policy contains the ordered
`options` projected from the corresponding `[broker_tokens]` list, a `defaultTtl` string or `null`, and a
`maxTtl` string or `null`:

```json
{
  "selfAgentInvoke": {
    "access": {
      "source": "groups",
      "contexts": [
        {"executionContext": "default", "mode": "read_only", "groupIds": ["engineering-readers"]}
      ]
    },
    "defaultTtl": "8h",
    "maxTtl": "30d",
    "options": ["8h", "7d", "30d"]
  },
  "administered": {
    "agentInvoke": {
      "defaultTtl": "8h",
      "maxTtl": null,
      "options": ["8h", "7d", "30d", "never"]
    },
    "userManage": {
      "defaultTtl": "8h",
      "maxTtl": null,
      "options": ["30m", "2h", "8h", "1d"]
    },
    "admin": {
      "defaultTtl": "2h",
      "maxTtl": null,
      "options": ["30m", "2h", "8h", "1d"]
    }
  }
}
```

This is a safe issuance-capability projection rather than a dump of broker
configuration. It exposes only the choices needed by the portal and withholds
administrator issuance policy from non-admin sessions.

Browser-session cookies are also accepted for read-only discovery routes when no
configured identity header is present. Discovery remains raw JSON on success;
sessions with `passwordChangeRequired = true` receive
`reasonCode = password_change_required` until the password is changed.

Login and password-change requests require JSON bodies. State-changing
browser-auth requests require same-origin browser metadata: cross-site
`Sec-Fetch-Site`, mismatched `Origin`/`Referer`, and requests whose origin cannot
be established return HTTP 403 with `reasonCode = csrf_invalid`.

Invoke:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/invoke/{service}/{action}` | Authorize and execute one action |

Self-service credential management:

| Method | Path |
| --- | --- |
| `GET` | `/v1/credentials` |
| `GET` | `/v1/credentials/targets` |
| `GET` `PUT` `DELETE` | `/v1/credentials/connections/{connection}` |
| `POST` | `/v1/credentials/connections/{connection}/verify` |
| `GET` | `/v1/credentials/connections/{connection}/input-schema` |
| `DELETE` | `/v1/credentials/retained/{credentialId}` |

Personal credentials are managed per credential connection, the
`[credentials.connections.<id>]` slot that one or more services consume (see
[configuration](configuration.md)). The fixed `connections/` and `retained/`
segments keep a connection ID such as `targets` from shadowing the collection
routes. A connection's method for the caller comes from configuration and the
caller's principal kind: `token` (a stored token), `oauth` (an OAuth connection,
managed through the [OAuth routes](#upstream-oauth-browser-connections)), or
`unavailable` (no personal method for this kind of principal). The
`connections/{connection}` routes manage only the `token` method; any other
method returns HTTP 400 `input_invalid`.

A connection lists its *consumers*: the consuming services the caller holds an
active `per_user` grant on, each with `service`, `displayName`,
`credentialVerificationSupported`, and `credentialVerificationInputs`.
CloudBees CI advertises `true` and `["controller","job"]`. Its token
connection and setup target entries also include
`credentialVerificationControllers`, the configured controller aliases
reachable by the owner's applicable `per_user` grants. The array is empty
when those grants reach none. Consumers without a job probe omit the field.
SonarQube advertises `true` and `["projectKey"]`. Git gateways with a
read-only probe advertise `true` and `["repository"]`. An empty input list
means the consumer requires no additional inputs. Push-only Git gateways
advertise `false` for verification support. `otherConsumers` counts
consuming services outside the caller's grants.

`GET /v1/credentials` returns the caller's connections and retained rows:

```json
{
  "connections": [
    {
      "connection": "gitlab",
      "displayName": "GitLab",
      "method": "token",
      "consumers": [
        {"service": "gitlab", "displayName": "GitLab REST", "credentialVerificationSupported": true, "credentialVerificationInputs": []},
        {"service": "gitlab_git", "displayName": "GitLab Git", "credentialVerificationSupported": true, "credentialVerificationInputs": ["repository"]}
      ],
      "otherConsumers": 0,
      "tokenProfiles": [
        {
          "profile": "gitlab-access-token",
          "label": null,
          "credentialKind": "bearer_token",
          "inputSchema": {"connection": "gitlab", "profile": "gitlab-access-token", "credentialKind": "bearer_token", "fields": ["…"]}
        }
      ],
      "registration": null,
      "remoteRevocation": null,
      "credential": {
        "credentialId": "6f1c…",
        "connection": "gitlab",
        "ownerPrincipal": "alice",
        "ownerKind": "user",
        "profile": "gitlab-access-token",
        "label": null,
        "credentialKind": "bearer_token",
        "metadata": {},
        "expiration": "unknown",
        "status": "active",
        "verificationStatus": "upstream_verified",
        "…": "…"
      }
    },
    {
      "connection": "gmail",
      "displayName": "Gmail",
      "method": "oauth",
      "consumers": [{"service": "gmail", "displayName": "Gmail", "credentialVerificationSupported": true, "credentialVerificationInputs": []}],
      "otherConsumers": 0,
      "tokenProfiles": [],
      "registration": "google",
      "remoteRevocation": "not_requested",
      "credential": null
    }
  ],
  "retained": [
    {
      "credentialId": "0b9e…",
      "ownerPrincipal": "alice",
      "ownerKind": "user",
      "service": "gitlab_git",
      "name": "default",
      "profile": "git-basic-api-token",
      "label": null,
      "credentialKind": "basic_api_token",
      "…": "…"
    }
  ]
}
```

`connections` lists every connection the caller is entitled to through a
consumer, whatever its method and whether or not a token is stored, plus any
connection whose active token the caller still owns after losing its grants, so
the owner can delete it. `tokenProfiles` lists the token profiles (token types)
the caller may store for a `token`-method connection, in configuration order,
each with its `label` (the name a consuming service declares, or `null`; show
the profile then), its `credentialKind` and the `inputSchema` storing it takes;
it is empty for the other methods. Imported input schemas also carry read-only
`inputPolicy` (`token_header`, `http_basic` or `command_stdin`), which selects
their input handling without changing stored credential kinds. Native schemas
omit it. The same descriptor is returned by the personal and administered
connection input-schema routes. They come from the connection's
`token_profiles`, or its implicit type when it sets neither a list nor `oauth`;
a service account's or `system` principal's come from its
`service_account_token_profiles` instead when set. `credential` is the active
token's metadata, keyed by `connection` instead of a stored service and name, with its stored
`profile` and that profile's `label`, or `null` until a token is stored. An OAuth-method row's `remoteRevocation` is its registration's
[remote revocation](oauth.md#remote-revocation) state, as
`GET /v1/oauth/connections` reports it; it is `null` for other methods and while
OAuth is inactive. An OAuth connection whose `remoteRevocation` is `pending`,
`failed` or `unconfirmed` stays listed after its owner lost every grant on it.
`retained` lists the caller's stored rows the current configuration does not
select, read-only, with their stored `service` value, `name`, `profile` and the
profile's `label`: for example a row with a non-default name, a row of a profile
the caller's list no longer accepts, a row of a service that no longer has its
own connection, or a token row of a connection that now uses OAuth for the
caller. A row becomes the active token again, without re-entry, when the
configuration accepts its profile again. `DELETE /v1/credentials/retained/{credentialId}`
deletes one of them; it returns HTTP 404 `credential_not_found` for another
owner's row and HTTP 403 `credential_invalid` for a connection's active token,
which is deleted through its connection. The check runs inside the deleting
transaction, so a concurrent replacement cannot turn it into a delete of the
active token.

`GET /v1/credentials/targets` returns the connections whose token the caller can
store now, with the schema-driven input form:

```json
[
  {
    "connection": "gitlab",
    "displayName": "GitLab",
    "consumers": [{"service": "gitlab", "displayName": "GitLab REST", "credentialVerificationSupported": true, "credentialVerificationInputs": []}],
    "otherConsumers": 1,
    "tokenProfiles": [
      {
        "profile": "gitlab-access-token",
        "label": null,
        "credentialKind": "bearer_token",
        "inputSchema": {
          "connection": "gitlab",
          "profile": "gitlab-access-token",
          "credentialKind": "bearer_token",
          "fields": [{"name": "token", "required": true, "secret": true, "prompt": "GitLab bearer token", "inputMethods": ["prompt", "env", "file", "stdin"]}]
        }
      }
    ]
  }
]
```

`tokenProfiles` has the shape the credential list uses: one entry per token
profile the caller may store, in configuration order. A `basic_api_token`
profile's form takes `username` (the account name, such as an email) and
`token`; a `bearer_token` profile's takes `token`.

`displayName` is the connection's configured `display_name`, or its ID; a
consumer's name never stands in for it, since the caller may not be entitled to
that consumer. A target needs the token method for the caller's
principal kind. Broker-issued `user_manage` callers and browser sessions see
targets for connections where they hold an active `per_user` grant on a
consumer; classless self-service callers see targets where they hold the
`credentials:self:write` right on `(connection, default)`. These are read-only
management routes, so cookie-authenticated browser sessions may call them
without a CSRF header. `GET /v1/admin/principals/{principal}/credentials/targets`
returns the same target shape for the target principal: connections selecting
the token method for its kind with a consumer it holds a `per_user` grant on.

`GET`, `PUT` and `DELETE /v1/credentials/connections/{connection}` read, store
and delete the caller's active token, and return its connection-keyed metadata.
`PUT` takes `{"profile": "…", "secret": {…}, "metadata": {…}}` with the fields
of `GET …/input-schema?profile=…`. `profile` chooses the token profile to store
among the caller's `tokenProfiles`: it is required when there are several, and
may be omitted when there is one, which it must then equal. The same rule
applies to the input-schema `profile` query. A profile the caller's list does
not accept is refused with HTTP 400 `input_invalid`, naming the accepted
profiles. A put replaces the stored token in place, including its profile. Storing and reading the input
schema need a current `per_user` grant on a consumer (or, for classless callers,
`credentials:self:write`); reading metadata and deleting stay available to the
owner after grant loss (classless callers need `credentials:self:read_metadata`
and `credentials:self:delete`). Every personal route also requires self-service
to be enabled. Credential rights are read as `(connection, default)`: a right on
another credential name, or on a service that no longer names its own
connection, no longer applies. `POST /v1/admin/rights` grants one with the
connection ID as `service` and `default` as `credentialName`, for example
`{"principalId": "alice", "right": "credentials:self:write", "service": "jira", "credentialName": "default"}`.

A classless self-service caller (`management.allow_classless_user_management`)
is a configured static principal. Personal management requires its managed
principal row, whose `kind` selects each connection's method for it, as for any
managed principal; a classless identity without a managed row is denied. A
connection that selects OAuth for the caller, or no method, refuses the token
routes with HTTP 400 `input_invalid`, whatever rights the caller holds.

For personal and administrative credential writes, omit both expiration
fields from `metadata` for an unknown date. A lone `expiresAt: null` also
means unknown. Use `"neverExpires": true` for an explicit declaration of
no expiration. Neither choice sets a cutoff. Alternatively supply
`"expiresAt": "2027-05-12T16:30:00Z"` with an RFC 3339 time and offset.
The Broker stops using the token at that instant. It cannot set the
provider's expiration. Sending both fields, a false declaration, a duplicate
field or a malformed date fails validation.

Saved credential rows include a computed `expiration` of `unknown`, `never`,
`scheduled`, `expiring_soon` (up to seven days left) or `expired`. An
unreadable legacy date also reports `unknown` and prevents use. See the
[pre-upgrade checks](postgresql-commands.md#check-credential-dates-before-upgrading).
Changing any declaration requires a full replacement, including the secret.
Re-entering the same token resets verification. Pending calls must still
prove the original credential is current and unexpired at handoff. A
verification probe already in progress can finish, but cannot update its
replacement.

Credential metadata responses include `verificationStatus`,
`lastVerificationAttemptAt`, `lastVerifiedAt`, and
`lastVerificationErrorCode`. A newly saved or replaced credential reports
`verificationStatus = not_verified`. A successful verify reports
`local_verified` or `upstream_verified`, sets both verification timestamps, and
clears the failure code. A failed verify returns the provider failure's own
`decision`, `reasonCode`, and HTTP status, and its audit record keeps that
decision and `reasonCode`. A failed upstream verify also records
`verification_failed`, `lastVerificationAttemptAt`, and a sanitized broker
`reasonCode` in `lastVerificationErrorCode`; stored secret material is never
returned. A failed upstream verify is one reporting `upstream_unauthorized`,
`upstream_forbidden`, `upstream_failed`, `upstream_rate_limited`,
`upstream_connection_failed`, or `upstream_timeout`, or a provider domain reason
with HTTP status 424, 502, 503, or 504.

`POST /v1/credentials/connections/{connection}/verify` accepts an optional JSON
body. It accepts an optional `service` and one scope choice when needed.
Choose `repository`, `projectKey`, or the pair `controller` and `job`.
Mixing scope choices or supplying half of the pair returns HTTP 400
`input_invalid`.
Verification uses the same management authorization as storing the token.
The probe uses the saved token and the credential owner's `per_user` grants,
including on the corresponding administrator route. `service` names the
consumer to probe. If omitted, the Broker tries the owner's eligible
consumers that accept the supplied inputs in service ID order until a probe
answers. With no scope input, eligible consumers include identity
probes such as GitLab REST `/user`, Jira `myself`, and Confluence
`user/current`. If the eligible consumers support only local checks, the
token reports `local_verified`. When no consumer supports verification
for the owner, the route returns HTTP 403 `service_action_denied`.

- `repository` selects a Git gateway consumer. The Broker authorizes the
  repository against the owner's `repo.fetch` policy before issuing a
  minimal read-only Git smart-HTTP discovery request. For example, use
  `{"service": "gitlab_git", "repository": "team/project"}`.
- `projectKey` selects a native project verification consumer. For SonarQube,
  use `{"service": "sonarqube", "projectKey": "payments-api"}`. The Broker
  validates the canonical project key and authorizes it against the owner's
  applicable `per_user` project policy. The probe makes one authenticated
  read and requires the exact main project root with private visibility.
  Success reports `upstream_verified` and establishes Browse access to
  that private SonarQube project. Sending `projectKey` to an eligible
  `service` that supports verification without a project probe returns
  HTTP 400 `input_invalid`.
- `controller` and `job` select a native job verification consumer. For
  CloudBees CI, use
  `{"service": "cloudbees_ci", "controller": "team-ci", "job": "payments/build-api"}`.
  CloudBees CI requires both fields on the owner and administrator routes.
  An inputless check for this consumer returns HTTP 400 `input_invalid`.
  An existing `local_verified` value reflects an earlier local check
  until a new verification result is recorded or the token is replaced.
  The Broker validates the controller alias and exact Jenkins full name and
  authorizes the target against the credential owner's scoped `per_user`
  policy. It checks authenticated identity and then exact job readability on
  that controller using the same saved Basic credential for both requests.
  Success reports `upstream_verified` and returns verification metadata.
  [CloudBees CI job verification](providers-cloudbees-ci.md#verify-job-access)

A SonarQube verification probe maps upstream HTTP 401 to
`upstream_unauthorized` and HTTP 403 to `upstream_forbidden`. The Broker
returns HTTP 424 for both and records the credential's failure status,
attempt timestamp, and error code. Upstream HTTP 400 and 404 return
`scope_unresolved`. These responses, a public or mismatched project, and
invalid visibility fail the check and preserve the previous credential
verification record.
[SonarQube personal tokens](providers-sonarqube.md#personal-user-tokens)

The CloudBees CI probe maps upstream HTTP 401 and valid unauthenticated or
anonymous identity replies to `upstream_unauthorized`, and upstream HTTP
403 to `upstream_forbidden`. The Broker returns HTTP 424 for these failures
and records `verification_failed`, the attempt timestamp, and the error
code. HTTP 404, a mismatched job, and invalid proof fail the check and preserve
the previous credential verification record.

The verified credential's response adds `probeService`, the consumer whose
probe answered, or `null` for a local check.

An imported service's connection has the import as its only consumer. Verifying
it through a command import whose accepted manifest declares `verify` runs the
command's `verify` operation with that credential under the command's
concurrency budget: `{"ok": true}` reports `upstream_verified`, and a command
error fails with its mapped reason. Without `verify`, the credential is checked
locally only (`local_verified`). The verification audit, of a failed
verification too, records the command's process facts under
`providerAudit.verification.command`, with `upstreamStatus` `null`. A
verification queued for the command's concurrency slot is rejected with
`service_action_denied`, without running the command, when a change or reload
retired the import or its command entry in the meantime.

Credential management audit targets name `{"principal": …, "connection": …}`.
Verification adds `probeService` and, for authorized native probes, the
`projectKey` or the pair `controller` and `job`.
Retained-row deletes name `{"principal": …, "credentialId": …}`.
Records of connection operations also list the connection's consuming services in
`providerAudit.management.targetServices`, in service ID order. An administrator
operation on a connection with exactly one consumer names it as `targetService`,
its scope service; one on a connection several services share has no scope
service, so no service policy manager sees it.

Self-service token management:

| Method | Path |
| --- | --- |
| `GET` | `/v1/tokens/options` |
| `GET` `POST` | `/v1/tokens` |
| `GET` `DELETE` | `/v1/tokens/{token_id}` |
| `POST` | `/v1/tokens/{token_id}/pause` |
| `POST` | `/v1/tokens/{token_id}/resume` |

`GET /v1/tokens/options` includes `agentTokenIssuancePolicy` and returns ordered
execution-context and service choices from the calling principal's current grants.
The raw context/service/resource inventory is not filtered by issuance policy;
My Access and existing-token previews retain it when personal issuance is denied.
New personal token forms intersect those choices with the current session and
options policy maps by context, taking the less permissive mode. Each service reports its
`service` ID, configured `displayName` (built-in or imported), `brokerHosts`
(the hosts agents use to reach a gateway service such as Git; `[]` for other
services), eligible contexts, and its currently eligible actions. Each action
reports its description, `readOnly`, required scope types, eligible contexts,
and typed resource-scope availability by context. `readOnly` is true only when
the backend, or the administrator's reviewed import selection, explicitly
classifies the action as read-only, as for `readOnly` in the runtime catalog; it
classifies upstream effects and never grants access. `displayName`,
`brokerHosts`, and `readOnly` describe the configured service and action, so
they do not depend on the caller's execution context or grants. This
constituent projection supplies metadata for the portal’s **My Access** page,
which loads combined coverage separately from the effective-access preview.
Optional `supplementalTo` identifies an action’s primary requirement; it does not
automatically add that action or change token resource choices.

Both personal and administrative token options can include a service's
`supplementalPermissions`. Each entry has the
[management catalog](#admin-policy-management) fields plus `executionContexts`,
the union of contexts with an eligible binding. Each binding lists only reads
available to the target principal. Options describe selections. Check the
effective-access preview for overlap on the same resource and mode.

Resources in token options contain `id`, optional `displayName`, `resourceType`,
`selector`, `allowedExecutionContexts`, and `enabled`. Authored group exclusions
can remain selectable even when disabled. These references omit administrative
`browserUrl` metadata, including URL title and space paths. Personal and
administrative token options use the same restricted resource projection.

The response also contains `mcp`, where an issued token connects MCP clients:
`{"url": "https://broker.example.com/mcp"}` with the configured
[`mcp.public_url`](configuration.md#mcp) when the HTTP MCP endpoint is enabled
and a `broker_tokens` identity source reads `Authorization` with scheme
`Bearer`, otherwise `null`. The URL is serialized as the broker parses it, with
an ASCII (punycode) host and normalized separators. Like `brokerHosts`, it is configuration rather than
policy. The portal uses it for client setup after issuing an agent token.

`POST /v1/tokens` requires an explicit Boolean `readOnly` and
`allowedExecutionContexts` with one or
more unique configured contexts. Optional `allowedServices` and
`serviceRestrictions` only narrow the token; requested contexts, services,
and actions must belong to the effective target-principal options. Resource
selections reference the shared catalog; an ineffective selection is allowed
and never creates permission.

Omitting `allowedServices` and `serviceRestrictions` is the normal
policy-following form: the token remains subject to the principal's current
effective policy and picks up later policy changes within its selected context
ceiling. With `readOnly: true`, later reads become usable while writes stay
blocked. **Follow current grants** remains valid with mixed read/write grants;
it does not explicitly select those actions. **Restrict to selected** adds the
optional immutable restrictions described below.

The specialized issue body accepts the canonical restriction shape:

```json
{
  "name": "confluence-reader",
  "readOnly": true,
  "allowedServices": ["confluence"],
  "allowedExecutionContexts": ["internal"],
  "serviceRestrictions": {
    "confluence": {
      "actions": ["page.view", "search"],
      "resources": { "resourceIds": ["confluence-eng", "confluence-research"], "resourceGroupIds": [] }
    }
  }
}
```

`serviceRestrictions` requires `allowedServices`; every restriction service
must be selected there. `actions` accepts service-local action names and
supplemental permission IDs. For example, `["page.view", "mentions.resolve"]`
lets a read-only token use mention resolution on an authorized page when
policy grants both. Selecting a permission alone grants no read. Reissue
a token to add a permission to an explicit list. Tokens following current
grants inherit new permissions within their other restrictions.
Git's `repo.tag.create` and its required `repo.push` are both write-capable.

Optional `resources` contains `resourceIds` and `resourceGroupIds`. Unknown IDs
and duplicate authored references are invalid. An absent selection follows
current grants; a present empty selection permits no resource access. Selected
groups retain live membership. Resource contexts and group exclusions apply
when the token is used, intersected with current grants. Selections may be saved
with no current effective access. Raw scope values and `resourceScopes` input
are not accepted.

Every issue/preview request must supply `readOnly: true` or `false`; omitted,
null, numeric and string values return 400 `input_invalid`. New read-only
issuance rejects an explicitly selected current write action, even if the
account is permitted to issue write-capable tokens. Inherited read-only tokens
need an effective invocation grant, but not a usable read or credential today.
`readOnly: false` is write-capable even when its selected actions are all reads.

Personal issuance checks the account's current [issuance permission](roles.md#agent-token-issuance)
inside the insertion transaction, after ordinary validation and prerequisites.
Every selected context must have permission; `readOnly: false` additionally
requires Write-capable permission in every selected context. A refusal is HTTP
403 `token_issuance_denied`. The policy check chooses `details.category` in this
order:

| Category | Condition | Message |
| --- | --- | --- |
| `disabled` | No enabled policy contexts | Agent token issuance is disabled for this account |
| `context_not_allowed` | At least one requested context has no permission | Personal agent tokens are not allowed in every requested execution context |
| `read_only_required` | Otherwise, false `readOnly` with any requested Read-only context | The selected execution contexts require a read-only agent token |

Only requested contexts participate in the last check. Broker rejects the whole
request without changing its Boolean, trimming contexts, or splitting tokens.
Body/name validation, token hasher availability, the empty-grants check, scope
and target-option validation and expiry checks precede transactional
active-account, self-service and issuance-policy checks. Unconfigured
context names and contexts outside target grant options still produce HTTP 400
`input_invalid`; no grants still returns `service_action_denied`. An explicitly
selected write with `readOnly: true` returns 400 before the policy check. Snapshot
conflicts remain HTTP 409 `version_conflict`. Disabling issuance does not prevent
inspection, preview, pause/resume or revocation under their existing permissions.

`POST /v1/tokens` accepts at most one of `ttl`, `expiresAt`, or
`never = true`. A finite `ttl` must match
`broker_tokens.self_agent_invoke_ttl_options` by duration. `never = true` is
accepted only when that list explicitly contains `never`. An omitted expiry
uses `default_agent_invoke_ttl`, falling back to the effective self-service
maximum. `expiresAt` remains the advanced absolute-timestamp input: it must be a
future RFC3339 timestamp no farther away than
`max_self_issued_agent_invoke_ttl`, but need not correspond to a listed duration.

The bodyless pause and resume actions operate only on an owned `agent_invoke`
token. They preserve the token value, caveats, expiry, and name.
Both are idempotent while
the target is nonterminal; an expired or revoked target returns
`broker_token_state_conflict`. Unknown, non-agent, or other-principal targets
use the existing disclosure-safe 404 `credential_not_found` response. Paused
tokens remain in the default list and expose `pausedAt` and `pausedBy`.

Self-service [audit queries](#audit-queries) require a SQLite or PostgreSQL
audit store.

| Method | Path |
| --- | --- |
| `GET` | `/v1/audit/options` |
| `GET` | `/v1/audit/events` |
| `GET` | `/v1/audit/requests/{brokerRequestId}` |

Admin management (also on the public listener):

| Method | Path |
| --- | --- |
| `GET` | `/v1/admin/store/status` |
| `GET` | `/v1/admin/config/status` |
| `POST` | `/v1/admin/config/reload` |
| `GET` | `/v1/admin/policy/status` |
| `GET` | `/v1/admin/policy/catalog` |
| `GET` `POST` | `/v1/admin/policy/grants` |
| `GET` | `/v1/admin/policy/grants/export` |
| `POST` | `/v1/admin/policy/grants/validate` |
| `GET` `PATCH` `DELETE` | `/v1/admin/policy/grants/{grant_ref}` |
| `POST` | `/v1/admin/policy/grants/{grant_ref}/subjects` |
| `POST` | `/v1/admin/policy/grants/{grant_ref}/subjects/remove` |
| `POST` | `/v1/admin/policy/grants/{grant_ref}/enable` |
| `POST` | `/v1/admin/policy/grants/{grant_ref}/disable` |
| `GET` | `/v1/admin/policy/service-managers` |
| `PUT` `DELETE` | `/v1/admin/policy/services/{service}/managers/{principal}` |
| `GET` `POST` | `/v1/admin/principals` |
| `GET` `PATCH` | `/v1/admin/principals/{principal}` |
| `GET` `POST` | `/v1/admin/groups` |
| `GET` `PATCH` | `/v1/admin/groups/{group}` |
| `GET` | `/v1/admin/groups/{group}/members` |
| `PUT` `DELETE` | `/v1/admin/groups/{group}/members/{principal}` |
| `GET` | `/v1/admin/directory/microsoft/users?q=…` |
| `GET` | `/v1/admin/directory/microsoft/groups?q=…` |
| `GET` | `/v1/admin/directory/microsoft/groups/{object_id}/members` |
| `POST` | `/v1/admin/groups/{group}/directory-refresh` (directory integration) |
| `GET` | `/v1/admin/groups/{group}/external-group-bindings` |
| `POST` | `/v1/admin/groups/{group}/external-group-bindings` |
| `PATCH` | `/v1/admin/groups/{group}/external-group-bindings/{binding}` |
| `DELETE` | `/v1/admin/groups/{group}/external-group-bindings/{binding}` |
| `PATCH` | `/v1/admin/principals/{principal}/access` |
| `PUT` `DELETE` | `/v1/admin/principals/{principal}/groups/{group}` |
| `GET` | `/v1/admin/principals/{principal}/login-methods` |
| `PUT` | `/v1/admin/principals/{principal}/login-methods/oidc/microsoft` |
| `DELETE` | `/v1/admin/principals/{principal}/login-methods/oidc/microsoft` |
| `GET` `POST` `PATCH` `DELETE` | `/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment` |
| `PUT` `DELETE` | `/v1/admin/principals/{principal}/login-methods/local-password` |
| `POST` | `/v1/admin/principals/{principal}/login-methods/local-password/enable` |
| `POST` | `/v1/admin/principals/{principal}/login-methods/local-password/unlock` |
| `GET` | `/v1/admin/principals/{principal}/services` |
| `GET` | `/v1/admin/principals/{principal}/service-limits` |
| `PUT` `DELETE` | `/v1/admin/principals/{principal}/service-limits/{service}` |
| `GET` | `/v1/admin/principals/{principal}/credentials` |
| `GET` | `/v1/admin/principals/{principal}/credentials/targets` |
| `GET` | `/v1/admin/principals/{principal}/oauth/connections` |
| `DELETE` | `/v1/admin/principals/{principal}/oauth/connections/{registration}` |
| `GET` | `/v1/admin/principals/{principal}/agent-token-options` |
| `GET` `POST` | `/v1/admin/principals/{principal}/agent-tokens` |
| `GET` `DELETE` | `/v1/admin/principals/{principal}/agent-tokens/{token_id}` |
| `POST` | `/v1/admin/principals/{principal}/agent-tokens/{token_id}/pause` |
| `POST` | `/v1/admin/principals/{principal}/agent-tokens/{token_id}/resume` |
| `POST` | `/v1/admin/principals/{principal}/tokens` |
| `GET` `PUT` `DELETE` | `/v1/admin/principals/{principal}/credentials/connections/{connection}` |
| `POST` | `/v1/admin/principals/{principal}/credentials/connections/{connection}/verify` |
| `GET` | `/v1/admin/principals/{principal}/credentials/connections/{connection}/input-schema` |
| `GET` `POST` | `/v1/admin/rights` |
| `DELETE` | `/v1/admin/rights/{right_id}` |
| `GET` | `/v1/admin/tokens` or `/v1/admin/tokens?principal={principal}` |
| `GET` `DELETE` | `/v1/admin/tokens/{token_id}` |
| `POST` | `/v1/admin/tokens/{token_id}/pause` |
| `POST` | `/v1/admin/tokens/{token_id}/resume` |
| `GET` | `/v1/admin/credentials` or `/v1/admin/credentials?principal={principal}` |
| `POST` | `/v1/admin/credentials/rewrap` |
| `GET` `DELETE` | `/v1/admin/credentials/{credential_id}` |
| `GET` | `/v1/admin/audit/options` |
| `GET` | `/v1/admin/audit/events` |
| `GET` | `/v1/admin/audit/requests/{brokerRequestId}` |

`GET /v1/admin/principals/{principal}/credentials` returns the principal's
credential list in the shape of its own `GET /v1/credentials`, evaluated for
the principal's kind, `per_user` grants and stored rows. An active token whose
owner lost every grant on its connection stays listed as the connection's
`credential`, with empty `consumers`, and so does an OAuth connection whose
`remoteRevocation` still needs attention:

```json
{
  "connections": [
    {
      "connection": "atlassian",
      "displayName": "Atlassian",
      "method": "token",
      "consumers": [],
      "otherConsumers": 2,
      "tokenProfiles": [
        {
          "profile": "atlassian-api-token",
          "label": "Classic API token (site)",
          "credentialKind": "basic_api_token",
          "inputSchema": {"connection": "atlassian", "profile": "atlassian-api-token", "credentialKind": "basic_api_token", "fields": ["…"]}
        }
      ],
      "registration": null,
      "remoteRevocation": null,
      "credential": {
        "credentialId": "5d0e…",
        "connection": "atlassian",
        "ownerPrincipal": "bob",
        "ownerKind": "user",
        "profile": "atlassian-api-token",
        "label": "Classic API token (site)",
        "credentialKind": "basic_api_token",
        "metadata": {},
        "status": "active",
        "createdAt": "2026-10-16T09:00:00Z",
        "updatedAt": "2026-10-16T09:00:00Z",
        "createdBy": "admin",
        "updatedBy": "admin",
        "lastUsedAt": null,
        "lastVerifiedAt": null,
        "verificationStatus": "not_verified",
        "lastVerificationAttemptAt": null,
        "lastVerificationErrorCode": null
      }
    }
  ],
  "retained": []
}
```

Administrators and auditors may read it; its success is not audited.

The per-principal credential routes manage a principal's active token for a
credential connection, with the request, response and verification shapes of the
self-service routes. They apply only when the connection selects the token method
for the principal's kind, such as a service account's administrator-provisioned
token; for a user whose connection uses OAuth they return HTTP 400
`input_invalid`. Auditors may read metadata and input schemas but never store,
verify or delete. Verification probes as the principal, through a consumer it
holds a `per_user` grant on, so an administrator without invocation grants can
verify a service account. `GET /v1/admin/credentials` lists stored rows, active
and retained alike, with their stored `service` and `name`;
`GET` and `DELETE /v1/admin/credentials/{credential_id}` inspect and delete any
row by ID, for cleanup.

`POST /v1/admin/principals` accepts the managed-store principal kinds `user`,
`service_account`, and `system`; the portal exposes creation of users and
service accounts. A service account is noninteractive: local-password and
Microsoft-link writes, admin-role grants, browser-session creation, and
`user_manage`/`admin` token issuance are rejected. Its principal-scoped
services, credential, policy, and `agent-tokens` routes remain available to
global administrators. Management-class tokens owned by service accounts fail
with `broker_token_class_denied` at resolution and cannot enable login.

Human principal creation with `microsoftEnrollment` must omit `principalId`.
The server generates a stable opaque `usr-<UUIDv4>` ID and returns it as
`result.principalId`; use that ID in subsequent account routes. Supplying an ID
with enrollment, including an explicit `null` or empty value, is rejected with
HTTP 400 `input_invalid`. Without enrollment, `principalId` is required, including
local users, service accounts and system principals. Existing principal IDs and
existing-account enrollment routes are unchanged.

For example, create a Microsoft-enrolled human with:

```json
{
  "kind": "user",
  "displayName": "Morgan Demo User",
  "email": "morgan@example.test",
  "microsoftEnrollment": {"email": "morgan@example.test"}
}
```

Profile `email` and `displayName` are optional; profile email never establishes
enrollment. The principal and pending enrollment commit together; invalid or
duplicate enrollment creates neither. Principal reads include nullable
`microsoftEnrollment` with the pending record described below; established
authenticators remain in login methods. The runtime catalog, OpenAPI and HTTP
`send` schema describe these same creation modes. If the response is lost,
inspect current principals and enrollment before retrying; a missing response
does not establish that the transaction failed.

Principal create accepts optional `agentTokenIssuance` as a complete object:

```json
{"agentTokenIssuance":{"mode":"read_only","allowedExecutionContexts":["external","internal"]}}
```

Both inner fields are required. Account modes are `inherit`, `disabled`,
`read_only`, and `write_capable`; groups accept the last three. Inherit and
Disabled require an empty context list; enabled modes require one or more
configured contexts. Contexts must be unique and match `[a-z][a-z0-9_-]{0,63}`,
with at most 64 entries. Unknown members, nulls, malformed names, wrong types and
unconfigured contexts are rejected. Sets serialize in lexical order; reordering
an equal set is a no-op. The full dynamic registry is available through the
existing `GET /v1/admin/policy/catalog` under PolicyRead authorization.

Omitting the whole field on creation gives an account
`{"mode":"inherit","allowedExecutionContexts":[]}` or a group
`{"mode":"disabled","allowedExecutionContexts":[]}`. `POST /v1/admin/principals`
is create-only: an existing principal returns HTTP 409 and remains unchanged.
Internal onboarding upserts preserve existing pairs. Change account settings
through `PATCH /v1/admin/principals/{principal}/access`, whose optional fields are
`role`, `selfServiceEnabled`, `agentTokenIssuance`, and `accessKeyTypes`
(below). Any one suffices. Omitted
fields stay unchanged; presence replaces the complete pair atomically, with no
nested partial PATCH. API/CLI replacement is last-writer-wins, without a version
precondition. Personal account-profile updates cannot change issuance policy.
An issuance-only no-op writes nothing; an actual issuance-only edit has no
role-change token-revocation or assignment-removal effects. Disabling an account
or group preserves its pair.

Every principal/group record includes its configured object. Principal detail
and both personal and administrative token options include the effective
`agentTokenIssuancePolicy`:

```json
{
  "source": "groups",
  "contexts": [
    {"executionContext":"internal","mode":"write_capable","groupIds":["internal-writers"]},
    {"executionContext":"external","mode":"read_only","groupIds":["external-readers"]}
  ]
}
```

`contexts` contains only enabled rows in configured registry order; missing rows
mean Disabled. Each row is unique and has mode `read_only` or `write_capable`.
For inheritance, each row lists sorted unique IDs of groups tied at that
context's winning mode. An explicit override has source `user` and empty row
`groupIds`; inheritance with any enabled row has source `groups`. Inheritance
without permission has `{"source":"default","contexts":[]}`; explicit Disabled
has `{"source":"user","contexts":[]}`. Owners can see their assigned issuance
contexts even without a current grant there. No unrelated registry values or
disabled rows are disclosed to personal callers. Session
`tokenIssuancePolicy.selfAgentInvoke.access` carries this same projection.

Managed group POST/PATCH uses the same whole-object replacement contract. TOML
identity group reads report `{"mode":"disabled","allowedExecutionContexts":[]}`
and group writes remain refused. Managed group settings are dormant under TOML
identity; explicit account overrides remain available under either identity or
policy authority. See [resolution and membership](roles.md#agent-token-issuance).

`accessKeyTypes` decides, for each configured
[access key type](configuration.md#access-key-types), whether the account may hold
access keys of that type. The access PATCH accepts the account's complete
object and managed group POST/PATCH accepts the group's:

```json
{"accessKeyTypes":{"allow":["inference"],"deny":["packages"]}}
{"accessKeyTypes":{"allow":["inference","packages"]}}
```

An account's object requires both `allow` and `deny`; a group's has only
`allow`, because a group cannot deny. Each list holds at most 256 configured
access key type IDs, each once, and an account's lists share no ID. Unknown
members, nulls, wrong types, a repeated ID, an ID in both lists and an
access key type the configuration does not define are rejected, and nothing is
written. The setting and the body that carries it are JSON objects: an array
of the same values in order is rejected too. Presence replaces the whole object, omission leaves it unchanged, a
group created without it allows nothing, and replacement is last-writer-wins
without a version precondition. Lists serialize in lexical order; writing an
equal setting is a no-op. The change takes effect for existing access keys
at their next evaluation.

The access PATCH response and principal detail include the configured
`accessKeyTypes`; group list, detail and mutation responses include the
group's, and TOML-owned groups report `{"allow":[]}`. Principal detail also
includes the resolved `accessKeyTypePolicy`, one row for every configured
access key type in ID order:

```json
{
  "accessKeyTypes": [
    {"accessKeyType":"batch","allowed":false,"source":"none","groupIds":[]},
    {"accessKeyType":"inference","allowed":true,"source":"groups","groupIds":["platform"]},
    {"accessKeyType":"packages","allowed":false,"source":"account","groupIds":[]}
  ]
}
```

`source` is `account` when the account's `allow` or `deny` names the type,
`groups` when it names neither and at least one active managed group the
account belongs to by local membership allows it, and `none` when it names
neither and no such group does. `groupIds` lists the allowing groups, sorted,
only for `groups`. The audit completion of the access PATCH records
`previousAccessKeyTypes` and `accessKeyTypes`; a group mutation that
changes the setting records `accessKeyTypes` with `previous` and
`current`. See [access key types](roles.md#access-key-types).

`PUT /v1/admin/principals/{principal}/login-methods/local-password` resets an
existing active local password. It accepts
`{"password":"...","mustChangePassword":true}`; the second field defaults to
`true`. An absent or disabled method returns 409 `local_password_not_enabled`.
Reset never creates or enables a login method.

`POST /v1/admin/principals/{principal}/login-methods/local-password/enable`
accepts `{"password":"...","mustChangePassword":true,"acknowledgeSeparateSignIn":true}`.
It creates an absent method or re-enables a disabled one with a fresh password.
Acknowledgment must be explicitly `true` (otherwise 400 `input_invalid`);
an already active method returns 409 `local_password_already_enabled`.
The response contains the standard login-method fields plus `previousStatus`
(`absent` or `disabled`). The completion event carries the transaction's
actual `previousStatus`. Audit delivery cannot withhold the newly issued
password. Local sign-in adds an independent Broker authentication path.
Microsoft authentication policies do not apply. Both operations remain
admin-only, with CSRF for
browser sessions, and perform their state checks atomically.

Admin local-password reset, enable, disable, unlock, and list operations can
target active or disabled user principals, but never enable a disabled
principal. Login remains denied for disabled principals. Service accounts
cannot configure this method.

`POST /v1/admin/principals/{principal}/login-methods/local-password/unlock`
clears the local-password lockout and failure counts of every source for the
principal; resetting, enabling, or disabling the local password also clears them. Login
method records returned by the list, reset, enable, disable, and unlock routes include
`locked` (whether any source is currently locked out of the local password) and
`lockedUntil` (the latest active lockout expiry, or `null`). They never include
source addresses. `status` is `active` or `disabled`; a per-source lockout does
not change it. OIDC methods always report `locked = false`.

`GET /v1/admin/principals/{principal}/service-limits` and `PUT`/`DELETE`
`/v1/admin/principals/{principal}/service-limits/{service}` list, set, and
remove a principal's service invocation limit overrides under managed identity
authority; see [per-principal overrides](#per-principal-overrides).

Microsoft mapping and established-method operations are:

- `GET /v1/admin/groups/{group}/external-group-bindings` returns the group's
  bindings as an array. Each record contains `bindingId`, `externalGroupId`,
  `groupId`, `status`, create/update actor and timestamp fields, and
  `directoryName`, `directoryRefreshedAt`, and `directoryError` (nullable).
- `POST /v1/admin/groups/{group}/external-group-bindings` accepts exactly
  `{"externalGroupId":"<Microsoft-group-object-UUID>"}` and returns the new
  binding record. The broker group must already exist. An external group Object
  ID can have only one binding, while several external groups may target the
  same broker group. With directory integration on, Broker verifies the security
  group by ID. Verification can return `directory_object_not_found`,
  `directory_not_security_group` or `directory_unavailable`. If another group
  owns the ID, the 409 response names it in `target.conflict.group`. The first
  membership refresh runs immediately. A failed refresh leaves the binding in
  place and returns its `directoryError`.
- `PATCH /v1/admin/groups/{group}/external-group-bindings/{binding}` accepts
  exactly `{"status":"active"}` or `{"status":"disabled"}` and returns the
  updated record. Group and external IDs are immutable. Disabling a binding
  immediately removes its Microsoft contribution from effective membership.
  With directory integration on, re-enabling clears prior evidence and refreshes
  immediately. The binding stays active if this read fails and returns the error.
- `DELETE /v1/admin/groups/{group}/external-group-bindings/{binding}` accepts no
  body and returns `{"deleted":true}`. The binding must first be disabled;
  deletion removes its cached Microsoft contributions. It never changes local
  membership.
- `PUT /v1/admin/principals/{principal}/login-methods/oidc/microsoft` accepts
  exactly `{"userObjectId":"<Microsoft-user-object-UUID>"}` and returns the
  structured login-method record. The server supplies the configured tenant.
  One Microsoft object can belong to only one broker principal, and a principal
  can have only one Microsoft login method; a conflicting link returns
  `oidc_login_method_conflict`. A pending enrollment also conflicts; cancel it
  first. Repeating the link for the identity already
  linked succeeds and keeps the method's renewal record, whose status the
  response reports as the listing below does.
- `DELETE /v1/admin/principals/{principal}/login-methods/oidc/microsoft` accepts
  no body and returns `{"unlinked":true}`. It revokes browser sessions backed
  by that login method and removes its Microsoft membership evidence and any
  stored Microsoft refresh token. It does
  not remove local passwords, local group membership, roles, credentials, or
  independently issued broker tokens.

Pending enrollment uses
`/v1/admin/principals/{principal}/login-methods/oidc/microsoft/enrollment`:

| Method | Request input | Result |
| --- | --- | --- |
| `GET` | None | Pending record or `null`. |
| `POST` | JSON body `{"email":"morgan@example.test"}` | New pending record; create-only. |
| `PATCH` | JSON body `{"enrollmentId":"<UUID>","expectedRevision":1,"email":"morgan.new@example.test"}` | Updated record. |
| `DELETE` | Required query parameters `?enrollmentId=<UUID>&expectedRevision=2`; no JSON body. | `{"cancelled":true}`. |

The record contains `enrollmentId`, `principalId`, `tenantId`, `matchEmail`,
`revision`, `createdAt`, `updatedAt`, `createdBy`, and `updatedBy`. The server
captures the tenant; updates cannot change it. Actual email changes advance
revision; a canonical-email no-op preserves revision and update attribution.
Enrollment requires a human principal without any Microsoft method, including
disabled methods, and reserves the unique tenant/email even while the account
is disabled. The shared admin and
token-email canonicalizer trims surrounding whitespace, lowercases ASCII letters,
requires an email-shaped value with a dotted domain, rejects controls, and caps
the value at 320 UTF-8 bytes without truncation. It never uses UPN,
`preferred_username`, aliases, display name or ordinary profile email to match.

Create/edit require managed identity and reconciled Microsoft provider state;
paused providers permit preparation. Inspect/cancel do not require provider
enablement. ID/revision conflicts, duplicate reservations, consumed enrollment
and conflicting methods return HTTP 409 `oidc_login_method_conflict`. A stale
edit cannot recreate consumed enrollment. Disabling an account retains its
reservation and blocks binding; cancellation releases it without changing
prepared access or banning ordinary JIT. Unlinking a method never recreates
enrollment. Pending rows join methods and group bindings in the tenant-change
guard. Profile email updates are independent.

The catalog operation IDs are
`admin.principals.login_methods.oidc.microsoft.enrollment.inspect`, `.create`,
`.update` and `.cancel`. Mutations submit a preflight and a separate completion
with transaction-captured principal, provider, tenant and enrollment IDs and
revision, without match email or claims. The two stores commit independently.

These routes require a managed store and normal admin authorization. They
use management envelopes and deferred audit delivery. OIDC enablement is separately restricted to managed
identity authority. Linking also requires reconciled Microsoft provider state
so the server can supply the tenant. All writes require the browser CSRF header
when cookie-authenticated. External group and user Object IDs must use canonical
lowercase hyphenated UUID form. Binding paths should use the lowercase ID
returned by the create/list API. There is no provider-management API, tenant
override, directory lookup by email, or automatic account merge.

Malformed UUIDs and unsupported status values return `input_invalid`; a missing
managed store returns `managed_store_unavailable`. Missing groups or bindings
return `group_not_found` or `external_group_binding_not_found`. Link to a
missing principal returns `principal_not_found`; unlink of a missing principal
or principal without a Microsoft method returns `oidc_login_method_conflict`.
Duplicate mappings and attempts to delete an active mapping return
`external_group_binding_conflict`. Link ownership conflicts or a different
Microsoft object already linked to the principal also return
`oidc_login_method_conflict`. Missing durable provider state returns
`oidc_unavailable`.

OIDC entries returned by
`GET /v1/admin/principals/{principal}/login-methods` and by the Microsoft link
do not expose the internal encoded external subject. They contain an `oidc`
projection instead, whose `membershipRenewal` is the method's
[renewal status](#microsoft-membership-renewal), or `null` when it has no
renewal record:

```json
{
  "loginMethodId": "...",
  "principalId": "usr-...",
  "method": "oidc",
  "oidc": {
    "provider": "microsoft",
    "tenantId": "00000000-0000-0000-0000-000000000000",
    "userObjectId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "membershipRenewal": {
      "state": "retrying",
      "lastRenewedAt": "2026-10-21T10:00:00Z",
      "nextAttemptAfter": "2026-10-21T16:02:00Z",
      "lastFailure": {"code": "unavailable", "at": "2026-10-21T16:01:00Z"}
    }
  },
  "status": "active",
  "passwordSetAt": null,
  "mustChangePassword": false,
  "locked": false,
  "lockedUntil": null,
  "createdAt": "2026-08-10T12:00:00Z",
  "updatedAt": "2026-08-10T12:00:00Z",
  "createdBy": "admin",
  "updatedBy": "admin"
}
```

`PATCH /v1/admin/principals/{principal}` accepts any non-empty subset of
`displayName`, `email`, and `status`. `displayName` or `email` set to `null`
clears the value; `status` is `active` or `disabled`. Principal id, kind, and
external subject are not patchable through this route. A changed `email`
can supply a missing [username](#usernames) in `from_email` mode. Existing
allocations stay in place. The response includes the [username change](#what-a-change-did)
whenever the email changes. The change writes a
success audit record and answers 409 `version_conflict` when it began under
a configuration a reload has since replaced.

Administrative changes require either an explicitly permitted classless static
TOML admin identity or an active human account with role `admin`, using an `admin`
broker token or browser session. Metadata reads also permit the `auditor` role.
Policy/audit routes additionally accept `user_manage` bearers with the current
global or directly assigned service scope. Each request rechecks live account
authority; token class alone does not grant administration. See [account roles
and self-service](roles.md) for the credential-class matrix.

The admin-managed user portal uses the principal-scoped `services`,
`credentials/targets`, and `agent-tokens` routes so the signed-in admin remains
the audit actor while the selected principal is the managed subject. Read-only
principal-scoped services, credential targets, agent-token list/inspect, and
read-only `/v1/admin/groups` requests are callable by administrator or auditor
browser sessions without a CSRF header. State-changing credential writes,
credential verify/delete, agent-token issue/pause/resume/revoke, principal
edits, and group writes require the browser CSRF header. Principal-scoped
`agent-tokens` routes are limited to `agent_invoke` tokens; generic admin token
issue/inspect/pause/resume/revoke remains available through the broader
`/tokens` admin routes.

`POST /v1/admin/principals/{principal}/agent-tokens` requires a top-level Boolean
`readOnly` and accepts at most one of
`ttl`, `expiresAt`, or `never = true`. Finite `ttl` values must match
`broker_tokens.admin_agent_invoke_ttl_options`; `never = true` is accepted only
when that list contains `never`. An explicit future `expiresAt` is an advanced
timestamp input and is not constrained to the duration choices. When all
expiry inputs are omitted, `broker_tokens.default_agent_invoke_ttl` must be
configured. First call
`GET /v1/admin/principals/{principal}/agent-token-options`; issuance requires
one or more unique `allowedExecutionContexts` from its context-independent
effective choices, while optional `allowedServices` and
`serviceRestrictions` may only narrow access. Options and subset validation
are calculated for the target principal, not the administrative actor. The
response has the same shape as `GET /v1/tokens/options`, including each
service's `displayName` and `brokerHosts` and each action's `readOnly`. Its
`mcp` is `null` for auditors, who cannot issue the token. Its
`agentTokenIssuancePolicy` describes the target owner's personal per-context
permission. Administrative issuance uses administrator write authority and may
select either Boolean and any target-granted context independently of the owner's
personal mode, context list or self-service flag. An admin
using the personal route still follows the personal policy.

`POST /v1/admin/principals/{principal}/tokens` is the generic admin broker-token
issue route. It accepts `tokenClass`, optional `scopes`, and at most one of
`ttl`, `ttlSeconds`, `expiresAt`, or `never = true`. Finite
`ttl` and `ttlSeconds` values must match the option list for the selected class:
`admin_agent_invoke_ttl_options`, `user_manage_ttl_options`, or
`admin_ttl_options`. Invalid TTL strings, zero or unrepresentable `ttlSeconds`,
malformed or past `expiresAt`, conflicting inputs, disallowed choices, and
`never = true` for a non-agent class return `input_invalid`. A future
`expiresAt` is not constrained to the duration choices. For
`tokenClass = "agent_invoke"`, `scopes` is required and uses the same typed
required Boolean `readOnly`, required `allowedExecutionContexts`, optional
`allowedServices`, and optional canonical
`serviceRestrictions` caveat; arbitrary or unknown caveat keys are rejected.
Management token classes retain their
existing scope shape, including an omitted scope object, but reject the
agent-only `readOnly` (including false), `allowedExecutionContexts`, `allowedServices`, and
`serviceRestrictions` keys so management
tokens cannot be mislabeled as context- or service-bound. Omitted expiry uses
the configured default for the selected class; if that default is absent,
explicit expiry input is required. Issuing
`tokenClass = "admin"` also requires the target principal to be active and to
have a human DB role of `admin` or `auditor`; an ineligible target returns `input_invalid`, while
disabled principals keep `principal_disabled`.

These controls apply only to new issuance. Changing an option list does not
alter stored `expiresAt` values, and existing finite or non-expiring tokens keep
the same inspection, pause/resume, and revocation behavior.

List, inspect, issue, pause, and resume results return a stored boundary under
`record.scopes`, including the required `readOnly` Boolean for agent tokens
and any `serviceRestrictions`. It cannot be patched. Current grant or
group changes may make stored values unavailable without deleting them; a
matching restoration makes them usable again. Audit records include the
canonical safe boundary, actor, target owner, token metadata, and sanitized
result, but never the raw token secret. Agent-token completion
`providerAudit.management.target` includes
`boundary.readOnly`, `issuanceAuthority` (`personal` or `administrative`), and
`agentTokenIssuancePolicy` only for personal issuance, with the exact full effective
context policy captured with insertion. Administrative issuance bypasses personal
mode, context-list and read-only limits while retaining target grants and ordinary
token validation. Principal creation completion captures the initial configured
pair, including creation defaults; policy-edit completion captures the previous
and current complete pairs. No-op replacements do not report a policy change.
A policy refusal carries `providerAudit.management.details.category`; the API exposes
`details.category`. Commit and completion submission survive disconnect.
A committed issuance returns the one-time secret even if delivery fails.
Never retry issuance automatically.

Principal-scoped and general-admin pause/resume routes accept only
`agent_invoke` tokens; browser-session, `user_manage`, and `admin` tokens cannot
be paused. The principal-scoped runtime operations are
`admin.principals.agent_tokens.pause` and `.resume`; the general operations are
`admin.tokens.pause` and `.resume`. The owner operations are `tokens.pause` and
`tokens.resume`. All are CSRF-protected writes for cookie callers. A terminal
target returns `broker_token_state_conflict`; admin not-found/class/scope
mismatches retain `broker_token_not_found`.

Admin token list, inspect, issue, pause/resume, and revoke responses include
normal broker token metadata plus a derived `browserSession` boolean. It is
`true` for broker-token rows that back browser sessions and `false` for normal
setup, admin, and agent tokens, so the portal can keep setup/admin management
tokens separate from browser-session management.

`GET /v1/admin/groups` returns explicit group objects from the active identity
authority, sorted by `groupId`. In TOML authority mode, the source is static
`[[identity.groups]]` config and group write routes return `input_invalid`
because TOML groups are edited by changing config and reloading. In managed
authority mode, the source is the managed-store `groups` table. Empty groups are
returned. `GET /v1/admin/groups/{group}` returns group metadata, members, and
`policyReferenceSections`; the initial `direct_group` section lists references
for `group:{group}`. `GET /v1/admin/principals/{principal}` returns principal
metadata, role, selfServiceEnabled, effective deduplicated `groups`, `groupMemberships`,
`activePolicyGroupSubjects`, and
`policyReferenceSections`; `direct_user` lists refs for `user:{principal}`, and
`group_derived` lists refs reached through active group memberships. Section
objects include `kind`, `title`, `subjectRuntimeEligible`, optional
`runtimeIneligibleReason`, and references. Direct user/group sections include
the exact `subject`; the `group_derived` section omits `subject` because it can
represent several active group subjects. An active user with no active policy
groups reports `runtimeIneligibleReason = "not_applicable"` on the
`group_derived` section. Section rows expose `grantRef`, `writable`, `subjects`,
`service`, `actions`, `resources`, `credentialMode`, `priority`, `status`,
description, version, update metadata, and optional
`derivedViaSubjects`/`derivedViaGroups`. In TOML policy authority, policy
references are read-only synthetic refs such as `toml:0`. In managed policy
authority, policy references are writable managed grant refs with durable
versions. Deleted managed grants are omitted from group and principal detail
references. `GET /v1/admin/groups/{group}/members` returns distinct effective
members sorted by `principalId`; each row includes the same source-aware
membership object. Group `memberCount` likewise counts distinct effective
principals.

Each `groupMemberships`/member `membership` object contains `groupId`,
`effective`, and `source` (`local`, `microsoft`, or
`local_and_microsoft`). `local` is either null or contains `addedAt` and
`addedBy`. `microsoft` is an array of contributing mappings with `bindingId`,
`externalGroupId`, `observedAt`, `validUntil`, and `current`. `validUntil`
is the applicable deadline or `null` for confirmed directory membership
and sign-in groups with no scheduled expiry. Expired or disabled external
evidence is not effective and is omitted
from the effective-only management views.

Managed group writes require `identity.authority = "managed"` and a managed
store. `POST /v1/admin/groups` accepts `groupId`, `displayName`, and
`description`, plus optional boolean `autoEnrollNewMicrosoftUsers` (default
`false`), `agentTokenIssuance` and `accessKeyTypes`; duplicate group IDs
return `version_conflict`. `PATCH
/v1/admin/groups/{group}` accepts any non-empty subset of `displayName`,
`description`, `status`, boolean `autoEnrollNewMicrosoftUsers`,
`agentTokenIssuance` and `accessKeyTypes`;
`displayName` or `description` set to `null` clears the value, and `status` is
`active` or `disabled`. Group records expose `autoEnrollNewMicrosoftUsers` in
list, detail, and mutation responses; TOML-owned groups report `false`.
Disabled groups remain visible and keep memberships but do not satisfy policy
grants.

`autoEnrollNewMicrosoftUsers` selects the group for initial local membership at
the first successful Microsoft sign-in of principals created after migration
`036_microsoft_enrollments`, including prepared and Object-ID-linked accounts.
It has no effect on account roles or sign-in admission. Migration marks existing
principals processed without backfill; the first login consumes assignment even
when no groups qualify, and later logins never repeat it.
Disabled groups retain the flag but skip enrollment; re-enabling resumes it
for future first sign-ins without backfill. Clearing the flag leaves prior local
memberships intact. If the group is also mapped from Microsoft, an enrolled
user has `local_and_microsoft` provenance while both contributions are current
and keeps local membership when Microsoft evidence expires or is removed.

Group create and patch submit a preflight, including the requested
`autoEnrollNewMicrosoftUsers` boolean when supplied. Actual flag changes also
emit a supplemental record under `admin.groups.create` or `admin.groups.patch`
with `phase = "success"` and a target containing `group` plus
`autoEnrollNewMicrosoftUsers: {previous, current}`, captured inside the mutation
transaction. Creation emits that record when the flag is enabled. A flag-only
patch to the current value changes no row metadata and emits no supplemental
record. The mutation owner completes the write and submits its outcome even
if the client disconnects. The response reflects the managed transaction.
Audit delivery can fail independently.

`PUT /v1/admin/groups/{group}/members/{principal}` and the equivalent principal-owned
`PUT /v1/admin/principals/{principal}/groups/{group}` require both resources to
exist; missing groups return `group_not_found` and missing principals return
`principal_not_found`. The principal may be active or disabled; disabled
principals cannot authenticate or exercise membership-derived policy until
re-enabled. Membership delete is idempotent for missing local membership rows
but still requires existing group and principal resources. Both the group-owned
and principal-owned DELETE routes return
`{"removed":boolean,"effectiveMembershipRemains":boolean}`. `removed` reports
whether a local membership row was deleted, while `effectiveMembershipRemains`
is true when a current Microsoft
contribution still keeps the principal in the raw group set. It may therefore be
true for a disabled managed group that does not currently authorize policy.

### Admin policy management

Policy management routes use the normal management request-id, envelope, CSRF,
and audit rules. Global DB administrators have unrestricted read and write policy
scope. Auditors have global read scope, including safe grant-validation and
effective-access previews, without write authority. With managed identity and
managed policy authority, an active account with role `service_policy_manager`
presenting an ordinary `user_manage` token or browser session may also use these
routes for directly assigned configured services. Groups never supply management
assignments. An `agent_invoke` token cannot call them. Read-only
policy `GET` routes do not require CSRF; mutating browser-session requests and
the read-only `POST` previews and grant validation do.

A scoped manager sees only assigned services and grants. Status counts and the
catalog are filtered and status includes `managementScope` as either
`{"kind":"global"}` or `{"kind":"services","services":[...]}`. Grant list
first applies the caller's service scope and then its query filters. Inspect or
mutation of an out-of-scope grant returns `policy_grant_not_found`, matching an
unknown grant. A scoped manager can author any otherwise-valid grant shape for
an assigned service, including granting themselves access, but cannot move a
grant to another service. Global grant export requires administrative read access
(admin or auditor), remains audited, and does not reveal stored secrets.

`GET /v1/admin/policy/status` returns identity authority, policy authority,
writability, config generation, policy generation, grant counts, and managed
policy revision metadata when available. `GET /v1/admin/policy/catalog` returns
configured service/action/scope metadata plus known policy subjects so UIs can
build grant forms without hardcoding provider- or gateway-specific fields.

A service may declare `supplementalPermissions` alongside `actions`.
The field is omitted when empty. Each item contains `id`, `label`,
`description`, `readOnly: true` and `bindings`. A binding groups primary
`actions` sharing one `resourceScope` and a set of `credentialModes`.
For example, Confluence groups the eligible reads for `mentions.resolve` by
`page_location` and `blog_location`. Keep those scopes separate when
checking resources. Grant `actions` can contain permission IDs alone or
alongside ordinary reads. Select a resource group or at least one direct
resource that applies to a binding. A group with no applicable members
contributes no access. Each primary read needs its own authorization.

`GET /v1/admin/principals/{principal}/services` uses the same shape, filtered
to bindings with an independently visible read and an eligible permission
grant in a common context. A permission alone adds no service or credential
setup option. Git's `repo.tag.create` stays in `actions` with
`supplementalTo: "repo.push"`.

A command import's actions also carry `resourcesCheckedBy`: `broker` when the
Broker checks the resources an action names before it runs, `command` when the
command enforces the caller's grants itself, including for an action without a
resource type. Other actions omit it.
Resource forms take type choices from `GET /v1/resource-types`.
The policy catalog also returns configured execution-context choices and
default/required metadata. Every grant create requires a non-empty unique `executionContexts`
array; patch and validate accept it as a full replacement. Grant list supports
an additional exact `executionContext` filter, and inspect/export preserve the
configured order.
Action entries include required boolean `readOnly`, supported `credentialModes`,
and `lookupRequired`; service
entries include currently configured credential modes, lookup credential
availability, and scope editor metadata such as token-list or repository
selector controls. A service with a configured shared rate cap also includes
`aggregateInvocationLimit: {"requests": 200, "windowSeconds": 60}`. This is
static TOML policy, omitted when no shared cap is configured, and follows the
catalog's existing service-scope filtering. It contains no live usage or queue
state and grants no write authority.

`GET /v1/admin/policy/grants` lists grants. Query parameters `subject`,
`service`, `executionContext`, and `status` are optional exact filters; the
`subject` and context queries match exact values in the returned grant arrays.
In TOML policy authority,
the route returns read-only synthetic refs such as `toml:0`; clients must
percent-encode those refs in paths, for example `toml%3A0`. In managed policy
authority, it returns DB-authored grants with durable `grantId` and `version`.
Deleted managed grants are excluded from the default list and returned only when
filtered with `status=deleted`; deleted rows are read-only and return
`writable = false`, while active and disabled managed grants return
`writable = true`.

Resource catalog administration uses these routes:

- `GET` / `POST /v1/admin/policy/resources`: list or create resource entries.
- `GET` / `PATCH` / `DELETE /v1/admin/policy/resources/{id}`: inspect, edit, or delete.
- `GET /v1/admin/policy/resources/{id}/used-by`: inspect references.
- `POST /v1/admin/policy/resources/{id}/attributes/{attribute}/reveal`: reveal one
  private attribute to a global administrator.
- The same routes under `/v1/admin/policy/resource-groups` manage resource groups.

Resource creation accepts optional `id`, `displayName` and `browserUrl`, required
`resourceType`, `selector`, and `allowedExecutionContexts`, and optional
`enabled` (default true). Group creation accepts optional `id`, required `name`,
and `includedResourceIds` / `excludedResourceIds`. PATCH uses `expectedVersion`
and full replacements of supplied fields; DELETE uses `?expectedVersion=N`.
Mutations return `result.record`; list and Used by results are arrays. Used by
rows contain `kind`, `id`, and applicable `service`, `principalId`, `viaGroupId`,
and `effect` fields. Catalog mutation and full reference inspection require
global administrator authority for changes and administrative read access
(admin or auditor) for full reference inspection.

`browserUrl` is navigation metadata for Confluence content resources. It must be
a trimmed browser URL of at most 4096 UTF-8 bytes that normalizes to the same
site, kind and immutable ID as the resource selector. It grants no access and
is validated offline. PATCH omission preserves the current URL; explicit `null`
clears it. Changing a resource's target requires a matching replacement URL or
clearing the previous URL in the same mutation. Unsupported resource types
reject non-null browser URLs. See [content URL entry](confluence-content-access.md#resources-and-url-entry).

Resource uniqueness is the pair of resource type and selector, independent of
display name, execution contexts, or enabled state. A create or PATCH that
duplicates this pair returns `input_invalid`, with a readable existing-resource
name and `target.conflict` containing the safe entity reference described in
[management audit](#resource-and-resource-group-change-records). PATCH retains
the requested `target.id`; `target.conflict.id` identifies the existing entry.
Use that ID to inspect and reuse the existing resource rather than retrying
creation with a different name.

Registered resource types may declare private string attributes on exact managed
resources. Create and PATCH accept an `attributes` object, for example
`{"attributes":{"webhookUrl":"<signed Workflow URL>"}}` on a Teams destination.
Required attributes must be supplied on creation; omitting an attribute on PATCH
preserves its current value. Blank or null replacements are rejected. Attribute
values and resource metadata commit atomically under the same expected-version
check. Replacing a value increments the resource version. Resources with private
attributes cannot change type or selector kind; use deliberate delete/recreate
after unlinking references. All selectors have no private attributes.

Ordinary admin reads and mutation responses contain only `configuredAttributes`,
an array of configured attribute names. Values remain absent from exports and
agent discovery. Reveal returns `result.value`, requires admin authorization and
browser CSRF when using a session. With auditing configured, an attempt
including the resource ID and attribute name must be confirmed before
decryption under the [plaintext reveal rules](#management-audit). Every
reveal response has `Cache-Control: no-store`. Runtime schemas mark attribute
write input and reveal output sensitive. Reveal is a management route only.

Deletion is blocked while group, grant, or live restricted-token references
remain. Paused tokens still count; expired and revoked tokens do not. Unlink
references manually or revoke tokens. Resource disable removes only positive
permission and preserves its effect in exclusions. See [resources.md](resources.md).

`GET /v1/admin/policy/resource-locations` lists authorized services offering
pure URL entry. `POST /v1/admin/policy/resource-locations/normalize` accepts
`{service, url, coverage}` and returns canonical resource type and
selector plus `locationKind` and
`verification: "not_checked"`. Both require management-class policy-read access;
normalization applies browser CSRF. Ordinary agent credentials, including an
administrator's agent token, cannot use them. The service scope is checked before
its settings are inspected. No network lookup, credential access or mutation
occurs. Resource writes still require canonical selectors and write permission.
See [content URL entry](confluence-content-access.md#resources-and-url-entry).

`POST /v1/admin/policy/effective-access` previews a grant selection from
`{service, actions, executionContexts, resources, credentialMode}`. `POST
/v1/tokens/effective-access` previews the calling principal's token caveats;
`POST /v1/admin/principals/{principal}/agent-token-effective-access` previews
for an administered principal. Token previews require Boolean `readOnly` and
`allowedExecutionContexts`, with optional `allowedServices` /
`serviceRestrictions`. They use the proposed/stored token restriction, not the
owner's issuance mode or the manager's login path. Retained selections whose
grants or classifications changed remain valid preview inputs and show their
current intersection; a read-only token's reclassified write contributes no
access. Responses contain `policyGeneration` and `access`, discriminated by
`scope: unscoped|resource|location`. Scalar resource entries have one
`resourceType` and separate `clauses`. Each scalar clause contains `included` / `excluded` selectors
and may also contain `excludedRequests`, an array of boundaries with their own
`included` / `excluded` selectors.

One clause must cover every resource targeted by the request. Its `excluded`
selectors deny matching individual targets. In contrast, an `excludedRequests`
boundary suppresses that clause only if the boundary covers every target in the
request. These conditions preserve higher-ranked and conflicting-credential
candidate behavior after whole-request resource matching. They are derived
preview conditions, not an additional administrator-authored deny mechanism.
Do not flatten them into global resource exclusions or combine partial clauses.
Search and grant-selection previews ordinarily need only included/excluded
selectors; token previews can carry whole-request conditions.

Gateway action metadata includes optional `supplementalTo` in management and
personal/administrative token options. It names a primary action required on the
same resource with the same independently winning credential mode. Token options
and grant-selection previews keep the action's constituent coverage and do not
add primary actions or resources to a selection. Token effective previews instead
report combined reach: for each supported mode, intersect the exact single-target
coverage of the action and its primary, then union modes.

Compound scalar token-preview entries include `supplementalTo` and
`projectionStatus: "complete"` alongside exact `clauses`. When that entry exceeds
its projection budget, `projectionStatus: "too_complex"` and
`reasonCode: "resource_access_too_complex"` replace `clauses`. The entry stays
present and its coverage is unknown; do not interpret the absent payload as no
access or unrestricted access. Other scalar entries retain their existing shape. A single-grant scalar preview
includes `supplementalTo` when declared but keeps its constituent `clauses` without
a compound `projectionStatus`.

Location entries have `resourceTypes`, `domain`, `enforcement` and
`containmentVerification: "at_invocation"`. A complete entry has
`projectionStatus: "complete"`, indexed typed `boundaries`, and clauses whose
`required` and `excludedRequests` indices preserve the expression with its
`credentialMode`. If the per-entry preview budget is exceeded,
`projectionStatus: "too_complex"` and `reasonCode: "resource_access_too_complex"`
replace the boundary/clauses arrays; access is unknown from that preview, not
empty or broad. Preserve explicit selections. Aggregate inspection responses are
bounded to 16 MiB and fail as a whole with HTTP 422 rather than omit actions;
MCP additionally observes its configured response limit. Invocation and token
issuance evaluate policy independently of preview serialization.

Grant and token previews can return a separate `supplementalPermissions`
array alongside `access`. Each entry identifies `service`, `permission`,
the primary `action`, `executionContext`, `domain` and `credentialMode`.
The optional `coverage` object carries the location fields above, including
`projectionStatus`. When a token preview would disclose private selectors,
the Broker omits `coverage` and still reports the computed `state`.

| State | Meaning |
| --- | --- |
| `not_usable` | The read and permission have no usable overlap in this mode with the evidence the read gathers. |
| `at_invocation` | The Broker must verify the actual owner at invocation. Directory access and results remain subject to upstream checks. |
| `unknown` | The Broker cannot project coverage within its complexity limits. |

A grant preview pairs only reads and permissions in the draft. A token
preview also considers independent grants, precedence, caller ceilings and the
token boundary. A permission without a matching read creates no standalone
access entry. The array is omitted when there are no entries.

Authorized management location previews can also report
`requiresRuntimeRootVisibility: true`, including on `too_complex` entries. This
means the operation needs current, readable configured-root evidence at runtime;
it is an offline warning, not an existence or permission check.

An empty access array describes no current access. Symbolic all-except coverage
is preserved. Grant previews describe the proposed resource selection; token
previews additionally evaluate the target principal's current grants and caveats.
Neither performs an upstream permission check.

`POST /v1/admin/policy/grants` creates a managed policy grant. `PATCH
/v1/admin/policy/grants/{grant_ref}` accepts full-field replacements for
`subjects`, `service`, `actions`, `resources`, `credentialMode`, `priority`,
`status`, and `description`; `priority = null` or `description = null` clears
the field. `subjects` is required on create and is a full-list replacement on
patch when present. Active grants must have at least one subject; disabled grants
may be temporarily subjectless as draft/staging records. `expectedVersion` is
required on patch, enable, disable, delete, and single-subject mutations;
supplying a stale version returns `version_conflict`. Enable, disable, and delete
use the dedicated action routes. `POST
/v1/admin/policy/grants/{grant_ref}/subjects` accepts
`{"expectedVersion":N,"subject":"user:..."}` and appends one subject. `POST
/v1/admin/policy/grants/{grant_ref}/subjects/remove` accepts the same fields and
optional `lastSubjectBehavior = "reject" | "disable_grant"`. Removing the last
subject from an active grant is rejected unless `disable_grant` is supplied, in
which case the grant is disabled and left subjectless. `GET
/v1/admin/policy/grants/export` returns the managed policy generation and all
managed grant rows for backup/review.
Create requests may omit `grantId`; the broker then generates a UUID. If
supplied, `grantId` must be a durable safe slug: 1-128 characters using letters,
numbers, dots, underscores, or hyphens, excluding `.`, `..`, `export`, and
`validate`. Colon-bearing TOML refs such as `toml:0` are synthetic read-only
refs and are not valid managed `grantId` values.

Managed writes require `policy.authority = "managed"` and validate the full
resource/group/grant graph before commit and runtime publication. Before
any effects, a writer may yield to a [policy refresh](availability.md#policy-confirmation)
and recheck its original authority and row conditions. An expired deadline
or a conflicting version prevents the deferred write. TOML refs and TOML
policy authority are read-only through these routes and return
`policy_authority_unavailable` for writes or managed-only export. `POST
/v1/admin/policy/grants/validate` validates a create-shaped body, including an
optional explicit `grantId`; when both `grantId` and `expectedVersion` are
present, it validates a patch-shaped body instead. The route does not save;
candidate validation failures and unavailable managed policy authority return
HTTP 200 with `result.valid = false`. Validation `errors[]` and `warnings[]`
use route-local `field` and `code` values, such as `actions/action_unknown`,
`subjects[0]/subject_not_found`, `subjects[1]/subject_duplicate`, or
`resources/resource_reference_invalid`; these are distinct
from envelope `reasonCode` values used by failed write requests.

For a scoped manager, create and create-shaped validation of a service outside
the caller's scope return envelope-level HTTP 403 `management_denied` before
candidate validation. Patch-shaped validation loads the existing grant first;
an unknown or out-of-scope reference returns `policy_grant_not_found`, matching
real patch. Changing an in-scope grant's service returns envelope-level HTTP 403
`management_denied` from both patch and patch-shaped validation.

Administrators change service manager assignments; administrators and auditors
can list them. The account must have role `service_policy_manager`.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/admin/policy/service-managers?service={service}` | List assignments, optionally for one service |
| `PUT` | `/v1/admin/policy/services/{service}/managers/{principal}` | Assign one configured service to an active account |
| `DELETE` | `/v1/admin/policy/services/{service}/managers/{principal}` | Revoke one assignment |

PUT has no body and is idempotent. Repeat it for multiple services. DELETE
returns `{"removed":true|false}`. Assignment records contain `assignmentId`,
`service`, `principalId`, `displayName`, `principalStatus`, `serviceConfigured`,
`createdAt`, and `createdBy`. Absent services remain visible as dormant
assignments; new assignments require a configured service. Groups cannot hold
management assignments.

See [Account roles and self-service](roles.md) for the access PATCH schema,
role changes, token revocation, credential classes, and database operations.

An assignment is management authority only. It does not create an invocation
grant or permit issuing tokens for another principal. Managers retain normal
self-service token issuance, but a self-issued `agent_invoke` token still
requires issuance permission in every selected context and at least one
effective invocation grant; the assignment alone is not enough.

### Config reload and status

Config reload and status are public-listener admin-management routes:

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/v1/admin/config/reload` | Trigger a config reload |
| `GET` | `/v1/admin/config/status` | Report configuration, ownership, managed storage and audit delivery on this Broker |

They use the same request-id, identity, management envelope, CSRF, and audit
rules as the rest of `/v1/admin/*`. Status permits administrators and auditors;
reload requires administrator write authority. Browser-session reload
requests require the CSRF header; browser-session status requests do not.

Managed admin tokens and browser sessions require the managed store and fail
closed with `managed_store_unavailable` when it is absent. Explicit classless
static TOML admin identities may call config status and reload without a managed
store only when `[management].allow_classless_admin_identities = true`, at least
one configured admin principal or group exists, and
`management.initial_admin.mode = "disabled"`.

Reload can also be triggered on Unix by `SIGUSR2`, which runs the same admission
path without an HTTP actor. See [design.md](design.md) for the reload model.

### Audit queries

The following routes read committed history from a SQLite or PostgreSQL
audit store with management enabled.

| Method | Path | Operation | Who |
| --- | --- | --- | --- |
| `GET` | `/v1/admin/audit/options` | `admin.audit.options` | Admins, auditors, and service policy managers (visible records) |
| `GET` | `/v1/admin/audit/events` | `admin.audit.events.list` | Admins and auditors (every record), service policy managers (their services) |
| `GET` | `/v1/admin/audit/requests/{brokerRequestId}` | `admin.audit.requests.inspect` | Same |
| `GET` | `/v1/audit/options` | `audit.options` | Managed users with self-service enabled (own records) |
| `GET` | `/v1/audit/events` | `audit.events.list` | Managed users with self-service enabled (own records) |
| `GET` | `/v1/audit/requests/{brokerRequestId}` | `audit.requests.inspect` | Same |

The catalog operation IDs are the operation names recorded in audit.

**Availability.** With management disabled the routes return the
management-disabled response (404 `management_denied`). With audit disabled or
`type = "jsonl"` they are absent from the caller-filtered catalog (including
`visibility=all`), the OpenAPI projection, and the send schema, and
authenticated, authorized requests return 404 `audit_query_unavailable`. The
catalog entries carry `requiredFeature = "audit_query"`. Browser sessions report
the same capability as `auditQueryable`. A supported history read that cannot
reach or verify the store returns 503 `audit_store_unavailable`. This differs
from an empty page and from 404 `audit_request_not_found`. Reads can succeed
during a writer failure, including loss of PostgreSQL `INSERT` permission.

**Visibility delay.** SQLite queries cover the serving host's database.
After a handoff, a different database rejects the old cursor. Start a new
search and preserve the original node and request IDs for investigation.
PostgreSQL queries cover all committed history in the configured store,
including late commits by a previous owner. A response can arrive
before its event is searchable, and records can be lost. Refresh a timeline
or restart the list from the first page to pick up late writes. A cursor
cannot recover a late event that sorts into a page already read. A missing
phase leaves that part of the history unknown.

**Access and visibility.** `/v1/admin/audit/*` uses the admin policy routes'
caller rules and `/v1/audit/*` the rules of `/v1/tokens` (`user_manage` tokens
and browser sessions of active managed principals). Agent-invoke tokens can use
neither (`broker_token_class_denied`); other callers get the usual policy
management denial. Every list and timeline query applies one visibility
predicate that filters cannot widen:

| Caller | Visible records |
| --- | --- |
| Admins and auditors, their admin-class tokens, classless configured admins | Every record |
| Service policy managers | Records whose scope service is one of the services they manage now, resolved on every request, including admin actions on those services; records without a scope service (such as users' own token, credential, and login activity) are never visible |
| Managed users with self-service enabled (`/v1/audit/*`) | Records whose `principal` is the caller, including records made with their agent tokens. Global `audit.gap` summaries are excluded. |

A record's scope service is its `service`, except that `broker` records use
`providerAudit.management.targetService` (set on policy management that names a
service or grant, and on admin operations (`admin.*`) whose target names a
service or a credential connection with a single consuming service).
Management admission rejections also use `service = "broker"` but have no scope
service. Self-service operations never carry `targetService`. The broker's
`audit.gap` summaries are visible only on global admin and auditor queries.

**Filter suggestions.** `GET …/options` takes no query parameters and returns
`result = {"services": [{"service": "broker", "actions": ["auth.local.login", …]}]}`.
These are canonical broker audit action names, independent of retained history,
list pagination, and time filters. The endpoint does not use audit readers or
scan the database, and works before the first record is written. Global admins,
auditors and self-service callers receive broker actions that can appear in
their respective histories, including denied attempts. Service managers receive
only actions that can carry a related service. This is not a list of operations
the caller is authorized to invoke. The portal combines these names with its
configured provider actions; manual exact and prefix filters remain available
for historical or other values. Successful options reads are unaudited.

**List filters.** Query parameters are camelCase, optional, and combine with
AND. Unknown, empty, or repeated parameters return 400 `input_invalid`.

| Parameter | Meaning |
| --- | --- |
| `from`, `to` | RFC 3339 instants; `from` inclusive, `to` exclusive, `from` not after `to`. Percent-encode a `+` offset. |
| `principal` | Exact principal ID. Admin route only; `/v1/audit/events` rejects it. |
| `service` | Exact record `service` (for example `jira` or `broker`). |
| `scopeService` | Exact scope service. |
| `action` | Exact primary record action, or every primary action with a prefix when the value ends in `.*` (`admin.policy.*`). |
| `decision` | `allow`, `deny`, or `error`. |
| `reasonCode` | Exact snake_case reason code. |
| `phase` | `started`, `completed`, `failed`, `canceled`, `preflight`, `upstream_verification`, or `success`. |
| `tokenId` | Exact `identitySource.tokenId`. |
| `grantId` | Exact primary `matchedGrant.grantId`. For native search this is the first grant of the highest contributing band. Use `q` to find other grant IDs from `searchAuthorization.matchedGrants` or `requiredActions[].matchedGrant`. |
| `node` | Exact node ID. |
| `requestId` | Matches `brokerRequestId` or `agentRequestId`. |
| `q` | Full-text search, at most 256 characters, split on whitespace into at most 16 terms; a double-quoted segment is one phrase (an unmatched quote runs to the end). Every term or phrase must match; a trailing `*` makes a term a prefix. Text is matched literally: full-text operators (`AND`, `OR`, `NOT`, `NEAR`, `^`) and column syntax are never interpreted. |
| `limit` | 1 to 200, default 50. |
| `cursor` | A previous page's `nextCursor`. Only `limit` may accompany it. |

Exact-match values are at most 256 bytes without control characters. Results
are newest first by event timestamp. Ties use descending insertion order
for SQLite and descending `auditId` for PostgreSQL. Search text
covers the principal, subject, groups, identity source and token ID, source
addresses, service, action, reason code, execution context, resource scopes,
object IDs, matched grants and subjects, search scopes, and `providerAudit`
string values (not hashes). It also includes `requiredActions[].action` and each
supplemental matched grant's ID and subject, so `q=repo.tag.create` finds tag-create
decisions whose primary `action` remains `repo.push`. All indexed text shares the
existing 32 KiB per-record cap. PostgreSQL uses SQLite's `unicode61`
tokenizer in memory, then matches normalized tokens and phrases literally.
It needs no PostgreSQL extension. Narrow the time range and service before
running a broad search. Filters so long that their cursor would exceed
4096 characters are rejected with `input_invalid`.

**Response.** A successful list returns the management envelope with
`result = {"items": [...], "nextCursor": "..." | null}`. Each item is the stored
record exactly as written. `nextCursor` is `null` on the last
page.

**Cursors.** A cursor is opaque base64url JSON of at most 4096 characters. It
binds the route, caller's principal ID, backend and database identity
(SQLite `database_id` or PostgreSQL `store_id`), the first request's normalized
filters (absolute time bounds) and the last returned position. A continuation
sends `cursor` and optionally `limit`. Any other parameter returns 400
`input_invalid`. A malformed cursor, or one issued
for another route, another caller, or another audit database (for example after
a reload changed `audit.path`) returns 400 `input_invalid` with the message
`cursor is invalid or stale; repeat the request without cursor`. Filters decoded
from a cursor are validated like query parameters. Cursors for the same
database stay valid across unchanged reloads and restarts, including a
PostgreSQL handoff to a new owner of the same store. They carry no scope. The
caller's visibility is resolved again on every page. Paging is by position, so
records written after the first page with newer timestamps do not appear in
later pages, while late records with older timestamps can.

**Request timeline.** `GET …/requests/{brokerRequestId}` takes no query
parameters and returns every record visible to the caller with that
`brokerRequestId`, oldest first, at most 100:
`result = {"brokerRequestId": "...", "items": [...]}`. A value that is not a
UUID returns 400 `input_invalid`. When no records for that ID are visible
to the caller, including while the first write is pending, the response is
404 `audit_request_not_found`.

**Limits.** Each queryable destination has a separate reader pool per
process, shared across unchanged reloads. At most 4 queries run and 16
wait. The next returns 429 `concurrency_limited`. A query has 5 seconds
from admission, including waiting. Timeouts return 503 `audit_query_timeout`
(narrow the filters). Store unavailability returns 503 `audit_store_unavailable`.
Other read failures return 500 `operation_failed`. A disconnect interrupts
the query.

**Audit queries are not audited.** Like other
[management reads](#management-audit), a successful list or timeline writes no
audit record and no log event. The viewer can still work when only writes
fail. Denied and failed audit queries (authorization and token-class denials,
invalid input, stale cursors, `audit_query_unavailable`,
`audit_request_not_found`, `concurrency_limited`, `audit_store_unavailable` and
`audit_query_timeout`) are
audited like any other management error; list errors carry no `target`, so
neither the search text nor a cursor reaches the audit store.

Browser sessions may call these reads without the CSRF header.

### No typed provider routes

There are no `/v1/providers/jira/...`, `/v1/providers/confluence/...`, or
`/v1/providers/gitlab/...` typed routes. The CLI's typed commands (for example
`jira issue view`, `confluence page create`, or `gitlab issue search`) lower to
`POST /v1/invoke/{service}/{action}`; no typed HTTP routes exist on the broker.

### GitLab project upload

`POST /v1/invoke/gitlab/project.upload` accepts the standard metadata-first
multipart contract with exactly one file. Its `request.inputs` contains
`project` or `url` and one `attachments` metadata entry; the matching file part
carries the bytes. JSON alone cannot carry the file. Repository grant and token
checks precede spooling. The result includes `upload.url`, `upload.fullPath`
and `upload.markdown`. See the [complete upload contract](providers-gitlab-rest.md#project-uploads).

### Invoke response formats

Ordinary JSON and multipart invocation results retain the Broker JSON envelope.
Each declared rich-text field contains exactly one `{format,value}` object at
its existing semantic path. Format controls are optional envelope properties:

```json
{
  "inputs": { "issue": "PROJ-123" },
  "outputContentFormat": "markdown"
}
```

`outputContentFormat` is an exact selection. `preferredOutputContentFormat` is
a soft preference used only when an exact selector is absent. Both accept
`markdown`, `text`, `adf`, or `storage`; explicit null, unknown values, non-strings
and unknown envelope fields fail with `input_invalid`/400. When both are present,
both are validated before the exact value wins. Neither is a provider input or
forwarded upstream.

The Broker resolves the request preference, service preference, then Markdown.
If the first present preference is unsupported, it uses the action's declared
native format, without consulting lower preference tiers. A valid preference
has no effect on an action without configured body support. An unsupported exact
selection returns `response_format_unsupported`/415 with `decision = "deny"`.

Identity/token admission and action resolution precede format validation;
policy authorization, credential selection and provider scope lookup follow it.
This deliberately permits an authenticated caller who can name an existing
action to distinguish unsupported configured formats from a later policy denial,
even without an action grant. It exposes format support, not source content,
credentials or otherwise hidden catalog entries.

A shortened selected-body result is:

```json
{
  "decision": "allow",
  "service": "jira",
  "action": "issue.view",
  "result": {
    "key": "PROJ-123",
    "description": { "format": "markdown", "value": "Readable **description**." }
  }
}
```

`adf` values are JSON document objects, including ADF parsed from Confluence's
string-valued source. Markdown, text and Confluence storage values are strings.
Surrounding metadata remains structured. Allowed missing/null fields retain
those states; an empty valid body remains a present tagged value. Configured-out
Confluence page/comment bodies are absent. Metadata-only lists and undeclared
JSON fields are unchanged.

Jira's ten declared body actions support Markdown, text and ADF. GitLab's 28
support Markdown and text; Markdown preserves exact source bytes. Confluence's
26 body action families support Markdown, text and the native source formats
available for that action and configuration. See the provider guides for exact
actions and field locations. Jira checks each requested page's companion
permissions (`includeComments`, `includeWorklogs` or `includeBodies`). Format
selection alone never fetches a body or follows pagination. Search snippets, property JSON,
file contents and binary downloads do not become rich bodies by inference.

Confluence `page.view` requests one source. Markdown and text use ADF when
configured, otherwise storage. Exact `adf` and `storage` select their respective
sources. A missing requested source on an optional page or blog omits `body`
without a second request. Missing required draft or comment sources fail.
Malformed content, conversion errors and size limits never trigger format
fallback. All source, aggregate and final-result bounds apply. If Markdown
exceeds an output cap, request a supported native format in a separate read.
Source limits still apply.

If a body-bearing mutation completes but presentation or final-size validation
fails, the compact result contains `mutationStatus: "applied"` and
`retrySafe: false`. The original failure `reasonCode` is preserved. Both `reason`
and `error.message` say: "The mutation completed, but its response could not be
produced. Do not repeat the operation." No rejected body is returned. Existing
uncertain/unverified mutation receipts retain their distinct meanings.

Selector-less HTTP and HTTP MCP callers also receive tagged bodies and the
Markdown preference. Upgrade parsers with the Broker and refresh MCP discovery;
see [output-content upgrade](operator-guide.md#output-content-contract-upgrade).

### Jira normalized write inputs

The six Jira rich-content mutations `issue.create`, `issue.child.create`,
`issue.update`, `comment.add`, `comment.reply`, and `comment.update` accept the
canonical pair `content` and `contentFormat`. The format enum is `adf`,
`markdown`, or `plain_text`; ADF content is a JSON object and normalized
content is a JSON string. Description content is optional on create/child
create and optional when update changes another field. Comment actions require
both fields. The pair is otherwise both-present or both-absent.

```json
{
  "inputs": {
    "issue": "PROJ-123",
    "content": "## Update\n\nDeployment completed.",
    "contentFormat": "markdown"
  }
}
```

Clients inspect the exact action's caller-filtered catalog `contentFormat.enum`
for supported write representations. Jira comment write actions are omitted
from the catalog when operator configuration enables no usable comment format.

Jira writes validate and source-limit input, convert normalized content to ADF,
append configured attribution in ADF, validate the complete native document,
enforce its final serialized size, and only then submit upstream. Source and
converted bodies never appear in audit, tracing, or errors.

### Confluence normalized write inputs

Twenty Confluence rich-content mutations use canonical `content` and
`contentFormat`: current page create/update; current blog create/update; page
and blog draft create/stage/update; page and blog footer-comment add/update and
reply add; and page and blog inline-comment update and reply add. All twenty
require both fields.

Current page create/update accept configured native `storage` strings and
`atlas_doc_format` JSON objects; they advertise `markdown` and `plain_text`
only when `storage` is enabled. The other eighteen actions accept `storage`,
`markdown`, and `plain_text` when their storage target is enabled. Page drafts
use their hardcoded storage target. Current blogs, blog drafts, and comment
actions follow the corresponding native format allowlist. A required-content
action with no effective format is omitted from the caller-filtered catalog.

```json
{
  "inputs": {
    "pageId": "123456789",
    "baseVersion": 7,
    "content": "## Updated runbook\n\nDeployment completed.",
    "contentFormat": "markdown"
  }
}
```

Read-side `inputs.bodyFormat` selects the provider-native source independently
of write `contentFormat` and common output-content controls.
Clients detect write support from the exact action's catalog enum.

The Broker validates and source-limits input, validates native content or
converts normalized content to constrained storage HTML, applies existing
attribution in native form where supported, validates the complete native body,
enforces its final serialized size, and only then submits upstream. Submitted,
converted, and mutation-readback bodies are excluded from audit, tracing, and
errors. Review summaries, patches, native line codes, and continuation tokens
are excluded as well; audit may retain bounded position type and numeric-line
metadata. Oversized content returns
`body_size_denied`/413; an unsupported format
returns `body_format_unsupported`/415.

### GitLab normalized write inputs

GitLab body-bearing mutations use canonical `content` and `contentFormat`:
`issue.create`, `issue.update`, `issue.note.add`, `issue.note.update`,
`merge_request.create`, `merge_request.update`, `merge_request.note.add`,
`merge_request.note.update`, `merge_request.discussion.add`, and
`merge_request.discussion.note.update`, plus
`merge_request.discussion.inline.add`, `merge_request.discussion.note.add`,
`merge_request.draft_note.add/update`, and optional summaries on
`merge_request.draft_note.publish_all` and `merge_request.review.submit`. Both
formats are always advertised:
`markdown` preserves GitLab's native Markdown before attribution, while
`plain_text` is escaped so CommonMark and GitLab-specific syntax remains
literal.
All GitLab rich-content writes reject command-like quick-action lines outside
fenced code and suggestion blocks before the upstream request to prevent
hidden side effects or body stripping; fenced examples remain literal content.
The exact deterministic line grammar is documented in
[providers-gitlab-rest.md](providers-gitlab-rest.md).

Positioned inputs are closed unions for text single-line/multiline,
whole-file, and image coordinates. They require `expectedHeadSha`; callers do
not send the diff SHA triplet, line codes, or derived multiline anchor. A stale
or incomplete current triplet returns `version_conflict`/409 before mutation.
Permanent multiline coordinate failures return `input_invalid`/400 with a
closed result whose `inputCategory` is `coordinates_unresolved` or
`patch_unavailable`; `overflow` and `without_files` versions use
`patch_unavailable`. Image x/y require nonnegative integers. GitLab's REST prose
describes floats, but its executable Grape parameter contract rejects fractions,
so the Broker rejects them before mutation. Exact shapes are in
[providers-gitlab-rest.md](providers-gitlab-rest.md).

`merge_request.discussion.note.add` targets a proven discussion ID and can
reply to a general, current, or outdated thread. Draft-note actions list/view,
create, update, delete, publish one, or publish the current credential owner's
snapshot through `merge_request.draft_note.publish_all`. Adds are exactly one of
general, positioned, or reply; only reply drafts may request thread resolution.
Per-user credentials isolate human drafts. A service credential intentionally
shares one bot-owned draft set among every granted broker principal using it.
Although `merge_request.draft_note.list` exposes `maxResults`, `pageToken`, and
`nextPageToken`, GitLab's endpoint returns one non-paginated array. Each Broker
request performs one response-byte-bounded upstream fetch and applies a signed
local offset slice. The token is not a snapshot; concurrent draft mutations can
cause repeats or omissions on later pages.

`merge_request.review.submit` requires GitLab 19.2 or newer and an assigned
acting reviewer without a formal approval or state `approved`. It publishes the
current-owner draft snapshot, accepts required `reviewerState = reviewed` or
`requestedChanges`, verifies that state, and may add a summary. Zero drafts are
valid. `requestedChanges` is reviewer workflow state, not formal approval.
An unassigned acting reviewer returns `version_conflict` before publication.
Nor does `requestedChanges` alone prove merging is blocked: GitLab's blocking
behavior requires Premium/Ultimate and project configuration. Consumers must
inspect current merge status and applicable project policy before inferring
merge eligibility.
The fixed five review-attribution actions are direct inline add, reply add,
draft add, publish-all summary, and review-submit summary; draft-note update
does not append attribution.

Formal approvals are independent actions. `merge_request.approval.view`
returns the free-tier aggregate summary; `merge_request.approval_state.view`
and approval-rule list/view expose Premium/Ultimate rule details. Summary
fields include `userHasApproved` and `userCanApprove` when GitLab returns them.
Rule results preserve `approvalRulesOverwritten`, `codeOwner`, nullable
`section`, and nullable `sourceRule.approvalsRequired`. GitLab's aggregate
`approved` meaning is edition-dependent and is never actor-specific proof.

`merge_request.approve` requires an exact full `headSha`. It resolves the
acting upstream user and requires current head/diff refs, a collected matching
diff version, non-preparing/non-checking/non-`approvals_syncing` merge status,
and non-null `patchIdSha` before mutation. A null patch ID is a hard block; an
empty diff or a diff whose upstream version has no patch ID can remain blocked
until a branch change creates a new prepared version. Approve/unapprove success is verified against
`approvedBy` and `userHasApproved` when present, never aggregate `approved`.
If a fresh actor-specific approval summary proves the actor is already approved
for `approve`, or has no approval for `unapprove`, the Broker returns
`version_conflict` (HTTP 409) before any GitLab approval POST.

Suggestion apply inputs include the target `project`/`iid`, current
`expectedHeadSha`, and exact `discussionId`, `noteId`, and `suggestionId`.
Batch apply accepts 1 to 100 unique locator objects. Optional `commitMessage`
is bounded Git commit-message template text; GitLab expands `%{...}`
placeholders, and a supplied template replaces its default message and default
`Co-authored-by` trailer. It is not rich content and receives no attribution.
The Broker proves each suggestion through a scoped discussion reread, requires
it to be unapplied/applicable at that position head, and sends no expected SHA
to GitLab because the Suggestions API has no such parameter. GitLab's live
source-head check is the final atomic race guard.

For fork MRs, suggestion apply resolves both the target and source canonical
repositories. One selected grant must cover the entire deduplicated scope set
through repository and/or namespace selectors; multiple grants are not
combined. The selected credential must be able to push the source branch.
Suggestion apply never resolves the discussion. Accepted responses are not
proof because GitLab may immediately return stale `applied = false`; the Broker
re-reads each scoped discussion/note and requires applied state. Success
contains verified IDs/state only, with no commit metadata because GitLab
returns none.

```json
{
  "inputs": {
    "project": "team/project",
    "iid": 123,
    "content": "Looks good; notify @release only separately.",
    "contentFormat": "plain_text",
    "confidential": false
  }
}
```

Issue and merge-request descriptions accept both fields or neither. An
explicitly empty update clears the description when attribution is disabled
for that action; when attribution is enabled, the native attribution footer is
the resulting description. Notes and discussion notes require both and reject
whitespace-only content. Repository file and commit content is outside this
rich-content contract. Clients inspect the exact action's caller-filtered
`contentFormat.enum`; no configuration, environment, filename, or default selects
a format.

The Broker applies source and final native byte limits around conversion and
native attribution, validates before submitting, and excludes source,
converted, attributed, and mutation-readback bodies from audit, tracing, and
errors. Oversized content returns `body_size_denied`/413; unsupported formats
return `body_format_unsupported`/415.

## Request-id requirement

Every `/v1` endpoint except `GET /v1/healthz`, `GET /v1/readyz`, and
`/v1/auth/*` requires the header:

```text
X-Agent-Access-Request-Id: <id>
```

The value must be 1 to 128 characters drawn from `[A-Za-z0-9._-]`.

- A missing header returns `request_id_missing` (HTTP 400).
- A value that is empty, longer than 128 characters, or contains any other
  character returns `request_id_invalid` (HTTP 400).

The CLI sets `X-Agent-Access-Request-Id` to a fresh UUID v4 on every request; a
client integrating directly must supply its own conforming value.

Browser-auth routes synthesize a request id when this header is absent so the
portal can make unauthenticated session/login requests without client-side id
plumbing. If the header is supplied, it is still validated and malformed values
return `request_id_invalid`.

### GitLab project webhook inputs

Direct HTTP exposes the same ten caller-filtered actions under
`POST /v1/invoke/gitlab/webhook.*`: list, view, create, update, delete, test,
event list/resend, and custom-header set/delete. Inputs are closed canonical
camelCase schemas and always include the repository path as `project`.

```json
{
  "inputs": {
    "project": "team/project",
    "url": "https://hooks.example.com/gitlab/events",
    "events": ["push", "merge_requests"]
  }
}
```

Webhook secrets (`token`, `signingToken`, and custom-header `value`) are marked
sensitive in runtime schemas. Direct HTTP necessarily carries them in the TLS
body; they are never returned or audited. Use catalog discovery for the exact
schema and omit unsupported fields on older GitLab versions.

Destination policy is TOML-only and is applied before create or an actual URL
change. It does not block URL-preserving operations on an existing
out-of-policy hook. A denied introduction returns
`webhook_destination_denied`/403 without echoing the URL or allowlist. Test and
resend cause delivery and are non-retry-safe. Event list is a distinct
content-disclosing read; normalized delivery rows omit GitLab's upstream `url`
field because URL-variable interpolation can contain secrets, independently
redact sensitive headers, and mark bounded request/response truncation.

### Upstream correlation headers

The broker does not add new response headers for tracing. Response envelopes and
raw-download metadata already carry both `agentRequestId` and `brokerRequestId`.

For broker-owned upstream HTTP requests, the Jira, Confluence, GitLab REST,
CloudBees CI, and SonarQube Server providers propagate:

```text
X-Agent-Access-Request-Id: <agentRequestId>
X-Agent-Access-Broker-Request-Id: <brokerRequestId>
```

These headers use the already validated/generated request IDs and are intended
for joining broker JSON logs to upstream service logs. They are not caller
credentials and must not be confused with `Authorization`,
`X-Agent-Access-Identity-Token`, cookies, or upstream tokens; those sensitive
values are not forwarded for correlation.

When content attribution is enabled for a provider body-write action, the same
`brokerRequestId` appears in the visible upstream footer as `Request ID`. The
HTTP invoke contract does not add attribution inputs; attribution is controlled
only by broker config.

## Response envelopes

The broker returns a response or management JSON envelope depending on the
endpoint. Both serialize their fields in `camelCase`.

```mermaid
flowchart TD
    Start([Incoming /v1 request]) --> Kind{Endpoint family?}
    Kind -->|invoke / discovery-error / not-found| RE["ResponseEnvelope\nagentRequestId, brokerRequestId, decision, service, action,\nresourceScopes, reasonCode, reason, result, error"]
    Kind -->|credentials* / tokens* / admin* management| RID{Request-id valid?}
    RID -->|No: missing or invalid| REpre[ResponseEnvelope\nagentRequestId + request_id_missing/invalid\nemitted before management context]
    RID -->|Yes| ME[ManagementEnvelope\nok, decision, requestId, brokerRequestId,\noperation, principal, target, result, error]
    classDef note fill:#fff,stroke:#999,stroke-dasharray: 3 3;
    REpre:::note
```

*How the broker chooses `ResponseEnvelope` vs `ManagementEnvelope`, including the
subtlety that request-id failures on management routes still emit the generic
`ResponseEnvelope` because they fire before the management context exists.*

### ResponseEnvelope (invoke and discovery errors)

`ResponseEnvelope` is used by `POST /v1/invoke/...`, by discovery-error paths,
and by request-id / input / not-found errors. Its fields:

| Field | Notes |
| --- | --- |
| `agentRequestId` | Echoes the request-id header |
| `brokerRequestId` | Broker-generated id |
| `decision` | `allow`, `deny`, or `error` |
| `service` | Resolved service name |
| `action` | Resolved action name |
| `resourceScopes` | Authorized scopes for this request |
| `reasonCode` | Omitted when none |
| `reason` | Omitted when none |
| `result` | Omitted when none |
| `error` | Object `{ "message": ... }`; omitted when none |

Error responses whose `result.retryAfterSeconds` is a positive integer also
carry a `Retry-After` header with that value (see [rate limits](#rate-limits)).

Broker-local `body_malformed` and `body_format_unsupported` failures remain
actionable even when an action performs metadata lookup before authorization;
they are not normalized to `scope_unresolved`. Jira, Confluence and GitLab
uploads check each declared file's size and media type after authorization and
before reading file parts: an authorized caller receives
`attachment_size_denied` or `attachment_media_type_denied`, and a caller
refused for the resource receives that authorization refusal instead.

For an already-authorized Jira, Confluence, or GitLab REST mutation, a provider
HTTP 400 or 422 response may
produce a bounded, sanitized `error.message` only when its JSON matches the
provider's structured validation schema and its field or error code is on the
action's allowlist. The broker does not return the raw upstream body. It does
not inspect or expose response bodies for lookup and read phases, or for
authentication, permission, existence, scope, conflict, throttling, or server
failures. Unrecognized validation shapes retain the generic upstream failure.

#### Input explanations

When a native provider denies a request's inputs with `input_invalid` during
scope resolution, body admission or invocation, the Broker checks those
inputs against the action's published input schema. If they break it,
`reason` and `error.message` name up to three problems after the action, for
example:

```text
jira.comment.list inputs are invalid: inputs.outputContentFormat is not allowed; allowed: includeBodies, issue, maxResults, orderBy, startAt, url
confluence.search inputs are invalid: inputs.maxResults must be an integer; inputs.query.value is required
jira.comment.list inputs are invalid: inputs.orderBy must be one of: created, -created, +created
```

Paths start at `inputs`, with dotted property names and `[n]` array indexes.
Each problem names a missing, unexpected or mistyped property, a schema bound,
the accepted `enum` or `const` values, or a pattern or format the value does
not match; alternative forms (`oneOf`, `anyOf`, `if`/`then`) report the problem
of the form that applies, or point to the schema. More problems end with
`and N more`. Messages are built from the problem's location and schema
constants only and never contain a supplied value. A supplied property name
appears only when the schema declares it or it is a plain identifier
(`^[A-Za-z][A-Za-z0-9_]{0,63}$`); other keys are reported as an unexpected
property or `<key>`.

When the inputs satisfy the schema, the provider enforced a rule the schema
does not express, such as a cross-field requirement left to the provider, and
its own message is returned unchanged, for example
`jira.comment.list requires issue or url`. The provider's message also stands
in these cases:

- Imported actions (MCP, OpenAPI and Swagger imports) and command-backed
  actions keep their adapter's message. Their schemas come from outside the
  Broker and are never evaluated to explain a denial.
- Scope resolution runs before policy, so a denial there is explained only
  when caller discovery lists the action for the caller in that execution
  context: the same grant, precedence, token-restriction and local credential
  checks as the caller's catalog and MCP tool list.
- Explaining is bounded. Inputs larger than about 32 KiB (an estimate of
  their in-memory size), and schemas whose `anyOf`/`oneOf` branches or other
  keywords could produce too many errors for them, are not validated.

Only the message changes: the reason code, decision, HTTP status, `result` and
audit record are the provider's. The schema is consulted only after a denial
and never rejects a request the provider accepted. Audit records and service
logs carry no messages.

`body_size_denied` is specific to oversized rich-content writes (including
conversion or attribution expansion) and returns HTTP 413. It does not replace
existing read-body or attachment failure reasons. Unsupported rich-content
`contentFormat` values return `body_format_unsupported` with HTTP 415.

This REST validation behavior does not apply to Git smart HTTP gateway routes.
Those routes return bounded Git protocol responses and plain-text gateway
errors rather than `ResponseEnvelope` JSON, as described above and in
[git-http-gateway.md](git-http-gateway.md).

The discovery success bodies are NOT wrapped in `ResponseEnvelope`. The success
responses for `GET /v1/me` (identity summary and `serviceLimits`),
`GET /v1/broker/status` (immutable build metadata), `GET /v1/capabilities`
(capability bundle), `GET /v1/services` (visible services),
`GET /v1/services/{service}`, and the service resource/action lists are raw
JSON. Only their errors use the envelope.

Ordinary agent discovery (`/v1/capabilities`, `/v1/services`, service detail and
action lists) includes invoke services only. Gateway services, including Git,
are omitted; direct ordinary lookups return the existing 403
`service_action_denied` missing/not-visible response. The internal descriptors
remain available to management, credential/OAuth setup, grants, token scopes
and audit. Gateway addresses and authentication are supplied through native-client
setup. A caller may explicitly inspect resource access for a known gateway ID.

### Access summary

`GET /v1/me?include=access` adds an `access` object to the normal authenticated
response. A browser session receives `scope: "account"` for the signed-in
person under existing self-service, key and application permissions.
Other identities get `scope: "caller"` for their own authentication and
selected personal dependencies. A management bearer alone never gets an
account inventory. A caller can add `&service=jira` to select a visible
service. This narrows service limits, dependencies, counts, notices and
transition times. Hidden and missing services both return the discovery
denial, HTTP 403 `service_action_denied`. A service selector on
an account read or an invalid, repeated or unsupported option returns 400.
Anonymous callers cannot opt in. Responses use `Cache-Control: private, no-store`.

Clients can read the same caller data through `agent-access auth status --access`
or the `broker_whoami` MCP helper. Reminders are read on demand. Clients
decide when and where to show them.

| Field in `access` | Meaning |
| --- | --- |
| `asOf`, `nextChangeAt` | Server time and the earliest known future transition in this view, or null if none is scheduled. Recheck after a change to access, even before this time. |
| `profile` | Principal, authentication kind, known read-only restriction and presented token expiry. An application token can also report its own grant's `refreshIdleDeadline`. |
| `status`, `incompleteSources` | A `complete` read can include unusable credentials. For `partial` or `unavailable`, counts cover only evaluated records. Retry before treating an empty list as good news. |
| `credentialSummary` | Total distinct personal dependencies and counts by availability and expiration. A shared credential counts once. |
| `credentials` | Up to 20 details ordered by urgency. Each adds `services` and `servicesTruncated` to the personal credential fields below. |
| `notificationCount`, `notifications` | Total before truncation and up to 20 caller or 100 account reminders. Errors precede warnings, earliest deadline first within each severity. |

A notification has an opaque occurrence `id`, `code`, `severity`, plain-text
`message`, nullable `deadline`, and optional action represented by null or
a portal `href` and `label`. Each list of affected `services` contains at
most eight visible names. `servicesTruncated` reports overflow within the
authorized scope. A changed deadline, replacement or escalation creates a
new occurrence. Clients can use IDs to avoid announcing the same reminder
again on each refresh.

For issued agent tokens and personal access keys, the warning window is
half the time from issuance to the deadline, capped at 168 hours. The key
deadline is the earliest loss of an active type or the key's own expiry.
After a type ends, the next window still uses the original issue time.
The window includes its start and ends at the deadline. Both boundaries
contribute to `nextChangeAt`, even when the current list is empty.

Warnings for a personal credential supplied to the Broker begin 168 hours
before its saved cutoff. Expired personal credentials require replacement.
Normal OAuth access token rotation stays quiet. The Broker reports
actionable reconnect and Microsoft sign-in requirements. Application
renewal warnings use the grant's idle deadline when its idle limit
exceeds a week. Lapsed grants
raise a reminder only while a live issued credential remains.

### Compact service summaries

`GET /v1/services` returns the full array of visible service capabilities.
`GET /v1/services?summary=true` uses the same admission, execution context
and credential checks. It returns a `services` array sorted by ID, omitting
schemas and live limits. Each entry lists one invoke service's visible action IDs.

```json
{"services":[{"service":"jira","displayName":"Jira","surface":"invoke","actions":["issue.view","search"],"availability":{"state":"available","requirements":[],"message":"Required credentials are locally available."}}]}
```

With `summary=true`, optional `service` selects an exact canonical service ID
and `prefix` matches the beginning of the service ID, case sensitively.
The Broker applies both filters when supplied together. A lookup with no visible match
returns `{"services":[]}`. Omit all query fields for the full list.
Supplying `service` or `prefix` without `summary=true` returns HTTP 400.
In summary requests, unknown, repeated, empty or malformed options return
HTTP 400 `input_invalid`.

### Prepared stdio discovery

`GET /v1/spec/catalog?format=stdio-v1&op=list&outputSchemas=off` returns
tools for the authenticated caller. It works with the HTTP MCP listener
disabled. Send the usual request ID and identity headers. The response uses
the spec route's `no-store` policy. The request never carries invocation
arguments, local paths, files or secret inputs.

Supply `format=stdio-v1`, one `op` and `outputSchemas=on|off` on every request.
Optional `service` selects a single canonical service. Omit it for the
aggregate view. Optional `preferredOutputContentFormat` accepts `markdown`, `text`,
`adf` or `storage`. Omit `visibility` or use `caller`. The Broker rejects `auth`,
`visibility=all` and parameters for a different operation.

| `op` | Additional query fields | Successful `result` |
| --- | --- | --- |
| `list` | Optional opaque `cursor` | `op`, ordered `tools` and optional `nextCursor` |
| `resolve` | Required exact wire `name` | `op`, `name` and `target` |
| `describe` | Required canonical `targetService` and `action` | `op`, `targetService`, `action` and `detail` |

A successful response identifies the format and connection scope.
For example, an unknown or hidden name in the aggregate view returns

```json
{"format":"stdio-v1","service":null,"result":{"op":"resolve","name":"unknown","target":"unavailable"}}
```

For a scoped request, `service` echoes the selected ID. A helper target
looks like `{"helper":"services_list"}`. A provider target has an `action`
member containing canonical `service` and `action`, `scopedMcpName`, `io`,
`sensitiveInputPointers`, `sensitiveOutputPointers`, `outputContentFormats`,
`nativeOutputContentFormat`, `defaultOutputContentFormat` and `bodyFields`.
The CLI validates the target, handles local files and derives the invoke URL
from the canonical IDs. The Broker authorizes that separate POST again.

`describe` requires both service and caller catalog visibility. A hidden
service receives the same HTTP 403 as an unknown service. In a scoped
view `targetService` must equal `service`. In an aggregate view it identifies
the target while preserving aggregate naming and conflict rules. See
[action details](mcp.md#discovery-helpers).

Each request checks the current visible registry against 64 MiB. Each
`stdio-v1` response must fit 16 MiB including its wrapper and cursor.
Lists include up to 100 tools per page. Follow `nextCursor` even on short
pages. An invalid cursor or an item that cannot fit returns HTTP 400
`input_invalid`. Restart a stale listing without a cursor. See
[cursor scope and lifetime](mcp.md#discovery-and-permissions).

### Live service limits

`GET /v1/services/{service}`, `agent-access services describe SERVICE`, and the
existing `services_describe` helper in HTTP and local stdio MCP add `limits` for
an authenticated caller of an invoke service. Gateways are excluded from describe,
so callers cannot observe their live pack-POST queues or admission estimates.
Configured allowances remain in `/v1/me.serviceLimits` and administrator
service-limits routes. Visibility, context, token restrictions and credential
usability are checked first. Anonymous detail omits `limits`. The detail also
includes `scopedMcpReady`, the current service-scoped MCP readiness from the same
runtime, so scoped clients can validate that view through detail alone. For example:

```json
{
  "limits": {
    "scope": "principal_service",
    "stateScope": "broker_process",
    "instanceId": "06df372d-7b7f-4ab9-a460-cc6751d783d6",
    "observedAt": "2026-10-24T12:00:00Z",
    "invocations": {
      "requests": 2,
      "windowSeconds": 10,
      "maxWaitSeconds": 10,
      "countedRequests": 2,
      "queuedRequests": 2,
      "availableImmediately": 0,
      "nextAdmissionAfterSeconds": 20,
      "nextAdmissionAt": "2026-10-24T12:00:20Z",
      "blockingScope": "service"
    },
    "aggregate": { "requests": 20, "windowSeconds": 10 },
    "capacity": {
      "maxConcurrentRequests": 100,
      "maxConcurrentRequestsPerPrincipal": 10,
      "principalInFlightRequests": 4
    }
  }
}
```

The personal allowance is shared across the principal's tokens and transports.
Optional `aggregate` contains the configured shared service policy, not a usage
counter. It is absent when that service has no aggregate cap.
`countedRequests` is conservative rolling history and can exceed a newly lowered
limit until old admissions expire. `queuedRequests` counts uncharged pending
requests for this principal. `availableImmediately` is joint unreserved capacity
after personal FIFO and fair service scheduling;
`nextAdmissionAfterSeconds` and `nextAdmissionAt` forecast one additional request
at the tail, including accepted waiters across principals. Zero means rate admission is possible
now. These values neither reserve capacity nor promise authorization, concurrency,
execution or delivery. There is no single window reset time. `blockingScope`
is `principal` or `service` when capacity is unavailable, and is omitted when
immediate admission is possible. Shared scheduling that delays the caller beyond
its personal-only forecast uses `service`. An equal-time personal/shared opening
also uses `service`; when the personal allowance opens later, the scope is
`principal`.

`maxWaitSeconds` is configured policy; a request's remaining transport/operation
budget may be shorter. Compare it with client/proxy timeouts and allow useful
execution time. Discovery is optional guidance, not a required preflight on every
invocation. `capacity` reports shared request caps and this principal's
occupancy across services, including waiters; its separate sample is approximate.
It excludes other principals' usage and does not summarize separate MCP
response/control or command-worker pools. `instanceId` is an opaque process
limiter identifier retained across reloads and changed at restart. Both personal
and aggregate policy apply within that process; no distributed quota is implied.
No explicit shared usage, shared queue depth or other principal identities are
returned. However, numeric availability can reveal remaining shared capacity
when it binds, and repeated observations can reveal other callers' activity
timing. See [residual risks](security-model.md#residual-risks).

HTTP detail responses use `Cache-Control: no-store`. Observations can become
stale immediately; repeated describe calls do not charge quota, reorder the queue,
change history, contact an upstream, refresh OAuth or record credential use.
Service lists, action catalogs and `/v1/me.serviceLimits` retain their static
shapes. There is no separate status endpoint or new MCP helper.

Single-service REST detail has an independent pool using the configured global
and per-principal request caps with separate counters, so full invocation slots
do not by themselves block describe. HTTP MCP uses its existing control pool.
Each pool can still fill and reject discovery. Other REST discovery routes retain
their existing capacity. REST detail assembly has a deadline of the smaller of
`request_body_timeout_ms` and 15 seconds from ingress. If current settings cannot
be resolved, the deadline expires or the runtime is replaced, it fails with the
existing HTTP 503 discovery error (`local discovery could not complete`), without
partial limits or an invocation charge. HTTP MCP retains its existing discovery
error/deadline contract.

### Credential availability

When the selected path uses a managed personal credential, compact and
detailed service entries can include `personalCredential`. Its `kind` is
`token` or `oauth`. Its `state` is `available`, `unavailable`, `unknown` or
`setup_required`. The `expiration` uses the saved row classifications above,
plus `managed` for OAuth and `not_applicable` when setup is needed. `expiresAt`
is the cutoff timestamp or null. Local secret files have no managed date.
The Broker skips them in the summary and marks credentials incomplete.
For example, a personal dependency can have these fields.

```json
{"personalCredential":{"kind":"token","state":"available","expiration":"expiring_soon","expiresAt":"2027-01-08T12:00:00Z"}}
```

Caller service objects in `/v1/services`, service detail, `/v1/capabilities`
and the ordinary JSON catalog include `availability`. Administrative `visibility=all`
catalogs omit this caller-specific field. For example, an authorized service
with a missing personal credential returns:

```json
{"service":"jira","displayName":"Jira","surface":"invoke","scopeTypes":[],"actions":[],"availability":{"state":"unavailable","requirements":[{"reason":"credential_not_provisioned","credentialMode":"per_user","resolution":"user"}],"message":"Capabilities are hidden because required credentials are unavailable. Resolve the requirements, then refresh discovery."}}
```

States are `available` (local checks pass), `partial` (some authority remains),
`unavailable` (known missing or unusable material), and `unknown` (the local check
could not complete). Requirements identify a sanitized reason code, credential
mode (`per_user`, `service`, or `lookup`), and resolution (`user` or
`administrator`). Unknown availability hides affected capabilities too. Checks
include required lookup credentials; they never borrow a lower-ranked grant's
credential. No check contacts upstream or refreshes OAuth. A refreshable OAuth
connection can pass locally even if its access token has expired. Local availability
does not guarantee upstream acceptance.

A token-only action, whose upstream accepts only a token, is omitted without a
requirement wherever the winning grant is `per_user` and the caller's credential
connection selects OAuth; regions a `service` grant wins keep it. Invoking it
there is denied with `credential_not_provisioned` before any OAuth acquisition
or lookup, or with `scope_unresolved` when a shared lookup resolved its resources
before policy.

A refresh running in this process keeps eligible OAuth capabilities visible:
execution waits for the existing refresh. An interrupted refresh without a live
owner remains hidden; its status identifies a transient provider failure for
reusable tokens or a reconnect requirement for consuming tokens. Discovery does
not repair persisted refresh attempts. Reload transitions and temporary OAuth
coordination failures report `unknown` and advise retrying discovery.

Unavailable action definitions, resource rows and broad coverage are omitted,
including from native MCP lists and caller OpenAPI/send schemas. An authorized
unavailable service retains its summary with empty actions; its action/resource
lists are empty. Services without policy access stay hidden. Setup and management
inventories remain independent. Refresh discovery after resolving a requirement.

### Resource and action discovery

`GET /v1/services/{service}/resource-access` accepts optional `action`
(an exact canonical action name), `resourceType`, `prefix`, `limit` (default 50,
range 1–100), and opaque `cursor`. The JSON send operation is
`resource_access.describe`. This explicit query supports known gateway service
IDs as well as invoke services, subject to caller authority and local credential
readiness. Without `resourceType`, all action-bound types and
unscoped actions are described. The response separates policy access from
registered references. `executionContext` identifies the admitted context;
`availability` uses the service list's credential-readiness and remediation shape,
so missing credentials are explained when `access` is empty:

```json
{"service":"jira","executionContext":"default","availability":{"state":"available","requirements":[],"message":"Required credentials are locally available; upstream access has not been verified."},"coverageSemantics":"single_target","access":[{"action":"issue.view","scope":"resource","enforcement":"request","resourceType":"jira_project","coverage":[{"selector":{"kind":"exact","value":"ENG"},"restricted":false}]}],"registeredResources":{"source":"broker_configuration","items":[{"id":"jira-eng","type":"jira_project","value":"ENG","displayName":"Engineering"}],"nextCursor":null}}
```

A scalar `access` entry has `action`, `scope: "resource"`, `resourceType`,
`enforcement`, and `coverage`. `enforcement` is `request` for Broker checks of
resolved request targets, `results` for native query/result containment, or
`command` for grants handed to the approved command, which must check and filter
its own results. Unscoped entries omit `enforcement`. Coverage entries carry `selector` (`exact`, `namespace`, or `all`),
optional `inputs`, and `restricted`. Exact and namespace selectors carry `value`.
`restricted: true` means some values inside the selector are withheld; denied
identities are never named. Restricted broad entries retain useful exact/narrower
granted entries; containment removes an entry only under unrestricted coverage.
Unscoped entries are `{action,scope:"unscoped"}`.

Policy-only read permissions have no entry here. Use the
[management previews](#admin-policy-management) to inspect their coverage.

Supplemental scalar actions also expose `supplementalTo` and
`projectionStatus: "complete"` with their same-mode combined `coverage`.
An expensive entry remains present as `projectionStatus: "too_complex"` with
`reasonCode: "resource_access_too_complex"` and no `coverage`; no partial
projection or registered-resource visibility is derived from that entry.
The status means unknown, while other entries remain independently usable.
The existing aggregate 16 MiB HTTP 422 limit remains unchanged.
Location entries instead have `action`, `scope: "location"`, `resourceTypes`,
`domain`, `enforcement`, `containmentVerification: "at_invocation"`, and
`coverage`. Each positive coverage entry carries `resourceType`, `selector`,
`restricted`, and `conditional`; Confluence content selectors are `exact` or
`subtree`. Conditional coverage needs current location evidence at invocation.
Confluence content values such as `https://example.atlassian.net/wiki/content/page/12345`
are stable policy identities, not action browser URLs. Use the selected action's
documented ID input (`pageId`, `blogId` or typed parent as appropriate); action
schemas and examples define the mapping. Point audit keeps observed space in
protected `locationProof.space`/`spaceId`, separate from stable `resourceScopes`.
Excluded and competing private roots are withheld; useful token roots can appear
under broader grant coverage. Authorized management projections separately
retain full conditions, as described under
[admin policy management](#admin-policy-management).
MCP and OpenAPI imports currently use the scalar or unscoped forms. Local
credential checks filter
all access; discovery does not contact the backend or refresh OAuth. This is a
single-target summary, not full-request authorization. A compound-only action
can have empty singleton coverage while a complete request is permitted. Native
search/list actions choose credentials for the collection as a whole, which can
produce different coverage from ordinary reads that select grants per resource.

`registeredResources.items` contains registered, enabled, context-eligible exact
references covered by a selected action. Optional `displayName` is configured
metadata, and optional `inputs` addresses the value. No private attributes are
returned. Sort order is `(type,value,id)`; `prefix` is a literal case-sensitive
filter on these values only. An empty collection does not establish no access.
The collection's `source` is always `broker_configuration`, not live inventory.

Optional `liveListings` contains `{service,action,resourceType}` hints for
explicitly declared, currently available enumeration actions. Several actions can
list the same type; every hint's `service` is the described service. Each listing has
its own coverage and enforcement entry. With an `action` filter, describe the
listing action itself to inspect that entry. Neither one listing nor their union
establishes another action's complete inventory. See
[caller discovery](resources.md#caller-discovery) for
coverage, provider-root expansion, and listing declarations.

Only registered references are paginated. Repeat identical service, action,
resource type, prefix, and limit with `registeredResources.nextCursor`. Each page
repeats the complete `access` and optional `liveListings`; `prefix` does not
filter either. Cursors bind caller/context, policy/config generations,
credential-filtered clauses, filters, and row content; stale or mismatched
cursors fail.
A cursor belongs to the Broker runtime that issued it and becomes invalid after
reload or restart. Multi-instance deployments need session affinity so every
page reaches the issuing instance; otherwise restart without the cursor.

The access summary is complete and unpaginated on every page. The reference
`limit` does not bound the whole response. Action and resource-type filters can
reduce its size, but even a single action is not guaranteed to fit. MCP and CLI
transport size limits fail closed rather than return partial access.
See [caller discovery](resources.md#caller-discovery) for oversized-response alternatives.


`GET /v1/services/{service}/actions` accepts optional `resource`,
`resourceType`, and `prefix`; `resourceType` requires `resource`.
It returns sorted action names, with `resource` included only when supplied:

```json
{"service":"jira","resource":"ENG","actions":["issue.view","search"]}
```

Use a canonical Jira project key, Confluence space key, or repository path, not
a broker catalog ID. Query-encode repository paths and other parameter values.
A known unregistered locator can be covered by broad policy. A valid locator
with no policy access returns an empty action array. A prefix matches action
names. Resource-qualified results are single-target checks; actual invocation
still validates credentials, upstream access, and all request targets together.

These routes use existing service visibility, identity/context resolution, and
admission. Hidden and missing services both return 403 `service_action_denied` before query
semantics are interpreted. For visible services invalid filters/cursors return
400 `input_invalid`. For the exact `action` filter, unknown and unavailable names
uniformly return `action is not available`; invalid syntax returns
`action name is invalid`. No-resource-scope services report unscoped access and
empty registered references, and reject resource action filters. A service that advertises several
resource types requires `resourceType` only for resource-qualified action queries;
a qualified action query returns only actions bound to that type. A `resourceType`
the service does not use is rejected, as is an `action`/`resourceType` combination
whose action is not bound to that type. Service/action detail and
unqualified action listing remain available.

Service capability endpoints return the canonical definitions; compact CLI/MCP
service lists are projections of those definitions. Each `resourceScopes` entry
declares `matching: "scalar"` with `resourceType` and `selectors`, or
`matching: "containment"` with `domain`, `selectorsByType`, `containerTypes`,
`targetKinds`, `ancestorKinds` and `effects`. This describes a scope's matching
contract, independently of the caller's granted coverage.


Ordinary visible service entries report `surface: "invoke"`. Management
projections retain gateway policy identities with `surface: "gateway"`,
`gatewayKind`, `brokerHosts`, `credentialVerificationInputs` and `resourceScopes`;
gateway actions cannot be called through `/v1/invoke`.

### ManagementEnvelope (self-service and admin management)

`ManagementEnvelope` is a different shape used by `/v1/credentials*`,
`/v1/tokens*`, and all `/v1/admin/*` management endpoints. Note that its
request-id field is named `requestId`, not `agentRequestId`.

Missing or invalid request-id failures are emitted before management context is
built, so those pre-context errors use the generic `ResponseEnvelope` shape with
`agentRequestId`. Once request-id validation succeeds, management success and
error responses use `ManagementEnvelope`.

| Field | Notes |
| --- | --- |
| `ok` | Boolean |
| `decision` | `allow`, `deny`, or `error` |
| `reasonCode` | Omitted when none |
| `requestId` | Echoes the request-id header (NOT `agentRequestId`) |
| `brokerRequestId` | Broker-generated id |
| `operation` | The management operation name |
| `principal` | Acting principal |
| `target` | Omitted when none |
| `result` | Omitted when none |
| `error` | Object `{ "message": ... }`; omitted when none |

Management successes return HTTP 200. There is no 201 or 204: created
principals, tokens, and credentials all return 200.

Management request bodies, and the login and password-change bodies, are
JSON objects: an array of the members' values in order gets the route's usual
invalid-body answer.

### Management audit

When auditing is configured, the broker submits redacted records for
management calls, including refusals and failures, except successful plain
reads. A successful read of visible data without secret disclosure, upstream
calls or state changes writes no audit record and emits no replacement log.

**Ordinary delivery is deferred and best effort.** The broker never waits
for writer space or storage to return a provider outcome, issue a credential,
set or clear a cookie, perform a mutation or activate a reload. An attempt
and an outcome are separate submissions. Either can arrive late or be lost.
Audit problems alone never trigger a replay or change the operation result.
See [audit delivery monitoring](operator-guide.md#writer-health-and-recovery).

For personal token issuance, pause, resume and revocation, and for personal
deletion of a retained credential, the attempt uses ordinary capacity until
the store checks the caller's authority. A successful operation submits a
separate protected `success` event, even if the caller disconnects while
the store is working. A refusal cannot claim that capacity.

**Plaintext reveals.** Only `admin.principals.identity_token.reveal` and
`admin.policy.resources.attribute.reveal` require a confirmed attempt with
auditing enabled. After authorization and CSRF checks, the broker allows
at most one second total to confirm the local write or PostgreSQL commit
before decryption. Known unavailability fails immediately. Failure,
uncertainty or timeout returns 503 `audit_unavailable` without plaintext.
A timed-out attempt waiting for dispatch is skipped. A write in progress
can finish late. An attempt alone establishes no disclosure. If auditing
is disabled, these reads retain their authorization and CSRF checks and
need no audit confirmation.

A principal or group ID taken from the path or body that starts with the
Broker secret prefix `aab_` is read as an ID only when it names a principal or
group that exists: a managed principal, or a managed group or, under TOML
identity authority, a configured one. Otherwise it answers 400
`input_invalid` naming the member, and neither the response nor any audit
record carries the value or a target; a token ID that is not a UUID answers
the same way. A new principal or group cannot take an ID with that prefix.

#### Resource and resource-group change records

The six create, PATCH, and DELETE operations on resources and resource groups
submit `providerAudit.management.phase = "preflight"` for the allowed
attempt. After the managed transaction and policy publication succeed,
a separate record has `phase = "success"` and
the same `brokerRequestId`. Denials and failed mutations do not emit a success
record. Each record remains a separate event in list and timeline responses.

Success `providerAudit.management.target` is a safe entity reference:

| Field | Meaning |
| --- | --- |
| `kind` | `resource` or `resource_group` |
| `id` | Full stable resource or group ID |
| `displayName` | Resource's configured display name, or null when unset; group references record the group name |
| `displayNameTruncated` | Whether the recorded name was limited |
| `version` | Recorded entity version |
| `resourceType`, `selector`, `selectorTruncated` | Resource references only; registered type, safe selector, and whether its value was limited |

For an unnamed resource, the portal derives a readable label from the recorded
selector. `displayName` remains null and the snapshot's name field shows
**Not set**; a derived label is not stored as a configured name.

`providerAudit.management.change` describes the transaction's actual change:

| Field | Meaning |
| --- | --- |
| `before`, `after` | Safe snapshots; `before` is null on creation and `after` is null on deletion |
| `changedFields` | Fields whose stored values changed; no-op edits do not invent membership changes |
| `previousRevision`, `revision` | Managed policy revisions before and after the transaction |
| `membership` | Group changes only: `includedAdded`, `includedRemoved`, `excludedAdded`, and `excludedRemoved` |

Each revision is `{generation, updatedAt, updatedBy}`. `changedFields` uses
`displayName`, `browserUrl`, `resourceType`, `selector`, `enabled`,
`allowedExecutionContexts`, `privateAttributes`, `name`, `includedResourceIds`,
and `excludedResourceIds` as applicable. `privateAttributes` indicates that
private configuration changed; no attribute values are included. The HTTP
success `result` remains `{record, previousRevision, revision}`; `change` is
audit metadata, not a new mutation-response field.
`browserUrl` changes record only the field name; browser URLs and their title
segments are omitted from audit entities and snapshots.

Snapshots include the entity-reference fields above. Resource snapshots add
`enabled`, `allowedExecutionContexts`, `allowedExecutionContextsCount`, and
`allowedExecutionContextsTruncated`. Group snapshots add `includedCount` and
`excludedCount`. Each membership delta is `{count, items, truncated}`, where
`items` contains resource entity references captured in the same transaction.
Included members and exclusions remain distinct, including moves between them.

Labels and selector values are limited to 512 Unicode characters. Each delta
includes at most 50 member references; context snapshots include at most 50
values, each limited to 512 characters. Counts and truncation flags state when
details are incomplete. IDs are retained in full. These allowlisted snapshots
never include private resource attributes, credential material, or raw mutation
bodies. They do not add `targetService` to global resource/group events or alter
their visibility.

The mutation owner submits completion even if the client disconnects or
the preflight is lost. The managed and audit stores commit separately.
A committed change may lack either or both audit records.

Stored names remain historical after renames or deletion. The portal's
capability-gated links open current state at the recorded ID; IDs may be reused,
so links do not certify the historical object's identity. Older records are
unchanged and cannot supply names or deltas never recorded. SQLite full-text
search indexes the new safe string fields through the existing audit JSON
projection; no audit database migration is required. Indexed text remains
limited to 32 KiB per record, so some stored names in a large change may fall
outside the searchable projection.

These operations are not audited when they succeed:

| Area | Operations |
| --- | --- |
| Self-service | `auth.session` (with a valid session or no session cookie), `tokens.list`, `tokens.inspect`, `tokens.options`, `tokens.effective_access`, `applications.authorizations.inspect`, `applications.access.list`, `access_keys.list`, `access_keys.options`, `credentials.list`, `credentials.inspect`, `credentials.targets`, `credentials.input_schema`, `oauth.connections.list`, `audit.options`, `audit.events.list`, `audit.requests.inspect` |
| Administration and status | `config.status`, `admin.store.status`, `admin.principals.list`, `admin.principals.inspect`, `admin.principals.services`, `admin.principals.login_methods.list`, `admin.principals.service_limits.list`, `admin.principals.identity_token.inspect` (metadata only), `admin.principals.identity_access.inspect`, `admin.principals.identity_bindings.list`, `admin.principals.application_access.list`, `admin.principals.account_username.inspect`, `admin.account_usernames.list`, `admin.access_keys.list`, `admin.access_key_types.list`, `admin.principals.oauth_connections.list`, `admin.groups.list`, `admin.groups.inspect`, `admin.groups.members.list`, `admin.groups.external_group_bindings.list`, `admin.rights.list`, `admin.tokens.list`, `admin.tokens.inspect`, `admin.tokens.list_principal_agent`, `admin.tokens.inspect_principal_agent`, `admin.tokens.options_principal_agent`, `admin.tokens.effective_access_principal_agent`, `admin.credentials.list`, `admin.credentials.list_principal`, `admin.credentials.inspect`, `admin.credentials.targets`, `admin.credentials.input_schema` |
| Imports | `admin.imports.list`, `admin.imports.inspect`, `admin.imports.preview` (saved previews only; discovery remains a write operation) |
| Policy | `admin.policy.status`, `admin.policy.catalog`, `admin.policy.grants.list`, `admin.policy.grants.inspect`, `admin.policy.service_managers.list`, `admin.policy.resources.list`, `admin.policy.resources.get`, `admin.policy.resources.used_by`, `admin.policy.resource_groups.list`, `admin.policy.resource_groups.get`, `admin.policy.resource_groups.used_by`, `admin.audit.options`, `admin.audit.events.list`, `admin.audit.requests.inspect`, and the POST dry runs `admin.policy.effective_access` and `admin.policy.grants.validate` (a `valid: false` result is a successful response) |

These are the operation names in responses and audit records. A few differ from
the catalog operation IDs of their routes: `GET /v1/admin/config/status`
answers as `config.status`, `POST /v1/admin/config/reload` as `config.reload`,
and `POST /v1/admin/principals/{principal}/tokens` as `admin.tokens.issue`.
The per-principal agent-token routes answer as
`admin.tokens.*_principal_agent`, and the per-principal credential routes as
`admin.credentials.*`, with `GET /v1/admin/principals/{principal}/credentials`
answering as `admin.credentials.list_principal`.

Some reads stay audited when they succeed:
`admin.principals.identity_token.reveal` and
`admin.policy.resources.attribute.reveal` use the plaintext rules above.
`admin.policy.grants.export` returns the whole policy.
`credentials.verify` and `admin.credentials.verify` send stored secrets
upstream. `oauth.connections.callback` completes a connection. The Microsoft
directory user and group searches and live group-members read are also audited.
The members read records the Microsoft group object ID as its target.

Denied and failed attempts of every read (authorization and token-class
denials, CSRF failures, invalid input, not found, store errors, and so on) are
audited like any other management error. An ordinary `GET /v1/auth/session`
with no session cookie is an unaudited read and still passes authentication
admission limits. Presented invalid, expired,
empty, duplicate, or malformed broker cookies remain audited as the anonymous
caller; unrelated malformed cookies do not invalidate a broker session.
Admission rejections remain audited too.

### Microsoft membership renewal

With `browser_auth.oidc.microsoft.membership_renewal` enabled (the default for
finite lifetimes) and directory integration off, requests renew
a person's Microsoft group evidence on demand (see the
[operator guide](operator-guide.md#microsoft-membership-renewal)). One status
shape describes a login method's renewal everywhere it appears (`/v1/me`
`microsoftMembership.renewal` and the login-method listing's
`oidc.membershipRenewal`):

| Field | Meaning |
| --- | --- |
| `state` | `active`, `retrying`, `blocked`, or, once renewal has ended until the next Microsoft sign-in, the reason it ended: `sign_in_required`, `not_issued` or `identity_mismatch`. |
| `lastRenewedAt` | The last successful renewal, or `null`. A sign-in does not reset it. |
| `nextAttemptAfter` | The earliest next attempt of a `retrying` or `blocked` renewal; `null` otherwise. |
| `lastFailure` | `{code, at}` for a `retrying` or `blocked` renewal, `null` otherwise. `code` is `throttled` or `unavailable` (`retrying`), or `groups_incomplete`, `client_rejected`, `request_rejected` or `invalid_response` (`blocked`). |

There are no renewal routes: unlinking the Microsoft method, disabling the
principal or turning the setting off stops renewal. The
login-method listing also reports `oidc.groupsReceived` with the same meaning
as the caller's `microsoftMembership.groupsReceived`.

Each renewal attempt that reaches its outcome submits one audit record with
`service = "broker"`, the person as `principal`, their effective `groups` after
the outcome, `source.listener = "membership_renewal"`, `source.remote =
"process"`, Microsoft's HTTP status as `upstreamStatus` and the redemption time
as `upstreamDurationMs`. Its `brokerRequestId` is the renewal's own; its
`agentRequestId` is that of the request that triggered the renewal when it sent
a valid `X-Agent-Access-Request-Id`, and otherwise repeats the `brokerRequestId`
with `source.agentRequestIdGenerated = true`. `providerAudit.oidc` carries
`provider = "microsoft"`, `loginMethodId` and `trigger` (`expired`, or `ahead`
for a renewal started before expiry):

- `oidc.membership.renewed` (`decision = allow`) adds `effectiveGroupCount`,
  `policyGroups`, `validUntil` (the evidence window afterwards),
  `membershipChanged` (whether the matched group bindings changed) and
  `evidence`: `replaced`, or `kept_newer` when evidence from a token at least as
  new was already stored.
- `oidc.membership.renewal_failed` (`decision = deny`) adds `classification`
  and `nextAttemptAfter` (`null` when renewal ended), with this `reasonCode`:

| `classification` | `reasonCode` |
| --- | --- |
| `sign_in_required` | `oidc_sign_in_required` |
| `client_rejected` | `oidc_client_rejected` |
| `groups_incomplete` | `oidc_group_claims_incomplete` |
| `invalid_response`, `identity_mismatch` | `oidc_identity_invalid` |
| `request_rejected` | `oidc_provider_denied` |
| `unavailable`, `throttled` | `oidc_unavailable` |

`oidc_sign_in_required` and `oidc_client_rejected` appear only in these audit
records. If renewal fails, a request can still use independent grants.
Superseded and
skipped renewals are logged, not audited. Neither record carries tokens,
Microsoft's `error_description` or Microsoft group IDs. A self-service user
sees their own records in **Activity**.

The `oidc.login.succeeded` record reports the Microsoft sign-in's effect on
group access in `providerAudit.oidc.membershipEvidence`.

- `directory` means Microsoft Graph supplies group membership.
- `replaced` means the token supplied a complete list, possibly empty.
- `groups_not_received` means a confirmed group overage cleared Microsoft grants.
- `kept_newer` means an earlier sign-in or renewal observed a newer token,
  or an equally recent token when a renewal record exists. The sign-in
  succeeds and can still record a refresh token.

### Decision semantics

`decision` serializes in `snake_case` as one of:

- `allow` — the request was authorized and executed; HTTP 200.
- `deny` — the request was rejected by policy, identity, or input validation.
- `error` — the broker or an upstream produced a failure outcome.

The decision is set at the call site. Some reason codes can appear with more
than one decision: a `verification_mismatch` from a verify action returns
`decision = allow` (the verify succeeded and reports a mismatch), while a
`version_conflict` returns `decision = error`. Both map to HTTP 409; the HTTP
status is fixed by the reason code, but the decision is not.

`mutation_verification_failed` has HTTP status 409, `decision = error`, and
CLI exit 2. The write may have taken effect and its final state remains
unverified. For example, GitLab may have accepted a mutation, or Jira or
Confluence may have applied one before throttling or an OAuth failure stopped
verification. The closed result reports
`mutationStatus = "applied_unverified"`, `retrySafe = false`, a fixed
`verificationStage`, and only proven IDs under `safeLocators`; a partial Jira
or Confluence attachment batch also keeps its `status`, `attachments`, and
`failures`. For Jira watcher batches, the result retains the caller's submitted
account IDs and per-account outcomes in `items`. Only the confirmed issue
locators appear in `safeLocators`. See
[watcher batch recovery](providers-jira.md#issue-watchers). GitLab provisioning
uses `userId`, `tokenId`, and `previousTokenId` when available. It never carries
submitted bodies, paths, patches, messages, user names, or tokens. Callers must
refresh by the returned IDs and must not automatically retry.

SonarQube `issue.transition.apply` uses this outcome when the 2xx response for
the verified issue omits `issueStatus` or reports a status other than the
expected destination. Its `applied_unverified` receipt sets
`verificationStage = "mutation_response"` and includes the verified
`projectKey` and `issueKey` under `safeLocators`.

For GitLab direct and single-item review mutations, an upstream 5xx after
dispatch uses this applied-unverified 409 contract. CloudBees CI
`build.trigger` does the same when its POST may have reached
the controller without a confirming response (a timeout or transport failure
after sending, or a 5xx); its `safeLocators` are the `controller` and `job`
inputs. A trigger proven not to have been sent keeps its ordinary upstream
error and reports `mutationStatus = "not_applied"`, `retrySafe = true`. After an
uncertain failure of their mutation request, such as a timeout or transport
failure after sending, a redirect or a 5xx,
`merge_request.draft_note.publish_all` and `merge_request.review.submit` re-read
the owner-draft snapshot and reviewer state; they may return an ordinary
sanitized upstream failure only when that readback proves the operation made no
change, and otherwise use this 409 contract. A definitive GitLab rejection of a
mutation request, such as a 4xx or throttling, keeps its ordinary error without
a receipt or readback.

Verified `merge_request.draft_note.publish` success always includes the input
`draftNoteId`, `published = true`, and required non-null `discussionId` and
`noteId` for the resulting GitLab note. GitLab's publish endpoint returns no
created-note body, so the Broker establishes these locators with bounded
before/after discussion snapshots, requires exactly one new actor/body/position
match, and revalidates that exact discussion. It does not guess among zero or
multiple candidates.

If that post-publication proof fails, the HTTP 409 error uses
`verificationStage = "published_note_readback"` and initially exposes only the
original `draftNoteIds` under `safeLocators`. If the Broker proves the
`discussionId` and `noteId` but cannot complete the final draft-absence check,
the existing `draft_absence_readback` stage includes all three proven locator
types. Both are `mutationStatus = "applied_unverified"`, `retrySafe = false`,
and unsafe to retry automatically. Failures while taking the pre-publication
snapshot occur before the mutation and retain the ordinary sanitized upstream
or protocol contract.

### Mutation receipts

A write action's `result` can carry a mutation receipt: `mutationStatus` and
`retrySafe`, which say whether the write took effect and whether repeating it
is safe. The receipt describes the whole operation and never claims a retry is
safe when anything may have applied. Reads never carry one. A failure keeps its
ordinary reason code, HTTP status and message; the receipt only adds what is
known about the write:

| `mutationStatus` | `retrySafe` | Meaning |
| --- | --- | --- |
| `not_applied` | `true` | The Broker proved the write's request never reached the upstream, for example because no connection was established. Nothing changed, and the request may be repeated. Native providers, Teams and imported MCP and OpenAPI writes report it with the failure's ordinary reason: usually `upstream_connection_failed` or `upstream_timeout`, but `upstream_failed` for a Jira or Confluence attachment batch whose first upload was never sent. |
| `unknown` | `false` | The request may have reached the upstream, but nothing confirmed what happened: it timed out or failed after sending, its upload stalled, the client reported an unclassified failure, or the upstream answered a redirect (3xx), which the Broker never follows on a write and which can follow a committed write, or a 5xx, which a proxy can return after the upstream committed the write. Jira, Confluence, SonarQube, Gmail and Teams writes, GitLab writes without a verification contract, other CloudBees CI trigger failures and dispatched imported MCP and OpenAPI writes report it, and so does an attachment batch in which an upload may have applied, alongside its partial result. Inspect the target before repeating the write. |
| `applied_unverified` | `false` | The upstream accepted the write, or may have, but the Broker could not verify it. `mutation_verification_failed` reports it (see above), and so does a failure that keeps its own reason after the upstream answered with a success status: an unreadable, oversized, unparseable or mismatched response, or a failed read-back. It then carries `verificationStage`, such as `mutation_response` or `post_update_readback`, and `safeLocators` from the request. SonarQube `issue.comment.add` reports it on success after a matching issue echo. Imported writes and CloudBees CI triggers without a queue location can also report it on success. |
| `applied` | `false` | The write succeeded; repeating it would apply it again. |

A 4xx rejection, throttling of the write itself and a local failure before
anything was sent carry no receipt. Any other failed write without a receipt
makes no claim either way: treat it as possibly applied, and inspect the target
before repeating it. Imported writes also report `toolDispatched` (MCP) or
`operationDispatched` (OpenAPI and command imports). A command import's write
reports the receipt its command gave: `applied_unverified` with the command's
`safeLocators` on success, the command's `not_applied`, `unknown` or
`applied_unverified` (with `verificationStage`, default `command_response`) on
failure, and `unknown` when the command gave none or broke the command
contract; a call whose process never started reports `not_applied`.

### Result schemas and typed responses

Provider actions in `GET /v1/spec/catalog` may include `resultSchemas`, the
JSON Schemas of the action's `result` payloads:

| Field | Describes |
| --- | --- |
| `success` | `result` on success; for a raw download, the metadata envelope's `result` |
| `error` | Optional: the `result` the action's provider failures carry, before the shared failure fields are added |

They describe the provider payload before presentation. Rich-text fields in
these schemas retain their native types; the composed OpenAPI and MCP schemas
describe the selected `{format,value}` objects callers receive. A schema covers
every supported configuration and input of the action, lists as `required` only
fields that are always present, and leaves objects open, so clients must accept
fields it does not declare. The field is omitted for actions that declare none;
every built-in provider action and imported action declares it. The catalog
version is `agent-access.catalog.v3`, and service capabilities from `/v1/services` and
service detail do not include it. On an MCP connection that selects output
schemas, action detail replaces it with the composed
[`mcpTool.outputSchema`](mcp.md#output-schemas) when the action is a tool on that
connection; a connection that omits them returns neither.

For an action with result schemas, `GET /v1/spec/openapi.json` types the invoke
operation's JSON `200` envelope. Its `result` is the union of the success
payload with selected `{format,value}` objects at the declared `bodyFields`,
the provider failure payload merged with the shared failure fields in its native
or selected form as applicable, and the shared failure fields alone: the [mutation receipt](#mutation-receipts) fields,
`executionState`, `deadlineKind`, the upstream rate-limit details (`limitScope`,
`service`, `retryAfterSeconds`, `retryAt`) and `hints.upstreamResourceOwnership`.
A `default` response describes error envelopes with the same schema. A raw
download's `X-Agent-Access-Result-Metadata` header schema adds
`contentEncoding: base64`, `contentMediaType: application/json` and a
`contentSchema` for the decoded envelope, and its `4XX` error envelope uses the
same typed schema. Selected-body composition preserves optional and nullable
owners/fields and `ownerEquals` predicates, so fields on nonmatching owners
keep their native types. It covers all four concrete formats across supported
configurations, including valid preference-selected responses after reload;
`outputContentFormats` still constrains exact per-call requests. Actions without
result schemas keep the untyped envelope.

Use an action's `inputSchema` to construct its `inputs`, then the composed
OpenAPI response schema to locate delivered result fields. Check `decision`,
`reasonCode` and `error` before reading `result`; the result union also describes
failure receipts and does not by itself prove that an invocation succeeded.

## Reason-code table

`reasonCode` is a `snake_case` identifier of at most 64 bytes
(`^[a-z][a-z0-9_]{0,63}$`). It is either a standard reason, listed below with
its fixed HTTP status, or a [domain reason](#provider-owned-domain-reasons) a
native provider defines for itself with its own fixed status. Responses, audit
records, audit filters, and stored audit history carry the same string, so a
record naming a domain reason stays readable after that provider is no longer
linked. JSON error responses use the reason's HTTP status. The Microsoft
callback is the deliberate exception: it returns HTTP 303 and carries the
reason code in the sanitized portal error URL.

| HTTP status | Reason codes |
| --- | --- |
| 400 | `directory_not_security_group`, `directory_too_large`, `microsoft_object_id_required`, `identity_assertion_invalid`, `identity_assertion_unsupported`, `request_id_missing`, `request_id_invalid`, `input_invalid`, `oidc_flow_invalid`, `oidc_flow_expired`, `invalid_draft_handle`, `policy_authority_unavailable`, `policy_validation_failed`, `body_malformed`, `gateway_host_invalid`, `gateway_query_denied`, `gateway_header_denied`, `gateway_request_body_denied`, `git_service_denied`, `git_pkt_line_malformed`, `config_parse_failed`, `config_validation_failed` |
| 401 | `caller_authentication_required`, `caller_authentication_invalid`, `identity_required`, `identity_invalid`, `broker_token_not_found`, `broker_token_expired`, `broker_token_revoked`, `broker_token_paused`, `gateway_auth_required`, `gateway_auth_invalid`, `local_login_failed`, `local_login_locked`, `oidc_provider_denied`, `oidc_identity_invalid`, `oidc_sign_in_required` |
| 404 | `directory_object_not_found`, `identity_binding_not_found`, `application_authorization_invalid`, `application_access_not_found`, `broker_account_username_not_found`, `broker_access_key_not_found`, `principal_not_found`, `group_not_found`, `external_group_binding_not_found`, `policy_grant_not_found`, `resource_not_found`, `resource_group_not_found`, `credential_not_found`, `gateway_host_unmatched`, `gateway_rule_not_found`, `audit_query_unavailable`, `audit_request_not_found` |
| 403 | `application_access_denied`, `broker_caller_access_key_resolution_denied`, `broker_account_username_denied`, `broker_access_key_denied`, `caller_user_assertion_denied`, `identity_assertion_denied`, `caller_identity_forwarding_denied`, `execution_context_required`, `execution_context_invalid`, `execution_context_denied`, `service_action_denied`, `webhook_destination_denied`, `principal_required`, `principal_disabled`, `broker_token_class_denied`, `management_denied`, `csrf_invalid`, `password_change_required`, `self_service_disabled`, `token_issuance_denied`, `oidc_group_claims_incomplete`, `oidc_admission_denied`, `right_missing`, `scope_unresolved`, `gateway_scope_unresolved`, `locator_invalid`, `lookup_failed`, `credential_not_provisioned`, `credential_invalid`, `credential_expired`, `git_ref_denied`, `git_capability_denied` |
| 409 | `group_membership_managed_by_microsoft`, `principal_blocked_by_microsoft`, `identity_binding_conflict`, `broker_account_username_conflict`, `identity_version_conflict`, `resource_in_use`, `local_password_not_enabled`, `local_password_already_enabled`, `version_conflict`, `mutation_verification_failed`, `broker_token_state_conflict`, `oidc_login_method_conflict`, `external_group_binding_conflict`, `verification_mismatch`, `reload_in_progress` |
| 405 | `gateway_method_denied` |
| 408 | `operation_cancelled` |
| 413 | `body_size_denied`, `attachment_size_denied`, `attachment_integrity_mismatch`, `gateway_request_cap_exceeded`, `git_prefix_cap_exceeded` |
| 415 | `body_format_unsupported`, `response_format_unsupported`, `attachment_media_type_denied`, `gateway_content_type_denied` |
| 429 | `rate_limited`, `concurrency_limited`, `upstream_rate_limited` |
| 424 | `upstream_unauthorized`, `upstream_forbidden`, `upstream_failed` |
| 500 | `operation_failed`, `broker_provider_contract_failed` |
| 502 | `upstream_connection_failed`, `upstream_protocol_failed`, `gateway_response_cap_exceeded`, `gateway_upstream_denied` |
| 504 | `upstream_timeout`, `operation_timeout` |
| 503 | `directory_unavailable`, `identity_unavailable`, `cursor_signing_unavailable`, `oidc_unavailable`, `oidc_client_rejected`, `credential_encrypt_failed`, `credential_decrypt_failed`, `managed_store_unavailable`, `broker_access_key_answer_too_large`, `managed_store_migration_required`, `encryption_key_missing`, `encryption_key_invalid`, `audit_unavailable`, `audit_query_timeout`, `audit_store_unavailable`, `config_read_failed`, `config_admission_failed` |

A Microsoft directory object is missing only when Graph returns HTTP 404 on the
object request with error code `Request_ResourceNotFound`. Other 404 responses
and collection-page failures mean the directory is unavailable.

`broker_provider_contract_failed` (`decision = error`) means a provider
reported an outcome its contract does not allow: a standard reason, decision,
or hook outside the [provider-reported subset](#provider-reported-standard-reasons),
or a domain reason its own registration does not define with that outcome. It
also reports a provider that finds its own operation state missing or asks for
an authority its action was not admitted with. The Broker never forwards the
provider's own code or message in that case; the response carries only a safe
diagnostic. New standard reasons use the reserved
`broker_` namespace; existing standard reasons keep their spellings.

### Provider-reported standard reasons

Providers report failures from four hooks: scope resolution (S, including any
pre-authorization lookup), body admission (A), the invocation result (I), and
credential verification (V). The Broker supplies the hook; it never infers it,
or a decision, from a reason's spelling or HTTP status. A provider may report
only the standard reasons below, with the listed decisions and in the listed
hooks. Every other standard reason is reported only by the Broker itself.

| Reason codes | HTTP | Decisions | Hooks |
| --- | --- | --- | --- |
| `input_invalid`, `body_malformed` | 400 | deny, error | S, A, I, V |
| `invalid_draft_handle` | 400 | deny | S, A, I |
| `service_action_denied`, `scope_unresolved`, `locator_invalid`, `credential_not_provisioned`, `git_ref_denied`, `webhook_destination_denied` | 403 | deny | S, A, I, V |
| `credential_invalid` | 403 | deny, error | S, A, I, V |
| `resource_not_found` | 404 | deny, error | S, A, I, V |
| `verification_mismatch` | 409 | deny | S, A, I, V |
| `verification_mismatch` with its verification result | 409 | allow | I |
| `version_conflict` | 409 | deny, error | S, A, I, V |
| `mutation_verification_failed` | 409 | error | I |
| `body_size_denied`, `attachment_size_denied`, `attachment_integrity_mismatch` | 413 | deny | S, A, I, V |
| `body_format_unsupported`, `response_format_unsupported`, `attachment_media_type_denied` | 415 | deny | S, A, I, V |
| `upstream_unauthorized`, `upstream_forbidden` | 424 | deny, error | S, A, I, V |
| `upstream_failed` | 424 | error | S, A, I, V |
| `upstream_rate_limited` | 429 | error | S, A, I, V |
| `upstream_connection_failed` | 502 | error | S, A, I, V |
| `upstream_protocol_failed` | 502 | deny, error | S, A, I, V |
| `cursor_signing_unavailable` | 503 | error | S, A, I |
| `upstream_timeout` | 504 | error | S, A, I, V |
| `operation_failed` | 500 | error | S, A, I, V |
| `operation_cancelled` | 408 | error | S, A, I, V |

A listed hook does not authorize upstream work in that hook, and a failed
pre-authorization lookup keeps its concealment: the caller sees the lookup
denial rather than details about the concealed resource. `verification_mismatch`
with `decision = allow` keeps HTTP 409 and carries no error message, as the Jira
and Confluence verification receipts do. MCP derives `isError` from the HTTP
status and the CLI exit code follows the
[status mapping](#http-status-to-cli-exit-mapping); neither is derived from the
decision.

A raw download stream that fails after its response started reports only a
reason code; the provider chooses no decision. The code is one of
`attachment_size_denied`, `upstream_connection_failed`,
`upstream_protocol_failed`, or `upstream_timeout`, or one of the provider's own
domain reasons. The Broker keeps its committed response and records the
failure in the stream's terminal audit record with `decision = error`. The
Broker fails a download that would pass `limits.max_download_bytes` the same
way, with `attachment_size_denied`, whatever bound the provider applied: it
delivers only the bytes within the limit.

A delegated OAuth credential's own failures pass through providers unchanged.
In particular, a refresh already in progress for the same connection reports
`concurrency_limited` (HTTP 429, `decision = error`) through Gmail, GitLab REST,
Jira, Confluence and imported MCP actions, although providers cannot report
that reason themselves. A GitLab, Jira or Confluence write that the upstream
already applied when such a failure stopped its read-back reports
`mutation_verification_failed` with an `applied_unverified` receipt instead. The same
applies to the SDK's own contract failures: a provider that finds its operation
state missing or of another type, or asks for an authority its action was not
admitted with, reports `broker_provider_contract_failed`.

The Broker checks each outcome at the hook that reported it, imported services
included (their administrative discovery is checked like credential
verification): a standard reason against the table above, a domain reason against
the provider's own registration, and a delegated credential's failure against
the credential's own outcomes. An `upstream_rate_limited` failure must carry
its upstream rate-limit `result`, described below, naming the invoked service.
Any other outcome becomes the Broker's own
`broker_provider_contract_failed` (HTTP 500, `decision = error`) with a fixed
message: the provider's code, message, and result are not returned, and the
Broker logs a `provider_contract_failed` event with the hook and a diagnostic
code. An invocation's contract failure reports
`result.executionState = "unknown"` and `result.retrySafe = false`, because
the provider may already have acted upstream. A failed pre-authorization
lookup keeps its concealment and shows the lookup denial. A late stream failure
with any other code, including a delegated credential's, is recorded as
`broker_provider_contract_failed` with a fixed message in its terminal audit
record.

### Provider-owned domain reasons

A native provider may define failure reasons for its own domain. Each fixes one
decision, `deny` or `error`, and one HTTP status from 400, 403, 404, 409, 413,
415, 424, 500, 502, 503, and 504, which drives the CLI exit code as for any
reason. Invocation and management responses, such as credential verification,
report that decision and status, and their audit records keep the decision. A
domain reason never reports `allow` or upstream throttling, which always uses
`upstream_rate_limited`, and its status alone never adds an authentication
challenge or a `Retry-After` header.

A domain reason code starts with the provider's kind, with hyphens written as
underscores, followed by `_` and a name. Before serving, the Broker checks the
selected providers' domain reasons: each complete code has exactly one owning
provider and is not a standard reason. Kinds whose prefixes overlap, such as
`gitlab` and `gitlab_dedicated`, coexist while their codes differ. A provider
whose kind leaves no room for a name within 64 bytes, or whose prefix starts
`broker_`, registers only without domain reasons.

| Reason code | Provider | Decision | HTTP |
| --- | --- | --- | --- |
| `cloudbees_ci_log_chunk_exceeded` | CloudBees CI | deny | 413 |
| `cloudbees_ci_log_scan_exceeded` | CloudBees CI | deny | 413 |
| `confluence_update_conflict` | Confluence | error | 409 |
| `gitlab_job_trace_scan_exceeded` | GitLab | deny | 413 |
| `jira_custom_field_not_allowed` | Jira | deny | 403 |
| `jira_transition_unavailable` | Jira | deny | 409 |
| `jira_transition_rejected` | Jira | deny | 400 |

See [Confluence page updates](providers-confluence.md#pagecreate-pageupdate-and-pagemove),
[CloudBees CI errors](providers-cloudbees-ci.md#errors),
[GitLab bounded job trace reads](providers-gitlab-rest.md#bounded-job-trace-reads),
[Jira custom-field edits](providers-jira.md#edit-approved-custom-fields), and
[Jira workflow transitions](providers-jira.md#issue-workflow-transitions) for when
they occur.

`upstream_rate_limited` means the upstream service throttled the request; the
Broker's own limits use `rate_limited`. Jira, Confluence, GitLab REST, CloudBees
CI, SonarQube Server, Gmail, and Teams report it for an upstream HTTP 429 and
for rate-limit signals the provider recognizes (Gmail's 403 `rateLimitExceeded`,
`userRateLimitExceeded`, and `dailyLimitExceeded`). Delegated OAuth token
refresh reports it when the authorization server throttles refresh, including
during the cooldown that follows; a refresh cooldown after any other failure
reports that failure's class, such as `upstream_connection_failed` or
`upstream_protocol_failed`, with `result.retryAfterSeconds` and `result.retryAt`
and a message saying refresh is paused after a failed attempt. Git gateway
credential verification reports it for an upstream 429. Git smart HTTP routes pass an
upstream 429 through to the Git client instead, with only a bounded
whole-second `Retry-After`, and audit that request as `upstream_rate_limited`
(see [git-http-gateway.md](git-http-gateway.md)).
It is always `decision = error`.
The error `result` contains:

| Field | Meaning |
| --- | --- |
| `limitScope` | Always `upstream` |
| `service` | The invoked service, such as `jira` or `cloudbees_ci` |
| `retryAfterSeconds` | Whole seconds to wait, from 1 to 86400; present only when the upstream sent a valid `Retry-After` (delta-seconds or HTTP-date) or the throttled OAuth refresh's cooldown is known |
| `retryAt` | RFC 3339 UTC time with seconds precision, such as `2026-09-25T14:03:30Z`; present with `retryAfterSeconds` |

Upstream waits longer than one day are capped at one day. Like any error whose
result carries `retryAfterSeconds`, the response sets `Retry-After` from it.
The message names the service and the wait, for example
`jira is rate limiting requests. Retry after 30s (at 2026-09-25T14:03:30Z).`, or
ends `Retry later.` when the wait is unknown. The result never claims
`retrySafe: true` or `executionState: "not_dispatched"`, because a multi-step
action may already have completed earlier upstream calls. Wait before
retrying, and inspect any reported outcome first. The Broker does not retry
automatically.

Throttling after a mutation was applied, such as a read-back or verification
after a successful create, update, move, publish, discard, or upload, or a
later upload in an attachment batch after earlier files were created, is never
reported as `upstream_rate_limited`, because waiting and retrying would repeat
the write. The action reports `mutation_verification_failed` with
`mutationStatus: "applied_unverified"`, `retrySafe: false`, its
`verificationStage`, and `safeLocators` identifying what was created or
changed. Partial attachment batches retain `status`, `attachments` and
`failures`. Partial Jira watcher batches retain `status` and ordered `items`.
The result carries no `retryAfterSeconds`, so the response has no `Retry-After`.
Inspect the reported objects instead of repeating the mutation.

JSON provider invocations have a supervised operation owner independent of the
HTTP response connection. Disconnecting does not roll back or replay an operation.
For HTTP MCP, explicit cancellation prevents dispatch only if it wins the dispatch
gate. After dispatch, the operation continues under its deadline so verification
and terminal submission can finish. The shared owner also protects ordinary JSON HTTP
invocation, without adding the MCP deadline to existing HTTP/stdio calls.

`operation_cancelled` identifies cancellation before dispatch or forced shutdown;
`operation_timeout` identifies the HTTP MCP overall deadline; `operation_failed`
identifies an unexpected preparation/provider failure. Interrupted results include
`executionState` (`not_dispatched` or `unknown`) and normally `retrySafe: false`.
Removal proven to precede rate admission is one exception: it returns
`operation_cancelled` for the original service/action, `executionState:
"not_dispatched"` and `retrySafe: true`. A hard deadline already elapsed during
initial admission, before a grant or queue insertion, also carries that proof
plus `deadlineKind`; it retains the surface's timeout reason and status. See
[rate limits](#rate-limits). These proofs establish no dispatch for this attempt;
they do not guarantee unchanged identity, configuration or authorization for a
later attempt. Cancellation and timeout after dispatch do not prove that a
mutation failed. Deferred audit delivery never replaces the provider's outcome.
Inspect operation state and available records before considering another
attempt. No action is automatically retried.

## Rate limits

The broker API itself is not rate limited. Each principal's use of each backend
service is: one rolling window per `(principal, service)`, resolved from the
principal's override, the service limit, the configured default, or the
built-in 100 requests per `1m` (see
[configuration](configuration.md#service-invocation-limits)). Tokens of one
principal share its windows. No authenticated limit is keyed on the source
address.

Optional `[limits.invocations.aggregate.<service>]` adds a shared window across
all principals using that exact service ID. It applies alongside personal limits
to native, imported, command-backed and gateway services. Both allowances are
charged together at admission, even when their windows differ. A personal
override cannot bypass the shared cap. The cap counts Broker invocations rather
than upstream HTTP calls and is local to one Broker process.

A request is counted once, when it is admitted, after identity resolution and
after the service is known to be configured, and before policy evaluation,
credential selection, pre-policy lookups, or any upstream call:

- `POST /v1/invoke/{service}/{action}` in every IO form (JSON, raw download,
  multipart upload). The CLI and local stdio MCP count here.
- Downstream HTTP MCP `tools/call` for action tools.
- Git gateway `git-upload-pack` and `git-receive-pack` POSTs, for the gateway's
  service name. Every pack POST counts, including protocol v2 `ls-refs` POSTs,
  additional fetch negotiation rounds, and a push's probe POST, so one fetch or
  clone typically costs two or more (see
  [git-http-gateway.md](git-http-gateway.md) for sizing gateway limits).

Not counted: discovery (`/v1/services*`, `/v1/capabilities`), runtime specs,
`/v1/me`, MCP protocol messages (`initialize`, `tools/list`, `ping`,
notifications, session deletion, cancellation) and MCP discovery helper tools,
self-service and admin management, Git ref discovery (`GET .../info/refs`), and
authentication routes. Requests later denied by policy still count; a rejected
request is never added to rate history. Unknown services fail existing validation without
limiter state. Because this precedes service/action policy, admitted identities
can consume shared capacity through later-denied requests and can learn shared
policy and contention timing from a rate refusal without a service grant.

When configured `max_wait` is positive, admission may hold the original request
open in FIFO order before provider work. REST and Git wait before body parsing;
HTTP MCP has already parsed its protocol message. The queue shares the
principal/service allowance across tokens and transports. Eligible principals
take round-robin turns against shared capacity; personally throttled or
unresolved principals do not block peers. One waiting budget covers both limits
and retains existing request slots. Only admission charges quota. A queued request is one attempt;
do not resubmit pending calls. If slots fill, new requests can instead receive
`concurrency_limited`, including requests for another service. Forecasts reserve
no capacity. New contention or changed settings can make an accepted request
infeasible and return 429 before its original waiting deadline; that deadline is
never extended. An infeasible newcomer does not displace accepted peers.

If a hard deadline has already elapsed before a rate grant or queue insertion,
the initial admission check retains the surface's timeout outcome. This applies
whether expiry is noticed before, during or just after the initial rate-settings
read, including with `max_wait = "0s"`:

| Surface | Broker status | Reason code | `deadlineKind` |
| --- | --- | --- | --- |
| REST invoke, including CLI and local stdio MCP | 400 | `body_malformed` | `body` |
| Git pack POST | 400 | `gateway_request_body_denied` | `body` |
| HTTP MCP action call | 504 | `operation_timeout` | `operation` |

HTTP MCP delivers this failure through its existing HTTP 200 JSON-RPC tool error,
with `operation_timeout` in structured content; its underlying Broker status is 504.
No rate unit is charged. The original service/action's response result and audit
carry host-owned `executionState: "not_dispatched"`, `retrySafe: true` and the
`deadlineKind` above; Git preserves its plain-text response and records this
structured proof in audit. These outcomes have no rate retry forecast. Validate
the response correlation and complete proof before concluding this attempt did
not dispatch; a timeout status or reason alone is insufficient. A later attempt
still needs current identity, configuration and authorization, and is never
retried automatically.

A rate refusal, an infeasible FIFO turn or a request deadline reached while still
queued returns HTTP 429 with `reasonCode = "rate_limited"`
and a `Retry-After` header in whole seconds. A future projected turn that cannot
fit the remaining deadline remains a rate refusal, even before queue insertion.
The reserved admission envelope proves that the provider was not dispatched
(correlation fields abridged):

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 12
Content-Type: application/json
```

```json
{
  "decision": "error",
  "service": "broker",
  "action": "request.admit",
  "resourceScopes": {},
  "reasonCode": "rate_limited",
  "reason": "Rate limit reached for service \"jira\": 20 requests per 1m for this principal. This request was not queued or executed. Configured maximum wait: 0s; limiting bound: configured rate-wait budget, with 0ms remaining after 0ms waiting. 0 requests for this principal and service are already queued and remain pending. The next unreserved admission is estimated in 12s. Do not resubmit requests that are already pending. Retry after 12s (at 2026-09-25T14:03:12Z).",
  "error": {
    "message": "Rate limit reached for service \"jira\": 20 requests per 1m for this principal. This request was not queued or executed. Configured maximum wait: 0s; limiting bound: configured rate-wait budget, with 0ms remaining after 0ms waiting. 0 requests for this principal and service are already queued and remain pending. The next unreserved admission is estimated in 12s. Do not resubmit requests that are already pending. Retry after 12s (at 2026-09-25T14:03:12Z)."
  }
}
```

There is no `result` on these reserved responses. Consumers validate the complete
[pre-dispatch contract](trusted-callers.md#http-failures-before-provider-dispatch),
including request correlation, before treating a request as not applied.
The message identifies the service, personal or shared limit/window, configured maximum
wait, limiting rate/body/operation deadline and remaining budget, queued count,
and projected next unreserved admission. It says whether this request was never
queued or was removed, and that it did not execute. Other accepted requests
remain pending. Counts cover this principal/service across tokens without
revealing request IDs, actions or inputs.
Shared messages begin `Shared rate limit reached` and describe the allowance
`across all principals`. A displaced queued request says it is no longer
schedulable within its waiting bound, is no longer queued, and was not executed.

`Retry-After` and the RFC 3339 retry time forecast an additional request after
honoring the accepted queue, rounded up to whole seconds. They may change as
settings and competing arrivals change. Wait at least that duration before
retrying a rejected request; do not repeat calls that are still pending.

Observed cancellation, owner abandonment, shutdown or configuration reload before
rate admission removes the request without a charge and returns the original
service/action's `operation_cancelled` envelope with `executionState:
"not_dispatched"` and `retrySafe: true`. This only proves that resubmission cannot
duplicate this attempt's effects. A client timeout alone proves no such outcome:
unread bodies, proxies and network loss can delay close detection, so the request
may later be admitted. Reconcile a mutation before retrying. If admission wins
the cancellation race, its charge remains and existing operation semantics apply.

Other broker errors with a positive `result.retryAfterSeconds` continue to set
`Retry-After` from that value. Git gateway rejections keep their plain-text body,
429 status, `Retry-After`, and `X-Agent-Access-Reason-Code: rate_limited` header.
HTTP MCP tool calls retain the admission-failure tool error: its text contains
the message and its structured content contains the reserved envelope.

The rejected request's audit record carries `decision = "error"`,
`reasonCode = "rate_limited"`, and `providerAudit.rateLimit` with `limitScope`,
`service`, `limit`, `windowSeconds`, and `retryAfterSeconds`. The
`request_limited` service event (`limitKind = "invocation_rate"`) carries the
same fields plus `principal` and `tokenId` when a broker token was used.
Admission `limitScope` is `principal` or `service`; the latter is the aggregate
cap and remains distinct from an upstream throttle's `upstream` scope. Retry
timing always uses the joint forecast, while queue counts remain personal.
Final audit records carry host-owned `providerAudit.admission` with `waited`,
`waitedMilliseconds` and `outcome` (`admitted`, `rejected` or `cancelled`). An
admitted outcome stays `admitted` if later identity, policy or provider work
fails. Ordinary completion and stream/Git lifecycle service events expose
`admissionWaited`, `admissionWaitedMilliseconds` and `admissionOutcome`.
Rate rejections additionally include configured wait, queue projection and the
limiting deadline/budget in `providerAudit.rateLimit`. Successful waiting produces
no rate-rejection record. Each request retains its original correlation
identifiers and terminal outcome ownership even if response delivery disappears.

### Per-principal overrides

With `identity.authority = "managed"`, global administrators manage
per-principal overrides stored in the managed store:

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/v1/admin/principals/{principal}/service-limits` | Effective limit for every configured service |
| `PUT` | `/v1/admin/principals/{principal}/service-limits/{service}` | Set the override: `{"requests":10,"windowSeconds":60}` |
| `DELETE` | `/v1/admin/principals/{principal}/service-limits/{service}` | Remove the override |

The `GET` result is an array ordered by service with one item per configured
service (provider services and gateway service names):

```json
[
  {"service": "gitlab_git", "requests": 100, "windowSeconds": 60, "source": "default"},
  {"service": "jira", "requests": 10, "windowSeconds": 60, "source": "principal"}
]
```

`source` is `principal` for a principal override, `service` for a configured or
managed imported service limit, and `default` for the configured global or
built-in default. `PUT` accepts exactly `{"requests":N,"windowSeconds":S}`, with
`requests` from 1 to 1,000,000 and `windowSeconds` from 1 to 86,400, and returns
the new effective item with `source: "principal"`. `DELETE` accepts no body,
removes the override if present, and returns the effective item with
`source: "service"` or `source: "default"`. It is idempotent. Changes apply to the
principal's next counted request and reforecast affected pending requests without
a reload, including other principals' queued requests when a shared cap applies.
A changed forecast can refuse a queued request with 429; deadlines never extend.
Overrides select only requests/window; the service/default `max_wait` applies
independently. Overrides apply to users,
service accounts, and system principals, active or disabled.

These routes use management envelopes and audit. `GET` permits an active human
administrator or auditor through an `admin` broker token or browser session.
`PUT` and `DELETE` require the `admin` role. Browser-session `PUT` and `DELETE`
require the CSRF header. Before changing the store, writes submit the target
`principal`, `service` and, for `PUT`, the new `requests` and `windowSeconds`.
`GET` needs no CSRF header. A successful `GET` is an
[unaudited read](#management-audit). Operations are
`admin.principals.service_limits.list`, `.set`, and `.clear`.

A malformed body, out-of-range values, a malformed service name, or a service
that is not configured returns 400 `input_invalid`; a missing principal returns
404 `principal_not_found`. Overrides for a service later removed from config
stay stored but dormant: they are not listed and cannot be changed until the
service is configured again, and are deleted with the principal. With
`identity.authority = "toml"` all three routes return 400 `input_invalid`;
TOML deployments set `[[limits.invocations.principal_overrides]]` instead.

Authentication operations, anonymous traffic, and invalid credentials or
sessions additionally use separate fixed-window abuse-protection budgets that
also reject with `rate_limited`, without retry guidance.
`concurrency_limited` means request capacity is full, including any waiting
requests. The rejected request was not queued or executed; existing calls remain
pending. It has no `Retry-After` because completion timing is unknown. Wait for
capacity without resubmitting pending calls. See [configuration](configuration.md#limits).

## HTTP status to CLI exit mapping

The broker's HTTP status drives the CLI exit code. The mapping is:

| HTTP status | CLI exit code |
| --- | --- |
| 200 | 0 |
| 400 | 3 |
| 401 | 6 |
| 403, 409, 413, 415 | 2 |
| 424, 502, 504 | 4 |
| 429 | 7 |
| 503 | 5 |
| any other status >= 500 | 5 |
| any other status >= 400 | 3 |
| anything else | 1 |

CLI-local failures map separately: input errors the CLI catches before any
broker call exit 3, and network, timeout, malformed-response, and format errors
exit 5. See [cli.md](cli.md) for the full CLI exit-code semantics.

## Health endpoints

`GET /v1/healthz` returns HTTP 200 with `{"status":"ok"}` unconditionally. It
requires no request-id and no authentication.

`GET /v1/readyz` returns HTTP 200 with `{"status":"ready"}` when the
process is ready for traffic. Otherwise it returns HTTP 503 with
`{"status":"not_ready","reason":"active runtime is not ready"}`.
Lightweight dependency results can be shared for one second. A managed
deployment also checks the current role and admission deadline on every
probe. Full integrity checks run independently. Reconfirming the same term
or publishing a catalog-only edit can reuse a valid scan of the same
settings and keys. A configuration reload verifies its new snapshot
before publication. See [managed Broker availability](availability.md#route-and-monitor-traffic).

These endpoints are mounted only on the public listener. The optional gateway
listener does not expose `/gateway-healthz` or `/gateway-readyz`; check gateway
reachability with TCP or edge-proxy probes while using `/v1/readyz` for runtime
readiness.

### Unavailable during a change of owner

A managed Broker can refuse a request before routing, authentication or
request-ID processing. The public HTTP service then returns HTTP 503
with `Cache-Control: no-store`, `Retry-After: 1` and the following transport
error. Wait at least one second before a retry and back off on repeated
refusals. The hint does not predict when another owner will be ready.

```json
{
  "decision": "error",
  "reasonCode": "managed_store_unavailable",
  "error": { "message": "Broker is not accepting new work." },
  "result": { "executionState": "not_dispatched", "retrySafe": true }
}
```

The Broker has not passed **this attempt** to a handler. Repeating it
cannot duplicate an effect from this attempt, even for a write.
`retrySafe: true` says nothing about previous attempts or separate
requests made by a proxy. Do not replay an operation with any unresolved
attempt. If the Broker has passed control to a handler and cannot deliver
its result, the transport error reports `result.executionState = "unknown"`
and `result.retrySafe = false`.
An authorized, finalized JSON invocation result can still reach the
caller after takeover. This exception excludes streams and actions that
export secrets. When a stream has started the connection can close
without a replacement HTTP response.

Broker can send this response before reading an upload. For an HTTP/1
request with an unread body, it sends `Connection: close` and closes
that connection. Open a new connection for subsequent requests. A proxy
can keep its own client connection open across this change. The header
governs connection reuse only. Check the outcome separately before
repeating an operation.

The application token, revocation and introspection endpoints keep their
protocol error `{"error":"temporarily_unavailable"}`. The HTTP MCP
transport returns 503 with a string `error` and top-level `executionState`
and `retrySafe` before any JSON-RPC response. The same distinction
between a refusal before routing and an interrupted attempt applies.
The Git gateway keeps a
plain-text 503 message with `executionState=not_dispatched` or
`executionState=unknown`. Health endpoints keep the responses above.

A proxy-generated 502, 503 or 504, an empty or HTML reply, and a lost
connection provide no evidence of non-dispatch. A proxy may have made a
separate upstream attempt. Check the original outcome before repeating
a write. The Broker never replays a request on another owner.

## Management disabled and not-configured outcomes

These outcomes apply to the self-service and admin-management endpoints:

- **Management disabled** (`management.enabled = false`): every management
  endpoint fails closed with HTTP 404 carrying `reasonCode = management_denied`.
  The 404 overrides `management_denied`'s normal 403 status because the handler
  hard-codes `NOT_FOUND` to keep the management surface invisible when disabled.
- **Unauthenticated**: HTTP 401 with `reasonCode = identity_required`.
- **Wrong token class for management**: an authenticated token of a class not
  accepted by the selected route returns HTTP 403 with
  `reasonCode = broker_token_class_denied`. For managed-token callers,
  global-admin routes require an `admin` token or admin browser session. Scoped
  policy routes also accept an ordinary `user_manage` token or browser session
  with current assigned scope. Explicitly enabled classless administration
  remains the separate configured recovery path described below.
- **Managed store not configured**. Store-backed management operations fail
  with HTTP 503 and `reasonCode = managed_store_unavailable`. If the failure
  occurs while verifying a token or cookie, see
  [identity availability](#broker-token-and-browser-session-availability).
  Config status and reload are the
  only admin routes that can be used without a managed store, and only by
  explicitly configured classless static TOML admin identities.

Cookie-authenticated browser sessions are accepted for read-only discovery,
personal management when self-service is enabled, and administrative routes
authorized by the current account role. Administrators may change broker state,
auditors may read metadata and safe previews, and directly assigned service
policy managers may read and change policy for their services. Cookie-authenticated
management requests other than `GET` must include the configured CSRF header
returned by `/v1/auth/session` or `/v1/auth/local/login`: every state change, and
also the read-only `POST` previews, grant validation, credential verification and
secret reveal. Management `GET` reads need no CSRF header. Missing or mismatched
values return HTTP 403 with `reasonCode = csrf_invalid`. A request is a browser
session only when the sign-in cookie authenticated it; an issued `user_manage`
token is never one, whatever its identity source. Sessions with
`passwordChangeRequired = true` return HTTP 403 with
`reasonCode = password_change_required` for discovery and management routes
until `/v1/auth/local/password/change` succeeds.

## Admin config reload and status

`GET /v1/admin/config/status` and `POST /v1/admin/config/reload` use
`ManagementEnvelope`. A valid request-id is required before the management
context is built; missing or malformed request IDs therefore still use the
generic `ResponseEnvelope` shape like other management routes.

`POST /v1/admin/config/reload` requires an empty body. Non-empty bodies return
HTTP 400 with `reasonCode = body_malformed` and do not record a reload attempt.

A successful reload returns HTTP 200 with `operation = "config.reload"` and
`result` containing:

```text
nodeId, audit, previousGeneration, generation, policyGeneration, previousConfigHash,
configHash, loadedAt, identityAuthority, policyAuthority, bodyHardCapBytes,
reloadTimeoutMs, shutdownTimeoutMs, applicationTokens, lastReloadAttempt
```

`applicationTokens` reports the [application tokens](applications.md#registering-an-application)
the new configuration ended once it was active: `{"status": "reconciled",
"applications": [{applicationId, reason, revokedTokens}]}`, with an empty list
when nothing changed, or `{"status": "failed"}` when that step could not
complete. A failure does not reject the reload: the configuration is active,
`lastReloadAttempt.message` says so, and the next reload or restart runs the
step again.

Failed reload admission returns the mapped HTTP status and `reasonCode` in the
management envelope. Candidate config parse and validation failures return
`config_parse_failed` or `config_validation_failed`. Candidate state-lock,
runtime-admission and timeout failures return `config_admission_failed`.
A new audit destination must pass admission checks. Failure to deliver a
reload event never changes the response or reverses publication.

`GET /v1/admin/config/status` (after authentication) returns HTTP 200 with
`operation = "config.status"` and `result` containing:

```text
nodeId, audit, ownership, managedStorage, generation, policyGeneration, configHash,
loadedAt, identityAuthority, policyAuthority, microsoftDirectory, microsoftEnrollment,
bodyHardCapBytes, reloadTimeoutMs, shutdownTimeoutMs, lastReloadAttempt
```

`nodeId` is the broker's effective node ID. On a status read, `ownership`
reports the [serving lease and approved revisions](postgresql-commands.md#readiness-and-recovery)
or `null` for a static deployment. Delivery health is independent of ownership.

`managedStorage` is `null` without a managed store. Otherwise it describes
the serving Broker at sample time. Only the status GET returns this field.

| Field in `result.managedStorage` | Meaning |
| --- | --- |
| `sampledAt` | RFC 3339 time of the local sample. Ages below are in milliseconds at sampling. |
| `requestSnapshot.state` | `absent`, `present` or `expired`. A present view can still require live lookups for individual entries. |
| `requestSnapshot.fullReadAgeMs`, `requestSnapshot.dirtyKeys` | Age since the full read began and count of keys set aside for live lookups. Both are `null` without a view. |
| `requestSnapshot.reloadFailed` | Failed snapshot loads in this ownership term. Excludes cancellations and failed polls. |
| `requestSnapshot.pollIntervalMs`, `requestSnapshot.refreshIntervalMs`, `requestSnapshot.maxAgeMs` | Effective [snapshot timings](configuration.md#request-snapshot-checks), before staggering. |
| `dataPool` | Approximate counts for this Broker’s ordinary data pool. `size` counts allocated connections, `maxSize` is the limit, `available` estimates idle connections and `waiting` estimates callers awaiting connections. Excludes dedicated pools and audit connections. |
| `policyConfirmation` | `null` with TOML policy. Otherwise `available` says whether the confirmation check permits new managed-policy decisions. `state` is `pending` before confirmation, `confirmed`, `delayed` when a check is overdue or versions need rechecking, or `expired` at the configured limit. `ageMs` measures time since the last matching check began, or `null` without current evidence. `maxAgeMs` is `null` when the [policy limit](availability.md#policy-confirmation) is omitted. |

Sampling adds no database calls. The status request still checks ownership
and can return HTTP 503 `managed_store_unavailable` during an outage.

`audit` describes the active
generation's destination (the new generation after a successful reload).
It is `null` when disabled. Each destination reports `type` (`jsonl`,
`sqlite` or `postgresql`) and a `delivery` object. Paths, connection settings
and credentials are omitted. SQLite also reports `maintenanceFailure`,
the most recent optional maintenance failure as `{slice, errorCode, at}`
until that slice next succeeds, or `null`.

| Field in `result.audit.delivery` | Meaning |
| --- | --- |
| `healthy` | Boolean indicating current writer health, independent of readiness and earlier losses |
| `pending`, `pendingBytes` | Outstanding records and bytes charged against the delivery budget |
| `oldestPendingMs` | Age of the oldest pending record in milliseconds, or `null` with no backlog |
| `lastSuccessAt` | RFC 3339 time of the most recent successful write, or `null` before the first |
| `retries` | Retried records |
| `dropped` | Known losses |
| `uncertain` | Records with an unknown write outcome, separate from known drops |
| `droppedPrivileged`, `droppedRefusals`, `droppedCompletions` | Known drops in those classes |
| `droppedOverload`, `droppedOversize` | Drops due to capacity or size limits, which can overlap the class counts |

Counters describe the writer's lifetime. They can reset when the writer
is replaced or the process restarts. Recovery can produce a global
`service = "broker"`, `action = "audit.gap"` event with `decision = "error"`
and `providerAudit.dropped` and `providerAudit.uncertain` counts. Only global
administrators and auditors can query these summaries.

`microsoftEnrollment` is `{"available":true,"tenantId":"<tenant-UUID>"}` when
managed identity and reconciled Microsoft provider state permit administrative
preparation, including while sign-in is paused. Otherwise it is
`{"available":false,"tenantId":null}`. This administrative metadata is separate
from anonymous/session login availability. If its advisory provider-state read
fails, config status still returns the active snapshot's status with
`microsoftEnrollment` set to `{"available":false,"tenantId":null}`.

Successful HTTP reload requests submit `providerAudit.admin` audit records. A
successful config status request is an [unaudited read](#management-audit).
The config path and the audit path are intentionally omitted from both
responses.

## Local action output versus HTTP downloads

The runtime action catalog includes required boolean `readOnly`, explicitly set
by each backend; OpenAPI operations and generated send-schema variants expose
`x-agent-access-read-only`. This flag classifies upstream effects, independently
of response destinations. It also limits
[read-only identity paths](managed-identity.md#read-only-paths) to actions with
`readOnly: true`, without changing grant selection. Local CLI and stdio MCP can
save JSON and multipart-upload responses, including mutations. The send schema permits `output` and
`metadataOutput` on these actions and dedicated raw downloads; these fields are
client instructions, not broker invoke fields.

Direct HTTP action responses remain ordinary JSON envelopes, and clients can save
them locally. The broker accepts no `outputPath` or server filesystem destination;
HTTP MCP likewise rejects local paths. Saving JSON keeps its existing bounds and
pagination. It does not invoke a dedicated download action or enable raw stream
negotiation on an ordinary read.

## Raw download negotiation

Supported download actions can be returned as a raw byte stream instead of a
JSON envelope. Raw mode is negotiated through the `Accept` header.

```mermaid
flowchart TD
    Req(["POST /v1/invoke/{service}/{action}"]) --> Raw{"Accept has application/octet-stream\nwith q absent or q>0.0?"}
    Raw -->|raw requested, action is NOT a supported raw download| E1[input_invalid 400]
    Raw -->|raw requested, multipart body| E2[body_format_unsupported 415]
    Raw -->|NOT requested, action is a supported raw download| E3[body_format_unsupported 415]
    Raw -->|requested + download action + JSON body| Exec[invoke_required_stream]
    Exec --> Status{"Resulting status >= 400?"}
    Status -->|Yes| JSON[Fall back to JSON ResponseEnvelope]
    Status -->|No| Stream{Stream present?}
    Stream -->|No| P502[upstream_protocol_failed 502]
    Stream -->|Yes| OK["200: Content-Type from stream\nX-Agent-Access-Result-Metadata = base64(ResponseEnvelope)\nbody = raw download bytes"]
```

*The `Accept`-based raw-download negotiation, its three negotiation-error
branches, and the fallback to a JSON envelope when the broker would otherwise
return >= 400 or has no stream.*

### Requesting raw mode

Send:

```text
Accept: application/octet-stream
```

The broker scans every `Accept` value (each split on commas) and enables raw
mode when an entry case-insensitively equals `application/octet-stream` and
either carries no `q` parameter or has a `q` that parses as greater than 0.0.

Raw mode follows the catalog action's raw-download I/O declaration. Supported
actions include accepted command actions declaring `download: true`, plus:

- `service = "jira", action = "attachment.download"`
- `service = "confluence", action = "attachment.download"`
- `service = "confluence", action = "blog.attachment.download"`
- `service = "confluence", action = "page.draft.attachment.download"`
- `service = "confluence", action = "blog.draft.attachment.download"`
- `service = "gitlab", action = "file.raw.download"`
- `service = "gitlab", action = "merge_request.diff.raw.download"`
- `service = "gitlab", action = "job.trace.download"`
- `service = "cloudbees_ci", action = "build.artifact.download"`
- `service = "cloudbees_ci", action = "build.log.download"`
- `service = "cloudbees_ci", action = "build.tests.download"`

### Negotiation errors

| Condition | Reason code | HTTP status |
| --- | --- | --- |
| Raw requested on a non-download action | `input_invalid` | 400 |
| A download action without the `Accept` header | `body_format_unsupported` | 415 |
| A download action sent with a multipart body | `body_format_unsupported` | 415 |

There is no 406 / Not Acceptable code; download-negotiation failures reuse the
existing reason codes above.

### Raw success response

On success the broker:

- sets `Content-Type` from the stream (falling back to
  `application/octet-stream`),
- sets `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`,
- sets `X-Agent-Access-Result-Metadata` to the base64-encoded JSON of the
  `ResponseEnvelope` (so the metadata that would have been the body is still
  available), and
- streams the raw download bytes as the response body.

Catalog-marked sensitive downloads also carry `Cache-Control: no-store`.
The download disposition and `nosniff` headers apply to every raw download,
including native providers and command imports. The disposition has no filename;
filenames remain in result metadata. These headers request download delivery and
prevent browser MIME sniffing without changing the stream's declared type.
The encoded metadata header is limited to 16,384 bytes for every raw download,
including native providers. Bounded serialization accepts at most 12,288 bytes
of envelope JSON. Oversized or invalid header construction returns a normal JSON
`operation_failed` response instead of an empty header or file. Validated explicit
write outcomes are preserved. The unused stream records a canceled terminal
audit after its started record; this transport refusal is not a command contract
violation. A static `raw_download_metadata_refused` warning identifies the request,
service/action, refusal category, cap and encoded length or a labeled lower
bound without recording metadata contents.

Command download metadata includes root `filename`, `contentType`, computed
`size` and `sha256`, and bounded command metadata under `upstreamCommand`.
The command's base64 payload never appears in the HTTP metadata or receipt.
An explicit command error uses the ordinary JSON error envelope and status.

If the broker would otherwise produce a status >= 400, it falls back to the JSON
envelope instead of a raw stream. A response that should carry a stream but has
none returns `upstream_protocol_failed` (HTTP 502).

A stream that fails after the 200 response started, including one stopped at
`limits.max_download_bytes`, ends without completing its body: the transfer is
aborted before the body's end. Treat such a body as a failed download, never as
a complete file; the CLI and stdio MCP report it as failed and leave an existing
destination unchanged. The failure's reason is in the stream's terminal audit
record.

## Deliberately issued GitLab credentials

GitLab token create/rotate actions return the newly issued secret at
`/result/issuedToken`; the selected upstream execution credential stays private.
The catalog marks this as `sensitiveOutputPointers`, and OpenAPI operations and
JSON send variants expose `x-agent-access-sensitive-output-pointers`. The
pointers address the response envelope, not request inputs. Secret-bearing HTTP
responses use `Cache-Control: no-store`. See [GitLab bot provisioning](gitlab-bot-provisioning.md)
for exact actions, grant boundaries, reconciliation, and downstream use.

## Administrator identity access and bindings

Metadata reads permit administrators and auditors with an `admin` Broker token
or browser session, and need no CSRF header. Mutations and secret reveal require
the administrator role, with CSRF for cookie-authenticated requests. Trusted
username and fingerprint identities never authorize management. Responses use the management envelope and
`Cache-Control: no-store`. Mutations submit a preflight and a separate
outcome. Identity-token reveal follows the [plaintext reveal rules](#management-audit).
Successful metadata reads are [unaudited reads](#management-audit).

| Method | Suffix under `/v1/admin/principals/{principal}` | Body / result |
| --- | --- | --- |
| GET | `/identity-access` | Current gate |
| PATCH | `/identity-access` | `{"paused":true,"expectedVersion":3}`; current gate |
| GET | `/identity-bindings` | `{bindings, configuredNamespaces}` |
| POST | `/identity-bindings` | `{"namespace":"managed_workspace","username":"alice","readOnly":true}`; created enabled binding at version 1 |
| PATCH | `/identity-bindings/{bindingId}` | `{"enabled":false,"readOnly":true,"expectedVersion":1}`; current binding |
| DELETE | `/identity-bindings/{bindingId}?expectedVersion=2` | Version-checked removal |

Gate metadata is `{principalId, incarnation, paused, version, updatedAt, updatedBy}`.
Binding metadata is `{bindingId, principalId, namespace, username, enabled, readOnly,
version, createdAt, createdBy, updatedAt, updatedBy, namespaceAvailable}`. Binding
IDs are server-assigned and immutable. Namespace and username cannot be edited:
delete and create to reassign or rename. Disabled bindings reserve the pair.
Targets must be humans, and nested operations validate principal ownership of the
binding.

Creation accepts optional `readOnly`, default `false`. The binding PATCH takes
optional `enabled` and `readOnly` with the required `expectedVersion`; at least one
setting is required and unknown fields are rejected. A change to either setting
advances the version once and ends the binding's MCP sessions; a PATCH that
changes nothing returns the binding unchanged at the same version and still
submits a success audit record whose `before` equals `after`. Success audit
targets are `{principal, bindingId, namespace, before, after}`, where `before` and
`after` are `{enabled, readOnly, version}` read inside the transaction (`before`
is null on creation and `after` is null on deletion).

`configuredNamespaces` entries contain `{namespace, credentialTransports}`, with
transport values `authorization_user` or `caller_authorization`; no caller secrets
or private security bindings are exposed. Creation requires a currently configured
namespace. Existing records survive namespace removal with
`namespaceAvailable: false`. Duplicate namespace/name and stale-version mutations
return 409 `identity_binding_conflict` and `identity_version_conflict` respectively.
Invalid fields return 400; unknown bindings return 404 `identity_binding_not_found`
and unknown principals retain their normal not-found response. Users cannot
self-enroll.

Identity-access pause blocks both trusted usernames and fingerprints. It preserves
browser login, separately issued Broker tokens and inventory. Every actual
pause/resume or principal status transition advances the gate version; a new
human with a reused principal ID gets a new incarnation. Changes affect final
invocation admission, not cancellation of already admitted work.

## Application access

Installed applications and registered confidential clients obtain Broker
tokens for a person who approves them.
Confidential clients can also obtain access keys. Five routes serve the OAuth
2.0 protocol. The consent and access routes use management envelopes.
See [application access](applications.md).

### Authorization server

| Method | Route | Purpose |
| --- | --- | --- |
| GET | `/.well-known/oauth-authorization-server` | Unauthenticated RFC 8414 metadata with `Cache-Control: no-store`. Returns 404 if no application is registered and unlisted applications are disabled. |
| GET | `/v1/applications/authorize` | Browser authorization request. Returns 303 to `/ui/authorize/{requestId}`, 303 to an accepted return URI with `error` and `iss`, or an HTML error page. |
| POST | `/v1/applications/token` | `authorization_code` exchange and `refresh_token` renewal for both client types |
| POST | `/v1/applications/revoke` | RFC 7009 revocation for both client types |
| POST | `/v1/applications/introspect` | RFC 7662 status for the confidential client's own tokens |

The OAuth routes, like the sign-in routes, are outside the catalog and
OpenAPI projection. The token, revocation and introspection routes take
a form body and answer RFC 6749 JSON errors for every refusal, including
transport admission and rate limits. Confidential clients authenticate
with HTTP Basic. To exchange a code, renew or revoke, an installed
application sends its `client_id` in the form and omits the
`Authorization` header. Any `Authorization` header on the token or
revocation endpoint selects confidential authentication. All three routes
count as authentication requests at admission, with the 16 KiB body cap
and the source budget of the sign-in routes, whatever Broker token or
browser session the request also carries. A refusal that would otherwise
be a Broker envelope is replaced by `invalid_request`,
`temporarily_unavailable` (for 429 and 503, keeping `Retry-After`) or
`server_error`. A handled key mint at its per-access cap retains its explicit
429 `token_limit` response. Parameters, statuses and error codes are in
[the wire contract](applications.md#wire-contract).

Authorization server metadata always advertises
`authorization_response_iss_parameter_supported: true` when served. The
`issuer` matches the authorization return's `iss` and the issuer in the
protected resource documents. The token and revocation authentication
method lists include `none` when an installed application is listed or
unlisted applications are enabled.
`client_id_metadata_document_supported: true` is present when a
registration has `client_id_url` or unlisted applications are enabled.
It advertises client-address support. The Broker makes no request to that
address. Introspection advertises
`client_secret_basic`. See the [metadata fields](applications.md#metadata).

Metadata advertises `access_key_resource` and
`access_key_broker_tools_resource`. A confidential refresh with either URI
returns only `{access_token, token_type, expires_in}`. Omitting `resource`
returns a Broker token. An installed application's code exchange and
renewal accept an optional MCP `resource` and any `scope` within the
parameter limit. Both return `scope: "broker"` with the Broker token and
refresh token. Confidential code exchanges refuse `resource`. See
[MCP resource rules](applications.md#mcp-resource).

Unlisted applications use the shared application `~unlisted`. The exact
client ID used for authorization must match in exchange, refresh and both
revocation forms. An unlisted application can return only to a local HTTP
address. A public registration without `redirect_uris` also accepts any
local address. An HTTPS return must be registered. For an authorization
refusal with reason `client_unknown`, the error page and audit record include
the submitted ID only if it is a valid client address. See
[client resolution and local returns](applications.md#unlisted-applications).

An installed application's successful renewal with its current refresh
token retires that token and returns a new one. For 60 seconds the immediately
previous token can recover the same current refresh token in another mint.
An older token retired inside that window returns `invalid_grant` without
ending its grant. Any other token with the handle of a live grant of that
client returns `invalid_grant` and ends the grant with its Broker tokens.
Exchange and renewal submit an attempt before store work. A committed
rotation returns the token independently of audit delivery. If a response
is lost, use the original retry window. See
[rotation and retries](applications.md#rotation-and-retries).

Revocation accepts a form `token`. A confidential client may revoke its
Broker tokens, keys and refresh tokens. An installed application may end
a Broker token minted by its own grant, or end a grant and its Broker
tokens with any refresh token carrying its handle. The installed client
keeps its other grants and outstanding codes, and the person's access
settings stay in place. Successful requests return 200 with `{}` for
known and unknown tokens.
See [revocation](applications.md#revocation).

Introspection accepts `token`, ignores `token_type_hint`, and returns
`{active:false}` or `{active:true, exp, token_use}` with `token_use` equal to
`access_key` or `broker`, never usage writes or principal details. Responses
are at most 1 KiB and `Cache-Control: no-store`; unknown, refresh and
other-client tokens are inactive. See [token status](applications.md#token-status)
for its active checks and unavailable outcomes.

### Personal routes

The routes are available independently of self-service. A browser session or
`user_manage` token can list or remove an entire application access. Consent
and single-sign-in removal require a signed-in browser session. The catalog
lists the routes with `account_management` access while at least one
application is registered or unlisted applications are enabled.
Cookie-authenticated writes need the CSRF header.
Responses use the management envelope.

| Method | Route | Operation | Body / result |
| --- | --- | --- | --- |
| GET | `/v1/applications/authorizations/{requestId}` | `applications.authorizations.inspect` | `{applicationId, applicationName, connect, readOnly, accessKeyTypes, canConnect, denialReason, expiresAt}`, plus return fields for installed applications |
| POST | `/v1/applications/authorizations/{requestId}/decision` | `applications.authorizations.decide` | `{"decision":"approve","principalId":"alice"}` or `{"decision":"cancel","principalId":"alice"}`; `{decision, redirectTo}` |
| GET | `/v1/applications/access` | `applications.access.list` | `{access: [...]}`, connected applications only |
| DELETE | `/v1/applications/access/{accessId}` | `applications.access.remove` | `{removed: true}` |
| DELETE | `/v1/applications/access/{accessId}/grants/{grantId}` | `applications.grants.remove` | `{removed: true}` |

`accessKeyTypes` is the current registered list of `{id, displayName}` in
configured order, including types for which the person is ineligible.
Approval is independent of key standing and eligibility. For an installed
application the read also returns `clientType: "public"`,
`returnTo: {kind, host}` and `clientId` when the application uses a client
address. `kind` is `local` for a local HTTP return or `address` for an HTTPS
return. The host is the one in the accepted return address. For an unlisted
client, `applicationId` is `~unlisted`, `applicationName` is
`Unlisted applications`, and `clientId` is always present. It is a string
containing the exact typed ID or client address. `returnTo.kind` is `local`.

The two authorization routes additionally require a signed-in browser session
and answer 403 `management_denied` to any bearer token. An unknown, used or
expired request answers 404 `application_authorization_invalid`. The same
response applies when the stored client no longer resolves to the same
application and type, or the current return-address rules reject its URI.
Both approval and cancellation enforce those checks. A refused
approval answers 403 `application_access_denied` with
`details.denialReason` (`connecting_disabled`, `access_disabled`, `not_human` or
`account_disabled`) and leaves the request pending. The decision's required
`principalId` is the account the page showed the request to, the `principal`
of the read's envelope; a decision sent by another account's session answers
409 `version_conflict` and changes nothing. The decision's audit target uses
`{principal, applicationId, decision, accessId}` and includes `clientId`
for the shared application or a registered client address. An approval issues the code.
The exchange replaces every prior grant on the access for a confidential
client and adds a grant for an installed application. Any return sent to
the client includes the authorization server's issuer as `iss`.

### Administration

Administrators and auditors read; administrators change. The rules of the
[identity-binding routes](#administrator-identity-access-and-bindings) apply:
management envelope, `Cache-Control: no-store`, CSRF for cookie-authenticated
writes, audit preflight and completion, and unaudited successful reads.

| Method | Suffix under `/v1/admin/principals/{principal}` | Body / result |
| --- | --- | --- |
| GET | `/application-access` | `{access: [...]}` |
| PATCH | `/application-access/{accessId}` | `{"enabled":false,"readOnly":true,"expectedVersion":1}`; current access |
| DELETE | `/application-access/{accessId}?expectedVersion=2` | Version-checked removal; `{removed: true}` |
| DELETE | `/application-access/{accessId}/grants/{grantId}` | `{removed: true}` |

An access is `{accessId, principalId, applicationId, applicationName,
applicationAvailable, clientType, grants, connect, enabled, readOnly, effectiveReadOnly, version,
connected, createdAt, connectedAt, updatedAt, updatedBy, lastUsedAt,
liveTokenCount}`. A removed registration has null `applicationName` and
`connect` and `applicationAvailable: false`. `clientType` is the
registration's `public` or `confidential` type. For an unavailable registered
application it comes from the listed grants when they all agree, and is
null when the grants cannot determine the type. The shared application has
`applicationName: "Unlisted applications"`, `applicationAvailable: true`
and `clientType: "public"` even when switched off, with `connect: "none"`
while off. The shared sign-ins
have no idle lifetime while off, so they stay listed with their last-use
times. Re-enabling applies the configured idle lifetime to those times.

Personal and administrative lists use the same `grants` shape.

| Grant field | Meaning |
| --- | --- |
| `grantId` | UUID for this sign-in. |
| `clientId` | Exact typed ID or client address for an unlisted sign-in, or the registered client address for a listed sign-in that used one. |
| `resource` | Optional MCP address named at authorization, with its query removed. |
| `createdAt`, `lastUsedAt` | Creation and last successful exchange or renewal times. |
| `refreshIdleDeadline` | UTC renewal deadline under the current idle limit, or null when no active renewal limit applies. |
| `lapsed` | True when the sign-in can no longer renew due to the idle limit. Installed clients lapse after the deadline and confidential clients lapse at it. |
| `liveTokenCount` | Unexpired, unrevoked Broker tokens and application keys minted by this grant. |

An exchanged confidential access lists its grant using the same shape,
even after lapse. A lapsed installed sign-in with no live Broker tokens is omitted.

`effectiveReadOnly` is true when the application's level is `read_only` or the
access is read-only. `connected` is true while a grant counts for the access.
An installed application's grant lapses after the current `refresh_idle_ttl`
and still counts while any of its Broker tokens are live.
Once all those tokens end, the lapsed grant ceases to count and retention
removes it. Retention preserves an access while a code awaits exchange, a
live credential remains or an administrator's restriction applies. An
installed application's access holds up to 64 grants and its next exchange
at the limit ends the least recently used grant with its tokens. Each grant
holds up to 16 live Broker tokens and a further mint ends its oldest live
token. See [limits and retention](applications.md#limits-and-retention).

`connectedAt` is the time of the latest successful exchange.
`liveTokenCount` counts the unexpired, unrevoked Broker tokens and application
keys minted through the access. The individual token and key lists omit these
credentials. The reconciliation result and credential-ending audit records
include both kinds in `revokedTokens`.

The PATCH takes optional `enabled` and `readOnly` with the required
`expectedVersion`; at least one setting is required and unknown fields are
rejected. A change advances the version once and ends the access's live Broker
tokens. It ends keys only when it disables the access;
a PATCH that changes nothing returns the access unchanged at the same version.
A stale version answers 409 `version_conflict`; an unknown access, or one owned
by another principal, answers 404 `application_access_not_found`. Success audit
targets are `{principal, accessId, applicationId, before, after}` with
`{enabled, readOnly, version}` read inside the transaction (`after` is null on
removal). `connected` is false for a first approval whose code has not been
redeemed and after a disconnect.

Personal removal applies to connected access without a version check. Other
access IDs return 404 `application_access_not_found`. Removal ends all grants
and live credentials, including grants omitted from the list. A restricted access stays in the administrator's
list with `connected: false` and keeps its ID, settings and version for the
next approval. Unrestricted access is deleted. Confidential refresh-token
revocation ends its grant and that grant's Broker tokens and keys. If it was
the last grant, the access disconnects under the same retention rules.
`version` advances only for Enabled and Read-only changes, never for
connecting or disconnecting. The
personal removal's audit target carries `after: null` when the access was
deleted and its kept settings otherwise.

### Remove one sign-in

Both grant-removal routes are included in the runtime catalog, OpenAPI and
send schema while an application is registered or unlisted applications are
enabled. The
personal route is browser-only with CSRF and may remove only the signed-in
person's own sign-ins. An authenticated `user_manage` bearer alone is
refused with 403 `management_denied` on that route. The administrative
route requires administrator write access. Auditors can list sign-ins.
Neither removal takes an `expectedVersion`.
Use canonical lowercase UUIDs for `accessId` and `grantId`. An invalid ID
returns 400 `input_invalid` without echoing the value. An unknown access, a
grant absent from the list, or a grant belonging to a different person or
access returns 404 `application_access_not_found`.

Removal ends the grant's refresh token, Broker tokens and application keys
in one transaction. Removing the last listed grant disconnects the access,
cancels outstanding codes and deletes any remaining lapsed grants. A
restricted access retains its ID, settings and version. An unrestricted
access is deleted. Successful calls return
`{removed: true}` in the management envelope.

Audit preflight and completion use `applications.grants.remove` or
`admin.principals.application_access.grants.delete`, with the signed-in
person or administrator as actor. Personal preflight and refusal targets
carry the validated `accessId` and `grantId`. Administrative targets also
carry the checked path `principal`. Completion records the store-resolved
`principal` and `applicationId`, the access and grant IDs, `revokedTokens`,
`connected`, `accessRemoved` and the removed grant's `clientId` when
present. Unlisted grants always have a `clientId`.

## Access key resolution

An [access key](configuration.md#access-key-types) is presented as a credential
to a resolving service, never as a Broker credential. That service asks the Broker whose key it is:

```
POST /v1/access-keys/resolve
X-Agent-Access-Caller-Authorization: Bearer <caller secret>
Content-Type: application/json

{"key":"aab_ak_..."}
```

The caller is a [trusted caller](trusted-callers.md#access-key-resolution) with
`allow_access_key_resolution = true`, presenting its `caller_authorization`
credential. The request names nobody else: every header under which the
configuration accepts or asserts an identity is refused with 400. Those are
the header of each configured [identity source](configuration.md#identity),
`Authorization`, `Cookie`, `X-AW-Identity-Token-SHA256`,
`X-Agent-Access-User` and `X-Agent-Access-Context`. The body is at most 4,096
bytes, a JSON object with exactly one request member, given once: `key`, whose
value is `aab_ak_` followed by 43 characters of `[A-Za-z0-9_-]`, or the
[`identityTokenFingerprint` form](#identity-token-resolution) below. Both or
neither member, duplicate members, unknown members and non-object roots are
refused with 400. `X-Agent-Access-Request-Id`
is optional; when present it is one valid request ID. The route is not in the
runtime catalog, OpenAPI projection or generic send schema.

The [resolution conformance examples](../tests/fixtures/access-key-resolution/)
cover access keys and identity-token fingerprints. A resolving service can run
its parser against the answer fixtures using
[`index.json`](../tests/fixtures/access-key-resolution/index.json), which lists
valid requests and requests expected to return 400, the endpoint's inactive
answer forms, and expected caller outcomes for the answer fixtures.

An active key answers 200 with its facts, at most 64 KiB:

```json
{"active":true,
 "subject":{"kind":"user","id":"alice"},
 "usernameIncarnation":"7b0c2f...",
 "groups":["platform"],
 "types":[{"name":"inference","validUntil":"2026-11-27T02:00:00Z"}],
 "origin":"portal",
 "application":null,
 "keyId":"ak_...",
 "expiresAt":"2026-11-27T02:00:00Z"}
```

| Member | Meaning |
| --- | --- |
| `subject.kind`, `subject.id` | `user` with the person's username, or `service_account` with the account's principal ID. |
| `usernameIncarnation` | 1 to 64 characters of letters, digits, `_` and `-`; a new value whenever the subject's name is allocated again. |
| `groups` | Up to 256 distinct active groups the subject holds, each ID at most 128 bytes. Local memberships count in both switch states. With directory integration on, Microsoft-linked memberships also count and appear in this list. |
| `types` | 1 to 16 entries the key may currently use, each exactly `{name, validUntil}`. `name` is the access key type ID, distinct within the list. `validUntil` is the earlier of the key's expiry and its mint time plus the type's current maximum, as an RFC 3339 UTC string; it is null only when the key has no expiry and that maximum is unlimited. A finite `expiresAt` requires every `validUntil` to be finite and no later. The answer carries no contexts: the resolving service decides where a type works. |
| `origin` | `portal`, `administrator` or `application`: how the key was issued. |
| `application` | The registration ID for an application key; `null` for other origins. |
| `keyId` | `ak_` followed by 1 to 60 letters, digits, `_` or `-`; newly issued IDs use 32 hexadecimal characters. |
| `expiresAt` | Always present: an RFC 3339 UTC string, or null when the key has no expiry. |

A key with `expiresAt: null` can still have a finite `validUntil` for a type,
for example after that type's configuration removes its `never` option.
Both members are present even when their value is null.

A well-formed key that is not stored answers exactly `200 {"active":false}`.
The core resolver uses that same bare form for malformed values; this HTTP
endpoint rejects malformed key strings with 400 before resolution, as it does
the other malformed requests described above.

A stored key that is not active answers 200 with exactly these members:

```json
{"active":false,
 "keyId":"ak_0123456789abcdef0123456789abcdef",
 "owner":{"kind":"user","id":"alice"},
 "reason":"revoked"}
```

`keyId` has the same form as in an active answer. `owner` is the owner's
**current usable** username (`kind: "user"`) or service-account ID
(`kind: "service_account"`), or JSON null if the owner has no usable name.
A missing, reserved or unconfirmed username yields null. A renamed owner is
reported under the new name, not the name held when the key was issued. A
usable name is still reported when the key is revoked or expired, the account
is disabled, or identity access is paused or missing.

`reason` is one of:

| Reason | Meaning |
| --- | --- |
| `revoked` | The key was revoked, or its linked application access is absent, disabled or disconnected. |
| `expired` | The key has a finite expiry, and it has passed. |
| `principal_disabled` | The owner is not an enabled account. |
| `identity_access_paused` | The person's identity access is paused. |
| `identity_access_missing` | The person's identity-access record is missing. |
| `no_account_username` | The owner has no username. |
| `account_username_awaiting_confirmation` | The username needs administrator confirmation. |
| `account_username_reserved` | The current configuration reserves the username. |
| `username_incarnation_changed` | The name was changed or allocated again after the key was issued. |
| `group_limit_exceeded` | The owner holds more than 256 distinct active groups counted for keys. Local memberships count in both switch states and Microsoft-linked memberships count while directory integration is on. |
| `no_access_key_type` | No carried type remains configured, within its lifetime and allowed by the owner's [access key types](roles.md#access-key-types), or the application's registration is absent or does not allow connecting. |

These informational members identify the inactive key for the trusted resolving
service's logs. They grant no authority. Unknown and malformed values never
include a key ID, owner or reason in their core inactive form.

Resolution identifies a key; it decides nothing about a request. The route
writes no audit records for any outcome, including inactive answers, caller
and input refusals, limits and failed lookups. An unavailable audit store does
not change an answer. The resolving service logs every decision and refusal
itself. Ordinary operational logging remains; an active answer records the
key's last use at most once every five minutes. Issue, revoke, settings and
username changes retain their existing audits.

| Status | Reason codes | When |
| --- | --- | --- |
| 400 | `body_malformed`, `input_invalid`, `request_id_invalid`, `identity_assertion_invalid` | A body that is not the object above, larger than 4,096 bytes or not received in time; a value that is not an access key; a refused header; a request ID that is not one valid value |
| 401 | `caller_authentication_required`, `caller_authentication_invalid` | No caller credential, or one that is not a configured `caller_authorization` credential |
| 403 | `broker_caller_access_key_resolution_denied`, `broker_caller_identity_token_resolution_denied` | The caller lacks the capability for the request form it sent |
| 429 | `concurrency_limited`, `rate_limited` | The route's pool is full or the caller holds its share of it, or the rate that counts this request is spent |
| 503 | `managed_store_unavailable`, `encryption_key_missing`, `broker_access_key_answer_too_large` | The Broker cannot answer |

Errors use the Broker response envelope with `service: "broker"` and
`action: "access_keys.resolve"`, `caller.authenticate` for a refused caller,
or `request.admit` for a 429.
A caller treats every answer other than 200 as "unavailable", never as
inactive. Every response carries `Cache-Control: no-store`.

Admission is the route's own, for every request to it. The caller's
credential is checked before any of the body is read. No request to the
route, refused or not, spends the per-source or per-principal
authentication budgets, takes shared, anonymous-body or per-principal
concurrency, or waits for a Microsoft membership renewal. Only `POST` is a
resolution: any other method on the path answers a bare 405 with
`Allow: POST` before anything is checked, taken or recorded, whatever the
request carries.

Every request runs in a pool of
`limits.max_concurrent_access_key_resolutions`, taken as soon as the
credential has been checked and before anything is read or judged. The
lookup of a request whose client has gone keeps its slot until it returns.
The body must arrive within the smaller of `limits.request_body_timeout_ms`
and 5 seconds of the start of its read.

**No caller holds the whole pool.** One caller entry holds at most
`limits.max_concurrent_access_key_resolutions_per_caller` of the pool's
slots at once, from the credential check until its request, or the lookup
of a request that has gone, has finished. A peer address that presents no
configured caller's credential has the same share. A request beyond its
share answers 429 `concurrency_limited` at once, its body unread. A caller
that stalls its request bodies therefore keeps its share for the body
deadline and no more, and the rest of the pool serves the other callers.

**A lookup for a stored key is bounded by the pool alone.** Whatever the
key's state (active, revoked, expired, an owner that is disabled or has no
usable name), no rate ever refuses it, so a resolving service's rechecks of
the keys it has admitted cannot fail on rate, in any window and however many
services share one caller entry.

**The rate counts what the Broker cannot tie to a stored key.** Each caller
entry has `limits.access_key_resolutions_per_caller_per_minute` such requests
a minute, in a fixed window of this route:

- a well-formed key that no store holds;
- a malformed request: a refused header, an invalid request ID, a body that
  is not the object above, too large or late, or a value that is not an
  access key;
- a request whose client goes away while its body is being read: it is
  counted as a malformed request, though nobody is answered and nothing is
  audited, so slots cannot be held with bodies that are never sent at no
  cost in rate;
- a lookup the store could not complete, for which no key can be told from
  another.

Within the rate each of these is answered as the table says. Beyond the
rate the answer is 429 `rate_limited`. Neither outcome writes an audit record.
A key no store
holds costs the store one keyed hash and one indexed read whether or not it
is refused, and never a write; the count is made by the lookup itself, so a
client that goes away is still counted.

**A refused caller has a small bound of its own.** A request with no
configured caller's credential is counted against its peer address, and a
caller that lacks only the capability against its caller entry, in windows
of this route at `limits.auth_requests_per_source_per_minute` a minute, the
number an unauthenticated source has elsewhere, without spending that
budget. Within it the refusal is 401 or 403; beyond it the answer is 429.

A limit refusal is logged as `request_limited`; other failures are logged as
`access_key_resolution_failed` with request IDs, action, reason code and HTTP
status, without the presented key. Broker failures log at ERROR and ordinary
refusals at INFO. A request the pool or a share turns away
is not read or judged and counts against no rate. No outcome writes an audit
record.

The trusted caller can distinguish a stored inactive key from an unknown key
by the answer's informational members. If its rate is spent, a stored key is
still answered and an unknown key is refused with 429. The route resolves a
presented 256-bit key value; it provides no key-listing operation.

The Broker caps each answer at 64 KiB (65,536 bytes). The largest answer the
[limits](configuration.md#access-key-types) allow is 36,126 bytes. If
serialization exceeds the cap, the Broker returns 503
`broker_access_key_answer_too_large` without a partial identity.

### Access-key resolution snapshots

`POST /v1/access-keys/resolution-snapshot` exports a complete cut of eligible portal and administrator keys. Authenticate over HTTPS with the dedicated `X-Agent-Access-Caller-Authorization` header and an explicit [type grant](trusted-callers.md#scoped-access-key-snapshots). Example request:

```json
{"version":1,"scope":{"types":["batch","interactive","preview"],"origins":["portal","administrator"]}}
```

Request 1–64 distinct type names. The JSON response echoes `version` and `scope`. Its `coveredTypes` contains exactly the intersection of the request and caller grant. Each eligible key appears once, with `cacheFingerprint` (SHA-256 of the full ASCII bearer, lowercase hex prefixed with `sha256:`) and its ordinary active `answer`. Each embedded answer must fit in 64 KiB. Only eligible types in that intersection appear. Ordinary key, identity, membership and validity checks are evaluated at one UTC `asOf`. The export uses the same group and type rules as an individual lookup. With directory integration on and applied, linked groups count toward both type eligibility and the 256-group limit. Otherwise only local groups count. A disabled owner or an owner over the limit has no entries in the export. Reading a snapshot leaves the recorded last use alone.

A successful response has `complete: true`, an exact `entryCount`, and an `entries` array. An empty array with count zero withdraws all older grants in the covered scope. The opaque `streamId` and strictly increasing decimal-string `generation` identify the cut. Consumers compare generations only within one stream and install a complete validated response atomically. See the [complete example](../tests/fixtures/access-key-snapshots/complete.json) and [empty example](../tests/fixtures/access-key-snapshots/empty.json).

A client using snapshots sends `Resolution-Ordering: 1` on ordinary raw-key lookups. Every authoritative 200, including an inactive or unknown key, includes `Resolution-Stream` and `Resolution-Generation`. A point answer at generation G follows snapshot G and precedes the next cut. A point answer before the first cut can carry generation zero. Use exactly one negotiation header and send it only on the raw-key lookup. The original lookup body and active/inactive answer grammar apply.

An unrecognized caller gets 401. A caller with no authorized overlap gets 403. A qualifying key issued before its cache fingerprint was recorded prevents complete export and returns 409 (`snapshot_incomplete`). Reissue or retire those keys to enable exports. Existing raw-key lookups continue to work. Errors and partial transfers supply no membership information. Successful responses carry `Cache-Control: no-store`.

The `[limits.access_key_snapshots]` table independently bounds bulk operations. Defaults are 2 concurrent requests globally, 1 per caller, 6 requests per caller per minute, 1,024 exported keys, 8,388,608 response bytes, 16,384 examined candidates and a 10,000 ms timeout. The fields are `max_concurrent`, `max_concurrent_per_caller`, `per_caller_per_minute`, `max_entries`, `max_bytes`, `max_candidates` and `timeout_ms`. If the complete result exceeds an entry, candidate or byte limit, the server returns 409 `snapshot_capacity_exceeded`. Adjust the configured limit or narrow the requested scope. A busy or rate-limited exporter returns 429. A timed-out scan returns 503 `snapshot_timeout`, and a temporarily inaccessible store returns 503 `managed_store_unavailable`. Each error discards the entire result.

### Identity-token resolution

The same `POST /v1/access-keys/resolve` route accepts this alternative body:

```json
{"identityTokenFingerprint":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
```

The fingerprint is exactly `sha256:` followed by 64 lowercase hexadecimal
characters. Never send the raw token. The caller needs
`allow_identity_token_resolution = true`; `allow_access_key_resolution` alone
does not permit this form, and the identity-token capability alone does not
permit the key form. Missing authority for the selected form is 403 with
`broker_caller_identity_token_resolution_denied` or
`broker_caller_access_key_resolution_denied`, respectively.

An active stored token returns exactly:

```json
{"active":true,"subject":{"kind":"user","id":"alice"},"usernameIncarnation":"example-incarnation","groups":["platform"]}
```

The subject is always a human user’s current stored username. The same username
incarnation and group limit apply as for access keys. There are no
key-only members: no `keyId`, `types`, `origin`, `application` or `expiresAt`.
The Broker checks account standing in the same order as for access keys:
enabled human, present and unpaused identity access, usable confirmed username,
and at most 256 distinct active groups. The count includes local memberships
and, while directory integration is on, Microsoft-linked memberships. The identity token’s **Broker tools**
(`enabled`) and **Read-only** settings do not affect this lookup.

A stored token whose owner fails those checks returns exactly `active`, `owner`
and `reason`, for example:

```json
{"active":false,"owner":{"kind":"user","id":"alice"},"reason":"identity_access_paused"}
```

`owner` is the current usable username or null, as for access keys. The reasons
are `principal_disabled`, `identity_access_missing`, `identity_access_paused`,
`no_account_username`, `account_username_reserved`,
`account_username_awaiting_confirmation` and `group_limit_exceeded`.
An unknown fingerprint returns exactly `{"active":false}`. Only that bare
inactive form is unknown for the route’s rate bound; the absence of a `keyId`
does not make a stored inactive token unknown. Stored active and inactive tokens
are bounded by capacity alone. Malformed requests and failed lookups remain
rate-counted as above. The same unaudited behavior, 4 KiB request limit,
64 KiB response limit, deadlines and exclusion from discovery apply to both
forms. Identity-token lookup writes no last-used time.

## Local identity token

On the separately configured Linux [local socket](configuration.md#local_socket),
`POST /v1/local/identity-token` returns the calling OS user’s stored token.
This route is absent from the public TCP listeners, runtime catalog, OpenAPI
and generic send schema. It accepts one HTTP/1 request per connection, with an
8 KiB head, at most 32 headers and a five-second head deadline; the connection
closes after the response. It takes no request body and ignores Broker tokens,
cookies and identity headers; those values cannot select another person.

Identification uses the Unix connection’s kernel peer UID. UID 0, the Broker’s
own UID and configured `refused_os_accounts` are refused. An account-name lookup
must succeed, and looking the name up again must return that same UID. The
stored username must match the OS login name byte for byte, including case,
and must belong to a human `user`, not a service account. Checks then apply
account standing as in [identity-token resolution](#identity-token-resolution),
and finally require a stored token. Enabled/Broker tools and Read-only are
ignored here too.

| Status | Body |
| --- | --- |
| 200 | `{"identityToken":"<credential>"}` |
| 403 | `{"error":"<code>","message":"<plain message>"}` |
| 400 | `{"error":"request_invalid","message":"<plain message>"}` |
| 503 | `{"error":"unavailable","message":"<plain message>"}` |
| 429 | `{"error":"rate_limited","message":"<plain message>"}` |

Refusal codes are `os_account_refused`, `os_account_unknown` (failed lookup
or UID/name round trip), `no_matching_account`, the account-standing reasons
above, and `identity_token_unavailable` for missing inventory. A body or
malformed request is refused. An internal failure or absent `[audit]`
destination returns 503 `unavailable`. With a configured destination, audit
delivery failures do not prevent an authorized token release.
Each UID has at most four concurrent connections and ten complete requests per
minute; excess connections close immediately and excess complete requests
return 429 without an operation audit. A connection that ends or times out before
its complete request head produces no operation audit. See the
[listener bounds](operator-guide.md#local-peer-credential-socket) for global
capacity and overload behavior. Each admitted complete operation, including
root and own-UID refusals, submits the UID, account name and person when
known, and the outcome. The token is always excluded. Responses must not
be cached. Use
[`agent-access identity-token`](cli.md#identity-token) as a credential helper.

## Usernames and access keys

A person is known at a resolving service by a [username](configuration.md#usernames)
stored on their Broker account, and an
[access key](configuration.md#access-key-types) says at that service who its holder
is and what it may be used for. These routes administer names, issue and
revoke access keys and list the configured access key types; who may hold each
access key type is set with the [access key types](roles.md#access-key-types)
of accounts and groups. They use the
management envelope with `Cache-Control: no-store`, and the catalog and
OpenAPI projection list them with their request and result schemas. A
successful read writes no audit record. A change submits a preflight before
it runs and a success record whose target carries the transaction's result.
The owner finishes both submissions if the client disconnects. A
change that began under a configuration a reload has since replaced answers
409 `version_conflict` and changes nothing. Cookie-authenticated writes need
the CSRF header. Every body, and every entry of a list in a body, is a JSON
object: an array of the same values in order answers 400 `input_invalid`. No
route here makes the Broker accept an access key as a credential: the only
route that takes one as input is [resolution](#access-key-resolution).

### Usernames

Administrators and auditors read; administrators change.

| Method | Route | Operation | Body / result |
| --- | --- | --- | --- |
| GET | `/v1/admin/account-usernames` | `admin.account_usernames.list` | `{accountUsernames: [...]}`: every person and service account |
| GET | `/v1/admin/principals/{principal}/account-username` | `admin.principals.account_username.inspect` | The principal's username |
| PUT | `/v1/admin/principals/{principal}/account-username` | `admin.principals.account_username.set` | `{"mode":"from_email"}` or `{"mode":"manual","accountUsername":"a.smith"}`; the username with `accountUsernameChange` |
| POST | `/v1/admin/principals/{principal}/account-username/confirm` | `admin.principals.account_username.confirm` | `{"accountUsername":"alice"}`; the username |

`GET /v1/admin/principals/{principal}` reports the same object as the
detail's `accountUsername` member, null for a principal that is neither a person
nor a service account. The detail's `accessKeyProblem` says why no access
key of the account can resolve now when the cause is in the account, as the
`status` every key of the account lists. It is one of the following, the
first that a resolution finds, or null when nothing in the account stands
in the way:

| `accessKeyProblem` | The account |
| --- | --- |
| `principal_disabled` | is disabled |
| `identity_access_paused` | is a person whose identity access is paused |
| `identity_access_missing` | is a person with no identity access record, which only a damaged store has; no key of theirs resolves |
| `no_account_username` | holds no username |
| `account_username_awaiting_confirmation` | holds a username that awaits an administrator's confirmation |
| `account_username_reserved` | holds a username, or for a service account an ID, that the operator reserved |
| `group_limit_exceeded` | is in more than 256 active groups counted for keys (including linked groups while directory integration is on) |

While it is not null no key is issued for the account: a
[mint](#access-key-administration) is refused with the same code. A principal's username is:

```json
{"principalId":"usr-1","holderKind":"user",
 "displayName":"Alice Example","email":"alice@example.com",
 "mode":"from_email","state":"usable","reason":null,
 "name":{"principalId":"usr-1","accountUsername":"alice","holderKind":"user",
         "incarnation":"7b0c2f...","origin":"derived","state":"usable",
         "assignedAt":"2026-11-27T02:00:00Z","assignedBy":"admin",
         "confirmedAt":null,"confirmedBy":null},
 "conflict":null,
 "fromEmail":{"accountUsername":"alice","reason":null,"conflict":null},
 "liveKeys":3}
```

| Member | Meaning |
| --- | --- |
| `holderKind` | `user` or `service_account`. A service account's name is its principal ID; its `mode` is null and no route here changes it. |
| `mode` | The default `from_email` mode fills a missing name from the lower-cased local part of a profile email with a [listed domain](configuration.md#usernames). In `manual` mode an administrator supplies the name. Both preserve allocated names through email changes. |
| `state` | `usable`; `awaiting_confirmation`, a held name on the operator's list that no administrator has confirmed; `reserved`, a held name the operator reserved; `conflict`, no name because another principal holds the one the email derives; or `none`. Only a usable name mints or resolves access keys. |
| `reason` | Why no name is held, null while one is: `no_email`, `email_unusable`, `domain_not_listed`, `name_invalid`, `name_reserved`, `name_taken` (the `conflict` state), `not_set` (manual mode with no value), `not_yet_assigned` (the email derives a free name, allocated at the person's next sign-in or the next startup or reload) or `id_unusable` (a service account whose principal ID is not a valid name). |
| `name` | The allocation the principal holds, or null. `origin` says where it came from: `derived` from the email, `administrator` when set by hand, `service_account`. `incarnation` is new for every allocation. |
| `conflict` | In the `conflict` state: `{accountUsername, heldBy}`, the name the email derives and the principal that holds it. Null otherwise. |
| `fromEmail` | The derivation for the currently saved email, regardless of mode or existing allocation. The result is `{accountUsername, reason, conflict}`. `accountUsername` is the candidate name. It can differ from the name held. A null candidate has a `reason` of `no_email`, `email_unusable`, `domain_not_listed`, `name_invalid`, `name_reserved` or `name_taken`, the last with `conflict` `{accountUsername, heldBy}`. Null for a service account. Only the saved email is evaluated: no route previews another. |
| `liveKeys` | The account's unrevoked access keys minted under the name held, with a future expiry or no expiry: the keys that stop resolving when the name changes or is released, which a change then reports as `endedKeys`. |

The name is stored, and the Broker keeps it in step itself, in the audited
transaction that changes an input:

- **Account creation** names a person whose email derives a free name.
- **A profile email change** fills an eligible missing username in `from_email`
  mode. Every existing allocation and manual choice stays unchanged. The response carries
  [`accountUsernameChange`](#what-a-change-did) whenever the request changed
  a person's email, also when the name stayed, and null otherwise. The
  change's success audit record carries `accountUsername` when the name or
  the mode was written.
- **A change of mode** (`PUT .../account-username`). `{"mode":"from_email"}`
  fills only a missing name. `{"mode":"manual"}` keeps the name held
  now as the one set by hand; with `"accountUsername":"a.smith"` the person holds
  that name, and with `"accountUsername":null` none. `accountUsername` is accepted with
  `manual` only, and `mode` is one of the two strings.
- **A sign-in** names a person in `from_email` mode who holds no name; the
  sign-in's audit record carries `derivedAccountUsername`.
- **Startup and every reload** fill in the names of people in `from_email`
  mode who hold none: the accounts that existed when the feature was first
  configured, and those whose domain a reload added. The fill runs beside
  serving, in batches that each examine at most 200 accounts in one
  transaction; a later reload stops it and starts its own, and a change
  to an imported service made meanwhile does not interrupt it. Each batch that
  names somebody submits one `account_usernames.assigned` audit record of the
  system's, with `providerAudit.accountUsernames`
  `{trigger, examined, assigned: [{principal, derivedAccountUsername}]}`. A fill
  that fails is recorded with decision `error` and
  `{trigger, reason: "fill_failed"}` and tried again at the next reload or
  startup. The fill only fills in missing names: removing a domain from the
  list takes no name away.

A name that stays the same keeps its allocation; any other change is a new
incarnation, or none, under which the person's earlier access keys no
longer resolve (`endedKeys` counts those that were live). The first holder
keeps a name: one another principal holds is never moved, a later account
whose email derives it gets none and shows the `conflict`, and an
administrator who sets it by hand is refused until it is changed at its
holder. Email is never used to find or merge accounts.

#### What a change did

`PUT .../account-username` includes `accountUsernameChange` alongside the username.
`PATCH /v1/admin/principals/{principal}` includes it when the email changes.
Only an explicit administrative rename or release ends existing keys.
This example shows an administrator choosing a new name.

```json
{"previousMode":"from_email","mode":"manual",
 "before":{"accountUsername":"alice","incarnation":"7b0c2f...", "...":"..."},
 "after":{"accountUsername":"alice.example","incarnation":"91d4e0...", "...":"..."},
 "renamed":true,"endedKeys":3,"reason":null,"conflict":null}
```

| Member | Meaning |
| --- | --- |
| `previousMode`, `mode` | How the name was decided before the request and is decided after it. |
| `before`, `after` | The allocation held before and after, each the `name` object of a username or null. |
| `renamed` | True when the name held is another allocation or none: another name, the same name allocated again, or no name. False when the name and its incarnation stayed, as when only the mode changed or a person with a username had their email changed. |
| `endedKeys` | The unrevoked access keys of the previous name with a future expiry or no expiry, which no longer resolve: what `liveKeys` counted before the request. Zero unless `renamed`. |
| `reason`, `conflict` | Why the person holds no name after the request, as in the username; null while they hold one. |

`confirm` records that the account is the person already known by the name
it holds, which matters only for a name on the operator's
[`existing_usernames`](configuration.md#usernames) list. It names the
name, so that it cannot confirm one allocated since the administrator
looked, and it keeps the incarnation.

| Status | Reason code | `details.refusal` |
| --- | --- | --- |
| 400 | `input_invalid` | `name_invalid`: not 1 to 256 letters, digits and `._@+-`, or `anonymous`. Also a malformed body, without `details`. |
| 403 | `broker_account_username_denied` | `not_human`: the principal is not a person. `name_reserved`: the operator reserved the name. `confirmation_not_required`: the name is not on the operator's list. |
| 404 | `broker_account_username_not_found` | `no_name`: the principal holds no name to confirm. |
| 404 | `principal_not_found` | Unknown principal. |
| 409 | `broker_account_username_conflict` | `name_taken`: another person holds the name or it is a service account's ID. `name_changed`: the principal no longer holds the name the confirmation named. |

The success audit target of a set or a confirmation is
`{principal, previousMode, mode, before, after, endedKeys}`, with each of
`before` and `after` either null or
`{accountUsername, usernameIncarnation, origin, state}`.

### A person's own access keys

A signed-in browser session only: a bearer token, the person's own
`user_manage` token included, answers 403 `broker_access_key_denied` with
`details.refusal: "session_required"`. A mint checks again, in its own
transaction, that the session is signed in now: not revoked, paused or
expired, its sign-in method still active, and no password change pending. The routes are **not** gated by
self-service for the account or by any service grant; what a person may
create is decided by their
[access key types](roles.md#access-key-types), each access key type's
`selfService` and their username. The catalog lists them with
`account_management` access and `browserSessionOnly: true` while an access
key type is configured, and offers them to a browser session only; the
OpenAPI projection names the browser session as their security.

| Method | Route | Operation | Body / result |
| --- | --- | --- | --- |
| GET | `/v1/access-keys/options` | `access_keys.options` | `{accountUsername, refusal, accessKeyTypes, hasSelfServiceType, hasKeys, problem}` |
| GET | `/v1/access-keys` | `access_keys.list` | `{keys: [...], nextCursor}` |
| POST | `/v1/access-keys` | `access_keys.issue` | `{"name":"laptop","accessKeyTypes":["inference"],"lifetime":"1d"}`; `{key, record}` |
| DELETE | `/v1/access-keys/{key_id}` | `access_keys.revoke` | `{revoked: true, newlyRevoked, record}` |

`options` is what the person may hold and create now: `accountUsername` is the
person's own name and where it stands, `{name, state, mode, reason,
fromEmail}` with the members of [a principal's username](#usernames), so
that the reason can be shown where a key would be created. `fromEmail`
is `{accountUsername, reason}`: what their saved email gives, or why it
gives none. Who holds a name the person lacks is not shown. `refusal` is
null, or why they can create no
key of any type: the `details.refusal` a mint of theirs would answer
whatever it asked for, because their account is in a state in which no key
of it resolves and none is issued (`principal_disabled`,
`identity_access_paused`, `identity_access_missing`, `no_account_username`,
`account_username_awaiting_confirmation`, `account_username_reserved` or
`group_limit_exceeded`), or `owner_kind` for an account that is not a
person's. `accessKeyTypes` lists the
types their access key type setting allows, in ID order, each
`{id, displayName, description, lifetimeOptions, defaultLifetime, selfService}`,
where `description` is the configured plain text or null. `lifetimeOptions`
contains the configured duration strings or `"never"`, in configured order;
`defaultLifetime` is the configured preselection. These choices and defaults
are returned even for a type whose `selfService` is false.
The person may create a key only of the types whose `selfService` is true;
the others are theirs to hold, and only an administrator
[issues them](#access-key-administration). Why a type is allowed, and the
groups that allow it, are not shown here.

Three members say whether there is anything to show the person.
`hasSelfServiceType` is true when at least one listed type is one they may
create. `hasKeys` is true when they own any access key, whoever issued
it and whatever its state. `problem` is null, or why no access key of
theirs can work now when only an administrator can remove the cause. It
carries exactly these codes: `no_account_username`,
`account_username_awaiting_confirmation` or `account_username_reserved`,
which an administrator sets or confirms, or `group_limit_exceeded`, more
than 256 distinct active groups counted for keys. Local memberships count in
both switch states and Microsoft-linked memberships count while directory
integration is on. The value is the `status`
every key of theirs lists. It is null for a person who can create no key
and owns none (`hasSelfServiceType` and `hasKeys` both false), whatever
their name and groups: nothing of theirs is stopped. It is also null when
`refusal` is `principal_disabled`, `identity_access_paused` or
`identity_access_missing`, which a
resolution finds before a name or a group count, so `problem`, or `refusal`
when `problem` is null, is always the first reason a resolution of their
keys would find. Whenever `problem` is not null, `refusal` carries the same
code: a key that could not work is not issued.

A key carries 1 to 16 distinct access key type IDs, a name of 1 to 128 bytes,
and a required `lifetime` string. The lifetime is a positive duration using
`s`, `m`, `h` or `d`, at most `3650d`, or `"never"`. It must match an option
in every chosen type's `lifetimeOptions` by effective duration (`"24h"`
matches `"1d"`); `"never"` matches only `"never"`. The server does not apply a
default when `lifetime` is absent. Invalid duration syntax, zero and a duration
over `3650d` are malformed input: request-body validation returns 400
`input_invalid`, with a message that does not include the supplied value,
just as for other malformed members. After request validation, the mint
checks account standing, then the requested types, then whether the
well-formed lifetime is offered. Nothing is trimmed: one access key type
that the person may not hold or that is not self-service refuses the request.
A well-formed lifetime not offered by every chosen type is refused as
`lifetime_not_offered`, with `details.accessKeyType` naming the first such
type in request order. Each account may hold at most 100 unrevoked, unexpired
portal and administrator keys, including keys temporarily unusable because of
account, username or type state. Application keys do not count toward this
limit. The mint checks this limit transactionally after type and
lifetime checks. At capacity it returns `broker_access_key_denied` with
`details.refusal: "live_key_limit_exceeded"`; revoke a key or wait for its expiry
before issuing another. Revoked and expired historical records do not count.

The portal offers only the lifetimes common to every chosen type, in the
first chosen type's order. It preserves a manual lifetime choice while every
selected type still offers it. Otherwise, it preselects the shortest
chosen-type default that all chosen types offer, or the shortest common
option when none of those defaults is common. For this preselection,
`"never"` is longer than any finite duration; the displayed options keep their configured order.
No common option means issuance is unavailable.

The response's `key` is the access key, `aab_ak_` followed by 43 characters, returned
once; only its keyed hash is stored. `record` is
`{keyId, principalId, name, origin, accessKeyTypes, usernameIncarnation,
createdAt, createdBy, expiresAt, revokedAt, revokedBy, lastUsedAt}`.
`expiresAt` is always present: an RFC 3339 UTC string for mint time plus the
chosen duration, or null for `"never"`; it never changes after minting. `origin`
is `portal` for a key the person created and `administrator` for one an
administrator issued for them, with that administrator in `createdBy`; both
are the person's own to list and revoke. The mint and its success submission
belong to one owner. A committed mint returns the secret independently of
audit delivery. The broker never retries the mint.

A listed key is its record with `status`, `usableAccessKeyTypes`,
`accessKeyTypeStates` and `access`. `status`
is `active`, or why the key does not resolve now: `revoked`, `expired`,
`principal_disabled`, `identity_access_paused`, `identity_access_missing`,
`no_account_username`,
`account_username_awaiting_confirmation`, `account_username_reserved`,
`username_incarnation_changed`, `group_limit_exceeded` or `no_access_key_type`: the
reason a [resolution](#access-key-resolution) would record. A key whose
types were all removed, outlived or withdrawn from its owner's access is
`no_access_key_type`, and is active again when one is restored.
`usableAccessKeyTypes` lists, for an active key, each access key type it may use
now as `{name, validUntil}`, with the same nullable `validUntil` rules as a
[resolution answer](#access-key-resolution). Listing records no use. A revoked
key is listed only with `includeRevoked=true`, and an expired key that
was never revoked only with `includeExpired=true`.

Both personal and administrator key lists take `limit` (1 to 200, default 50)
and return `nextCursor`, null on the last page. The limit bounds records examined
before revoked/expired filtering: a short or empty page can still have a
continuation, which clients must follow to finish the selected list. Keys are ordered by `createdAt`
descending, then `keyId` ascending. Send the opaque cursor with only an optional
`limit` for continuation: it carries the initial filters and is bound to the
route and caller. Each page evaluates current key state; pagination is not a
snapshot across concurrent changes. The portal navigates these bounded pages;
its search, status filters, counts and sorting apply to the current page.

`accessKeyTypeStates` lists every type the key carries, in the key's order,
as `{id, displayName, held}`. `displayName` is the type's configured name,
or null when the configuration no longer defines the type. `held` is the
decision a resolution makes for each type: the type is configured, the
owner's access key types allow it, and its current maximum has not ended it
before the key's own expiry, if any. A type whose options include `"never"`
has an unlimited maximum; otherwise its maximum is the longest option,
counted from the key's mint time. It is false for a type that was
removed, withdrawn from the owner or cut shorter than the key's age, and it
says nothing about the key itself: the types of a key that expired or was
revoked are still held, and `status` says why the key does not resolve.
`access` sums the key up: `full` when it is active with every type it
carries, `partial` when it is active with only some of them, and `none`
when it is not active.

Revocation takes a key ID, never the secret. A key ID is `ak_` followed by
1 to 60 characters of `[A-Za-z0-9_-]`; the part after `ak_` must not start
with `aab_`. An invalid key ID returns 404 without echoing the supplied
target or recording it in audit. Access key and username management, and
the principal/group inspect and update routes carrying these settings,
refuse a principal or group ID beginning with the Broker secret prefix `aab_`
that names no existing principal or group (in the path, the list's
`principal` parameter or its cursor) before constructing audit targets; see
[management audit](#management-audit). Principal and group creation, and
access-key issue names, refuse that prefix outright. Manual and confirmation
usernames in that namespace are refused with `input_invalid` and
`details.refusal: name_invalid`.

Revocation is final. Revoking a revoked key changes nothing and answers
`newlyRevoked: false`. A key that is unknown or another principal's answers
404 `broker_access_key_not_found`.

No key is issued that could not work. Before any requested type is judged,
a mint requires an account whose keys resolve: enabled, for a person with
identity access that is neither paused nor missing, with a usable username
and in at most 256 distinct active groups. This includes local memberships and,
while directory integration is on, Microsoft-linked memberships. These are the states a
[resolution](#access-key-resolution) answers inactive for whatever the key,
found in the same order and refused with the same codes that `problem`,
`accessKeyProblem` and a key's `status` report. Because they come first, a
person in such a state learns nothing from the refusal about a type they
may not hold. Keys issued earlier are not touched: they list the reason
and resolve again once it is gone.

A refused mint answers 403 `broker_access_key_denied` with
`details.refusal`, and `details.accessKeyType` where one applies:

| `details.refusal` | Meaning |
| --- | --- |
| `session_required` | The request did not come with a live browser session of the person. |
| `principal_disabled` | The owner's account is disabled. |
| `identity_access_paused`, `identity_access_missing` | The owner is a person whose identity access is paused, or has no record. |
| `no_account_username`, `account_username_awaiting_confirmation`, `account_username_reserved` | The owner has no usable username; an administrator sets or confirms one. |
| `group_limit_exceeded` | The owner is in more than 256 active groups counted for keys (including linked groups while directory integration is on), so no key of theirs resolves; an administrator reduces the memberships. |
| `owner_kind` | The owner is neither a person nor a service account, or a person's own route was used for another kind of account. |
| `access_key_type_not_eligible` | The access key type in `details.accessKeyType` is not one the owner may hold. On a person's own request this is also the answer for a type that is not configured: a type they may not hold cannot be told from one that does not exist. |
| `access_key_type_not_self_service` | The person may hold the type in `details.accessKeyType`, and people do not create it themselves; their options list it with `selfService: false`. |
| `access_key_type_unknown` | An administrator's request named a type that is not configured. |
| `live_key_limit_exceeded` | The account already holds 100 unrevoked, unexpired portal and administrator keys; application keys do not count toward this limit. Revoke one or wait for expiry before issuing another. |
| `lifetime_not_offered` | The well-formed lifetime is not an option of every chosen type. `details.accessKeyType` names the first chosen type, in request order, that does not offer it. |

The success audit target of a mint is `{keyId, principal, origin,
accessKeyTypes, usernameIncarnation, expiresAt, name}`; of a revocation the same
without `name`, with `newlyRevoked`. The key itself is in no record.

### Access key administration

Administrators and auditors read; administrators change.

| Method | Route | Operation | Body / result |
| --- | --- | --- | --- |
| GET | `/v1/admin/access-key-types` | `admin.access_key_types.list` | `{accessKeyTypes: [...]}` |
| GET | `/v1/admin/access-keys` | `admin.access_keys.list` | `{keys: [...], nextCursor}` |
| POST | `/v1/admin/principals/{principal}/access-keys` | `admin.principals.access_keys.issue` | The body of a person's mint; `{key, record}` |
| DELETE | `/v1/admin/access-keys/{key_id}` | `admin.access_keys.revoke` | `{revoked: true, newlyRevoked, record}` |

An access key type is `{id, displayName, description, lifetimeOptions,
defaultLifetime, selfService}` as the configuration in force defines it.
The lifetime options retain their configured strings and order, and the
default is the configured preselection. The list is read-only: access key
types are defined in the
[configuration](configuration.md#access-key-types), and who may hold each is the
[access key type setting](roles.md#access-key-types) of accounts and groups.

An administrator issues a key for a person or for a service account, under
the administrator's own authority: no session of the owner is involved, and
`selfService` does not apply, so a type with `self_service = false` is one
that only an administrator hands out, to people as well as to service
accounts. The key belongs to the owner. It resolves as that person or
service account and stops working by the same rules as any other key of
theirs; a person finds it in their own list, with `origin: "administrator"`
and the administrator in `createdBy`, and can revoke it. The audit record's
actor is the administrator and its target the owner.

The owner's account must be one whose keys resolve, as for a person's own
mint and with the same refusals (`principal_disabled`,
`identity_access_paused`, `identity_access_missing`, `no_account_username`,
`account_username_awaiting_confirmation`, `account_username_reserved`,
`group_limit_exceeded`): the code is the one principal detail reports as
`accessKeyProblem`. The owner's own access key types must allow every
access key type (`access_key_type_not_eligible` otherwise), and the required
lifetime must be offered by every chosen type, exactly as for a person's
mint. Nothing is trimmed, and the refusals are those of a person's mint
apart from `session_required` and `access_key_type_not_self_service`. A `system`
principal owns no access key: the route answers `owner_kind`.

The list takes `principal`, `includeRevoked`, `includeExpired`, `limit` and
`cursor`, using the same pagination as a person's list. Omitting `principal`
selects keys across accounts. An administrator
revokes any key.

## Administrator identity tokens

Identity inventory uses the same role, CSRF, audit and envelope rules above.

| Method | Suffix under `/v1/admin/principals/{principal}/identity-token` | Result |
| --- | --- | --- |
| GET | (none) | Metadata |
| PUT | (none) | Import/replace exact `{"token":"…"}` bytes; metadata |
| PATCH | (none) | `{"enabled":false,"readOnly":true,"expectedRevision":3}`; metadata |
| DELETE | (none) | Remove value; metadata |
| POST | `/generate` | Generate UUID v4; metadata |
| POST | `/reveal` | `{"token":"…"}`; explicit sensitive response |

Metadata is `{principalId, configured, enabled, readOnly, revision, updatedAt}`.
Every human has exactly one identity-token record, so every field is always
present; `configured` is false when no secret is stored. The positive revision
advances on set, generation, removal and settings changes; removal retains the
record and its settings.

The PATCH (operation `admin.principals.identity_token.patch`, administrator
write) takes optional `enabled` and `readOnly` with the required
`expectedRevision`; at least one setting is required and unknown fields are
rejected. A stale revision returns 409 `identity_version_conflict`. A change
advances the revision once and ends fingerprint MCP sessions; a PATCH that
changes nothing returns the metadata unchanged at the same revision and still
submits a success audit record whose `before` equals `after`. Its audit preflight
target is `{principal}`; its success target is `{principal, before, after}` with
`{enabled, readOnly, revision}` read inside the transaction. Set, generation and
removal keep both settings, and their success records' `after` includes
`configured`, `enabled`, `readOnly` and `revision`. The portal labels `enabled`
**Broker tools**. A disabled token is denied like an unknown fingerprint for
Broker invocation, while resolution and local retrieval ignore both settings.
It keeps its secret, so reveal, replace, generate
and remove still work. Inventory operations preserve the separate
identity-access gate and username bindings.
The runtime catalog and send schema mark import `/body/token` as sensitive and
reveal `/result/token` as sensitive output. See [managed identity](managed-identity.md)
for trust, provisioning and rotation.

## Administrator upstream OAuth connections

`GET /v1/admin/principals/{principal}/oauth/connections` uses `admin_read`;
`DELETE /v1/admin/principals/{principal}/oauth/connections/{registration}` uses
`admin_write`. Their operation IDs are
`admin.principals.oauth_connections.list` and
`admin.principals.oauth_connections.disconnect`. Administrators and auditors can
read connection status and nonsecret upstream account metadata; only
administrators can disconnect. These routes accept the normal administrative
credentials and browser CSRF controls independently of the target's self-service
setting. Unknown principals return 404.

The list returns the same row shape as the personal OAuth list below, omitting
`canConnect` and `connectUnavailableReason`. Consumers are evaluated for the
target principal. `connection` includes its status, reason, upstream identity
and scope metadata, never tokens; `canDisconnect` means an owned connection
exists, with write authorization checked separately. Existing connections stay
visible after grant loss or removal of their last selecting consumer. Disabled
principals retain pending/failed/unconfirmed revocation cleanup rows. If OAuth
state is unavailable, the request fails instead of describing it as disconnected.

DELETE uses the same disconnect behavior and `{disconnected, remoteRevocation}`
result as personal disconnect. It requires a configured registration, preserves
initial pending consent when no current connection exists, and does not change
grants or prohibit reconnecting. Its audit actor is the administrator and target
is `{principal, registration}`; upstream account names and tokens are not audit
fields. Both routes use `no-store` and `no-referrer` response headers. See
[administrative OAuth management](oauth.md#administrator-management-api).

## Upstream OAuth browser connections

The browser-only `/v1/oauth/connections`, `/v1/oauth/connect`, and
`/v1/oauth/callback/{registration}` contracts, CSRF/state rules and lifecycle
errors are defined in [oauth.md](oauth.md#browser-management-api). Agent tokens
cannot use these routes. The caller-filtered specification labels the JSON
routes `browser_management`; the callback is not a JSON-send operation. Validated
authorization or cancellation returns HTTP 200 HTML with a minimal completion
page. Only successful authorization attempts automatic tab closure; a Close
button and a link to open Broker in a new tab remain available. Callback errors
retain their non-success JSON responses. Completion pages use `Cache-Control:
no-store`, `Referrer-Policy: no-referrer`, a nonce-based content security policy,
and remove callback parameters from the browser address bar. A signed-in visit
with no query, including reload, returns a neutral status-check page without
processing consent or recording an outcome. Queries with missing or invalid flow
parameters remain errors. Provider `access_denied` uses cancellation wording;
other provider errors use a fixed authorization-not-completed message.
Connect accepts an optional `returnPath` of `/ui/credentials` or
`/ui/admin/catalog`; this selects the completion page's Broker link. The latter
links to the initiating imported service's Import tab in the portal Catalog.
The broker binds the destination to the pending flow and rejects other paths.

`POST /v1/oauth/connect` takes
`{"registration": "gitlab", "intent": "connect", "returnPath": "/ui/credentials"}`.
`registration` names an OAuth registration one of the caller's credential
connections selects. Consent is admitted for the registration as a whole: the
caller needs self-service enabled and an active `per_user` action grant, for the
user or their current groups, on at least one consuming service whose connection
selects OAuth for the user. The broker rechecks this against current runtime
policy and group membership when the flow starts, when the callback claims it,
and inside the transaction installing the tokens. Credential rights do not
authorize these routes. An imported consumer also admits an administrator
through its service-keyed import-discovery admission, and counts only at the
imported version it had when the flow started; a consumer rebound to another
registration or profile makes the flow stale. `importedService` names the
imported consumer whose catalog Import tab the completion page links to, and is
required with `returnPath` `/ui/admin/catalog`, for example
`{"registration": "tickets-oauth", "importedService": "tickets", "returnPath": "/ui/admin/catalog"}`.
A consent flow left pending by an earlier Broker version is discarded, as if it
had expired; its user starts consent again, and the stored connection is
unaffected. Connect/Reconnect without current
Broker setup authority returns HTTP 403 with `reasonCode: "service_action_denied"`
and `error.message: "oauth_setup_denied"`. Upstream permission or scope rejection
remains HTTP 400 with `reasonCode: "credential_invalid"` and
`error.message: "oauth_permission_denied"`. A registration's
[login binding](oauth.md#gitlab-login-binding) returns HTTP 400 with
`reasonCode: "credential_invalid"` and `error.message:
"oauth_login_binding_required"` when the caller has no linked sign-in, at
connect or callback, or `"oauth_login_binding_mismatch"` from the callback when
the upstream account is not linked to it. Setup does not require an invocable
resource/context or change invocation authorization. Audit targets name
`{"registration": …}`, with `importedService` when supplied.

`DELETE /v1/oauth/connections/{registration}` is idempotent for a configured
registration: it returns HTTP 200 with `disconnected: true` and
`remoteRevocation` even when the owner has no remaining connection. Without an
owned connection, the request is a no-op and leaves pending consent unchanged.
Browser, self-service and CSRF gates still apply; no setup grant is required for
local cleanup. Disconnecting affects every service whose connection uses the
registration. It ends the connection locally first; for a dialect that revokes,
such as GitLab, it then makes one [remote revocation](oauth.md#remote-revocation)
pass before responding:

```json
{"disconnected": true, "remoteRevocation": "revoked"}
```

`remoteRevocation` reports every revocation of the owner's ended families for
the registration, the most severe first: `unconfirmed` (a successor the Broker
never learned may exist; revoke the application at the provider), `failed` (a
known token could not be revoked), `pending` (in progress; the revocation worker
retries), `revoked` (every known token revoked and no unknown successor can
exist) or `not_requested` (nothing was kept for revocation, as for every dialect
that does not revoke). Local access has ended whatever it reports.

`GET /v1/oauth/connections` returns one row per registration the caller's
connections select:

```json
[
  {
    "registration": "gitlab",
    "displayName": "GitLab",
    "connectionDescription": "Read and change GitLab projects as you",
    "consumers": [
      {"service": "gitlab", "displayName": "GitLab REST", "credentialVerificationSupported": true, "credentialVerificationInputs": []},
      {"service": "gitlab_git", "displayName": "GitLab Git", "credentialVerificationSupported": true, "credentialVerificationInputs": ["repository"]}
    ],
    "otherConsumers": 0,
    "permissionProfile": "default",
    "scopeMode": "explicit",
    "requestedScopes": ["api", "write_repository"],
    "target": "https://gitlab.example.com",
    "canConnect": true,
    "connectUnavailableReason": null,
    "canDisconnect": false,
    "remoteRevocation": "not_requested",
    "connection": null
  }
]
```

`consumers` lists the consuming services the caller may set up through (an
active `per_user` grant, or administrator discovery of an imported service);
`otherConsumers` counts the rest, which the connection serves too. A row appears
when the caller may set up at least one consumer, and an owned connection stays
listed after grant loss for local disconnect, with `consumers: []`. A
registration whose `remoteRevocation` is `pending`, `failed` or `unconfirmed`
also stays listed whatever the caller's entitlement or ownership, as a
cleanup-only row with `consumers: []`, `canConnect: false` and
`canDisconnect: false`, so provider-side cleanup stays visible after the owner
lost the last grant and disconnected.
`displayName` is the configured `display_name` of the first connection, by
connection ID, that selects the registration for the caller, or that
connection's ID; connections sharing a registration should set the same
`display_name`. `connectionDescription` comes from an entitled consumer's
backend.
An owned connection whose registration no credential connection selects for the
caller any more, because its last consumer was removed or rebound, is still
listed for local disconnect on ownership alone: its `displayName` is the
registration ID, and it has `permissionProfile: null`, `scopeMode: null`,
`target: null` and `requestedScopes: []`, since no binding names its profile and
the Broker keeps no durable record of the consented one, as well as
`consumers: []`, `otherConsumers: 0`, `connectionDescription: null`,
`canConnect: false`, `connectUnavailableReason: "no_personal_access"` and
`canDisconnect: true`. Such a registration, and one no longer configured at
all, also stays listed with `canDisconnect: false` while its `remoteRevocation`
is `pending`, `failed` or `unconfirmed`; a registration no longer configured
then has a disconnected `connection`. Every row carries the registration's
`remoteRevocation`, as the disconnect response reports it: it concerns the
owner's ended families (disconnected, superseded by a reconnect or account
replacement, ended by an uncertain refresh or by disablement), never the
current connection, which can be a different account.
`canConnect`, `canDisconnect` and required nullable `connectUnavailableReason`
are as follows: `connectUnavailableReason` is `null` when setup is available,
`no_personal_access` for missing grant authority, `service_unavailable` for an
imported service that cannot currently accept setup, or `login_binding_required`
when the registration's [login binding](oauth.md#gitlab-login-binding) needs a
Broker sign-in the caller has not linked. Owners retain metadata and
local disconnect for existing connections after grant loss. Rows and flags follow
the [OAuth ownership rules](oauth.md#browser-management-api).

Each row also includes `scopeMode` with value `explicit` or `server_default`,
or `null` on a cleanup-only row whose profile is unknown. `requestedScopes`
remains an array and is empty for server-default targets and unknown profiles. `connection.targets[].scopes` contains current known
scope evidence from token responses or the adapter's documented rules for omitted
`scope`; see [MCP permission modes](imported-oauth.md#permission-modes) and
[Gmail OAuth](providers-gmail.md). An empty array in server-default mode means
scope details are unavailable, not that the token has no authority. Clients must
use `scopeMode` to describe the permission policy and must not interpret these
arrays as an enforced scope ceiling or proof of what the latest token response
reported.

Gmail uses the existing invoke route (`/v1/invoke/gmail/{action}`) and Google account
linking uses `/v1/oauth/callback/google` for a registration named `google`. Callback
parsing tolerates bounded provider extension fields but rejects duplicate parameters;
a supplied Google issuer must match. See [Gmail](providers-gmail.md).

Agent-token action options and effective-access previews use `scope: "unscoped"`
for actions without a resource selector (including Gmail), omitting resource fields.
Scalar options use `scope: "resource"` and `resourceType`; containment options use
`scope: "location"`, `resourceTypes` and `domain`. Their `executionContexts`
describe explicit action grants. Location options retain complete or too-complex
entries per execution context without inventing scalar clause arrays. Caller-filtered discovery
uses ordinary grant selection for these actions and excludes them when a token
tries to impose a resource restriction on that service.


## Imported MCP actions

Import management routes live under `/v1/admin/imports`. Administrators and
auditors may list, inspect, and read saved previews. Discovery, acceptance,
credential writes, and every state change require administrator write authority.
They cover list/create, inspect/update, document upload, discover/preview/accept, service/action
status, and encrypted execution/discovery/transport token writes and deletion.
See the [management route table](imported-services.md#cli-and-http-management).
Mutations use expected service/catalog versions and normal browser CSRF checks;
token input is marked sensitive and plaintext is never returned. These routes are
excluded from agent MCP tools. Restoring retained grants requires confirmation.
Preview results include grant IDs by action, so reviewing one changed action need
not confirm unrelated grants on the same service.

`GET /v1/admin/imports` always includes `gatewayBindings`, an array of the
operator's reserved gateway identities; it is empty when none are configured.
Each entry requires `service`, `endpoint`, `brokerHosts`, `authModes`,
`allowForwardedIdentity`, and `available`. An unavailable entry also includes
`unavailableReason`. Here, `available` means that the identity is eligible for
creating a new gateway import: an already retained identity, a disabled binding,
or a missing permitted gateway adapter/protocol makes it false. It does not
report whether an existing import can execute. Proxy credentials and secret
references are not returned. See [gateway bindings](configuration.md#imported-gateway-bindings).

`PUT /v1/admin/imports/{service}/document` is available for imports configured
with an uploaded document source. Required query parameters are `expectedVersion`
and `expectedCatalogRevision`; optional `filename` is a bounded basename, never
a local path. Send the exact UTF-8 JSON document as `application/json`, up to
4 MiB for authenticated requests and within the configured HTTP body, startup
hard cap and upstream response limits. Anonymous requests retain the 1 MiB
control-plane cap. The entire body must arrive within the smaller of
`limits.request_body_timeout_ms` and 15 seconds from admission; a receive timeout
returns HTTP 408. It uses
administrator authorization, browser CSRF and operator gates before discovery.
Successful validation atomically stores the document and the ordinary discovery
preview, quarantining changed or missing accepted actions. Failure preserves the
previous document, preview and versions. The response includes safe document
metadata with the service and never the raw source. Invalid uploaded JSON or
document structure returns HTTP 400 `input_invalid`; a document exceeding the
effective byte cap returns HTTP 413 `body_size_denied`. See
[upload lifecycle and CLI](imported-openapi.md#uploading-and-replacing-a-document).

Command import type reviews also report exclusion-capability changes in
`resourceTypeChanges`: `exclusions_supported` or `exclusions_unsupported` in
`details`, and `blockingGroups: [{id, resourceIds}]` when group exclusions prevent
an opt-out. A rejected acceptance reports those references as
`target.resourceGroups: [{type, id, resourceIds}]`, where `type` is the Broker
resource type ID and `id` is the group ID. Lists and resource memberships are
bounded at 100. Remove the indicated exclusions before retrying; the check runs
again inside acceptance. See [imported resource types](imported-services.md#imported-resource-types).

The `POST /v1/admin/imports/{service}/accept` result always includes
`classificationChanges: [{action, from, to}]`, with `from` `"read"`, `"write"` or
`null` (a newly accepted action) and `to` `"read"` or `"write"`: each selected
action whose `readOnly` differs from its current accepted definition, and each
action the acceptance adds. The list is empty when nothing is reclassified. A
refusal for a missing `confirmAffectedGrants` is a 400 `input_invalid` whose
`target.classificationChanges` carries the same list. Preview, settings and status
results do not include it. A reclassification limits
[read-only identity paths](managed-identity.md#read-only-paths) for requests
admitted after it is published; see
[classification review](imported-services.md#classification-and-read-only-identity-access).

Approved OAuth registrations returned by `GET /v1/admin/imports` include
`scopeMode` on each `permissionProfiles` entry, alongside its `id` and `scopes`
array. Server-default profiles have an empty array and must be presented as
**Server-default permissions**. These operator-owned profiles cannot be edited
through import management routes.

Use the caller-filtered catalog for the service/action names and accepted schemas of
imported MCP tools. These are action-only grants without resource scopes. Results
preserve MCP content as JSON under `result.upstreamMcp`; images/audio remain bounded
JSON and resource links are not fetched. The entire opaque payload is catalog-marked
sensitive, including reads, so output markers cover private data as well as secret
exports. Writes are reported as applied but unverified on upstream success; failures
after dispatch may be uncertain and are never automatically replayed. Saving a local
response is separate from operation success. See the imported-services guide in
`docs/imported-services.md` for administrative setup and supported protocol limits.

Import detail and mutation result objects require `scopedMcp`. Gateway imports
return `scopedMcp: null`; actions/tools imports return
`scopedMcp: {ready, issues, truncated}`. Each issue has a `code` and canonical
`actions`. Import preview results also require
`scopedMcpWarnings: [{toolIndex, proposedAction, codes}]`; gateways return an empty
array. These warnings are independent of the persisted manifest/hash and describe
possible scoped MCP name conflicts, not unsupported aggregate operations. See
[imported service readiness](imported-services.md#service-specific-mcp-readiness).
