# Configuration reference

This document describes every section of the broker configuration file, the
separate CLI client config, and how `agent-access config validate` checks the
client config. It reflects the configuration structures and validation rules in
`crates/agent-access-core/src/lib.rs`.

Two distinct config files exist:

- The **broker config** (`BrokerConfig`), loaded by the `agent-access-broker`
  service. A sample lives at `agent-access-broker.sample.toml`.
- The **CLI client config** (`CliConfig`), loaded by the `agent-access` CLI. A
  sample lives at `agent-access.sample.toml`.

They are unrelated structs. The broker config has no listen-address or
`[service]` block; the CLI config's `[service].url` is purely a client setting.

## Listener transport

TCP listener addresses and inbound TLS are `agent-access-broker serve` options,
not TOML fields. The local peer-credential listener uses
[`[local_socket]`](#local_socket). The main listener always binds `--listen` (default
`127.0.0.1:8787`); the gateway listener binds only with `--gateway-listen`.
Each independently serves HTTP when its TLS pair is absent or HTTPS when both
paths are present:

| Listener | File | Direct path | Variable containing the path |
| --- | --- | --- | --- |
| Main | PEM certificate chain | `--tls-cert-chain PATH` | `--tls-cert-chain-path-env NAME` |
| Main | PEM private key | `--tls-private-key PATH` | `--tls-private-key-path-env NAME` |
| Gateway | PEM certificate chain | `--gateway-tls-cert-chain PATH` | `--gateway-tls-cert-chain-path-env NAME` |
| Gateway | PEM private key | `--gateway-tls-private-key PATH` | `--gateway-tls-private-key-path-env NAME` |

Choose one source for each file. A direct chain path can be paired with a
key path from the environment or vice versa. `NAME` must match
`[A-Z_][A-Z0-9_]*`. Each variable supplies a file path, never PEM contents.
An unset or empty variable stops startup. The same file checks apply to both
forms.

An incomplete pair is invalid; gateway TLS also requires `--gateway-listen`.
HTTPS replaces HTTP on the selected address. The listener does not accept both
protocols on one port or fall back to HTTP. TLS settings do not create another
listener or change its routes. The two listeners may share certificate/key
files or use separate identities.

Changing addresses, TLS mode, or file paths requires restart. Every configuration
reload reads replacement material at the configured paths, even with unchanged
TOML. Validation or admission failure before publication retains the previous
runtime and both TLS identities. `config validate` checks the TOML document;
`serve` checks the TLS files before serving. See [listener TLS](operator-guide.md#listener-tls)
for file requirements, client trust, and rotation.

## Canonical broker config shape

`BrokerConfig` and every nested struct use `#[serde(deny_unknown_fields)]`, so
any unrecognized key anywhere in the file is a hard parse error. Each
`[providers.<kind>]` table is parsed by the backend of that kind that the
broker binary registers, with the same strictness; a table for a kind the
binary does not register is a parse error that lists the supported kinds.

Sections fall into three categories:

| Category | Sections | Behavior when absent |
| --- | --- | --- |
| Mandatory | `identity`, `policy`, `limits` | parse error; an omitted `[limits]` is reported as its missing `upload_spool_dir` |
| Optional | `execution_context`, `managed_store`, `postgresql`, `credential_encryption`, `broker_tokens`, `audit` | feature-specific behavior described below. Audit is disabled without `[audit]` |
| Defaulted | `deployment`, `network`, `credentials`, `imports`, `command_imports`, `oauth`, `applications`, `access_key_types`, `usernames`, `local_socket`, `management`, `browser_auth`, `portal`, `mcp`, `providers`, `gateways`, `attribution` | filled with built-in defaults |

### Conditional requirements

These cross-section rules are enforced by validation (not by the parser):

- Configure `[managed_store]` and `[postgresql]` together. Managed data
  requires `[credential_encryption]`. A static installation can omit both
  store sections. Audit has a separate [destination](#audit).
- A `broker_tokens` identity source requires both `[managed_store]` and
  `[broker_tokens]`.
- Any `[credentials.connections]` entry requires both `[managed_store]` and
  `[credential_encryption]`.
- `management.enabled = true` requires `[managed_store]` unless management is
  configured only for explicit classless static TOML admin config operations:
  `allow_classless_admin_identities = true`, at least one configured admin
  principal or group, and `initial_admin.mode = "disabled"`.
- `browser_auth.enabled = true` requires `[managed_store]`, `[broker_tokens]`,
  `management.enabled = true`, `browser_auth.csrf_key_ref`, and
  `browser_auth.local_password.enabled = true`.
- `browser_auth.local_password.enabled = true` requires
  `browser_auth.local_password.pepper_ref`.
- `browser_auth.oidc.microsoft.enabled = true` additionally requires managed
  identity authority, `[managed_store]`, `[broker_tokens]`, enabled management,
  enabled browser auth, and enabled local-password login. It also requires the
  Microsoft tenant, client, and two OIDC secret references described under
  [`[browser_auth]`](#browser_auth).
- `portal.enabled = true` requires `browser_auth.enabled = true` and an
  absolute `portal.static_dir`.
- Any `[applications.<id>]` entry requires managed identity authority,
  `[managed_store]`, `[broker_tokens]` with a `broker_tokens` identity source,
  `browser_auth.enabled = true` with `browser_auth.public_origin`, and
  `management.enabled = true`. See [Applications](#applications).
- Any non-empty `[usernames]` list requires managed identity authority and
  `[managed_store]`; username allocation, fill, confirmation and sign-in
  derivation do not require `[broker_tokens]`.
- Any `[access_key_types.<id>]` entry, `allow_access_key_resolution` or nonempty
  `access_key_snapshot_types` requires
  managed identity authority, `[managed_store]` and `[broker_tokens]`.
- The local socket’s `identity_token` operation and
  `allow_identity_token_resolution` require managed identity authority,
  `[managed_store]` and `[credential_encryption]`, not `[broker_tokens]`.
- Under managed identity authority the only identity source is
  `broker_tokens`. Without `[broker_tokens]`, `identity.mode = "required"` or
  `"optional"` therefore also needs a trusted caller with
  `allow_forwarded_identity` or `username_namespace`; otherwise only
  `identity.mode = "anonymous"` validates, which production permits only with
  `deployment.allow_production_anonymous = true`.

Validation runs `deployment`, `identity`, `execution_context`, `network`, managed sections,
`credentials`, `providers`, `gateways`, `policy`,
`attribution`, `limits`, and `audit` checks and returns the full list of
errors at once.

## `[local_socket]`

The optional Linux local listener serves operations for the calling OS user.
It is independent of the public HTTP listeners and uses kernel peer credentials,
not Broker tokens, cookies or identity headers.

```toml
[local_socket]
path = "/run/agent-access-broker/local.sock"
operations = ["identity_token"]
refused_os_accounts = ["example-service"]
```

| Key | Meaning |
| --- | --- |
| `path` | Socket path; absent by default. `serve --local-socket <path>` overrides it. An empty path or NUL is invalid. |
| `operations` | Enabled local operations; empty by default. Only `identity_token` is supported. A configured or command-line path requires a nonempty list. Unknown operation names are refused. |
| `refused_os_accounts` | Exact OS account names to refuse, empty by default. UID 0 and the Broker’s own UID are always refused. |

Operations may be configured without a path for use with `--local-socket`.
Setting a path starts the socket; enabling `identity_token` requires managed
identity authority, `[managed_store]` and `[credential_encryption]`. It does
not require `[broker_tokens]`; without it, the identity mode must still meet the
[conditional requirements](#conditional-requirements). Effective socket settings are restart-only: a
reload that changes the effective path, operations or refused accounts is
refused. `--local-socket` remains in force through reloads, so editing a TOML
path that it overrides does not change the effective listener.
The local operation requires a configured `[audit]` destination. Without one
it returns 503 `unavailable`. Once configured, authorized releases continue
during delivery failures. Monitor [delivery and privileged losses](operator-guide.md#writer-health-and-recovery).
See [local socket operation](operator-guide.md#local-peer-credential-socket)
for filesystem permissions and account lifecycle, and the
[wire contract](http-api.md#local-identity-token).

## `[deployment]`

```toml
[deployment]
environment = "development"          # default
allow_production_anonymous = false   # default
enable_fake_service = false          # default
# node_id = "broker-prod-1"          # optional; defaults to the host name
```

- `environment` must be one of `production`, `staging`, `development`, `test`.
- When `environment = "production"` and `identity.mode = "anonymous"`,
  `allow_production_anonymous` must be `true`, otherwise validation fails.
- `enable_fake_service = true` permits the development fixtures: the `fake`
  backend (configured with an empty `[providers.fake]` table) and OAuth stub
  registrations. It is rejected when `environment = "production"`, and
  `[providers.fake]` without it fails validation.
- `node_id` names this broker in every audit record (`nodeId`) and in
  state-lock holder metadata. It must be 1 to 128 characters matching
  `^[A-Za-z0-9][A-Za-z0-9._-]*$`. When it is unset, `serve` uses the operating
  system host name (read the same way as for state-lock metadata, once per
  process); if the host name cannot be read or does not match the rule, `serve`
  fails at startup and asks for an explicit `node_id`. `config validate` stays
  offline: it validates an explicit `node_id` and does not resolve the host
  name. Uniqueness across brokers is the operator's responsibility: set
  `node_id` explicitly wherever host names are not stable (containers) or not
  unique. Reload rejects a change to the effective node ID with
  `config_admission_failed`; it requires a restart.

### Readiness and optional route checks

For a managed deployment, run each host against the same writable PostgreSQL
database and deployment ID. A new process gets a fresh holder ID. The
human-readable `node_id` has no role in election. PostgreSQL serializes
claims for one lease, so two running Brokers need no peer list, site
designation or application quorum. The serving Broker renews a 30-second
lease about every five seconds. It retries transient renewal failures
within the current lease. If renewal still fails, it stops admitting
work before expiry. A clean service stop can release the lease early.
After an unclean loss, a compatible standby can claim once the lease
expires and conflicting database locks clear. Returning hosts
compete on the same terms, with no automatic return to a preferred host.

Use the **main listener** for these probes. Route all client and gateway
traffic only to a backend returning HTTP 200 on `GET /v1/readyz`.
Continue checking backups when they return 503. During a brief PostgreSQL
interruption, the owner can remain ready for requests it can authorize
locally while requests that need the database return 503. See the
[availability guide](availability.md) for outage behavior and the limits
on new requests and transfers. Restrict direct connections and route
through the balancer. `GET /v1/healthz` can remain healthy on a
standby or during a database outage. Use that endpoint for process
liveness. During a switch an operation can fail, and a commit
can have an unknown outcome. The Broker reconnects for subsequent work.
It never resumes a lost stream or replays a request during takeover.
Clients must reinitialize HTTP MCP sessions. Rate limits, audit queues and
delivery counters stay on the original process. A successor can read shared
PostgreSQL history. Local files stay on the original host. Monitor
[audit delivery](availability.md#audit-delivery) independently of lease
renewal and readiness.

A routing outage alone does not stop the owner renewing while it still has
database access. To move traffic manually, stop the isolated Broker. To
permit automatic handoff on loss of backend probe traffic, configure
`[deployment.route_check]` on **every** host. It is disabled by default
and requires a managed store. The example addresses are documentation IPs.
See the [availability guide](availability.md) for the load balancer
configuration and handoff checks.

```toml
[deployment.route_check]
proxy_peers = ["192.0.2.8", "192.0.2.9"]
```

Use a protected backend path. Supply distinct unicast IP addresses of the
load balancers as seen on the actual connection. Never trust forwarded
headers. Strip `X-Broker-Route-Check` from incoming client requests.
The balancer must complete an ordinary readiness exchange, then send
another `GET /v1/readyz` with exactly one `X-Broker-Route-Check: confirmed`
header, even when the first reply was 503. Keep both exchanges going for
unready servers, for example every two seconds. The logic assumes only
the trusted balancer can add this marker.

Three consecutive confirmations one to four seconds apart can qualify
a standby to offer takeover through PostgreSQL. An owner that has served
for at least 20 seconds and has gone 20 seconds without confirmation can
yield to a recently confirmed standby. The standby gets a brief preference
to claim. The database lease remains authoritative. This signal can
detect loss of the proxy-to-backend route. It cannot detect a broken
client-facing route if the same balancer keeps completing both exchanges.
Test both directions before enabling it. Updating an existing peer list
requires a local restart. Enabling or disabling route checks changes
shared settings and requires [stopped approval](#managed-configuration-changes).

## `[network]`

```toml
[network]
trusted_proxies = []   # default empty

# Optional:
# [network.egress_proxy]
# url = "https://proxy.example:8443"
# username_ref = "env:EGRESS_PROXY_USERNAME"
# password_ref = "env:EGRESS_PROXY_PASSWORD"
```

- Each `trusted_proxies` entry must be a bare IP address or a CIDR (prefix
  `<= 32` for IPv4 / `<= 128` for IPv6). `"*"` and `/0` CIDRs are rejected in
  every environment; list the exact reverse-proxy addresses or subnets that are
  allowed to supply `Forwarded` or `X-Forwarded-For`.
- `egress_proxy` is the global outbound-proxy default. Its `Debug`
  representation redacts the URL down to scheme/host/port and shows the refs as
  `<redacted>`. See [Egress proxy](#egress-proxy-configuration) for the URL
  rules, which are shared across all proxy scopes.

### `[network.outbound_tls]`

One TLS trust policy applies to all Broker-owned outbound HTTPS clients: provider
API calls, uploads and downloads, Git gateways and credential verification, and
Microsoft OIDC discovery and token requests. HTTPS egress proxies use the same
trust policy. The separate `agent-access` CLI retains its `service.tls` settings.

```toml
[network.outbound_tls]
trust = "system" # default: system | custom | system_plus_custom
# ca_certificate = "/etc/agent-access-broker/ca/organization.pem"
```

| `trust` | Trusted certificates | `ca_certificate` |
| --- | --- | --- |
| `system` | Native system roots visible to the Broker process | Must be absent |
| `custom` | Only the configured PEM bundle | Required |
| `system_plus_custom` | Native system roots and the configured PEM bundle | Required |

The default uses the process-visible native trust store rather than bundled
WebPKI public roots. `SSL_CERT_FILE` and `SSL_CERT_DIR` can replace native-store
discovery; check the Broker service's environment when its trust differs from a
shell command. `custom` does not read the native store. `system_plus_custom` adds
trust and does not pin a server certificate. All modes verify certificate chains
and hostnames; there is no option to disable verification or override trust per
provider or controller.

`ca_certificate` must be an absolute path to a readable regular file of at most
4 MiB containing one or more valid `CERTIFICATE` PEM blocks. Empty bundles, other PEM blocks,
trailing non-whitespace text, and malformed certificates are rejected. Missing
files are errors. `config validate`, startup, and reload check the selected trust
sources; an unavailable or empty selected native store is an error.
Native certificates that Rustls cannot parse are skipped, as in Reqwest's
native-root handling; at least one usable native root is required. Startup and
reload log the skipped count as a warning. `config validate` checks usability
and reports errors but does not install service logging or print that count.
Native-store read errors include their underlying context and reject admission.
Custom bundles remain strict: every certificate must be usable.

Roots are captured once for each runtime candidate. A successful reload rebuilds
outbound clients with the new roots, including when the bundle contents change
at the same path. In-flight requests retain their admitted runtime's trust.
A failed reload leaves the active runtime and its trust unchanged. Replacing a
bundle or installing a system CA takes effect after reload or restart.

To add an internal CA while retaining system trust:

```toml
[network.outbound_tls]
trust = "system_plus_custom"
ca_certificate = "/etc/agent-access-broker/ca/organization.pem"
```

## `[execution_context]`

Execution context is a single attested authorization attribute. A configured
[trusted caller](trusted-callers.md) either asserts it through the fixed
`X-Agent-Access-Context` header or receives its configured fixed value. A context
or identity-fingerprint header always requires valid caller authentication on
HTTP, MCP and Git. Header-free direct clients use ordinary authentication and
the configured direct default. A caller credential alone never supplies a principal.

```toml
[execution_context]
allowed_values = ["default", "workstation", "internal", "external"]
default_context = "default" # optional conservative fallback for contextless callers
```

- `allowed_values` must contain one to 64 unique values. Every value must match
  `^[a-z][a-z0-9_-]{0,63}$` exactly; there is no wildcard and values are not
  trimmed or case-normalized.
- `default_context`, when present, must be one of `allowed_values`. A missing
  request without a trusted caller resolves to that one concrete value. Use a
  conservative value for direct callers, with grants and token caveats limited
  accordingly. Asserted callers must provide their assertion; fixed callers use
  their configured context. Remove it when all governed traffic must have an
  attested context, so missing headers fail with `execution_context_required`.
- A present header must contain exactly one ASCII safe slug and be a configured
  value. Duplicate fields, comma lists, whitespace, alternate case, malformed
  values, and unknown values fail closed with `execution_context_invalid`.
- When the whole section is absent, a missing header resolves to built-in
  `default`, omitted TOML grant contexts normalize to `["default"]`, and any
  present context header is rejected. The `default` value is one execution
  context, not a wildcard.
- `X-Agent-Access-Context` is reserved case-insensitively. It cannot be an
  identity-source header, browser CSRF header, or caller-controlled provider
  header, and it is never forwarded upstream.

The broker resolves this attribute for governed invocation, discovery, and Git-gateway traffic before token lookup, grant planning, provider
lookup, or credential selection. Management, browser login, health, readiness,
and reload routes do not acquire service-policy authority from this header.

The same registry supplies the explicit choices for account/group agent-token
issuance policies. Adding a value never expands saved policies automatically.
Startup and reload reject removed values still referenced by any principal
policy, including inactive principals, and by any group policy under managed
identity, including disabled groups. Managed group policies are dormant under
TOML identity; switching back checks them. Policy authority does not affect this
rule. Normal policy edits must clear references before retirement. Offline
`config validate` does not open the managed store and cannot detect these
stored-reference blockers. Follow [context retirement and recovery](operator-guide.md#issuance-context-retirement-and-recovery),
including the staged `default` transition when introducing an explicit registry.

## `[mcp]`

Optional downstream Streamable HTTP MCP uses `/mcp` and `/mcp/{service}` on the public listener.
Use native HTTPS or terminate TLS at trusted ingress that preserves the public
Host. Enabling MCP does not create another listener. This setting controls downstream client connections;
upstream imports are configured separately. Keep `public_url` at `/mcp`; a
service-specific connection appends its canonical service ID. No per-service
listener, URL record or enable flag is needed. Proxy rules must permit both path
forms with identical identity, context, Host and Origin protections.

```toml
[mcp]
enabled = false
output_schemas = "off"       # on | off; HTTP query overrides this default
include_text_copy = true      # HTTP query overrides this default
public_url = "https://broker.example.com/mcp"
allowed_origins = []
max_request_bytes = 16777216
max_response_bytes = 16777216
max_catalog_bytes = 67108864
operation_timeout_ms = 120000
protocol_timeout_ms = 30000
max_sessions = 256
max_sessions_per_principal = 8
session_idle_timeout_ms = 900000
session_max_lifetime_ms = 3600000
max_control_requests = 64
max_control_requests_per_principal = 8
```

These are defaults, except `public_url`, which must be supplied when enabled.
The URL must use HTTPS and exact path `/mcp`, without credentials, query or
fragment. Clients append optional
[`outputSchemas`](mcp.md#output-schemas),
[`preferredOutputContentFormat`](mcp.md#output-content-formats) and
[`includeTextCopy`](mcp.md#tool-result-text-copies) query parameters to their own
endpoint URLs. An explicit `outputSchemas` or `includeTextCopy` wins over the
corresponding application setting and Broker default. Application-issued
Broker tokens can have [application MCP defaults](#application-mcp-defaults)
between the query selection and `[mcp].output_schemas` or
`[mcp].include_text_copy`. Without configuration, schemas are `off` and text
copies are `true`. Values are validated even when HTTP MCP is disabled.
Local stdio uses its own [client defaults](#cli-client-config-and-config-validate).
Loopback HTTP is permitted only in development/test deployments.
Enable an `Authorization` identity source with canonical `scheme = "Bearer"` and
type `static_principals` or `broker_tokens`, or a named trusted caller with
`username_namespace` or `allow_forwarded_identity = true`. The caller options
admit managed username or fingerprint identities respectively; direct username
callers additionally require `credential_transport = "authorization_user"` and
fixed context. Every request requires an invocation identity;
ordinary anonymous service discovery and browser cookies do not apply here.
With a Bearer `broker_tokens` source, token options report this URL and the
portal shows MCP client setup after issuing an agent token.

MCP sign-in discovery is available when `[mcp].enabled = true`, an
`Authorization` source uses `scheme = "Bearer"` and `type = "broker_tokens"`,
browser sign-in is enabled with `browser_auth.public_origin`, and either an
application is listed with `client_type = "public"` or
`[unlisted_applications].enabled = true`. The Broker evaluates
these conditions against the active configuration after reload. Use a shared
origin for `[mcp].public_url` and `browser_auth.public_origin` when possible,
for example `https://broker.example.test/mcp` and `https://broker.example.test`.
Configure and share MCP addresses in the parsed form used by the discovery
pointer and the metadata document's `resource` value, with a lowercase scheme
and host and the default port omitted.
Serve the protected resource routes at the MCP origin and the authorization
server routes at the issuer origin. Preserve the whole query in routing
both MCP requests and protected resource metadata requests. See
[MCP sign-in](mcp.md#sign-in-from-an-mcp-client).

`allowed_origins` contains exact canonical HTTP(S) origins, without paths or
wildcards. An empty list permits clients that omit Origin and rejects all
requests that supply it. It validates the request's Origin. Host and session
checks also apply to native clients. The browser handles application consent
at the portal. MCP sends no cross-origin response headers for that flow.

The request cap cannot exceed `limits.max_http_body_bytes`. Response size counts
the serialized MCP result, including structured content and any emitted escaped
text copy, with space reserved for protocol framing. It must be at least 64 KiB.
Catalog work must allow at least one response cap. Tool pages contain at most 100 definitions
and may be shorter to stay within the response cap.

Aggregate and service connections share session and control pools. Two clients
with four HTTP service connections each consume the default eight sessions per
principal; allow restart overlap until abandoned sessions expire (15 minutes
idle by default). Size control limits for simultaneous initialization/listing
requests. Local stdio connections do not allocate downstream HTTP MCP sessions.

Session and control limits must be positive and per-principal limits cannot
exceed their global values. Session idle time cannot exceed maximum lifetime.
All deadlines must be positive. Control requests and responses have bounded
admission; provider work also uses the existing shared execution limits and
invocation limits: each action `tools/call` is counted once against the
caller's [service invocation limit](#service-invocation-limits). Protocol
messages, discovery helper tools, cancellation notifications, and session DELETE
are never counted, so an exhausted invocation budget does not prevent
cancellation. Authentication-failure budgets apply to failed identity resolution. Streaming body reads retain the existing idle
timeout; SSE keepalives are scheduled within that idle window.

`operation_timeout_ms` is the total HTTP MCP invocation deadline, including
rate waiting, preparation, execution and verification; admission does not restart
it. It does not change REST/stdio's own deadlines. `protocol_timeout_ms` bounds
protocol/identity phases, discovery and completed-response
delivery; keepalives do not extend these deadlines. Session storage is ephemeral.
Restart, ownership changes or changes to `[mcp]` (except the two presentation
defaults), `[identity]`, `[execution_context]`, `[broker_tokens]`, the deployment
ID, configuration revision, key set revision or trusted-proxy configuration
invalidate sessions. Other reloads preserve sessions while each
request uses current authentication and policy. Presentation-default changes
apply on the next request; admitted operations retain their selection. A schema
default change invalidates a discovery cursor only when its effective schema
selection changes. Text-copy changes do not affect cursors. No result
retention/replay is provided.
Memory planning must account for concurrent work, not only a single wire cap.
At most `max_control_requests` incoming bodies and control operations can be
admitted globally, with separate native response leases capped by
`limits.max_concurrent_requests`. Each admitted discovery may project up to
`max_catalog_bytes`; each response has structured JSON, an optional escaped text
copy, capped serialization buffers, and bounded SDK queues. Provider work retains
its own upstream/result allocation limits. These byte budgets bound serialized work;
Rust JSON object overhead and provider allocations mean they are not a resident
memory limit. Size concurrency and byte budgets together. Expired sessions and
completed SDK response caches are discarded; there is no result retention.

Clients may append `includeTextCopy=false` to `/mcp` or `/mcp/<service>` to omit
the top-level text copy while retaining the complete structured result. This
per-request URL option overrides `[mcp].include_text_copy` and composes with
`preferredOutputContentFormat`; keep `public_url` query-free. Local stdio uses
`mcp serve --include-text-copy=false` over its own client `[mcp].include_text_copy`.
Both built-in defaults are `true`; neither toggle has an environment setting. See [MCP text copies](mcp.md#tool-result-text-copies)
and [MCP client setup](mcp.md#http-endpoint).

## `[identity]`

```toml
[identity]
mode = "required"          # required | optional | anonymous
authority = "toml"         # toml | managed
sources = []               # default empty
groups = []                # non-empty only in TOML authority; default empty
```

- `mode` must be `required`, `optional`, or `anonymous`.
- `authority` must be `toml` or `managed`.
- `required` and `optional` each need at least one source. `anonymous` needs
  none.
- `authority = "toml"` allows `static_principals` sources and
  `[[identity.groups]]`; it rejects `broker_tokens` sources.
- `authority = "managed"` allows `broker_tokens` sources and rejects static TOML
  principals and `[[identity.groups]]`.
- `groups` is a list of first-class TOML group objects. Group IDs must be valid
  identifiers, `anonymous` is reserved, `status` must be `active` or `disabled`,
  and every member must reference a configured static TOML principal.

```toml
[[identity.groups]]
id = "agent-users"
status = "active"
members = ["alice"]
```

Disabled TOML groups remain visible in management catalogs but do not authorize
policy grants.

### Identity sources

Each entry in `[[identity.sources]]` carries these common fields:

| Field | Required | Notes |
| --- | --- | --- |
| `name` | yes | Unique, matches `^[A-Za-z0-9._-]{1,128}$`; `browser-session` is reserved |
| `type` | yes | `static_principals` \| `broker_tokens` |
| `header` | yes | Valid HTTP header name |
| `scheme` | default `raw` | `raw` or `Bearer` |

A single header cannot be configured with two different schemes across sources.
`static_principals` and `broker_tokens` may repeat a header/scheme pair within
their respective authority modes. Any other `type` value is rejected.
`X-Agent-Access-Context` is also rejected because it is reserved for trusted
ingress attestation. The name `browser-session` is rejected in any letter case:
portal sign-in sessions record it as their identity source in audit. The broker
recognizes a browser session by its sign-in cookie, never by a source name.

#### `static_principals`

Maps raw tokens to principals.

```toml
[[identity.sources]]
name = "local"
type = "static_principals"
header = "Authorization"
scheme = "Bearer"

[[identity.sources.principals]]
principal = "alice"
token_refs = ["file:/run/agent-access/alice.token"]

[[identity.groups]]
id = "agent-users"
status = "active"
members = ["alice"]
```

- `principals` must be non-empty; every principal must be globally unique across
  all static sources and have at least one `env:`/`file:` token ref.
- A resolved token must not begin with the access-key prefix `aab_ak_`.
- Valid only when `identity.authority = "toml"`.

#### `broker_tokens`

Resolves opaque `aab_`-prefixed broker tokens from the managed store.

```toml
[[identity.sources]]
name = "managed"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"
```

- Rejects `principals`.
- Valid only when `identity.authority = "managed"`.
- Requires `[managed_store]` and `[broker_tokens]` elsewhere in the file.

## `[credentials]`

```toml
[credentials.connections]
[credentials.service]
[credentials.per_user]
[credentials.lookup]
```

`service`, `per_user` and `lookup` are keyed by service name
(`^[a-z][a-z0-9_-]{0,62}$`); `connections` is keyed by connection ID, which
follows the same pattern. All four default to empty, and their entries use
`deny_unknown_fields`.

A backend that explicitly declares no execution credential may use `service`
grants without an entry in this map. Teams obtains its signed endpoint from the
authorized managed resource; do not configure Teams service/per-user/lookup
credentials or dummy tokens.

There are four credential entry types:

| Type | Required fields | Allowed in |
| --- | --- | --- |
| `basic_api_token` | `username_ref`, `token_ref` (both `env:`/`file:` refs) | service, lookup |
| `bearer_token` | `token_ref` (`env:`/`file:` ref) | service, lookup |
| `secret_store` | `provider = "local_file"`, absolute `path` | per_user only |
| `connection` | `connection` (a `credentials.connections` ID) | per_user only |

A `per_user` entry's `type` must be `connection` or `secret_store`. Managed
principals' personal credentials come from [credential
connections](#credential-connections); `secret_store` serves configured static
principals from a local file.

Additional rules:

- `credentials.lookup.<service>` must set `read_only = true`.
- Jira, Confluence, and GitLab lookup-backed grants require
  `credentials.lookup.<service>` only when at least one lookup-backed grant for
  that service uses `credential_mode = "service"`. Per-user-only lookup-backed
  grants validate without a shared lookup credential.
- Static kinds must not set `provider` or `path`.
- A `credentials.service` or `credentials.lookup` entry of type
  `basic_api_token` or `bearer_token` may set `profile`: the token profile its
  service receives the credential as, which the service must declare with the
  same kind as `type` (see [token profiles](#connection-token-profiles)).
  Without it, the provider uses its default for the kind. No other entry sets
  `profile`; a `secret_store` record is always received as its own kind alone.
- `secret_store` must not set `username_ref`, `token_ref`, or `read_only`. Its
  `provider` must be `local_file` and `path` must be absolute.
- `connection` sets only `connection`, which must name a configured
  `[credentials.connections.<id>]` entry, and its key must be a configured
  service or gateway.

### Credential connections

A credential connection is one per-principal credential slot that one or more
services consume. Each consuming service names it from its `per_user` entry,
and every consumer then uses the same stored token or OAuth connection of the
calling principal. Grants stay per service, so sharing a connection never
widens what a principal may do: a GitLab REST grant does not authorize a Git
fetch.

```toml
# One GitLab token for GitLab REST and the GitLab Git gateway. A GitLab
# access token is the only type both accept, so no list is needed.
[credentials.connections.gitlab]
display_name = "GitLab"

[credentials.per_user.gitlab]
type = "connection"
connection = "gitlab"

[credentials.per_user.gitlab_git]
type = "connection"
connection = "gitlab"

# One Atlassian account token for Jira and Confluence on one site. With a
# cloud_id they accept several token types, so the connection lists the one
# it accepts.
[credentials.connections.atlassian]
display_name = "Atlassian"
token_profiles = ["atlassian-api-token"]

[credentials.per_user.jira]
type = "connection"
connection = "atlassian"

[credentials.per_user.confluence]
type = "connection"
connection = "atlassian"

# OAuth for people; Gmail has no stored token form.
[credentials.connections.gmail]
display_name = "Gmail"
oauth = { registration = "google", profile = "mail" }

[credentials.per_user.gmail]
type = "connection"
connection = "gmail"
```

Connection keys (`[credentials.connections.<id>]`):

| Key | Rule |
| --- | --- |
| `display_name` | Optional name that management shows, the connection ID when unset; must not be empty when set. Connections that select one OAuth registration share one OAuth row, labeled by the first of them by connection ID, so give them the same name |
| `token_profiles` | Optional list of the [token profiles](#connection-token-profiles) (token types) principals that use tokens may store, in the order a picker offers them: people (`user` principals) when the connection has no `oauth`, and service accounts and `system` principals unless `service_account_token_profiles` is set. Without `oauth`, omit it when the consumers accept only one type: the [implicit type](#the-implicit-token-type) |
| `service_account_token_profiles` | Optional list that replaces `token_profiles` for service accounts and `system` principals, in picker order. Requires `token_profiles`; not allowed beside `oauth`, where `token_profiles` already applies only to them |
| `oauth` | Optional `{ registration, profile }`: a configured `[oauth.registrations.<registration>]` and one of its `permission_profiles` |

A connection sets one of these combinations; any other fails validation, with
`credentials.connections.<id>.service_account_token_profiles requires
token_profiles, ...` or `... cannot be set beside oauth: ...`:

| Keys | People (`user`) | Service accounts and `system` principals |
| --- | --- | --- |
| None | The [implicit type](#the-implicit-token-type) | The implicit type |
| `token_profiles` | `token_profiles` | `token_profiles` |
| `token_profiles` and `service_account_token_profiles` | `token_profiles` | `service_account_token_profiles` |
| `oauth` | OAuth | None |
| `oauth` and `token_profiles` | OAuth | `token_profiles` |

A list must not be empty or name a profile twice; one profile may appear in
both lists. The administrator decides the method per connection; principals do
not choose between a token and OAuth, and the Broker never falls back from one
method to the other. A principal's kind selects the method from configuration
alone:

| Principal | Connection sets `oauth` | Connection does not set `oauth` |
| --- | --- | --- |
| `user` | The person's OAuth connection for the registration; a stored token is never read | A token of a `token_profiles` profile, or of the implicit type, the person stores |
| `service_account` | A token of a `token_profiles` profile an administrator provisions; none without that list | A token of a `service_account_token_profiles` profile, else of a `token_profiles` profile or the implicit type, an administrator provisions |
| `system` | A token of a `token_profiles` profile the principal stores; none without that list | The same list as a service account, stored by the principal |
| Configured static principal without an active managed principal of its ID, or anonymous caller | None | None |

Service accounts and `system` principals share one list, so changing a
principal between those kinds keeps its stored token usable. With one profile
in the selected list, a token is stored as that profile; with several, whoever
stores it chooses one (the person, or an administrator for a service account),
and the token keeps that profile. The stored token is used when the selected
list accepts its stored profile, and the provider receives it as that profile.

Selection never reads stored tokens or OAuth connections. Whether the selected
token is stored, or the selected OAuth connection is connected, is checked
separately: a missing token fails with `credential_not_found`, and an
unconnected account requires connecting. A principal for which the connection
selects no method has no personal credential for its consumers, and their
`per_user` calls fail with `credential_not_provisioned`. A configured static
principal whose ID names an active managed principal takes that principal's
kind, as do the classless management routes; other static principals keep
using `secret_store` entries.

Validation rules:

- **ID namespace.** A connection ID must not be `broker`. Token rows and
  credential rights are keyed by connection ID in the same namespace as
  services, so a connection ID may equal a service or gateway only when that
  service consumes it, and must not equal any other configured service or
  gateway. Startup and reload also reject a connection ID equal to an imported
  service ID, and creating an import rejects an ID a configured connection
  holds.
- **Token profiles.** Each entry of either list must satisfy these rules,
  checked once per profile: every consumer other than a Git gateway must
  declare it, and the consumers that declare it must agree on its credential
  kind. A Git gateway consumer accepts any token- or basic-kind profile that it
  or another consumer declares, and presents it as described under
  [`upstream_token_auth`](#gateways), except a profile a consumer marks
  route-bound: only the provider declaring such a profile may present it, so a
  connection listing one cannot have a Git gateway consumer. A list may mix
  kinds, such as a Git gateway's `git-basic-api-token` and `git-bearer-token`.
- **OAuth.** Every consumer must accept delegated credentials. The OAuth
  connection serves a consumer's metadata lookups as well as its execution.
  Today these consumers are `gmail`, GitLab REST (`gitlab`), Git gateways
  whose `credential_modes` include `per_user`, `jira`, `confluence`, and the
  development `oauth_stub` service; see [oauth.md](oauth.md),
  [Git gateway OAuth connections](git-http-gateway.md#oauth-connections) and
  [Jira](providers-jira.md#oauth-connections) and
  [Confluence](providers-confluence.md#oauth-connections) OAuth connections.
- **Shared registrations.** Connections that reference the same OAuth
  registration must use the same permission profile. They then share each
  person's OAuth connection for that registration, so connecting or
  disconnecting it affects every service using any of those connections.
- **Upstream authority.** Each service declares the upstream instance its
  credentials act on: GitLab REST the instance of its `api_base_url` (without
  `/api/v4`), a Git gateway its `upstream_base_url`, Jira and Confluence their
  tenant host with the configured cloud ID and, when the cloud ID gives them a
  gateway route, the Atlassian gateway, an HTTP import its endpoint, and the
  development `oauth_stub` service its `base_url`. A token connection (one with
  a list or the implicit type) with several consumers requires each to declare
  an authority naming one instance: the same origin and instance path, and the
  same tenant and tenant gateway, or neither. Jira and Confluence on one tenant host
  therefore share a token connection only with the same `cloud_id` (written in
  any UUID form). Otherwise validation reports
  `credentials.connections.<id>: <service> declares no upstream authority, so it
  cannot share a token connection` or `... <a> acts on <authority> but <b> acts
  on <authority>; a token connection's consumers must act on one upstream`. An OAuth
  connection requires the registration's dialect to accept each consumer, or
  reports `credentials.connections.<id>.oauth: <service> does not act on the
  upstream registration <registration> grants access to: <reason>`; the
  `gitlab` dialect accepts only consumers on its registration's instance, and
  the `atlassian` dialect only consumers whose `cloud_id` is its profile's
  target, which gives them the Atlassian gateway route. These checks
  run at `config validate`, at startup and reload, and whenever the imported
  catalog is published, including import creation, without contacting
  upstream. Stored tokens are not bound to an upstream: changing the consumers'
  base URLs sends existing tokens to the new host, as changing a provider's base
  URL always has.

**Storage.** A connection's token rows live in the managed store with the
connection ID as their `service` and `default` as their name, one per principal,
with the profile the token was stored as. A connection with the same ID as an
earlier per-service credential, listing that credential's profile, therefore
reads that service's stored tokens unchanged. Stored rows the configuration no
longer selects, such as rows under another name or of a profile the owner's
list does not accept, stay stored but unread, and their owners and
administrators can list and delete them; listing the profile again uses the
row without re-entry. Credential rights apply to `(connection, default)`.

**Imported services.** The runtime publishes a single-consumer connection,
keyed by the imported service ID, for each import with a supported, allowed
personal binding. It mirrors that binding and never adds a second method:

| Import's personal binding | Published connection |
| --- | --- |
| None, unsupported or not allowed (service-only, credential-free, unapproved OAuth) | None |
| Static personal credential | `token_profiles` with the one profile, for every principal kind: `token`, or `username-token` for HTTP Basic and command imports that declare `username_token` |
| Approved MCP OAuth | `oauth` only, with the import's registration and profile |

Imported connections are not configured in TOML. See
[imported services](imported-services.md#credentials-and-identity) and
[command imports](command-imports.md#credentials).

**Provider validation.** A backend's own configuration checks see the credential
sources configured for its service under `credentials.service`,
`credentials.per_user` and `credentials.lookup` (`ServiceCredentialKinds`): the
shared credentials' kinds and `profile`, the token profiles a `type =
"connection"` entry's connection accepts in either list or as its implicit
type, whether it offers OAuth, and whether the per-user entry is a
`secret_store`. Gmail therefore
requires a connection with only `oauth`, Teams accepts no execution credential,
and Jira and Confluence check that each source reaches the route its token type
takes (see [`[providers.jira]`](#providersjira)).

### The implicit token type

A connection that sets neither `oauth` nor a list accepts the one token profile
its consumers could accept, as if listed in `token_profiles`. Every consumer
other than a Git gateway must declare it, and the declaring consumers must
agree on its credential kind. A consuming Git gateway must be able to present
it. Credential targets and lists report it like a listed profile. For example,
a connection that GitLab REST and a GitLab Git gateway
share implies `gitlab-access-token`, and one that Jira and Confluence without a
`cloud_id` share implies `atlassian-api-token`. A SonarQube connection implies
`sonarqube-user-token`. Validation fails when there is
none, with `credentials.connections.<id> has no method: set oauth or
token_profiles; its consumers declare no token profile it could accept`, and
when there are several, such as for Jira or Confluence with a `cloud_id`, with
`credentials.connections.<id> must set token_profiles: its consumers accept
several token profiles (<profiles>)`. The type is resolved from the consumers
configured at `config validate`, startup, reload and every imported-catalog
publication, so a change that gives the consumers another possible type, such
as setting a `cloud_id`, requires listing the accepted types.

No type is implied beside `oauth`: without `token_profiles`, service accounts
and `system` principals have no method there.

### Connection token profiles

The supported token profiles in `token_profiles` and
`service_account_token_profiles`, and the credential kind each resolves to,
depend on the consumers and the surrounding config:

| Consumer | Profile | Resolves to | Requires |
| --- | --- | --- | --- |
| `jira`, `confluence` | `atlassian-api-token` (label "Classic API token (site)") | `basic_api_token` | the provider is configured; the account email and classic API token reach the site |
| `jira`, `confluence` | `atlassian-scoped-api-token` (label "Scoped API token (gateway)") | `basic_api_token` | the provider sets `cloud_id`; the account email and scoped API token reach the gateway as Basic |
| `jira`, `confluence` | `atlassian-bearer-token` (label "Service account token (gateway)") | `bearer_token` | the provider sets `cloud_id`; a service account's bearer token reaches the gateway |
| `gitlab` | `gitlab-access-token` | `bearer_token` | `[providers.gitlab]` present |
| `cloudbees_ci` | `cloudbees-ci-api-token` | `basic_api_token` | `[providers.cloudbees_ci]` present |
| `sonarqube` | `sonarqube-user-token` (label "SonarQube User token") | `bearer_token` | `[providers.sonarqube]` present, route-bound to the SonarQube provider |
| any Git HTTP gateway | `git-basic-api-token` | `basic_api_token` | the `gateways.<service>` entry has `kind = "git_http"` and allows `per_user` |
| any Git HTTP gateway | `git-bearer-token` | `bearer_token` | the `gateways.<service>` entry has `kind = "git_http"` and allows `per_user` |

Any other profile fails validation, as does a profile that one consumer of the
connection does not declare, with `credentials.connections.<id>.<list> profile
<profile> is unsupported for service <service>, which accepts <profiles>`. A
Git gateway also accepts the profile of another consumer of its connection, such
as `gitlab-access-token`. It presents a bearer-kind credential as its
[`upstream_token_auth`](#gateways) selects, and a basic-kind credential with its
own username. A Git gateway never consumes a connection that lists a
route-bound profile, which only its declaring provider may present; all three
Atlassian profiles are route-bound, because the token type decides where Jira
and Confluence send it.

Jira and Confluence declare the same Atlassian profiles, so one connection can
serve both on one site with one `cloud_id`. Each stored token takes the route
its type selects, so one connection may mix types, such as classic API tokens
and service-account tokens for service accounts, beside OAuth for people.
Classic API tokens are account-wide: a shared `atlassian-api-token` connection
lets each principal store one email and token for both products. Atlassian
service-account tokens are scoped to the products chosen when they are created,
and Atlassian does not document one token holding both products' scopes, so
give each product its own connection for them unless you have verified such a
token. Every accepted type's route must be reachable (see
[`[providers.jira]`](#providersjira)).

### Secret-ref syntax

A secret reference is either:

- `env:NAME` where `NAME` matches `^[A-Z_][A-Z0-9_]*$`, or
- `file:/absolute/path` (the path must begin with `/`).

## `[managed_store]`, `[broker_tokens]`, `[credential_encryption]`

### `[managed_store]`

Use [PostgreSQL 16 or later](postgresql-commands.md) for managed data.
Enable it by providing both sections below, plus the encryption key ring
and the rest of your Broker configuration. Omit the example UUID during
first initialization or import to have the store command generate one.

```toml
[managed_store]
type = "postgresql"
deployment_id = "f1360199-2eaa-4b21-8918-3ce4748932af"
configuration_revision = 1
key_set_revision = 1
require_registered_principal_for_invocation = false

[postgresql]
host = "db.example.test"
port = 5432
database = "broker"
user = "broker_service"
tls = "verify"
ca_file = "/etc/broker/db-roots.pem"
password_file = "/run/broker/database-password"
request_snapshot_poll_interval = "5s"
request_snapshot_refresh_interval = "4m"
request_snapshot_max_age = "5m"
# policy_max_age = "2m"                # optional, managed policy only
# max_data_connections = 8             # optional, per instance (1-64)
# client_cert_file = "/run/broker/db-client.pem"
# client_key_file = "/run/broker/db-client-key.pem"
```

- `type` must be `postgresql`. Remove the old managed-store `path` and
  `auto_migrate` fields. For a new deployment use `store init`. To transfer
  existing managed data, follow the [SQLite import procedure](postgresql-commands.md)
  with a stopped source copy and an empty PostgreSQL target. Normal startup
  and reload never initialize, migrate or approve an unknown store.
- `deployment_id` must match the store's nonzero UUID. Save the ID after
  successful initialization or import and use it on every host. Give each
  independent deployment its own UUID. Do not reuse a sample UUID.
- `configuration_revision` and `key_set_revision` are positive integers
  defaulting to 1. Follow the [approval rules](#managed-configuration-changes)
  below. A local reload generation can advance independently.
- `require_registered_principal_for_invocation` defaults to `false`.
  Preserve your current access policy when importing.

### `[postgresql]`

| Field | Meaning |
| --- | --- |
| `host` | One DNS name or IP address for the writable endpoint, including when a virtual IP fronts it |
| `port` | TCP port 1–65535, default 5432 |
| `database`, `user` | Required nonempty names without control characters |
| `tls` | `verify` by default and mandatory in production. Verify the certificate chain and host name or IP address. Use `on` for encryption without server authentication or `off` for plaintext only in isolated non-production tests |
| `ca_file` | Optional PEM trust bundle for `verify`. This replaces platform roots for this database connection |
| `client_cert_file`, `client_key_file` | Optional client certificate chain in PEM, leaf first, and one corresponding unencrypted PEM private key. Set both together with TLS enabled |
| `password_file` | File containing the password if required by server authentication. One final LF or CRLF is removed. Other whitespace is significant |
| `request_snapshot_poll_interval` | Time between background revision checks. Default `"5s"` |
| `request_snapshot_refresh_interval` | When to schedule the next full read, before staggering. Default `"4m"`. Must be shorter than `request_snapshot_max_age` |
| `request_snapshot_max_age` | Lifetime of a request snapshot before switching to guarded live lookups. Default `"5m"` |
| `policy_max_age` | Optional limit on time since confirmation of managed policy and imports. Omit to monitor only. If set, use at least twice the poll interval. Requires managed policy |
| `max_data_connections` | Maximum concurrent PostgreSQL connections in this instance's ordinary data pool. Optional, default `8` (valid range `1` through `64`). Dedicated control, preload, export, integrity and route-offer pools stay isolated at one connection each |

Connection strings, driver option strings and inline passwords are
rejected. Use readable regular files. On Unix, stage passwords and private
keys as single-link files owned by the service account with mode `0400` or
`0600`. Symlink projections require a protected local copy for those files.
Keep the password file within 65,536 bytes and the password nonempty
after stripping its line ending. The private key limit is 1 MiB and each
certificate or CA bundle limit is 4 MiB.
New physical connections read replacement files at the same paths.
Check rotation with `store verify` under the service account. Changes to
the connection settings themselves require a restart. Database credentials
and trust are independent of HTTP egress proxy and TLS configuration.

#### Request snapshot checks

Each eligible Broker, including a standby, loads an in-memory view of
accounts, local and Microsoft group memberships, service limits and
encrypted credentials, OAuth slots, import secrets and resource attributes.
It indexes direct and application-issued agent tokens by their keyed hashes.
See [request eligibility](availability.md#request-snapshots) for which
lookups the owner can answer locally.
A standby must win ownership and verify its staged view before using it.
Neither polling nor loading renews a lease or extends a token or
credential deadline.

All four timings are local to each process. Use a quoted positive whole
number followed by `s`, `m`, `h` or `d`. Broker validates the combination
after applying defaults. Restart that instance to change timings. No shared
revision or deployment approval change is needed. Use consistent limits
across hosts if you want the same behavior after takeover.

One background query checks the request revision and tag, policy generation
and imported catalog revision. At the default interval an idle owner makes
about 12 checks per minute. Portal edits take effect on the owner without
waiting for a poll. Longer intervals reduce routine checks but may leave a
standby more work at promotion. Edits, startup, retries and schema checks
can add database work between polls. Schema verification remains due
every 240–270 seconds even with longer intervals. It can run without
reloading request data.

Full reads limit the effect of a missed revision update. Broker measures
both refresh and expiry from the start of the last successful full read.
It staggers refresh by adding up to one eighth of the refresh interval or
half the gap to expiry, whichever is smaller, rounded down to seconds.
By default this schedules a full read after 240–270 seconds. A matching
poll, a partial update or promotion cannot extend the snapshot lifetime.
Leave time for the read to complete before expiry to avoid extra live lookups.
Review startup warnings if full reads are more frequent than revision polls
or the settings leave little time for a refresh or policy check retry.

For less frequent checks on an installation with managed policy, these
values schedule full reads after 60–67½ minutes and limit how long the
owner can make new decisions without confirming policy.

```toml
# In [postgresql]
request_snapshot_poll_interval = "20m"
request_snapshot_refresh_interval = "60m"
request_snapshot_max_age = "90m"
policy_max_age = "45m"
```

Polls and full reads normally share one dedicated connection per process.
An overdue policy check can use spare data pool capacity during a slow
load, including when only monitoring. See [policy confirmation](availability.md#policy-confirmation)
for how the limit affects requests. Budget up to `max_data_connections + 6`
connections per Broker including the readiness probe (14 at the default
`max_data_connections = 8`, or 28 for a pair at default), plus
[replacement and rollout capacity](postgresql-commands.md#prepare-the-endpoint).

### Managed configuration changes

Broker compares the deployment UUID, approved settings and exact installed
build before serving. `broker-settings-v1` fingerprints typed values after
defaults, including enabled listener modes, the body cap, identity and
policy, provider and gateway settings, rate limits, audit policy and
PostgreSQL audit store UUID, egress routes, trust roots, key IDs and
compatibility versions. It excludes database-managed rows, host identifiers,
local bind addresses, audit endpoints, connection credentials, request
snapshot and policy confirmation timings, and local file paths.
A different local file must still supply the required role and material.
Run `store` commands with the same environment and listener flags used
by `serve`. Put the flags before the store subcommand.
The [command reference](postgresql-commands.md) covers
verification, protected reports and deployment changes.

| Change | Procedure |
| --- | --- |
| Replace a listener certificate at its existing paths | Reload with the current shared revisions. Both TLS identities must validate |
| Change a reloadable shared setting under an unchanged build | Stage exactly the next `configuration_revision` on all hosts. Submit an authorized reload to the serving Broker. Reload or restart standby processes with that same target and verify the approved deployment |
| Rotate shared secrets | Stage consistent protected files and environment values, increase `key_set_revision`, and advance `configuration_revision` once. Verify retained keys can decrypt existing data |
| Change only a tested, bidirectionally compatible release | Follow the exact two-build admission and retirement procedure. Keep the settings and key set fixed during the rollout |
| Change shared settings that require restart, or change the build and shared settings together | Stop all processes and inhibit automatic starts. Stage the next configuration revision, review `store verify --candidate --report FILE`, then run `store approve --expected-approval FILE` and verify before starting |

Use the stopped procedure for a change to the audit backend, audit store
UUID, listener modes, CLI body cap, local socket policy or route check enablement.
Toggling the portal or adding, renaming or removing commands also changes
the set of measured artifacts and requires the stopped procedure.
Changing only the node ID, database connection options for the same
deployment, local socket path under an unchanged policy or the local
route check peer list requires a restart with the existing approval.

Secret fields contribute their role and version, never their plaintext or
an unkeyed password hash. Deliver the same secret versions to every host
and verify them through your deployment process. An unchanged version
cannot detect mismatched secret bytes. Keep the Broker executable,
portal files and command programs immutable while serving. Broker checks
their measured contents at admission and reload. A stale standby remains
ineligible even if the lease expires. Starting it never changes approval.

An approval may precede reconciliation of managed data. A successor must
finish any pending work under the exact approved settings before serving.
After an interrupted change, inspect the recorded approval before acting.
Authenticated `GET /v1/admin/config/status` reports the serving lease
generation, approved and applied configuration revisions, key set and
admission revisions, renewal age and reconciliation state. Static
deployments return `ownership: null`. `GET /v1/admin/store/status` identifies
the deployment by `location.type` and `location.deploymentId`.

### `[broker_tokens]`

```toml
[broker_tokens]
hash_key_ref = "env:AGENT_ACCESS_BROKER_TOKEN_HASH_KEY"
# Optional TTLs (string durations):
# default_agent_invoke_ttl = "8h"
# default_user_manage_ttl = "8h"
# default_admin_ttl = "2h"
# max_self_issued_agent_invoke_ttl = "30d"
# self_agent_invoke_ttl_options = ["8h", "7d", "30d"]
# admin_agent_invoke_ttl_options = ["8h", "7d", "30d", "never"]
# user_manage_ttl_options = ["30m", "2h", "8h", "1d"]
# admin_ttl_options = ["30m", "2h", "8h", "1d"]
```

- `hash_key_ref` is a required `env:`/`file:` ref. At runtime the referenced
  value must be base64url (`URL_SAFE_NO_PAD`) decoding to exactly 32 bytes.
- TTL strings parse with a unit suffix of `s`, `m`, `h`, or `d`.
- `default_agent_invoke_ttl` must not exceed `max_self_issued_agent_invoke_ttl`,
  which defaults to `30d` when unset.
- The four `*_ttl_options` arrays are exact, broker-enforced choices for their
  respective issuance surfaces. Their order is preserved in the authenticated
  session policy and portal. Defaults are the arrays shown above.
- Lists must be non-empty and contain no duplicate effective durations. Finite
  entries use the normal duration syntax. `never` is valid only in the two
  agent-token lists and is rejected in `user_manage_ttl_options` and
  `admin_ttl_options`.
- A configured `default_agent_invoke_ttl` must appear, by equivalent duration,
  in both agent-token lists. Configured `default_user_manage_ttl` and
  `default_admin_ttl` must appear in their corresponding lists. When
  `default_agent_invoke_ttl` is omitted, the effective self-service default is
  `max_self_issued_agent_invoke_ttl` (or `30d` when that is also omitted), which
  must appear in `self_agent_invoke_ttl_options`.
- Every finite self-service agent option must be at most
  `max_self_issued_agent_invoke_ttl`. The default self-service list is finite;
  an operator must explicitly add `never` to allow self-service non-expiring
  agent tokens. The administrator-issued agent list includes `never` by
  default. Management-token lists can never include it.
- A finite `ttl` or `ttlSeconds` request must match an entry in the applicable
  list by duration. An administrator may still supply a future absolute
  `expiresAt`; self-service absolute expiry remains bounded by
  `max_self_issued_agent_invoke_ttl`.
- Authenticated browser-session responses project these values into the
  caller-filtered `tokenIssuancePolicy` used by the portal. Changing TTL config
  therefore changes newly opened issuance forms after session refresh; it does
  not rewrite, expire, or revoke existing token rows.
- Personal issuance additionally requires the administrator-owned
  [account/group permission](roles.md#agent-token-issuance), separate from these
  lifetime lists. Configured objects contain `mode` and `allowedExecutionContexts`;
  new principals default to Inherit with an empty list, groups to Disabled with
  an empty list. Enabled modes require explicit configured contexts. Account
  overrides win; inherited group permission resolves separately in each context.
  There is no global or TOML group issuance switch. TOML identity groups contribute
  nothing. Session `tokenIssuancePolicy.selfAgentInvoke.access` reports `source`
  and enabled `contexts` rows with each context's mode and winning group IDs.
  Without `[broker_tokens]`, `tokenIssuancePolicy` is `{}` and issuance is unavailable.
- Every issued `agent_invoke` token requires a Boolean `readOnly` in `scopes`.
  API clients and CLI callers must select it explicitly; portal forms start
  checked. True limits actions to current reviewed reads, including when the
  token follows later grants. False creates no extra permission. Permission
  changes do not rewrite existing tokens; management token classes reject this
  caveat.
- Every newly issued `agent_invoke` token must also carry a finite
  `allowedExecutionContexts` caveat in `scopes`: one or more contexts for both
  self-service and administrative issuance. Choices come from active effective
  grants for the principal; personal issuance also requires permission in every
  selected context. Selected services must be visible in at least one selected
  context. A token caveat can only narrow matching grants. Stored agent tokens without valid contexts or `readOnly` fail closed.
  Stored token caveats cannot be amended.
- Issuance may add `serviceRestrictions` to limit selected services to immutable
  lists of actions and permission IDs and to selected resources or groups.
  An explicit list must include both a read and any supplemental permission
  needed on that read. Choices come from the principal's current grants and
  [token options](http-api.md#admin-policy-management).

### `[credential_encryption]`

```toml
[credential_encryption]
active_key = "k2026-06"

[[credential_encryption.keys]]
id = "k2026-06"
provider = "env"                # env | file
env = "AGENT_ACCESS_CREDENTIAL_KEY_K2026_06"
# For file keys instead:
# provider = "file"
# path = "/etc/agent-access/keys/k2026-06"
```

- `active_key` must match `^[A-Za-z0-9._-]{1,128}$` and reference a configured
  key id.
- `keys` must be non-empty; ids are unique and match the same identifier
  pattern.
- An `env` key requires a valid env var name and must not set `path`. A `file`
  key requires an absolute `path` and must not set `env`.
- At runtime each key value must be base64url (`URL_SAFE_NO_PAD`) decoding to
  exactly 32 bytes (AES-256-GCM).

### `[browser_auth]`

`browser_auth` is disabled by default. It supports managed-store local-password
login and one optional, single-tenant Microsoft Entra OIDC login provider.

```toml
[browser_auth]
enabled = true
public_origin = "https://broker.example" # required for Microsoft OIDC
session_cookie_name = "aab_session"      # default
csrf_header = "X-Agent-Access-CSRF"      # default
csrf_key_ref = "env:AGENT_ACCESS_BROWSER_CSRF_KEY"
session_ttl = "8h"                       # default
allowed_return_paths = ["/ui"]           # default

[browser_auth.local_password]
enabled = true
pepper_ref = "env:AGENT_ACCESS_LOCAL_PASSWORD_PEPPER"
min_password_length = 12                 # default
max_failed_attempts = 10                 # default
lockout_ttl = "15m"                      # default

[browser_auth.oidc.microsoft]
enabled = true
tenant_id = "00000000-0000-0000-0000-000000000000"
client_id = "00000000-0000-0000-0000-000000000000"
client_secret_ref = "env:AGENT_ACCESS_MICROSOFT_OIDC_CLIENT_SECRET"
flow_key_ref = "env:AGENT_ACCESS_MICROSOFT_OIDC_FLOW_KEY"
flow_ttl = "10m"                         # default; 2m..15m
max_pending_flows = 10000                # default; 100..100000
jit_provisioning = true                  # default
external_membership_ttl = "8h"           # default, 15m..24h or "never"
membership_renewal = true                # default with a finite lifetime
directory_enabled = false                # default
directory_refresh_interval = "1h"        # default, 5m..24h
```

- `public_origin`, when set, must be an `http` or `https` origin with no path,
  query, or fragment. Non-local `http` origins are rejected. Production
  deployments with `browser_auth.enabled = true` must set `public_origin`.
  Set the canonical browser HTTPS origin, including any non-default port, for
  native HTTPS too: it controls origin checks and `Secure` cookies independently
  of listener TLS. When a reverse proxy serves that origin, changing its Broker
  upstream to HTTPS does not change `public_origin`.
- `session_cookie_name` must be a valid cookie name and may not use the
  `__Host-` or `__Secure-` prefixes, matched case-insensitively, because the
  browser session cookie is scoped to `Path=/v1` and loopback development may
  run without `Secure`.
- `csrf_header` must be a valid HTTP header name and must not equal reserved
  `X-Agent-Access-Context`.
- `csrf_key_ref` and `local_password.pepper_ref` are `env:`/`file:` refs whose
  runtime values must decode from unpadded base64url to exactly 32 bytes.
- `session_ttl` sets an absolute lifetime for new browser sessions, including
  local and Microsoft sign-ins. Use a whole number followed by `s`, `m`, `h`
  or `d`, from `5m` through `90d` inclusive. The default is `8h`. For example,
  `session_ttl = "7d"` sets the stored expiry and the cookie lifetime to
  seven days. Activity does not extend the deadline. Existing sessions keep
  their original expiry. Microsoft group membership and separately issued
  tokens have their own lifetimes.
- `local_password.lockout_ttl` accepts a positive duration in the same units
  and has its own default of `15m`.
- `allowed_return_paths` must contain literal absolute paths under `/ui`; query
  strings, fragments, backslashes, empty path segments, dot segments, and
  percent-encoded characters are rejected.
- Local password hashes are Argon2id PHC strings over an HMAC-SHA-256
  peppered password digest. New hashes use at least 64 MiB memory and 3
  iterations. Password hashes are stored in `principal_login_methods`; they are
  never serialized in API responses.
- Local passwords are checked by byte length, must be at least
  `min_password_length`, must be at most 1024 bytes, and must not equal the
  principal id case-insensitively.
- `max_failed_attempts` and `lockout_ttl` apply per `(principal, source)`. The
  source is the resolved client address after `network.trusted_proxies`: the
  full IPv4 address, or the /64 prefix of an IPv6 address; IPv4-mapped IPv6
  addresses and addresses in the well-known NAT64 prefix `64:ff9b::/96` use
  their embedded IPv4 address. Failed password
  verifications on login and password change count against that pair; reaching
  `max_failed_attempts` locks only that source out of that principal for
  `lockout_ttl`, and login from other sources is unaffected. A success clears
  the verifying source's count. Failures are forgotten once `lockout_ttl` has
  passed since the last failure and any lockout has expired. Attempts against
  principal IDs that do not exist count the same way, so lockout responses do
  not reveal whether a principal exists. Rotating sources does not avoid
  lockout: once a principal has failures recorded from 256 sources, failures
  from any further source share one overflow counter for that principal, which
  locks every source without its own counter under the same
  `max_failed_attempts` and `lockout_ttl`. The admin unlock route clears every
  source's lockout for a principal, including the overflow counter; setting or
  disabling the local password does too.
- Admin-set local passwords default to temporary passwords. The admin API and
  CLI can explicitly set `mustChangePassword = false`; otherwise the resulting
  browser session has `passwordChangeRequired = true` and cannot call
  self-service credential/token routes until the user changes the password.
- The portal admin create/reset flows generate temporary passwords in the
  browser, call the same admin API with `mustChangePassword = true`, and reveal
  the generated password once for copying.

Microsoft OIDC configuration is intentionally Microsoft-specific rather than a
generic provider list. `browser_auth.oidc.microsoft.enabled` defaults to
`false`; when disabled, the other Microsoft fields are not required and its
secret references are not resolved.

- `tenant_id` and `client_id` are required canonical lowercase, hyphenated
  UUIDs. The tenant is fixed once the managed store contains a Microsoft login
  method, pending Microsoft enrollment or external-group binding.
- `client_secret_ref` is an `env:NAME` or `file:/absolute/path` reference whose
  trimmed runtime value is the nonempty Entra application client secret.
  `flow_key_ref` is a separate reference in the same syntax whose trimmed value
  must be unpadded base64url and decode to exactly 32 random bytes. Do not reuse
  the browser CSRF, broker-token, credential-encryption, or password-pepper key.
- `flow_ttl` accepts `s`, `m`, `h`, or `d` duration syntax and must resolve to 2
  through 15 minutes. `max_pending_flows` is a global durable-flow cap from 100
  through 100,000.
- `external_membership_ttl` defaults to `"8h"`. Use a whole number followed by
  `s`, `m`, `h` or `d`, from 15 minutes through 24 hours inclusive, or `"never"`.
  With directory integration off, the lifetime limits how long the Broker can
  rely on a Microsoft group list. Local memberships, roles, direct grants and
  the browser session lifetime are independent. When you switch from
  `"never"` to a finite lifetime, the original sign-in date counts. Older
  memberships can expire at reload and require a new Microsoft sign-in.
- `membership_renewal` defaults to `true` for a finite lifetime. Set it to
  `false` to require a new Microsoft sign-in before expiry to maintain access.
  With `external_membership_ttl = "never"`, omit `membership_renewal` or set
  it to `false`. An explicit `true` is invalid, even in directory mode. A fresh
  complete sign-in list then has no scheduled expiry. **Removed groups can
  keep granting access indefinitely.** Changing settings cannot extend an
  existing deadline or restore expired grants.
- `jit_provisioning = true` permits a new Microsoft user only when at least one
  eligible mapped group matches. With directory integration on, Broker checks
  the person’s groups in Graph. With it off, Broker checks the complete ID-token
  group claim. With integration off, a linked or email-prepared user can log
  in with a complete empty or unmapped group set. This clears Microsoft-derived
  contributions and preserves local access. Set `jit_provisioning = false`
  to require administrators to prepare each Microsoft user before sign-in.
  With integration off they can reserve an email or link an object ID. With
  integration on they pick the person by object ID, and automatic enrollment
  applies only to unlinked groups. Profile email alone is not enrollment.
  Administrators can separately select managed groups with **Automatically add
  new Microsoft users** in the portal. This database setting adds persistent
  local membership once at the first successful Microsoft sign-in of a principal
  created after migration `036_microsoft_enrollments`, including prepared and
  Object-ID-linked accounts. Existing principals are marked processed without
  backfill; zero selected groups still consumes the one-time assignment. It has
  no TOML option and does not change admission. See
  [Microsoft onboarding](administrator-guide.md#microsoft-onboarding).
- With renewal enabled and directory integration off, Microsoft sign-in requests
  `offline_access`. The Broker encrypts the refresh token and its ID-token
  validation context under the credential key ring for that login. On overage
  it can retain a usable credential for the same login, client and tenant if
  no replacement arrives. Check consent before upgrading. Users without a
  credential sign in to the Broker with Microsoft once. Changing the effective
  renewal setting restarts pending sign-ins. Turning it off, including by
  selecting `"never"`, deletes the stored membership renewal credentials.
  With renewal enabled and directory integration off, a request from a person whose Microsoft group
  evidence is missing after overage, has expired, or expires within a quarter of
  `external_membership_ttl`, redeems that token on demand for a new ID token
  and replaces the evidence with its groups. Nothing renews on a timer, and the
  renewal limits are fixed: an expired request waits at most 15 seconds, and
  attempts for one person are at least 60 seconds apart. See
  [Microsoft membership renewal](operator-guide.md#microsoft-membership-renewal).
- `directory_enabled` defaults to false and requires Microsoft sign-in. Set it to true after granting the sign-in registration the `User.Read.All` and `GroupMember.Read.All` application permissions with administrator consent.
- `directory_refresh_interval` uses Broker’s duration format (a whole number followed by `s`, `m`, `h`, or `d`), defaults to `1h`, and accepts `5m` through `24h` inclusive when Microsoft sign-in is enabled. Directory settings do not invalidate pending sign-ins.
  While directory integration is on, the timer and mapping refreshes decide
  Microsoft group membership. If no mapping succeeded, an app-token failure or
  unavailable responses from every mapping trigger another pass after five
  minutes or the configured interval if shorter. Directory mode pauses
  renewal, skips `offline_access` and token capture for membership, and keeps
  usable credentials for switch-off while renewal remains enabled.
- With directory integration off, an explicit overage or distributed marker lets an existing or email-prepared
  user sign in with no Microsoft groups. A valid renewal token permits retry on
  subsequent activity with backoff. JIT
  refuses that sign-in. Malformed claims and lists over 200 entries refuse every login. The broker
  does not call Microsoft Graph to expand them. Microsoft groups can contribute
  ordinary broker-group membership, but cannot grant the broker `admin` role.
  Directory mode ignores token group fields entirely.
- When enabling directory integration, existing sign-in grants can continue
  until their original expiry or eight hours after the switch, whichever comes
  first. Only Graph-confirmed membership can contribute to access keys. When
  disabling it, key eligibility from Microsoft groups stops immediately and
  remaining grants expire at the last Graph confirmation plus the finite
  membership lifetime, or eight hours after confirmation for `"never"`.
  Restarting or toggling the switch cannot renew this evidence.

The following values are derived and cannot be overridden:

| Value | Derived setting |
| --- | --- |
| Provider id | `microsoft` |
| Issuer | `https://login.microsoftonline.com/{tenant_id}/v2.0` |
| Discovery | `{issuer}/.well-known/openid-configuration` |
| Redirect URI | `{public_origin}/v1/auth/oidc/microsoft/callback` |
| Scopes | `openid profile email`, plus `offline_access` when renewal is enabled and directory integration is off |
| Flow | authorization code in query mode with PKCE S256 |

When Microsoft OIDC is enabled, `public_origin` must be an HTTPS root origin
without a path, query, fragment, or credentials. Plain HTTP is accepted only for
loopback origins in `development` or `test`. Register the derived redirect URI
exactly in Entra; redirects and alternate issuers cannot be configured in the
broker. Disabling Microsoft OIDC skips its secret resolution and Microsoft
network access, which permits a local emergency disable even when the provider
or its secrets are unavailable. Unknown or generic OIDC keys are rejected by
strict TOML parsing.

Browser sessions are stored as `user_manage` broker tokens plus a
`browser_sessions` row. The raw token is carried only in an HttpOnly `/v1`
cookie. The JSON login/session responses return a CSRF token derived from the
session id; cookie-authenticated state-changing self-service routes must send it
in `csrf_header`. State-changing browser-auth routes reject cross-site requests
and requests whose origin cannot be established. Browser-auth routes use the
authentication source and principal budgets (`auth_requests_per_*_per_minute`)
before password verification.

### `[portal]`

`portal` is disabled by default and serves a built React app from the same
public listener as the broker API.

```toml
[portal]
enabled = false
mount_path = "/ui"
static_dir = "/var/lib/agent-access-broker/portal"
```

- The current portal requires `mount_path = "/ui"`.
- `static_dir` is required and absolute when `portal.enabled = true`. Its
  canonical directory is the asset boundary. For a managed deployment, use
  a dedicated immutable directory of regular files with `index.html`.
  The root itself may be a symlink. Nested symlinks and special files fail
  build admission. Changing portal enablement needs a
  [stopped approval](#managed-configuration-changes).
- Portal responses include no-sniff, deny-frame, self-only content-security, and
  cache headers; hashed assets are cacheable, while `index.html` is not.
- The app is theme-tokenized with CSS variables and persists a local preference
  of `system`, `light`, or `dark`. Theme application uses external CSS and root
  `data-theme` attributes so it stays compatible with the portal CSP.
- The repository contains source for the portal under `apps/portal`; generated
  build output is intentionally not checked in. Build it with
  `npm --prefix apps/portal ci` followed by
  `npm --prefix apps/portal run build`, then set `static_dir` to the generated
  `apps/portal/dist` directory or to a deployed copy of that directory.

## `[management]`

```toml
[management]
enabled = false                          # default
admin_principals = []                    # default empty
admin_groups = []                        # default empty
allow_classless_admin_identities = false # default
allow_classless_user_management = false  # default

[management.initial_admin]
mode = "disabled"                        # disabled | create_if_empty
# principal_id = "admin"                 # required for create_if_empty
# initial_password = "<insert-a-unique-generated-password>" # replace before create_if_empty
```

- `enabled = true` requires `[managed_store]` unless this is an explicit
  storeless classless-admin config-operations deployment:
  `allow_classless_admin_identities = true`, at least one admin principal or
  group, and `initial_admin.mode = "disabled"`.
- `admin_principals` must be valid principals; `admin_groups` must be valid
  identifiers.
- `allow_classless_admin_identities` defaults to `false`. Set it to `true` only
  during an explicit bootstrap window where a static TOML admin identity must
  grant the first DB `admin` role or recover managed admin access.
- `management.initial_admin.mode = "create_if_empty"` creates a managed
  `user` principal with DB role `admin` only when the principal table is empty.
  It requires browser local password login and a literal `initial_password`
  that passes the configured local password length and principal-id checks.
  Generate a unique, high-entropy random password. Configuration validation
  rejects the published placeholder literals. The deployment settings
  comparison excludes the password, but the local `configHash` in
  administrator status and reload records fingerprints the entire TOML
  file, including any literal password. Protect the file and those records.
  Reset the password on first login, remove the bootstrap fields and apply
  the [next configuration revision](#managed-configuration-changes).
  Use this mode only for controlled first deployment or local development; do
  not expose a fresh broker to an untrusted network before the initial password
  is reset.
- Once any principal exists, `management.initial_admin` does not rewrite,
  re-enable, or regrant anything. Existing stores must retain at least one
  active DB admin unless an explicit classless admin bootstrap path remains
  configured for recovery.

## `[policy]`

```toml
[policy]
authority = "toml"          # toml | managed
default_decision = "deny"   # default; validation requires exactly "deny"

[[policy.resources]]
id = "jira-eng"
resource_type = "jira_project"
selector = { kind = "exact", value = "ENG" }
allowed_execution_contexts = ["internal", "external"]
enabled = true

[[policy.resources]]
id = "jira-all"
resource_type = "jira_project"
selector = { kind = "all" }
allowed_execution_contexts = ["internal"]
enabled = true

[[policy.resource_groups]]
id = "engineering"
name = "Engineering"
included_resource_ids = ["jira-eng"]
excluded_resource_ids = []

[[policy.grants]]
subjects = ["group:agent-users"]
service = "jira"
actions = ["issue.view", "issue.create", "issue.child.create", "issue.parent.set", "issue.dependency.add", "search"]
resources = { resource_ids = [], resource_group_ids = ["engineering"] }
execution_contexts = ["internal", "external"]
credential_mode = "service"   # service | per_user
priority = 0                  # optional
```

- `authority` must be `toml` or `managed`.
- `authority = "toml"` loads resources, resource groups, and grants from TOML.
- `authority = "managed"` requires `identity.authority = "managed"` and
  `[managed_store]`, rejects inline TOML resources, resource groups, and grants, and loads the
  complete policy graph from the managed store at startup and reload. Managed
  grant management is exposed through `/v1/admin/policy/*`,
  `agent-access admin policy`, and the portal Admin > Policies screen.
  Managed grant IDs are generated UUIDs unless an admin supplies a safe slug
  containing 1-128 letters, numbers, dots, underscores, or hyphens, excluding
  `.`, `..`, `export`, and `validate`.
- Service policy management assignments exist only when management is enabled
  and both `identity.authority` and `policy.authority` are `managed`. They are
  managed-store records administered through the API, CLI, or portal; there is
  no TOML assignment syntax. Service/provider/gateway definitions remain in
  TOML. An assignment targets one exact configured service and one active
  account with role `service_policy_manager` and grants whole-service policy editing, not
  invocation access, service configuration, credential access, token
  administration, or assignment delegation.
- Management assignments are direct to accounts, never groups. One account can
  manage multiple services. Role changes away from manager remove assignments;
  disabling an account preserves them. Assignments for removed services stay
  dormant and reactivate if the exact service returns. The independent account
  `selfServiceEnabled` flag controls personal management; see [roles.md](roles.md).
- `default_decision` must be `deny` (deny-by-default).
- Each grant has a finite nonempty execution-context list. With an explicit
  `[execution_context]` section, TOML `execution_contexts` is required and every
  value must be unique, syntactically valid, and present in `allowed_values`.
  When the section is absent, an omitted TOML field normalizes to exactly
  `["default"]`. An explicit empty list is always invalid. Managed API,
  portal, CLI, list/get, and export representations use the canonical JSON field
  `executionContexts`; create and patch reject JSON null, empty, duplicate,
  malformed, unknown, or over-64 lists.
- Each TOML grant's required `subjects` array must be non-empty and contain
  exact `user:<principal>` or `group:<group>` values, where `user:anonymous` and
  `group:anonymous` are ordinary subjects. Managed active grants follow the same
  runtime rule, while disabled managed grants may be temporarily subjectless as
  draft/staging records. Repeat the field value inside the array to grant the
  same service/action/scope rule to multiple users or groups; duplicate entries
  in one grant are rejected.
- In TOML identity authority, non-anonymous `user:` subjects must reference
  configured static TOML principals, and non-anonymous `group:` subjects must
  reference configured TOML groups.
- In managed identity authority, non-anonymous `user:` and `group:` subjects
  are validated against the managed store at startup and reload. Missing DB
  principals or groups reject admission with `config_admission_failed`; disabled
  DB principals and groups may remain referenced but do not authenticate or
  authorize while disabled.
- `actions` must be nonempty. Use service-local action names or supplemental
  permission IDs from the [policy catalog](http-api.md#admin-policy-management).
  Every selection must support the chosen credential mode. A permission such as
  Confluence's `mentions.resolve` requires a resource group or at least one
  direct resource applicable to a binding on the configured site. Groups may
  be empty and contribute only their applicable members. You can grant the
  permission separately. The reader still needs an ordinary action grant.
- `credential_mode` must be `service` or `per_user`, and the matching
  credentials must actually be configured for the service, except for service
  mode on a backend explicitly declaring no execution credential.
- Grants require a `resources` reference selection. Empty selections and groups
  authorize nothing; they never imply unrestricted access.
- `priority` is a real optional integer key used for grant precedence at request
  time (defaults to `0` when omitted).

### Resource catalog and selections

`[[policy.resources]]` fields are `id`, `resource_type`, `selector`, optional
`display_name`, optional `browser_url`, nonempty `allowed_execution_contexts`,
and `enabled`.

- `resource_type` must name a registered resource type (see
  [resources.md](resources.md#resource-entries)); this build registers
  `git_repository`, `jira_project`, `confluence_space`, `confluence_content`,
  `cloudbees_ci_job`, `fake_project`, `teams_notification_destination`,
  `sonarqube_project`, and the development `oauth_collection`.
- Exact selectors are `{ kind = "exact", value = "engineering/payments" }`.
- Namespace selectors apply to Git repositories and CloudBees CI jobs, for example
  `{ kind = "namespace", value = "engineering/platform" }` for a repository group.
  Matching uses complete path segments. OAuth collections and SonarQube projects
  support exact and all selectors.
- All selectors are `{ kind = "all" }`. They have no value and cover new,
  unregistered upstream objects. Only types advertising `all` accept it;
  `confluence_content` does not.
- The type and selector combination must be unique, independent of name,
  contexts, and enabled state. Unknown fields and invalid combinations are
  rejected. Confluence content uses strict identity values
  `https://<site>/wiki/content/{page|folder|blog}/<ID>` with exact page/blog or
  page/folder subtree coverage. These values have no space coordinate and are
  not browser URLs; see [content access](confluence-content-access.md).
  Jira issues have no separate policy scope.
- `browser_url` is optional navigation metadata for Confluence content entries.
  Supply a trimmed browser URL of at most 4096 UTF-8 bytes that normalizes to the
  same site, content kind and ID as the selector. It does not change coverage,
  verify upstream access or contact Confluence. Other resource types reject this
  field when set. See [saved browser links](confluence-content-access.md#resources-and-url-entry).

`[[policy.resource_groups]]` fields are `id`, `name`, `included_resource_ids`,
and `excluded_resource_ids`. Groups can mix types, but cannot contain other
groups. They have no context list or enabled state.

Grant `resources` has `resource_ids` and `resource_group_ids` arrays. Unknown
references and duplicate IDs in authored arrays are rejected. Overlap across
selected groups is deduplicated. Positive entries require their enabled state
and request context; exclusions apply regardless of those properties. Within one
grant, all selected exclusions win over all selected inclusions. Separate grants
retain independent authority and existing credential precedence.

For example, an all-repositories entry included in a group can be narrowed by
excluding an exact repository or namespace entry. No raw star or freeform scope
string is entered on the grant or token. See [resources.md](resources.md) for
context overlap, live token restrictions, lifecycle, and effective access.

Services use the registered provider and gateway contracts, with typed resource
references for policy boundaries. Managed stores must use a supported schema; see
[database schema requirements](database.md#schema-model).

## `[attribution]`

`[attribution]` is disabled by default. When enabled, the broker appends a
visible footer to configured Jira, Confluence, and GitLab REST text/body writes
after normal input validation and before upstream execution. Agents do not pass
new inputs for attribution.

```toml
[attribution.actions]
jira = ["comment.*", "issue.create", "issue.child.create", "issue.update"]
confluence = ["page.*", "blog.*"]
gitlab = ["issue.*", "merge_request.*"]
```

- Missing `[attribution]`, missing `[attribution.actions]`, a missing service
  key, or an empty list disables attribution for that service.
- Keys are service names. A key must name a configured service whose
  descriptor declares attribution-capable actions (currently `jira`,
  `confluence`, and `gitlab`); any other key fails startup/reload validation,
  including a key for a provider that is not configured.
- Patterns support only `*` for zero or more characters and `?` for one
  character. Matching is case-sensitive, and `.` is ordinary.
- Patterns may contain only ASCII letters, digits, `.`, `_`, `-`, `*`, and `?`;
  malformed patterns fail startup/reload validation.
- Each pattern must match at least one attribution-capable action that the
  service's current configuration enables. Content-format settings can remove
  actions: for example, Jira `comment.*` matches nothing unless
  `providers.jira.content.comment_formats` includes `adf`.
- Patterns match attribution-capable actions, not the full provider action
  catalog. For example, `confluence = ["page.*"]` includes page body writes,
  page draft create/stage/update, and page comment writes that are attribution
  capable; use exact action names when that breadth is not desired.

Attribution consumes body budget. A request that is within
`providers.<service>.content.max_body_bytes` before attribution can still be
rejected if the final broker-mutated body exceeds that cap.

## `[providers]`

`[providers]` configures the backends the broker binary registers: Jira,
Confluence, GitLab REST, CloudBees CI, SonarQube Server, Gmail, Teams, and the
development `fake` and `oauth_stub` backends. Each
`[providers.<kind>]` table enables one backend, whose service ID is its kind.
All sub-tables are optional, but a provider must be present for any
`policy.grant` to target its service: a grant against an absent provider fails
validation with `references unknown service <svc>`. Runtime action behavior lives in
[providers.md](providers.md) and its linked provider-specific docs; the keys
below are the config reference.

### Jira and Confluence attachment media policy

Jira and Confluence configure uploads and downloads independently under
`[providers.<service>.attachments]`:

| Setting | Default | Meaning |
| --- | --- | --- |
| `upload_media_types` | `[]` | Exact upload `contentType` allowlist; empty denies uploads. Entries must contain `/` and must not contain `*`. Matching preserves the supplied casing and parameters. |
| `download_media_types.allow` | `["*/*"]` | Download type patterns; empty denies every download. |
| `download_media_types.deny` | `[]` | Download type patterns that override matching allow entries. |

An omitted download table, an empty table, or omitted fields use those defaults.
For example, a deny-only table still allows all other types:

```toml
[providers.jira.attachments]
upload_media_types = ["text/plain", "application/pdf"]
download_media_types = { deny = ["text/html", "image/svg+xml"] }
```

These exclusions are optional examples; the default has no deny rules. Use the
same keys under `providers.confluence.attachments` for pages, blogs, and their
supported new-draft attachment actions. Other examples for the download table:

| Policy | Value of `download_media_types` |
| --- | --- |
| All types | `{ allow = ["*/*"], deny = [] }` |
| Selected families and formats | `{ allow = ["text/*", "image/*", "application/pdf"] }` |
| Images except SVG | `{ allow = ["image/*"], deny = ["image/svg+xml"] }` |
| No downloads | `{ allow = [] }` |
| Require a specific declared type | `{ deny = ["application/octet-stream"] }` |

Download patterns are case-insensitive and accept only exact `type/subtype`,
`type/*`, or `*/*`. Parameters, suffix globs such as `application/*+json`, and
partial wildcards are invalid configuration. A matching deny always wins; an
exact allow cannot override a broader deny.

The provider checks attachment metadata after authorization and membership
checks, before requesting content. It checks the response declaration together
with the metadata before returning any download bytes:

- Each declaration is classified by its type/subtype before the first `;`;
  parameters do not affect matching.
- A missing, null, empty, or `application/octet-stream` declaration is
  unspecified. If either declaration is concrete, every concrete declaration
  must pass the policy and unspecified declarations are ignored. The concrete
  types need not equal each other.
- If neither declaration is concrete, the policy evaluates
  `application/octet-stream`. Denying that type therefore refuses downloads
  with no specific declared type, while permitting an allowed concrete metadata
  type delivered with a generic HTTP response. `binary/octet-stream` is a
  concrete type, not an alias for unspecified content.
- A malformed declaration passes only a universal policy: `allow` contains
  `*/*` and `deny` is empty. Every restrictive policy denies it. A nonblank string
  whose essence is not a valid type/subtype token pair, such as `pdf`, `text/`,
  or a comma-joined list, is malformed. Wildcards in an actual content type,
  multiple HTTP `Content-Type` headers, a non-text header, and a non-string,
  non-null Confluence metadata type are also malformed.
- An explicit empty allow list, a deny-all rule, or a denied concrete metadata
  type is refused before the content request. Unspecified metadata otherwise
  waits for the response type. Media-policy refusals use
  `attachment_media_type_denied` with a fixed diagnostic.

Jira still requires its attachment metadata to contain a MIME string; a missing
field is an upstream protocol failure independently of this policy. Confluence
retains its existing displayed fallback for missing or invalid metadata, while
policy evaluation distinguishes unspecified from malformed declarations.

Media rules filter declarations; they do not identify file contents or perform
malware scanning. Action/resource grants, attachment membership, byte caps,
redirect and credential restrictions, and stream-size checks apply independently.
GitLab's `attachments.media_types` controls its uploads only, and its existing
raw downloads have no media-type policy.

### `[providers.jira]`

```toml
[providers.jira]
tenant_host = "example.atlassian.net"               # required, lowercase normalized bare host
cloud_id = "00000000-0000-0000-0000-000000000000"   # optional UUID; enables the gateway route
allowed_upstream_hosts = [
  "https://example.atlassian.net/rest/api/3/**",
  "https://api.atlassian.com/ex/jira/00000000-0000-0000-0000-000000000000/rest/api/3/**",
  "https://api.media.atlassian.com/**",
]

# Optional per-provider outbound proxy (see Egress proxy configuration):
# [providers.jira.egress_proxy]
# url = "http://jira-proxy.example:8080"

[providers.jira.attachments]
max_bytes = 10485760            # 10 MiB; per-attachment cap; default
max_total_bytes = 52428800      # 50 MiB; total across attachments; default
max_download_bytes = 104857600  # 100 MiB; single download cap; default
upload_media_types = ["text/plain", "application/json", "image/png", "text/html"]
download_media_types = { allow = ["*/*"], deny = [] } # default; independent of uploads

[providers.jira.content]
# preferred_output_format = "markdown"  # optional; markdown | text | adf | storage
comment_formats = ["adf"]   # native formats only; [] disables comment writes
max_body_bytes = 1048576    # 1 MiB; default

[providers.jira.search]
max_results = 50            # default

[providers.jira.listing]
max_results = 50
max_candidate_pages = 4
max_upstream_requests = 8
max_scan_bytes = 16777216

[providers.jira.comments]
max_results = 50
body_max_results = 20
# Optional; defaults to content.max_body_bytes and must be at least that limit.
max_page_body_bytes = 1048576
max_property_value_bytes = 32768
allowed_property_key_prefixes = ["agent-access."]

# Visibility restrictions are rejected unless explicitly allowlisted.
# [[providers.jira.comments.allowed_visibility]]
# type = "role"
# value = "Developers"
#
# [[providers.jira.comments.allowed_visibility]]
# type = "group"
# identifier = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

[providers.jira.issue_links]
dependency_link_type = "Blocks"
dependency_outward = "blocks"
dependency_inward = "is blocked by"

[providers.jira.custom_fields]
update_default_policy = "deny"
update_allowed_field_ids = [] # exceptions under "deny"
update_denied_field_ids = []  # exceptions under "allow"
create_default_policy = "deny"
create_allowed_field_ids = [] # exceptions under "deny"
create_denied_field_ids = []  # exceptions under "allow"
```

- `tenant_host` is required and must be a lowercase, normalized bare host name
  with no scheme, path, userinfo, port, query, fragment, or surrounding
  whitespace.
- `cloud_id` is optional and must be a valid UUID whenever it is set. It gives
  the provider its Atlassian gateway route,
  `https://api.atlassian.com/ex/jira/<cloud_id>/`, and with it the
  `atlassian-scoped-api-token` and `atlassian-bearer-token` profiles. Any UUID
  form is accepted, such as uppercase or braced; the gateway route,
  continuation bindings and [Atlassian OAuth](oauth.md#atlassian-registration)
  target checks use its lowercase hyphenated form.
- `allowed_upstream_hosts` must be non-empty. Each entry is an `https` origin
  with a concrete (non-wildcarded) host; only `*` and `**` are valid wildcard
  path segments, and credentials in the URL are rejected. `*` matches one path
  segment; `**` matches zero or more path segments while still requiring any
  later pattern segments to match.
- **Routes.** Each credential takes the route its token type selects:

  | Credential | Route |
  | --- | --- |
  | `atlassian-api-token` (classic API token, Basic) | Site: `https://<tenant_host>/` |
  | `atlassian-scoped-api-token` (email and scoped API token, Basic) | Gateway: `https://api.atlassian.com/ex/<product>/<cloud_id>/` |
  | `atlassian-bearer-token` (service-account or other bearer token) | Gateway |
  | OAuth | Gateway |
  | `credentials.service` or `credentials.lookup` without `profile`, and `secret_store` records | By kind: `basic_api_token` the site, `bearer_token` the gateway |

  Execution, both lookup phases, verification probes and attachment downloads
  use the same route. A shared credential may name a `profile` to take that
  profile's route, such as `profile = "atlassian-scoped-api-token"` for a
  scoped token with `type = "basic_api_token"`; `secret_store` records cannot
  carry scoped tokens.
- **Route coverage.** Every configured credential source must reach its
  route: the `credentials.service` and `credentials.lookup` entries, each
  profile the per-user connection accepts in either list or as its implicit
  type, and its OAuth. For
  each, `allowed_upstream_hosts` must cover every API base the product uses on
  that route; Jira's is `https://<tenant_host>/rest/api/3/` on the site and
  `https://api.atlassian.com/ex/jira/<cloud_id>/rest/api/3/` on the gateway. A
  base is covered when some pattern has its scheme, host and port and its path
  glob can match some path at or under the base, with `*` and `**` anywhere, so
  narrow patterns such as
  `https://api.atlassian.com/ex/*/<cloud_id>/rest/api/3/issue/**` count; query
  constraints do not affect coverage. A pattern that can only match another
  product, another cloud ID, another port or an unrelated path does not count.
  Coverage is not permission: each request is still checked against the
  allowlist. Errors name the source, its type, the route and the uncovered
  bases, such as `credentials.per_user.jira (OAuth) takes the Atlassian gateway
  route, but providers.jira.allowed_upstream_hosts does not cover <base>` or
  `credentials.service.jira (type bearer_token) takes the Atlassian gateway
  route, which requires providers.jira.cloud_id`.
- A per-user `secret_store`, whose records carry their own kinds, is checked
  offline on the site route only. A `bearer_token` record whose gateway route
  is unavailable (no `cloud_id`) is refused at run time before anything is
  sent, as `credential_not_provisioned`; one whose route the allowlist does
  not cover is refused by the allowlist check.
- Attachment downloads redirect to Atlassian's media host,
  `https://api.media.atlassian.com/`; allow it to download attachments. It is
  not required, and downloads fail at run time without it. A deployment
  mixing routes allows the tenant, the gateway and the media host, as above.
- `[providers.jira.attachments]` defaults: `max_bytes` 10 MiB, `max_total_bytes`
  50 MiB, `max_download_bytes` 100 MiB. All three must be non-zero. Uploads use
  the exact `upload_media_types` list; downloads default to all types with an
  independent allow/deny policy. See [attachment media policy](#jira-and-confluence-attachment-media-policy)
  and the cross-section limits checks in [`[limits]`](#limits).
- `[providers.jira.content].comment_formats` is a native-representation
  allowlist and may contain only `adf`; do not add normalized `markdown` or
  `plain_text` values. When `adf` is enabled, comment write action schemas
  advertise `adf`, `markdown`, and `plain_text` through `contentFormat`. When
  the list is empty, required-content comment write actions are omitted from
  the Jira service descriptor, so they are absent from the caller-visible
  catalog and policy grants naming them fail validation as unknown actions. Jira issue-description actions always target ADF
  and continue to advertise all three formats. `max_body_bytes` defaults to 1
  MiB and must be non-zero. It independently bounds write source/final ADF and
  every declared native Jira description, comment body, or supported custom-field
  ADF document returned by a read or mutation readback. The cap applies to each
  document separately, not to the custom-field collection. Oversized writes
  return `body_size_denied` (HTTP 413); oversized returned content fails the
  complete request without truncation as sanitized `upstream_protocol_failed`
  (HTTP 502). Malformed description/comment content also fails the request;
  malformed custom-field ADF is explicitly marked `withheld` instead.
- `issue.view` automatically returns supported custom fields with Jira display
  names; it needs no custom-field configuration. Shared content-complexity
  guards and `limits.max_upstream_response_bytes` (default 512 MiB) still apply
  to the complete response. HTTP MCP has the separate configurable
  `mcp.max_response_bytes` limit (default 16 MiB), counting structured content
  and any emitted text copy; the local stdio MCP adapter caps Broker-JSON receipt
  at 16 MiB. There is no additional custom-field count or aggregate byte cap. See
  [Jira custom fields](providers-jira.md#custom-fields).
- Normalized write format remains explicit caller input with no write default.
  Read response defaults are separate client presentation settings under
  `[defaults]`; they become top-level Broker request fields and never
  `inputs.contentFormat`.
- `[providers.jira.listing]` bounds `project.list`: `max_results` defaults to
  `50` and must be 1–100; candidate pages default to `4`, HTTP attempts to `8`,
  and scanned bytes to `16777216`. Work limits must be positive. HTTP replay and
  error bodies count toward the shared operation budget. The selected execution
  credential supplies visibility; listing does not require lookup credentials.
- `[providers.jira.search].max_results` defaults to `50` and must be non-zero.
- `[providers.jira.comments].max_results` defaults to `50` and must be
  non-zero. It caps both comment metadata and body-page counts.
  `body_max_results` defaults to `20`, must be non-zero, and is capped by
  `max_results` when selecting the default body page. Both `issue.view` with
  `includeComments` and `comment.list` with `includeBodies` use that default.
  `max_page_body_bytes` is optional; omission uses `content.max_body_bytes`
  (normally 1 MiB). An explicit value must be at least the per-body limit.
  It bounds the sum of native body bytes returned in a page: a budget-limited
  page returns fewer complete comments with an explicit continuation and
  `limitedBy: "body_bytes"`, never a shortened body. Shared complexity,
  rendering and response limits still apply. See
  [comment pagination](providers-jira.md#comment-pagination-and-limits).
  `max_property_value_bytes` defaults to `32768`, must be non-zero, and must
  not exceed Jira's 32768-byte property-value cap.
- `[providers.jira.comments].allowed_property_key_prefixes` defaults to
  `["agent-access."]`. Entries must be non-empty ASCII prefixes with no
  whitespace or slash, must not duplicate each other, and must not use reserved
  Jira/JSM/system prefixes such as `sd.`, `jira.`, `atlassian.`, or
  `com.atlassian.`.
- `[providers.jira.comments.allowed_visibility]` defaults to empty, so caller
  inputs cannot set comment visibility restrictions. `type = "group"` entries
  require immutable `identifier`; `value` is optional display text. `type =
  "role"` entries require `value`; `identifier` is optional. Duplicate
  allowlist entries are rejected.
- `[providers.jira.issue_links]` controls the narrow dependency-link action.
  `dependency_link_type` defaults to `Blocks`, `dependency_outward` defaults to
  `blocks`, and `dependency_inward` defaults to `is blocked by`. All three
  values must be non-empty and contain no control characters. At runtime the
  broker fetches Jira issue link types and validates the configured type and
  direction names before creating `issue.dependency.add` links.
- `[providers.jira.custom_fields].update_default_policy` controls custom
  fields for `issue.update`. It defaults to `"deny"`, which permits only
  `update_allowed_field_ids`. Set it to `"allow"` to permit custom fields
  except `update_denied_field_ids`. Jira validates the values and the
  execution credential's permissions. Additional Jira fields and label
  operations share the `content.max_body_bytes` budget. See
  [editing approved custom fields](providers-jira.md#edit-approved-custom-fields)
  and [upgrading edit grants](operator-guide.md#upgrade-jira-issue-edit-grants).
- `[providers.jira.custom_fields].create_default_policy` independently
  controls custom fields for `issue.create`. It defaults to `"deny"`, which
  permits only `create_allowed_field_ids`. Set it to `"allow"` to permit
  custom fields except `create_denied_field_ids`. The action checks submitted
  values against Jira's live create metadata and supported types.
  See [creating with custom fields](providers-jira.md#create-with-approved-custom-fields).

Each operation accepts exactly `"deny"` or `"allow"`. The exception lists
default to empty. Each can contain up to 100 unique canonical
`customfield_<number>` IDs of up to 128 bytes with no leading zero.
Configuration validation requires the allowed list to be empty under
`"allow"` and the denied list to be empty under `"deny"`.

With `"allow"`, every caller with the matching grant can set any custom
field their Jira connection can set in authorized projects, including
fields added to Jira later, except IDs on the denied list. Creation also
requires a supported value type and matching live create metadata. Review
hierarchy and planning fields such as Epic Link, Parent Link, and Sprint for
the denied list. Field IDs differ by Jira site.

### `[providers.confluence]`

```toml
[providers.confluence]
tenant_host = "example.atlassian.net"               # required, lowercase normalized bare host
cloud_id = "00000000-0000-0000-0000-000000000000"   # optional UUID; enables the gateway route
allowed_upstream_hosts = [
  "https://example.atlassian.net/wiki/rest/api/**",
  "https://example.atlassian.net/wiki/api/v2/**",
  "https://example.atlassian.net/wiki/download/attachments/**",
  "https://api.atlassian.com/ex/confluence/00000000-0000-0000-0000-000000000000/wiki/**",
  "https://api.media.atlassian.com/**",
]

# [providers.confluence.egress_proxy]
# url = "http://confluence-proxy.example:8080"

[providers.confluence.attachments]
max_bytes = 10485760            # 10 MiB; default
max_total_bytes = 52428800      # 50 MiB; default
max_download_bytes = 104857600  # 100 MiB; default
upload_media_types = ["text/plain", "application/json", "image/png", "text/html"]
download_media_types = { allow = ["*/*"], deny = [] } # default; all attachment download variants

[providers.confluence.content]
# preferred_output_format = "markdown"  # optional; markdown | text | adf | storage
page_formats = ["atlas_doc_format", "storage"]   # supported formats
blog_formats = ["storage"]                       # supported blog formats
comment_formats = ["storage"]                    # supported comment body formats
max_body_bytes = 2097152                          # 2 MiB; default

[providers.confluence.search]
max_results = 50                    # default

[providers.confluence.content_access]
max_metadata_requests = 1024       # default; 1..4096
max_metadata_bytes = 33554432      # default; 1..268435456

[providers.confluence.content_search]
max_candidate_pages = 4            # default; 1..64
max_candidates = 100               # default; 1..1000
max_upstream_requests = 1024        # default; 1..4096
max_scan_bytes = 33554432           # default; 1..268435456
max_encoded_request_target_bytes = 4096 # default; 512..65534

[providers.confluence.listing]
max_results = 50                    # default
max_candidate_pages = 4             # default
max_upstream_requests = 8           # default
max_scan_bytes = 16777216            # default
```

- `tenant_host`, `cloud_id`, `allowed_upstream_hosts`, `[...attachments]`, and
  `[...search]` follow the same rules as Jira above. Confluence's route
  coverage requires two API bases on each route: `https://<tenant_host>/wiki/rest/api/`
  and `https://<tenant_host>/wiki/api/v2/` on the site, and
  `https://api.atlassian.com/ex/confluence/<cloud_id>/wiki/rest/api/` and
  `.../wiki/api/v2/` on the gateway. `tenant_host` must be the
  user-facing Atlassian tenant host because Confluence `webUrl` and `spaceUrl`
  results are normalized from it.
- `[providers.confluence.content].page_formats` is a native-representation
  allowlist containing only `atlas_doc_format` and/or `storage`. Current page
  create/update advertise their enabled native formats and advertise
  `markdown`/`plain_text` only when `storage` is enabled. For Markdown or text,
  `page.view` requests `atlas_doc_format` whenever enabled, otherwise `storage`.
  A missing requested source omits `body` without a second request. The default
  empty list enables metadata only and removes the output-format capability.
- `[providers.confluence.content].blog_formats` and `comment_formats` are native
  allowlists containing only `storage`. Current blog writes, blog drafts, and
  comment writes advertise `storage`, `markdown`, and `plain_text` when storage
  is enabled. Both default to `["storage"]`. Do not add normalized format names
  to these lists. `blog.view` reads storage even with `blog_formats = []`.
  An empty `comment_formats` list keeps comment reads metadata-only.
- Page draft writes use a hardcoded storage target and advertise `storage`,
  `markdown`, and `plain_text` independently of `page_formats`. A config-gated
  required-content action with no effective format is omitted from the
  Confluence service descriptor rather than advertising an unusable enum, so it
  is absent from the runtime catalog and policy grants naming it fail
  validation as unknown actions; direct invocation still fails closed at the
  provider format gate.
- `max_body_bytes` defaults to 2 MiB and must be non-zero. On writes it
  independently bounds the source and complete serialized native body after
  conversion and attribution; overflow returns `body_size_denied`/413. On
  reads it bounds each storage or ADF source and each selected body, including
  blog storage and every comment or reply in a list. Oversized or malformed
  ordinary content fails the whole read with `upstream_protocol_failed`/502.
  Conversion never truncates or falls back to native content. Unsupported
  write formats return `body_format_unsupported`/415.
- [Mention resolution](providers-confluence.md#granting-mention-resolution)
  is opt-in through the `mentions.resolve` permission. No provider setting
  enables it. The Broker checks ordinary bodies before directory access. If
  lookup alone would exceed a body or response limit, it keeps the ordinary
  result and drops enrichment for the whole response.
- Normalized write format has no configuration, environment, or client default.
  Every Confluence rich-content write carries explicit `contentFormat`.
- Service-mode `blog.create` grants require `credentials.lookup.confluence` so
  the broker can resolve the authorized space key to the Confluence v2 `spaceId`
  before submitting the upstream create request. Per-user-only `blog.create`
  policy uses the caller's per-user Confluence credential for that lookup.
- The runtime catalog statically classifies `page.create`, `page.draft.create`,
  and `page.move` as lookup-backed. Service-mode grants for those actions
  require `credentials.lookup.confluence`; per-user-only policy uses the
  caller's per-user Confluence credential for their space, target, hierarchy,
  and parent lookups.
- Service-mode Confluence comment grants require `credentials.lookup.confluence`
  because the broker authorizes comments through the current parent page or blog
  before making the selected-credential comment request.
- Any Confluence draft grant (`page.draft.*` or `blog.draft.*`) requires
  `[broker_tokens].hash_key_ref` to resolve to a valid 32-byte base64url key.
  The broker uses that stable key to sign draft handles so they survive process
  restarts and service-mode handoff.

`content_access` budgets current location metadata across the whole operation.
`content_search` separately bounds candidates, pages, requests and bytes including
proofs and final checks. Neither budget resets per ancestor or retry. The encoded
request-target limit includes path, authority, caller query, fixed parameters and
cursor; the HTTP client absolute-URI cap also applies. The 4096-byte default is
an operator ceiling, not a measurement of a particular tenant or gateway. Qualify
the chosen setting on each deployed route; overflow or an upstream length rejection
fails without dropping constraints. See [content access](confluence-content-access.md).

`providers.confluence.listing` bounds live `space.list` scans: `max_results`
(default 50, 1..100), `max_candidate_pages` (4), `max_upstream_requests` (8),
and `max_scan_bytes` (16 MiB). All limits are positive. Attempts include the
invocation's shared OAuth replay; consumed bodies share the byte budget.
Per-response and result caps still apply. See [space listing](providers-confluence.md#live-space-listing).

### Output content preferences

`[providers.jira.content]`, `[providers.confluence.content]`, and
`[providers.gitlab.content]` each accept optional `preferred_output_format`.
The client-side key has a different scope and spelling:
`[defaults].preferred_output_content_format`. Every preference accepts
`markdown`, `text`, `adf`, or `storage`; the service may be unable to produce a
particular value on some or all actions, which is handled as native fallback.

Resolution uses an exact invocation `outputContentFormat` first. Otherwise it
selects the first present request/connection preference, service preference, then
Markdown. If that preference is unsupported, the action's declared native format
wins; lower preference tiers are not tried. An unsupported exact format fails
before provider lookup. No-body actions ignore soft preferences. Preferences,
configured body capabilities and native defaults are published together on reload.

Jira's native format is ADF, GitLab's is Markdown, and Confluence uses configured
ADF for current pages when available or storage for its storage-backed actions.
Confluence `blog_formats=[]` gates writes without removing the existing storage
read support for blogs/drafts. Missing optional source bodies remain absent and
malformed/over-limit content never causes output-format fallback. These settings
do not affect explicit write `contentFormat` or upstream `bodyFormat` inputs.

HTTP MCP supplies a connection preference using the literal query parameter
`preferredOutputContentFormat` on `/mcp` or `/mcp/<service>`. It is evaluated per
HTTP request. `mcp.public_url` remains query-free; configure the preference on the
client's endpoint URL. See [MCP output formats](mcp.md#output-content-formats).

### `[providers.gitlab]`

```toml
[providers.gitlab]
api_base_url = "https://gitlab.example.com/api/v4"  # required, GitLab REST v4 base
web_base_url = "https://gitlab.example.com"         # required, web URL locator base
allowed_upstream_hosts = ["https://gitlab.example.com/api/v4/**"]

# [providers.gitlab.egress_proxy]
# url = "http://gitlab-proxy.example:8080"

[providers.gitlab.attachments]
max_bytes = 10485760         # 10 MiB; default per-file upload cap
max_total_bytes = 52428800   # 50 MiB; default aggregate cap
media_types = []            # unrestricted; include text/html in any explicit allowlist

[providers.gitlab.content]
# preferred_output_format = "markdown"  # optional; markdown | text | adf | storage
max_body_bytes = 1048576      # 1 MiB; default
max_commit_actions = 25       # default
max_file_bytes = 10485760     # 10 MiB; default
max_inline_text_bytes = 1048576  # 1 MiB; file.view ceiling, 64 KiB caller default
max_raw_download_bytes = 104857600  # 100 MiB; default
# max_log_scan_bytes = 16777216  # optional; job.trace.read upstream scan ceiling

[providers.gitlab.search]
max_results = 50            # default
default_engine = "basic"
max_candidate_pages = 4
max_upstream_requests = 128
max_scan_bytes = 16777216   # 16 MiB aggregate decoded response bodies

[providers.gitlab.search.engines.basic]
project_categories = ["issues", "merge_requests", "code", "commits", "wiki", "comments"]
instance_categories = ["issues", "merge_requests"]

[providers.gitlab.search.engines.advanced]
project_categories = []
instance_categories = []

[providers.gitlab.search.engines.zoekt]
project_categories = []
instance_categories = []

[providers.gitlab.webhooks]
allowed_destinations = [
  "https://hooks.example.com/gitlab/**",
  "http://hooks.internal.example/**",
]
allow_disable_ssl_verification = false
```

- `api_base_url` is required and must end in `/api/v4`.
- `web_base_url` is required and is used to validate and parse GitLab web
  URLs supplied as locators and to validate or construct search-result URLs.
  Set it to GitLab's external URL, the origin of
  the links GitLab shows, even when `api_base_url` reaches GitLab through
  another host.
- `allowed_upstream_hosts` must include the configured API base path prefix; each
  entry follows the same allowlist syntax as Jira and Confluence.
- `[providers.gitlab.attachments]` declares upload limits: `max_bytes`,
  `max_total_bytes`, and `media_types`.
  `project.upload` accepts exactly one file and enforces both `max_bytes` and
  `max_total_bytes`, plus the global HTTP body and spool limits. These byte caps
  must be nonzero and must not exceed `limits.max_http_body_bytes`;
  `max_bytes` must not exceed `max_total_bytes`. Empty `media_types` permits all
  MIME types, including `text/html`; a nonempty list restricts them. GitLab
  raw downloads use the separate `content.max_raw_download_bytes` setting.
- `[providers.gitlab.content].max_body_bytes` defaults to 1 MiB and independently
  bounds caller-supplied normalized rich-content source bytes, the complete
  native Markdown body after conversion and attribution, and every declared
  issue/MR description or note/discussion source and selected output body. It also bounds `project.view` descriptions, merge
  messages, and commit messages under their existing contracts. It must not
  exceed `limits.max_http_body_bytes`.
  Oversized write input returns `body_size_denied`/413; malformed or oversized
  upstream read content returns the fixed `upstream_protocol_failed`/502. No
  path truncates or falls back to a partial/native result.
- GitLab has no content-format allowlist. Each available covered action
  advertises `markdown` and `plain_text` directly in `contentFormat`; plain text
  is escaped into literal GitLab Markdown. There is no content-format config,
  environment override, filename inference, or client default. Callers supply
  the format explicitly and inspect the exact action catalog enum for support.
- `[providers.gitlab.content].preferred_output_format` is the optional service
  preference described under [output content preferences](#output-content-preferences).
- `[providers.gitlab.content].max_commit_actions` defaults to `25`, must be
  non-zero, and may not exceed `100`.
- `[providers.gitlab.content].max_file_bytes` defaults to 10 MiB and bounds
  decoded REST file create/update and commit action content and structured diff
  patches. It must not exceed
  `limits.max_http_body_bytes`.
- `[providers.gitlab.content].max_raw_download_bytes` defaults to 100 MiB and
  bounds GitLab raw file, current merge-request raw diff, and CI job trace
  downloads. It must not exceed
  `limits.max_download_bytes`.
- `[providers.gitlab.content].max_log_scan_bytes` limits bytes processed for
  `job.trace.read`. The default is the smaller of 16 MiB and
  `limits.max_upstream_response_bytes`. An explicit value must be positive
  and fit that response limit. Trace reads also respect the streaming idle
  timeout and an operation-local limit of 20 seconds or the configured
  request timeout, whichever is shorter.
  See [bounded job trace reads](providers-gitlab-rest.md#bounded-job-trace-reads).
- `[providers.gitlab.content].max_inline_text_bytes` defaults to 1 MiB and
  limits complete text returned by `file.view` with `includeContent = true`.
  The request budget defaults to the smaller of 64 KiB and this ceiling;
  callers can explicitly raise `maxContentBytes` up to the advertised maximum.
  This setting does not change file-write or diff limits. Metadata-only views
  remain available for files above every content-transfer cap. The ceiling must
  be non-zero, and six times the ceiling plus a 64 KiB metadata/envelope
  allowance must fit `limits.max_upstream_response_bytes`. Actual JSON and
  MCP serialization limits also apply: HTTP MCP includes structured content and
  any emitted text copy, and JSON escaping adds bytes. Raising the inline
  ceiling or lowering `mcp.max_response_bytes` can produce a delivery-limit
  error even when the file fits its byte budget. See
  [repository file reads](providers-gitlab-rest.md#repository-file-reads).
- `[providers.gitlab.search].max_results` defaults to `50`; it bounds `project.list`,
  repository discovery, native content search, issue/MR list searches,
  note/discussion lists, and every merge-request review-context collection. It must be non-zero and may not exceed GitLab's single-page REST
  cap of `100`. Draft-note list uses the same caller-visible cap for Broker-
  local slices of GitLab's single non-paginated response array.
- `project.list`, project discovery, and content search share the work budgets
  `max_candidate_pages` (default 4, range 1–32), `max_upstream_requests` (default 128, range 4–4096),
  and `max_scan_bytes` (default 16 MiB, range 1–64 MiB). Request capacity must
  also be at least `max(max_results + 2, 4)`. Requests include collection,
  ownership-confirmation, safe rename resolution, and one permitted
  authentication replay; decoded bodies share the byte cap. These are server
  budgets, not caller inputs. Failures midpage return no advanced continuation.
- `search.default_engine` is `basic`, `advanced`, or `zoekt` (default `basic`).
  `search.engines.<engine>.project_categories` and `.instance_categories` are
  closed lists of `issues`, `merge_requests`, `code`, `commits`, `wiki`, and
  `comments`. Unknown engines/categories, duplicates, and impossible tuples
  fail validation. Basic instance search supports only issues/merge requests;
  Zoekt supports only code. Advanced project/instance categories require explicit
  configuration and upstream infrastructure. Each exposed category must have a
  route on the default engine; a category available only on another engine is
  invalid. Empty lists on every engine disable content search while leaving
  `project.list` and `project.search` independently available.
- Category schemas expose configured engines. Root `required` contains `project`
  only when no enabled engine has an instance route. The selected/default
  engine's rules are in the `project` and `engine` field descriptions: give
  `project` when it has no instance route, and omit it when it has no project
  route. The provider enforces these rules with `input_invalid`; see
  [GitLab input arguments](providers-gitlab-rest.md#input-arguments).
  Discovery does not probe GitLab
  or indexing state. Qualify each tuple against the deployed GitLab version and
  proxies: Search API responses must preserve the matching `X-Search-Type`.
  The Broker never silently switches engines or crawls projects to emulate a
  missing route. See [engine coverage and pagination](providers-gitlab-rest.md#configured-engines-and-coverage).
- `[providers.gitlab.webhooks].allowed_destinations` defaults to `[]`. The
  absent/empty default denies project-hook creation and URL-changing updates,
  but does not disable catalog actions or management of existing hooks.
  Patterns require `http` or `https`, a concrete host, and optional `*`/`**`
  path segments. Userinfo, wildcard hosts, query components in patterns,
  fragments, invalid wildcard placement, and duplicate-normalized entries fail
  configuration validation. Destination URL queries are ignored for pattern
  matching, but any query change is still a URL change that must match a rule.
  Listing an `http://` pattern is the explicit authorization for plaintext
  delivery; there is no separate global HTTP switch.
- `[providers.gitlab.webhooks].allow_disable_ssl_verification` defaults to
  `false`. When false, creation cannot disable HTTPS certificate verification,
  and a URL-changing update cannot introduce or carry disabled verification
  onto the new destination. URL-preserving updates may preserve an existing
  disabled setting, and enabling verification is always allowed.
- Webhook destination configuration is deployment-wide TOML only. Managed
  policy grants, agent tokens, and the portal continue to express only actions,
  execution context, credential mode, and repository/namespace scope. A
  validated config reload applies the new destination ceiling to subsequent
  create and URL-change requests; it never retroactively quarantines an
  existing hook.
- GitLab REST credentials use `bearer_token` secret material. Per-user
  credentials come from a credential connection with the `gitlab-access-token`
  profile, which the GitLab Git gateway can share.
- Ordinary lookup-backed service-mode GitLab REST grants require `credentials.lookup.gitlab` because
  project, issue, merge request, note, discussion, branch, and commit actions
  confirm the authoritative project path before final repository-scope
  authorization.
  Per-user-only GitLab policy uses the caller's per-user GitLab credential for
  that lookup.
  `project.list`, `project.search`, and the six `search.*` actions authorize their repository
  boundary first and use only the selected execution credential for collection,
  explicit-project resolution, and ownership confirmation; they neither require
  nor use the separate lookup credential.
- Draft-note CRUD/publication and `merge_request.review.submit` should normally
  be granted with `credential_mode = "per_user"`: GitLab makes drafts and
  reviewer state belong to the upstream credential owner. Service mode remains
  valid for an intentional bot reviewer, but every Broker principal sharing
  that credential shares the bot-owned draft set and can affect it when their
  grants allow. A service-mode result must not be represented as the human
  principal's GitLab action.
- Formal approve/unapprove and suggestion application should likewise normally
  use `credential_mode = "per_user"`, because GitLab records the credential
  owner as the approver or source-branch commit author. Approval summary reads
  are free-tier; approval-state and approval-rule reads are Premium/Ultimate.
  Approval readiness and the fixed suggestion batch cap of 100 introduce no
  provider configuration keys.
- Suggestion application on a fork MR resolves both target and source
  repositories. A single selected policy grant must cover all resolved scopes
  using exact repository and/or namespace selectors; the Broker never combines
  grants to obtain coverage. The execution credential must also have GitLab
  push permission on the source branch.
- Attribution wildcard patterns such as `merge_request.*` also match inline
  discussions, replies, draft creation, publish-all summaries, and
  review-submit summaries. Use exact action names when that expansion is not
  intended. Draft update does not append attribution.
- Review participation adds no provider configuration switch. Position and
  draft bodies use the existing content/search bounds; policy grants control
  each action independently. `merge_request.review.submit` proves GitLab 19.2
  or newer at runtime and fails before publication when that minimum cannot be
  established.

### `[providers.cloudbees_ci]`

```toml
[providers.cloudbees_ci]
allowed_upstream_hosts = ["https://ci.example.com/team-ci/**"]
max_log_scan_bytes = 16777216 # default 16 MiB

[providers.cloudbees_ci.listing]
max_results = 50 # default; 1..100
max_candidate_pages = 32 # default; positive
max_upstream_requests = 64 # default; positive
max_scan_bytes = 16777216 # default 16 MiB; positive

[providers.cloudbees_ci.controllers.team-ci]
base_url = "https://ci.example.com/team-ci/"
# web_base_url = "https://ci-public.example.com/team-ci/" # optional
```

The provider requires at least one named controller. Controller aliases use the
broker service-name grammar. Each `base_url` must be a normalized absolute
controller URL ending in `/`, with no credentials, query, or fragment.
Production requires HTTPS. Optional `web_base_url` has the same URL validation
and identifies the public Jenkins root when it differs from the Broker-reachable
API root. The provider only validates and returns matching upstream URLs using
that value; it never sends requests there. The allowlist must cover every
generated job, build, queue, and artifact API path under each `base_url`;
an artifact storage redirect also needs an explicit HTTPS allowlist entry.
Controller Basic credentials are sent only to the configured controller base.
A request outside the allowlist fails closed. Core Jenkins JSON reads use fixed
`tree` projections; Pipeline REST reads use fixed endpoints and project the
returned fields. Upstream JSON responses are capped at the smaller of the Broker's
response-size limit and 1 MiB. Artifact, console-log, and test-report downloads
share the global `limits.max_download_bytes` cap. Console and test-report
downloads reject redirects. Bounded log reads use head, tail, or literal-search mode.
`max_log_scan_bytes` caps consumed source bytes, including replayed continuation
prefixes; it must be positive and at most `limits.max_upstream_response_bytes`.
Returned text has a separate `maxBytes` budget (1024–65536; default 16384). Reads
have a total deadline of the smaller of 20 seconds and
`limits.request_timeout_ms`, plus the streaming idle timeout. Tail must reach EOF;
head/search report incomplete coverage at the scan ceiling without an unusable
continuation. Raising the text budget does not raise the scan ceiling.
`[providers.cloudbees_ci.egress_proxy]` uses the usual provider proxy shape.
Only `basic_api_token` execution credentials are supported, from a service
secret or a credential connection with the `cloudbees-ci-api-token` profile. See
[the provider contract](providers-cloudbees-ci.md).

To verify a saved personal credential, the allowlist must cover
`whoAmI/api/json` and the job's `api/json` under the same configured
controller API root. Verification uses the controller's normal egress and
TLS policy. [Verify job access](providers-cloudbees-ci.md#verify-job-access)

Live `job.list` recursively filters jobs and containers through effective grants.
Its listing limits bound each call, including error bodies.
`limits.max_upstream_response_bytes` must be at least 11491 bytes for its
confidential token and result envelope whenever the CloudBees provider is configured,
even if `job.list` is not granted. Raise a smaller limit before upgrading.
Depth beyond 64 below the chosen root,
8192-byte traversal state, or signed 32-bit child ranges returns terminal
`upstream_window` (incomplete coverage), never false exhaustion. See
[live job listing](providers-cloudbees-ci.md#live-job-listing).

### `[providers.sonarqube]`

```toml
[providers.sonarqube]
base_url = "https://sonar.example.test/sonarqube"
allowed_upstream_hosts = ["https://sonar.example.test/sonarqube/api/**"]

# Optional shared token for service grants.
[credentials.service.sonarqube]
type = "bearer_token"
token_ref = "env:SONARQUBE_USER_TOKEN"

# Optional managed connection for per_user grants.
[credentials.connections.sonarqube]
display_name = "SonarQube"

[credentials.per_user.sonarqube]
type = "connection"
connection = "sonarqube"
```

Use the SonarQube Server instance URL, including its context path when present.
The provider uses HTTPS in production and permits loopback HTTP for local
fixtures. The allowlist must cover the provider's Web API routes beneath the
instance URL. Configure either credential source or both. The `per_user`
source requires a managed credential connection with the
`sonarqube-user-token` profile, inferred in the example. The winning grant
selects the credential mode for proof and execution. Use a SonarQube User
token with Browse on its private projects and Administer Issues where it
will apply transitions. [SonarQube credential setup](providers-sonarqube.md#operator-setup)

Register exact `sonarqube_project` resources by their case-sensitive project
keys. A Broker grant can cover registered projects, groups with exclusions, or
the explicit `all` selector. The provider verifies the exact project before
returning data or dispatching a write. Every action takes one `projectKey`.
See the [SonarQube guide](providers-sonarqube.md#project-grants) for separate
read and write grant examples and action contracts.

### `[providers.teams]`

```toml
[providers.teams]
allowed_upstream_hosts = ["https://YOUR-ENVIRONMENT.environment.api.powerplatform.com/**"]
```

Teams requires managed policy, `[managed_store]`, and `[credential_encryption]`.
The allowlist contains exact commercial-cloud Power Platform HTTPS origins on
port 443 followed by `/**`; hostname wildcards, private paths, and signed query
strings are rejected. Optional `egress_proxy` uses the shared proxy settings.
The full signed Workflow URL belongs only in the exact destination resource's
private `webhookUrl` attribute, entered through admin management. TOML endpoints,
static/managed policy overlays, and separate Teams credentials are unsupported.
See [Teams Workflows](providers-teams.md) for trigger settings and grants.

### `[providers.fake]`

```toml
[deployment]
enable_fake_service = true

[providers.fake]
```

The development `fake` backend has no settings. It serves one `fake.echo`
action authorized against `fake_project` resources and needs no execution
credential. It is accepted only with `deployment.enable_fake_service = true`,
which production rejects.

### `[providers.oauth_stub]`

```toml
[deployment]
enable_fake_service = true

[providers.oauth_stub]
base_url = "http://127.0.0.1:8099"
```

The development OAuth test-records backend reads `oauth_collection` resources
from the separate OAuth test server using the caller's delegated connection.
`base_url` is required and is the records API origin: an `http` or `https` URL
with a literal loopback IP host (such as `127.0.0.1` or `[::1]`) and no path,
query, fragment or user information. Host names, including `localhost`, are
rejected. As an enabled development fixture, the backend receives the host's
direct literal-loopback route to the records API, never an egress proxy.
Its delegated credential is configured separately, as a credential connection
whose `oauth` names a `stub` registration, consumed by
`[credentials.per_user.oauth_stub]`; see
[oauth.md](oauth.md#development-test-provider-configuration).
Like `fake`, it is accepted only with `deployment.enable_fake_service = true`.

## `[gateways]`

`[gateways]` configures host-matched broker endpoints whose public hostnames
are distinct from the normal broker API. The supported kind is `git_http` for
Git smart HTTP. Fetch discovery/upload-pack and push discovery/receive-pack
forwarding are implemented. Receive-pack POST bodies are parsed before upstream
credential use so malformed command lists, denied refs, forbidden tag replacements/deletions, and
denied capabilities fail closed before forwarding. Each `[gateways.<name>]`
entry becomes a service whose name is the config key and whose policy actions
are `repo.fetch` when fetch is enabled, and `repo.push` plus supplemental
`repo.tag.create` when push is enabled. The name must not be `broker` or any native
provider kind the binary selects, even one without a `[providers.<kind>]`
table: this build reserves `jira`, `confluence`, `gitlab`, `cloudbees_ci`,
`fake`, `gmail`, `teams` and `oauth_stub`, so configuring a provider never
renames a gateway's service.

Gateway policy identities remain in management, credential setup, grants and
token options, but ordinary agent service/action discovery omits them. Supply
the gateway hostname and authentication setup to native Git clients. Explicit
resource-access inspection for a known gateway service remains available.

Gateway config participates in normal validation and reloads, but it does not
bind network traffic by itself. Run `agent-access-broker serve` with
`--gateway-listen <addr>` to expose the dedicated gateway listener. The public
listener continues to serve `/v1` and `/ui`; those routes are not mounted on the
gateway listener.

```toml
[gateways.gitlab_git]
kind = "git_http"
display_name = "GitLab Git"
broker_hosts = ["git.example.com"]
upstream_base_url = "https://gitlab.example.com"
allowed_upstream_hosts = ["https://gitlab.example.com/**"]
auth_modes = ["basic_broker_token"]
basic_broker_token_username = "agent-access" # default
credential_modes = ["service"]               # service and/or per_user
upstream_token_auth = { scheme = "bearer" }  # default; for tokens and OAuth access
redirect_policy = "none"                     # default; only supported value
correlation_headers = true                   # default
request_body_max_bytes = 536870912           # optional
response_body_max_bytes = 536870912          # optional
streaming_idle_timeout_ms = 30000            # optional

# [gateways.gitlab_git.egress_proxy]
# url = "http://git-proxy.example:8080"

[gateways.gitlab_git.git]
allow_fetch = true
allow_push = true
deny_ref_patterns = ["refs/heads/main"]
deny_delete_refs = true
receive_pack_prefix_max_bytes = 65536

# GitLab's Git HTTP endpoint accepts only Basic credentials. Use a basic
# credential, or a bearer_token credential with the gateway's
# upstream_token_auth = { scheme = "basic", username = "oauth2" }.
[credentials.service.gitlab_git]
type = "basic_api_token"
username_ref = "env:GITLAB_GIT_USERNAME"     # any non-empty name, such as oauth2
token_ref = "env:GITLAB_GIT_TOKEN"

[[policy.resources]]
id = "git-project"
resource_type = "git_repository"
selector = { kind = "exact", value = "team/project" }
allowed_execution_contexts = ["internal"]
enabled = true

[[policy.resources]]
id = "git-team"
resource_type = "git_repository"
selector = { kind = "namespace", value = "team" }
allowed_execution_contexts = ["internal"]
enabled = true

[[policy.grants]]
subjects = ["group:project-team"]
service = "gitlab_git"
actions = ["repo.fetch", "repo.push"]
resources = { resource_ids = ["git-project", "git-team"] }
execution_contexts = ["internal"]
credential_mode = "service"
```

Gateway keys (`[gateways.<name>]`):

- `kind` selects a linked gateway registration. The shipped assembly links
  `git_http`; unlinked kinds are rejected during validation.
- `display_name`, `broker_hosts`, `upstream_base_url`,
  `allowed_upstream_hosts`, `auth_modes`, and `credential_modes` are required.
- `broker_hosts` lists exact lower-case DNS hosts handled by this gateway. No
  wildcard, placeholder, port, path, userinfo, trailing dot, or IP literal is
  accepted. A broker host can belong to only one gateway service.
- `upstream_base_url` must be an `https` URL without credentials, query, or
  fragment. A path prefix is allowed and is prepended to forwarded Git paths.
  The upstream must serve `.git` smart HTTP endpoints: the gateway accepts
  client repository URLs with or without `.git` and always uses `.git` for
  upstream discovery, fetch, and push. Repository authorization is unchanged.
- `allowed_upstream_hosts` follows the same allowlist rules as providers.
- The common `auth_modes` field supports `basic_broker_token` and
  `bearer_broker_token`; each linked kind declares which modes it accepts. The
  shipped `git_http` module accepts only `basic_broker_token`, as Git clients
  send Basic authentication. Other linked kinds may declare bearer support.
  With Basic, the username must equal `basic_broker_token_username`; both modes
  carry a Broker token, never an upstream credential.
- `credential_modes` is required (non-empty); each value must be `service` or
  `per_user` and must have a matching configured credential for a gateway that
  requires one. A linked module may explicitly declare credential-free execution;
  such a gateway supports service-mode policy without a dummy credential.
- `upstream_token_auth` selects how the gateway presents token material, a
  `bearer_token` upstream credential (service or per-user) or a person's OAuth
  access token, as one table tagged by `scheme`:
  `{ scheme = "bearer" }`, the default, sends `Authorization: Bearer <token>`,
  and `{ scheme = "basic", username = "<name>" }` sends the token as the HTTP
  Basic password under `username`, as GitLab requires. `scheme` is required in
  the table. `username` is required with `basic` and rejected with `bearer`; it
  must be 1 to 64 printable ASCII characters without a colon. A
  `basic_api_token` credential always presents its own stored username.
  Credential verification presents credentials the same way; see
  [upstream credential presentation](git-http-gateway.md#credentials-limits-and-audit).
- `redirect_policy` must be `none`; upstream redirects are not followed.
- `correlation_headers` controls whether forwarded upstream Git requests carry
  `X-Agent-Access-Request-Id` and `X-Agent-Access-Broker-Request-Id`.
- Request/response size caps and idle timeout are optional. When omitted they
  inherit `limits.max_http_body_bytes`, `limits.max_upstream_response_bytes`,
  and `limits.streaming_idle_timeout_ms`; when set they must be non-zero, and
  gateway request/response caps must not exceed the corresponding global
  limits. Git gateway transfers are not bounded by the global total
  `limits.request_timeout_ms`; that limit is used for upstream connect
  liveness, while `streaming_idle_timeout_ms` bounds stalled request uploads,
  upstream response header waits, and response body streaming.
- `egress_proxy` is an optional per-gateway outbound proxy.

Git settings (`[gateways.<name>.git]`):

- Required for `kind = "git_http"`.
- At least one of `allow_fetch` or `allow_push` must be `true`.
- `allow_fetch = true` exposes and forwards `repo.fetch`.
- `allow_push = true` exposes `repo.push` and `repo.tag.create`. New tags require
  both actions on the same `git_repository`, with the same independently winning
  credential mode. Receive-pack command prefixes are structurally validated in
  full before supplemental authorization and any retained local refusal.
  Malformed pkt-lines, denied capabilities, tag replacements/deletions, ordinary
  ref deletions when configured, and denied ref patterns fail before forwarding.
  See [Git tag permissions](git-http-gateway.md#actions-and-authentication).
- Upload-pack POSTs may forward one canonical `Content-Encoding: gzip` header
  with an opaque request body. Discovery requests, receive-pack POSTs, duplicate
  or unsupported `Content-Encoding` headers, and all `Trailer` headers are
  rejected before upstream forwarding.
- `deny_ref_patterns` contains exact Git ref names or suffix `/**` patterns
  such as `refs/heads/release/**`.
- `deny_delete_refs` denies zero-new-object ref updates when `true`; it defaults
  to `true`. Tag deletion remains forbidden when it is `false`.
- `receive_pack_prefix_max_bytes` caps the buffered receive-pack command prefix
  before the pack body is streamed upstream. When omitted, the broker uses a
  conservative 1 MiB default, further capped by `request_body_max_bytes`. Prefix
  size must be non-zero when set.

Management projections, token options and credential setup retain gateway
`surface = "gateway"`, `gatewayKind`, `brokerHosts`,
`credentialVerificationInputs = ["repository"]`, and `resourceScopes` metadata.
Ordinary `/v1/services` and `/v1/capabilities` discovery omits gateways. Their
actions are grantable policy actions, not `/v1/invoke` actions.
For per-user Git gateway credentials, credential verification requires a
repository input and performs a read-only `repo.fetch` authorization check before
probing upstream with `git-upload-pack` discovery. The verification probe uses
`streaming_idle_timeout_ms` for stalled response header waits and discovery body
reads. It verifies stored tokens only. A gateway whose connection selects OAuth
for the caller presents their OAuth access instead; see
[OAuth connections](git-http-gateway.md#oauth-connections).

## Egress proxy configuration

An egress proxy can be configured at five scopes:

- `network.egress_proxy` (global)
- `providers.jira.egress_proxy`
- `providers.confluence.egress_proxy`
- `providers.gitlab.egress_proxy`
- each `gateways.<name>.egress_proxy`

Each `EgressProxyConfig` is `{ url, username_ref?, password_ref? }` and obeys
the same rules:

- The `url` must be a bare origin: `http` or `https`, a host is required, no path
  beyond `/`, no query, no fragment, and no embedded userinfo.
- `username_ref` and `password_ref` must both be present together (or both
  absent), each an `env:`/`file:` ref.
- An `http` (non-`https`) proxy URL with either credential ref is rejected.

The runtime resolution precedence (`NO_PROXY` -> environment proxy -> service
scope -> global -> direct) is described in `docs/design.md`. The Broker selects
every upstream route itself; providers and import adapters only declare their
configured service proxy. Startup resolves every configured proxy, including its
credential references, even when an environment proxy would take precedence.
A managed import refresh uses the global proxy credentials loaded with the
current configuration. Reload the configuration to pick up a changed proxy
secret.
Delegated OAuth requests have no service scope. Each approved OAuth destination
origin uses the global resolution independently, except that a literal IPv4 or
IPv6 loopback address, such as `127.0.0.1` or `[::1]`, connects directly. Host
names, including `localhost`, always use the global resolution. Only OAuth
destinations and enabled development fixtures (`deployment.enable_fake_service`
outside production) receive that direct loopback route; production providers
and imported services route loopback destinations through the ordinary
resolution, so use `NO_PROXY` to reach them directly.

## `[limits]`

```toml
[limits]
auth_requests_per_principal_per_minute = 100
auth_requests_per_source_per_minute = 300
max_concurrent_requests = 100
max_concurrent_requests_per_principal = 10
max_concurrent_access_key_resolutions = 32     # access key resolution pool
max_concurrent_access_key_resolutions_per_caller = 24   # most of that pool one caller holds
access_key_resolutions_per_caller_per_minute = 6000   # unknown keys and malformed requests
max_http_body_bytes = 536870912           # 512 MiB
max_download_bytes = 104857600            # 100 MiB
max_upstream_response_bytes = 536870912   # 512 MiB
request_timeout_ms = 30000
request_body_timeout_ms = 300000          # five-minute total inbound body deadline
streaming_idle_timeout_ms = 30000
upload_spool_dir = "/var/lib/agent-access-broker/spool"   # required; no default
upload_spool_max_bytes = 2147483648       # 2 GiB (= max_http_body_bytes * 4)

[limits.invocations]
default = { requests = 100, window = "1m", max_wait = "0s" } # built-in defaults

[limits.invocations.services.jira]            # optional per-service default
requests = 20
window = "1m"
max_wait = "10s"                            # optional; inherits default.max_wait

# Optional shared cap, independent of the personal allowance above.
[limits.invocations.aggregate.jira]
requests = 200
window = "1m"

# Only valid with identity.authority = "toml".
[[limits.invocations.principal_overrides]]
principal = "alice"
service = "jira"
requests = 10
window = "1m"
```

### Service invocation limits

`[limits.invocations]` limits how often one principal may invoke each backend
service. Each `(principal, service)` pair has one rolling window: at most
`requests` admitted requests in any trailing `window`. The anonymous principal
is an ordinary key. Many principals commonly share one source address (for
example everything arriving through a shared ingress proxy), so service-invocation limits are never
keyed on the source address.

Optional `[limits.invocations.aggregate.<service>]` adds a second rolling window
shared by all principals using that exact service ID. Each entry accepts only
`requests` and `window`; absence means no shared cap. There is no aggregate
default, personal override or separate `max_wait`. Both the personal allowance
and the shared cap must permit admission, even when their windows differ.
Native SDK services, imported MCP/OpenAPI services, command imports and gateways
use the same enforcement. Different service IDs have separate caps even when
they use the same provider kind, endpoint or credential connection.

A request is counted once, when it is admitted, however many upstream calls it
later makes:

- `POST /v1/invoke/{service}/{action}` in every IO form (JSON, raw download,
  multipart upload). The CLI and local stdio MCP reach the broker this way.
- HTTP MCP `tools/call` for tools that dispatch a service action.
- Git gateway `git-upload-pack` and `git-receive-pack` POSTs, counted against
  the gateway's service name. Ref discovery (`GET .../info/refs`) is not
  counted, but every pack POST is, including protocol v2 `ls-refs` POSTs,
  additional fetch negotiation rounds, and a push's probe POST, so one fetch
  or clone typically costs two or more. Leave room for that in gateway limits:
  a limit of 1 without waiting prevents protocol v2 fetches (see
  [Git HTTP gateway](git-http-gateway.md)).

Nothing else is counted: discovery (`/v1/services*`, `/v1/capabilities`),
runtime specs, `/v1/me`, MCP protocol messages and discovery helper tools,
self-service and admin management, and authentication routes. The count is
taken after identity resolution and after the service is known to be
configured, and before policy evaluation, credential selection, pre-policy
resource lookups, and upstream calls. Requests later denied by policy still
count; a request rejected by the limit is never added to rate history. Unknown services are
rejected by existing validation and never create limiter state. Both allowances
are charged together, or neither is charged. Because accounting precedes policy,
later-denied requests can consume the shared cap and rate refusals can disclose
its policy and timing before service authorization; see the
[security model](security-model.md#residual-risks).

The effective personal limit for a principal and service is the first of:

1. The principal's override for that service: `principal_overrides` with
   `identity.authority = "toml"`, or the managed store's
   `principal_service_limits` table with `identity.authority = "managed"`.
2. The service's limit, `[limits.invocations.services.<service>]`.
3. `[limits.invocations].default`.
4. The built-in default: 100 requests per `1m`.

Waiting policy resolves separately: explicit service `max_wait`, then explicit
`default.max_wait`, then `0s`. Principal overrides select only `requests` and
`window`; managed overrides do not store waiting policy. A service entry must
still specify both rate fields, even when setting `max_wait`.

Imported services use the same TOML service table, keyed by their stored service
ID. An import's managed `invocationLimit`, when present, supplies its service
`requests`/`window`; otherwise the TOML service pair applies. Its `max_wait` always
comes from TOML and survives catalog edits. Create the imported service or draft
before adding its TOML entry and reloading. Offline config validation checks the
values and name syntax; with a managed store, startup/reload resolves otherwise
unknown names against the retained import catalog and rejects names absent from
both catalogs. Disabled and retired imports remain valid references, including
when imports are disabled globally.

The aggregate map also stays in source TOML across catalog edits. Managed
`invocationLimit` and personal overrides cannot replace or bypass it. The portal's
service **Limits** tab displays shared caps read-only; change TOML and reload to
update them.

With positive `max_wait`, a request can wait for both allowances in one budget.
Each principal/service queue remains FIFO across tokens and transports; service
arbitration takes one eligible head per principal in round-robin order. A
personally throttled caller or one awaiting fresh settings does not block other
eligible callers. Anonymous traffic shares one FIFO and one such turn. A new
arrival cannot overtake eligible queued work. Its projected turn must fit the
configured wait and the remaining request deadline. Waiting
holds the original inbound request open before policy, credentials or upstream
work. REST and Git also wait before body parsing/spooling; HTTP MCP has already
parsed its protocol message before service admission. Only admission consumes a
rate unit; later denials still count. No automatic retry or durable job is created.

Forecasts assume no later arrivals or settings changes and reserve no capacity.
New contention or a settings change, including another caller's settings becoming
usable, can move an accepted request outside its original waiting bound. It is
then removed with HTTP 429 before that bound expires; its deadline is never
extended. A newcomer that cannot itself be accepted does not displace waiters.

Waiters retain existing global/per-principal request slots (defaults 100/10),
including any MCP response slot. Waiting can fill a principal's slots across
services or all global invocation slots; subsequent requests then receive
`concurrency_limited`. There is no separate queue-count setting. Single-service
describe has independent bounded capacity; see [live limits](http-api.md#live-service-limits).

`max_wait` bounds the opportunity for rate capacity, not exact response latency:
a due opportunity is handled on the timer's first wake. HTTP MCP's absolute
operation deadline and REST/Git's ingress body deadline remain strict and include
the wait. Expiry during initial admission before grant or queue insertion retains
the surface's timeout outcome; queued expiry and infeasible future FIFO turns
use HTTP 429. See [admission outcomes](http-api.md#rate-limits).
Leave time for transfer and useful execution, and align client/proxy
timeouts; the CLI uses [`service.request_timeout_ms`](#cli-client-config-and-config-validate).

Observed cancellation or connection termination before admission removes a
waiter without a charge or upstream dispatch. Detection can be delayed by unread
bodies, proxies or network loss; a client timeout does not prove cancellation.
Reconcile a mutation's outcome before resubmitting it. Once admitted, its charge
remains and existing operation ownership applies.

Managed overrides and imported service rates reforecast affected pending
requests without extending deadlines. A managed catalog edit preserves
compatible queued work. A successful configuration reload still cancels pending
admission. Failed reloads leave requests unchanged. Personal and
shared history is held in memory per broker process and survives reloads. When
only `requests` changes, existing history is evaluated against the new value;
lowering it below current usage prevents admission until enough history expires.
The next charge with a different window starts a new history. Changing
and reverting the window before another charge preserves the original history. Removing a shared cap discards its
history, and enabling one starts empty; traffic while disabled is not reconstructed.
Restart clears all rate history. A cap does not coordinate other Broker processes
or persist a vendor quota across these reset boundaries.

The window is kept as 60 sub-buckets per key. The broker never admits more
than `requests` in any trailing `window`, may be conservative by at most
`window / 60`, and memory per key does not depend on `requests`. Idle keys are
pruned by a periodic amortized sweep; there is no global key capacity that
could reject other principals.
The full allowance may be consumed in a burst; a rate cap does not smooth
admissions or impose an additional concurrency limit.

Validation:

- `requests` is an integer from 1 to 1,000,000.
- `window` uses the broker duration syntax (`s`, `m`, `h`, `d`) and must be
  from `1s` to `1d` inclusive.
- `max_wait` accepts nonnegative whole-second durations in `s`, `m`, `h`, or
  `d` syntax, within representable duration/deadline bounds. It may exceed the
  rate window or a transport deadline; the request's remaining deadline wins.
- `services.<service>` and `aggregate.<service>` keys must be configured native,
  imported or gateway service names. Aggregate entries use the same positive
  requests/window ranges and reject `max_wait` or any other field.
- `principal_overrides` is rejected unless `identity.authority = "toml"`. Each
  entry must name a configured static principal (or `anonymous`) and a
  configured service; duplicate `(principal, service)` pairs are rejected.
  Managed deployments store overrides in the managed store (see
  [database](database.md#principal-service-limits)).
- Unknown fields are rejected.

Rejected invocations return HTTP 429 `rate_limited` with a `Retry-After` header
and the reserved `broker/request.admit` envelope without a `result` (see
[HTTP API](http-api.md#rate-limits)).

### Authentication budgets and concurrency

The `auth_requests_per_*_per_minute` budgets protect authentication: local
login and password changes use the source budget and a principal budget keyed by
`(principal, source)`, so requests from one source cannot exhaust a user's
login budget at another. Every authentication-class use of
`auth_requests_per_source_per_minute` keys on the same grouped source as
local-password lockout (full IPv4 address; IPv6 /64 prefix; embedded IPv4 for
IPv4-mapped and `64:ff9b::/96` NAT64 addresses), so rotating addresses within
one IPv6 /64 does not reset it. Logs and audit keep the full address. Only the
well-known NAT64 prefix is recognized: clients reaching the broker through a
translator with a network-specific prefix (for example `64:ff9b:1::/48`) are
grouped by that /64 like any IPv6 address, so they share one authentication
source budget and one lockout source. Point `trusted_proxies` at such a
translator only if it forwards client addresses, or raise the authentication
budgets for it.
Before authentication, local login likewise holds a per-principal concurrency
slot keyed by `(principal, source)`, not the principal's own slots. Microsoft
OIDC login uses the source budget. Unauthenticated calls and invalid credentials,
including missing or invalid browser sessions, use authentication budgets.
Anonymous access on routes that permit it also shares the authentication
principal budget under its anonymous principal (anonymous service invocations
additionally count against the `anonymous` invocation limit). Malformed
execution-context and Git gateway classification requests use the
authentication source budget. These budgets use fixed 60-second windows starting
at the first counted request, held in memory per broker process, and reject with
HTTP 429 `rate_limited`. Ordinary control-plane routes verify supplied identity
before JSON/byte extraction. Anonymous or invalid identities spend the source
budget before body consumption; verified tokens and browser sessions remain
exempt. Password login and change always spend their authentication budgets.
A request spends the source budget at most once. Authenticated API, discovery,
spec, and management traffic does not consume it.

HTTP admission acquires the global concurrency permit before body extraction
or identity lookup and shares it with the handler and any supervised operation.
Health/readiness probes and bodiless portal asset reads bypass this admission;
downstream HTTP MCP has independent admission. Matched single-service detail
`GET`/`HEAD /v1/services/{service}` also uses an independent pool, with the same
configured global/principal caps and separate counters retained through delivery.
Its assembly is bounded by the smaller of `request_body_timeout_ms` and 15 seconds
from ingress. [Access key resolution](http-api.md#access-key-resolution)
has a pool of its own, capped by `max_concurrent_access_key_resolutions`,
in which every request to the route runs and which alone bounds a lookup
for a key or identity-token fingerprint the store holds, whatever its state.
`max_concurrent_access_key_resolutions_per_caller` is the most of that pool
one trusted caller entry may hold at once, and one peer address that
presents no configured caller's credential; a request beyond it answers 429
and is not audited. It must not exceed the pool, and must be less than the
pool when more than one trusted caller has either resolution capability, so
that no caller can keep the others out. The default leaves a quarter of the
default pool to the other callers.
Bulk exports use independent budgets in `[limits.access_key_snapshots]`. Set `max_concurrent`, `max_concurrent_per_caller`, `per_caller_per_minute`, `max_candidates`, `max_entries`, `max_bytes` and `timeout_ms` to bound enumeration and delivery. See [export limits and defaults](http-api.md#access-key-resolution-snapshots).

`access_key_resolutions_per_caller_per_minute` is a fixed one-minute window,
for each trusted caller entry, of the requests the Broker cannot tie to a
stored credential: well-formed keys or fingerprints that no store holds, malformed requests
(a request abandoned while its body was being read is one) and
lookups the store could not complete. Beyond it such a request answers 429
and is not audited; a stored key or identity token is never refused by it. No resolution outcome
writes an audit record; the resolving service records its own decisions and
refusals. A request with no
configured caller's credential, and a caller without the capability, is
counted in a window of this route at `auth_requests_per_source_per_minute`,
without spending that budget. The route takes no slot or budget from any
other pool and none of the other limits in this section applies to it. The
three keys must be non-zero. Size the pool for the resolving services' concurrent
rechecks plus their concurrent lookups of new keys, the share for the
busiest caller entry, and the rate for their
own bound on lookups of new keys: see the
[administrator guide](administrator-guide.md#size-the-resolution-route).
These caps are not a universal bound on every HTTP request.
Anonymous control-plane body reads
also use a pool capped at `max(1, max_concurrent_requests / 4)` and a per-source
slot capped by `max_concurrent_requests_per_principal`, released when the body
finishes. Source grouping matches the authentication budget. Verified management
identities bypass both anonymous limits, including behind the same source as a
stalled login. Instead, verified control-plane bodies hold a per-principal body
slot capped by `max_concurrent_requests_per_principal` until the body completes.
This pool is independent from handler execution permits and shared across
reloads; multiple tokens for one principal share it. Body slots apply only while
a body remains to be received. Bodiless writes, including owner pause/revoke,
bypass body slots while retaining authentication rate checks and handler execution
admission. A global limit of one cannot
reserve a separate authenticated slot.
Invocation and Git handlers authenticate before consuming bodies and retain their
existing caller admission.

Browser authentication bodies are capped at 16 KiB; control-plane JSON and
management bodies are capped at 1 MiB, except authenticated imported-document
uploads, which allow 4 MiB. Anonymous requests to that upload route retain the
1 MiB cap. All are additionally limited by
`max_http_body_bytes` and the startup hard cap. Invocation JSON retains the
configured transfer cap so provider inline-content limits remain usable.
Multipart JSON metadata has a 1 MiB cap; file parts and Git uploads use the
configured transfer cap. Browser-auth bodies have a five-second total receive
ceiling, other control-plane bodies, including document uploads, fifteen seconds. A smaller configured
`request_body_timeout_ms` also applies to these routes. Invocation and Git bodies
use `request_body_timeout_ms` directly (five minutes by default). All total
receive deadlines start at admission and progress does not reset them. Public
body idle timing uses `streaming_idle_timeout_ms`; Git retains its matched
gateway idle setting and byte-limit reason codes. Control-plane receive timeouts
return HTTP 408 with an explicit deadline message. Invoke timeouts retain HTTP 400
`body_malformed` with a distinct deadline message; Git retains its timeout reasons.
Downstream HTTP MCP uses its own configured intake limits.

`streaming_idle_timeout_ms` (default 30000) also bounds idle delivery of the
three HTTP specs, the service list, single-service detail and capabilities.
The interval starts when the document is ready for HTTP and restarts each
time the transport takes a nonempty chunk. A transfer can take longer overall
while it makes progress. On expiry the Broker drops the unread document and
releases both concurrency slots. An incomplete response ends with a stream
error when the transport next requests data.

Identity resolution precedes caller-specific checks. Consequently, rate rejections do not avoid the
identity lookup itself. Local login retains rate checks before password hashing.

Global and per-principal concurrency safeguards apply to every caller,
including verified browser sessions; they reject with `concurrency_limited`.

`upload_spool_dir` is required and has no default, so `[limits]` is a required
table. A configuration that omits the setting, or the whole table, fails to
parse in `config validate` and at startup with
``missing field `upload_spool_dir` ``. Use a dedicated broker-owned directory on
disk-backed storage, such as `/var/lib/agent-access-broker/spool` in
production. A relative path resolves against the broker's working directory.

The other values above are the built-in defaults. All numeric limits must be
non-zero and `upload_spool_dir` must be non-empty. `upload_spool_max_bytes`
defaults to `max_http_body_bytes * 4`.

`max_download_bytes` caps each raw download. Providers apply it, or a smaller
provider setting, to their upstream reads, and the Broker itself stops any raw
download that would pass it: the response delivers only the bytes within the
limit and then fails with `attachment_size_denied` in the download's terminal
audit record. The CLI and stdio MCP report the truncated download as failed and
leave an existing destination unchanged. See
[raw downloads](design.md#operational-limits).

`upload_spool_dir` participates in runtime state-lock admission even when no
current provider action is uploading at startup. The broker creates or validates
the directory, canonicalizes it, and locks `.agent-access-broker.spool.lock`
inside that directory before serving traffic or admitting a reload candidate.

Cross-section consistency checks tie the provider attachment limits from
[`[providers]`](#providers) back to these broker-edge limits:

- `providers.<svc>.attachments.max_total_bytes` and `max_bytes` must not exceed
  `limits.max_http_body_bytes`, and `max_bytes` must not exceed
  `max_total_bytes`.
- `providers.<svc>.attachments.max_download_bytes` must not exceed
  `limits.max_download_bytes`.
- An HTTP route's `max_response_body_bytes` must not exceed
  `limits.max_upstream_response_bytes`.

## `[audit]`

```toml
[audit]
type = "sqlite"                # required: sqlite | jsonl | postgresql
path = "/var/lib/agent-access-broker/audit/audit.sqlite"   # sqlite and jsonl only
retention_days = 30            # default
queue_capacity = 1024          # default
# terminal_queue_capacity = 100 # default = limits.max_concurrent_requests
durability = "write"           # write | sync_data | sync_all; default

# JSONL only:
# rotate_bytes = 104857600     # 100 MiB; default
```

- Omit `[audit]` to disable auditing. Otherwise select exactly one `type`.
  Unknown fields and options for a different destination are rejected.
  SQLite and JSONL require `path`. Only PostgreSQL accepts `store_id` and
  `[audit.postgresql]`, both required together.
- Managed deployments measure the type, store UUID where applicable, retention,
  capacity and any local rotation and durability policy in their
  [approved settings](#managed-configuration-changes). The file path or
  PostgreSQL connection details are specific to each host. Upgrading to
  deferred delivery requires [stopped approval](postgresql-commands.md#migrate-or-approve-a-stopped-installation).
- Delivery is deferred and best effort. Ordinary operations never wait for
  storage or capacity. Only administrative plaintext reveals of identity
  tokens and resource attributes must confirm an attempt before decryption.
  They share the same one-second limit per request and return 503
  `audit_unavailable` on failure or uncertainty. See
  [audit operations](operator-guide.md#audit-operations).
- `type = "jsonl"` writes one JSON line per record to `path`, rotates it to
  `<path>.<UTC timestamp>Z.<uuid>` at `rotate_bytes`, and deletes rotated files
  older than `retention_days`. Retention deletes only files whose names match
  that rotated-file pattern, never the state lock file or any other file that
  shares the `<path>.` prefix.
- `type = "sqlite"` writes each record to a standalone SQLite database at
  `path`, separate from the managed store. The broker creates the file
  owner-only (`0600`) before SQLite opens it, never follows a symlinked path,
  and keeps the `-wal`/`-shm` sidecars owner-only. `serve` creates the
  database if it is missing and always applies pending audit migrations at
  startup (there is no `auto_migrate` switch); a database with unknown or
  mismatched migrations fails startup, and the broker never resets or deletes
  audit data. Opening checks only the catalog (migration ledger, schema,
  `journal_mode = wal`, `auto_vacuum = incremental`, and the database's
  `database_id`), never a full scan. Records are committed in batches of at
  most 256 records and 16 MiB. The writer rejects a record whose serialized
  JSON plus full-text search text exceeds the batch limit. Retention deletes
  expired rows in bounded slices at most once an hour, between queued audit
  work; optional compaction slices (full-text merge, incremental vacuum,
  `PRAGMA optimize`, and a passive WAL checkpoint) never affect readiness.
  `agent-access-broker --config <file> audit verify` checks the database
  offline (see below).
- `type = "postgresql"` appends events to a separately provisioned
  `broker_audit` schema. Give `store_id` a nonzero UUID matching the schema
  ledger. Use the same identity on every candidate. Do not set `path`,
  `durability` or `rotate_bytes`. Writes use `synchronous_commit = on`.
  Schedule `audit prune` with a separate login to enforce `retention_days`.
  See [PostgreSQL audit history](postgresql-audit.md) for a complete example,
  grants and verification.
- In `[audit.postgresql]`, set `host`, `database` and `user`. The port defaults
  to 5432. The [endpoint rules](postgresql-commands.md#prepare-the-endpoint)
  for `tls`, `ca_file`, `password_file`, `client_cert_file` and `client_key_file`
  apply. Production requires `tls = "verify"`. Audit has its own pools and
  does not accept managed pool or snapshot settings. On the same server,
  the audit and managed users must differ, even across databases.
- With management enabled, PostgreSQL and SQLite support the
  [audit query routes](http-api.md#audit-queries), `agent-access audit`,
  `agent-access admin audit` and the portal's Audit and Activity pages.
  JSONL records are not queryable through the Broker.
- A local `path` may be relative. Its parent directory is created owner-only
  on startup. Each host needs a private path. Earlier local records remain
  with the host that wrote them after takeover.
- `rotate_bytes` is valid only with `type = "jsonl"` and defaults to 100 MiB.
- `rotate_bytes`, `retention_days`, `queue_capacity` and
  `terminal_queue_capacity` must be positive when set.
- `queue_capacity` bounds ordinary writer work. `terminal_queue_capacity`
  protects completion records and defaults to `limits.max_concurrent_requests`.
  It can be set below that value. No request reserves a slot for its lifetime.
  A smaller queue can increase losses when many requests finish at once.
- The writer also protects capacity for privileged events and plaintext
  reveal attempts and limits refusal traffic separately. The process has a
  shared 64 MiB budget for pending record bytes, divided by class, covering
  queued work, in-flight batches and retries. Count and byte limits both
  apply. The writer can drop a record immediately when either limit is hit.
  Monitor [writer health and losses](operator-guide.md#writer-health-and-recovery)
  independently of readiness.
- For SQLite and JSONL, `durability` applies only to written records.
  Any destination can lose pending events on a crash.
- `durability = "write"` performs normal OS writes only: it is page-cache-only
  and is not crash-durable across an OS or host failure. For JSONL, `sync_data`
  calls `fsync`-equivalent data sync after each record and durable rotation
  metadata syncs, and `sync_all` additionally syncs file metadata. For SQLite,
  `write` sets `synchronous = NORMAL` (survives a broker crash; the latest
  records may be lost on power loss), `sync_data` and `sync_all` set
  `synchronous = FULL` (each commit is synced), and `sync_all` also syncs the
  parent directory after creating the database file. The sync modes trade
  throughput for stronger local durability.
- For local files, `serve` and reload lock a sibling `<path>.agent-access.lock`
  file before the audit writer can write records.
- Reload rejects a change of `type` (including adding or removing `[audit]`)
  or `store_id` with `config_admission_failed`. These changes require restart.
  A new local `path` with the same type is opened and validated before activation.
  On a local path change the Broker offers the reload record to both
  stores on a best-effort basis. Queued work stays with its original
  destination. Reload never creates or migrates a SQLite audit database,
  so a new SQLite `path` must name a database that a Broker startup
  already created. Unchanged settings share the process writer.
- Every event carries a stable `auditId` (UUIDv7) and the effective
  `deployment.node_id` as `nodeId`. Storage retries keep the same ID.

`agent-access-broker --config <file> audit verify` runs offline against a
`type = "sqlite"` audit database. It takes the audit state lock (so the broker
must be stopped), checks the catalog as startup does without migrating, runs
`PRAGMA integrity_check` and the full-text index integrity check, prints each
result, and exits `1` if any check finds a problem. With `type = "jsonl"` or
audit disabled it exits `2` (usage error). An invalid config exits `3`.
With PostgreSQL, `audit verify` checks the schema, role and identity online.
See [audit administration](postgresql-audit.md#initialize-and-check-access)
for `audit init`, `audit migrate`, `audit verify` and `audit prune`.

## CLI client config and `config validate`

The `agent-access` CLI reads a separate `CliConfig` file (sample:
`agent-access.sample.toml`), with `deny_unknown_fields`:

```toml
[service]
url = "http://127.0.0.1:8787"   # default
request_timeout_ms = 30000     # default; positive milliseconds

[service.tls]
verify_certificates = true      # default
additional_ca_cert_files = []   # optional PEM CA/self-signed broker cert files

[identity]
# token_env = "AGENT_ACCESS_TOKEN"
# token_file = "~/.config/agent-access/token"
header = "X-Agent-Access-Identity-Token"   # default
scheme = "raw"                             # default; raw | Bearer
disabled = false                           # default

[defaults]
# preferred_output_content_format = "markdown" # optional; markdown | text | adf | storage

[mcp]
output_schemas = "off"       # on | off; local stdio only
include_text_copy = true      # local stdio only
```

For local stdio, `mcp serve --output-schemas on|off` and
`--include-text-copy=true|false` override the corresponding client `[mcp]`
values. Both selections are resolved at startup and remain fixed until the
process restarts, including during config or token rotation. Broker `[mcp]`
defaults do not affect stdio; no defaults lookup is performed. These settings
have no environment overrides. Ordinary CLI commands ignore them.

Older binaries reject these new keys. When rolling back, remove them from the
respective configuration before starting the older Broker or CLI.

Provider invocation requires authenticated runtime catalog access. Configure a
token source or authenticated ingress; anonymous direct HTTP permission does not
enable CLI or local stdio provider calls. See the [CLI reference](cli.md).

`validate_cli_config` enforces:

- `service.url` must use the `http`, `https`, or `unix` scheme. A non-local
  `http` URL is rejected unless `identity.disabled` is `true`.
- `service.request_timeout_ms` must be positive and representable as a deadline.
  It bounds the total JSON/upload request and the download send/header phase,
  for CLI and local stdio MCP. Download response-body idle timeout remains
  30 seconds. There is no flag or environment override and no automatic timeout
  negotiation; allow rate waiting plus useful execution within client/proxy limits.
- `service.tls.verify_certificates` defaults to `true`. With verification
  enabled, the CLI keeps rustls certificate-chain and hostname verification and
  adds any parsed `service.tls.additional_ca_cert_files` certificates to the
  default trust store.
- `service.tls.additional_ca_cert_files` entries are trimmed and must be
  non-empty in both verification modes. Entries support `~` and `~/...`
  current-user home expansion; `~user/...` is literal. Relative paths resolve
  relative to the current working directory. Missing files are ignored, but
  existing directories, unreadable files, empty files, files with no valid
  certificate, malformed certificates, non-`CERTIFICATE` PEM blocks, or
  non-whitespace text outside PEM blocks are validation errors when
  `verify_certificates = true`.
- `service.tls.verify_certificates = false` disables certificate-chain and
  hostname verification for broker HTTPS requests. In that mode certificate
  file paths are not expanded, checked for existence, read, or parsed, but empty
  entries are still rejected.
- `identity.header` must be a valid header name.
- `identity.header` must not equal reserved `X-Agent-Access-Context`.
- `identity.scheme` must be `raw` or `Bearer`.
- `identity.token_env`, if set, must be a valid environment variable name.
- `identity.token_file`, if set, must be non-empty. `agent-access config
  validate` does not expand `~` or require the referenced file to exist.
- `defaults.preferred_output_content_format`, when present, must be `markdown`,
  `text`, `adf`, or `storage`. It is a soft preference for declared output bodies.

The environment equivalent is `AGENT_ACCESS_PREFERRED_OUTPUT_CONTENT_FORMAT`.
An explicitly present config value takes precedence over environment. Omission
preserves the service preference and built-in Markdown fallback. A stdio process
`--preferred-output-content-format` overrides the client preference; typed/generic
`--output-content-format` is a strict exact selection. JSON send carries its own
exact selector and optional preference; an explicit request preference takes
precedence over the client's ambient value. The Broker resolves preferences
against the admitted action, including native fallback for unsupported values.

Invalid output settings fail locally before dispatch. Retired format settings
are rejected by every operational CLI command at startup with exit 3 on stderr,
before network/protocol output; help/version remain config-independent. Stdio
validates at startup and
reloads configuration per call; a later invalid setting produces a tool error
without ending the process. See the [upgrade note](operator-guide.md#output-content-contract-upgrade)
for replacing earlier presentation settings.

`agent-access config validate` runs `validate_cli_config_file` locally with no
broker call, using the same core config and closed-format contract as command
execution. On success it prints `cli config valid: <path>` and exits `0`; on a
validation or load error it prints the errors and exits `3`. It also parses any
existing `service.tls.additional_ca_cert_files` entries when certificate
verification is enabled; missing files are intentionally ignored so a shared CLI
config can list host-specific trust-anchor locations.

The CLI config has no execution-context header setting, and invoke/send/typed
commands have no flag that sets it. Trusted ingress, not a caller or CLI token
file, supplies `X-Agent-Access-Context`.

When `identity.token_file` is configured, `agent-access auth token set`,
`status`, and `clear` provide local management for that file. `set` prompts for
the token, or accepts `--token-stdin`, and writes the trimmed token plus a
newline. `clear` truncates the file instead of deleting it. Existing token files
are truncated in place so owner, mode, ACLs, and inode are preserved; newly
created files use owner-only permissions on Unix.

Normal token resolution treats a missing or empty configured
`identity.token_file` as absent and falls through to lower-priority sources. An
unreadable configured file remains a CLI input/config error. Explicit token
sources such as `--token-file`, `--token-env`, and `AGENT_ACCESS_TOKEN_FILE` are
strict and fail when missing, unreadable, or empty.

The global CLI `--token-file` and `--token-env` flags are broker identity token
sources only. They do not provide upstream credential secret fields for
`credentials put` or `admin credentials put`; those commands use generic
schema-field sources such as `--field-file token=PATH`,
`--field-env token=ENV_VAR`, or `--field-stdin token`.

Broker-call commands resolve the effective CLI config and identity token once
per process invocation and reuse those settings for every request the command
performs. Multi-request commands such as `credentials put --verify` therefore
do not reread `--config` between schema fetch, put, and verify requests.

The local `agent-access auth git-credential get` command uses the same effective
token resolver and precedence as broker-call commands. It therefore preserves
identity-disabled behavior, token normalization, config discovery, and existing
token-source handling instead of maintaining a separate Git credential. The
helper rejects the otherwise highest-precedence `--token-value` source so token
material is not supplied in process arguments; `--token-file`, `--token-env`,
config, and environment sources retain their normal order. Configure Git to
invoke it only for a URL-specific brokered Git host; the helper itself is
intentionally host-agnostic. Its `store` and `erase` operations never write or
clear the configured Agent Access token.

For CLI identity token-file sources only, a leading `~` or `~/` expands to the
current user's home directory before the file is read or written. This applies
to config `identity.token_file`, global `--token-file`, and
`AGENT_ACCESS_TOKEN_FILE`; `~user` and unrelated file arguments are not
expanded.

`agent-access-broker config validate` is an offline configuration check. It
does not contact PostgreSQL or acquire local audit or upload-spool locks.
Use `store verify` for the database checks. Startup and reload admission
perform the local lock checks.

Both sample configs (`agent-access-broker.sample.toml` and
`agent-access.sample.toml`) pass the in-crate `sample_configs_validate` test.

For the full client flag/env/config precedence and exit codes, see
`docs/cli.md`.

## GitLab bot provisioning limits

`[providers.gitlab.provisioning]` accepts `enabled` (default false),
`max_access_level` (default 30), `max_token_lifetime_days` (default 30, range
1–365), and `allowed_token_scopes` (default api/read_api/read_repository).
These operator-owned caps apply alongside repository grants and upstream
permissions. See [GitLab bot provisioning](gitlab-bot-provisioning.md) for allowed
values, exact actions, and the issued-credential boundary.

### Trusted managed identity

Configuring `managed_store` requires `credential_encryption`, even under TOML
identity authority. Every human has an identity-access gate and one
identity-token record; new humans also receive encrypted UUID v4 identity-token
inventory in that record during manual, bootstrap and OIDC creation when
encryption is configured. Service accounts receive neither. Login never recreates
removed inventory. Username access is independent of whether inventory exists.
Per-path Enabled (called Broker tools for the identity token) and Read-only
settings are managed-store data, not configuration; see [access path controls](managed-identity.md#access-path-controls).

```toml
[identity.trusted_callers.managed_client]
credential_ref = "file:/run/secrets/managed-client-attestation"
credential_transport = "authorization_user"
username_namespace = "managed_workspace"
context_mode = "fixed"
execution_context = "workstation"

[identity.trusted_callers.identity_ingress]
credential_ref = "file:/run/secrets/ingress-attestation"
credential_transport = "caller_authorization"
username_namespace = "managed_workspace"
context_mode = "asserted"
allowed_execution_contexts = ["external", "workstation"]
allow_forwarded_identity = true
```

`credential_transport` accepts exactly `caller_authorization` (default) or
`authorization_user`. `username_namespace` is optional for dedicated-carrier
callers and required for direct callers. Its presence enables username assertions,
requires managed identity/storage and uses the safe configuration identifier
grammar. A direct caller must use fixed context and cannot enable fingerprint
forwarding. `allow_forwarded_identity` retains its fingerprint-only meaning.
A dedicated caller can permit both representations; a request cannot combine them.

`allow_access_key_resolution = true` lets a `caller_authorization` caller use
[`POST /v1/access-keys/resolve`](http-api.md#access-key-resolution). It defaults
to false, requires managed identity, `[managed_store]` and `[broker_tokens]`,
is refused on an `authorization_user` caller, and gives the caller no way to
assert an identity. See [access key resolution](trusted-callers.md#access-key-resolution).

`allow_identity_token_resolution = true` enables the identity-token fingerprint
form of that same route. It defaults to false, accepts only the
`caller_authorization` transport and requires managed identity authority,
`[managed_store]` and `[credential_encryption]`, not `[broker_tokens]`; without
it, the identity mode must still meet the
[conditional requirements](#conditional-requirements).
The two capabilities are independent; each permits only its own request form.

Caller credentials must be unique. No caller credential starts with `aab_ak_`.
Direct caller credentials cannot match static
principal credentials or start with `aab_`. Username-capable secrets must contain
16–8192 visible ASCII bytes excluding commas and whitespace. Secret files hold
only the raw credential; the attester adds `Bearer `. Secrets are loaded on
startup/reload. Changing loaded caller security settings or secret contents
invalidates attested MCP sessions. An unchanged reload preserves them.

Direct username requests send `Authorization` plus `X-Agent-Access-User` on
`/mcp` or `/mcp/{service}` only. Relayed requests use
`X-Agent-Access-Caller-Authorization` plus that user header. Exact names are
1–128 ASCII bytes from `[A-Za-z0-9._@+-]`; the caller's namespace and an explicit
managed binding select the human. No query parameter, alternate header, cookie,
principal-ID inference or account provisioning supplies identity. The user header
is reserved from `identity.sources.*.header` and `browser_auth.csrf_header` and
rejected on other routes, including REST and Git.

Fingerprint requests send `X-AW-Identity-Token-SHA256: sha256:<64 lowercase hex>`
with the dedicated caller credential. Without a user assertion, an explicit
ordinary token keeps precedence, including denial for an invalid token. Every
supplied caller credential is validated in its configured transport even beside
ordinary authentication. Direct-only secrets cannot be used in the dedicated
carrier to acquire context authority. No caller credential alone authenticates
a human. See [Trusted callers](trusted-callers.md) for parsing and failure rules.

Fixed callers omit `X-Agent-Access-Context`; asserted callers provide one approved
context on governed requests and cannot inherit the direct default. Ordinary
clients without trusted assertions use `execution_context.default_context`, or
fail if none is configured. An absent execution-context section retains built-in
`default`. Attesters must control their assertions and credentials and use verified
HTTPS or an equivalent trusted local channel.

Git gateways opt into token-free fingerprint identity with
`allow_forwarded_identity = true`. All gateways validate protected assertions
regardless of that opt-in, and invalid explicit Basic credentials never fall back.
Username identity is not supported on Git. See [Managed identity](managed-identity.md)
for binding administration, shared pause, inventory and rotation.

Inventory mutations and administrator user creation serialize with configuration
reload. A request admitted under a retired configuration is rejected before it
can encrypt inventory using the old key ring, and the reload fence remains held
until its database write finishes even if the HTTP caller disconnects. OIDC JIT
performs this generation check after the external exchange. Initial-administrator
bootstrap into an empty store is startup-only; a reload that would bootstrap a
new administrator is rejected without provisioning one.

## Applications

`[applications.<id>]` registers a client application that obtains short-lived
Broker tokens for a person who approves it in the portal. Confidential clients
can also obtain access keys. The registration ID is at most 64 safe identifier
characters and excludes `:` and the `aab_` prefix. The client uses this ID
unless its registration sets `client_id_url`. See [application access](applications.md).

```toml
[applications.example-runner]
display_name = "Example Runner"
client_secret_ref = "file:/run/secrets/example-runner-client-secret"
redirect_uris = ["https://runner.example.test/auth/broker/callback"]
connect = "read_write"
allowed_execution_contexts = ["internal"]
# access_key_types = ["inference"] # IDs configured under access_key_types
access_token_ttl = "8h"
refresh_idle_ttl = "90d"

[applications.example-editor]
display_name = "Example Editor"
client_type = "public"
client_id_url = "https://editor.example.test/oauth/client.json"
connect = "read_only"
allowed_execution_contexts = ["internal"]
access_token_ttl = "8h"
```

| Key | Required | Meaning |
| --- | --- | --- |
| `display_name` | yes | The name people see on the approval page: 1 to 128 bytes, no control characters or surrounding whitespace. |
| `client_type` | no | `confidential` (default) or `public` for an installed application. |
| `client_id_url` | no | Optional HTTPS client address for a public registration. If set, the client sends this address as its client ID. Omit for confidential clients. |
| `client_secret_ref` | confidential only | An `env:` or `file:` reference to the client secret. Omit for public clients. |
| `redirect_uris` | confidential only | Omit for a public client to allow any local return address. If provided, list 1 to 16 distinct addresses of at most 2,048 bytes without fragments or credentials. Confidential clients match exact HTTPS or loopback HTTP addresses. Public clients match HTTPS addresses exactly and local HTTP addresses by host, path and query, regardless of port. |
| `connect` | yes | `none`, `read_only` or `read_write`: what everyone who connects receives. |
| `allowed_execution_contexts` | yes | The context caveat of minted Broker tokens and current forwarded Broker access: one or more distinct values from the configured [execution contexts](#execution_context). It must contain every context in which the application or its agents use Broker access. |
| `allowed_services` | no | When set, the service caveat of minted Broker tokens and current forwarded Broker access: one or more distinct service names. A name no service has grants nothing. |
| `access_key_types` | no | Zero to 16 distinct configured access key type IDs for a confidential registration. Absent or empty means no key minting. Omit for public clients. |
| `access_token_ttl` | no | Lifetime of each minted Broker token and upper bound for application key expiry; default `8h`, at most `broker_tokens.max_self_issued_agent_invoke_ttl`. Eligible key types' finite maxima may shorten a key's expiry. |
| `refresh_idle_ttl` | no | Idle lifetime of a grant's refresh token, measured from grant creation or last successful renewal. Default `90d`, at most `3650d`. A lapsed installed grant counts toward the access's grant limit while any of its Broker tokens remain live. |
| `mcp` | no | [MCP presentation defaults](#application-mcp-defaults) for HTTP MCP with Broker tokens issued through this application. |

Applications require managed identity authority, `[managed_store]`,
`[broker_tokens]` with a `broker_tokens` identity source,
`browser_auth.enabled = true` with `browser_auth.public_origin` (the issuer of
the authorization server), and `management.enabled = true`.
For discovery from an MCP address, also enable
[MCP sign-in](#mcp) with a Bearer `broker_tokens` source and a public
registration or enabled unlisted applications.

A client address is at most 512 bytes and must be an HTTPS URL with a DNS
host without a trailing dot, a path besides `/`, and no credentials or
fragment. It must be written exactly as the URL parser serializes it. Use lowercase host
characters and omit the default port. The address must differ from every
other registration's client address and have a different origin from
`browser_auth.public_origin` and `[mcp].public_url`. The Broker uses the
configured address as a client identifier.

A local return address for an installed application uses `http` on
`127.0.0.1`, `[::1]` or `localhost`, with any port, path and query. It can be
at most 2,048 bytes and cannot contain credentials or a fragment. Set a list
to constrain those returns or to allow an HTTPS address. An explicit empty
`redirect_uris` list is invalid.

A confidential client's secret holds 16 to 1,024 visible ASCII bytes.
It cannot start with `aab_` and must differ from every other client secret
and trusted caller credential. The secret file holds only the raw secret.
The client sends it with HTTP Basic authentication. A rejected candidate
reload preserves the previous registrations. Changes to `client_type` or
`client_id_url` affect credentials and sign-ins in progress.
See [registration changes](applications.md#registering-an-application).

Application key issuance ignores each type's `self_service` switch and does
not select a `lifetime_options` value. Types used only by applications still
require `lifetime_options` and `default_lifetime`, and normally set
`self_service = false`. Set their maximum at least as long as the
registration's `access_token_ttl` when that registration should set the key's
lifetime. An administrator can change registered types without a new approval;
resolution intersects the current list with the person's current eligibility.

### Unlisted applications

```toml
[unlisted_applications]
enabled = false
connect = "read_only"
allowed_execution_contexts = ["internal"]
# allowed_services = ["example-service"]
access_token_ttl = "8h"
refresh_idle_ttl = "30d"
```

`enabled` defaults to `false`. With `enabled = true`, the table requires
the application prerequisites above and both `connect` and
`allowed_execution_contexts`. Choose `read_only` or `read_write` for
`connect`. Disable the table with `enabled = false`. The contexts,
optional services and lifetimes have the same meaning, defaults and
validation as on a registered application. An enabled table works with an
empty `[applications]` map. An absent table and a disabled table both
turn off unlisted sign-in. The Broker validates supplied values and rejects
unknown keys whenever the table is present, at startup and candidate reload.

This table sets the shared limits for **Unlisted applications**. It accepts
otherwise unclaimed [client IDs](applications.md#unlisted-applications) and
allows local return addresses only. Entries under `[applications]` keep
precedence, including a registration set to `connect = "none"`. While off,
unlisted sign-ins keep their last-use times and have no idle deadline.
Re-enabling applies the configured `refresh_idle_ttl` to those times.

### Application MCP defaults

```toml
[applications.example-editor.mcp]
output_schemas = "on"
include_text_copy = false
preferred_output_content_format = "markdown"
```

These optional keys are accepted on confidential and public registrations
and under `[unlisted_applications.mcp]`. `output_schemas` is `on` or `off`.
`include_text_copy` is a boolean. `preferred_output_content_format` is
`markdown`, `text`, `adf` or `storage`. A successful reload changes the
defaults used on the next request.

For each HTTP MCP request and each setting, a literal endpoint query value
wins, then the issuing application's `.mcp` value, then the normal defaults.
Those are `[mcp].output_schemas` and `[mcp].include_text_copy` for their
respective settings. With no connection content preference, the service
preference and then Markdown apply. Application-issued Broker tokens use
their application settings when a trusted caller relays them too. Separately
issued tokens, forwarded identities such as usernames, identity tokens or
application keys, and local stdio skip the application setting. See
[MCP presentation defaults](mcp.md#application-presentation-defaults).

## Access key types

An access key is a bearer token for a resolving service rather than for the Broker: it
says who its holder is and what the administrator allows it to be used for
there, and no Broker route accepts one as a credential.
`[access_key_types.<id>]` defines what such a key may carry. The table name is
the access key type ID, in the execution-context grammar `[a-z][a-z0-9_-]{0,63}`.

Access key types require managed identity authority
(`identity.authority = "managed"`), `[managed_store]` and `[broker_tokens]`:
access keys exist only for managed accounts. A configuration that defines
an access key type under TOML identity authority, or without either table, is
refused when it is loaded, with a message that names the requirement.

The Broker validates this configuration, stores access keys in the
[managed store](database.md#access-keys-and-usernames) and applies the
rules below whenever it evaluates one. A trusted caller with
`allow_access_key_resolution` asks whose key a value is through
[`POST /v1/access-keys/resolve`](http-api.md#access-key-resolution). A person
creates their own access keys from their browser session, and an
administrator issues them for service accounts, through the
[management routes](http-api.md#usernames-and-access-keys) and the
`admin access-keys` commands. Registered applications also mint keys through
their refresh grants; see [application key minting](applications.md#access-key-minting).

```toml
[access_key_types.inference]
display_name = "Model inference"
description = "Point your tool at https://gateway.example.com/v1."
lifetime_options = ["1d", "7d", "30d", "never"]
default_lifetime = "7d"
self_service = true
```

| Key | Required | Meaning |
| --- | --- | --- |
| `display_name` | yes | The name people see: 1 to 128 bytes, no control characters or surrounding whitespace. |
| `description` | no | Plain text people see when they create a key of this type, such as where to point their tool: 1 to 1024 bytes, no control characters or surrounding whitespace. It is shown in the types listing and a person's options, never in a resolution answer. |
| `lifetime_options` | yes | One to 16 lifetime strings, in display order. Each is a positive duration using `s`, `m`, `h` or `d`, at most `3650d`, or `"never"`. Entries must be distinct by effective duration. |
| `default_lifetime` | yes | The lifetime the portal uses for this type's initial selection, or when a manual selection is no longer offered; it must match an option by effective duration, or be `"never"` when that option is listed. The server never supplies it for an omitted issuance lifetime. |
| `self_service` | no | Whether a signed-in person who may hold this type may create keys of it for themselves; default `false`. Administrator and registered-application issuance do not require it. |

An access key type names no execution contexts. Where a key of a type may
be used is decided by the service that resolves it, by its own rules; the
Broker says only who may hold the type and for how long a key carries it.
Agent tokens' execution contexts are a separate setting.

The configuration defines the types. Who may hold each type is not
configuration: an administrator sets it on accounts and groups as their
[access key types](roles.md#access-key-types), and a configured
access key type is on for nobody until an administrator allows it.

A portal or administrator mint names its access key types and a required `lifetime`.
Duration strings use the `[broker_tokens]` TTL syntax (`s`, `m`, `h`, `d`).
The lifetime must match an option of every chosen type by effective duration;
`"24h"` therefore matches `"1d"`, and `"never"` matches only `"never"`.
The key's expiry is its mint time plus that duration, or no expiry for `"never"`.
Its expiry is immutable.

A type's current maximum is unlimited when its `lifetime_options` include
`"never"`; otherwise it is the longest option. What each name allows is read
from the current configuration and the current access key type settings every
time the key is evaluated:

- an access key type is returned only when its subject's access key type
  setting allows it and either its maximum is unlimited or the key is
  younger than that maximum;
- an access key type removed from the configuration is no longer returned, and a
  key with no returnable access key type is not active;
- the type's `validUntil` is the earlier of the key's expiry and its mint time
  plus the type's current maximum; it is null only when both are unlimited.

Removing `"never"` or the longest option can therefore shorten a type's use by
existing keys from their original mint time at the next reload, without
revoking them. Removing a type has the same effect and is possible only once
no account or group setting names it (below). Withdrawing an account's access
takes effect at once; adding options never extends a key's own expiry.
Turning `self_service` off stops people creating new keys of that type and
leaves existing ones as they are; an
administrator or registered application can still issue the type for an eligible person.

Startup and reload refuse a configuration that no longer defines an
access key type a saved access key type setting names, and say which type
and which settings. Existing keys, including ones without expiry, do not
prevent its removal. See
[access key type retirement](operator-guide.md#access-key-type-retirement). An
access key type added later is never added to a saved setting.

A resolution answer is at most 64 KiB, and a key carries at most 16 access
key types. The largest answer these limits allow, 16 types with 64-byte IDs
for a subject with a 256-byte name and 256 groups with 128-byte IDs, is
36,126 bytes including a 64-byte application ID, so no configuration is refused
for the size of its answers.

## Usernames

A person is known at a resolving service by a username stored on their Broker
account; a service account is known by its principal ID. `[usernames]` holds
the operator's settings for people's names. Every key is optional and
defaults to an empty list. A non-empty list requires managed identity authority
and `[managed_store]`; under TOML identity authority it is refused when the
configuration is loaded. Usernames do not require `[broker_tokens]`.

```toml
[usernames]
email_domains = ["example.com"]
reserved_names = ["root", "admin"]
existing_usernames = ["alice", "bob"]
```

| Key | Meaning |
| --- | --- |
| `email_domains` | Distinct lower-case domain names. A person in `from_email` mode whose profile email is in one of them is named by the email's local part. Subdomains are not included. |
| `reserved_names` | Distinct lower-case usernames never given to a person, by derivation or by an administrator, and never usable by a service account. |
| `existing_usernames` | Distinct lower-case usernames that services already use for people. A person's account that holds one cannot use it until an administrator confirms that the account is that person. A service account can never use one. A name cannot be in both lists. |

Both username lists require lower-case spelling because email-derived names are
lower-cased. Manual names and service-account IDs remain case-sensitive: `Alice`
and `alice` are distinct subjects. List entries are compared exactly.

A username is 1 to 256 bytes of letters, digits and `._@+-`, compared exactly
and case-sensitively. `anonymous` and any value starting with the Broker secret
prefix `aab_` are never usernames, whether set by hand, derived from an email
address, or used as a service-account ID.

Each person's name is decided in one of two modes, which an administrator
sets on the account. In `from_email`, the default, the name is the local
part of the profile email, lower-cased, when the email is one address with
exactly one `@`, its lower-cased domain is listed, the result is a username,
and the name is neither reserved nor held by another principal. In `manual`
an administrator sets the name, and it stays until an administrator changes
it.

The Broker stores each assignment. Account creation, sign-in, linking,
profile refresh, startup, reload and switching to `from_email` can fill a
missing name. Each preserves an existing name and its allocation. Removing
a domain prevents new assignments for the domain. The first holder keeps
a name. A later account with the same candidate shows a conflict. To
rename or release a name use an explicit manual assignment. See the
[administrator guide](administrator-guide.md#how-people-get-their-usernames).

Both lists also apply to service accounts, whose username is their
principal ID: a service account cannot be created, and a principal cannot
become one, under an ID on either list, and a service account that already
has such an ID holds a name it cannot use. No confirmation changes that,
because a listed existing username identifies a person.

The lists are applied from the current configuration. A name that a later
configuration reserves, or lists as an existing username without a
confirmation on record, stops being usable at the next reload and becomes
usable again when the entry is removed.

## Delegated upstream OAuth

The `[oauth.registrations]` configuration is documented in [oauth.md](oauth.md).
A [credential connection](#credential-connections) binds services to a
registration and permission profile with its `oauth` key. Registrations require
managed storage/encryption and browser management. A registration's `adapter` must name an OAuth dialect the
binary selects: `google` for Gmail, [`gitlab`](oauth.md#gitlab) for GitLab
REST and Git, [`atlassian`](oauth.md#atlassian) for Jira and Confluence
through the Atlassian gateway, `mcp_oauth` for approved imported MCP services,
or the development-only `stub`. The Broker core defines no dialect of
its own. This is separate from Microsoft OIDC browser login.
A registration may set `login_binding = { provider = "microsoft",
upstream_identity_provider = "<name>", upstream_tenant_id = "<tenant>" }` to
install only upstream accounts linked to the owner's Broker Microsoft sign-in.
It requires `browser_auth.oidc.microsoft.enabled`, a canonical lowercase
`upstream_tenant_id` equal to `browser_auth.oidc.microsoft.tenant_id`, a dialect
that reports linked identities (today only `gitlab`), and accepts no other keys.
It is off when omitted; adding, changing or removing it makes every owner of
the registration reconnect. See [GitLab login binding](oauth.md#gitlab-login-binding).
Each approved OAuth destination origin (issuer, metadata, token, identity or
target endpoint) follows the global egress proxy resolution independently. Only
literal IPv4/IPv6 loopback addresses connect directly, and a loopback issuer
never changes another destination's route. Plain HTTP requires
`allow_insecure_loopback = true` and a literal loopback address; `http://localhost`
is rejected, and `https://localhost` follows the global resolution.

## Gmail OAuth

`[providers.gmail]` has no settings and requires `credentials.per_user.gmail` to
name a [credential connection](#credential-connections) that sets only `oauth`,
and no service credential. The `google` dialect fixes Google endpoints and accepts `openid` plus
`gmail.modify`, target `me`, audience `https://gmail.googleapis.com/`, form encoding,
`client_secret_post`, and `preserve_old` rotation. See the complete
[Gmail configuration fragment](providers-gmail.md#setup).

## Imported services operator controls

`[imports]` controls database-managed integrations independently of built-in
`[providers]` configuration. It is disabled by default. Enabling requires managed
identity and policy authority, a managed store, credential encryption, and enabled
management. It never contacts upstream during startup or reload.

```toml
[imports]
enabled = false
allowed_kinds = ["mcp_http"]
allowed_endpoints = ["https://tools.internal.example/mcp"]
disabled_services = []
```

`allowed_kinds` names adapters: `mcp_http`, `openapi_http`, `openapi_gateway` and
`command` in this binary. A syntactically valid allowed kind missing from the
assembly produces a startup warning; its retained imports remain unavailable. An adapter that declares itself a development fixture is accepted only
with non-production `deployment.enable_fake_service`; the shipped adapters are not
development fixtures.

The endpoint allowlist uses the same origin/path matching rules as upstream host
allowlists; prefer exact URLs. HTTPS is required except loopback HTTP outside
production. `allowed_endpoints` gates HTTP(S) endpoints only. Command imports
use `command:<name>` endpoints, approved by `[command_imports.<name>]` instead,
so an operator who allows only `command` may leave `allowed_endpoints` empty. Administrators manage import definitions; auditors can inspect definitions and
saved previews without running discovery or changing state. Disabling imports
or naming a service in `disabled_services` prevents discovery and execution while
retaining definitions, grants, credentials and delegated manager assignments.
Credential deletion and disabling/retirement remain available.

Imported integrations grant whole actions without resource scopes.
Service and per-user credential ownership use existing grant selection rules.
Imported credential bindings come from the effective runtime catalog, separately
from the TOML credential definitions; an import with a personal binding
publishes its own [credential connection](#credential-connections) under its
service ID. See the [import workflow and supported limits](imported-services.md).

### Imported gateway bindings

An OpenAPI HTTP gateway uses a reserved identity from
`[imports.gateway_bindings.<service>]`. The binding fixes its service ID, API
endpoint, ingress hosts and common transport limits. The portal selects an
unused binding; it does not create an independent gateway or choose another
upstream endpoint. The API endpoint must also match `imports.allowed_endpoints`.
A URL source needs its document destination independently allowed; uploads need
no document URL.

Configuring any binding requires managed identity and policy authority, a managed
store, credential encryption, and `management.enabled = true`, even when
`imports.enabled = false`. The endpoint must use HTTPS in production. Its path
must not contain repeated slashes or `.`/`..` components; at most one trailing
slash is allowed.

```toml
[imports]
enabled = true
allowed_kinds = ["openapi_gateway"]
allowed_endpoints = [
  "https://inventory.example/api",
  "https://inventory.example/openapi.json",
]

[imports.gateway_bindings.inventory]
endpoint = "https://inventory.example/api"
broker_hosts = ["inventory.gateway.example"]
auth_modes = ["bearer_broker_token", "basic_broker_token"]
basic_broker_token_username = "agent-access"
allow_forwarded_identity = false
redirect_policy = "none"
# Optional per-gateway caps, no larger than the matching host limit:
# request_body_max_bytes = 1048576
# response_body_max_bytes = 8388608
# streaming_idle_timeout_ms = 30000
correlation_headers = true
```

The binding also accepts an optional `egress_proxy` using the common proxy
configuration. Authentication modes govern Broker ingress, independently of the
upstream authentication selected during import. `basic_broker_token_username`
defaults to `"agent-access"` and must be nonempty printable ASCII without a colon
or whitespace. `allow_forwarded_identity` defaults to `false`; trusted ingress
requires `true` and the existing trusted-caller admission contract. Anonymous
upstream access never permits anonymous Broker ingress. `redirect_policy`
defaults to `"none"`, its only accepted value. `correlation_headers` defaults to
`true`. Byte limits must be positive and cannot
exceed `limits.max_http_body_bytes` or `limits.max_upstream_response_bytes`;
`streaming_idle_timeout_ms`, when set, must be positive.

Hosts must be lowercase DNS names without ports, wildcards or trailing dots, and
are reserved jointly with static gateways.
A binding reserves its hosts while its import is absent, drafted, disabled,
retired or unavailable. Its ID cannot be `broker`, a selected native provider
kind, a configured service/static gateway, a TOML credential identity, a
credential connection, or a retained non-gateway import. A retained gateway
must keep its binding ID and exact endpoint; retargeting requires a new service
identity and independent acceptance/grants. Removing the binding keeps the
import but makes it unavailable. Host aliases and transport settings on the
same binding may change through a successful configuration reload, which
publishes the host index atomically and cancels queued work. A failed reload
preserves the active generation.

The administrative import list returns safe `gatewayBindings` choices with
service, endpoint, hosts, ingress modes and creation availability. Proxy
credentials and references are omitted. See [HTTP gateway setup](http-gateway-setup.md)
for import review, source coverage and native-client setup.

### Command imports

`[command_imports.<name>]` approves one local executable for the `command`
import kind. An import names it by its endpoint, `command:<name>`; the path is
not import identity, and administrators never supply one. The entry is usable
only when imports are enabled with `command` in `imports.allowed_kinds`.

```toml
[imports]
enabled = true
allowed_kinds = ["command"]          # add "mcp_http" etc. if used

[command_imports.ticketing]
path = "/opt/agent-commands/ticketing/bin/ticketing-command"
timeout = "30s"                      # default 30s, max 10m
max_output_bytes = 1048576           # default 1 MiB
max_download_bytes = 8388608         # optional; no default; enables 8 MiB files
max_concurrent = 4                   # default 4
working_dir = "/var/lib/agent-commands/ticketing"   # optional, default "/"
network = "inherit"                  # default; or "none"
log_stderr = false                   # default

[command_imports.ticketing.env]
PATH = "/usr/local/bin:/usr/bin:/bin"
LANG = "C.UTF-8"
```

| Key | Rule |
| --- | --- |
| `<name>` | `^[a-z][a-z0-9_-]{0,62}$` |
| `path` | Absolute executable path. Managed build admission requires an executable regular file |
| `timeout` | `s`, `m` or `h` syntax, 1 second to 10 minutes; covers the concurrency wait, process execution and download validation/decode/hash. `describe` runs within the lesser of this and the 60-second discovery deadline |
| `max_output_bytes` | 1 to `limits.max_upstream_response_bytes` for JSON actions and `verify`; `describe` uses the 16 MiB manifest limit |
| `max_download_bytes` | Optional positive decoded file cap D, with no default. When present, D must not exceed `limits.max_download_bytes`, and derived stdout cap `4 * ceil(D / 3) + 16384` must not exceed `limits.max_upstream_response_bytes`; checked arithmetic and platform conversions must fit. Omission disables download capability |
| `max_concurrent` | 1 to `limits.max_concurrent_requests`; concurrent processes plus download response workers, shared by every import and `describe`, `invoke` and `verify` run across reloads. A lower limit holds new runs until usage falls below it; validated file delivery uses request capacity instead |
| `working_dir` | Absolute path |
| `network` | `inherit` passes the Broker's egress proxy route, its `NO_PROXY` entries, and the `[network.outbound_tls]` trust mode with the configured `ca_certificate` path, never certificates; `none` passes nothing. Neither restricts what the command can reach |
| `log_stderr` | Opt-in for including up to 4 KiB of escaped stderr in failure logs. The Broker cannot redact secrets a command prints, so validation warns while it is on |
| `env` | The process environment besides network variables, up to 64 entries. Keys match `^[A-Za-z_][A-Za-z0-9_]*$`. Values have no NUL and at most 4 KiB. Managed deployments compare these literal values across hosts. Never put secrets here |

The sample download setting requires a global upstream response cap of at least
11,201,196 bytes. Limits are rejected rather than clamped or raised. With no
download setting, existing JSON-only configurations need no larger ceiling.
An enabled accepted download without its operator cap makes the import
unavailable on load/reload. Restore the cap or disable/quarantine the action.
See [download bounds](command-imports.md#download-bounds) for metadata caps and
aggregate worker/delivery memory sizing.

Every process starts with an empty environment plus `env`. With `network =
"inherit"`, `env` must not set `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`,
`http_proxy`, `NO_PROXY`, `no_proxy`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` or
`NODE_EXTRA_CA_CERTS`, which the Broker sets from its egress settings (the
trust variables to the configured `ca_certificate` path, for the trust modes
that use it). Use `network = "none"` to supply your own. Keep `env` free of
secrets because these values participate in the shared settings digest.
Validation, startup and reload never run a command. A missing executable
produces a configuration warning and blocks managed build admission.
Adding, removing or renaming an entry needs a
[stopped approval](#managed-configuration-changes). Removing an entry
makes its imports unavailable but keeps their records, grants and credentials.
Ordinary changes to existing command settings can use a configuration
reload. Already started processes retain their settings. Queued calls for
a changed entry fail with `service_action_denied` before creating a process.

Each run starts `<path> describe`, `invoke` or `verify` in its own process
group with stdin, stdout and stderr piped; request data travels only on stdin.
Stdout over its limit, or pipes a descendant keeps open more than one second
after the command exits, fail the call; the first 4 KiB of stderr are kept and
the rest discarded. At the command deadline, on shutdown, or when the Broker
abandons the call, the whole process group is killed with `SIGKILL` and reaped
before its concurrency slot is released. Each failure logs one
`command_import_failed` event with the service, action, request ID, operation,
exit status or signal and failure category, and never command output; its
`stderr` field appears only with `log_stderr`.

## Imported MCP OAuth

Imported MCP services can use operator-approved `mcp_oauth` registrations and
individual user connections. See [registration and lifecycle setup](imported-oauth.md).

Each `[oauth.registrations.<registration>.permission_profiles.<profile>]` accepts
`scope_mode = "explicit"` (the default) or `scope_mode = "server_default"`.
Explicit mode requires a nonempty `scopes` list. Server-default mode is supported
only by `mcp_oauth` and rejects any supplied `scopes` field, including an empty
list. Unknown modes and registrations mixing profile modes are rejected.
`audience` and `target` remain required and must equal the configured MCP
`adapter_settings.resource` and imported endpoint exactly.

```toml
[oauth.registrations.internal_tools.permission_profiles.default]
scope_mode = "server_default"
audience = "https://tools.example.com/mcp"
target = "https://tools.example.com/mcp"
```

This mode omits the `scope` parameter from authorization, code exchange and
refresh requests. It delegates permission selection to the authorization server
without inventing scope names. It does not relax issuer, metadata, endpoint,
callback, PKCE or resource binding checks. Changing modes invalidates existing
connections and pending consent for that registration. Unchanged explicit
registrations retain their connections, whether `scope_mode` is omitted or set
to `"explicit"`.

OpenAPI imports use the compiled `openapi_http` adapter. Operator endpoint policy
must cover the API base and, for URL sources, the definition document URL.
Uploaded documents need only the API destination and no document credential.
Authenticated upload bodies are limited to 4 MiB, further bounded by the startup
hard cap, `limits.max_http_body_bytes` and `limits.max_upstream_response_bytes`.
Anonymous requests retain the 1 MiB control-plane cap. The total receive deadline
is the smaller of `limits.request_body_timeout_ms` and 15 seconds.
See [OpenAPI imports](imported-openapi.md) for source selection, document
authentication and scheme selection.
