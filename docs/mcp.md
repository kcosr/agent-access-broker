# MCP client interfaces

For agents using an existing connection, the self-contained
[Agent Access MCP skill](../skills/agent-access-mcp/SKILL.md) covers tool discovery,
argument construction, resources, pagination, and result/error handling without
connection setup.

HTTP MCP accepts ordinary Broker invocation tokens and
[managed workspace identity](managed-identity.md) through a named trusted caller.
An installed application can acquire its Broker token through
[MCP sign-in](#sign-in-from-an-mcp-client).
Managed clients can use a protected caller bearer plus `X-Agent-Access-User` to
select an explicitly bound human, directly or through an approved attester.
Registered identity-token fingerprints also remain available. HTTP MCP refuses
forwarded application keys. All methods use current Broker permissions; browser
cookies do not authenticate MCP. Ordinary clients can
use the same endpoint without trusted assertions. Local stdio uses the CLI's REST
transport; it can use `--no-token` behind ingress forwarding the fingerprint of
an identity token or a Broker-tools application key. It does not implement the
username-header MCP transport.

**Upgrade all Brokers first, then the CLI.** Restart local stdio processes
and refresh tool discovery. Stdio requires the Broker's
[`stdio-v1` catalog format](http-api.md#prepared-stdio-discovery) and
[service summaries](http-api.md#compact-service-summaries). Local MCP
initialization can succeed against an older Broker because the adapter makes
no request at that stage. The first incompatible discovery request fails
without retrying with the full catalog. For rollback, restore the previous CLI
and restart its processes before rolling back the Broker. Older CLIs keep
using the ordinary JSON endpoints.

`agent-access mcp serve` is an MCP server for a local agent application and an
HTTP client of the existing broker. The application launches it as a subprocess
and exchanges MCP messages over stdin/stdout. No broker-side MCP endpoint or
separately managed daemon is needed.

The adapter uses the official Rust MCP SDK. It supports `server/discover` for
`2026-07-28`, legacy `initialize` negotiation, tool listing, tool calls, and
cancellation. Completed `2026-07-28` tool replies carry
`resultType: "complete"`, including tool errors reported with `isError: true`.
It exposes individual provider actions from the broker's runtime catalog,
including Jira, Confluence, GitLab, CloudBees CI, Gmail, and Teams operations,
plus six Broker discovery helpers. It does not expose generic `invoke`/`send`
tools, broker management operations, or gateway execution. Ordinary
service/action discovery also omits gateways,
including Git. Native clients use the administrator-provided gateway address
and authentication setup. `resource_access_describe` can inspect caller-authorized
access to a known gateway service; it does not list gateway services.

Server instructions start with the calling rule: provider action fields belong
inside `inputs`, with supported options beside it; discovery helpers take flat
arguments. Local stdio also accepts `requestFile` instead of `inputs`. Find
available capabilities through your client's tool list or search, then call the
exact names that client exposes. Broker wire names and canonical service/action
IDs do not identify aliases added by a client.

Jira `project.list` lists live authorized projects with only `maxResults` and
`pageToken`. It has independent action permission and returns structured JSON.
Continue empty `scan_budget` pages using `nextPageToken` until
`exhausted`; issue search has its own contract. Local
`resource_access_describe` reports policy access and registered references.

Jira `project.view` accepts `inputs: {"project":"PROJ"}` to return project
details and searchable fields under its own project grant. Use a returned
`jqlReference`, such as `cf[12345]`, with a supported operator in the separately
authorized `search` tool. Optional `include` and `query` select and narrow
metadata; see [project discovery](providers-jira.md#project-details-and-searchable-fields).

Jira `issue.view` accepts `inputs: {"issue":"PROJ-123","includeComments":true}`
to include a chronological page of full comment and reply bodies. `comment.list`
remains metadata-only by default; add `includeBodies: true` to retrieve bodies
in batches, using the returned `nextStartAt` for continuation. Both flags use
Broker defaults for count and ordering and require the existing comment-read
permissions in the selected credential mode. Format controls remain alongside
`inputs`. See [comment reads](providers-jira.md#reading-comment-bodies).

The separately grantable `confluence.space.list` action accepts `inputs` with
only `maxResults` and optional `pageToken`. Results use canonical space grants,
not URL aliases. Continue `more` and `scan_budget` pages even when empty.
Local resource-access discovery describes policy and registered references. See
[space listing](providers-confluence.md#live-space-listing).

GitLab `project.list` lists live authorized repositories, including archived
projects, and accepts only `maxResults` and `pageToken`. It is independently
grantable from `project.search`, which adds optional project filters;
`resource_access_describe` describes policy access and Broker registrations. The six native
`search.*` actions search content across that authority or one explicit project,
subject to operator-configured engine/scope choices. `issue.search` and
`merge_request.search` retain their single-project structured-list contract.
MCP uses the same action schemas and bounded results as CLI/HTTP: preserve search
settings when passing `nextPageToken` as `pageToken`, continue empty resumable
pages, and treat `scanStatus=upstream_window` as incomplete coverage. A continuation
does not guarantee another authorized match. See
[GitLab search](providers-gitlab-rest.md#repository-discovery-and-content-search)
and the selected action's usage documentation.

GitLab `file.view` returns metadata by default on both transports. To read text,
set `inputs.includeContent` to true; add `inputs.maxContentBytes` for a larger
complete-file budget within the action schema's maximum. The default budget is
64 KiB or the lower configured ceiling. Check `file.contentStatus` before using
`file.content`: oversized and unsupported text return metadata with an explicit
omission status. HTTP MCP can use these larger inline reads but still applies
its serialized response limit, including structured content, the optional text
copy and JSON escaping. Stdio MCP can instead use `file.raw.download` with an
absolute `outputPath` for larger or binary files. See
[repository file reads](providers-gitlab-rest.md#repository-file-reads).

Teams `notification.send` uses the same destination alias and `simple` or
`microsoft` content modes on both MCP transports. Local stdio `requestFile`
contains the complete action input object; HTTP MCP takes inline inputs. The
encrypted Workflow URL never appears in the tool schema, arguments, or result,
and admin reveal remains outside MCP. The mutation returns endpoint acceptance,
not confirmation of Teams delivery. See [Teams payloads](providers-teams.md#input-arguments).

## Service-specific connections

Register one connection for each canonical broker service ID you want to toggle
independently in your client:

| Transport | Aggregate connection | One-service connection |
| --- | --- | --- |
| HTTP | `https://broker.example.com/mcp` | `https://broker.example.com/mcp/monitoring` |
| Local stdio | `agent-access mcp serve` | `agent-access mcp serve --service monitoring` |

No upstream credential is placed in these URLs or commands. Use the same broker
authentication and execution context as the aggregate connection. Stdio does not
require `[mcp]` enabled and consumes no downstream HTTP MCP sessions. The service
selection is fixed for the connection/process lifetime, including after local
token or configuration rotation. Initialization can succeed before a stdio
service becomes available; refresh discovery after granting access.

The aggregate connection reports the executable's assembly name, such as
`agent-access-broker`, as `serverInfo.name`; every HTTP connection reports the
assembly version as `serverInfo.version`. Service connections report the
canonical service ID as `serverInfo.name` and expose provider tools without a
broker prefix or hash:

- Built-ins use canonical action names, such as `issue.view`.
- MCP imports use the exact accepted upstream tool name.
- OpenAPI imports use the exact accepted operation ID, or their saved canonical
  action ID when the document omits an operation ID.

Names preserve case and must contain 1–128 ASCII letters, digits, dots,
underscores or hyphens. The six Broker helper names are reserved. Invalid or
conflicting names make the entire service connection unavailable. Aggregate
connections use the separate naming rules below. A client's own prefixes and
model-tool limits can still affect presentation. Dotted names and names over
64 characters are supported by this protocol interface, not a promise about
every client. Use your client's exposed names for calls and consult its naming
support when configuring it.

Arguments and results retain the broker contract, including the provider
`inputs` wrapper. Original names do not imply raw upstream MCP passthrough.
HTTP remains JSON-only; local stdio retains uploads, downloads, secret sources
and local output files. Imported MCP and OpenAPI results retain their sensitive
output markers and uncertain-write receipts. Do not replay an operation to fix
local output failure.

All six helpers remain. `services_list` returns at most the selected service.
[`broker_whoami`](#check-the-current-connection) automatically uses that service.
The other four helpers require `service`, constrained to the selected ID. The
`action` argument remains a canonical broker action ID, while
`actions_describe.mcpTool.name` is the Broker wire name for this connection.
Clients may expose that tool under another name or hide it. Preserve canonical
service/action IDs in discovery arguments; do not derive them from client names.
Cross-service discovery or calls are rejected even when the token can access
another service elsewhere. Imported search/list tools remain provider actions,
not broker resource-discovery helpers.

A connection view narrows discovery and execution on that connection. It does
not restrict the credential on other endpoints: use grants and token restrictions
for that boundary. Readiness is computed from every enabled published action
before caller filtering, including file actions omitted from HTTP. Admin import
screens distinguish committed readiness from provisional preview warnings.
Ordinary caller catalogs expose `scopedMcpReady` and nullable `scopedMcpName`,
without administrative source locators or credentials.

Each call and discovery request uses current permissions. Hidden, disabled,
quarantined or conflicting services become unavailable. An existing authenticated
HTTP session still permits its own ping, cancellation and DELETE for cleanup;
revoked credentials fail normal authentication. A session or tool cursor cannot
move between aggregate and service connections or between services. Refresh tool
listing explicitly after relevant grants or definitions change; no change
notifications or background import refresh are added.

Keep `mcp.public_url` at the canonical `/mcp` base. Scoped paths append exactly one
canonical service ID. Encoded aliases, extra segments and trailing slashes are
rejected without redirects. Endpoint queries can select
[output schemas](#output-schemas), an
[output-content preference](#output-content-formats) and
[text copies](#tool-result-text-copies). Allow both `/mcp` and `/mcp/<service>` in
reverse-proxy rules using the same identity, context, Host and Origin protections.
All connections share broker sessions, control concurrency, invocation limits and
audit. Two clients with four service connections each consume the default eight
sessions per principal. Allow headroom for restarts: abandoned sessions expire
after the default 15-minute idle timeout. Size global sessions for all principals
and control concurrency for simultaneous initialization/listing requests.

For `--service`, the Broker selects that service before preparing the reply.
A caller with a large aggregate catalog can list and call a small service
without transferring other services' tools. The selected stdio registry has
a fixed 64 MiB limit. Broker readiness and import publication separately
use `mcp.max_catalog_bytes`. Increasing that setting leaves the stdio
registry and per-response limits unchanged.

## HTTP endpoint

The broker can also serve Streamable HTTP MCP at `https://broker.example.com/mcp`
on its existing public listener using [native HTTPS](operator-guide.md#listener-tls)
or trusted TLS ingress. Enable
`[mcp]` with `public_url` and either an `Authorization: Bearer` identity source
or a named trusted caller that permits username or fingerprint identity; see
[configuration](configuration.md#mcp). It is disabled by default.

HTTP offers the same six discovery helpers and individual JSON provider tools.
It excludes multipart upload and raw download tools. Those actions remain
visible in discovery, but `actions_describe` omits `mcpTool` for them. HTTP tools
require inline `inputs`; `requestFile`, `files`, `outputPath`, and `secretSources`
are rejected with an error that names the argument and points to stdio MCP (see
[tool arguments](#tool-arguments)). Use the local stdio adapter for those
filesystem operations.
Neither transport changes the broker's resource/grant enforcement.

For Codex, put the following in client configuration:

```toml
[mcp_servers.agent_access]
url = "https://broker.example.com/mcp"
bearer_token_env_var = "AGENT_ACCESS_TOKEN"
```

For Claude Code, use a client MCP JSON configuration:

```json
{
  "mcpServers": {
    "agent_access": {
      "type": "http",
      "url": "https://broker.example.com/mcp",
      "headers": {"Authorization": "Bearer ${AGENT_ACCESS_TOKEN}"}
    }
  }
}
```

To advertise [output schemas](#output-schemas), append `?outputSchemas=on` to
either URL; they are omitted by default.

The client process must inherit the token environment variable. To read a token
file, a launch wrapper can export `AGENT_ACCESS_TOKEN` from that file before
starting the client; the broker receives only the header and never reads a
client filesystem path. Restart or reconnect after changing credentials. These
settings follow the [Codex HTTP MCP documentation](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)
and [Claude Code MCP documentation](https://code.claude.com/docs/en/mcp).
Pi requires an MCP-capable integration.

The portal shows this setup after it issues an `agent_invoke` token, when the
endpoint is enabled with `public_url` and a `broker_tokens` identity source reads
`Authorization` with scheme `Bearer`. Its **Connect an MCP client** section
gives the `/mcp` URL, the line that sets `AGENT_ACCESS_TOKEN` to the new token for
macOS/Linux or Windows PowerShell, and setup for Pi, OpenCode, Claude Code, Codex,
or Cursor, each using server name `agent_access`: a command (Cursor: an install
link) and a configuration file. For Claude Code it gives only
`claude mcp add --scope user`, which adds the server for all your projects;
Claude Code manages that configuration file itself. Only the environment line
contains the token.

Every HTTP request authenticates a current static principal, managed
`agent_invoke` token, or enabled username/fingerprint identity through an
authenticated trusted caller. Applications that sign in present the resulting
Broker token in the `Authorization: Bearer` header. Browser cookies confer no
MCP identity. Tool discovery and invocation require an invocation identity.
Sessions bind to the exact credential and execution context, so replacing a
token requires a fresh initialization. Permission checks are repeated for tool
calls. Restart and changes to MCP transport settings, identity, execution
context, token/store, or trusted-proxy configuration invalidate sessions.
Refresh the client connection. Graceful shutdown delivers in-flight responses, then
closes every open session. MCP presentation-default changes, ordinary policy
changes and provider reloads preserve sessions and
recheck current authority on each call. Missing or disallowed `Origin` values are
handled as described in configuration; the public Host must match `public_url`.

The supported HTTP protocol is `2025-11-25`. POST carries MCP requests and
cancellation notifications. DELETE closes a session. Authenticated GET returns
405. Refresh tool discovery explicitly. Configure client timeouts for the
Broker's operation timeout and response delivery. Responses carry the current
request's results without replay, standalone notifications, background tasks,
progress, or `listChanged` notifications.

Unlike stdio, HTTP allows catalog-declared sensitive inputs inline and retains
their schema constraints. This exposes those inputs to the calling model and
client history. Use local stdio secret sources when that exposure is unsuitable.
Sensitive output markers remain advisory in both transports.

Explicit cancellation before provider dispatch prevents execution. Session closure,
including at shutdown, and reload do not synthesize explicit cancellation for
already admitted work. A configuration reload or shutdown removes pending rate admissions without
dispatch. Compatible managed catalog changes preserve the session and queued
call. The Broker checks the original tool binding before execution and never
remaps the call to a different action.
Once dispatched, the broker owns execution until completion or the bounded
deadline. It submits a terminal record without waiting for storage. A lost
HTTP response or missing record leaves the outcome uncertain. An oversized
result returns `mcp_response_too_large` with correlation IDs, broker outcome,
execution state, and `retrySafe: false`. It does not rerun or retain the result.
The exact [delivery failure schema](../schemas/mcp/delivery-failure.v1.schema.json)
distinguishes execution from delivery. Inspect audit or upstream state before
retrying an uncertain mutation.

### Sign in from an MCP client

Sign-in discovery is available when HTTP MCP is enabled with an `Authorization`
Bearer identity source of type `broker_tokens`, browser sign-in is enabled with
`browser_auth.public_origin`, and either a public application is registered
or `[unlisted_applications].enabled = true`. Availability follows the active
configuration after reload. For a deployment at one origin, set `[mcp].public_url` to
`https://broker.example.test/mcp` and `browser_auth.public_origin` to
`https://broker.example.test`. Sharing the origin also supports clients that
look for the authorization server at the MCP origin. See
[MCP configuration](configuration.md#mcp).

1. Configure the client with the aggregate MCP address or a service address
   such as `https://broker.example.test/mcp/example-service`.
2. The client uses the first 401's `resource_metadata` pointer to fetch the
   protected resource document. It reads authorization server metadata at
   the listed issuer and checks that the issuer matches.
3. The client uses a client ID or, when advertised, its client address. It
   opens the authorization endpoint with PKCE and an accepted return
   address. Unlisted applications return to a local HTTP address on their
   listening port. The client sends the MCP address as `resource`. The
   person signs in through the portal and approves.
4. The client checks the browser return's `iss` against the issuer and
   exchanges the code and verifier for a Broker token and a refresh token.
   If your browser is on another machine and the client prompts you for the
   return address, paste the full address from the browser back into that
   client within five minutes of approval.
5. The client sends the Broker token with every MCP request. After renewal,
   using the new token on the old session returns 404 with an instruction
   to initialize again. Start a new session with the new token.

For the approval details when the program supplies an unverified client ID,
see [sign in from a program that is not listed](end-user-guide.md#sign-in-from-a-program-that-is-not-listed).

Approving a sign-in for a service address creates its own grant. A service
address selects the tools the connection shows. The application's
`allowed_services` and the person's service grants limit where its token can
act. In **Account > Applications**, use the recorded MCP address to find
the sign-in you want. Its **Remove** button ends that sign-in's credentials.
See [managing sign-ins](applications.md#managing-access).

#### Sign in with a listed application

In the [sign-in flow](#sign-in-from-an-mcp-client), use the registration ID
your operator provided or the exact client address registered for the app.
A listed public application can return to any local address by default.
If the operator configures `redirect_uris`, the client must use a return
address that matches the list. HTTPS returns must be listed. See
[registering an application](applications.md#registering-an-application).

#### Protected resource metadata

While sign-in is available, every 401 on `/mcp` and `/mcp/{service}` carries
the resource's metadata URL in `WWW-Authenticate`. This includes a request
without a credential or with an unknown, expired or revoked token, and
applies to any method, including probes with `GET` or `HEAD`. The Broker
authenticates before looking at the method or MCP protocol revision. The
status, body and other headers of the 401 stay the same.

```http
WWW-Authenticate: Bearer realm="agent-access-broker", resource_metadata="https://broker.example.test/.well-known/oauth-protected-resource/mcp"
```

For a service address, the pointer ends in `/mcp/{service}` before the query.
The metadata routes are on the MCP address's origin. An unauthenticated
`GET /.well-known/oauth-protected-resource/mcp` returns a JSON document with
`Cache-Control: max-age=300`. The service form at
`/.well-known/oauth-protected-resource/mcp/{service}` returns the same shape
with `/{service}` appended to `resource`, for any syntactically valid
service name, including names that have no corresponding service.

```json
{
  "resource": "https://broker.example.test/mcp",
  "authorization_servers": ["https://broker.example.test"],
  "bearer_methods_supported": ["header"],
  "scopes_supported": ["broker"]
}
```

Give clients MCP addresses in the parsed form of `[mcp].public_url` used by
`resource` and the pointer, with a lowercase scheme and host and the default
port omitted. `authorization_servers` contains the one issuer, which also
appears as `issuer` in authorization server metadata and `iss` on browser
returns. A query that meets the
[MCP query rules](#request-header-and-body-restrictions) is copied verbatim
from the MCP request to the 401 pointer, then from the metadata request
to its `resource` value. For example, an MCP request ending in
`?outputSchemas=on&includeTextCopy=false` produces a pointer with that same
suffix, and requesting it produces a `resource` with the same suffix. A
metadata request with an invalid query returns 400. An MCP request with
an invalid query that receives a 401 gets a pointer without the query.
With discovery unavailable, both documents return 404 and an MCP 401
uses its original headers.

## Trusted username connections

The managed launcher, outside agent-controlled configuration, repeats one of
these pairs on every HTTP request to `/mcp` or `/mcp/{service}`:

```http
Authorization: Bearer <direct caller credential>
X-Agent-Access-User: alice
```

```http
X-Agent-Access-Caller-Authorization: Bearer <relay caller credential>
X-Agent-Access-User: alice
```

The first requires `credential_transport = "authorization_user"`, a configured
`username_namespace` and fixed context. The second requires
`credential_transport = "caller_authorization"` and a namespace; asserted callers
also supply `X-Agent-Access-Context`, while fixed callers omit it. The exact
namespace/name pair must have an enabled managed binding. Names are case-sensitive
1–128 ASCII bytes from `[A-Za-z0-9._@+-]`. No OS, email or principal-ID lookup is
performed, and username access works without identity-token inventory.

Use a client/launcher that protects both headers from user override and forwards
them only to the approved Broker endpoint. They are connection setup, never tool
arguments or URL parameters. A shared secret does not identify the human without
the controlled assertion. Broker does not accept username mode on REST, browser,
management, health or Git routes. See [caller configuration](trusted-callers.md)
and [administrator bindings](managed-identity.md#username-bindings).

## Read-only identity connections

An issued agent token with stored `readOnly: true`, or a username binding or
human identity token made [read-only](managed-identity.md#read-only-paths),
limits its connection to reads. Either connection lists and executes only actions the current runtime catalog
classifies as reads. Its grants still decide which of those reads it has, and a
permitted read selects the same grant as on a full-access path.

- `initialize`, and `server/discover` within a session, append this sentence to
  the server instructions, on `/mcp` and `/mcp/{service}`: "This connection is
  read-only: only actions classified as reads are listed or executable."
- `tools/list` and action discovery omit write actions. All six helpers remain
  available. A service with no remaining actions disappears, and its
  `/mcp/{service}` view returns the ordinary 404 for an unavailable service view.
- Calling a hidden write tool returns the ordinary `invalid_params` error for an
  unknown or unavailable tool, without dispatch.
- Unreviewed imported actions are writes, so they are hidden until an
  administrator classifies them as reads.

A request is judged against the runtime snapshot it was admitted with: a
reclassification applies to requests admitted after it is published. A call
already in flight for a changed imported action can still be refused by the
existing import fences, at grant selection (for command imports, "policy denied
command action") or before dispatch ("imported service changed or is
unavailable; repeat discovery"). Local stdio behind fingerprint-aware ingress
sees the same filtered catalog through REST, where a write call returns 403
`service_action_denied` with reason `identity access is read-only`. Read-only
paths and tokens do not restrict local output files. For an issued token, REST
uses message `broker token is read-only`; identity summaries report
`brokerToken.readOnly` independently of path-only `readOnlyAccess`. Permission
to issue new tokens never changes an existing token or requires its MCP session
to reconnect. A read-only token that follows current grants can gain later reads
while continuing to block writes.

## Trusted identity and session lifetime

Repeat the current credential and subject on initialization, initialized
notifications, discovery, calls, cancellation and DELETE. A session ID never
replaces authentication. Sessions pin the principal, identity method, context,
endpoint view, caller security contract and managed identity proof. Username
proofs include the namespace and binding ID/version; fingerprint proofs include
the inventory revision. Both include the path's read-only setting and the human's
gate incarnation/version.
Different aliases or methods cannot reuse a session even when they resolve to the
same human. Principal quotas aggregate across them.

Each request resolves live state. After body intake or queueing, final governed
admission checks the original proof against current binding, principal, gate and
caller state before credentials or provider work. A remapped request is rejected;
it never executes as the newly mapped human. Grants and groups are also evaluated
currently. A change committed before that final check denies the request; an
operation admitted before the change may complete under its existing outcome
contract. Pause responses do not promise cancellation.

Pause/resume, disable/enable, read-only changes, delete/recreate and
caller-security changes invalidate old attested sessions even if values are later
restored. A binding's Enabled or Read-only change ends only that binding's
sessions. Inventory churn and identity-token Broker tools (`enabled`) or Read-only changes
invalidate fingerprint sessions but leave username sessions intact. An update that
changes nothing ends no session. An unchanged reload
preserves sessions; identity-configuration changes can invalidate all MCP sessions,
including unaffected callers. Reinitialize after an identity transition.

Stale identity cannot cancel work or DELETE a session. Confirmed stale proofs are
pruned by background cleanup and before applying the principal's initialization
cap, without cancelling independently owned admitted operations. Store unavailability
is not proof of staleness: unconfirmed entries remain until checked or normally
expired, and new initialization fails 503. Existing idle/absolute timeouts still
apply. Reinitialization can therefore recover slots after a confirmed transition.

## Request header and body restrictions

Presence of `X-Agent-Access-User` selects username mode before principal-token
authentication. Duplicate/malformed names or bearer fields, both caller carriers,
a fingerprint alongside a username, and alternate principal credential carriers
are rejected. A wrong caller, wrong transport, missing capability or unknown/paused
human never falls back to an ordinary token, cookie or fingerprint. Accepted
query keys are [`outputSchemas`](#output-schemas),
[`preferredOutputContentFormat`](#output-content-formats) and
[`includeTextCopy`](#tool-result-text-copies), each at most once in any order
with its literal, unencoded value. A bare `?`, empty segments or values,
duplicates, unknown keys and malformed values are rejected before dispatch.
Ordinary-token/fingerprint requests receive HTTP 400; trusted-username ingress
retains the audited `identity_assertion_invalid` admission envelope. These
presentation settings never identify anyone. Ordinary token precedence over
fingerprint identity applies only without the user header.

Protected `Connection` nominations are rejected. Every MCP `Trailer` declaration
and actual trailer frame, declared or not, is rejected; Broker consumes the full
bounded body before provider dispatch. For ordinary-token/fingerprint requests,
trailer rejection is HTTP 400 JSON
`{"error":"MCP request trailers are not supported"}`, with no-store, no JSON-RPC
ID and no Bearer challenge. Username mode returns the reserved
`identity_assertion_invalid` admission envelope. No trailer can supply identity.

If the Broker cannot verify a managed bearer token at intake or during
a pre-protocol recheck, HTTP MCP returns 503 without a Bearer challenge.
The client can keep the credential and retry with a still-live session after
recovery. If the tool request has already entered the MCP stream, a failed
final identity check returns a tool error with `broker` / `request.admit`
and `identity_unavailable`, before dispatch.

With a [managed policy confirmation limit](availability.md#policy-confirmation),
HTTP MCP can also return 503 while awaiting confirmation for `tools/list`,
`tools/call` and initialization of a service-specific session. An active
session does not exempt tool calls from the check.

Username failures before MCP handling use the canonical Broker JSON admission
envelope and outer 400/401/403/503 status. They use no-store and add a Bearer
challenge only for 401. Final tool-admission failures carry the same reserved
envelope inside an HTTP 200 MCP error tool result using negotiated JSON/SSE
framing. Discovery/control revalidation failures use the outer HTTP status.
A valid identity with a mismatched session keeps the existing invalid-session
response. Authenticated GET remains 405. See the exact
[admission failure tuples](trusted-callers.md#http-failures-before-provider-dispatch).

The remaining configuration and filesystem examples below describe **local
stdio MCP**.

## Configure a client

For Codex, add the following to `~/.codex/config.toml`, substituting the installed
executable and configuration paths:

```toml
[mcp_servers.agent_access]
command = "/absolute/path/to/agent-access"
args = ["--config", "/home/me/.config/agent-access/config.toml", "mcp", "serve"]
```

The referenced file is ordinary agent-access configuration:

```toml
[service]
url = "https://broker.example.com"

[identity]
disabled = false
header = "Authorization"
scheme = "Bearer"
token_file = "/home/me/.config/agent-access/token"
```

The client header and scheme must match the selected broker identity source.
`Authorization` with `Bearer` matches both published broker templates. Use an
issued token for managed identity, or a token registered by the configured static
identity source. Local stdio provider listing and calls require authenticated
runtime catalog access. The anonymous HTTP quickstart does not provide that
access; configure an identity source and matching grants before using local
stdio provider tools, or use an already configured authenticated ingress.

Alternatively, set these variables in the environment that launches your MCP
client, then forward all four to the subprocess:

```bash
export AGENT_ACCESS_URL="https://broker.example.com"
export AGENT_ACCESS_TOKEN_FILE="/home/me/.config/agent-access/token"
export AGENT_ACCESS_IDENTITY_HEADER="Authorization"
export AGENT_ACCESS_IDENTITY_SCHEME="Bearer"
```

```toml
[mcp_servers.agent_access]
command = "/absolute/path/to/agent-access"
args = ["mcp", "serve"]
env_vars = [
  "AGENT_ACCESS_URL",
  "AGENT_ACCESS_TOKEN_FILE",
  "AGENT_ACCESS_IDENTITY_HEADER",
  "AGENT_ACCESS_IDENTITY_SCHEME",
]
```

The existing [CLI configuration precedence](cli.md#config-env-and-default-precedence)
applies; an existing config file can override environment settings. Custom TLS
trust, token files, named token environment variables, and connection flags use
the same resolver as CLI commands. Config and token files are read again for
each list or call request to refresh connection, identity and content preferences.
The client `[mcp]` presentation defaults are resolved only at startup and stay
fixed until restart. An environment variable is inherited when the
subprocess starts; changing the parent's environment requires restarting it.

Add `"--output-schemas", "on"` after `"serve"` to advertise
[output schemas](#output-schemas), overriding client `[mcp].output_schemas` (built-in `"off"`).

Other MCP clients should configure the same executable and arguments using their
stdio server configuration. The process must run on a machine that can access
both the broker and the local files named in tool calls. Paths inside a remote
executor refer to that executor's filesystem.

## Discovery and permissions

Native `tools/list` and discovery of actions and resources filter by
locally usable execution and lookup credentials. `services_list` and
`services_describe` retain authorized service summaries with `availability`:
`available`, `partial`, `unavailable`, or `unknown`. Missing, expired, disabled or
unreadable material hides the affected tools and schemas; unknown checks also hide
them. A service-specific connection with no usable provider actions exposes only
the six helpers, so setup requirements can still be inspected. Management/setup
workflows remain independent.

Both service helpers include `personalCredential` beside `availability` when
an authorized path selects a personal credential. Its `kind`, `state`,
`expiration` and `expiresAt` describe that dependency. A service can be
`partial` when its personal credential has expired and another grant still
works. A shared-only path omits the field. Upgrade strict clients before
enabling a Broker that returns this field in compact summaries.

Checks do not contact upstream or refresh OAuth. A locally eligible refreshable
connection remains available. Every list request checks again, and every invocation
still validates its selected credential. The server does not push
`notifications/tools/list_changed`; harnesses may cache their initial list. After
setup, disconnect, or credential replacement, refresh the tool list or reconnect.
See [credential availability](http-api.md#credential-availability).

The Broker selects prepared tools for caller-visible `invoke` actions using
the current identity and connection settings. Each tool carries
its service/action description and action input schema. Aggregate names join the
canonical service and action with an underscore, replacing punctuation with
underscores: `cloudbees_ci` action `build.log.read` becomes
`cloudbees_ci_build_log_read`. Names have no automatic hash suffix or truncation
and must fit 128 ASCII characters. Clients must use the names returned by `tools/list`.
Metadata includes `agent-access/service` and `agent-access/action`.

If distinct visible actions produce the same aggregate name, both provider tools
are omitted. Names that exceed the limit or match one of the six fixed helpers
are also omitted. Helpers and unrelated tools remain available. These checks
include visible file actions even on HTTP, where file tools cannot be called.
`actions_describe` explains an omitted name through `mcpToolUnavailable`:
`name_conflict`, `name_too_long`, or `reserved_name`, without revealing other
actions the caller cannot see. Administrators can review naming diagnostics in
the Broker log and correct proposed import action IDs before acceptance.

Tool names identify the current catalog binding. Removing an action can free its
name for a different action later; refresh discovery when the catalog changes and
review name-based client approval rules. No previous hashed-name aliases are
provided. Deploy matching Broker and CLI versions when upgrading and refresh
tool discovery and name-based allowlists.

Clients supporting native tool search can index these individual tools and load
the appropriate schemas on demand. Search and deferred loading are client
features, not a separate search implementation in this adapter. Clients without
search can list and call the same tools normally.

Discovery is filtered by identity, token restrictions, a
[read-only identity path](#read-only-identity-connections), grants, and execution
context. A listed action may be usable only on some resources. The broker
resolves the actual requested resource and authorizes every invocation. The
adapter never treats a tool listing as authorization to execute.

A `tools/list` page contains **up to 100 tools**, including helpers.
Follow `nextCursor` until it is absent, even if a page is short. For stdio,
the complete Broker reply including the cursor must fit 16 MiB. A larger
view can span multiple pages. A single tool that cannot fit causes an error.

Pass the cursor unchanged on the same connection. It binds the caller and
execution context, selected service or aggregate view, output-schema selection,
content preference and visible tool definitions. If the cursor is rejected,
restart listing without one. A restart, file reload or switch to another Broker
can invalidate a stdio cursor. Route continuation requests to the same Broker.

HTTP MCP uses prepared definitions and checks current visibility on every
request. It counts the complete selected registry before decoding just the
requested page. A tool call resolves its name from visible metadata and does
not require listing the tools first. The Broker checks the size of service
and action details, including a requested text copy, before decoding them.

Stdio requests only the current page or resolves one exact tool name.
Provider calls work without a prior listing. Before reading a local request
file or secret, the adapter validates the response version, operation,
view, target and invocation metadata. Discovery carries no local paths,
secret values or file contents. The adapter derives the invoke route from
the canonical IDs and sends the action once. The Broker independently
authorizes the invocation. Refresh discovery or reconnect to see newly
granted tools.

## Discovery helpers

Action tool definitions keep descriptions and parameter guidance concise. Actions
with extended documentation include a hint to request action details through
the client's available discovery tools, with canonical `service` and `action`
arguments, for example `service="jira"`, `action="search"`. Use those values even
when the client prefixes or renames the executable tool. The helper returns
optional `documentation` with detailed
syntax, limits, and examples. This provider-owned JSON object is separate from
`inputSchema` and is not included in initial `tools/list` definitions or the
helper's `mcpTool` argument schema. Both HTTP and stdio MCP expose the same
usage documentation; fetching it is an ordinary tool call, not an automatic MCP
protocol operation.

Native action documentation includes provider-specific resource addressing,
content formats, paging fields, permission requirements and outcome guidance.
`inputExamples` entries pair a `label` with canonical action `inputs`; partial
templates and upload locators are labeled separately where present. The same
documentation is available in the caller catalog and service details, and in
OpenAPI and JSON-send schemas under `x-agent-access-documentation`.

Jira and Confluence search descriptions explain that `projects`/`spaces` may be
omitted to use effective broker authorization. An empty or ordering-only query
can browse that boundary. Jira needs finite project narrowing or a caller filter;
Confluence retains its page/blogpost type restriction even for all-space grants.

The read-only hint describes a tool's effects on the Broker and the service
behind it. Every action tool in `tools/list` publishes the Broker catalog's
read-only classification as a Boolean `annotations.readOnlyHint` on both
transports. For imported actions, this is the Read-only or Write-capable
classification accepted by an administrator.

The action tool's only annotation is `readOnlyHint`. The `actions_describe`
helper returns the tool name and schemas in `mcpTool`. The hint is advisory,
and the Broker continues to authorize each call under its current policy and
identity restrictions.
A client keeps the hints from its current tool list until it lists tools again
or reconnects, so refresh the tool list after an action is reclassified as
Write-capable.

The following fixed Broker wire names accept flat JSON arguments, without the provider
`inputs`/`requestFile` wrapper. They read broker metadata without changing
upstream state, and their successful object appears in `structuredContent` and,
by default, as an identical JSON text copy. Local stdio helpers also accept
optional absolute `outputPath`; when set, that object is saved as compact JSON
with a trailing newline and the tool returns a file receipt instead.
All six helpers publish `readOnlyHint: true`, `destructiveHint: false`,
`idempotentHint: true` and `openWorldHint: false` on both transports.
On stdio, any successful tool call with `outputPath` writes its result to
that local file, whatever the hint. A client that skips approval for read-only
tools also skips the prompt for that local write.
Use the client's exact exposed names when calling these capabilities. A client
can rename, defer or filter helpers independently of the Broker's wire contract.

| Tool | Arguments | Result |
|---|---|---|
| `broker_whoami` | `{}` | Authenticated caller profile, personal credential summary, access reminders and next change |
| `services_list` | Optional `prefix` | `{services:[{service,displayName,surface,actions:[names],availability,personalCredential?}]}` |
| `resource_access_describe` | Required `service`; optional `action`, `resourceType`, `prefix`, `limit`, `cursor` | `{service,executionContext,availability,coverageSemantics:"single_target",access:[...],registeredResources:{source:"broker_configuration",items:[...],nextCursor},liveListings?:[{service,action,resourceType}]}` |
| `actions_list` | Required `service`; optional `resource`, `resourceType`, `prefix` | `{service,resource?,actions:[names]}` |
| `actions_describe` | Required `service`, `action` | Full action definition; invoke actions include `mcpTool`, with its [output schema](#output-schemas) when selected |
| `services_describe` | Required `service` | Service capabilities, availability, optional personal credential, action schemas and authenticated caller limits |

`services_describe` includes [live service limits](http-api.md#live-service-limits)
on both transports, including service-scoped connections. Its process-local
observations describe this principal's effective rate, FIFO queue and shared
request occupancy. Optional `limits.aggregate` gives the shared service cap;
`limits.invocations.availableImmediately` and `nextAdmission*` estimate joint
eligibility after accepted waiters, and `blockingScope` identifies a personal or
shared constraint when immediate capacity is unavailable. These estimates reserve
nothing and can reveal [shared usage](security-model.md#residual-risks).
Anonymous detail, `services_list` and `tools/list` omit live limits.
Describe retains independent bounded
capacity when invocation slots are full. Scoped stdio `services_describe` uses
that detail directly, requiring an authenticated, visible invoke service with
`scopedMcpReady: true`. Scoped `broker_whoami` also checks readiness on its
own request. Both reads avoid a separate catalog request.

Start with `services_list` when the service is unknown. Use
`resource_access_describe` to see effective local access by action and resource
type, registered references, and explicit live-listing hints. An optional `action`
is an exact canonical name. Omitting `resourceType` describes all types and
unscoped actions; no type filter is required for a service with several types.
`executionContext` identifies the admitted context. `availability` uses the
service list's readiness and remediation shape, explaining empty access from
missing credentials. Unknown and unavailable action filters both return
`action is not available`; invalid syntax returns `action name is invalid`.
An action/type filter combination that does not match the action's resource
binding is rejected.

The response's `access` entries are either
`{action,scope:"resource",resourceType,enforcement,coverage:[{selector,inputs?,restricted}]}`
or `{action,scope:"unscoped"}`. Scoped `enforcement` is `request` for Broker
request checks, `results` for native query/result containment, or `command` for
grants passed to a command that must check targets and filter results itself.
Unscoped actions omit this field. Selectors are `exact`, `namespace`, or `all`;
`restricted: true` means some values inside are withheld; useful exact/narrower
grants remain listed beneath restricted coverage. `coverageSemantics` is
`single_target`: the summary does not authorize combinations of targets, and
compound-only actions may have empty singleton coverage. It reflects current
local policy and usable credentials without verifying backend access or refreshing
OAuth. No discovery helper queries upstream inventory.

`registeredResources` has `source: "broker_configuration"`, `items`, and
`nextCursor`. These are enabled, context-eligible exact registered references;
empty items do not establish no access. Use a reference's `inputs` as-is when
present. Optional `liveListings` gives `{service,action,resourceType}` for
explicitly declared and available enumeration actions. Multiple hints can name
the same type, always within the described service. Each listing has its own
coverage and enforcement entry. With an `action` filter, describe the listing
action itself to inspect that entry. Each has independent grants and credentials;
even combining their results does not establish another action's complete
inventory. See [caller discovery](resources.md#caller-discovery).

Only registered references are paginated or filtered by `prefix`. Pages default
to 50 references, maximum 100; repeat service, action, resource type, prefix, and
limit with `registeredResources.nextCursor`. Every page repeats the full access
summary and hints. Changed policy, identity, context, credential availability or
resource metadata invalidates the cursor. No helper aggregates pages.
A cursor belongs to the Broker runtime that issued it and becomes invalid after
reload or restart. Multi-instance deployments need session affinity so every
page reaches the issuing instance; otherwise restart without the cursor.

The access summary is complete and unpaginated on every page. The reference
`limit` does not bound the whole response. Action and resource-type filters can
reduce its size, but even a single action is not guaranteed to fit. MCP and CLI
transport size limits fail closed rather than return partial access.
See [caller discovery](resources.md#caller-discovery) for oversized-response alternatives.


`actions_list` needs `resourceType` for resource-qualified checks when the service
authorizes several resource types.

`actions_list` accepts canonical project/space keys or repository paths, not
broker resource IDs. A broad grant can permit an unregistered locator. This is
a single-target policy check, not proof of upstream existence or permission for
every target in a compound request. Invocation still reauthorizes the request.

Aggregate stdio recognizes the six fixed helper names locally. Helpers
using ordinary service discovery keep its access rules, including anonymous
access where permitted. `services_list` requests a compact summary, filtered
by the optional service prefix and connection scope. Scoped helpers check
readiness before returning data or saving a local file.

Provider listing, provider calls and `actions_describe` require authenticated
catalog access. An anonymous catalog request fails with HTTP 401 before
provider dispatch, even if direct HTTP invocation allows anonymous callers.
Use `services_describe` for raw definitions where service discovery permits it.
For `actions_describe`, the Broker checks both capability and catalog visibility
and returns the selected action's I/O, sensitive-field and presentation
metadata, plus the exact MCP wrapper schema. Actions with an unavailable
aggregate name omit `mcpTool` and explain why in `mcpToolUnavailable`. Ordinary
service and action discovery omits gateways.

Known helper calls with invalid arguments return tool errors. Discovery
failures preserve the structured Broker envelope except for `broker_whoami`,
which returns a limited error message. Unknown tool names and invalid
`tools/list` cursors remain protocol errors; a `resource_access_describe` cursor is a tool
argument and its rejection is a tool error. The session survives these errors.

### Check the current connection

Call `broker_whoami` with `{}` to check the authenticated caller in one
request. HTTP and stdio return the same `scope: "caller"` object in
`structuredContent`. A service connection includes its bound `service` and
limits credentials, reminders, counts and dates to this view. The tool accepts
no identity, service or account selector. The browser owner's other tokens,
keys and application sign-ins stay private.

- `profile` gives the principal, authentication method, applicable read-only
  restriction and the presented credential's expiry when known. A renewable
  application's short-lived token can rotate normally. A known
  `refreshIdleDeadline` refers to its current sign-in.
- `credentialSummary` counts personal credentials by local availability and
  expiration. `credentials` includes up to 20 details. `unknown` expiration
  means the date is unspecified, `never` is an explicit declaration and
  `managed` means the Broker handles OAuth. A saved token's `expiresAt` is
  the time the Broker stops using it. A provider can reject it sooner.
- `notifications` lists up to 20 current reminders in urgency order.
  `notificationCount` and `credentialSummary.total` include omitted rows.
  Each row names up to eight visible services and marks additional names with
  `servicesTruncated`. Render messages as plain text. Resolve action links
  only against the trusted Broker portal origin.
- Check `status` before interpreting an empty list. For `partial` or
  `unavailable`, `incompleteSources` identifies what could not be checked.
  Retry the read to refresh it. `asOf` gives the observation time.
  `nextChangeAt` gives the next known time boundary or null. The helper
  performs no provider verification and creates no subscription.

Stdio makes one `GET /v1/me?include=access` request, adding the bound
`service` on a service connection. It checks the caller and exact scope before
returning or saving just the `access` object. A missing block prompts a Broker
upgrade. A mismatched or account-wide response fails without replacing a file.
[`agent-access auth status --access`](cli.md#auth) provides the aggregate view.

## Tool arguments

For a JSON action, supply an `inputs` object matching the advertised action
schema. For example, a Jira issue-view tool takes:

```json
{"inputs":{"issue":"ABC-123"}}
```

For a large or frequently edited request, save that same action input object to
an absolute local file path and pass:

```json
{"requestFile":"/home/me/work/request.json"}
```

The file contains `{"issue":"ABC-123"}`, not a `send` or HTTP invoke envelope.
Exactly one of `inputs` or `requestFile` is required. This lets the agent edit a
file and submit its path without reproducing its contents in a tool call.

The tool schema's top level is a plain object without `oneOf`, `anyOf`, or
`allOf`, so MCP clients that render input schemas as type declarations, or
that validate arguments locally, still see every argument. The `inputs` and
`requestFile` descriptions state the choice, a top-level `not` forbids sending
both, and the adapter rejects a call that sends neither.

An argument the tool schema does not declare is a tool error that names it and
lists the arguments the tool accepts, for example
``unsupported argument `unknownOption`; this tool accepts: inputs, outputPath, requestFile``.
Both transports and the discovery helpers apply this rule. The error repeats
only names that are plain identifiers (a letter followed by up to 63 letters,
digits, or underscores) and never argument values.

JSON and multipart-upload tools, including writes, accept optional `outputPath`:

```json
{"inputs":{"issue":"ABC-123"},"outputPath":"/home/me/work/issue.json"}
```

The adapter saves the complete successful broker envelope as compact JSON with
a trailing newline, including each selected rich-text value at its declared
field. Whitespace inside strings is preserved; use `jq . issue.json` for an
indented view. It returns a small receipt in `structuredContent` and the optional
text copy instead of the saved result.
The receipt keeps correlation/status identifiers, sets `operationStatus` to
`succeeded` for confirmed success, and adds
`output: {status, path, size, sha256, contentType, sensitive}`. `size` is the actual
byte count; `output.status` is `succeeded`; `sensitive` reflects declared catalog
output markers, not content inspection. Resource grants, result bounds, pagination, and the 16 MiB JSON
response limit still apply. Choosing a path never switches a bounded read to a
full download or collects additional pages. HTTP MCP rejects `outputPath` on
every tool.

The adapter reserves a private adjacent temporary file before a provider
invocation, including a download. An invalid destination fails before the upstream
action is sent; denied, failed, malformed, or explicitly cancelled requests
discard the reservation without replacing the destination. A destination can
still become unwritable while the action runs.

If a JSON or multipart-upload operation succeeds and saving its response fails,
the tool returns an error result
with structured `operationStatus: "succeeded"` and `output.status: "failed"`,
available request identifiers, and the local failure reason. The saved payload
is not returned or retained. Do not repeat the operation to retry saving its
response; this could duplicate a write. Remote failure or uncertain execution
never becomes confirmed success merely because output was requested. Dedicated
raw downloads check their destinations before transfer and retain their existing
transfer-failure handling.

An upstream `applied_unverified` mutation retains that `operationStatus` even
when saving succeeds. Successful and failed save receipts preserve compact,
non-sensitive mutation outcome and bounded reconciliation metadata; they never
turn an unverified write into confirmed success. Inspect that metadata rather
than repeating the write to recover output.
The compact fields are top-level `mutationStatus`, `retrySafe`, `verificationStage`,
and `safeLocators`; oversized or catalog-marked sensitive fields are omitted.

Upload tools additionally require `files`; use the role and fields advertised by
that tool's schema:

```json
{
  "inputs":{"issue":"ABC-123"},
  "files":[{"role":"attachment","path":"/home/me/work/report.pdf"}]
}
```

The adapter snapshots each file and derives its size, digest, and multipart
metadata from the snapshot before sending. Optional `filename` and, for actions
that allow it, `contentType` are supported. Provider limits still apply. A
refusal after Broker admission returns its denial envelope when the rest of the
file reaches the Broker within its bounds (8 MiB, five seconds, its body cap and
receive deadline; see [the HTTP API](http-api.md#public-listener)). A larger or
slower remainder, a failure receiving the body, and refusals before admission
(authentication, concurrency and rate limits, which never read the file) can
instead fail as a closed connection.

Download tools require `outputPath` with an absolute local destination. The
adapter streams into a private temporary file, verifies the advertised length
and digest when present, and atomically replaces the destination. The tool
returns broker metadata plus the same `output` receipt; file bytes never go
onto MCP stdout. Downloaded bytes are preserved even when the content is JSON.
JSON reads use the same private temporary-file and atomic replacement handling.
Denied or failed reads and incomplete transfers leave an
existing destination intact. If parent-directory synchronization fails after
replacement, the reported local error indicates that the file was replaced.

Imported command downloads use this same contract: `outputPath` sits beside
`inputs` or `requestFile` and never reaches the Broker or command. Their receipt
includes computed size/SHA-256, filename, content type and bounded command
metadata under `result.upstreamCommand`; the output is marked sensitive, which
does not redact that metadata. A valid partial export may carry warnings; a
truncated transfer fails with `isError: true`. Explicit mutation outcomes survive
body or local save failures without replaying the command. Ordinary command
errors also return `isError: true` without replacing the destination. HTTP MCP
excludes these executable download tools but permits their action detail.

CloudBees CI `job.list` takes `controller`, optional `folder`, `maxResults`, and
`pageToken`, and returns a filtered JSON page of live jobs and containers. Continue
`more` and `scan_budget` even when empty; `upstream_window` means terminal
incomplete coverage. Other CloudBees CI actions take `controller` and `job`
(from `resource_access_describe` registered-reference or coverage `inputs`),
or a pasted Jenkins job or build `url`, and build-level
actions accept `buildSelector` permalinks such as `lastFailedBuild`; see
[locating jobs and builds](providers-cloudbees-ci.md#locating-jobs-and-builds).
CloudBees CI `build.log.read` is a JSON tool on both transports. It supports
`head`, `tail` (default), and literal `search` modes with bounded output; callers
should inspect scan coverage and pass only broker-issued continuation cursors.
See the [console-read guide](providers-cloudbees-ci.md#bounded-console-reads) for scan
ceilings, pending UTF-8 text, and continuation rules. Saving the JSON result
locally does not turn a bounded excerpt into a complete log download.

CloudBees CI `build.log.download` and `build.tests.download` use this same
`outputPath` interface, alongside artifact downloads. HTTP MCP excludes these
raw tools; direct HTTP invoke supports them with `Accept: application/octet-stream`.

All file paths are absolute; `-` is not stdin/stdout. Input files must be regular
files. Local request JSON and broker JSON responses are limited to 16 MiB;
uploads have a combined 512 MiB limit. Downloads use the Broker's configured
`limits.max_download_bytes` cap. Incoming MCP frames are limited to 16 MiB.
Use `requestFile` for requests that would exceed the frame limit after JSON
escaping. Broker/provider upload limits can be lower.

JSON requests and multipart uploads use the CLI's `[service].request_timeout_ms`
(default `30000`) for the whole HTTP request, including upload transmission,
Broker rate waiting and response. The 512 MiB upload cap is a size ceiling, not a
promise of completion before the deadline. Downloads use that setting for the
send/header phase and retain a separate 30-second body idle timeout. Compare
`services_describe`'s `maxWaitSeconds` with client/proxy timeouts and allow useful
execution time. No automatic timeout negotiation or retry occurs.

A timed-out request may still be queued or executing because close detection can
be delayed. Reconcile a mutation's outcome before resubmitting it.

An oversized incoming MCP frame ends the stdio session with a non-zero exit;
the client must restart the process. This bounds input buffering even for an
unterminated frame. Other concurrent requests may have uncertain outcomes. Use
the file input mode to keep large payloads out of protocol frames.

## Application presentation defaults

For an HTTP MCP request authenticated by a Broker token issued through an
application, the application can set default output schemas, text copies
and content format. This includes confidential and public registrations
and the shared **Unlisted applications** configuration. A trusted caller
can relay the request with that Broker token and receive the same application
defaults. See
[application MCP configuration](configuration.md#application-mcp-defaults).

The Broker resolves each setting separately on every request.

| Endpoint query | Application setting under `.mcp` | Fallback |
| --- | --- | --- |
| `outputSchemas` | `output_schemas` | `[mcp].output_schemas`, default `off` |
| `includeTextCopy` | `include_text_copy` | `[mcp].include_text_copy`, default `true` |
| `preferredOutputContentFormat` | `preferred_output_content_format` | Service preference, then Markdown |

A query value wins, then the value from the application that issued the
token, then the fallback. An explicit `outputContentFormat` tool argument
still takes precedence over the connection's content preference. Application
defaults are skipped when the issuing application cannot be determined,
its registration is gone or unlisted applications are switched off.
Separately issued invocation tokens, forwarded usernames and identity tokens,
and local stdio use their normal defaults. HTTP MCP refuses forwarded
application keys. A reload applies new defaults to the next request. The
application lookup selects presentation only. It cannot admit or refuse a
request or widen the token, and it does not change the identity source
recorded in audit.

## Tool-result text copies

MCP tool results carry the complete result in `structuredContent`. By default,
`content` also contains a JSON text copy. Rate-limit errors use the Broker's
readable message as their text, and stdio-local errors use a safe message also
available at `structuredContent.error.message`. The text adds no information
that is absent from the structured result.

Clients that consume `structuredContent` can omit the top-level text copy:

```text
https://broker.example/mcp?includeTextCopy=false
https://broker.example/mcp/jira?preferredOutputContentFormat=adf&includeTextCopy=false
```

For local stdio, select the setting when starting the process:

```bash
agent-access mcp serve --include-text-copy=false
agent-access mcp serve --service jira --include-text-copy=false
```

Both overrides accept only literal lowercase `true` or `false`. HTTP resolves
the query, [application default](#application-presentation-defaults), then
Broker `[mcp].include_text_copy` (built-in `true`) on each request. Stdio
resolves command-line option → client `[mcp].include_text_copy` → built-in
`true` at startup and keeps that
selection until restart, including for local errors after a config change.
The control is not an MCP tool argument and has no environment setting.

Use this in the Broker TOML for HTTP MCP, or in the separate client TOML for
stdio. The two configurations are independent; stdio does not fetch Broker defaults:

```toml
[mcp]
include_text_copy = false
```

Reloading the Broker changes subsequent HTTP requests, including requests on
existing sessions. An admitted operation retains its original selection.

With `false`, every tool result has `content: []` and retains the complete
`structuredContent`, `isError` and `_meta`. This includes helpers, denials,
provider failures, rate limits, local file receipts and oversize receipts.
Imported `result.upstreamMcp.content` remains part of the provider payload.
HTTP and JSON-RPC protocol errors remain separate from tool results.

The setting does not change body formats, tool schemas, discovery pagination,
provider calls or saved file contents. HTTP discovery cursors can be continued
with either text-copy setting. Serialized response budgets count the content
actually emitted, so omitting the copy can let a result fit within the same wire
limit. Provider/body limits, Broker-JSON receipt limits and resource-access
limits still apply. The Broker does not detect client support or restore a copy
automatically; configure `false` only for clients that read `structuredContent`.

## Output content formats

Ordinary results retain the Broker JSON envelope in `structuredContent` and the
optional text copy, or in the saved JSON envelope when `outputPath` is used.
Each declared rich-text field contains one `{format,value}`. Markdown is preferred
by default; ADF uses an object value, while Markdown, text and storage use strings.
The text-copy setting is independent of this body representation.

Body-capable action schemas expose optional `outputContentFormat` beside `inputs`.
It is an exact request from the action's supported `markdown`, `text`, `adf` or
`storage` formats. Unsupported selections fail without provider lookup. Omit the
argument to use the connection preference, service preference, then Markdown.
An HTTP connection preference comes from its query or the
[issuing application's default](#application-presentation-defaults).
If the chosen preference is unsupported, the action's declared native format is
used without trying lower preference tiers. Body-free actions ignore preferences
and do not expose the exact argument. Write `contentFormat` and upstream
`bodyFormat` remain provider inputs with their own documented meanings.

HTTP MCP accepts the optional literal `preferredOutputContentFormat` query
parameter:

```text
https://broker.example/mcp?preferredOutputContentFormat=text
https://broker.example/mcp/jira?preferredOutputContentFormat=adf
```

The value must be `markdown`, `text`, `adf`, or `storage`. It can be combined
with `includeTextCopy=true|false` and `outputSchemas=on|off` in any order, with
each key appearing at most once. Empty values or query segments, including a
trailing `&`, duplicate keys, unknown keys, malformed values and encoded key/value
aliases return HTTP 400
before dispatch. Trusted-username ingress retains the audited
`identity_assertion_invalid` admission envelope for malformed queries.
`mcp.public_url` remains query-free. The preference belongs to
each HTTP request and does not mutate session identity or view. Keep the same
preference while continuing paginated discovery; a cross-preference cursor is
rejected.

Stdio uses the client setting `[defaults].preferred_output_content_format`, or
`AGENT_ACCESS_PREFERRED_OUTPUT_CONTENT_FORMAT` when that setting is absent.
`agent-access mcp serve --preferred-output-content-format text` overrides it for
the process. Without a process override, configuration retains its per-call
reload behavior. These preferences are not additional MCP tool arguments.
`actions_describe` reports the effective connection default; the canonical
catalog keeps service defaults.

Retired format settings at startup exit 3 on stderr before protocol output. An
invalid setting introduced by a later stdio reload produces a normal tool error
without dispatch and leaves the process alive. Refresh discovery after upgrading
the Broker: even calls with no format argument receive the new tagged bodies.
See [upgrade requirements](operator-guide.md#output-content-contract-upgrade).

Stdio validates selected values on inline and file-bound successful responses.
Invalid paths, tags or value types produce `isError: true` with a bounded
`response_content_invalid` receipt in `structuredContent` and the optional JSON
text copy.
The receipt preserves known completion, sets `retrySafe: false`, and includes
neither the invalid content nor a fabricated output path. The operation is not
replayed. A server presentation-error receipt with `mutationStatus: "applied"`
means the write
completed but its response could not be produced; do not repeat it.

## Output schemas

MCP output-schema advertisement is selected per connection and is off by
default. Off means MCP output-schema metadata is omitted: no action or helper
tool in `tools/list` carries an `outputSchema`, and `actions_describe` returns
neither `mcpTool.outputSchema` nor `resultSchemas`, including for actions that
are not tools on that connection. Tool names, arguments, results, errors and
receipts are identical either way, as are the caller catalog's
[`resultSchemas`](http-api.md#result-schemas-and-typed-responses), typed OpenAPI
responses and the non-MCP CLI `actions describe` output.

| Transport | Advertise output schemas | Omit them explicitly |
| --- | --- | --- |
| HTTP | `https://broker.example.com/mcp?outputSchemas=on`, likewise `/mcp/<service>?outputSchemas=on` | `outputSchemas=off` |
| Stdio | `agent-access mcp serve --output-schemas on` | `--output-schemas off` |

When the query is absent, HTTP uses the
[application default](#application-presentation-defaults) when available,
then Broker `[mcp].output_schemas`. Stdio uses client `[mcp].output_schemas`.
The built-in value is `"off"` for both transports.
Stdio does not inherit the Broker setting. There is no environment override.

HTTP evaluates the parameter against the admitted configuration on every request
and keeps no session state. Configure an explicit override in the client's
endpoint URL to repeat it on every request. Reloading the Broker default takes
effect on the next request without expiring the session.
The `outputSchemas` value must be exactly `on` or `off`. It can be combined
with `preferredOutputContentFormat=markdown|text|adf|storage` and
`includeTextCopy=true|false`, each key at most once in any order. Malformed
queries are rejected before dispatch; see
[request restrictions](#request-header-and-body-restrictions). It applies alike
to bearer, trusted username and fingerprint connections and never changes
identity, execution context, grants or credentials. Keep `mcp.public_url` at
the query-free `/mcp` base. For example, this client URL advertises schemas,
prefers text bodies and omits the duplicate text copy:

```text
https://broker.example.com/mcp?outputSchemas=on&preferredOutputContentFormat=text&includeTextCopy=false
```

The corresponding stdio startup options compose in the same way:

```bash
agent-access mcp serve --output-schemas on --preferred-output-content-format text --include-text-copy=false
```

Proxies must forward the query unchanged; a relay that caches tool definitions
or pools upstream sessions must keep the schema and content-preference
selections apart. Tool-list cursors bind both,
so changing either effective selection requires restarting listing without a
cursor. This includes a changed Broker default when the request omits the
schema override; an explicit unchanged override retains its cursor.
Text-copy selection does not affect cursors. Both transports limit page bytes,
so their page boundaries can differ between selections. The stdio option requires an
explicit value and is fixed for the process lifetime,
including across configuration and token rotation.

Scoped readiness and import publication always measure the schema-bearing
projection against `mcp.max_catalog_bytes`, so a catalog near that budget can
be unavailable even to connections that omit output schemas.

With output schemas selected, every action tool whose action declares result
schemas, and each of the six discovery helpers, advertises an MCP
`outputSchema` describing the `structuredContent` that tool returns:
successes, denials, failures and local file receipts. Every built-in provider
action and imported action declares them; imported actions use their adapter's
wrapper (below). A tool for an action without result schemas omits
`outputSchema`.

The root is an object whose `anyOf` lists one complete alternative per
delivery shape:

| Tool | `structuredContent` alternatives |
| --- | --- |
| HTTP MCP action | Broker envelope; HTTP MCP failure |
| Stdio JSON or upload action | Broker envelope; local file receipt; local tool error |
| Stdio download action | Download receipt with the metadata `result`; Broker envelope; local tool error |
| HTTP MCP helper | Discovery result; HTTP MCP failure |
| Stdio helper | Discovery result; local file receipt; Broker error envelope; local tool error |

- The Broker envelope requires `agentRequestId`, `brokerRequestId`, `decision`
  (`allow`, `deny` or `error`), `service`, `action` and `resourceScopes`, with
  optional `reasonCode`, `reason`, `result` and `error.message`. It carries
  allowed results, denials and execution errors alike. The Broker's own
  admission refusals use the reserved `broker` service without `result`.
- An HTTP MCP failure has `error.message`, optional `error.code` and no action
  result: a tool error (`mcp_tool_error`), an admission failure without a
  Broker envelope, or an oversized
  result (`mcp_response_too_large`) with correlation IDs, `brokerOutcome`,
  `execution` and `retrySafe: false`; see [the HTTP endpoint](#http-endpoint).
- A local file receipt reports a response saved through stdio `outputPath`, or a
  failed save: `operationStatus`, request identifiers, the compact mutation
  fields and `output`, as described in [tool arguments](#tool-arguments). A JSON
  receipt never repeats `result`; a download receipt keeps the metadata
  envelope's `result`.
- Local stdio adapter errors, such as an invalid argument or an unreadable
  request file, have `isError: true` and `structuredContent.error.message`.
  Disabling text copies preserves this structured error.

Use `mcpTool.inputSchema` to locate tool arguments, including the provider's
fields inside `inputs`. Use `mcpTool.outputSchema` to locate delivered fields
inside `structuredContent`. For an inline action response, the action payload
is at `structuredContent.result`; check `isError`, `decision` and `error` before
using it. Helpers and receipts have the separate shapes above, and a denial or
error may omit `result` or carry failure details. The `result` schema is the
union of:

- the success payload, with selected `{format,value}` objects at the declared
  `bodyFields`: `adf` has an object value, while `markdown`, `text` and `storage`
  have string values;
- the action's own failure payload, when it declares one, merged with the
  shared failure fields: native fields on denials, errors and mutation receipts,
  or selected bodies on an allowed result that undergoes presentation;
- the shared failure fields alone: mutation receipts (`mutationStatus`,
  `retrySafe`, `verificationStage`, `safeLocators`), `executionState`,
  `deadlineKind`, upstream rate-limit details (`limitScope`, `service`,
  `retryAfterSeconds`, `retryAt`) and `hints.upstreamResourceOwnership`.

Provider payload schemas cover every supported configuration and input of the
action. Composed schemas cover all four concrete content formats so a valid
preference-selected response can use a newly enabled native format after
discovery. Exact format arguments remain limited by the current action's
`outputContentFormats`. Schemas preserve optional and nullable body owners/fields;
`ownerEquals` predicates leave nonmatching fields in their native shape. A
declared field can be absent from a particular result; `required` lists only
fields that are always present. Objects are open: validators accept fields the
schema does not declare, and clients should tolerate them. Clients that validate
`structuredContent` against `outputSchema`, including on `isError` results,
accept every shape the Broker delivers. Refresh tool discovery after
upgrading the Broker.

Imported actions advertise a wrapper fixed per adapter and output kind:
`result.upstreamMcp`, `result.upstreamHttp` or `result.upstreamCommand`, with
optional write receipt fields on success and `toolDispatched` or
`operationDispatched` on failure. The upstream content stays open whatever the
accepted output schema, declared responses or read classification, so accepting
or refreshing an import does not change the advertised schema. See
[imported MCP](imported-services.md#invocation-and-outcomes),
[OpenAPI](imported-openapi.md#results-and-execution) and
[command](command-imports.md#the-response) results.

With output schemas selected, `actions_describe` returns an executable action's
schema as `mcpTool.outputSchema` and omits the catalog's duplicate
`resultSchemas`; an action without a tool on that connection, such as a download
on HTTP MCP, keeps
[`resultSchemas`](http-api.md#result-schemas-and-typed-responses). Helper
schemas type the discovery objects and leave schema-valued fields, such as
`inputSchema`, `outputSchema`, `resultSchemas` and `documentation`, open.

## Sensitive data and errors

Catalog-declared sensitive inputs cannot be supplied inline. Use `requestFile`
or a declared local source:

```json
{
  "inputs":{"project":"team/repository","webhookId":12},
  "secretSources":[{
    "pointer":"/inputs/token",
    "source":{"type":"file","path":"/home/me/.secrets/webhook-token"}
  }]
}
```

The precise action fields and sensitive pointers come from the tool schema.
Sources may be `file` (absolute path) or `env` (variable name); stdin sources are
unavailable. Secret sources have a 1 MiB limit. Tools that deliberately issue
credentials retain their sensitive-output pointers in
`_meta["agent-access/sensitive-output-pointers"]`. That metadata is advisory:
clients may still display or retain returned tokens, so use such tools only in
clients suitable for that workflow.

Broker denials and execution failures are MCP tool errors with the broker's
structured envelope. Local argument validation and broker HTTP failures return
safe tool errors without terminating the server; unavailable tool names are protocol
errors. Catalog/config failures fail discovery rather than advertising stale
permissions. HTTP redirects are rejected, preserving the broker identity
boundary.

### Rate limits

Optional Broker `max_wait` holds the same tool call in a FIFO queue for its
principal/service before execution. Waiting retains existing request/response
slots and consumes no rate unit until admission. HTTP MCP waiting and execution
share one absolute operation deadline; REST-backed stdio uses its configured
HTTP timeout and the Broker's existing ingress deadline. Do not resubmit calls
that remain pending.

If the absolute deadline is already elapsed during initial admission, before a
rate grant or queue insertion, HTTP MCP returns a tool error with
`operation_timeout`, `executionState: "not_dispatched"`, `retrySafe: true` and
`deadlineKind: "operation"` in the original action's result and audit.
The underlying Broker status is 504; native HTTP MCP retains HTTP 200 JSON-RPC
tool-error delivery. REST-backed stdio preserves `body_malformed` (HTTP 400)
with the same proof and
`deadlineKind: "body"`. The outcome is the same before, during or just after the
initial rate-settings read and consumes no rate unit. An actually queued deadline
expiry or a future FIFO turn that cannot fit still produces the existing
`rate_limited` tool error (Broker status 429). Only the correlated complete proof
establishes no dispatch; timeouts without it remain uncertain. It does not
guarantee unchanged access or
configuration for a later attempt, and neither transport retries automatically.

A tool call rejected with Broker status 429 is a tool error. For `rate_limited` (a
Broker limit on how often you may invoke the service) and
`upstream_rate_limited` (the upstream service throttled the request), both the
local stdio adapter and the Broker's HTTP MCP endpoint, when text copies are
enabled, make the tool error's text the Broker's message, which names the service
and the wait, for example
`jira is rate limiting requests. Retry after 30s (at 2026-09-25T14:03:30Z).`
HTTP MCP does so whether the Broker refused the call at admission or the
upstream service throttled it after dispatch. The complete envelope stays in
structured content. Broker admission limits use the reserved
`broker/request.admit` tuple without `result`; upstream failures may include
`result.retryAfterSeconds`/`result.retryAt` when the wait is known. With
`outputPath`, the destination is left untouched. `concurrency_limited` keeps the
ordinary JSON text when text copies are enabled. With `includeTextCopy=false`
(or stdio `--include-text-copy=false`), all these errors have empty `content`;
their complete structured envelope is unchanged.

Agents should wait the reported duration (or retry later when it is absent)
before retrying, and must not retry in a loop. A validated, correlated
`broker/request.admit` tuple proves the request was not dispatched. An upstream rate limit
never claims that: a multi-step action may already have completed earlier
upstream calls, so inspect any reported outcome (such as `mutationStatus`)
first. Retry timing honors accepted waiters. On `concurrency_limited`, wait for
capacity without resubmitting in-flight requests, including rate waiters; this
rejection has no `Retry-After`. Neither transport retries automatically.

Stdio cancellation drops its local HTTP future. The Broker removes pending rate
admission without a charge or dispatch when it observes abandonment; HTTP MCP
explicit cancellation reaches its admission owner directly. Observed cancellation
before admission returns `operation_cancelled` with `executionState:
"not_dispatched"` and `retrySafe: true`. Runtime publication and shutdown likewise
cancel pending admission. Connection loss detection can be delayed, so local
cancellation or timeout alone does not prove that outcome. After admission,
existing operation ownership and explicit-cancellation dispatch checks apply;
delivery loss does not roll back a mutation. Reconcile an uncertain outcome
before retrying. Closing stdin ends the server; diagnostics use stderr.

## Validation

`cargo test -p agent-access --bin agent-access mcp::` covers prepared replies,
transport framing, opaque cursors, local file and secret handling, multipart
uploads, verified downloads and safe errors. See also the
[prepared discovery checks](testing.md#prepared-stdio-discovery).
`cargo test -p agent-access --test mcp_stdio` drives the real stdio binary
against HTTP services, including the real Broker's policy enforcement.
`cargo test -p agent-access --test mcp_cancellation` checks
in-flight cancellation, no retries, and completed tool replies after
`2026-07-28` discovery.
Use the repository's build-service wrapper when available.

Gmail’s eleven JSON actions are available through both MCP transports when granted.
Account linking remains a browser
management operation. Mail is untrusted data. See [Gmail](providers-gmail.md).


## Imported MCP actions

Use the caller-filtered catalog for the service/action names and accepted schemas of
imported MCP tools. These are action-only grants without resource scopes. Results
preserve MCP content as JSON under `result.upstreamMcp`; images/audio remain bounded
JSON and resource links are not fetched. The entire opaque payload is catalog-marked
sensitive, including reads, so output markers cover private data as well as secret
exports. Writes are reported as applied but unverified on upstream success; failures
after dispatch may be uncertain and are never automatically replayed. Saving a local
response is separate from operation success. See the imported-services guide in
`docs/imported-services.md` for administrative setup and supported protocol limits.

Imported MCP services may use personal OAuth through the existing browser Connect
flow when the operator configures the supported `mcp_oauth` profile. The human
needs self-service enabled and a matching active `per_user` action grant, assigned
directly or through a current group; separate credential rights are not required.
Connecting does not expand Broker invocation access. A connection error requires
user/operator action; agents never receive OAuth refresh tokens or replace a
personal connection with a shared credential. See `docs/imported-oauth.md`.

Imported OpenAPI operations use the same discovered action interface. Follow their
accepted input schemas: parameters are separated into `path`, `query`, `headers`
and `body`. JSON results appear under `result.upstreamHttp`, marked sensitive;
write receipts retain `applied_unverified` or unknown outcomes. Never replay an
uncertain operation to retry authentication or local file saving. See
`docs/imported-openapi.md` for administrative setup and the supported profile.

## Trusted caller admission

HTTP MCP uses the [trusted-caller contract](trusted-callers.md) for exact username
bindings or registered fingerprints. Username mode is unique to HTTP MCP; the
existing fingerprint contract also serves ordinary HTTP invocation and Git.
A caller credential alone never authenticates the human. Attested sessions pin
the original proof and loaded caller security epoch alongside principal, context
and service view. Caller removal or secret/security changes invalidate sessions;
ordinary grant/group changes are reauthorized on the next request. Stdio clients
continue through their ordinary Broker REST ingress. See
[identity lifetime](#trusted-identity-and-session-lifetime).
