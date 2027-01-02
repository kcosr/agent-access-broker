# Agent Access Broker — Architecture and runtime contract

For trusted username authentication on HTTP MCP, registered fingerprint identity
on existing invocation surfaces, explicit managed bindings, shared
identity-access pause and per-path Enabled and Read-only controls, see
[managed identity](managed-identity.md). Named callers
authenticate attesters; Broker resolves humans and applies current permissions.
Issued Broker tokens retain their independent authorization boundaries.

This document is the architecture and conceptual contract for the Agent Access
Broker. It describes the credential boundary, the request lifecycle, the split
between the core engine and the providers, the naming contracts, and the
identity, policy, credential, audit, limits, egress-proxy, gateway, and security
models.

HTTP routes and response envelopes are detailed in
[docs/http-api.md](http-api.md); the CLI is in [docs/cli.md](cli.md);
the local stdio MCP adapter is in [docs/mcp.md](mcp.md);
configuration keys are in [docs/configuration.md](configuration.md); per-provider
behavior is in [docs/providers.md](providers.md); the broader agent containment
and egress-boundary rationale is in [docs/security-model.md](security-model.md);
managed-store database, encryption, and audit database details are in
[docs/database.md](database.md). Writing a native provider is covered by the
[provider SDK guide](provider-sdk.md), and building another distribution from
the host by the [downstream assembly guide](downstream-assembly.md).

## Gateway protocol ownership

The provider SDK defines linked gateway registrations and bounded request plans.
Core builds a separate protocol map from selected registrations and validates each
service descriptor, destination, credential capability and policy boundary. A module
classifies a sanitized request head into a declared action and final resource scopes,
then inspects a bounded body prefix before returning a relative forwarding plan.
The host preserves inspected bytes and owns transport, TLS/proxy selection,
credential presentation, admission, unread-body disposal and terminal audit.

`agent-access-git-http` implements Git paths, packet parsing, ref restrictions and
credential-verification advertisements. Core and host have no production dependency
on that module; the standard assembly selects it. Protocol modules never dispatch
through the ordinary provider invocation map. See the
[gateway contract](provider-sdk.md#gateway-protocols).

## MCP connection views

Aggregate and service-specific MCP connections use the same selection rules
for listing, canonical dispatch targets and action details. `/mcp/<service>` and
`mcp serve --service <service>` select an immutable view and preserve raw provider
names; transport mode independently determines local-file capabilities. Pure
adapter naming hooks derive imported names from accepted metadata. Readiness is
computed before caller filtering and published with the immutable runtime.
Each HTTP request resolves name conflicts over the caller's visible actions.
HTTP routes share one endpoint and bind sessions to the view.
Output-schema advertisement is a
third, per-connection projection dimension. For each admitted HTTP request,
the Broker takes `outputSchemas` from the query first, then from the issuing
application's `.mcp` setting for a Broker token issued through an application,
then from Broker `[mcp].output_schemas`. Stdio resolves
`--output-schemas` over client `[mcp].output_schemas` once at startup. Both
built-in defaults are off. Presentation-default reloads preserve HTTP sessions
and admitted selections; stdio retains its selection until restart. When selected, a tool
whose action declares result schemas advertises an `outputSchema` that core
composes from the catalog entry for its transport and helpers carry core-owned
schemas. The Broker prepares stdio tools even when HTTP MCP is disabled.
It retains HTTP tool definitions when that listener is enabled. Readiness
and publication budgets measure both transports with output schemas enabled.

For [prepared stdio discovery](http-api.md#prepared-stdio-discovery), the
Broker selects visible tools and resolves naming conflicts on each request.
It returns one page, a single tool's invocation metadata or one action detail.
A continuation binds the next position to the caller, execution context,
connection view, presentation options and ordered tool fingerprints. The
runtime keeps the signing key across managed edits. A file reload or restart
replaces it. The CLI validates the selected target before handling local
files or secrets. The normal invoke route checks current authority again.
See the [MCP contract](mcp.md) for connection setup, naming, readiness and transport
boundaries.

## Contents

- [Purpose and the credential boundary](#purpose-and-the-credential-boundary)
- [Workspace and crate responsibilities](#workspace-and-crate-responsibilities)
- [Naming contracts](#naming-contracts)
- [Provider model](#provider-model)
- [Request lifecycle](#request-lifecycle)
- [Identity model](#identity-model)
- [Policy model (deny-by-default)](#policy-model-deny-by-default)
- [Credential model (service, per_user, lookup)](#credential-model-service-per_user-lookup)
- [Persistent storage model](#persistent-storage-model)
- [Audit and redaction model](#audit-and-redaction-model)
- [Observability and correlation](#observability-and-correlation)
- [Operational limits](#operational-limits)
- [Egress proxy model](#egress-proxy-model)
- [Dynamic config reload](#dynamic-config-reload)
- [Process shutdown](#process-shutdown)
- [Security posture](#security-posture)

## Purpose and the credential boundary

The broker mediates agent and user access to upstream services — Jira,
Confluence, CloudBees CI, GitLab REST, Gmail, Teams, reviewed imported MCP/OpenAPI
services, and host-matched Git HTTP gateways — so that the caller never holds
the broker-selected execution credential. The broker
resolves and holds the secret material; the CLI and any other client receive
only the authorized result.

The broker also provides an agent-specific capability boundary. Native service
permissions answer which user or service account may access a project, space, or
API. Broker policy answers the additional agent question: which non-deterministic
tool may exercise which service action, on which resolved resource scope, with
which validation, limits, credential mode, and audit trail.

Agents use a stable service/action interface instead of choosing between vendor
CLIs, raw REST endpoints, tenant URLs, gateway URLs, and API versions. Provider
code owns service-specific `/v1/invoke` details and converts them into
broker-scoped operations. Gateway code owns host-matched protocol traffic such
as Git smart HTTP and classifies it into the same service/action/scope policy
model before upstream credentials are selected.

The execution credential exists only inside the `ProviderInvocation` handed to a
provider for a single call. It is never placed in the response to the caller,
never serializes, and its `Debug` representation shows only the credential kind
(`ExecutionCredential { kind: "bearer_token", .. }`). The same redaction applies
to proxy credentials (`EgressProxyConfig`). The provider cannot read the
material either: static credentials and delegated access have no plaintext
accessor. The provider hands an opaque `UpstreamAuthorization` to the upstream
client's send method, and the client adds the sensitive header to the request
it builds immediately before dispatch, so the provider never holds a request
carrying the credential (see
[static credentials](provider-sdk.md#static-credentials)).

Execution credentials are resolved only **after** identity admission, scope
resolution, deny-by-default policy authorization, and credential-mode selection
have all succeeded. No credential is touched on a path that has not first cleared
authorization, except for the minimal pre-authorization metadata lookup used to
resolve Jira, Confluence, and GitLab REST scopes. That lookup uses either a
separate read-only lookup credential or the caller's per-user credential
according to the policy shape described under
[Credential model](#credential-model-service-per_user-lookup), and only once a
candidate grant exists.

## Workspace and crate responsibilities

The Rust workspace's crates share one workspace version, and the repository
also includes a same-origin browser portal frontend:

- **`agent-access-provider`** — the backend contract: service descriptors
  (`descriptor.rs`), resource types (`resource.rs`), the `Provider` trait and
  its invocation, result, and error types, standard reason codes and the subset
  providers may report (`reason.rs`), provider-owned domain reasons and the
  reason handles errors, streams, and traces carry (`domain_reason.rs`), the
  hook contract the host checks provider outcomes against (`contract.rs`),
  upstream throttling (`upstream_rate_limit.rs`: bounded `Retry-After` parsing,
  the shared `upstream_rate_limited` error, and the applied-unverified
  `mutation_verification_failed` for throttling after an applied write), the
  OAuth dialect contract (`oauth_dialect.rs`), delegated credentials
  (`delegated.rs`), and the host services backends use: upstream HTTP clients
  (`upstream.rs`), egress declarations and sanitized routes
  (`egress_config.rs`), upstream allowlists, correlation headers, upstream
  trace events (`trace.rs`), and opaque token signing (`signing.rs`). Its
  crate root exports every supported item explicitly, with presentation items
  only under `presentation`. Its public `host` module (`host.rs`) holds the
  host cooperation ports: the upstream client factory contract and the build
  context, the values only the host constructs for providers (scope requests,
  static execution credentials, admitted requests, spooled body parts and the
  final invocation), the initial correlation, hook and deadline scopes,
  service-scoped signer wrapping, delegated-lease wrapping and the host-origin
  failure port. `deps` re-exports the third-party types and macros those
  signatures name. The SDK resolves no secret references, loads no TLS files
  and reads no process environment.
- **`agent-access-core`** — the library: the request runtime
  (`runtime.rs`), the audit writer and its storage backends
  (`runtime/audit_jsonl.rs`, `runtime/audit_sqlite/`, `runtime/audit_postgresql/`),
  the PostgreSQL audit schema and roles (`postgresql/audit.rs`), audit queries
  (`audit_query.rs`), the backend registry (`backends.rs`), the managed
  credential store (`managed_store.rs`), config parsing and validation, host
  secret-reference resolution (`config_error.rs`), host network construction
  (`network.rs`: outbound TLS trust, egress proxy selection and the per-caller
  upstream client factories), and the response envelope types (`lib.rs`). It
  contains no backend and does not re-export the backend contract; the host,
  the binary, and the CLI depend on `agent-access-provider` directly. Its
  internal `imports` module owns the import adapter contract: imported
  service/action definitions, bounded import schemas, the `ImportedAdapter`
  seam, and the opaque `ImportedAdapterRegistration` that the shipped adapter
  crates build with an internal free function. That contract is Broker
  implementation, not a provider-author interface. Its required, offline
  `ImportedAdapter::result_schemas` states each accepted invocation action's
  result schemas: a wrapper fixed per adapter and output kind, with upstream
  payloads as open leaves whatever the accepted output schema, declared
  responses or read classification, so refresh and re-acceptance never change
  them. Core attaches them to the imported descriptor; an adapter error refuses
  acceptance or publication, and leaves a loaded import unavailable
  (`ActionPlanInvalid`). Gateway actions are never asked and carry none.
- **Import adapter crates** — `agent-access-mcp-upstream`,
  `agent-access-openapi-upstream` and `agent-access-command-import` implement
  the internal import contract and depend on core. Each exports
  `registration()`; the binary selects imports only through it. The MCP
  registration contributes its `mcp_oauth` companion dialect as the
  import-authentication role, and selecting that dialect again is rejected as a
  duplicate. OpenAPI and command imports declare no companion. Command imports
  use `command:<name>` endpoints approved in `[command_imports]`; core passes the
  approved entry and the accepted service metadata to the adapter, and runs a
  command import's calls through its command hook with a core-built request
  instead of `Provider::invoke`. Every `describe`, `invoke` and `verify` run
  starts one process under a supervisor holding a slot of the command's
  concurrency budget. Core keeps the budgets in a command registry that each
  runtime generation inherits, as it does import dispatch fences, so every
  import and generation of a command shares one budget; the fence also
  changes when the command's `[command_imports]` entry does.
- **`agent-access-content`** — rich-content formats shared by backends:
  bounded ADF, Confluence storage, and GitLab Markdown rendering; bounded
  Markdown/plain-text conversion into those formats; and attribution footers.
- **Backend crates** — `agent-access-jira`, `agent-access-confluence`,
  `agent-access-gitlab`, `agent-access-cloudbees-ci`, `agent-access-gmail`,
  `agent-access-teams`, `agent-access-sonarqube`, and the development
  `agent-access-fake` depend on `agent-access-provider` (Jira, Confluence, and
  GitLab also on `agent-access-content`; Jira and Confluence on
  `agent-access-atlassian`), never on core; the broker binary registers them.
- **`agent-access-conformance`** — a test-only backend (not published, not
  linked by the broker binary) that uses every extension point of the backend
  contract; broker acceptance tests register it to prove a backend needs no
  host changes. See the [conformance reference](provider-sdk.md#conformance-reference).
- **`agent-access-atlassian`** — a native module crate: the `atlassian` OAuth
  dialect, which the broker binary registers, and the helpers shared by the
  Jira and Confluence backends: the vendor-level token profiles, the one route
  classifier that sends each credential to the route its token type selects
  (tenant host or Atlassian gateway) and refuses one without a route,
  route-coverage validation per credential source, request authorization, the
  tenant/gateway client routes, the route fingerprint their relayed
  continuations bind, and the credential binding (`bind_atlassian_access`) of
  every continuation and draft handle.
- **`agent-access-broker-host`** — the broker host library: module
  composition (`BrokerComposition`), the application (`BrokerApplication`:
  command parsing, configuration validation, audit verification, and the
  `serve` lifecycle with listeners, signals, reload, and bounded shutdown), HTTP
  routers, request decoding, host-matched gateway dispatch, source/proxy-chain
  derivation, dynamic config reload, management routing, HTTP MCP serving, and
  Microsoft membership renewal (`membership_renewal.rs`, with the ID-token
  validator it shares with sign-in in `oidc_id_token.rs`).
  It depends on core and never on a backend or import adapter. Its public API
  is the composition, the application, the assembly identity and the build
  status; its routers and reload and runtime state are private, so other
  crates, including their tests, start a broker only through the application.
  The `test-support` feature adds `test_support::IsolatedBroker`, which runs a
  composition through that same startup, reload and drain for acceptance
  tests.
- **`agent-access-broker`** — the service binary: a thin assembly that selects
  the modules it links (`composition()` in `backends.rs`), stamps its assembly
  identity and the release commit of its workspace modules (`build_identity()`
  in `build_info.rs`), and runs the host application (`main.rs`). Its library
  exports only those two functions, which the binary and the acceptance tests
  pass to the host. The host checks that identity against the composition and
  derives the build status served at `/v1/broker/status`.
- **`agent-access`** — the CLI binary that lowers commands to broker HTTP calls
  (`main.rs` plus integration tests under `tests/`).
- **`apps/portal`** — the React browser management portal built into static
  assets and served from the broker public listener when `[portal]` is enabled.

Core owns the engine and the conceptual contract. The host owns the network
surface and the process lifecycle; the broker binary selects the modules it links. The CLI never sees broker-held execution
credentials and never makes authorization decisions; it is a thin client over the broker's HTTP API.

Crate dependencies follow those roles. An assembly, upstream or downstream,
links the host and the modules it selects; providers depend only on the SDK and
ordinary helper libraries:

```mermaid
flowchart TD
    Assembly[agent-access-broker assembly] --> Host[agent-access-broker-host]
    Downstream[Downstream assembly] --> Host
    Assembly --> Natives[Native provider crates]
    Downstream --> Natives
    Downstream --> Own[Downstream provider crates]
    Assembly --> Adapters[Import adapters: MCP and OpenAPI]
    Downstream --> Adapters
    Host --> Core[agent-access-core]
    Host --> SDK[agent-access-provider SDK]
    Adapters --> Core
    Core --> SDK
    Natives --> SDK
    Own --> SDK
    Natives --> Helpers[Helper: content]
    Helpers --> SDK
    Reference[Conformance reference, tests only] --> SDK
    CLI[agent-access CLI] --> Core
    CLI --> SDK
```

Every workspace crate declares one role (`sdk`, `core`, `host`, `assembly`,
`cli`, `native`, `reference`, `adapter`, or `helper`), and
`node scripts/check-crate-boundaries.mjs` rejects dependency edges that cross
them: the SDK depends on no workspace crate, natives, the reference and helpers
never reach core, the host, an assembly, the CLI or an adapter, and the
production closures of core and the host contain no native, adapter or
reference crate. See [testing](testing.md) for the exact rules, the
[provider SDK guide](provider-sdk.md) for the supported provider surface, and
the [downstream assembly guide](downstream-assembly.md) for building another
distribution.

At run time, requests flow through those components:

```mermaid
flowchart LR
    Agent[Agent or user] --> CLI[agent-access CLI]
    Agent --> Http[Direct broker HTTP client]
    CLI --> Broker[Broker host application]
    Http --> Broker
    Broker --> Core[agent-access-core runtime]
    Core --> Jira[Jira provider]
    Core --> Confluence[Confluence provider]
    Core --> HttpSvc[Reviewed imported MCP/OpenAPI adapters]
    Broker --> Gateway[Git HTTP gateway dispatch]
    Core --> Store[Managed store]
    Core --> Audit[Audit store: PostgreSQL, SQLite or JSONL]
    Jira --> Upstream1[Jira API]
    Confluence --> Upstream2[Confluence API]
    HttpSvc --> Upstream3[Operator-approved upstream]
    Gateway --> Upstream4[Git upstream]
```

### Composition and process lifecycle

An assembly builds one `BrokerComposition` from the native registrations,
OAuth dialects and import adapter registrations it links. Building validates the
selections together and produces an immutable registry that every command and
runtime generation shares; nothing rebuilds it later. `BrokerApplication::new`
checks the assembly's [identity](#assembly-identity) against the composition
and derives the build status. `run_from_env` then owns command parsing,
logging, the Tokio runtime, `config validate`, `audit`, `store` and `serve`, and
returns an exit status instead of exiting: `3` for an invalid composition,
identity or configuration.

`serve` loads and validates the configuration through the selected parsers,
acquires the state locks, builds the first runtime generation (each configured
provider is built for it), then binds the listeners and starts serving. A
[reload](#dynamic-config-reload) validates a candidate configuration and builds
a new generation within the same composition; operations keep the generation
that admitted them. Changing what is linked requires a new build and a restart.
[Shutdown](#process-shutdown) drains listeners, closes HTTP MCP sessions, then
drains operations, command-import processes and audit within a bounded budget.

### Listener transport

The host owns one public listener and an optional gateway listener. Each uses
HTTP by default or HTTPS when its `serve` certificate-chain and private-key
options are set. Transport selection preserves the listener's existing router,
state, middleware and MCP endpoint ownership; the gateway never acquires public
routes. Addresses, transport mode and file paths are process settings, while
replacement file contents participate in ordinary configuration reload.

The host loads bounded PEM files and prepares Rustls server configurations with
the explicit ring crypto provider, TLS 1.2/1.3, no client-certificate
authentication and ALPN for HTTP/2 and HTTP/1.1. A handshake captures only its
selected immutable TLS identity from the active runtime snapshot; it does not
hold an old runtime or state locks for the connection's lifetime. Neither
certificate loading nor key parsing occurs on the request path. Clients own
issuer trust, hostname and validity-period verification.

Each listener owns its handshakes, connection tasks and Hyper child tasks. A
five-second timeout and 64-handshake capacity bound pending TLS work; excess
accepted sockets close without spawning waiting tasks. The handshake permit is
released before established HTTP service begins. ALPN selects the HTTP protocol,
and a TLS connection without ALPN uses HTTP/1.1. The existing tracked connection
server preserves request-lifetime and HTTP/2 stream cancellation, streaming,
upgrades and the original TCP peer address. Graceful shutdown cancels incomplete
handshakes, drains established work and joins tasks on forced cancellation.
See [listener TLS](operator-guide.md#listener-tls) for the operator contract.

### Core vs provider responsibilities

The core runtime owns identity admission, the lookup-before-policy gate, scope
resolution orchestration, deny-by-default policy selection, credential
resolution, audit, redaction, limits, and the egress-proxy decision. A provider
owns its action catalog, its input schemas, its locator and key grammar, its
query-language parsing and canonical re-emission, and the construction and
execution of the upstream request given a resolved scope set and an execution
credential. The provider receives an already-resolved, already-authorized scope
set; it does not consult policy.

### Managed HTTP gateway imports

An OpenAPI import has one immutable exposure mode. `openapi_http` publishes
Actions/tools; `openapi_gateway` publishes a host-matched HTTP protocol. The
operator reserves the exact service identity, gateway hosts and upstream base in
`imports.gateway_bindings`. The import also passes the independent destination
allowlist. Reserved hosts remain owned while a service is absent, disabled or
unavailable, and static and managed bindings share one generation's host index.

`agent-access-openapi-gateway-import` owns source acquisition and the internal
adapter contract. `agent-access-openapi-common` supplies the bounded document
compiler, versioned plans and route guards. The separately selected
`agent-access-openapi-gateway` module builds a protocol from the complete
retained manifest and accepted action states. It compiles route matching once
at publication. Core publishes that protocol in its gateway map, without an
invoke provider or a dependency on the implementation crates.

The durable route universe includes unaccepted, unsupported and historical
paths. Matching selects the most specific path before checking its method and
action state; denial cannot fall through to a broader template. Source refresh
publishes guards, preview and quarantine atomically. Admitted requests retain
their original generation and must pass its dispatch fence before forwarding;
refresh never rebinds an old request to a replacement action or destination.

The host revalidates the original caller identity against current authority after
awaited preparation. Changing the managed database retires the
original import generation; publication during the asynchronous identity read
also refuses the request before sending. Personal selection atomically captures credential material with its
row ID and material version, then checks metadata again before sending. Removal,
disable, replacement or rotation refuses that prepared request without reading a
successor credential; encryption-key rewrap preserves its material identity.
Already-forwarding transfers retain their original snapshot to completion.

These imports authorize whole operations without inferred resource scopes.
The selected upstream mode is explicitly anonymous or static Basic, Bearer or
header-key presentation. Personal credentials never fall back to shared
credentials. The protocol sees sanitized inputs and returns a relative plan;
the host injects opaque authorization and streams raw bytes under shared
admission, transfer and audit ownership. Request-body and response schemas are
documentation, not field-level enforcement. See the
[setup guide](http-gateway-setup.md) and
[managed import contract](imported-services.md#openapi-http-gateway-imports).

## Naming contracts

- **Service names** match `^[a-z][a-z0-9_-]{0,62}$`. The built-in providers are
  `jira`, `confluence`, `gitlab`, `cloudbees_ci`, `sonarqube`, `gmail`, and
  `teams`. Git gateway services and the test-only `fake` provider use the same
  grammar.
- **Identity source names** match `^[A-Za-z0-9._-]{1,128}$` and must be unique.
  `browser-session` is reserved in any letter case for portal sign-in sessions.
- **Policy subjects** are `user:<principal>` or `group:<group>`;
  `user:anonymous` and `group:anonymous` are ordinary subjects with no special
  treatment.
- **Request-id header** `X-Agent-Access-Request-Id` is required on every `/v1`
  endpoint except `/v1/healthz` and `/v1/readyz`, and must be `1..=128` chars of
  `[A-Za-z0-9._-]`.
- **Provider keys/locators** follow per-provider grammars (Jira project/issue
  keys, Confluence page/space/attachment IDs); see
  [docs/providers.md](providers.md).

There are no `/v1/providers/*` typed routes. Typed CLI commands (for example
`jira issue view`) lower to `POST /v1/invoke/{service}/{action}`; no typed HTTP
routes are registered on the broker.

## Provider model

A provider advertises a set of **actions**, each carrying its **scope types**
and its **credential modes** (`service`, `per_user`). The runtime asks a provider
to resolve scopes for an action, then authorizes the resolved scope set against
policy, then asks the provider to execute.

### Backend registration

The broker binary selects the modules it links through `composition()` in the
broker crate: native backends, OAuth dialects, and import adapters (as the
opaque registrations their crates' `registration()` returns), validated once
into an immutable `BrokerComposition` that every command and runtime
generation shares. Building it rejects invalid identifiers and duplicate
backend kinds, resource types, dialects, and adapters; an import's companion
dialect counts as selected, so selecting it again with `.oauth(..)` is a
duplicate. Each `BackendRegistration` is a `static` built with its `const`
constructor and builder methods. It names the declaring package (name and
version, captured with `module_metadata!()`), a kind, the resource types the
backend defines, a strict parser for its `[providers.<kind>]` table, and whether
it is a development fixture. OAuth dialect and import adapter registrations
carry the same package metadata. Parsing a configuration routes each provider table
to its backend's parser and rejects unregistered kinds; the registry also
supplies the resource type registry (the broker's own `git_repository` type
plus every backend's types, in registration order). Each runtime generation
builds its effective registry from it and from the resource types its imports
accepted, recording which backend, import, or the broker owns each type; the
generation publishes that registry together with its imported catalog, service
descriptors and policy snapshot, and a type's owner validates the private
attribute values of its resources. Startup builds the registry from stored
import metadata before it validates stored resources. Development fixtures are
ordinary registrations: the binary selects the `oauth_stub` records backend
last, so its `oauth_collection` type lists last, and selects the `stub` OAuth
dialect alongside the production dialects. An empty registry has neither.
A parsed table is a `BackendConfig`: it validates itself against a narrow view
of the rest of the configuration (deployment environment, broker limits, and
the credential kinds configured for its service), derives its service
descriptor, lists its egress proxies for startup preflight, and builds its
provider from a `BuildContext`: limits, the host's upstream client factory,
attribution, and the optional stable signing key, scoped to the backend's
service so one backend's tokens never verify for another. Building is
synchronous and offline: it prepares clients and capabilities but never
contacts an upstream, verifies a credential or refreshes OAuth. A failure is a
`ProviderBuildError` carrying safe configuration diagnostics; when the host's
own network construction failed, the host keeps its cause, such as a missing
proxy credential reference. Configuration parsing, validation, and provider
construction never name a backend kind; development fixtures additionally
require `deployment.enable_fake_service`.

Backends reach their upstream through `UpstreamClient`s built through that
factory, which apply the rules every backend shares. A backend declares each
client's label, base URL, egress declaration (ordinary routing with its
configured service proxy, or the literal-loopback request described under
[Egress proxy model](#egress-proxy-model)) and profile; core constructs the
client with the generation's outbound TLS trust and selected route, never
follows redirects on its own, and bounds time by profile: a whole-request
timeout for ordinary requests (with automatic retries disabled for
single-attempt and explicitly bounded clients), none for streamed downloads
(the backend bounds each chunk), and a connect timeout for uploads, whose
bodies fail after the streaming idle timeout without progress. Backends see
only the sanitized route (mode and proxy origin) for audit, never proxy
credentials. Every request sent through the client, including each hop of
a redirect chain followed with `get_following_redirects`, must match the
backend's `allowed_upstream_hosts`. Credentials stay on the client's base
origin: the client refuses, before sending, any request to another origin that
carries an `Authorization`, `Proxy-Authorization` or `Cookie` header or a header
value marked sensitive, as proven unsent (see
[credentials and origins](provider-sdk.md#credentials-and-origins)). The
redirect helper presents the backend's authorization only on hops within the
chain's authorized path on that origin: the client's base, or a prefix the
backend names, such as an Atlassian site's `/ex/<product>/<cloudId>/` path on the
gateway. With an authorization, a hop on the base origin outside that path fails
the chain before it is sent. An authorization can come from a per-hop
authorizer, which Jira and Confluence use to revalidate delegated access
immediately before each authorized hop. Redirect
hops to other origins carry correlation headers only when the backend opts in
(Jira and Confluence do, for Atlassian media hosts; CloudBees CI does not, for
artifact storage). Each request records one
`upstream_request_completed` trace, either when the backend has classified the
response or when the response is dropped. The trace captures the provider hook
that sent the request, including from work moved onto other tasks with
`InvocationScope`. The backend's classification, or a status reason its client
declared, must be one that hook may report, a registered domain reason, or a
host port's failure; any other, or one made outside a provider hook, is
recorded as `broker_provider_contract_failed`. A transport failure's
classification is the client's own. Backends keep their own protocol:
URLs, authentication schemes, status and body handling, and any extra checks
on redirect targets.

### Continuation tokens

The SDK provides a continuation envelope (`ContinuationFamily`,
`ContinuationBinding`, `ContinuationSigner`) for native actions that return a
resumable cursor, page token or handle. Every native provider that returns such
a token uses it, including CloudBees CI log cursors and job-list tokens,
GitLab REST page tokens, Gmail and Jira search page tokens, Confluence search
cursors, list tokens and draft handles, and SonarQube issue-search cursors.
A provider declares each token family once: its service and purpose, a
version, an explicit payload cap (a family relaying an upstream token may
instead derive it at construction from a configured limit), an optional expiry,
and a signing lifetime:

- **generation**: a key generated with the provider instance, so a reload or
  restart invalidates the tokens even when a stable key is configured;
- **stable when configured**: the service-scoped stable key derived from
  `broker_tokens.hash_key_ref` when one is configured, otherwise the
  generation key;
- **durable**: only the stable key; sealing or opening fails without one.

A token is bound to the admitted service and action (a handle family may span
the service's actions), the host-selected execution context, the credential
mode, the principal (a family that deliberately shares service-mode tokens
binds it only in per-user mode), the provider's configuration fingerprint, and
the resource identifiers and normalized query, filter and output settings the
provider adds. Delegated families also bind the lease's `DelegatedBindingId`,
target and audience, which routine token refresh keeps. Providers of services
whose credential connections can select either a token or OAuth (GitLab, Jira
and Confluence) bind the execution material's method in every family: a static
credential's kind, or the lease's binding, target and audience, plus the
gateway cloud ID for Atlassian gateway routes, so an Atlassian scoped API token
(Basic on the gateway) and a classic one (Basic on the site) never share
tokens. A method switch, account
replacement, disconnect and reconnect, or tenant change therefore invalidates
their tokens, while routine refresh and, for stable-key families, a restart
keep them; static token values are not bound. The binding is a canonical,
length-delimited encoding. Its digest enters the authentication context with
the service, purpose and version. Signed families use HMAC. Confidential
families encrypt and authenticate the payload with AES-256-GCM and preserve
the original expiry when sealing the next cursor. The SDK rejects mismatches
in binding, purpose, key, or version. It derives the encoded size cap from
the payload cap and rejects any oversized payload or token. The host authorizes
every continuation under current policy. The provider re-applies the effective
grant boundary and its containment and result checks. Each provider's
documentation states its families' bindings and lifetimes.

A family that relays an upstream service's own page token seals it as text,
optionally with a keyed commitment to the upstream query the provider composed
under current authorization; when a grant change recomposes that query, the
token is rejected as belonging to a different query instead of being sent
upstream with the new one. Such a family may size its tokens from the
provider's response limit instead of a declared cap, since the upstream token
arrives in a bounded upstream response and the continuation leaves in a
bounded result.

A family whose tokens are read during scope resolution, before the host admits
a credential mode (Confluence draft handles), binds only what scope resolution
knows: service, action or handle scope, execution context, configuration and
the provider's fields. Its owner travels in the token as a keyed ownership
commitment: scope resolution accepts the token only when the current principal
could own it, and the provider opens it again after admission, when the
commitment must match the admitted credential mode and principal. Confluence
draft handles also carry a keyed commitment (`ContinuationSigner::commit`) to
the execution material they were minted with, which scope resolution cannot
know; it is checked when the handle is opened after admission.

### Assembly identity

The executable supplies an `AssemblyIdentity` with its composition to
`BrokerApplication::new`: its name, version and command description, a
bounded qualification label (`unqualified` unless the assembler declares one),
the source revisions it supplies for itself, the host and the SDK, and a module
provenance map keyed by registered crate name and version. Each revision is a
full Git object ID marked as declared or backed by the assembler's build
evidence; an omitted revision is reported as unavailable, never inferred. The
host rejects, as a composition error that exits `3`, malformed fields, map
entries naming a package that registers no module (including the host or SDK
themselves), repeated entries, and conflicting revisions. It derives the build
status served at `/v1/broker/status`: the assembly, the host and SDK packages,
and the compiled module inventory with every role each package registers, in
canonical order, plus an inventory fingerprint over the host, SDK and modules
with their revisions and provenance. The status lists what is compiled in, not
what is configured, and no reload changes it. The `broker_starting` event
carries the assembly identity and that fingerprint.

The assembly identity names the aggregate HTTP MCP server and the program in
state-lock holder metadata. Lock file names, the configuration path, state and
keys never depend on it. Imported MCP connections identify the client as the
host implementation (`agent-access-broker-host` and its version), not the
assembly or the adapter package. The upstream `agent-access-broker` stamps a
release build's verified commit, from `AGENT_ACCESS_BUILD_COMMIT`, as
evidence-backed for itself, the host, the SDK and each of its workspace modules.

### Adding a backend

A backend is a crate that depends only on `agent-access-provider` and exports
one `BackendRegistration`; selecting it in an assembly's composition is the only
host change. The [provider SDK guide](provider-sdk.md) is the provider-author
reference: the supported surface and trust model, registration and
configuration, descriptors and typed resources, scope resolution and provider
state, admitted authority and credentials, governed HTTP, continuation tokens,
reasons and outcomes, testing with the SDK test support and the conformance
reference, the compatibility policy, and a worked example.

A backend builds SDK values through constructors and builders, not struct
literals: registrations, resource types, reason definitions and presentations
are `const` statics, and results, descriptors and OAuth values use `new` with
`with_*` builders. Only the shared configuration tables, such as
`AttachmentLimitsConfig`, are deserialized or built from `Default` with struct
update syntax. Extendable SDK enums are non-exhaustive, so a backend's matches
end with a fallback arm that rejects what it does not support, such as an
unknown credential kind. The policy and the intentionally exhaustive items are
listed in the [inventory guide](../api/README.md#construction-and-exhaustiveness-policy).

### Provider hook contract

The runtime runs each provider hook (scope resolution including lookup, body
admission, invocation, credential verification) under a host-supplied
`HookContext`: service, action, phase, and the domain reasons pinned with the
prepared operation's provider. It checks only the hook's own future, not host
work around it such as lease revalidation or attribute decryption. A failure
passes when it is a registered domain definition (compared by value), a host
port's failure within that port's allowlist (the delegated lease, or the SDK's
admitted-operation accessors), or a provider-reportable standard reason for
the phase and decision, with `upstream_rate_limited` carrying its rate-limit
result and allow limited to an invocation's `verification_mismatch` with its
result. Anything else becomes `broker_provider_contract_failed` with a fixed
message and an internal diagnostic code; an invocation's failure adds an
unknown, not retry-safe execution state, and lookup concealment still applies.
Late result-stream failures are checked against the code-only subset and the
domain reasons, never a host port's reason. Imported services have no domain
reasons. Their adapters' administrative discovery runs as a
credential-verification hook of the imported service; an adapter reports
invalid settings or document destinations as a typed configuration failure,
which the host reports as `config_validation_failed`.

The host does not validate inputs against the action's input schema before
dispatch; providers parse them strictly. When a native provider's
scope-resolution, body-admission or invocation hook denies with
`input_invalid`, the host validates the request's inputs against the action's
input schema on that failure path only, compiled under the bounded local
profile of imported schemas. If the schema finds problems, the host replaces
the message with up to three field-specific ones built from each problem's
location and schema constants, never from supplied values; otherwise the
provider's message stands. The reason, decision, result and audit data are
unchanged. Only native actions are explained: their schemas are written in
Broker code, and a test holds every shipped one to a diagnostic profile (no
references, small constants and small `not`/`if`/`contains` subschemas).
Imported and command-backed actions keep their adapter's message, and their
schemas are never evaluated for it. As defence in depth, a diagnostic budget
checked before compiling bounds the input's estimated size and the errors the
schema can produce for it, because the validator copies the input into every
`anyOf`/`oneOf` branch error and has no deadline. Scope resolution explains
only when caller discovery lists the action on the admitted snapshot, so a
malformed call reveals no schema that discovery hides. The invocation hook
consumes the request, so the host keeps a shared handle to its inputs
(`host::admitted_inputs`). See
[input explanations](http-api.md#input-explanations).

### Service descriptors

Each service has one authoritative `ServiceDescriptor`. A built-in backend
derives it from its typed configuration alone (`jira_descriptor`,
`confluence_descriptor`, `gitlab_descriptor`, `cloudbees_ci_descriptor`, and
the development `fake` and `oauth_stub` backends); configured
Git gateways get a descriptor from their gateway configuration. Providers do
not describe themselves: the runtime pairs each provider it builds with its
configuration's descriptor (a `ServiceProvider`), so offline configuration
validation, TOML and managed policy validation, runtime admission, discovery,
the runtime catalog, OpenAPI, the send schema, and managed credential forms all
read the same descriptor instead of parallel per-service tables. The runtime
prepares each executable action's capabilities and schema representations when
it loads the configuration or accepts an import. Unchanged actions share
encoded data across catalog edits. File reload can also reuse action bytes
when the service identity, surface, preferred output format, HTTP MCP setting
and complete action descriptor match. Reload rebuilds routes, readiness and
policy. A label change updates the affected tool descriptions. A rate or
grant change requires no new action schemas.

After identity and management checks, discovery selects the current catalog
and policy together. Subsequent local credential checks use that selection
throughout the response. The Broker assembles only the permitted operations,
routes and actions. It assigns JSON-send variant indices in visible order.
The HTTP transport groups adjacent JSON pieces into independent chunks of up to
16 KiB as it sends them. A buffered chunk cannot retain a larger shared schema.
The Broker keeps no caller-specific catalog between requests. Invocations
independently check current authority and the original dispatch fences.

A streamed spec, service list, service detail or capability response owns one
idle timer through delivery. Each nonempty chunk handed to HTTP restarts the
`limits.streaming_idle_timeout_ms` interval until the last declared byte.
The final chunk releases the permits and cancels the timer immediately, as does
dropping the body. These documents have no trailers. On expiry the timer
releases the unread document and both admission permits even when HTTP flow
control has stopped polling the body. Only that response expires. If HTTP
requests more data, the body reports an error.

Validation rejects a descriptor before activation (and in offline `config
validate`) when an action's input schema is not an object schema that compiles
as JSON Schema, when an upload locator is not an input, when a sensitive output
is not a JSON pointer into `/result`, when an action resolves its scope by
lookup without declaring one, when a raw-download action declares a response
presentation, when an action's result schemas leave the authoring profile,
exceed their size budget or do not resolve a declared body field, or when a
scope binds an unregistered resource type or offers a selector that type does
not support.

An action's presentation descriptor declares each rich-text field's owner path,
terminal field, presence rules and codec, plus supported output formats and one
native format. Service metadata carries an optional output preference. The
`agent-access-provider` presentation engine resolves one concrete format from
the admitted request/action before provider lookup, then validates and replaces
the declared fields under shared source, render and serialized-result budgets.
`agent-access-content` supplies the bounded codecs. Discovery derives format
capabilities and `bodyFields` from the same descriptor.

An action may also declare result schemas: the provider's success and failure
`result` payloads before presentation and the envelope, as action-wide
supersets across configurations and inputs. Core owns composition
(`output_schema.rs`): it replaces the declared body fields with selected
`{format,value}` schemas, preserves their presence and owner-predicate rules,
and adds shared failure fields and each transport's delivery shapes. This
produces MCP `outputSchema` (advertised to connections that select it) and typed
OpenAPI invoke responses from the catalog's raw provider `resultSchemas`.
Production never validates results against these schemas; test-support builds
check every invocation strictly (see
[result schema conformance](testing.md#result-schema-conformance)).

A descriptor declares the service's resource scopes and the resource type each
one authorizes, and for every action its input schema, resource scope (if any),
credential modes, lookup requirement (none, execution-time only, or before
policy to resolve scope), its optional native search enforcement mode, upstream resource
ownership, JSON/multipart-upload/raw-download I/O, explicit `read_only`,
sensitive output pointers, optional result schemas, optional extended `documentation`,
optional explicit `listingOf` enumeration metadata,
attribution capability, and whether it issues durable handles that need a stable
signing key. At service level it declares accepted service credential kinds,
managed credential profiles, whether invocations need a broker-selected
execution credential, and the embedded-body presentation limit. Responses from
actions that declare sensitive outputs are sent with `Cache-Control: no-store`.

Action `documentation` is a provider-owned JSON object for detailed usage,
grammar, limits, and examples. Capabilities, runtime catalogs, and detailed MCP
discovery (wire names `actions_describe` and `services_describe`) expose it;
OpenAPI/send projections use `x-agent-access-documentation`. It stays outside MCP tool
definitions and input schemas. Initial tool descriptions remain concise and
direct callers to request action details through their client's available
discovery tools using canonical service/action IDs. Callers use the tool names
exposed by their client or connection view.

Read classification defaults to false and is explicitly opted into by reviewed
backend descriptors; action names and presentation capabilities do not infer it.
Runtime, discovery, and management catalogs publish `readOnly`, and OpenAPI/send
variants publish `x-agent-access-read-only`. This metadata classifies upstream
reads for grant selection and never gates local output. It grants nothing, but
it is the ceiling of a
[read-only identity path](#trusted-human-identity-and-mcp-admission): such a
path can use only actions classified as reads. A backend that reclassifies a
native action therefore changes read-only access, and the release notes call out
every such change. JSON and multipart-upload action responses support local
file/metadata destinations, including mutations. Dedicated raw downloads retain
their streaming contract.

Both MCP transports use this classification for the advisory `tools/list`
read-only hint, which covers effects on the Broker and the backing service.
On stdio, `outputPath` writes to the local destination regardless of the hint.
See [MCP tool annotations](mcp.md#discovery-helpers).

Scoped native read actions can separately opt into reporting universal reach.
The host accepts this only for ordinary resource authorization, without native
search, imported/command enforcement or private resource attributes. After
source admission and execution credential resolution, it derives ordinary
effective clauses from the admission's policy snapshot, ceilings and token
restrictions, retains only the selected mode's winning reach, and proves that
the union of their single-target reach covers the universal selector. It
preserves competing modes and grant-local exclusions; enumerating registered
projects or finding one broad grant is insufficient.

The resulting immutable `universal_reach()` hint permits the provider to disclose
metadata about other resources embedded in the same upstream response. It
does not change the exact admitted source scopes or authorize additional
requests or credential acquisition. Jira uses this only for `issue.view`
embedded links, parent and subtasks, all under the same disclosure decision.
These references do not establish complete epic ancestry or descendants.
The proof depends on project being that action's sole
target-dependent admission input: adding issue-level, issue-type or
attribute-bound authority requires revisiting the contract. It does not prove
current target identity, upstream visibility or successful lookup on a later
direct view. The hint defaults to false and is not projected into client
catalogs, OpenAPI or send schemas.

Optional companion reads have a separate native action contract. The descriptor
names a flat set of ordinary scoped JSON reads in the same service and scope.
The host checks each direct companion for the already-resolved resources under
the admitted snapshot and all identity, context, token, resource and read-only
ceilings. Each ordinary winning grant must select the primary's credential mode;
there is no fallback to another grant, recursive companion traversal, credential
acquisition or upstream request for the proof. The immutable
`companion_read_authorized(action)` proof defaults to false for each name.
A provider checks all direct reads needed by the requested expansion and reuses
the source execution credential and exact scopes. Missing proofs for other
expansions leave the requested reads and the base operation usable.
Static `companionReadActions` discovery metadata describes dependencies without
exposing the proof result. See [the SDK contract](provider-sdk.md#companion-reads).

A [supplemental read permission](provider-sdk.md#supplemental-read-permissions)
binds a policy ID to one or more content reads without adding an operation.
The policy catalog groups bindings by scope and credential modes. Proof uses
only the primary read's location evidence. It checks the permission's own
grants and the caller's ceilings in the winning mode. A missing proof leaves
the primary unchanged. Confluence uses this for optional mention resolution.

The picker separates Read-only and Write-capable actions. All and None apply
to search matches in each column and leave Supplemental permissions alone.
That section includes Git's write-capable tag action. Grant listings derive
a Write-capable pencil marker from their explicit selections. Unreviewed actions are treated
as potentially writable. Neither filtering nor classification changes silently
modify grants, and future tools are not automatically selected.

CLI and stdio MCP output handling owns local paths; broker invoke schemas and
HTTP MCP accept none. The CLI renders its normal successful action representation;
`send` and MCP save complete JSON envelopes. The shared local writer uses a
private temporary file reserved before provider dispatch, including downloads,
and atomic replacement, returning a bounded receipt with
correlation/status identifiers plus path, byte count, digest, content type, and
declared sensitivity. Ordinary response content is omitted from that receipt;
raw-download receipts retain broker download metadata. Limits and pagination
remain unchanged, and file output never expands the resource/action grant.
Confirmed operation success followed by local output failure is reported as two
separate outcomes with request identifiers and a nonzero CLI/error MCP result.
The client never stores the payload for recovery or retries an operation to save
its response. A post-replacement directory-sync failure reports that the local
destination has already changed.
Invalid destinations fail before invocation. Unverified mutations retain their
unverified status through response and metadata output, with bounded,
non-sensitive reconciliation metadata rather than the full result. Exit code
alone never establishes whether a mutation was dispatched or is safe to retry.

An action may also advertise `upstreamResourceOwnership` as static capability
metadata. When a concealed `scope_unresolved` result repeats that value under
`hints`, it still describes only the action's ownership model. The value is
fixed independently of the requested locator and must never encode resource
existence, ownership of a particular object, or an authorization outcome.

Jira, Confluence and GitLab each expose a
[personal `account.view` action](providers.md#personal-account-reads). Each
requires a separate `per_user` grant without resources. A resource restriction
on that service blocks the account read. The scopes below describe the remaining
actions.

- **Jira** (`jira`) — `project.list`, `project.view`, `issue_type.list`,
  `issue_type.fields.list`, `issue.view`, `issue.create`,
  `issue.child.create`, `issue.update`,
  `issue.transition.list`, `issue.transition.apply`, `issue.parent.set`,
  `issue.dependency.add`, `issue.watcher.candidate.search`, `issue.watcher.list`,
  `issue.watcher.add`, `issue.watcher.remove`, `search`,
  `worklog.search`, `worklog.list`, `worklog.view`, `worklog.add`, `worklog.update`, `worklog.delete`,
  `comment.list`, `comment.view`, `comment.add`, `comment.reply`, `comment.update`,
  `comment.delete`, `comment.property.list`, `comment.property.get`,
  `comment.property.set`, `comment.property.delete`, `attachment.add`,
  `attachment.download`, `attachment.list`, `verify`. Policy scope is the
  containing `project`. Project and issue-type discovery, create,
  and search resolve scope without a pre-authorization
  metadata lookup. `project.list` scans the live project
  collection under bounded work limits, filters current project keys against
  normalized action authority, and seals confidential continuations bound to that
  authority. `project.view` authorizes an exact project before fetching details,
  searchable fields and optional project metadata with the execution credential.
  Its field operators intersect Jira's discovery with the bounded JQL grammar;
  custom-field search uses stable `cf[ID]` references and retains search's project
  containment. `issue_type.list` returns one page
  of creation metadata using the execution credential, with IDs, names,
  descriptions, subtask flags, and explicit continuation offsets.
  `issue_type.fields.list` reads field metadata for a confirmed project and
  issue type. It marks supported custom fields permitted by the create policy.
  When `issue.create` receives supported standard fields or permitted custom
  values, it checks them against that metadata and submits them together in
  the native create request.
  `attachment.list` is a single fetch, not paginated. Issue
  description and comment writes use canonical `content` plus an explicit
  `contentFormat`. `issue.create`, `issue.child.create`, `issue.update`,
  `comment.add`, `comment.reply`, and `comment.update` accept `adf`, `markdown`,
  or `plain_text`; normalized input is converted to ADF (Atlassian Document
  Format, a `{ "type": "doc", "version": 1, "content": [...] }` JSON
  document). Comment property actions require an issue locator and are limited
  to broker-owned key prefixes.
  `issue.update` edits summary, description, supported standard fields, and
  custom fields permitted by the update policy in one Jira PUT by immutable
  issue ID. The Broker checks the field policy after project authorization.
  Create and update have independent custom-field defaults. The default
  `"deny"` permits configured IDs, and `"allow"` permits fields outside the
  configured exceptions. Jira owns field validation. The Broker reads back
  the compact issue by ID and records field IDs in audit while excluding
  submitted values.
  [Workflow transitions](providers-jira.md#issue-workflow-transitions) use the
  execution credential to discover issue-specific choices and apply one selected
  transition by immutable issue ID, with resolution as the only submitted field.
  Current-state and destination guards are non-atomic; readback is a later observation.
  `issue.view` can include one chronological page of full comment bodies through
  `includeComments`; `comment.list` returns metadata by default and full bodies
  only with `includeBodies`. Both use the dedicated collection endpoint and
  explicit continuation, preserving reply parent IDs. The embedded page requires
  `comment.list` and `comment.view` in the primary's winning credential mode;
  a full-body list requires `comment.view` in the list's mode. These optional
  reads preserve existing action and token restrictions. Each page reflects its
  own authorized visibility; there is no multi-page snapshot.
  Both [worklog reads](providers-jira.md#issue-worklogs) mark entries sensitive,
  use the execution credential with a confirmed numeric issue ID and recheck
  the issue before returning. Listing with `includeBodies` requires
  `worklog.view` in the list's credential mode.
  `issue.view` exposes aggregate time independently. Its optional first page
  with notes requires both worklog read grants in the view's winning mode,
  independently of comments. Identity is rechecked after the collections.
  `worklog.search` selects candidate issue references through native project
  search. It has a separate grammar, grant and audit projection. The caller
  pages through entries under independent list authority.
  Jira body actions advertise `outputContentFormats = [markdown, text, adf]`.
  They include `issue.view`, `issue.create`, `issue.update`, `comment.list`, `comment.view`,
  `comment.add`, `comment.reply`, `comment.update`, `worklog.list` and `worklog.view`.
  ADF is the declared native format; Markdown is preferred unless a service/client preference overrides it.
- **Confluence** (`confluence`) — space listing, page, blog, attachment,
  verification, and comment actions. The separately granted, read-only
  `space.list` enumerates current spaces with the selected execution credential,
  filters canonical keys through normalized space authority before projection,
  and requires no lookup access. URL aliases affect validated links only. Page actions include `page.view`, `search`, `page.create`,
  `page.update`, the separately granted `page.move`, `attachment.add`,
  `attachment.download`, `attachment.list`, and `verify`; blog actions mirror
  them under `blog.*`; draft actions are
  explicit under `page.draft.*` and `blog.draft.*` for create, stage, view,
  update, publish, discard, verify, and new-draft attachment add/list/download;
  comment actions are split into `page.footer_comment.*`,
  `page.inline_comment.*`, `blog.footer_comment.*`, and
  `blog.inline_comment.*`, including list, view, add where supported, update,
  delete, and reply flows. Typed location scopes compose space, exact page/blog,
  and page/folder subtree resources. Current content actions remain current-only.
  Draft actions reauthorize their current location,
  using signed broker draft handles after create/stage. Page search
  remains page-only and blog search is a separate action that injects
  `type = blogpost`. Both searches allow the CQL function `currentUser()`
  only with a personal execution credential. Page and page-draft creation optionally place content below
  a resolved same-space parent and use space-homepage placement otherwise.
  Existing page hierarchy changes use `page.move`, are same-space only,
  support `before`, `after`, and `append` placement, and verify the parent and
  direct-child order by readback. Create actions resolve
  the target space directly from inputs. Update actions are optimistic-concurrency.
  Search and blog search use confidential cursors bound to complete current
  authority; owner-bound attachment and comment lists reauthorize each page.
  See [content access](confluence-content-access.md). Space
  listing uses bounded single-attempt requests and shared request/body budgets;
  its confidential continuation preserves original expiry and binds current
  authority, inputs, and route configuration on every resume. See
  [space listing](providers-confluence.md#live-space-listing). Twenty
  current page/blog, draft, and comment mutations use canonical `content` plus
  explicit `contentFormat`. Markdown and
  plain text are converted to constrained storage HTML; native storage remains
  a string, and current page create/update also retain native
  `atlas_doc_format` JSON when enabled. Twenty-six Confluence action families
  declare returned rich bodies: page/blog/draft views, body-bearing comment and
  reply collections, single comment views, and supported comment/reply writes.
  Each returned body is one tagged value. Configured-out page/comment bodies are
  omitted, while existing blog/draft storage read support is retained. Current
  page views request one v2 representation. Markdown and text use ADF when
  configured, otherwise storage. Native output selects its own source.
  Searches and attachment lists return metadata only.
- **GitLab REST** (`gitlab`) — repository-scoped project, issue, merge-request,
  review discussion, current/historical diff, branch, protected branch, file,
  REST commit, CI pipeline, and CI job actions.
  The scope type is `repository`, expressed as the project's current GitLab
  path, which lookup resolves from an old path of a moved project too. Merge
  requires a caller-supplied current merge-request head SHA and delegates final
  branch protection, approval, and CI decisions to GitLab. Direct branch, file,
  and commit writes and CI execution actions reject default and protected
  branches, file mutations use last-commit checks when GitLab exposes them, and
  raw file/job-trace downloads use the broker raw-download stream path.
  The separately grantable `job.trace.read` action confirms job ownership
  and returns a bounded text tail through the JSON invocation path.
  Sixteen issue-description, merge-request-description, note, discussion,
  draft, and review-summary mutations use canonical `content` plus explicit
  `contentFormat`. Native
  Markdown is preserved before attribution; `plain_text` is deterministically
  escaped so CommonMark and GitLab-specific syntax remains literal.
  GitLab's 28 body-capable actions advertise Markdown and text: issue and MR
  view/search/create/update; issue/MR notes; MR discussions and their nested notes;
  and draft notes. Markdown is the native format and preserves exact source bytes.
  Text uses bounded conversion. No rich body is inferred from snippets, files,
  commits, jobs or unrelated fields. Review positions preserve the exact diff
  SHA triplet, paths, lines/range and historical association.
  Direct inline and positioned draft writes require a fresh expected head and
  complete non-null diff SHA triplet, derive native anchors from strict
  coordinates, and fail closed on stale or unprovable positions. Replies target
  a discussion ID and remain valid for outdated threads. Draft ownership follows
  the active upstream credential: per-user mode isolates a human reviewer,
  whereas service mode intentionally shares a bot-owned draft set.
  Draft CRUD and single/all publication are separate policy actions.
  A verified single-draft publication returns the exact resulting non-null
  `discussionId` and `noteId`, established by bounded before/after discussion
  readback rather than timestamp, ID ordering, or body-only guessing.
  `review.submit` requires GitLab 19.2+, publishes the current-owner snapshot,
  then verifies `reviewed` or `requested_changes`; neither state is formal
  approval, and zero-draft summary submission remains valid. An unassigned
  actor fails with `version_conflict` before publication.
- **Imported services** — reviewed MCP HTTP tools and OpenAPI operations use
  persisted action definitions, operator-approved destinations, ordinary
  action/context grants, and single-attempt execution. They have no broker
  resource scopes; the selected upstream credential sets the business-data
  boundary. MCP discovery, verification and invocation each prefer `2026-07-28`
  and permit one `2025-11-25` initialization attempt on a bounded startup
  rejection. The host transport owns selection, deadlines, credential fences
  and the single tool dispatch; the pinned SDK handles the selected lifecycle.
  Negotiated versions are recorded in existing metadata/audit fields. Legacy
  sessions are private to one operation, with best-effort cleanup of initialized
  and eligible rejected-probe sessions within a shared two-second budget and
  the parent deadline. Cleanup never changes a known outcome or rejects an OAuth
  token. Existing imports and OAuth connections require no migration or consent.
  Import eligibility for personal OAuth comes from the selected import kind's
  companion: the binding must name that companion's dialect, and the companion
  supplies each registration's validated approved resource, which must equal
  the endpoint along with the profile's target and audience. Selecting another
  dialect never makes it eligible for an import.
  The adapter supports bounded JSON and finite SSE responses; server requests
  (including legacy `ping`), stream resumption and tool replay are unsupported.
  A legacy disconnect does not prove upstream cancellation. Redirects are
  rejected. See
  [imported services](imported-services.md) and [OpenAPI imports](imported-openapi.md).

  Swagger 2.0 and OpenAPI 3.1 JSON readers normalize operations inside the same
  `openapi_http` adapter, sharing bounded schema compilation, frozen-plan
  validation and HTTP execution. JSON and scalar URL-encoded bodies use that
  common dispatch boundary. A generic offline adapter credential contract
  declares execution and dedicated-slot material requirements; core uses it for
  encrypted persistence, personal profiles, local availability and management
  input descriptions. Basic uses existing username/token storage and SDK
  placement. Prepared credential writes check the exact import record in
  the store. Personal and administrator-managed personal credentials can be
  saved across unrelated catalog edits within one configuration. The host
  checks the selected service under its publication lock. Writes to shared
  import slots also retain their catalog revision precondition.

  URL and uploaded JSON sources enter that same compiler. The generic adapter
  source contract selects retained document input without core interpreting
  protocol settings. Route metadata marks the upload as `raw_json`, preserving its
  exact-byte requirement in OpenAPI and excluding it from generic JSON `send`.
  Uploaded raw bytes live in a bounded per-service store row,
  separate from catalog definitions. Preparation compiles outside the database;
  the mutation owner checks the admitted snapshot and service/catalog revisions,
  then commits source bytes, preview and quarantine together before publication.
  Invalid or stale replacements change none of them. Offline refresh loads the
  retained source; execution and startup use the accepted plans. Uploads resolve
  relative destinations against the separately approved API endpoint and never
  turn filenames or external references into fetches.

- **CloudBees CI** (`cloudbees_ci`) — separately granted, read-only `job.list`
  filters live recursive inventory through normalized job authority. It proves
  descendant reachability before fetching containers, preserves independent
  allows and exclusions, and encrypts bounded traversal paths/offsets in fixed
  15-minute continuations. Its JSON-only results report explicit completion or
  incomplete coverage at depth/state/upstream range limits. Other typed actions
  view jobs and builds,
  read bounded console-log head/tail/literal-search excerpts with verified
  continuation cursors and test summaries, list and download archived artifacts,
  inspect a queued build, and trigger a non-parameterized build.
  Additional reads expose Pipeline stages and nodes, bounded node logs, pending
  input prompts, and detailed test previews. Full console logs and JSON test
  reports use the broker's raw download stream path, as artifacts do. Each
  download requires its own action grant on the same job resource. Fixed
  controller aliases prevent caller-chosen origins. All actions authorize the
  combined `controller/full/job/name` resource; queue reads prove task identity
  before disclosure. See [the provider contract](providers-cloudbees-ci.md).

Jira and Confluence send each credential to the route its token type selects.
The runtime lends a credential as the token profile it was stored or configured
as (`ExecutionCredential::profile()`), and one fallible classifier in
`agent-access-atlassian` decides every route, for requests, verification,
downloads and continuation binding alike: a classic API token
(`atlassian-api-token`) takes the tenant host; a scoped API token
(`atlassian-scoped-api-token`, Basic), a bearer token
(`atlassian-bearer-token`) and OAuth take the Atlassian gateway
(`api.atlassian.com`) on the configured cloud ID; a credential without a
profile takes its kind's route. An unknown profile, a profile/kind mismatch and
a gateway credential without a valid `cloud_id` are refused before anything is
sent, as `credential_not_provisioned`, the reason continuation binding reports
for the same credential. The gateway route exists exactly when `cloud_id` is set, which must then
be a UUID. Validation checks, per configured credential source, that the
allowlist covers every API base the product uses on that source's route, with
`base_covered_by_patterns` over the runtime allowlist grammar; coverage proves
reachability, while each request is still checked against the allowlist.
Credentials of different types therefore coexist in one deployment, such as
people on OAuth beside service accounts' classic and service-account tokens.
All three Atlassian profiles are route-bound, so a Git gateway never presents
one.

Output content selection is common invoke metadata, not provider input. JSON and
multipart requests accept optional `outputContentFormat` for strict selection
and `preferredOutputContentFormat` for a soft client preference. Both use only
`markdown`, `text`, `adf` or `storage`; null and malformed values are rejected.
The Broker chooses exact selection first, otherwise the first present request
preference, service preference, then Markdown. An unsupported preference selects
the action's native format without trying lower tiers. Unsupported exact formats
fail with `response_format_unsupported` after identity/token and action admission
but before policy, credentials or provider lookup. Body-free actions ignore valid
preferences. Configured format support can therefore be distinguished from a
later policy denial without an action grant; it never exposes source content.

Finalization uses the same pinned descriptor and format to replace each declared
body with `{format,value}`. ADF is an object; the other values are strings. The
ordinary JSON envelope and surrounding metadata remain structured on every
interface. Optional/null/empty source rules are explicit in `bodyFields`.
A provider can use `ProviderInvocation::output_content_format()` to request the
source for the pinned format. An absent or malformed source, conversion failure
or exhausted budget never causes a second format selection or upstream request.

Client preferences use `defaults.preferred_output_content_format` and its
environment equivalent. Service content sections use `preferred_output_format`.
HTTP MCP takes the per-request preference from its literal endpoint query;
stdio may set a process preference. Action details report the effective preference
without altering the canonical service-default catalog. Typed CLI commands
and `invoke` check the current catalog version. Stdio fetches the selected
tool's metadata. The Broker makes the final authorization and preference
decisions. Catalog v3 and send v2 describe this contract.

Body-bearing native mutations attach a nonserialized completed-operation receipt.
If presentation or final-size validation fails after verified completion, the
Broker returns that compact `applied`/non-retryable result with the original error
code and a fixed instruction not to repeat the operation. CLI/send/stdio also
retain completion in a payload-free `response_content_invalid` receipt if a
received successful body violates its declared shape. Ordinary errors, downloads
and existing compact receipts preserve their separate contracts.

## Request lifecycle

Invocation preparation runs a fixed sequence. Each failure point yields one
response and one terminal audit submission. Ordinary JSON HTTP and HTTP MCP
calls use a shared supervised owner. Preparation itself does not submit a record,
so cancellation cannot race preparation failure into duplicate finalization.

The operation owner retains the admitted runtime snapshot and concurrency permits
through preparation, provider execution, verification and audit submission.
Response delivery is separate: dropping the HTTP/MCP response waiter does not drop
the provider future. Explicit MCP cancellation has an atomic gate before provider
execution. Once execution starts, cancellation is advisory and bounded completion
continues. Preparation/provider panics are converted to sanitized operation errors;
a timeout before a result is ready, or forced shutdown after dispatch, reports an
unknown outcome without claiming rollback or retry safety. Mutations are never
automatically replayed.

HTTP MCP adds its own absolute `mcp.operation_timeout_ms` deadline shared by
rate waiting and execution. The existing
`limits.request_timeout_ms` still bounds individual upstream requests; HTTP request bodies, including multipart uploads, also have the independent
`limits.request_body_timeout_ms` total receive deadline. Finalization submits
the terminal record once. A delayed or failed write never changes the response
or causes a second dispatch.

Imported MCP passes the host deadline into its operation context and marks session
cleanup only after capturing the provider outcome. If the ordinary HTTP MCP
deadline expires during that cleanup phase, the supervisor polls the same provider
future once more without waiting. Cleanup stops at the deadline and returns the
captured outcome for the response and terminal audit. A still-pending future
retains the timeout outcome; this adds no grace period, detached cleanup task or
second dispatch. Forced shutdown retains the existing unknown-outcome behavior,
including when cleanup is in progress.

```mermaid
sequenceDiagram
    autonumber
    participant C as Caller
    participant B as Broker runtime
    participant I as Identity source
    participant P as Provider
    participant A as Policy
    participant R as Credential resolver
    participant U as Upstream service
    participant L as Audit writer

    C->>B: Invoke service/action with structured inputs
    B->>B: Resolve attested execution context
    B->>I: Resolve principal and groups
    B->>B: Charge the (principal, service) invocation window
    B->>A: Plan lookup credential when metadata lookup is required
    B->>A: Build clause authority for native search actions
    B->>R: Load shared lookup or caller per-user lookup credential
    B->>P: Resolve resource scope or compose scoped search
    B->>A: Authorize service/action/scope
    B->>R: Load selected execution credential
    B->>P: Execute provider invocation
    P->>U: Provider-owned upstream request
    U-->>P: Upstream response
    B->>L: Offer redacted event without waiting for storage
    B-->>C: Response envelope or approved raw stream
```

1. **Execution-context admission.** The broker resolves exactly one context from
   fixed `X-Agent-Access-Context` before token lookup. Missing strict-mode,
   malformed, duplicate, or unknown values fail closed without policy lookup or
   upstream work.
2. **Invocation rate admission.** After identity resolution and ingress
   concurrency admission, a request for a configured service can wait in FIFO
   order within `max_wait` and its absolute request deadline. It retains existing
   request slots and is charged once only when both the caller's
   `(principal, service)` rolling window and any configured shared service
   window allow it. Personal FIFOs take fair turns among eligible callers (see
   [operational limits](#operational-limits)). A rejection is `rate_limited`
   (429) with retry guidance and one audit submission; it performs no policy,
   lookup, credential, or upstream work. Requests later denied by policy still
   count. Unknown services skip the charge and fail at the next step.
3. **Provider lookup.** An unknown service denies with `ServiceActionDenied`
   (403).
4. **Identity admission.** A broker-issued token must be of class `AgentInvoke`;
   a token of any other class is denied with `BrokerTokenClassDenied` (403). If
   `managed_store.require_registered_principal_for_invocation` is set, the
   principal must be registered.
5. **Broker-token caveats.** An `AgentInvoke` token's required Boolean `readOnly`,
   required finite `allowedExecutionContexts`, optional `allowedServices` and
   optional `serviceRestrictions` can narrow
   the service, context, action, and canonical resource set, but never create a
   grant. An absent optional caveat does not narrow its corresponding dimension.
   A malformed stored caveat fails closed. Action restrictions run before
   lookup or credential work; finite resources are checked after
   canonical resolution, and search authorization is intersected before the
   upstream query.
6. **Lookup-before-policy gate.** For actions that need metadata lookup to
   resolve scopes, the runtime first plans from grants matching the caller,
   service, action, and execution context. If no grant matches, it denies with
   `ScopeUnresolved` without performing any upstream lookup.
7. **Pre-scope lookup access.** When required, the runtime uses the caller's
   `per_user` credential when no service-mode grant can be viable for the
   caller/action: their token, or a lease on their OAuth connection, acquired
   here (refreshing when due) because a candidate grant exists. If a
   service-mode grant can be viable, it uses the shared
   `credentials.lookup.<service>` credential for the pre-authorization metadata
   lookup.
8. **Scope resolution.** For native search actions, the runtime builds the
   search boundary from policy and skips provider scope lookup; the provider
   receives the complete boundary (scope type and normalized resource clauses)
   as its admitted `InvocationAuthority::Search`, never the envelope's lossy
   `["*"]` summary. The matched grants stay with the broker and appear only in
   the audit record's `searchAuthorization`. For
   other actions, the provider's single `resolve_scopes` hook receives the
   action, the caller's inputs, host-selected execution context, minimal caller
   identity, correlation, and only the lookup access the runtime selected; it
   never receives execution authority or an execution credential. It
   returns canonical scopes and optional in-process `ProviderState`. That state
   stays with the prepared operation, which pins the provider instance, so it
   never reaches another generation's provider. Body-part admission explicitly
   keeps, replaces, or clears it; the runtime never inspects, serializes, or
   merges it. A provider whose own required state is missing or of another type
   fails closed with a `broker_provider_contract_failed` error.
9. **Deny-by-default policy selection.** The resolved scope set is authorized;
   the credential mode is selected from the surviving grant. A command import's
   action that names its resources in typed inputs is Broker-enforced and uses
   this selection. Its other actions are command-enforced: after the adapter's
   scope hook checks their inputs, the command authority planner passes the
   caller's top precedence band, each grant with its own credential mode and
   finite or all-except boundary, intersected with the agent token's resource
   restriction. It omits grants that end up empty, then grants whose
   credential mode the action does not support or whose credential is not
   locally available, never consults a lower band, and resolves no credential
   at admission. As for native selection, a grant whose selection reaches no
   enabled, context-eligible resource is not a candidate, so it never hides a
   lower band. Caller discovery uses the same planner. A Broker-enforced
   action names at most 1,000 distinct resources per call; more are invalid
   input. An import change that would leave a retained grant invalid at the
   next start is refused and names the grants to fix first.
10. **Execution-credential resolution.** The credential for the selected mode is
   loaded; for `per_user`, the method the service's credential connection
   selects for the caller's principal kind. A `per_user` operation whose scope
   resolution used the caller's token or lease keeps that same material. Final
   policy selecting `service` after a personal pre-scope lookup, static or
   delegated, is rejected as planning drift; the runtime never switches to
   service credentials.
11. **Lookup-access resolution.** If final policy selects `per_user`, any
   provider-side execution-time confirmation uses the caller's per-user
   material: the pre-scope token or lease, or else the execution token or
   lease. If final policy selects `service`, it uses the shared lookup
   credential.
12. **Admitted request.** The runtime builds one read-only, shared admitted
   context: service and action, execution context, minimal identity,
   correlation, the typed credential mode, and the exact authority from the
   action's validated contract (`ActionOnly`, `Resources` with the resolved
   canonical scopes, or `Search` with the complete boundary). Ordinary scoped
   actions never receive empty resource authority and action-only actions never
   receive resources. A provider asking for an authority its action was not
   admitted with fails closed with a `broker_provider_contract_failed` error.
   An eligible opted-in native read also receives the host's immutable
   same-mode universal-reach hint and, when declared, the companion-read proof;
   its ordinary resource authority is unchanged.
   Multipart admission sees this context with the inputs and selected
   credentials, but no body data or decrypted private attributes.
13. **Provider invoke**, then **finalize/audit**. The final invocation is built
   only after staging: the body is consumed, the revision fences run, and only
   the admitted resource's private attributes are decrypted. Its fields are
   private and read through accessors, and it never serializes. A command
   import's call first waits, until its command deadline (the earlier of
   admission plus the command's `timeout` and the host operation deadline),
   for a slot of its command's concurrency budget, then runs these final checks
   and calls the command hook, which hands the slot to the supervisor of the
   one process it starts. A call that gets no slot fails `upstream_timeout`,
   and one that finds the budget closed by shutdown fails
   `operation_cancelled`; a write that never started a process reports
   `not_applied`.

Lookup material is never returned to the caller; the execution credential is
placed only into the `ProviderInvocation`.

## Identity model

Identity has three **modes**, two **authority modes**, and two active source
kinds.

**Modes.**

- `anonymous` — returns `IdentityContext::anonymous()` immediately, before any
  source is consulted.
- `required` / `optional` — iterate the configured sources in config order; the
  first source that returns `Resolved` wins.

Only `NoMatch` continues the search for a presented token. A source that
rejects a credential stops the search with its denial reason. If the managed
store [cannot verify a Broker token](http-api.md#broker-token-and-browser-session-availability),
the search stops with `Unavailable` (503, `identity_unavailable`).

If no source matches a presented token, the result is `Invalid` (401,
`identity_invalid`). When no header was present at all, `optional` falls back
to anonymous and `required` returns `Required` (401, `identity_required`).

**The anonymous principal** is `{ principal: "anonymous", principal_subject:
None, groups: ["anonymous"], authenticated: false, source: None }`. It never
receives configured or managed group memberships.

**Authority modes.**

- `identity.authority = "toml"` — static principals and named groups are
  declared in the broker TOML. Policy subjects that name `user:` or `group:`
  entries must reference declared TOML principals or groups, except for the
  anonymous subject.
- `identity.authority = "managed"` — principals, groups, and group memberships
  come from the managed store. Static TOML principals and TOML groups are
  rejected.

`policy.authority = "toml"` loads service policy grants from broker TOML.
`policy.authority = "managed"` requires managed identity authority and a managed
store, rejects TOML `[[policy.grants]]`, and loads active service policy grants
from the managed store at startup and reload. Managed grant write APIs, CLI
commands, and portal editing are separate management features.

**Source kinds.**

- `static_principals` — a raw token maps to exactly one principal; the subject
  equals the principal; there is no token class, id, or scopes.
- `broker_tokens` — attempted only when the token starts with `aab_`. It yields
  `token_class`, `token_id`, and `token_scopes`; the subject is `None`.

**Per-source scheme** is `raw` or `Bearer`. For `Bearer` the value must begin
with the literal `Bearer ` before trimming; an empty resulting token is
`Invalid`.

**Group membership.** In TOML authority, `[[identity.groups]]` declares named
groups with `id`, `status`, and a static `members` list. All group IDs are
visible in management catalogs, but only `active` group memberships are used for
policy matching. In managed authority, groups are first-class managed-store
rows. Effective managed membership is the union of explicit local membership and
current Microsoft-derived membership; policy matching uses only effective
memberships whose group row has `status = "active"`. Management views retain the
source and freshness of each contribution so removing a local membership can
truthfully report that a Microsoft contribution still keeps it effective.
Membership rows can be edited for disabled managed principals, but disabled
principals cannot authenticate or exercise group-derived policy until re-enabled.

With directory integration off, Microsoft-derived membership comes from group
object IDs in a validated ID token. With integration on, see
[directory-backed group membership](#directory-backed-group-membership).
Administrators map those IDs to managed groups. A complete token list expires
after the configured lifetime (eight hours by default). With
`external_membership_ttl = "never"`, a new complete list has no scheduled
expiry. An empty complete list removes earlier Microsoft contributions.
With [membership renewal](#microsoft-membership-renewal) enabled, a refreshed ID
token can replace it too, and both writers order their evidence by Microsoft's
`iat`.
Overage admits an existing or email-prepared principal with no Microsoft groups
and allows retry with a usable renewal token. With directory integration off,
malformed group claims deny login. With it on, the Broker ignores token
groups, including malformed lists and overage markers. A just-in-time principal is created only when at least one claimed
group maps to an active managed group.
Existing explicitly linked principals may sign in with no mapped groups and keep
any independent local membership. Microsoft group mappings never assign the
managed `admin` role.

New Microsoft-enrolled humans receive server-generated `usr-<UUIDv4>` principal
IDs. Creation with enrollment omits the ID; creation without enrollment requires
an explicit ID. Account creation and enrollment commit atomically. Existing IDs
and enrollment attached to existing accounts are unchanged, with no migration.
The ID is independent of profile email, enrollment email and display name.

Explicit pending Microsoft enrollment reserves `(tenant_id, match_email)` for
one human principal, including disabled accounts. It is separate from profile
email and cannot coexist with a Microsoft login method. The configured tenant
is captured at creation; pending rows also pin provider tenant reconciliation.
For an unknown immutable subject, a validated token email may consume that
reservation before JIT admission. This is administrator-authorized linking to
the prepared principal, with no additional approval, JIT gate or mapped-group
requirement. Existing immutable bindings take precedence, including disabled
refusals. Missing or unusable email follows ordinary JIT rules without merging
accounts. Administrator edits/cancellation compare enrollment ID and revision;
binding, consumption and session creation share the immediate transaction.

Administrators may opt each managed group into automatic local membership for
new Microsoft users with the database-owned
`auto_enroll_new_microsoft_users` flag (default false). A successful Microsoft
sign-in with `microsoft_group_enrollment_processed = false` selects all active
opted-in groups, inserts missing local memberships and sets the marker true in
the login transaction, even when no groups qualify. New principals start false;
migration marks all existing principals true without backfill. Prepared,
Object-ID-linked and JIT accounts created after migration qualify at their first
Microsoft sign-in, regardless of earlier local-password use.
These memberships are persistent and independent of Microsoft evidence,
including when a group has both local and Microsoft contributions. Existing
memberships retain their attribution. Subsequent sign-ins, unlink/relink and
new enrollment never repeat assignment; removed memberships stay removed.
Disabled groups retain the flag and resume assignment for future first sign-ins
when re-enabled, with no backfill. Concurrent group edits serialize with login.
The login commit is the once-only boundary, even if later audit or cookie
delivery fails. Local login and membership renewal do not trigger assignment.

The transaction returns the enrolled IDs for the successful login audit's
`autoEnrolledGroupIds`, plus `jitCreated`, consumed `enrollmentId` when present,
and `displayNameUpdated` for changes to an existing principal. Group flag changes
submit a preflight and a separate `success` record under the group operation,
with old/new values captured in the mutation transaction. Completion delivery
is independent of the committed group mutation.

### Microsoft directory account refresh

The directory integration reads existing Microsoft accounts at startup and
once per configured interval. A generation-fenced transaction rechecks the tenant,
object ID, method ID and creation time before applying each response. The refresh
writes the profile, any first username assignment, and the Microsoft block
together. A new block revokes browser sessions even for a locally disabled user. Only a definitive user-by-ID 404 or a complete user reporting disabled
can block. Only an enabled read by ID can lift a block. A token failure stops
new lookups while the worker still applies completed results. The worker audits each change as
`microsoft_directory.account_updated`. A verified administrator add or link applies the same directory profile and membership rules in the transaction that attaches the method.

#### Directory-backed group membership

With directory integration on, the configured tenant and Microsoft object ID
identify each existing method. The timer and administrator refresh replace each
successful active mapping's evidence in one transaction for the trigger. A newer
attempt, including a failure, fences an older result. Reads skip methods created
at or after their start. Mapping failures keep the last successful evidence.
Local membership survives. Any mapping, including a disabled one, prevents
new local memberships and automatic enrollment for that group.

When member lists disagree about a person's enabled state, even within one
list, the timer reads that person by ID before applying membership. If the read
fails, or the trigger only reads groups, each mapping that listed the person
keeps its prior evidence for them. A successful list that omitted the person
removes its evidence. Differences in name or email alone leave membership
decisions to the lists. The timer reads the profile by ID to resolve those
differences. If the lookup fails, the stored profile stays unchanged. A unanimous
disable from the accepted lists still blocks the account.

Existing-account sign-in makes no directory request. JIT and pending completion
use a bounded person read before the store transaction. Only mappings whose latest
attempt succeeded and whose identity and sequence still match may grant access.
If JIT, pending completion, administrator add or link loses every initially
eligible match during the read, Broker returns `directory_unavailable` and
rolls back the write. If some matches survive, they grant membership. A mapping
already failing or awaiting its first successful refresh at read start is
ineligible. Without an eligible match JIT denies admission, and a pending
account can complete without the group. The store also fences renewal starts and
commits with the applied directory marker.
On switch-on, existing token grants last at most eight hours and keep any
earlier deadline. On switch-off, confirmed memberships can carry over for
one finite lifetime from their last Graph confirmation, or eight hours with
`"never"`. Further switches and restarts preserve the earliest deadline.
Access keys and identity tokens use the same active groups. The key resolution
limit of 256 counts each distinct local or Graph-confirmed group once.

### Microsoft membership renewal

`browser_auth.oidc.microsoft.membership_renewal` defaults to `true` with a
finite lifetime. With `"never"` it defaults to `false` and cannot be enabled.
Directory integration pauses renewal and leaves usable credentials intact
unless renewal is turned off. Only a flow started and completed with renewal
active captures the credential. While active, sign-in also requests
`offline_access`, and its transaction upserts the login method's
`oidc_membership_renewals` record: the returned refresh token together with the
sign-in ID token's `sub`, exact `aud`, `azp`, `auth_time` and the SHA-256 of the
flow's nonce, AES-256-GCM encrypted, or an ended `not_issued` record when no
usable token came back. On overage the same login can retain a usable earlier
credential with its original validation context. Requests then renew that evidence during identity
admission; nothing runs on a timer, so an idle person is never renewed. The
[operator guide](operator-guide.md#microsoft-membership-renewal) describes the
operational behavior and outcomes, and [the
store](database.md#microsoft-oidc-state-and-membership) the record.

**Hint and context.** Membership is still read synchronously under the store
mutex, so the outbound call never happens inside identity resolution or any
store transaction. Instead resolution returns a `MembershipRenewalHint`, read in
the same store call as the membership: the login method ID, its evidence
`valid_until`, the record's state, token version and `next_attempt_after`. It
exists only for an enabled `user` with an active Microsoft login method whose
record is `active`, `retrying` or `blocked`, while the provider is enabled. Ingress
middleware on the public and gateway routers gives every request a task-local
`RenewalContext`, which allows one wait per request; later admissions in the same
request make only the non-blocking checks.

**Admission.** `admit_membership_renewal` runs after resolution in
`resolve_identity_blocking` (HTTP invocation, discovery, specs and management by
token), the browser-cookie helper (portal and cookie management, session reads
and password change), HTTP MCP intake after intake resolution and before
protocol handling, and the Git gateway's Basic-token and forwarded-identity
branches. Body admission resolves identity without renewal, so the handler's
admission is the single renewal point of a request. With `ahead` a quarter of
the TTL, evidence valid for longer needs nothing; evidence inside `ahead` starts
a speculative renewal while the request proceeds; expired or absent evidence
waits once, for at most 15 seconds. After every wait, whatever its outcome, the
entry point checks the identity once more: ordinary credentials (Broker tokens,
browser sessions, Git Basic tokens) are resolved again from the same credential,
and attested identities (identity token, username bindings, forwarded Git
identity) revalidate their original proof and caller-security epoch; a new
proof is never substituted. Later revalidations in the same request, such as the
MCP pin or final admission, read the store and see the renewed evidence. This
is the one exception to discovery's read-only rule: discovery renews the
caller's own membership but never contacts upstream services or refreshes OAuth
connections.

**Flights.** A process-wide registry on the reloadable state, which survives
reloads, maps each login method to at most one in-flight renewal. A request
first joins an existing flight; only without one does it consider starting one,
which is refused during shutdown, while the provider throttle set by a 429 is
active, or before the hint's `next_attempt_after`. At most eight redemptions run
at once; a waiting flight queues for a permit until its request's deadline (at
most 256 queued), and a speculative flight starts only with a free permit. Each
flight runs in its own tracked task in the triggering request's tracing span,
so a waiter's cancellation never aborts it.

**One renewal.** After its permit, a flight rechecks the provider settings and
throttle, then starts its attempt durably in one immediate transaction
(`start_oidc_membership_renewal` through `token_store_call_from_snapshot`): the
provider enabled at the flight's configuration generation, the method active,
the principal an enabled `user`, the record not ended, `next_attempt_after`
passed, the last attempt at least 60 seconds ago and the evidence still inside
`ahead`. It records `last_attempt_at`, which nothing clears, and decrypts the
payload. Audit delivery does not gate renewal. The redemption posts `grant_type=refresh_token` with
`client_secret_post` and the sign-in scopes to the discovered token endpoint over
`MicrosoftOidcHttpClient`, whose token request keeps the HTTP status and
`Retry-After` even when the body fails or exceeds its bound
(`microsoft_oidc::renewal` in core). Only the status, `Retry-After`, Microsoft's
`error` and numeric `error_codes`, or the ID, refresh and access tokens of a 200
are taken from the response; the access token only checks `at_hash`. The ID
token passes the validator the sign-in callback uses (`oidc_id_token.rs`),
parameterized by a reference: the callback requires the flow's nonce, and
renewal requires the stored `sub`, exact `aud`, `azp` presence and value, an
absent or equal `auth_time` and nonce, and the login method's Broker subject.
A different `sub` or user Object ID is an identity mismatch; any other
difference is an invalid response. Classification follows the precedence in
the operator guide's outcome table.

**Ordering and fences.** The login method keeps the highest raw `iat` of trusted
observations even when renewal is off. Older tokens cannot replace evidence.
Without a renewal record, flow order breaks ties. With a record, both writers
require a strictly newer token and keep `observation_iat` in sync with the
method. A newer trusted overage clears Microsoft grants and preserves the watermark.
The Broker keeps a usable renewal credential for the same identity and retries
with backoff when renewal is enabled. The TTL still counts from
`min(iat, now)`, so a Microsoft clock
ahead of the Broker's can neither reorder observations nor lengthen evidence.
Each outcome write, success or failure, runs in one immediate transaction
through `token_store_call_from_snapshot` and requires the snapshot to be
current, the same provider generation, tenant and client, the method active with
the same principal and subject, an enabled `user`, and the token version read at
attempt start. A failed fence writes nothing, so a sign-in, unlink, disable,
reload or configuration change during a renewal supersedes it. Once submitted,
the write runs to completion in its independent owner, and the same tracked task
submits the `oidc.membership.renewed` or `oidc.membership.renewal_failed`
record after the commit.

**Shutdown.** When drain begins, the registry stops new flights and cancels
flights that have not submitted their outcome write; they write nothing more.
After operations drain, shutdown waits within the remaining budget (at least
100 ms) for submitted writes and logs `oidc_membership_renewal_unfinished`
with the login method and phase of each renewal still running. An unfinished
renewal prevents a clean handoff. The local audit writer drains separately.
See [managed ownership and local state](#managed-ownership-and-local-state).

## Local identity-token operation

The optional Linux `[local_socket]` listener hosts named local operations;
`identity_token` is its only supported operation. `serve --local-socket` overrides
the configured path. Settings are restart-only and require managed identity,
managed storage and credential encryption, independently of Broker tokens.
`POST /v1/local/identity-token` is absent from the TCP routers and discovery.
It accepts no body and uses the connection’s kernel peer credentials, ignoring
identity headers and cookies. Blocking account-database lookups run off async
workers under a small concurrency cap. UID 0, the Broker’s own UID and configured
refused accounts cannot use it. A UID-to-name-to-UID round trip must agree before
an exact stored username can select a human. Account standing is checked before
reading the existing encrypted token. No token is created or replaced. A
configured audit destination is required for release. The Broker submits
admitted outcomes without token material. An authorized release proceeds
even if delivery fails.
`agent-access identity-token` provides the bounded local credential-helper
interface, with credential-only stdout and plain failure messages on stderr.


## Trusted human identity and MCP admission

`X-Agent-Access-User` selects one typed username ingress mode before ordinary
principal authentication. A direct caller uses `Authorization` and fixed context;
a relayed caller uses `X-Agent-Access-Caller-Authorization` and its fixed/asserted
context contract. Both require an explicit namespace and exact managed name
binding. This mode is invocation-only on HTTP MCP; all other routes reject the
user header. The shared human gate controls both usernames and fingerprints,
independently of token inventory, issued tokens and browser sign-in.

Each path also has its own settings: a username binding has Enabled and
Read-only, and the identity token, one record per human, has Broker tools
(`enabled`) and Read-only. A disabled binding or token resolves like an unknown
name or fingerprint for Broker invocation. Credential resolution and local
retrieval ignore the identity token’s two settings and apply account standing. Both identity sources converge on one attested identity with
synthetic `agent_invoke` caveats for every configured context, and the admitted
path's read-only setting travels with it as `identitySource.readOnlyAccess`
(serialized into invocation audit and bound into discovery cursors, but never
into `token_scopes` or stored token caveats). One agent-invoke ceiling rule
judges each action for invocation, Git admission, caller discovery and resource
clauses: execution context, then the read-only class ceiling, then service and
action caveats. A read-only invocation needs a served action descriptor
with `read_only = true`. For a supplemental permission bound to that action,
the same ceiling checks the policy catalog's read-only classification.
The permission itself has no executable descriptor.
The rule runs before grant selection and removes no grants, so a
permitted read selects the same grant as on a full-access path. A refusal is
`ServiceActionDenied` ("identity access is read-only") with an `identityAccess`
audit payload, before credential lookup, OAuth leasing, scope resolution or
dispatch; an unknown action on a read-only path receives the same denial. Git
push is refused at receive-pack discovery and POST before the body is parsed,
keeping the classified repository scope; the POST's unread body is only
discarded. An attested identity without valid synthetic caveats lists nothing
and is denied. HTTP MCP resolves hidden tools
through the caller-filtered registry, so a write call there is an unknown tool,
and `initialize` and `server/discover` add a read-only sentence to the server
instructions. A request is judged against the runtime snapshot it was admitted
with.

MCP carries a private identity proof from initial resolution through body
intake, session ownership and final governed admission. It pins human
incarnation/gate version, identity kind, binding ID/version or inventory
revision, the path's read-only setting, and caller security epoch. Final
admission atomically checks current managed identity state and current caller
security before credential or provider work. A changed mapping rejects the
original request; it never changes its principal. Database and caller versions
prevent disable/enable, read-only changes, pause/resume and A→B→A changes from
restoring old session authority. Every Enabled or Read-only change advances the
binding version or inventory revision, and secret rotation keeps both settings.
Username proofs do not depend on inventory revisions.

Confirmed stale proofs are removed in background cleanup and before the session
cap, without cancelling independently admitted work. Unavailable state is not
proof of staleness. A completed pause prevents later admission but does not undo
operations already admitted. See [MCP lifetime](mcp.md#trusted-identity-and-session-lifetime)
and [database invariants](database.md#managed-identity-access-and-bindings).

## Agent token issuance and read-only tokens

Issuance permission is administrator-owned state on principals and managed
groups. Each configured object pairs `mode` with explicit
`allowedExecutionContexts`. New principals default to Inherit with no contexts;
new groups default to Disabled with no contexts. Enabled modes require a
nonempty configured set. Account overrides replace group authority completely.
Otherwise, the most permissive active effective managed group wins separately
for each context in its own list. TOML identity contributes no managed groups.
The effective projection is `{source, contexts}`; enabled context rows carry the
mode and only the groups tied at that context's winning mode. Explicit account
rows have no group IDs. Missing rows mean Disabled.

Principal HTTP creation is create-only and refuses duplicates with 409. The
internal `ManagedStore::create_or_update_principal` upsert applies the pair only
on insert and preserves existing overrides. Access PATCH replaces a supplied
complete pair atomically, while omission preserves it. Equivalent reordered
context sets are no-ops. API/CLI writes are last-writer-wins, without a version
precondition. Status changes preserve the pair.

A validated ordered context registry comes from the runtime configuration; absent
`[execution_context]` means exactly `default`. Store operations receive this
registry with trusted identity authority, never from request JSON. Migration
`034_agent_token_issuance_contexts` adds owner/context child tables and atomically
seeds enabled existing policies with all contexts in the startup configuration.
It preserves token bytes, seeds only once, and does not grant future contexts.
Structural validation enforces every pair's invariants. Separate configuration
membership validation checks every principal and, under managed identity, every
group, including inactive owners. Dormant TOML groups cannot block context
retirement; switching back validates them before publication. See
[retirement and recovery](operator-guide.md#issuance-context-retirement-and-recovery).

Personal issuance resolves one current membership and the complete context policy
inside the immediate insertion transaction after obtaining its write lock and
after ordinary validation and active-account/self-service checks.
Every requested context must permit issuance; false `readOnly` requires all of
them to permit writes. It never coerces the Boolean, trims the set or splits the
token. Unrequested contexts do not affect the decision. The runtime snapshot and
policy-mutation fence serialize registry reload with context-bearing writes,
including group mutations. Administrative issuance uses admitted administrator
write authority independently of personal mode, contexts or read-only limits;
it retains current target-grant and ordinary token checks. An administrator using
the personal endpoint follows personal policy.

Local login and both password-change paths capture their optional policy
projection inside the authentication transaction before successful state changes,
then render that captured result. Policy-only changes do not edit or revoke
tokens, change role assignments, enter identity/MCP owner proofs, publish a
runtime epoch or touch invocation limiter capacity/history. A failed registry
reload preserves the active runtime and shared invocation policy. Grant options
remain a preflight check; transaction-current issuance permission does not create
a stronger transaction-atomic grant-validation contract.

Every issued `agent_invoke` token stores required `readOnly` alongside contexts
and optional service restrictions. The shared action-ceiling rule checks it
before credential, OAuth, scope or dispatch work without filtering grants.
Read-only **Follow current grants** tokens can inherit future reads while writes
stay excluded. Explicit current write selections are invalid on new read-only
issuance; existing-token preview instead intersects retained selections with
current grants and classifications. Preview uses the token's Boolean, never the
manager's login path or owner's current issuance mode.

Token refusals use `service_action_denied`, message `broker token is read-only`,
and `brokerToken` audit provenance. Issuance-policy refusals use host-only SDK
`ReasonCode::TokenIssuanceDenied` (`token_issuance_denied`, HTTP 403), with
`disabled`, `context_not_allowed`, or `read_only_required` details in that
precedence order. Identity summaries expose
`brokerToken: {readOnly: boolean}` only for admitted issued agent tokens with a
present token ID. Trusted-path `readOnlyAccess` remains separate; synthetic
trusted-path scopes contain false but never populate `brokerToken`.

The mutation owner retains token insertion, transaction-captured full policy and
completion audit after disconnect. Policy-edit receipts capture previous/current
complete pairs in their mutation transaction; principal creation captures its
initial pair, including defaults. Account access and group edits keep the
best-effort completion attempt in the same cancellation-resistant owner as the
mutation. These management receipts are globally scoped; context names do not
supply a service scope. A committed issuance returns its secret regardless of
audit delivery. Issuance is never retried automatically. See
[storage and recovery](database.md#agent-token-issuance-storage-and-upgrade)
and [account settings](roles.md#agent-token-issuance).

## Application access

A client application obtains Broker tokens for a person who approved it.
Both confidential clients and installed applications use OAuth
authorization code with PKCE. Confidential clients also use HTTP Basic
authentication, non-rotating refresh tokens, revocation and token status.
Installed applications use rotating refresh tokens and can revoke their
own grants and Broker tokens. A Broker token is an ordinary `agent_invoke` row in
`broker_tokens`. An access key lives in `access_keys` and identifies its owner
to a resolving service. A Broker-tools key also supports the trusted
fingerprint identity path, within the application's current Broker limits;
the raw key is never a Broker credential. See [application access](applications.md).

Each runtime generation loads TOML registrations, confidential client
secrets and the shared `[unlisted_applications]` configuration beside the
trusted callers (`applications_config.rs`). The managed store owns sign-in state
(`managed_store/application_access.rs` and `managed_store/application_refresh.rs`).

- **Pending requests.** Authorization resolves the client by registered
  address or ID, or by an unclaimed typed ID or address when unlisted
  applications are enabled. The shared application uses `~unlisted` and
  local returns only. A public registration without a return list also
  uses local returns. The Broker validates both IDs and return addresses
  locally. It stores the request for 10 minutes and redirects the
  browser to the literal portal path `/ui/authorize/<id>`, which the existing
  sign-in return rule carries through local or Microsoft sign-in. The store
  keeps the ID's hash and encrypts the request under a key derived from the
  raw ID, as `oidc_authorization_flows` does with its payload.
- **The decision.** Two management routes serve the portal page with the
  person's browser session; bearer tokens cannot consent. Approval runs in one
  transaction: it consumes the request, checks again that the application's
  level is not `none`, that the person is an enabled human and that an
  administrator has not disabled their access, and issues a one-use code bound
  to the client, redirect URI and PKCE challenge, for the existing access or a
  not-yet-connected placeholder. It changes nothing else: a working consent
  stays as it is until the code is redeemed. A refused approval rolls back,
  leaving the request for the return to the application. The read supplies the
  current registration's access key type IDs and display names in configured
  order. Confidential consent shows those types and explains that an
  administrator can change them. Eligibility and username standing do not
  gate approval. The installed client's read includes the return host and
  kind, with `clientId` for a listed client address or the exact presented
  unlisted ID. Browser returns carry `iss`.
- **Minting.** The token route authenticates Basic for a request with any
  `Authorization` header. Otherwise it validates the form and resolves the
  installed client before inspecting the grant. Code exchange and refresh
  run in immediate transactions. A confidential exchange replaces
  every prior grant on the access, ends their credentials and cancels its other
  outstanding codes. An installed application adds one grant per exchange, evicts
  the least recently used grant at 64, and keeps the other grants and codes.
  Unlisted grants share one access per person. Exchanges, renewal and both
  forms of revocation compare the exact client ID for a shared grant.
  Each installed grant records the authorization resource without its query
  when supplied. Another mint at 16 live Broker tokens for that grant ends
  its oldest live token in the same transaction. A Broker token's caveats
  are the application's contexts and services
  and `readOnly` when the application's level is `read_only` or the access is
  read-only. The host runs it through the reload fence used for token issuance
  (`token_store_call_from_snapshot`), so the registration it was admitted with
  is the current one, in an owner task that submits the completion event
  and keeps the request's admission permit until it has finished, whether or
  not the response waiter is still there. An installed application's exchange
  and refresh submit an attempt before the store transaction. Delivery cannot
  prevent the transaction or withhold its resulting token.
- **Rotation.** An installed application's refresh token has a fixed
  handle and rotating secret. The transaction classifies the token before
  checking whether the grant can mint. A successful refresh using the
  current token retires it and changes the secret. For 60 seconds, presenting
  the latest retired token lets the Broker decrypt the current secret using
  that token and the Broker's token hash key. The retry returns the same
  current refresh token in another mint. Earlier tokens retired within 60 seconds
  fail with `invalid_grant` and leave the grant in place. Other tokens with
  the handle of that client's live grant are reuse. The transaction ends the
  grant with its Broker tokens and the refusal records the affected grant.
- **Access keys.** A confidential refresh request selects one of two fixed `resource` URIs
  for a resolving-service key or a Broker-tools key; absent `resource` selects
  a Broker token. The mint transaction checks the current registration's
  types, the person's key standing and eligibility, then its independent cap
  of 256 live keys per access. The key records the access link, its grant ID,
  the username incarnation and a fixed expiry bounded by the registration
  TTL and eligible types' current maxima. Application keys carry no stored
  type links. Only a Broker-tools key stores a fingerprint (migration
  `041_application_access_keys`). Resolution and status
  evaluate current standing, linked access and grant, registration and eligible
  types.
- **Ending tokens.** Every actual access-settings change revokes its live
  Broker tokens; it ends keys only when disabling the access. Removal,
  disconnect and confidential code exchange end both credential kinds across the
  access. Refresh-token revocation ends that grant's Broker tokens and keys
  in the same transaction. A database trigger ends Broker tokens when the
  person is disabled; keys become inactive while disabled or identity access is paused,
  without revocation. Startup and each reload, once its generation is published
  and can no longer be rejected, revoke the live Broker tokens the generation's registrations would no
  longer mint, so an operator's narrowing never waits for token expiry. The
  reload hands its mutation fence and admission permit to an owner task for
  this step, so it submits its outcome even when the reload's waiter is
  cancelled and no mint or reload interleaves; mint re-checks the published
  registration, so nothing is minted under the old one meanwhile. A failure
  is reported in the reload result, logged and audited, and retried by the
  next reload or startup. Keys end for a removed registration, one
  with `connect = "none"`, or one whose client type or address has changed.
  A client change ends the earlier grant's Broker tokens too, with the
  audit reason `client_changed`. Reconciliation keeps the grant. Current
  evaluation stops invalid keys even if reconciliation fails. The
  `revokedTokens` result and audit count includes keys. Startup has published
  nothing, so it stops instead of serving when the step fails.
- **Restrictions outlive consent.** A person's disconnect ends every grant
  on the access. Single-sign-in removal through the personal browser route or
  administrator route ends that grant and its live credentials in the same
  transaction. Ending the last counted grant through those routes disconnects
  the access and cancels outstanding codes. A confidential client's refresh-token revocation disconnects
  the access only when the revoked grant is its last. An installed
  application revokes its own grant by refresh-token handle, or a single
  Broker token by its grant link. Revoking or ending the installed grant
  through reuse preserves the access settings and outstanding codes.
  A disabled or read-only access stays available
  for the next approval, and only an administrator can delete it. The
  settings version does not move for connecting or disconnecting.
- **Idle grants.** A rotating grant past the current application's idle
  TTL cannot refresh. It still keeps the access connected and counts toward
  the cap while its Broker tokens are live. When they have all ended, it
  ceases to count and retention purges it. The access survives retention
  while a code awaits exchange, a live credential remains or an
  administrator's restriction applies. Disabling the shared application
  ends its Broker tokens but preserves grant rows and last-use times without
  an idle deadline. Re-enabling evaluates the configured TTL against those times.
- **Current configuration.** Consent reads, decisions and code exchange
  resolve the stored client ID against the fenced generation and require
  the same application, type and a matching return URI. Tokens carry
  `application_access_id` and keys have the `application` origin, which hide
  them from the individual inventories and select them for deletion 7 days
  after they end. Access lists' `liveTokenCount` counts unrevoked, unexpired
  Broker tokens and application keys; username key counts include application
  keys. If an unlisted client becomes listed, reconciliation ends Broker
  tokens only from unlisted sign-ins made with that client ID and keeps
  those grants.
- **MCP presentation.** HTTP MCP can use an authenticated Broker token's
  issuing application to resolve presentation settings on each request.
  A query value wins, then the application's setting, then the normal
  default. Missing application provenance skips the application tier.
  This lookup neither decides admission nor changes audit identity.

The token, revocation and introspection endpoints answer RFC 6749 JSON. A
response layer outside transport admission rewrites other refusals on those
paths, so rate limits and body limits keep the same contract. Transport
admission classes all three paths as authentication requests, so an unrelated
Broker token or session never exempts them from the source budget. Connecting
is independent of self-service and agent-token issuance policy. A person can
list or disconnect an entire application access using a browser session or
`user_manage` token. Consent and personal removal of one sign-in require a
signed-in browser session, with CSRF protection on writes.

## Usernames and access keys

An access key is a credential the Broker issues for another service. A
resolving service that receives one from a client asks the Broker whose it
is, and applies its own rules to the answer. The Broker never accepts a raw
access key as a credential. A trusted caller may forward a Broker-tools
application key's fingerprint through the path described below. The feature has
three parts: a username stored on each account, access key types with settings that say who may hold each,
and the keys with their resolution route. All of it requires managed
identity authority; configuration that defines a type, a `[usernames]`
entry or the resolution capability under TOML identity authority is refused
when it is loaded.

**A separate kind of credential.** A key is `aab_ak_` followed by 43
base64url characters. Keys live in `access_keys`
(`managed_store/access_keys.rs`), apart from
`broker_tokens`, with a keyed hash of the value. Only Broker-tools application
keys additionally store a fingerprint and may be looked up through trusted
fingerprint identity. Application mint, revocation and status share the key
store; the resolution endpoint's fingerprint form remains identity-token-only.
The raw prefix, well formed or not, is refused at every Broker credential boundary:
static principal tokens, trusted caller credentials on both transports,
imported identity tokens and Broker token lookup. A key's identity and expiry
are immutable and revocation is final. The expiry is mint time plus its
chosen duration, or absent when every chosen type offers `"never"` and that
is the requested lifetime. Application issuance instead uses the registration
TTL and eligible type maxima described above.

**Forwarded application keys.** Fingerprint admission looks for an identity token
first, and looks for an application key only if no identity token matches. A
matching disabled identity token never falls back. Key admission and proof
revalidation after waits both run the full current key evaluator and the same
application-scope builder as Broker-token minting. Contexts, services and
read-only flow through the invoke ceiling; grants remain unchanged.
The private proof binds the person, gate, fingerprint, key, application access
and version, and limits digest. An unchanged proof survives a wait; changed
proofs fail without resolving a replacement identity. Lookup writes nothing.
The source is `forwarded_application_key` with application and key IDs and no
token ID. HTTP invocation and discovery accept it; each gateway must opt in
through its own `allow_forwarded_identity`. HTTP MCP and management refuse it.
An explicit principal credential takes precedence. See
[trusted callers](trusted-callers.md#ordinary-tokens-and-forwarded-fingerprints).

**Usernames.** A username is the ID a person is known by to the services
that resolve their keys; a service account is known by its principal ID.
One primary key in `account_usernames` holds both, so a person's name never
equals a service account's ID in either order of creation, and triggers
keep the service-account rows. A person's name is decided in one of two
modes on the account. In `from_email`, the default, a listed email domain
can supply a missing name. In `manual`, an administrator assigns or
withholds it. Profile changes, linking, sign-in, changing modes and the
startup or reload fill all preserve an existing allocation. The fill runs in its own owner, one bounded batch per transaction
under the reload fence. The first holder keeps a name: a later account
whose email gives it gets none and shows the conflict. Reserved names and
names on the operator's list of IDs already in use, which need an
administrator's confirmation per account, are evaluated against the current
configuration at every use. The profile email only names the account it is
stored on; it never finds or merges accounts.

Every allocation of a name has an incarnation, new whenever the value
changes or a released value is taken again by anyone. A key records the
incarnation it was minted under and resolves only while that is the owner's
current one, so a change of name ends the owner's keys without touching
them. A name that stays the same keeps its allocation: an email edit that
gives the same name, or a switch from `from_email` to `manual`, ends
nothing.

**Access key types and who may hold them.** `[access_key_types.<id>]`
defines a type: a display name, an optional description for people, ordered
`lifetime_options`, a `default_lifetime` from those options and whether people
may create keys of it themselves. Its current maximum is unlimited when
`"never"` is listed and otherwise is the longest duration.
A type names no execution contexts and says nothing about where it works:
the resolving service decides that. Who may hold a type is managed state
(`managed_store/access_key_types.rs`), decided one type at a time: the
account's `deny` refuses, its `allow` permits, and otherwise at least one
active managed group the account belongs to must allow it. Local membership
counts in both switch states. Microsoft-linked membership also counts while
directory integration is on. New accounts and groups allow nothing, so a configured type
is on for nobody until an administrator allows it. The decision is made in
the mint transaction and again at every evaluation, for people and service
accounts alike, so withdrawing a type stops existing keys. Startup and
reload refuse a configuration that no longer defines a type a saved setting
names.

**Issuance.** A person creates a key from their own signed-in browser
session, for types they may hold that are open to self-service. No key is
issued that could not work. Both ways of issuing first check `account_standing`.
The account must be enabled, have a usable username and hold at most 256
distinct active groups. A person's identity access must also be present and
unpaused. Local memberships count in both switch states and Microsoft-linked
memberships count while directory integration is on. A refusal gives the same
reason as resolution. Once the account passes these checks, Broker checks the
requested types and then the offered `lifetime`.
Malformed lifetime strings, including zero and durations over `3650d`, have
already been rejected with `input_invalid` during request-body validation,
with no supplied value in the message. A well-formed lifetime must match an
option of every chosen type by effective duration, or `"never"` literally;
the server supplies no default. The mint transaction checks the
account, the session and every requested type again, and trims nothing.
An administrator issues a key for a person or a service account under administrator authority; the
key belongs to that account. A mint and its success record belong to one
owner task under the reload fence that also holds a shutdown-drain lease:
the secret is returned only after the record is written, and a committed
key whose record failed is never revealed. The personal routes are offered
by the catalog only while a type is configured and only to a browser
session.

**Resolution.** `POST /v1/access-keys/resolve` is not a governed request
and admits no principal (`handlers/access_keys.rs`):

```mermaid
flowchart TD
    Request[POST /v1/access-keys/resolve] --> Method{POST?}
    Method -->|no| NotAllowed[405, nothing checked or recorded]
    Method -->|yes| Caller{Caller credential with the capability?}
    Caller -->|no| Refused[401 or 403, small bound of its own]
    Caller -->|yes| Pool{Slot in the pool, within the caller's share?}
    Pool -->|no| Busy[429, not audited]
    Pool -->|yes| Body[Headers, request ID, 4 KiB body]
    Body -->|malformed| Counted{Within the caller's rate?}
    Body --> Lookup[Keyed hash, one indexed read]
    Lookup -->|no stored key| Counted
    Counted -->|no| Limited[429, not audited]
    Counted -->|yes| Answered[400 or bare inactive]
    Lookup -->|stored key| Evaluate[Owner, username, groups, types now]
    Evaluate -->|active| Facts[200 with the key's facts]
    Evaluate -->|not active| Inactive[200 with key ID, owner and reason]
```

The caller is a trusted caller with `allow_access_key_resolution` for a key
or `allow_identity_token_resolution` for a token fingerprint. Both are part of
the caller’s security contract, and its credential is checked
before any of the body is read. The route's capacity is its own: it takes
no shared, anonymous-body, per-source or per-principal capacity, spends no
authentication budget and never waits for a membership renewal. Every
request runs in the route's pool, which alone bounds a lookup for a stored
credential, so a resolving service’s rechecks never fail on rate. One caller entry
holds at most its share of the pool at once, so a caller whose requests
stall cannot keep the others out. The per-caller
rate counts only what cannot be tied to a stored credential: a well-formed key
or fingerprint no store holds, a malformed request (a request abandoned while its body was
being read is one) and a lookup that failed. Beyond it the
answer is 429, as is a request the pool turns away.

An active key answers with its subject (the person's username or the
service account's ID), the username incarnation, the groups the subject
holds by active local membership or, while directory integration is on,
Microsoft-linked membership, the types it may use now with the moment
each stops, how it was issued, its ID and its expiry. `expiresAt` is null for
a key with no expiry. Each type's `validUntil` is the earlier of the key's
expiry and mint time plus the type's current maximum, or null when both are
unlimited. A stored inactive key answers with exactly `active: false`, `keyId`, `owner` and `reason`. The owner
is the current usable username or service-account ID as `{kind,id}`, or null
when no usable name exists; revocation, expiry and account or identity-access
status do not suppress a usable name. A renamed owner is reported under the
current name. The [inactive reasons](http-api.md#access-key-resolution) describe
why the key cannot be used. Unknown keys receive only `active: false`; the core
resolver uses that bare form for malformed values too, while malformed HTTP
requests are refused with 400. Resolution identifies a key; it decides nothing
about a request. No outcome writes an audit record, including caller or input
refusals, limits and failed lookups. The resolving service logs every decision
and refusal itself. Audit-store availability never changes an answer. Issue,
revoke, settings and username changes still submit deferred audit records.
A resolution reads
current state every time and writes nothing but a coarse last-used time, at
most once in five minutes per key, whose failure never fails it. An answer
never returns fewer groups than the subject holds: beyond 256 the key is
inactive instead.

The identity-token request has exactly `identityTokenFingerprint`, a lowercase
`sha256:` fingerprint; requests with both it and `key`, neither, duplicates or
extra members are refused. The active answer is `active`, a user `subject`,
`usernameIncarnation` and `groups`. Stored inactive answers have `active`,
`owner` and `reason`, without key members; only the bare inactive answer is
unknown and charged to the unknown-value rate. Resolution shares the access-key
account-standing checks and ignores the token’s Broker tools and Read-only
settings. It does not update last-used time. The route keeps its existing
capacity, size limits, discovery exclusion and unaudited outcomes.

| Change | Effect on a key at its next resolution |
| --- | --- |
| Revoked, or expired | Not active, finally |
| Owner disabled, or a person's identity access paused | Not active until re-enabled or resumed |
| Username changed or released | Not active: its incarnation is no longer current |
| Username reserved, or awaiting confirmation | Not active until usable again |
| More than 256 distinct active groups (local memberships always count, Microsoft-linked memberships count while directory integration is on) | Inactive until the count falls to 256 or fewer |
| A type removed, withdrawn or outlived | The key works with the types that remain, or is not active with none |
| Local membership changes, or Microsoft-linked membership changes while directory integration is on | The answer carries the groups held now |

**Management surface.** The routes for names, keys and types
(`handlers/management/account_usernames.rs`,
`handlers/management/access_keys.rs`, their catalog specs and result
schemas in core `api/access_keys.rs`, CLI `access_key_commands.rs`) state
what a page shows, so that no client re-derives a server decision: a listed
key names each type it carries and whether it still holds it, a username
says what the saved email gives and how many live keys a change would end,
every request that can change a name answers with what it did, and a person
and an administrator are told the account-level reason why no key can
work. Every body is read from a JSON object only.

See [configuration](configuration.md#access-key-types), the
[HTTP API](http-api.md#access-key-resolution), the
[database reference](database.md#access-keys-and-usernames),
[access key type settings](roles.md#access-key-types),
[trusted callers](trusted-callers.md#access-key-resolution) and the
[administrator guide](administrator-guide.md#usernames-and-access-keys).

## Execution-context boundary

The fixed `X-Agent-Access-Context` header is a trusted ingress attribute, not a
credential or ordinary caller-controlled policy input. Broker authenticates a
named trusted caller before accepting context or identity assertions on HTTP,
MCP and Git. Each caller has fixed or asserted context capabilities and a separate
identity-forwarding permission. Header-free clients use ordinary authentication
at the same endpoint. Unauthenticated context assertions are rejected, including
when no callers are configured. See [Trusted callers](trusted-callers.md).

Every governed request resolves to one concrete safe slug. With
`[execution_context]` absent, only a missing header is accepted and resolves to
built-in `default`; a present header is rejected. A configured
`default_context` is a conservative fallback for contextless callers, including
direct clients sharing a trusted-caller endpoint. Asserted callers cannot use
that fallback, and fixed callers receive their configured value. With no direct
default, missing direct-client context fails closed. Duplicate, list-shaped, malformed, or unknown values
always fail closed. The header is reserved from identity, CSRF, and configured
HTTP client-header settings and is never forwarded upstream.

Every normalized TOML or managed grant has a nonempty finite context list.
Context intersects subject, service, action, resource scope, and credential
mode. Agent-token issuance requires a finite `allowedExecutionContexts` caveat
containing one or more effective contexts; it can only narrow this grant set.
Stored tokens without valid contexts or a Boolean `readOnly` fail closed.
Stored caveats cannot be amended; issue a replacement to change them.

An agent token may additionally store one `serviceRestrictions` entry per
selected service. Each entry contains an action list and optional `resources`
references to catalog entries and groups. Omission follows grants; a present
empty selection permits no resource access. Group references are live, while
the token's selected IDs remain immutable. Resource context and enabled-state
changes take effect on subsequent requests. The token boundary intersects
current policy and does not participate in grant ranking or credential selection.

The principal-scoped agent-token options projection describes constituent
services, actions, resource availability, and execution contexts without
creating a grant. It also names each configured service (display name and
gateway broker hosts) and classifies each action as reviewed read-only or not;
those properties of the configured service never depend on the caller's
execution context or grants. The portal keeps raw options for token choices and
uses a separate effective-access preview for **My access > Access**.
Explicit token action lists must allow both a read and its supplemental
permission for automatic lookup. Management previews report that overlap
separately for each owner domain and mode. Supplemental gateway actions
carry `supplementalTo`. Their effective coverage intersects primary and
supplemental single-target reach within the same winning credential
mode. Projection budget exhaustion preserves the entry as unknown (`too_complex`)
without changing token selections or runtime authority. Fresh personal issuance waits for
both current session and token-options refreshes, then selects all eligible
contexts from their conservative per-context policy intersection with grant
options. Later refreshes preserve the draft and require explicit correction of
stale contexts or a writable draft that now needs Read-only. Administrative forms
use target grant options and treat owner issuance policy as display-only. Simple
issuance omits service,
action, and resource caveats and therefore follows later policy changes inside
the selected context ceiling. Advanced issuance deliberately adds those
immutable caveats and requires an explicit review before the token is revealed.

Git receive-pack requests retain top-level `repo.push` and add `repo.tag.create`
when a complete bounded command inventory contains a new tag. After preflight,
one fresh policy snapshot supplies the ordinary primary decision and the
supplemental winning-grant decision. Both modes must agree; no lower grant can
bypass an incompatible winner. Host denial precedes any retained local refusal,
and only an authorized forward candidate resolves the one execution credential.
A structural failure supplies no partial supplemental inventory. Edits published
before the snapshot apply; later edits do not invalidate admitted policy decisions.
One POST retains one admission and lifecycle regardless of tag count. See
[Git gateway](git-http-gateway.md#push-validation) for create-only semantics,
requested-path identity, HTTP denials and bounded disposal.

## Policy model (deny-by-default)

`policy.default_decision` must equal `deny`. An unknown service (no provider) and
an empty candidate set both deny with `ServiceActionDenied` (403).

**Candidate grants.** Active service policy grants carry a non-empty `subjects`
list and finite non-empty `executionContexts`, and expand to one concrete
candidate per subject. Disabled managed grants
may be temporarily subjectless, but subjectless grants never enter runtime
candidate evaluation. A candidate is a grant subject that matches the identity
(`subject_rank` 2 for a user match, 1 for a group match), whose `service` and
`action` and execution context match. For ordinary operations a single grant's
`resources` selection must authorize **every** resolved target. Native search
plans coverage for the collection before resolving individual results.

**Resource matching.** Resources declare supported exact, namespace, all or
subtree selectors; each type validates its own canonical grammar.
GitLab REST and Git HTTP use the same canonical repository names and resource
entries. Jira uses projects, Confluence uses spaces and typed content locations,
and CloudBees CI uses
controller-alias/full-job-name resources. CloudBees job selectors use exact,
strict descendant namespace, or all. Confluence containment scopes compose
space and content selectors using current evidence; subtree is not a namespace
string match. Authored content identity binds only site, kind and immutable ID,
with exact/subtree coverage separate. Current container and ancestor observations
are runtime evidence, so a content grant follows an external cross-space move
without implying a space grant. Jira issue scopes are not supported. An all or namespace entry covers matching upstream objects
without catalog registration.

A grant unions its direct selections and selected groups' inclusions, retains
enabled entries permitted in the request context, and subtracts all selected
groups' exclusions. Exclusions apply even if their entry is disabled or its
contexts do not include the request context. Their effect is local to that grant;
a separate grant can authorize the target. Tokens compile the same boundaries
and intersect them with grants. See [resources.md](resources.md).

**Effective access.** Concrete-operation previews retain separate clauses
covering complete requests. Optional `excludedRequests` boundaries encode
higher-band and conflicting-mode candidates: a condition suppresses a clause
only when it covers every target of the request. This differs from the clause's
ordinary exclusions, which reject any matching target. A higher grant for A
alone must not shadow a lower grant for A and B on a request that targets both.
Search retains its action-specific planning rules. See the
[preview response contract](http-api.md) for the wire shape.

**Ordinary operation precedence.** Matching candidates are sorted by `subject_rank`
descending, then `priority` descending (default 0), then authored grant order
ascending, then subject order within that grant ascending; only candidates at
the best `subject_rank` **and** best `priority` survive. User grants always beat
group grants before priority is considered — a higher-priority group grant never
overrides a user grant.

**Ambiguity.** If the surviving top band yields more than one distinct
`credential_mode`, the request is denied as `ServiceActionDenied` with reason
"ambiguous credential mode precedence". Static config validation independently
rejects duplicate same-subject grants and overlapping containment-scope grants
with differing modes when overlap is proved. Conditional intersections, including
finite Confluence space versus an unpinned content root and lookup-backed
wildcard-vs-finite overlaps, may publish and require authoritative runtime
resolution. Identical content roots and same-root exact/subtree mixed-mode
overlaps remain statically rejectable. A command import's
command-enforced actions are exempt from both: every grant of their top band is
passed with its own credential mode, so mixed modes are not ambiguous.

Lookup-backed actions still resolve authoritative scope before this final
ambiguity check. For example, a same-precedence Jira band with a `per_user`
project wildcard and a finite `service` project grant uses the shared lookup
credential for pre-authorization metadata lookup. If the resolved project
matches both grants, final policy denies as ambiguous. If it matches only the
wildcard grant, final policy selects `per_user`, and provider-side confirmation
uses the caller's per-user credential.

**Wildcards and empty access.** An explicit `all` resource selector covers
new upstream resources. Empty selections, empty groups, disabled positive
entries, and context-ineligible entries never create unrestricted access.

### Search authorization planning

Native search combines consecutive precedence bands from the highest while
every grant selects the same credential mode. The first band containing another
mode ends selection. Each contributing grant keeps its own exclusions, so
another grant in the union can restore an excluded region. Token restrictions
intersect the result. Scalar project and space scopes can be finite values or
all except finite exclusions. Confluence content search also supports exact
page/blog and page/folder subtree predicates. See
[resource selection](resources.md#runtime-consistency-and-search).

The provider constrains JQL/CQL before upstream pagination and counts and checks
returned project/space containment against the same boundary. Missing or
ambiguous containment fails closed. Audit and effective access retain symbolic
exceptions rather than describing all-except as unrestricted all.

Omitted `projects` or `spaces` use this effective authorization boundary;
explicit selections only narrow it. The query AST represents an absent caller
filter explicitly, so empty and ordering-only JQL/CQL can browse authorized
resources. Finite boundaries inject an inclusion predicate, all-except retains
an exclusion predicate, and unrestricted all adds no resource predicate. Caller
filters remain grouped and ordering follows all injected predicates.

Caller project/issue-key/parent and space/content-ID exclusions are query filters,
never sources of authority or resource lookup requests. They do not subtract
caller-written keys from the authorization boundary; upstream aliases and renames
still resolve to objects whose actual current project or space must be authorized.
Text negation (`!~`) likewise filters admitted authority. Jira accepts it for
`summary`, `description`, and custom-field references, with field/searcher
compatibility checked upstream; its aggregate `text` field accepts only `~`.
Confluence accepts `!~` for `title` and `text` in page and blog searches.
No text operand triggers metadata or content reads, and search remains
independent of searchable-field discovery.

Jira's enhanced search endpoint requires a bounded query. Broker's local guard
requires finite authorized projects for empty or ordering-only JQL, and for
filters whose every clause is a project/issue-key/parent `!=` or `NOT IN` exclusion or
text negation (`!~`). With all or all-except access, these queries require
explicit authorized `projects` or an additional filter such as `updated >= -7d`.
Nested `AND`/`OR` groups containing only those clauses follow the same rule.
This guard does not implement Jira's complete query-bound analysis; other
nonempty filters retain Jira's endpoint-specific validation. Confluence emits
the fixed positive page/blog content-type predicate first, then complete typed
authority constraints, then the grouped caller filter. Result checks use current
location evidence and discard valid denied candidates before release. Missing
required evidence fails closed.
Empty text-mode queries remain invalid. Malformed syntax, unsupported grammar,
and query complexity limits use
`input_invalid` with safe syntax guidance; authorization and returned-resource
containment failures retain their existing classifications.

### Discovery filtering

Ordinary agent service/action lists and describes include invoke services only.
Gateway descriptors remain in the shared registry for policy, credentials,
OAuth setup, token options and audit. Explicit resource-access queries for a
known gateway remain caller-authorized; they do not advertise gateways through
ordinary discovery. Native clients receive gateway addresses during setup.

Caller discovery first evaluates current policy, execution context and token
restrictions, then inspects the credentials required by each effective action and
resource region. Missing or locally unusable execution or lookup material hides
that authority from service details, action/resource lists, runtime catalog,
OpenAPI/send schemas, and native MCP tools. An unavailable winning grant still
suppresses lower-ranked grants: discovery never falls back to shared authority.
A [token-only action](#credential-model-service-per_user-lookup) is hidden in
each region whose winning `per_user` grant would use the caller's OAuth
connection, without a requirement, and stays listed for regions a `service`
grant wins.
Search actions retain their action-wide credential selection. Providers that do
not require a separate execution credential need no dummy secret.

Policy-visible services retain `availability` (`available`, `partial`,
`unavailable`, or `unknown`) and safe reason/mode/remediation requirements. An
unavailable service has no actions or resource scope metadata. Unknown local
availability also hides the affected authority. Unauthorized services remain
absent. Management, setup eligibility and policy/token previews use policy-only
metadata so absent credentials cannot prevent onboarding.

Checks read static file/environment references, personal file-store entries,
managed encrypted credentials and imported execution slots using their execution
validation rules. Managed checks do not record usage or verification. OAuth
checks the exact binding, current connection, consent/refresh blockers, scopes
and target; a locally eligible refreshable family can remain available with an
expired access token. Discovery never acquires or refreshes credential tokens or
contacts upstream services. Its identity admission may renew the caller's own
Microsoft membership ([membership renewal](#microsoft-membership-renewal)),
which is not upstream service access. Results are reused within a service's
discovery request and rechecked on the next request.

Resource-access discovery uses credential-filtered effective clauses from one
policy snapshot, reporting single-target coverage separately per action and type
and explicitly marking unscoped actions. The response includes its admitted
execution context and service credential availability. Scoped entries identify
request checks, native query/result containment, or grants delegated to a command
for enforcement; Broker does not filter that command's output. Restricted broad
selectors retain useful granted narrower entries. Registered exact references are a
separate collection; only those references are paginated or prefix-filtered.
Every page repeats the full access summary and available explicit `listingOf`
enumeration hints within that service, including multiple actions for one type.
A listing has its own grants and credentials, so its results
cannot stand in for another action's authority. The same implementation handles
native, imported, and command-backed services; it infers no scopes or listing
capabilities from action names. The summary is advisory: invocation rechecks
credentials, upstream access and all targets together. Empty singleton coverage
does not rule out an allowed compound request. Pagination binds identity, context,
policy/config state, filters, effective clauses and registered row content.
A cursor belongs to the Broker runtime that issued it and becomes invalid after
reload or restart. Multi-instance deployments need session affinity so every
page reaches the issuing instance; otherwise restart without the cursor.

The access summary is complete and unpaginated on every page. The reference
`limit` does not bound the whole response. Action and resource-type filters can
reduce its size, but even a single action is not guaranteed to fit. MCP and CLI
transport size limits fail closed rather than return partial access.
See [caller discovery](resources.md#caller-discovery) for oversized-response alternatives.

Native MCP lists are rebuilt when requested; no list-change push notification is sent,
so clients must refresh discovery or reconnect after credential changes.

The CLI and six local MCP discovery helpers share projection code.
`broker_whoami` and `auth status --access` use one authenticated
`GET /v1/me?include=access` read. Both validate and release only the caller
block. A scoped stdio connection adds its service selector to that request.
HTTP MCP uses the current request's authorized service selection. Service
summaries and details include `personalCredential` only for selected personal
dependencies. See [connection status](mcp.md#check-the-current-connection).
Provider descriptions and raw schemas are broker-owned;
local MCP wrapper schemas reuse the native tool projection. Ordinary service
visibility and action detail exclude gateways, while explicit resource-access
inspection uses the shared policy/availability path. Native MCP execution and
augmented invoke-action detail use caller runtime catalog visibility.

### Service-scoped policy management

Managed principals hold one role and an independent self-service flag; see
[Account roles and self-service](roles.md) for the complete authorization matrix.
When identity and policy authority are both `managed`, an administrator assigns
one or more configured services directly to an account whose role is
`service_policy_manager`. A manager can inspect, create, validate, edit, enable,
disable, and delete otherwise-valid grants for those services. Only an admin
can change service assignments or move grants between services. Groups continue
to participate in invocation policy but cannot confer management authority.

A single store snapshot resolves role, principal status, self-service, and direct
service scopes for each admission. Read and write policy scopes are different
types. Auditors receive global read scopes and no write scopes. Assignments for
absent services are dormant; leaving the manager role deletes assignments,
while disabling the principal retains them. Management access does not grant
invocation access or credential access. Personal operations also require the
self-service flag, and token creation/resume, credential writes, and OAuth
connection writes recheck it transactionally.

## Credential model (service, per_user, lookup)

The execution credential **mode** comes from the matched policy grant
(`service` or `per_user`); it is never hardcoded per provider or per user. After
the mode is selected, availability checks consult the service's credential
descriptor. Services requiring execution credentials need the corresponding
`credentials.service.<svc>` or `credentials.per_user.<svc>` entry; absent material
denies with `CredentialNotProvisioned` (403). A backend explicitly declaring no
execution credential can use service mode without a dummy credential. Teams uses
this path with its admitted resource's signed endpoint.

**Credential kinds.**

- `basic_api_token` loads `username_ref` + `token_ref` for a service or lookup
  credential; a stored token of a basic-kind profile holds both.
- `bearer_token` loads `token_ref` only, or a stored token of a bearer-kind
  profile.
- The runtime and test support are the only constructors of
  `ExecutionCredential`, so each kind always carries its required material.
  Providers read it through a typed view (`Basic { username, token }` or
  `Bearer { token }`); `Debug` shows only the kind, and it never serializes.
- A provider receives `ExecutionAccess`: `None` (a backend declaring no
  execution credential), `Static`, or `Delegated`. Static and delegated material
  never coexist. Lookup material arrives separately as `LookupAccess`
  (`Static` or `Delegated`) and never stands in for execution material. The selected credential mode reaches the
  provider as the typed `CredentialMode` (`service` or `per_user` on the wire).

**`per_user` `secret_store`** (provider `local_file`) requires an authenticated
identity and matches the exact principal first, then the exact
`principal_subject`. An empty, unreadable, or invalid store fails closed
(`CredentialNotProvisioned` or `CredentialInvalid`).

**`per_user` `connection`** names a **credential connection**
(`credentials.connections.<id>`): one per-principal credential slot that
several services can consume, such as one GitLab token for GitLab REST and the
GitLab Git gateway, or one Atlassian API token for Jira and Confluence, which
declare the same `atlassian-api-token`, `atlassian-scoped-api-token` and
`atlassian-bearer-token` profiles.
The connection decides how a principal authenticates; each
consuming service's grants still decide what the principal may do. One
configuration-only function, `select(connection, principal_kind)`, returns the
method: a stored token of one of the token profiles a list accepts, the
principal's OAuth connection for the connection's `oauth` registration and
profile, or nothing. `user` principals use OAuth when the connection sets it,
and otherwise a stored token of a `token_profiles` profile; `service_account`
and `system` principals share one list, `service_account_token_profiles` when
set and otherwise `token_profiles`, so a kind change between them keeps their
token, and never use OAuth (beside `oauth`, `token_profiles` is theirs alone,
and without it they have no method). A connection without `oauth` or a list
accepts its implicit type: the one profile its consumers could accept, which
startup, reload and every imported-catalog publication resolve into the
effective connection beside the other connection checks, so `select` reads
configuration only; none, or several, fails validation. A connection whose list
has several profiles lets the saver choose one; the stored row keeps the
profile it was saved as. A configured static principal takes the kind of the active managed
principal with its ID, read once per authentication; other static principals
and anonymous callers have none. The principal kind travels on the identity
from `principals.kind` (never defaulted; unknown kinds select nothing). Selection never reads stored material, and there
is no fallback between methods. Runtime execution, both lookup phases, the Git
gateway, discovery and readiness, management, consent admission, verification,
backend validation and the command-import paths all use this one selection.
Imports with a supported, allowed personal binding publish a single-consumer
connection under the imported service ID that mirrors that binding. See
[credential connections](configuration.md#credential-connections).

Services sharing a connection must act on one upstream. Each backend or gateway
declares an `UpstreamAuthority` in its service descriptor: a normalized origin
and instance path, with an optional tenant and tenant gateway (GitLab REST the
instance of its `api_base_url`, a Git gateway its `upstream_base_url`, Jira and
Confluence their site with the cloud ID and, with a cloud ID, the Atlassian
gateway, an HTTP import its endpoint, the development `oauth_stub` service its
`base_url`). A token connection's consumers must all declare authorities naming
the same instance (`UpstreamAuthority::same_instance`): the same origin,
instance path, tenant and tenant gateway, so Jira and Confluence with different
cloud IDs never share a stored token.
An OAuth connection's registration dialect checks each consumer's authority
against the resource the registration grants through
`OAuthDialect::check_consumer_authority`, which accepts by default; the `gitlab`
dialect accepts only consumers on its registration's instance. The checks
run at offline validation, at startup and reload, and at every imported-catalog
publication, including import creation, without contacting upstream. Stored
tokens are not bound to an authority, so a later base-URL change sends them to
the new instance, as a provider base-URL change always has.

A **token** selection loads the authenticated principal's row
`(principal, connection, default)`, requires the selected list to accept the
row's stored profile, decrypts the secret with the credential encryption key
ring, and enforces metadata expiry (`CredentialExpired`) plus active status. The
provider receives the credential as the row's own profile
(`ExecutionCredential::profile()`), for execution, both lookup phases and
verification alike; a shared `credentials.service` or `credentials.lookup`
credential is received as the `profile` its entry names, if any. A row whose
profile the owner's current list does not accept is retained: kept, listed as
not used and never read, until a configuration accepts its profile again.
A profile a provider marks route-bound may be presented only by that provider:
a connection listing one cannot have a Git gateway consumer, and the Git
gateway and Git verification refuse a credential whose profile any published
service marks route-bound, or that no published service declares, before
sending anything. A missing row resolves to `CredentialNotFound` (404); a
principal for which the connection selects nothing is denied with
`CredentialNotProvisioned`.

An **OAuth** selection is a delegated credential: access the caller granted the
broker through an [OAuth connection](oauth.md), keyed by owner and
registration, so connections sharing a registration share it. It applies only
to services whose descriptor declares `CredentialDescriptor::delegated`, with a
short description of what connecting allows; management shows it under the
service's display name, so it names no service itself.
The runtime acquires the caller's current access from the OAuth manager
(refreshing it when due) inside the invocation's correlation context, and only
once a candidate grant exists: after policy admits the invocation, or for a
pre-authorization lookup the lookup plan assigns to the caller's `per_user`
credential. An invocation without a candidate grant never obtains or refreshes
upstream access. One invocation holds at most one lease: a lease acquired for
scope resolution is the one execution and its lookups use, and otherwise the
lease acquired after final policy serves execution's lookups too. The provider
receives it as `ExecutionAccess::Delegated` and `LookupAccess::Delegated`, a
lease it can read (`access()`: token, target, audience, version, expiry) and,
after an upstream 401, replace once per invocation
(`recover_after_unauthorized`), whether the 401 answered a lookup or
execution. Immediately before
dispatch the runtime revalidates the lease: access revoked, disconnected, or
awaiting new consent since preparation stops the invocation, and access
superseded by another invocation's refresh moves to the current version.
Providers never hold the OAuth manager or refresh material.

The Git gateway is the host's own delegated consumer. A gateway that allows
`per_user` declares delegated credentials; each Git HTTP request acquires the
caller's lease after policy, then revalidates it and pins it to the gateway's
own `upstream_base_url` instance and the profile's audience before every
upstream attempt, and presents it through `upstream_token_auth`. Ref discovery
recovers once from an upstream 401; pack POSTs reject the version they
presented and fail without replaying their bodies. Upstream rejection and a
connection needing reconnect answer HTTP 403 `credential_invalid` with a
plain-text message naming the portal reconnect, never 401, so Git does not
erase the Broker token from its credential helper. See
[Git gateway OAuth connections](git-http-gateway.md#oauth-connections).

**Token-only actions.** A native backend marks an action whose upstream
accepts only a token, never delegated access, with
`ActionDescriptor::token_only`; imported descriptors never carry it. The check
uses the credential mode each grant region selects, after grant precedence:
the action is ineligible only where the winning grant is `per_user` and the
caller's connection selects OAuth. A `service` region with its static
credential, and a `per_user` region whose connection selects a stored token,
keep it usable. Every selection applies the check beside the action's
supported modes: native selection, search planning, the command-enforced
planner (which omits an ineligible grant as it omits an unsupported mode) and
the discovery clauses. An ineligible winning grant still suppresses lower
grants, so there is no fallback to another region or credential. When the
pre-scope lookup plan is to use the caller's own credential, final policy can
select only `per_user`, so an ineligible action is denied before any
acquisition, refresh or lookup; without a pre-scope lookup it is denied after
policy selection and before acquisition. After a shared pre-scope lookup, a
winning ineligible `per_user` grant is denied by final policy, concealed as
`scope_unresolved` like every final-policy denial of a lookup-resolved action.
The other denials report `credential_not_provisioned`.

**Lookup credentials** (`credentials.lookup.<service>`, `read_only = true`) are
separate read-only credentials used before authorization solely to resolve
scopes when service-mode lookup-backed policy can be viable. They are never
returned to the caller. In per-user-only Jira, Confluence, and GitLab REST
policy paths, the runtime uses the caller's `per_user` execution credential (a
token or an OAuth lease) for pre-authorization metadata lookup instead of
requiring `credentials.lookup.<service>`.

Static config validation is conservative: Jira, Confluence, and GitLab REST
configs require `credentials.lookup.<service>` when any lookup-backed grant for
that service uses `credential_mode = "service"`, even if a higher-priority
`per_user` grant would shadow it for a particular caller at runtime.

Config keys for every credential kind are in
[docs/configuration.md](configuration.md).

### Private resource execution attributes

Resource-type descriptors may declare private string attributes, their labels,
requiredness, and validation. Backend configuration validates deployment-specific
constraints such as the Teams environment-origin allowlist. Exact managed entries
hold encrypted values in separate rows; public resource definitions, exports, and
discovery contain no plaintext. Admin create/patch validates attributes and commits
their material versions with resource metadata and the policy revision.

Snapshots carry versioned private bindings. After ordinary authorization, the
runtime captures the exact resource identity/type/alias and versions. Dispatch
atomically rechecks that binding, configured material, enabled state, and context
before decrypting into a nonserialized, Debug-redacted invocation field. Providers
receive only that resource's values and cannot query the store for other secrets.
Changed bindings fail rather than adopting a replacement endpoint. Rewrap preserves
logical versions, and an already dispatched request cannot be recalled. See
[resource attributes](database.md#encrypted-resource-attributes).

## Persistent storage model

Managed deployments use PostgreSQL. The `[managed_store]` configuration
identifies the deployment, the approved configuration revision and key
set. `[postgresql]` selects one writable endpoint, TLS settings and service
credentials. A static deployment can omit managed storage entirely.
See the [configuration reference](configuration.md#managed_store).

The [offline commands](postgresql-commands.md) initialize a new deployment
or import a stopped, consistent SQLite backup through schema 046. Both
produce the [PostgreSQL baseline](database.md#schema-model). Startup
checks the catalog, completed ledger, deployment ID and approved settings
and build. Only an eligible process can claim ownership. Neither startup
nor reload performs DDL. Restore the matching backup, binary, configuration
and keys together when rolling back. The [upgrade procedure](operator-guide.md#upgrade-and-rollback)
explains when a rollback would lose changes.

This section summarizes the conceptual model. The table-level schema, token
hashing, credential encryption, key readiness, rewrap, and backup model are
documented in [docs/database.md](database.md).

The durable tables are:

- `principals`, `groups`, and `principal_groups` - managed identities with a
  singular role and self-service flag, first-class groups, membership,
  active/disabled state, timestamps, and creator metadata. Direct service-policy
  assignments are held separately in `service_policy_management_assignments`.
- `broker_tokens` - HMAC-hashed broker tokens, token class
  (`agent_invoke`, `user_manage`, `admin`), scopes JSON, expiry/revocation
  fields, nullable pause metadata for `agent_invoke` tokens, `last_used_at`,
  and issuer. Raw broker token values are returned only at issue
  time and are not stored.
- `rights` - scoped management rights for self-service credential operations.
  Credential rights such as `credentials:self:write` support optional
  service and credential-name bounds, expiry, revocation, issuer, and reason.
  A credential connection's rights are those on `(connection, default)`.
  OAuth does not use these rights; personal setup uses current `per_user` grants.
- `credentials` - per-user credential metadata and lifecycle fields keyed by
  `(owner_kind, owner_principal_id, service, name)`. A credential connection's
  token rows use the connection ID as `service` and `default` as `name`; rows
  the configuration does not select stay stored, unread, until deleted. Public
  API responses omit `secret_backend`, `secret_ref`, and `material_version`.
- `credential_secret_material` - encrypted secret bytes, nonce, and key id for
  the credential's `sqlite_encrypted` secret reference. It is linked one-to-one
  to `credentials` and cascades when a credential row is deleted.
- `principal_login_methods` - local-password and Microsoft OIDC authenticators
  for managed principals. Local passwords use Argon2id PHC hashes over peppered
  password digests. A Microsoft method is uniquely and immutably bound to the
  configured tenant ID plus Microsoft user object ID.
- `pending_microsoft_enrollments` - explicit tenant/email reservations for a
  human principal's first matching Microsoft sign-in, with immutable ID,
  revision and administrative attribution. These are separate from established
  methods and ordinary profile email.
- `local_password_failures` - failed local-password verifications and lockouts
  counted per `(principal, source)`, where the source is the client IPv4
  address or IPv6 /64 prefix (IPv4-mapped and `64:ff9b::/96` NAT64 addresses
  use their embedded IPv4 address), so a lockout never blocks the user's other
  sources. Each principal keeps at most 256 per-source rows plus one overflow
  row shared by further sources, and rows of unregistered principal IDs are
  evicted first under a global row cap, so rotating sources cannot avoid
  lockout or grow the table without bound.
- `browser_sessions` - browser cookie sessions linked to existing
  `broker_tokens` rows. A browser session is represented by a `user_manage`
  broker token plus login-method metadata; the raw token is carried only in an
  HttpOnly cookie and is not returned in JSON.
- `oidc_provider_state`, `oidc_authorization_flows`, and
  `oidc_subject_flow_watermarks` - the configured Microsoft provider generation,
  encrypted single-use browser flows, and ordering guards against stale callback
  replacement.
- `external_group_bindings`, `oidc_membership_refresh_state`, and
  `external_principal_groups` - Microsoft group-to-managed-group mappings and
  membership evidence with its source and any deadline used to compute effective groups.
- `oidc_membership_renewals` - per Microsoft login method, the encrypted
  refresh token, renewal state, attempt and failure timestamps, and the
  `observation_iat` watermark of [membership renewal](#microsoft-membership-renewal).

The managed `credentials` table holds user-owned credentials; imported shared
execution/discovery/transport secrets use separate service-owned encrypted slots.
Identity tokens, OAuth state, and private resource attributes have their own
encrypted stores under the same key ring. Each credential
upsert validates non-secret metadata, creates a new `material_version`, encrypts
the JSON secret with AES-256-GCM, and authenticates the ciphertext with AAD that
binds the schema version, credential id, owner, service, name, profile,
credential kind, secret reference, material version, and key id. Updating a
secret preserves the `secret_ref` but replaces the ciphertext, nonce, key id,
and material version; verification updates attempt, success, status, and
sanitized failure-reason metadata only if the material version has not changed.
Successful verification sets `last_verified_at` and clears
`last_verification_error_code`; failed upstream verification sets
`verification_status = verification_failed` and `last_verification_attempt_at`
without changing `last_verified_at`. The admin rewrap operation decrypts active
credentials with one key id and rewrites their secret material under another key
without changing credential metadata or material versions.

Browser login is a human self-service entry point layered on the managed-store
model, not a replacement authorization system. It supports local passwords and
one configured, single-tenant Microsoft Entra OIDC provider. Either method
issues a browser session backed by a `user_manage` broker token. Admin-set local
passwords are temporary by default: a session with `passwordChangeRequired =
true` may only inspect session state, log out, or change the password.

Principal kind is a security boundary. A `user` may have login methods, browser
sessions, management tokens, and an admin role. A `service_account` is a
noninteractive workload identity: administrators manage it, and it may own
groups, grants, credentials, and `agent_invoke` tokens, but it cannot have a
local password or Microsoft login, start a browser session, receive an admin
role, or receive `user_manage`/`admin` tokens. These checks live in managed-store
issuance and resolution, so a stale login or management-token row cannot become
usable after a principal is changed to `service_account`.

Cookie-authenticated browser sessions may call read-only discovery,
self-service credential/token management, and own-record audit query routes
after that requirement is cleared; state-changing self-service calls require
CSRF protection. Browser sessions for active principals with DB role `admin`
may change broker state; sessions for `admin` or `auditor` may read administrative
metadata and safe previews. Sessions with current service policy
management scope may call the policy and admin audit query routes for assigned
services. Management calls other than `GET` reads require CSRF, including the
read-only `POST` previews, validation, verification and reveal. Browser sessions
cannot invoke provider actions directly. A request is a browser session only when
the sign-in cookie authenticated it: an issued `user_manage` token never gains the
session's administration, browser-only OAuth routes, CSRF check or forced password
change, whatever its identity source.

Microsoft login uses authorization code flow with PKCE and nonce verification.
The broker persists encrypted, expiring authorization-flow state, binds it to a
separate HttpOnly browser cookie, and claims it once before completing the code
exchange; replay, mismatched state/cookie, and stale callbacks fail closed. ID
token validation pins the configured tenant, client audience, issuer, signature,
nonce, and immutable `tid` plus `oid` identity. Only explicit tenant-scoped
pending enrollment permits a one-time token-email match; ordinary profile email,
preferred username, UPN and aliases never match or merge accounts. The shared
email canonicalizer trims whitespace, lowercases ASCII letters and accepts only
an email-shaped value with a dotted domain, no control characters and at most
320 UTF-8 bytes. It never truncates into a match. With directory integration off, a successful Microsoft
sign-in refreshes the name from sanitized `name`, `preferred_username`, then
token `email`, keeping the current name when none is usable. A usable token email updates the profile and can supply a missing username.
An allocated username stays fixed until an administrator changes or releases it.
With directory integration on, the directory refresh writes the existing account’s name and email.
Failed or superseded callbacks and renewal preserve the profile. The
Broker does not query Microsoft Graph at sign-in while directory integration is off.

An administrator can link a principal directly to a Microsoft user object ID or
unlink that method, or prepare an account through pending email enrollment.
For an unmatched subject, a first successful login creates a principal only
when at least one Microsoft group from the configured source has an active
mapping to an active managed group. An existing binding may log in with a complete empty or unmapped
group list. With directory integration off, a successful callback creates the browser
session and applies token groups for the configured lifetime, subject to the
issue-time checks above. With integration on, only Graph supplies groups. The
resulting effective groups combine current Microsoft evidence with explicit
local memberships; neither an external mapping nor an OIDC login method grants
the managed `admin` role.

Microsoft discovery and key refresh are provider-scoped. If Microsoft is
unavailable, the session endpoint reports that login option unavailable and OIDC
login fails without making the broker globally unready or disabling local login.
Broker logout revokes only the broker browser session; it does not perform a
Microsoft federated logout.

The first-use path can be fully database-backed. When
`management.initial_admin.mode = "create_if_empty"` and the managed store has no
principals, startup creates the configured `user` principal, grants DB role
`admin`, and creates a local-password login method that must be changed on first
login. Once any principal exists, that bootstrap path no longer mutates the
store.

Local passwords and Microsoft bindings are independent authenticators on one
principal. Microsoft linking does not convert a local account, and JIT starts
with only a Microsoft method. Admin reset requires an active local method;
creating or re-enabling one requires the explicit enable operation and
acknowledgment of a separate Broker sign-in path. Reset cannot silently add or
reactivate local sign-in. Self-service requires the current local password and
an active local method, regardless of the method used by the current session.
A self-service change preserves a current Microsoft session; a local session
is replaced after the change. Sign-in method summaries expose only method
states, independently of principal disablement or source lockouts.

Local password reset or disable revokes existing browser sessions for that
principal and login method. The password pepper is loaded from
`browser_auth.local_password.pepper_ref`, and the CSRF key used to derive
per-session CSRF tokens is loaded from `browser_auth.csrf_key_ref`; both keys
remain outside the managed database. Microsoft client and flow-encryption
secrets also come from secret references.

Lifecycle is stateful rather than append-only. Principals are disabled and
re-enabled in place. Owners and administrators may manually pause and resume
`agent_invoke` tokens without changing their secret, caveats, expiry, or
dynamically resolved grants; invocation checks pause state before policy or
upstream work.
Effective token state is derived in the order Revoked, Expired, Paused, Active.
Pause is reversible and does not protect a disclosed secret, while revocation
is permanent and wins concurrent transitions. A request admitted before pause
commits may finish; the next admission is denied. Broker tokens and rights are
revoked by setting `revoked_at`/`revoked_by` and are also checked for expiry at
use time. Credential
deletion removes the credential row and its encrypted material through the
foreign-key cascade. The store does not automatically prune expired or revoked
tokens or remove paused tokens, expired rights, disabled principals, or expired
credentials; those
records remain visible to management APIs until a management path changes or
deletes them.

Agent-token boundaries are immutable as well as lifecycle-independent. Pause
and resume preserve them exactly, and revocation remains terminal. There is no
boundary patch operation: issue a replacement token when its service, action,
resource, context, or expiry ceiling must change.

Invocation, management and reload events go to the destination in `[audit]`.
Choose shared PostgreSQL history, a standalone SQLite database or size-rotated
JSONL files. Each host owns its local files. Audit retention applies only to
history. The managed store keeps operational state needed for identity, token
admission, management rights and managed credentials.

## Audit and redaction model

With `[audit]` configured, the broker submits one redacted `AuditRecord`
per ordinary outcome and separate records for paired events. The record
uses camelCase fields including `auditId`,
`nodeId`, `timestamp`, `agentRequestId`, `brokerRequestId`,
`configGeneration`, `policyGeneration`, `principal`, `principalSubject`,
`groups`, `service`, `action`, `resourceScopes`, `matchedGrant`,
`credentialMode` (`Option<Option<String>>`: `service`/`per_user` on allow, null
for admin records), `credentialConnection` (the credential connection a personal
credential came from; present when the selected mode is `per_user`, when a
command call passes a `per_user` grant even though mixed modes leave
`credentialMode` null, or when a pre-authorization lookup used the caller's
token or OAuth lease, even if policy then denies the call with no credential
mode; absent when only service credentials are used or for management and
authentication records), `decision`, `reasonCode`, `upstreamStatus`,
`upstreamDurationMs`, `objectIds`, `identitySource`, optional `callerId`, `source`,
`executionContext`, `searchAuthorization` (search actions), `auditInputs`, and
`providerAudit`. When present, `matchedGrant` carries `subject`, `priority`,
`resources` (the grant's resource selection), `executionContexts`, and optional
grant metadata. TOML-backed grants include `configIndex`; managed-store grants
include `grantId` and `grantVersion`; all runtime-selected grants include the
`policyGeneration` for the snapshot used by the authorization decision. Search
records carry every contributing grant in `searchAuthorization.matchedGrants`.

`callerId`, when present, names the authenticated trusted caller. It is separate
from the end principal and `identitySource`; an ordinary Broker token retains its
own token provenance. It never contains caller credentials or credential digests.
Username source name/kind is `trusted_user`, with `tokenHeader: "x-agent-access-user"`,
`tokenScheme: "asserted"`, invocation class, namespace and opaque binding ID.
Its token ID is absent. Raw failed usernames and private identity proofs never
appear in audit or ordinary traces.

**Record identity.** Each audit submission gets a stable UUIDv7 `auditId`
and the effective `nodeId` (`deployment.node_id`, defaulting to the host name).
Storage retries preserve the ID. Separate phases of one operation share
`brokerRequestId` and have distinct audit IDs. Every backend stores the
same record JSON.

`auditInputs` lists the supplied values of the inputs an invocation's action
opts into audit (`ActionDescriptor::audit_input` for native providers, a command
action's `audit` list for command imports), in declaration order. Each entry has
`input`, `label` and `value`. A string longer than 1 KiB, or any other value
whose compact JSON is, is cut to 1 KiB as a string and marked `truncated: true`.
Integers beyond 2^53 are kept exact as decimal strings. The runtime captures
them once the action is resolved, so every later record of the request carries
them, including both records of a stream and owned interruption records;
records written earlier, such as rate-limit, body and identity rejections, have
none. The field is absent when there are no values.

`identitySource` carries name, type, header, scheme, plus `tokenClass` and
`tokenId`; attested identities add `readOnlyAccess`. Portal sign-in sessions
record name `browser-session`, type `broker_tokens`, header `Cookie` and scheme
`cookie`. `token_scopes` is `serde(skip)` and is never serialized into audit; raw
token values are never logged.

**Outcome records.** Normal operations write one record per outcome. An allow is
recorded at status 200; a deny or error is recorded at its reason's HTTP
status: a standard reason's fixed status or a domain reason's declared one. Identity failures are recorded with
`principal = "unknown"`. A failed `auth.local.login` records the submitted
principal ID only when it passes the principal key check; otherwise `principal`
is `anonymous`, `providerAudit.auth.claimedPrincipalInvalid` is `true`, and the
submitted value is not recorded.

**Delivery.** Without `[audit]`, auditing is disabled. With a destination
configured, ordinary operations offer their redacted records immediately.
Success, refusal, service errors, returned credentials and cookie changes are
independent of queue pressure, write failures and writer health. Provider
dispatch and store changes never wait for or repeat because of delivery.
For password changes and authenticated logout, the broker submits
`providerAudit.auth.phase = "preflight"` before the change and a separate
`phase = "success"` after commit. Logout storage failure still returns a
sanitized error and leaves the cookie intact.

Only the administrative identity-token and resource-attribute plaintext
reveals require confirmation when audit is configured. The host checks
authorization and CSRF, then allows one second total for the writer to
confirm an attempt at the selected destination before decryption. Known
unavailability fails immediately. Failure, uncertainty or timeout returns
503 `audit_unavailable` without plaintext. The writer skips expired attempts
before dispatch. An already dispatched write may complete after timeout.
It documents an attempt only. Local socket token release still requires
a configured destination and proceeds independently of writer health.

Streamed downloads submit a start before returning the response. Credentialed
gateway forwarding submits `decision = allow` with
`providerAudit.gateway.phase = "started"` before sending credentials upstream.
Each path separately submits the terminal outcome after completion, error,
drop or cancellation, even if the start was lost. Gateway terminal records
carry upstream status, duration and response-byte metadata. Consumers count
completed operations using terminal evidence. Matched-host classifier denials use synthetic
`action = "gateway.classify"`; that action is not policy-grantable and exists
only to classify pre-auth gateway denials.

**Management records.** Management calls submit records for denials,
failures and successes except successful plain reads. A successful plain read of
data the caller may see (no secret material returned, no upstream call, no
state change) writes no audit record and no replacement log event: session,
token, credential, and OAuth connection reads, status reads, principal, group,
right, token, and credential lists and inspections, policy status, catalog,
grant, resource, and service-manager reads, the effective-access and grant
validation dry runs, and audit queries. Auditing them would add records for
every portal page load and refresh. The broker keeps one
explicit list of these operations, consulted by the shared success path, so
every other operation, including a new route, is audited until it is classified.
Some reads stay audited when they succeed: secret reveals
(`admin.principals.identity_token.reveal`,
`admin.policy.resources.attribute.reveal`), the whole-policy export
(`admin.policy.grants.export`), credential verification, which sends stored
secrets upstream (`credentials.verify`, `admin.credentials.verify`), and the
OAuth callback, which completes a connection. Microsoft directory searches and live member reads also contact an upstream and are audited. Denied and failed reads are
audited like other management errors, and mutations, logins, logouts, password
changes, OIDC, configuration reloads and invocations submit events as well.
[http-api.md](http-api.md#management-audit) lists the unaudited operations.

Resource and resource-group create, update and delete operations submit a
management preflight and a separate `success` after the managed change
commits and its policy is published. Their mutation owner
continues through completion emission after a client disconnect. The managed
transaction captures an allowlisted before/after snapshot, recorded names,
entity versions, policy revisions, and actual included/excluded membership
deltas. Private resource attributes and raw mutation bodies never enter this
projection. Bounded labels and member lists expose truncation flags and full
counts; see the
[change-record contract](http-api.md#resource-and-resource-group-change-records).

An allowed preflight records an attempt. The managed store and audit store
commit separately. A delayed write, exhausted capacity or a crash can leave
either phase missing. The caller still receives the actual outcome.

Portal labels remain historical; authorized catalog readers can follow them to
current objects at the ID. The existing audit JSON and full-text projection
accommodate these safe labels without a database migration or visibility change.

A process-owned writer handles storage on a dedicated thread. Unchanged
reloads share it. Ordinary requests, stream polling and stream drop paths
never block on storage. The writer caps work by count and charges pending bytes against
a shared 64 MiB process budget split across ordinary events, completions,
refusals, privileged events and priority reveal attempts. A permit stays
with an event during batch preparation, writes and retries. In particular,
a flood of refusals cannot consume completion, privileged or reveal capacity.
Only broker code handling admitted actions or verified changes can submit
privileged records. A submitted username or requested service name cannot
select this class. Personal attempts awaiting issuance policy, ownership or password checks,
public sign-in and token attempts use ordinary capacity until verified.
Scoped grant writes use the resolved service and the actor's write scope.
An error that records a failed credential verification and a refused
exchange that revokes an existing grant still
get privileged capacity for those changes. Reveal confirmations run separately,
with a maximum of 16 consecutive attempts when ordinary work is waiting.
A SQLite retention failure remains visible in status and allows new inserts.
`audit.queue_capacity` bounds ordinary work. `audit.terminal_queue_capacity`
protects completion submissions. Neither a provider nor a stream holds a
reservation across execution.

Pending work can be lost on a crash. PostgreSQL audit transactions use
`synchronous_commit = on`. Only local backends accept `audit.durability`.
The `write` setting can lose recently written records on host failure. For
JSONL the sync modes sync each record and also make rotation and
retained-file deletion metadata durable; for SQLite `write` maps to
`synchronous = NORMAL` and the sync modes to `synchronous = FULL`, which syncs
each batch commit.

**Redaction of the pre-authorization path.** On the lookup-before-policy path,
`redact_error_resource_scopes` empties the response envelope's `resourceScopes`
and normalizes the error to `ScopeUnresolved` (except input, locator, and
credential reason codes, and the delegated lease's own consent-pending,
refresh-busy and throttled-refresh failures, which describe the caller's OAuth
connection), while the audit record still records the real resolved
`resourceScopes`. Secrets never enter audit: `ExecutionCredential` and
`EgressProxyConfig` `Debug` impls redact, and only `tokenId` and `tokenClass`
appear in `identitySource`.

### Audit storage backends

`audit.type` selects one backend for the process. Changing that type or the
PostgreSQL audit UUID requires restart. The backends share admission, delivery accounting, reveal
acknowledgment, completion capacity and bounded shutdown. They implement
storage, recovery and retention separately.

- **`jsonl`** appends one line per record to `audit.path`, rotates it to
  `<path>.<UTC timestamp>Z.<uuid>` at `rotate_bytes`, and at most once an hour
  deletes rotated files whose modification time is older than
  `retention_days`. Retention matches only that rotated-file name pattern, so
  it never deletes the state lock file or other files sharing the prefix. JSONL
  is not queryable; use it when a log shipper consumes the files.
- **`sqlite`** writes a standalone SQLite database at `audit.path`, separate
  from the managed store, with its own migration ledger and a random
  `database_id` fixed at creation. Startup creates and migrates it; reload never
  does. Each record is stored as its JSON plus derived query columns and a
  contentless full-text index entry. The writer commits batches of at most 256
  records and 16 MiB of prepared data (record JSON plus full-text text) in one
  transaction. A plaintext attempt requires commit confirmation. A prepared
  record larger than 16 MiB is dropped without truncation. Retention deletes
  expired rows in slices of at most 2,000, followed by optional full-text merge,
  incremental vacuum, `PRAGMA optimize`, and a passive WAL checkpoint, each run
  as a bounded slice only when no audit work is queued. Optional slice failures
  are logged as `audit_maintenance_failed` and reported by admin
  `config.status`; they never affect readiness. The table-level schema is in
  [docs/database.md](database.md#audit-database).
- **`postgresql`** uses the [separate audit schema](database.md#postgresql-history)
  named `broker_audit`. Every operation verifies the configured store UUID,
  role and catalog. The writer owns a dedicated connection pool and caps a
  write attempt at 750 ms including preparation, checkout and commit. The
  reveal deadline can shorten this further. A separate pool serves history
  reads. A scheduled `audit prune` command handles retention under its own
  login. The serving role cannot update or delete events.

**Storage retries.** The writer can retry a transient failure with bounded
backoff while retaining the record's ID and budget. PostgreSQL and SQLite
check any existing row with the same `auditId` against the entire record JSON.
An identical row satisfies the retry without another event. Different
content fails the write. PostgreSQL rolls back a synthetic probe insert.
The [SQLite recovery transaction](database.md#writing-retention-and-maintenance)
checks the event and search tables with a synthetic row inside a rolled-back
savepoint, then commits only a small probe. It retains no abandoned batch.

**Writer health.** A timer drives recovery independently of request traffic
and readiness probes. Bounded retries retain each event's identity. The
writer reports health, backlog, retries, known drops and uncertain writes via
`config.status` and emits rate-limited delivery diagnostics. It can submit
a redacted `audit.gap` summary on recovery. The process can lose queued work
and gap evidence together. See [writer health and recovery](operator-guide.md#writer-health-and-recovery).

### Audit queries

Results describe stored, visible records. Restart a search or refresh a
timeline to catch late writes. A missing phase leaves that part of the
outcome unknown.

With SQLite or PostgreSQL audit and management enabled, the store is
queryable through `/v1/admin/audit/*` (admins, auditors, and service policy managers) and
`/v1/audit/*` (managed users with self-service enabled, for their own records), the matching
`agent-access admin audit` and `agent-access audit` commands, and the portal's
Audit and Activity pages. Each tier applies one visibility predicate inside
every query, and filters cannot widen it:

- global admins and auditors see every record;
- service policy managers see records whose scope service is one of the
  services they manage at the time of the request. A record's scope service is
  its `service`, except that `broker` records use
  `providerAudit.management.targetService` when present. Management
  admission rejections also use `broker` and have no scope service. The broker sets
  `targetService` on policy management that names a service or grant and on
  admin operations (`admin.*`) whose target names a service, such as manager
  assignments and service-limit overrides, or a credential connection with a
  single consuming service. Connection records list every consumer in
  `targetServices`; a change to a connection several services share has no
  scope service. Records
  without a scope service, such as users' own token, credential, and login
  activity, are never visible to this tier;
- managed users see their personal records, including records made with
  their agent tokens, whatever the scope service. Global `audit.gap` summaries
  are excluded from personal and service-scoped queries.

Agent-invoke tokens can use neither route family. The store has a read-only
query pool separate from its writer connection. An unchanged reload shares
both. Queries have bounded admission and a deadline. In WAL mode a long
read can defer a checkpoint.
Opaque cursors bind the filters, absolute time bounds and page position
to the route, caller, backend and store identity (SQLite `database_id` or
PostgreSQL `store_id`). Visibility is resolved again on every page. JSONL
and disabled audit leave these routes out of the catalog, OpenAPI and send
schema. See the [HTTP contract](http-api.md#audit-queries) for current
availability errors and search behavior.

### Source and proxy-chain derivation

`SourceResolver` derives the audit `source` from the peer socket by default. A
single `Forwarded` header (else a single `X-Forwarded-For`) is consulted only
when the immediate peer matches a configured `trusted_proxies` entry, walking the
chain from the rightmost untrusted address. An untrusted peer ignores forwarded
headers and leaves `proxyChain` empty. Config validation rejects trusting all
proxies (`"*"` or a `/0` CIDR) in every environment.

## Observability and correlation

The production service observability surface is structured JSON tracing plus the
audit store. Only `agent-access-broker serve` installs the JSON subscriber;
CLI validation commands keep their human command-line output. The default
service filter is
`agent_access_broker=info,agent_access_broker_host=info,agent_access_core=info,agent_access_provider=info,axum=warn,tower=warn`, and
`RUST_LOG` can override it without adding broker config keys.

Every public and gateway HTTP request receives an `http.request` span. The span
carries the broker's `nodeId` and uses the listener label `public` or
`gateway`, method, matched route template when available, sanitized fixed
paths for health/readiness, peer address for TCP requests, request IDs,
service/action or operation, principal, decision, reason code, HTTP status, and
duration as they become known. Query strings are never
logged. Routes with caller-controlled values such as service, action, principal,
credential, token, group identifiers, or gateway repository paths use route
templates or sanitized fixed paths and omit the concrete path. HTTP config
reload/status events use `listener = "public"`; Unix `SIGUSR2` reload events use
`listener = "signal"`.

Stable structured events are emitted for startup/listener/shutdown, invokes,
stream start/terminal state, gateway forwarding, reload admission/outcome, audit
delivery lag and recovery, maintenance problems, audit query failures
(`audit_query_failed`), ingress rate/concurrency rejections
(`request_limited`), and upstream HTTP outcomes. The `broker_listening`,
`config_reload_completed`, audit writer, and audit query failure events carry
`nodeId`.
Event fields use camelCase for broker concepts and dotted HTTP names such as
`http.statusCode` where that matches common tracing conventions. Events never
log upstream credentials, broker identity tokens, authorization headers,
cookies, request/response bodies, raw scope values, query strings, filenames, or
sensitive concrete path values. Confluence draft audit metadata also excludes
raw draft handles, page/blog body content, caller-supplied title mismatch
values, attachment filenames, attachment content hashes, and raw download URLs.

Native rich bodies, review summaries, patches, native line codes,
selected rich-text values, arbitrary comment-property
values, and pagination tokens are likewise excluded from
audit, tracing, logs, errors, and object identifiers. Audit may record bounded
format names, byte counts, and stable conversion outcomes without receiving the
rendered string.

The correlation model is the same pair of IDs used by envelopes and audit:
`agentRequestId` from the validated `X-Agent-Access-Request-Id` header and the
broker-generated `brokerRequestId`. `ProviderInvocation` carries those IDs in a
non-serialized correlation context. Broker-owned upstream Jira, Confluence, GitLab REST, and
CloudBees CI requests add `X-Agent-Access-Request-Id` and
`X-Agent-Access-Broker-Request-Id` after caller headers and before provider
authentication/signing. These headers belong to the host transport rather than
provider input; the broker writes the validated correlation values before
dispatch.

`InternalDiagnosticCode` is a closed, log-only classification for bounded
operator diagnostics. When present it is emitted as `diagnosticCode` only on
the terminal `invoke_completed` event, correlated by the same request-ID
pair. The code is never serialized into a `ResponseEnvelope`,
provider result, HTTP header, request span, or durable audit record. Diagnostic
codes classify a parser or protocol stage without logging the rejected body,
locator, position values, credential, or other sensitive source data.

Jira, Confluence, and GitLab rich-content writes use a fixed security pipeline: validate
the closed input shape, explicit action-specific format, source type, source
structure, and source byte limit; validate native input or convert
Markdown/plain text under bounded parser and output budgets; append attribution
in the provider-native representation where that action already supports it;
validate the complete native document; enforce the final serialized native-body
byte limit; then submit upstream. Confluence normalized input targets a strict,
allowlisted storage-HTML subset and never trusts raw Markdown HTML. GitLab
Markdown stays native, while plain text is escaped so CommonMark and
GitLab-specific syntax remains literal. Neither
conversion nor limit enforcement truncates content. Oversized source or final
rich-content writes return
`body_size_denied` (HTTP 413), while an unsupported action/format pair returns
`body_format_unsupported` (HTTP 415).
GitLab additionally rejects deterministic command-like quick-action lines
outside fenced code and suggestion blocks before any rich-content write, so
ordinary prose cannot trigger hidden provider mutations or be stripped on
submission while fenced examples remain literal content.

GitLab review mutations add a readback proof step and are never retried
automatically. If the upstream write may have applied but the expected draft,
discussion, publication, or reviewer state cannot be proven, the broker returns
HTTP 409 with `decision = error`, `mutation_verification_failed`, a closed safe
locator result, and `retrySafe = false`. Callers refresh that state before
deciding whether another mutation is needed. Direct and single-item review
mutations treat an upstream 5xx after the request as applied-unverified.
After such an uncertain failure, or a redirect, publish-all and review-submit
re-read the owner-draft snapshot and reviewer state; they may return an
ordinary sanitized upstream failure only when that readback proves the
operation made no change, and otherwise use the 409 contract. A definitive
GitLab rejection of the mutation request (a 4xx or throttling) keeps its
ordinary error without a receipt or readback.

For `merge_request.draft_note.publish`, verified success specifically requires
and returns the exact resulting `discussionId` and `noteId`. If publication may
have applied but bounded readback cannot identify exactly one new note matching
the acting actor, normalized body, and semantic position, the response uses
`mutationStatus = "applied_unverified"`,
`verificationStage = "published_note_readback"`, and `retrySafe = false`;
initially only the original draft ID is safe to expose. The broker never guesses
the published locators and the caller must refresh rather than automatically
retry.

When content attribution is enabled, provider body-write paths append a visible
broker-owned footer after conversion and before final native validation and
upstream serialization. The footer uses the broker-generated
`brokerRequestId` as its human `Request ID`, and audit records redacted
attribution metadata without logging source, converted, or mutation-readback
body text. Attribution is part of the final body sent upstream, so provider
body byte caps are enforced after dedupe and append.

There is intentionally no `/metrics` route, metrics exporter, metrics config, or
metrics dependency in this surface. A later metrics design should decide the
listener, format, authentication model, and cardinality policy.

## Operational limits

`LimitsConfig` defaults; `upload_spool_dir` is required and has none:

| Limit | Default |
| --- | --- |
| `invocations.default` | 100 requests per `1m`, `max_wait = "0s"` (built in) |
| `auth_requests_per_principal_per_minute` | 100 |
| `auth_requests_per_source_per_minute` | 300 |
| `max_concurrent_requests` | 100 |
| `max_concurrent_requests_per_principal` | 10 |
| `max_http_body_bytes` | 536870912 (512 MiB) |
| `max_download_bytes` | 104857600 (100 MiB) |
| `max_upstream_response_bytes` | 536870912 (512 MiB) |
| `request_timeout_ms` | 30000 |
| `request_body_timeout_ms` | 300000 (five-minute receive deadline) |
| `streaming_idle_timeout_ms` | 30000 |
| `upload_spool_dir` | none (required) |
| `upload_spool_max_bytes` | 2147483648 (2 GiB = `max_http_body_bytes` × 4) |

**Service invocation limits.** Each principal's use of each backend service
is rate limited independently of transport admission and authentication budgets. Every `(principal, service)` pair
has one rolling window of at most `requests` admitted requests per `window`,
resolved on each admission from the principal's override (TOML
`principal_overrides` or the managed store, by identity authority), then
`[limits.invocations.services.<service>]`, then `[limits.invocations].default`,
then the built-in 100 per `1m`. Counted requests are `POST /v1/invoke` in every
IO form, HTTP MCP action tool calls, and Git gateway pack POSTs, each charged
once at admission. Every pack POST counts, including protocol v2 `ls-refs`
POSTs, additional fetch negotiation rounds, and a push's probe POST, so one Git
fetch or clone typically costs two or more and gateway limits need room for
that (a limit of 1 without waiting prevents v2 fetches). Discovery, specs, `/v1/me`,
management, MCP protocol messages, and Git ref discovery (`GET .../info/refs`)
are not counted. Service invocation limits are not keyed on the source address, because many
principals commonly share one (for example behind a shared ingress proxy).

Optional `[limits.invocations.aggregate.<service>]` adds a process-local rolling
window for all principals using that exact service ID. Personal overrides and
managed imported rates cannot replace it. Personal and shared windows may differ;
one admission atomically charges both at the same actual timestamp. The host
enforces the cap for native, imported, command-backed and gateway services without
provider-specific limiters. It counts admitted invocations, not their upstream
call fan-out. Requests later denied by policy still consume both allowances.

The window is 60 sub-buckets of `window / 60`, each counted until its last
admitted request leaves the trailing window. It never admits more than
`requests` in any trailing window, is conservative by at most `window / 60`,
records only admitted requests, and keeps memory per key independent of
`requests`. Idle keys are pruned by an amortized sweep; there is no global key
capacity that could reject other principals. History survives reloads and
count-only changes; a window change resets that history. Removing a shared cap
discards its history, enabling it starts empty, and restart clears all histories.
The scheduler installs aggregate policy at configuration reload. Managed
imports preserve these caps and the original waiting budget. The scheduler
retains a principal override or its verified absence. It applies the current
service default under the admission lock when forecasting and charging. A
managed rate change wakes the affected queues. A different window starts an
empty history on its first charge. A compatible catalog replacement preserves
pending tickets and already-admitted work.
Global administrators manage managed-store overrides through
`/v1/admin/principals/{principal}/service-limits`, which reports each configured
service's effective limit and its `source` (`principal`, `service`, or
`default`). Callers see their own effective limits, without that distinction,
as `/v1/me` `serviceLimits`, filtered by their identity, token caveats, grants and
execution context. This includes permitted gateway services, independently of their
exclusion from ordinary service/action discovery.

`max_wait` resolves from the service, then default, then zero independently of
principal rate overrides. One waiting budget covers both allowances. Positive
waiting uses one FIFO queue per principal and service across tokens/transports,
before policy or credential work. A service ring takes one eligible head per
principal in round-robin order, skipping personally throttled or unresolved keys.
Settings reads and failures remain isolated per key. REST and Git
wait before body parsing; HTTP MCP has already parsed its protocol message.
Pure forecasts simulate the same ring against copied histories and assume no new
arrivals or settings changes. They reserve no capacity: changed contention can
make an accepted request infeasible and remove it with 429 before its unchanged
deadline. Infeasible newcomers cannot displace accepted peers. Rate capacity
must be due within the configured wait; timer latency may delay processing that
opportunity, while actual body/operation deadlines remain strict. HTTP MCP keeps
one absolute operation deadline across waiting and execution.

Waiters retain existing global/per-principal request and MCP response slots.
There is no separate queue-count setting or cross-service concurrency isolation.
Observed pending cancellation, abandonment, configuration reload or shutdown removes the ticket
without a charge or dispatch; admission that wins the race keeps its charge.
The original identity is revalidated after admission without remapping it.
Detected connection loss affects pending admission only; unread bodies or proxies
can delay detection, so a client timeout may leave a request queued or executing.
Tracked admission owners retain terminal audit responsibility even after response
abandonment, transferring it to normal invocation ownership only on handoff.

Single-service detail adds caller-specific [live limits](http-api.md#live-service-limits)
through HTTP, CLI and existing MCP describe. Observation never changes limiter
state. REST detail has an independent bounded control pool with the configured
request caps; HTTP MCP keeps its existing control pool. Other lists/specs remain
static, anonymous detail omits limits, and no upstream quota is probed. Detail
includes optional aggregate policy and joint capacity estimates, but no explicit
other-user queue/count inventory. Those estimates can reveal remaining shared
capacity and activity timing; pre-policy rate refusals have the broader disclosure
boundary described in the [security model](security-model.md#residual-risks).

A rejection is HTTP 429 `rate_limited` with a complete message, a
`Retry-After` header, and the reserved `broker/request.admit` envelope without
a `result`. The correlated tuple establishes nonapplication; see
[trusted callers](trusted-callers.md#http-failures-before-provider-dispatch).
Other broker errors with `result.retryAfterSeconds` also carry `Retry-After`. The rejected
request's audit record carries `providerAudit.rateLimit`, and the
`request_limited` event carries the same detail plus the broker token ID.
`limitScope` is `principal` or `service`, with the corresponding policy in the
limit fields. Retry timing honors accepted waiters, and queue deadline expiry uses the same 429
contract. Proven pre-admission cancellation instead uses the original action's
`operation_cancelled`, `executionState: "not_dispatched"`, `retrySafe: true`.
A hard deadline already elapsed before grant or queue insertion retains the
surface timeout (REST 400 `body_malformed`, Git 400 `gateway_request_body_denied`,
HTTP MCP `operation_timeout` with Broker status 504), with the same host proof and
`deadlineKind` (`body` or `operation`) in result/audit; Git exposes its proof through audit.
Native HTTP MCP retains HTTP 200 JSON-RPC tool-error delivery.
This outcome is consistent before, during and just after initial settings
resolution; an infeasible future FIFO turn or queued expiry still uses 429.
Ordinary final audit/service events include bounded admission wait and outcome
metadata; successful waiting creates no rejection record.

**Authentication budgets.** Login, password changes, OIDC, unauthenticated
calls, invalid-session traffic, and anonymous access use independent
fixed 60-second authentication counters and the
`auth_requests_per_*_per_minute` settings. The source budget keys on the same
grouped source as local-password lockout (full IPv4 address, IPv6 /64 prefix,
embedded IPv4 for IPv4-mapped and NAT64 addresses), and the local-login
principal budget on `(principal, source)`. Ordinary control-plane routes check
identity before body extraction, charging anonymous/invalid identities once per
request. Verified identities remain exempt except for password login/change.
Authenticated API, browser, discovery, spec, and management traffic does not
consume authentication budgets. Global and
per-principal concurrency protection applies to every caller. All rate state is
local to the broker process; reloads retain it.

**HTTP bodies.** Global concurrency admission precedes body extraction; handlers
and supervised operations share the same lease. Health/readiness probes and
bodiless portal assets bypass this lease; HTTP MCP and single-service detail
use their independent bounded pools. Anonymous control-plane body reads are
limited to a quarter of global capacity (minimum one) and a source slot; verified
management identities instead use a separate per-principal body pool until
extraction finishes, capped by `max_concurrent_requests_per_principal`. Bodiless writes skip body
slots, keeping owner pause/revoke available during body saturation. Browser-auth bodies
have a 16 KiB cap and five-second receive ceiling; other control-plane bodies
allow 1 MiB, except authenticated imported-document uploads, which allow 4 MiB.
Anonymous uploads retain the 1 MiB cap. All non-authentication control-plane
bodies, including uploads, have a fifteen-second total receive ceiling. A smaller
configured receive deadline still applies.
Invocation JSON and streamed files retain the configured transfer cap, while
multipart JSON metadata is capped at 1 MiB. Invocation and Git bodies use the
total `request_body_timeout_ms` deadline; public idle timing uses the global
streaming setting and Git uses its matched gateway setting. An admitted
invocation or Git pack POST answered with its body unread, such as an upload
refused after its metadata or a push refused after its command prefix, lingers
on its HTTP/1.1 connection: one of the server's connection tasks discards the
rest without parsing or forwarding it, stopping once 8 MiB have been read (the
received frame that crosses 8 MiB is read whole), after five seconds, or at the
invocation transfer cap or body deadline, so the client can finish sending and
read the response instead of meeting a reset. After an unsuccessful response, a
body still held, such as a pack an upstream request that refused it early or
failed is still sending, is awaited within the same deadline and discarded
once that holder drops it unfinished; one that ends while held releases the
wait at once, and one still held at the deadline is stopped there, so its
holder can supply no more frames. Gateway uploads use the same cutoff on
HTTP/2, where only the affected stream ends. An early successful response
leaves the upload on its original request and idle budgets. Concurrency
permits cover upload and bounded disposal independently of response delivery.
Graceful shutdown waits for disposal and forced shutdown cancels it.
A remainder beyond those bounds, or a body that already failed, still closes
the HTTP/1 connection unread. Refusals before admission never read the body.
HTTP MCP retains its independent intake admission.

A stalled upstream writer can outlive an expired upload. The Broker drops
the remaining request body and fails the upload audit at cutoff. The
transport may still write bytes it has already accepted or hold its socket
until the peer or network closes it. Up to 16 such writers per process may
release request capacity early. At that limit further expired uploads keep
their permits until the writer drops. Structured logs report the active
count as `detached_uploads`. A send cancelled before response headers keeps
its permits until the writer drops and does not count toward the 16 detached
slots. Even at the limit, expiry releases the PostgreSQL transfer registration
so the stalled writer cannot block role retirement.

Local-password hashes run outside PostgreSQL transactions with two login/change jobs and one reserved administrative job per
store, plus a fresh account/password-state check before commit.

**Raw downloads.** `max_download_bytes` bounds every raw download the Broker
delivers, whatever bound the provider applies. Providers reject a declared
length over their cap and stop reading upstream past it; the host independently
counts the bytes of each provider stream as it delivers them, without buffering.
The chunk that would take the body past the limit is not delivered: the stream
fails there with `attachment_size_denied`, the reason the SDK's bounded downloads
report for this limit, and stops reading the provider's stream. An in-memory body
over the limit fails before its first byte. The failure is a late stream failure:
the committed 200 response ends without completing its body, and the stream's
terminal audit record is `failed` with `decision = error`, the reason, and the
delivered byte count and digest. The CLI and stdio MCP report such a download as
failed and leave an existing destination unchanged.

Jira and Confluence use the SDK's shared download media policy independently of
their exact upload lists. Downloads allow all declared types by default;
configured allow/deny patterns apply first to concrete or malformed attachment
metadata after containment checks, then to metadata and response declarations
together before stream delivery. Every concrete type must pass, without requiring
metadata/response equality; generic declarations are ignored beside a concrete
type. Malformed declarations pass only a universal policy. These are declared-type
controls, without content inspection. See [attachment media policy](configuration.md#jira-and-confluence-attachment-media-policy).

Accepted command actions with `download: true` use the same raw transport after
the adapter validates a complete base64 JSON response and decodes it in memory.
An explicit per-command `max_download_bytes` enables this capability and bounds
decoded bytes; the derived envelope cap must also fit the global upstream limit.
The shared command budget spans the process and response worker within the
original deadline, then releases before delivery. Independently owned command
invocations retain shutdown visibility if their HTTP waiter disconnects.
Global/principal request permits remain held through the response body and each
yielded byte owner, bounding retained files even if a chunk outlives the body.
The common host path caps the complete encoded metadata header at 16,384 bytes,
returns JSON on refusal and cancels the unused stream. These transport rules also
apply to native downloads. See [command download bounds](command-imports.md#download-bounds)
and [HTTP negotiation](http-api.md#raw-download-negotiation).
Every successful raw response carries `Content-Disposition: attachment` without
a filename and `X-Content-Type-Options: nosniff`, while preserving the stream's
declared `Content-Type` and result metadata.

All numeric limits must be non-zero; invocation limits accept 1 to 1,000,000
requests and windows from `1s` to `1d`.

Git HTTP gateway transfers use `request_timeout_ms` for upstream connection
liveness and `streaming_idle_timeout_ms` for stalled request uploads, upstream
response header waits, and response body streaming. Inbound packs also have the
total `request_body_timeout_ms` receive deadline. Outbound pack responses remain
bounded by idle timeout, byte caps, rate limits, and concurrency limits rather
than a total download deadline.

**Cross-section consistency.** Per-provider `attachments.max_total_bytes` and
`attachments.max_bytes` must not exceed `limits.max_http_body_bytes` (with
`max_bytes <= max_total_bytes`); `attachments.max_download_bytes` must not exceed
`limits.max_download_bytes`; and an HTTP route's `max_response_body_bytes` must
not exceed `limits.max_upstream_response_bytes`.

**Audit limits.** Omit `[audit]` to disable delivery. Otherwise specify one
`type`. SQLite and JSONL require `path` and default to `durability = "write"`.
Only JSONL accepts `rotate_bytes`, default 100 MiB. PostgreSQL requires
`store_id` and `[audit.postgresql]`. The defaults for all backends are
30 days for `retention_days`, 1024 for `queue_capacity` and
`limits.max_concurrent_requests` for `terminal_queue_capacity`. Numeric
limits must be positive. See [configuration](configuration.md#audit).

### Managed ownership and local state

One process can serve a managed deployment. Additional processes may
wait as warm standbys. They need the same authoritative writable PostgreSQL
database and approved deployment settings. Each process generates a random
holder ID at startup. Every successful claim advances the generation,
including a claim by the previous holder after expiry. The node label is
diagnostic. Neither site names nor a quorum of Brokers participate in this
decision. See [availability and routing](availability.md) for the protocol,
client impact and limitations during a partition.

The supervisor renews a 30-second lease against database time. A local
deadline closes admission conservatively. Both listeners enforce the local
gate on existing connections too. The public listener serves liveness while
waiting, and only a ready owner accepts routed business requests. A displaced
process retires its runtime and can wait again on the same public listener.
A clean stop drains tracked operations before surrender. Local audit
submission ends the operation's responsibility for delivery. The bounded
writer drain is independent of lease release. A storage stall cannot prevent
renewal, disable a usable request snapshot or force retirement. Expiry also
allows a standby to take over when the old site cannot be reached.

Managed reads and writes use bounded asynchronous transactions. Ordinary
usage updates share a transaction-scoped advisory lock with renewal. A
claim, release or change of authority takes the exclusive lock. After
acquiring the lock, the transaction checks the holder, generation, lease
and approval. No provider call holds a transaction open. Independent
snapshot readers use repeatable read where multiple queries must agree.
Broker records a receipt with an authority mutation so that after a lost
commit reply it can check the outcome under the same lock. If the outcome
of a policy or catalog publication cannot be established, the current
runtime stops admitting work. A replacement loads the committed state
before serving.

The [request snapshot](availability.md#request-snapshots) is a separate
in-memory view for agent requests. Each eligible process loads the
revision, identities, local and Microsoft group evidence, limits and
encrypted records in one repeatable read. Membership deadlines are checked
when evaluating the identity and again before dispatch. An operation pins
its caller, service, provider client, network generation and selected
credentials. Imported operations also pin the catalog publication, including
when MCP sends from library tasks. Each physical send checks the delegated
access version it actually presents. The owner validates a standby view after reconciliation. Publication
registers credential versions under the same lock as material retirement.
A change marks its affected entries unavailable before the transaction
commits. A canceled or uncertain commit keeps them unavailable until an
ordered receipt read and a new publication. Other requests can still use
clean entries. Polls and full replacements never grant or extend ownership.

The same poll checks the managed policy generation and imported catalog
revision against the owner's published state. The optional
[policy confirmation limit](availability.md#policy-confirmation) applies
to new decisions independently of request snapshot expiry. Only a
successful matching read confirms the publication.

Before each outbound operation the host checks its authority and tracks
the transfer through completion or cancellation. Suspension interrupts
transfers. A request paused after its final check can still reach an
upstream later. Transferring ownership cannot recall a dispatched request,
terminate work inside another system or safely replay a mutation. A former
owner with an outstanding OAuth refresh permit has only a narrow path to
[return a rotated credential for cleanup](oauth.md). It cannot install
that credential into a live connection.

Audit queues, upload spools, rate and concurrency counters and HTTP MCP
sessions are process-local. Each process needs its own spool location and
private local audit files if used. Canonical paths identify nonblocking exclusive file
locks, even across different executable names. Lock metadata includes
the assembly name and version and the node ID. A stale unlocked file can
be reused. Offline SQLite `audit verify` takes the same audit lock. Reload
acquires changed locks before opening candidate state and reuses unchanged
ones. Operations retain their snapshot's local locks until completion,
including when a requesting client disconnects. Pending events remain on
the original host. Each successor has its own delivery counters. With
PostgreSQL audit, both owners can contribute events to shared history,
including late writes from a retiring owner. Local histories stay separate.

## Egress proxy model

Resolution precedence is exactly:

1. `NO_PROXY` / `no_proxy` match → **Direct**.
2. Environment proxy for the upstream scheme (`HTTPS_PROXY` / `HTTP_PROXY`) →
   **Environment**.
3. Per-provider or per-service `egress_proxy` block → **Service**.
4. Global `network.egress_proxy` → **Global**.
5. Otherwise → **Direct**.

Environment proxy variables are snapshotted once at startup; `HTTPS_PROXY` and
`NO_PROXY` prefer the uppercase variant, while `http_proxy` resolution prefers
the lowercase variant over `HTTP_PROXY`. TOML proxy blocks reload with config.

Proxy URLs are origins only: `http`/`https`, a required host, no path beyond `/`,
no query, no fragment, and no embedded userinfo. `username_ref` and
`password_ref` must both be present together and be `env:` or `file:` refs. An
`http` (non-`https`) proxy URL combined with either credential ref is rejected.

The egress proxy is applied to Jira, Confluence, GitLab REST, CloudBees CI, attachment
streaming, Git HTTP gateways, and the
`api.atlassian.com` gateway.
The audit `egressProxy` value records the mode plus a sanitized origin.

Core owns route selection. Every client a provider, import adapter or the OAuth
manager uses comes from a client factory that core constructs for one caller
category and runtime generation: the host's OAuth manager, a particular native
registration together with its development-only marker, or an import adapter.
A client's label or provider identity never changes its category. A client
declares either ordinary routing (the precedence above, with its configured
service proxy) or a request for a direct route to a literal IPv4/IPv6 loopback
base URL. Core grants that request only to OAuth clients and to development-only
native registrations the deployment enables (`deployment.enable_fake_service`
outside production), and only for a literal loopback IP address; it fails the
client's construction otherwise. Production native providers and shipped import
adapters therefore use ordinary proxy and `NO_PROXY` selection even for loopback
destinations, and host names such as `localhost` never receive the exception.
Startup preflights every configured proxy, including credential references,
even when a captured environment proxy would take precedence.

## Outbound TLS trust

`network.outbound_tls` selects `system` (the default), `custom`, or
`system_plus_custom` for every Broker-owned HTTPS client. Custom modes require
one PEM bundle; system mode forbids a bundle. The core prepares an immutable
Rustls client configuration during runtime construction and gives Reqwest that
preconfigured backend. Parsed roots and the verifier are shared across clients;
Reqwest's TLS builder options and implicit root selection are bypassed. The core
owns the ring crypto provider, safe TLS 1.2/1.3 defaults, chain and hostname
verification, and HTTP/1.1 ALPN. Cargo feature unification cannot add WebPKI
or native roots to the selected policy. Provider request and streaming clients, Git gateway
clients created later, and Microsoft OIDC all use the same runtime snapshot.
HTTPS egress proxies share that client trust. CLI-to-Broker TLS remains configured
by the CLI's separate `service.tls` block.

Trust loading and client construction must succeed before a candidate can be
published. A reload refreshes root material even when the configured path is
unchanged; a failed candidate preserves the active roots. Request paths never
read certificate files. See [configuration](configuration.md#networkoutbound_tls)
for the native-store and custom-bundle contracts.

## Dynamic config reload

OAuth activation commits the directory switch’s evidence clean-up and marker as its final SQL operations before publishing a generation. A rejected switch-only
reload leaves membership, renewal tokens and browser sessions intact. A
candidate that also changes the Microsoft sign-in client ID can withdraw
Microsoft evidence, renewal tokens and sessions during OIDC reconciliation,
even if a later OAuth activation rejects the candidate.


Two triggers run the same reload admission path:

- `POST /v1/admin/config/reload` on the public admin-management API.
- On Unix, the `SIGUSR2` signal (`SignalKind::user_defined2`), via
  `reload_from_signal` — suitable for systemd `ExecReload`. The signal task is a
  no-op on non-Unix platforms.

HTTP reload and status use normal admin-management identity, authorization,
CSRF, response-envelope, and audit rules. Managed admin tokens and browser
sessions require the managed store; explicit classless static TOML admin
identities can use config reload/status without a managed store only when that
bootstrap/recovery mode is explicitly enabled. The reload/status request and
response shapes are in [docs/http-api.md](http-api.md).

Both triggers reread every configured listener certificate/key pair, including
when the configuration hash is unchanged. The prepared TLS identities live in
the candidate host snapshot and publish at the same commit point as the runtime,
after required pre-publication admission and reconciliation. A rejected
candidate leaves both active identities unchanged. Other snapshot publications
preserve the current TLS identities. Post-publication housekeeping keeps its
existing failure semantics and does not roll back a published identity.

Reload is atomic and execution-context admission is generation-coherent with
the candidate runtime snapshot. Removing a value still referenced by an active
TOML or managed grant rejects the candidate. Disabled or deleted managed grants
do not block reload; they remain visible with stale contexts and cannot be
enabled until repaired. Token caveats do not block reload either: a token bound
only to a retired value becomes stale and unusable. Removing
`[execution_context]` after active grants use explicit contexts is not a
rollback path.

The audit backend, store UUID and node identity are fixed for the process.
Reload rejects a change of `audit.type` (including adding or removing
`[audit]`), `audit.store_id` or the effective node ID with
`config_admission_failed`. A new local `audit.path` is opened and validated before
activation. Both stores receive a best-effort reload submission. Pending
events stay with the original destination. Reload never creates or migrates a
SQLite audit database, so a new SQLite path must name a current database
that a broker startup created. Unchanged settings share the writer.
Queries use the store selected when the broker admitted the request.

## Process shutdown

On `SIGTERM` or `SIGINT`, the broker enters a single graceful shutdown path. The
public and gateway listeners stop accepting new connections and cancel pending
TLS handshakes; in-flight HTTP work drains
within `--shutdown-timeout-ms`, and `SIGUSR2` reload handling exits. Pending rate
admission closes at drain start: no further rate grants occur, queued tickets
are removed without dispatch, and tracked admission owners finalize before the
audit writer closes. Already-admitted operation draining is unchanged. If listener
drain exceeds the timeout, open streaming downloads are marked canceled and
the stream wrappers submit terminal records when dropped. Each listener
cancels remaining connection tasks and waits for them to end.
The JSON-operation supervisor preserves operation admission for requests already
rate-admitted before shutdown while the listeners drain, including requests still
reading their bodies.
It closes operation admission after listener drain, or when the shutdown budget
reaches its reserved final phase (the final quarter, capped at one second). That
phase bounds forced-stop unknown-outcome finalization without extending the hard
shutdown deadline. Disconnected operations
remain tracked and keep permits until finalization; shutdown does not overlook
them merely because their response connection disappeared. Command-import
processes can outlive their operation, so after operation draining the shared
command registry closes: a call that reaches its command afterwards fails
without starting a process, every live process supervisor is asked to kill its
process group and leader, and shutdown waits within the remaining budget (at
least 100 ms) until each has reaped its process and returned its concurrency
permit, reporting those that have not. Microsoft
[membership renewals](#microsoft-membership-renewal) stop starting when drain
begins; shutdown then waits within the remaining budget (at least 100 ms) for
submitted renewal writes, logging each one that does not finish. Application
token mint, revocation and reload reconciliation owners each hold a drain lease
before they can outlive their caller. Shutdown waits for those leases within
the remaining budget (at least 100 ms) and reports the owners still running.
The audit writer gets the remaining budget with a 100 ms minimum.
On managed shutdown the process caps this at one second after lease release.
An audit timeout logs a warning and cannot delay handoff.
Pending events can be lost when
the budget expires, storage is unavailable or the process stops abruptly.

HTTP MCP sessions outlive the connections that use them, and each holds the
broker state. Once the listeners have ended, so in-flight MCP responses have been
delivered or cut off, shutdown closes every session still open within the
remaining budget (at least 100 ms), before it waits for operations; a close that
does not finish is logged as `mcp_session_shutdown_unfinished`. Closing a
session never cancels an admitted operation. An MCP response body holds only its
capacity lease and delivery deadline, never a runtime generation, so a response
a client has not read cannot keep that generation or its state locks alive.

Startup rejects a zero shutdown timeout or a timeout above 300 seconds, and
admin config status reports the active `shutdownTimeoutMs`.

## Security posture

- **Agent egress boundary.** The intended deployment path is agent-to-broker and
  broker-to-upstream. Direct agent egress to protected upstreams is outside the
  normal brokered path and should be treated as a migration or break-glass
  exception by deployment policy.
- **Redirects.** All three providers follow redirects manually, limited to
  allowlisted hosts, and drop upstream auth on cross-origin hops. Atlassian
  attachment downloads present it only within the route's site (the tenant host,
  or the configured cloud ID's gateway path) and refuse a redirect to another
  site on the same origin. Both Atlassian providers reject redirect responses on
  non-content (body) endpoints.
- **Atlassian routes.** Each Jira/Confluence credential takes the route its
  token type selects: classic API tokens the tenant host; scoped API tokens,
  bearer tokens and OAuth the Atlassian gateway, which requires
  `providers.<svc>.cloud_id` (validated UUID). Unknown profiles, profile/kind
  mismatches and an unavailable gateway are refused before anything is sent,
  and validation requires the allowlist to cover each configured credential's
  route.
- **Query languages.** Provider-supplied JQL and CQL are parsed into broker-owned
  ASTs and re-emitted canonically with broker-injected scope predicates. Results
  are revalidated against the authorized scope, and no partial results are
  returned — a single result outside the authorized scope fails the whole
  response.
- **Credential boundary.** The execution credential, or the delegated
  credential lease, lives only inside the `ProviderInvocation`, never in a
  response and never in audit.

The security rationale and direct-token comparison are in
[docs/security-model.md](security-model.md). Per-provider details are in
[docs/providers.md](providers.md).

## GitLab downstream credential issuance

The [bot provisioning contract](gitlab-bot-provisioning.md) adds project-scoped
identity/token operations to the existing provider runtime. Execution
credentials remain Broker-held. Newly issued credentials are deliberate secret
outputs, annotated in runtime specs and omitted from metadata reads and audit.
Their subsequent direct use is governed by GitLab, independently of Broker grants.

## Delegated upstream connections

[The OAuth foundation](oauth.md) adds browser-owned connection consent and
on-demand versioned token leases beneath typed per-user actions. Refresh
material remains encrypted in the managed store, outside invocation tokens and
agent containers. Production integrations include Google for Gmail, GitLab for
GitLab REST and GitLab Git gateways sharing one connection per instance,
Atlassian for Jira and Confluence through the Atlassian gateway, and approved
imported MCP OAuth registrations. An independent development-only test provider
exercises collection resources and lifecycle fault recovery.

Personal OAuth setup requires self-service, a credential connection that selects
OAuth for the owner, and a matching active `per_user` action grant on a service
that uses it, for the owner or their current groups. Resource and
execution-context availability and invocation precedence do not govern setup;
invocation still evaluates them independently. Existing bound connections remain
inspectable and locally disconnectable after grant loss.

Core's OAuth manager owns consent flows, credential encryption, refresh
coordination, refresh fences and retry budgets. Consent start, claim and install
resolve the current runtime and check the exact service/registration/profile
binding. Managed grants and current effective membership are read within the
slot transaction, using the same setup predicate as TOML-backed runtime policy.
A denied matching flow is retired without clearing the previous connection's
revalidation requirements. Credential rights do not participate in OAuth.

The wire protocol of one family of authorization servers is an `OAuthDialect`
from the backend contract crate:
it validates registrations, lists the URLs a registration may reach, builds
authorization URLs, names the callback issuer, and performs code exchange,
refresh, identity and target discovery, sending each request at most once and
classifying failures. The manager's fences rely on that classification: a
dialect reports a retry-after, permission, or request rejection only when the
authorization server guarantees the grant was not consumed. Dialects register
with the binary through the backend registry, like backends; core registers
none of its own, and this binary selects `google`, `gitlab`, `atlassian`,
`mcp_oauth` and the development-only `stub` dialect from `agent-access-fake`. Dialect requests go through an
`UpstreamClient` with OAuth's own bounds (15 seconds total, 5 seconds to
connect), the registration's allowlist, and upstream traces. The manager
builds them through its host OAuth client factory, one client per approved
destination origin, so egress proxy resolution is independent for each origin;
only literal loopback IP destinations connect directly, without affecting other
hosts. Host names, including `localhost`, never receive that exception. The manager
validates every grant's bounds, scopes and targets regardless of dialect.

The Gmail backend is a separately linked provider crate. Its Google OAuth dialect
declares reusable refresh material; the shared manager retains recovery budgets,
persistence and fences. Delegated invocations retain their original connection
across renewal. See [Gmail](providers-gmail.md) and [OAuth](oauth.md).

The GitLab backend crate also exports the `gitlab` dialect. Its registrations
target one instance, whose normalized base is the profile `target`, with the
audience `gitlab`, so a consumer pins its lease to its own instance. Its refresh
material is consuming, and each grant supersedes earlier access. Code exchange
reads granted scopes from the token response, or else from the new token's info
before returning the grant; refresh takes them from the response, or else keeps
the consent evidence the manager supplies, without another request.

The `atlassian` dialect lives in `agent-access-atlassian`, beside the helpers
Jira and Confluence share. Its fixed endpoints are Atlassian's authorization
server and the Atlassian gateway. A registration's one profile targets a site's
cloud ID with the audience `api.atlassian.com`, and its consumer check accepts
only services that act through the gateway on that cloud ID (Jira and
Confluence configured with it), so Jira and Confluence pin their leases to the
cloud ID their gateway route uses; route-coverage validation checks that their
allowlists reach the gateway. Its
refresh material is consuming and rotates the refresh token. Granted scopes come
only from token responses: an exchange without them fails, and a refresh without
them keeps the consent evidence. Target discovery merges the per-product entries
`accessible-resources` lists for one site into one target and adds the granted
account-level `read:me`, so the manager's whole-profile eligibility check sees
the site with both products' scopes.
