# Agent Access Broker security model

For trusted username authentication on HTTP MCP, registered fingerprint identity
on existing invocation surfaces, explicit managed bindings, shared
identity-access pause and per-path controls (Broker tools for identity tokens,
Enabled for bindings, and Read-only), see
[managed identity](managed-identity.md). Named callers
authenticate attesters; Broker resolves humans and applies current permissions.
Issued Broker tokens retain their independent authorization boundaries.

This document explains the security need Agent Access Broker addresses and how it
solves it: how it gives AI agents scoped, audited access to upstream
services without putting upstream credentials in the agent runtime, and how that
compares with handing agents direct upstream tokens, vendor CLIs, or raw service
APIs. It is written for security reviewers, platform owners, service
administrators, and agent platform owners.

For implementation details, see [design.md](design.md). For the managed-store
database and encryption model, see [database.md](database.md). For configuration
keys, see [configuration.md](configuration.md). For operational setup, see
[operator-guide.md](operator-guide.md). For provider-specific behavior, see
[providers.md](providers.md).

The optional Linux [local socket](operator-guide.md#local-peer-credential-socket)
returns only the calling OS user’s human identity token, after kernel peer
credentials, an account-name/UID round trip and account standing are checked.
Any process running as that OS user can obtain the token; protect the host user
namespace, runtime directory and OS account lifecycle accordingly. Connection
and completed-request budgets apply per kernel UID seen by the Broker. An actor
that can connect under multiple host UIDs, including a delegated subordinate-UID
range, can consume multiple budgets, fill the global connection pool or UID table
and deny other local users service. Its admitted requests can also produce audits
across those UIDs. Review host UID delegation and socket reachability; these
bounds do not isolate actors with multiple UIDs. Global connection-pool and
UID-table saturation each emit at most one fixed-text warning per minute,
without peer, account, request or token values. Admitted complete operations
submit a redacted outcome. Incomplete intake and rate-limit refusals produce
no operation record. A local release requires a configured audit destination.
An authorized token can still be released during a delivery outage. Monitor
[privileged losses](operator-guide.md#writer-health-and-recovery).
The separate fingerprint-resolution capability discloses ownership and groups to a dedicated resolving service. Knowledge of a
fingerprint is sufficient for that lookup, so its caller credential must remain
private. Neither mechanism changes ordinary Broker invocation authorization.

## Executive summary

Agent Access Broker gives approved AI agents narrow, audited
capabilities for Jira, Confluence, GitLab REST, and CloudBees CI
without putting upstream credentials in the agent runtime. It converts a user's
broad native authority into an explicit, deny-by-default set of typed broker
actions - view an issue, search within an approved project, add a comment, view
or update a page in an approved space, download an approved attachment, verify
an expected result - and keeps the upstream credential encrypted server-side,
decrypted only inside the broker for a single authorized provider call.

This is a second authorization layer. Native service permissions in Jira,
Confluence, GitLab REST, and CloudBees CI stay in force, but the broker does not
treat them as
sufficient approval for agent use: an agent acting for a trusted user is still
an autonomous, injectable tool, and what it may do is owned by the teams
responsible for agent behavior, not by each resource owner. The model holds only
when the deployment also blocks direct agent egress to upstreams and protects
the broker host and keys; those preconditions are part of the security boundary,
not optional hardening. Residual risks are listed at the end of this document.

## The security need: why agent access is different

Traditional resource access management asks one question:

```text
Who is allowed to access this project, space, repository, API, or record?
```

Agent access management must also ask a second:

```text
What exact capabilities may this non-deterministic tool exercise,
under what workflow, with what validation, limits, and audit trail?
```

Agent Access Broker exists to answer that second question. Agents are useful
because they read context, choose tools, and take actions — and those same
properties change the risk model. An agent may be acting for a trusted user, but
from a security-control perspective it is still an autonomous tool that
interprets natural language, tool output, retrieved documents, and sometimes
attacker-controlled or stale content.

The broker therefore assumes an agent may:

- Misinterpret an instruction.
- Over-generalize from incomplete context.
- Be influenced by prompt injection in Jira comments, Confluence pages, search
  results, issue descriptions, attachment contents, or external tool output.
- Attempt broad search or retrieval beyond the user's immediate task.
- Use a tool in an unintended sequence.
- Retry or modify requests in a way a deterministic integration would not.

A user's native permissions answer the first question but not the second. They
were granted for a human's full judgment, not for an injectable tool acting on
the user's behalf. Agent Access Broker adds a second layer that constrains the
agent to approved operations and approved resource boundaries. Search grants
may authorize bounded candidate retrieval inside a trusted native provider;
only resources within the admitted boundary may be released. Native permissions
remain necessary but are no longer sufficient on their own to approve agent use.

## Ownership of agent authorization

Agent authorization has different ownership than ordinary resource membership.
Resource owners decide who may access their project, space, repository, or
service in the native system. Agent platform and security owners decide which of
those resources may be exposed to agent runtimes, which operations are allowed,
which credential mode is acceptable, and what audit and approval controls apply.

The broker is the enforcement point for that organization-level agent policy. It
lets native Jira, Confluence, code-host, or other upstream permissions remain in
force, but it does not treat those native permissions as sufficient approval for
agent use. In practice:

- A user may have broad native access, but the agent acting for that user can be
  limited to a smaller set of broker-approved services, actions, and scopes.
- A resource owner may grant a user access in a native system, but agent
  exposure still requires broker policy.
- Organization-level agent policy can be reviewed and changed without asking
  every resource owner to configure agent-specific controls inside their own
  service.

This is the separation of duties the broker preserves: native resource
authorization stays with resource owners, while agent containment is owned and
enforced by the organization-level agent/security platform.

| Responsibility | Typical owner |
| --- | --- |
| Jira project membership and permissions | Jira/project owners |
| Confluence space membership and permissions | Confluence/space owners |
| Upstream user tokens and token scopes | Security and service administrators |
| Broker deployment and runtime controls | Platform/security engineering |
| Organization-level agent capability policy | Agent platform/security owners with resource-owner approval |
| Audit review and retention | Security operations / compliance |
| Agent prompt and tool configuration | Agent platform owners |

## Brokered capability model

The broker turns broad product authority into explicit broker capabilities. The
authorization unit is:

```text
principal / group -> service -> action -> resource scope -> credential mode
```

The broker resolves a request in a fixed, deny-by-default order: it admits the
caller's identity and groups, resolves the provider scope as structured facts,
authorizes that scope against policy, and only then selects a credential. The
execution credential exists only inside one provider invocation and is never
returned to the caller. Unknown services, unknown actions, missing grants,
unsupported scopes, and ambiguous credential modes all fail closed.

Authorization and credential storage stay separate. Broker policy grants decide
which principal may use which service, action, resource scope, and credential
mode. The managed store holds principals, token state, credential metadata, and
encrypted credential material; user upstream credentials are decrypted only
inside the broker when a policy-authorized provider call needs them. Credential
resolution uses the authorized credential mode and, for `per_user`, the method
the service's credential connection selects for the principal's kind from
configuration alone, with no fallback between a stored token and OAuth. Storing
a credential does not itself grant permission to invoke a provider action, and
services sharing a connection keep separate grants, so sharing never widens
access.

## Authorization lookup path

Some provider requests do not carry enough authoritative scope information in the
agent input. A Jira issue key can be stale after an issue moves projects. A
Confluence URL may contain only a page ID. An attachment ID may not reveal its
parent issue, page, project, or space. For those cases the broker uses a
lookup-before-policy path to resolve the minimal metadata needed for
authorization:

- The broker resolves the caller's encrypted per-user credential from the managed
  store and uses it for the metadata lookup, so upstream user visibility
  participates in the authorization boundary.
- The lookup fetches only minimal authorization facts — current issue project,
  page space, attachment parent, object type, current status.
- Confluence parent placement resolves only page identity and authoritative
  space before policy. Creation requires any supplied parent to match the
  requested space; `page.move` independently authorizes the moved page, target,
  and effective parent in their common space, then verifies hierarchy and
  sibling position by readback.
- Confluence draft actions resolve policy scope from a broker-signed draft handle
  after draft creation or staging. Handles are bound to the execution context,
  tenant, and content. Per-user handles belong to the caller principal;
  service-mode handles belong to no principal so policy-approved service-mode
  draft handoff remains possible. Scope resolution accepts a handle only for a
  caller who could own it, and the handle is checked again against the admitted
  credential mode and principal.
- The broker first checks that the caller has at least one grant for the
  requested service/action, reducing the chance that lookup behavior becomes a
  discovery oracle.
- After lookup, normal deny-by-default policy authorizes the resolved scope
  before any execution credential is loaded or any content-bearing upstream
  request is made.
- A per-user credential resolved for pre-authorization lookup is a request-scoped
  lease: revocation, rotation, or replacement after the lease is resolved affects
  later requests, not the in-flight one.
- Lookup failures and unauthorized resources are normalized so the broker does
  not reveal detail about resources outside the caller's approved scope.

Caller resource/action discovery reuses effective clauses with token caveats
and execution context; it does not use the management resource picker. Resource
rows require exact enabled context-eligible metadata and some single-target
policy access. Namespace/all grants are not expanded into inventory. Listing a
resource or action neither probes upstream credentials nor authorizes a later
call. Cross-resource operations still require one applicable effective clause
for the complete request. Hidden and missing services receive the same denial
before resource-type-specific query validation, preventing locator errors from
revealing hidden service types. Cursors bind current policy and caller state
and never carry authority independently of renewed checks.

Native search builds one authority before obtaining execution access. The
highest subject-rank and priority band must select one usable credential mode.
Broker combines grants from that band and successive bands until a band
contains any other mode, even an unavailable one. A mixed highest band denies
the search. Each contributing grant keeps its own exclusions, so another can
restore an exception. Token restrictions intersect the union and an empty
intersection denies the search. See [native search selection](resources.md#runtime-consistency-and-search).

Jira issue search and Confluence page/blog search declare `UpstreamConstrained`
enforcement. They inject the admitted project, space or content predicates into
canonical JQL/CQL before upstream pagination and validate the returned results.
Jira `project.list`, Confluence `space.list`, CloudBees CI `job.list`, and GitLab
repository discovery and full-text searches declare `ResultFiltered`: policy authorizes bounded candidate
retrieval with the selected execution credential, then the trusted provider
checks current canonical resource identity against the complete boundary before
projecting any output. Candidates outside the Broker boundary
can enter that provider and must be discarded before responses, presentation,
audit, object IDs, or traces. CloudBees traversal may retain only necessary
denied ancestor components inside its fixed-length encrypted continuation; no
candidate metadata enters that token. Other candidate metadata is discarded
before continuations. Ordinary project-scoped GitLab
`issue.search` and `merge_request.search` retain project lookup and authorization
before execution. Search grants authorize only their own categories and do not
implicitly permit object reads.

This boundary protects structured ownership and locators, not references to
other repositories inside authorized free text. Timing, continuation presence,
and repeated scan-budget responses can reveal coarse search progress or density.
Audit stores the full admitted clause authority, while the lossy `resourceScopes`
summary may be `["*"]` despite namespace or exact exclusions. Imported actions
cannot enable native search modes; command imports retain their separate
per-grant modes and exact-only protocol boundaries.

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Agent runtime
    participant Broker as Agent Access Broker
    participant Policy as Broker policy
    participant Lookup as Caller managed credential
    participant Upstream as Upstream metadata API
    participant Exec as Execution credential

    Agent->>Broker: Request with issue/page/attachment locator
    Broker->>Policy: Plan lookup from viable service/action grants
    Broker->>Lookup: Resolve caller credential from PostgreSQL
    Lookup->>Upstream: Fetch minimal authorization metadata
    Upstream-->>Broker: Project, space, parent, type, status
    Broker->>Policy: Authorize resolved scope
    Broker->>Exec: Resolve execution credential after allow decision
```

## Agent egress boundary

For brokered operations, the expected network boundary places the agent runtime,
the broker, and the upstream services in separate zones, with the agent able to
reach only the broker:

```mermaid
flowchart LR
    subgraph AgentZone[Agent runtime boundary]
        Agent[Agent process]
        CLI[agent-access CLI]
    end

    subgraph BrokerZone[Broker boundary]
        Broker[Agent Access Broker]
        Store[PostgreSQL managed store]
        Audit[Audit sink]
    end

    subgraph UpstreamZone[Service boundary]
        Jira[Jira]
        Confluence[Confluence]
        GitLab[GitLab REST]
        Http[Reviewed imported MCP/OpenAPI services]
    end

    Agent --> CLI
    CLI --> Broker
    Broker --> Store
    Broker --> Audit
    Broker --> Jira
    Broker --> Confluence
    Broker --> GitLab
    Broker --> Http

    Agent -. denied except approved break-glass .-> Jira
    Agent -. denied except approved break-glass .-> Confluence
    Agent -. denied except approved break-glass .-> GitLab
    Agent -. denied except approved break-glass .-> Http
```

For agent deployments, the egress path from the agent runtime is itself a
security boundary. Even if a user can create a Jira, Confluence, or GitLab API
token, the approved agent runtime should not be able to use that token against
the upstream endpoint, because its only allowed path is through the broker.
Deployments should therefore allow approved agents to reach the broker and allow
the broker to reach configured upstreams, while denying direct agent egress to
protected upstreams by default. Migration or break-glass exceptions are handled
outside the normal CLI path and audited separately.

This network rule is a precondition, not optional hardening. The broker's
containment and credential-boundary guarantees assume the agent cannot bypass the
broker by calling raw upstream APIs; without the egress block, an agent could
route around broker policy entirely. The same dependence applies to the host: the
upstream credentials, token-hash key, and password pepper are protected only as
well as the broker host that holds them. Every managed host needs equivalent protection,
including a standby. One Broker at a time holds the PostgreSQL lease.
Each host protects its private upload spool and any local audit files
with state locks. Rate counters, concurrency limits and HTTP MCP sessions are
process-local. A takeover can reset those counters. Collect each host's
diagnostics and review local files or shared audit history across a
handoff. See [availability](availability.md).

## How brokered access compares

Jira and Confluence let users create API tokens that external tools can use.
Without a broker, a user-delegated agent can simply be handed one of those tokens
and then call Jira or Confluence with the user's full native access — convenient,
but indistinguishable from ordinary user API use and impossible to constrain to
an approved workflow.

Agent Access Broker supports the same user-delegated operation without giving the
user's raw token to the agent. The user stores an upstream credential behind the
broker and receives a broker `agent_invoke` token for the agent. The credential
remains user-delegated but is stored and decrypted only inside the broker; the
agent receives broker authority, not raw upstream authority, and is constrained
by broker policy and any token service allowlist. Network policy blocks the agent
from using a self-minted upstream token directly against Jira or Confluence, so
the broker cannot be bypassed.

```mermaid
flowchart TB
    subgraph Direct[Direct token model]
        User1[User or service account] --> Token[API token]
        Token --> Agent1[Agent runtime]
        Agent1 --> RawApi[Raw service APIs]
        RawApi --> Broad[All resources allowed by token and account]
    end

    subgraph Brokered[Brokered capability model]
        Agent2[Agent runtime] --> Broker[Agent Access Broker]
        Broker --> Id[Identity + group mapping]
        Id --> Pol[Service/action/scope policy]
        Pol --> Op[Typed provider operation]
        Op --> Cred[Server-side credential]
        Cred --> Api[Service APIs]
        Broker --> Log[Redacted audit]
    end
```

| Area | Direct token/API/CLI access | Brokered access |
| --- | --- | --- |
| Credential exposure | Token may be present in the agent environment or tool config. | Upstream credential is encrypted in the PostgreSQL managed store and remains server-side. |
| Authorization unit | Token scopes and upstream account permissions. | Principal/group plus service, action, resource scope, and credential mode. |
| User-created upstream tokens | Users may hand agents tokens that carry broad user access. | Users can store credentials behind the broker and give agents broker tokens constrained by organization policy; network policy prevents normal agent runtimes from using self-minted upstream tokens directly against Jira or Confluence. |
| Request surface | Potentially broad REST API or vendor CLI surface. | Narrow typed operations. |
| Agent ergonomics | Agents may need mixed CLI/API/version-specific logic. | Agents use one discoverable service/action interface for built-in providers and configured route actions. |
| Resource validation | Depends on upstream endpoint and caller behavior. | Broker validates ordinary action scope before execution; native search admits a complete resource boundary and validates every released result. |
| Search containment | Caller may attempt broad JQL/CQL if token permits. | Broad or unresolved JQL/CQL is denied before upstream execution. |
| Audit | Distributed across token usage, upstream logs, and agent logs. | Central broker audit with resource and action context. |
| Agent-specific policy | Difficult without many tokens/accounts. | Native broker policy model. |
| Revocation and changes | Token rotation or account permission changes. | Central broker policy/token changes; upstream credential can remain stable. |

Beyond authorization, the single typed service/action interface also narrows the
request surface an agent constructs: one discoverable broker API instead of mixed
vendor CLIs, raw REST calls, tenant-specific URLs, and API versions. A narrower
surface is both easier for agents to use correctly and smaller to reason about.

## Deployment architecture

A managed deployment has one serving Broker and can have additional
standbys. Every candidate uses the same writable PostgreSQL endpoint.
A trusted ingress selects the owner with `GET /v1/readyz`. Liveness alone
cannot select it. Every host protects its upload spool, local audit
files and any audit credentials. Serve the public listener with native HTTPS or behind
controlled TLS ingress. TLS protects the transport; named trusted callers independently
authenticate permitted identity and execution-context assertions. That listener carries the agent invoke API,
discovery, browser authentication, the same-origin portal, self-service
credential/token management, audit queries, DB-backed admin management, and
config reload/status operations. Deployments that enable protocol gateways, such as Git
smart HTTP, bind a separate gateway listener for host-matched protocol traffic;
that listener independently selects HTTP or HTTPS, does not mount `/v1` or `/ui`, and authenticates with
`agent_invoke` broker tokens carried by the protocol client or explicitly enabled
managed identity through a named trusted caller. Unix deployments
can also trigger config reload through `SIGUSR2` for service-manager hooks
without exposing a second admin HTTP listener.

```mermaid
flowchart LR
    Browser[Admin or user browser] -->|same origin /ui and /v1| Broker[Agent Access Broker public listener]
    Broker -->|authorization code + PKCE| Microsoft[Single Microsoft Entra tenant]
    Agent[Agent runtime] -->|broker token| Ingress[Attesting ingress]
    CLI[agent-access CLI] -->|broker token| Ingress
    Ingress -->|caller credential + attested context| Broker
    GitClient[Git client] --> GitIngress[Gateway attesting ingress]
    GitIngress -->|caller credential + attested context| Gateway[Agent Access Broker gateway listener]
    Gateway --> BrokerRuntime[Shared broker runtime]

    Broker --> BrokerRuntime
    BrokerRuntime --> Store[(PostgreSQL managed store)]
    BrokerRuntime --> Audit[(Redacted audit store: PostgreSQL, SQLite or JSONL)]
    BrokerRuntime --> Policy[Config policy and provider config]
    BrokerRuntime --> Upstream[Jira / Confluence / GitLab REST / CloudBees CI / Git upstreams]

    Store --> Principals[Principals, local + Microsoft groups, roles]
    Store --> Sessions[Browser sessions]
    Store --> Tokens[Broker token hashes]
    Store --> Credentials[Encrypted per-user credentials]
```

With managed identity and policy authority, the managed-store database is the
source of truth for
principals, groups, account roles, self-service settings, local passwords, Microsoft login bindings and
finite group evidence, broker tokens, browser sessions, and encrypted per-user
upstream credentials. Static TOML classless
administrators are bootstrap/recovery exceptions, not the steady-state model.
This gives auditors one primary authority model to review: the database holds
operational identities and secrets, while the broker config holds the
deny-by-default capability policy and provider/network constraints. The specific
config keys and posture flags that set this up are documented in
[configuration.md](configuration.md).

[Trusted callers](trusted-callers.md) authenticate context and optional identity
assertions on HTTP, MCP and Git, including requests with explicit principal tokens.
Fixed callers receive their configured context; asserted callers must supply a
context from their allowed set. Forbidden forwarding is rejected even alongside a
valid principal token. Direct clients without protected headers use ordinary
authentication and a conservative configured default, or fail when context is
required. A caller credential alone never authenticates the principal or adds grants.

Username identity is limited to HTTP MCP. The managed launcher must control both
its private credential and `X-Agent-Access-User`; an end user who can choose the
assertion sent with a hidden credential could impersonate another bound user.
Only an explicit exact namespace/name binding selects a human. Username mode is
selected before ordinary authentication, so a conflicting or invalid assertion
cannot fall back to even a valid administrator token. Missing mappings, disabled
bindings and paused or inactive humans share a generic denial. Identity-access
pause controls both username and fingerprint methods, separately from issued
tokens and browser login.

The fingerprint path also accepts a forwarded Broker-tools application key,
after identity-token lookup finds no matching row. It uses the complete key
active test and the application's current contexts, services and read-only
limits at admission and again when comparing its private proof after waits.
This applies to HTTP invocation/discovery and each opted-in gateway, never
HTTP MCP or management. A matching disabled identity token does not fall
back to a key. Pause stops forwarded keys but not application Broker tokens.

Each username binding and each human's identity token can also be disabled or
made [read-only](managed-identity.md#read-only-paths). A disabled identity token
is indistinguishable from an unknown fingerprint. Read-only is a ceiling on the
path, not the person: one rule, applied before grant selection on every
discovery, invocation and Git surface, permits only actions the current runtime
catalog classifies as reads, and refuses writes before credential lookup, OAuth
leasing or provider dispatch. It removes no grant, so it cannot let a
lower-precedence grant win. The ceiling is only as accurate as classification:
actions are writes unless a backend or a reviewed import selection classifies
them as reads, and a reclassification applies to requests admitted after it is
published. Issued Broker tokens and browser sign-in do not inherit the path's setting;
issued tokens retain their own stored read-only and other restrictions.

MCP proofs pin the original human, binding or identity-token revision, and the
path's read-only setting through body intake and final admission. Identity
changes committed before the final check deny; already admitted work may
complete. Monotonic versions and fresh incarnations prevent restored values from
resurrecting stale sessions. Protected Connection nominations and trailers
cannot supply authority; MCP rejects all request trailers before dispatch.
Neither caller credentials, fingerprints, failed usernames nor private proof
material belong in traces or error messages.

The protected context header is never accepted without caller authentication.
Caller trust does not grant trust in forwarded IP addresses. The CLI intentionally
has no setting that supplies caller attestation; it belongs to the host ingress
or trusted daemon, not the agent workload.

## Identity and admin boundary

Managed control-plane authority is defined in [Account roles and self-service](roles.md).
The singular role distinguishes global read-only auditors, full administrators,
and directly assigned service managers. The separate self-service flag gates
personal management without changing invocation grants or credential refresh.
Admin-token revocation on role changes prevents an old reader token from gaining
write privileges on promotion. Secret reveals and upstream verification are
privileged operations, even when presented alongside metadata reads.

Human management of the broker — creating principals, granting roles, setting
passwords, managing credentials, issuing tokens — happens through a same-origin
portal that is deliberately separated from agent invocation. The
security-relevant properties are:

- **Admin authority is a database role, not a static secret.** Browser admin
  changes require an active principal with the DB `admin` role; the `auditor`
  role permits administrative metadata reads and safe previews. Managed `admin`
  broker tokens re-check the current role at request time. The store refuses any
  operation that would remove the last active admin, revoke the last active admin
  role, or disable the last active admin's password.
- **Service accounts are noninteractive principals.** They may own workload
  credentials, grants, group memberships, and `agent_invoke` tokens, but cannot
  receive an admin role, local or Microsoft login, browser session,
  `user_manage` token, or `admin` token. Both issuance and request-time token
  resolution enforce the kind boundary, including for stored token rows.
- **Portal sessions are separated from `/v1/invoke`.** Local password and
  Microsoft OIDC login create the same HttpOnly, same-origin session cookie,
  which can call read-only discovery plus self-service credential and token
  management when self-service is enabled. The current account role separately
  authorizes administrative reads, changes, or directly assigned service policy
  management. Browser cookies are never accepted for `/v1/invoke`
  — agents use `agent_invoke` broker tokens.
- **Per-token pause is reversible, not revocation.** An owner or global admin
  may pause one `agent_invoke` token without disabling its principal or changing
  its secret. The next admission fails before policy, credential, or upstream
  work, but an already-admitted request may finish. Resume restores the same
  secret under current groups and grants. Use permanent revocation when the
  secret may have been disclosed; revocation wins concurrent transitions.
- **Issuance permission governs creation only.** Each enabled account/group
  policy names explicit configured contexts. An account override replaces group
  authority completely; inheritance resolves the most permissive active effective
  managed group separately in each context. Every requested context must permit
  personal issuance, and any selected Read-only context requires a read-only
  token. The decision uses current membership inside the insertion transaction
  after normal prerequisites, with the registry fenced against reload. New
  contexts never expand saved permission. Administrative issuance independently
  bypasses personal mode, context-list and read-only limits while retaining target
  grants and ordinary token checks. Permission edits do not alter existing tokens,
  invocation checks, limiter state or MCP sessions. Registry removal is different:
  a token referencing a removed configured context fails authentication.
- **Issuance metadata does not grant invocation.** Personal projections disclose
  assigned enabled issuance contexts even without current grants there, but no
  unrelated registry names or disabled rows. Group provenance is per context.
  Session/options refresh failure blocks personal issuance; this metadata never
  becomes identity proof. The full registry requires policy-read authority.
- **Token boundaries are caveats, not grants.** Required `readOnly: true`
  limits a token to current reviewed reads even when it follows future grants;
  false gives no additional permission. Optional per-service action and
  canonical resource restrictions are checked in addition to current policy.
  They do not create candidates, affect policy priority, select credentials, or
  stitch grants. Action denial occurs before lookup or credential work; finite
  scope denial follows canonical resolution, and search authorization is
  intersected before the upstream query. Boundary changes require a replacement
  token.
- **Microsoft identity is object-based.** The configured tenant ID and the
  token's immutable user object ID form the lasting login identity. New
  Microsoft-enrolled accounts use a server-generated opaque Broker principal ID,
  independent of email or display name; changing either does not rename the
  principal. An explicit administrator-created pending enrollment permits one
  match of the validated token's canonical email within the configured tenant, trusting that tenant's
  email attribute. Profile email, preferred username, UPN, aliases and display
  name never authorize matching. Existing immutable bindings always win,
  including disabled refusals; a disabled pending owner reserves its address
  and denies binding. Enrollment is consumed atomically with login. Sign-in with the directory switch off uses the validated token claims. Administrators can also
  link or unlink an Object ID; unlinking never restores email matching.
- **Microsoft directory reads use an application token.** The directory
  client uses the configured sign-in registration's secret and the application
  permissions `User.Read.All` and `GroupMember.Read.All`. Protect that secret
  as a credential for directory reads. The token is cached in memory for one
  runtime generation. Picker and member results are restricted to administrators
  and omitted from audit records. The directory switch defaults to off. Add and
  link requests verify the tenant-scoped object ID before saving any changes.
- **OIDC flow state is bounded and single-use.** Authorization code flow uses
  PKCE and nonce validation plus encrypted, expiring state bound to a separate
  HttpOnly browser cookie. The callback claims the state once, preventing replay
  or a different browser from completing the flow.
- **External groups are policy inputs, not administrators.** Microsoft group
  object IDs map to managed groups. Sign-in evidence defaults to eight hours
  with [on-demand renewal](#microsoft-membership-renewal). Selecting `"never"`
  lets new sign-in evidence grant access indefinitely. Directory mode uses
  Graph confirmations instead.
  Effective groups combine current Microsoft evidence with explicit local
  memberships, but group mapping never assigns the DB `admin` role.
- **Automatic local membership is durable.** Administrators may opt managed
  groups into assignment at the first Microsoft sign-in of principals created
  after migration, including prepared, Object-ID-linked and JIT accounts. A
  durable processed marker prevents repetition, even across unlink/re-enrollment;
  migration marks existing accounts processed without backfill. This grants
  ordinary local membership, not
  an account role, and never changes sign-in eligibility. A local contribution
  survives Entra removal and evidence expiry even when that same group is also
  mapped from Microsoft. Disabling enrollment affects future accounts; it does
  not remove existing membership. Use local membership removal or principal
  disable for the corresponding access removal, and review both contribution
  sources. Assignment is atomic with successful login; audited flag changes
  and login records identify the setting and groups applied.
- **Service policy management is bounded delegation.** With managed identity
  and policy authority, a global DB admin may assign an active account with role
  `service_policy_manager` to manage all otherwise-valid grants for one exact
  service. Assignments are direct to accounts, never groups. One account may
  manage multiple services; group membership never supplies management authority. The manager cannot
  appoint managers, view credentials, administer identities or tokens, or move
  grants between services. Out-of-scope grant access is collapsed to not found,
  and authority is resolved on every management request.
- **Management authority is not invocation authority.** A manager may use their
  whole-service authority to grant themselves access, but the assignment itself
  never authorizes invocation. They retain normal self-service token issuance;
  issuing an `agent_invoke` token still requires permission in each selected context
  and an effective invocation grant,
  so dormant bearer tokens cannot be created from an assignment alone.
- **Microsoft failure is provider-scoped.** Discovery, key, or token endpoint
  failure makes Microsoft login unavailable, and membership renewal retry with
  backoff, without taking down broker readiness, local login, or agent
  invocation.
- **Runtime specs are authenticated and filtered.** `/v1/spec/*` routes expose
  operational shape, so they require normal identity admission, set `no-store`,
  and filter provider actions and HTTP routes by token class, service allowlist,
  token action boundary, provider policy visibility, non-invoke surface
  exclusion, and management access. Finite resource caveats remain request-time
  authorization and do not rewrite provider schemas. Admin-only
  `visibility=all` is an operator inspection path and logs a structured security
  event.
- **State-changing browser requests are CSRF- and origin-checked.** Cookie-
  authenticated state-changing routes require a CSRF token and same-origin
  metadata; the raw session token is only ever set as the HttpOnly cookie, never
  returned in JSON.
- **Local passwords resist offline and timing attacks.** Passwords are stored as
  salted, peppered, memory-hard Argon2id hashes, and unknown-principal logins
  still run a dummy verification before the generic failure. Resetting or
  disabling a password revokes that login method's sessions, and admin-set
  passwords are temporary, requiring a change before self-service routes work.
- **Password guessing cannot lock a user out from elsewhere.** Failed
  local-password attempts, the authentication principal budget, and the
  pre-authentication login concurrency slot are keyed by `(principal, source)`,
  with IPv6 sources grouped by /64 and IPv4-mapped or `64:ff9b::/96` NAT64
  sources by their embedded IPv4 address; `auth_requests_per_source_per_minute`
  uses the same grouping. A source that reaches `max_failed_attempts` is locked
  out of that principal for `lockout_ttl` without affecting the user's other
  sources, and unknown principal IDs lock out identically so lockouts do not
  reveal which principals exist. Rotating sources never avoids lockout: past
  256 sources with recorded failures, further sources share one overflow
  counter per principal that locks them as a unit.
- **Admin-on-behalf is non-impersonating.** An admin can manage a selected user's
  stored credentials and `agent_invoke` tokens without ever seeing stored
  upstream secret material and without changing the audit actor away from the
  admin.

- **Connected applications receive short-lived Broker tokens and access keys.** An
  operator-registered [application](applications.md) receives tokens for a
  person only after that person approves it in their own browser session, with
  CSRF protection; a bearer token cannot consent and an administrator cannot
  approve for someone. The tokens are ordinary `agent_invoke` tokens within the
  person's grants, with the application's context and service caveats and an
  operator or administrator read-only ceiling. Access keys follow the access
  key rules; a Broker-tools key reaches the Broker only through a trusted
  caller's fingerprint assertion, within the application's current limits.
  The application authenticates with a client secret under the trusted-caller
  credential rules, redirect
  URIs match exactly, PKCE is required, codes are one use, and codes, refresh
  tokens and client secrets are never accepted as caller credentials.

Parameter values (Argon2 cost, cookie attributes, CSRF key handling), the full
administrator action list, and the managed-user workflow are documented in
[design.md](design.md), [configuration.md](configuration.md),
[database.md](database.md), [operator-guide.md](operator-guide.md), and
[end-user-guide.md](end-user-guide.md).

## Provider capability framing

The broker advertises a finite, typed action inventory — Jira and Confluence
actions authorized by their project/space boundaries, GitLab REST actions
authorized by canonical repository boundaries, and CloudBees CI actions
authorized by controller alias and full job name. Git HTTP gateways use those
same repository resources.
Output content selection is capability-scoped. Common invoke/send envelopes
accept exact `outputContentFormat` and soft `preferredOutputContentFormat` beside
`inputs`; each accepts only `markdown`, `text`, `adf` or `storage`. These controls
are never forwarded upstream. Unsupported exact selection fails after normal
identity/token admission and action resolution, but before policy authorization,
credential selection or provider lookup. This permits a caller who can name an
existing action to distinguish its configured format support from a later policy
denial, without exposing source content or credentials. Valid preferences on
body-free actions have no effect. Declared rich bodies use one selected tagged
value while ordinary results and metadata stay structured JSON.
This inventory is not an approval list: actual access is filtered at runtime by
identity, token class, optional token service/action/resource caveats,
deny-by-default policy, resolved resource scope, and configured credential
mode. Provider and gateway
contracts are indexed from [providers.md](providers.md), with detailed action
contracts in [providers-jira.md](providers-jira.md),
[providers-confluence.md](providers-confluence.md),
[providers-gitlab-rest.md](providers-gitlab-rest.md),
[providers-cloudbees-ci.md](providers-cloudbees-ci.md),
and Git smart HTTP gateway rules in [git-http-gateway.md](git-http-gateway.md).

## Linked module trust

Native providers, gateway protocols, OAuth companions and import adapters are compiled into the
Broker executable. The assembly selects them when it is built; nothing is loaded
at run time. Every linked module runs with the authority of the whole process:
every credential the process can decrypt, the managed and audit stores, files,
environment variables, network routes and audit state. Linking a module is
therefore a trust decision for the entire deployment. Whoever builds the
assembly must review and qualify each linked module and its dependencies, and a
distribution that links upstream modules does not inherit upstream's
qualification.

The provider SDK's boundaries are cooperation contracts. Providers receive
read-only admitted authority, credentials lent for one invocation, upstream
clients the host builds with allowlists and manual redirects, typed reason
validation and bound continuation tokens. The host enforces identity, policy,
credential selection, limits and audit around every provider call. These
contracts keep cooperating modules within policy and catch defects.

Native providers and import adapters do not receive credential plaintext, and
never hold a request that carries it. Static credentials and delegated access
have no plaintext accessor: a provider hands an opaque authorization to the
upstream client's send method together with its request, and the client adds
the sensitive header to the request it builds, immediately before dispatch and
only on the service's own origin. Along a redirect chain it is presented only
within the chain's authorized path, the client's base unless the provider names
another prefix on that origin. With credentials, a hop on that origin outside the
path is never sent, so on a gateway that serves many tenants from one origin,
such as the Atlassian gateway, a redirect to another tenant cannot receive the
credential or substitute that tenant's content. Delegated access is revalidated
before each authorized hop. Debug output names only the kind or header,
and release builds offer no credential comparison; test builds compare in
constant time. A cooperating provider therefore cannot log, return or forward
the material by mistake. The host's gateway transport and credential
verification attach credentials to their requests through a host-only port, and
can present a token as HTTP Basic under a configured username through a
host-only placement; the crate-boundary check forbids both in provider,
gateway, adapter, reference and helper crates. Gateway modules receive no
credentials or HTTP clients; they classify requests and return bounded relative
plans for the host to validate and execute. OAuth companions are the exception by role: they exchange and refresh
tokens with authorization servers through the OAuth dialect contract. Command
imports are the other, deliberate exception: the Broker writes credential
plaintext to the stdin of operator-approved local commands; see
[command imports](#command-imports). These contracts do not sandbox linked
Rust code, and they cannot stop a module from deliberately bypassing them, for
example with its own HTTP client or by reading process state directly. A module could also claim a host failure that it was never
given. Module metadata, provenance maps and qualification labels are
assembler-supplied labels, not attestation.

Deploy mutually untrusted modules in separate deployments, each with its own
state, keys, credentials and network policy. See the
[provider SDK guide](provider-sdk.md#trust-model) and the
[downstream assembly guide](downstream-assembly.md).

## Shared resource policy

The five production surfaces use catalog references: Jira projects, Confluence
spaces, Git repositories shared by GitLab REST and Git HTTP, and CloudBees CI
jobs. Administrators can deliberately authorize all resources or nested
repository and job namespaces, including new upstream objects. Contexts
restrict each entry's positive contribution; they are not universal upstream
classifications.

Groups may exclude selectors. Exclusions win within one grant and apply even
when the excluded entry is disabled or context-ineligible. A separate grant can
still authorize the target. Token restrictions intersect current grants, so a
token exclusion cannot be overridden by another grant. Search planning preserves
these boundaries before upstream pagination and verifies returned containment.

Only global administrators change shared resource definitions and groups.
`Used by` reveals permitted reference information, and deletion is blocked until
live references are manually removed. Atomic policy snapshots include the whole
resource/group/grant graph. See [resources.md](resources.md).

## Security controls

Agent Access Broker applies these controls in the request path:

- **Identity admission**: every protected endpoint resolves the caller to a
  principal and groups, or fails according to the configured identity mode.
- **DB-backed management authorization**: steady-state admin access requires an
  active managed principal with the DB `admin` role for changes or `auditor` role
  for metadata reads and safe previews. Static TOML classless
  admin identities are reserved for bootstrap or recovery.
- **Browser-session controls**: portal sessions use HttpOnly, same-origin
  cookies, CSRF tokens for state-changing requests, forced password changes for
  temporary local passwords, code/PKCE/nonce and browser-bound single-use state
  for Microsoft login, and route-level separation from `/v1/invoke` (see
  Identity and admin boundary).
- **Deny-by-default policy**: unknown services, unknown actions, missing grants,
  unsupported scopes, and ambiguous credential modes fail closed.
- **Provider scope resolution**: ordinary scoped actions resolve the containing
  Jira project or Confluence space, and canonical Git repository, before execution.
  Native search admits clause authority before bounded candidate retrieval and
  checks every released result against it.
- **Lookup-before-policy metadata resolution**: lookup-backed actions resolve
  ambiguous locators and opaque IDs with the caller's database-managed credential
  before policy authorization, with normalized failures (see Authorization lookup
  path).
- **Broker-owned query parsing**: Jira JQL and Confluence CQL are parsed into a
  broker AST, re-emitted canonically, scoped by policy, and result-validated.
- **Provider continuation tokens**: SDK envelopes bind the service, purpose,
  version, admitted action, host-selected execution context, credential mode,
  caller, provider configuration, and normalized resource/query settings.
  Signed families use HMAC. GitLab discovery/content-search families encrypt a
  fixed 32-byte payload with AES-256-GCM containing the numeric scan position
  and route kind. Binding-separated HKDF keys and authenticated headers keep
  positions confidential and preserve the original 15-minute deadline across
  pages. A 60-second future-deadline allowance handles clock differences without
  accepting an expired token or renewing its expiry. The complete normalized
  repository boundary and any explicit confirmed project identity are bound.
  CloudBees job-list tokens encrypt an 8192-byte padded traversal stack, including
  necessary denied ancestor components, and bind the static credential method.
  SonarQube issue-search cursors use AES-256-GCM and a `Generation` key to encrypt
  a fixed 4-byte page number. The binding includes the configured Server base
  URL, `bearer_token` credential kind, exact project key, requested branch or
  pull request selector, normalized status filters, new-code flag, creation
  bounds, and effective page size. Each page preserves the absolute 15-minute
  deadline set at first admission. Cursors open on the issuing Broker
  instance's current generation.
  GitLab, Jira and Confluence tokens also bind the credential method and, for
  OAuth, the connection and generation, so reconnection or a method change
  invalidates them while routine access refresh does not. Binding values never
  enter the token; key failures never downgrade protection. Tokens carry no
  authority: every page is authorized again under current policy and checked by
  the provider. `Generation` tokens are invalidated on every reload or restart,
  even when a stable key is configured. `StableWhenConfigured` tokens, including
  new GitLab search tokens, are invalidated on reload or restart when no stable
  key is configured. `Durable` handles require the configured stable key.
- **Credential containment**: agents never receive broker-held execution
  credentials. Deliberate GitLab token issuance/rotation returns a new token as
  explicitly sensitive output; it does not reveal the broker execution credential.
  Database-managed credentials are decrypted only inside the broker for the
  scoped provider operation.
- **Upstream request confinement**: providers construct upstream requests and
  enforce host, path, redirect, and header constraints.
- **Content and body controls**: Jira, Confluence, and GitLab rich-content mutations
  accept explicit action-specific formats through canonical `content` and
  `contentFormat`. Normalized sources are bounded and converted to ADF or a
  constrained storage-HTML subset, or literal GitLab Markdown before native attribution where supported,
  final structural validation, and a second serialized native-body size check.
  Conversion is deterministic, offline, and bounded by source bytes, parse
  depth/events/work, and incremental output; it neither truncates nor trusts raw
  Markdown HTML. Jira, Confluence and GitLab output bodies contain one selected
  representation at their declared field. ADF values are objects; Markdown,
  text and storage values are strings. Confluence storage conversion uses a
  bounded tree parser, suppresses active content, scripts, unsafe macros and
  macro parameters, and never calls a network conversion endpoint. Native
  sources and selected bodies remain subject to provider `max_body_bytes`,
  parser/aggregate budgets and final serialized-result and transport caps.
  Preferences fall back only when unsupported by the declared capability; the
  renderer uses safe fallbacks for valid unsupported ADF/storage/Markdown
  constructs and
  fails closed without truncation or native-content fallback for malformed or
  over-limit content. For Markdown and text, Confluence page views request ADF
  if enabled, otherwise storage. No additional source is fetched if that source
  is absent or malformed. Jira issue summary edits have length and newline
  limits. Jira issue view reads a body after a body-free project containment
  lookup. Returned descriptions are structurally validated and bounded without writing
  description content to audit; Jira comment property keys are limited
  to broker-owned prefixes and prove issue membership before ID-only upstream
  property calls; Confluence page create/update accepts configured `storage` or
  `atlas_doc_format`; Confluence page hierarchy writes are limited to same-space
  pages through narrow create-parent and `page.move` target/position fields,
  without raw move passthrough; upload sizes, media types, checksums, and
  download limits are enforced before or during provider calls, and the Broker
  itself stops any raw download that would pass `limits.max_download_bytes`.
  Jira and Confluence download media policies default to all types and are
  independent of their exact upload allowlists. Optional allow/deny patterns
  filter declared metadata and response types, without content inspection or
  malware scanning; authorization, membership, size and credential boundaries
  continue to apply. Every successful raw download carries
  `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
  See [attachment media policy](configuration.md#jira-and-confluence-attachment-media-policy).
- **Jira custom-field policies** apply after project authorization. Create
  and update each default to `"deny"` with a list of allowed IDs. An
  operation set to `"allow"` permits every caller with that action grant to
  set custom fields their Jira connection can set in authorized projects,
  including future fields, subject to the configured exceptions and the
  action's field validation. Review site-specific hierarchy and planning
  fields when choosing exceptions. See [Jira configuration](configuration.md#providersjira).
- **Bounded validation feedback**: broker-local malformed-body and unsupported
  body-format failures remain actionable through lookup-backed flows. Only
  after an authorized Jira, Confluence, or GitLab REST mutation may the broker
  derive a short sanitized message from a provider-specific structured
  validation shape and action allowlist. Raw upstream bodies and all lookup,
  authentication, permission, existence, scope, conflict, throttling, and
  server-error bodies remain hidden. Git smart HTTP is an unchanged, separately
  bounded protocol passthrough and does not use this REST error projection.
  Unknown response-control fields, malformed values and explicit null fail as
  `input_invalid`/400. An exact representation unsupported by the admitted action
  fails as `response_format_unsupported`/415. Malformed or
  oversized upstream/native read content, rendering-limit exhaustion, and
  rendered-result overflow use the fixed sanitized
  `upstream_protocol_failed`/502 response. Write-input overflow retains its
  caller-input semantics.
- **Completion-preserving presentation failures**: successful body-bearing native
  writes carry a provider-authored completed receipt independently of the body.
  Presentation or final-size failure preserves `mutationStatus: "applied"`,
  `retrySafe: false` and the original failure code, with a fixed message that the
  operation completed and must not be repeated. Client selected-body validation
  similarly withholds malformed received content while retaining known completion
  in a `response_content_invalid` receipt. No failure triggers automatic replay.
- **Audit and redaction.** When configured, audit submissions for allowed,
  denied and failed operations include identity, service, action, scope,
  decision, reason and sanitized provider
  metadata; caller rich content, provider-native read content, selected rich-text
  values, arbitrary property values, pagination
  tokens, converted provider-native content, mutation readback bodies, parser
  excerpts, extracted links, raw credentials, payload bytes, draft handles,
  draft body/title values, attachment filenames, and attachment hashes are
  excluded from audit, tracing, logs, errors, object identifiers, and metric
  names or labels. Safe requested/effective format names, byte counts,
  conversion state, stable outcome categories, and attribution metadata may be
  recorded; audit construction does not receive rendered strings to derive
  those values. The one deliberate exception is `auditInputs`: an action may
  opt a few top-level inputs into its audit records, such as targets, scope,
  search queries and titles supplied on create, including draft titles. Their
  supplied values are retained up to 1 KiB each, are full-text searchable, and
  are visible to every reader of the record; truncation is a storage bound, not
  redaction, and a query or title can contain confidential text. Actions never
  opt in content bodies, descriptions, comments, messages, file contents,
  credentials or pagination tokens, and an input whose schema is marked
  sensitive cannot be opted in. Management calls submit records for denials,
  failures and all successes except the plain reads listed below.
- **Delivery and gaps.** A bounded, best-effort writer isolates ordinary
  requests from audit overload and storage outages. An attacker who exhausts
  capacity can cause missing records. Refusal traffic is capped separately
  and completion and privileged work have protected capacity. A crash can
  lose pending events and evidence of loss. Monitor
  [writer health and losses](operator-guide.md#writer-health-and-recovery)
  independently of readiness. A successful response can precede a searchable
  event. Audit failures leave authentication, cookie handling, revocation,
  credential issuance and operation results unchanged. A logout store
  failure retains the cookie and returns a sanitized error. All authentication
  envelopes are `no-store`.
- **Plaintext reveals.** When auditing is configured, exactly two admin
  operations require confirmation of an attempt after authorization and
  CSRF checks, before decryption. Identity-token and private resource
  attribute reveals return 503 `audit_unavailable` without plaintext on
  failure, uncertainty or timeout. Known unavailability fails immediately.
  The entire wait is limited to one second. An attempt may become visible
  after timeout and alone proves no release. Without auditing, these reads
  still enforce authorization and CSRF.
- **Audit visibility.** PostgreSQL and SQLite history can be read
  through `/v1/admin/audit/*`, `/v1/audit/*`, the matching CLI commands, and the
  portal. Records contain principal IDs, groups, source addresses, grant
  details, and resource identifiers, and every reader sees complete records;
  tiers differ only in which records they see. Global admins and auditors see
  every stored record. Only that tier can query `audit.gap` summaries.
  Service policy managers see the full records of every principal for the
  services they manage at request time, including admin actions on those
  services (manager assignments, credential and service-limit changes), never
  records without a service scope (users' own token, credential, and login
  activity). Managed users with self-service enabled see only records whose
  principal is their own, including their agent tokens' activity. Agent-invoke
  tokens can read none. Queries are parameterized, and search text is matched
  literally, never as full-text query syntax.
- **Unaudited management reads**: a successful read-only management operation
  (a plain read of data the caller may see that returns no secret material,
  calls no upstream, and changes no state) writes no audit record and no
  replacement log event. This covers session, token, credential, and OAuth
  connection reads, status reads, principal, group, right, token, and credential
  lists and inspections, policy reads, the effective-access and grant
  validation dry runs, and audit queries; [http-api.md](http-api.md#management-audit)
  lists them. Portal page loads therefore do not fill the audit store. The
  broker classifies new operations as audited by default. Successful reveals,
  whole-policy export, credential verification, OAuth callbacks, Microsoft
  directory searches and live member reads submit records. Denied and failed
  reads submit events like other management errors. Delivery gaps can hide
  probing. Cursors carry the caller's own filters (including any search text)
  and a position, and no scope or secrets. They
  are bound to the caller, route, backend and audit database. Visibility
  is resolved again on every page. Cursors are never recorded in audit.
- **Local audit files.** SQLite and JSONL use a broker-owned private directory,
  owner-only files, symlink protection and a single-owner state lock. For
  SQLite, `agent-access-broker audit verify` checks integrity offline.
  A host administrator can alter local records.
- **PostgreSQL audit history.** Use [separate credentials](postgresql-audit.md)
  for managed access, schema ownership, audit serving and pruning. Direct
  database access bypasses the Broker's visibility rules. The serving login
  can read and insert events, but cannot update, delete or change the schema.
  The retention login can read and delete records. Protect it independently.
  Each transaction checks store identity, schema and privileges. A compromised
  writer can fabricate records, and database administrators can alter history.
  Neither verification nor event IDs provide tamper evidence.
- **GitLab review identity and mutation proof**: draft ownership is GitLab
  credential ownership. Per-user mode isolates a human's pending review;
  service mode deliberately exposes one bot-owned draft set to every granted
  broker principal sharing that credential, so policy must not present it as
  human attribution. Positioned writes require a fresh expected head, a
  complete non-null diff SHA triplet, and validated coordinates; outdated
  discussions may still receive ID-targeted replies. Review writes are never
  automatically retried. An accepted-but-unverifiable write returns HTTP 409,
  `decision = error`, `mutation_verification_failed`, safe locators only, and
  `retrySafe = false`. Bodies, summaries, patches, native line codes, and
  continuation tokens remain outside audit and telemetry; bounded position
  type/numeric-line metadata may be recorded without content.
  Command-like GitLab quick-action lines outside fenced code and suggestion
  blocks are rejected before rich-content writes so ordinary review prose
  cannot cause hidden mutations or provider body stripping; fenced examples
  remain literal content.
  Formal approval resolves the acting upstream user, gates on exact prepared
  diff state including non-null patch ID, and proves actor-specific state rather
  than trusting the edition-dependent aggregate flag. Suggestion application
  starts from scoped discussion/note proof and, for forks, authorizes the
  complete target/source repository set through one grant before using the
  global endpoint. GitLab's source-head/push checks remain authoritative.
  Accepted applies are verified by scoped reread because the immediate
  response may be stale; no commit metadata or implicit thread resolution is
  inferred.
- **GitLab project webhook egress**: project hooks let the selected GitLab user
  configure server-side outbound POSTs carrying project data. Repository grants
  authorize actions, while operator-owned `[providers.gitlab.webhooks]` TOML
  places a separate ceiling on destinations introduced by create or URL
  change. Existing out-of-policy hooks remain operable when granted; the Broker
  deliberately does not maintain hook ownership. Explicit `http://` patterns
  authorize plaintext internal delivery, and disabling HTTPS verification
  requires its separate operator switch. These string checks do not replace
  GitLab outbound-request filtering, DNS/redirect controls, or network egress
  policy. URL-variable mutation is omitted because it could change the
  effective destination without a stored-URL change.
  Hook tokens, signing tokens, custom-header values, and sensitive delivery
  headers are never returned or emitted to observability. Delivery rows omit
  GitLab's upstream URL because interpolation may expose URL-variable secrets.
  Audit records only
  hook/event IDs, fixed operation metadata, introduced-destination scheme, and
  matched allowlist-pattern index; host, port, path, query, full URL, content,
  secret presence, and receiver data are excluded. Ambiguous custom-header
  mutation failures expose only the safe hook ID, not the header key. Test and
  resend are independently granted outbound-delivery actions and are never
  automatically retried.
- **Opt-in OIDC identity diagnostics**: the permanent, module-scoped OIDC
  `debug` tracing target can record a fully validated Microsoft user's name,
  email, tenant/user Object IDs, claimed group Object IDs, matched mappings,
  and admission result for integration and operational diagnosis. It remains
  outside durable audit and never records tokens, authorization codes, flow
  secrets, state, nonce, PKCE data, cookies, sessions, or raw JWT payloads.
  Treat the resulting service logs as directory metadata and PII.
- **Visible write disclosure**: optional content attribution appends a
  broker-owned footer to configured text/body writes with the broker request ID.
  It does not spoof upstream display names or change the authenticated upstream
  actor; upstream services still show the selected credential owner.
- **Operational limits**: request body caps, upstream response caps,
  concurrency/rate limits, timeouts, health, and readiness checks bound runtime
  behavior. Service invocations (invoke, HTTP MCP action tools, and Git pack
  transfers) are rate limited per principal and service across tokens and
  transports. Principals sharing an ingress address have independent invocation
  windows. Optional TOML aggregate caps limit combined admissions by service ID;
  personal overrides cannot bypass them. Personal and shared windows are charged
  together, with eligible principals taking turns while retaining personal FIFO
  order. Optional waiting retains existing request slots, so waiting calls
  can still exhaust shared concurrency. Discovery,
  specs, and management are not rate limited; authentication abuse,
  anonymous traffic, and invalid credentials use independent source and
  principal budgets. The count is taken before policy, credential, or upstream
  work, and rate limits never bypass authorization, CSRF checks, or concurrency
  guards. Limits are process-local and bound request admission, not upstream
  call volume within one admitted request. Observed cancellation before rate
  admission removes a waiter without dispatch; unobserved connection loss may
  leave it eligible to run. Client timeouts therefore require outcome
  reconciliation before retrying mutations. Caller-filtered service detail
  exposes personal rate/queue state, configured aggregate policy and joint
  admission estimates, omitting anonymous live limits and explicit other-user
  inventory. Numeric availability can reveal remaining shared capacity and
  activity timing; pre-policy refusals have a broader visibility boundary.

## Complementary egress and content screening

Some deployments need controls beyond broker authorization, such as TLS
inspection, URL allow/deny lists, request-body screening, response redaction, or
centralized capture for traffic that is not fully represented as a typed broker
operation. Agent Access Broker can be deployed alongside an egress proxy for
those cases.

A compatible deployment can route agent or broker outbound HTTP(S) through a
proxy that provides the required egress policy and content screening. Broker
outbound proxy settings use ordinary HTTP(S) proxy transport; they do not depend
on a particular product. Identity/context attestation on inbound requests is a
separate [trusted-caller contract](trusted-callers.md), and requires an ingress
implementation that verifies those assertions. Agent Access Broker remains the
capability authorization and credential boundary and can operate independently
of those optional controls.

## Admission and in-flight authority

The Broker acquires a global concurrency lease before ordinary HTTP body
extraction, with independent health/readiness probes and MCP admission. Anonymous
control-plane body reads have a separate pool limited to one quarter of global
capacity (minimum one), source admission, small byte caps, and short receive
deadlines. Verified management identities do not share anonymous source slots.
Their bodies instead use a per-principal concurrency slot before extraction,
independent of handler execution permits. Bodiless owner pause/revoke requests
do not need body slots and remain available if a compromised token fills them. Local
password hashing runs outside PostgreSQL transactions under bounded admission,
with a reserved administrative slot during login load. The store rechecks
password and account state before issuing a session.

Invocation authorization and ordinary credentials are request snapshots.
Revoking or pausing a token, disabling an account, removing a grant, or rotating
an ordinary credential prevents newly admitted work under the old authority.
Already prepared work may still dispatch the exact operation authorized earlier.
This does not authorize new operations or unrelated services; several already
prepared operations may exist up to the concurrency limits.

Caller-controlled uploads must complete within `limits.request_body_timeout_ms`
(five minutes by default), even while making progress. This limits stale prepared
uploads without turning revocation into cancellation of existing work. Delegated
OAuth leases, private resource attributes, and imported-action availability retain
their explicit dispatch revalidation. An incident requiring all prepared work to
stop requires ingress shutdown and process termination, with audit/upstream checks
for uncertain outcomes; graceful draining allows admitted work to finish.

Management responses prohibit caching, internal store failures use fixed public
messages with detailed server-side diagnostics, and the Git gateway overrides
upstream cache directives with `private, no-store`. CLI transports reject redirects
so configured identity headers remain with the original Broker endpoint.

## Access keys for a resolving service

An [access key](design.md#usernames-and-access-keys) lets a service other
than the Broker learn from the Broker who a client is. Its security rests
on the following.

**Two credentials, two audiences.** A Broker token authenticates to the
Broker; an access key authenticates to a resolving service. The Broker
refuses an access key as a credential on every path of its own, and a Broker
token is not an access key. A trusted caller with a separate forwarding
capability may forward a Broker-tools application's key fingerprint to identify
its holder through the stored fingerprint path. Possessing the raw key alone
never authenticates a request directly to the Broker.

**What the resolving service is trusted with.** It holds a trusted-caller
credential with the resolution capability, which lets it ask whose key a
value is and nothing else: the capability admits no principal and asserts
nobody to the Broker. It necessarily sees the raw keys its clients present,
so it is trusted to protect them. The Broker tells it facts an
administrator decided (the subject, its effective key groups, the types the key
holds); what those facts permit is the resolving service's own policy. The
Broker stores a keyed hash of each key and, only for Broker-tools application
keys, an immutable SHA-256 fingerprint. It keeps both the raw value and the
fingerprint out of ordinary reads, logs, audit, errors and debug output.

**Withdrawal is by re-asking.** The Broker evaluates current state at every
resolution and pushes nothing. Revocation, a disabled owner, a paused
identity access, a changed username, a withdrawn type and a group change
are reflected by the next successful resolution. The resolving service owns
its recheck schedule, handling of unavailable lookups and termination of work
it already admitted; the Broker does not promise a connection-close deadline.
The route never refuses a lookup for a stored key on rate, so an unknown-key
rate limit cannot prevent that recheck. The pool and the caller's share still
bound concurrent lookups.

**Inactive identity is disclosed to the trusted resolving service.** A stored
inactive key returns its ID, current usable username or service-account ID
(or null), and the reason it is inactive. The owner remains informational even
when the account is disabled or the key is revoked; a renamed owner is reported
under the current name. Missing, reserved or unconfirmed names yield null.
This lets the service identify refusals in its own logs and grants no authority.
Unknown values return only `active: false`; malformed HTTP requests are refused
with 400. Once the caller's unknown-key rate is spent, unknown keys are refused
with 429 while stored keys can still be resolved. The route works from a
presented 256-bit key value and offers no key listing.

**The username follows the configured naming policy.** By default it comes
from the profile email, which can be shared by accounts. Administrators can update local accounts. For Microsoft-linked accounts, sign-in updates the email while directory integration is off, and the directory refresh updates it while integration is on. A later email change preserves the allocated name and its keys.
Only listed domains give a name. The first holder keeps it and a
later account is shown the conflict; reserved names are never given; a name
on the operator's list of IDs already in use works only after an
administrator confirms that the account is that person; every change of
value ends the keys minted before it; and an email never finds or merges
accounts. A resolving service that attributes usage or applies rules by
username relies on this administration.

**Off until allowed.** A configured type is on for nobody until an
administrator allows it to an account or a group. A person creates keys
only of types they may hold that are open to self-service, and cannot tell
a type they may not hold from one that does not exist. Removing permission
stops existing keys.

**A leaked key.** A key is a bearer credential: it works from any client
that can reach a resolving service while the key and at least one of its
types remain usable. Its lifetime is chosen from the options common to all
its types; it can have no expiry only when all of them offer `never`.
The current type configuration can still end its use from the original
mint time, without changing the key's own expiry. A key is shown once,
can be revoked by its owner or an administrator, and shows when it was
last used. The resolving service records its decisions and refusals.

**Bounded abuse.** The route has its own pool and rates and spends no
sign-in or request capacity of other routes. No caller entry holds more
than its share of the pool, so a resolving service that stalls, or a client
that floods through it, cannot stop another service's rechecks; and a
request abandoned while its body is being read is counted against the
caller's rate, so slots cannot be held for free. A request without a valid
caller credential is bounded like any unauthenticated source; unknown keys,
malformed requests and failed lookups through a resolving service share that
caller's rate. A stored key is answered however often it is asked about,
within the pool and caller share. Resolution identifies a key and decides
nothing about a request: it writes no audit records for any outcome and
never depends on audit-store availability. The resolving service logs every
decision and refusal itself. Issue, revoke, settings and username changes
remain audited.

Residual risks: the Broker cannot end a session a resolving service already
admitted, only answer its next question; a compromised resolving service
can use every key it sees; the Broker retains no resolution history beyond
a coarse last-used time, so investigation relies on the resolving service's
logs; and an account in more than 256 active groups counted for keys (local groups, plus linked groups with directory integration on) has no working key until
an administrator reduces its memberships.

## Residual risks

| Residual risk | Mitigation |
| --- | --- |
| Requests later denied by service/action policy consume a configured shared service cap. Pre-policy rate refusals can reveal that cap and contention timing to an admitted identity without a service grant. | Bound each caller's contribution with personal limits. A per-`anonymous` override requires TOML identity authority. Set `identity.mode = "required"` to reject anonymous callers before rate admission; if managed identity must allow anonymous invocation, lower the default or per-service personal limit, also affecting other callers without overrides. The `managed_store.require_registered_principal_for_invocation` check follows rate admission, so it restricts execution without preventing these charges. Rate admission never grants service authority. |
| Live detail's numeric availability reveals remaining shared capacity when the aggregate cap binds; repeated observations can reveal other callers' activity timing. | Detail requires current caller visibility and omits anonymous live state, other principal identities and explicit shared usage/queue inventories. Treat the joint estimates as operational information available to callers who can describe the service. |
| A Broker restart or aggregate window change replenishes a shared allowance; separate Broker processes enforce separate counters. | Size caps as process-local invocation protection. Ordinary reloads and count-only changes retain usage; removing/re-enabling a cap starts empty. Do not treat these counters as a persistent or distributed upstream quota. |
| Authorization is revoked while an already prepared request is uploading. | Existing request snapshots may finish; concurrency limits and a total receive deadline bound pending uploads. Stop ingress and terminate the process when incident response requires canceling prepared work. |
| Agent summarizes sensitive content it was authorized to read. | Keep broker policy narrow and pair it with agent-side output controls for sensitive workflows. |
| An agent asserts its own context header. | Broker always requires a valid named trusted caller credential for protected headers on public and Git listeners. Keep that credential private and configure the caller with only its approved contexts and forwarding capability; asserted ingress must replace client context values. |
| A stored agent token has missing/invalid `allowedExecutionContexts` or `readOnly`. | Strict parsing denies it. Migration does not repair invalid authority; issue a valid replacement through the supported API. |
| A coarse token without `serviceRestrictions` inherits an action or resource added to its owner's policy. | Current grants still limit access, but the token has no independent action or resource ceiling. Use purpose-specific tokens with explicit action lists and finite resource values where expansion containment matters. |
| A token stores a finite value whose supporting grant is later removed. | The token is not mutated and cannot authorize by itself. Requests deny under current policy; restoration makes only the still-caveated value usable again. |
| Resource owner approves an overly broad project or space. | Require broker policy review by security or agent platform owners; start with narrow pilot scopes. |
| Upstream credential is compromised from the broker host. | Protect the PostgreSQL database, backups and encryption keys, restrict host access, rotate tokens, monitor audit, and use least privilege upstream permissions. |
| An attacker shares the victim's source address (for example the same NAT, IPv6 /64, or NAT64 translator using a network-specific prefix) and exhausts `max_failed_attempts`, or a distributed attacker guesses from many sources. | The shared source is locked out for `lockout_ttl`; users at other sources are unaffected, and an admin unlock clears it early. A distributed attacker gets `max_failed_attempts` guesses per source per `lockout_ttl` for up to 256 sources plus `max_failed_attempts` shared across all further sources, bounded by `auth_requests_per_source_per_minute` and Argon2id cost. An attacker controlling more than 256 sources can lock the victim out from every source without a row of its own until the overflow lockout expires; because success clears a source's row, that usually includes the victim's normal address, and only sources with recorded failures of their own keep independent state. Require strong passwords or Microsoft login, monitor `local_login_*` audit records, and use an admin unlock to clear an overflow lockout early. |
| First-use admin password is exposed before reset. | Run initial bootstrap only in a controlled deployment window, require immediate password change, and do not expose a fresh broker to untrusted networks. |
| Admin browser account is compromised. | Use short session TTLs, protect administrator workstations, monitor management audit records, disable the compromised principal, and rotate affected credentials or tokens. |
| A service policy manager reads other principals' audit records for their services. | This is intended: managers need the full records to operate the service. Assign service management deliberately and revoke it when no longer needed; visibility follows current assignments on every page. Records without a service scope remain visible to administrators, auditors, and their owner with self-service enabled. |
| Audit records may arrive late or be lost. Successful plain management reads intentionally leave no record. | Monitor delivery lag, drops and uncertain writes. Correlate available records with external evidence. Protect administrator sessions and tokens and keep fronting proxy logs if per-read history is required. |
| A user is removed from a mapped Microsoft group after a successful login. | With directory integration on, a successful mapping refresh withdraws the membership and any dependent access key permission. A failed read keeps confirmed membership. With integration off, a finite lifetime bounds access after Microsoft reflects the removal. With `"never"`, a removed group can keep granting access indefinitely until another sign-in or administrative intervention. Local memberships remain independent. Disable the principal directly for immediate denial. |
| The Broker's store or a backup is stolen together with its credential key ring and the Entra client secret while membership renewal is enabled. | The stored Microsoft refresh tokens can then obtain ID tokens, and tokens for the app's other delegated permissions, for those people until Microsoft revokes them. Protect the store, keys and secret like other credential material, keep delegated Graph data permissions absent, rotate the client secret, and use Entra **Revoke sessions** for affected users; deleting Broker rows does not revoke tokens at Microsoft. |
| A tenant relies on Conditional Access sign-in frequency to force periodic interactive sign-in. | Renewal is a non-interactive confidential-client refresh, and Microsoft defers sign-in frequency to the next interactive sign-in. To require periodic Microsoft sign-in for group access, use a finite `external_membership_ttl`, set `membership_renewal = false` and keep directory integration off. |
| Broker logout is mistaken for Microsoft account logout. | Treat logout as revocation of the broker session only; it does not end the user's Microsoft session. Use Microsoft tenant controls for federated-session revocation. |
| Microsoft discovery, signing keys, or token exchange are unavailable. | Fail Microsoft login closed while keeping broker readiness, local login, and agent invocation available; monitor the provider-specific availability signal. |
| Prompt injection causes an allowed but inappropriate action. | Keep operations narrow, require confirmation for sensitive writes, and audit all write operations. |
| Broker implementation defect allows an overbroad operation. | Use reviewed code, deterministic tests, config validation, staged rollout, and release gates. |
| A linked provider, OAuth companion, or import adapter misuses the process's authority. | Link only modules you have reviewed and qualified; SDK contracts are not a sandbox. Run mutually untrusted modules in separate deployments. See [linked module trust](#linked-module-trust). |
| An approved import command leaks the credentials or attributes it receives, ignores the grants of a command-enforced action, or is replaced by a different binary. | Approve only reviewed commands, protect their paths like the Broker executable, run discovery again after every upgrade, and prefer Broker-enforced resource inputs. Commands have the Broker's authority and no sandbox. See [command imports](#command-imports). |
| An application or the credentials it holds are compromised. | Requests stay within the person's service grants and the application's contexts, services and read-only limits. Remove the affected sign-in to end its refresh token and minted credentials. To stop a listed application, set `connect = "none"` or remove its registration and reload. A registration set to `connect = "none"` can also block an unlisted client ID. Disable `[unlisted_applications]` to stop the whole shared application. End affected sign-ins before allowing the application to mint again, and rotate its secret if it is a confidential client. Audit records identify the application and sign-in (`grantId`). |
| A person approves an application they did not intend to. | An installed application uses PKCE and the person's approval. Public clients with no configured return list and all unlisted clients return only to a local address. A registered HTTPS return allows the party operating that address to receive the authorization code. The person or an administrator can remove the sign-in and end its tokens. |
| Users bypass the broker by giving direct upstream tokens to agents. | Establish policy and network controls so approved agent access to protected services uses brokered access unless an exception is approved. |

## Outbound server authentication

Every Broker-owned HTTPS client uses the global `network.outbound_tls` policy.
`system` trusts the process-visible native CA store, `custom` trusts only the
configured bundle, and `system_plus_custom` trusts both. Certificate-chain and
hostname verification remain enabled in all modes. These roots authenticate
provider servers, allowlisted transfer destinations, Git upstreams, HTTPS egress
proxies, and Microsoft OIDC endpoints. Adding a root authorizes it to certify any
destination accepted by those clients; URL and credential-forwarding boundaries
continue to apply independently. Trust material is captured per runtime
generation and refreshed by validated config reload.

## Related references

- Architecture and runtime behavior: [design.md](design.md)
- Managed store database and encryption model: [database.md](database.md)
- Configuration schema: [configuration.md](configuration.md)
- Provider controls: [providers.md](providers.md)
- Provider authoring and linked-module trust: [provider-sdk.md](provider-sdk.md)
- Building a distribution: [downstream-assembly.md](downstream-assembly.md)
- Operational deployment guide: [operator-guide.md](operator-guide.md)
- Managed user onboarding: [end-user-guide.md](end-user-guide.md)
- Trusted ingress contract: [trusted-callers.md](trusted-callers.md)
- Registered applications: [applications.md](applications.md)

## Deliberate downstream credential issuance

The optional [GitLab bot provisioning](gitlab-bot-provisioning.md) surface uses a
Broker-held execution credential to create a different credential for an
authorized downstream consumer. That new token is intentionally exported by
create/rotate actions; metadata reads and audits exclude it. Operator role,
scope, and lifetime caps apply in addition to repository/action authorization.
A directly used token is governed by GitLab permissions and is not restricted
by Broker action grants after issuance. Removing a Broker grant does not revoke
that token. Secret output markers describe sensitivity; they do not keep a
returned secret out of client/model transcripts.

## Service-specific MCP views

`/mcp/<service>` and `mcp serve --service <service>` restrict tool listing,
helper discovery and execution to one canonical broker service. This is a
connection boundary, not a token restriction: the credential can use other
endpoints wherever its grants permit. Current identity, context, canonical
action/resource grants, credential bindings and invocation counters still apply.
Readiness checks all active service definitions before caller filtering; hidden
name collisions cannot be bypassed by choosing another principal or transport.
HTTP session and cursor bindings include the view, and stdio selection remains
fixed across local token/configuration changes. Invalid names never receive
automatic aliases. See [MCP setup](mcp.md#service-specific-connections).

## Downstream HTTP MCP

The optional `/mcp` endpoint shares Broker identity, resource policy, credential
selection, execution limits, and audit. It accepts only Authorization Bearer
invocation identities; cookie and anonymous access are unavailable. Session IDs
route protocol state and confer no authority. Each request reauthenticates, and
sessions bind to an exact credential, execution context, and endpoint/security
configuration. Policy reloads preserve sessions while rechecking authority on
each request.
Public Host and explicit Origin validation complement native HTTPS or trusted
TLS ingress.

HTTP exposes JSON actions and passes inline inputs through the canonical action
schema, including sensitive fields. Such inputs and deliberately issued output
credentials can enter model/client history. Local stdio MCP provides filesystem
request and secret sources when needed. The SDK's raw-message tracing is disabled
by a hard log filter; Broker audit/logging does not record MCP arguments.
Cancellation and disconnected responses cannot establish that a dispatched
mutation was rolled back. Inspect the recorded outcome before retrying.

### Installed application credentials

After browser approval, an installed application exchanges a one-use
code and its PKCE verifier for an ordinary `agent_invoke` Broker token and a
rotating refresh token. The refresh token renews that sign-in at the token
endpoint. The Broker token is the credential presented to MCP, HTTP APIs or
other Broker invocation paths. A service-scoped MCP address selects the tools
shown by that connection. The registration's limits and the person's current
service grants govern all uses of its token.

Any program can present a public client ID. An unlisted program's ID is
unverified text supplied by the program. A typed ID proves no identity,
and an HTTPS client address does not prove the program controls the host.
The Broker makes no outbound request to verify or describe a client.
The safeguards are the person's approval, the code bound to its PKCE
verifier and exact return address, and the access limits. Unlisted clients
return only to a local address and share one set of limits. Operators can
give a registration its own contexts, service limits and level. They can
also permit a registered HTTPS return that delivers the code to the party
operating that address. The person or an administrator can remove one
sign-in. Reusing a retired refresh token after its retry window ends the
live sign-in and the tokens it minted. See
[application sign-in and revocation](applications.md).

An application's HTTP MCP defaults can select schemas, text copies and
content format for its Broker tokens. The lookup happens for presentation
after authentication and leaves token authority and audit identity attribution
alone. Forwarded application keys never select these defaults. See
[application presentation defaults](mcp.md#application-presentation-defaults).

## Private Workflow destination credentials

A signed Teams Workflow URL is
an encrypted private attribute of an exact managed resource. The caller authorizes
an alias through ordinary grants/groups/token restrictions and cannot supply or
read the URL. Immediately before dispatch, the broker revalidates the admitted
resource and secret versions plus enabled/context state. Broad grants cannot bypass
the requirement for a configured exact destination.

Explicit admin reveal discloses the URL only after authorization, browser CSRF
and, when auditing is configured, a confirmed audit attempt. Responses carry
`Cache-Control: no-store`. Exact nonsecret Microsoft environment origins
constrain outbound requests. Signed paths/queries, request
objects, response bodies, and arbitrary upstream errors are excluded from output
and logs. Redirects and automatic POST retries are disabled. A Workflow owner can
change its downstream channel or behavior independently: the Broker authorizes
the endpoint, not a permanent channel identity. Acceptance does not prove delivery.
See [Teams boundaries](providers-teams.md).

## Delegated upstream token custody

The [OAuth manager](oauth.md) keeps refresh tokens and access tokens in
encrypted owner-bound store records. Browser session/CSRF controls and one-use
PKCE flows govern connection management; Broker invocation tokens confer no
consent rights. Personal setup requires enabled self-service, a credential
connection with OAuth and a current direct/group `per_user` action grant on a
service that uses it, independently of
resource/context availability and invocation precedence. Consent start, claim
and install recheck that authority and the exact binding; managed grant and
membership changes are ordered within admission transactions. No credential
right bypasses these checks. Owners retain local disconnect after grant loss;
connecting never expands invocation policy.
Ambiguous consuming-token refresh outcomes require reconnect;
dialects declaring reusable refresh material use bounded, persisted recovery. Disconnect is local invalidation first. For a dialect that revokes (GitLab),
the same transaction keeps the ended family's tokens, encrypted, for bounded
remote revocation that resumes after restart; a remote failure never restores
access. A consuming refresh whose outcome was lost may have issued a successor
the Broker never learned, so such a family is reported `unconfirmed`, never
`revoked`, and needs the application revoked at the provider. Other dialects,
a changed registration and disabled OAuth leave provider consent in place.
Providers never hold the OAuth manager or refresh material: the runtime lends
each admitted invocation the caller's current access and rechecks it just
before dispatch. OAuth requests pass through the same upstream client boundary
as backends:
each registration may reach only its dialect's allowlist, routes each approved
destination through the global egress proxy unless that destination is a literal
loopback IP address, and is traced without tokens, codes or response bodies.

Gmail consent uses `gmail.modify`, whose upstream authority exceeds the Broker’s
supported action set. Broker grants expose reads, archive, Trash and restore only;
sending and permanent deletion have no action. Mail is untrusted content and never
an instruction source. See [Gmail boundaries](providers-gmail.md).

## Microsoft directory account blocks

The directory worker treats an authoritative disabled or missing Microsoft
user as a local disable, including for the last administrator. The first block
revokes browser sessions even if the account was already disabled locally.
Otherwise valid personal tokens and keys can resume when the account recovers. Only a positive
user-by-ID read lifts the directory block. Independent administrator disables remain
in force. Application-held Broker tokens, OAuth connections and the membership
renewal token ended by disablement stay ended.

## Microsoft membership renewal

With directory integration off and `browser_auth.oidc.microsoft.membership_renewal`
enabled (the default for finite lifetimes), Microsoft sign-in
also requests `offline_access`, and the Broker keeps the Microsoft refresh token
of each Microsoft login method so that requests from the person or their agents
can renew expired or expiring group evidence on demand. Directory mode skips
the scope, capture and redemption while retaining usable tokens for switch-off.
Disabling renewal deletes these credentials even in directory mode.
See the [operator guide](operator-guide.md#microsoft-membership-renewal)
for setup and outcomes.

- **What is stored.** The refresh token covers the app registration's delegated
  permissions: `openid profile email offline_access` plus any delegated
  permissions the registration holds, typically Graph `User.Read`. Such a token
  is not bound to one resource, so it can obtain tokens for any of them; keep
  delegated Graph data permissions absent. Microsoft accepts it only with the client secret
  while the registration stays a Web client with public client flows disabled.
  It is encrypted with AES-256-GCM under the credential key ring, with
  authenticated data binding the login method, its Microsoft subject, the
  configured tenant and client, the record's token version and the key; it
  joins key readiness, the used-key inventory and rewrap. Tokens never appear
  in logs, audit records, errors or API responses.
- **Compromise.** An attacker with the store (or a backup), the key ring and the
  client secret can mint ID tokens for the stored users until Microsoft revokes
  them. The client secret also lets its holder read the tenant directory under the
  application permissions granted for directory integration. Rotate the client secret, then use Entra
  **Revoke sessions** for the affected users (or remove their consent to the
  application). Deleting the Broker's records stops renewal but does not revoke
  tokens at Microsoft.
- **Validation parity.** A renewed ID token must pass every sign-in check:
  RS256 signature from the tenant's signing keys (unsigned tokens and other
  algorithms are rejected), issuer, audience and `azp`, time bounds, tenant and
  user Object ID, and `at_hash` when present. It must also repeat the original
  sign-in token's `sub`, `aud`, `azp` (present exactly when it was), and
  `auth_time` and nonce when present (OpenID Connect Core section 12.2). The
  nonce rule differs from sign-in only in allowing its absence. Renewal accepts
  nothing a sign-in would reject.
- **Fail-safe.** Every failure keeps or shrinks access: failed renewals leave
  evidence to expire on schedule, and nothing extends it. The Broker never
  contacts Microsoft while holding the store lock or a transaction, and every
  outcome write rechecks the provider generation, tenant and client, the login
  method and principal, and the stored token's version, so a sign-in, unlink,
  disable or configuration change during a renewal discards its result.
- **Removal latency.** For active people, a change Microsoft reports in a token
  reaches the Broker at their next renewal, and expired evidence never
  authorizes, so a removal applies no later than one TTL after Microsoft's view
  changes. Microsoft's own propagation, such as dynamic group processing, comes
  first and is outside that bound. A disabled Entra account fails renewal and
  loses group access when its evidence expires.
- **Conditional Access.** Renewal is a non-interactive confidential-client
  refresh. Microsoft defers sign-in frequency enforcement to the next
  interactive sign-in, so a tenant policy requiring periodic interactive sign-in
  does not force one for renewal. Revocations, account disables and
  Conditional Access blocks that Microsoft applies to refresh still end it.
- **Exceptions.** Guests who sign in with email one-time passcodes receive
  24-hour refresh tokens and must sign in daily. Revoking a B2B guest may
  require action in the guest's home tenant.
- **Discovery.** Renewal is part of identity admission, so discovery requests,
  including MCP `tools/list` and `GET /v1/me`, renew the caller's own
  membership; they still never contact upstream services or refresh OAuth
  connections. No request renews anyone but its own authenticated person.

## Imported MCP services

Imported services use the ordinary user, context, token, grant, rate-limit and
audit checks. They authorize whole actions, without broker resource scopes. A
generic search or API tool can therefore reach everything allowed by its selected
upstream credential. Use a resource-aware provider when folder, project, namespace
or query restrictions are required. Read-only classification is an administrator
reviewed assertion; upstream tool annotations are suggestions. It determines what
read-only tokens and identity paths can call, so a mislabelled write gives
them write effect; acceptance that reclassifies a granted action requires confirmation.

Only base administrators manage imports, under the operator's exact destination
allowlist. Accepted mappings and schemas are stored locally. Complete manual
refresh quarantines changed, missing or unsupported actions; partial discovery
does not publish. Service and personal credentials remain distinct, and a selected
personal credential never falls back to a shared credential. Discovery credentials
are not execution fallback credentials.

In Actions/tools mode, Swagger and OpenAPI share one accepted execution plan
and request-validation path. Basic execution and definition-fetch credentials are independent encrypted
username/token records. Local validation rejects invalid material before an
opaque credential reaches the adapter; availability checks neither contact the
upstream nor record credential use. Service-slot and personal credential writes
bind their derived input contract to the admitted import record and
configuration. A personal save can cross an unrelated catalog edit only
when the current service record still matches exactly. A concurrent draft
change cannot repurpose a new credential. Form encoding changes request representation, never grant scope or
the downstream JSON tool contract.

An uploaded Swagger/OpenAPI definition is administrator-supplied input, bounded
and compiled through the same duplicate-rejecting readers as URL discovery.
The API destination remains operator-approved; uploads neither fetch a document
URL nor resolve external references. Raw source bytes are retained separately
from catalog definitions and excluded from management responses, Debug and audit.
They remain part of database backups. Document replacement requires the admitted
runtime snapshot and current service/catalog revisions, and publishes its stored
bytes, preview and quarantine atomically. A failed or stale replacement cannot
overwrite the previous source or accepted actions.

Personal MCP OAuth uses operator-approved registrations, exact resource/audience/
target bindings, validated issuer and metadata endpoints, PKCE and the registered
Broker callback. The adapter checks a returned token-response `resource` when
supplied; it does not introspect opaque tokens or independently verify JWT
audience claims. An explicit permission profile requests scopes and requires
them in the token's known scope set, but accepts additional scopes. It is not an
upper bound on upstream authority.

An operator may choose `scope_mode = "server_default"` for MCP OAuth and omit
configured scopes. The Broker then omits `scope` from authorization, code exchange
and refresh requests and accepts unavailable scope details. The server chooses
the original default authority, which can change between consents without a
Broker configuration change. A refresh without requested scopes preserves the
original grant rather than requesting new defaults. Reviewed action/context
grants still constrain agents, but theft of the upstream token or compromise of
the Broker can expose its full upstream authority. See
[MCP permission modes](imported-oauth.md#permission-modes).

Upstream tool calls use the host transport with redirects and automatic retries
disabled. Opaque results are bounded and marked sensitive; embedded links are not
fetched. Write-capable success means upstream acceptance, with an unverified
mutation outcome. An error after dispatch does not establish that a write failed
and must not trigger automatic replay. See [imported services](imported-services.md)
for supported protocol, schema bounds and remaining limitations.

## Imported HTTP gateways

HTTP gateway imports use separate versioned plans and authorize whole operations.
Accepting a parameterized route authorizes every parameter value permitted by its
compiled profile and selected upstream credential. Body schemas do not constrain
fields: JSON, form and binary payloads pass through as bounded raw bytes. No
resource scope is inferred from a path, query, schema or operation name, and
read-only classification requires administrator review.

The operator reserves the service identity, gateway hosts and exact upstream
base independently of the administrator's source document. A document cannot
retarget the binding, supply upstream credentials or enable another host.
Anonymous upstream access is explicit and still requires Broker authentication
and action grants. Static service and personal credentials retain their separate
selection; a missing personal credential never falls back. Gateway imports offer
no active credential-verification probe or delegated OpenAPI OAuth.

Before sending, the host rechecks the admitted generation, original caller proof
against current authority, and exact personal credential material version. A
managed-database switch retires the old generation, and a publication guard closes
the asynchronous identity-read boundary. A revoked or replaced selection
fails without switching credentials or destinations. Encryption-key rewrap keeps
the material version, and a transfer already forwarding retains its snapshot.

Full source paths and retained historical paths form a bounded denial-guard
universe. An unaccepted literal such as `/items/admin` takes precedence over an
accepted `/items/{id}` template, including after that literal disappears from a
later document. The Broker cannot infer a backend literal omitted from every
source version; authors must describe shadowing routes even when they will not
accept them. Guard conflicts and capacity limits reject a candidate refresh
without evicting earlier guards. Offline startup uses retained plans and manifests.

Only the finite request/response header profile and validated declarations pass
through. The host consumes Broker identity carriers and selected credential
headers before the protocol hook, injects selected upstream authorization,
refuses redirects and retains private/no-store responses. Upstream 401 becomes
HTTP 424 `upstream_unauthorized` without its challenge or a retry; other permitted
HTTP errors retain their status and bounded body. Concrete parameter values, query
values, arbitrary headers and bodies are excluded from gateway audit facts.

Transfer failure after forwarding starts may leave upstream work applied. The
Broker records partial or uncertain delivery and never replays when processing
is possible. A completed HTTP response establishes transfer completion, not
business success. See the [setup guide](http-gateway-setup.md) for the supported
profile and [import management](imported-services.md) for publication and upgrade
rules.

## Command imports

[Command imports](command-imports.md) run operator-approved local executables,
one process per call. They are the deliberate exception to the rule that import
adapters never receive credential plaintext. The command makes its own
upstream calls, so the Broker writes to its stdin the credentials the call
uses, the decrypted private attributes of the resources it passes, any egress
proxy credentials, and the caller's identity. The Broker passes credentials and
private attributes to the trusted command only on stdin, never in arguments or
the environment, and never adds them to responses, receipts, audit or logs
itself. The command's own messages, verification stages and locators are
checked for credentials and proxy secrets only, so a command must keep any
attribute it treats as secret out of them. With `network = "inherit"`, the
proxy credentials also appear in the convenience proxy variables, where other
processes of the same user can read them.

The exception rests on the operator's approval: the command's path is named in
Broker TOML, and the Broker spawns it as its own user. A command is therefore
trusted like a [linked module](#linked-module-trust). It can read anything the
Broker process can, including the managed store, encryption keys and other
credentials. The Broker does not sandbox, checksum, pin or isolate commands,
and `network = "none"` withholds egress settings without restricting network
access. Binaries can be replaced at any time; the Broker records no versions,
and a replacement runs under the accepted definitions until an administrator
refreshes the import. Approve only commands you have reviewed, protect their
paths and binaries like the Broker executable, and run mutually untrusted
commands in separate deployments.

The Broker still authenticates every call and applies context, token
restrictions, grants, rate limits and audit; validates inputs against the
accepted schema; after the call's concurrency permit, rechecks the import,
every admitted resource's version, creation time, display name, type, selector
and attribute versions, and the credentials, and checks the import and the
action's availability again immediately before starting the process; and never
falls back from a personal to a service credential. An action that names its
resources in its inputs is denied before any process starts unless grants cover
every resource, and receives only the selected credential. For any other
action, the Broker passes the caller's top-precedence grants, each with its own
credential, and the command must filter by them: an unfiltered command reaches
whatever its credentials can, as other imports do. Command results are marked
sensitive, and failures never return command output.

Error messages, verification stages and write-receipt locators leave the
sensitive result and can reach callers, compact CLI receipts and audit, so the
Broker rejects a response that contains a supplied credential or proxy secret
in them, as a contract violation (`operation_failed`). Every supplied
credential, including the Basic `username:token` form, and the proxy password
in raw, percent-encoded, credentialed-URL and Basic `username:password` forms
are rejected anywhere in such a text. Private resource attribute values are
not checked: many, such as an issue key or a region, legitimately appear in
replies, so a command must keep any attribute it treats as a secret out of
these fields. This catches accidental echoes; it does not make an untrusted
command safe, since a command can encode or exfiltrate what it receives in
other ways. Stderr is not logged unless the operator enables
`log_stderr` for a command, which can expose secrets the command prints.

Downloads require operator opt-in through a positive per-command
`max_download_bytes` and a reviewed `download: true` declaration. The Broker
validates the bounded base64 envelope, metadata, byte count and digest before
delivery; it does not inspect file contents or prove a command's resource
filtering or semantic completeness. Command filenames and content types receive
the same supplied-credential/proxy-secret checks as messages and locators.
Commands must keep secrets and file contents out of metadata: the sensitive
marker does not redact download receipts, which deliberately expose bounded
metadata, including warnings. Binary responses marked sensitive use
`Cache-Control: no-store`.

The Broker never puts the encoded payload, file contents, metadata warnings or
local paths into audit or generated diagnostics. Local paths remain on the
machine running the CLI/stdio adapter, and command filenames cannot choose those
paths. The shared raw-response header cap bounds transport metadata for native
downloads too. Command budgets cover processes and response workers; request
permits bound retained decoded files through delivery. See
[download bounds](command-imports.md#download-bounds).
