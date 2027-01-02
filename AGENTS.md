# Agent Access Broker Agent Notes

This repository implements the Agent Access Broker service and CLI. The implemented
architecture and conceptual contract live in `docs/design.md`.

## What This Repo Is

Agent Access Broker is a Rust service and CLI for giving AI agents
scoped, audited access to service APIs without putting upstream service
credentials in the agent environment. The broker owns identity, policy,
credential selection, provider request validation, bounded transfer handling,
audit emission, and structured service observability; the CLI discovers broker
actions and exposes typed wrappers for supported services.

## Ground Rules

- Preserve deferred audit delivery for PostgreSQL, SQLite and JSONL. Submit redacted
  records immediately to the shared bounded writer. Ordinary work must never
  wait for capacity, probe the writer, withhold a result or replay an action
  for audit. Submit each existing phase independently, including completions
  whose start was dropped. Keep retry IDs stable, protect completion and
  privileged capacity, bound refusals and account for pending bytes, known
  losses and uncertain writes. Monitor delivery independently of readiness.
- Only `admin.principals.identity_token.reveal` and
  `admin.policy.resources.attribute.reveal` require a confirmed attempt when
  auditing is configured. Check authorization and CSRF first, then confirm
  before decryption within one second total. On failure or uncertainty return
  503 `audit_unavailable` without plaintext. Never interpret an attempt as
  proof of release.
- Keep local destination safety, schema checks and state locks at admission.
  Check the PostgreSQL audit schema, UUID and role within each transaction.
  Exercise stalled writers, recovery without requests, shutdown, reload and
  history visibility. Tests that inspect eventual records should wait for the
  expected event with a deadline. Never assume a response flushes the writer.

- Keep repository documentation focused on implemented behavior: current
  architecture, supported interfaces, operational runbooks, and contributor
  instructions. Capture implemented content in those references before moving
  historical proposals, research, review correspondence, or dated validation
  evidence to a plain folder outside the repository. Do not link shipped docs
  to that external material. Describe accepted fields, flags, headers, and current
  defaults directly; keep removed-interface lists and transition history in the
  changelog or external historical notes. Retain supported schema admission,
  upgrade, and rollback instructions as operational contracts.
- Describe proxy integration through the generic trusted-caller and client-address
  contracts. Keep product-specific deployment notes and cross-repository harnesses
  outside the public repository. Preserve the canonical wire headers, including
  `X-AW-Identity-Token-SHA256`; generic wording does not rename supported APIs.
- Use synthetic people, project names, and reserved example hosts in examples.
  Keep site-specific paths, server names, credentials, and build-service overrides
  in local configuration outside the repository. Preserve explicitly identified
  test-only cryptographic fixtures and required license notices.
- Do not add backward-compatibility aliases, bridge routes, or dual-shape config
  parsers unless a migration is explicitly requested.
- Keep generated HTML out of git; Markdown is canonical. The hand-authored
  `docs/system-overview.html` presentation is the one tracked exception: keep it
  consistent with the Markdown docs when the behavior it describes changes.
- Keep sample configs in sync with the config schema and tests.
- Stored credential rows, their AAD inputs, the `basic_api_token`/`bearer_token`
  and profile spellings, and persisted import JSON are durable data contracts.
  Core golden tests freeze rows written by an earlier release; never regenerate
  them to make a refactor pass.
- Keep `README.md` focused on project purpose, supported integrations, the access
  model, getting started, and documentation navigation. Update it when those
  entry points change. Put detailed behavior, configuration contracts, limits,
  edge cases, and operational procedures in the relevant `docs/` guide or action
  documentation; do not append feature-by-feature implementation notes to the
  README. Link to the detailed source instead of duplicating it.
- Service policy grants use the canonical plural `subjects` field everywhere;
  do not reintroduce singular grant `subject` config, API, CLI JSON, or store
  shapes unless an approved interface change explicitly changes the contract.
- Grants and token resource restrictions reference typed resource entries and
  resource groups. Do not restore freeform policy scope strings, Jira issue scopes, or generic HTTP services. Confluence content
  uses the registered exact/subtree containment type, not freeform page scopes. Group exclusions apply
  across selections within one grant/token boundary, including when their
  resource entry is disabled or context-ineligible; they are not global denies.
  Optional resource `browserUrl` is navigation metadata: validate it through the
  type's stable selector projection and offline normalizer against the same
  selector. Never use it for authorization, silently retarget it, or include the
  original URL/title in audit snapshots. Keep URL edits separate from target
  replacement and preserve omission/null semantics on resource PATCH.
  Token choices use `AgentTokenResourceOption`, not full resource definitions,
  so authored exclusions never disclose administrative browser URLs or titles.
  Resource types may opt out with `supportsExclusions: false`: validate every
  excluded group membership at catalog validation and publication, including
  unused groups. Never silently drop an unsupported exclusion. Imported-type
  acceptance rechecks group blockers transactionally against the candidate
  registry; retained declarations keep their accepted capability.
- Keep Jira, Confluence and GitLab `account.view` personal and resource-free.
  Resolve the selected execution credential only, mark identity fields sensitive
  and keep them out of audit records. Confluence CQL `currentUser()` requires
  personal search execution and preserves all existing content boundaries.
- Runtime specs are part of the supported interface. When changing broker
  actions, typed CLI commands, `agent-access invoke`, JSON `send`, or HTTP
  routes, keep the caller-filtered catalog, OpenAPI projection, send schema,
  docs, and agent-facing skills in sync. Typed CLI commands may be ergonomic
  wrappers, but they must still map cleanly to canonical catalog actions.
- Keep action descriptions and input schemas concise for initial MCP discovery.
  Put extended grammar, limits, and examples in action `documentation`; preserve
  its detail/catalog/OpenAPI/send projections and keep it out of `tools/list`.
  MCP describe hints use stable service/action IDs, never client-renamed names.
- Publish only `annotations.readOnlyHint` on action tools in `tools/list`.
  Use the catalog's classification on both transports and publish the same
  helper annotations on both. Hints describe effects on the Broker and the
  backing service. Stdio tools can write a local file through `outputPath`.
  Keep the hint advisory and use the existing catalog and policy for
  authorization. Keep `mcpTool` details limited to the name and schemas.
- Reserve all six discovery helpers in both aggregate and service-scoped
  registries. `broker_whoami` returns the authenticated caller block only.
  Use the admitted view for all counts, service IDs, notices and dates. Reuse
  the HTTP selection. Stdio makes one enriched identity read and verifies
  caller and service scope before structured output, text or `outputPath`.
  Keep optional `personalCredential` on compact and detailed service results
  aligned with the strict CLI validators. Never embed caller data in tool
  definitions or expose browser account inventories through MCP.
- Keep the five access skills focused on their interfaces. Put service recipes,
  typed-command mappings, paging rules and companion permissions in action
  documentation. Native providers bundle `src/action-documentation.json` and
  merge it through `src/documentation.rs`; preserve existing keys and configured
  values without collisions. New `inputExamples` use `{label, inputs}` and must
  pass the actual provider parser in the configurations that publish them.
  Keep placeholders in clearly labeled templates or upload locators, with their
  required substitutions documented, and test the prepared inputs too.
  `typedCommand` gives the actual typed CLI Usage template and its `--help`
  command; keep it aligned with CLI dispatch and help, without deriving flags
  from provider JSON field names.
- New or changed native action input schemas use plain object roots with
  `properties`, unconditional `required` fields and the existing object openness.
  State locator alternatives, paired fields and mode-dependent rules in field
  descriptions; enforce them in the provider with specific, value-free
  `input_invalid` messages. Preserve parser acceptance, audit declarations,
  sensitivity metadata and existing error outcomes. Keep useful types and
  bounds, but do not impose one variant's constraints on another variant's open
  extension fields. This is native-provider authoring guidance, not a new
  descriptor-validation restriction or a rule for imported schemas.
- A native provider's `input_invalid` denial is explained from the action's
  input schema only after the hook fails (`runtime/input_explanation.rs`);
  never validate inputs on success or add a rejection. Build messages from
  problem locations and schema constants, never supplied values or the
  validator's own messages; keep the reason, decision, result and audit
  unchanged, and never make a schema stricter than the provider's parser.
  Never explain imported or command-backed actions: their schemas come from
  outside the Broker. Keep native schemas within the diagnostic profile (no
  references, small constants and `not`/`if`/`contains` subschemas), keep the
  budget check before compiling, and before policy explain only when caller
  discovery lists the action.
- Native result schemas (`ActionResultSchemas` from a provider's
  `src/result-schemas.json` or `src/result-schemas/` bundle) describe the
  provider payload before presentation and the envelope. Update them with the
  projection in the same change, as supersets across every supported
  configuration and input, within the SDK authoring profile and 8 KiB budget.
  Strict tests (`assert_result_conforms`) and the test-support runtime check,
  which aborts the test process, require every emitted field to be declared;
  advertised objects stay open. Never change a delivered payload to satisfy a
  schema. Catalog `resultSchemas` retain these raw provider schemas. Core
  (`output_schema.rs`) composes selected `{format,value}` bodies at `bodyFields`,
  shared failure fields, envelopes, MCP `outputSchema` and OpenAPI responses.
  Preserve field and owner absence/null rules and `ownerEquals` conditions;
  nonmatching owners retain their native field schemas. Composed body schemas
  cover all four concrete format/value pairings across supported configurations;
  current `outputContentFormats` still constrains exact requests. Import adapters supply
  wrapper schemas with open upstream leaves.
- MCP output-schema advertisement is a per-connection registry dimension
  (`mcp::OutputSchemas`) beside transport mode and view. HTTP resolves
  `outputSchemas=on|off` over Broker `[mcp].output_schemas` (built-in off)
  per admitted request through the one
  strict endpoint query parser alongside content preference and text-copy
  controls (no session state; cursors bind schema selection and content preference,
  not text-copy selection). Stdio resolves `mcp serve --output-schemas on|off`
  over client `[mcp].output_schemas` (built-in off) at startup, fixed until
  restart. No server-default lookup or environment override. Off composes no schema and omits
  `outputSchema`, `mcpTool.outputSchema` and `resultSchemas` from MCP
  projections; results, the caller catalog, OpenAPI and non-MCP CLI details
  never depend on it. Both transports use `PreparedRegistry::describe_action`.
  Stdio discovery uses the Broker's `stdio-v1` catalog format even when HTTP
  MCP is disabled. Keep file handling and secret sources in the CLI. Resolve
  each tool with current authority and authorize its single invocation again.
  List pages must fit the 16 MiB response limit including the continuation.
  Readiness and publication budgets measure the schema-bearing projection. MCP
  delivery tests state their selection explicitly and never skip validation or
  borrow another selection's schema.
- Caller discovery and native MCP lists expose only authority with locally usable
  selected execution and lookup credentials. Preserve grant precedence and hide
  unknown availability too. Discovery must not contact upstream services,
  refresh OAuth connections, or record credential use/verification. Identity
  admission with directory integration off may renew the caller's own Microsoft membership (see
  `docs/design.md`). Keep management and setup previews independent so missing
  credentials cannot prevent onboarding.
- Ordinary agent service/action lists and describes exclude gateways, including
  Git, across HTTP, CLI and MCP. Keep gateway descriptors in the registry and
  preserve management, credential/OAuth setup, grants, token options, audit and
  caller-authorized resource-access inspection for a known service. Filter the
  agent projections, never the common policy or availability helpers. Gateway
  addresses come from client setup; Git protocol ref discovery is separate.
- Resource-access discovery describes effective single-target coverage separately
  per action and resource type, with explicit unscoped actions, admitted execution
  context and service availability. Scoped enforcement distinguishes Broker
  request checks, native query/result containment and grants handed to commands;
  never imply that Broker filters a command's results. Retain useful narrow
  coverage under restricted broad selectors. Keep registered
  references separate and paginate/filter only those references; repeat access
  and live-listing hints on every page. Listing hints require declared
  `listingOf` metadata and their own usable action authority, never inferred
  names or a promise of complete inventory for another action. Preserve generic
  handling for native, imported and command-backed services.
- Token-only actions (`ActionDescriptor::token_only`, native only) are checked
  with the mode each grant region's winning grant selects, beside the action's
  supported modes: refuse them only where `per_user` selects OAuth, with no
  fallback to lower grants, and before acquiring or looking up with the
  caller's OAuth access.
- Native searches declare `native_search` as `UpstreamConstrained` or
  `ResultFiltered` and receive normalized clause authority. Combine consecutive
  precedence bands starting at the highest while every grant selects the same
  credential mode. Deny if the highest band mixes modes or the selected
  credential is unusable. Stop before any lower band containing another mode, even an unusable
  one. Intersect the union with the token boundary. Reuse SDK selector
  matching and coverage proofs, preserving grant-local exclusions.
  Query-constrained exact-only providers use strict `exact_projection()` and
  treat namespaces as contract errors. Result-filtered providers discard denied
  candidates before any release. Imports always declare no native search mode;
  command enforcement is core-owned and preserves its exact-only wire format
  and per-grant credential modes.
- Universal-reach hints are opt-in, disclosure-only metadata for ordinary
  scoped native reads. Prove complete same-mode coverage from the admitted
  snapshot after precedence, ceilings and token restrictions; never widen
  source authority or make linked-resource requests from that hint. Jira uses
  it only for embedded links, parent and subtasks in `issue.view`. Withheld
  properties are absent; an eligible missing/null parent becomes null, meaning
  no parent was returned. Subtasks do not enumerate all epic children.
- Optional companion reads use a flat native action declaration and a host-issued
  same-mode proof per direct action under the admitted snapshot and every
  ordinary caller ceiling. Check all proofs for the requested inclusions
  independently. Never require grants for unrelated optional reads.
  Never evaluate policy inside a provider, recurse through companion declarations,
  fall back to lower grants, or widen the source scopes. A false proof leaves the
  primary action usable; gate only the optional body read. Jira issue comments
  require `comment.list` and `comment.view`; body-enabled lists require
  `comment.view`. Metadata listing stays independently usable. Keep comment
  pages bounded, preserve full bodies and reply parent IDs, and report exact
  continuation after any whole-comment byte-budget cut.
- Keep supplemental read permissions in the policy catalog only. Prove each
  binding independently on the admitted content location under the caller's
  ceilings and the read's selected mode. Never fetch extra lineage or treat
  an unknown subtree exclusion as absent. Preserve executable discovery,
  ordinary authorization, Git gateway rules and optional companion reads.
- Confluence reads use a visible-source traversal for readable output,
  Page Properties and missing-label candidates. Preserve native bodies.
  Without a proof for `mentions.resolve`, skip enrichment and omit the map.
  With proof, process only the verified response, at most one directory batch
  with the execution credential. Verify delegated scope on that same access.
  A directory HTTP 401 must leave the lease alone. Preserve ordinary body
  limits, mandatory access failures and the final owner check. Keep content,
  profile data and conversion hints out of audit records.
- Use Jira's dedicated worklog endpoints with confirmed numeric issue IDs.
  Keep list metadata and notes independently grantable. Validate every entry
  against the issue, including any rows withheld by the body budget. Do not
  record note text, users, times, durations or restrictions in diagnostics.
  Every Jira issue view marks time tracking sensitive, even when null. Use
  Jira totals only. Withhold malformed aggregates and audit a fixed status.
  Worklog expansion pins identity, fetches requested collections by ID and
  rechecks the issue after the final page. Keep detail in action documentation
  because the inlined issue schema has only 47 bytes left under 8,192.
  Keep writes personal. Preserve observed visibility on update, check the
  issue again before sending and retain the mutation stage through timeouts.
  Restrict worklog JQL to `worklog.search` with its own permission, project
  projection and value-free audit. Never log operands or their hashes.
- Backend invocation context comes from the host-authorized execution context,
  never a tool input. Seal resumable provider cursors with the SDK continuation
  envelope, bound to that context and current principal/resource/query settings
  and to the execution material's method (a static kind, or the delegated
  binding, never the access version); reauthorize every continuation.
- Backend actions default to `read_only = false`; explicitly opt reviewed reads
  in via `ActionDescriptor::read_only()`. Runtime/discovery/management `readOnly`
  classifies upstream effects for grant selection; it does not gate local output.
  It is also the ceiling of read-only issued agent tokens and trusted-identity
  paths, checked against the
  current catalog on every request, so reclassifying a native action changes what
  those paths can do: call out every native reclassification in `CHANGELOG.md`.
  JSON and multipart-upload responses support local output, including writes.
  Do not infer read-only status from action names or presentation support, expand
  result limits, or forward local output paths to broker invoke requests. Report
  confirmed operation success separately from local output failure; never replay
  an operation to retry saving its response. Reserve response/metadata destinations
  before provider dispatch, including downloads, and preserve unverified mutation
  outcomes in compact receipts without exposing catalog-marked secrets.
  `--output` is a destination and
  `--output-content-format` selects declared body representation within JSON; preserve dedicated raw-download actions
  and receipt metadata. Generic `invoke --output` selects JSON versus raw bytes
  from one fresh caller catalog; it must not retry after stale discovery.
  Downloads preserve explicit mutation outcomes on local/transfer failure, and
  native read headers alone never prove completed delivery.
- Actions opt top-level inputs into audit records (`auditInputs`) with
  `ActionDescriptor::audit_input(input, label)`; command imports declare an
  action-level `audit` list. Declare only what the request concerned: targets,
  scope, search queries, titles supplied on create, and controls that change
  the operation's meaning. Never declare content bodies, descriptions,
  comments, messages, file contents, credentials or pagination tokens. Keep the
  declaration out of discovery, MCP, OpenAPI and send projections, and never
  let MCP or OpenAPI upstream schemas opt inputs in.
- When making changes, audit whether `README.md`, `docs/`, `skills/`, sample
  configs, `CHANGELOG.md`, and this `AGENTS.md` need updates. Update them in
  the same change when behavior, commands, config, architecture, security
  posture, provider semantics, operational workflows, or repository layout
  changes.

## Output content contracts

CLI-generated JSON uses compact serialization plus one trailing newline on
stdout, stderr and local files, including stdio MCP `outputPath` and `send`
metadata files. Preserve string values and compute receipts from the exact
written bytes. Keep raw downloads byte-for-byte, including JSON downloads,
and retain plain-text status/diagnostic output. Do not add a formatting setting;
users can use `jq .` for an indented view.

Ordinary invocation results stay JSON. Return one selected `{format,value}` at
each declared rich-text field; retain metadata, absence/null rules and binary
contracts. Exact `outputContentFormat` is strict. Resolve a soft preference from
request/connection, service, then Markdown against the admitted descriptor;
an unsupported preference uses the declared native format without checking lower
tiers. Pin that selection through finalization. Never fall back after missing or
malformed source data, conversion failure or exhausted budgets, and never fetch
additional sources to satisfy a format.

Keep the four concrete format/value pairings, `bodyFields`, catalog/send versions,
CLI and MCP projections aligned. Validate successful selected content only at
declared fields; preference output may use a newly enabled native source after
catalog discovery. Preserve explicit provider-authored completed mutation receipts
when presentation fails. Client validation errors withhold invalid content, keep
known completion and do not replay an invocation. Provider content preferences
use `preferred_output_format`; client defaults use `preferred_output_content_format`.

MCP `includeTextCopy` defaults to true; false emits top-level `content: []`,
retaining complete `structuredContent`, `isError` and `_meta` on every tool-result
path. Keep readable messages represented in structured errors too. Construct
results without allocating an omitted copy and count actual emitted wire bytes;
preserve provider/body and resource-access caps. Never remove nested imported
`result.upstreamMcp.content` or add client-detection fallback. HTTP owns this
setting per admitted request, independently of session identity and discovery
cursors, with query over Broker `[mcp].include_text_copy`; stdio resolves
`--include-text-copy` over client `[mcp].include_text_copy` at startup and pins
it for the process. Both built-in values are true. Presentation-default reloads
preserve HTTP sessions and admitted operations; effective schema changes still
invalidate listing cursors. Keep strict composable
HTTP query parsing and trusted-username admission audits. This is transport
presentation, separate from output-content selection and tool arguments.

## Invocation admission and discovery

Keep one FIFO rate queue per principal/service across tokens and transports,
with fair service-level arbitration among eligible heads. Charge personal and
optional aggregate histories together only at admission; waiting retains
existing request permits and post-admission denials still count. Aggregate
`[limits.invocations.aggregate.<service>]` policy is TOML-owned and independent
of personal overrides and managed imported rates. Resolve `max_wait` from service,
default, then zero independently of principal requests/window overrides. Validate the
source TOML service names against the complete native/imported catalog after
managed-store loading. Catalog edits preserve TOML wait and aggregate policies.
An imported service's managed rate replaces the TOML requests/window for that
service, and a principal override takes precedence over either rate. Install
aggregate policy with the runtime epoch: count changes retain history, window changes
reset it, removing a cap discards it and enabling starts empty. Forecasts share
actual arbitration rules, reserve no capacity and never extend deadlines;
new contention can make an accepted request infeasible. Revalidate the
original identity after a wait, never remap it, and preserve absolute request
and operation deadlines. Managed catalog changes preserve compatible tickets. Observed pending
cancellation and configuration reload remove tickets without dispatch; delivery loss after admission does not cancel
owned operations. Client timeout alone cannot prove nonapplication.

Expose live limits only in the caller-filtered single-service detail response
and its existing CLI/MCP describe projections. Omit them for anonymous callers;
keep service lists, SDK capabilities, action catalogs and `/v1/me.serviceLimits`
static. Expose aggregate policy and joint eligibility, with no explicit other-user
counts or queue inventory; document that numeric availability and timing can
reveal shared usage. Admission refusals precede service policy and have a broader
disclosure boundary than caller-filtered detail. Observation must not change
limiter state or contact an upstream.
Retain independent bounded detail capacity when invocation slots are full.
Keep CLI/stdio `service.request_timeout_ms` separate from the download body's
30-second idle timeout and report uncertain invocation outcomes on timeout.

## Managed access

`docs/roles.md` defines exclusive account roles and independent self-service.
Keep `PolicyReadScope` and `PolicyWriteScope` distinct. Auditors may read admin
metadata and safe previews but never mutate, reveal secrets, verify credentials,
or run import discovery. Service policy managers are assigned directly to
accounts, never groups. Use the shared store authority resolver for admission;
keep invocation authorization independent from personal self-service gates.
Personal OAuth setup uses active direct/group `per_user` grants and an approved
binding, not credential rights. Keep authoritative consent checks on current
runtime policy and transactional membership; preserve owner cleanup after grant
loss and the separate classless static credential-right path. Every end of an
OAuth family (disconnect, replacing consent, uncertain refresh, principal
disable) fences locally first and keeps the family for remote revocation in the
same transaction when the dialect revokes; a remote failure never restores
access, and `revoked` is reported only when no unknown successor can exist. A
late successor joins its family's revocation whenever its refresh reports,
even after another process presumed it lost; each token keeps its own retry
deadline.

Administrative OAuth reads expose the target's current nonsecret account and
connection metadata to admins and auditors; only AdminWrite can disconnect.
Keep the administrator as audit actor and the principal/registration as target.
Reuse owner disconnect semantics independently of the target's self-service
setting, including preserving initial pending consent when no connection exists.
Retain owned unselected registrations and revocation cleanup for disabled users;
never report unavailable state as disconnected. Connect/reconnect remains the
owner's browser-consent operation.

For new Microsoft users, omit the principal ID. The server assigns and returns
`usr-<UUIDv4>`. With directory integration on, accept a picked object ID and
verify the person before adding or linking. Sign-in, add and link share the four
one-person read permits and the same transaction rules for identity, profile,
block and eligible mappings. A failed read saves nothing. Conflicts name the
owner of the tenant-scoped subject or pending email. With integration off,
prepare Microsoft users by email. Local and service creation require an explicit
ID. In the portal, local password setup requires **Create a local account instead**.
Keep service-account creation separate and catalog/OpenAPI/send contracts aligned.

Microsoft pending enrollment explicitly reserves a canonical token email for a
human principal in the configured tenant. Keep it separate from profile email
and established login methods; immutable subject resolution always wins, including
disabled-account/method refusals. Bind and consume enrollment in the successful
login transaction without JIT or mapped-group admission, preserving prepared
access and identity inventory. Fence administrative edits/cancellation with the
enrollment ID/revision and provider changes; include pending rows in the tenant
change guard. Paused reconciled providers permit email preparation while directory integration is off. With it on, existing reservations can be cancelled or completed at first sign-in.

With directory integration on, the startup and interval worker reads Microsoft-linked
accounts by tenant and object ID. Use enabled mappings' completed transitive member
lists as the bulk read. Resolve conflicting enabled states by ID before committing
the timer's mappings together. An unresolved enabled-state conflict preserves evidence
only in mappings that list the person. Name and email differences affect profile reads only.
Only a by-ID read can lift a block. Snapshot, provider generation, mapping sequence,
login method and method creation time fence writes. Use the administrator’s disable
transaction and preserve an independent local disable. A block can disable the
last administrator. Startup and reload accept that state and identify Management
bootstrap for recovery. Every authenticated `/v1/me` response carries `systemAttention`
from the current active administrator count. Keep the sign-in and session responses free
of that signal and preserve the required-password-change guard. The portal reads
the signal on its existing account fetches. Existing-account sign-in preserves name
and email. For JIT, pending completion, administrator add and link, roll back with
`directory_unavailable` only when every initially eligible group match is lost
during the person read. Apply any surviving matches.

With the directory switch off, Microsoft sign-in refreshes the sanitized display name and token email, keeping each
when its claim is unusable. On group overage, admit established or email-prepared
users with zero Microsoft contributions and refuse JIT. Keep a usable renewal
credential bound to this login and retry with backoff. In directory mode ignore
all token group fields, including malformed ones. Only Graph can establish
directory membership. Revoke browser sessions on the first confirmed Microsoft
block, including for users who are also disabled locally.
Malformed claims still refuse sign-in. Add missing active auto-enrollment groups once while the
principal's durable processed flag is false, then mark it true even for zero
groups. Migration marks existing principals processed; post-migration prepared,
Object-ID-linked, local and JIT accounts qualify at their first Microsoft sign-in.
Preserve membership attribution, disabled-group pause, no-backfill/no-re-add
semantics, and transaction-captured enrollment, name-change and audit facts.
Neither local login nor membership renewal performs these changes.

## Agent token issuance

Account `agentTokenIssuance` defaults to `{mode: inherit,
allowedExecutionContexts: []}`; group defaults use Disabled and an empty list.
Use only the complete object. Enabled modes require explicit nonempty configured
sets. An account override replaces group permission; otherwise resolve the most
permissive active effective managed group separately in each context, with
winning group provenance per row. TOML identity supplies no group contributions.
Principal HTTP creation is create-only and refuses duplicates with 409. Internal
upserts preserve existing pairs. Personal issuance checks every requested
context and the token Boolean inside the insertion transaction after existing
prerequisites; never trim, split or coerce a request. Administrative routes use
their admitted write authority independently. Policy changes never alter existing
tokens, invocation admission/limiter state, identity proofs or MCP owners.

Migration `034_agent_token_issuance_contexts` atomically snapshots the validated
configured registry into enabled existing policies, including inactive owners,
and never reseeds. Carry the trusted registry and identity authority through
store reads/writes, login projection and token insertion. Fence context-bearing
writes against reload. Startup/reload checks every principal reference and checks
managed group references only under managed identity, including disabled groups;
retain dormant TOML group integrity without blocking context retirement. Preserve
the staged default transition and authority-switch recovery in the operator guide.

API/CLI policy replacement is last-writer-wins. Portal editors retain edited
fields across refetch, rebase unedited fields, require explicit conflict handling,
and send only changed top-level fields with the complete issuance pair. Fresh
personal token drafts wait for current session and options refreshes; later
refreshes never silently change selected contexts or readOnly. Personal forms
intersect grants and both per-context policy projections. Administrative forms
use owner policy only for display.

Require explicit `readOnly` on every issued agent token and effective-access
request. Follow current grants remains available for read-only tokens. Reject
explicit write selections on new read-only issuance, but preview retained
selections as their current intersection. Use the shared action ceiling before
credential/provider work without filtering grants. Keep path `readOnlyAccess`
and token `brokerToken.readOnly` provenance distinct. Migration `033` backfills
false once; the current parser has no old-shape fallback. Preserve collision
refusal and revoked-row recovery described in `docs/operator-guide.md`.

Token commit and completion submission belong to the cancellation-resistant
mutation owner. Return a committed secret even when audit delivery fails.
Never retry issuance automatically.

## Managed deployments

Use PostgreSQL for live managed storage. Change `postgresql/schema` and the
checksummed ledger for schema changes. Keep `postgresql/import/sqlite` frozen
for offline source verification. Configure one audit destination. Keep SQLite
and JSONL private to each host. For shared PostgreSQL history, keep
`broker_audit`, its roles, transactions and reader and writer pools separate
from managed access. Measure the audit type, store UUID and policy in
approval and exclude endpoint and credential settings. A change to the type
or UUID requires restart and stopped approval in managed deployments.
Keep delivery independent of activation, reload publication, lease renewal,
readiness and retirement. Drain actual operations before surrendering
authority. Exercise takeover with stalled storage. Confirm that old writers
drain to their original destination and shared queries handle late commits.
Check the role and recovery procedures in `docs/postgresql-audit.md`.
Use private PostgreSQL 16 or later fixtures for managed tests. Set
`AGENT_ACCESS_TEST_PG_BIN` to the directory containing `postgres`, `initdb`
and `pg_ctl` when the tools are outside `PATH`. See `docs/testing.md`.

Keep managed calls asynchronous. Complete each transaction on ordinary
success and refusal. Preserve the ordering of the transaction guard, the
ownership check and application SQL. An uncertain commit cannot justify
a replay or publishing unconfirmed authority. Keep the current operation's
admission through spawned work and check authority before each outbound
effect. Count it through cancellation, completion and shutdown.

## Application access

`docs/applications.md` is the contract for applications
(`[applications.<id>]`, `[unlisted_applications]`, `applications_config.rs`,
`managed_store/application_access.rs`, `managed_store/application_refresh.rs`, host
`handlers/applications.rs` and `handlers/management/application_access.rs`).
The confidential client's wire contract is fixed, including authorization
code with PKCE S256, `client_secret_basic`, non-rotating refresh tokens,
revocation and introspection. The protocol additions for confidential clients
are `iss` on authorization returns and the authorization server metadata
members describing issuer support and installed-client capabilities. Installed
applications are public clients. They use PKCE S256 and identify themselves
in token and revocation forms.
With any `Authorization` header, authenticate as
a confidential client before looking at the form. Without a header, validate
the form and resolve the installed client before looking at any code or token.
Keep token status confidential-only.
Return RFC 6749 JSON errors for every refusal on the token, revocation and
introspection endpoints, including transport admission, rate and body limits
before the handlers. Use "grant" here for a sign-in under an application
access, and "service grant" for policy authority. "Connection" means an
outbound provider account.

Use one availability check on the admitted configuration for MCP sign-in.
Require enabled HTTP MCP, an `Authorization` Bearer `broker_tokens` source,
browser sign-in with a public origin, and either a listed installed
application or enabled unlisted applications.
All 401s on `/mcp` and `/mcp/{service}` then carry the
`resource_metadata` Bearer challenge. Preserve the status, body and other
headers regardless of method and MCP revision. Derive the pointer's origin
from `[mcp].public_url` and use the matching aggregate or service path.
`GET /.well-known/oauth-protected-resource/mcp` and its service form use the
same availability check and derive `resource` from `[mcp].public_url`. Build
the document from configuration for every syntactically valid service name.
Keep both routes public, outside the catalog and OpenAPI, with 300-second
caching on success. They return 404 when sign-in is unavailable. Use the
endpoint's strict query parser. Copy accepted
queries verbatim into the challenge pointer and metadata `resource`. An
invalid query returns 400 on the metadata routes and is omitted from the
challenge pointer. `authorization_servers`, authorization server `issuer`
and the `iss` parameter all use one issuer string. See
[MCP sign-in](docs/mcp.md#sign-in-from-an-mcp-client).

Serve authorization server metadata with `Cache-Control: no-store` and
`authorization_response_iss_parameter_supported: true` when any application
is registered or unlisted applications are enabled. Expose the application
management routes in the catalog, OpenAPI and send schema under the same
condition. Add `none` beside `client_secret_basic` in token and revocation
authentication methods when an installed application is listed or unlisted
applications are enabled. Publish `client_id_metadata_document_supported: true`
when a registration has a `client_id_url` or unlisted applications are enabled.
Keep introspection Basic-only, and publish
`scopes_supported: ["broker"]` only in the protected resource documents.

An application's Broker token is an ordinary `agent_invoke` `broker_tokens` row.
Ordinary admission checks the token's stored state and caveats independently
of the application, access and grant. Never add an identity path or special
admission for that token. Minting fixes its caveats using the
application's contexts and services, and sets `readOnly` when the level is
`read_only` or the access is read-only. Per-person settings only narrow.
Connecting is independent of self-service and agent-token issuance policy.
The personal routes use
`ManagementAccess::Account`, and consent requires a browser session with CSRF,
never a bearer token. Require the same browser session and CSRF protection
for personal single-sign-in removal.

Confidential application access keys are a separate kind with resolution admission of their
own. A trusted caller may forward an active Broker-tools key's fingerprint
through the fingerprint identity path; see [Usernames and access keys](#usernames-and-access-keys)
and [Trusted managed human identity](#trusted-managed-human-identity). Raw keys
never authenticate a Broker principal or caller directly.

Use one client-ID resolver at authorization, token and revocation endpoints
and for pending request and code checks. Resolve an exact registered client
address first. A registration's ID stays reserved even if the registration
requires its `client_id_url`, or `connect = "none"` blocks sign-in. When the
switch is on, otherwise unclaimed IDs with a valid client address or typed
form resolve to `~unlisted`, **Unlisted applications**, with client type
`public`. Typed IDs follow the application ID grammar, up to 64 bytes, with
no `aab_`, `aac_` or `aar_` prefix. Registration ID resolution is unchanged.
Never contact the supplied address or make an outbound request for application
sign-in. Enforce the shared limits and per-person settings across all unlisted
clients. Their requests, codes and grants bind to the exact presented client
ID. Recheck that binding on code exchange, refresh and both revocation forms.

Bind requests and codes to the client ID, application and client type. The
read, both decisions and code exchange recheck the current return rule
before issuing a code or returning the browser. Bind code consumption to
the requesting client before checking its verifier and return address.
Require exact registered returns for confidential clients. Unlisted clients
and public registrations omitting `redirect_uris` accept any valid local
HTTP return address. Public registrations with a list match a local return's
host, path and query regardless of port or match an HTTPS address exactly.
The optional exchange `redirect_uri` for installed clients matches the
request's exact URI, including its port. Append the issuer as `iss` to
every response sent to the accepted URI. Keep the 16 KiB authorization
query cap, the 4 KiB parameter cap, required confidential `state` up to
512 bytes and optional installed `state` up to 1,024 bytes. Installed
requests may name an MCP resource. Record the authorization resource
without its query for display and leave token authority to current policy
and the registration. Installed authorization, exchange and refresh accept
any scope within the parameter cap. Installed token answers include
`scope: "broker"` and a refresh token.

Approval and mint recheck that the current application allows connecting,
the access is enabled and the person is an enabled human in their transaction.
Approval issues a code and creates a disconnected placeholder on first use.
An unexchanged approval leaves an existing sign-in in place. A confidential
client's code lasts
60 seconds and redemption replaces every prior grant on its access, revoking
their credentials and cancelling other outstanding codes. A confidential refresh
checks the grant's idle deadline in the mint transaction. An installed
application's code lasts five minutes and redemption adds a grant. The
65th grant ends the least recently used grant and its Broker tokens in the
same transaction, ordered by last use, creation, then grant ID. Initialize
last use at creation and advance it after successful renewal. A grant that
rotates is lapsed once past the application's current `refresh_idle_ttl`.
It cannot refresh and still counts toward the cap and keeps the access
connected while it has a live Broker token. Delete lapsed grants with no
live Broker tokens during retention and before counting grants for an
exchange. Use the current generation's idle TTL for destructive retention.
List reads evaluate `connected` without purging grants. Include `clientType`
and the counted `grants` in personal and administrator access entries. Take
the registration's type, or infer it from the visible grants when unanimous.
Use null when neither determines the type. Include each grant's `grantId`,
creation and last-use times, `lapsed`, and its unrevoked, unexpired credential
count as `liveTokenCount`. Include `clientId` for every unlisted grant and
for a listed grant with a client address. Include `resource` when present.
Omit lapsed grants with no live Broker tokens. Lapsing leaves
outstanding codes and access settings intact.

For successful HTTP MCP admission with an application-minted Broker token,
resolve each presentation setting per request from query, issuing
application's `.mcp` table, then normal defaults. Use the application lookup
exclusively for presentation, including when a trusted caller relays the
Broker token. Missing application provenance or configuration skips that
tier. Skip the lookup for forwarded usernames, identity tokens and
application keys, and for local stdio. Keep it out of admission decisions
and audit identity.

Installed refresh tokens encode a stable handle and rotating secret. Use
a separate key label for the handle hash. The immediate refresh transaction
classifies the token before checking access, principal, registration and
capacity. An unknown handle or malformed token changes no credential. A
successful mint with the current token retires it and generates a new
secret. Honor retired records for 60 seconds and remove expired records
in the next purge during token activity. Seal the current secret on the
most recent retirement row under a key derived from the retired token with
the Broker's token hash key and a dedicated context label. A repeat of that
token inside the window mints under the usual checks and returns the same
current refresh token without extending the window. An earlier retirement
still inside the window returns `invalid_grant` and leaves the grant. Any other
token with a handle for that client's live grant returns `invalid_grant`
and ends the grant with its Broker tokens in the same transaction, even
if the access or person is disabled or the registration cannot mint.
Keep installed grants at 16 live Broker tokens each. A further mint ends
that grant's oldest live Broker token and succeeds in the same transaction.

Mint and revocation run in owners that keep the request's admission permit
through store completion and record submission. Mint also holds the
token-issuance reload fence. Submit an attempt before the store work for
an installed application's exchange or renewal. Audit delivery cannot
prevent redemption, change rotation or withhold the resulting secret.
The client can recover a committed rotation within its original retry window.
Never retry a mint automatically. Audit client identification failures and
request refusals with fixed reasons and the permitted client IDs below.
Record grant IDs
on issuance, grant eviction and refresh-token revocation. Installed issuance
includes `endedOldestBrokerToken` and `refreshRetry`. Set `refreshRetry` to
true only when a retry returned the same current refresh token. Reuse
refusals include `refresh_token_reuse`, `grantId` and `revokedTokens`. Use
the validated client address on decision and issuance records when present.

A settings change, administrator removal, disconnect or principal disable
ends the access's live Broker tokens in the same transaction;
every actual settings change advances `version` once and a no-op writes nothing.
Disconnect, administrator disable and removal also end the access's live
keys in that transaction, before any access row is removed. Refresh-token
revocation ends the grant's Broker tokens and keys in the same transaction.
A read-only setting change leaves keys intact. Disabling
a person or pausing their identity access makes their keys inactive, reversibly,
without revoking them; identity-access pause still does not affect Broker tokens.
Startup and every reload end the live tokens the current configuration would no
longer mint (removed, `none`, `read_only` against a write-capable token, or
different contexts or services). A change to `client_type` or `client_id_url`
also ends the credentials of the affected grants and records the reason
`client_changed`. Reconciliation keeps the grants and includes both Broker
tokens and keys in `revokedTokens` in its results and audit. Write a record
for each application and reason that ended credentials. When an unlisted
client ID becomes listed, end only the credentials of its grants with
`client_changed`. Disabling or omitting the unlisted table ends the shared
application's live Broker tokens as `connecting_disabled`, keeps its grants
and last-use times, and prevents minting. Apply no idle TTL to those grants
while off. Re-enabling applies the configured TTL to their retained times.
Report the shared name and public type while off with level `none`.
Key revocation
applies to a removed registration, a level of `none`, or a grant bound to a
previous client. Narrowing services, contexts or read-only limits preserves
keys. Resolution independently checks the current registration, including
after a failed reconciliation.
A reload reconciles only after its generation is published, in an
owner that keeps the mutation fence and admission permit through the store
work and audit submission. Allow no await between publication and that owner.
Rejected or abandoned candidates never revoke. Submit each committed outcome.
Report, log and submit a record for reconciliation failure, preserve the
published reload and retry at the next reload or startup. Startup must not
serve when its reconciliation fails. The mint, revocation and reconciliation
owners take an `OwnerDrain` lease before they can outlive their caller, and
shutdown drains those leases before the audit writers close. The consent
decision carries the required `principalId` the page displayed and is refused
with `version_conflict` under another account's session. Portal documents are
served with `Referrer-Policy: no-referrer`; the portal's writes must keep
sending `Origin`, which the sign-in routes check. Token, revocation
and introspection requests are authentication-budget requests at pre-body
admission whatever other Broker credential they carry. An installed
application revokes a refresh grant by its handle, including a retained
lapsed grant, or one Broker token by its own grant link. Require the same
application and exact client binding as the grant. After valid identification
and form checks, answer 200 even if no token matches. Installed revocation
and reuse preserve other grants,
outstanding codes and administrator settings, even for the last grant.
A person's disconnect, management removal of the last counted grant, or a
confidential client's revocation of its last grant cancels outstanding codes
and preserves administrator restrictions.
It deletes an enabled, read/write row and keeps a restricted row,
disconnected, for the next approval to reuse. Only an administrator's
delete removes a restricted row, the person's own list shows connected rows
only, and connecting or disconnecting never moves `version`.
Single-sign-in removal accepts only a listed grant and changes only that
grant while another counted grant remains. Require ownership of the access
and the grant within it.
Keep whole-access removal transactional across all stored grants, including
lapsed grants. Use `check_ids` before any identifier enters audit or an error.
Both grant removal routes take no `expectedVersion`. Personal grant removal
requires the person's own browser session with CSRF. Administrator grant
removal requires administrator write access. Run both under the management
mutation owner with audit preflight and completion using `applications.grants.remove`
and `admin.principals.application_access.grants.delete`. Personal preflight
and refusal targets name the validated access and grant IDs. Administrative
targets also name the checked path principal. On completion use the
store-resolved principal and application ID, the access and grant IDs, the
number of ended credentials and the connection and removal outcomes. Both
completions include the removed grant's `clientId` when present, including
every unlisted grant. Keep the runtime catalog, OpenAPI, send and
`application-access grants delete` in step with these routes.

Keep application-minted tokens and keys out of individual key/token lists and
key-ID routes, including key revocation. A confidential client has a live cap
of 256 per access for each credential kind. `liveTokenCount` is the display count of unrevoked, unexpired Broker
tokens and application keys. Keep the two minting caps independent of that sum.
Key cap count and insertion share one immediate transaction and never evict;
a full key cap is
429 `token_limit`, while the Broker-token cap remains 503
`temporarily_unavailable`. Application keys do not consume the account's
100-key allowance or make its Keys page visible or troubled; username live and
ended counts still include them. Purge both kinds seven days after they end,
and retain a disconnected access row while either kind has live tokens,
while a code awaits exchange or while an administrator's restriction applies.
Both tables store `application_access_id` without a foreign key. The key's
access link is immutable. Both tables also carry an indexed,
immutable `application_grant_id` without a foreign key. Credentials retain
the links through retention.

A confidential refresh without `resource` mints a Broker token. The fixed resources
`urn:agent-access-broker:access-key` and
`urn:agent-access-broker:access-key:broker-tools` mint keys. Confidential code exchanges
refuse `resource` with `invalid_request`, and any other resource is
`invalid_target`. Advertise both URIs in metadata. Authenticate the client and
validate the form first, then the target, refresh grant, nonempty registration
types, account standing, eligibility and key cap, in that order. Disabled
people fail grant validation; key standing and eligibility use `access_denied`.
Validate configuration at startup and candidate reload. The confidential
`access_key_types` has zero to sixteen distinct configured IDs. Omit it
and `client_secret_ref` for public clients. `client_id_url` is public-only
and distinct across registrations. Require a canonical HTTPS address with
a DNS host without a trailing dot and a non-root path, off the portal and
MCP origins. A public registration with an address accepts that client ID alone. Reject
application IDs starting with `aab_`. A rejected reload retains the
previous registration. Validate every supplied unlisted setting at startup
and candidate reload. Require `connect`, contexts and the application
prerequisites only when enabled. `connect = "none"` is invalid for the
unlisted table. Treat absent and disabled tables identically at runtime.
Keep prior migration checksums and golden rows unchanged. Key mint ignores `self_service`, stores the application
ID as its name and no type links, and fixes expiry at the minimum of the
registration TTL and eligible types' finite maxima. Lifetime options are not
selected by application issuance. Resolution reads the current eligible types
and their validity through the shared key evaluator. A missing or disabled
access or a missing grant for that key yields `revoked`. An absent or
non-connecting registration yields `no_access_key_type`. Only Broker-tools
mint stores the SHA-256 fingerprint of the whole raw key in canonical `sha256:` form.
The nullable unique fingerprint is immutable, permitted only on application
keys and never serialized, audited, logged or included in `Debug`.

`POST /v1/applications/introspect` is read-only, uses confidential client Basic
authentication and the token/revocation form and budget rules, and is advertised
in metadata. Return only `{active:false}` or `{active:true,exp,token_use}`, where
`token_use` is `access_key` or `broker`, within 1 KiB and with no-store headers.
An application can inspect its own tokens across people; unknown, other-client
and refresh tokens are inactive. Key status shares resolution's complete active
test. Broker status checks stored revocation, expiry and pause, enabled
access, the token's own grant and current registration terms. Never update
usage or renew membership. Ordinary status answers are unaudited.
Client-authentication and form refusals retain the revocation endpoint's audit
behavior.

Codes, refresh tokens and client secrets stay outside the `aab_` namespace and
are never accepted as caller credentials. Store keyed hashes of codes and
refresh tokens and the hash of a request ID. Only the current rotating token's
secret half may be stored in the encrypted retry state described above. Keep codes, tokens,
request IDs, refresh-token
handles, verifiers, `state` and client secrets out of logs, audit, errors
and `Debug`. An unknown client or unmatched return address gets an error
page, never a redirect. For `applications.authorize.refused` with reason
`client_unknown`, allow only a valid client address in `clientId` and on
the error page, as escaped plain text. Keep unknown typed IDs out of audit
and the page. Include the validated exact `clientId` on approval, denial,
issuance, refusal and revocation for the shared application. Audit each
known application by its ID. Never name a specific client
product in code, tests or docs.

The portal's approval page (`/ui/authorize/<request>`) stays a focused page in
the sign-in frame, without portal navigation or the command palette, and
works without self-service. For confidential clients it shows the current
access key type IDs and display names and explains that an administrator can
change them. The installed application's consent read includes `clientType`,
`returnTo` (kind and host) and `clientId` for a listed client address or an
unlisted client's exact ID. The shared application's consent read uses
`applicationId: "~unlisted"` and `applicationName: "Unlisted applications"`.
Allow typed IDs in both published `clientId` schemas. Identify the shared
application in the portal by `applicationId`. Its approval page asks
**Connect a program that is not listed?**, has the generic **Approve** and
**Cancel** actions, and returns to the program. Explain that the administrator
has not listed it. Render the exact ID as plain text under **Client ID (not
verified)** and explain that the program supplied it and the Broker cannot
check it. Treat the shared application name as a list label and avoid
inferring a program name or publisher from the ID or its host.
Show the return host and label a local return as to a program on this
computer. Show a listed client's registered address when present. Include
the fixed sentence about trusting the program and keeping the return address
private when approval is available. Approval is independent of username
standing and key type eligibility, which key mint and resolution check.
The page shows the account the request was read for (the `principal` of the
read's envelope) and sends that account as the
decision's `principalId`, once per explicit click and only while the
browser's session is still that account. It never replays a decision after a
`version_conflict`, CSRF or session failure: it shows the account that is
signed in now and asks again. It opens the decision's `redirectTo` only as
a top-level navigation, and keeps the request ID and that address out of
rendered text, logs and error messages. Show retained access on **Account**,
including for people without self-service. Use the runtime catalog's
`account_management` routes to show the empty list when applications are
listed or unlisted applications alone are enabled. An administrator's rows
are in the principal's **Access paths**. Both views show installed sign-ins
with timestamps, MCP addresses and lapse state. For the shared application,
label the exact IDs **Client ID (not verified)** and retain the name
**Unlisted applications** while its sign-ins are shown with connecting off.
Confirm a sign-in's removal and preserve access-wide controls for confidential
clients. `docs/testing.md` lists the portal's unit, real-Broker and mocked coverage.

## Usernames and access keys

Access keys (`aab_ak_` plus 43 characters of `[A-Za-z0-9_-]`,
`managed_store/access_keys.rs`, `postgresql/schema/business.sql`) are presented to a
resolving service and never authenticate a Broker caller directly. They live in
`access_keys`, apart from `broker_tokens`: never store one as a `broker_tokens`
row or add a token class for it. Caller-credential checks never look in that
table. The one Broker identity lookup permitted there is the trusted fingerprint
path's exact match on the stored `broker_tools_fingerprint`, after no identity
token matches. Application endpoints mint, revoke and inspect their own keys
through the authenticated client contract above. The resolution route
is `POST /v1/access-keys/resolve`
(`handlers/access_keys.rs`), for a trusted caller with `allow_access_key_resolution`,
which is part of the caller contract digest. That route authenticates the
caller credential before reading any body, by
`authenticate_access_key_resolution_caller`, never through `admit_ingress`, and
refuses with 400 every header under which the configuration accepts or
asserts an identity (`access_key_resolution_forbidden_header`: each
configured identity source's header, `Authorization`, `Cookie`, a
fingerprint, a username and a context; extend it with any new carrier); it admits no principal and is skipped by `verify_caller_ingress` and
public body admission, for `POST` only: any other method on the path is
refused first with the one bare 405 of `method_not_allowed`, before
anything is checked, taken or recorded. Its capacity is its own
(`access_key_resolution_ingress`, `limits.max_concurrent_access_key_resolutions`,
`limits.max_concurrent_access_key_resolutions_per_caller`,
`limits.access_key_resolutions_per_caller_per_minute`), for every request to it:
never take shared, anonymous-body, per-source or per-principal capacity,
spend an authentication budget, or wait for a membership renewal, for a
resolution or for a refusal. Take the pool slot right after the credential
check and before anything is awaited: it bounds every request, and it alone
bounds a lookup for a stored key. Take it within the payer's share
(`Resolution::slot`: a caller entry, or the peer address of a request with
no configured caller's credential, holds at most the per-caller limit of
the pool, and validation keeps that below the pool where two callers
resolve), and keep both for as long as the request or its lookup runs. Never let a rate refuse a stored key,
whatever its state: a resolving service's rechecks must not fail on rate.
The per-caller rate counts only what cannot be tied to a stored key (a
well-formed key no store holds, a malformed request, a lookup that failed),
through the one `Charge` the handler holds: charge before every
refusal, for an unknown key or a failed lookup inside the lookup's own
blocking task, and for a request dropped while its body is being read
through the guard armed around that read (`ChargeIfAbandoned`), so that
the count survives a cancelled request and no slot is held for free. A request
beyond its rate answers 429, and so does one the pool turns away
(`access_key_resolution_limit_response`). A caller that lacks only the
capability is counted as its caller entry, and a request with no configured
caller's credential against its peer address, both in the route's own
windows at `limits.auth_requests_per_source_per_minute`, never through
`admission_failure_response`. The store lookup runs in a blocking task that
outlives a cancelled request, so it holds a clone of the permit until it
returns. An unknown key costs one indexed read and no write. Keep the 4 KiB body bound and its deadline, accept only an object
with exactly one member, `key` or `identityTokenFingerprint` (the hand-written
map-only `Deserialize`; a derived one accepts an array), and keep the route out of the runtime catalog,
OpenAPI and generic send schema. Unknown keys answer exactly `{"active":false}`;
the core resolver uses the same bare form for malformed values, while the HTTP
handler rejects malformed key strings with 400. A stored inactive key answers
exactly `{active:false, keyId, owner, reason}`. `owner` is `{kind,id}` for its
owner's current usable username (`user`) or service-account ID (`service_account`),
or null when no usable name exists. Never substitute the internal principal ID
for a person's username, or the key's old name for the current one. Keep owner
metadata independent of revocation, expiry, account status and identity-access
status; preserve the existing reason precedence. Reasons are the existing
`AccessKeyInactiveReason` values except `Malformed` and `Unknown`. Resolution
identifies a key and decides
nothing about a request. No outcome on this route writes an audit record:
active and inactive answers, caller or input refusals, limit refusals and
lookup failures are all unaudited. Never make resolution depend on the audit
store. The resolving service logs every decision and refusal itself; keep
ordinary operational logging and the coarse last-used update. State-changing
operations such as issue, revoke, settings and username changes retain their
audits. An answer over 64 KiB is 503 `broker_access_key_answer_too_large` with no part of it. The largest answer
the limits admit (`largest_access_key_resolution_answer_bytes`, over the
answers that can be emitted) fits, so configuration is never refused for
answer size; its test pins that against an independently written answer,
so recheck it when an answer member or limit changes or another origin is
resolved. A type item is exactly `{name, validUntil}`: access key types
name no execution contexts, the resolving service alone decides where a
type works, and agent tokens' execution contexts are a separate feature.
This repository owns the official resolution conformance examples in
`tests/fixtures/access-key-resolution/`. Keep the route's answers consistent
with them and update the examples in the same commit as any code that changes
the contract. A resolving service copies the examples from this repository
and records the source commit. Store only the keyed hash, plus the `sha256:`
fingerprint for a Broker-tools application key. Keep both the raw token and
the fingerprint out of logs, audit, errors and `Debug`. Identity and expiry
are immutable and revocation is final. Each `[access_key_types.<id>]` has
required `lifetime_options` (one to 16 distinct effective durations using
`s`, `m`, `h` or `d`, positive and at most `3650d`, or `"never"`) and a
required `default_lifetime` matching an option. Preserve configured strings
and order in `lifetimeOptions` and `defaultLifetime`. Portal and administrator mints require a
`lifetime` string offered by every chosen type; duration equality is by
effective length and `"never"` matches literally. Reject invalid lifetime
syntax, zero and durations over `3650d` as malformed input at the same stage
as other malformed body members, with `input_invalid` and a value-free
message. After request validation, check account standing, then types, then
whether the well-formed lifetime is offered. Only that last refusal is
`lifetime_not_offered`, with the first type that does not offer it in request
order. Apply no server default.

Store expiry as mint time plus the duration, or NULL for `"never"`, with
`CHECK (expires_at IS NULL OR expires_at > created_at)` and a NULL-safe
`IS NOT` immutability trigger in migration `040`. The store keeps access
key type names only: a type's current maximum is unlimited when `"never"` is
listed, otherwise the longest option. Read that maximum from current
`[access_key_types]` (`access_key_config.rs`) and who may hold each type from
the current account and group settings at every evaluation. Return a type
only when the subject's access allows it and either its maximum is
unlimited or the key is younger than it. Never extend a key's own expiry.
Always emit `expiresAt`, a timestamp or null. A type's `validUntil` is the earlier of
that expiry and mint time plus its current maximum; null is allowed only
when both are unlimited. The portal offers the common options in the first
chosen type's order. Preserve a manual lifetime choice while every selected
type still offers it; otherwise preselect the shortest chosen-type default
common to all, or the shortest common option when no default is common.
Treat `"never"` as unlimited when choosing the shortest, preserving the
configured display order. If there is no common option, disable issuing. Use server choices only. Never return fewer
groups than the subject holds. Resolution serializes the active,
unmatched-inactive and stored-inactive forms in `managed_store/access_keys.rs`.
It is
read-only apart from the last-used write, at most once per token per five
minutes, whose failure never fails it. Never issue a key that could not work: portal and administrator mints first require an account
whose keys resolve (`account_standing`, the account-level states
`evaluate` answers inactive for, in its order: disabled, identity access
paused or missing, no usable username, more than 256 active groups counted for keys (including linked groups while directory integration is on)) and
refuse with the same code that `problem`, `accessKeyProblem` and a key's
`status` report, before any type is judged, so that the refusal says
nothing about a type; extend `AccountProblem` when resolution gains an
account-level state, and never revoke or change an issued key for one.
Never trim a portal or administrator mint request: one
unknown, not allowed or non-self-service access key type refuses it. Application
mints name no types and use the eligible subset of their registration's types. A
person's own request is answered `access_key_type_not_eligible` alike for a
type they may not hold and for one that is not configured, and
`access_key_type_not_self_service` only for a type their options list, so
that a guessed ID tells them nothing. A person's
mint requires a browser session of their own that is signed in now, by
every condition the session resolver and the portal apply
(`live_browser_session`: keep it in step with `resolve_browser_session`),
and a usable username; an
administrator's is for a person or a service account, belongs to that
account, and applies every check of a person's mint except the session and
`self_service`. Portal and administrator mints cap each account at 100 unrevoked, unexpired
keys of those two origins, checked
inside the mint transaction after type and lifetime checks. List queries bound
SQL selection before evaluation (default 50, maximum 200 plus one continuation
row), with keyset order `created_at DESC, key_id`; cursors bind route, caller and
filters, and personal cursors must retain their caller as owner. Portal list
search, filters, sorting and counts apply to the current page.

A person's paused identity access
pauses their access keys, reversibly, and a missing gate fails closed. The
`aab_ak_` prefix, well formed or not, is reserved at every other credential
boundary: static principal tokens, trusted caller credentials on both
transports, imported identity tokens (and stored ones at readiness) and
Broker token lookup.

The access key type settings (`managed_store/access_key_types.rs`, the
`principal_access_key_types` and `group_access_key_types` tables of
migration `040`) decide who may hold each type, one type at a time:
the account's `deny` refuses, its `allow` permits, and otherwise at least
one active managed group the account belongs to by current local membership or, with directory integration on and applied,
Microsoft membership must allow it. Exclude disabled groups,
never let a group deny, and never let `[access_key_types]` say who may hold a
type: `self_service` gates only a person's own creation, never an
administrator's issuance. Use only the complete objects
(`{allow, deny}` for an account, `{allow}` for a group), keep the lists
disjoint, and keep new accounts and groups empty so that a configured
access key type is on for nobody until an administrator allows it. Check the
access in the mint transaction and at every evaluation, for people and
service accounts alike, so that withdrawing a type stops existing tokens.
It reuses the agent-token issuance machinery: the settings ride the
principal access PATCH and group create and update inside their existing
transactions and owners, writes carry the generation's `AccessKeyTypes` and
run under the reload fence, replacement is last-writer-wins, every change is
audited with the setting before and after, and startup and reload refuse a
configuration that does not define an access key type a saved setting names
(`access_key_types_still_referenced`; every account and every
group, disabled ones included), as a configuration error that names the
type, how many account and group settings still name it and how many
unexpired keys carry it: keep that refusal, as agent-token issuance
contexts are refused, and never report it as a store or schema failure.
Keys never block a type's removal. Access key types, access keys, usernames
and the resolution capability require managed identity authority:
configuration validation refuses `[access_key_types]`, `[usernames]` entries
and `allow_access_key_resolution` under TOML identity authority with a message
that says why, so add no resolve-time or store branch for TOML authority. It differs where the
per-type shape requires: an account overrides one type and inherits the
rest, the resolved policy reports each type's source (`account`, `groups`
or `none`) with the allowing groups, and the setting is enforced on existing
tokens. The settings are not on `PrincipalRecord` or `GroupRecord`: the
generic record reads run on schemas that predate migration `040`, so read
them only through the entry points that take or report the setting, and
merge them into responses in the handlers.

Read every object this feature takes from outside from a map only. The
`Deserialize` serde derives for a struct also reads a sequence as the fields
in order, so `[["inference"],[]]` would be an account's setting and an array
could stand for a whole body. Use `agent_access_core::object_only` for a
body's root or a private wire struct, and `deserialize_object_only!` with
`#[serde(remote = "Self")]` for a struct that is a member of other input
(`object_only.rs`); the resolution request, both access settings, the
principal access and group bodies that carry them, the principal create and
profile PATCH bodies (whose email can fill an unassigned username), the
agent-token issuance settings beside them, every body of the
account-username and access-key routes, and the `[access_key_types.<id>]`,
`[usernames]`, trusted-caller and limits tables are read this way. Every
other management or sign-in body is read as `Json<ObjectOnly<T>>` or through
`ObjectOnly`, and so is the root of every document the Broker stores and
reads back. The role and
the agent-token issuance mode in those bodies, and the trusted-caller transport and context
mode, are read from strings only. Give
every new body or stored document the same treatment and a test that sends
the positional form, at the root and for each nested object, and derive
`Deserialize` only for types that are read.

The management routes (`handlers/management/account_usernames.rs` and
`handlers/management/access_keys.rs` in the host, their catalog specs and
result schemas in core `api/access_keys.rs`, CLI `access_key_commands.rs`) are the
management surface for names and non-application keys. A person's own access key routes take a
signed-in browser session, for reads too, with CSRF on writes, and use
`ManagementAccess::Account`: never accept a bearer token on them and never
gate them by the account's self-service flag, by agent-token issuance or by
a service grant. What a person may create follows their access key type
settings, the type's `self_service` and a usable username; the options route
lists the types the person may hold with `selfService`, never the groups or
the reason; its `hasSelfServiceType`, `hasKeys` and `problem` say
whether there is anything to show the person, `problem` being the status
every key of theirs lists for a cause only an administrator removes: null
for a person who can create no key and owns none, and null when `refusal`
names a disabled account or identity access that is paused or missing,
which a resolution finds first. `refusal` is what a mint of the person's
own would answer whatever it asked for, so it carries every code `problem`
can.
The portal derives nothing the server states: a listed key carries
`accessKeyTypeStates` (from the one per-type decision `carried_types` makes
for resolution too) and `access`, a username carries `fromEmail` and
`liveKeys`, every request that can change or release a name answers
with the one `accountUsernameChange` shape, and principal detail carries
`accessKeyProblem`, the account-level status every key of the account
lists. An administrator issues for a
person or a service account under administrator authority, with the
administrator as audit actor and the account as owner, and lists and
revokes non-application keys. Auditors read. A mint and its success submission
belong to one owner under the reload fence (`committed_issuance`). Return the
committed secret independently of delivery and never retry a mint. Every
other change runs through `committed_identity_mutation` with a preflight and
a success record whose target was read in the transaction. Reads are
unaudited. Both owners take an `OwnerDrain` lease before they are spawned
and keep it through store completion and record submission. Apply the same
rule to owners of principal and group writes that carry a derived username
or access key type setting (`committed_principal_mutation`,
`committed_group_mutation`). Drain the owners before closing writers. A
confirmation names the name it acts on.
Typed refusals are store errors (`AccountUsernameRefused`, `AccessKeyRefused`)
mapped to the SDK's `broker_account_username_*` and `broker_access_key_*` codes
with the cause in `details.refusal`: keep one code per family. A listed
token reports why it does not resolve (`status`); the resolution route returns
that reason with the stored key's ID and current owner. Validate a revoke path
as a key ID before constructing any audit target or preflight: `ak_` plus
1 to 60 characters of `[A-Za-z0-9_-]`, with no `aab_` prefix in the remainder.
Invalid IDs answer the existing 404 without the supplied target. Every
management route checks the principal, group and token IDs it takes with
`check_ids` (`handlers/management/common.rs`) before it builds a target, and
the access-key list checks its `principal` parameter and cursor with the same
`is_identifier`: an ID in the Broker secret namespace `aab_` is read only when
it names an existing principal or group (a managed row, or a configured group
under TOML identity authority), and is otherwise refused without being
recorded. A failed lookup refuses; never look up an ID outside the namespace.
Principal and group creation refuse the namespace outright, and so do
access-key issue names and usernames (manual, derived, confirmed or
service-account IDs). Keep username refusal `name_invalid` value-free and
never echo unknown list-query parameter names. Keep the personal
routes behind `RouteFeature::AccessKeys` and marked `browser_session_only`, so the
catalog offers them only while an access key type is configured and only to
a browser session, the one credential they accept, and keep the catalog,
OpenAPI, docs and CLI in step.

Usernames (`managed_store/account_usernames.rs`): one primary key holds people's
names and service-account principal IDs. Keep the triggers that maintain
service-account rows and refuse a collision on every path. The first holder
keeps a name: never move or displace one, and show a later account that
would derive it as a conflict. A person's name is decided in one of two
modes on the account (`principals.account_username_mode`): `from_email`, the
default, can fill an unassigned name from the profile email. `manual`
keeps the administrator's choice, including an explicit absence. Use
`fill_missing` for creation, profile updates, directory reads, sign-ins,
links, mode changes and startup or reload. Keep the existing allocation
through each automatic operation, even when the current email would yield
a different name. Only an explicit administrator assignment or release
may replace it. Audit the change and warn about keys bound to the old
allocation. Never use an email to find or
merge accounts. Why a person holds no name is evaluated when the account is
read, not stored. Evaluate reserved names and unconfirmed listed names
against the current `[usernames]` at every use; both lists also bar a
service account's ID, at creation, at a kind change and at every use, and a
service account is never confirmed. Confirmation is per account and names
the name it confirms. Read an enumerated member of a request, such as the
mode, from a JSON string: a derived enum also reads an object keyed by the
variant.

The fill of missing names (`fill_missing_after_publication` in the host's
`handlers/management/account_usernames.rs`) runs after startup and after a reload
has published, in an owner of its own that holds an `OwnerDrain` lease. Keep
it bounded: each batch is one store transaction under the reload fence
(`token_store_call_from_snapshot`) that examines at most
`ACCOUNT_USERNAME_FILL_BATCH_SIZE` accounts, counting every account examined and
not only those it names, and the fence and the store are free between
batches. It only fills in missing names. A newer configuration generation
stops it, because that reload starts its own; a snapshot published for the
same generation, as a change to an imported service publishes, starts none,
so the fill resumes under the snapshot in force from the batch the fence
refused. A batch that names somebody is audited as `account_usernames.assigned`,
and a failure is logged and audited and never stops startup, the reload or
serving. There is no administrator command that names accounts in bulk and
no bulk confirmation; do not add one.

A successful sign-in's store completion and audit submission belong to one
owner task that keeps the request's permits and an `OwnerDrain` lease, and
the local sign-in's completing transaction runs under the reload fence
(`token_store_call_from_snapshot`) with password hashing before it, so a
derivation never applies a retired generation's settings. The principal
PATCH that can assign a missing name runs in `committed_identity_mutation` for the same
reason.

## Local identity-token operation and resolution

`[local_socket]` is a Linux peer-credential listener for explicitly enabled local
operations. Keep the effective `path`, `operations` and `refused_os_accounts`
restart-only; `serve --local-socket` overrides the path for the process, including
reloads, so a changed overridden TOML path does not change the effective listener. Only `identity_token`
is supported. A path requires enabled operations, managed identity authority,
managed storage and credential encryption, not Broker tokens. Usernames require
managed authority and storage only; access key types and key resolution still
need Broker tokens for keyed hashing. Test those prerequisites independently.

`POST /v1/local/identity-token` is local-only, bodyless and absent from catalog,
OpenAPI and send. Extract Linux kernel peer credentials on each Unix connection;
run blocking name lookups off async workers under bounded concurrency. Refuse
UID 0, the Broker’s own UID, configured names, failed lookup and failed UID/name
round trips. Match the stored username by exact bytes, human users only. Apply
the shared access-key account-standing checks before retrieving the encrypted
token; ignore its Enabled/Broker tools and Read-only settings. Cap connections
at four per kernel UID and complete requests at ten per UID per minute, beside
the global 32-connection and four-account-lookup caps. Keep UID bookkeeping
bounded. Close excess connections immediately; answer excess complete requests
with 429 and one log per UID window, without per-request audit. A full global
connection pool returns a best-effort 503; a full UID table closes the connection
without a response. Warn at most once per condition per minute using fixed-size
state and no peer, account, request or secret fields. Per-UID budgets do not
isolate an actor with multiple host UIDs, including delegated subordinate-UID
ranges. Incomplete, disconnected or timed-out heads are not operations and
produce no audit record.
Submit each admitted complete operation, including root and own-UID
refusals, with UID, account name, person and outcome when known. Never
include token material. Without a configured audit destination, return
503 `unavailable` and withhold the token. With a destination configured,
release authorized tokens even during a delivery outage and surface any
losses. Retry connection-level accept errors immediately, log other accept
errors and retry with a bounded, shutdown-aware backoff. Keep socket request
parsing and admission bounded. Tests use the current OS account dynamically, never a real
account name in source. The helper `agent-access identity-token` reads no input
and uses `--socket` or `/run/agent-access-broker/local.sock`, independently of
ordinary CLI credentials/config. Success emits only the token and one newline;
failure emits only a plain message on stderr and a nonzero exit.

The same resolution route also accepts exactly `identityTokenFingerprint`, a
`sha256:` prefix and 64 lowercase hexadecimal characters, gated by the independent
`allow_identity_token_resolution` caller capability. It requires managed
identity/store/encryption, not Broker tokens. A caller with neither resolution
capability is refused before body intake with the access-key capability refusal
and its existing caller accounting. Otherwise check capability for the selected
form; both or neither request members are malformed. Active identity-token
answers contain only `active`, user `subject`, `usernameIncarnation`, `groups`;
stored inactive answers only `active`, `owner`, `reason`. Unknown is the bare
inactive form. Charge unknown values by that explicit distinction (absence of
`reason`), never by absence of a key ID. Keep the route’s own capacity, caller
bounds, unaudited outcomes and discovery exclusion for both forms. Share account
standing with access keys and local retrieval; Broker tools and Read-only do not
affect resolution. The portal labels the identity-token Enabled setting
**Broker tools**, with no new control or changed invocation semantics.

## Microsoft membership renewal

With Microsoft sign-in enabled, `external_membership_ttl` defaults to eight
hours (15 minutes through 24 hours) and `membership_renewal` defaults to true.
For `"never"`, omit renewal or set it to false. Keep the earliest applicable
deadline across settings changes until fresh evidence replaces it. Migration
`046_microsoft_membership_lifetime` makes deadlines nullable. Distinguish a
complete list without a deadline from missing evidence and overage.

`membership_renewal` keeps one encrypted Microsoft refresh-token record per
Microsoft login method (`managed_store/oidc_membership_renewal.rs`, migration
`031`). The record, its AAD inputs and its payload are durable contracts: it
stays in key readiness, the used-key inventory and rewrap (which keeps its token
version), and its golden vector freezes the stored row format; never
regenerate it. Request `offline_access` and capture tokens only while renewal
is active. With directory integration on, retain usable tokens for switch-off
and pause renewal. Disabling renewal deletes the records even then. Use
the directory for membership, including the one-person read for JIT and pending
completion. With integration off, sign-in and renewal order evidence by
Microsoft's raw `iat`. Keep the highest trusted issue time on the login even
for incomplete claims or when renewal is off. Flow order breaks ties only without a renewal row. With a
row, only a strictly newer complete claim or recognized overage replaces
evidence. Every outcome write, success or failure, runs through
`token_store_call_from_snapshot` with the full fence (current snapshot, provider
generation, tenant, client, active method and subject, enabled user, token
version) and writes nothing when it fails. Renew only at request admission
(`membership_renewal.rs` in the host) for the caller's own identity, never under
the store mutex or inside a store transaction, at most one wait per request,
with a post-wait identity check that revalidates attested proofs rather than
replacing them. Renewal never performs initial group assignment or display-name
refresh. Save the credential and membership outcome in the sign-in
transaction. Overage removes contributions and marks evidence missing.
A usable token can retry on demand with backoff. A complete empty set
is a successful observation. Failures never extend evidence. Refresh, ID and access tokens,
response bodies and `error_description` never reach logs, audit, errors or API
responses.

## Build Service

Rust/Cargo commands work locally with the checked-in `rust-toolchain.toml` and
`Cargo.lock`. The reproducible tested toolchain is Rust/Cargo 1.99.1 with rustfmt
and Clippy; workspace crates inherit `rust-version = "1.99"` from
`[workspace.package]`. The tested portal toolchain is Node.js 24.18.0 and npm
11.16.0; these versions do not establish a minimum supported version.

The remote build service is optional. When it is configured and available, use
it to offload Rust/Cargo work; it copies formatted sources plus debug/release
artifacts back according to `.build-service/config.toml`. Set
`BUILD_SERVICE_ENDPOINT` in the local environment; machine-specific values do
not belong in tracked files. For example:

```bash
BUILD_SERVICE_ENABLED=true BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" build-cli build cargo -- test --locked
```

Apply the same wrapper to the local Cargo commands below when using the service.
If it cannot be used, run Cargo locally and record the build mode in validation
results. After any Cargo command creates build artifacts in a retained worktree,
run `cargo clean` through the same build mode before returning a parked clean
result.

The production provenance verifier builds locally by default. Its explicit
`--build-service` option forwards `AGENT_ACCESS_BUILD_COMMIT`,
`AGENT_ACCESS_BUILD_PROVENANCE`, and `AGENT_ACCESS_REQUIRE_BUILD_PROVENANCE`
through `build-cli --env`. A remote service must allowlist all three names.

## Fast Bootstrap

Install cargo-nextest with `cargo install --locked --version 0.9.150 cargo-nextest`.
Version 0.9.150 or newer is required. The checked-in configuration runs sixteen
tests at a time across binaries without retries or fail-fast; run doctests
separately because nextest does not execute them. Plain Cargo remains supported:
`cargo test --locked --workspace --no-fail-fast -- --test-threads=4` covers both.

1. Format: `cargo fmt`
2. Test: `cargo nextest run --locked --workspace` and `cargo test --locked --workspace --doc --no-fail-fast`
3. Build: `cargo build --locked`
4. Lint: `cargo clippy --locked --all-targets --all-features -- -D warnings`
5. Validate broker config: `cargo run --locked -p agent-access-broker -- --config agent-access-broker.sample.toml config validate`
6. Validate CLI config: `cargo run --locked -p agent-access -- --config agent-access.sample.toml config validate`

## Development

Run these before submitting changes:

```bash
cargo fmt --check
python3 -B scripts/check-advisories.py
npm --prefix apps/portal audit --offline=false --package-lock-only --ignore-scripts \
  --include=dev --include=optional --include=peer --audit-level=low
cargo nextest run --locked --workspace
cargo test --locked --workspace --doc --no-fail-fast
cargo build --locked
cargo clippy --locked --all-targets --all-features -- -D warnings
node scripts/check-crate-boundaries.mjs
node scripts/public-api.mjs check
node scripts/check-changelog.mjs
```

Every workspace crate declares `[package.metadata.agent-access] role` (`sdk`,
`core`, `host`, `assembly`, `cli`, `native`, `reference`, `adapter`,
`helper`, or `gateway`); declare one when adding a crate. The boundary check rejects an
undeclared role and dependency edges that cross the roles, such as any
production path from core or the host to a backend, import adapter or gateway, and any
use of the host-only items (the SDK's `host::authorize_host_request` and
`host::token_as_basic`, `host::gateway_body`, `host::gateway_body_stream`,
`host::gateway_request_head`, and core's `gateway_upstream_authorization`) in native,
adapter, reference, helper or gateway sources. Gateway dependencies of every
kind may reach only SDK and helper crates; adapters cannot link gateways. See `docs/testing.md` for the rules.

`api/` holds the checked-in supported public API inventory: the SDK and host
with and without `test-support`, the assembly library, the reviewed selection
entry points of linked native, adapter and gateway crates (`SELECTION_ENTRY_POINTS` in
`scripts/public-api.mjs`), and the types their signatures expose. The public API
check fails when the candidate's API differs. For an intended change, run
`node scripts/public-api.mjs update`, review the diff against the rules in
`api/README.md`, and commit it with the change. The check needs the
`nightly-2026-07-13` toolchain and `cargo-public-api` 0.52.0; set
`AGENT_ACCESS_PUBLIC_API_RUSTUP_HOME` when the nightly is in another rustup home.

Supported SDK types follow the construction policy in `api/README.md`: build
them through constructors and builders (`const` ones for statics), keep new
data types non-exhaustive or private-field, and make extendable enums
non-exhaustive. Matches on them end with a fallback arm that fails closed,
never treating an unsupported variant as success or as another variant. Record
any intentionally exhaustive shape in its rustdoc and in that list.

Use these for offline config validation:

```bash
cargo run --locked -p agent-access-broker -- --config agent-access-broker.sample.toml config validate
cargo run --locked -p agent-access-broker -- --config agent-access-broker.production.sample.toml config validate
cargo run --locked -p agent-access -- --config agent-access.sample.toml config validate
```

On Unix, also run the isolated real-signal parent fixture explicitly:

```bash
cargo test --locked --workspace --lib lifecycle::tests::unix_signal_smoke_in_isolated_child_processes -- --ignored --exact
```

It requires no live credentials and starts its own guarded child fixtures; do
not run the ignored child directly or use a broad `-- --ignored`. Record it as
not applicable on non-Unix platforms. See `docs/testing.md` for the full suite.

Tests outside the host, including the CLI smokes, start in-process brokers
only through the host's `test-support` feature: `test_support::IsolatedBroker`
runs the assembly's `composition()` and `build_identity()` on a real
configuration file through the production startup, reload and drain, and
`ProviderFixture` serves stub providers for configured native kinds. The host exports no router or
reload state and the assembly library exports only those two functions, so do
not add a raw construction path for tests. Host unit tests under
`crates/agent-access-broker-host/src/tests/` may use the crate's internals.

The fake-provider vertical smoke is included in `cargo test`; it starts an
isolated broker and invokes it through the real `agent-access` binary.

The Jira read smoke is also included in `cargo test`; it serves a stubbed Jira
backend as a provider fixture and drives typed `agent-access jira issue
view/search`, live project listing, project details and searchable-field discovery,
project issue-type discovery and its create workflow, and issue
comment commands. Its issue-update coverage includes the canonical action
grant, typed and generic writes and clears, budget denials, projections, and
value-free audit.
The `create_fields` smoke uses synthetic HTTP on the production Jira backend
to exercise project identity, the CLI, send, both MCP transports, and read-only
token admission for create-field discovery and `issue.create`.
The ignored `real_jira_smoke` test is only for a live broker that has already
been configured with real Jira credentials.

The ignored `real_gitlab_smoke` binary is likewise only for a configured live
broker. Its read test is exact-filtered; its inline/reply and draft/review tests
also require the documented confirmation sentinels and an explicitly throwaway
MR/source branch. Never run that binary with a broad `-- --ignored`; use only
the individually named exact commands in `docs/testing.md`.

The GitLab REST smoke is included in `cargo test`; it serves a stubbed GitLab
backend as a provider fixture and drives typed `agent-access gitlab` read,
mutation, repository, and CI commands.
Its `trace_read` module covers separate trace-read and raw-download grants,
CI job ownership, CLI and both MCP transports, and trace-free audit.

The CloudBees CI smoke is included in `cargo test`; it runs an isolated
broker against a stubbed controller and drives typed and JSON-send downloads,
stdio MCP output, bounded reads, build triggers, redirect rejection,
and audit checks through the real `agent-access` binary. Its `job_list` module
uses the production provider for service/personal listing, exclusions, bounded
continuations, CLI/send/HTTP and both MCP transports.
Keep saved job credential verification fixtures exercising the owner's grant
on both management routes, explicit authenticated identity before job lookup
on the same controller, exact job proof, and safe status and audit metadata.

The SonarQube smoke (`sonarqube_smoke.rs`) uses the production assembly and
synthetic HTTP responses to test project grants, project proof, and metadata
projection through the real CLI, HTTP, and stdio MCP. It checks pull request
reads, MQR issue projection, ownership and ref denials, search continuation,
OpenAPI projection, upstream failure mapping, and configuration reload refusal
when a grant lacks its service credential. Write cases cover separate action
grants, preflight ownership and transition checks, and response receipts.
Keep the managed SonarQube credential fixture covering owner isolation, the
`sonarqube-user-token` profile, scoped private-project verification, and
winning-grant selection between personal and shared tokens. The portal's
`sonarqube-credentials-live.spec.ts` exercises saving a personal token,
verifying Browse access, and invoking a granted project read against a
synthetic SonarQube endpoint.

The command import smoke (`command_import_smoke.rs`) is included in `cargo
test`; it imports the reference command through the real `agent-access`
binary and needs `python3`, whose absence fails it. Its `downloads.rs` module
uses a separate synthetic command to exercise invoke/send/HTTP and a real
stdio MCP subprocess; keep those file, receipt and transport boundaries covered.

## Layout

- `tools/sqlite-rollback/` contains standalone recovery tooling for isolated
  SQLite copies. Keep it independent of Broker runtime and storage code.
  Run `python3 -B tools/sqlite-rollback/test_rollback.py` after changing it.

- `crates/agent-access-git-http`: the linked Git gateway protocol. It owns strict
  nested Git configuration, descriptors, smart HTTP paths, packet/ref/capability
  validation and credential-verification advertisement checks. The assembly
  explicitly selects `GIT_HTTP_GATEWAY`; core/host production code must not
  depend on the implementation. Keep the durable shared `git_repository` type
  registered by core. Preserve Git configuration and transport parity when
  changing the generic gateway path.
- Git tag creates require `repo.push` plus `repo.tag.create` on the same
  client-requested canonical `git_repository`, with independently winning modes
  equal. Preserve one post-preflight snapshot, one credential and one lifecycle;
  do not add pre-prefix retained plans or generation-based upload refusal.
  Complete structural inventory supplies typed requirements on both forward and
  local-refusal outcomes; structural errors supply none. Host denials precede
  local errors, and tag replacements/deletions remain forbidden. Keep token
  options constituent; effective views intersect exact singleton reach per mode,
  preserving blockers and per-entry unknown coverage on bounded projection failure.
  Keep supplemental audit host-owned and preserve original body/disposal owners.
- Gateway SDK hooks classify sanitized heads into final action/scopes, inspect
  bounded body prefixes and return relative forwarding plans. Host/core own
  identity, policy, credential material, clients, admission, byte/deadline limits,
  dispatch checks, disposal and audit completion. Keep gateway instances in the
  protocol map, independent of ordinary provider invocation. Check local failures
  against phase and registration ownership. Never infer safe replay from a
  method, timeout, reset or replayable body; preserve only the declared bodyless
  Git OAuth exception and transport evidence of non-processing.

- Native provider `src/action-documentation.json` files hold service recipes;
  their private `src/documentation.rs` hooks add effective configuration and
  preserve existing structured documentation. Provider tests validate published
  examples and templates. The optional OAuth fixture keeps its small action
  documentation beside its descriptors in `agent-access-fake/src/oauth_records.rs`.
- `crates/agent-access-provider`: the backend contract: service descriptors,
  resource types, the `Provider` trait and its invocation/result/error types,
  reason codes and the hook contract the host checks provider failures, late
  streams and upstream traces against (`contract.rs`), the OAuth dialect and
  delegated-credential contracts, credential presentation
  (`authorization.rs`: `UpstreamAuthorization` and `CredentialPlacement`) and
  the host services backends use (upstream HTTP clients built through the
  host's client factory, egress declarations and sanitized routes, upstream
  allowlists, correlation, upstream trace events, token signing and
  continuation envelopes), and the upstream authority a descriptor declares
  for credential connections (`authority.rs`: `UpstreamAuthority`, checked
  against OAuth registrations by `OAuthDialect::check_consumer_authority`).
  Static credentials and delegated access have no plaintext accessor, and
  providers never hold a request carrying one: they
  hand an `UpstreamAuthorization` to the send method (`UpstreamCall`,
  `RedirectRules`, or a per-hop `RedirectAuthorizer`), and the client adds the
  sensitive header to the request it builds, along a redirect chain only within
  its authorized path. Only the host's raw-client paths (Git gateway, Git verification) use
  the host-only `host::authorize_host_request` and the host-only
  `host::token_as_basic` placement, which presents a token as HTTP Basic; the
  boundary check rejects both in native, adapter, reference, helper and gateway crates.
  Credential equality exists only with `test-support`, in constant time. `lib.rs`
  lists every supported export explicitly, one path per item; never add a
  wildcard re-export. Presentation items are reachable only through
  `presentation`. `result_schema.rs` holds result schemas, bundles, the
  authoring profile and the shared failure schema; strict conformance helpers
  are in `test_support`. The supported `host` module holds the host cooperation ports:
  the client factory contract and `build_context`, the constructors of
  host-owned request values (scope requests, static credentials, admitted
  requests, spooled body parts, final invocations), the initial correlation,
  hook (`HookContext`) and deadline scopes, service-scoped signer wrapping,
  delegated-lease wrapping, the host-origin failure port and host-only request
  authorization. `deps` re-exports
  the third-party types and macros supported signatures name. The SDK resolves
  no secrets, loads no TLS files and reads no process environment.
  `docs/provider-sdk.md` documents its supported surface for provider authors.
  `containment.rs` owns typed locations, whole-operation obligations, boundary
  proofs and opaque invocation authority; `scope.rs` keeps scalar and containment
  contracts distinct. Providers report current evidence, while the host selects
  grants and credentials. Never convert subtree authority to scalar scopes.
- `crates/agent-access-core`: shared config, policy, identity, envelope, and
  runtime, host secret-reference resolution, and host network construction
  (`network.rs`: outbound TLS trust, egress proxy selection and the per-caller
  upstream client factories) and the Git gateway's upstream credential
  presentation (`gateway_token_auth.rs`: `upstream_token_auth` and the
  host-only `gateway_upstream_authorization` that forwarding and Git
  verification share; `runtime/gateway_access.rs`: each gateway request's
  static credential or OAuth lease, revalidated and pinned to the gateway's
  `upstream_base_url` before every upstream attempt, with ref discovery's one
  401 recovery, no pack POST replay, the 403 naming the portal reconnect, and
  the refusal, before sending, of a token profile a published service marks
  route-bound or none declares)
  and credential connections (`connections.rs`: the
  `[credentials.connections]` model with its `token_profiles` list and
  service-account override, its validation and authority checks, the
  implicit type every publication resolves into the effective connection,
  `PrincipalKind` and `select`, which every personal-credential consumer
  uses;
  `runtime/personal_credentials.rs` reads the selected token rows whose
  stored profile the selected list accepts, lent as that profile;
  `runtime/lookup_access.rs` plans and selects lookup access: the shared
  lookup credential, the caller's token, or the operation's one OAuth lease
  shared with execution) and OAuth login binding (`oauth/login_binding.rs`:
  a registration's optional `login_binding`, checked against the owner's
  linked Microsoft sign-in at consent start and, after the identity request,
  again inside the install transaction) and OAuth remote revocation
  (`oauth/revocation.rs`: the family a fence ends kept in the same transaction
  for a dialect that revokes, bounded revocation passes, late and uncertain
  refreshes, and the `remoteRevocation` states; `managed_store/oauth_revocation.rs`
  stores the encrypted pending revocations of migration `028`) and Microsoft
  membership renewal (`microsoft_oidc/renewal.rs`: the bounded token-endpoint
  request, response classification and backoff;
  `microsoft_oidc/directory.rs` builds and validates Microsoft Graph reads. The
  host's `microsoft_directory.rs` owns the per-generation app token and retry
  budgets. Keep live directory reads AdminWrite and audited without queries or
  results. `managed_store/microsoft_directory.rs` resolves existing owners.
  `managed_store/oidc_membership_renewal.rs`: the encrypted records of migration
  `031`, the renewal hint, and the attempt-start and outcome writes) and output
  schema composition (`output_schema.rs`, checked under test support by
  `runtime/result_conformance.rs`); contains no backend. Its internal
  `imports` module owns the import adapter contract (`ImportedAdapter`, imported
  definitions, bounded import schemas) and the opaque
  `ImportedAdapterRegistration`. Crates that use backend-contract items import
  them from `agent_access_provider` directly, not through core.
  `runtime/containment.rs` owns complete-operation grant matching, collection
  bands, token intersections and bounded location previews;
  `runtime/resource_access.rs` owns caller disclosure and registered references.
  Keep protected exclusions and competing roots out of ordinary agent projections.
  `runtime/containment/supplemental.rs` proves read permissions.
  `runtime/supplemental.rs` owns management choices and effective previews.
  The PostgreSQL schema stores subtree selectors, optional browser links
  and policy action lists. Supplemental IDs use the same lists.
- `crates/agent-access-content`: rich-content formats (ADF, Confluence storage,
  GitLab Markdown) rendering and conversion, plus attribution footers.
- `crates/agent-access-jira`: the Jira backend (`project_list.rs` live project collection,
  `project_view.rs` authorized project details and searchable-field discovery,
  `backend.rs` wire seam and HTTP client, `custom_fields.rs` issue-view custom-field projection and validation,
  `update_fields.rs` standard and approved custom edits on one issue,
  `create_fields.rs` project-and-type metadata discovery and typed create with
  standard and approved custom fields,
  `transitions.rs` issue-specific discovery and single workflow transitions,
  `issue_identity.rs` issue identity pinning and execution-credential checks,
  `worklogs.rs` dedicated worklog operations and `worklogs/projection.rs`
  bounded worklog pages, timestamps and note projection,
  `watchers/{descriptor,read,write,backend}.rs` watcher grants, discovery,
  per-write project rechecks, ordered batch receipts and Jira HTTP transport,
  `issue_view_context.rs` standard context, time totals and guarded hierarchy projection,
  `jql.rs` search and JQL parser, `config.rs`, `present.rs`). Detailed context,
  embedded hierarchy and general custom-field projection belong only to `JiraIssueView`; search
  and mutation readbacks keep their own shapes. Hierarchy shares the existing
  universal same-mode issue-link gate and never triggers target fetches.
  Issue updates use the existing project grant and one PUT by confirmed
  immutable issue ID. Admitted calls check the update custom-field policy
  and combined Jira wire budget before reconfirmation to preserve precise
  denials. Use explicit standard clears, required custom values, and native
  label deltas. Jira owns field editability. Verify the compact readback by
  ID and preserve mutation receipts. Audit field IDs on admitted outcomes
  while excluding submitted values and raw Jira validation text.
  Custom-field policies for update and create independently default to deny
  with allowed field IDs. A default of allow uses denied field IDs.
  Publish the default and active exception list in action detail. For
  `issue.create`, check the policy after Broker authorization and before
  upstream requests. The existing create grant covers supported standard
  fields. Match their exact Jira system schema and observed `set` operation.
  Use the full bounded `id` and `name` choice lists and exclude archived
  versions. Reject malformed archive flags. Use one bounded preflight with the selected
  execution credential and confirmed numeric project ID for both field
  families. Apply the combined serialized field cap before upstream work,
  recheck the project by ID, and send one create POST after preflight succeeds.
  End a denied preflight before any mutation. Audit records field IDs and
  counts. Keep known Jira rejects value-free and unverified response IDs out
  of safe reconciliation locators.
  Transition discovery and apply use the selected execution credential and the
  confirmed immutable issue ID. Apply rechecks its own credential's transition
  availability and destination; only resolution is a supported submitted field.
  Preserve independent grants, non-atomic guard semantics and no replay after
  uncertain writes. Readback is a later observation, not an atomic state proof.
  Preserve exact schema allowlisting, null/empty sentinels, explicit unsupported
  or withheld statuses, and shared ADF budgets without raw JSON passthrough. Its
  project discovery uses the selected execution credential after authorization,
  and advertises only the intersection of upstream operators and Broker's JQL
  grammar. Custom-field queries use canonical `cf[<numeric ID>]` references;
  preserve scope composition and result containment independently of discovery.
  Parent JQL operands are filters over authorized children, including references
  outside Broker scope; accept relationship inference without parent lookups or
  embedded metadata. Preserve the four-operator grammar and exclusion-only guard.
  Its `test-support` feature serves the production provider with its gateway
  route at a stub origin, for host tests of OAuth connections.
- `crates/agent-access-confluence`: the Confluence backend (`space_list.rs` live space collection, `backend.rs` wire
  seam and HTTP client, `hierarchy_backend.rs` strict current metadata,
  `attachment_backend.rs` typed v2 attachment collections and membership checks,
  `content_access.rs` offline URL entry and current location proofs,
  `mentions.rs` optional name resolution and local Page Properties,
  `backend/directory.rs` the single directory request,
  `content_search.rs` bounded result-filtered search, `cql.rs` caller CQL parser
  and `cql/containment.rs` trusted authority composition, `continuation.rs`
  page-token and draft-handle families, `config.rs`, `present.rs`), with the
  same `test-support` provider fixture as Jira.
  Space keys preserve exact upstream case, including ordinary keys with mixed
  case, a leading digit, or one character; keep the shared catalog, input, CQL,
  and response validator aligned. Never normalize keys for authorization.
  Content policy identities bind site/kind/ID in `/wiki/content/{kind}/{ID}`;
  current space and ancestor containers are observed evidence. Keep action browser
  URL key-or-alias consistency separate from offline resource normalization.
  Confluence collection execution may omit complete grant boundaries provably
  covered by other contributors. Keep all contributing boundaries in protected
  audit. Inspect every remaining grant selector and the full token boundary
  before using indexed scalar-space rows. Content participation requires fresh
  candidate proof. Preserve exact failed-root audit provenance without
  exposing upstream root values or substituting unrelated configured IDs.
- `crates/agent-access-gitlab`: the GitLab backend (`backend.rs` wire seam,
  pagination headers, and HTTP client, `access.rs` the credential each request
  presents: a static token, or delegated access pinned to the instance before
  every request with one 401 recovery per operation, `config.rs`,
  `provisioning.rs`, `present.rs`, `job_trace.rs` separately granted bounded
  text tails, `backend/job_trace.rs` full-response framing and UTF-8 scan) and
  the `gitlab` OAuth dialect (`oauth.rs`:
  one instance's target and `gitlab` audience, token-info scope evidence at
  code exchange, the account's linked sign-ins for `login_binding`, and token
  revocation through `/oauth/revoke`). Trace reads recheck project and job
  ownership and keep output and upstream scan budgets independent. Report a
  tail after observing the response end. Keep trace text out of audit.
- `crates/agent-access-atlassian`: a `native` module crate holding the
  `atlassian` OAuth dialect (`oauth.rs`: `auth.atlassian.com` consent with
  `audience=api.atlassian.com` and `prompt=consent`, JSON token requests,
  token-response scope evidence, `accessible-resources` sites merged per cloud
  ID with the granted `read:me`, a cloud-ID target and `api.atlassian.com`
  audience, and the consumer check that requires the gateway on that cloud ID)
  and the helpers shared by the Atlassian backends: the vendor-level,
  labeled and route-bound token profiles `atlassian-api-token` (site),
  `atlassian-scoped-api-token` and `atlassian-bearer-token` (gateway, declared
  with a `cloud_id`) that Jira and Confluence both declare, so one credential
  connection can serve both; the one fallible route classifier
  (`static_route`), by which each credential takes the route its token type
  selects (no profile: its kind's route; unknown profile, profile/kind
  mismatch or a gateway route without a valid `cloud_id`: refused before
  sending), shared by requests, verification, downloads and continuation
  binding; route-coverage validation of every credential source
  (`validate_atlassian_routes`, with the SDK's `base_covered_by_patterns`);
  `access.rs`, the credential each request presents: a static token on its
  route, or delegated access pinned to the gateway route's cloud ID and
  `api.atlassian.com` before every request, with one 401 recovery per
  operation, attachment downloads that present it only within the route's
  site (`AtlassianClients::site_base`), revalidated before each redirect hop,
  and the `mutation_verification_failed` receipt of a read-back the
  connection stopped; the tenant/gateway client routes, the gateway built
  whenever `cloud_id` is set, and their route fingerprint (tenant host and
  cloud ID); and the credential binding of their continuations and draft
  handles, whose classic, bearer and OAuth encodings are durable.
- `crates/agent-access-cloudbees-ci`: the CloudBees CI backend; `listing` owns
  bounded recursive live inventory and confidential traversal continuations.
- `crates/agent-access-sonarqube`: the SonarQube Server backend, project and
  issue verification, shared and personal User tokens, read projections,
  search continuation, issue comments, and issue transitions.
- `crates/agent-access-gmail`: Gmail actions, bounded mail projection and the Google OAuth dialect.
- `crates/agent-access-mcp-upstream`: generic imported MCP HTTP discovery and
  single-attempt execution over the host transport with the pinned SDK. Its
  `registration()` selects the `mcp_http` adapter together with its `mcp_oauth`
  companion dialect; the dialect has no separate export.
- `crates/agent-access-openapi-upstream`: Swagger 2.0 and OpenAPI 3.1 JSON readers,
  shared normalization and bounded operation plans, JSON/scalar-form encoding,
  Basic/Bearer/header-key delivery and single-attempt HTTP execution; `registration()`
  selects it, with no OAuth companion.
- `crates/agent-access-command-import`: the `command` import kind for
  operator-approved local executables (`[command_imports.<name>]`, endpoints
  `command:<name>`): `describe` manifest parsing and mapping (`manifest.rs`,
  `mapping.rs`), the command provider whose hook core calls instead of
  `Provider::invoke`, response, error and receipt mapping (`response.rs`), and
  Unix process supervision (`run.rs`, `process.rs`,
  `supervisor.rs` with its process-control test double): one process group per
  run, the signal lock, `WNOWAIT` exit observation and the budget slot each
  supervisor holds until it has reaped its process. A download response worker
  retains the same budget unit through validation/decode/hash, releasing it before
  delivery. Core keeps the per-command
  budgets and live supervisors in `imports/command_registry.rs`, carried across
  runtime generations and closed by the shutdown drain; its dispatch step
  (`runtime/command_dispatch.rs`) takes a slot before the final checks, then
  builds the stdin request (`imports/command_request.rs`: caller, authority,
  resources, credentials, network), which is the only place credential and
  private-attribute plaintext reaches a command.
  `registration()` selects it, with no OAuth companion. Fixture commands live
  in its `tests/fixtures/`.
- `crates/agent-access-teams`: notifications to managed Teams Workflows destinations.
- `crates/agent-access-fake`: development fixtures, each selected separately:
  the `fake` backend used by smoke tests and fixtures, the `oauth_stub`
  records backend (`[providers.oauth_stub]`) and the `stub` OAuth dialect for
  the external OAuth test server. Core defines no fixture of its own.
- `crates/agent-access-conformance`: a test-only backend using every backend
  contract extension point; the host's `tests::conformance` acceptance suite
  registers it and generates `apps/portal/unit/conformance.fixture.json`
  (regenerate with `UPDATE_PORTAL_FIXTURES=1`).
- `crates/agent-access-broker-host`: the broker host library: module
  composition (`src/composition.rs`), the assembly identity it checks against
  that composition (`src/identity.rs`) and the build status derived from both
  (`src/build_status.rs`), the broker application (`src/application.rs`:
  command parsing, `config validate`, `store`, `audit`, exit statuses) and its
  `serve` lifecycle (`src/lifecycle.rs`: logging, listeners, signals, reload, and
  bounded shutdown; `src/http_server.rs` serves each listener's connections and
  owns their tasks; `src/listener_tls.rs` loads bounded operator-provided TLS
  identities; `src/oauth_revocations.rs` the OAuth revocation worker the
  lifecycle starts and drains; `src/membership_renewal.rs` the Microsoft
  membership renewal admission, flights and drain, sharing ID-token validation
  with sign-in through `src/oidc_id_token.rs`; `src/directory_refresh.rs` refreshes
  Microsoft-linked memberships and account profiles), HTTP routers and handlers,
  management, HTTP MCP serving, portal serving, the Git smart HTTP gateway,
  reload, and runtime state, plus the broker unit-test tree (`src/tests/`). Its
  production code depends on no backend or import adapter; tests link the real
  backends through `src/test_composition.rs`. Its public API is the composition,
  the application, the assembly identity and the build status; routers, reload
  and runtime state stay crate-private. The `test-support` feature adds
  `src/test_support.rs`: isolated broker applications for acceptance tests, with
  provider fixtures and read-only store views. Release builds never enable it.
- `crates/agent-access-broker`: the `agent-access-broker` binary: a thin
  assembly whose `main.rs` runs the host's `BrokerApplication`; `composition()`
  in `src/backends.rs` selects the modules it links and `build_identity()` in
  `src/build_info.rs` stamps its identity, including the release commit for its
  workspace modules. Its library exports only those two functions.
- `crates/agent-access`: CLI binary, typed service wrappers, and smoke tests.
  `tests/fixtures/command-imports/ticketing.py` is the reference import
  command, in Python's standard library only, which `command_import_smoke.rs`
  and the portal's `imports-command.spec.ts` import; run
  `python3 crates/agent-access/tests/fixtures/command-imports/ticketing.test.py`
  when changing it, and keep it in step with `docs/command-imports.md`.
- `apps/portal`: same-origin browser management portal frontend and Playwright
  e2e harness.
  `apps/portal/src/workbench` is a pinned shared workbench-ui snapshot. Builds
  and checks require no upstream access. Never edit the snapshot in place:
  public contributors submit a Broker issue or proposed patch for maintainer
  review; maintainers commit changes to the shared upstream and re-vendor.
  Follow [the contribution workflow](docs/workbench-vendoring.md).
  `npm --prefix apps/portal run check:workbench` verifies the snapshot; portal
  builds and unit tests also run this check.
- `apps/android`: Android System WebView client (`dev.agentaccess.broker`) for
  the Broker management portal (`/ui`), with optional unauthenticated SOCKS5
  proxy routing, a launcher shortcut to edit connection settings, and the
  Bastion adaptive icon. Builds independently with Gradle, JDK 17+, and Android
  SDK 36. See [apps/android/README.md](apps/android/README.md).
- `demo/`: tracked local managed-mode browser demo config and setup script; the
  generated database, logs, token files, and copied portal assets live under
  `/tmp/agent-access-broker-demo` by default. The resume launcher preserves this
  populated state. `demo/seed-audit-showcase.py` creates marked offline audit
  fixtures with a backup and state locks; never use it on an operational store.
  Run `python3 demo/seed-audit-showcase.test.py` for its SQLite/FTS,
  idempotency, and rollback checks.
- `tests/downstream-consumer/`: templates for a separately owned provider
  repository and a downstream Broker assembly, excluded from the root workspace.
  `scripts/verify-downstream-consumer.mjs` stages them as independent Git
  repositories pinned to a clean commit, builds them `--locked --offline` from the
  shared Cargo download cache, and runs the assembled executable; release
  qualification runs it as the `downstream-consumer` gate. In the same stage it
  builds and tests the marked code of `docs/provider-sdk.md` and
  `docs/downstream-assembly.md`. Keep the templates valid TOML with package
  names distinct from upstream crates, and pin upstream only by the canonical
  URL with the all-zero sentinel `rev`. See its README.
- `skills/`: self-contained agent-facing usage skills split by access surface.
- `scripts/`: release, portal build, and local portal smoke helpers (smoke tests
  are cargo integration tests under `crates/agent-access/tests/`). Trusted-ingress
  admission and identity tests run within this repository; deployment-specific
  cross-repository harnesses are maintained outside it. See `docs/testing.md`.
  The macOS/Linux portal launchers share `scripts/local-broker-process.py` for
  path resolution, exact executable/config identity checks, port availability,
  and detached startup. Run its native checks with
  `python3 scripts/local-broker-process.test.py` when changing the launchers.
  `scripts/capture-portal.mjs` captures separate showcase (light/dark) and guide
  (light-only) image streams from the populated demo. Keep raw captures under
  ignored `.scratch/` or outside the repository; ship reviewed images under
  `docs/images/portal/` with captions identifying synthetic data. Setup forms
  remain unsubmitted; credential verification success/failure and Microsoft
  enrollment-availability captures use browser-only fixtures identified in the
  manifest, never real upstream tests.
  Keep guide annotations as separate assets under
  `docs/images/portal/guide-annotated/`; preserve the original guide captures.
  Review generated annotations for faithful UI text and accurate callouts before
  updating guide image links. User-creation guide steps intentionally link the
  unannotated originals so all form labels remain unobscured.
  `demo/seed-guide-accounts.mjs` adds an actual auditor and a temporary-password
  onboarding identity to the loopback demo for role-accurate captures; keep its
  private credential handoff in the disposable demo directory.
- `docs/`: implemented architecture, reference, security, operator, and user
  docs, plus the provider-author guide (`docs/provider-sdk.md`) and the
  downstream assembly guide (`docs/downstream-assembly.md`).
- `schemas/`: published versioned JSON Schemas for runtime and contract
  surfaces.
- `api/`: generated supported public API inventories, one file per surface,
  maintained by `scripts/public-api.mjs`; `api/README.md` describes the surfaces,
  prerequisites, and review rules.

## Documentation Map

- `README.md`: project framing, quickstart, high-level architecture, and the
  top-level documentation index.
- `CONTRIBUTING.md`: focused bug reports and fixes, feature proposals,
  where provider contributions go, and contributor expectations for issues and
  pull requests.
- `assets/screenshots/`: permanent copies of selected README showcase images.
  Keep README image sources and full-size links relative, with file checksums in
  the adjacent manifest. Keep unused selection images and review galleries
  outside the product repository.
- `docs/portal-guide/index.md`: illustrated portal walkthrough index, linking
  user self-service, auditor investigation, account/group onboarding,
  resource/grant creation, and administration/offboarding. Captions distinguish
  draft forms, synthetic audit fixtures, and simulated verification results.
- `docs/images/portal/`: original and annotated walkthrough images. Keep guide
  image paths relative to their Markdown page and include every referenced
  asset. The capture inventory covers the retained guide images; public
  manifests omit private host paths, credentials, and browser session state.
- `agent-access-broker.production.sample.toml`: minimal managed production
  baseline, with required identity, PostgreSQL, protected keys and state,
  local SQLite audit, disabled initial administrator and no provider grants.
- `docs/administrator-guide.md`: administrator bootstrap, principal onboarding,
  credential modes, resources/grants, service delegation, usernames and
  access keys, access review, and offboarding.
- `docs/release-readiness.md`: candidate validation, distribution contents,
  administrator acceptance, and publishing checklist.
- `docs/design.md`: implemented architecture and conceptual contract for crate
  layout, composition and process lifecycle, request lifecycle,
  identity, policy, credential selection, audit, observability/correlation,
  limits, egress proxy, reloads, and security posture.
- `docs/system-overview.html`: self-contained, hand-authored architecture
  presentation (connection paths, identity, policy, request evaluation, rate
  limits, audit) for readers new to the broker; Markdown remains canonical.
- `docs/http-api.md`: HTTP routes, runtime spec endpoints, request-id rules,
  response envelopes, result schemas and typed OpenAPI responses, reason codes,
  status mapping, management endpoints, upstream correlation headers, and raw
  download negotiation.
- `docs/cli.md`: command catalog, runtime spec commands, JSON `send`, config/env
  precedence, exit codes, transport security, and CLI recipes.
- `docs/mcp.md`: local stdio and downstream HTTP MCP setup, discovery, file inputs/transfers,
  output schemas, protocol lifecycle, and client/broker authorization boundaries. The adapter
  lives in `crates/agent-access/src/mcp/`; never call CLI print/exit helpers from
  an MCP request handler, and never write diagnostics to protocol stdout.
- `docs/testing.md`: deterministic test suite, result schema conformance, offline
  smoke harnesses, ignored live smokes, and Confluence CQL conformance smoke
  workflow.
- `docs/configuration.md`: canonical broker and CLI config schema, including
  identity, policy, credentials, managed store, broker tokens, encryption,
  management, audit, services, providers, access key types, and usernames.
- `docs/applications.md`: registered client applications: registration and
  levels, the OAuth authorization-server wire contract, consent routes,
  personal and administrative management, limits, retention, audit and
  security notes.
- `docs/oauth.md`: delegated OAuth, production Google, GitLab and Atlassian
  dialects (including their administrator setup and scopes, and Atlassian's
  connection table, per-product registrations, quota and lifecycle), separate
  test provider, consent, refresh recovery, and connection boundaries.
- `docs/postgresql-commands.md` covers setup, import, verification and
  approval. `docs/availability.md` covers process ownership, standby routing,
  client recovery and failure modes.
- `docs/database.md`: managed-store database schema, token hashing, access
  keys and usernames, credential encryption, key readiness, rewrap,
  lifecycle, backup and recovery, and the separate audit databases.
- `docs/postgresql-audit.md` covers provisioning, grants, verification,
  migration, retention and recovery for shared audit history.
- `docs/resources.md`: typed resources, flat include/exclude resource groups,
  execution contexts, live grant/token references, effective access, and catalog
  administration.
- `docs/providers.md`: provider overview, shared concepts, and links to the
  provider-specific docs.
- `docs/provider-sdk.md`: provider-author guide: supported SDK surface, trust
  model, registration and configuration, descriptors, result schemas and scope
  resolution, provider state, admitted authority and static/delegated credential
  obligations, governed HTTP and the loopback rule, continuation tokens,
  standard and domain reasons, outcomes, test support, the compatibility policy
  and a worked example. Mark every `rust` block as described in
  `docs/testing.md#guide-code-blocks`; the `downstream-consumer` gate compiles
  and tests them against the candidate, so update the guide with SDK changes.
- `docs/downstream-assembly.md`: building another distribution from the host:
  composition, application lifecycle and exit statuses, assembly identity and
  module provenance, canonical Git pins, coordinated upgrades, source overrides,
  lockfile review, CLI/portal assets and notices, the release-feature check, and
  what qualification covers. Its example assembly is marked and checked like the
  provider guide's code; keep the files it states it shares with the fixture's
  assembly template in step with `ASSEMBLY_GUIDE_SHARED_FILES`.
- `docs/imported-services.md`: generic MCP import setup, administrator review,
  credential ownership, refresh, limits, and invocation outcomes.
- `docs/imported-openapi.md`: OpenAPI/Swagger document/API destination setup, discovery
  authentication, scheme selection, supported operation profile and write receipts.
- `docs/http-gateway-setup.md`: approved gateway bindings, hand-authored OpenAPI
  documents, whole-action grants, raw HTTP bodies and native-client setup. Keep
  the marked document example aligned with the compiler acceptance fixture.
- `docs/imported-oauth.md`: approved MCP OAuth registrations, metadata validation,
  discovery onboarding, unknown upstream identity, and optional refresh.
- `docs/command-imports.md`: operator-approved local command imports:
  `[command_imports]` approval, import and refresh with resource-type changes,
  Broker- versus command-enforced resources, credentials, the describe/invoke/
  verify stdin and stdout contract, error codes and receipts, network settings,
  process lifecycle and limits, audit, and the trust model.
- `docs/providers-jira.md`: Jira project discovery, issue, search, comment, attachment,
  verification, URL locator, and attribution behavior, and OAuth connections
  with each action's Atlassian scopes.
- `docs/providers-gmail.md`: Google connection setup, Gmail actions, MIME bounds,
  refresh recovery, and live smoke instructions.
- `docs/providers-teams.md`: signed Workflow destinations, managed setup, payloads,
  client commands, and acceptance/delivery limits.
- `docs/providers-confluence.md`: Confluence live spaces, page, blog, draft, comment,
  attachment, CQL, URL locator, and attribution behavior, and OAuth
  connections with each action's Atlassian scopes.
- `docs/confluence-content-access.md`: offline URL entry, exact/subtree resources,
  precedence and exclusions, whole-operation authorization, current evidence,
  search/discovery, limits, and upgrade/qualification requirements.
- `docs/providers-cloudbees-ci.md`: CloudBees CI job resources, credential verification, and
  job/build/Pipeline/test reads, log/report/artifact downloads, queue inspection,
  and trigger actions.
- `docs/providers-sonarqube.md`: SonarQube Server configuration, credential setup,
  project grants and verification, scoped reads and search, and issue writes and
  receipts.
- `docs/providers-gitlab-rest.md`: GitLab REST project, issue, merge-request,
  note, discussion, branch, file, commit, pipeline, and job behavior.
- `docs/git-http-gateway.md`: Git smart HTTP gateway behavior for
  `[gateways] kind = "git_http"`.
- `docs/security-model.md`: rationale for the broker, agent containment model,
  egress boundary, direct-token comparison, credential boundary, authorization
  ownership, linked-module trust, and residual risks.
- `docs/end-user-guide.md`: user sign-in, personal credential/OAuth setup,
  separate setup/invocation client configuration, agent token issuance,
  CLI/MCP connections, and troubleshooting.
- `docs/operator-guide.md`: managed deployment operations, store setup, key
  handling, reloads, health checks, service logs/correlation, audit,
  backup/restore, and common failures.
- `docs/manual-live-smoke.md`: sanitized operator runbook for manual live smoke
  setup, grants, tokens, attribution, and targeted provider commands.
- `skills/agent-access-cli-typed/SKILL.md`: typed provider-wrapper CLI usage.
- `skills/agent-access-cli-invoke/SKILL.md`: canonical `agent-access invoke`
  usage against runtime catalog actions.
- `skills/agent-access-cli-send/SKILL.md`: JSON request-file usage with
  `agent-access send` and runtime send schema.
- `skills/agent-access-http/SKILL.md`: direct broker HTTP API usage with
  runtime OpenAPI/catalog discovery.
- `skills/agent-access-mcp/SKILL.md`: discovery and invocation through existing
  MCP connections, including argument shapes, pagination, and error handling.

## Listener TLS

Keep TLS optional and independent on the existing public and gateway listeners;
transport selection never changes their routes or authentication. Prepare all
configured identities before startup or reload publication, and publish them
with the host runtime snapshot after all pre-publication checks. Both reload
entry points reread unchanged file paths, even when configuration text is
unchanged. Other snapshot publications preserve the identities. A TLS
connection captures only its identity, not a retired runtime or state-lock set.
Keep handshake capacity separate from established connections and acquire it
before spawning work. Use the existing tracked Hyper executor, request-lifetime
and shutdown handling, including pending handshake cancellation. Keep private
key bytes out of diagnostics. Require the production-executable TLS smoke:
test dependencies must not supply HTTP/2 support that a normal build lacks.

## Changelog

Location: `CHANGELOG.md` (root)

### Format

Use these sections under `## [Unreleased]`:
- `### Breaking Changes` - API/config changes requiring migration
- `### Added` - New features
- `### Changed` - Changes to existing behavior
- `### Fixed` - Bug fixes
- `### Removed` - Removed features

### Rules

- New entries always go under `## [Unreleased]`.
- Use the existing subsections; do not create duplicate subsection headers.
- Record user- and operator-visible changes: configuration, HTTP API, CLI,
  portal, audit and log contracts, managed-store migrations, security-relevant
  behavior, and the supported SDK surface for provider authors. Usually one to
  three short bullets per PR is enough. Describe the resulting behavior and
  required upgrade action relative to the last release, not the implementation
  diary; leave internal, test-only and refactor-only changes, implementation
  detail and test logs to the PR.
- Consolidate related Unreleased entries as a feature evolves: edit the entry
  a later PR changes instead of appending another, and replace or remove one
  whose behavior changed again before release. Retain the consolidated entries'
  PR references and only the current compatibility requirements.
- Link the operator guide or other documentation for detailed contracts.
- End each entry with an indented line of its PR links in ascending order, such
  as `([#12](https://github.com/kcosr/agent-access-broker/pull/12))`. Add the
  PR number or link after opening the PR and before merging.
- Leave dated release sections unchanged; record corrections under Unreleased.
- `node scripts/check-changelog.mjs` enforces these sections, with bullets and
  indented continuation lines; empty headings are fine in `Unreleased`. Released
  sections must match the merge-base with `origin/main` byte for byte.

## Release Procedure

Prepare release metadata, qualify the reviewed source revision, and publish that
same revision as separate steps. Follow `docs/release-readiness.md` for required
checks and distribution acceptance. All four release entrypoints, including
standalone provenance verification, reject inherited Git location/configuration
overrides and verify that Git's repository root matches the source checkout.

### Prepare

Start from a clean checkout on the preparation branch. Select `major`, `minor`,
`patch`, or an explicit semantic version; on the 0.x line, use `minor` when
`[Unreleased]` has breaking changes. Use `current` only when `Cargo.toml` has
the intended version but its release notes still need preparation; do not rerun
it on an already prepared version:

```bash
node scripts/prepare-release.mjs current
node scripts/prepare-release.mjs patch
node scripts/prepare-release.mjs X.Y.Z
```

The preparation script edits only `Cargo.toml`, `Cargo.lock`, and `CHANGELOG.md`.
It stamps the versioned release notes and opens a new empty `Unreleased` section
in the same change, then validates locked Cargo metadata. A failure restores the
three files. Review the diff, commit it, and merge it through the normal PR
process. Preparation does not commit, tag, push, or publish.

### Qualify

Run the qualification driver on the final clean merged commit, with a new or
empty evidence directory outside the checkout:

```bash
node scripts/verify-release.mjs --output-dir /absolute/external/path
```

The driver runs the required standalone Rust, crate-boundary, public API,
downstream consumer, portal, script, documentation, changelog, sample-config,
Unix signal, native release-provenance, listener TLS, and notice checks. It
writes `qualification.json`, per-gate logs, and generated Rust notices. Missing
required prerequisites or failed gates prevent passing qualification; optional
OAuth/live-provider exclusions and platform applicability are recorded. Preflight
requires PostgreSQL server tools and libpq for an isolated TLS and SCRAM
probe, Python 3.11+ and its SQLite 3.43+ library with working FTS5
`contentless_delete`, the `nightly-2026-07-13` toolchain and `cargo-public-api`
0.52.0 for the public API gate, cargo-nextest 0.9.150 or newer for the Rust
test gate, and `openssl` on `PATH` for Unix listener TLS. Preflight also requires
and records `cargo-audit` (tested 0.22.2); the online advisory gate runs
`python3 -B scripts/check-advisories.py`, enforcing the inline `review-by`
dates in `.cargo/audit.toml` before running `cargo audit --deny warnings`.
The required `portal-advisories` check audits the full npm lockfile before
installation and fails on findings of low severity or higher. GitHub Actions
runs both audits on pushes, pull requests and weekly. The driver records
`openssl version` before any gate starts and rejects Cargo target runners,
including through configuration includes. The public API gate checks the candidate
against its own `api/` inventory; for a release on an existing compatible line,
also review `git diff <previous-release-tag> -- api/`, where a patch release
may not remove or change any line. See the
[full prerequisites](docs/release-readiness.md#qualify-the-candidate) and
[public API compatibility](docs/release-readiness.md#public-api-compatibility).

Qualification accepts any clean branch or detached commit for PR validation and
rechecks that `HEAD` stays clean and unchanged. A merge that changes the SHA
requires qualification of that merged commit before publishing. Qualification is
native and local; the optional remote provenance check below cannot substitute
for it. The driver does not publish, create archives, or perform administrator
acceptance against a deployment.

### Publish

Only when publication is intended, use the passing qualification for the exact
prepared release commit:

```bash
node scripts/release.mjs --qualification /absolute/external/path/qualification.json
```

The publisher verifies the receipt's full SHA, version, and required gates, and
requires clean `main` to match freshly fetched `origin/main` and the qualified
SHA. It creates an annotated tag at that SHA, pushes only the tag, creates a
GitHub draft from the prepared release notes, waits up to about 15 seconds for
the draft to appear in GitHub's release list, verifies it, then publishes it. It
does not edit source, create commits, push `main`, or make a post-tag changelog
commit.

A failed publication preserves a matching tag or draft. Retry with the same
qualification only when the existing tag and draft metadata match the same
SHA, version, and notes. Existing published releases are never overwritten.

After publication, rerun the downstream consumer check from the same clean
checkout with `--source canonical` and a new evidence directory to qualify the
canonical remote pin:

```bash
node scripts/verify-downstream-consumer.mjs --commit "$(git rev-parse HEAD)" \
  --evidence-dir /absolute/external/downstream-canonical --source canonical
```

### Standalone provenance check

The full qualifier includes native production provenance. To run that check
alone from a clean checkout at a full commit or exact tag:

```bash
node scripts/verify-release-provenance.mjs <full-commit-or-exact-tag>
```

The verifier checks the exact pinned local compiler/Cargo versions and physical
paths, rejects ambient compiler/flag/profile overrides, rejects a release
dependency graph whose resolved features include `test-support` or that links a
`reference` crate, and uses locked dependencies with required source provenance;
the stamped host, SDK and module packages must resolve to tracked path packages
in the checkout. It builds native executables under
`target/<host-triple>/release`, checks CLI startup and authenticated Broker
status, and records discovered Cargo configuration digests. It is not a hermetic
build; see the [provenance boundaries](docs/operator-guide.md#build-provenance-and-deployed-status).

To run the separate optional remote check:

```bash
BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
node scripts/verify-release-provenance.mjs <full-commit-or-exact-tag> --build-service
```

Remote compiler/Cargo and service configuration are unverified. Both modes
require a clean, unchanged source revision and neither publishes a release.

## GitLab repository file reads

Keep `file.view` metadata-only by default, using the selected execution
credential and a metadata `HEAD`. Explicit `includeContent` reads complete raw
UTF-8 text without NUL; `maxContentBytes` is a whole-file budget, never a prefix
length. Keep its small default separate from the configurable inline ceiling
and shared write/diff limits. Expose expected omission states without hiding
upstream errors. Content reads and downloads use metadata from the same raw
response as their bytes; preserve resolved commit/blob identity and reject
missing or malformed metadata without a fallback request. GitLab's content hash
can describe converted text and must not become an expected raw-byte checksum.
Keep actual MCP serialization limits independent of raw content admission, and
keep decoded content out of audit and diagnostics.

## GitLab credential issuance

GitLab bot provisioning is implemented in `crates/agent-access-gitlab/src/provisioning.rs`;
its canonical contract is `docs/gitlab-bot-provisioning.md`. Preserve the explicit
distinction between Broker-held execution credentials and deliberately exported
new tokens. Only issuance/rotation responses contain `result.issuedToken`; keep
metadata reads/audit secret-free and maintain sensitive output markers across
catalog, OpenAPI, and send schema. Project service-account ownership must be
proved before membership changes or token management.

## Trusted managed human identity

Keep username assertions HTTP-MCP-only, with exact `X-Agent-Access-User` values and
explicit managed namespace/name bindings. A direct `authorization_user` caller
requires fixed context; a relayed `caller_authorization` caller uses its configured
context contract. Match credentials by transport on every route. Select typed
username mode before ordinary principal auth; competing sources or failure never
fall back to an ordinary token or fingerprint. Without a user assertion, preserve
ordinary-token precedence over fingerprint identity. The caller credential alone
never authenticates the human. Keep caller audit identity separate from token
provenance and keep assertion secrets/names out of failure traces.

Every human has one durable identity-access gate and exactly one identity-token
row, both created transactionally with the principal, even without token
inventory; a row without a secret is not configured. Preserve gate pause across
inventory set/remove/generate. Username bindings and inventory revisions are
independent; never recreate removed inventory on login, and never recreate or
repair a missing identity-token row. Each binding and the identity token carry
their own Enabled and Read-only settings (the portal calls the token’s Enabled
setting Broker tools); secret set/generate/remove keep them.
Every actual settings change advances the binding version or inventory revision
once (a no-op writes nothing), and the attested proof includes the read-only
value. Gate incarnation/version, binding ID/version and inventory revision
prevent old sessions from regaining authority when values are restored. A
disabled binding or token resolves exactly like an unknown name or fingerprint.
Reject kind changes to/from human. Missing gate or identity-token rows fail
closed. Identity inventory remains encrypted; ordinary reads and audit must not
expose plaintext or fingerprints. Only explicit administrator reveal and the authenticated local identity-token
operation return plaintext. Shared pause belongs to identity-access administration, independently
of issued Broker token pause and browser login.

The trusted fingerprint path checks identity tokens first and only falls back
to an application key when none matches. A matching disabled identity token
never falls back. Only a Broker-tools key stores the fingerprint; proxy-only,
portal and administrator keys never match. The resolution endpoint's fingerprint
form remains identity-token-only. Keep the raw `aab_ak_` key refusal at every
Broker credential boundary and identity-token import/readiness.

At admission and every proof revalidation, run the shared key evaluator with the
current registrations and access-key types, including expiry, username standing,
identity-access pause, linked access and grant, and eligible-type deadlines.
Read current application limits through the same scope builder as Broker-token
minting. Carry contexts, services and effective read-only into the existing agent-invoke
ceiling. Lookup writes no usage or membership state. The private proof binds the
person, identity-access gate, fingerprint, key ID, application/access ID, access
version and limits digest. Match the supplied fingerprint first, then recheck
full active state and compare proofs after waits. An unchanged request stays
admissible; never replace it with a fresh identity after a changed proof.

Forwarded keys use identity source `forwarded_application_key`, with `applicationId`
and `keyId` and no token ID. Use path-neutral `identityAccess` details for service,
context and read-only refusals. HTTP invocation and discovery accept the path;
each gateway must opt in through its own `allow_forwarded_identity`. HTTP MCP
and management routes refuse forwarded keys. Preserve explicit-principal-credential
precedence and the existing caller capability, headers, routes and admission
capacity. Identity-access pause affects keys but not application Broker tokens.

Read-only is a per-path class ceiling, not a person setting and not a grant
filter: apply it in the one agent-invoke ceiling rule (execution context,
read-only, service/action caveats) that invocation, Git admission, discovery and
resource clauses share, before grant selection and without removing grants, so
precedence is unchanged. A missing or unserved descriptor counts as a write.
Refuse writes before credential, OAuth, scope or provider work; Git push is
refused at receive-pack discovery and POST before the body is parsed, and the
POST's unread body is only discarded. Carry the setting as serialized
`identitySource.readOnlyAccess`. Username and identity-token settings never
enter `token_scopes` or stored token caveats; forwarded application keys also carry
the current application's complete synthetic caveats, including read-only. Browser sessions and issued Broker tokens do not inherit a login
path's restriction. Issued agent tokens carry their own required `scopes.readOnly`
Boolean; identity summaries expose it as `brokerToken.readOnly` only for an
admitted `agent_invoke` source with a token ID, never synthetic trusted paths.

Carry one private proof through MCP intake/session/final governed admission.
Revalidate it before credential or provider work; never resolve a queued request
as a newly mapped human. Caller security epochs survive reload snapshots and
advance for actual security-contract changes, including loaded secrets. Prune
confirmed stale sessions without cancelling independently admitted operations;
unavailable state is not proof of staleness. Reject protected Connection/trailer
nominations globally and all actual MCP request trailers before dispatch. Keep
proofs and credential-derived bindings out of serialization, Debug and telemetry.

Validate every supplied caller and protected assertion on HTTP, MCP and Git,
independently of token-free fingerprint Git opt-in. Fixed callers reject context
headers; asserted callers cannot inherit the direct-client default. Reserve
`broker` as the control-plane service namespace: designated admission failure
tuples must never be produced after provider dispatch. Keep schema, portal,
CLI/catalog/OpenAPI/send projections and current docs aligned. See
`docs/trusted-callers.md` and `docs/managed-identity.md`.

## Private resource configuration

Keep resource and resource-group mutation attempts and outcomes distinct.
Capture allowlisted before/after names and membership deltas inside the
managed transaction, never from a later catalog lookup or raw request body.
Keep completion submission in the mutation owner so disconnects do not cancel
it. Managed and audit stores commit separately. Audit
names are historical; portal links explicitly open current state at the ID and
must be gated by catalog read capability. Never infer service visibility from a
global resource/group change.

Keep private resource attributes out of `ResourceDefinition`, catalog/export
serialization, agent tool inputs/results, Debug output, and audit. Command
imports are the exception: the Broker passes them to the approved command on
stdin only and never adds them to results or audit itself, but it checks the
command's messages, stages and locators for credentials and proxy secrets
only, so a command's own reply may carry an attribute value. Only explicit
admin reveal returns plaintext, after authorization, CSRF and, when enabled,
confirmation of the audit attempt, with
`Cache-Control: no-store`. Store changes are atomic with resource versions and
policy publication. At dispatch, revalidate the admitted resource identity, alias,
versions, enabled state, and context before decrypting; never refresh a stale
binding onto a replacement endpoint. Retained secrets, including disabled
resources, participate in key readiness, used-key inventory, and credential rewrap.
Rewrap preserves semantic versions.

Teams uses current Workflows signed URLs on configured Microsoft environment
origins and service-mode grants without dummy credentials. Keep endpoint path and
query out of logs, errors, traces, and client bases; reject redirects and automatic
POST retries. A 2xx receipt means endpoint acceptance, not completed Teams delivery.
Use only synthetic endpoints in deterministic tests; live sends require an
explicitly authorized dedicated Workflow.

## Imported services

Managed HTTP gateways use `openapi_gateway` and a separate protocol runtime map.
Keep the import adapter, common compiler and gateway module independently selected
and within their crate roles. Never add an invoke provider for a gateway. Operator
bindings reserve exact service/host/upstream identities even when unavailable;
validate them jointly with static gateways and retain the independent destination
allowlist. Exposure and accepted connection settings are immutable.

Retain the complete bounded current and historical path-guard universe; choose
the path before its method and dispatchability, without broader-route fallback.
Compile matching at publication. Refresh publishes source, guards and quarantine
atomically; stale admitted requests fail their original dispatch fences before
upstream work. Never regenerate V1 plan/manifest or earlier import golden bytes.
Keep schema-ledger rollback tied to restoring the matching database and binary.
Preserve path case while denying capture aliases that ASCII-casefold onto a
guarded literal in any alternate full-path match, including mixed templates.

Generated gateways authorize whole operations without resource inference. They
use explicit anonymous or static upstream authentication; no personal-to-shared
fallback, active verification probe or delegated OpenAPI OAuth. Preserve Git's
independent verification and OAuth capabilities. Forward bounded raw bodies with
no claim of field-schema enforcement. Host transport owns authorization, framing,
bounded Retry-After, completion and permits. Response media declarations accept
concrete names, `*/*` and `type/*` as review metadata; keep response validation
separate from request-body admission and never infer response negotiation or
payload matching from those declarations. Recheck the original caller proof,
publication and selected personal material version after awaited preparation,
immediately before sending. Never resolve replacement credentials for
a prepared request. Rewrap preserves material identity. Strip selected credential
and configured identity-source headers before protocol hooks and reject module
replacements. The adapter declares request headers through its core interface;
core rejects configured identity collisions without parsing protocol plan JSON.
Keep SQLite work off asynchronous executor workers. Check material before the
final identity revalidation, then perform only cheap in-memory proof checks after
the last await. Concrete parameter
values, queries, bodies and arbitrary headers never enter generated-gateway audit
facts; classifier denials record only a bounded method and safe gateway kind.

Imported integrations use DB-managed stable service/action identities and compiled
adapter factories. Core must not depend on a protocol adapter. Preserve offline
startup, retained grant references, current operator gates, and cancellation-safe
DB commit/runtime publication. Selected imported user credentials never fall back
to shared service or discovery tokens. Retained service-owned secret slots must
remain in key inventory, readiness and rewrap. Imported upstream payloads are
conservatively sensitive output, including ordinary telemetry or document data.

Import management remains outside the agent tool catalog. Preview acceptance must
reconstruct schemas from the persisted manifest, never trust caller-supplied tool
definitions. Complete refresh quarantines changed/missing accepted tools; failed
partial discovery must not publish. MCP imports support exactly `2026-07-28` and
`2025-11-25` through the host transport and pinned SDK. Keep automatic negotiation
bounded to startup: at most one discovery probe and one legacy initialization,
with a shared deadline and single tool-dispatch fence. Legacy sessions remain
private to an operation; initialized-session and eligible probe-session cleanup
share one two-second budget and cannot change known outcomes or invalidate OAuth
tokens. Preserve the finite JSON/SSE profile and uncertain-write receipts after
disconnect; upstream stdio hosting, server requests and replay remain unsupported.
Opaque image/audio content stays bounded JSON.

Propagate the host operation deadline into imported MCP finalization, and mark
cleanup only after capturing an outcome. The ordinary HTTP MCP deadline permits
one immediate final poll of that same provider future during cleanup; Pending
remains a timeout. Preserve the known result without a grace period, detached
cleanup or second dispatch. Forced shutdown retains its unknown-outcome contract.

Imported OAuth must use operator-approved authentication adapters and exact resource
bindings. Preserve per-flow issuer checks, PKCE, connection revision fences and
per-request delegated lease revalidation. Never infer an upstream account identity
when the authorization server provides none, or replay MCP calls after a 401.

Imported OpenAPI document URLs are operator-controlled destinations independently
of API base URLs. Keep schema/operation plans bounded and offline at execution;
never fetch external references, follow redirects, or infer resource grants.
Uploaded documents use the generic adapter source capability and the same readers
and compiler. Keep raw bytes in their bounded dedicated store row, out of catalog
definitions, administrative responses, Debug, audit and diagnostics. Prepare
outside the transaction; persist source and preview/quarantine atomically under
the admitted snapshot and service/catalog fences through the cancellation-safe
publication owner. Failed uploads must preserve prior source, preview and versions.
Mark exact-byte JSON routes with `RequestBodyKind::RawJson` in the catalog and
OpenAPI; omit them from the JSON send schema and reject them in generic `send`.
Relative uploaded destinations resolve against the approved API endpoint, never
a filename. Retain bytes across scheme selection and offline rediscovery; remove
them atomically when an empty draft switches away from upload. Portal creation
and upload are separate mutations: preserve the created draft after upload failure.
Empty drafts may choose settings before accepting actions; accepted connection
settings and delivery cannot change underneath existing action identities.
OpenAPI actions with an explicitly empty `executionBindings` array use anonymous
upstream access and service-mode grants; no selected scheme, execution credential
or personal credential is allowed. Preserve caller authentication and policy.
Validate effective source security, distinguishing absence from malformed null,
and reserve source-declared credential parameters. Missing static credentials
never select anonymous execution. Both source readers use the common compiler
and executor. Preserve existing JSON plan bytes; strictly validate the optional form plan and reject duplicate
JSON members during discovery. Resolve imported credential kinds and input rules
through the adapter's offline credential contract, never by guessing token
material or parsing protocol settings in core. Imported Basic validation belongs
at the core plaintext-to-opaque boundary; keep native SDK placement unchanged.
Slot and personal credential writes require both the admitted snapshot fence and
transactional prepared-contract checks. New form/Basic records do not promise
compatibility with older binaries.

Imported resource types come only from accepted import metadata and keep their
Broker type IDs once accepted. They change in place only under the safe-change
rules in `docs/imported-services.md`; acceptance rechecks every decision that
depends on stored resources inside its transaction under the policy mutation
lock, and publishes the registry, catalog and any advanced policy together.
Never decrypt attribute values to judge a type change.

Empty imported drafts may change adapter settings/delivery only before actions
are accepted. Such changes clear execution/discovery slots transactionally and
require removal of existing personal credentials first; never carry stored
authority to a new draft destination.

Command downloads declare only `download: true`, with fixed base64 in the
`agent-access-command/1` response and an explicit operator `max_download_bytes`;
absence disables the capability. Ordinary JSON outputs use the shared compact
serialization contract above; raw downloads retain their exact bytes and hashes.
Validate the flag through preview, acceptance, load and build; refresh
quarantines output-kind changes. The output schema describes bounded `result`
metadata only. Keep decoding in the command adapter, with checked decoded and
envelope limits, and publish computed size/hash at the result root.
Preserve the command budget through response workers within the original deadline,
then release it before delivery; request permits must outlive every retained
download byte owner. The common raw HTTP path owns the metadata-header cap and
sensitive no-store behavior, for native downloads too. Never expose base64 or
local paths in Broker metadata, audit or diagnostics. Download receipts deliberately
retain bounded metadata despite sensitivity; do not describe that marker as redaction.
