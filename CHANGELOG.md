# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Breaking Changes

- Replace Confluence `page.mentions.view`, `resolveMentions` and their CLI
  equivalents with one [Resolve mentions](docs/providers-confluence.md#granting-mention-resolution)
  permission. Remove old grants before stopped approval. Opt in separately
  and reissue explicit token restrictions for automatic lookup on authorized
  pages, blogs, comments and replies. Native bodies stay unchanged.
  ([#218](https://github.com/kcosr/agent-access-broker/pull/218))
- Blog and comment reads enforce the body size limit for every reader and
  mark bodies, author data and resolved profiles sensitive. The SDK adds
  policy-only supplemental read permissions. Host assemblies must set
  `host::AdmittedRequestParts.authorized_supplemental_permissions` from
  independent proofs, leaving it empty when none are authorized.
  Git tag creation also moves outside the portal’s bulk action selection.
  ([#218](https://github.com/kcosr/agent-access-broker/pull/218))

- Upgrade every CLI and stdio MCP installation first, then the Broker and
  portal. Older clients reject the new personal credential fields in service
  discovery. [Check stored expiration dates](docs/postgresql-commands.md#check-credential-dates-before-upgrading)
  before upgrading or importing SQLite. Credentials with invalid dates now
  require replacement.
  ([#217](https://github.com/kcosr/agent-access-broker/pull/217))

### Added

- My access keeps the most urgent expiration or sign-in reminder visible
  while it applies. Agent tokens and personal keys warn for the final half
  of their lifetime, up to seven days. Set a cutoff when saving a credential.
  Agents can check their own access with `agent-access auth status --access`,
  `broker_whoami` or the
  [account API](docs/http-api.md#access-summary).
  ([#217](https://github.com/kcosr/agent-access-broker/pull/217))

### Changed

### Fixed

- Native, Git and command operations recheck the selected personal credential
  immediately before handoff. A queued operation stops if its credential
  expired, changed or was removed.
  ([#217](https://github.com/kcosr/agent-access-broker/pull/217))
- The portal command palette keeps the highlighted result selected when
  earlier groups finish loading. Show all selects the first newly visible
  result.
  ([#217](https://github.com/kcosr/agent-access-broker/pull/217))

### Removed

## [0.5.0] - 2026-12-31

### Breaking Changes

- **Managed access requires PostgreSQL 16 or later.** Back up the SQLite
  installation and keys. Prepare the source through migration `046` with the
  [SQLite upgrade build](docs/postgresql-commands.md#import-a-stopped-sqlite-copy).
  Stop all writers, import a checked copy into a fresh database and verify
  before admitting traffic. Replace managed file and automatic migration
  settings with the PostgreSQL connection and deployment settings. Upgrade
  Broker, CLI and portal together. Existing audit files stay on their
  original hosts. Static configurations can still run without a managed
  database. For an existing PostgreSQL preview, stop every candidate,
  back up the database and keys, and run `agent-access-broker store migrate`
  as the schema owner. Verify `002_import_execution_version` and complete
  [stopped approval](docs/postgresql-commands.md#migrate-or-approve-a-stopped-installation)
  for audit policy and store identity before restarting. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#134](https://github.com/kcosr/agent-access-broker/pull/134), [#170](https://github.com/kcosr/agent-access-broker/pull/170), [#184](https://github.com/kcosr/agent-access-broker/pull/184))

- **Update Rust host test fixtures.** With `test-support`, an
  `ImportedServiceRecord` literal needs `execution_version`. Set it to
  the service version for a new fixture. The field is internal dispatch
  evidence and stays out of the HTTP and CLI JSON.
  ([#184](https://github.com/kcosr/agent-access-broker/pull/184))

- **Update provider SDK implementations.** Implement `deployment_settings`
  on backend and gateway configurations and make `DelegatedLease::mark_rejected`
  asynchronous. Record the rejected version before recovery. Keep the
  transport intact, inspect `route()` and propagate `UpstreamError::Authorization`.
  Host implementations must accept the presented delegated access version
  in `TransferAuthority::start`, retain transfer authority and await the async
  managed-store APIs. See the [provider SDK](docs/provider-sdk.md).
  ([#170](https://github.com/kcosr/agent-access-broker/pull/170))

### Added

- [SQLite recovery tools](tools/sqlite-rollback/README.md) export managed
  policy, compare an isolated backup and apply reviewed changes. Reconcile
  credentials and authentication separately before restoring traffic.
  ([#195](https://github.com/kcosr/agent-access-broker/pull/195))

- **Shared PostgreSQL audit history.** Select one audit destination and
  [provision its schema and roles](docs/postgresql-audit.md) separately
  from managed access. The portal and CLI can query committed history
  after takeover. Schedule `audit prune` with a separate retention login.
  Switching type or store UUID requires restart and, on managed deployments,
  stopped approval. Earlier local records are not transferred.
  ([#170](https://github.com/kcosr/agent-access-broker/pull/170))

- **One or more Brokers can share a managed deployment.** Route only to
  the ready owner. Standbys take over automatically on release or expiry.
  Brokers preload [request snapshots](docs/availability.md#request-snapshots)
  for local and Microsoft Entra accounts, including application-issued
  agent tokens. Eligible Git, native API, MCP and OpenAPI requests can
  continue through a brief database interruption while group evidence
  and credentials remain valid. Token and credential usage times
  for these requests are approximate. Tune [snapshot checks, refresh and
  expiry](docs/configuration.md#request-snapshot-checks) per instance.
  The owner refreshes grants, resources and imported services in place.
  Compatible calls continue while it validates a replacement. A service
  disabled and enabled again cannot revive an older prepared operation.
  Set `[postgresql].policy_max_age` to refuse new work requiring managed
  policy when confirmation expires. Inspect cache age, policy confirmation
  and ordinary data pool use in **Admin → System** or `admin config status`.
  Tune the pool with `[postgresql].max_data_connections`
  (default `8`, range `1`–`64`). Per-domain snapshot revision counters enable
  incremental owner reloads, and a partial active-token index accelerates
  active-token scans on `main.broker_tokens`.
  If a write receipt changes unexpectedly or disappears during recovery,
  the Broker stops serving until a fresh activation. Reconcile uncertain
  writes before retrying. See
  [availability and recovery](docs/availability.md).
  ([#170](https://github.com/kcosr/agent-access-broker/pull/170), [#178](https://github.com/kcosr/agent-access-broker/pull/178), [#180](https://github.com/kcosr/agent-access-broker/pull/180), [#183](https://github.com/kcosr/agent-access-broker/pull/183), [#184](https://github.com/kcosr/agent-access-broker/pull/184))

### Changed

- PostgreSQL reload errors, logs and
  [candidate verification](docs/postgresql-commands.md#verify-a-deployment)
  explain configuration revision mismatches and the next required revision.
  **Admin > System** refreshes status after a failed reload.
  ([#202](https://github.com/kcosr/agent-access-broker/pull/202))

- Automatic PostgreSQL refresh prepares discovery schemas for imported
  services and reuses unchanged service records.
  ([#187](https://github.com/kcosr/agent-access-broker/pull/187), [#190](https://github.com/kcosr/agent-access-broker/pull/190))

## [0.4.0] - 2026-12-31

### Breaking Changes

- Upgrade the Broker before the CLI. For rollback, revert the CLI first.
  Stdio MCP and `actions describe` use the Broker's new
  [`stdio-v1` catalog format](docs/http-api.md). Tool lists are paged so
  clients can use catalogs larger than 16 MiB. Each response must still
  fit in 16 MiB. Nonverbose `services list` uses `/v1/services?summary=true`.
  Restart listings without a cursor after upgrading.
  ([#191](https://github.com/kcosr/agent-access-broker/pull/191))

- In Broker host tests, `ImportedCatalog.services` now holds
  `Arc<StoredImport>` entries. To replace a test record, wrap the edited value
  with `Arc::new(StoredImport::new(record)?)`. The serialized format is unchanged.
  ([#188](https://github.com/kcosr/agent-access-broker/pull/188), [#189](https://github.com/kcosr/agent-access-broker/pull/189))

### Added

- [Confluence page reads](docs/providers-confluence.md#extracting-visible-properties)
  can return ordered property rows with `includePageProperties` and request
  missing names with `resolveMentions`. The CLI accepts `--include-page-properties`
  and `--resolve-mentions`. The directory lookup needs both `page.view` and
  `page.mentions.view` grants. An unavailable lookup leaves the page readable.
  Page bodies, properties, names and author summaries are marked sensitive.
  Providers can check exact product scopes on revalidated delegated access.
  ([#211](https://github.com/kcosr/agent-access-broker/pull/211), [#212](https://github.com/kcosr/agent-access-broker/pull/212))

- [Provider SDK](docs/provider-sdk.md#the-admitted-request) authors can use
  `ProviderInvocation::output_content_format()` to choose an upstream source
  for the format selected by the host.
  ([#193](https://github.com/kcosr/agent-access-broker/pull/193))

### Changed

- [Admin > System](docs/portal-guide/admin-maintenance.md#check-configuration-status)
  shows the Broker node ID and policy generation alongside the configuration
  generation. The page waits for the current viewer's status before displaying
  values or enabling **Reload config**. After a reload error, it keeps the
  error visible and refreshes status for the same administrator. **Last
  reload** distinguishes a failed attempt from a rejected configuration.
  ([#179](https://github.com/kcosr/agent-access-broker/pull/179), [#209](https://github.com/kcosr/agent-access-broker/pull/209))

- The Broker prepares discovery schemas when it loads or changes a service.
  HTTP specs, service listings and HTTP MCP reuse them while checking current
  access. The Broker groups streamed JSON fragments and requests prompt TCP
  delivery on HTTP/2 connections. Stalled discovery responses release their
  request slots after the configured streaming idle timeout. Editing one import
  reuses the other [service records](docs/database.md) and their exact JSON
  lengths to reduce temporary memory and time spent checking the size limit.
  Grant changes can proceed during
  [import preparation](docs/imported-services.md#limits-and-admission).
  Restart paged discovery without a cursor after upgrading. JSON decimal
  parsing now preserves round trips. Rediscovery may show a change for a
  number that was previously rounded differently.
  ([#185](https://github.com/kcosr/agent-access-broker/pull/185), [#186](https://github.com/kcosr/agent-access-broker/pull/186), [#188](https://github.com/kcosr/agent-access-broker/pull/188), [#189](https://github.com/kcosr/agent-access-broker/pull/189))

### Fixed

- [Import service](docs/imported-services.md#administrative-workflow) waits for
  settings and preserves the open draft, including its service ID, adapter and
  selected file, when settings refresh. Retry failed reads in the dialog.
  ([#209](https://github.com/kcosr/agent-access-broker/pull/209))

- The portal reports temporary outages on empty or non-JSON HTTP 502, 503 and
  504 responses without signing out or repeating a change. Audit lists and
  timelines explain when the Broker configuration does not support queries.
  ([#209](https://github.com/kcosr/agent-access-broker/pull/209))

- Release request capacity after a gateway upload is refused and its
  upstream stops reading. The [upload cutoff](docs/design.md) also applies
  to HTTP/2 and preserves the normal upload deadline on early success.
  ([#203](https://github.com/kcosr/agent-access-broker/pull/203))

- Preserve rapid consecutive filter, search, and open-record changes in the
  portal Audit, Activity, and principal activity views, keep Clear filters
  working while a facet field is focused, and discard pending search drafts on
  Clear all or browser Back/Forward.
  ([#196](https://github.com/kcosr/agent-access-broker/pull/196), [#198](https://github.com/kcosr/agent-access-broker/pull/198), [#200](https://github.com/kcosr/agent-access-broker/pull/200))

- [Confluence page reads](docs/providers-confluence.md#page-properties-and-mentions)
  show visible properties tables inside supported migrated content in Markdown
  and text. Hidden blocks show a notice. Native ADF and storage retain them.
  ([#210](https://github.com/kcosr/agent-access-broker/pull/210))

- Restore [Confluence](docs/providers-confluence.md) page reads and attachment
  checks using REST v2. Review the [OAuth scopes](docs/providers-confluence.md#oauth-connections).
  Restart in-progress attachment listings without a token. Each response
  lists at most 250 attachments. Page views can return null author display
  names. Markdown and text request ADF when enabled, otherwise storage.
  A missing source leaves the body absent.
  ([#193](https://github.com/kcosr/agent-access-broker/pull/193))

- Preserve compatible queued invocations through managed import edits. Recheck
  current grants after waits and recalculate affected service rates without
  resetting unrelated queues or shared caps. See [imported services](docs/imported-services.md).
  ([#181](https://github.com/kcosr/agent-access-broker/pull/181))

## [0.3.0] - 2026-12-26

### Breaking Changes

- **Audit delivery is now deferred and best effort.** Ordinary operations can
  succeed without a stored record, including sign-in, credential issuance and
  local token release. Only the two administrative plaintext reveals require
  confirmation of an attempt when auditing is configured. Remove
  `audit.enqueue_timeout_ms` from copied configurations. Deployments based on
  the production sample change behavior even without that key. Replace
  readiness-based audit alerts with
  [delivery monitoring](docs/operator-guide.md#audit-operations) and review
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#173](https://github.com/kcosr/agent-access-broker/pull/173))

- **Review Jira `issue.view` access before upgrading.** Every view now returns
  nullable time totals that can include restricted worklogs. All views use
  sensitive delivery, including no-store responses and sensitive file receipts.
  See the [upgrade guide](docs/operator-guide.md#upgrade-and-rollback).
  ([#168](https://github.com/kcosr/agent-access-broker/pull/168))

- **Browser sign-in sessions now require a lifetime from `5m` to `90d` inclusive.**
  With browser sign-in enabled, adjust any out-of-range
  `[browser_auth].session_ttl` before upgrading. The default remains `8h`.
  See [browser configuration](docs/configuration.md#browser_auth).
  ([#164](https://github.com/kcosr/agent-access-broker/pull/164))

- **Managed-store migration `044_access_key_snapshots`.** New portal and administrator keys can be included in explicitly authorized, type-scoped exports. Existing keys keep their point lookup and can require reissue for export. See [the upgrade procedure](docs/operator-guide.md#upgrade-and-rollback) and [wire contract](docs/http-api.md#access-key-resolution-snapshots). ([#159](https://github.com/kcosr/agent-access-broker/pull/159))
- **Microsoft sign-in keeps assigned usernames.** Profile updates preserve
  the allocation and its keys. With directory integration off, a usable Microsoft
  email replaces an administrator's profile email edit at the next sign-in.
  Group overage clears Microsoft memberships and permits automatic retry with
  a valid renewal credential. Directory mode ignores token groups. Review
  transition deadlines and keep a local administrator available. A confirmed
  Microsoft block ends browser sessions and provider connections. Back up
  before migration `045_microsoft_directory`.
  [Upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#160](https://github.com/kcosr/agent-access-broker/pull/160))

- **Microsoft group renewal defaults to on for finite lifetimes.** With
  directory integration off, verify `offline_access` consent and encrypted
  token storage before upgrading. Users without a renewal credential sign
  in to the Broker with Microsoft before their existing deadline. Set
  `membership_renewal = false` to require sign-in at expiry (eight hours by
  default). With `external_membership_ttl = "never"`, omit renewal or set it
  to false. Fresh groups can then grant access indefinitely. Directory mode
  skips renewal consent and capture. Back up before migration
  `046_microsoft_membership_lifetime` and upgrade the portal with the Broker.
  [Microsoft membership renewal](docs/operator-guide.md#microsoft-membership-renewal).
  ([#163](https://github.com/kcosr/agent-access-broker/pull/163))

- **Application sign-in requires managed-store migrations
  `042_application_grants` and `043_application_client_ids`.**
  Back up before startup with `auto_migrate = true` and upgrade the Broker,
  CLI and portal together.
  Token and revocation requests without an `Authorization` header can now
  return 400. Rollback requires the matching pre-migration database,
  configuration, keys and executable. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#143](https://github.com/kcosr/agent-access-broker/pull/143), [#145](https://github.com/kcosr/agent-access-broker/pull/145))

- **Jira issue updates can edit multiple fields in one request.** Existing
  `issue.update` grants authorize supported standard fields and approved custom
  fields. Review grants and action-restricted tokens before upgrading and
  approve custom edit IDs under `update_allowed_field_ids`.
  [Jira edit grant upgrade](docs/operator-guide.md#upgrade-jira-issue-edit-grants)
  ([#118](https://github.com/kcosr/agent-access-broker/pull/118), [#142](https://github.com/kcosr/agent-access-broker/pull/142))

- **Gateway supplemental-action and compound scalar projection contracts.**
  SDK preflight returns typed forward/refusal outcomes with required actions;
  gateway authors must update to `GatewayPreflightOutcome`. Action metadata
  adds `supplementalTo`; compound effective entries add `projectionStatus` and
  omit `clauses`/`coverage` when `too_complex` means unknown. Upgrade Broker,
  CLI and portal together; token options retain constituent permissions and
  stored selections are unchanged. Audit adds host-owned `requiredActions`.
  See [gateway SDK](docs/provider-sdk.md#gateway-protocols) and
  [effective access](docs/resources.md#management-and-effective-access).
  ([#138](https://github.com/kcosr/agent-access-broker/pull/138))

- **Application keys add migration `041_application_access_keys` and remove
  the `origin_unsupported` inactive reason.** Back up before upgrading Broker
  and portal; rollback requires the matching pre-migration database and binary.
  Application IDs cannot begin with `aab_`. Consent reads now include
  `accessKeyTypes`, and `revokedTokens` counts ended application keys as well
  as Broker tokens. `liveTokenCount` counts live Broker tokens and application
  keys; each kind retains its own minting cap. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#135](https://github.com/kcosr/agent-access-broker/pull/135))

- **Administrator service-limit responses report `source` instead of `overridden`.**
  Update consumers to use `principal` for an account override, `service` for a
  service-specific limit, and `default` for the configured or built-in default.
  Caller-facing limits retain their existing response fields. The portal's
  Limits tab labels a service-specific limit "Service" instead of "Default".
  [Service limit responses](docs/http-api.md#per-principal-overrides)
  ([#134](https://github.com/kcosr/agent-access-broker/pull/134))

- **Rich bodies now use one `{format, value}` representation, with Markdown
  preferred by default on HTTP, CLI and both MCP transports.** This changes
  responses even for callers that send no format selector. Ordinary results
  remain JSON; update consumers of native body fields and `renderedBody`.
  Replace `readContentFormat`/`--read-content-format` with the strict
  `outputContentFormat`/`--output-content-format`; remove `responseFormat`,
  invocation `--output-format` and retired client settings. Upgrade the Broker,
  CLI/stdio and SDK consumers together for `agent-access.catalog.v3`,
  `agent-access.send.v2`, typed `bodyFields` and the new selected-content codec
  contracts. CLI invocation now requires an authenticated discovery identity,
  including against Brokers that permit anonymous direct HTTP invocation.
  Refresh MCP discovery and saved request files. Binary transfers
  and `spec --output-format json` retain their behavior. See the
  [upgrade instructions](docs/operator-guide.md#upgrade-and-rollback) and
  [response formats](docs/http-api.md).
  ([#123](https://github.com/kcosr/agent-access-broker/pull/123))

- **Confluence content grants add migrations `038_confluence_content_resources`
  and `039_resource_browser_urls`.**
  Back up first and upgrade Broker, CLI and portal together; rollback needs the
  matching pre-migration database. Resolve existing drafts before upgrading to
  typed-parent v5 handles. Page creation takes `parent: {kind, id}` or `parentUrl`,
  and the CLI uses `--parent-kind` with `--parent-id`. Access previews/options now
  distinguish unscoped, scalar and location authority; grant-selection previews
  require `credentialMode`. Service scope metadata declares
  `matching: "scalar"` or `"containment"`. SDK consumers must use the explicit scalar and
  containment contracts. See [content access](docs/confluence-content-access.md).
  Configure proof and scan limits under `[providers.confluence.content_access]`
  and `[providers.confluence.content_search]`. The latter's
  `max_encoded_request_target_bytes` defaults to 4096 for the complete composed
  search request, so previously accepted large queries or grant sets may now
  fail with `scope_unresolved`. Raise it only after qualifying the selected
  upstream route; the independent absolute-URI ceiling still applies.
  ([#122](https://github.com/kcosr/agent-access-broker/pull/122))

- **Access keys and usernames add managed-store migration
  `040_access_keys`.** Back up first and upgrade Broker and CLI together
  (the runtime catalog's `requiredFeature` gains `applications` and
  `access_keys`, which an older CLI does not parse); rollback requires the
  matching pre-migration database and binary. The migration gives each
  existing service account with a valid ID outside `aab_` its username and
  changes no other row. The new
  `[access_key_types.<id>]` table defines a type an access key may carry (a
  display name, an optional plain `description` people see, required ordered
  `lifetime_options` and `default_lifetime`, and `self_service`; it names no
  execution contexts), and
  `[usernames]` how people are named; reservation and confirmation lists require
  lower-case entries to match email-derived names. With `usernames.email_domains`
  set, a person's name follows their profile email unless an administrator
  sets it by hand: the Broker names a person at creation, renames them when
  an administrator changes their email, names them at a sign-in while they
  hold no name, and names existing accounts shortly after startup and
  reload; each change is recorded on its operation's audit record, and the
  startup and reload fill as `account_usernames.assigned`. A changed name ends the
  person's access keys. `PATCH /v1/admin/principals/{principal}` now
  answers `version_conflict` when it began before a reload. A service
  account can no longer be created under an ID a person holds as a
  username or that `[usernames]` lists. Static principal tokens, trusted caller
  credentials and imported identity tokens may no longer start with
  `aab_ak_`, and a stored identity token with that prefix fails readiness
  until it is replaced. A local sign-in that began before a reload now
  answers `version_conflict`. `BrokerConfig` has new
  `access_key_types` and `usernames` fields, and `HttpRouteSpec` gains the
  public `browser_session_only: bool` field, serialized as
  `browserSessionOnly` when true: downstream struct literals must supply it
  (`false` for a route that also takes a bearer token). Which access key types an account may
  hold is its `accessKeyTypes`, set per type on accounts
  (`{"allow":[...],"deny":[...]}`) and managed groups (`{"allow":[...]}`)
  through the principal access PATCH, group create and update, and
  `--access-key-types` on the matching CLI commands; principal detail
  reports the resolved `accessKeyTypePolicy`. No account or group is
  allowed any type until an administrator allows it, withdrawing a type stops
  existing tokens of it, and startup and reload refuse a configuration that
  drops an access key type a saved setting names, saying which type and
  which settings ([retiring a
  type](docs/administrator-guide.md#retire-an-access-key-type)). See
  [access key types](docs/configuration.md#access-key-types),
  [usernames](docs/configuration.md#usernames),
  [access key type settings](docs/roles.md#access-key-types) and the
  [database reference](docs/database.md#access-keys-and-usernames).
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127))

- **Application access adds managed-store migration `037_application_access`.**
  Back up first and upgrade Broker and CLI together; rollback requires the
  matching pre-migration database and binary. The migration changes no existing
  row. The runtime catalog gains the `account_management` route access for the
  new personal routes, listed only while an application is registered, which an
  older CLI cannot parse. Downstream code matching `ManagedStoreError` or
  `RouteAccess` exhaustively must handle the new variants, and `BrokerConfig`
  has a new `applications` field. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#113](https://github.com/kcosr/agent-access-broker/pull/113))

- **Microsoft enrollment adds managed-store migration `036_microsoft_enrollments`.**
  Back up first and upgrade Broker, CLI and portal together; rollback requires
  the matching pre-migration database and binary. Existing principals are marked
  processed without group backfill. For principals created after migration,
  initial local groups now apply once at the first Microsoft sign-in, including
  prepared, Object-ID-linked and established local accounts. Every successful
  Microsoft sign-in refreshes display name, potentially replacing an administrator
  edit. See
  [Microsoft onboarding](docs/administrator-guide.md#microsoft-onboarding).
  ([#108](https://github.com/kcosr/agent-access-broker/pull/108))

- **GitLab file views return metadata by default and readable text on request.**
  Replace `contentBase64`/`encoding` consumers with `includeContent: true` and
  `file.content`, checking `contentStatus` for included or omitted content.
  The typed CLI adds `--include-content` and `--max-content-bytes`; larger whole
  files require an explicit budget within the new `max_inline_text_bytes`
  ceiling. Upgrade the Broker and CLI together. See
  [repository file reads](docs/providers-gitlab-rest.md#repository-file-reads).
  ([#106](https://github.com/kcosr/agent-access-broker/pull/106))

- **Gateway services are omitted from ordinary agent discovery.** HTTP service
  and action lists/describes, CLI discovery, and HTTP/stdio MCP discovery helpers
  no longer advertise Git gateways or their policy actions. Direct ordinary
  lookups use the existing missing/not-visible response. Configure native Git
  clients with the gateway address supplied by an administrator. Credential and
  OAuth setup, policy/token management, audit, and explicit resource-access
  inspection for a known gateway remain available; Git traffic is unchanged.
  Gateway live queues and admission estimates are no longer exposed through
  describe; configured allowances remain in `/v1/me.serviceLimits` and
  administrator service-limits routes.
  ([#102](https://github.com/kcosr/agent-access-broker/pull/102))

- **Managed HTTP gateways add a managed-store migration.** Back up before
  applying `035_imported_gateway_routes` and upgrade the Broker, CLI and portal
  together. Existing imports retain their definitions and credentials; rollback
  across this schema change requires the pre-migration backup. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#104](https://github.com/kcosr/agent-access-broker/pull/104))

- **Gateway modules require explicit assembly selection.** Downstream assemblies
  using Git must link `agent-access-git-http` and select `GIT_HTTP_GATEWAY` with
  `BrokerComposition::builder().gateway(...)`. The standard assembly includes it.
  Keep upstream crate revisions aligned and regenerate the lockfile. Existing Git
  TOML, action IDs, resources and credentials keep their shapes; no stored-policy
  migration is required. Gateway configuration/protocol hooks now belong to the
  public SDK and module inventory has a `gateway` role. Connection consumer
  responses require `credentialVerificationSupported`; upgrade Broker, CLI and
  portal together. See [assembly selection](docs/downstream-assembly.md#selecting-modules)
  and [gateway authoring](docs/provider-sdk.md#gateway-protocols).
  ([#103](https://github.com/kcosr/agent-access-broker/pull/103))

- **Agent token issuance requires explicit context permission and a read-only choice.**
  Upgrade Broker, CLI and portal together. `agentTokenIssuance` is now a complete
  `{mode, allowedExecutionContexts}` object; scalar writes are rejected. Effective
  permission reports `{source, contexts}` with per-context modes and group IDs.
  Enabled modes require context selections; CLI management adds repeatable
  `--agent-token-issuance-context`. Back up before migrations
  `033_agent_token_issuance` and `034_agent_token_issuance_contexts`; apply 034 with
  the unchanged context registry so its atomic seed preserves existing permission.
  New accounts inherit, new groups are Disabled, and new registry values do not
  expand saved policies. Existing tokens retain their behavior. Agent-token issue
  and preview requests require `readOnly`; CLI issuance requires
  `--read-only true|false`. Downstream managed-store/test-support callers must
  supply the validated context registry and trusted identity authority for policy
  operations. Handle `ManagedStoreError::TokenIssuanceDenied { category }` in
  exhaustive matches; non-exhaustive `TokenIssuanceDenial` includes a context
  refusal. See
  [upgrade and collision recovery](docs/operator-guide.md#agent-token-issuance-upgrade).
  ([#97](https://github.com/kcosr/agent-access-broker/pull/97), [#99](https://github.com/kcosr/agent-access-broker/pull/99))

- **Jira and Confluence attachment downloads allow all media types by default.**
  This also widens downloads for existing configurations that omitted
  `attachments.media_types`, including callers whose read-only grants already
  authorize download actions. To deny every download, set
  `attachments.download_media_types = { allow = [] }` or remove the download
  actions from grants. The shared `attachments.media_types` key is rejected:
  move the upload list to `attachments.upload_media_types`, and set
  `attachments.download_media_types.allow` explicitly to retain a download
  allowlist. Download patterns support exact types, `type/*`, and `*/*`, with
  deny rules taking precedence. Every concrete metadata/response type must pass;
  matching types are no longer required, and generic octet-stream declarations
  beside a concrete type need no separate allow entry. Upload matching remains
  exact, with omission denying uploads; wildcard upload entries are rejected.
  Downstream SDK users must replace `AttachmentLimitsConfig.media_types` with
  `upload_media_types` and supply `download_media_types`, normally through
  `Default`. The new `MediaTypePolicyConfig` and `MediaTypeDeclaration` provide
  validation, classification, and staged `check_metadata`/`check_download`
  checks; see the [provider SDK](docs/provider-sdk.md).
  GitLab's upload and download policies are unchanged. See
  [attachment media policy](docs/configuration.md#jira-and-confluence-attachment-media-policy).
  ([#95](https://github.com/kcosr/agent-access-broker/pull/95))

- **Host and provider changes for optional reads.** Downstream hosts must set
  `AdmittedRequestParts.authorized_companion_reads` to the direct reads proved
  for the admitted resources in the selected mode, defaulting to an empty set.
  Providers check `companion_read_authorized(action)` for each read needed by
  an inclusion. Test builders use `authorize_companion_read(name)`. `ApiActionSpec`
  literals also require `companion_read_actions`; use an empty vector when the
  declaration is absent. Upgrade the CLI with the Broker for optional included
  comment bodies; their declared presence is now expressed by `bodyFields`.
  See [the provider SDK](docs/provider-sdk.md#companion-reads) and
  [presentation metadata](docs/http-api.md).
  ([#84](https://github.com/kcosr/agent-access-broker/pull/84), [#168](https://github.com/kcosr/agent-access-broker/pull/168))

- **Uploaded import documents add a managed-store migration.** Back up before
  applying `032_imported_source_documents` and upgrade the Broker, CLI and
  portal together. Existing imports are unchanged; rollback across this schema
  change requires the pre-migration backup. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#66](https://github.com/kcosr/agent-access-broker/pull/66))

- **Route and imported API additions require consumer updates.**
  `HttpRouteSpec` gains `request_body_kind` and `body_required`; downstream struct
  literals must supply `RequestBodyKind::Json` for ordinary JSON routes and an
  explicit required-body Boolean. HTTP catalog routes serialize that Boolean as
  `bodyRequired`; credential verification keeps its body optional.
  `ImportedActionDefinition`, exposed through the host's `test-support` API,
  gains the public `download: bool` field. Downstream struct literals must
  supply it (`false` preserves existing JSON actions), and exhaustive
  destructuring must include it or use `..`. `ImportedCredentialDelivery`
  gains `Basic`; update exhaustive matches to handle that delivery explicitly.
  `ImportedServiceRecord` gains `document` metadata; existing downstream struct
  literals must supply `None` when no uploaded source is retained.
  ([#64](https://github.com/kcosr/agent-access-broker/pull/64), [#66](https://github.com/kcosr/agent-access-broker/pull/66), [#108](https://github.com/kcosr/agent-access-broker/pull/108))

- **Resource-access discovery replaces resource listing.** Use MCP
  `resource_access_describe`, CLI `resource-access describe`, HTTP
  `/v1/services/{service}/resource-access`, and send operation
  `resource_access.describe` in place of `resources_list`, `resources list`,
  `/v1/services/{service}/resources`, and `resources.list`. Responses separate
  access by action/type from `registeredResources`, repeat access on every page,
  and optionally identify declared live listings. Update clients to use
  `registeredResources.items` and `registeredResources.nextCursor`; no aliases
  remain. Upgrade the CLI and Broker together and refresh MCP tool discovery.
  See [caller discovery](docs/resources.md#caller-discovery).
  ([#62](https://github.com/kcosr/agent-access-broker/pull/62))

- **CloudBees CI response-limit minimum.** Configurations with a CloudBees
  provider must set `limits.max_upstream_response_bytes` to at least 11491
  before upgrading, even if `job.list` is not granted. Smaller limits now fail
  configuration validation and startup. See [CloudBees configuration](docs/configuration.md#providerscloudbees_ci).
  ([#60](https://github.com/kcosr/agent-access-broker/pull/60))

- **Resource type metadata API additions require consumer updates.**
  `ImportedResourceTypeDeclaration`, exposed through the host's `test-support`
  API, gains the public `supports_exclusions` field. Downstream struct literals
  must supply it (`true` preserves existing behavior), and exhaustive
  destructuring must include it or use `..`. Deserializing SDK
  `ResourceTypeMetadata` now requires the `supportsExclusions` boolean, which
  the Broker always includes in resource-type listings and catalogs.
  ([#54](https://github.com/kcosr/agent-access-broker/pull/54))
- **Token types per connection.** `token_profile` is replaced by an optional
  `token_profiles` list. Without `oauth`, a connection whose services accept
  only one type needs none. `service_account_token_profiles` gives service
  accounts a different list. Credential targets and rows report
  `tokenProfiles[]`, and a put names its `profile` when several are accepted.
  See [connection token types](docs/operator-guide.md#connection-token-types).
  ([#55](https://github.com/kcosr/agent-access-broker/pull/55))
- **Atlassian routes follow the token type.** Classic tokens go to the site.
  Service-account, scoped and OAuth credentials go through `api.atlassian.com`.
  `cloud_id` must be a UUID, the allowlist must cover each credential's API
  bases, and list and search continuations are refused once. See
  [Atlassian registration](docs/oauth.md#atlassian-registration).
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53), [#55](https://github.com/kcosr/agent-access-broker/pull/55))
- **SDK:** `ServiceCredentialKinds` reports credential sources, and `per_user`
  and `new` are removed.
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53), [#55](https://github.com/kcosr/agent-access-broker/pull/55))

### Added

- [Personal account reads](docs/providers.md#personal-account-reads) expose the
  connected user's ID through `account.view` and the `account` command for
  Confluence, Jira and GitLab. Each requires a separate personal grant.
  The grant editor separates actions with and without resources.
  Confluence searches now accept `currentUser()` with personal credentials
  and record `queryAstVersion` 4 in audit data.
  Provider authors can read the OAuth subject through `DelegatedAccess::subject_id`.
  ([#172](https://github.com/kcosr/agent-access-broker/pull/172))

- `agent-access admin principals identity-token set` accepts an exact token
  from `--identity-token-env NAME`. Both HTTPS listeners can read certificate
  and private key file paths from [named variables](docs/configuration.md#listener-transport).
  ([#171](https://github.com/kcosr/agent-access-broker/pull/171))

- **Jira worklogs.** Grant `worklog.list` for time entries and `worklog.view`
  for individual entries and notes. With both grants, request the first page
  alongside an issue using `includeWorklogs` or `--include-worklogs`.
  Grant `worklog.search` to find candidate issues by worklog date, author or
  note. Use this action to keep query operands out of audit.
  Grant `worklog.add`, `worklog.update` and `worklog.delete` separately on
  personal connections. Jira controls access to other authors' entries.
  See [worklog permissions and paging](docs/providers-jira.md#issue-worklogs).
  ([#168](https://github.com/kcosr/agent-access-broker/pull/168))
- **Optional Microsoft Entra directory integration.** Enable `directory_enabled`
  to pick users and security groups in the portal, verify identities before binding,
  and preview group members. The portal flags disabled users before linking and
  reports username changes and keys ended by the link. If every qualifying mapping
  changes during a first sign-in, add or link, retry the operation. Broker saves the
  account change only when its membership check completes. The CLI accepts
  `admin principals create --microsoft-user-object-id`. The existing sign-in
  registration needs the `User.Read.All` and `GroupMember.Read.All` application
  permissions with administrator consent.
  ([#160](https://github.com/kcosr/agent-access-broker/pull/160))

- **Linked-group access and account status follow Entra while directory integration is on.**
  The hourly refresh reconciles membership for existing accounts and access keys,
  updates names and emails, and blocks disabled or deleted users. Administrators
  can refresh a group immediately and keep a blocked user disabled locally after
  Microsoft restores the account. When lists disagree about whether a person is enabled,
  a successful list that omits them still removes its membership. A pass that cannot reach Microsoft retries
  after five minutes or the configured interval if shorter. Account checks continue when Graph
  refuses a group read. If Graph refuses an individual account read, the timer stops starting
  further account reads for that pass. Existing local members remain, and linked
  groups refuse new manual members. Turning the feature off restores membership
  expiry and configured renewal. When the last administrator is blocked,
  signed-in users see a general notice. Operators can temporarily promote an
  existing active user in the managed store. [Recovery procedure](docs/operator-guide.md#management-bootstrap).
  [Administrator guide](docs/administrator-guide.md#microsoft-onboarding).
  ([#160](https://github.com/kcosr/agent-access-broker/pull/160))

- **Android client with optional SOCKS5 proxy.** The Android app
  (`dev.agentaccess.broker`) opens the Broker portal (`/ui`), supports an
  optional unauthenticated SOCKS5 proxy, includes a launcher shortcut to reopen
  connection settings, and uses the Bastion adaptive launcher icon. Local and
  Microsoft Entra ID portal sign-in work in the app; pop-up-based OAuth
  credential connections remain in a standard browser. See
  [apps/android/README.md](apps/android/README.md).
  ([#151](https://github.com/kcosr/agent-access-broker/pull/151))

- **The portal works on phones.** Below 900px one bar shows the section,
  search and the Account menu, and Menu opens a full-screen sheet with the
  space switch, the space's sections, status, theme, System and the page's
  filters. Row details open full screen, and tables and settings fit the
  screen.
  ([#150](https://github.com/kcosr/agent-access-broker/pull/150))

- **Jira issue watchers.** Search for people who can view an issue, list its
  visible watchers, and add or remove up to ten accounts per call. Each action
  has its own project grant. [Watcher permissions and results](docs/providers-jira.md#issue-watchers)
  ([#149](https://github.com/kcosr/agent-access-broker/pull/149))

- **Independent Jira custom-field defaults for create and update.**
  `update_default_policy` and `create_default_policy` default to `"deny"`
  with allowed field IDs. Operators can set either to `"allow"` with
  `update_denied_field_ids` or `create_denied_field_ids` as exceptions.
  Action details show the active policy and its list. See
  [Jira provider configuration](docs/configuration.md#providersjira).
  ([#146](https://github.com/kcosr/agent-access-broker/pull/146))

- **MCP sign-in for installed applications.** Register with
  `client_type = "public"` and use `client_id_url` for applications that
  present their own client address. Public registrations can omit return
  addresses to allow local returns. Enable `[unlisted_applications]` for
  clients with otherwise unclaimed IDs and shared limits. Clients discover
  sign-in from the MCP endpoint, and applications can set their own MCP
  presentation defaults. The portal shows an unlisted program's client ID
  as unverified at approval. People and administrators can list and remove
  individual sign-ins in the portal or API, and administrators can use the
  CLI. See
  [MCP sign-in](docs/mcp.md#sign-in-from-an-mcp-client) and
  [application access](docs/applications.md#managing-access).
  ([#143](https://github.com/kcosr/agent-access-broker/pull/143), [#145](https://github.com/kcosr/agent-access-broker/pull/145))

- **GitLab bounded job logs.** Grant `job.trace.read` to let agents diagnose
  failed jobs with a bounded text tail over HTTP or stdio MCP and the CLI.
  [GitLab job trace reads](docs/providers-gitlab-rest.md#bounded-job-trace-reads).
  ([#139](https://github.com/kcosr/agent-access-broker/pull/139))
- **Jira create-field discovery and typed writes.** Inspect the fields
  Jira reports for a project and issue type with `issue_type.fields.list`.
  Existing `issue.create` grants and action-capable tokens cover priority,
  labels, assignee, due date, components, affected versions, and fix versions
  in their authorized projects. Supply supported custom fields using
  `customFields` or `jira issue create --custom-fields-file`.
  [Jira create-field metadata](docs/providers-jira.md#create-field-metadata).
  ([#139](https://github.com/kcosr/agent-access-broker/pull/139), [#140](https://github.com/kcosr/agent-access-broker/pull/140), [#141](https://github.com/kcosr/agent-access-broker/pull/141))

- **Repository-scoped Git tag creation.** `repo.tag.create` supplements
  `repo.push` on the same repository with matching independently winning
  credential modes. Existing grants and explicit tokens gain no tag authority
  automatically; tag replacement and deletion remain forbidden. Complete
  structural command inventories precede supplemental authorization and local
  refusals, while each POST keeps one credential and counted lifecycle. See
  [Git permissions](docs/git-http-gateway.md#actions-and-authentication).
  ([#138](https://github.com/kcosr/agent-access-broker/pull/138))

- **CloudBees CI credential verification.** Verify a saved username and API
  token against a granted job on a configured controller through the portal,
  CLI, or HTTP API. Include the controller identity and job endpoints when
  using a narrow upstream allowlist.
  [Verify job access](docs/providers-cloudbees-ci.md#verify-job-access)
  ([#137](https://github.com/kcosr/agent-access-broker/pull/137))

- **SDK:** Native providers can declare paired `controller` and `job`
  verification inputs with `CredentialDescriptor::with_job_verification` and
  implement `Provider::verify_job_credential` for the probe. Descriptor
  validation reserves both inputs for providers that declare a job verification
  scope.
  [Credential verification](docs/provider-sdk.md#credential-verification)
  ([#137](https://github.com/kcosr/agent-access-broker/pull/137))

- **SonarQube Server project access.** Use a shared or portal-managed personal
  SonarQube User token and grant individual actions on `sonarqube_project`
  resources to read project metadata, quality gates, measures, and issues.
  Verify a saved personal token's Browse access on a granted private project
  through the portal, CLI, or HTTP API.
  Issue reads include MQR impacts, and searches paginate within one project.
  Separate write grants allow issue comments and the `accept`, `falsepositive`,
  and `reopen` transitions. See [SonarQube setup](docs/providers-sonarqube.md).
  ([#136](https://github.com/kcosr/agent-access-broker/pull/136))

- **SDK:** Native providers can declare a project credential probe with
  `CredentialDescriptor::with_project_verification` and implement
  `Provider::verify_project_credential`. The `projectKey` verification input
  is reserved for descriptors that declare a project verification scope.
  [Credential verification](docs/provider-sdk.md#credential-verification)
  ([#136](https://github.com/kcosr/agent-access-broker/pull/136))

- **Registered applications can mint short-lived access keys and inspect or
  revoke their own keys and Broker tokens.** Registration `access_key_types`
  controls the currently eligible types; consent displays them. Broker-tools
  keys support trusted fingerprint forwarding for HTTP invocation, discovery
  and opted-in gateways within current application limits. Raw keys remain
  refused as Broker credentials; HTTP MCP and management refuse forwarded keys.
  See [application access](docs/applications.md) for resources, caps, status
  and lifecycle.
  ([#135](https://github.com/kcosr/agent-access-broker/pull/135))

- **Local identity-token helper.** Linux deployments can enable the
  `[local_socket]` peer-credential listener with `operations = ["identity_token"]`.
  `agent-access identity-token` returns only the calling OS user’s human identity
  token; UID/name round trips, exact stored usernames and account standing are
  checked. Admitted complete operations are audited without the secret;
  per-UID connection and request bounds reject excess load without audit floods,
  and incomplete connections write no operation record. Global connection-pool
  and UID-table saturation each log at most one secret-free warning per minute;
  store and decryption failures answer 503 and log a secret-free error.
  The budgets apply per kernel UID; operators must review multi-UID delegation.
  Accept failures retry without stopping the Broker. Configure a Broker-owned
  runtime directory and review OS account offboarding before enabling it. All
  socket settings require restart; `serve --local-socket`
  overrides its path. The helper’s `--socket` overrides
  `/run/agent-access-broker/local.sock`. See
  [local operations](docs/operator-guide.md#local-peer-credential-socket), including
  recovery when a crash leaves a stale socket.
  ([#129](https://github.com/kcosr/agent-access-broker/pull/129))

- **Credential resolution.** A trusted caller with the new
  `allow_access_key_resolution` capability asks whose access key a value is with
  `POST /v1/access-keys/resolve` and receives the subject, local groups and
  access key types of an active token. A stored inactive key returns its ID,
  current usable owner (or null) and reason for the resolving service's logs;
  unknown keys return only `active: false`, and malformed HTTP requests remain
  400. The route spends no other route's budget. Every request runs in its own pool
  (`limits.max_concurrent_access_key_resolutions`), of which one caller holds at most
  `limits.max_concurrent_access_key_resolutions_per_caller`; its per-caller rate
  (`limits.access_key_resolutions_per_caller_per_minute`) counts only keys
  no store holds, malformed requests and failed lookups, and a request
  refused by the pool or a rate answers 429 without an audit record.
  Resolution identifies a key and decides nothing about a request: no outcome
  writes an audit record or depends on audit-store availability. The resolving
  service logs its decisions and refusals; issue, revoke, settings and username
  changes stay audited, and coarse access-key last-used updates remain. The
  independent `allow_identity_token_resolution` capability accepts an identity
  token fingerprint on the same route and returns its human username and local
  groups, or a stored-inactive owner and reason without key fields. Only the
  bare inactive answer counts as unknown. Upgrade resolving services first
  to handle up to 256 distinct active groups and 64 KiB per answer, including
  answers in snapshots. Otherwise valid credentials previously blocked only by
  the 64-group limit can work again without reissue. See
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  Identity-token resolution and the
  local helper require managed identity/storage and credential encryption, not
  `[broker_tokens]`; without it, `identity.mode = "required"` or `"optional"`
  still needs a trusted caller that forwards or asserts identity, otherwise the
  Broker must run in anonymous mode (see
  [conditional requirements](docs/configuration.md#conditional-requirements)).
  Operational logging
  keeps Broker failures at ERROR and ordinary refusals at INFO. Each
  type in the answer is exactly `{name, validUntil}`.
  `BrokerConfig`, `TrustedCallerConfig` and `LimitsConfig` have new fields, and the SDK
  `ReasonCode` gains `broker_caller_identity_token_resolution_denied`,
  `broker_caller_access_key_resolution_denied`,
  `broker_account_username_conflict`, `broker_account_username_denied`,
  `broker_account_username_not_found`, `broker_access_key_denied`,
  `broker_access_key_not_found` and `broker_access_key_answer_too_large`. See
  [access key resolution](docs/http-api.md#access-key-resolution).
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127), [#129](https://github.com/kcosr/agent-access-broker/pull/129), [#162](https://github.com/kcosr/agent-access-broker/pull/162))

- **Username and access key administration.** Administrators view each
  account's username, choose whether it follows the email or is set by
  hand, set or remove it, and confirm a listed name
  (`/v1/admin/account-usernames`, `/v1/admin/principals/{principal}/account-username`,
  `agent-access admin usernames`); principal detail reports the name, its
  mode and its state; they issue access
  keys for people and service accounts, including types people cannot
  create themselves, and list and revoke any
  (`/v1/admin/access-keys`, `agent-access admin access-keys`); and list
  the configured types (`agent-access admin access-key-types list`). A signed-in
  person lists, creates and revokes their own access keys at
  `/v1/access-keys` from a browser session, independently of self-service;
  the catalog marks those routes `browserSessionOnly` and offers them to a
  browser session only. Both issuance routes require a `lifetime` offered by
  every selected type, matched by duration or the literal `never`; a missing
  lifetime has no server default. Type views expose `lifetimeOptions` and
  `defaultLifetime`, and the portal offers their intersection, preserving a
  manual choice while it remains offered. Malformed lifetime strings return
  `input_invalid`; well-formed choices outside a selected type's list return
  `lifetime_not_offered`. A key issued
  with `never` has a null `expiresAt`; its type's `validUntil` is null only
  when that type also has an unlimited maximum. Changing options can shorten
  existing type access from the key's mint time without changing its expiry.
  A username reports what the saved email gives and how many live keys a
  change of name would end; a change of mode, name or email answers with
  what it did (`accountUsernameChange`); a listed key names each type it
  carries and whether it still holds it; and a person's options name the
  problem only an administrator can remove. No key is issued for an
  account whose keys could not resolve (disabled, identity access paused,
  no usable username, more than 256 distinct active groups): both mints refuse with
  the code the account's keys list as their status. Accounts may hold at most
  100 unrevoked, unexpired keys across origins; both lists return bounded pages
  with `limit` and `nextCursor`.
  See [usernames and access keys](docs/http-api.md#usernames-and-access-keys)
  and the [administrator guide](docs/administrator-guide.md#usernames-and-access-keys).
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127), [#162](https://github.com/kcosr/agent-access-broker/pull/162))

- **Portal screens for access keys and usernames.** **My access > Keys** lists
  a person's access keys with what each gives access to, issues one on its own
  page and shows it once, and revokes; it appears when the person can issue a
  type or holds a key, independently of self-service, and otherwise says what
  an administrator must fix. Administrators set a person's username on
  **Overview**, choose per access key type whether an account follows its
  groups, allows or denies it, choose the types a group allows, list the
  configured types under **Catalog > Access key types**, and list, issue and
  revoke an account's keys on its **Keys** tab, which says why when no key of
  the account can work. Expiry sorting treats a key without expiry as latest,
  and the lifetime hint identifies a selected type that is no longer offered.
  List search, filters, counts and sorting apply to the current page, with
  controls to navigate previous and next pages. Refreshing a refused lifetime keeps a still-offered choice and its error;
  selecting an available replacement clears that lifetime error.
  **Tokens** now uses a ticket
  icon. See the [portal guide](docs/portal-guide/user.md#10-issue-and-revoke-an-access-key).
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127))

- **Action output schemas make result fields discoverable.** Catalog actions
  expose provider `resultSchemas`; OpenAPI types their response envelopes, and
  MCP clients can opt into `outputSchema` with HTTP `outputSchemas=on` or stdio
  `--output-schemas on` (built-in `off`). Configure `[mcp].output_schemas`
  in Broker TOML for HTTP or client TOML for stdio; explicit options win.
  HTTP defaults reload per request; stdio defaults stay fixed until restart.
  Older binaries require removing the new TOML keys before rollback.
  Schemas describe selected rich-text
  bodies, failures and file receipts without changing invocation results, and
  combine with content preferences and optional text copies. Readiness and
  import publication budgets include output schemas regardless of connection
  selection; operators who lowered `mcp.max_catalog_bytes` should re-check
  scoped readiness after upgrading. Provider authors declare and test payload
  schemas through the SDK. See
  [output schemas](docs/mcp.md#output-schemas) and
  [provider result schemas](docs/provider-sdk.md#result-schemas).
  ([#111](https://github.com/kcosr/agent-access-broker/pull/111),
  [#112](https://github.com/kcosr/agent-access-broker/pull/112),
  [#119](https://github.com/kcosr/agent-access-broker/pull/119))

- **MCP clients can omit the duplicate text copy** with HTTP
  `includeTextCopy=false` or stdio `mcp serve --include-text-copy=false`.
  Configure `[mcp].include_text_copy` separately in Broker or client TOML;
  explicit URL/CLI options win over those defaults (built-in `true`). Tool
  results retain complete `structuredContent`,
  error flags and metadata, including helpers, failures and file receipts.
  Stdio local tool errors now also report their message at
  `structuredContent.error.message` in both modes.
  HTTP combines the option with `preferredOutputContentFormat` per request;
  response limits count only the content emitted. See
  [MCP text copies](docs/mcp.md#tool-result-text-copies).
  ([#119](https://github.com/kcosr/agent-access-broker/pull/119),
  [#124](https://github.com/kcosr/agent-access-broker/pull/124))

- **Output-content preferences** can be set per native service, client or MCP
  connection. The first applicable preference selects a supported concrete
  format or the action's declared native format; an explicit per-call selector
  is strict. HTTP MCP accepts `preferredOutputContentFormat` on each request,
  and stdio accepts `--preferred-output-content-format`. See
  [configuration](docs/configuration.md) and [MCP](docs/mcp.md).
  ([#123](https://github.com/kcosr/agent-access-broker/pull/123))

- **Confluence grants and token restrictions cover exact pages/blogs and page or
  folder subtrees.** Content identities bind site, kind and ID and follow external
  cross-space moves; subtree membership uses current ancestry. The portal infers
  content type/service from a URL, defaults new page locations to page-and-descendant
  coverage in a two-option dropdown and normalizes on Save. Cancel discards the
  whole resource edit; existing resources retain their saved coverage. Folder URLs
  accept their optional title suffix. Content resources
  retain the browser URL as optional navigation metadata, linked beneath the name
  and coverage in the grant builder and correctable offline without changing the
  target. HTTP `browserUrl`, TOML
  `browser_url` and CLI `--browser-url` preserve it; URLs stay out of audit
  snapshots, agent discovery and token options. Standalone space-key
  and all-spaces editing remain available. Bounded location checks apply across
  reads, writes, creation, moves, drafts, comments,
  attachments and content-constrained search. Such searches add current metadata
  reads and can fail while a restricted/deleted index candidate remains visible;
  pure scalar-space searches retain their indexed path. Search preserves every
  policy exclusion upstream and checks results before release. Conditional
  space/content mixed-mode overlap is resolved at invocation, and protected move
  diagnostics identify the required configured root or proof-budget exhaustion. See [content access](docs/confluence-content-access.md).
  ([#122](https://github.com/kcosr/agent-access-broker/pull/122))

- **Jira issue workflow transitions.** Discover available transitions and apply
  one selected transition with independent project grants and typed CLI commands.
  Optional issue/status guards and resolution IDs support basic workflow changes;
  readback reports the observed status and uncertain writes remain unsafe to retry.
  See [Jira transitions](docs/providers-jira.md#issue-workflow-transitions).
  ([#121](https://github.com/kcosr/agent-access-broker/pull/121))

- **Administrators can inspect and disconnect personal OAuth connections.**
  Administrators and auditors see current status and nonsecret connected-account
  metadata in Credentials; only administrators can disconnect, using the same
  confirmation and revocation reporting as the owner. Cleanup remains available
  after grant loss or with self-service disabled. Connect/reconnect remains with
  the user. See [OAuth administration](docs/oauth.md#administrator-management-api).
  ([#120](https://github.com/kcosr/agent-access-broker/pull/120))

- **OpenAPI Actions/tools imports support anonymous upstream access.** Choose
  Anonymous upstream in the portal or supply an empty `executionBindings` array
  without a security scheme. Broker authentication, grants and audit still apply;
  authenticated imports never fall back when credentials are missing. See
  [OpenAPI imports](docs/imported-openapi.md).
  ([#117](https://github.com/kcosr/agent-access-broker/pull/117))

- **Optional native HTTPS on the main and gateway listeners.** Configure each
  listener independently with an operator-provided PEM certificate chain and
  private key. HTTPS supports TLS 1.2/1.3 and HTTP/1.1 or HTTP/2; certificate replacements
  activate through configuration reload, with failed admission preserving the
  active identities. See [listener TLS](docs/operator-guide.md#listener-tls).
  ([#115](https://github.com/kcosr/agent-access-broker/pull/115))

- **Applications connect with OAuth instead of pasted tokens.** An operator
  registers a client application in `[applications.<id>]`; a person approves it
  once in their browser, and the application then obtains short-lived
  `agent_invoke` tokens for them with the authorization-code flow (PKCE,
  `client_secret_basic`, non-rotating refresh tokens, RFC 8414 metadata and
  RFC 7009 revocation). Connecting needs neither self-service nor token-issuance
  permission. The operator sets each application's level (`none`, `read_only`,
  `read_write`); administrators make one person's access read-only, disable it
  or remove it with `admin principals application-access` or the matching
  routes, which ends its tokens at once; a person or the application can end
  the consent but not lift those restrictions. A reload or restart under a
  narrower registration ends the tokens it no longer mints, and the Broker does
  not start when it cannot. Application tokens
  are not listed individually and are deleted 7 days after they end. In the
  portal, the person approves or declines on a dedicated page, reviews and
  removes their applications under **Account > Applications**, and
  administrators manage each application as a row of the person's **Access
  paths**; the **Reload config** notice names the application tokens a reload
  ended. See [applications](docs/applications.md).
  ([#113](https://github.com/kcosr/agent-access-broker/pull/113))

- **Prepare Microsoft users by email.** The portal's **Create user** defaults to
  required Microsoft email, optional display name and access settings, with a
  server-generated `usr-<UUIDv4>` principal ID. **Create a local account instead**
  explicitly selects username and local-password setup; service-account creation
  keeps explicit IDs. Unavailable Microsoft enrollment explains the limitation
  without selecting local creation. Administrators can prepare access before the
  first validated matching sign-in. The CLI adds `--microsoft-enrollment-email`
  and `login-methods oidc enrollment` inspect/create/update/cancel operations.
  HTTP creation with `microsoftEnrollment` and CLI creation with
  `--microsoft-enrollment-email` must omit the principal ID and use the generated
  `result.principalId` for later operations. Creation without enrollment requires
  an explicit ID. The portal shows pending enrollment separately from profile
  email. Binding
  consumes the reservation and preserves the principal without a later approval,
  directory lookup or automatic token distribution. Paused providers permit
  preparation. Login audit adds
  `enrollmentId` and `tenantId` when pending enrollment is consumed, plus
  `displayNameUpdated`; it preserves `jitCreated` and records actual initial
  memberships in `autoEnrolledGroupIds`. `config.status` adds the
  `microsoftEnrollment` availability/tenant object for administrative preparation.
  See the [HTTP API](docs/http-api.md).
  ([#108](https://github.com/kcosr/agent-access-broker/pull/108), [#109](https://github.com/kcosr/agent-access-broker/pull/109))

- **Managed OpenAPI HTTP gateways.** Administrators can import bounded Swagger
  2.0 and OpenAPI 3.1 documents by URL or upload, choose immutable Actions/tools
  or HTTP gateway exposure, review and accept operations, and authorize native
  HTTP clients with whole-operation grants. Operator
  `[imports.gateway_bindings.<service>]` entries pin each service's Broker hosts
  and upstream endpoint. Gateway execution supports explicitly selected anonymous
  access with no execution bindings, or static Basic, bearer or header API-key
  bindings. MCP imports require execution credential bindings.
  Gateway response declarations accept concrete media types and `*/*` or `type/*`
  ranges as review metadata while preserving raw upstream bytes and content type.
  Newly accepted wildcard plans require a compatible Broker; see
  [gateway rollback requirements](docs/imported-openapi.md#gateway-response-media-and-rollback).
  Refresh retains literal route guards and quarantines changed or missing
  accepted operations. Import lists include safe `gatewayBindings` choices;
  gateway services report `scopedMcp: null` and expose no invoke or MCP tools.
  The portal shows raw-body limits and verification eligibility while preserving
  eligible Git and mixed-connection probes. HTTP traces record extension methods
  as `OTHER` to keep caller-supplied method text out of diagnostics. See
  [managed gateway imports](docs/imported-services.md#openapi-http-gateway-imports)
  and the [HTTP gateway setup guide](docs/http-gateway-setup.md).
  ([#104](https://github.com/kcosr/agent-access-broker/pull/104), [#105](https://github.com/kcosr/agent-access-broker/pull/105), [#117](https://github.com/kcosr/agent-access-broker/pull/117))

- **Context-limited account/group issuance and read-only agent tokens.** A mode
  dropdown and dynamic context checklist define each enabled policy. Explicit
  account overrides replace group permission; inheritance resolves the most
  permissive active group separately in each context. Personal issuance requires
  permission in every selected context and is read-only if any selected context
  requires it. Read-only tokens can follow current grants and future reads while
  blocking writes; permission changes leave existing tokens and MCP sessions
  unchanged. Portal forms preserve stale drafts for explicit correction and warn
  about observed concurrent edits. Administrative issuance stays independent.
  SDK `ReasonCode::TokenIssuanceDenied`
  adds the host-only HTTP 403 reason `token_issuance_denied`. See
  [issuance rules](docs/roles.md#agent-token-issuance).
  ([#97](https://github.com/kcosr/agent-access-broker/pull/97), [#99](https://github.com/kcosr/agent-access-broker/pull/99))

- **Jira parent filters and Jira/Confluence search exclusions and text negation.** JQL `project`
  and `key`/`issuekey`, and CQL `space` and `id`/`content.id`, accept `!=` and
  `NOT IN` within effective access. Jira `summary`, `description`, and compatible
  custom fields accept `!~`; Confluence `title` and `text` accept it for pages and
  blogs. Jira searchable-field discovery reports operators only when upstream
  supports them. Jira `parent` accepts `=`, `!=`, `IN`, and `NOT IN` with issue
  keys or numeric IDs, filtering direct children within search authority. Parent
  operands may confirm relationships outside Broker project access without
  parent lookups or added result metadata.
  Jira queries made only of project/key/parent exclusions and text negation require a
  finite project scope or an additional filter. Confluence queries put the fixed
  positive content type first while preserving policy restrictions and grouped
  caller filters. See [Jira search](docs/providers-jira.md) and
  [Confluence search](docs/providers-confluence.md).
  ([#94](https://github.com/kcosr/agent-access-broker/pull/94), [#96](https://github.com/kcosr/agent-access-broker/pull/96), [#100](https://github.com/kcosr/agent-access-broker/pull/100))

- **Jira comment bodies in batches.** `issue.view` accepts `includeComments`
  (`jira issue view --include-comments`) for one chronological page of full
  comment and reply bodies. `comment.list` remains metadata-only by default;
  `includeBodies` (`jira issue comment list --include-bodies`) adds full bodies
  with explicit continuation and bounded page bytes. Native SDK companion-read
  declarations and host proofs preserve existing comment-body permissions and
  credential modes, so existing grants gain no additional disclosure. See
  [comment reads](docs/providers-jira.md#reading-comment-bodies).
  ([#84](https://github.com/kcosr/agent-access-broker/pull/84))

- **Audit records show what a request concerned.** Invocation audit records
  carry `auditInputs`: the supplied values of the few inputs each action opts
  in, such as its project, issue, path, search query or a title supplied on
  create, under display labels. Each value keeps at most 1 KiB, is searchable,
  and appears first in the portal's audit Summary under **Inputs**. Content
  bodies, comments, messages, file contents and credentials are never recorded.
  The Summary also shows principal and group display names, gives each resource
  scope and object ID its own row, keeps request identifiers under **Details**,
  and no longer repeats the header's decision, reason and context.
  Provider authors declare inputs with `ActionDescriptor::audit_input`; command
  manifests add an action-level `audit` list, which a Broker before this
  release refuses on rollback. See [audit records](docs/design.md) and
  [command imports](docs/command-imports.md#audit-and-logs).
  ([#69](https://github.com/kcosr/agent-access-broker/pull/69))

- **Swagger imports, document uploads and shared OpenAPI request support.** Swagger 2.0 JSON
  and OpenAPI 3.1 JSON share reviewed actions, Basic credentials and scalar
  URL-encoded forms through CLI, HTTP MCP and stdio MCP. Credential forms use
  server-derived input policies; Basic usernames and secrets preserve spaces
  and Unicode. Definition-fetch and execution credentials remain independent.
  Choose an approved document URL or upload a JSON file in the portal or CLI.
  Uploaded sources are retained for offline refresh; validated replacements
  atomically create a review preview and quarantine changed actions, while
  failed uploads preserve the prior source and accepted generation.
  See [OpenAPI and Swagger imports](docs/imported-openapi.md). Accepted Basic or
  form definitions require a compatible backup or removal through the newer
  Broker before rollback to a binary without those capabilities.
  ([#66](https://github.com/kcosr/agent-access-broker/pull/66))

- **Bounded invocation waiting, shared service caps and live limits.** Optional
  `[limits.invocations.aggregate.<service>]` caps combined admissions across
  callers while personal limits still apply. Native, imported and command-backed
  services and Git gateway pack POSTs share the same process-local enforcement.
  Optional `max_wait` retains each caller's FIFO within existing request capacity
  and takes turns among eligible callers; changed forecasts can refuse a queued
  request before its deadline. Service describe reports shared policy and joint admission estimates;
  the portal displays TOML caps read-only. Imported TOML waits and aggregate caps
  survive catalog edits alongside managed personal requests/window settings.
  Admission `limitScope` can now be `service` in error results,
  `providerAudit.rateLimit` and `request_limited` events, distinct from upstream
  throttling's `upstream` scope. Messages distinguish `for this principal` from
  `Shared rate limit reached` with an allowance `across all principals`. See
  [invocation limits](docs/configuration.md#service-invocation-limits).
  ([#67](https://github.com/kcosr/agent-access-broker/pull/67), [#98](https://github.com/kcosr/agent-access-broker/pull/98))

- **Configurable CLI and stdio MCP request timeout.** Set
  `[service].request_timeout_ms` to allow waiting plus execution; the default
  remains 30000 and download body idle timeout remains 30 seconds. Timeouts can
  leave a request queued or executing, so reconcile mutations before retrying.
  See [client timeouts](docs/cli.md#outbound-request-construction-and-timeouts).
  ([#67](https://github.com/kcosr/agent-access-broker/pull/67))

- **Jira project and search-field discovery.** The read-only `project.view`
  action and `jira project view` command describe an authorized project,
  its searchable fields and optional project metadata. Issue search accepts
  stable custom-field references such as `cf[12345]` with bounded operators,
  preserving project restrictions. See [project discovery](docs/providers-jira.md#project-details-and-searchable-fields).
  ([#65](https://github.com/kcosr/agent-access-broker/pull/65))

- **Command file downloads and generic invocation.** Reviewed commands can
  declare `download: true` when the operator sets an explicit `max_download_bytes`.
  `invoke --output`, JSON `send` and local stdio MCP verify and atomically save
  native and imported downloads with metadata receipts. HTTP MCP retains action
  detail but excludes executable downloads. See [command downloads](docs/command-imports.md#download-responses).
  Accepted download definitions require a compatible backup or removal through
  the newer Broker before rollback; an older reader rejects the containing service.
  ([#64](https://github.com/kcosr/agent-access-broker/pull/64))

- **Live resource listing.** Separately grantable, read-only GitLab/Jira
  `project.list`, Confluence `space.list`, and CloudBees CI `job.list` actions
  enumerate authorized live resources through typed CLI and MCP/HTTP surfaces.
  Bounded scans, confidential continuations, and explicit completion status
  preserve filtering; each listing has independent grants and credentials.
  Jira, Confluence, and CloudBees CI add provider `listing` configuration;
  [CloudBees configuration](docs/configuration.md#providerscloudbees_ci) also
  requires the response minimum above. All four actions are eligible for
  separately granted read-only trusted-identity paths. Explicit SDK `listing_of(ResourceType)` and
  command-manifest `listingOf` metadata let generic resource-access discovery
  advertise available enumeration actions. MCP/OpenAPI imports remain unscoped.
  See [caller discovery](docs/resources.md#caller-discovery) and the provider guides.
  ([#56](https://github.com/kcosr/agent-access-broker/pull/56), [#58](https://github.com/kcosr/agent-access-broker/pull/58), [#59](https://github.com/kcosr/agent-access-broker/pull/59), [#60](https://github.com/kcosr/agent-access-broker/pull/60), [#62](https://github.com/kcosr/agent-access-broker/pull/62))

- **Richer Jira issue views.** `issue.view` returns resolution, dates, components,
  versions, status category, and supported named custom fields, including Labels,
  in typed JSON and readable Markdown. Custom fields have explicit unsupported
  or withheld markers and rich-text companions. Callers with effective all-project
  access in the selected credential mode now also receive embedded parent and
  subtask metadata under the existing issue-link disclosure rule. The authorized
  request fetches `*all` with names/schema metadata, excluding comments,
  attachments, worklogs and, without universal access, issue references.
  Existing response limits apply. See [issue views](docs/providers-jira.md#issueview).
  ([#57](https://github.com/kcosr/agent-access-broker/pull/57), [#61](https://github.com/kcosr/agent-access-broker/pull/61))
- **Resource types can opt out of group exclusions.** Command manifests can
  set `supportsExclusions: false`, and SDK descriptors offer
  `with_supports_exclusions(false)`. The portal hides unsupported exclusion
  choices; catalog validation and import acceptance reject invalid memberships,
  with blocking group references in import review. The default remains `true`,
  and command authorization payloads are unchanged. After storing an opt-out,
  rollback to a Broker predating the field requires the pre-upgrade backup; see
  [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  ([#54](https://github.com/kcosr/agent-access-broker/pull/54))
- **Why an OAuth connection is not eligible.** When a connection does not
  qualify for its permission profile at consent or after a refresh, the Broker
  logs a `permission_ineligible` warning naming the requested scopes the token
  and the target lack and the targets the provider listed. URL credentials,
  queries and fragments are never logged. See
  [Atlassian connection failures](docs/oauth.md#atlassian-connection-failures).
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53))
- **Choose a token type** in the portal, or with `--profile` in the CLI, when
  a connection accepts several. A stored token whose type is no longer accepted
  is kept as **Not used**.
  ([#55](https://github.com/kcosr/agent-access-broker/pull/55))
- **`atlassian-scoped-api-token`**, labels for Atlassian token types, and
  `profile` on `credentials.service` and `credentials.lookup` entries.
  ([#55](https://github.com/kcosr/agent-access-broker/pull/55))
- **SDK:** profile labels, a route-bound flag, `ExecutionCredential::profile()`
  and `base_covered_by_patterns`.
  ([#55](https://github.com/kcosr/agent-access-broker/pull/55))
- **SDK:** `host::admitted_inputs`, the host's shared handle to an admitted
  request's inputs.
  ([#85](https://github.com/kcosr/agent-access-broker/pull/85))

### Changed

- Native searches and listings now combine consecutive grant bands using the
  selected credential mode. Existing policies can now return results that only
  a lower-ranked grant covers. Review any direct or higher-priority grant used
  to narrow a collection. Token restrictions apply to the combined scope.
  [Native search selection](docs/resources.md#runtime-consistency-and-search)
  ([#153](https://github.com/kcosr/agent-access-broker/pull/153))

- **Portal Bastion emblem and platform Back dismissal.** The portal adds the
  Bastion SVG favicon and replaces the blue shield brand mark across the top
  bar, sign-in, and authorization pages. Android Back and supported browser
  dismiss gestures close the topmost menu, dialog, drawer, or sidebar sheet
  before navigating back.
  ([#151](https://github.com/kcosr/agent-access-broker/pull/151))

- **A collapsed portal sidebar leaves no rail.** The sidebar button in the
  top bar brings it back.
  ([#150](https://github.com/kcosr/agent-access-broker/pull/150))

- **MCP publishes read-only hints for service effects.** HTTP and stdio action
  tools use the Broker's classification. Stdio discovery helpers now publish
  `readOnlyHint: true` and `destructiveHint: false`, matching HTTP. Stdio tools
  can write local files through `outputPath`. See [MCP discovery](docs/mcp.md#discovery-helpers).
  ([#144](https://github.com/kcosr/agent-access-broker/pull/144))

- **CloudBees CI verification requires a job target.** The `cloudbees_ci`
  consumer now returns HTTP 400 `input_invalid` for an inputless check that
  previously reported `local_verified`. Supply `--controller` and `--job`
  to `credentials verify`, or `--verify-controller` and `--verify-job` to
  `credentials put --verify`. A failed follow-up check leaves the new token
  saved. Existing **Local verified** marks reflect prior local checks until
  a new verification result is recorded or the token is replaced.
  [Verify job access](docs/providers-cloudbees-ci.md#verify-job-access)
  ([#137](https://github.com/kcosr/agent-access-broker/pull/137))

- **Identity-token controls and usernames.** The identity-token Enabled switch
  is now labelled **Broker tools**: its invocation meaning and Read-only behavior
  are unchanged, and neither setting restricts local retrieval or credential
  resolution. Pause also makes token resolution inactive. `[usernames]` requires
  managed identity authority and storage but no longer `[broker_tokens]`; access
  key types and access-key resolution retain that requirement. See
  [managed identity](docs/managed-identity.md#access-path-controls).
  ([#129](https://github.com/kcosr/agent-access-broker/pull/129))

- **MCP rejects nonconforming envelopes and media types more strictly.** HTTP
  `Accept` and `Content-Type` match exact media types without case sensitivity;
  `application/json-rpc` as a content type returns 415. Messages combining
  `method` with `result` or `error`, even `null`, return HTTP 400 or stdio
  JSON-RPC error -32600. A first stdio request missing required `_meta` receives
  an error while the process keeps running. A stdio frame
  of exactly 16 MiB, excluding its newline, is dropped without a reply and the
  process keeps serving subsequent frames.
  ([#128](https://github.com/kcosr/agent-access-broker/pull/128))

- CLI JSON responses, receipts and structured errors now use compact JSON with
  a trailing newline on stdout, stderr and in local files, including stdio MCP
  `outputPath` and `send` metadata files. Saved JSON sizes and hashes reflect
  the new bytes. Raw downloads and whitespace inside strings are preserved;
  use `jq .` for an indented view.
  ([#125](https://github.com/kcosr/agent-access-broker/pull/125))

- **Confluence page writes use the v2 API and validate typed placement.**
  `page.update` accepts `baseVersion` from 1 through 2147483646; a measured stale
  version remains `version_conflict`, while an upstream 409 returns
  `confluence_update_conflict` without claiming a current version. See
  [page writes](docs/providers-confluence.md#pagecreate-pageupdate-and-pagemove).
  ([#122](https://github.com/kcosr/agent-access-broker/pull/122))

- **Portal pages are served with `Referrer-Policy: no-referrer`.** Requests a
  portal page makes no longer send the page's address.
  ([#113](https://github.com/kcosr/agent-access-broker/pull/113))

- **Building from source requires Rust 1.99 or newer.** Workspace crates declare
  `rust-version = "1.99"` and the repository pins Rust 1.99.1, so downstream
  providers and assemblies that pin these crates need Rust 1.99.
  ([#110](https://github.com/kcosr/agent-access-broker/pull/110))

- **Unlinked import adapters preserve configuration validity.** Syntactically
  valid `imports.allowed_kinds` entries may name adapters absent from the selected
  assembly. Startup and reload warn about each missing adapter; its imports
  remain unavailable while the adapter is absent. See
  [import operator controls](docs/configuration.md#imported-services-operator-controls).
  ([#104](https://github.com/kcosr/agent-access-broker/pull/104))

- **Raw downloads use explicit download response headers.** Successful native
  and command downloads carry `Content-Disposition: attachment` and
  `X-Content-Type-Options: nosniff`, preserving their `Content-Type` and metadata
  receipts. The disposition carries no filename; filenames remain in metadata.
  See [raw success responses](docs/http-api.md#raw-success-response).
  ([#95](https://github.com/kcosr/agent-access-broker/pull/95))

- **Agent guidance is available on demand.** The five access skills now focus
  on their interfaces; service recipes, typed CLI usage templates and help
  commands, paging rules and companion permissions
  are in action `documentation`, available through action details, the catalog,
  OpenAPI and JSON send schema. MCP helper descriptions work with client-renamed
  or selectively exposed tools, and server instructions lead with the argument
  envelope. Initial MCP tool lists omit extended documentation. See
  [agent instructions](README.md#documentation-reference) and [MCP](docs/mcp.md).
  ([#91](https://github.com/kcosr/agent-access-broker/pull/91))

- **Native action input fields remain visible in schema discovery.**
  Plain object schemas describe locator alternatives, paired fields, content
  formats and mode requirements across Jira, Confluence, GitLab, CloudBees CI
  and Teams, including nested GitLab positions, configured search engines and
  Teams content. Provider input denials identify missing or conflicting fields. Published
  schemas no longer enforce these relationships, so validating clients may
  send requests that the Broker continues to refuse. Request
  acceptance, audit fields, content formats, CloudBees error categories and open
  Teams payload extensions are unchanged. See
  [Jira input arguments](docs/providers-jira.md#input-arguments),
  [Confluence input arguments](docs/providers-confluence.md#input-arguments),
  [GitLab input arguments](docs/providers-gitlab-rest.md#input-arguments),
  [CloudBees CI input arguments](docs/providers-cloudbees-ci.md#input-arguments)
  and [Teams input arguments](docs/providers-teams.md#input-arguments).
  ([#87](https://github.com/kcosr/agent-access-broker/pull/87), [#88](https://github.com/kcosr/agent-access-broker/pull/88), [#89](https://github.com/kcosr/agent-access-broker/pull/89), [#90](https://github.com/kcosr/agent-access-broker/pull/90))

- **Release qualification uses nextest for Rust tests.** Install cargo-nextest
  0.9.150 or newer before qualifying a release. The Rust suite runs with sixteen
  workers and no retries; Cargo doctests remain a separate required gate.
  See [release qualification](docs/release-readiness.md#qualify-the-candidate).
  ([#86](https://github.com/kcosr/agent-access-broker/pull/86))

- **Jira comment pagination is explicit.** Metadata and body pages send an
  explicit chronological order by default and return the effective ordering,
  completion status and next offset. Byte-limited body pages return fewer whole
  comments with an explicit indicator; individual bodies are never shortened.
  Every page remains independently authorized. See
  [comment pagination](docs/providers-jira.md#comment-pagination-and-limits).
  ([#84](https://github.com/kcosr/agent-access-broker/pull/84))

- **`input_invalid` denials name the problems.** When a built-in provider
  denies an action's inputs and they break its published input schema, `reason`
  and `error.message` name up to three problems by path, such as
  `jira.comment.list inputs are invalid: inputs.maxResults must be an integer`.
  Built-in provider actions are covered; imported and command-backed actions
  keep their adapter's message. Messages use schema constants only, never
  supplied values. The provider's message stands for a rule the schema does
  not express, for inputs above about 32 KiB or schemas that could produce
  too many errors, and before policy unless caller discovery lists the
  action. Reason codes, statuses, decisions and audit records are unchanged.
  See
  [input explanations](docs/http-api.md#input-explanations).
  ([#85](https://github.com/kcosr/agent-access-broker/pull/85))

- **Import validation is stricter.** OpenAPI documents with
  duplicate names now fail discovery or refresh instead of using the last value;
  failed refresh preserves accepted actions. Previously accepted `+json` response
  media declarations containing spaces or parameters now make the imported
  service unavailable; correct the source and refresh and accept it before use.
  See [the supported profile](docs/imported-openapi.md#supported-document-and-request-profile).
  Import credential writes check the
  server's current field policy and both explicit revisions before consuming
  secret input; upgrade the administrative CLI and Broker together.
  ([#66](https://github.com/kcosr/agent-access-broker/pull/66))

- **Admission and service-detail behavior.** Runtime publication cancels requests
  whose captured runtime is replaced before admission even with `max_wait = "0s"`.
  The response carries `operation_cancelled` and `executionState: "not_dispatched"`.
  Single-service REST detail uses separate bounded capacity and an assembly
  deadline of the smaller of `request_body_timeout_ms` and 15 seconds from ingress;
  deadline expiry or runtime replacement returns HTTP 503. It sends
  `Cache-Control: no-store` and includes `scopedMcpReady`. Revised
  `concurrency_limited` guidance says the rejected request was neither queued nor
  executed and asks callers to wait for capacity without resubmitting pending
  calls. See [admission outcomes](docs/http-api.md#rate-limits) and
  [service detail](docs/http-api.md#live-service-limits).
  ([#67](https://github.com/kcosr/agent-access-broker/pull/67))

- **Download limits and privacy.** Command downloads validate explicit decoded
  and envelope limits within the command deadline, holding command capacity
  through response processing and request capacity through delivery. All raw
  downloads now cap their encoded metadata header at 16 KiB, report a bounded
  refusal warning, and honor sensitive-output `no-store`. See
  [download bounds](docs/command-imports.md#download-bounds).
  ([#64](https://github.com/kcosr/agent-access-broker/pull/64))

- **The portal Credentials list has no Permissions column.** An OAuth
  connection's permissions, scope evidence, connect availability and remote
  revocation are in its drawer, and a disabled Connect button's tooltip says
  why. A failed or unconfirmed remote revocation shows in the row's status
  beside the connection's own status. See the
  [portal user guide](docs/portal-guide/user.md).
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53))

### Fixed

- The portal includes security fixes for React Router and updates its build
  and test tools to address dependency advisories.
  ([#174](https://github.com/kcosr/agent-access-broker/pull/174))

- When the [identity store is unavailable](docs/http-api.md#broker-token-and-browser-session-availability),
  the Broker returns 503 and preserves the browser session cookie. HTTP MCP
  and gateway clients can also reuse valid credentials after recovery.
  ([#166](https://github.com/kcosr/agent-access-broker/pull/166))

- Broker token checks now report and authorize group memberships from the
  same observation. A failed membership or renewal lookup leaves the token's
  last-used time unchanged. See [Broker tokens](docs/database.md#broker-tokens).
  ([#165](https://github.com/kcosr/agent-access-broker/pull/165))

- Editing the Microsoft Object ID when linking a login in the portal now
  clears both the principal ID confirmation and the acknowledgment.
  ([#161](https://github.com/kcosr/agent-access-broker/pull/161))

- Local stdio MCP returns `resultType: "complete"` on completed tool replies
  for clients using MCP `2026-07-28`. See [MCP client interfaces](docs/mcp.md).
  ([#152](https://github.com/kcosr/agent-access-broker/pull/152))

- Jira comment reads preserve ADF with inline attachments, block cards,
  and documented media marks. Markdown and text show inline
  attachments as placeholders. See [Jira comment bodies](docs/providers-jira.md#reading-comment-bodies).
  ([#148](https://github.com/kcosr/agent-access-broker/pull/148))

- GitLab merge request comments, discussions, and drafts load when GitLab omits
  line codes from multiline positions. Results preserve the range and omit
  `lineCode` on affected endpoints. A body-only update to a multiline draft
  with a missing line code returns `version_conflict`. Supply `expectedHeadSha`
  and a replacement position to update it.
  ([#147](https://github.com/kcosr/agent-access-broker/pull/147))

- Broker uses `serde_json` 1.0.157, which addresses RUSTSEC-2026-0649 and
  RUSTSEC-2026-0650.
  ([#147](https://github.com/kcosr/agent-access-broker/pull/147))

- Concurrent managed-store initializers wait for a transient SQLite WAL lock
  instead of failing during startup.
  ([#134](https://github.com/kcosr/agent-access-broker/pull/134))

- **A Broker secret pasted as a principal, group or token ID is no longer
  audited or echoed.** Management routes refuse a principal or group ID from
  the path or body that starts with the reserved prefix `aab_` and names no
  existing principal or group, and a token ID that is not a UUID, with 400
  `input_invalid` before building an audit target; the answer names the
  member without its value or a target. An existing principal or group whose
  ID starts with `aab_` is managed under that ID as any other. A token
  targeted by its own secret stays unchanged, as before. Well-formed
  identifiers keep their answers. See
  [management audit](docs/http-api.md#management-audit).
  ([#132](https://github.com/kcosr/agent-access-broker/pull/132))

- Access key revocation rejects a pasted secret before constructing an audit
  target, including a secret prefixed with `ak_`. Access key and username
  management, and the principal/group routes that carry these settings, refuse
  a principal or group identifier in the Broker secret namespace `aab_` that
  names no existing principal or group; new principals and groups, usernames
  and access-key issue names cannot start with it. List-query errors no longer
  echo unrecognized parameter names. Invalid key IDs return the existing 404
  without the supplied target.
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127), [#132](https://github.com/kcosr/agent-access-broker/pull/132))
- Trusted-caller and limits configuration accepts objects only, and trusted-caller
  transport and context modes accept strings only. Portal profile submission
  ignores unchanged and pending saves, malformed access-key options fail closed,
  and type labels retain distinct IDs when display names are shared.
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127))
- **The portal's one-time secret dialogs keep their secret safe and copyable.**
  While a newly issued agent token or access key, or a generated password,
  is shown, the command palette stays closed, so none of its actions can
  replace the dialog; a session that comes back requiring a password change
  closes it; and when the browser refuses the copy, the secret is selected
  with a prompt to copy it by hand.
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127))

- **Management and sign-in request bodies are JSON objects only.** Every
  management body, the local sign-in and password-change bodies, and the
  token restrictions, import selections and resource selections inside them
  no longer read a JSON array as the members in order; send the documented
  object. An array gets the route's usual invalid-body answer. Audit list
  cursors are read from objects only too.
  ([#127](https://github.com/kcosr/agent-access-broker/pull/127), [#132](https://github.com/kcosr/agent-access-broker/pull/132))

- A dependency update clears RUSTSEC-2026-0620 in `curve25519-dalek` (now 5.1.0,
  through `openidconnect`).
  ([#131](https://github.com/kcosr/agent-access-broker/pull/131))

- **Dependency upgrades clear published security advisories.** Updated bundled
  SQLite, MCP, QUIC, URL and filesystem dependencies. Release qualification requires an online
  dependency audit; the same audit runs on pushes, pull requests and weekly.
  Exceptions for RSA verification through OpenID Connect and the supported
  Chrono API fail the audit after their review dates. Rust notices include the
  current SQLite blessing and rmcp's packaged license. See
  [release readiness](docs/release-readiness.md).
  ([#128](https://github.com/kcosr/agent-access-broker/pull/128))

- **Completed mutations retain their outcome when response formatting fails.**
  Body-bearing native writes provide a nonserialized recovery receipt; failed
  selection or result-size enforcement returns `mutationStatus: "applied"` and
  `retrySafe: false`. Invalid successful content received by CLI or stdio
  produces a bounded `response_content_invalid` receipt without returning the
  rejected body or replaying the operation. See [output handling](docs/cli.md).
  ([#123](https://github.com/kcosr/agent-access-broker/pull/123))

- A browser session that expires while a portal page is open now shows the
  sign-in choices again, instead of "No browser sign-in method is enabled" until
  the page was reloaded. Signing in returns to the same page.
  ([#113](https://github.com/kcosr/agent-access-broker/pull/113))

- Dependency updates clear RustSec advisories in `crypto-bigint` (through
  `openidconnect`, now 4.1.0), `h2`, `pulldown-cmark`, `quinn-proto`, `rustls`,
  `rustls-webpki`, `webpki-roots`, `anyhow` and Tokio. RUSTSEC-2023-0071
  (`rsa` 0.9, through `openidconnect`) remains open until an `openidconnect`
  release moves to `rsa` 0.10.
  ([#110](https://github.com/kcosr/agent-access-broker/pull/110))

- HTTP route metadata declares whether a request body is required, keeping send
  schemas and OpenAPI aligned with handlers while preserving optional credential
  verification bodies. Microsoft enrollment cancellation carries its required
  ID/revision query parameters without a JSON body.
  ([#108](https://github.com/kcosr/agent-access-broker/pull/108))

- GitLab raw downloads use the execution credential and metadata from the same
  response as their bytes. GitLab's potentially converted-content hash is no
  longer treated as a raw-byte checksum; local receipts still report the
  SHA-256 computed from the saved bytes.
  ([#106](https://github.com/kcosr/agent-access-broker/pull/106))

- Gateway request capacity and terminal audit now join upload, response and bounded
  unread-body disposal. Empty or fixed-length responses release their delivery
  owner at the framing boundary; early upstream success followed by upload failure
  remains one failed transfer with the observed upstream status. Responses with
  both `Transfer-Encoding` and `Content-Length` now fail with
  `upstream_protocol_failed` before credential recovery or body delivery.
  Response lengths, including HEAD and 304, are validated and canonicalized;
  declared request lengths above the cap are refused before upstream dispatch.
  Streamed body read and byte-cap failures after dispatch return HTTP 502 with
  an error audit and an explicit partial or uncertain upstream outcome.
  Transport timeouts retain HTTP 504. Known connection failures preserve
  non-processing evidence; unfinished uploads preserve existing denial/error
  reasons. Early request-size refusals retain Git receive-pack audit facts.
  Response fields nominated by `Connection` are removed from every header profile.
  Validator-free response profiles also reject repeated selected headers with
  `upstream_protocol_failed` before body delivery; Git's validator preserves its first
  `Content-Type` value.
  ([#103](https://github.com/kcosr/agent-access-broker/pull/103))

- Jira Markdown writes no longer combine inline code with incompatible bold,
  italic, or strikethrough marks. Code text, safe links, and surrounding text
  formatting are preserved.
  ([#101](https://github.com/kcosr/agent-access-broker/pull/101))

- Portal layout polish: grant action columns start level, settings sections
  wrap wide actions below their description, the Users table fits beside an
  open drawer, Account names the sign-in method in words, and a group's Grants
  tab shows one Create grant button. Write-capable actions use that one label
  on every page, token tables span the pane, the Users table hides an empty
  Email column and shows principal IDs in full, the audit table no longer
  scrolls sideways at 1024 pixels, and principal headers and credential drawers
  no longer repeat the role or status. Dense grant tables mark write-capable
  grants with a pencil named Write-capable in place of the badge, grant and
  user drawers keep their main actions in one row and move the rest to a More
  actions menu, and monospace table cells sit on the row's text baseline.
  ([#93](https://github.com/kcosr/agent-access-broker/pull/93))

- Import-review fields use compact labels and responsive rows so long operation
  names do not overlap adjacent controls. Portal primary actions and information
  badges retain readable text contrast with the updated shared UI components.
  ([#92](https://github.com/kcosr/agent-access-broker/pull/92))

- **Local stdio MCP action tools show their arguments in more clients.** Their
  input schemas no longer use a top-level `oneOf` for the `inputs` or
  `requestFile` choice, which MCP clients that render tool input schemas as
  type declarations or validate arguments locally could reduce to an untyped
  object. The property descriptions state the choice and the adapter still
  requires exactly one. An undeclared top-level argument on either MCP
  transport now returns an error that names it, when it is a plain identifier,
  and lists the arguments the tool accepts. See
  [tool arguments](docs/mcp.md#tool-arguments).
  ([#85](https://github.com/kcosr/agent-access-broker/pull/85))

- **Git pushes over 1 MiB work through the gateway.** With default Git
  settings, a push larger than `http.postBuffer` failed with `HTTP 400`
  because the gateway rejected the probe request Git sends first. The probe
  is now accepted after the same checks as the push, forwarded upstream and
  counted as a pack POST; its audit record's `git` value carries
  `"probe": true`. See [Git HTTP gateway](docs/git-http-gateway.md).
  ([#83](https://github.com/kcosr/agent-access-broker/pull/83))

- **GitLab upload refusals name the file limit.** A `project.upload` file over
  the size cap or outside the media type allowlist now returns
  `attachment_size_denied` or `attachment_media_type_denied` to an authorized
  caller instead of `scope_unresolved`. Callers refused for the project still
  receive the concealed reason.
  ([#81](https://github.com/kcosr/agent-access-broker/pull/81))

- **Refused uploads and Git pushes usually report their reason instead of a
  network error.** When an admitted upload or Git push is refused, or a push's
  upstream forward fails, before its body has been read, the Broker keeps
  reading and discarding the rest for a bounded amount and time while the
  response is delivered, so clients receive it instead of a connection reset
  when the remainder arrives within those bounds. Larger or slower remainders,
  and requests refused before admission such as by rate limits, can still end
  the connection. See [HTTP API](docs/http-api.md) and
  [Git HTTP gateway](docs/git-http-gateway.md#refused-pushes).
  ([#80](https://github.com/kcosr/agent-access-broker/pull/80), [#82](https://github.com/kcosr/agent-access-broker/pull/82))

- **Definitive GitLab write rejections keep their reason.** Approve and
  unapprove, suggestion apply and batch apply, and draft publish-all and
  review submit return GitLab's own 4xx or throttling error without a
  receipt, instead of `mutation_verification_failed` when the follow-up check
  also failed. Uncertain outcomes, including redirects, are still checked and
  reported as `applied_unverified`. See [GitLab REST](docs/providers-gitlab-rest.md).
  ([#73](https://github.com/kcosr/agent-access-broker/pull/73))

- **Store writes keep the state locks until they finish.** Sign-in,
  password change, session revocation, Microsoft sign-in, management, managed
  policy, resource and import store calls hold the Broker's state locks until
  their store write returns, even when shutdown drops the waiting task, so
  another Broker process cannot take the same state set mid-write.
  ([#74](https://github.com/kcosr/agent-access-broker/pull/74), [#78](https://github.com/kcosr/agent-access-broker/pull/78))

- **Portal sessions are recognized only by their sign-in cookie.** An
  identity source can no longer obtain portal-session privileges by being
  named `browser-session`: administration with a `user_manage` session and
  the browser-only OAuth connection routes now require an actual portal
  sign-in. Configuration rejects an identity source named `browser-session`;
  rename such a source before upgrading. Portal sessions no longer need the
  CSRF header for management reads; every other management request still does.
  See [identity sources](docs/configuration.md).
  ([#76](https://github.com/kcosr/agent-access-broker/pull/76))

- **GitLab draft-note view, delete and publish name their merge request.**
  Their input schemas now require `iid`, which the actions always needed;
  callers that followed the published schema were refused as invalid input.
  Refresh MCP tool discovery to pick up the corrected schemas.
  ([#70](https://github.com/kcosr/agent-access-broker/pull/70))

- **Confluence space key validation.** Live listing and content access accept
  ordinary space keys with mixed case, a leading digit, or one character.
  Listings no longer fail when they encounter these keys. Resource grants,
  exclusions, lookups, and CQL preserve exact case. Rejected listing fields
  produce fixed operator-only diagnostic codes without logging their values.
  ([#63](https://github.com/kcosr/agent-access-broker/pull/63))

- **Confluence paging through the Atlassian gateway.** Comment and reply lists
  and `page.move`'s order check follow Confluence's site-relative next links
  on the gateway route (OAuth and bearer tokens). They failed whenever a next
  page existed, and a move under a parent with more than 250 children was
  reported applied but unverified. Links naming another resource, cloud ID or
  origin are still refused.
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53))
- **Atlassian token-endpoint 401.** A 401 from Atlassian's token endpoint is a
  rejected application credential (`operator_action_required`), not a
  permission denial asking people to reconnect.
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53))
- **Atlassian cloud IDs in any UUID form.** A provider `cloud_id` written in
  upper case or another UUID form now matches the Atlassian OAuth registration
  `target`. Gateway continuations and draft handles issued under such a value
  before the upgrade are refused once.
  ([#53](https://github.com/kcosr/agent-access-broker/pull/53))

## [0.2.0] - 2026-10-21

### Breaking Changes

- **Upgrade as a set and back up first.** Upgrade the Broker, CLI and portal
  together. Follow [upgrade and rollback](docs/operator-guide.md#upgrade-and-rollback).
  Managed-store migrations `027_command_imports` through
  `031_oidc_membership_renewal` run forward only. Rolling back across any of
  them requires the backup taken before the upgrade.
  ([#17](https://github.com/kcosr/agent-access-broker/pull/17), [#33](https://github.com/kcosr/agent-access-broker/pull/33), [#45](https://github.com/kcosr/agent-access-broker/pull/45), [#47](https://github.com/kcosr/agent-access-broker/pull/47), [#48](https://github.com/kcosr/agent-access-broker/pull/48))
- **`[limits].upload_spool_dir` is required.** A configuration without it fails
  `config validate` and startup. Point it at a dedicated broker-owned
  directory. The old implicit default was
  `<working directory>/target/agent-access-upload-spool`.
  ([#12](https://github.com/kcosr/agent-access-broker/pull/12))
- **Personal credentials are configured as credential connections.**
  `[credentials.connections.<id>]` defines one personal credential that
  services can share. Its keys are `display_name`, `token_profile` and an
  optional `oauth = { registration, profile }`. Each service's
  `[credentials.per_user.<service>]` selects one with `type = "connection"`
  and `connection = "<id>"`. The per-user types `managed_store` and `oauth`
  are removed, as are the `credential_name` and `profile` keys. The caller's
  principal kind selects the method, with no fallback between token and OAuth:
  people use OAuth when the connection configures it and a stored token
  otherwise; service accounts and `system` principals use tokens; callers
  without an active managed principal, including static principals whose ID
  names none, have no method. Translating the configuration alone can
  therefore leave existing static callers unable to use their stored
  credentials. Only tokens stored under the name `default`, with the
  connection's ID and profile, are kept. Tokens under other names become
  retained rows and must be stored again. Credential rights now apply to the
  connection and `default`, so grant the affected rights there. Rewrite the
  configuration before upgrading, using the
  [credential connections](docs/operator-guide.md#credential-connections)
  table.
  ([#28](https://github.com/kcosr/agent-access-broker/pull/28))
- **Jira and Confluence use Atlassian token profiles.** Configure
  `atlassian-api-token` (an account email and API token). Through the
  Atlassian gateway, configure `atlassian-bearer-token`. One `atlassian`
  connection can serve both products. The `jira-cloud-api-token`,
  `jira-bearer-token`, `confluence-cloud-api-token` and
  `confluence-bearer-token` profiles are removed. Tokens stored under them stay
  listed but are no longer read. People store their Atlassian token again, and
  administrators re-provision service accounts' tokens.
  ([#19](https://github.com/kcosr/agent-access-broker/pull/19), [#29](https://github.com/kcosr/agent-access-broker/pull/29))
- **Reserved names.** A gateway may not use the name of a native provider kind
  that the binary includes: `jira`, `confluence`, `gitlab`, `cloudbees_ci`,
  `gmail`, `teams`, `oauth_stub` or `fake`. A credential connection may not be
  named `broker`. It also may not use the name of a configured service, gateway
  or imported service, unless that service uses the connection. Provider
  authors: a native provider registration with kind `broker` is rejected when
  the binary's registry is built, even if it is never configured.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3), [#28](https://github.com/kcosr/agent-access-broker/pull/28))
- **OAuth loopback exceptions need a literal loopback address.** Use
  `http://127.0.0.1` or `http://[::1]` with `allow_insecure_loopback = true`.
  `http://localhost` is rejected. `https://localhost` and other host names now
  follow the egress proxy settings.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **Confluence `all` resources include personal spaces.** Grants, groups and
  token restrictions that use `all` space resources now also cover personal
  (`~`) spaces visible to the selected credential. Review them before
  upgrading, especially service-mode grants on shared credentials. To exclude
  personal spaces, select exact team spaces.
  ([#23](https://github.com/kcosr/agent-access-broker/pull/23))
- **Issued continuations are rejected after the upgrade.** Gmail
  `message.search` page tokens are now Broker-signed, and GitLab page tokens,
  Jira and Confluence search continuations and list tokens, and Confluence
  draft handles are now bound to the credential method. Any issued before the
  upgrade are rejected. Repeat the search or listing, or create the draft
  again. OAuth consent flows pending at the upgrade are discarded.
  ([#5](https://github.com/kcosr/agent-access-broker/pull/5), [#6](https://github.com/kcosr/agent-access-broker/pull/6), [#7](https://github.com/kcosr/agent-access-broker/pull/7), [#28](https://github.com/kcosr/agent-access-broker/pull/28), [#30](https://github.com/kcosr/agent-access-broker/pull/30))
- **The personal credential API and CLI are keyed by connection.**
  `GET /v1/credentials` returns `{connections, retained}`.
  `/v1/credentials/connections/{connection}`, with `/verify` and
  `/input-schema`, replaces `/v1/credentials/{service}/{name}`. Administrator
  routes move under
  `/v1/admin/principals/{principal}/credentials/connections/{connection}`.
  `PUT /v1/admin/credentials/{id}` and `POST /v1/admin/credentials/{id}/verify`
  are removed. OAuth connect, disconnect and listing are keyed by
  `registration`. The CLI commands `credentials inspect|put|delete|verify`
  take a connection instead of a service and a name. `admin credentials list`
  takes a principal, and `admin credentials list-stored` lists stored rows.
  Management audit targets are `{principal, connection}` for connections,
  `{principal, credentialId}` for retained-row deletes and `{registration}`
  for OAuth. Connection records list the consuming services in
  `providerAudit.management.targetServices`; `targetService` is set only when
  a single service uses the connection. See the [HTTP API](docs/http-api.md)
  and [CLI](docs/cli.md) references.
  ([#28](https://github.com/kcosr/agent-access-broker/pull/28))
- **Import administration responses** replace `oauthRegistrations` with
  `importAuthentication`. It has one entry per import kind with an OAuth
  companion, each with `importKind`, `dialectId` and `registrations`.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **Broker status reports the assembly identity.** `GET /v1/broker/status` and
  `agent-access broker status` no longer return `brokerVersion`, `buildCommit`
  or `buildProvenance`. They return `assembly`, `host`, `sdk`, `modules`,
  `inventoryFingerprint`, `catalogVersion` and `sendSchemaVersion`, and each
  source is `{revision, provenance}`. The `broker_starting` event's fields
  change the same way: `assemblyName`, `assemblyVersion`,
  `assemblyProvenance`, `qualification`, `inventoryFingerprint` and
  `assemblyRevision`.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **Log targets.** Broker host events log under `agent_access_broker_host::…`
  instead of `agent_access_broker::…`. Lifecycle events log under
  `agent_access_broker_host::lifecycle`. Update module-level `RUST_LOG`
  directives. The OIDC diagnostic target `agent_access_broker::handlers::oidc`
  is unchanged.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **CLI identity bindings.** `admin principals identity-bindings enable` and
  `disable` are removed. Use `identity-bindings update PRINCIPAL BINDING_ID
  --enabled BOOL --expected-version N` instead.
  ([#45](https://github.com/kcosr/agent-access-broker/pull/45))
- **Native search audit shape.** New native-search audit records store
  `searchAuthorization.scope` as `{clauses: [{included, excluded}]}`. Earlier
  records keep their stored shape.
  ([#44](https://github.com/kcosr/agent-access-broker/pull/44))
- **Provider SDK and Broker host (Rust).** `agent-access-provider` and
  `agent-access-broker-host` are now a supported API, inventoried under `api/`.
  Version 0.2.0 is the first baseline. Port providers and assemblies built
  against the 0.1.0 crates; see the [provider SDK](docs/provider-sdk.md) and
  [downstream assembly](docs/downstream-assembly.md) guides. The main changes:
  - Scope resolution is one `Provider::resolve_scopes(ScopeRequest)` call that
    returns a `ScopeResolution`. Typed `ProviderState` replaces JSON
    `provider_preflight`. Body admission returns an explicit `BodyAdmission`.
  - Execution credentials are opaque. Providers present them through an
    `UpstreamAuthorization` on the upstream call and receive the admitted
    `CredentialMode` and `InvocationAuthority`. Live invocation and credential
    values can no longer be serialized.
  - `DelegatedLease` implementations add the required
    `binding_identity() -> DelegatedBindingId`, which stays stable across
    routine refresh. Struct literals of the exhaustive
    `OAuthRegistrationConfig` supply `login_binding` (`None` for existing
    registrations).
  - Native searches declare `native_search` and receive normalized
    `SearchAuthorizationScope` clauses. This replaces `search_contained`.
  - Host networking left the SDK. Build clients with
    `UpstreamClient::build(spec, host.clients())`. Clients send credentials
    only to their base origin, and redirects carry credentials only within
    the authorized path.
  - `ProviderBuildError` replaces `HostError`. Read `ProviderError` through
    `decision()` and `reason_code()`. Envelopes and audit records carry a
    `ReasonCodeId`. CloudBees CI's log-limit reasons are now its own domain
    reasons, with unchanged wire spellings.
  - `ContinuationFamily` and `ContinuationSigner` replace `OpaqueTokenSigner`.
  - Build supported types with constructors and builders. Extendable types are
    non-exhaustive, and each item has one export path through the
    `presentation`, `host` or `deps` module. Registrations use
    `BackendRegistration::new(module_metadata!(), …)`, and import adapters
    register through `ImportedAdapterRegistration`.
  - The `agent-access-broker` library exports only `composition()` and
    `build_identity()`. Run it with `BrokerApplication::new(composition,
    identity)`, which returns a `Result`. `AssemblyIdentity` takes explicit
    `SourceRevision`s.

  Stored credential rows, credential kind spellings and persisted import JSON
  are unchanged.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3), [#7](https://github.com/kcosr/agent-access-broker/pull/7), [#9](https://github.com/kcosr/agent-access-broker/pull/9), [#13](https://github.com/kcosr/agent-access-broker/pull/13), [#20](https://github.com/kcosr/agent-access-broker/pull/20), [#30](https://github.com/kcosr/agent-access-broker/pull/30), [#31](https://github.com/kcosr/agent-access-broker/pull/31), [#32](https://github.com/kcosr/agent-access-broker/pull/32), [#44](https://github.com/kcosr/agent-access-broker/pull/44))

### Added

- **Identity access path controls.** Each username binding and each identity
  token has its own **Enabled** and **Read-only** setting. A read-only path
  lists and runs only actions the catalog classifies as reads, on every
  surface: Git can fetch but not push. Manage the settings in the principal's
  **Access paths** table or through the identity-token and identity-binding
  `PATCH` routes. The CLI equivalents are `admin principals identity-token
  update` and `identity-bindings update`. Migration `029` keeps existing
  access. See [access path controls](docs/managed-identity.md#access-path-controls).
  ([#45](https://github.com/kcosr/agent-access-broker/pull/45))
- **Automatic group enrollment for new Microsoft users.** A managed group's
  **Automatically add new Microsoft users** setting adds a persistent
  membership when a new Microsoft account is created. The API field is
  `autoEnrollNewMicrosoftUsers`, and the CLI option is
  `--auto-enroll-new-microsoft-users`. Existing accounts are not backfilled.
  Migration `030` leaves the setting off for existing groups.
  ([#47](https://github.com/kcosr/agent-access-broker/pull/47))
- **Microsoft membership renewal**
  (`browser_auth.oidc.microsoft.membership_renewal`, off by default). With it
  on, Microsoft sign-in also requests `offline_access` and the Broker keeps the
  refresh token encrypted; requests from that person then renew expired or
  expiring Entra group evidence on demand, so their agents keep group-derived
  access without returning to the portal until Microsoft revokes or expires
  the token. Outcomes are audited as `oidc.membership.renewed` and
  `oidc.membership.renewal_failed` (new reason codes `oidc_sign_in_required`
  and `oidc_client_rejected`), and `GET /v1/me`, the admin login-method
  listing and the portal show each person's renewal status. Managed-store
  migration `031_oidc_membership_renewal`; rolling back across it needs a
  pre-migration backup. See the
  [operator guide](docs/operator-guide.md#microsoft-membership-renewal).
  ([#48](https://github.com/kcosr/agent-access-broker/pull/48))
- **Credential connections.** One personal credential can serve several
  services, such as GitLab REST and its Git gateway, or Jira and Confluence.
  The portal's **Credentials** page lists one row per connection and OAuth
  registration, plus retained rows that can be deleted. Administrators see a
  person's OAuth connections read-only. Invocation and gateway audit records
  name the `credentialConnection`.
  ([#28](https://github.com/kcosr/agent-access-broker/pull/28), [#29](https://github.com/kcosr/agent-access-broker/pull/29), [#30](https://github.com/kcosr/agent-access-broker/pull/30), [#35](https://github.com/kcosr/agent-access-broker/pull/35))
- **GitLab OAuth.** The `gitlab` OAuth dialect connects a person's GitLab
  account for GitLab REST and Git gateways. An optional `login_binding`
  requires that GitLab account to be linked to the person's Broker Microsoft
  sign-in. When the Broker ends a connection, it revokes the GitLab tokens and
  retries in the background. Connection rows report `remoteRevocation`.
  Migration `028`. See [GitLab OAuth](docs/oauth.md#gitlab).
  ([#31](https://github.com/kcosr/agent-access-broker/pull/31), [#33](https://github.com/kcosr/agent-access-broker/pull/33))
- **Atlassian OAuth.** The `atlassian` OAuth dialect connects a person's
  Atlassian account for Jira and Confluence through the Atlassian gateway. See
  [Atlassian OAuth](docs/oauth.md#atlassian).
  ([#32](https://github.com/kcosr/agent-access-broker/pull/32))
- **Git gateway credentials.** Git gateways accept OAuth connections. They can
  present OAuth access and bearer tokens as HTTP Basic, which GitLab requires:
  `upstream_token_auth = { scheme = "basic", username = "oauth2" }`. See
  [Git gateway OAuth connections](docs/git-http-gateway.md#oauth-connections).
  ([#27](https://github.com/kcosr/agent-access-broker/pull/27), [#31](https://github.com/kcosr/agent-access-broker/pull/31))
- **OAuth for metadata lookups.** Lookups for `per_user` grants use the
  caller's OAuth connection. Token-only actions stay hidden from and denied to
  callers using OAuth. Examples are creating and rotating GitLab project and
  service-account tokens.
  ([#30](https://github.com/kcosr/agent-access-broker/pull/30))
- **Command imports.** `[command_imports.<name>]` approves a local executable,
  and the `command` import kind imports it from its `agent-access-command/1`
  manifest. Imports can declare resource types and use shared, personal or no
  credentials. Each call runs in a supervised process with resource caps and
  audit. The portal's **Import service** offers **Local command**. Migration
  `027`. See [command imports](docs/command-imports.md).
  ([#17](https://github.com/kcosr/agent-access-broker/pull/17), [#20](https://github.com/kcosr/agent-access-broker/pull/20), [#21](https://github.com/kcosr/agent-access-broker/pull/21), [#22](https://github.com/kcosr/agent-access-broker/pull/22))
- **GitLab search.** `project.search` discovers repositories. Separately
  grantable `search.issues`, `search.merge_requests`, `search.code`,
  `search.commits`, `search.wiki` and `search.comments` search content. The
  typed commands are `gitlab project search` and `gitlab search`. Configure
  engines and categories under `[providers.gitlab.search]`; see
  [configured engines](docs/providers-gitlab-rest.md#configured-engines-and-coverage).
  ([#44](https://github.com/kcosr/agent-access-broker/pull/44))
- **Jira issue links.** `issue.view` returns `issueLinks` when the caller's
  access to that action covers every project.
  ([#46](https://github.com/kcosr/agent-access-broker/pull/46))
- **Confluence personal spaces** can be granted as exact `confluence_space`
  resources by their `~` keys.
  ([#23](https://github.com/kcosr/agent-access-broker/pull/23))
- **MCP client setup for agent tokens.** Token options report the HTTP MCP
  endpoint as `mcp.url`. The portal's **Token created** dialog shows setup
  commands and configuration for Pi, OpenCode, Claude Code, Codex and Cursor.
  The snippets reference `AGENT_ACCESS_TOKEN`, never the token itself.
  ([#14](https://github.com/kcosr/agent-access-broker/pull/14))
- **Provider SDK additions.** The SDK adds the following:
  - provider domain reasons;
  - signed and confidential continuation envelopes, including relayed
    upstream page tokens;
  - bounded download and body helpers;
  - URL pattern validation;
  - `MutationReceipt`, `UpstreamAuthority` and `RedirectAuthorizer`;
  - opt-in universal-reach and token-only markers for actions.

  The host's `test-support` feature adds `IsolatedBroker` and
  `ProviderFixture` for acceptance tests.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3), [#6](https://github.com/kcosr/agent-access-broker/pull/6), [#7](https://github.com/kcosr/agent-access-broker/pull/7), [#9](https://github.com/kcosr/agent-access-broker/pull/9), [#10](https://github.com/kcosr/agent-access-broker/pull/10), [#28](https://github.com/kcosr/agent-access-broker/pull/28), [#30](https://github.com/kcosr/agent-access-broker/pull/30), [#32](https://github.com/kcosr/agent-access-broker/pull/32), [#44](https://github.com/kcosr/agent-access-broker/pull/44), [#46](https://github.com/kcosr/agent-access-broker/pull/46))

### Changed

- **Write outcomes are reported consistently.** Write failures in GitLab,
  Jira, Confluence, Gmail, CloudBees CI `build.trigger`, Teams notifications
  and imported MCP and OpenAPI services carry a `mutationStatus`, with the
  exceptions below:
  - `not_applied`, with `retrySafe: true`, when the request was provably not
    sent;
  - `unknown`, with `retrySafe: false`, when the write may have applied, such
    as after no response, a redirect or a 5xx;
  - `applied_unverified`, with `retrySafe: false`, when the write may have
    applied and was not confirmed. Usually the upstream answered with success
    and its response or read-back then failed. A CloudBees CI trigger that
    times out, fails in transport without a response or gets a 5xx, and an
    uncertain GitLab write with a verification contract, also report it, so it
    does not prove acceptance. CloudBees CI's existing `applied_unverified`
    outcomes are unchanged.

  For native providers, upstream rejections or throttling of the write itself,
  and some failures before dispatch, carry no receipt. Dispatched imported MCP
  and OpenAPI write failures, including rejections and throttling, keep
  `mutationStatus: "unknown"` with `retrySafe: false`. Reason code changes: a provably unsent
  GitLab write with a verification contract fails with
  `upstream_connection_failed` or `upstream_timeout` instead of
  `mutation_verification_failed`, and a Jira issue create that Jira places
  under a renamed project's current key reports `scope_unresolved` instead of
  `upstream_protocol_failed`, keeping its `applied_unverified` receipt. See
  also the GitLab write receipts fix.
  ([#8](https://github.com/kcosr/agent-access-broker/pull/8), [#10](https://github.com/kcosr/agent-access-broker/pull/10), [#39](https://github.com/kcosr/agent-access-broker/pull/39))
- **Agent token issuance** moved to its own portal page. It selects actions
  and resources per service and shows a live access preview. The shared
  action selector uses a wider grid.
  ([#15](https://github.com/kcosr/agent-access-broker/pull/15))
- **Provider contract enforcement.** A provider outcome that its contract does
  not allow reports `broker_provider_contract_failed` (HTTP 500).
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **Raw downloads.** Late download failures record uniform messages. A body
  that overruns its `Content-Length` fails before the excess is delivered. A
  GitLab file download that hits its deadline mid-body reports
  `upstream_timeout`.
  ([#9](https://github.com/kcosr/agent-access-broker/pull/9))
- **Process behavior.** `serve` exits `3` when its configuration cannot be
  read or validated. At `--shutdown-timeout-ms`, open connections are cut off
  before the final audit drain.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **Identity reporting.** MCP `serverInfo` and state lock metadata report the
  assembly name and version. Imported MCP connections identify as
  `agent-access-broker-host`.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **Git gateway error responses** use `text/plain`, so Git shows the reason as
  `remote:` output.
  ([#31](https://github.com/kcosr/agent-access-broker/pull/31))
- **Release qualification** adds the required `crate-boundaries`,
  `public-api` and `downstream-consumer` gates. It needs the pinned nightly
  toolchain and `cargo-public-api` 0.52.0. It rejects `test-support` features
  and `reference` crates in the release dependency graph. See
  [release readiness](docs/release-readiness.md).
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3), [#4](https://github.com/kcosr/agent-access-broker/pull/4), [#9](https://github.com/kcosr/agent-access-broker/pull/9))

### Fixed

- **Security: Atlassian gateway downloads.** An attachment download through
  `api.atlassian.com` could present the credential on a redirect to another
  site's cloud ID. Credentials now stay within the configured site.
  ([#32](https://github.com/kcosr/agent-access-broker/pull/32))
- **Security: re-authorization at execution.** Jira comment,
  comment-property, attachment and `verify` actions deny an issue that moved
  to an ungranted project after authorization. GitLab actions refuse a
  project that moved to a path that is not authorized.
  ([#38](https://github.com/kcosr/agent-access-broker/pull/38), [#39](https://github.com/kcosr/agent-access-broker/pull/39))
- **Search containment.** Confluence and Jira searches check results against
  the granted boundary, not the space or project names the caller wrote. A
  name the caller writes still narrows the query. It no longer rejects
  results that Confluence or Jira resolve to the current key.
  ([#39](https://github.com/kcosr/agent-access-broker/pull/39), [#40](https://github.com/kcosr/agent-access-broker/pull/40))
- **Renamed and moved content.** GitLab resolves old paths and URLs of
  renamed, moved or transferred projects. Jira accepts previous project keys
  in issue URLs and searches. Confluence accepts space URL aliases. A link that
  fails validation is replaced with a constructed link instead of failing the
  operation.
  ([#38](https://github.com/kcosr/agent-access-broker/pull/38), [#39](https://github.com/kcosr/agent-access-broker/pull/39), [#40](https://github.com/kcosr/agent-access-broker/pull/40))
- **Download limit.** The Broker enforces `limits.max_download_bytes` on every
  raw download.
  ([#25](https://github.com/kcosr/agent-access-broker/pull/25))
- **GitLab write receipts.** A webhook write whose read-back fails, including
  with a 4xx or beyond the content bounds, reports
  `mutation_verification_failed` with an `applied_unverified` receipt and the
  webhook ID instead of a plain error. A write with a verification contract
  that the Broker could not prepare keeps its cause's reason, such as
  `upstream_protocol_failed`, without a receipt, instead of
  `mutation_verification_failed`.
  ([#36](https://github.com/kcosr/agent-access-broker/pull/36))
- **GitLab webhook destinations** that differ only by a nondefault port are no
  longer rejected as duplicates.
  ([#9](https://github.com/kcosr/agent-access-broker/pull/9))
- **Management decisions.** Credential verification and import discovery
  report the provider failure's own decision, such as `error`. They used to
  report `deny` for every failure.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3))
- **HTTP MCP.** Unread responses and open sessions no longer keep a runtime
  generation and its state locks alive. Graceful shutdown closes the remaining
  sessions.
  ([#26](https://github.com/kcosr/agent-access-broker/pull/26))
- **State locks at shutdown.** A managed-store write from sign-in or a
  management request keeps the state locks until it returns, even when
  shutdown abandons it after the drain deadline. Another Broker process can no
  longer take the store while the write still runs.
  ([#48](https://github.com/kcosr/agent-access-broker/pull/48))
- **`broker_listening`** reports the bound address, including the port
  assigned for `--listen …:0`.
  ([#11](https://github.com/kcosr/agent-access-broker/pull/11))
- **Portal.** A restricted token draft waits for complete selections before it
  previews, so an incomplete restriction cannot become an unrestricted token.
  In the grant editor, **Discard changes** after browser Back or Forward now
  leaves the page.
  ([#15](https://github.com/kcosr/agent-access-broker/pull/15))

### Removed

- No features were removed. The removed configuration keys, token profiles,
  routes, response fields, CLI commands and Rust exports are listed under
  Breaking Changes, with their replacements.
  ([#3](https://github.com/kcosr/agent-access-broker/pull/3), [#7](https://github.com/kcosr/agent-access-broker/pull/7), [#28](https://github.com/kcosr/agent-access-broker/pull/28), [#29](https://github.com/kcosr/agent-access-broker/pull/29), [#44](https://github.com/kcosr/agent-access-broker/pull/44), [#45](https://github.com/kcosr/agent-access-broker/pull/45))

## [0.1.0] - 2026-10-11

### Initial release

- A standalone Broker and CLI for scoped, audited access to service APIs while
  keeping upstream credentials in the Broker.
- Managed accounts, groups, typed resources, execution contexts, service policies,
  grants, restricted agent tokens, and trusted human identity through configured
  ingress callers.
- A same-origin portal for administration, personal credentials and OAuth,
  access management, and audit investigation.
- Typed CLI commands, native HTTP and local stdio MCP, catalog-driven invocation,
  runtime schemas, and a governed Git smart HTTP gateway.
- Integrations for Jira, Confluence, GitLab, CloudBees CI, Gmail, Teams Workflows,
  imported HTTP MCP services, and imported OpenAPI services.
- Encrypted credential storage, delegated OAuth, key rotation, bounded transfers,
  outbound destination controls, quotas, and structured audit and observability.
- Operator and administrator guides, sample configurations, dependency notices,
  and a release workflow that qualifies the exact commit before publication.
