# Managed Store Database, Encryption, and Audit Database

Broker stores managed principals, policies, tokens, OAuth state, imported
services and encrypted credentials in a dedicated PostgreSQL database.
[Provision or import a deployment](postgresql-commands.md) before enabling
the managed store. Installations that use only static configuration can omit
the managed store.

[Audit history](#audit-database) uses a separate PostgreSQL schema for shared
history or a local SQLite database or JSON Lines files on each host.
Importing managed data leaves audit history in place.

## Runtime Boundaries

```mermaid
flowchart LR
    Admin[Admin or bootstrap operator] --> AdminAPI[Management API]
    User[User principal] --> UserAPI[Self-service API]
    Agent[Agent runtime] --> InvokeAPI[Invoke API]

    AdminAPI --> Store[(PostgreSQL managed store)]
    UserAPI --> Store
    InvokeAPI --> Request[Owner request snapshot]
    Store -->|Background load| Request
    InvokeAPI -->|Live checks| Store

    Store --> TokenHashKey[Broker-token hash key]
    Store --> CredentialKeys[Credential encryption key ring]
    InvokeAPI --> Provider[Provider runtime]
    Provider --> Upstream[Upstream service API]

    AdminAPI --> Audit[Audit store: PostgreSQL, SQLite or JSONL]
    UserAPI --> Audit
    InvokeAPI --> Audit
```

Broker checks a principal's status, token class, policy and credential
eligibility before invoking a service. With `policy.authority = "managed"`,
Broker reads policy grants from PostgreSQL. With `policy.authority = "toml"`,
it reads them from the configuration. Provider-side authorization still
applies. Agents receive Broker responses and have no direct access to the
provider credentials stored here.

## Schema Model

The current PostgreSQL schema is `002_import_execution_version`. The
[business tables](../crates/agent-access-core/src/postgresql/schema/business.sql),
[business triggers](../crates/agent-access-core/src/postgresql/schema/triggers.sql),
[request-snapshot revision control and triggers](../crates/agent-access-core/src/postgresql/schema/request_snapshot.sql),
[import execution version migration](../crates/agent-access-core/src/postgresql/schema/import_execution_version.sql)
and control objects in `main` share a checksummed ledger. Each completed
change has a unique operation ID, a catalog fingerprint and a database
timestamp. Missing or unexpected entries, a changed SQL checksum or an
altered catalog prevent admission.

[Import](postgresql-commands.md#import-a-stopped-sqlite-copy) reads only a
complete managed SQLite backup through `046_microsoft_membership_lifetime`.
The source's migration history remains with the backup. Initialization and
import install `001_managed_postgresql` and `002_import_execution_version`
together in the final commit. The request revision and its per-domain
counters start at zero after the business data is in place. Upgrade an older SQLite installation with its
matching release before taking the final copy.

An imported service's `execution_version` records its version at creation,
migration or import. Leaving the enabled state or changing the execution
contract advances the stamp in the same update. This lets a reader detect
a disable followed by re-enabling even after both edits have committed.
Label, rate and discovery-only edits leave the stamp intact. Actions, routes
and credential slots retain their own version checks.

The 54 business tables preserve existing IDs, counters, timestamps, key
identifiers and encrypted material. Binary data uses `bytea`, including the
eight-byte unsigned snapshot generation. Integer flags retain their 0/1
constraints. Text has bytewise `C` collation. Business timestamps retain
the original offset and fractional digits, including nanoseconds in
rotating-grant retry state. Control deadlines use the database clock.
Broker imports the high-water marks for browser authorization requests
and OIDC flows so a deleted sequence value is never reused.

Resource selectors and live imported-action sources have digest indexes
to accommodate long values. Broker checks the complete text on a match.
A digest collision is an integrity failure. Existing rows without a cache
fingerprint keep their lookup HMAC. Reissue or retire a qualifying legacy
key before exporting its complete [resolution snapshot](http-api.md#access-key-resolution-snapshots).

```mermaid
erDiagram
    GROUPS ||--o{ PRINCIPAL_GROUPS : has
    PRINCIPALS ||--o{ PRINCIPAL_GROUPS : has
    PRINCIPALS ||--o{ BROKER_TOKENS : owns
    PRINCIPALS ||--o{ PRINCIPAL_AGENT_TOKEN_ISSUANCE_CONTEXTS : permits
    GROUPS ||--o{ GROUP_AGENT_TOKEN_ISSUANCE_CONTEXTS : permits
    PRINCIPALS ||--o| PRINCIPAL_IDENTITY_ACCESS : gates
    PRINCIPALS ||--o{ PRINCIPAL_USERNAME_BINDINGS : binds
    PRINCIPALS ||--o| PRINCIPAL_IDENTITY_TOKENS : inventories
    PRINCIPALS ||--o{ RIGHTS : receives
    PRINCIPALS ||--o{ CREDENTIALS : owns
    CREDENTIALS ||--|| CREDENTIAL_SECRET_MATERIAL : protects
    PRINCIPALS ||--o{ PRINCIPAL_LOGIN_METHODS : uses
    PRINCIPALS ||--o{ PRINCIPAL_SERVICE_LIMITS : overrides
    PRINCIPALS ||--o{ BROWSER_SESSIONS : starts
    BROKER_TOKENS ||--o| BROWSER_SESSIONS : backs
    PRINCIPALS ||--o{ APPLICATION_ACCESS : approves
    APPLICATION_ACCESS ||--o{ APPLICATION_AUTHORIZATION_CODES : issues
    APPLICATION_ACCESS ||--o{ APPLICATION_GRANTS : holds
    APPLICATION_GRANTS o|--o{ BROKER_TOKENS : mints
    APPLICATION_GRANTS o|--o{ ACCESS_KEYS : mints
    PRINCIPALS ||--o| ACCOUNT_USERNAMES : holds
    PRINCIPALS ||--o{ ACCESS_KEYS : owns
    ACCESS_KEYS ||--|{ ACCESS_KEY_TYPE_LINKS : carries
    PRINCIPALS ||--o{ PRINCIPAL_ACCESS_KEY_TYPES : decides
    GROUPS ||--o{ GROUP_ACCESS_KEY_TYPES : allows
    PRINCIPAL_LOGIN_METHODS ||--o| OIDC_MEMBERSHIP_REFRESH_STATE : refreshes
    PRINCIPAL_LOGIN_METHODS ||--o{ EXTERNAL_PRINCIPAL_GROUPS : receives
    EXTERNAL_GROUP_BINDINGS ||--o{ EXTERNAL_PRINCIPAL_GROUPS : contributes
    GROUPS ||--o{ EXTERNAL_GROUP_BINDINGS : maps
    POLICY_REVISIONS {
      integer id PK
      integer generation
    }
    POLICY_GRANTS {
      string grant_id PK
      integer grant_order
      string status
    }
    POLICY_GRANTS ||--|{ POLICY_GRANT_CONTEXTS : permits
    PRINCIPALS ||--o{ SERVICE_POLICY_MANAGEMENT_ASSIGNMENTS : holds
    SERVICE_POLICY_MANAGEMENT_ASSIGNMENTS {
      string assignment_id PK
      string service
    }
```

| Table | Purpose | Important fields |
| --- | --- | --- |
| `schema_migrations` | Completed PostgreSQL schema changes. | `version`, `checksum`, `catalog_digest`, `operation_id`, `applied_at` |
| `deployment_approval` | One approved deployment and its exact eligible builds. | `deployment_id`, `configuration_revision`, `key_set_revision`, `settings_digest`, `admission_revision`, `allowed_builds`, `pending` |
| `broker_ownership` | Single serving owner and database lease. | `holder_id`, `generation`, `lease_until`, `holder_node_id`, `preferred_holder_id`, `prefer_until` |
| `broker_route_offer` | Optional, short-lived indication of another eligible route. | Deployment and approval revisions, holder and candidate IDs, observed time |
| `broker_mutation` | Latest exclusive business mutation receipt for [commit recovery](availability.md). | `holder_id`, `generation`, `operation_id` |
| `request_snapshot_revision` | Change indicator for the in-memory request data. | `singleton = true`, `revision`, `tag`, per-domain counters (`identities_revision`, `attested_revision`, `oauth_revision`, `imports_revision`, `resources_revision`, `credentials_revision`, `limits_revision`) |
| `oauth_refresh_permits` | Scoped permission for a refresh result, including late results. | `attempt_id`, `family_id`, `capability_hash`, `attempt_until`, `accept_until` |
| `oauth_refresh_results` | One encrypted result for an authorized attempt. | `attempt_id`, `key_id`, `nonce`, `ciphertext`, `received_at` |
| `principals` | Managed identities that can own tokens, rights, and credentials. `kind = service_account` is noninteractive and agent-token-only. | `principal_id`, `kind`, `role`, `self_service_enabled`, `agent_token_issuance`, `status`, `display_name`, `email`, `external_subject`, `microsoft_group_enrollment_processed`, `account_username_mode`, timestamps |
| `principal_agent_token_issuance_contexts` | Explicit issuance contexts paired with the principal's mode; cascades on principal deletion. | `principal_id`, `execution_context` (composite primary key) |
| `group_agent_token_issuance_contexts` | Explicit issuance contexts paired with the group's mode; cascades on group deletion. | `group_id`, `execution_context` (composite primary key) |
| `groups` | First-class managed groups used as policy subjects. | `group_id`, `display_name`, `description`, `status`, `auto_enroll_new_microsoft_users`, `agent_token_issuance`, timestamps, actor metadata |
| `principal_groups` | Group membership for managed principals. | `principal_id`, `group_id`, creator metadata |
| `broker_tokens` | HMAC-hashed broker-issued tokens. | `token_id`, `token_hash`, `principal_id`, `token_class`, `scopes_json`, `application_access_id`, `application_grant_id`, expiry/revocation fields |
| `rights` | Self-service management rights. A credential connection's rights have its ID in `service` and `default` in `credential_name`. | `right_id`, `principal_id`, `right_name`, `service`, `credential_name`, `resource_scope_json`, expiry/revocation fields |
| `credentials` | Managed credential metadata and lifecycle. A credential connection's token rows have its ID in `service` and `default` in `name`. | `credential_id`, owner tuple, `service`, `name`, `profile`, `credential_kind`, `metadata_json`, `secret_ref`, `material_version`, `last_verification_attempt_at`, `last_verified_at`, `verification_status`, `last_verification_error_code` |
| `credential_secret_material` | Encrypted credential secret bytes. | `secret_ref`, `credential_id`, `secret_ciphertext`, `secret_nonce`, `key_id` |
| `principal_login_methods` | Browser-login methods for managed principals. | `login_method_id`, `principal_id`, `method`, external subject fields, `microsoft_observation_iat`, `status`, password hash metadata |
| `pending_microsoft_enrollments` | Explicit tenant/email reservations for first Microsoft sign-in, separate from profile email and established methods. | `enrollment_id`, unique `principal_id`, unique (`tenant_id`, `match_email`), `revision`, create/update timestamps and actors |
| `application_access` | One person's access to a registration or the shared unlisted application. Cascades on principal deletion. | `access_id`, unique (`principal_id`, `application_id`), `enabled`, `read_only`, `version`, `created_at`, `connected_at`, `last_used_at`, `updated_at`, `updated_by` |
| `application_grants` | One sign-in under an application access. Cascades with its access. | `grant_id`, `access_id`, `rotates`, nullable `client_id` and `resource`, unique `refresh_token_hash`, unique nullable `refresh_handle_hash`, `created_at`, `last_used_at` |
| `application_grant_retired_tokens` | Recent refresh-token retirements and the latest encrypted retry secret. Cascades with its grant. | `grant_id`, `refresh_token_hash` (composite primary key), `retired_at`, nullable `retry_secret_nonce` and `retry_secret_ciphertext` |
| `application_authorization_requests` | Pending browser authorization requests: one use, 10 minutes, at most 1,000. | `request_sequence`, unique `request_hash`, `application_id`, `client_id`, `client_type`, `encrypted_payload`, `encryption_nonce`, `created_at`, `expires_at`, `consumed_at` |
| `application_authorization_codes` | One-use authorization codes bound to client, redirect URI and PKCE challenge. Cascade with their access. | `code_hash`, `access_id`, `application_id`, `client_id`, `client_type`, nullable `resource`, `redirect_uri`, `code_challenge`, `created_at`, `expires_at`, `consumed_at` |
| `account_usernames` | The username of a person or service account; one row per allocation, cascading on principal deletion. | primary key `account_username`, unique `principal_id`, `holder_kind`, unique `incarnation`, `origin`, `assigned_at`, `assigned_by`, `confirmed_at`, `confirmed_by` |
| `access_keys` | HMAC-hashed access keys, apart from `broker_tokens`; cascade on principal deletion. | `key_id`, unique `key_hash`, `principal_id`, `name`, `origin`, `username_incarnation`, `application_access_id`, `application_grant_id`, `created_at`, `created_by`, `expires_at`, `revoked_at`, `revoked_by`, `last_used_at` |
| `access_key_type_links` | The access key type names an access key carries, in order; cascade with their token. | `key_id`, `access_key_type`, `access_key_type_order` (composite primary key on the first two) |
| `principal_access_key_types` | An account's own decision on one access key type; no row means the account follows its groups. Cascades on principal deletion. | `principal_id`, `access_key_type` (composite primary key), `decision` (`allow` or `deny`) |
| `group_access_key_types` | One access key type a group allows its members; cascades on group deletion. | `group_id`, `access_key_type` (composite primary key) |
| `local_password_failures` | Failed local-password verifications and lockouts per principal and client source. | `principal_id`, `source`, `failed_attempts`, `last_failed_at`, `locked_until` |
| `browser_sessions` | Browser cookie sessions backed by `user_manage` broker tokens. | `token_id`, `principal_id`, `login_method`, `login_method_id`, `auth_time` |
| `resources` | Typed selector entries shared by grants and tokens. | `resource_id`, `resource_type`, `selector_kind`, `selector_value`, `display_name`, `browser_url`, `allowed_execution_contexts_json`, `enabled`, `version`, actor metadata |
| `resource_groups` | Flat named collections of included/excluded resources. | `resource_group_id`, `name`, `version`, actor metadata |
| `resource_group_members` | Membership with explicit include/exclude effect. | `resource_group_id`, `resource_id`, `effect` |
| `policy_revisions` | Singleton durable generation for resources, groups, and grants. | `id = 1`, `generation`, `updated_at`, `updated_by` |
| `imported_catalog_revision` | Durable revision of the imported service catalog. | `singleton = 1`, `revision` |
| `policy_grants` | DB-authored service policy grants used when `policy.authority = "managed"`. | `grant_id`, `grant_order`, `service`, `actions_json`, `resources_json`, `credential_mode`, `priority`, `status`, `version`, actor metadata |
| `policy_grant_subjects` | Ordered exact subjects attached to one authored managed service policy grant. | `grant_id`, `subject`, `subject_order` |
| `policy_grant_contexts` | Ordered finite execution contexts attached to every managed service policy grant. | `grant_id`, `execution_context`, `context_order` |
| `service_policy_management_assignments` | Direct service scope for accounts explicitly assigned the service policy manager role. | `assignment_id`, `service`, required `principal_id`, `created_at`, `created_by` |
| `principal_identity_access` | Shared attested-identity gate for each human. | `principal_id`, unique `incarnation`, `paused`, positive `version`, `updated_at`, `updated_by` |
| `principal_username_bindings` | Exact namespace/name bindings to humans, including disabled name reservations. | immutable `binding_id`, `principal_id`, `namespace`, `username`, `enabled`, `read_only`, `version`, creation/update metadata |
| `principal_identity_tokens` | Encrypted fingerprint identity inventory, exactly one row per human. | `principal_id`, fingerprint/ciphertext/nonce/key ID (all empty when not configured), `enabled`, `read_only`, monotonic `revision`, `updated_at` |
| `principal_service_limits` | Per-principal service invocation limit overrides for managed identity authority. | `principal_id`, `service`, `requests`, `window_seconds`, `created_at`, `created_by`, `updated_at`, `updated_by` |
| `oidc_provider_state` | Reconciled durable identity for the one configured Microsoft provider. | fixed `provider_id = 'microsoft'`, tenant/client IDs, enabled flag, config generation/fingerprint, membership TTL |
| `oidc_authorization_flows` | Bounded, one-use browser authorization flows. | monotonic `flow_sequence`, hashed state/browser binding, provider generation, encrypted payload/nonce, return path, expiry/consumption outcome |
| `oidc_subject_flow_watermarks` | Highest trusted callback sequence accepted for each Microsoft subject. | canonical external subject, `last_flow_sequence`, `updated_at` |
| `external_group_bindings` | Microsoft group-object-ID mappings to managed groups. | binding ID, unique external group ID, group ID, active/disabled status, actor metadata |
| `oidc_membership_refresh_state` | Completeness and freshness window for a login method's latest accepted group claim. | login method ID, observed/evidence timestamps, `valid_until` |
| `external_principal_groups` | Microsoft-derived group contributions by mapping. | login method ID, binding ID, observed/evidence timestamps, `valid_until`, `directory_confirmed`, `transition_until` |
| `oidc_membership_renewals` | The encrypted Microsoft refresh token of a Microsoft login method and its renewal state, when membership renewal is enabled. | login method ID, `token_version`, `state`, `ended_reason`, payload version/key ID/nonce/ciphertext, `observation_iat`, `last_renewed_at`, `last_attempt_at`, `failure_count`, `last_failure_code`/`last_failure_at`, `next_attempt_after` |

`policy_grants.grant_id` is a durable text identifier. When a managed grant is
created without an explicit ID, the broker stores a generated UUID. Explicit
IDs are accepted as safe slugs with 1-128 characters using letters, numbers,
dots, underscores, or hyphens, excluding `.`, `..`, `export`, and `validate`.
Each authored managed grant stores one row in `policy_grants`, ordered subject
rows in `policy_grant_subjects`, and one to 64 ordered rows in
`policy_grant_contexts`. Active grants must have at least one subject, while
disabled grants may temporarily have none; every status retains a nonempty
context list. The runtime expands subjects from
active grants into concrete policy candidates without creating separate durable
grant rows.

The `credentials` table is uniquely keyed by
`(owner_kind, owner_principal_id, service, name)`. The current implementation
supports user-owned managed credentials. The secret material table is one-to-one
with credentials through `credential_id` and `secret_ref`; deleting a credential
row cascades to its encrypted material.

Public credential API responses omit `secret_backend`, `secret_ref`, and
`material_version`. Those fields are internal storage and concurrency details.

Managed policy authority reads only active `policy_grants` rows into the runtime
snapshot. Disabled or deleted grant rows remain stored for later management and
audit workflows, but they do not authorize provider or gateway operations.
`policy_revisions.generation` is emitted as `policyGeneration` for managed
policy snapshots.

`policy_grant_contexts` stores normalized finite context lists. Missing writes
cannot be masked by a JSON default, and exact context filtering does not require
JSON parsing.

The service policy management assignment table has a unique `(service, principal_id)`
pair and a principal foreign key using `ON DELETE RESTRICT`. An assignment can be
created only for an active account with `role = service_policy_manager`, checked
under the same exclusive transaction guard as insertion. PUT is idempotent and revocation
deletes the row. Groups never supply policy-management scope. Assignment changes
do not increment `policy_revisions.generation`, since invocation policy is unchanged.
Changing role removes the account's direct assignments atomically; disabling the
account preserves them. Service configuration remains TOML-owned. An assignment
for an unavailable service is dormant until that service returns.

`broker_tokens` has nullable `paused_at` and `paused_by` columns. Pause/resume
maintains the pair together; status is derived rather than stored as an enum.

### Resource graph and publication

Resource identity is unique across `(resource_type, selector_kind,
selector_value)`. All selectors store an empty, non-null selector value so SQL
uniqueness also prevents duplicate all entries. Resource-group membership uses
`include` or `exclude`; groups have neither nesting nor enabled state.

Grant `resources_json` and token `scopes_json` store strict reference selections.
The writer checks references and applies the mutation in the same exclusive
transaction. The “Used by” view combines JSON references with group membership.
Deleting a resource never silently removes policy or live token references.

Resource, resource-group and grant writes increment the shared policy generation and
validate the entire candidate graph before publication. Startup/reload reads the
graph from one transaction and publishes one immutable runtime snapshot. Request
authorization and effective access do not consult mutable resource-group membership
outside that snapshot.

### Request snapshot revision

The serving Broker can resolve direct and application-issued agent
tokens for local and Microsoft Entra accounts, group evidence, limits
and encrypted records from memory. It reads this view and the single
row in `main.request_snapshot_revision` in one repeatable-read transaction.
The row holds a nonnegative `bigint` counter, a nonzero random UUID, and seven
nonnegative `bigint` per-domain counters (`identities_revision`,
`attested_revision`, `oauth_revision`, `imports_revision`,
`resources_revision`, `credentials_revision`, `limits_revision`). Each advance
increments the global counter, replaces the UUID, and increments every domain
counter whose projection reads from the modified table. Broker compares both
global values because independent changes can produce equal counters, and uses
the per-domain counters on verified fast-header owner reloads to reuse
unchanged immutable domains without extending the configured snapshot lifetime.

The [request-snapshot statement triggers](../crates/agent-access-core/src/postgresql/schema/request_snapshot.sql)
advance this row in the same transaction as a covered change. PostgreSQL
orders advances with the row lock and rolls them back with the business
data. Inserts, deletes, updates, cascading changes and table clears all
participate. One transaction can advance the counter several times.

| Tables | Changes that affect the revision |
| --- | --- |
| `broker_tokens` | Agent token identity, application binding, hash, account, scopes, expiry, pause, revocation and transitions into or out of `agent_invoke`. |
| `application_access`, `application_grants` | Issuing application ID, access policy (`enabled`, `read_only`, `version`) and non-rotating confidential grants backing forwarded application keys. |
| `principal_identity_access`, `principal_identity_tokens`, `principal_username_bindings` | Human identity-access gate state, non-secret identity-token fingerprint/path settings (`enabled`, `read_only`, `revision`), and trusted username bindings. |
| `access_keys`, `account_usernames`, `principal_access_key_types`, `group_access_key_types` | Broker-tools forwarded application keys (`origin = 'application'` with `broker_tools_fingerprint`), account username allocations/confirmations, and principal/group access-key type rules. |
| `principals`, `principal_login_methods` | Account identity, kind, status, role, self-service, external subject and OIDC method status and binding. |
| `groups`, `principal_groups` | Group IDs, status and assignments. |
| `oidc_provider_state`, `external_group_bindings`, `external_principal_groups` | Provider and directory settings, active mappings, confirmations, transitions and membership validity. |
| `oidc_membership_refresh_state`, `oidc_membership_renewals` | Group evidence, deadlines, token version, renewal state and retry timing. The request view excludes Microsoft renewal secrets. |
| `principal_service_limits` | Complete override rows, including their actor and timestamp fields. |
| `credentials`, `credential_secret_material` | Credential identity, owner, selection fields, status, metadata, secret references, material version and encrypted material, including rewrap. |
| `oauth_registrations`, `oauth_slots` | Registration fingerprint, owner, generation, configuration and encrypted slot payload. |
| `imported_services`, `imported_secret_material` | Definition, accepted metadata, status, service and execution versions, and purpose-specific material. |
| `resources`, `resource_secret_material` | Resource selection, contexts, enablement, version and encrypted attributes. |

The triggers compare the relevant old and new rows. Empty writes,
unchanged values, directory observation timestamps and updates confined
to `last_used_at` leave the pair unchanged. Changes confined to browser
sessions, management tokens, lease renewals, exports or audit history
also leave it unchanged. A related change to a covered record still
counts. Policy, access-key export and mutation receipts use independent
mechanisms.

The owner invalidates affected lookups before sending the business
commit. An uncertain commit blocks replacing those answers until the
writer's outcome is resolved. Other instances can stage request data
but cannot use it for requests without first winning ownership and
validating the deployment and revision. Background checks use
`postgresql.request_snapshot_poll_interval`. The same query reads
`policy_revisions.generation` and `imported_catalog_revision.revision`
for [policy confirmation](availability.md#policy-confirmation). The catalog
revision is separate from the snapshot's `imports_revision` counter.
Matching polls and promotion preserve the original
[`request_snapshot_max_age` deadline](configuration.md#request-snapshot-checks).
An earlier token expiry or loss of serving authority takes precedence.
Missing, invalidated or expired entries require a fresh guarded lookup.
Keep direct SQL edits out of live deployments. A trigger alone cannot
invalidate the current owner's memory immediately.

## Store Admission

Use a writable PostgreSQL 16 or later endpoint and a UTF-8 database.
The [store commands](postgresql-commands.md) perform offline provisioning,
verification, import, approval and migration. Neither startup nor reload
creates or upgrades the managed schema. The public store location consists
of the backend type and deployment UUID. Keep endpoint details, key files
and private verification reports with the operators.

For a stopped maintenance check or restart-only managed change, back up the
database, configuration and keys, stop every candidate and inhibit restarts.
Run [the stopped migration and approval procedure](postgresql-commands.md#migrate-or-approve-a-stopped-installation)
with the same deployment UUID. The schema owner runs `store migrate` to
upgrade an intact `001_managed_postgresql` installation or verify a current
one. The command checks the catalog, ledger, deployment, ownership and data,
refuses a live lease or pending approval, and preserves snapshot revisions.
Approve the target settings or incompatible build with the next
`configuration_revision` and verify the target before enabling starts.

For the control row the runtime role needs `SELECT` on
`main.request_snapshot_revision` (including `singleton`) and `UPDATE` on its
`revision`, `tag`, and seven per-domain counter columns (`identities_revision`,
`attested_revision`, `oauth_revision`, `imports_revision`, `resources_revision`,
`credentials_revision`, `limits_revision`). The triggers run with the
writer's privileges. Check that named grants cover `main.request_snapshot_revision`
and the trigger functions when privileges are granted explicitly rather than
through default privileges. The runtime needs no schema creation, trigger
management or table truncation rights. Keep public access revoked.

A candidate verifies the current deployment, settings and build before
claiming ownership. Each process generates a new holder UUID. An eligible
candidate can claim a free or expired lease under the exclusive transaction
guard. The database advances the generation for each claim. Both identifiers
must match before a writer can change managed authority.

Most mutations take the exclusive transaction guard. Independent usage
updates and lease renewals take it in shared mode. A renewal also locks
the ownership row before checking time and eligibility. The ordered
access-key snapshot export pins a separate repeatable-read transaction
under its writer guard
and releases the writer before enumeration. Rate histories remain local
to the process.

The application VIP should direct business traffic only to a host returning
200 from `/v1/readyz`. A live standby can answer `/v1/healthz` while returning
503 from readiness. During a short database interruption, eligible requests
may still use a valid local view within the last confirmed serving window.
Other operations can fail on the same host. See [availability](availability.md)
for withdrawal and recovery. Broker discards unusable connections and
connects again through the configured endpoint. If a commit reply is
lost, a fresh, ordered check must resolve
the original outcome before a conflicting change. Never assume the
interrupted operation rolled back or automatically repeat an issuance.

The six OIDC tables above enforce
one Microsoft OIDC method per principal and support pending-flow expiry,
watermark ordering, binding-by-group lookup, and external-membership expiry and
binding lookup. The existing provider/subject unique index also ensures that one
Microsoft subject cannot be linked to multiple principals. A Microsoft external
group object ID can map to only one managed group, while multiple distinct
external group IDs may map to the same managed group. Binding targets are
immutable. Disabling a binding immediately deletes its current contribution
rows; re-enabling it does not restore membership until a later complete
Microsoft login. Hard deletion is accepted only after disable.

## Broker Tokens

Broker tokens are generated by the broker as opaque `aab_`-prefixed values and
returned only when issued. Values that start with `aab_ak_` are
[access keys](#access-keys-and-usernames), which are not broker tokens
and are never stored here. The raw token is not stored. The database stores an
HMAC-SHA-256 hash of the token using `broker_tokens.hash_key_ref`, encoded as
base64url without padding.

Token classes are:

| Class | Use |
| --- | --- |
| `agent_invoke` | Agent invocation through the public invoke API. |
| `user_manage` | A principal managing its own credentials and agent tokens, plus assigned service policy when applicable. |
| `admin` | Managed-store administration through management APIs. |

Token rows remain present after expiry, pause, or revocation. The nullable
`paused_at` and `paused_by` columns record pause state. Pause/resume operations
set or clear the fields together and only accept `agent_invoke` tokens. No
status column is stored. Management and portal views derive state in this
precedence: Revoked, Expired, Paused, Active. This means later expiry or
revocation supersedes a displayed pause, and revocation permanently wins any
transition race.

Admission checks revocation, expiry, and pause on every request before current
principal, group, grant, credential, or upstream work. A paused request fails
with `broker_token_paused` and does not update `last_used_at`. Resume reuses the
same secret, expiry, caveats, and dynamically resolved grants. A request already
admitted when pause commits may finish. Management APIs can still inspect
historical and paused state. Rotating the broker-token hash key without a token
migration makes existing token hashes unresolvable, so the hash key should be
backed up and rotated only with an explicit operational plan.

Each Broker token check evaluates the applicable memberships. Microsoft
membership and renewal checks use the live store. Reported groups include
disabled groups, but only active groups can authorize access. Successful
resolution can record use even if a later rate or policy check denies the
request. Admission rechecks resolve the token again.

For requests using a local snapshot, `last_used_at` on tokens and personal
credentials is approximate. The owner batches reports and normally records
at most one update per five minutes per token or credential version. A
rotated credential can record its first use sooner. A busy row, full
queue, database interruption or shutdown may leave an older display time.
The owner checks the exact credential version before updating the row.
Stored audit records can help identify individual operations. The audit
writer can drop events independently of usage reporting. Neither source
guarantees a complete history. Application grant use times still follow
the transactional mint and retention rules below.

`agent_invoke` token `scopes_json` requires a Boolean `readOnly` and the finite
`allowedExecutionContexts` caveat; it may contain `allowedServices` and a canonical
`serviceRestrictions` map. True admits only actions currently classified as
reads, even when no service restrictions are stored and grants change later.
False adds no read-only ceiling. Management-token classes reject this member.
Each service entry contains actions and optional `resources` references with
`resourceIds` and `resourceGroupIds`. Missing resources follow grants; a present
empty selection permits no resource access. Group membership, resource contexts,
and enabled state resolve against one policy snapshot at the final grant
decision. A call still waiting for scope resolution sees changes published
during the wait. An operation already authorized keeps its grant decision
while independent caller and credential checks continue to apply. A call
admitted under a configuration that has since been reloaded uses that
configuration’s last published policy. This includes grant changes up to
the reload, even if an intervening import edit replaced the runtime.
On PostgreSQL this final policy and import revision still need valid
confirmation on the serving term. A call spanning a file reload and a
subsequent managed edit can be refused before authorization because the
old configuration no longer has matching evidence. A managed file reload
also closes the prior admission generation. Its old permit cannot start
another upstream send. Existing transfers retain their separate checks.
See [policy confirmation](availability.md#policy-confirmation).

Selected IDs are immutable on issued tokens. Policy changes do not rewrite token
rows. Invalid stored caveats fail closed. Catalog deletion checks live token
references under the same exclusive guard as token insertion.
Paused tokens block deletion; expired/revoked tokens do not. Historical rows can
retain references without live authority, and cannot be reactivated with dangling
references. See [resources.md](resources.md).

`expires_at = NULL` already represents a token that does not expire. No schema
change is required for non-expiring `agent_invoke` tokens; a supported issue API
writes that existing shape only when `never` is explicitly requested and is an
allowed option for that issuance surface. Issuance-policy configuration changes
do not modify existing rows, and non-expiring tokens use the same revocation
path as finite tokens.

### Application access

Applications mint `agent_invoke` Broker tokens for a person
who approved them. Confidential clients can also mint access keys. Migration
`042_application_grants` moves the refresh-token hash from each connected
access to a non-rotating grant. It retains existing codes, requests and
credential links and binds the existing requests and codes to the
confidential client with their application ID. `043_application_client_ids`
enables the same grant column to store a typed ID or client address for
a sign-in under `~unlisted`. See [application access](applications.md).

| Table and columns | Meaning |
| --- | --- |
| `application_access`: `access_id`, `principal_id`, `application_id` | Immutable identity. A unique person and application pair holds one access. A trigger limits the owner to a human principal. |
| `application_access`: `enabled`, `read_only`, `version` | Access settings and their version. Approval, renewal, lapsing and disconnect leave the settings and version unchanged on a retained row. |
| `application_access`: `created_at`, `connected_at`, `last_used_at`, `updated_at`, `updated_by` | Creation time, latest successful exchange time (initially the first approval), latest exchange or refresh time, and the time and actor of the latest settings write. `last_used_at` is null before the first exchange. |
| `application_grants`: `grant_id`, `access_id`, `rotates` | UUIDv4 identifying the sign-in, link to its access, and whether the refresh token rotates. Confidential grants have `rotates = 0`, with at most one non-rotating grant per access. |
| `application_grants`: `client_id`, `resource` | Exact client ID for an unlisted sign-in or a registered client address for a listed sign-in that used one. `client_id` is null otherwise. `resource` is the optional MCP address from authorization with its query removed. |
| `application_grants`: `created_at`, `last_used_at` | Creation and last successful mint by exchange or refresh. A migrated grant takes these times from its access, falling back to the access's connection time for an unset `last_used_at`. |
| `application_grants`: `refresh_token_hash`, `refresh_handle_hash` | Unique keyed hashes of the current whole token and, for a rotating grant, its stable handle. The handle hash uses a separate key label. |
| `application_grant_retired_tokens`: `grant_id`, `refresh_token_hash`, `retired_at` | Grant link, keyed hash of a retired token, and when it was retired. The grant and token hash identify the row. The Broker honors the row for 60 seconds after retirement. The next purge during token activity removes it after the window ends. Ending a grant cascades to its retired rows. |
| `application_grant_retired_tokens`: `retry_secret_nonce`, `retry_secret_ciphertext` | Nonce and ciphertext for the current token's secret half. The Broker derives the encryption key by hashing the immediately previous token with the Broker's token hash key and a context label for refresh retries. Only that token's retirement row carries these values, and both are null on earlier rows. |
| `application_authorization_requests`: `request_sequence`, `request_hash` | Insertion order and the unique SHA-256 hash of the browser's request ID. |
| `application_authorization_requests`: `application_id`, `client_id`, `client_type` | Application and exact OAuth client binding. `client_type` is `confidential` or `public`. |
| `application_authorization_requests`: `encrypted_payload`, `encryption_nonce` | AES-256-GCM-encrypted redirect URI, PKCE challenge, and optional state and resource, with its encryption nonce. Decryption requires the raw request ID and the Broker-token hash key. |
| `application_authorization_requests`: `created_at`, `expires_at`, `consumed_at` | Creation, expiration and optional consumption timestamps. |
| `application_authorization_codes`: `code_hash`, `access_id` | Keyed hash of the one-use code and the access bound to it. |
| `application_authorization_codes`: `application_id`, `client_id`, `client_type`, `resource` | Exact application and OAuth client binding and optional MCP resource. |
| `application_authorization_codes`: `redirect_uri`, `code_challenge`, `created_at`, `expires_at`, `consumed_at` | Bound return URI and PKCE S256 challenge, plus creation, expiration and optional consumption timestamps. |
| `broker_tokens`, `access_keys`: `application_grant_id` | Indexed, immutable link to the grant that minted the credential. Older application credentials with no surviving grant and non-application credentials have null here. The column has no foreign key, so retention preserves the link after its grant ends. |

The current configuration must resolve an authorization request's or code's
client ID to the same application and type and still accept the return URI.
For an unlisted client, its presented ID must match exactly at code exchange,
refresh and revocation. A reload that lists that client ends the affected
credentials while retaining their grants under `~unlisted`.
Codes and refresh tokens use the prefixes `aac_` and `aar_`, outside the
`aab_` token namespace, and no identity path resolves them.

Exchange and refresh use exclusive writer transactions. Confidential exchange
replaces every prior grant on the access, ends their credentials and
cancels other codes. Installed exchange adds a grant. At 64 grants it
ends the least recently used grant with its tokens, ordered by last use,
creation and grant ID. An installed refresh classifies the token before
grant eligibility checks. Successful refresh with the current token
rotates its secret. The immediately previous token can recover that secret
for 60 seconds in a successful retry. At 16 live Broker tokens for a grant,
another mint revokes that grant's oldest live token in the mint transaction.

A Broker token minted for an application is an ordinary `broker_tokens` row.
Application tokens and keys also carry `application_access_id` without a
foreign key. Key resolution and token status require the credential's own
grant. Ordinary Broker-token admission uses the stored token state.

The personal and administrative Broker-token lists select only rows with a
null `application_access_id`. The access reports the count of its unrevoked,
unexpired Broker tokens and application keys in `liveTokenCount`. Each kind has
its own minting cap. Application keys have no stored type links and resolve
against the current registration's eligible types. They have an independent cap
of 256 live keys per access, counted and inserted in one exclusive writer transaction.
Portal and administrator key lists and key-id operations exclude them; the
per-account cap of 100 excludes them, while username key counts include them.
The trigger `application_access_tokens_on_principal_disable`
revokes a person's application-minted Broker tokens whenever their status becomes
`disabled`, on every path that changes it.

Disconnect, confidential code exchange, access disable and removal end both
kinds transactionally, before an access row is deleted. Refresh-token
revocation ends the credentials minted by that grant. Confidential
refresh-token revocation applies disconnect retention when it was the last
grant. Installed refresh-token revocation and reuse leave other grants,
outstanding codes and settings intact. A read-only change ends Broker
tokens only.
Principal disable and identity-access pause make keys inactive without
revoking them. Forwarded key
admission uses a read-only fingerprint lookup and rechecks complete active
state and current limits when comparing its private proof after waits; it
never writes usage and adds no membership renewal beyond the fingerprint path's.

An access stays connected while a grant counts. A rotating grant that has
exceeded the application's current `refresh_idle_ttl` cannot refresh, but
counts while it still has a live Broker token. Once it has none, retention
removes that grant without changing any code or access settings. A removed
registration and the disabled shared application have no current idle TTL.
Their grants and last-use times remain stored. Re-enabling unlisted
applications compares their last-use times against the configured idle TTL.
Retention deletes used or expired requests, expired codes, and
application-minted Broker tokens and keys once expired or revoked for 7 days.
It retains an access while a grant counts, a code awaits exchange, a live
credential remains or an administrator's restriction applies.
Startup and reload revoke Broker tokens the current configuration no longer
mints. This includes tokens of the shared application when it is disabled
and tokens of unlisted sign-ins whose client IDs become listed. Keys end in
the same reconciliation when their registration is removed or set to `none`,
or their grant no longer belongs to the client after a change to its type
or client address. Reconciliation sets
`revoked_by` to `system:application_registration` and counts both credential
kinds in `revokedTokens`. The key evaluator checks the current registration
even if reconciliation fails.

### Agent token issuance storage and upgrade

The checked `agent_token_issuance` mode defaults to `inherit` for principals
and `disabled` for groups. Each starts with an empty context list.
Read-only and Write-capable policies reference their explicit context rows.
Each context table has a cascading foreign key to the owner and a composite
primary key. Broker resolves the applicable mode and contexts inside the
issuance transaction from account policy or active managed memberships.
Existing tokens carry their own contexts and `readOnly` value.

SQLite source versions 033 and 034 introduced the token scope field and
explicit context lists. Import copies the resulting rows, hashes and scope
bytes unchanged. It never seeds new contexts, rewrites JSON or repairs
collisions. Complete those upgrades using the previous installation before
creating the SQLite backup. Later changes to the context registry do not
expand stored grants or tokens.

All stored policies enforce mode/list invariants, unique canonical names and
at most 64 contexts. There is no persisted effective-policy cache or copy of the
registry. The managed store requires the validated registry explicitly.
Configuration-membership admission separately checks every principal's saved
references under either identity authority, and every group's references under
managed identity. Under TOML identity, dormant group rows retain structural
validation but cannot block retirement. See [context retirement and recovery](operator-guide.md#issuance-context-retirement-and-recovery)
for default-registry staging and switching back to managed identity.

## Access Keys and Usernames

An access key is a bearer token for a resolving service, not for the Broker. Its value
is `aab_ak_` followed by 43 characters of `[A-Za-z0-9_-]` (32 random bytes,
base64url without padding). It shares the `aab_` prefix with broker tokens
but is a different kind of token: it is stored in `access_keys`, never in
`broker_tokens`, and every Broker token path looks only in `broker_tokens`,
so an access key presented as a Broker credential is refused as an unknown token.
The prefix is reserved everywhere else too: a static principal token, a
trusted caller credential and an imported identity token may not start with
it.
A trusted caller resolves an access key through
[`POST /v1/access-keys/resolve`](http-api.md#access-key-resolution). Keys are
issued, listed and revoked through the
[management routes](http-api.md#usernames-and-access-keys).

### Usernames

`account_usernames` holds the ID a subject is known by to the services that
resolve its access keys. The primary key
`account_username` holds people's names and service-account principal IDs together,
so a person's name can never equal a service account's ID, in either order of
creation. A name is 1 to 256 bytes of letters, digits and `._@+-`, compared
exactly, and never `anonymous`.

- A service account's row is its principal ID. Triggers create it with the
  account, on every path that creates one or changes a principal's kind to
  `service_account`, and remove it when the kind changes away. Creating a
  service account whose ID a person holds as a name is refused, and so is
  one whose ID is on either of the operator's
  [`usernames`](configuration.md#usernames) lists.
- A person's row is written by derivation from their email or by an
  administrator; `origin` records which. Names the operator lists in
  [`usernames.reserved_names`](configuration.md#usernames) are refused
  when a name is allocated.
- Each row is one allocation with its own random `incarnation`. Changing a
  name deletes the row and inserts another; taking it away deletes the row.
  The allocation columns are immutable, so an incarnation never returns.
- `confirmed_at` and `confirmed_by` record an administrator's confirmation of
  a name listed in `usernames.existing_usernames`. Confirmation does not
  change the incarnation.

Whether a held name is usable is evaluated against the current configuration,
not stored: a person's name is unusable while the operator reserves it, or
while it is a listed existing username without a confirmation. A service
account's name is unusable while it is on either list; it cannot be
confirmed.

`principals.account_username_mode` holds how a person's name is decided:
`from_email` (the default, and the value every existing account starts
with) or `manual`. The name itself is stored in `account_usernames`, never
computed when it is read. Automatic writes fill only missing names for
eligible accounts. Profile updates, mode changes, sign-ins and the bounded
startup or reload backfill preserve the current allocation and its keys.
An explicit manual rename or release ends the allocation. Why a person holds no name is not stored: it
is evaluated from the current email, mode and configuration when the
account is read. The profile email only names the account it is stored
on; no lookup by email finds or merges accounts.

`principals.microsoft_blocked_at` records when a directory read blocked a linked
account. `microsoft_lifts_disable` records that this block disabled an active
account. An administrator's disable clears this flag. A lift only reactivates
the account when the flag is still set.

Releasing an account username writes the released name to
`principals.previous_account_username`. An unrecorded earlier release leaves this field null. `/v1/me` reads it for `accountUsernameNotice` when the person
still has affected personal keys.

### Access keys

`access_keys` stores a keyed HMAC-SHA-256 of the raw key, computed as
`broker_tokens` computes a Broker token's, under `broker_tokens.hash_key_ref`.
The raw key is returned once when the key is minted and is not stored.
Broker-tools application keys also store the SHA-256 of the whole raw key as
`sha256:` plus 64 lowercase hexadecimal digits. Proxy-only application keys,
portal keys and administrator keys store no fingerprint. Raw keys and
fingerprints are excluded from ordinary reads, logs, audit and `Debug`.
The expiry constraint is `CHECK (expires_at IS NULL OR expires_at > created_at)`.
The immutability trigger compares expiry with `IS DISTINCT FROM` so neither a finite
expiry nor NULL can be replaced.

| Field | Meaning |
| --- | --- |
| `key_id` | `ak_` followed by 32 hexadecimal characters; safe to show and log. |
| `principal_id` | The owner: a person for `portal` and `application`, a person or a service account for `administrator`. A trigger refuses any other pairing. |
| `name` | A creator-chosen label, 1 to 128 bytes, or the registration ID for an application key. |
| `origin` | `portal` (the owner created it), `administrator` (an administrator issued it for the owner) or `application` (minted through an application's refresh grant). |
| `application_access_id` | Immutable nullable access link, with no foreign key. Application keys retain it after access removal. |
| `application_grant_id` | Immutable nullable grant link, indexed without a foreign key. Application keys retain it through retention. |
| `broker_tools_fingerprint` | Immutable nullable unique fingerprint for the trusted identity path, permitted only on application keys. |
| `username_incarnation` | The owner's username incarnation at mint. |
| `created_at`, `expires_at` | Mint time and immutable expiry. `expires_at` is nullable: NULL means never; a timestamp must be later than `created_at`. |
| `revoked_at`, `revoked_by` | Set together, once. A trigger refuses any later change. |
| `last_used_at` | Written when a key resolves as active, at most once every five minutes per key. A failed write does not change the answer. |

`access_key_type_links` lists the [access key type](configuration.md#access-key-types)
names a portal or administrator key carries, 1 to 16 of them. Application keys
have no links: their types come from the current registration. Only type names
are stored in links. At evaluation,
a type's maximum is unlimited when its current `lifetime_options` include
`"never"`, or the longest listed duration otherwise. Who may hold the type
comes from the current account and group settings. A finite maximum is
counted from `created_at`; changing the list does not change `expires_at`.
Resolution reports the earlier of those two finite limits as `validUntil`,
or null when neither limit is finite.

`principal_access_key_types` and `group_access_key_types` hold the
[access key types](roles.md#access-key-types) an administrator sets:
one row for each access key type an account allows or denies and for each
access key type a group allows. The primary key keeps an account from allowing
and denying the same access key type. Rows name access key type IDs only, and every
ID must be defined by the configuration at startup and at reload.

A key is active only while all of these hold: it is not revoked or expired;
its owner is enabled; a person's
[identity access](#managed-identity-access-and-bindings) is not paused; the
owner holds a usable username whose incarnation is
the one the key records; the owner holds at most 256 distinct active groups;
and at least one carried access key type is configured and
either has an unlimited maximum or is within its finite maximum counted
from `created_at`. That type must be allowed by the owner's access key type
setting: not denied by the account, and allowed by the
account or by an active group it belongs to. Both the 256-group limit and the
type decision count local memberships. They also count Microsoft-linked
memberships while directory integration is on. A key
whose owner's name was changed or taken away, or whose owner lost access to
its types, therefore stops being active without its row changing.

An application key also requires its linked access to exist and be enabled,
its own grant to exist under that access, and its current registration to
allow connecting. Only registered types that the person currently may hold
are returned.

Portal and administrator key rows are not pruned; application keys are deleted
7 days after expiry or revocation. Disabling a principal or pausing a person's
identity access does not revoke access keys: they are inactive meanwhile
and active again afterwards. A person whose identity-access row is missing
never has an active key.

## Admin Roles And Browser Login State

`principals.role` stores exactly one of `user`, `auditor`,
`service_policy_manager`, or `admin`. The separate `self_service_enabled` boolean
controls personal tokens, credentials, connections and self-service audit; it does
not change invocation grants, invalidate agent tokens, or prevent stored credentials
and OAuth refresh from serving an authorized invocation. Personal token issuance
and resume, credential writes, and OAuth connect/claim/final save recheck the setting
inside their transaction. Essential sign-in, session, password and logout operations
remain available.

A single read transaction resolves the live principal and management scope. Admins
have global administration, Auditors have global administrative reads without writes
or secret reveal, and service policy managers can write only their assigned services.
Read and write scopes use separate Rust types. Humans default to `user`, true;
system accounts allow `user` or `service_policy_manager` with configurable self-service
(default true); service accounts require `user`, false and invocation-only tokens.

Actual role changes remove direct service scopes and revoke all unrevoked `admin`
class tokens in the same transaction. This prevents an Auditor token becoming writable
when its owner is promoted. Flag-only updates and no-op role changes do not revoke
such tokens. Admin-class tokens may be issued only to human Admins or Auditors and
remain limited by the live role. Disabling a principal prevents token/session admission
without revoking token rows. The store protects the last active human administrator
against demotion, disable and loss of the final local-password sign-in path.

When `[management.initial_admin]` uses `mode = "create_if_empty"`, startup
creates the configured principal with role `admin` and self-service enabled, and creates an active
local-password method with `must_change_password = true` only if the principal
table is empty. The bootstrap does not run once any principal exists.

## Managed Groups

Managed identity authority stores groups in the `groups` table. Group IDs are
immutable, use the normal safe identifier syntax, and reserve `anonymous` for
the virtual unauthenticated subject. `display_name` and `description` are
metadata only; they never affect authorization.

`auto_enroll_new_microsoft_users` is a non-null 0/1 column, checked by PostgreSQL
and defaulted to 0. When set to 1 on an active group, principals whose
`microsoft_group_enrollment_processed` marker is false receive missing ordinary
local memberships at successful Microsoft sign-in. The marker becomes true in
that transaction, even when no groups qualify. The setting is owned by the group
row and is not projected from TOML. A disabled group keeps the flag but is
excluded from enrollment; re-enabling resumes enrollment for future first sign-ins.
Neither changing the flag nor re-enabling a group backfills existing accounts.
A flag-only update to the existing value writes nothing, including updater
metadata. Group mutations capture actual flag changes inside the transaction
for supplemental audit emission.

`principal_groups` references both `principals.principal_id` and
`groups.group_id`, so adding membership requires an existing principal and an
existing group. Membership rows can be added to active or disabled principals;
disabled principals still cannot authenticate or exercise those memberships
until re-enabled. Membership rows can remain while a group is disabled. Raw
identity summaries and audit records keep the membership, but policy evaluation
joins through `groups` and only uses groups with `status = 'active'`.

Hard delete and rename are intentionally absent. Disable a group to stop it from
authorizing while preserving membership and audit continuity.

## Browser Login State

The same-origin portal supports local principal/password login and optional
single-tenant Microsoft OIDC login. Both methods may belong to one principal.
The explicit admin enable operation creates or re-enables a
`principal_login_methods` row with `method = "local_password"` and a fresh
password; reset only updates an active local method. Neither operation enables
a disabled principal. Microsoft linking creates an independent OIDC row bound
to the configured tenant and an
exact Microsoft user Object ID. The stored local-password material is an
Argon2id PHC string over an HMAC-SHA-256 peppered password digest; the pepper is
loaded from `browser_auth.local_password.pepper_ref` and kept outside PostgreSQL. New hashes use at least 64 MiB memory and 3 iterations. API responses
serialize login-method metadata but omit the PHC hash and expose OIDC identity
as structured tenant and user Object IDs rather than the internal subject.

Login methods and browser sessions are valid only for `kind = user` principals.
Service accounts cannot be assigned an admin role or issued `user_manage` or
`admin` tokens; only `agent_invoke` tokens may target them. Issuance and token
resolution both enforce this rule, while administrators may still disable,
re-enable, group, grant, credential, and rotate agent tokens for the account.

Failed local-password verifications (login and password change) are counted in
`local_password_failures`, one row per `(principal_id, source)`. The source is
the resolved client address after `trusted_proxies`: the full IPv4 address, or
the IPv6 /64 prefix; IPv4-mapped addresses and addresses in the NAT64 prefix
`64:ff9b::/96` use their embedded IPv4 address. When a source reaches
`max_failed_attempts`, that row gets `locked_until` and only that source is
rejected for that principal until it passes; a success clears the verifying
source's row. Rows are keyed by the principal ID as submitted, without a
foreign key, so unknown principal IDs are counted and locked like existing
ones. Each recorded failure prunes rows whose lockout has expired and whose
`last_failed_at` is older than `lockout_ttl`; every remaining row holds live
failures and is never evicted to make room for another source.

A principal keeps at most 256 per-source rows. Once it has 256, failures from
sources without their own row count into the principal's overflow row, stored
in the same table under the reserved source `*` (never a valid source value).
The overflow row counts and locks like a per-source row under the same
`max_failed_attempts` and `lockout_ttl`; while it is locked, every source
without its own row is rejected for that principal, and sources with their own
row keep their own state. A success clears only the verifying source's row,
never the overflow row.

The table has a global cap of 65,536 rows. Recording a new row at the cap
first evicts rows whose principal ID is not a registered principal (no
`principals` row), oldest `last_failed_at` first, whether or not they are
locked. Rows of registered principals are never evicted by the global cap:
they are already bounded at 257 rows per principal, so only such rows can take
the table past the cap. The admin unlock route deletes every row for the
principal, including the overflow row; setting or disabling the local password
does too. Admin login-method
records report `locked` (whether any source is locked) and `lockedUntil` (the
latest active expiry), never source addresses. The login-method `status` is
`active` or `disabled`; lockout is tracked separately by source. Disabling or
resetting a local password revokes existing browser sessions for that principal and login
method. Admin-set local passwords default to `must_change_password = true`, so
the first browser session can only call session, logout, and password-change
routes until the user changes the password; admins may explicitly clear that
flag when setting the password.

A successful browser login creates a normal `broker_tokens` row with
`token_class = "user_manage"` plus a `browser_sessions` row referencing the
token id. The raw token is returned only as an HttpOnly cookie and is never
stored. Password hashing runs outside PostgreSQL transactions. Local login and password-change requests reserve one of two
password request slots before starting blocking work; saturation returns HTTP 429
(`concurrency_limited`) without queuing a password job. The store also limits
real/dummy verification and password changes to two hash jobs, and reserves one
separate hash slot for administrative enrollment, reset and initial bootstrap.
Login load cannot consume this administrative slot. Combined peak Argon2 working
memory is 192 MiB per process for the managed store. Runtime reloads share
these limits. An old snapshot keeps
its permits until its blocking work finishes, even if the HTTP request is cancelled.
After verification, an exclusive writer transaction checks the current active user and
login method, matches the exact salted password hash, and issues the session or
changes the password atomically. A concurrent administrator reset or disable
cannot authorize a fresh session with the retired password. Password changes
and authenticated logout submit an attempt before the change and a separate
success after commit. Audit delivery cannot affect the transaction or cookie
handling. A failed logout revocation leaves the browser cookie intact.

The browser-session resolver checks the broker-token hash, expiry,
revocation, active principal, browser-session row, active login method, the
session's `password_change_required` flag, and consistency between the token,
session, principal, and login-method rows. Browser sessions require a login
method row; deleting a login method cascades its browser sessions.

### Microsoft OIDC State and Membership

Microsoft authorization state is durable rather than process-local. The store
persists only hashes of the authorization `state` and browser-binding secret;
the nonce, PKCE verifier, and other flow payload fields are encrypted with the
configured OIDC flow key. Claiming a flow records whether the callback supplied
a code or provider error. The single-use claim
prevents replay regardless of the eventual callback result. New flow creation
prunes all expired rows. The configured pending-flow limit bounds unconsumed
rows, while consumed rows remain until their expiry as replay evidence. Subject
flow watermarks prevent a later-finishing older callback from replacing
membership evidence accepted from a newer flow.

Provider state binds all durable OIDC objects to the configured Microsoft tenant
and client. Reconciliation advances `config_generation` when effective OIDC
configuration or secret material changes, invalidating older pending flows.
Existing pending Microsoft enrollments, OIDC login methods or external group
bindings prevent silently adopting a different tenant. Changing the client or
disabling the provider additionally
expires Microsoft membership contributions, revokes Microsoft browser-session
tokens and deletes every membership-renewal record. Reducing the configured
membership TTL clamps existing evidence to the shorter window; other
fingerprint-only changes preserve existing membership.

With directory integration off, each accepted complete group claim replaces that login method's current rows in
`external_principal_groups` and refreshes the corresponding completeness window
in `oidc_membership_refresh_state`. A complete empty group claim is
authoritative: an already linked user may sign in and the replacement removes
all Microsoft-derived contributions. An explicit overage at sign-in or renewal clears the
contributions and sets `groups_received = 0`. A usable renewal credential
for this login permits a retry after backoff. A complete list sets it to 1. Malformed claims
refuse sign-in and preserve earlier evidence under its original deadline.
For a finite lifetime, expiry is `evidence_at = min(iat, now)` plus the
configured TTL. With `"never"`, fresh complete sign-in evidence has a null
`valid_until`. Changing the configuration alone cannot clear a deadline.

With directory integration on and `oidc_provider_state.directory_applied = 1`,
only directory-confirmed memberships qualify for access keys. Sign-in
evidence retains its original deadline capped at eight hours from the
first switch. Confirmed memberships have no token deadline. On switch-off,
directory grants expire one configured finite lifetime after their last
successful read, or eight hours after that read with `"never"`. Preserve the earliest deadline across
restarts and toggles until a fresh observation replaces it. Each active mapping's `directory_read_seq` fences
both successes and failures. `directory_refreshed_at` records the last successful
read start. `directory_error` describes the latest failed attempt.

While directory integration is on, sign-in leaves renewal records alone.
With directory integration off and `membership_renewal` enabled, overage can reuse the same login's
valid credential and original context if no successor is returned. A
successful sign-in with a complete list upserts the login
method's `oidc_membership_renewals` row: a new `token_version` holding the
returned refresh token in state `active`, or state `ended` with
`ended_reason = 'not_issued'` when Microsoft returned none (or one over 16 KiB).
The upsert clears failures and `next_attempt_after` but keeps `last_attempt_at`
and `last_renewed_at`, so a sign-in never shortens the minimum interval between
renewal attempts. A renewal (see [design](design.md#microsoft-membership-renewal))
is the second writer of the method's evidence. The method keeps the highest
raw `iat` of trusted Microsoft ID tokens, including incomplete claims and
superseded sign-in flows. Renewal records mirror this value in `observation_iat`.
Older tokens cannot replace evidence. For equal issue times the latest flow
wins only when there is no renewal record. A sign-in that keeps newer
evidence still issues a session and records any requested renewal credential.

A renewal row's `state` is `active`, `retrying` (after `throttled` or
`unavailable`), `blocked` (after `groups_incomplete`, `client_rejected`,
`request_rejected` or `invalid_response`) or `ended`, with `ended_reason`
`sign_in_required`, `not_issued` or `identity_mismatch`. `last_failure_code`,
`last_failure_at` and `next_attempt_after` are set exactly for `retrying` and
`blocked`; `last_failure_code` holds only that sanitized classification, never
Microsoft's error text. Only non-ended rows hold a payload. Each attempt first
records `last_attempt_at` in its own transaction; its outcome write runs in
another one that requires the same provider generation, tenant and client, the
method still active with the same principal and subject, an enabled `user`, and
the `token_version` read at attempt start, and otherwise writes nothing. A
success, and a `groups_incomplete` failure, store any returned refresh token
under a new `token_version`; a success also records `last_renewed_at`.
`failure_count` counts failed outcomes since the last success or sign-in,
including the one that ends renewal. An ending deletes the payload. State-only
updates keep the `token_version` and do not re-encrypt.

`pending_microsoft_enrollments` holds one explicit reservation per human
principal and a unique canonical `(tenant_id, match_email)`, including disabled
owners. Rows cascade on owner deletion and cannot coexist with any Microsoft
method. The immutable enrollment ID and positive revision fence edits and
cancellation; the server captures tenant identity from reconciled provider state.
Paused providers permit preparation, while login still requires enablement.
No migration creates reservations from profile email. Login first resolves the
immutable `entra:v1:<tenant-id>:<object-id>` subject, including disabled refusals.
Only an unknown subject can consume a matching validated token-email reservation;
its disabled owner refuses login without JIT fallback. Consumption binds that
existing principal and shares the immediate login transaction. Cancellation
releases the reservation without altering prepared access or banning JIT;
unlinking a method never recreates one.

JIT creation requires at least one claimed Microsoft group mapped through an
active binding to an active managed group. Once a login method is explicitly
bound, or when a pending email reservation matches, Microsoft membership and JIT
enablement are not themselves login prerequisites. Direct admin
linking uses the tenant's Microsoft user object ID and reactivates an exact
disabled link; conflicting subject, principal or pending enrollment is rejected. Unlinking
revokes browser sessions backed by that OIDC login method and deletes its
refresh-state, Microsoft-group and membership-renewal rows, while leaving local
group membership, the role, direct grants, and unrelated broker tokens intact.

With directory integration off, Microsoft sign-in refreshes the display name and
profile email from usable claims. With integration on, a first attachment or JIT
creation uses the directory profile. The timer then updates the profile and
existing-account sign-in leaves it alone. Initial local-group assignment then selects all active groups
whose `auto_enroll_new_microsoft_users` flag is set when the principal's durable
processed marker is false. Import preserves the marker for existing principals.
New principals start with it unset. They include email-prepared,
Object-ID-linked and JIT-created accounts, even an established local account's
first Microsoft sign-in. Inserts preserve existing membership attribution and
stamp new rows with callback time and Microsoft sign-in source. The marker
becomes true even for zero inserts. Later sign-ins, unlink/relink and new pending
enrollment never repeat assignment. Local login and renewal perform neither
assignment nor display-name refresh.

Enrollment consumption, name refresh, group selection/inserts and marker,
principal/login method, Microsoft evidence, subject watermark, browser session
and optional renewal record commit in the same exclusive writer transaction.
Concurrent group edits serialize before or after it; a failure rolls it back in
full. The commit is the once-only boundary even if later audit or cookie delivery
fails. Login audit receives the sorted actual `autoEnrolledGroupIds`, `jitCreated`,
consumed `enrollmentId` when present and `displayNameUpdated` for an existing
principal's changed name, without name or raw claim values. Audit records live
in a separate store and are not crash-atomic with these writes.

Effective membership is the deduplicated union of local `principal_groups` and
unexpired Microsoft contributions whose provider, login method, and binding are
active. Raw identity groups may retain membership in a disabled managed group,
matching local membership behavior; policy groups additionally require the
managed group itself to be active. Management detail responses retain source
provenance: local creator/time metadata plus each Microsoft binding, external
group object ID, observation time, and expiry. Removing a local membership
therefore does not necessarily remove effective membership when a current
Microsoft contribution still supplies the same group.
Conversely, an automatically enrolled local row remains effective after the
same group's Microsoft contribution expires or is removed; while both sources
are current its provenance is `local_and_microsoft`.

## Credential Encryption

Managed credential secrets are JSON payloads for supported credential kinds such
as `basic_api_token` and `bearer_token`. Secret payloads are encrypted before
they are written to PostgreSQL. The historical `sqlite_encrypted` backend
label and `sqlite:` secret references are part of the authenticated
credential format. They remain valid in PostgreSQL. Changing those labels
would invalidate the authenticated data.

The credential key ring is configured by `[credential_encryption]`. Each key is
loaded from `env:` or `file:` secret references and must decode from base64url
without padding to exactly 32 bytes. The active key id is used for new writes.

Encryption uses AES-256-GCM with a random 96-bit nonce. The ciphertext is
authenticated with associated data that binds it to the database metadata:

- schema version;
- credential id;
- owner kind and owner principal;
- service and credential name;
- credential profile and kind;
- secret backend and secret reference;
- material version;
- key id.

This means copied or stale ciphertext is not useful unless the surrounding
credential metadata still matches the authenticated values. On credential
update, the broker preserves the `secret_ref`, writes a new ciphertext and nonce,
uses the active key id, and creates a new `material_version`.

Credential verification is guarded by `material_version`: a verification result
updates lifecycle metadata only when the credential has not changed since
verification began. Successful verification sets `last_verified_at`,
`last_verification_attempt_at`, `verification_status` (`local_verified` or
`upstream_verified`), and clears `last_verification_error_code`. Failed upstream
verification sets `last_verification_attempt_at`,
`verification_status = verification_failed`, and a sanitized
`last_verification_error_code` reason code without changing `last_verified_at`.

## Key Readiness and Rewrap

At readiness/config admission time, the broker checks active credential rows. If
active encrypted credentials exist, a credential key ring must be configured and
must contain every key id used by active credential material. Readiness also
rejects malformed active credential metadata or material, orphaned secret
material rows, and mismatches between credential metadata and secret material.
With the runtime key ring loaded, each active encrypted credential is also
decrypted and its authenticated payload validated, independently of expiry or
configured provider profile. A wrong key value under an otherwise valid key ID
or corrupted ciphertext therefore fails readiness and configuration admission.
The offline `store verify` command also rejects missing keys for retained
material. A structural schema check alone cannot establish that the key
ring can read the data.

The authenticated `GET /v1/admin/store/status` response lists required
key IDs in `result.keyIdsInUse`. Inventory and readiness also include all
retained identity-token, OAuth, pending OAuth revocation, Microsoft
membership-renewal, private-resource-attribute and imported-service secret
slots. Empty OAuth return permits still require their issuing key. After
receipt, the current wrapping key protects the stored result. Disabling a
resource or imported service does not remove its key requirement. Readiness
decrypts every membership-renewal row that holds a token and checks its payload
against the row's login method, subject, token version and key and the
provider's tenant and client; ended rows hold no token and need no key.

The admin rewrap operation decrypts active credentials and retained secret slots
under a source key id and rewrites their encrypted material under a target key id.
It does not change credential metadata, material versions, resource versions,
Microsoft membership-renewal token versions, or imported service/action
revisions. Rewrap includes disabled resources and imports. Replacing
personal credential ciphertext advances the request snapshot revision so
subsequent loads use the new wrapping key.

Rotation commits up to 32 records per transaction. A later error leaves
previously committed batches intact. A stale credential reference or a
deposited OAuth result skipped because its permit is locked counts as a
conflict. A single pass can miss new records written under the old key.
Keep both keys available, check inventory and rerun from the old key after
resolving any errors. An empty OAuth return permit can keep its original
key in use until it settles, expires and is cleaned up, or is explicitly
abandoned. Keep each old key until the inventory is clear and preserve
keys needed to decrypt retained backups.

## Access Flow

For a per-user invocation whose credential connection selects a stored token,
Broker checks identity and policy before making the upstream call. The
request data in this diagram comes from a
[valid local snapshot](#request-snapshot-revision) when eligible and
guarded PostgreSQL reads otherwise.

```mermaid
sequenceDiagram
    participant Agent
    participant Broker
    participant Store as Request data
    participant Provider
    participant Upstream

    Agent->>Broker: Invoke service/action with broker token
    Broker->>Store: Resolve token and principal
    Broker->>Broker: Apply service/action policy
    Broker->>Store: Load the principal's row for the connection, name default
    Store-->>Broker: Encrypted material and metadata
    Broker->>Broker: Decrypt selected credential
    Broker->>Broker: Apply resolved resource-scope policy
    Broker->>Broker: Recheck permission to dispatch
    Broker->>Provider: Execute with in-process credential
    Provider->>Upstream: Provider API request
    Upstream-->>Provider: Provider response
    Provider-->>Broker: Redacted result
    Broker-->>Agent: Broker response without upstream credential
```

Most provider actions decrypt managed credentials after service/action policy
has passed and before provider execution. Actions that require lookup material
during scope resolution are narrower: a wildcard `per_user` containment grant can
cause the broker to load and decrypt the selected per-user credential before
final resource-scope authorization, for lookup only.

Self-service management uses the same store but a different authorization path.
An administrator can create a principal and issue a `user_manage` token. That
broker token can manage that principal's tokens for credential connections
whose consuming services are visible through policy and issue `agent_invoke`
tokens without separate
credential rights, bounded by token class and TTL limits. Configured rights gate
classless static credential access when enabled. Personal OAuth instead requires
a browser session, self-service and a matching active `per_user` grant on a
service that uses the registration through a credential connection for setup;
existing bound connections remain inspectable and disconnectable by their owner
after grant loss. OAuth admission reads managed grants and current effective
group membership within the slot transaction; it does not read credential rights.

## Lifecycle and Retention

The managed store is stateful rather than append-only:

- principals are disabled and re-enabled in place;
- `agent_invoke` broker tokens are paused and resumed by nullable timestamps,
  while broker tokens and rights are permanently revoked by timestamps;
- access keys are permanently revoked by timestamps; expired and revoked
  portal and administrator keys are not pruned, while application keys are
  deleted after 7 days;
- an administrator can replace or release a person's username. Profile
  changes preserve the allocation. A service account's username is created
  and removed with its kind.
- expired tokens, paused tokens, revoked tokens, expired rights, disabled
  principals, and expired credentials are not automatically pruned, except
  that tokens an [application](#application-access) minted are deleted once
  expired or revoked for 7 days;
- removing an application access deletes its row, grants and codes and
  revokes its live credentials. The next authorization or token request
  purges used or expired authorization requests and expired codes;
- credential deletion removes both metadata and encrypted material;
- a pending OAuth revocation drops its encrypted tokens once each has a final
  outcome, and the revocation worker prunes the finished row 30 days later;
- OIDC flows remain replay evidence until their expiry, after which a later flow
  creation prunes them; subject watermarks and provider state remain durable;
- each complete Microsoft group claim replaces current external membership
  rows, and expired evidence does not authorize;
- unlinking a Microsoft login method removes its current external membership
  evidence through explicit deletion/cascades and revokes its browser sessions;
- a membership-renewal row is written at Microsoft sign-in with renewal
  active and deleted with its login method. Disabling the principal (through
  either the enable or the patch route), disabling Microsoft sign-in, changing
  its `client_id` and turning `membership_renewal` off (including by choosing
  `"never"`) delete rows in the same
  transaction. Re-enabling a principal does not restore them. Adding,
  disabling or removing an external group binding, lowering the TTL and portal
  sign-out leave them unchanged. Deleting a row does not revoke its token at
  Microsoft;
- managed policy grant creation, edits, and status changes update
  `policy_revisions.generation`;
- principal service limit overrides are replaced or deleted in place and do
  not change `policy_revisions.generation`. Each host keeps its own limiter history.
- invocation, management, and reload audit records are written to the `[audit]`
  store, not to the managed store.

Active managed grants participate in startup and reload admission. Removing a
configured execution context referenced by an active grant rejects the
candidate snapshot. Disabled or deleted grants do not block removal, but their
stored context rows remain visible as stale and the grants cannot be re-enabled
until repaired. Token rows also do not block reload; a token caveat containing
only retired contexts becomes stale and unusable.

Operational retention should therefore consider both the managed store and the
audit store. The managed store contains current and historical operational
state; the audit store contains event history and applies its own
`audit.retention_days`.

## Backup and Recovery

Protect each deployment with a consistent PostgreSQL backup that includes
the full managed schema, identity sequences, ledger, request snapshot
revision, operational state and deployment approval. Broker rebuilds its
in-memory request data from the restored database. Also retain these
inputs in protected storage.

- The approved build, configuration, configured artifacts and trust settings.
- The Broker-token hash key, password pepper and other shared login secrets.
- All credential encryption keys needed by retained material, including
  retry secrets, pending revocations and encrypted refresh results.
- Microsoft OIDC flow and client secrets if pending sessions must survive.
- The keys, credentials and references needed to reconnect to PostgreSQL.

Losing the broker-token hash key prevents existing broker tokens from resolving.
Losing a credential encryption key prevents decryption of active credential
material encrypted with that key. The `admin store status` command reports table
counts and active credential key ids so operators can confirm which keys are
still needed.

Restored group bindings, login links, subject watermarks, and current membership
evidence are part of the PostgreSQL backup. The broker still evaluates restored
membership against its stored expiry and the reconciled provider configuration;
backup/restore does not extend an evidence window. Membership-renewal rows are
restored with their encrypted refresh tokens and need the credential key IDs
that encrypted them. A restored token renews only while Microsoft still honours
it, and a backup taken before later sign-ins or rotations holds older tokens;
tokens issued after the backup remain valid at Microsoft until revoked there.
Losing or rotating the OIDC flow key makes authorization flows captured in the
backup unusable, but users can start new login flows after the current key is
configured.

Stop every candidate and inhibit restarts before restoring. Make sure the
former owner and any other copy cannot serve. Restore a matching database,
build, settings and key set. A backup can include a still-current lease or
an earlier generation. An independent copy with the same deployment ID
must remain isolated from all serving candidates.

Run [target verification](postgresql-commands.md#verify-a-deployment)
before allowing starts. Reconcile changes since the backup, including
revocations, consumed one-time codes, retired credentials and rotations at
upstream services. Starting an old SQLite database after PostgreSQL has
accepted writes can restore access that an operator revoked. Recover from
the current authoritative state. Use the [SQLite recovery utility](../tools/sqlite-rollback/README.md)
to compare a protected policy export with an isolated copy and review changes
before applying them. Keep the copy fenced until credential, identity and
revocation checks are complete. Never edit ledger rows or force a lease
to make a restored deployment eligible.

Back up the [audit store](#audit-database) separately. A backup of the
managed schema alone excludes audit history.

## Configuration and Commands

See [PostgreSQL setup and store commands](postgresql-commands.md) for
configuration, provisioning, verification and cutover. The main settings are
`[managed_store]` for deployment identity and revisions, `[postgresql]` for
the connection, `[broker_tokens]` for hashing and token lifetimes,
`[credential_encryption]` for the active and retained keys, `[management]`
for administration and self-service and `[audit]` for event history.

The following commands use the running management API.

```bash
agent-access admin store status
agent-access admin credentials rewrap --from-key old-key --to-key new-key
agent-access admin principals list
agent-access admin rights list
agent-access admin tokens list
```

See also:

- [configuration.md](configuration.md) for exact config keys;
- [operator-guide.md](operator-guide.md) for deployment, backups, and rotation;
- [end-user-guide.md](end-user-guide.md) for bootstrap and self-service flows;
- [http-api.md](http-api.md) for management routes and reason codes;
- [security-model.md](security-model.md) for the agent egress security model.

### Managed identity access and bindings

`principal_identity_access` has exactly one row for every human. Creation is
transactional with manual, bootstrap and OIDC principal creation, independently
of token inventory. The principal foreign key cascades on delete. The row has a
unique random incarnation, canonical pause Boolean, positive monotonic version
and update metadata. Missing human gate rows are integrity failures that deny
attested authentication, not an implicit unpaused state.

Actual pause/resume and principal disable/enable transitions advance the gate
version. A deleted/recreated principal receives a fresh incarnation even when its
textual ID is reused. Existing principals cannot change kind to or from `user`;
use explicit delete/create. These rules prevent old MCP proofs from becoming
valid again after an administrative reversal.

`principal_username_bindings` references only humans and cascades on principal
delete. It has a server-generated immutable UUID, exact namespace/name, enabled
and read-only states, positive version and creation/update actor/timestamp
fields. The `UNIQUE(namespace, username)` constraint includes disabled rows. A
change to either state advances the version once; an update that changes
nothing writes nothing. Rename/reassignment requires delete/create with a new
UUID. Removing a namespace from configuration keeps its rows, unavailable for
admission until configured again. No identity lookup is inferred from principal
IDs, display names, emails or OS users.

The SQLite copy retains identity-access gates, username bindings,
identity-token revisions, pause states and path-specific access flags.
A principal with no identity token has an explicit unconfigured inventory
row. Triggers create that row with every new human in the same transaction
and reject rows for other principal kinds.

`oidc_membership_renewals` records state created at Microsoft sign-in
when renewal is active and directory integration is off. Each row belongs
to one login method and is deleted with it. A present refresh token is
encrypted with AES-256-GCM. The authenticated data binds
`("aab-oidc-membership-renewal", 1, login_method_id, external_subject, tenant_id, client_id, token_version, key_id)`.
A token moved to another method, subject, tenant, client or version fails
authentication. These rows participate in key readiness, inventory and
rewrapping, which preserves the token version. See [Microsoft OIDC
state](#microsoft-oidc-state-and-membership) and [retention](#lifecycle-and-retention).

`imported_source_documents` holds up to 4 MiB of raw uploaded document
bytes per service with a safe filename, byte length and SHA-256 digest.
URL, MCP and command imports have no uploaded document. Replacement writes
the source in the same transaction as the preview and quarantine changes.
Only document metadata is projected onto the imported service record.

`imported_gateway_routes` references `imported_services`. Each retained
route manifest contains a versioned JSON envelope of at most 4 MiB, a
lowercase SHA-256 hash and a positive, increasing generation.

The route manifest is independent of expiring previews and uploaded source bytes.
It retains historical path guards, including removed or unaccepted operations.
Source replacement, preview/quarantine and route generation commit atomically.
Core validates envelope syntax, version bounds, hashes and storage structure;
the selected gateway builder validates protocol versions and route/plan
coherence offline. Unknown protocol/envelope versions or a missing module make
the retained service unavailable. Corrupt hashes or structural database/ledger
failures reject store startup.

Import preserves the Microsoft enrollment reservations and each principal's
processed marker. It creates no new reservations or group assignments.
A profile email alone cannot reserve an enrollment.

### Identity-token inventory

`principal_identity_tokens` stores fingerprint identity inventory for managed
humans independently of `principal_identity_access`. Every human has exactly one
row, created with the principal; a row without a secret is not configured. A
missing row is an integrity failure, and no operation recreates it. See
[managed identity](managed-identity.md) for provisioning and invocation behavior.

The inventory stores a unique `sha256:<lowercase hex>` fingerprint for exact-byte
lookup plus AES-256-GCM ciphertext, random 96-bit nonce, key ID, positive revision
and update timestamp. Ciphertext authentication binds the identity-token domain,
principal and key ID; it cannot be substituted across principals or upstream
credential rows. Hashes use plain SHA-256, independently of the HMAC hashing used
for issued Broker access tokens. Imported values are 32–4096 RFC 9110 token bytes
that do not start with the access-key prefix `aab_ak_`;
no whitespace or newline is stripped. Generation uses random UUID v4 strings.

Every set, generation, removal and settings change advances the inventory
revision. Secret writes change only the secret columns, so they keep the
`enabled` and `read_only` settings. Removal erases ciphertext and fingerprint but
retains the row and revision; replacement advances it again. A disabled token
keeps its secret and resolves like an unknown fingerprint. These operations
invalidate fingerprint session proofs without changing the common gate version
or username sessions. They preserve shared pause and username bindings and do
not revoke issued tokens or change browser login.

Identity material participates in startup readiness/key checks and credential
rewrap. Retain old keys until rewrap completes and readiness succeeds without
them. Ordinary reads expose no ciphertext, fingerprint or plaintext.
Explicit reveal follows the [plaintext reveal rules](http-api.md#management-audit)
and sets `Cache-Control: no-store`. Backups contain recoverable secrets and
require the same protection as upstream credential backups.

### Registered resource types

Storage checks the selector shape and requires `resource_type` to be a lowercase
identifier (`[a-z][a-z0-9_]{0,63}`). The broker's resource type registry defines
which types exist and which selector forms each accepts; it is checked on every
managed mutation and at startup.

### Encrypted resource attributes

`resource_secret_material` is keyed by
resource ID and attribute name with a cascading foreign key to `resources`.
It stores a material version, key ID, random 96-bit nonce, and AES-256-GCM
ciphertext. Teams notification destinations use this for their `webhookUrl`.
Attributes are available only on exact managed resources. The signed URL never
enters ordinary resource records, policy exports, or caller action catalogs.

The existing credential key ring encrypts these values. AAD uses an unambiguous
tuple containing the `aab-resource-attribute:v1` domain, resource ID, registered
type, attribute name, material version, and key ID. Resource row version is
excluded so metadata edits do not require re-encryption. Resource creation and
replacement commit metadata, encrypted material, and policy revision together.
Replacing a URL changes its material version and resource version; omitting
attributes on PATCH preserves them. Changing a populated resource's type or
selector kind is rejected. Deletion removes its encrypted material after the
ordinary reference checks succeed.

Policy snapshots contain only private versioned bindings. Immediately before
dispatch, the broker rechecks the same resource ID, type, alias, row and material
versions, enabled state, and execution context, then decrypts the admitted
resource. A changed binding fails instead of silently adopting a new endpoint.
Changes cannot recall requests already dispatched.

All retained attribute rows participate in readiness, used-key inventory, and
`admin credentials rewrap`, including disabled resources. Rewrap changes only
key ID, nonce, and ciphertext, preserving resource/material versions. Retain old
keys until all material is rewrapped and readiness passes without them. Back up
the database and key ring together: a policy export cannot restore these secrets.
Explicit admin reveal follows the [plaintext reveal rules](http-api.md#management-audit)
and sets `Cache-Control: no-store`. Ordinary admin resource reads expose only
`configuredAttributes`.

### Per-source local-password lockout

`local_password_failures` records lockout independently for each principal and
source. The broker writes login-method status as `active` or `disabled`;
lockout does not change that status. See [browser login state](#browser-login-state)
for bounds, expiry, and administrative unlock behavior.

### Principal service limits

`principal_service_limits` is the managed-authority source of per-principal
[service invocation limit](configuration.md#service-invocation-limits)
overrides. Each row is keyed by `(principal_id, service)` and stores
`requests` (1 to 1,000,000), `window_seconds` (1 to 86,400), and
created/updated actor and RFC 3339 timestamp fields; an update keeps the
creation fields. The principal foreign key cascades, so overrides are deleted
with their principal. Rows apply to every principal kind and status. They store
only the rate pair; `max_wait` resolves independently from service/default TOML.
Rate history and pending requests remain in process memory, with no persistent
queue or per-principal waiting column.

The [admin service-limit routes](http-api.md#per-principal-overrides)
accept an override only for a configured service. Removing a service leaves
its override dormant until the service returns. With
`identity.authority = "managed"`, Broker uses the caller's override or
its verified absence from a valid request snapshot when eligible. Other
lookups use the live store. An upsert or delete applies to new requests
and reforecasts affected pending requests without a reload or deadline
extension. With TOML identity authority, overrides come from
`[[limits.invocations.principal_overrides]]`.

## Delegated OAuth state

`oauth_registrations` stores active registration fingerprints; `oauth_slots`
stores encrypted owner/registration state and generation fences. The bounded typed encrypted snapshot contains pending PKCE flows,
verified account identity, one refresh family and versioned access entries.
Credential key readiness, rewrap and principal disable/removal cover OAuth rows.
Removing a service binding leaves its registration slots retained, not invocable.
They still count toward startup decryption, readiness, used-key inventory and
rewrap. Removing the registration or activating a changed registration
fingerprint removes its slots. OAuth grant authority remains in policy state,
separate from the encrypted connection slot.
See [oauth.md](oauth.md#refresh-durability-and-recovery) for refresh durability,
uncertain outcomes, activation and operational limits.

`oauth_revocations` holds one row per OAuth token family the Broker ended for a
dialect that revokes, such as GitLab: the owner, registration and registration
fingerprint, the family ID, the cause (`disconnect`, `superseded`,
`principal_disabled` or `refresh_uncertain`), the state (`pending`, `revoked`,
`failed` or `unconfirmed`), `refresh_attempt_id` and the Unix time `due_at` at
which the revocation worker next looks at it: the earliest of its pending
tokens' next tries and the expiry of a refresh it awaits. Only a `pending`
or `unconfirmed` row can name a `refresh_attempt_id`. This identifies a
refresh that was in flight when the family ended or whose outcome another
process presumed lost. The ID can outlive the payload so the serving owner
can match a late result to this family. While any token is still to be
revoked, the row holds an encrypted payload (`payload_version`, `key_id`,
`nonce`, `ciphertext`): the family's known tokens with each one's outcome, tries
and next try, until when a refresh in flight at the fence is awaited, and
whether an unknown successor may exist. AES-GCM associated data binds the
revocation ID, owner, registration, fingerprint, family ID, cause and key ID,
so a payload cannot move to another row or into an OAuth slot. Constraints keep
every `pending` row encrypted and every `revoked` or `failed` row without a
payload. The fence that ends a family writes its row in the same transaction:
disconnect, a replacing consent, an uncertain refresh's failure transition and
principal disablement. Pending rows join key readiness, the used-key inventory
and rewrap, which keeps their state, schedule and outcomes. Once every token
has an outcome the payload is erased. The worker retains the finished
row for 30 days and defers pruning while a matching return permit remains.
Merging a late successor can give the revocation a new payload.
The rows have no foreign key to `principals`, so a revocation outlives
its owner's removal. Disabling OAuth gives pending rows a final state without a
request and stops naming refresh attempts.

The serving owner issues a return permit only if the provider dialect
supports revocation and consumes the previous refresh token on use. It
records the exact attempt and issuing term in `oauth_refresh_permits`
in the same transaction as the refresh attempt. Installing the returned
tokens consumes that permit.

If the sender loses ownership or cannot confirm installation, the permit
allows it to deposit one matching encrypted outcome in
`oauth_refresh_results` for revocation. PostgreSQL checks the time under
the permit lock. The deposit must pass this check within five minutes of
permit issuance, even if the commit completes later. Retaining attempt
history never extends that deadline. An accepted receipt stays available
past the deadline until the serving owner merges it into revocation state,
unless an administrator changes or retires the registration or explicitly
abandons the return. See [late refresh results](oauth.md#late-refresh-results).
Depositing a receipt cannot publish usable credentials or change the
current grant. Without a confirmed outcome, remote revocation remains
uncertain.

Keep the associated encryption keys available while results can still
arrive or remain stored. Normal key rotation preserves these records.
If an emergency retirement makes a key untrustworthy, the
[offline abandonment procedure](postgresql-commands.md#abandon-oauth-returns-in-an-emergency)
discards affected returns without decrypting them and preserves uncertainty
about provider revocation.

## Audit database

Delivery is deferred and best effort. The audit database has no atomic
commit with the managed store. Queries and backups see stored records only.
A missing event can reflect pending work or a permanent gap. Check
[writer health](operator-guide.md#writer-health-and-recovery) separately
from readiness. See [configuration](configuration.md#audit) for the settings
and [design](design.md#audit-storage-backends) for the writer model.

### PostgreSQL history

For `[audit] type = "postgresql"`, [provision the audit schema](postgresql-audit.md)
independently. Each process checks the same `store_id` UUID, schema, role
and version inside its own transactions. Readers, writers and pruning take
a shared transaction lock that excludes schema changes. These operations
are independent of managed ownership, request snapshots and usage reporting.

| Table | Purpose |
| --- | --- |
| `broker_audit.schema_migrations` | Store UUID, version, checksum, catalog digest and application time |
| `broker_audit.events` | Stable `audit_id` UUID primary key, original redacted `record_json` text, generated byte count, derived filters and normalized search text |

The [schema](../crates/agent-access-core/src/postgresql/audit/001_audit.sql)
indexes event time and audit ID together, plus fields such as principal,
service scope, token and request IDs. Each query checks current visibility
before paging. The Broker uses SQLite's `unicode61` tokenizer in memory for
event text and search terms, then uses literal comparisons in PostgreSQL.
A broad text search may scan many rows. Constrain the time and service
where possible. The [query contract](http-api.md#audit-queries) covers
identity-bound cursors, tie ordering and late commits.

The writer uses `synchronous_commit = on`. If the reply is lost, a retry
accepts an existing ID only with the same serialized record. A recovery
probe rolls back a synthetic insert. A delayed writer can commit after
another process takes ownership. Back up the entire schema including its
ledger. Schedule [retention](postgresql-audit.md#schedule-retention) using
the retention role. No automatic pruning runs in the service.

### Local history

With `[audit] type = "sqlite"`, the Broker writes a standalone database at
`audit.path`. Each host owns a separate file, writer, ledger and backup.
Takeover leaves records on the original host. With `type = "jsonl"`, records
go to size-rotated JSON Lines files. The remaining database details below
describe SQLite. Deferred delivery preserves the SQLite schema and records.

### Files and ownership

- The parent directory must be broker-owned and owner-only (`0700`); startup
  creates it when missing.
- The broker creates the database file owner-only (`0600`) before SQLite opens
  it; SQLite is never allowed to create it. Every connection opens it without
  following symlinks, so a symlinked `audit.path` is rejected.
- The database and its `-wal`/`-shm` sidecars must stay `0600`, owned by the
  broker process user, with a single hard link. The writer checks the files
  before appending a batch. Drift can interrupt delivery without affecting
  readiness. Recovery attempts restore owner-only modes. Wrong ownership
  or extra hard links need operator repair.
- Opening, reload admission, and recovery check and restore these modes by path
  and never open the database or a sidecar. On Unix, closing any descriptor for
  them would release the SQLite locks of the open writer and reader connections,
  and another process, such as an online backup or `audit verify`, would then
  treat the live WAL index as unused and could reset it under the broker.
- The sibling `<path>.agent-access.lock` state lock gives one process ownership
  of the database, as for the JSONL file.

### Schema and migrations

The audit database has its own migration catalog and `schema_migrations`
ledger. Its ordered migrations have immutable SQL checksums. The audit
ledger must be a prefix of that catalog. The catalog
contains `001_audit_baseline`.

- There is no `auto_migrate` switch. `serve` creates a missing database, sets
  `auto_vacuum = INCREMENTAL` and `journal_mode = WAL` before the first
  migration, and applies pending migrations at every startup.
  `PRAGMA foreign_key_check` runs only right after a migration.
- The baseline migration stores a random `database_id` (a UUID) in
  `audit_meta` in the same transaction. It never changes, and audit query
  cursors are bound to it.
- Reload never creates or migrates the database. A reload to a missing
  database, or to one that needs a migration, is rejected.
- A database whose ledger has unknown migrations or mismatched checksums, or
  whose schema differs from the expected one, fails startup. The broker never
  resets or deletes audit data.
- Open-time validation is catalog-level only: the ledger, the schema compared
  object by object with the expected schema (including the full-text index's
  internal tables), `journal_mode = wal`, `auto_vacuum = incremental`, and a
  well-formed `database_id`. It never runs `quick_check` or `integrity_check`,
  whose cost grows with the database. Use
  `agent-access-broker --config <file> audit verify` for a full check (see
  [Backups and verification](#backups-and-verification)).

### Tables

| Table | Contents |
| --- | --- |
| `schema_migrations` | Applied migration versions, checksums, and times. |
| `audit_meta` | `database_id`. |
| `audit_probe` | One recovery timestamp row with empty padding. |
| `audit_events` | One row per record: the stored record JSON plus derived query columns. |
| `audit_events_fts` | Contentless FTS5 full-text index, one row per `audit_events` row with the same rowid. |

`audit_events` columns:

| Column | Source |
| --- | --- |
| `id` | Insertion order (`AUTOINCREMENT`; never reused). |
| `audit_id`, `node_id` | `auditId` (unique), `nodeId`. |
| `ts_us` | `timestamp` as UTC epoch microseconds; the insert time, with a warning, if it does not parse. |
| `broker_request_id`, `agent_request_id` | `brokerRequestId`, `agentRequestId`. |
| `principal`, `service`, `action`, `decision`, `reason_code`, `execution_context` | The same-named record fields. `decision` is `allow`, `deny`, or `error`. |
| `scope_service` | The configured service the record is about: `service`, except that `broker` records use `providerAudit.management.targetService` (set on policy management and on `admin.*` operations whose target names a service or a credential connection with a single consuming service; otherwise NULL). Management admission rejections use `broker` without a target service. |
| `phase` | The first present of `providerAudit.streamPhase`, `gateway.phase`, `gatewayPhase`, `management.phase`, and `auth.phase`. Password change and authenticated logout use `preflight` before mutation and `success` for completion. |
| `token_id`, `token_class` | `identitySource.tokenId`, `identitySource.tokenClass`. |
| `grant_id` | `matchedGrant.grantId`. For native searches this is the first grant in the highest precedence band. `searchAuthorization.matchedGrants` lists all contributing grants. |
| `upstream_status`, `upstream_duration_ms` | `upstreamStatus`, `upstreamDurationMs`. |
| `remote` | `source.remote`. |
| `record_bytes`, `record_json` | The serialized record, exactly as the JSONL backend would write it, and its length. |

The optional top-level `callerId` remains in `record_json`; it has no dedicated
query column or full-text field. It names the authenticated trusted caller,
independently of the principal and `identitySource`, and never contains caller
credentials or their digests. Header-free direct requests omit it. Username
`identitySource` uses `trusted_user`, with `namespace` and opaque `bindingId`
metadata in the JSON record, independently of `callerId`. Username and
fingerprint identity sources also carry `readOnlyAccess`, the admitted path's
read-only setting, in the JSON record only. Forwarded application keys use
`forwarded_application_key` with `applicationId` and `keyId`, and no token ID.
Failed raw usernames, fingerprints,
caller secrets and private session proofs are not recorded.

A value longer than 1024 bytes in an indexed text column is stored truncated at
a UTF-8 boundary; the full value stays in `record_json`. Indexes cover
`ts_us`, and `(column, ts_us)` for `scope_service`, `principal`, `service`,
`action`, `decision`, and (partial, non-NULL only) `reason_code`, `token_id`,
and `grant_id`, plus `broker_request_id` and `agent_request_id`.

The full-text text is built by the broker rather than taken from the raw JSON,
so JSON keys do not become search terms. It holds the principal, subject,
groups, identity source name and token ID, source addresses and proxy chain,
service, action, reason code, execution context, resource-scope keys and
values, object IDs, matched grant IDs and subjects (every contributing search
grant), search scope values, the labels and string values of `auditInputs`, and
the string values of `providerAudit` except fields ending in `Sha256`, capped at
32 KiB per record at a token boundary; `providerAudit` comes last, so the cap
shortens it first. It
uses the `unicode61` tokenizer with diacritics removed. A delete trigger removes
a record's full-text row with it.

### Writing, retention, and maintenance

Only the broker's audit writer thread writes, through one connection
(`busy_timeout = 5000`, `wal_autocheckpoint = 1000`,
`journal_size_limit = 67108864`, and `synchronous` from `audit.durability`:
`NORMAL` for `write`, `FULL` for `sync_data` and `sync_all`). Each batch of up
to 256 records and 16 MiB is one `BEGIN IMMEDIATE` transaction. Audit queries
use separate read-only connections (opened read-only, `query_only = ON`), at
most four per store, shared across unchanged reloads.

For a retried write, SQLite uses the stable `audit_id` to detect a previously
committed event. It compares the stored `record_json` with the entire proposed
record. An exact match succeeds without inserting another event or FTS row.
Reusing an ID for different JSON fails.

After a write fault, the recovery transaction inserts a synthetic event and
its search entry inside a savepoint, then rolls back that savepoint. It
commits only an insert or update of `audit_probe` with the current time and
empty padding. No synthetic event is searchable. Recovery keeps no abandoned
payload or large failed batch. A successful probe verifies that small writes
can resume, without guaranteeing space for a large batch.

Maintenance runs on the writer thread at most once an hour, one bounded slice
at a time and only when no audit work is queued:

1. **Delete**: removes at most 2,000 rows older than `retention_days` per
   transaction (with their full-text rows), repeated until none remain.
   The writer tracks prune failures until the delete succeeds on retry.
   Readiness is independent of audit maintenance.
2. **FTS merge**: `merge` with a 64-page budget, up to 64 slices per cycle.
3. **Vacuum**: when free pages exceed 25% of the page count,
   `incremental_vacuum(1024)` until they drop below 10%, up to 64 slices.
4. **Optimize**: `PRAGMA optimize`.
5. **Checkpoint**: `PRAGMA wal_checkpoint(PASSIVE)`. When readers hold older
   snapshots, or the WAL stays above 256 MiB, the writer logs
   `audit_wal_checkpoint_deferred` and retries next cycle.

Steps 2 to 5 are optional: an error logs `audit_maintenance_failed` (slice and
SQLite error code), is reported by admin `config.status` until that slice next
succeeds, and never affects readiness. A busy or locked database in any slice
only defers it. Maintenance never runs a full `VACUUM` or a `TRUNCATE`,
`RESTART`, or `FULL` checkpoint, so the file does not shrink below its
high-water mark except through incremental vacuum.

### Backups and verification

- Take an online backup while the broker runs with SQLite's backup API, for
  example `sqlite3 <path> ".backup '<destination>'"` as the broker user, or
  copy the database together with any `-wal` and `-shm` files while the broker
  is stopped. A long-running backup reader can defer WAL checkpoints; that is
  logged, not a failure.
- Preserve owner-only permissions and ownership when restoring. Do not back up
  the `.agent-access.lock` file.
- A restored copy keeps its `database_id`, so cursors issued for it stay valid;
  a different database rejects them as stale.
- With the broker stopped, `agent-access-broker --config <file> audit verify`
  takes the audit state lock, checks the catalog as startup does (without
  migrating), runs `PRAGMA integrity_check` and the FTS5 `integrity-check`,
  prints each result, and exits `1` if any check finds a problem.

## Imported service records

The store holds versioned imported-service definitions, immutable accepted action
mappings, one bounded pending preview per service, a monotonic catalog revision,
and encrypted service-owned credential slots. Slots are owned
by service and purpose (execution, discovery, transport), without a synthetic
principal. Their ciphertext binds service, purpose, credential kind and material
version. A `bearer_token` slot encrypts the raw token. A `basic_api_token` slot
encrypts the managed credential encoding
`{"token","username"}`; the username is at most 256 bytes and the encoded
plaintext at most 32,768 bytes. This kind serves Basic execution and dedicated
definition-discovery slots, as well as command execution slots whose accepted
credential kind is `username_token`. Transport slots remain `bearer_token`.
Basic reuses the existing row, encrypted payload and AAD contract and needs no
credential-table migration. Its imported input policy preserves UTF-8 bytes and
validates username/password grammar before encryption and local resolution.

`imported_source_documents` stores the exact UTF-8 JSON bytes of an uploaded
Swagger/OpenAPI document, independently of service definitions and accepted
plans. Its optional service projection is `document: {filename?, byteLength,
sha256}`; the digest is lowercase hexadecimal and the filename, when present,
is a validated basename. Raw source is not credential-key encrypted, is not
returned by management reads or included in Debug/audit, and is included in
database backups. Offline rediscovery loads the retained bytes after checking
the current import and operator gates. Execution and startup use accepted plans
without recompiling or fetching the document. Store integrity validation also
checks the retained bytes against their recorded length and digest.

Source replacement and its preview/quarantine commit together under service and
catalog revision checks. Failed preparation rolls back the replacement.
If the commit could have reached PostgreSQL and Broker cannot establish
which catalog to publish, the process closes admission. A fresh activation
loads the committed catalog before serving. Empty-draft scheme and delivery
edits retain uploaded bytes. Changing
the draft away from upload deletes the row in that same update transaction.

Portal import writers take the import turn before preparing descriptors and
discovery data. They then take the policy publication lock and open the
PostgreSQL transaction. Grant writers use a separate queue. Neither a grant
writer nor a file reload needs the import turn. Catch-up waits release the
publication lock and transaction. Before applying a prepared change the
Broker rechecks the configuration, catalog, active administrator, applicable
token or browser session and current grant confirmation requirements. A grant change completed during preparation
remains in effect. Once a commit is possible, the writer finishes publication
even if the HTTP client disconnects.

Each portal import write advances the catalog revision and the edited
service's version in one exclusive transaction. Before commit the Broker
reads that service back in full and checks the name, version and execution
version of every service against the expected catalog. It reuses unchanged
records from the active runtime.

Each immutable record carries the byte length of its compact JSON encoding.
To enforce the same 64 MiB limit, the Broker adds these lengths, the separators
and the catalog envelope with the current revision. It measures a new record
after reading back the stored values. The lengths are kept in memory only.
Discovery and policy checks still apply to the complete catalog.

Use the Broker to modify imports. Direct database writes are unsupported.
An edit to one service can miss a change to another service's data if both
its version and the catalog revision were left unchanged. Startup, file
reload and observed catalog refreshes read all records again.

`imported_gateway_routes` stores the complete current and historical routing
universe of an HTTP gateway. Its generic envelope, content hash and generation
are internal runtime state, omitted from ordinary service-record JSON and Debug
output. Gateway accepted actions use the distinct versioned
`annotations.openapiGateway` plan. Existing `annotations.openapi` bytes and hashes
remain unchanged. A service keeps at most 4,096 path guards and a 4 MiB serialized
manifest; exceeding either limit rejects refresh without evicting historical
guards. Runtime publication ties the action versions/hashes and route generation
to the current configuration-binding fingerprint. Superseded requests cannot
resolve onto replacement action authority or endpoints.

`accepted_metadata_json` holds the service-level metadata a command import's
acceptance stored with its actions: manifest format, command version, the
credential kind and modes, `verify`, and declared resource types with their
Broker type IDs. It is written in the acceptance transaction and is `NULL` for
MCP and OpenAPI imports. The accepted credential declaration cannot change;
a command whose credential changes needs a new import.

Retired and disabled identities remain reserved. Retained slots participate in
key inventory, readiness, rewrap and backup, including when imports are disabled.
Rewrap preserves material versions. Definitions, policy and execution availability
publish together after a successful transaction; offline startup reconstructs
the committed catalog. Administrator request cancellation does not release the
publication lock while a database mutation is still running.
Credential writes use an offline prepared contract bound to purpose, exact
definition, accepted metadata and service version. Shared slot writes also
require the expected catalog revision. For personal saves, including
administrator saves on behalf of a user, the host and transaction both check
the complete admitted service record. An unrelated catalog edit can proceed
without interrupting a save. A first personal save and a draft delivery
change cannot silently repurpose each other's material. Derived administrative `credentialInputs` descriptions are
not stored in service records, previews or manifest hashes.

Each service may retain up to 2,048 non-retired actions and 16 MiB of their
serialized action entries, including disabled and quarantined actions. Retired
action tombstones have a separate allowance of 8,192 identities and 32 MiB,
so replacing tools does not consume the active catalog's allowance. Tombstones
keep their names and source mappings reserved; they cannot be reactivated.
The entire serialized imported catalog across all services, including tombstones,
remains limited to 64 MiB. The per-service allowances therefore do not guarantee
space when other imports have consumed the shared catalog budget. Mutations
that exceed any bound fail before commit and preserve the previous catalog.

OAuth slots carry a non-secret semantic revision for imported-service discovery
previews. Connection replacement,
disconnect, scope/target changes, and access/refresh material changes fence previews;
encryption-key rewrap and refresh cooldown bookkeeping preserve the revision.
