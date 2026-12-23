# Jira Provider Contract

This document owns Jira-specific action behavior, canonical action names,
locators, typed CLI examples, request-body rules, attachment behavior, audit
metadata, and attribution notes. Shared provider concepts and runtime discovery
guidance are in [providers.md](providers.md); CLI-wide behavior is in
[cli.md](cli.md).

Service name `jira`. The [account read](#connected-jira-account) is unscoped.
All other actions use policy scope type `project`, bound to `jira_project`
resources. `account.view` and worklog writes require `per_user`. Other actions
support `service` and `per_user`.

## Input arguments

Jira action input schemas are plain objects. Field descriptions state rules
such as giving exactly one of `issue` or `url`, or supplying `content` and
`contentFormat` together. These relationships are enforced by the provider;
passing schema validation alone does not establish that a request is valid.
Denials for missing or conflicting locators identify the fields without
including their supplied values.

Issue description writes and enabled comment writes accept string content for `markdown`
and `plain_text`, or an ADF document object for `adf`. The `comment_formats`
setting controls comment-write availability; it does not restrict issue-write
formats. Preserve the field names and nesting published by the action, and
follow its descriptions for locator and content combinations.

Each action's detailed `documentation` contains its workflow, scope, result
guidance and canonical input examples. New `inputExamples` entries pair a
`label` with an `inputs` object; existing grammar and project `examples` remain
direct input objects. `typedCommand` gives the typed CLI usage template and its
exact `--help` command. `uploadLocators` show the target inputs to combine with
the calling interface's multipart file support. Examples reflect advertised
content formats, page-size bounds and the configured tenant in URL locators.
Read this detail through action discovery before constructing a request;
synthetic IDs do not imply access or existence.

## Operator setup

This integration targets Atlassian Cloud. Add the following fragment to a Broker
configuration with identity, policy and audit already configured:

```toml
[providers.jira]
tenant_host = "example.atlassian.net"
allowed_upstream_hosts = [
  "https://example.atlassian.net/rest/api/3/**",
  "https://api.media.atlassian.com/**",
]

[providers.jira.content]
comment_formats = ["adf"]

[credentials.service.jira]
type = "basic_api_token"
username_ref = "env:JIRA_SERVICE_USERNAME"
token_ref = "env:JIRA_SERVICE_API_TOKEN"

[credentials.lookup.jira]
type = "basic_api_token"
username_ref = "env:JIRA_LOOKUP_USERNAME"
token_ref = "env:JIRA_LOOKUP_API_TOKEN"
read_only = true
```

The username is the upstream account's email address. Use a separately restricted
upstream account/token for lookup: `read_only = true` declares its Broker role;
it does not remove write permissions from the upstream token. Lookup-backed
service-mode grants require this credential. Per-user-only paths instead use the
principal's selected credential for lookup and execution.

For per-user credentials, replace the service execution stanza with a
[credential connection](configuration.md#credential-connections). Jira and
Confluence declare the same Atlassian token profiles, so one connection serves
both on one site. Without a `cloud_id`, as above, the classic API token is the
only type they accept, so the connection needs no `token_profiles` list:

```toml
[credentials.connections.atlassian]
display_name = "Atlassian"

[credentials.per_user.jira]
type = "connection"
connection = "atlassian"

[credentials.per_user.confluence]
type = "connection"
connection = "atlassian"
```

Each principal stores their own account email and classic API token for the
connection, or an administrator provisions a service account's, and grants use
`credential_mode = "per_user"`. Without Confluence, omit its entry. To keep the
products' tokens separate, give each product its own connection. The
[configuration reference](configuration.md#connection-token-profiles) describes
secret sources, token profiles, attachment limits and optional egress/TLS
settings.

With a `cloud_id`, Jira accepts several token types, so a connection without
OAuth lists those it accepts in `token_profiles`; a connection may accept
several, and the person saving a token, or an administrator for a service
account, picks one. Each type takes its own route:

| Token type (profile) | Stored as | Route |
| --- | --- | --- |
| Classic API token (`atlassian-api-token`) | email and token, presented as Basic | Site: `https://<tenant_host>/rest/api/3/` |
| Scoped API token (`atlassian-scoped-api-token`) | email and token, presented as Basic | Gateway: `https://api.atlassian.com/ex/jira/<cloud_id>/rest/api/3/` |
| Service account token (`atlassian-bearer-token`) | token, presented as Bearer | Gateway |

The scoped API token covers a person's scoped API token and an Atlassian
service account's token used with its email. The gateway types require
`providers.jira.cloud_id`, and every accepted type's route must be covered by
`allowed_upstream_hosts`, which validation checks (see
[route coverage](configuration.md#providersjira)). People's scoped or classic
tokens, with service accounts on classic tokens only, look like this:

```toml
[credentials.connections.atlassian]
display_name = "Atlassian"
token_profiles = ["atlassian-scoped-api-token", "atlassian-api-token"]
service_account_token_profiles = ["atlassian-api-token"]
```

For ordinary managed browser or `user_manage` credential management, enable the
owner's self-service flag and grant them a `per_user` action on a service that
uses this connection. Those management paths use current per-user policy
visibility and do not require separate `credentials:self:*` rights for
connection tokens. The account role
alone does not grant invocation access. Deliberately configured classless
management uses explicit scoped credential rights; see the
[administrator guide](administrator-guide.md) for that distinct setup and the
complete user handoff. OAuth connections use grant-based personal setup instead.

### OAuth connections

People can connect their Atlassian account instead of storing a token. Give
each product's connection an `oauth` registration of the
[`atlassian` dialect](oauth.md#atlassian) for the site, beside the token types
service accounts use, or alone. Here service accounts keep classic API tokens
of regular accounts on the site and Atlassian service-account tokens on the
gateway side by side, so the allowlist covers the tenant, the gateway and the
media host. Without Confluence, omit its entries:

```toml
[providers.jira]
tenant_host = "example.atlassian.net"
cloud_id = "00000000-0000-0000-0000-000000000000"
allowed_upstream_hosts = [
  "https://example.atlassian.net/rest/api/3/**",
  "https://api.atlassian.com/ex/jira/00000000-0000-0000-0000-000000000000/rest/api/3/**",
  "https://api.media.atlassian.com/**",
]

[credentials.connections.jira]
display_name = "Atlassian"
token_profiles = ["atlassian-api-token", "atlassian-bearer-token"]
oauth = { registration = "atlassian", profile = "default" }

[credentials.connections.confluence]
display_name = "Atlassian"
token_profiles = ["atlassian-api-token", "atlassian-bearer-token"]
oauth = { registration = "atlassian", profile = "default" }

[credentials.per_user.jira]
type = "connection"
connection = "jira"

[credentials.per_user.confluence]
type = "connection"
connection = "confluence"
```

Both connections use one registration, so a person connects Atlassian once for
both products. Service accounts keep a token per product: Atlassian does not
document one service-account token holding both products' scopes.

- **Route.** OAuth always goes through the Atlassian gateway,
  `https://api.atlassian.com/ex/jira/<cloud_id>/rest/api/3/`, so `cloud_id`
  is required and the allowlist must cover that base; service accounts' tokens
  beside it take the route their type selects (see the
  [connection table](oauth.md#atlassian-registration)).
- **Access per request.** Before every request, including the project
  lookups before policy and at execution and each authorized hop of an
  attachment download, Jira revalidates the invocation's lease and pins its
  access to the gateway route's cloud ID and the `api.atlassian.com` audience.
  Access for another site fails as `credential_invalid` before anything is
  sent, and a connection lost between two download hops fails with its own
  reason before the next hop.
- **401.** The lookups and the execution share one recovery: when Jira answers
  the connection's access with 401, the Broker marks it rejected, renews it
  once and repeats the request, writes and uploads included, because the 401
  applied nothing. A second 401 fails as `credential_invalid`, asking the
  person to reconnect Atlassian. A connection that cannot be refreshed fails
  with its own reason, such as `concurrency_limited` while another refresh
  runs.
- **Writes.** A connection failure before a write keeps its own reason and
  carries no receipt; in an attachment batch, before any upload applied, the
  batch fails with it. One that stops the read-back after Jira accepted the
  write reports `mutation_verification_failed` with an `applied_unverified`
  receipt.
- **Verification.** Credential verification (`myself`) applies to stored and
  service tokens, each probed on the route its type selects; OAuth connections
  are checked by connecting them.

The following table lists the classic Atlassian OAuth scopes.

| Actions | Scopes |
| --- | --- |
| `account.view` | `read:me` at connection time |
| `issue.watcher.candidate.search` | `read:jira-work`, `read:jira-user` |
| `project.list`, `project.view`, `issue_type.list`, `issue_type.fields.list`, `issue.view`, `issue.transition.list`, `worklog.search`, `worklog.list`, `worklog.view`, `issue.watcher.list`, `search`, `comment.list`, `comment.view`, `comment.property.list`, `comment.property.get`, `attachment.list`, `attachment.download`, `verify` | `read:jira-work` |
| `issue.create`, `issue.child.create`, `issue.update`, `issue.transition.apply`, `issue.watcher.add`, `worklog.add`, `worklog.update`, `worklog.delete`, `issue.watcher.remove`, `issue.parent.set`, `issue.dependency.add`, `comment.add`, `comment.reply`, `comment.update`, `comment.delete`, `comment.property.set`, `comment.property.delete`, `attachment.add` | `read:jira-work`, `write:jira-work` |

For delegated candidate search, enable the user-search scope in both the
Atlassian app and the selected Broker OAuth profile. Reconnect affected users
before granting search. If Jira returns 401 for missing scope, the ordinary
one-time OAuth recovery can invalidate the current access version shared by
other requests. Repair the configured scopes before reconnecting. Registration
also requires `read:me` and `offline_access`. [Atlassian scopes](oauth.md#atlassian-scopes)

Create `jira_project` resources and action grants through the configured policy
authority, then validate and reload configuration. Start with a granted view or
search action and verify its scope and audit record. The explicit content settings
above enable the write formats used in this document; inspect the running catalog
before using a mutation. Jira comment writes require the ADF setting shown above.

## Access surfaces and examples

Jira actions are available through the typed CLI wrappers, generic
`agent-access invoke`, JSON `agent-access send` request files, and direct HTTP
`POST /v1/invoke/jira/{action}`. Use `agent-access spec catalog` against the
target broker to see the caller-visible hot catalog before relying on an action
or input schema.

Typed CLI examples:

```bash
agent-access --url http://127.0.0.1:8787 jira issue view PROJ-123
agent-access --url http://127.0.0.1:8787 jira issue view PROJ-123 --include-comments
agent-access --url http://127.0.0.1:8787 jira issue comment list --issue PROJ-123 --include-bodies
agent-access --url http://127.0.0.1:8787 jira issue view --issue-url https://example.atlassian.net/browse/PROJ-123
agent-access --url http://127.0.0.1:8787 jira issue child create --project PROJ --issue-type-id 10001 --summary 'Add rollout checklist' --parent PROJ-100
agent-access --url http://127.0.0.1:8787 jira issue update PROJ-123 --content-file description.md --content-format markdown
agent-access --url http://127.0.0.1:8787 jira issue update PROJ-123 --priority-id 2 --add-label reviewed --clear-due-date
agent-access --url http://127.0.0.1:8787 jira issue search --project PROJ --text 'deployment checklist' --max-results 10
agent-access --url http://127.0.0.1:8787 jira issue comment add --issue PROJ-123 --content-file comment.md --content-format markdown
agent-access --url http://127.0.0.1:8787 jira issue attach PROJ-123 ./report.txt --content-type text/plain
agent-access --url http://127.0.0.1:8787 jira issue attachment download PROJ-123 10055 --output ./downloaded-report.txt
```

Generic invoke uses canonical action names and compact JSON inputs:

```bash
agent-access invoke jira.issue.view --input-json '{"issue":"PROJ-123"}'
agent-access invoke jira.issue.view --input-json '{"url":"https://example.atlassian.net/browse/PROJ-123"}'
agent-access invoke jira.issue.child.create --input-json '{"project":"PROJ","issueTypeId":"10001","summary":"Add rollout checklist","parentIssue":"PROJ-100"}'
agent-access invoke jira.search --input-json '{"query":{"type":"text","value":"release notes"},"projects":["PROJ"],"maxResults":10}'
agent-access invoke jira.comment.add --input-file jira-comment-add.json
```

Example `jira-comment-add.json`:

```json
{
  "issue": "PROJ-123",
  "contentFormat": "markdown",
  "content": "## Update\n\nDeployment completed."
}
```

JSON `send` request files use the same service/action/input vocabulary:

```json
{
  "version": "agent-access.send.v2",
  "kind": "invoke",
  "service": "jira",
  "action": "comment.add",
  "inputs": {
    "issue": "PROJ-123",
    "contentFormat": "plain_text",
    "content": "Deployment completed."
  }
}
```

Direct HTTP uses the same action path and wraps inputs under `inputs`. The
example assumes `$AAB_CURL_AUTH` points to a curl config containing the broker
`Authorization` header.

```bash
curl -fsS \
  --config "$AAB_CURL_AUTH" \
  -H "X-Agent-Access-Request-Id: jira-view-1" \
  -H "Content-Type: application/json" \
  -d '{"inputs":{"issue":"PROJ-123"}}' \
  "$BROKER_URL/v1/invoke/jira/issue.view"
```

For multipart uploads, use `agent-access send` to construct upload metadata.
For raw attachment downloads, use `agent-access invoke --output`, a typed download
command, or a `send` output sink.
Direct HTTP multipart and raw-download negotiation are specified in
[http-api.md](http-api.md).

## Connected Jira account

Use `jira.account.view` to get the Atlassian account ID behind your personal
Jira credential. It takes only an empty input object. Grant this read-only
action separately in `per_user` mode with no project selection. The grant
gives no access to issues, worklogs, or other accounts.

```bash
agent-access jira account
agent-access invoke jira.account.view --input-json '{}'
```

Use `result.accountId` for comparisons and for inputs such as
`assigneeAccountId` or watcher `accountIds`. Each follow-up action has its
own grant and can execute as a different account. For a personal
[issue search](#search-and-jql), `assignee = currentUser()` works directly.

- A stored token reads [Jira's current user](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-myself/#api-rest-api-3-myself-get)
  at `GET /rest/api/3/myself` through its selected route. A usable
  `displayName` may accompany the ID. The token needs access to that endpoint.
- OAuth returns only the account ID recorded by the
  [Atlassian connection](oauth.md#atlassian) after the Broker revalidates the
  selected lease for this site. This uses the existing `read:me` permission
  without a Jira profile request or an additional `read:jira-user` scope.

The Broker marks both result fields as sensitive and omits their values from
the action's audit metadata. Never infer an account ID from a display name,
Broker username, or shared credential.

## Project issue types

Discover issue types before creating an issue:

```bash
agent-access jira issue-type list --project PROJ
agent-access jira issue-type list --project PROJ --start-at 50 --max-results 50
agent-access invoke jira.issue_type.list --input-json '{"project":"PROJ"}'
```

The read-only `issue_type.list` action requires an uppercase `project` key.
Existing grants must add `issue_type.list` explicitly. The portal's Read-only
column helps select the action while editing a grant; classification never
adds new actions to saved grants. Project restrictions still apply.
`startAt` defaults to `0`; `maxResults` defaults to `50` and accepts `1`–`100`.
Each call retrieves one bounded page from Jira Cloud's
`GET /rest/api/3/issue/createmeta/{project}/issuetypes`, using the selected
execution credential after broker project authorization, without a lookup
credential. Jira requires that credential to have **Create issues** permission
in the project. The action lists creation metadata, rather than the tenant-wide
issue-type catalog.

The result contains `operation`, `project`, `issueTypes`, `startAt`, `maxResults`,
`total`, `count`, `isLast`, and nullable `nextStartAt`. Each issue type contains
`id`, `name`, plain-text `description`, and `subtask`. Descriptions can be empty;
an omitted upstream description is represented as an empty string.
IDs are decimal strings, such as `"10001"`, matching `issue.create` and
`issue.child.create` inputs. Pass a returned `id` as `issueTypeId`; never infer
an ID from a type name or hard-code IDs across Jira sites or projects.

When `isLast` is false, request the same project with `startAt` set to
`nextStartAt`. Each page is independently authorized; project configuration may
change between pages. Use the same credential context for discovery and create.
Creation requires the matching project write grant. Use
[`issue_type.fields.list`](#create-field-metadata) to check which required
fields the Broker can supply. Jira still validates parent and subtask
compatibility and current permissions.

### Create-field metadata

`issue_type.fields.list` returns one page of the fields Jira reports for
creating an issue in a project with a specific issue type. The action requires
its own project grant. The selected execution credential needs Jira's
**Browse projects** and **Create issues** permissions. Use `project` and the
decimal-string `issueTypeId` from `issue_type.list`. The optional `startAt`
defaults to `0`. The optional `maxResults` defaults to `20` and accepts
`1`–`50`.

```bash
agent-access jira issue-type fields list --project PROJ --issue-type-id 10001
agent-access invoke jira.issue_type.fields.list --input-json '{"project":"PROJ","issueTypeId":"10001"}'
```

Follow `nextStartAt` until `isLast` is true. Each page rechecks authorization
and project identity. Pages reflect current Jira configuration and can change
between calls. Each field includes `id`, `name`, nullable `type`, `required`,
and nullable `hasDefaultValue`. `brokerInput` identifies a supported Broker
input mapping when one exists. `"customFields"` identifies custom fields
permitted by the create policy. The caller needs a separate write grant.
Priority, components, versions, and native single-select and radio fields can
include up to 20 eligible choices with stable IDs and labels.
`optionsStatus` describes the upstream array
observed on that page and reports `complete`, `truncated`, or `unavailable`.

Jira evaluates permissions, field configuration, and workflow rules on
create. Use the reported metadata to ask for a missing value or explain that a
field has no supported input mapping. Metadata contains no default values or
raw schemas. Field names and choices are marked sensitive and excluded from
Broker audit.

## Live project listing

`project.list` lists visible **live** projects through Jira Cloud’s project
collection, in project-key order. Archived and deleted projects are excluded.
The action is independently grantable from issue search and issue reads; an
all-project grant can return projects absent from the local resource catalog.
The selected service or personal credential (including Atlassian OAuth) supplies
upstream visibility. No lookup credential or per-project detail request is used.

```bash
agent-access jira project list --max-results 50
agent-access jira project list --max-results 50 --page-token '<nextPageToken>'
agent-access jira project list
agent-access invoke jira.project.list --input-json '{"maxResults":50}'
```

Only `maxResults` and `pageToken` are accepted. The result contains `items`,
`count`, `maxResults`, `scanStatus`, and a nonterminal `nextPageToken`.
Each item contains `id`, current canonical `key`, `name`, optional
`projectTypeKey`, and a tenant browser `webUrl`. Names exceeding 4096 UTF-8
bytes become previews with `previewTruncated: true`. Current keys are checked
against normalized grants, exclusions, execution context and token restrictions
before metadata is released. Old registered project keys do not authorize a
renamed live key. `count` is the released item count; no upstream total is exposed.

`more` means a productive page with remaining upstream work; `scan_budget`
means the work limit stopped scanning at a resumable boundary. Either can lead
to another empty page: pass `nextPageToken` as `pageToken` with the same page
size until `exhausted`. A narrow exact grant on a large tenant may need many
empty continuations. Exhaustion describes the credential’s observed stream,
not a complete grant inventory or a snapshot: concurrent changes may cause
omissions or duplicates. Deduplicate by project ID when needed.

Confidential tokens bind caller, action, execution context, credential method,
route, listing limits, page size and effective scope. They expire 15 minutes
after the first page; resuming does not extend expiry. A configured Broker
signing key preserves tokens across restarts; without one they are generation
scoped. Changed settings or authority require a fresh listing.

`[providers.jira.listing]` defaults to `max_results = 50` (range 1–100),
`max_candidate_pages = 4`, `max_upstream_requests = 8`, and
`max_scan_bytes = 16777216` (16 MiB); work limits must be positive. Every HTTP
attempt, including the invocation’s one shared OAuth replay, and every consumed
response body counts. Before an OAuth page, an unused replay slot is reserved;
a first page needs at least two attempts, and later calls stop at a resumable
boundary when that reservation cannot fit. Per-response and result byte caps also apply. Oversized
pages fail explicitly; start a fresh listing with a smaller `maxResults`.
Permission failures, malformed pagination, rate limits and timeouts remain
errors, never successful exhaustion. Jira’s `nextPage` URL is never followed.

## Project details and searchable fields

Use `project.list` to find a project, `project.view` to inspect its searchable
fields, then `search` to run bounded JQL in that project:

```bash
agent-access jira project list
agent-access jira project view PROJ
agent-access jira project view PROJ --include fields,versions --query external
agent-access jira issue search --project PROJ --jql 'cf[12345] ~ "EXT-4812" AND fixVersion = "2.4"'
agent-access invoke jira.project.view --input-json '{"project":"PROJ","include":["fields","versions"]}'
```

`project.view` is a separately granted, read-only action. Its required `project`
is an uppercase project key; it does not accept an issue key, numeric project
ID, or URL. The Broker authorizes that key before any upstream request, then
uses the selected service or personal execution credential, including OAuth,
for all metadata. No lookup credential is required. The returned project's
current key must match the authorized key, so a renamed project's old key does
not disclose its new metadata. The execution credential needs Jira's Browse
Projects access. Discovery does not grant search or issue access.

`include` selects any of `fields`, `versions`, `components`, `issueTypes`, and
`statuses`. Omitting it selects only `fields`; an empty array requests only
project details. Typed CLI uses comma-separated `--include` values. Optional
`query` (`--query`) accepts at most 256 Unicode characters, contains no control
characters, and must be nonempty after trimming. It filters each requested
collection by case-insensitive name or ID substring,
also matching `jqlReference` for fields, before the item cap. Use it to narrow
a large catalog. The result contains `operation: "project.view"` and `project`
with `id`, `key`, `name`, `description`, and a tenant browser `webUrl`. Requested
sections contain `items`, `count`, and `truncated`; unrequested sections are
absent. Each section returns at most 100 items, and `truncated: true` means
additional entries were omitted. Text previews are bounded to 4096 UTF-8 bytes
and marked `previewTruncated` when shortened. Response and result byte limits
still apply; a successful bounded section is not a promise of complete inventory.

Each `fields.items` entry contains:

| Property | Meaning |
| --- | --- |
| `id` | Stable field ID, such as `customfield_12345`. |
| `name` | Jira's display name; names need not be unique. |
| `jqlReference` | Broker-supported query reference, such as `cf[12345]`. |
| `types` | Jira's reported search types. |
| `operators` | Operators supported by both Jira's discovery response and Broker's parser. |

System-field clause aliases are consolidated to canonical query references.
The JQL-only `text` and `statusCategory` clauses remain available in search but
are not field entries.

Versions include their ID, name, description, released/archived flags and
optional release and start dates. Components include ID, name and description. Issue
types add a `subtask` flag; statuses are deduplicated by ID and may include
`statusCategory`. Statuses do not report per-issue-type mappings.

The `project`, `key` and `parent` rows can advertise `!=` and `NOT IN` when Jira
reports those operators. The issue-key row has REST `id: "issuekey"` and
`jqlReference: "key"`; its grammar also accepts the `issuekey` alias. Discovery
keeps the intersection of Jira and Broker capabilities, so unsupported upstream
operators are not added merely because Broker parses them.

Use `jqlReference` rather than the display name or REST `id` when constructing
JQL. A text field might advertise `~` and `!~`, while a select field might
advertise `=` or `IN`. Both text operators use Jira's indexed text-search
semantics, including word forms and phrase matching. Discovery describes search
capabilities visible to this credential;
it is not a complete configuration inventory for every issue type and does not
enumerate custom-field options. Jira still validates each query against the
field's current type, searcher, permissions and configuration. Search does not
require a preceding discovery call or a `project.view` grant. A field whose
configured searcher rejects the query returns the existing `upstream_failed`
search error. Search preserves the existing
[project containment and continuation rules](#search-and-jql).

Project identity comes from `GET /rest/api/3/project/{project}`. After validating
that identity, field discovery calls `POST /rest/api/3/jql/autocompletedata`
with the confirmed numeric project ID and `includeCollapsedFields: false`.
Optional project metadata comes from that project response and the project's
statuses endpoint. These reads do not use administrator field catalogs or
creation metadata. Use [`issue_type.list`](#project-issue-types) for the
separately authorized, paginated Create issues workflow.

## Actions and lookup requirements

The provider exposes these actions.

| Action | Required scope type | Lookup requirement |
| --- | --- | --- |
| `account.view` | none | no |
| `project.list` | `project` | no |
| `project.view` | `project` | no |
| `issue_type.list` | `project` | no |
| `issue_type.fields.list` | `project` | no |
| `issue.view` | `project` | yes |
| `issue.create` | `project` | no |
| `issue.child.create` | `project` | yes |
| `issue.update` | `project` | yes |
| `issue.transition.list` | `project` | yes |
| `issue.transition.apply` | `project` | yes |
| `issue.watcher.candidate.search` | `project` | yes |
| `issue.watcher.list` | `project` | yes |
| `issue.watcher.add` | `project` | yes |
| `issue.watcher.remove` | `project` | yes |
| `issue.parent.set` | `project` | yes |
| `issue.dependency.add` | `project` | yes |
| `search` | `project` | no |
| `worklog.search` | `project` | no |
| `worklog.list` | `project` | yes |
| `worklog.view` | `project` | yes |
| `worklog.add` | `project` | yes |
| `worklog.update` | `project` | yes |
| `worklog.delete` | `project` | yes |
| `comment.list` | `project` | yes |
| `comment.view` | `project` | yes |
| `comment.add` | `project` | yes |
| `comment.reply` | `project` | yes |
| `comment.update` | `project` | yes |
| `comment.delete` | `project` | yes |
| `comment.property.list` | `project` | yes |
| `comment.property.get` | `project` | yes |
| `comment.property.set` | `project` | yes |
| `comment.property.delete` | `project` | yes |
| `attachment.add` | `project` | yes |
| `attachment.download` | `project` | yes |
| `attachment.list` | `project` | yes |
| `verify` | `project` | yes |

`project.list`, `project.view`, `issue_type.list`, `issue_type.fields.list`,
`issue.create` and `search` authorize the project
scope without a pre-authorization metadata lookup.
`project.view` authorizes the supplied project key before requesting details or
search metadata with the selected execution credential.
`issue.create` resolves scope from the caller-supplied project after input
validation; `search` resolves scope from policy rather than from an upstream
metadata lookup. `issue.child.create` is lookup-backed because the broker must
resolve the requested parent before authorization and mutation.

Each credential's token type selects its base. Classic API tokens, and
`basic_api_token` credentials without a profile, use the tenant base
(`https://<tenant_host>/rest/api/3/`). Scoped API tokens (Basic), bearer
tokens and OAuth use the Atlassian gateway
(`https://api.atlassian.com/ex/jira/<cloud_id>/rest/api/3/`), which requires
`providers.jira.cloud_id`. A credential whose token profile Jira does not
declare, or whose kind differs from its profile's, and a gateway credential
without a `cloud_id` are refused before anything is sent, as
`credential_not_provisioned`. Every Jira request,
including each attachment redirect hop, must match `allowed_upstream_hosts`,
so the allowlist must cover the REST paths in use (for example
`https://<tenant_host>/rest/api/3/**`, and
`https://api.atlassian.com/ex/jira/<cloud_id>/rest/api/3/**` for gateway
credentials); validation checks that each configured credential's base is
covered.

Broker-side ADF and body-format validation remains actionable on lookup-backed
actions: malformed ADF returns `body_malformed`, and an unsupported format
returns `body_format_unsupported`, rather than either being hidden as
`scope_unresolved`. Once policy has authorized a Jira mutation, a Jira 400 or
422 may also return a bounded, sanitized validation message derived only from
allowlisted fields in Jira's structured error map. Body/description validation
is classified as `body_malformed`; other recognized safe field validation is
`input_invalid`. The broker ignores Jira's free-form error-message list and
never returns the raw response body. Create and update requests carrying
additional standard or custom fields report Jira 400/422 validation rejections
as `input_invalid` with safe field IDs when available. Transition writes use
`jira_transition_rejected`. Lookup, readback,
authentication, permission, existence, scope, conflict, throttling, and server-error bodies
remain hidden. A Jira HTTP 429 returns `upstream_rate_limited` with the bounded
`Retry-After` wait when Jira sends one; see
[http-api.md](http-api.md#reason-code-table). A 429 on a mutation request itself
means Jira did not apply it. When the mutation was applied but the readback that
verifies it is throttled (`issue.create`, `issue.child.create`, `issue.update`,
`issue.transition.apply`, `issue.parent.set`, and `issue.dependency.add`), the error is instead
`mutation_verification_failed` with `mutationStatus: "applied_unverified"`,
`retrySafe: false`, `verificationStage` (the audit `failurePhase`, such as
`post_create_readback`), and `safeLocators` holding the created or changed issue
IDs and keys. It carries no retry wait: inspect those issues instead of repeating
the mutation. A person's [OAuth connection](#oauth-connections) failing during
that readback, or Jira rejecting its access again, reports the same
`mutation_verification_failed` receipt; before the mutation, such a failure
keeps its own reason without a receipt.

For a single Jira mutation or the first write in a batch, when the Broker
proves the request never reached Jira, because no connection was established
(including a connect timeout) or the request could not be built, the action
keeps its ordinary failure and adds `mutationStatus: "not_applied"`,
`retrySafe: true` to its result: nothing was applied, and the action can be
repeated. Single mutations keep `upstream_connection_failed` or
`upstream_timeout`. [Watcher batches](#issue-watchers) return their ordered
per-account outcomes. An `attachment.add` batch whose
first upload was never sent keeps `upstream_failed` with `Jira attachment
upload failed` (see [Attachments](#attachments)). A read that was never sent
carries no receipt.

Every other write failure after which Jira may have applied the write keeps its
ordinary reason and message and reports what Jira may have done:

| What happened | Receipt |
| --- | --- |
| The mutation request may have been sent but got no response (a timeout, a stalled upload, a connection failure after sending, or an unclassified failure), or Jira or a proxy answered with a redirect, which the Broker never follows, or a 5xx | `mutationStatus: "unknown"`, `retrySafe: false` |
| Jira answered the mutation with a success status, but its response then failed, stalled, exceeded the byte cap, did not parse or did not match the request (such as a created issue in another project), or Broker could not construct a bounded acknowledgement result | `mutationStatus: "applied_unverified"`, `retrySafe: false`, `verificationStage: "mutation_response"` |
| The readback after `issue.create`, `issue.child.create`, `issue.update`, `issue.transition.apply`, `issue.parent.set`, or `issue.dependency.add` failed or did not match | `mutationStatus: "applied_unverified"`, `retrySafe: false`, the read-back `verificationStage` (such as `post_update_readback`) |

`safeLocators` name the target from the validated request and the reads before
the write, never from the failed response: the `project` (and parent issue) of
a create, the created issue IDs once the create response was validated, or the
issue, comment and selected custom-field IDs of an update. Inspect the issue
before repeating a write with either receipt. A 4xx rejection and throttling of the write itself carry
no receipt.

## Output content formats

Jira results stay structured JSON. The common top-level `outputContentFormat`
selects `markdown`, `text`, or `adf` for every declared rich body in the result.
Each selected body is `{ "format": "markdown", "value": "..." }` (or a text
string/ADF object paired with its corresponding tag). Metadata remains beside
the body in the same result structure. These actions declare rich bodies.

- `issue.view`: root `description`, each supported ADF custom-field `value`,
  included `commentPage.comments[].body` and `worklogPage.worklogs[].comment`;
- `issue.create` and `issue.update`: `issue.description`;
- `worklog.list` with `includeBodies` and `worklog.view` select
  `worklogs[].comment` and `worklog.comment` respectively.
- `comment.list`: each `comments[].body` when `includeBodies` is true;
- `comment.view`, `comment.add`, `comment.reply`, and `comment.update`:
  `comment.body`.

Missing and null bodies retain their absence or null value. Present empty
content produces a selected body with an empty value/document. `search` and
metadata-only comment lists stay body-free. `issue.child.create` does not
expose its internal description readback, and comment-property JSON remains
ordinary JSON.

Without an exact selection, the Broker uses `preferredOutputContentFormat`
from the request or connection, then `providers.jira.content.preferred_output_format`,
then Markdown. A preference unsupported by the action selects its native
format, ADF, without consulting lower-priority preferences. Exact unsupported
formats fail before provider work. Write `inputs.contentFormat` is independent.
The CLI flag is `--output-content-format`; its configured preference is
`[defaults].preferred_output_content_format`. Inspect `outputContentFormats`,
`nativeOutputContentFormat`, `defaultOutputContentFormat`, and `bodyFields` in
the caller-filtered catalog. See [HTTP invocation](http-api.md) and
[CLI output](cli.md).

The deterministic ADF subset covers documents, paragraphs, headings, hard
breaks, rules, quotes, panels, expands, bullet/ordered/task/decision lists,
collision-safe code blocks, tables, and readable mention, emoji, status, date,
card, and media fallbacks. Supported marks are strong, emphasis, strike, code,
and safe links. Only absolute `http`/`https` links with a host and no user
information, plus `mailto`, remain active. Unknown containers preserve safe
textual descendants, unknown leaves emit `[unsupported content]`, and media
fallbacks never disclose internal IDs. Plain text uses the same structural
traversal without Markdown markers. After source validation, conversion runs
offline over the complete document in source order. Media and card rendering
uses the attributes already present in the document.

Every declared ADF field is structurally validated and bounded by
`providers.jira.content.max_body_bytes`, including exact ADF output. Malformed
custom ADF is withheld as described under [custom fields](#custom-fields);
malformed descriptions and comments fail the request. Comment responses also
require supported nodes and marks. Complexity and byte
exhaustion fail the entire result as sanitized `upstream_protocol_failed`/502.
No failed selection or conversion triggers fallback. The separate
[comment-page byte budget](#comment-pagination-and-limits) selects complete
native comments with an explicit continuation; it never shortens a body.
The final serialized JSON must fit `limits.max_upstream_response_bytes`.

For an already completed `issue.create`, `issue.update`, `comment.add`,
`comment.reply`, or `comment.update`, a later presentation failure preserves
`mutationStatus: "applied"` and `retrySafe: false` with a payload-free receipt.
Its message says the mutation completed but its response could not be produced.
Do not repeat the write. Reads carry no mutation-completion claim. Native and
selected bodies, custom-field names and values, property values, and pagination
tokens remain excluded from audit and diagnostics.

## Keys, locators, and project confirmation

- **Project key** matches `^[A-Z][A-Z0-9_]+$`: an uppercase letter followed by
  one or more uppercase letters, digits, or underscores, such as `OPS_TOOLS`.
- **Issue key** matches `^[A-Z][A-Z0-9_]+-[1-9][0-9]*$` — uppercase only, with a
  non-zero, non-leading-zero issue number.

The same key rules apply to registered project resources, explicit search
projects, JQL project/key operands, parent operands supplied as issue keys,
issue URLs, and returned issues. An authorized issue such as `OPS_TOOLS-12345`
remains valid on continuation pages; underscores do not bypass project exclusions
or key/project consistency checks.

An issue may be supplied as a key or as a URL. A URL locator
(`issue_locator_from_url`) requires `https`, a host equal to the configured
`tenant_host`, no userinfo, no explicit port, no query and no fragment. Accepted
browser paths are `/browse/{issueKey}` and modern Jira paths of the form
`/jira/.../projects/{projectKey}/issues/{issueKey}`. The modern path's project
segment must be a valid project key, but it is navigation context and is not
compared with the issue key: the issue key alone identifies the issue (see
[Renamed project keys](#renamed-project-keys)). REST API `self` URLs
such as `/rest/api/3/issue/{id}` are rejected because they carry only the
numeric issue ID. Malformed issue keys and invalid URL locators are
`locator_invalid` (HTTP 403).

Issue view, issue search, and embedded issue metadata results include a
generated browser `webUrl` of `https://<tenant_host>/browse/{issueKey}`. This
includes issue metadata nested under comment list/view/property/mutation results
and `attachment.list`. Jira REST responses do not provide a browser URL, so the
broker derives this field only from confirmed issue keys.

The key prefix is never treated as authoritative project scope on its own. For
every action that names an issue, the broker confirms the issue's project
through pre-authorization metadata lookup before authorization. Invocation
then confirms each named issue again, before any execution read or write, and
denies with `scope_unresolved` if its current project is no longer within the
admitted scopes. This covers an issue moved, or a project key changed, after
authorization. Nothing is read from or written to an issue that left the
admitted projects, so such a denial carries no mutation receipt.
`issue.view` also denies with `scope_unresolved` if the full read's id, key, or
project disagree with the confirmed metadata.

### Renamed project keys

When a Jira administrator changes a project key, for example from `OLD` to
`NEW`, Jira re-keys the project's issues (`OLD-123` becomes `NEW-123`) and keeps
the previous keys as aliases. Old issue keys, browser links, and JQL that names
`OLD` keep working in Jira, and issue text keeps the old keys. Jira's issue API
resolves `OLD-123` without a redirect and returns the issue under its current
key and project. The Broker handles these references as follows:

- **Issue keys and URLs.** `OLD-123`, `/browse/OLD-123`, and modern links whose
  project segment and key mix old and new keys are accepted as locators. The
  pre-authorization lookup resolves them through Jira, and policy authorizes
  the issue's current project `NEW`, never the alias prefix. A grant that
  names only `OLD` no longer covers the issue: such requests deny with
  `scope_unresolved` without returning content. After confirmation, every
  read and write uses the current key, and results, `webUrl`, audit, and
  object IDs report `NEW-123`. To detect an alias, compare the returned issue
  key with the locator you sent.
- **Search.** Jira also resolves `OLD` in explicit `projects`, JQL `project`
  clauses, and `key`/`text` queries for `OLD-123`. Returned issues carry their
  current keys and are checked against the authorized project boundary, as
  described in [`search` and JQL](#search-and-jql).
- **Project-key inputs.** `issue_type.list`, `issue.create`,
  `issue.child.create`, and explicit search `projects` are authorized by the
  project key as written. With finite grants for `NEW`, `OLD` is denied before
  any Jira request, except that `issue.child.create` first looks up the parent
  issue, so that metadata request reaches Jira before the denial; the create
  request itself is never sent. If a grant still names `OLD` and a create
  with only the project, type, summary, and description succeeds in Jira as
  `NEW-5`, the Broker returns
  `scope_unresolved` and an `applied_unverified` receipt. Field discovery
  and creation with additional fields require a current project key after
  authorization and use the confirmed numeric ID in Jira requests.
- **Operator action.** Project resource entries name project keys. After a key
  change, update every entry, group exclusion, and token restriction that names
  the previous key. An entry still naming `OLD` stops authorizing the
  project's issues. An exclusion still naming `OLD` stops excluding them from
  issue actions, although search's injected `project NOT IN (OLD)` predicate
  still excludes them through Jira's alias. Jira can release a previous key
  for reuse by another project, so treat an old key as the current key of
  whichever project holds it.

Static config validation requires `credentials.lookup.jira` whenever any
lookup-backed Jira grant uses `credential_mode = "service"`. At runtime, the
broker uses that shared lookup credential when a service-mode Jira grant can be
viable for the caller/action. If all viable Jira lookup-backed grants are
`per_user`, the broker uses the caller's per-user Jira credential for both the
pre-authorization metadata lookup and any provider-side execution-time
confirmation.

## Normalized rich-content writes

Six Jira actions accept rich content: `issue.create`, `issue.child.create`,
`issue.update`, `comment.add`, `comment.reply`, and
`comment.update`. Their canonical fields are `content` and the explicit
`contentFormat`; accepted formats are `adf`, `markdown`, and `plain_text`.
Issue actions map content to Jira `description`, and comment actions map it to
Jira `body`. Descriptions are optional on create and child create, update content is
optional when another mutable field is present, and comment content is
required.

Native `adf` content is a JSON object. Markdown and plain text are strings and
are deterministically converted to ADF. Plain-text punctuation is never
interpreted as Markdown. Raw HTML and unsafe links in Markdown do not become
trusted provider markup; unsupported constructs retain safe readable content.
Inline code preserves its text and safe links, dropping surrounding bold,
italic, and strikethrough formatting from the code fragment to satisfy
[ADF's code-mark rules](https://developer.atlassian.com/cloud/jira/platform/apis/document/marks/code/).
Surrounding text retains its formatting.
Conversion is pure and offline.

Every write validates the closed source shape, explicit format, source type,
source structure, and source-byte limit; validates native ADF or converts under
bounded depth/event/work/output budgets; adds configured attribution in native
ADF; validates the complete ADF structure; enforces the final serialized-body
limit; and only then submits upstream. The Broker never truncates. Source or
final expansion beyond `providers.jira.content.max_body_bytes` returns
`body_size_denied` (HTTP 413); an unsupported action/format combination returns
`body_format_unsupported` (HTTP 415).

Rich-content write schemas use `content` and `contentFormat` and reject
undeclared fields. Typed CLI callers use exactly one of `--content` or
`--content-file` with `--content-format`; there are no format defaults.
Clients detect supported formats from the exact action's catalog
`contentFormat.enum`, not from a Broker version. Comment write
actions are omitted from the caller-visible catalog when native ADF is not
enabled by `providers.jira.content.comment_formats`.

Audit and tracing never contain caller source content, converted ADF, mutation
readback bodies, parser excerpts, or extracted links. Safe requested/effective
formats, source/final byte counts, conversion status, and attribution metadata
may be recorded.

## `issue.view`

`issue.view` is a project-scoped issue read. Authorization and containment
lookup use only `fields=project`; after authorization, the execution credential
performs the full read with
`fields=*all,-comment,-attachment,-worklog` and `expand=names,schema` when the
[all-project coverage condition](#issue-links) holds. Otherwise it also excludes
`subtasks`, `parent`, and `issuelinks`, using
`fields=*all,-comment,-attachment,-worklog,-subtasks,-parent,-issuelinks`.
The same response supplies standard context, permitted embedded references,
custom-field values, names, and type metadata; no field-discovery request or
linked-resource fetch is added. An ordinary full Broker invocation makes three
requests: scope-resolution metadata lookup, invocation-time metadata
confirmation, and the authorized issue fetch. Existing credential selection
and OAuth recovery rules still apply.

Every view includes `timeTracking`. When available it reports Jira's
`originalEstimateSeconds`, `remainingEstimateSeconds` and `timeSpentSeconds`.
Zero is meaningful. Missing members remain null. If Jira omits the field,
returns null or supplies malformed values, the entire aggregate is null.
These totals may include time from entries the caller cannot see. Broker
never computes them from visible entries. All issue views receive sensitive
output handling, even when the aggregate is null.

Set `includeWorklogs` to true for the first page of [worklogs](#issue-worklogs)
with notes. This requires both `worklog.list` and `worklog.view` in the same
credential mode as `issue.view`. Omit the flag or set it to false to skip
the collection and omit `worklogPage`. Continue via `worklog.list` with
`includeBodies=true`, the issue ID guard, the returned `nextStartAt` and the
default width of 20. There are no worklog date or paging inputs on the view.

The comment and worklog flags are independent. Broker checks all requested
grants before fetching either page. When worklogs are requested, the Broker
pins the issue ID, key and project, uses that ID for both collections
(comments first if requested) and confirms the issue again after the last
read. Allow five Jira requests with worklogs or six with both pages, before
recovery. A failed requested page, including unavailable tracking, fails the
whole call. For size problems request smaller standalone pages.

Set `includeComments: true` to add one page of complete comment and reply bodies
in `commentPage`. The flag defaults to `false`; there are no page-size or order
inputs on `issue.view`. The page uses the Broker's body-page defaults and
chronological order, oldest first. After the issue read, the Broker makes one
additional request to the dedicated comment collection with the
same execution credential. It does not fetch comments individually or rely on
the issue response's embedded comments. Continue through `comment.list` with
`includeBodies: true` and the returned `nextStartAt`. See
[comment reads and permissions](#reading-comment-bodies).

Successful results include issue id/key/project, generated `webUrl`, summary,
status, issue type, `created`, `updated`, `creator`, `reporter`, `assignee`,
`priority`, `labels`, `description`, and `customFields`. The description is a selected `{format,value}` body when Jira returns one
and `null` when Jira returns no description or omits the field. The [standard context](#standard-context) fields below are
also always present; [parent/subtasks](#parent-and-subtasks) and
[issue links](#issue-links) depend on the shared disclosure rule.
The selected representation follows the output content rules above. User summaries expose only `accountId` and
`displayName`; priority exposes only `id` and `name`.

Returned descriptions are validated with a read-path structural ADF check and
bounded by `providers.jira.content.max_body_bytes` before returning. This
read-path check does not apply the broker's write-time ADF node allowlist, so
ordinary existing Jira descriptions with nodes the broker would not let agents
write can still be viewed. Audit records for `issue.view` do not include
description content.

### Standard context

Detailed views always include these additional top-level fields:

| Result field | Jira source | Value |
| --- | --- | --- |
| `resolution` | `fields.resolution` | Nullable `{id, name}` |
| `resolutionDate` | `fields.resolutiondate` | Nullable string |
| `dueDate` | `fields.duedate` | Nullable string |
| `components` | `fields.components` | Nullable array of `{id, name}` |
| `fixVersions` | `fields.fixVersions` | Nullable array of `{id, name}` |
| `affectedVersions` | `fields.versions` | Nullable array of `{id, name}` |
| `statusCategory` | `fields.status.statusCategory` | Nullable `{id, key, name}` |

Missing and explicit null source values both become null. Null can mean Jira
hid or did not return the field; it does not prove the field is unset. Explicit
empty collections remain `[]`. Arrays preserve order and duplicates. Dates
retain Jira's strings without time-zone conversion or reformatting.

Resolution, component, and version IDs are nonempty strings; their names are
nullable strings. Status-category `id` is a nonnegative JSON integer, `key` is
a nonempty string, and `name` is a nullable string. Category keys are preserved
without an enum restriction. Missing/null names become null; supplied wrong
types fail the complete view with sanitized `upstream_protocol_failed`.
The same failure applies to malformed objects or array members. Missing/null
`fields.status` or its `statusCategory` produces null category; a supplied
non-object status is malformed.

Projection strips every other property, including version descriptions,
component leads, email addresses, API URLs, and nested project objects.
Markdown presents returned context near the issue metadata, omits null context
fields, and displays `None.` for empty collections. IDs, dates and category
keys use code spans; missing names fall back to the corresponding ID or key.
Search and mutation readbacks do not acquire these detailed-view fields.

### Custom fields

Every successful `issue.view` contains a `customFields` array, including when
empty. Entries come only from canonical `customfield_[1-9][0-9]*` keys present
in Jira's returned `fields`; metadata alone creates no entry. The array is
ordered by the numeric field-ID suffix, without an integer-size limit. An empty
array means no custom fields were returned, not that the project defines none.
Custom fields are automatic: no label mapping, input flag, configuration, or
additional credential is needed. The full field array appears in `issue.view`.
Use [`issue.create`](#create-with-approved-custom-fields) to supply approved
custom fields on a new issue. Use [`issue.update`](#issueupdate) to edit
approved custom fields on an existing issue in the same request as other fields.

Each entry has `id`, nullable `name`, nullable `type`, and `status`. `name` is
Jira's display text, so duplicate names are valid; use `id` for identity. A
missing, null, or malformed individual name becomes null, and readable output
uses the ID. For example:

```json
{
  "customFields": [
    {
      "id": "customfield_12345",
      "name": "Business impact",
      "type": "text",
      "status": "supported",
      "value": "Customer-facing"
    },
    {
      "id": "customfield_12346",
      "name": "External object",
      "type": null,
      "status": "unsupported"
    }
  ]
}
```

`supported` entries always contain a validated, typed `value`. `unsupported`
means the custom implementation or schema is not supported, including missing
or malformed type metadata, and has `type: null`. `withheld` means a recognized implementation with
a matching schema returned an invalid value shape or malformed ADF; it retains
its normalized `type`. Unsupported and withheld entries omit nonempty values.
For every returned field, explicit `null` and empty-array values are retained
even when unsupported or withheld, preserving empty-versus-absent semantics.
All supported types accept null; an empty array is supported only for array
types. Missing `names` or `schema` maps count as absent metadata, but a supplied
non-object map fails the request with sanitized `upstream_protocol_failed`.

The exact allowlist below uses the
`com.atlassian.jira.plugin.system.customfieldtypes:` prefix for `schema.custom`.
Both the implementation and its `schema.type`/`items` must match:

| Implementation suffix | Schema type (`items` for arrays) | Result type | Value |
| --- | --- | --- | --- |
| `textfield` | `string` | `text` | String |
| `url` | `string` | `url` | String, displayed as a code span |
| `float` | `number` | `number` | JSON number |
| `datepicker` | `date` | `date` | String |
| `datetime` | `datetime` | `datetime` | String |
| `textarea` | `string` | `adf` | Structurally validated Cloud v3 ADF document |
| `select`, `radiobuttons` | `option` | `option` | `{id, value}` |
| `multiselect`, `multicheckboxes` | `array` (`option`) | `options` | Array of `{id, value}` |
| `cascadingselect` | `option-with-child` | `cascadingOption` | `{id, value, child}` with one nullable option child |
| `userpicker` | `user` | `user` | `{accountId, displayName}` |
| `multiuserpicker` | `array` (`user`) | `users` | Array of user summaries |
| `labels` | `array` (`string`) | `labels` | Array of strings |

Option IDs and values must be strings. User `accountId` must be a string;
missing/null `displayName` becomes null, and a supplied non-string is invalid.
A missing/null cascading option child becomes null. A textarea's schema uses
`string`, but its value must be an ADF document, not a plain string.
Every array member must validate or the entire field is withheld. Projection
strips other option/user properties, including email and self/avatar URLs.
Custom Labels preserve string order and duplicates, with null and empty arrays
retained under the normal custom-field rules. Only the exact `labels` implementation and matching
array/string schema qualify; an arbitrary string-array schema is unsupported.
Project, issue, group, version, sprint, Assets, and app-specific fields are
unsupported as custom-field implementations; the standard context projections
above do not enable custom version fields. A scalar schema alone never makes an
unknown implementation safe.
The expanded raw issue, unrelated standard fields, and complete `names`/`schema`
maps are never returned. Free text and ADF can mention resources, under the same
policy as issue descriptions.

Supported non-null `adf` entries wrap only their `value` in the selected
`{format,value}` representation. Their provider field `type` remains `adf`, even
when `value.format` is `markdown` or `text`. The declaration is conditional on
both `status: "supported"` and `type: "adf"`; unsupported, withheld, null, and
other field types retain their ordinary values.

`providers.jira.content.max_body_bytes` applies to each ADF document separately
(default 1 MiB), not to the custom-field collection. Description and custom
ADF validation/rendering share the existing request budgets: 131,072
rich-content nodes and 524,288 work units, with per-document protections too.
Malformed custom ADF can be withheld; any byte or complexity exhaustion fails
the complete request, without dropping supported fields or retrying with less
content. Markdown-specific expansion limits apply when Markdown is requested.
There is no separate custom-field-count or aggregate custom-field byte limit.

The complete upstream response and Broker result remain bounded by
`limits.max_upstream_response_bytes` (default 512 MiB). HTTP MCP additionally
uses `mcp.max_response_bytes` (default 16 MiB, configurable), counting structured
content and any emitted text copy; excess returns `mcp_response_too_large`. The local
stdio MCP adapter has a 16 MiB Broker-JSON receipt cap. These are ceilings, not
target response sizes. Custom-field audit metadata contains only
`customFields: {count, unsupported, withheld}` counts, never names, values, or
parser excerpts.

### Issue links

`issue.view` includes `issueLinks` only when the caller's effective access to
that action covers every possible Jira project in the selected credential
mode, including projects not registered in Broker. This proof includes the
execution context, identity ceilings, token restrictions, grant precedence and
grant-local exclusions. Several same-mode grants can together provide full
coverage. A project restriction, an unrestored exclusion, or a winning grant
in another credential mode that leaves a gap disables all link, parent and
subtask output for the whole view, including references to otherwise readable
projects. A `search`
grant does not satisfy this condition.

When eligible, Broker requests the source issue's embedded `issuelinks` with
the execution credential. It makes no additional requests for linked issues.
Each returned link contains exactly these fields:

```json
{
  "key": "CHANGE-42",
  "type": "Blocks",
  "direction": "outward",
  "relationship": "blocks",
  "summary": "Prepare deployment",
  "issueType": "Task"
}
```

`type` is the relationship type name. `direction` is `inward` or `outward`
relative to the source issue, and `relationship` is Jira's label for that
direction. Read it as `<viewed issue> <relationship> <key>`: outward `blocks`
means the viewed issue blocks the linked issue; inward `is blocked by` means
the viewed issue is blocked by the linked issue. Markdown makes the subject
explicit, for example `This issue blocks CHANGE-42`.
`summary` and `issueType` are nullable when Jira omits those linked issue
details. Broker reads the canonical
`fields.issuetype` spelling and does not accept alternate field aliases.
Linked status, priority, assignee, description, IDs, API URLs and other embedded
fields are not returned.

An absent `issueLinks` field means links were withheld or Jira did not supply
the requested field; **absence never means no links**. An explicit `[]` means
Jira returned an empty list. A present list preserves every returned entry,
its order and multiplicity. Markdown shows an **Issue links** section only
when the field is present, and prints `None.` for an empty list.

These are the embedded details Jira returned to the execution credential.
Broker does not independently confirm each linked issue's current project or
key, or promise that Jira returned every relationship. A later `issue.view`
on a linked key performs its own authorization, lookup and credential selection
and can fail, including when the lookup credential has narrower visibility.
Do not infer a target's current project from its embedded key.

Malformed required link fields or incorrectly typed supplied metadata fail the
view with a sanitized `upstream_protocol_failed`; entries are not silently
dropped. Existing response-size, presentation and operation-time limits apply.
There is no separate link-count cap or truncation. Link audit metadata records
only `issueLinks.status` (`withheld`, `not-returned`, or `disclosed`), plus
`count` when disclosed, without linked identities or summaries. Search and
mutation readbacks do not request or return `issueLinks`.

### Parent and subtasks

The same [effective all-project access condition](#issue-links) gates embedded
`parent` and `subtasks`. A raw allow-all grant is insufficient when effective
coverage has a gap. When coverage is absent, both properties are omitted even
if Jira supplies unsolicited values; their payloads are not parsed. Eligible
views use the existing issue fetch and make no requests for related issues.

An eligible view always includes `parent`: a missing or null Jira parent becomes
null, meaning no parent was returned to the execution credential. A returned
parent object has exactly this shape:

```json
{
  "key": "PROJ-100",
  "summary": "Prepare deployment",
  "issueType": "Epic"
}
```

`subtasks` is omitted if Jira did not return the field; otherwise it is an array
of the same `{key, summary, issueType}` references, preserving order and
duplicates. An explicit `[]` means Jira returned no subtasks. A supplied null
or non-array is malformed and fails the view.

Keys must be valid Jira issue keys. Optional summary and issue-type name come
only from `fields.summary` and `fields.issuetype.name`; missing/null values
become null. Missing/null `fields` or `issuetype` containers make their optional
metadata unavailable. Supplied non-object containers, non-string summary/type
names, or invalid keys fail with sanitized `upstream_protocol_failed`. Other
embedded properties are stripped, including IDs, status, descriptions, project
objects, and API URLs.

`parent` is Jira's direct modern parent. It may be an epic, a story, or another
permitted parent; Broker does not classify it from its type name, infer further
ancestors, or read legacy Epic Link/Parent Link custom fields. Subtasks are not
a complete list of epic children or descendants. These are embedded details
visible to the execution credential, without independent target confirmation;
a later view of a related key performs its own authorization and lookup.

An absent `parent` means withheld. A null parent is not proof that the issue has
no parent. An absent `subtasks` means withheld or not returned; an empty array
says nothing about other child issue types. Markdown renders sections only for
present properties, with `No parent returned.` for null parent and `None.` for
empty subtasks under **Subtasks**.

Audit adds only `parent.status` (`withheld` or `disclosed`) and
`subtasks.status` (`withheld`, `not-returned`, or `disclosed`). Disclosed parent
has count 0 for null or 1 for an object; disclosed subtasks have their array
length as count. No related keys, summaries, or new context values enter audit.
Search and mutation readbacks retain their existing contracts.

## `issue.create`

`issue.create` creates an issue in an authorized Jira project. Required inputs
are `project`, `issueTypeId`, and `summary`. Use `content` and `contentFormat`
for an optional description. The same request accepts the supported
[standard fields](#create-with-standard-fields) and
[approved custom values](#create-with-approved-custom-fields).
Use [`issue.child.create`](#issuechildcreate) to create an issue with a parent.

The broker validates the project key, requires `issueTypeId` to be a non-empty
ASCII decimal id string, and rejects summaries that are empty after trimming,
contain NUL/CR/LF, or exceed 1024 UTF-8 bytes. Jira Cloud may enforce a tighter
summary product limit; those upstream validation failures remain sanitized and
do not log or return the submitted summary. When present, the content pair is
processed through the normalized rich-content pipeline above.

For a create with only project, type, summary, and optional description, the
provider uses the project key in `POST /rest/api/3/issue`. Jira must return
`201 Created` with a created issue ID and key. Before full readback, the
broker validates that the created key is a valid
Jira issue key whose project prefix matches the authorized requested project.
It then reads the issue back with the execution credential and returns
`operation: "issue.create"` plus the bounded standard issue metadata and
description. This readback omits `customFields`, the detailed-view
[standard context](#standard-context), `issueLinks`, `parent`, and `subtasks`.
An invalid created key is `upstream_protocol_failed`. A valid key in another
project, for example when Jira resolves a
[previous project key](#renamed-project-keys) and creates the issue under the
current one, is `scope_unresolved`: the issue exists outside the authorized
project. Both failures carry the `applied_unverified` receipt. Reconcile the
created issue id/key from `safeLocators` or failure audit, and update grants to
the current project key before retrying.

Audit includes issue id/key when available, project, issue type id,
`descriptionProvided`, credential mode, egress proxy, and attribution metadata
when configured, and the submitted project and summary in `auditInputs`. It
excludes source content, converted ADF, returned description ADF, and raw
upstream error bodies.

For requests with additional standard or custom fields, `issueTypeId` is
limited to 32 bytes. The Broker confirms the numeric project ID and checks
the supplied fields against live create metadata. It uses the selected
execution credential and reconfirms the project by ID before sending one
create POST with all validated fields. Preflight reads at most eight pages
of 50 fields, with a 1 MiB cap per response. Large choice lists can exceed
that cap even when the request uses a different field on the same page. The
16 KiB cap on serialized additional fields is lowered by
`content.max_body_bytes` when configured smaller. Jira validation errors
can name safe field IDs and omit submitted values and raw error bodies.
Audit records `standardFieldIds` and `standardFieldCount` for submitted
standard fields, and `customFieldIds` and `customFieldCount` for submitted
custom fields. Submitted field values, choice labels, and raw Jira errors
stay out of the audit.

### Create with standard fields

Existing `issue.create` grants and action-capable tokens authorize these
optional inputs in their approved projects. Provide one issue's values
together in the create request. Jira applies its permissions and field
configuration to the selected credential.

| Input | Value |
| --- | --- |
| `priorityId` | A priority ID from the create field's choices. |
| `labels` | One to twenty unique labels, each 1–255 UTF-8 bytes without whitespace or control characters. |
| `assigneeAccountId` | An explicit Atlassian account ID. Jira checks account assignability and assignment permission. |
| `dueDate` | A calendar date in `YYYY-MM-DD` form. Jira checks scheduling permission. |
| `componentIds` | One to twenty unique component IDs from the create field's choices. |
| `affectedVersionIds` | One to twenty unique affected version IDs from the create field's choices. |
| `fixVersionIds` | One to twenty unique fix version IDs from the create field's choices. |

Use `issue_type.fields.list` to inspect which inputs Jira reports as settable
and to discover priority, component, and version IDs. These IDs are positive
decimal strings of at most 32 bytes. The write checks the full bounded
option array, including choices beyond the first twenty shown.
The result's `standardFieldIds` lists the standard Jira fields sent in the
accepted create request. Use `issue.view` to retrieve current due date,
components, and versions.

### Create with approved custom fields

The `issue.create` grant covers custom fields permitted by the create policy
in the initial Jira request. Supply `customFields` as an array of 1–16 entries
or omit it. Each entry contains a unique canonical `fieldId` and a `value`.
Supported values are nonblank text up to 1,024 UTF-8 bytes, a finite JSON
number, or a single-select value of the form `{"optionId":"10114"}` for an
enabled option.
The input array has its own 16 KiB cap, lowered by `content.max_body_bytes`
when configured smaller.

Under `[providers.jira.custom_fields]`, `create_default_policy` defaults to
`"deny"` and permits only `create_allowed_field_ids`. With `"allow"`, every
caller with the create grant can set any supported field that their Jira
connection can set in authorized projects, including fields added later,
except for IDs in `create_denied_field_ids`. Jira's live create metadata
determines field availability and choices. Use site-specific IDs for the
exceptions and review hierarchy and planning fields such as Epic Link,
Parent Link, and Sprint.

Action detail includes `documentation.customFieldDefaultPolicy` and the
applicable `allowedFieldIds` or `deniedFieldIds`. The field list marks
supported fields permitted by the create policy with
`brokerInput: "customFields"`. Use a smaller `maxResults` on
`issue_type.fields.list` to inspect large metadata pages.

```json
[
  {"fieldId":"customfield_10421","value":{"optionId":"10114"}}
]
```

Save the array as `fields.json` for the typed CLI.

```bash
agent-access jira issue create --project PROJ --issue-type-id 10001 --summary 'Update rollout checklist' --custom-fields-file fields.json
```

The result includes the regular bounded issue object and `customFieldIds` in
submission order. These IDs identify fields sent in the accepted create
request. A definitive Jira validation rejection names any safe field IDs
without repeating upstream messages or submitted values. A lost or
unverified outcome uses the existing Jira mutation receipt contract.
Audit retains project, issue type, summary, and safe field and issue IDs,
while keeping the custom values and raw Jira errors private.
[Operator configuration](configuration.md#providersjira)

## `issue.child.create`

`issue.child.create` creates a new Jira issue with a parent issue or Epic in the
same upstream create request. It is separate from `issue.create`; grants for
`issue.create` do not authorize parented child creation. Inputs are `project`,
`issueTypeId`, `summary`, exactly one parent locator (`parentIssue` or
`parentUrl`), and optional `content`/`contentFormat`. The action does not expose raw
Jira `fields`, `update`, labels, components, assignee, priority, sprint, rank,
custom fields, transitions, legacy Epic Link fields, or Parent Link fields.

The typed CLI lowers to the same canonical input shape:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue child create \
  --project PROJ \
  --issue-type-id 10001 \
  --summary 'Add rollout checklist' \
  --parent PROJ-100 \
  --content 'Follow the deployment checklist.' \
  --content-format plain_text
```

is equivalent to invoking `jira.issue.child.create` with:

```json
{
  "project": "PROJ",
  "issueTypeId": "10001",
  "summary": "Add rollout checklist",
  "parentIssue": "PROJ-100",
  "content": "Follow the deployment checklist.",
  "contentFormat": "plain_text"
}
```

Issue browser URLs may be used for the parent:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue child create \
  --project PROJ \
  --issue-type-id 10001 \
  --summary 'Add rollout checklist' \
  --parent-url https://example.atlassian.net/browse/PROJ-100
```

Before authorization, the broker resolves the parent locator to authoritative
Jira metadata, and invocation reconfirms the parent immediately before mutation
instead of reusing stale preflight metadata. Authorization must permit the
requested target project and the resolved parent project. Individual issue
keys are operation locators, not separate grant or token scopes.

The provider sends `POST /rest/api/3/issue` with only
`fields.project.key`, `fields.issuetype.id`, `fields.summary`,
`fields.parent.key`, and optional `fields.description`. Jira must return
`201 Created` with a created issue id and key. The broker validates the created
key against the requested target project as `issue.create` does, reads the
new issue back with the execution credential, then reads
`fields=project,parent` and verifies that Jira reports the requested parent
key or id. Tenant-specific Jira rules for Epics,
subtasks, hierarchy levels, issue types, and cross-project parenting remain
upstream validation failures.

Successful results include `operation: "issue.child.create"`, bounded metadata
for the created child and parent issues, and
`verification.status: "matched"`. Audit includes child and parent issue keys
and projects, issue type id, description-provided state, verification status,
credential mode, egress proxy metadata, and attribution metadata when
configured, and the submitted project, parent and summary in `auditInputs`. It
excludes source content, converted ADF, returned description ADF, and raw
upstream error bodies. If Jira accepts the
create request but readback fails or does not confirm the parent, the broker
returns a failure with side-effect audit details.

## `issue.update`

A project-scoped `issue.update` grant authorizes supported edits to summary,
description, the seven standard fields below, and any custom field the update
policy permits in the authorized project. Jira enforces the execution
credential's own field permissions and editability rules. Jira's edit endpoint
skips issue screen visibility checks. See [upgrading Jira edit grants](operator-guide.md#upgrade-jira-issue-edit-grants)
when updating an existing installation.

Supply exactly one `issue` key or `url` and at least one field change. Use
`expectedIssueId` to require a specific immutable issue ID. It is a positive
decimal string of up to 32 bytes. A mismatch returns `scope_unresolved` before
dispatch.

- `summary` is preserved byte-for-byte. An empty-after-trim summary,
  NUL, CR, LF, or more than 1024 UTF-8 bytes is invalid.
- `content` and `contentFormat` update the description together through
  the rich-content pipeline. Configured attribution applies to this description.
- `priorityId`, `labels`, `assigneeAccountId`, `dueDate`, `componentIds`,
  `affectedVersionIds`, and `fixVersionIds` use the
  [same set inputs as issue creation](#create-with-standard-fields).
  Jira validates the submitted choices for the existing issue.
- `clearFields` takes a nonempty list of unique input names from
  `assigneeAccountId`, `dueDate`, `labels`, `componentIds`,
  `affectedVersionIds`, and `fixVersionIds`. The Broker sends null for the
  assignee and date or an empty array for a list. Jira determines which
  clears it accepts. Requests that both set and clear the same field are
  invalid. Use omission to retain a field and `clearFields` to clear it.
  Null set inputs and empty replacement lists are invalid.
- `labelChanges` uses Jira's own add and remove operations. Supply a nonempty
  `add` or `remove` list, or both, with up to 20 distinct labels in total.
  Choose one label operation per request from replacement, deltas, and clear.
- `notifyUsers` is optional. Omission uses Jira's default, and suppressing
  notifications may require additional Jira permissions.

### Edit approved custom fields

Configure the update policy independently from the create policy.

```toml
[providers.jira.custom_fields]
update_default_policy = "deny"
update_allowed_field_ids = ["customfield_12345"]
```

The default `"deny"` policy permits only the IDs in `update_allowed_field_ids`.
An empty list permits zero custom-field edits. With `"allow"`, every
`issue.update` grantee can edit every custom field their Jira connection can
edit in authorized projects, including fields Jira adds later, except for
IDs in `update_denied_field_ids`. Review hierarchy and planning fields such as
Epic Link, Parent Link, and Sprint for that list. Field IDs differ by Jira site.
Action detail includes `documentation.customFieldDefaultPolicy` and the
applicable `allowedFieldIds` or `deniedFieldIds`.

Submit `customFields` with 1–20 entries. Each `fieldId` must be unique and
canonical, and each `value` must be present. Pass any JSON value accepted by
Jira, including null as a request to clear the field. Configured description
attribution applies to descriptions. Custom ADF values pass through unchanged.

```json
{
  "issue": "PROJ-123",
  "expectedIssueId": "10001",
  "priorityId": "2",
  "labelChanges": {"add": ["reviewed"]},
  "clearFields": ["dueDate"],
  "customFields": [
    {"fieldId": "customfield_12345", "value": "https://reports.example.com/issues/PROJ-123"}
  ]
}
```

The Broker first looks up the issue's current project for authorization.
After authorization, it checks the update policy and bounds
the combined additional Jira fields and label operations by
`content.max_body_bytes`. A disallowed field returns
`jira_custom_field_not_allowed`. The Broker reconfirms the current issue and
sends one `PUT /rest/api/3/issue/{id}` to the immutable issue ID. The selected
execution credential performs the write and a compact readback by ID.

Success returns `operation: "issue.update"`, the compact issue, the submitted
Jira field IDs in `changedFields`, and the requested `notifyUsers` value
or null. Use `issue.view` to inspect detailed standard and custom values.
The compact readback must match the confirmed issue ID, key, and project.

When Jira refuses an extended edit with 400 or 422, the Broker reports
`input_invalid` with safe submitted field IDs when available. Check each
field's value, scope, permissions, and editability. Audit records the
attempted field IDs, counts, and notification mode while excluding field
values and raw Jira errors. If Jira accepts the write and readback fails,
the result carries an `applied_unverified` receipt with confirmed issue locators.
Use a fresh authorized read to reconcile an uncertain write.

## Issue worklogs

Use [Jira Cloud's worklog API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-worklogs/)
to read time entries. Enable time tracking. Jira checks project access, issue
security and group or project role restrictions. A shared credential exposes
the records that account can see. For granular OAuth, combine the scopes for
[Get issue](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-issueidorkey-get)
on each account that confirms the issue with those for the actual worklog
operation on the execution account. Reconnect users after changing consent.

| Grant | Information returned |
| --- | --- |
| `worklog.list` | A page of visible entries with IDs, author and updater summaries, UTC timestamps, seconds spent and visibility. |
| `worklog.view` | A single entry by `worklogId`, including its note (`comment`, null if absent). Also required in the list's credential mode for `includeBodies=true`. |

Supply either an `issue` key or a tenant browser `url`. Each result includes a
confirmed issue reference. Pass its `id` as `expectedIssueId` on subsequent
requests to protect against key reuse. IDs are positive decimal strings of
at most 32 digits without leading zeroes. Each page or item costs five Jira
requests before OAuth recovery. Broker resolves and rechecks the locator,
confirms the issue ID, current key and project with the execution credential,
reads the collection or item by ID and confirms the issue again. A mismatch
withholds the whole result. These internal checks need no `issue.view` grant.

```json
{"issue":"OPS-42","expectedIssueId":"10042","startAt":0,"maxResults":20,"includeBodies":true}
```

Entries follow Jira creation order, oldest first. Optional `startedAfter` and
`startedBefore` filter the logged start in Unix milliseconds. Use nonnegative
values in the four-digit UTC year range and increasing bounds. For an exact
interval, widen each bound by a millisecond where possible and recheck
`started` locally. Read timestamps use UTC with millisecond precision.

Start at offset zero. Request 1–50 entries, default 50 for metadata or 20
with notes. Use `nextStartAt` with the same filters and options, even after a
short page. `maxResults` reflects Jira's width when supplied. `count` counts
delivered entries. A page that reaches a known `total` has `isLast=true`.
Without a total, both fields are null and an empty page ends paging without
proving completeness. Offsets are live and each request checks access anew.

Broker validates every fetched note on a body read. If their combined native
size exceeds `content.max_body_bytes`, `limitedBy="body_bytes"` signals a cut
after the last whole entry that fits. Continuation advances only by delivered
rows. An oversized individual note, malformed page or failed conversion fails
the request. Jira can send notes even for a metadata read, so reduce page size
if an upstream or output limit is reached. Treat time records as sensitive,
including metadata. Authorized clients receive the selected data in full.

### Logging, changing and deleting time

Use a personal connection. Service grants for these three actions are
invalid. Jira records the connected account as the creator or updater.
To restrict edits or deletions to the user's own entries, remove the
corresponding **all worklogs** permission in Jira. A Broker project grant
can affect another author's entries if Jira permits it. See
[Jira time tracking permissions](https://support.atlassian.com/jira-cloud-administration/docs/time-tracking-permissions/).

| Action | Required inputs beyond the issue locator | Jira permission |
| --- | --- | --- |
| `worklog.add` | `started` and `timeSpentSeconds` | Work on issues |
| `worklog.update` | `worklogId`, `expectedUpdated` and a new start, duration or note | Edit own or all worklogs |
| `worklog.delete` | `worklogId` and `expectedUpdated` | Delete own or all worklogs |

**An added entry uses Jira's default issue-visible audience.** Create it
in Jira if it needs a narrower audience. An update reuses the observed
restriction (group ID or role name), refuses an invalid restriction and
checks it in Jira's response. A missing or null restriction means Jira
returned none. Callers cannot select an author, audience or notification
setting. Use `adjustEstimate` on any of the three writes to choose `leave`
(the Broker default) or `auto` for Jira's own calculation.

Supply `started` and `expectedUpdated` as RFC 3339 timestamps with an explicit
offset or Z and up to three fractional digits. Use 1–2,147,483,647 integer
seconds for `timeSpentSeconds`, subject to Jira's own limits. A new or
replacement note takes both `contentFormat` and `content`. Use the same plain
text, Markdown or ADF formats as issue descriptions. Issue-comment format
settings do not apply. Configured attribution applies only to a supplied
note. Omit fields to preserve them on update. Empty and null replacements
are invalid.

```json
{"issue":"OPS-42","expectedIssueId":"10042","worklogId":"351","expectedUpdated":"2026-12-14T15:10:00.000Z","timeSpentSeconds":2400}
```

Before editing or deleting, copy `updated` from a fresh entry read. Broker
reads the target with the execution credential. A missing or different
timestamp stops the write with `version_conflict`. Broker checks issue
identity again before sending. Concurrent changes can still race both
checks. Allow four Jira requests for add and six for update or delete
before recovery. For granular OAuth, include Get issue, the mutation's
scopes and, for update or delete, Get worklog. A definitive delegated 401
can use the existing single recovery. With a host deadline, Broker reserves
250 ms to finalize the response.

Success acknowledges the operation with `issue`, `worklogId` and
`adjustEstimate`. Read again for current values. A rejected preflight sends
no write. A lost response can mean `unknown`, and an invalid or unreadable
success gives `applied_unverified`. Only `not_applied` indicates a safe retry.
If the response is lost, including after a disconnect, size limit or terminal
audit failure, reconcile before repeating. Check for duplicate adds by
author, start, duration and note. For updates and deletes check the ID and
visibility. An invisible entry alone does not establish deletion.

### Finding issues by worklog

Grant `worklog.search` separately. Matching an issue can reveal information
about notes or people visible to the execution account. Prefer per-user
access. **Use this action for worklog predicates.** Ordinary `search` rejects
them and records the submitted query in audit even on rejection. Worklog
search records query structure, scope and counts without operands, operand
hashes or continuation tokens. It marks `/result/issues` sensitive.

Supply `query.type` equal to `jql`. Combine only the following predicates
with AND, OR and parentheses. Use `projects` to narrow the authorized projects.
No sort or plain-text query mode is available.

| Field | Supported predicates |
| --- | --- |
| `worklogDate` | `=`, `!=`, `<`, `<=`, `>`, `>=` with the supported date literals or date functions |
| `worklogAuthor` | `=` with a quoted Jira account ID, or with `currentUser()` in per-user mode. `IN` takes 1–100 quoted IDs. |
| `worklogComment` | `~` with quoted text using Jira text search semantics |

For all-project or all-except access, include a positive condition in each
alternative. A date inequality using `!=` alone needs a finite project set.
Broker validates every returned project, including current keys after a rename.
Each page costs one Jira request before recovery and returns issue references
only. Follow `nextPageToken` with the same action, query, projects and page
size. Never reuse tokens from ordinary search. See
[search pagination](#search-pagination) for the continuation contract. Granular
OAuth credentials need the scopes for
[enhanced GET search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-search/#api-rest-api-3-search-jql-get).

### Reporting time across issues

To total your time from 7 December through 13 December 2026 UTC, get your
account ID from [`jira.account.view`](#connected-jira-account) when granted.
Search with a wider calendar window using the same personal connection.

```json
{"query":{"type":"jql","value":"worklogAuthor = currentUser() AND worklogDate >= 2026-12-06 AND worklogDate < 2026-12-15"},"projects":["OPS"],"maxResults":25}
```

For each candidate, call `worklog.list` with its own grant and the returned
issue ID. Use a millisecond of padding on each side where representable.
For local dates compute both endpoints in the user's time zone separately.

```json
{"issue":"OPS-42","expectedIssueId":"10042","startedAfter":1796601599999,"startedBefore":1797206400001,"maxResults":50}
```

1. Page through both actions. If the account read is unavailable, obtain
   independent confirmation of your exact Jira account ID before totaling.
2. Check every row for that exact `author.accountId` and a start instant at or
   after 7 December 00:00 UTC and before 14 December 00:00 UTC. Different
   entries can satisfy different issue predicates.
3. Deduplicate by issue ID and worklog ID and sum seconds with checked
   arithmetic. Report scope, subtotal and gaps. Missing authors, conflicting
   duplicates, access changes, unclear completion, throttling or an exhausted
   request budget leave the report incomplete.

Even a fully paged candidate report may miss entries. Jira indexes only the
[most recent 1,000 worklogs per issue](https://jira.atlassian.com/browse/JRACLOUD-99587).
For historical reporting, independently enumerate a finite authorized issue set
and walk the unfiltered worklog pages. This still covers only visible entries
and can change during the scan.

## Issue watchers

All four actions take an existing `issue` key. Pass the immutable `issue.id`
from a discovery result as `expectedIssueId` on a subsequent page or write.
Each action has a separate `jira_project` grant. A picker can use
`issue.watcher.candidate.search` and `issue.watcher.add` to add people, or
`issue.watcher.list` and `issue.watcher.remove` to remove them. A caller that
already has account IDs needs only the write grant. The Broker checks the
caller's project grant, then confirms the issue with the selected Jira
execution credential before returning issue locators or starting a batch.
If that first visibility check fails, the call returns the ordinary error with
no issue locators or account rows and sends no watcher writes. A Jira 429 at
this stage includes only the usual bounded rate-limit metadata in its result.

| Action | Jira permissions and behavior |
| --- | --- |
| `issue.watcher.candidate.search` | Requires issue visibility and global **Browse users and groups**. Without that global permission Jira may return an empty page. Results can include existing watchers. |
| `issue.watcher.list` | Requires **Browse Projects** and applicable issue security. **View voters and watchers** allows the execution account to see other people's identities. |
| `issue.watcher.add`, `issue.watcher.remove` | Require **Browse Projects** and applicable issue security. Changing someone else's membership requires **Manage watcher list**. Pass an explicit ID even for the execution account itself. |

Jira's **Allow users to watch issues** setting must be on for list, add and
remove. Jira controls notification delivery. A successful watcher operation
acknowledges membership processing. [Jira watcher API](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issue-watchers/)

For classic OAuth scopes, see [OAuth connections](#oauth-connections). With
granular scopes, include the scopes required by Jira's **Get issue** endpoint
for each credential that confirms issue identity. The watcher endpoints have
these additional scope requirements. [Get issue](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/#api-rest-api-3-issue-issueidorkey-get) · [User search](https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-user-search/#api-rest-api-3-user-viewissue-search-get)

| Endpoint | Granular scopes |
| --- | --- |
| Search candidates | `read:issue:jira`, `read:project:jira`, `read:user:jira`, `read:application-role:jira`, `read:avatar:jira`, `read:group:jira` |
| List watchers | `read:issue.watcher:jira`, `read:user:jira`, `read:avatar:jira` |
| Add or remove a watcher | `write:issue.watcher:jira` |

**Discovery.** Both reads return the confirmed issue, an `items` array and
`nextStartAt`. Pass `startAt` and `maxResults` to page (default 25, maximum
50). Candidate search takes a trimmed `query` of at least two characters and at
most 128 UTF-8 bytes. Jira filters each requested window within its first 1,000
users. Follow a non-null `nextStartAt` even after an empty page.

Listing fetches Jira's visible watcher collection anew for each page and orders
identifiable rows by account ID. Results can include inactive accounts and
rows without display names. When Jira supplies them, `watchCount` and
`isWatching` describe its count and the execution account's own membership.
An account missing from a filtered list may still watch the issue.

**Membership changes.** Supply 1–10 distinct, case-sensitive Jira account IDs
in `accountIds`. The Broker checks the authorized project immediately before
each write and sends one Jira request per account, in input order. If a
later check detects a move or loss of visibility, the batch returns the
earlier outcomes and marks the remaining writes `not_attempted`. The check
and the following write are separate Jira requests. Jira acknowledges an add even
when the account already watches the issue.

The batch `status` is `complete` if every request was accepted, `partial` if
at least one was accepted before the stop, and `failed` if there was no
confirmed prefix. On a batch error, read `result.items` in the error
envelope. Each row contains a submitted `accountId` and one status.

| Row status | What the caller knows |
| --- | --- |
| `accepted` | Jira acknowledged the write. Leave this account out of a retry. |
| `not_applied` | A refusal or credential failure established that this write had no effect. The reason `request_blocked` means the Broker could not construct the watcher URL or its allowlist blocked that URL before dispatch. |
| `not_sent` | The transport established that the write never reached Jira. |
| `unknown` | The write may have reached Jira. |
| `applied_unverified` | Jira returned success but its response failed validation. |
| `not_attempted` | The Broker did not send this write. The stopping row includes its reason. Later rows have none. |

A receipt's `mutationStatus` and `retrySafe` apply to the **whole batch**.
A first 429 carries the bounded retry wait when supplied. A throttle after
an accepted account yields `mutation_verification_failed` and
`retrySafe: false`. Reconcile uncertain rows using a roster that reveals the
account or an administrator who can see it. If terminal audit fails after the
provider completes, the HTTP 503 `audit_unavailable` result contains only
`executionState: "completed"` and `retrySafe: false`. Use the original list
to reconcile in that case, or when a disconnect or compact MCP delivery
error leaves no rows. Replaying an earlier add can reverse a later removal.

Audits identify the caller, action, credential mode, issue and available
outcome counts. Account IDs, names and search terms are excluded. A caller
needing an account-level history should retain the original IDs and authorized
result under its own access controls.

Typed CLI and generic `invoke` write ordinary error envelopes to stdout,
including failed and partial batches with ordered `items`. They write a
`mutation_verification_failed` envelope to stderr. JSON `send` writes both
kinds of error envelope to stdout. Prepared output files are committed on success.
MCP clients can read `structuredContent` even when the optional text contains
only a rate-limit notice.

## Issue workflow transitions

`issue.transition.list` discovers transitions available on one issue using the
selected execution credential. `issue.transition.apply` applies one explicitly
selected transition. Both require independent grants on the issue's `project`;
listing is read-only and applying is a write. The read-only caller ceiling
therefore permits listing but refuses applying. Both support service and per-user
credentials. Granting either action, or `issue.update`, does not grant the other.

Project statuses from `project.view` are descriptive inventory. Workflow choices
can differ by issue type, current state and Jira user, even within one project.
Use issue-specific discovery and select the transition ID and its destination
status ID. Names are display labels: multiple transitions can lead to the same
status, and different statuses can have identical names.

```bash
agent-access jira issue transition list PROJ-123 --include-fields
agent-access jira issue transition apply PROJ-123 \
  --transition-id 31 --to-status-id 10002 \
  --expected-issue-id 10001 --expected-status-id 10000
```

IDs in examples are illustrative; use IDs returned by your Jira instance.
Both actions accept exactly one non-null `issue` key or `url`. The CLI uses a
positional issue key or `--issue-url`. All transition,
status, resolution and expected issue IDs are positive decimal strings of at most
64 bytes. Unknown inputs are refused.

### `issue.transition.list`

Optional `includeFields` defaults to false. Results contain `operation`, bounded
`issue` identity (`id`, `key`, `project`, `webUrl`), `currentStatus`, and
`transitions`, with `count` and `truncated`. Status objects contain `id`, `name`
and a nullable `statusCategory` (`id`, `key`, `name`). Each transition contains
`id`, `name`, destination `to`, and nullable `hasScreen`.

With `includeFields: true`, each transition additionally has nullable `fields`.
An available field collection contains `items`, `count`, and `truncated`.
Each item exposes `id`, `name`, `required`, nullable `hasDefaultValue`, and
`brokerInput`. Only resolution has `brokerInput: "resolutionId"`; other fields
have null because this action cannot submit them. Resolution may also have an
`allowedValues` collection of ID/name pairs. Default contents, arbitrary schemas,
custom-field choices and upstream URLs are omitted. Null metadata means Jira did
not provide it; it does not mean that the transition has no requirements.

Collections are capped at 100 transitions, fields per transition and resolution
choices per field. Resolution is projected first so it survives field truncation.
Names are capped at 1,024 UTF-8 bytes. Metadata reads have a
1 MiB ceiling, further restricted by the configured upstream response limit;
the final result also obeys the configured limit. Truncation is explicit and has
no continuation token. Metadata describes visible requirements only: workflow
validators and permissions can still reject a transition.

### `issue.transition.apply`

Required `transitionId` and `toStatusId` identify the exact transition and intended
destination. Optional `expectedIssueId` guards against a moved or reused issue
key; optional `expectedStatusId` checks the current status before the write.
Optional `resolutionId` is the only submitted transition-screen value. Jira
validates whether it is supported, required or allowed. Transitions needing other
caller-supplied fields cannot be completed by this action; any defaults and
workflow validators remain Jira's responsibility. This action does not submit
comments, descriptions, custom fields, notification controls or workflow bypasses.

After project authorization and issue confirmation, Broker reads the status and
rechecks the selected transition with the apply action's execution credential,
then posts exactly one transition by immutable issue ID. A different grant may
select a different credential from listing. `jira_transition_unavailable` (409)
means the selection is no longer available, its destination differs, or the
expected current status changed. Jira rejecting the POST with HTTP 409 also
returns `jira_transition_unavailable`, without a mutation receipt; rediscover
before choosing a transition. `scope_unresolved` covers an expected issue-ID
mismatch. `jira_transition_rejected` (400) reports Jira's 400/422 refusal without
forwarding upstream validation text or field values.

The checks are not atomic with Jira's write. Another actor, automation or a
workflow post-function can change status between checks or after acceptance.
A successful result has `status: "transitioned"`, issue identity, `transitionId`,
`fromStatusId`, `toStatusId`, and `verification` with `status: "matched"` or
`"differs"` and `observedStatus`. Both are successful accepted writes; `differs`
reports the later observation and does not justify a replay. Failed readback
returns an `applied_unverified` receipt at `post_transition_readback`. A timeout,
disconnect or ambiguous upstream failure during POST can return `unknown`.
These receipts have `retrySafe: false`; inspect the issue instead of resubmitting,
even when `expectedStatusId` was supplied. Global and self-loop transitions make
that guard insufficient for safe retries. Existing bounded OAuth 401 renewal
still applies; uncertain mutations are never automatically replayed.

Audit includes selected IDs, project and verification outcome, but omits status
and transition names, field metadata and raw Jira validation responses. OAuth
listing needs `read:jira-work`; applying also needs `write:jira-work`. If the
configured OAuth profile was read-only, enable the write scope and reconnect
existing connections before applying transitions.

## `issue.parent.set`

`issue.parent.set` assigns an existing Jira issue to an existing parent issue
or Epic. It is separate from `issue.update`; grants for `issue.update` do not
authorize parent changes. Inputs must provide exactly one child locator
(`issue` or `url`) and exactly one parent locator (`parentIssue` or
`parentUrl`). The action does not accept raw Jira `fields`, `update`, issue
type changes, project moves, parent clearing, transitions, or custom fields.

The typed CLI lowers to the same canonical input shape:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue parent set PROJ-124 --parent PROJ-123
```

is equivalent to invoking `jira.issue.parent.set` with:

```json
{
  "issue": "PROJ-124",
  "parentIssue": "PROJ-123"
}
```

Issue browser URLs may be used instead:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue parent set \
  --issue-url https://example.atlassian.net/browse/PROJ-124 \
  --parent-url https://example.atlassian.net/browse/PROJ-123
```

Before authorization, the broker resolves both issue locators to authoritative
Jira metadata and rejects self-parenting after both parse-time normalization
and lookup-time canonicalization. Authorization must permit the resolved
project scope for both the child issue and parent issue.

The provider sends `PUT /rest/api/3/issue/{currentKey}` with only:

```json
{
  "fields": {
    "parent": { "key": "PROJ-123" }
  }
}
```

After the update, the broker reads back `fields=project,parent` for the child
issue and verifies that the child metadata still matches the authorized issue
and that Jira reports the requested parent key or id. Tenant-specific Jira
rules for Epic parents, subtasks, hierarchy levels, issue types, and
cross-project parenting remain upstream validation failures; the broker does
not add a raw-field escape hatch.

Successful results include `operation: "issue.parent.set"`, bounded metadata
for the child and parent issues, and `verification.status: "matched"`. Audit
includes child and parent issue keys and projects, verification status,
credential mode, and egress proxy metadata. If Jira accepts the update but
readback fails or does not confirm the parent, the broker returns a failure
with side-effect audit details.

## `issue.dependency.add`

`issue.dependency.add` declares that one Jira issue blocks another. It is
project-scoped, lookup-backed, and narrow: inputs must provide exactly one
locator for the blocking issue (`blockingIssue` or `blockingUrl`) and exactly
one locator for the blocked issue (`blockedIssue` or `blockedUrl`). The action
does not accept a caller-supplied link type, comment, transition, field update,
or arbitrary Jira issue-link payload.

The typed CLI lowers to the same canonical input shape:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue dependency add --blocking PROJ-123 --blocked PROJ-124
```

is equivalent to invoking `jira.issue.dependency.add` with:

```json
{
  "blockingIssue": "PROJ-123",
  "blockedIssue": "PROJ-124"
}
```

Issue browser URLs may be used instead:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue dependency add \
  --blocking-url https://example.atlassian.net/browse/PROJ-123 \
  --blocked-url https://example.atlassian.net/browse/PROJ-124
```

Before authorization, the broker resolves both issue locators to authoritative
Jira issue metadata and rejects a dependency where both locators identify the
same canonical issue. Authorization must permit the resolved project scope for
both issues. Issue locators do not introduce a separate policy scope.

The provider fetches Jira's configured issue link types, validates
`providers.jira.issue_links.dependency_link_type` plus the configured outward
and inward direction names, then sends `POST /rest/api/3/issueLink` with
`outwardIssue` set to the blocking issue and `inwardIssue` set to the blocked
issue. No Jira link comment is sent. After the create request, the broker reads
back the blocking issue's `issuelinks` and requires the configured link type to
show the blocked issue as an outward linked issue.

Successful results include `operation: "issue.dependency.add"`,
`status: "present"`, the link type name, bounded metadata for both issues, and
`verification.status: "matched"`. Audit includes both issue keys and projects,
the link type, verification status, credential mode, and egress proxy metadata.
If Jira accepts the create request but readback fails or does not confirm the
link, the broker returns a failure with side-effect audit details so operators
can reconcile the upstream relationship.

## Epic, child, and dependency workflow

The broker does not expose a single atomic Jira planning workflow. Use the
narrow actions in sequence:

```bash
agent-access jira issue create \
  --project ENG \
  --issue-type-id "$EPIC_TYPE_ID" \
  --summary "Importer reliability"

agent-access jira issue child create \
  --project ENG \
  --issue-type-id "$TASK_TYPE_ID" \
  --parent ENG-100 \
  --summary "Retry controls"

agent-access jira issue child create \
  --project ENG \
  --issue-type-id "$TASK_TYPE_ID" \
  --parent ENG-100 \
  --summary "Telemetry"

agent-access jira issue dependency add \
  --blocking ENG-101 \
  --blocked ENG-102
```

Use the Epic key returned by `issue.create` as `--parent`, and use the child
keys returned by `issue.child.create` in the dependency call. To attach an
already-existing issue to the Epic instead of creating a new child, use
`jira issue parent set <issue> --parent <epic>`.

Each call is independently authorized, executed, audited, and verified. If a
later call fails, the broker does not roll back earlier created issues or links;
operators should reconcile from each action's result or side-effect audit. Some
Jira tenants require custom fields for Epic or child issue creation. This
workstream intentionally does not add creation profiles or raw field
passthroughs; those require a separate typed policy and validation design.

## `search` and JQL

The `search` input takes a `query` object of `{ type: "jql" | "text", value }`,
an optional `projects` array (min 1), an optional `maxResults`, and an optional
`nextPageToken` continuation (see [Search pagination](#search-pagination)).
Omit `projects` to search the caller's effective broker scope,
including grant exclusions and token restrictions; explicit projects only narrow
that scope. A project clause in JQL is optional. Use canonical uppercase project
keys in `projects`; empty arrays and wildcard entries such as `["*"]` are
invalid. Wildcards are also invalid as JQL project, issue-key or parent operands,
including quoted `"*"`. Omission is the way to search effective access.

MCP tool definitions carry concise input descriptions. For complete grammar,
examples, pagination, and limits, request action details through your client's
available discovery tools with canonical `service="jira"` and `action="search"`.
The returned `documentation` object includes
field/operator, function, and sorting tables generated from the parser definitions.
Use the tool name exposed by your client; the service/action IDs remain stable.

With an [authenticated CLI identity](cli.md#config-env-and-default-precedence),
the typed CLI lowers to that shape:

```bash
agent-access --url http://127.0.0.1:8787 \
  jira issue search --project PROJ --jql 'status = Done ORDER BY updated DESC'
```

is equivalent to invoking `jira.search` with:

```json
{
  "query": { "type": "jql", "value": "status = Done ORDER BY updated DESC" },
  "projects": ["PROJ"]
}
```

Exactly one of `--jql` or `--text` is accepted by the CLI. There is no AQL
mode: Jira Assets/AQL queries are not parsed by this provider, there is no
`--aql` typed command, and `query.type` accepts only `jql` or `text`.

The broker parses raw JQL into a broker-owned AST and re-emits it canonically; it
never forwards caller JQL verbatim. Even unrestricted access uses canonical AST output. Caps applied
to raw input:

| Limit | Value |
| --- | --- |
| Raw JQL | 4096 bytes |
| Tokens | 512 |
| Parse depth | 32 |
| `IN`-list values | 100 |
| String literal | 512 bytes |
| `ORDER BY` terms | 5 |
| Text query | 512 bytes |

Accepted JQL fields: `project`, `key`/`issuekey`, `parent`, `status`, `statusCategory`,
`issuetype`/`type`, `priority`, `resolution`, `assignee`, `reporter`, `creator`,
`labels`/`label`, `component`/`components`, `fixVersion`/`fixVersions`,
`affectedVersion`/`affectedVersions`, `created`, `updated`, `resolutiondate`,
`duedate`, `summary`, `description`, and `text`, plus stable custom-field
references such as `cf[12345]`. Discover custom fields with
[`project.view`](#project-details-and-searchable-fields). The `currentUser()`
function is accepted only when the request's credential mode is `per_user`.

Supported JQL is intentionally bounded:

- `project`, `key`/`issuekey`, and `parent` accept `=`, `!=`, `IN`, and `NOT IN`.
- `status`, `statusCategory`, `issuetype`/`type`, and `priority` accept `=`,
  `!=`, `IN`, and `NOT IN`.
- `resolution`, `assignee`, `labels`, `component`, `fixVersion`, and
  `affectedVersion` also accept `IS EMPTY` and `IS NOT EMPTY`.
- `reporter` and `creator` accept `=`, `!=`, `IN`, and `NOT IN`.
- Date fields (`created`, `updated`, `resolutiondate`, `duedate`) accept `=`,
  `!=`, `<`, `<=`, `>`, and `>=`, with date literals or date functions.
- `summary` and `description` accept `~` and `!~` with a quoted string.
- The aggregate `text` field accepts only `~` with a quoted string; `text !~`
  is unsupported.
- Custom fields accept `=`, `!=`, `<`, `<=`, `>`, `>=`, `IN`, `NOT IN`,
  `IS EMPTY`, `IS NOT EMPTY`, `~`, and `!~`. Use operators advertised for the
  selected field; Jira validates type and searcher compatibility. `~` and `!~`
  require a quoted string. Custom-field values use the existing scalar/list
  literal grammar and limits; functions and custom-field sorting are not supported.
  Quoted custom-field values remain quoted, including option names such as
  `"No"` or `"Default"` that Jira reserves as unquoted keywords.

Custom-field IDs must be positive decimal integers within the unsigned 64-bit
range, with no leading zero, sign, or whitespace inside `cf[...]`. The `cf`
prefix is case-insensitive and canonicalizes to lowercase. Display names and
REST IDs such as `customfield_12345` are not query aliases. The parser's literal
handling and project predicates apply to custom fields exactly as to other
filters; a custom field cannot supply or widen project authority.

Text matching and negation use Jira's text index, including its word, phrase,
stemming, and wildcard rules. For example, `summary !~ "obsolete"` excludes
matching text within the authorized project boundary. The broker preserves
Jira's handling of missing and empty fields; it does not add an implicit
empty-value branch or calculate a local complement. `description IS EMPTY` is
not supported, so that branch cannot be added for description searches.
Custom-field `IS EMPTY` remains available where Jira supports it. Quoted empty
text is accepted by the parser and remains subject to Jira's validation.

Supported date functions are `now()`, `startOfDay()`, `endOfDay()`,
`startOfWeek()`, `endOfWeek()`, `startOfMonth()`, `endOfMonth()`,
`startOfYear()`, and `endOfYear()`. The start/end functions may take one
relative-date argument such as `-7d`; nested functions and unsupported offsets
are rejected. `ORDER BY` supports `created`, `updated`, `priority`, `status`,
`issuetype`/`type`, and `key`/`issuekey`; omitted directions canonicalize to
`ASC`.

Scope composition:

- For a **finite** effective project scope, the broker composes
  `(<caller filter>) AND project IN (...)` and appends any `ORDER BY` from the
  caller filter. Empty or whitespace-only JQL and ordering-only JQL (for example
  `ORDER BY updated DESC`) omit the caller filter and use `project IN (...)`
  directly. The injected predicate is `project_in`.
- For **all except** selected projects, the broker composes a grouped
  `project NOT IN (...)` predicate before upstream pagination and counts.
- For unrestricted **all** with no requested projects, the canonical caller JQL
  needs no additional containment predicate.
- Explicit project selections narrow the composed query and cannot discard
  exclusions: each requested project must be inside the authorization
  boundary.
- Returned issues are checked against the authorization boundary (finite
  projects, or all except exclusions, after token restrictions), not against
  explicit `projects` or JQL `project` clauses. Jira resolves a
  [previous project key](#renamed-project-keys) in those clauses to the
  renamed project, whose issues carry its current key. Those issues are
  returned when that project is authorized and rejected otherwise.
- Empty or ordering-only JQL with **all** or **all except** scope returns
  `input_invalid`: supply explicit authorized `projects` or a filter such as
  `updated >= -7d`. The same rule applies when every clause is a project, parent or
  issue-key `!=` or `NOT IN` exclusion, or a `!~` text negation, including nested
  `AND`/`OR` groups and mixtures of those clauses. For example,
  `project != ARCHIVE AND summary !~ "obsolete"` requires a finite effective
  project scope or an additional filter. Narrowing broad authority
  with explicit authorized `projects` supplies that finite scope, even if the
  caller then excludes every selected project. This is Broker's narrow local
  guard for Jira's bounded-query endpoint, not a complete implementation of
  Jira's rules. Other nonempty filters, including `status != Done`, retain
  existing behavior and Jira remains responsible for evaluating its
  endpoint-specific query bounds.
- Caller project, issue-key and parent exclusions are query filters, never
  sources of authority. They may name keys outside the caller's access without
  granting it, and do not cause resource lookups. Jira evaluates those operands,
  including aliases; Broker does not subtract caller-written keys from returned
  results. The actual current project must still pass authorization on every page.

A `text` query is converted to a `key = <value>` clause when the value is a valid
issue key, otherwise to a `text ~ "<value>"` clause. Text wildcards follow Jira's
matching rules and use the same authorization constraints; they never grant
access to additional projects. Cross-project JQL such as `text ~ "deploy"` also
uses effective access when `projects` is omitted. To exclude a project, retain
the exclusion in JQL, for example `project != ARCHIVE AND text ~ "deploy"`;
switching to text mode would drop that filter.

Examples with a finite project scope of `PROJ`:

| Input | Composed JQL sent upstream |
| --- | --- |
| `--jql ''` | `project IN (PROJ)` |
| `--jql 'ORDER BY updated DESC'` | `project IN (PROJ) ORDER BY updated DESC` |
| `--text PROJ-123` | `(key = PROJ-123) AND project IN (PROJ)` |
| `--text 'deploy checklist'` | `(text ~ "deploy checklist") AND project IN (PROJ)` |
| `--jql 'status = "Done"'` | `(status = Done) AND project IN (PROJ)` |
| `--jql 'project != ARCHIVE AND text ~ "deploy"'` | `(project != ARCHIVE AND text ~ "deploy") AND project IN (PROJ)` |
| `--jql 'summary !~ "obsolete" AND description !~ "deprecated"'` | `(summary !~ "obsolete" AND description !~ "deprecated") AND project IN (PROJ)` |
| `--jql 'project NOT IN (ARCHIVE, SANDBOX)'` | `(project NOT IN (ARCHIVE, SANDBOX)) AND project IN (PROJ)` |
| `--jql 'issuekey NOT IN (PROJ-123, PROJ-456)'` | `(key NOT IN (PROJ-123, PROJ-456)) AND project IN (PROJ)` |
| `--jql 'status = "In Progress" AND (priority = High OR priority = Highest)'` | `(status = "In Progress" AND (priority = High OR priority = Highest)) AND project IN (PROJ)` |
| `--jql 'labels NOT IN (security, "needs triage")'` | `(labels NOT IN (security, "needs triage")) AND project IN (PROJ)` |
| `--jql 'resolution IS NOT EMPTY'` | `(resolution IS NOT EMPTY) AND project IN (PROJ)` |
| `--jql 'cf[12345] ~ "EXT-4812" AND fixVersion = "2.4"'` | `(cf[12345] ~ "EXT-4812" AND fixVersion = 2.4) AND project IN (PROJ)` |
| `--jql 'cf[12345] !~ "obsolete"'` | `(cf[12345] !~ "obsolete") AND project IN (PROJ)` |
| `--jql 'updated >= startOfDay(-7d) ORDER BY updated DESC, key'` | `(updated >= startOfDay(-7d)) AND project IN (PROJ) ORDER BY updated DESC, key ASC` |

Examples accepted only in `per_user` credential mode:

```bash
agent-access --url http://127.0.0.1:8787 jira issue search \
  --project PROJ \
  --jql 'assignee = currentUser() AND updated >= startOfDay(-7d)'
```

Examples rejected by the broker include mixed `AND`/`OR` without parentheses,
prefix `NOT`, `text !~ "obsolete"`, `summary != "obsolete"`,
`description IS EMPTY`, history predicates such as
`status CHANGED FROM Open`, arbitrary fields/functions, unsupported sort fields,
and Jira Assets/AQL clauses such as object schema or object type predicates.
Query grammar and cap failures return `input_invalid`, with safe token locations
and supported alternatives where applicable. Diagnostics do not echo query
literals. `scope_unresolved` covers returned-result identity/containment failures.
Jira's own search rejection, such as HTTP 400 for an incompatible custom-field
searcher or an unbounded query not covered by the local guard, returns
`upstream_failed` with the generic message `Jira returned non-success`.

### Direct parent filters

Use `parent = PROJ-100` to find direct children of an epic or another parent
issue. `parent` accepts `=`, `!=`, `IN`, and `NOT IN`, with canonical uppercase
issue keys or positive decimal issue IDs. Numeric IDs have no leading zeros or
signs and are validated as strings, without a machine-integer range limit.
Bare, single-quoted and double-quoted references canonicalize alike; lists may
mix keys and IDs, for example `parent IN (PROJ-100, 10001)`. Existing query and
list limits apply. Parent functions, `~`, `!~`, `<`, `<=`, `>`, `>=`, `IS EMPTY`,
`IS NOT EMPTY`, and `ORDER BY parent` are unsupported.

```json
{
  "query": {"type": "jql", "value": "parent = PROJ-100 ORDER BY key"},
  "projects": ["PROJ"]
}
```

`projects` narrows the returned children's projects. A parent operand can name
an issue outside Broker access: the filter can reveal its relationship to an
authorized child, but never grants access to additional children or parent
metadata. Search permission is sufficient; Broker does not look up or separately
authorize the parent. Jira evaluates parent relationships, aliases, visibility,
missing values and search-index consistency. Negative parent filters participate
in the exclusion-only bounded-query guard described above.

Search results remain flat and omit parent details. Embedded parent and subtask
metadata in `issue.view` still requires effective all-project access to that
action. `parent` filters direct children only; `parentEpic`, descendant traversal,
and legacy Epic Link/Parent Link aliases are unsupported. `subtasks` is not a
complete list of epic children. Text-searching an issue key retrieves that issue,
not its children.

### Search pagination

A search result's `nextPageToken` is an opaque broker-signed continuation, not
Jira's own token. To fetch the next page, pass it back unchanged as
`nextPageToken` with the same search:

- the same `query` type and canonical JQL (single- and double-quoted strings
  normalize alike; custom-field strings retain quotes and remain distinct
  from bare values);
- the same `projects`, compared as a set;
- the same effective `maxResults`; an omitted value equals the configured
  default, and values above `providers.jira.search.max_results` equal the cap.

The continuation is also bound to the execution context, the principal and
whether it authenticated, the credential mode, the credential that reaches
Jira, and the Jira configuration Jira's token depends on: `tenant_host` and
`cloud_id`. The credential binding is the credential method and:

- for a stored or service token, its kind (`basic_api_token` or
  `bearer_token`). The token value is not bound, so replacing a stored token
  with another of the same type keeps the continuation;
- for delegated (OAuth) access, the OAuth connection and its generation, never the current access token: a routine
  refresh keeps the continuation, while disconnecting and reconnecting or
  connecting another Atlassian account invalidates it;
- for a route through the Atlassian gateway (a scoped API token, a bearer
  token or OAuth), the site's `cloud_id`, so a classic and a scoped API token,
  both Basic, never continue each other's searches.

Any change, including a switch between a token and OAuth, rejects the token
with `input_invalid`. Continuations expire 15 minutes after they are issued.
They are signed with a key generated for each broker runtime generation, so a
configuration reload or restart also invalidates them. Jira may also expire its
own token.

A continuation carries no authority and does not bind the effective project
boundary. Every page is authorized again under current policy, its JQL is
composed under the current boundary, and returned issues are checked against
it, so a grant change applies from the next page. When that change alters the
composed upstream query, for example when a grant adds or removes a project of
an effective-access search or a new exclusion applies, the broker rejects the
continuation with `input_invalid` before calling Jira; repeat the search
without `nextPageToken`. Jira's token is never sent with a different query. A
grant change that leaves the composed query unchanged, such as one outside
explicit `projects`, keeps the continuation valid; losing a requested project
denies the request as usual.

Jira documents no maximum token size, and the broker adds no Jira-specific
limit. `limits.max_upstream_response_bytes` bounds both the search response
Jira's token arrives in and the result its continuation is returned in, so a
continuation may be as long as that cap. That holds a Jira token of up to
three quarters of the cap, less 73 bytes of envelope and query commitment. A
longer Jira token fails the page with `upstream_protocol_failed`, as does a
page whose whole result exceeds the cap; nothing is truncated. The
`nextPageToken` input schema sets no maximum length; an empty token, or one
longer than the cap, is rejected with `input_invalid` before Jira is called.

### Diagnosing rejected search results

Search result validation retains the public `scope_unresolved` denial and its
generic message. Operators can distinguish the actual failing check through
`diagnosticCode` on the correlated `invoke_completed` log event:

| Diagnostic code | Check |
| --- | --- |
| `jira_search_issue_key_invalid` | An issue key does not match the broker's accepted key format. |
| `jira_search_issue_project_mismatch` | The issue key's project prefix differs from `fields.project.key`. |
| `jira_search_project_unauthorized` | The reported project is outside the authorization boundary. |

The first failing check in that order determines the log code. All three checks
are recorded as booleans in `providerAudit.searchResultValidation` in the audit
record, along with the zero-based `issueIndex` of the first rejected result.
`issueKey` and `reportedProject` contain SHA-256 fingerprints, byte lengths, and
masked shapes capped at 64 characters (`shapeTruncated` reports truncation).
Shapes map uppercase letters to `A`, lowercase letters to `a`, digits to `9`,
preserve `-` and `_`, and replace every other character with `?`. They expose
format problems without storing the upstream identifiers. Compare fingerprints
with candidate identifiers only through authorized operator investigation.

The failure also retains upstream HTTP status/duration. Its provider audit
records `effectiveSearchScope`, `injectedScopePredicate`,
`canonicalCallerJqlHash`, `queryType`, `pageTokenPresent`, `maxResults`, and
`resultCount`. Raw JQL, page tokens, issue bodies, and raw rejected identifiers
are not included. The log-only diagnostic code is not copied into the audit or
agent response. `searchAuthorization.scope` in the audit remains the full
authorization plan; `effectiveSearchScope` is the scope the composed query uses,
which reflects narrowing by explicit `projects`. Returned issues are checked
against the authorization boundary in `searchAuthorization.scope`.

After deploying a diagnostic build, reproduce once through the same identity
and context. Collect the matching `invoke_completed` event and raw audit record
using `brokerRequestId`, plus the deployed build commit. No debug log level is
needed. If audit persistence fails, the internal code appears instead on
`audit_append_failed`. These diagnostics do not change validation, query scope,
pagination, or which results are returned.

### Upstream search transport

Backend search issues a GET to `search/jql` with `jql`, `maxResults`,
`fields=project,summary,status,issuetype,created,updated,creator,reporter,assignee,priority,labels`,
and, on a continuation, Jira's `nextPageToken` recovered from the caller's
broker continuation. Search results include the same lightweight
issue metadata as `issue.view`, but omit `description`, `customFields`, the
detailed-view [standard context](#standard-context), `issueLinks`, `parent`, and
`subtasks`; callers should use `issue.view` on a specific result when they need
its detailed context or body.
`maxResults` defaults to `providers.jira.search.max_results` (default `50`),
rejects `0`, and is clamped to `providers.jira.search.max_results`. The response
is bounded by `limits.max_upstream_response_bytes`.
Every returned issue must have a valid current key, a key prefix equal to its
project, and an authorized project; otherwise the request denies with
`scope_unresolved` and **no partial results** are returned.

## Comments

The Jira provider exposes issue comments and one-level threaded replies. Jira
returns comments as a flat issue-comment collection; reply comments carry an
upstream parent ID, which the broker returns as `parentCommentId`. Jira Service
Management request comments and public/internal JSM notes are not part of this
surface. `comment.add` creates a top-level issue comment; use `comment.reply`
to create a child reply.

All comment actions accept exactly one issue locator, either `issue` or `url`.
The broker resolves the issue to an authoritative current project before policy
authorization and re-confirms the issue during invocation.

- `comment.list` returns metadata by default. Set `includeBodies: true` for a
  page of full ADF bodies. It accepts optional `maxResults`, `startAt`, and
  `orderBy` (`created`, `-created`, or `+created`) and caps the requested count
  at `providers.jira.comments.max_results`. Both projections retain comment
  IDs, reply parent IDs, author summaries, timestamps and visibility; neither
  exposes raw URLs, avatar URLs, upstream rendered HTML, update-author fields
  or email-like user fields. Use `comment.view` for a selected individual body.
- `comment.view` fetches one comment through the scoped
  `issue/{key}/comment/{id}` path and validates that Jira returned the requested
  numeric comment id. The native body must satisfy the comment response ADF
  allowlist, structural checks, and `providers.jira.content.max_body_bytes`
  before producing the selected `{format,value}` representation. Unsupported
  content, malformed ADF and exceeded limits return `upstream_protocol_failed`/502.
- `comment.reply` fetches the requested parent through the scoped issue-comment
  path. If the requested parent is already a reply, the broker resolves the
  top-level thread root and creates the new reply under that root, matching the
  Jira UI's one-level thread model. The created reply must return the expected
  `parentCommentId`.
- `comment.add`, `comment.reply`, and `comment.update` require canonical
  `content` and `contentFormat` and accept `adf`, `markdown`, or `plain_text`
  when native ADF is enabled by `config.content.comment_formats`. The complete
  converted and attributed ADF document must pass native validation and
  `config.content.max_body_bytes`.
- `comment.update` is a full-body edit. `notifyUsers` defaults to `false` and is
  sent explicitly. Omitted visibility uses `visibilityMode = "preserve"`: the
  provider reads the current comment with the execution credential and resends
  the existing restriction when one exists. If that pre-read fails or Jira
  returns an indeterminate visibility shape, the update fails before PUT.
- `comment.delete` deletes through the scoped issue-comment path and returns a
  small broker result after Jira returns success.

### Reading comment bodies

The two inclusion flags default to `false`:

| Read | Result |
| --- | --- |
| `issue.view` with `includeComments: true` | The issue and a `commentPage` containing one page of full comment and reply bodies. |
| `comment.list` | One page of comment metadata without bodies. |
| `comment.list` with `includeBodies: true` | One page of full comment and reply bodies. |
| `comment.view` with `commentId` | One selected comment's full body. |

The common case needs only the inclusion flag; ordering and page size have
Broker defaults. The typed CLI equivalents are:

```bash
agent-access jira issue view PROJ-123 --include-comments
agent-access jira issue comment list --issue PROJ-123
agent-access jira issue comment list --issue PROJ-123 --include-bodies
agent-access jira issue comment view 10042 --issue PROJ-123
```

For generic invocation, put flags in action inputs:

```bash
agent-access invoke jira.issue.view --input-json '{"issue":"PROJ-123","includeComments":true}'
agent-access invoke jira.comment.list --input-json '{"issue":"PROJ-123","includeBodies":true}'
```

`outputContentFormat` and `preferredOutputContentFormat` are common invocation
fields, outside action inputs. Body-enabled lists and embedded pages select the
same ADF, Markdown, or text body representations as individual comment reads. Replies remain flat entries with `parentCommentId`; a reply's
parent can be on another page. Metadata listing followed by `comment.view`
remains useful for selecting individual comments in any order.

Submitted ADF accepts `blockquote`, `bulletList`, `codeBlock`, `date`,
`decisionItem`, `decisionList`, `doc`, `emoji`, `expand`, `hardBreak`,
`heading`, `inlineCard`, `listItem`, `media`, `mediaGroup`, `mediaSingle`,
`mention`, `nestedExpand`, `orderedList`, `panel`, `paragraph`, `rule`,
`status`, `table`, `tableCell`, `tableHeader`, `tableRow`, `taskItem`,
`taskList` and `text`. It accepts `backgroundColor`, `breakout`, `code`, `em`,
`link`, `strike`, `strong`, `subsup`, `textColor` and `underline` marks.

Comment responses accept those types plus `mediaInline`, `blockCard`, and
`border` and `annotation` marks on `media` and `mediaInline`. Native ADF
preserves their attributes and marks. Markdown and text preserve surrounding
text and render media as `[attachment]` or `[attachment: <alt>]`. A block card
with a safe URL renders as a Markdown link or a plain text URL. Other cards
render as `[card]`.

The flags preserve existing read authority. `issue.view` with comments also
requires `comment.list` and `comment.view` on the resolved project, each with
an ordinary winning grant in the issue read's credential mode. A body-enabled
`comment.list` requires `comment.view` in the list's winning mode. All ordinary
identity, execution-context, token, read-only and resource restrictions still
apply. A lower-priority grant in a matching mode cannot replace a winning grant
in another mode. The host proves these direct companion reads from the admitted
snapshot; the provider uses that proof and reuses its selected execution
credential. A missing proof denies the requested inclusion before provider
content reads, although host scope-resolution lookup may already have occurred.
Without an inclusion flag, the ordinary issue or metadata-list read does not
require the companion permissions. See [companion reads](provider-sdk.md#companion-reads).

### Diagnosing rejected comment bodies

Comment response validation returns `upstream_protocol_failed`/502 with
`Jira comment response body was invalid`. Renderer preflight for a comment
page with bodies can return the same reason with
`Jira comment page response was invalid`. This applies to `comment.list` with
`includeBodies` and `issue.view` with `includeComments`. The correlated
`invoke_completed` log can carry a static `diagnosticCode`.

| Diagnostic code | Check |
| --- | --- |
| `jira_comment_adf_invalid` | The document or a node or mark has an invalid shape. |
| `jira_comment_adf_unsupported_node` | A node type is outside the comment response allowlist. |
| `jira_comment_adf_unsupported_mark` | A mark type is outside the allowlist for its node. |
| `jira_comment_adf_complexity_limit` | The document exceeds a depth, node, or work limit, including shared render limits on comment pages. |
| `jira_comment_adf_size_limit` | The serialized ADF body or its page render preflight exceeds the per-body byte limit. |

The log records the check category without response text, attributes, or the
upstream node or mark name. The API response and audit record carry the
ordinary sanitized reason.

### Comment pagination and limits

Metadata lists default to `comments.max_results` (50). Full-body lists and
embedded pages default to `comments.body_max_results` (20), capped by
`comments.max_results`. Omitted `startAt` selects zero. The Broker explicitly
sends `+created` when `orderBy` is omitted; `comment.list` supports the existing
count, offset and order overrides, including `-created` for newest first.

A `commentPage` and a list result carry `comments`, `startAt`, `maxResults`,
`count`, `total`, `isLast`, `nextStartAt`, `orderBy` and `includeBodies`. The list
also retains its root `operation` and `issue` metadata. The embedded object is
absent when comments were not requested. `count` is the number actually returned,
including replies. Follow `nextStartAt` with `comment.list`; keep `includeBodies`
and any chosen order and page size consistent. The next offset advances by the
actual returned count, not the requested maximum. A short page alone does not
prove completion.

`total` is Jira's visible comment count when supplied. If Jira omits it or
returns null, `total` and `isLast` are null: completeness is unknown.
`nextStartAt` still advances on a nonempty page; an empty page with an unknown
total has no next offset and does not prove that every comment was read.
An invalid supplied total fails the request. Treat `isLast: true` as
completion under that page's visible collection, not a permanent snapshot.
Each page is independently authorized, and policies, credentials, comment counts
and Jira visibility can change between calls. Deduplicate by comment ID when
assembling a discussion and restart if a changed collection makes offsets
unreliable.

Full-body pages also use `comments.max_page_body_bytes`, which defaults to
`content.max_body_bytes` (normally 1 MiB). An explicit value must be at least
the per-body limit. The budget applies to serialized native bodies and may
return a shorter prefix of complete comments with `limitedBy: "body_bytes"` and
a continuation at the first unreturned comment. No body's content is shortened.
Individual body caps and structural checks still apply to fetched bodies;
malformed or oversized bodies fail the requested read. Shared complexity,
rendered-output, complete-result and transport limits also apply, including the
issue description and custom fields for a combined read. Those limits may fail
the invocation rather than return a partial rendering.

Audit records describe the requested flags, counts, offsets and order, with
returned comment IDs in object identifiers. Native and rendered bodies stay out
of audit, traces, logs, errors and object identifiers.

Visibility restrictions are denied unless allowlisted in
`providers.jira.comments.allowed_visibility`. Group visibility inputs require
the immutable group `identifier`; role visibility inputs require `value`.
Update cannot clear an existing visibility restriction: it
preserves existing visibility unless the caller explicitly sets a new
allowlisted restriction.

Comment properties are scoped by broker contract even though Jira's upstream
property API is comment-ID-only. `comment.property.list/get/set/delete` all
require an issue locator and comment id. Before calling a property endpoint, the
provider proves membership by fetching `issue/{key}/comment/{id}` with the same
execution credential that will read or mutate the property. Property keys must
be ASCII, contain no whitespace or slash, be at most 255 bytes, avoid reserved
prefixes such as `sd.`, `jira.`, `atlassian.`, and `com.atlassian.`, and start
with one configured `providers.jira.comments.allowed_property_key_prefixes`
entry. Property list filters out keys that are not allowed; property values are
returned only by `comment.property.get` and are excluded from audit.

## Attachments

**`attachment.add`** is the only Jira action that accepts multipart body parts.
Each declared part is validated: the `field` and `filename` must be non-empty, and
the `filename` must contain no `/` or `\`; `size` must be in `1..=max_bytes`; the
`contentType` must exactly match the `upload_media_types` allowlist; and `sha256`
must be exactly 64 hex characters matching the uploaded part. The running total
is enforced against `max_total_bytes`. Body admission validates the declared parts; invocation
confirms the issue's project immediately before the first upload. Uploads run
one at a time. On a failure, every remaining file is
recorded as `skipped`. A run where all files fail, or any file fails (partial),
returns `upstream_failed` (the partial result still carries `status: "partial"`);
a full success returns `status: "complete"`. When Jira throttled the failed
upload, the failure's `reason` is `upstream_rate_limited`. If no file was
created, the reason code is `upstream_rate_limited`, with a result carrying
`limitScope`, `service`, and any known wait. If earlier files were created,
waiting and repeating the batch would upload them again, so the reason code is
`mutation_verification_failed`: the partial result keeps `status: "partial"`,
`attachments`, and `failures`, and adds `mutationStatus: "applied_unverified"`,
`retrySafe: false`, `verificationStage: "attachment_upload"`, and
`safeLocators` with the issue and created attachment IDs, with no retry wait.
Upload only the failed and skipped files, later, instead of the whole batch.
When the first upload was proven never sent, nothing was created: the
`upstream_failed` error carries `mutationStatus: "not_applied"` and
`retrySafe: true`, and the whole batch can be repeated. When the first upload
could not present a person's OAuth connection, or Jira rejected its access
again, nothing was created and the batch fails with the connection's own
reason. When an upload may have
created its attachment before the batch failed (an earlier upload succeeded, or
the failed upload got no response, a redirect, a 5xx, or a success status with an
unreadable response), the error keeps its result and adds
`mutationStatus: "unknown"`, `retrySafe: false`, unless throttling already
reported it as `applied_unverified`; repeating the whole batch could upload
files twice.

```mermaid
stateDiagram-v2
    [*] --> Uploading: validate parts, confirm issue project
    Uploading --> Uploading: file created (next file)
    Uploading --> FirstFailure: a file fails
    FirstFailure --> RemainingSkipped: mark every remaining file skipped\n(not_attempted_after_previous_failure)
    RemainingSkipped --> AllFailed: no successes
    RemainingSkipped --> Partial: some successes
    Uploading --> Complete: all files created
    AllFailed --> [*]: upstream_failed, no result body\n(throttled: upstream_rate_limited with limitScope/service/wait result)
    Partial --> [*]: upstream_failed error carrying result status="partial"\n(throttled: mutation_verification_failed, applied_unverified)
    Complete --> [*]: 200, result status="complete"
```

*The `attachment.add` per-file upload state machine: sequential uploads,
all-remaining-files marked skipped on first failure, and the complete vs partial
vs all-failed terminal outcomes.*

**`attachment.download`** confirms the issue/project and the attachment's
membership by lookup, validates the metadata size and content type, then GETs
`attachment/content/{id}?redirect=false` with the execution credential. It follows
up to 5 allowlisted redirects, presenting the credential only on hops within the
route's site: the tenant host for a classic API token, or the configured cloud
ID's `https://api.atlassian.com/ex/jira/<cloud_id>/` path for OAuth, scoped API
tokens and bearer tokens. A redirect on the same origin outside that site, such as another cloud
ID on the gateway, fails the download (`upstream_protocol_failed`) before it is
sent, whether it comes directly or back from a media host. Hops to other
allowlisted origins, such as Atlassian's media hosts, carry no credential; every
hop carries the correlation headers. The byte
cap is `min(config.attachments.max_download_bytes, limits.max_download_bytes)`, and
the streamed size is checked against the metadata size. Download is served as a raw
stream (see the raw-download negotiation in [docs/http-api.md](http-api.md)).

Downloads default to all media types, independently of the upload list.
`attachments.download_media_types` accepts exact and family allow/deny patterns;
deny takes precedence. Every concrete declaration from attachment metadata and
the HTTP response must pass, but the declarations need not match each other.
A generic `application/octet-stream` response needs no extra allow entry when
metadata declares an allowed concrete type. A malformed declaration is accepted
only by a universal allow-all policy; restrictive policies deny it before
returning bytes. Jira still requires a MIME string in attachment metadata.
See [attachment media policy](configuration.md#jira-and-confluence-attachment-media-policy)
for unknown types, pattern syntax, defaults and examples. These rules filter
declared types without inspecting file contents.

**`attachment.list`** is a single fetch, not paginated. Its input accepts exactly
`{ issue }` or `{ url }`. One `issue?fields=project,attachment` fetch returns a
confirmed `issue` object including `id`, `key`, `project`, and `webUrl`, plus a
bounded list of `{ attachmentId, filename, size, contentType }` and a `count`.
The resolved issue id/key/project must match the listed issue.

## `verify`

`verify` requires at least one of `expectCommentId` or `expectAttachmentId`. The
issue's project is confirmed first. A full match returns decision `allow` with
`verification.status = "matched"`. A mismatch (a missing comment, or an attachment
that does not resolve) returns decision `allow` with
`verification.status = "mismatch"` and reason code `verification_mismatch`.
