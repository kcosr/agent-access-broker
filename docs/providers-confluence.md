# Confluence Provider Contract

This document owns Confluence-specific action behavior, canonical action names,
page/blog URL locators, CQL, drafts, comments, attachments, audit metadata, and
attribution notes. Shared provider concepts and runtime discovery guidance are in
[providers.md](providers.md); CLI-wide behavior is in [cli.md](cli.md).

Service name `confluence`. Space operations use `confluence_space`; content
operations use typed location scopes over spaces and exact page/blog or page/folder
subtree resources. These actions support both `service` and `per_user` credentials.
[`account.view`](#personal-account) is a separate read-only action that requires
`per_user` credentials and has no resource scope.
See [content access](confluence-content-access.md) for URL entry, overlap,
exclusions, token restrictions, current evidence and upgrade requirements.

## Input arguments

Confluence action input schemas expose plain object properties, unconditional
required fields, types, enums and bounds. Field descriptions state locator
alternatives, optional parent exclusions and which content type each format
accepts. The provider enforces those relationships and returns field-specific
messages when they fail. A request passing the published schema can still be
refused by provider validation.

`page.view`, `attachment.list` and `page.move` require exactly one of
`pageId` or `url`. Only `page.view` accepts `includePageProperties`, a Boolean
that defaults to false and rejects null. [Mention resolution](#resolving-missing-names)
is automatic when authorized. `blog.view` and `blog.attachment.list` require exactly
one of `blogId` or `url`. `page.move` independently requires exactly one of
`targetPageId` or `targetUrl`. For `page.create` and `page.draft.create`,
parent placement is optional. Supply typed `parent: {"kind":"page"|"folder","id":"…"}`
or `parentUrl`, never both. Other actions use the fields advertised by their
schemas. Optional locator fields retain their
existing null-as-absent behavior.

Content schemas reflect each action's effective formats: strings for text-only
formats, objects for `atlas_doc_format` alone, and strings or objects when both
are enabled. Both `content` and `contentFormat` remain required on content-writing
actions, and content must match the selected format. Document objects remain open
in the schema; content preparation validates their structure and limits. See the
[rich-content write contract](#normalized-rich-content-write-contract) for the
format matrix.

Each action's detailed `documentation` contains its workflow, scope and result
guidance. `inputExamples` entries pair a `label` with canonical `inputs`;
`inputTemplates` require substituting the exact returned `draftHandle`.
`typedCommand` gives the typed CLI usage template and its exact `--help` command.
`uploadLocators` supply target inputs to combine with the calling interface's
multipart file support; draft upload locators also require replacing
`<draftHandle>` with the exact returned handle. The existing CQL grammar examples
remain in `cql`. Examples reflect advertised content formats, page-size bounds
and the configured tenant in URL locators. Read this detail through action
discovery before constructing a request; synthetic IDs
do not imply access or existence.

## Operator setup

This integration targets Atlassian Cloud. Add the following fragment to a Broker
configuration with identity, policy and audit already configured:

```toml
[providers.confluence]
tenant_host = "example.atlassian.net"
allowed_upstream_hosts = [
  "https://example.atlassian.net/wiki/rest/api/**",
  "https://example.atlassian.net/wiki/api/v2/**",
  "https://example.atlassian.net/wiki/download/attachments/**",
  "https://api.media.atlassian.com/**",
]

[providers.confluence.content]
preferred_output_format = "markdown"
page_formats = ["storage", "atlas_doc_format"]
blog_formats = ["storage"]
comment_formats = ["storage"]

[credentials.service.confluence]
type = "basic_api_token"
username_ref = "env:CONFLUENCE_SERVICE_USERNAME"
token_ref = "env:CONFLUENCE_SERVICE_API_TOKEN"

[credentials.lookup.confluence]
type = "basic_api_token"
username_ref = "env:CONFLUENCE_LOOKUP_USERNAME"
token_ref = "env:CONFLUENCE_LOOKUP_API_TOKEN"
read_only = true
```

The username is the upstream account's email address. Use a separately restricted
upstream account/token for lookup: `read_only = true` declares its Broker role;
it does not remove write permissions from the upstream token. Lookup-backed
service-mode grants require this credential. Per-user-only paths instead use the
principal's selected credential for lookup and execution.

For per-user credentials, replace the service execution stanza with a
[credential connection](configuration.md#credential-connections). Confluence and
Jira declare the same Atlassian token profiles, so one connection serves both
on one site. Without a `cloud_id`, as above, the classic API token is the only
type they accept, so the connection needs no `token_profiles` list:

```toml
[credentials.connections.atlassian]
display_name = "Atlassian"

[credentials.per_user.confluence]
type = "connection"
connection = "atlassian"

[credentials.per_user.jira]
type = "connection"
connection = "atlassian"
```

Each principal stores their own account email and classic API token for the
connection, or an administrator provisions a service account's, and grants use
`credential_mode = "per_user"`. Without Jira, omit its entry. To keep the
products' tokens separate, give each product its own connection. The
[configuration reference](configuration.md#connection-token-profiles) describes
secret sources, token profiles, attachment limits and optional egress/TLS
settings.

With a `cloud_id`, Confluence accepts several token types, so a connection
without OAuth lists those it accepts in `token_profiles`; a connection may
accept several, and the person saving a token, or an administrator for a
service account, picks one. Each type takes its own route:

| Token type (profile) | Stored as | Route |
| --- | --- | --- |
| Classic API token (`atlassian-api-token`) | email and token, presented as Basic | Site: `https://<tenant_host>/wiki/rest/api/` and `.../wiki/api/v2/` |
| Scoped API token (`atlassian-scoped-api-token`) | email and token, presented as Basic | Gateway: `https://api.atlassian.com/ex/confluence/<cloud_id>/wiki/rest/api/` and `.../wiki/api/v2/` |
| Service account token (`atlassian-bearer-token`) | token, presented as Bearer | Gateway |

The gateway types require `providers.confluence.cloud_id`, and every accepted
type's route must be covered by `allowed_upstream_hosts`, both API bases
included, which validation checks (see
[route coverage](configuration.md#providersjira)). The Broker uses v2 for
[page reads](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-page/#api-pages-id-get)
and [attachment metadata](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-attachment/).
It uses v1 for CQL `content/search`, stored-token `user/current` checks, page
moves, attachment uploads and binary downloads.

For ordinary managed browser or `user_manage` credential management, enable the
owner's self-service flag and grant them a `per_user` action on a service that
uses this connection. Those management paths use current per-user policy
visibility and do not require separate `credentials:self:*` rights for
connection tokens. The account role
alone does not grant invocation access. Deliberately configured classless
management uses explicit scoped credential rights; see the
[administrator guide](administrator-guide.md) for that distinct setup and the
complete user handoff. OAuth connections use grant-based personal setup instead.

Create [space or content resources](confluence-content-access.md) and action grants through the configured policy
authority, then validate and reload configuration. Start with a granted view or
search action and verify its scope and audit record. The explicit content settings
above enable the write formats used in this document; inspect the running catalog
before using a mutation. Confluence page create/update require an enabled native page format.

### OAuth connections

People can connect their Atlassian account instead of storing a token. Give
each product's connection an `oauth` registration of the
[`atlassian` dialect](oauth.md#atlassian) for the site, beside the token types
service accounts use, or alone. Here service accounts keep classic API tokens
of regular accounts on the site and Atlassian service-account tokens on the
gateway side by side, so the allowlist covers the tenant, the gateway and the
media host. Without Jira, omit its entries:

```toml
[providers.confluence]
tenant_host = "example.atlassian.net"
cloud_id = "00000000-0000-0000-0000-000000000000"
allowed_upstream_hosts = [
  "https://example.atlassian.net/wiki/rest/api/**",
  "https://example.atlassian.net/wiki/api/v2/**",
  "https://example.atlassian.net/wiki/download/attachments/**",
  "https://api.atlassian.com/ex/confluence/00000000-0000-0000-0000-000000000000/wiki/**",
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
  `https://api.atlassian.com/ex/confluence/<cloud_id>/wiki/rest/api/` and its
  `wiki/api/v2/` sibling, so `cloud_id` is required and the allowlist must
  cover both bases; service accounts' tokens beside it take the route their
  type selects (see the [connection table](oauth.md#atlassian-registration)).
- **Access per request.** Before every request, including the page, blog,
  space and comment lookups before policy and at execution, list pages,
  read-backs and each authorized hop of an attachment download, Confluence
  revalidates the invocation's lease and pins its access to the gateway
  route's cloud ID and the `api.atlassian.com` audience. Access for another
  site fails as `credential_invalid` before anything is sent, and a
  connection lost between two download hops fails with its own reason before
  the next hop.
- **401.** The lookups and the execution share one recovery: when Confluence
  answers the connection's access with 401, the Broker marks it rejected,
  renews it once and repeats the request, writes and uploads included,
  because the 401 applied nothing. A second 401 fails as `credential_invalid`,
  asking the person to reconnect Atlassian. A connection that cannot be
  refreshed fails with its own reason, such as `concurrency_limited` while
  another refresh runs.
- **Directory exception.** A 401 from the optional `users-bulk` request alone
  gives `insufficient_permissions` for mention resolution. The Broker never
  rejects or renews access on this response and never replays this request.
  The mandatory location check still runs with normal 401 recovery.
- **Writes.** A connection failure before a write keeps its own reason and
  carries no receipt; in an attachment batch, before any upload applied, the
  batch fails with it. One that stops a read-back after Confluence accepted
  the write, including a draft attachment's verification, reports
  `mutation_verification_failed` with an `applied_unverified` receipt.
- **Personal spaces.** `~key` spaces read, search and write through the
  gateway like team spaces.
- **Verification.** Credential verification (`user/current`) applies to
  stored and service tokens, each probed on the route its type selects; OAuth
  connections are checked by connecting them.

Use the following OAuth scopes for each action. **Content reads** means
`read:page:confluence` and `read:space:confluence` for the page or blog post and
its space. The Broker checks location even for attachment and comment actions.

| Actions | Scopes |
| --- | --- |
| `account.view` | `read:me` at connection time |
| `space.list` | `read:space:confluence` |
| `search`, `blog.search` | `search:confluence` plus content reads when the Broker checks individual results against content grants, exclusions or token restrictions |
| `page.view`, `blog.view`, `page.draft.view`, `blog.draft.view` | Content reads |
| [Reads with `mentions.resolve`](#granting-mention-resolution) | The read’s own scopes plus `read:user:confluence` for directory lookup |
| `verify`, `blog.verify`, `page.draft.verify`, `blog.draft.verify` | Content reads plus `read:attachment:confluence` when checking `expectAttachmentId` |
| `page.create`, `page.draft.create` | `read:space:confluence`, `write:page:confluence` and the parent's read scope (`read:page:confluence` for a page or the default homepage, `read:folder:confluence` for a folder) |
| `blog.create`, `blog.draft.create` | `read:space:confluence`, `write:page:confluence` |
| `page.update`, `blog.update`, `page.draft.stage`, `blog.draft.stage`, `page.draft.update`, `blog.draft.update` | Content reads and `write:page:confluence` |
| `page.move` | Content reads, `write:confluence-content`, `read:content.metadata:confluence`, `read:hierarchical-content:confluence` |
| `page.draft.publish`, `blog.draft.publish` | Content reads and `write:page:confluence` plus `read:attachment:confluence` for new drafts |
| `page.draft.discard`, `blog.draft.discard` | Content reads and `delete:page:confluence` |
| `attachment.list`, `blog.attachment.list`, `page.draft.attachment.list`, `blog.draft.attachment.list` | Content reads and `read:attachment:confluence` |
| `attachment.add`, `blog.attachment.add` | Content reads and `write:confluence-file` |
| `page.draft.attachment.add`, `blog.draft.attachment.add` | Content reads, `write:confluence-file`, `read:attachment:confluence` |
| `attachment.download`, `blog.attachment.download`, `page.draft.attachment.download`, `blog.draft.attachment.download` | Content reads, `read:attachment:confluence`, `readonly:content.attachment:confluence` |
| `*_comment.list`, `*_comment.view`, `*_comment.reply.list` on pages and blogs | Content reads and `read:comment:confluence` |
| `page.footer_comment.add`, `blog.footer_comment.add` | Content reads and `write:comment:confluence` |
| `*_comment.reply.add`, `*_comment.update` on pages and blogs | Content reads, `read:comment:confluence`, `write:comment:confluence` |
| `*_comment.delete` on pages and blogs | Content reads, `read:comment:confluence`, `delete:comment:confluence` |

When [location checks](confluence-content-access.md) require full ancestry,
include the read scope for each kind of ancestor the Broker must visit.
Alongside pages, these can be [folders](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-folder/)
(`read:folder:confluence`), [databases](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-database/)
(`read:database:confluence`), [whiteboards](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-whiteboard/)
(`read:whiteboard:confluence`) and [Smart Links](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-smart-link/)
(`read:embed:confluence`). Enable the needed scopes in the Atlassian app and
the Broker profile. Reconnect users after changing the profile.

The OAuth registration already requests `read:me` and `offline_access`.
It needs no additional `read:confluence-user` scope for `account.view`. See
[Atlassian scopes](oauth.md#atlassian-scopes).

### Personal spaces

A personal space uses the same `confluence_space` resource type as a team space.
Use its actual Confluence key, including the leading `~`: for example,
`https://example.atlassian.net/wiki/spaces/~alice/overview` identifies `~alice`.
Keep the key's case and spelling; do not construct it from the Broker username
or the upstream account's email address.

This example grants Alice page reads and search in that one personal space. It
assumes Alice's Broker principal, the `default` execution context, and the
Confluence credential connection described above are configured:

```bash
agent-access admin policy resources create \
  --id confluence-alice-personal --resource-type confluence_space \
  --selector-kind exact --selector-value '~alice' \
  --execution-context default --display-name "Alice's personal Confluence space"

agent-access admin policy grants create \
  --grant-id confluence-alice-personal-read --subject user:alice@example.com \
  --service confluence --action page.view --action search \
  --execution-context default --resource-id confluence-alice-personal \
  --credential-mode per_user --description "Alice's personal space reads"
```

The resource and grant can also be created in the portal's catalog and policy
editors. Its display name is descriptive: the explicit grant determines who can
access `~alice`. `per_user` selects the caller's upstream credential; it does not
resolve a user's home or restrict access to spaces they own. A service-mode
grant can address the same resource with a shared credential. In both cases,
Confluence's permissions still apply. An `all` space selector includes personal
spaces permitted by the selected upstream credential, subject to the grant's
exclusions and token restrictions.

This coverage applies to existing `all` resources in grants, groups, and token
restrictions too. Review them before upgrading, especially service-mode grants
using shared credentials. Select exact team-space resources when access must
remain limited to team spaces. Exact personal-space exclusions cover only the
listed keys; newly created personal spaces remain within `all` coverage.

Exclusions also compare the exact key, including case: excluding `~Alice` has
no effect on a space reported as `~alice`. Copy the key from a Broker content
result's `space` field and preserve it in the excluded resource. Confirm an
exclusion using a page ID, for example
`agent-access confluence page view 123456`, as well as search; the ID lookup
checks the space reported by Confluence.

For example, search the granted space with
`agent-access confluence page search --space '~alice' --text 'notes'`.
Use a page ID or a supported page URL to read a page; the space overview URL
above identifies the resource key but is not a page locator.

## Access surfaces and examples

Confluence actions are available through the typed CLI wrappers, generic
`agent-access invoke`, JSON `agent-access send` request files, and direct HTTP
`POST /v1/invoke/confluence/{action}`. Use `agent-access spec catalog` against
the target broker to see the caller-visible hot catalog before relying on an
action or input schema.

Typed CLI examples:

```bash
agent-access --url http://127.0.0.1:8787 confluence page view 123456789
agent-access --url http://127.0.0.1:8787 confluence page view 123456789 --output-content-format markdown
agent-access --url http://127.0.0.1:8787 confluence page view 123456789 --output-content-format adf
agent-access --url http://127.0.0.1:8787 confluence page view 123456789 --include-page-properties
agent-access --url http://127.0.0.1:8787 confluence page view --page-url 'https://example.atlassian.net/wiki/pages/viewpage.action?pageId=123456789'
agent-access --url http://127.0.0.1:8787 confluence page create --space ENG --title 'Deploy Runbook' --content-file page.md --content-format markdown
agent-access --url http://127.0.0.1:8787 confluence page create --space ENG --title 'Child Runbook' --parent-kind page --parent-id 123456789 --content-file child.storage.html --content-format storage
agent-access --url http://127.0.0.1:8787 confluence page update 123456789 --base-version 7 --content-file page.adf.json --content-format atlas_doc_format
agent-access --url http://127.0.0.1:8787 confluence page move 234567890 --position append --target 123456789
agent-access --url http://127.0.0.1:8787 confluence page move 234567890 --position before --target 345678901
agent-access --url http://127.0.0.1:8787 confluence page draft create --space ENG --title 'Draft Runbook' --content-file draft.md --content-format markdown
agent-access --url http://127.0.0.1:8787 confluence page footer-comment add 123456789 --content 'Deployment complete.' --content-format plain_text
agent-access --url http://127.0.0.1:8787 confluence page attach 123456789 ./diagram.png --content-type image/png
agent-access --url http://127.0.0.1:8787 confluence page attachment download 123456789 --attachment-id att123 --output ./diagram.png
agent-access --url http://127.0.0.1:8787 confluence blog create --space ENG --title 'Release Notes' --content-file release.md --content-format markdown
```

Generic invoke uses canonical action names and compact JSON inputs:

```bash
agent-access invoke confluence.page.view --input-json '{"pageId":"123456789"}'
agent-access invoke confluence.page.view --input-json '{"pageId":"123456789"}' --output-content-format markdown
agent-access invoke confluence.page.view --input-json '{"pageId":"123456789","includePageProperties":true}'
agent-access invoke confluence.page.view --input-json '{"url":"https://example.atlassian.net/wiki/pages/viewpage.action?pageId=123456789"}'
agent-access invoke confluence.search --input-json '{"query":{"type":"text","value":"runbook"},"spaces":["ENG"],"maxResults":10}'
agent-access invoke confluence.page.update --input-file confluence-page-update.json
agent-access invoke confluence.page.move --input-json '{"pageId":"234567890","position":"before","targetPageId":"345678901"}'
```

Example `confluence-page-update.json`:

```json
{
  "pageId": "123456789",
  "baseVersion": 7,
  "contentFormat": "markdown",
  "content": "## Updated content\n\nDeployment completed."
}
```

JSON `send` request files use the same service/action/input vocabulary:

```json
{
  "version": "agent-access.send.v2",
  "kind": "invoke",
  "service": "confluence",
  "action": "page.update",
  "inputs": {
    "pageId": "123456789",
    "baseVersion": 7,
    "contentFormat": "markdown",
    "content": "## Updated content\n\nDeployment completed."
  }
}
```

Direct HTTP uses the same action path and wraps inputs under `inputs`. The
example assumes `$AAB_CURL_AUTH` points to a curl config containing the broker
`Authorization` header.

```bash
curl -fsS \
  --config "$AAB_CURL_AUTH" \
  -H "X-Agent-Access-Request-Id: conf-page-view-1" \
  -H "Content-Type: application/json" \
  -d '{"inputs":{"pageId":"123456789"}}' \
  "$BROKER_URL/v1/invoke/confluence/page.view"
```

To select Markdown for returned bodies, add top-level
`"outputContentFormat":"markdown"` beside `inputs`. Supported exact choices
are advertised by each action. To prefer a format with the action's native
fallback when unsupported, use `"preferredOutputContentFormat":"markdown"`.
An exact selector takes precedence. These are response protocol controls,
separate from Confluence provider inputs. Responses remain JSON.

For multipart uploads, use `agent-access send` to construct upload metadata.
For raw attachment downloads, use `agent-access invoke --output`, a typed download
command, or a `send` output sink.
Direct HTTP multipart and raw-download negotiation are specified in
[http-api.md](http-api.md).

Broker-side malformed-body and unsupported-format failures remain actionable
on lookup-backed actions instead of being normalized to `scope_unresolved`.
After policy authorizes a Confluence mutation, a 400 or 422 may return a
bounded, sanitized `input_invalid` message only from a recognized structured
validation entry with an allowlisted validation code. Free-form top-level
messages and raw upstream bodies are not returned. Lookup, readback,
authentication, permission, existence, scope, conflict, throttling, and
server-error bodies remain hidden; the existing optimistic-concurrency
`version_conflict` behavior is unchanged. A Confluence HTTP 429 returns
`upstream_rate_limited` with the bounded `Retry-After` wait when Confluence
sends one; see [http-api.md](http-api.md#reason-code-table). When throttling
of an upload stops a page, blog, or draft attachment batch before any file was
created, the error uses `upstream_rate_limited`. If earlier files were created,
waiting and repeating the batch would upload them again, so the error is
`mutation_verification_failed`: the partial result keeps `status: "partial"`,
`attachments`, and `failures`, and adds `mutationStatus: "applied_unverified"`,
`retrySafe: false`, `verificationStage: "attachment_upload"`, and
`safeLocators` with the page or blog and created attachment IDs, with no retry
wait. Upload only the failed and skipped files, later.

Throttling after a mutation was applied is never `upstream_rate_limited`. When
the readback or verification that follows a page create, page move, page draft
create, draft publish, draft discard, comment update or reply, or a draft
attachment upload is throttled, the error is `mutation_verification_failed`
with `mutationStatus: "applied_unverified"`, `retrySafe: false`,
`verificationStage` (such as `post_create_readback`,
`post_move_hierarchy_readback`, `post_move_order_readback`,
`post_publish_attachment_readback`, `post_discard_readback`,
`post_update_readback`, or `post_upload_readback`), and `safeLocators` with the
page, blog, comment, or attachment IDs, and no retry wait. A draft attachment
batch keeps its partial result: verified uploads stay in `attachments`, the
unverified upload is a `failures` entry with `status: "unverified"` and its
`attachmentId`, later files are `skipped`, and `safeLocators.attachmentIds`
lists every created attachment. Inspect those objects instead of repeating the
mutation. A person's [OAuth connection](#oauth-connections) failing during such
a readback or verification, or Confluence rejecting its access again, reports
`mutation_verification_failed` with the same receipt, and a draft attachment
batch then reports the uploaded attachments in `safeLocators.attachmentIds`.
Before the mutation, such a failure keeps its own reason without a receipt, and
an attachment batch whose first upload could not present the connection fails
with the connection's own reason.

A Confluence write action sends its mutation request after its reads. When the
Broker proves that request never reached Confluence, because no connection was
established (including a connect timeout) or the request could not be built,
the action keeps its ordinary failure and adds `mutationStatus: "not_applied"`,
`retrySafe: true` to its result: nothing was applied, and the action can be
repeated.

- Page, blog, draft and comment writes, which send a single mutation, fail with
  `upstream_connection_failed` (`Confluence request failed`) or
  `upstream_timeout` (`Confluence request timed out`).
- A page or blog attachment batch whose first upload was never sent keeps
  `upstream_failed` with `Confluence attachment upload failed` or
  `Confluence blog attachment upload failed`.
- A page or blog draft attachment batch whose first upload was never sent keeps
  `upstream_failed` with `Confluence page draft attachment upload partially
  failed` or `Confluence blog draft attachment upload partially failed`, and its
  result keeps `status: "partial"`, the empty `attachments` and `failures`
  alongside the receipt.

A read that was never sent carries no receipt.

Every other write failure after which Confluence may have applied the write
keeps its ordinary reason and message and reports what Confluence may have
done:

| What happened | Receipt |
| --- | --- |
| The mutation request may have been sent but got no response (a timeout, a stalled upload, a connection failure after sending, or an unclassified failure), or Confluence or a proxy answered with a redirect, which the Broker never follows, or a 5xx | `mutationStatus: "unknown"`, `retrySafe: false` |
| Confluence answered the mutation with a success status, but its response then failed, stalled, exceeded the byte cap, did not parse or did not match the request; or anything after the accepted write failed, such as a read-back, a draft handle or the result size | `mutationStatus: "applied_unverified"`, `retrySafe: false`, `verificationStage: "mutation_response"`, or the read-back stage (such as `post_create_readback`) when a read-back request failed |
| A page, blog or draft attachment batch failed after an upload may have created its attachment: an earlier upload succeeded, or the failing upload got no response, a redirect, a 5xx or an unreadable success response | `mutationStatus: "unknown"`, `retrySafe: false`, alongside the batch's result |

`safeLocators` name the target from the validated request and the reads before
the write, such as the `pageId`, `blogId`, `commentId`, `parentCommentId`,
`containerId`, or the `space` and typed `parent` of a create; a failed
read-back keeps the locators its throttled form reports. A throttled read-back
or batch keeps its `mutation_verification_failed`/`applied_unverified`
outcome. A 4xx rejection, a version conflict and throttling of the write itself
carry no receipt. Page create, page draft create and page move audit records
keep `sideEffectPossible: true` for every mutation failure. Inspect the content
before repeating a write with a `retrySafe: false` receipt.

## Personal account

Use `agent-access confluence account` or
`agent-access invoke confluence.account.view --input-json '{}'` to get the
Atlassian `accountId` behind the caller's selected Confluence credential.
The action accepts only an empty input object. Grant `account.view` with
`credential_mode = "per_user"` and no resources. It requires no lookup
credential and grants no permission to read or search content.

With a stored token, the Broker requests
[`GET /wiki/rest/api/user/current`](https://developer.atlassian.com/cloud/confluence/rest/v1/api-group-users/#api-wiki-rest-api-user-current-get)
on the token's route. The token must permit that read. The response may include
a `displayName` when Confluence provides a usable name. With OAuth, the Broker
revalidates the connection for this site and returns only the account ID
established at consent. The Broker marks both fields sensitive and excludes
their values from the action's audit metadata.

Use the ID from this Confluence connection when comparing authors. A separate
Jira connection can belong to another account. To find pages you contributed
to, a personal [CQL search](#search-and-cql) can use `currentUser()` directly.

## Live space listing

`space.list` and `agent-access confluence space list` enumerate current spaces
visible to the selected execution credential. The action is separately grantable,
read-only, and eligible for read-only trusted-identity paths. It needs no lookup
credential. It grants no page/blog access and does not change local resource
discovery or existing content searches.

```bash
agent-access confluence space list --max-results 50
agent-access confluence space list --max-results 50 --page-token '<token>'
```

Inputs are only `maxResults` (default 50, bounded by `listing.max_results`, at
most 100) and optional opaque `pageToken`. The typed flags are `--max-results`
and `--page-token`; each invocation returns one page. Unknown fields and locator
alternatives are rejected before upstream access.

The provider calls v2 `/spaces` with `limit`, `status=current`, and an optional
cursor, in default ascending-ID order. All current types are eligible, including
`global`, `collaboration`, `knowledge_base`, `personal`, `system`, `onboarding`,
and `xflow_sample_space`. Canonical keys, including personal `~` keys, are checked
against this action's effective grants before any metadata is projected.
Aliases never authorize a space. Results contain only `id`, `key`, `name`,
`type`, `status`, and a validated tenant browser `webUrl`; names over 4096 UTF-8
bytes are shortened with `previewTruncated: true`. No owner, description HTML,
homepage, permission list, upstream total, or raw cursor is returned.

The result has `items`, `count`, `maxResults`, `scanStatus`, and, when resumable,
`nextPageToken`. Continue `more` or `scan_budget` pages even when empty; neither
promises another authorized item. `exhausted` ends the observed stream, without
an inventory or snapshot guarantee. Concurrent changes can cause omissions or
duplicates across calls. Exact-only grants on a large tenant may require many
empty pages before a matching space is reached.

`providers.confluence.listing` defaults to 50 results, 4 candidate pages,
8 HTTP attempts, and 16 MiB consumed bodies per invocation. Page, request, and
byte budgets must be positive; result size must also fit the provider byte cap.
There are no automatic HTTP retries. Each invocation reserves its one unused
OAuth replay before a page: the first page needs two attempts with OAuth, and
later pages stop at a resumable boundary when that reservation cannot fit.
Every attempt and consumed response/error body counts. Oversized bodies or
results fail explicitly; start a fresh listing with a smaller page size.

Body and Link-header next cursors must agree. The provider validates their
origin, collection path, query fields, and progress, then reconstructs the next
request. It never follows upstream URLs. Repeated cursors and two-position
cycles across resumes are rejected. Confidential tokens preserve a 15-minute
absolute lifetime, use the stable Broker signing key when configured, and bind
the caller, context, credential method, route, limits, page size, and effective
scope. Changes reject an old token before HTTP; refreshing the same OAuth
connection does not invalidate it. Without a stable key, reload/restart invalidates
tokens. Their size is bounded by the provider response limit; cursors are never
silently truncated. `space.list` requires `read:space:confluence`; existing
connections are not broadened automatically.

## Actions and lookup requirements

The table covers account, space, page, blog, draft and attachment actions.
Comment actions follow below.

| Action | Required scope type | Pre-authorization metadata lookup |
| --- | --- | --- |
| `account.view` | none | no |
| `space.list` | `space` | no |
| `page.view` | `page_location` | yes |
| `search` | `page_location` | no |
| `page.create` | `page_destination` | lookup-backed; parent lookup when supplied |
| `page.update` | `page_location` | yes |
| `page.move` | `page_move` | lookup-backed; moved page, target, and effective parent |
| `attachment.add` | `page_location` | yes |
| `attachment.download` | `page_location` | yes |
| `attachment.list` | `page_location` | yes |
| `verify` | `page_location` | yes |
| `blog.view` | `blog_location` | yes |
| `blog.search` | `blog_location` | no |
| `blog.create` | `space` | space-key-to-space-ID lookup |
| `blog.update` | `blog_location` | yes |
| `blog.attachment.add` | `blog_location` | yes |
| `blog.attachment.download` | `blog_location` | yes |
| `blog.attachment.list` | `blog_location` | yes |
| `blog.verify` | `blog_location` | yes |
| `page.draft.create` | `page_destination` | lookup-backed; space ID and optional parent |
| `page.draft.stage` | `page_location` | yes |
| `page.draft.view` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.update` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.publish` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.discard` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.verify` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.attachment.add` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.attachment.list` | `page_location` | local signed handle, then current space/parent evidence |
| `page.draft.attachment.download` | `page_location` | local signed handle, then current space/parent evidence |
| `blog.draft.create` | `space` | space-key-to-space-ID lookup |
| `blog.draft.stage` | `blog_location` | yes |
| `blog.draft.view` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.update` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.publish` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.discard` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.verify` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.attachment.add` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.attachment.list` | `blog_location` | local signed handle, then current space/parent evidence |
| `blog.draft.attachment.download` | `blog_location` | local signed handle, then current space/parent evidence |

`space.list`, `search`, and `blog.search` authorize their collection before
retrieving candidates. Other scoped actions resolve the location obligations declared
by their scope. Page creation resolves its requested space and page/folder
parent, including the default homepage. Blog creation resolves the space key to
its v2 space ID. Point operations resolve the actual content or comment owner;
attachment membership is checked after owner authorization. Moves resolve the
complete current/proposed region and destination obligations.

All 16 handle-consuming draft actions first validate the handle locally, before
credentials or upstream lookup. They then confirm its space, and for full page
proofs walk the signed parent, without requiring shared lookup to read a private
draft. Execution confirms the actual draft and its placement with the admitted
credential. Version comparisons and mutations occur only after policy and final
location confirmation. See [content action rules](confluence-content-access.md#actions-and-compound-operations).

If content attribution is enabled for Confluence drafts, it applies to draft
body creation/edit actions (`page.draft.create`, `page.draft.stage`,
`page.draft.update`, `blog.draft.create`, `blog.draft.stage`, and
`blog.draft.update`). Publish actions do not add attribution; they publish the
already attributed draft body.

Static config validation requires `credentials.lookup.confluence` whenever any
lookup-backed Confluence grant uses `credential_mode = "service"`. At runtime,
the broker uses that shared lookup credential when a service-mode Confluence
grant can be viable for the caller/action. If all viable Confluence
lookup-backed grants are `per_user`, the broker uses the caller's per-user
Confluence credential for both pre-authorization metadata lookup and any
provider-side execution-time confirmation.

Confluence draft grants require `[broker_tokens].hash_key_ref` to resolve to a
valid 32-byte base64url signing key. A `draftHandle` (prefix
`aab_confluence_draft_v5_`) is a durable broker continuation with no expiry,
signed only with that key scoped to the `confluence` service, so it survives
reloads and restarts and no other backend's tokens verify as Confluence handles.
Without the key, minting or presenting a handle fails explicitly with
`upstream_protocol_failed` ("Confluence draft actions require
broker_tokens.hash_key_ref").

A handle carries the draft's space key, space ID, origin (`new` or `staged`),
staged base version, and typed page/folder parent placement for page drafts. It is bound to the
`confluence` service, the execution context it was issued in, the tenant host,
and the content type and ID the action names; any draft action of that content
accepts it. Its owner travels inside it as a keyed commitment: a handle minted
in per-user mode belongs to that principal in per-user mode, while a service-mode
handle intentionally belongs to no principal, so a service-mode draft can be
handed off to any principal admitted in service mode within policy. It also
carries a keyed commitment to the
[credential binding](#continuation-credential-binding) it was minted with.
Before policy, scope resolution verifies the handle, accepts it only when the
caller could own it, and resolves current location evidence; after admission the handle is
opened again and must match the admitted credential mode, principal and
credential binding. Any other context, tenant, content, owner, credential
binding, key, or handle version is rejected with `invalid_draft_handle`.
Handles from earlier versions are not accepted; create or stage the draft
again. Page draft view, update, publish, verify, discard, and
attachment operations re-read the draft and reject placement drift from the
bound parent.

Each credential's token type selects its bases. Classic API tokens, and
`basic_api_token` credentials without a profile, use the tenant bases
(`https://<tenant_host>/wiki/rest/api/` and, for blog metadata/writes/listing
and other v2 calls, `https://<tenant_host>/wiki/api/v2/`). Scoped API tokens
(Basic), bearer tokens and OAuth use the Atlassian gateway
(`https://api.atlassian.com/ex/confluence/<cloud_id>/wiki/...`), which
requires `providers.confluence.cloud_id`. A credential whose token profile
Confluence does not declare, or whose kind differs from its profile's, and a
gateway credential without a `cloud_id` are refused before anything is sent,
as `credential_not_provisioned`.
Validation checks that the allowlist covers both bases of each configured
credential's route.

## Browser URLs

Page and blog search, view, create, update, and draft content results include
mandatory `webUrl` and `spaceUrl` fields plus lightweight lifecycle metadata
when upstream provides it: `createdAt`, `updatedAt`, `createdBy`, and
`updatedBy`. User summaries expose only `accountId` and `displayName`. The
broker normalizes URLs as absolute HTTPS
browser URLs on `providers.confluence.tenant_host`; it never returns REST API,
download, media, edit, attachment, cross-host, non-HTTPS, fragment-bearing, or
userinfo/explicit-port URLs. Query-bearing URLs are refused except for the
exact `viewpage.action?pageId=...` browser page family. When a safe upstream
`_links.webui` proves the expected content ID and names the result's space, the
broker returns that browser URL. Relative upstream web links are interpreted
under the tenant `/wiki` base, so both `/wiki/spaces/...` and `/spaces/...`
normalize to tenant browser URLs. Draft results always use the constructed
content URL.

The fields are never null and a link never fails the operation. When the
upstream content link is missing, does not prove the content ID, or fails any of
these checks, the broker returns the constructed
`https://<tenant_host>/wiki/pages/viewpage.action?pageId=<id>`. Space URLs fall
back to `https://<tenant_host>/wiki/spaces/<key>` in the same cases. One bad link
therefore replaces only that result's field: the rest of a search page, and the
other field, are unaffected. Each replaced link that failed a check is recorded
in the operation's audit under `browserUrlFallbacks`: the total `count` and up to
10 `entries`, each with the `field` (`webUrl` or `spaceUrl`), the `rule` it
failed (`unparseable`, `authority_mismatch`, `fragment`, `forbidden_path`,
`query_not_allowed`, `unrecognized_shape`, `space_mismatch`,
`content_id_mismatch`, or `invalid_blog_date`), and a masked `linkShape`. The
shape keeps structural segments such as `spaces` and `pages`, shows digit runs
as `{n}`, every other segment (space names, title slugs) as `{s}`, and the
origin as `https://{site}` or `{origin}`; it omits query and fragment contents.
A missing link or one that proves no content ID is replaced without an entry.
`browserUrlFallbacks` is absent when nothing failed.

### Space URL aliases

Confluence Cloud lets an administrator change a space's URL. The API keeps the
space key, for example `ROCKET`, while browser links use the URL alias, for
example `/spaces/VECTOR/pages/...`. A browser link's space segment is accepted
when it equals the result's space key or that space's alias. The alias is the
v2 space object's `currentActiveAlias` where the broker already reads that
object (page create, blog, blog draft, and page draft results), and otherwise
the `/spaces/<alias>` or `/spaces/<alias>/overview` path of the space object's
own `_links.webui` on the configured site. A write result whose upstream
response names no space link takes the space object the broker resolved before
the write. An alias must be one ASCII letter or
digit followed by letters, digits, `_`, or `-`, up to 255 characters, and
matches exactly, including case. Resolving an alias needs no extra upstream
request. Results, scopes, grants, exclusions, and audit records always carry the
space key; the alias appears only inside returned browser URLs.

`blog.view` and `blog.attachment.list` accept either `blogId` or `url`. The URL
locator accepts `https://<tenant_host>/wiki/pages/viewpage.action?pageId=<numeric-id>`
and modern blog browser paths of the form
`https://<tenant_host>/wiki/spaces/{space}/blog/.../{numeric-id}/...`, with no
userinfo, explicit port, extra query parameters, or fragment. A modern blog
URL's space segment must be the looked-up blog's space key or URL alias,
otherwise the locator is `locator_invalid`. For modern blog
paths, the numeric content ID must be the first path segment after the optional
`YYYY/MM/DD` date prefix; later title-slug segments may be numeric text but are
not treated as content IDs. Date/title-only blog URLs are rejected because they
do not carry a stable numeric content ID.

## Keys, locators, and page-to-space confirmation

- **Page ID** matches `^[1-9][0-9]*$`.
- **Space key** is 1–255 ASCII characters for ordinary spaces, or 2–255 for
  personal spaces. Ordinary-space keys match
  `^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$`, including mixed-case, digit-leading, and
  single-character keys; personal-space keys match
  `^~[A-Za-z0-9][A-Za-z0-9._@:+-]{0,253}$`. Keys retain their exact spelling and
  case in listings, resources, grants, exclusions, lookups, and CQL. A bare `~`,
  whitespace, slashes, and percent-encoded spellings are invalid.
- **Space URL alias** matches `^[A-Za-z0-9][A-Za-z0-9_-]{0,254}$`. It is accepted
  only as the space segment of a browser link or URL locator, never as a `space`
  input or a resource.
- **Attachment ID** matches `^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`.

A page may be supplied as a page ID or as a URL. The URL locator
(`page_locator_from_url`) requires `https`, a host equal to `tenant_host`, no
userinfo, no explicit port, and no fragment, and accepts two shapes:

- `/wiki/spaces/{space}/pages/{pageId}/...` — must carry no query parameters. The
  space segment may be a space key or a [URL alias](#space-url-aliases); a
  segment that is neither shape is `input_invalid`.
- `/wiki/pages/viewpage.action?pageId={id}` — a single `pageId` query parameter and
  no space segment.

Any other shape is `locator_invalid`. Every URL locator carries a page or blog
ID. The URL's space segment never becomes a scope. The Broker confirms a
current page's location by lookup before authorization. It checks the returned
page ID and status and matches `spaceId` to the resolved space. A URL segment
that matches neither the exact space key nor its URL alias results in
`scope_unresolved`. Use `space` for page creation. Omit it on `page.view`.

The v2 page response supplies account IDs for the creator and last editor
when available. In `page.view`, `createdBy.displayName` and
`updatedBy.displayName` are null when only IDs are supplied. The Broker makes
no extra user lookup to populate those names.

## `search` and CQL

The `search` input mirrors Jira's: a `query` of `{ type: "cql" | "text", value }`,
an optional `spaces` array (min 1), `maxResults`, and a `nextPageToken`
continuation (see [Search pagination](#search-pagination)). Raw CQL is
parsed into a broker-owned AST and re-emitted canonically. Omit `spaces` to search
all effective broker-authorized content after grant, token, and execution-context
restrictions; supply it only to narrow that boundary. Empty or whitespace-only
CQL searches that boundary, and `ORDER BY lastModified DESC` works without a
caller filter. The broker always adds complete authority constraints and
`type = page` (`type = blogpost` for `blog.search`). Empty `text`
queries remain invalid.

Space selections are literal keys: `spaces: ["*"]`, `space = "*"`, and wildcard
space-key patterns are invalid. Omit `spaces` for a search across effective
access. Wildcards in quoted text operands follow upstream text-search rules
within the same authorized boundary; they never grant access to other spaces.

Request action details through your client's available discovery tools with
canonical service `confluence` and action `search` or `blog.search`. Use the tool
name exposed by your client. The returned `documentation.cql` block contains the
accepted fields, aliases,
field-specific operators, sorting, limits, examples, and scope behavior.
The detailed catalog, OpenAPI and send schema also expose this documentation;
MCP `tools/list` keeps the short description and a discovery hint.
Malformed or unsupported CQL returns `input_invalid`, with supported choices
where applicable and no operand values in diagnostics. Actual authorization
and returned-content containment errors retain their existing reason codes.

Caps:

| Limit | Value |
| --- | --- |
| Raw CQL | 4096 bytes |
| Tokens | 512 |
| Parse depth | 32 |
| `IN`-list values | 100 |
| String literal | 512 bytes |
| `ORDER BY` terms | 5 |
| Text query | 512 bytes |

With an [authenticated CLI identity](cli.md#config-env-and-default-precedence),
the typed CLI lowers to the same JSON contract:

```bash
agent-access --url http://127.0.0.1:8787 \
  confluence page search --space ENG --cql 'title ~ "runbook"'
```

is equivalent to invoking `confluence.search` with:

```json
{
  "query": { "type": "cql", "value": "title ~ \"runbook\"" },
  "spaces": ["ENG"]
}
```

Exactly one of `--cql` or `--text` is accepted. A `text` query becomes
`title ~ "<value>"`, not a full-text `text ~ ...` CQL clause.

Accepted CQL fields: `space`, `type`, `id`/`content.id`, `title`, `text`,
`label`/`labels`, `creator`, `contributor`, `mention`, `ancestor`, `parent`,
`created`, and `lastModified`. Supported operators are field-specific:

- `space` accepts `=`, `!=`, `IN`, and `NOT IN`. Quote personal-space keys, for example
  `space = "~alice"` or `space IN (ENG, "~alice")`.
- `type` accepts only the action's fixed content type: `= page` for `search`
  and `= blogpost` for `blog.search`.
- `id` and its `content.id` alias accept `=`, `!=`, `IN`, and `NOT IN` with
  numeric content IDs for both page and blog searches.
- `ancestor` and `parent` accept `=` and `IN` with page IDs in page search.
- `title` and `text` accept `~` and `!~` with a quoted string for both page and
  blog search.
- `label`/`labels` accept `=`, `!=`, `IN`, and `NOT IN`.
- `creator` and `contributor` accept `=`, `!=`, `IN`, and `NOT IN`.
- `mention` accepts `=` and `IN`.
- `created` and `lastModified` accept `=`, `!=`, `<`, `<=`, `>`, and `>=`.

`~` and `!~` use Confluence's indexed text-search semantics, including word,
phrase, and wildcard matching. `text` searches across title, body, and labels.
Negation remains within the same authorized space and content-type boundary;
it does not fetch bodies to calculate a local complement. Missing and empty
values follow Confluence's matching behavior. The broker does not add an
implicit empty-value branch, and quoted empty text remains subject to upstream
validation.

With `per_user` search credentials, use `currentUser()` on `creator` or
`contributor` with `=` or `!=`, or on `mention` with `=`. The function takes
no arguments. Confluence resolves it under the search credential, so the
search needs no `account.view` grant. A search using a shared credential
rejects the function with `input_invalid` before sending the query.
Lists accept only literals. Quoted `"currentUser()"` is a string literal.
Other functions, `IS EMPTY` and `IS NOT EMPTY` are unsupported.

To find recently updated pages you contributed to, run

```bash
agent-access confluence page search --cql 'contributor = currentUser() ORDER BY lastModified DESC'
```

The [contributor filter](https://developer.atlassian.com/cloud/confluence/cql-fields/#contributor)
includes pages you created or edited at any time. The sort uses each page's
latest update by anyone. To find the most recent page where you are still
the latest editor, compare `updatedBy.accountId` with the ID from
[`account.view`](#personal-account) in order, following `nextPageToken` as
needed. A missing editor ID leaves that page's authorship uncertain. Search
results cannot establish the date of your own earlier edit when someone else
has since updated the page.

Date values must be valid dates in `YYYY-MM-DD` or `YYYY/MM/DD` form,
optionally with `HH:MM`. They canonicalize to quoted dash-separated values.
Literal user-field operands for
`creator`, `contributor`, and `mention` canonicalize to quoted strings whether
they were entered as bare identifiers or quoted strings, which matches
Atlassian's account-id examples. `ORDER BY` supports only `created`,
`lastModified`, and `title`; omitted directions canonicalize to `ASC`.

The broker accepts `parent IN (...)` because Atlassian publishes `IN` for the
Confluence Cloud `parent` field. It does not rewrite that syntax. Live
Confluence Cloud `/wiki/rest/api/content/search` has been observed returning an
upstream error for `parent IN (...)`; the conformance smoke records that as an
expected upstream incompatibility when present.

Scope composition emits the fixed positive content-type predicate first, then
the effective grant union and independent token boundary, then requested
spaces and the grouped caller filter. Each grant keeps its own exclusions.
Content roots use ID/ancestor predicates without an authored space pin; explicit
space resources and requested-space filters remain independent constraints.
`ORDER BY` follows the complete expression. Caller predicates never grant authority or remove a policy
exclusion. The separate trusted compiler can emit grouped negation without
extending the caller CQL grammar.

Search GETs `content/search` with bounded `cql`, `limit`,
`expand=space,version,history`, and optional `cursor`. `maxResults` defaults to
`providers.confluence.search.max_results` (50), rejects zero and is clamped to
that setting. Explicit `spaces` can narrow content-only authority; any provably
empty requested space denies the request. A conditional intersection can return
an exhausted empty result. Caller aliases do not change the canonical space key
used for authorization.

Broker can omit a grant boundary from execution when another contributing
grant proves complete coverage of it. When the resulting grant boundaries and
the full token boundary contain only space selectors, Broker validates indexed
rows without per-candidate metadata requests. That path retains index-lag
behavior. Any remaining content selector requires fresh bounded
content/space proof initially and before release; hierarchy-dependent authority
also proves current ancestry. Stale indexed space, a valid boundary mismatch or
changed final placement filters the row. A failed proof, including an unreadable
candidate or ancestor, fails the whole response with the existing scope/upstream
reason and releases no partial rows or token. Sequential metadata work shares
request/byte/deadline limits; a content-constrained page can be shorter than
`maxResults`. A scan stopped before starting a later candidate may return checked
rows and `scanStatus` with continuation. Counts include released rows only; an
empty page with continuation does not imply exhaustion. See [search containment](confluence-content-access.md#search-and-discovery).

Examples with a finite space scope of `ENG`:

| Input | Composed CQL sent upstream |
| --- | --- |
| `--text runbook` | `type = page AND ((((space = "ENG")))) AND (title ~ "runbook")` |
| `--cql 'title ~ "runbook"'` | `type = page AND ((((space = "ENG")))) AND (title ~ "runbook")` |
| `--cql 'title !~ "obsolete" AND text !~ "deprecated"'` | `type = page AND ((((space = "ENG")))) AND (title !~ "obsolete" AND text !~ "deprecated")` |
| `--cql 'space NOT IN (ARCHIVE, SANDBOX) AND id != 12345'` | `type = page AND ((((space = "ENG")))) AND (space NOT IN (ARCHIVE, SANDBOX) AND id != 12345)` |
| `--cql 'labels IN (ops, "llm") ORDER BY lastModified DESC'` | `type = page AND ((((space = "ENG")))) AND (label IN (ops, llm)) ORDER BY lastModified DESC` |

The nested grouping keeps policy unions, exclusions and token intersections
separate from caller filters. Page/folder grants add their ID/ancestor constraints.

Examples rejected by page search include `type = blogpost`, `space = "*"`,
`space !~ "ENG"`, `label !~ "obsolete"`, `creator IN (currentUser())`, `content.property.foo = bar`,
`label IS EMPTY`, `created >= 2024-01-01T12:30:00Z`, and mixed `AND`/`OR`
without explicit parentheses.

Live upstream compatibility evidence for the broker-emitted Confluence CQL
subset is collected by the read-only Confluence CQL conformance smoke described
in `docs/testing.md`.

### Search pagination

A `search` or `blog.search` result's `nextPageToken` is an opaque broker-signed
continuation, not Confluence's own cursor. To fetch the next page, pass it back
unchanged as `nextPageToken` to the same action with the same search:

- the same `query` type and canonical CQL (equivalent spellings are the same
  query);
- the same `spaces`, compared as a set;
- the same effective `maxResults`; an omitted value equals the configured
  default, and values above `providers.confluence.search.max_results` equal the
  cap.

The continuation is also bound to the execution context, the principal and
whether it authenticated, the credential mode, the
[credential binding](#continuation-credential-binding), and the Confluence
configuration the cursor depends on: `tenant_host` and `cloud_id`. Any change
rejects the token with
`input_invalid`. Continuations expire 15 minutes after they are issued. They are
signed with a key generated for each broker runtime generation, so a
configuration reload or restart also invalidates them. Confluence may also
expire its own cursor.

A continuation carries no authority. Every page is admitted under current
policy. Its confidential envelope binds the current normalized authority digest
as well as composed query, so an authority change rejects it even when CQL would
remain equal. It retains the original expiry across pages and stores cursor and
offset rather than cached candidate bodies. Rejected or obsolete tokens require
restarting without a token; no cursor is sent under changed authority.

### Continuation credential binding

Search continuations, comment and attachment list tokens, and draft handles
are bound to the credential method that reaches Confluence and:

- for a stored or service token, its kind (`basic_api_token` or
  `bearer_token`). The token value is not bound, so replacing a stored token
  with another of the same type keeps them;
- for delegated (OAuth) access, the OAuth connection and its generation, never the current access token: a routine
  refresh keeps them, while disconnecting and reconnecting or connecting
  another Atlassian account invalidates them;
- for a route through the Atlassian gateway (a scoped API token, a bearer
  token or OAuth), the site's `cloud_id`, in its lowercase hyphenated form.
  A classic and a scoped API token, both Basic, therefore never use each
  other's continuations or handles, and a draft handle used with a classic API
  token on the tenant route survives a `cloud_id` change.

A switch between a token and OAuth, between token types, or to another OAuth
account or gateway site rejects a continuation with `input_invalid` and a draft
handle with `invalid_draft_handle`. When a replacement stored token changes
accounts, repeat `account.view` and restart searches, including those with
`currentUser()`. Draft handles and list tokens signed with the stable key
keep working across restarts while their binding is unchanged.

## Output content formats

Ordinary Confluence responses remain JSON, including typed CLI output. Each
returned rich body has one tagged value: `{ "format": "markdown", "value": "..." }`.
The surrounding identifiers, versions, URLs, status, counts and pagination
metadata retain their structured fields.

The invoke-envelope `outputContentFormat` selects an exact `markdown`, `text`,
`adf`, or `storage` representation from the action's supported choices. It is
separate from write `inputs.contentFormat` and source-read `inputs.bodyFormat`.
An unsupported exact selection returns `response_format_unsupported` before
provider scope lookup or execution. The selector cannot request additional
content or change permissions.

These 26 actions carry rich bodies when their configured sources are enabled:

| Result family | Actions | Tagged field |
| --- | --- | --- |
| Current views | `page.view`, `blog.view` | `result.body` |
| Draft views | `page.draft.view`, `blog.draft.view` | `result.body` |
| Comment collections | `{page,blog}.{footer_comment,inline_comment}.list` and `.reply.list` | Each `result.comments[].body` |
| Comment views | `{page,blog}.{footer_comment,inline_comment}.view` | `result.comment.body` |
| Footer-comment creation | `{page,blog}.footer_comment.add` | `result.comment.body` |
| Comment updates | `{page,blog}.{footer_comment,inline_comment}.update` | `result.comment.body` |
| Reply creation | `{page,blog}.{footer_comment,inline_comment}.reply.add` | `result.comment.body` |

Page views support Markdown and text plus their configured native sources:
`adf` for `page_formats = ["atlas_doc_format"]`, `storage` for `["storage"]`,
and both for a list containing both sources. With no page source configured,
page views return metadata without `body` or an output-format capability.
Blog and draft views support Markdown, text and storage. Blog storage reads
remain available with `blog_formats=[]`; that setting gates writes. Page draft
reads are independent of current-page source configuration.

Comments support Markdown, text and storage when `comment_formats` enables
storage. Empty comment source configuration preserves metadata reads without
`body`, and removes content-writing actions from discovery. Draft reads and
configured comment reads fail if the requested source is missing upstream;
optional page/blog bodies are omitted when no source is returned. A present
empty valid source produces a present tagged body.

### Preferences and discovery

Omitting an exact selector prefers Markdown. Set the service preference with
`[providers.confluence.content].preferred_output_format`. A request's
`preferredOutputContentFormat` or MCP connection preference takes precedence
over the service setting. CLI clients use the separate
`[defaults].preferred_output_content_format` key. If the first applicable
preference is unsupported, page views fall back to configured ADF first,
otherwise storage; other body actions fall back to storage. The Broker does
not try lower-priority preferences. Actions without body support ignore soft
preferences. Invalid format names and explicit null controls fail.

Discover `outputContentFormats`, `nativeOutputContentFormat`,
`defaultOutputContentFormat` and `bodyFields` from the caller-filtered action.
Body metadata marks page and comment read fields optional because a configuration
reload can disable those sources. That optionality does not weaken upstream
validation when a required source is configured.

### Validation and conversion

`page.view` requests one v2 `body-format` for the resolved output format.
Native `adf` selects `atlas_doc_format` and `storage` selects `storage`.
Markdown and text select `atlas_doc_format` when enabled, otherwise `storage`.
Metadata reads omit `body-format`. If Confluence omits the requested source,
the response contains metadata without `body`, even when both formats are
enabled. The Broker never requests another source or retries a failed conversion.

ADF output is a JSON object. The Broker bounds the serialized source before
parsing it. Storage output is a string containing the native XML. Use native
output for editing because conversion to Markdown or text can lose detail.

Storage conversion is deterministic and offline. A bounded fragment parser
preserves namespaced `ac:` and `ri:` elements and handles standard text,
headings, lists, tables, safe links, image alternative text, task/layout
containers, readable Confluence references, and code/noformat macros. Scripts,
styles, frames, objects, embeds, templates, forms, inputs, active HTML/widget/
include macros, arbitrary macro parameters and opaque internal identifiers are
suppressed. Current page reads recognize the specific parameters described in
[Page Properties and mentions](#page-properties-and-mentions).
Valid unknown containers keep safe textual descendants. Valid unknown leaves
use a fixed placeholder. Conversion makes no provider calls and follows no
links or pagination. The Broker can measure output locally before the final
location check. It releases content only after rechecking the admitted grants.

`providers.confluence.content.max_body_bytes` bounds each returned source
and each selected body. This includes blog storage even with `blog_formats=[]`
and each comment or reply, including items in a list. The ordinary body check
applies before any optional name lookup for every reader. Source parsing,
depth, work, aggregate bodies, final JSON and transport limits also apply.
A malformed source or body overflow produces the fixed sanitized
`upstream_protocol_failed`/502 response. A read whose Markdown conversion
exceeds its limit may be invoked manually with exact `adf` or `storage` when
supported; native selection still validates and bounds the source. No automatic
retry or partial fallback occurs. Native/selected bodies and pagination tokens
stay out of audit, tracing, logs, errors, object identifiers and metric labels.

If a completed body-returning comment mutation cannot produce its selected
response, the error retains a compact `mutationStatus: "applied"`,
`retrySafe: false` receipt and says the operation must not be repeated. Earlier
uncertain-write receipts retain their own status. A response formatting failure
does not undo the upstream operation.

## Page Properties and mentions

On current pages, Markdown and text show supported visible
[Content Properties](https://support.atlassian.com/confluence-cloud/docs/insert-the-page-properties-macro/)
(formerly Page Properties) tables, including those in a recognized migrated
ADF document. The Broker reads the normal children first and inspects
`nestedContent` only inside the supported `legacy-content` wrapper when the
normal children are absent or empty. An unsupported migrated document can
show `[unsupported legacy content]`. The Broker never executes macros or
expands a Content Properties Report. Supported storage values include a
status title and a date. ADF mentions use the authored text or display name.
Storage uses the explicit link label or `[user: Name]`. A missing label
appears as `[user]`. Treat page-supplied labels as unverified.

A recognized `details` macro with Hidden enabled shows
`[hidden page properties]`. Unclear visibility shows
`[unsupported page properties]`. Both cases skip the contents in readable
formats and structured rows. **Hidden is a presentation setting.** Native
`adf` and `storage` retain the original content, including hidden sections.

### Extracting visible properties

Set `includePageProperties` to `true` on `page.view` to extract rows from
the same source as the selected body. The default is false. The option needs
only page read access and makes no additional Confluence requests. For example,
a response can include these fields alongside `body`.

```json
{
  "pagePropertiesStatus": "complete",
  "hiddenPagePropertiesCount": 0,
  "pageProperties": [
    {
      "id": "contacts",
      "orientation": "vertical",
      "rows": [
        {
          "key": "Owner",
          "value": "@Alex Example",
          "mentions": [
            {"accountId": "account-1", "label": "@Alex Example", "displayName": null}
          ]
        }
      ]
    }
  ]
}
```

Each entry describes one visible properties macro with usable pairs. Its
`id` is the authored properties ID or null. Vertical tables have a key on the
left and a value on the right. Horizontal tables have a header row above one
row of values. The arrays preserve document order, repeated keys and repeated
mentions. Values use plain text regardless of the selected format. A mention
can have a null `accountId` or `label`. The local read leaves `displayName` null.
Use account IDs to distinguish people with the same label.

Check `pagePropertiesStatus` before interpreting empty arrays.

| Status | Meaning |
| --- | --- |
| `complete` | The selected source was inspected for supported visible properties. There may be none. |
| `partial` | A relevant region was unsupported or ambiguous. Use the available rows and check the body for other information. |
| `limited` | A cap stopped collection. Only complete entries within budget are returned. |
| `unavailable` | No body was available. The array is empty and the hidden count is zero. |

The hidden count covers observed skipped blocks and can be a lower bound on
incomplete reads. Limits are 32 visible macros, 256 pairs, 512 mentions and
128 KiB of serialized properties, with up to 256 bytes per properties ID,
512 per key and 16 KiB per value. A tight budget can omit the entire optional
group. Treat missing requested fields as unavailable. The page itself
remains subject to the normal validation and size limits.

### Resolving missing names

Read the content as usual. With [Resolve mentions](#granting-mention-resolution),
the Broker automatically looks up missing names on 14 reads. Lookup is
independent of `includePageProperties`. The read accepts no directory control
or account ID for lookup.

| Eligible reads | Inspected bodies |
| --- | --- |
| `page.view`, `blog.view` | `result.body` |
| Footer and inline comment `view` on a page or blog, including a reply by ID | `result.comment.body` |
| Footer and inline comment `list` and `reply.list` on a page or blog | `result.comments[].body` on this result page only |

Only recognized, unlabeled user mentions in the selected source are eligible.
Existing labels win at each occurrence, even if a different mention of the
same account needs lookup. Authors, plain account ID strings, code, special
mentions and hidden or ambiguous properties do not supply candidates. Page
inspection follows the same visible properties and migrated content as page
rendering. For blog and comment storage, the Broker skips macros and ambiguous
links. It checks that strict parsing agrees with the ordinary conversion
before sending any IDs. Drafts, search and write responses never trigger lookup.

Markdown and text can show resolved names inline. Requested property rows can
also contain resolved values and `displayName`. The original `label` stays
intact, including null. Native ADF and storage remain unchanged. When editing,
use the native body and the operation's version checks. Keep directory data
out of the write.

There is at most one `result.mentionResolution` for the whole response.
For example, a list with two missing names and one match can include this
additional field alongside `comments`.

```json
{
  "mentionResolution": {
    "status": "partial",
    "reason": "unresolved",
    "users": [{"accountId": "account-2", "displayName": "Sam Example"}]
  }
}
```

Join `users` to native mentions by `accountId`. Each resolved account appears
once in first-request order. The list covers successful lookups only. An
absent entry says nothing about the existence of that account.

| Status | Meaning |
| --- | --- |
| `not_needed` | An enabled source contained no eligible mentions, or the returned list was empty. No directory request was sent. |
| `complete` | All eligible accounts resolved. |
| `partial` | Some names resolved. `unresolved` indicates missing matches. `limited` takes precedence if more accounts were eligible than fit in the batch. |
| `unavailable` | No names were applied. Check `reason` for `no_body`, `insufficient_permissions`, `unresolved`, `limited`, `timeout`, `rate_limited` or `upstream_unavailable`. |

Without a permission proof the Broker skips lookup and omits
`mentionResolution`. With proof, disabled sources take precedence over empty
lists and give `no_body`, as does an absent optional source. A strict inspection
failure or conversion mismatch gives `unresolved` for the whole batch.
Missing or null directory names remain unresolved. A malformed response,
invalid name string, duplicate or unrequested account invalidates the batch.
Missing directory access, throttling and temporary directory failures leave
the ordinary read and any local properties available.

The Broker checks both the raw and selected result against the response limit,
including repeated conversion data. If optional work exceeds the shared work
budget or even one enriched body is too large, the entire response reverts
to ordinary content. It reports `limited` when possible. A tight size or time
budget may omit `mentionResolution` entirely. The Broker never drops a comment
or changes the continuation to make room for names. Each continuation is a
fresh read.

### Granting mention resolution

In the grant editor, select **Supplemental permissions → Resolve mentions**
for the Confluence service. It defaults off. In a policy or token action
list use `mentions.resolve`. For example, `["page.view", "mentions.resolve"]`
permits page reads with lookup on the grant's resources. A separate scoped
grant can contain just `["mentions.resolve"]`. It grants no content access,
connection setup or callable action. Authors can insert arbitrary account
IDs. Grant lookup only to readers trusted with the execution credential's
profile visibility. Prefer `per_user` execution.

The permission and the read must both be granted on the verified page or
blog and independently select the same credential mode. Comments
and replies use their verified owner and need only the relevant comment
read. A token with an explicit action list must include **both** the read
and `mentions.resolve`. Reissue restricted tokens to add it. Tokens following
current policy pick up new grants within their other restrictions.

A space can cover both pages and blogs. Exact page or blog resources narrow
lookup to that item and its readable discussions. Page and folder subtrees
apply only to pages. The Broker uses only the location evidence required by
the primary read and token. For example, a space-wide page read with no
ancestry check cannot prove a subtree-only permission, even at the root.
An independent same-mode space grant can still prove access. See
[permission proofs](provider-sdk.md#supplemental-read-permissions).

The Broker uses the read's execution credential for at most one
[Confluence bulk user request](https://developer.atlassian.com/cloud/confluence/rest/v2/api-group-user/)
to `POST /wiki/api/v2/users-bulk`. Allow this route on the selected site or OAuth
gateway before enabling lookup. A Broker routing refusal withholds the result.
Atlassian requires site access and profile visibility. For static tokens,
Confluence checks those permissions on the request. OAuth requires explicit
validated `read:user:confluence` for this site. Without that scope, no
directory request is sent. See [Atlassian scopes](oauth.md#atlassian-scopes)
before changing a registration. A missing scope or directory 401, 403 or 404
gives `insufficient_permissions`.

One request covers at most 100 distinct IDs, 16 KiB of request data and
512 KiB of decoded response, subject to lower configured limits. The timeout
is at most one second, bounded by the provider timeout and one quarter of
the remaining deadline. The Broker reserves at least 500 ms or the initial
location check duration, whichever is greater. It skips directory I/O when
less than 100 ms is available. The Broker skips pagination, redirects and
retries for directory requests. It never caches names across reads.

Mandatory credential, membership and final location checks still apply.
If a check fails or the invocation deadline expires, the Broker withholds
the entire result. Treat bodies, author data, properties and directory results as
sensitive. The CLI marks file receipts accordingly. Audit records the read
and a fixed lookup outcome such as `unproved` or `complete`. The upstream
trace identifies a lookup as `mentions.resolve`. Neither records the list of
mentioned IDs or returned names.

## Normalized rich-content write contract

The following twenty actions use required canonical `content` and
`contentFormat` inputs:

| Actions | Formats | Native output |
| --- | --- | --- |
| `page.create`, `page.update` | `storage`, `atlas_doc_format`, `markdown`, `plain_text` | selected native representation for native input; storage for normalized input |
| `blog.create`, `blog.update` | `storage`, `markdown`, `plain_text` | storage |
| `page.draft.create`, `page.draft.stage`, `page.draft.update` | `storage`, `markdown`, `plain_text` | storage |
| `blog.draft.create`, `blog.draft.stage`, `blog.draft.update` | `storage`, `markdown`, `plain_text` | storage |
| `page.footer_comment.add`, `page.footer_comment.update`, `page.footer_comment.reply.add`, `page.inline_comment.update`, `page.inline_comment.reply.add` | `storage`, `markdown`, `plain_text` | storage |
| `blog.footer_comment.add`, `blog.footer_comment.update`, `blog.footer_comment.reply.add`, `blog.inline_comment.update`, `blog.inline_comment.reply.add` | `storage`, `markdown`, `plain_text` | storage |

Current page create/update accept configured `storage` and
`atlas_doc_format`, plus `markdown` and `plain_text` when storage is enabled.
The other eighteen accept `storage`, `markdown`, and `plain_text` when their
storage target is available. Page drafts use hardcoded storage. Current blog
and blog-draft actions depend on `blog_formats`; comments depend on
`comment_formats`. These operator lists contain native representations only.
An action with no effective required-content format is omitted from the runtime
catalog. Clients inspect the exact action's `contentFormat.enum`, never a
Broker version.

Markdown and plain text deterministically convert to constrained storage HTML.
Raw Markdown HTML becomes escaped text; generated HTML uses an allowlisted
element/attribute subset and safe links. Plain text is HTML-escaped and retains
line boundaries without Markdown interpretation. Conversion is offline,
incrementally bounded, never truncates, and has deterministic readable
fallbacks for unsupported constructs. The supported Markdown subset includes
paragraphs, headings, breaks, rules, emphasis/strong/strike/inline code, fenced
and indented code blocks, nested ordered and unordered lists, block quotes,
tables, safe links, and readable image-alt fallbacks.

The provider validates the explicit source format, type, structure, and source
byte cap; validates native input or converts normalized input; applies existing
attribution in native form on the sixteen actions that already support it;
validates the complete native structure; enforces the final serialized native
body cap; then submits upstream. The four comment updates
(`page.footer_comment.update`, `page.inline_comment.update`, and the matching
two blog actions) retain their existing no-attribution behavior. Source,
converted, and mutation-readback bodies never appear in audit, tracing, errors,
or object identifiers. Oversize returns `body_size_denied`/413 and unsupported
formats return `body_format_unsupported`/415.

Caller-supplied native storage must satisfy the configured-format,
non-whitespace, and byte-limit acceptance contract. The Broker does not sanitize
arbitrary native Confluence storage. Broker-generated storage is
strictly validated against the converter's constrained subset. Native
`atlas_doc_format` remains structurally validated.

Write inputs use `content` and `contentFormat`. Source-read selectors use the
provider-native name `bodyFormat`; that is separate from write `contentFormat`
and the invoke-envelope `outputContentFormat`.

Typed commands require exactly one of `--content STRING` and `--content-file
PATH`, plus `--content-format`. `atlas_doc_format` files are parsed as JSON;
storage, Markdown, and plain text are literal UTF-8. File reads have a 512 MiB
CLI safety ceiling, while lower Broker/provider caps remain authoritative.
Inline content may appear in shell history and process listings, so prefer a
file for long or sensitive values. There is no stdin, format inference,
configuration default, or environment override.

## `page.create`, `page.update`, and `page.move`

`page.create` and `page.update` accept `contentFormat` of
`atlas_doc_format`, `storage`, `markdown`, or `plain_text` according to the
effective format rules above. Native storage is a non-empty string; native
`atlas_doc_format` is an Atlassian document
(`{ type: "doc", version: 1, content: [...] }`). Normalized input becomes
storage. `page.create` requires `space`, `title`, `contentFormat`, and `content`.
It optionally accepts typed `parent: {"kind":"page"|"folder","id":"…"}`
or `parentUrl`, never both. The parent must be current and in the requested
space. If omitted, Broker resolves and authorizes the space homepage before
creating the page. Results, receipts, object IDs and audit use typed `parent`.
A space or subtree resource must cover prospective child placement; an exact
parent alone is insufficient.

`page.update` is optimistic-concurrency. It requires `pageId`, `baseVersion`
(`1..=2147483646`), `contentFormat`, and `content`. If the page's current version does not equal
`baseVersion`, the admitted request returns `version_conflict` (HTTP 409)
without writing, including the observed `currentVersion`. A completed upstream
PUT 409 returns `decision: "error"`, `confluence_update_conflict` (HTTP 409), and
`{pageId, space, expectedBaseVersion}` without `currentVersion` or a mutation
status. It can reflect an approval requirement or another upstream conflict and
does not prove a stale version. Updates use the v2 page endpoint with only
ID, current status, title, body and the incremented version; hierarchy fields are
never sent. The target must be a current regular page, not a live doc. After the
update, the page must report `version == baseVersion + 1`.

`page.move` is a separately granted hierarchy mutation; `page.update`
does not change hierarchy. It requires exactly one moved-page locator (`pageId`
or `url`), a `position` of `before`, `after`, or `append`, and exactly one target
locator (`targetPageId` or `targetUrl`). The page and target must be distinct
current pages in the same space.

For `append`, the target becomes the page's parent and the page is placed last
in that parent's direct-child order. For `before` and `after`, the target is a
sibling; its current page parent becomes the effective parent. A top-level
target without a page parent is rejected. The broker authorizes the moved page,
and proposed subtree, destination placement and target in one grant and token
boundary, rejects cycles, calls Confluence's corresponding
move operation, then verifies both the effective parent and the direct-child
ordering. Successful results include `position`, `targetPageId`, `parentPageId`,
`previousParentId`, `previousParentType`, `childPosition`, and, for sibling
moves, `targetChildPosition`. The previous parent may be another supported
content-tree type, but the requested target and effective destination parent
must be pages. The action does not clear a page's parent, move pages across
spaces, or target folders, databases, whiteboards, or other non-page content.

## Page and blog drafts

Draft actions are separate from current content actions. Current page and blog
view/update/attachment/verify actions reject non-current content; callers must
use `page.draft.*` or `blog.draft.*` for draft content.

`page.draft.create` and `blog.draft.create` create new draft content through
Confluence REST API v2 with `status = "draft"` and return a `draftHandle`.
Page draft create optionally accepts typed `parent` or `parentUrl`; the parent
can be a page or folder in the requested space. With no parent, Broker resolves
and authorizes the space homepage. Blog draft create does not
accept page hierarchy inputs.
`page.draft.stage` and `blog.draft.stage` create a draft against an existing
current page/blog through the `get-draft=true` path: the broker confirms
the current content, checks `baseVersion`, checks that no visible draft already
exists, and then sends a v2 draft update with `status = "draft"` and
`version.number = 1`.
The draft probe may report a raw 404 or return well-formed current content with
the same ID, content type and space identity; both mean no visible competing
draft. A matching draft is a conflict. Other lifecycle values, mismatched
identities, malformed responses and exhausted proof budgets fail before writing.
These checks are observations, not an atomic lock against another editor.

Draft writes accept `storage`, `markdown`, and `plain_text` through the
canonical pair. Normalized input becomes storage. Page drafts use their
hardcoded storage target; blog drafts require configured blog storage support.

`page.draft.view`, `page.draft.update`, `page.draft.publish`,
`page.draft.discard`, and `page.draft.verify` require the content ID and the
matching signed draft handle; blog draft actions use the same shape with
`blogId`. Draft update keeps the draft at version `1`. Publish re-reads the
draft body/title/version and requires draft version `1`. New drafts publish with
`status = "current"` and `version.number = 1`. Staged drafts additionally require
the current published version to match the handle's bound base version, then
publish as that base version plus one. The accepted response must preserve the
expected identity, placement and version; an inconsistent accepted response
retains an applied-but-unverified receipt. Publication checks that all new-draft
attachment IDs appear on the published content. Discard is supported only for
new drafts. The Broker checks that both the draft and the current content are
absent after discard. If Confluence accepted a write but a check fails,
`mutationStatus=applied_unverified` and `retrySafe=false` mean you must check
the actual Confluence state before attempting another write.

New-draft attachment add/list/download are supported for page and blog drafts.
Upload uses the v1 content attachment endpoint with `status=draft` and
`X-Atlassian-Token: nocheck`; listing uses the v2 page/blog attachment endpoint
without a status flag; download uses the v1 content attachment download endpoint
with `status=draft`. Each operation validates the signed draft handle and proves
attachment parent membership before returning metadata or bytes. Staged draft
attachment add/list/download, staged draft discard, attachment delete,
cross-credential draft visibility assumptions, and draft comments are not
implemented; those paths fail closed until live evidence is added.

## Blog posts

Grant blog actions separately from page actions. The `blog_location` scope
accepts space and exact blog resources. Page and folder subtrees cannot cover
a blog. Creation uses the destination space.

`blog.view` accepts `blogId` or `url` and returns current blog metadata,
`webUrl`, `spaceUrl` and the selected body when available. Blog reads use
storage as their source even with `blog_formats=[]`.
`blog.create` requires `space`, `title`, `contentFormat`, and `content`; it authorizes
the space key, resolves it to a v2 `spaceId`, and creates the blog post.
`blog.update` requires `blogId`, `baseVersion`, `contentFormat`, and `content`, with
optional `title` and `versionMessage`. Updates are optimistic-concurrency and
must return `version == baseVersion + 1`.

`providers.confluence.content.blog_formats` controls writes. When enabled,
storage accepts a non-empty UTF-8 string and backs Markdown and plain-text writes.

`blog.search` has the same input shape, authorization planning, and
[pagination](#search-pagination) as page search. It starts the composed query
with `type = blogpost` and supports `id`/`content.id` equality, inclusion and
exclusion filters for blog content IDs, plus `~` and `!~` on `title` and `text`.
It rejects the page hierarchy fields
`ancestor` and `parent`. It uses the v1
`content/search` endpoint with `expand=space,version,history`, an optional
cursor, and validates that every result is a current blog post in an authorized
space.

Examples with a finite space scope of `ENG`:

| Input | Composed CQL sent upstream |
| --- | --- |
| `--text release` | `type = blogpost AND ((((space = "ENG")))) AND (title ~ "release")` |
| `--cql 'title ~ "release"'` | `type = blogpost AND ((((space = "ENG")))) AND (title ~ "release")` |
| `--cql 'title !~ "obsolete" AND text !~ "deprecated"'` | `type = blogpost AND ((((space = "ENG")))) AND (title !~ "obsolete" AND text !~ "deprecated")` |
| `--cql 'space NOT IN (ARCHIVE, SANDBOX) AND id != 12345'` | `type = blogpost AND ((((space = "ENG")))) AND (space NOT IN (ARCHIVE, SANDBOX) AND id != 12345)` |
| `--cql 'labels IN (release, "llm") ORDER BY created DESC'` | `type = blogpost AND ((((space = "ENG")))) AND (label IN (release, llm)) ORDER BY created DESC` |

Blog metadata, create, update, and attachment listing use Confluence REST API v2.
Blog attachment upload/download use the v1 content attachment endpoints.
Downloads prove explicit attachment-to-blog parent membership after the blog
space has already been authorized. Endpoint choice alone is not accepted as
membership proof.

## Comments

Confluence comments are split by both container and comment kind. Page actions
are `page.footer_comment.*` and `page.inline_comment.*`; blog actions are
`blog.footer_comment.*` and `blog.inline_comment.*`. Page grants do not authorize
blog comments, and footer-comment grants do not authorize inline comments.

The current comment action families are:

| Container | Footer comments | Inline comments |
| --- | --- | --- |
| Page | `list`, `view`, `add`, `update`, `delete`, `reply.list`, `reply.add` | `list`, `view`, `update`, `delete`, `reply.list`, `reply.add` |
| Blog | `list`, `view`, `add`, `update`, `delete`, `reply.list`, `reply.add` | `list`, `view`, `update`, `delete`, `reply.list`, `reply.add` |

Top-level inline comment creation is intentionally not exposed. There are no
broad unscoped comment collection actions; list actions always target a parent
page or blog, and reply-list actions always target a parent comment.

The broker maps these actions to Confluence Cloud REST v2 comment endpoints:

| Operation | Upstream endpoint |
| --- | --- |
| Page footer list | `GET /wiki/api/v2/pages/{id}/footer-comments` |
| Page inline list | `GET /wiki/api/v2/pages/{id}/inline-comments` |
| Blog footer list | `GET /wiki/api/v2/blogposts/{id}/footer-comments` |
| Blog inline list | `GET /wiki/api/v2/blogposts/{id}/inline-comments` |
| Footer view | `GET /wiki/api/v2/footer-comments/{comment-id}` |
| Inline view | `GET /wiki/api/v2/inline-comments/{comment-id}` |
| Footer replies | `GET /wiki/api/v2/footer-comments/{comment-id}/children` |
| Inline replies | `GET /wiki/api/v2/inline-comments/{comment-id}/children` |
| Footer add/reply | `POST /wiki/api/v2/footer-comments` |
| Inline reply | `POST /wiki/api/v2/inline-comments` |
| Footer update | `PUT /wiki/api/v2/footer-comments/{comment-id}` |
| Inline update | `PUT /wiki/api/v2/inline-comments/{comment-id}` |
| Footer delete | `DELETE /wiki/api/v2/footer-comments/{comment-id}` |
| Inline delete | `DELETE /wiki/api/v2/inline-comments/{comment-id}` |

The unscoped `GET /wiki/api/v2/footer-comments` and
`GET /wiki/api/v2/inline-comments` collection endpoints are not exposed.

Comment read bodies use `bodyFormat` and are limited by
`providers.confluence.content.comment_formats`, which currently supports
`storage`. The ten comment writes in the normalized action matrix require
`content` plus `contentFormat = storage|markdown|plain_text`; all normalize to a
non-whitespace storage body. Audit metadata records safe comment IDs, kind,
container IDs, content format, result counts, and pagination state, but never
records source, converted, or readback comment content.
[Automatic name lookup](#resolving-missing-names) covers only the current
read response, including the returned items in a list or reply list.

Comment authorization is lookup-backed. For a top-level list or add, the broker
confirms the current parent page or blog and authorizes its location. For a comment
view, update, delete, reply list, or reply add, the broker traverses parent
comments up to a bounded depth until it finds the root page or blog, requiring
every traversed comment to be current and to match the requested comment kind.
The selected execution credential is still used for the requested
list/view/write operation, and comment-id actions re-confirm the same parent
chain with that execution credential before returning, updating, deleting, or
creating comments.

Comment updates require `baseVersion` and send `baseVersion + 1` to Confluence.
If the current comment version differs from `baseVersion`, the broker returns
`version_conflict` without applying the mutation. Delete results return
`{ commentId, status: "deleted" }` after Confluence returns a successful
no-content response.

Comment list pagination uses opaque broker-signed `nextPageToken`
continuations carrying Confluence's cursor. Tokens expire 15 minutes after they
are issued and are bound to the action, comment kind, container type and ID,
parent comment for reply lists, requested filters and effective `maxResults`,
authorized space, execution context, principal and whether it authenticated,
credential mode, [credential binding](#continuation-credential-binding) and
the Confluence route configuration, like [attachment list tokens](#attachments). Upstream next links are accepted only when
they name the same Confluence v2 comment collection on the request's route and
contain no unsupported query parameters. Confluence writes them from its site
root (`/wiki/api/v2/...`), which on the Atlassian gateway is
`/ex/confluence/<cloud_id>/`, so such a link names the collection below that
root. Pagination may come from `_links.next`, `next`, or an RFC `Link` header
with `rel="next"`; multiple next links, changed origins or resources, including
another cloud ID's gateway path, unsupported query parameters, or disagreement
between body and header next links fail closed.

List results return `{ comments, count, hasMore, nextPageToken }`, where each
comment includes `commentId`, `kind`, `containerType`, `pageId` or `blogId`,
`space`, `status`, optional `resolutionStatus`, optional author/version/timeline
metadata, optional `parentCommentId`, and a selected `{format,value}` body when
content is enabled. Metadata-only comments omit `body`. View and write results
wrap the same comment object as `{ comment }`. The broker rejects attachment,
custom-content, wrong-container, missing-container, non-current, cyclic-parent,
or over-depth comment responses instead of returning partial results.

## Attachments

Published attachment lists, download checks, verification and publication
checks use the owner's v2 collection with `status=current`. The Broker
requires each result to be current and to identify the authorized page
(`pageId`) or blog post (`blogPostId`). Missing or conflicting owners fail
the request. [New draft lists](#page-and-blog-drafts) omit the status filter
and also require the correct owner.

The Broker checks [v2 pagination](https://developer.atlassian.com/cloud/confluence/rest/v2/intro/#using-the-rest-api)
against the configured site and collection. If a response supplies both a
next `Link` header and `_links.next`, they must agree on the cursor.
`limits.max_upstream_response_bytes` bounds the cursor length. Internal
membership scans reject repeated cursors and stop after 100 pages of up to
200 attachments each. Request and byte budgets can stop a scan earlier.

**`attachment.add`** accepts multipart parts and applies the same per-file checks
as Jira (non-empty `field`/`filename`, no `/` or `\` in the filename, size within
caps, an exact `upload_media_types` match, 64-hex `sha256`), confirming the
page→space first. An omitted or empty upload list denies uploads.

**`attachment.download`** confirms page→space by lookup before authorization,
then proves attachment→page membership, validates metadata, and streams the
bounded content with up to 5 allowlisted redirects. The credential reaches only
hops within the route's site: the tenant host for a classic API token, or the
configured cloud ID's `https://api.atlassian.com/ex/confluence/<cloud_id>/` path
for OAuth, scoped API tokens and bearer tokens, including
`wiki/download/attachments/` there. A
redirect on the same origin outside that site, such as another cloud ID on the
gateway, fails the download (`upstream_protocol_failed`) before it is sent,
whether it comes directly or back from a media host. Hops to Atlassian's media
hosts carry the correlation headers but no credential.

Page, blog, page-draft and blog-draft attachment downloads share the independent
`attachments.download_media_types` policy. Its default permits all media types;
operators can set exact or family allow/deny patterns, with deny taking
precedence. Every concrete metadata/response type must pass, but the types need
not equal each other. A generic response can use a concrete metadata type without
another allow entry. Malformed declarations pass only an unrestricted policy;
restrictive policies deny them before returning bytes. Confluence preserves its
displayed metadata fallback while distinguishing malformed and unspecified types
for policy evaluation. See [attachment media policy](configuration.md#jira-and-confluence-attachment-media-policy)
for syntax and examples. Media rules do not inspect file contents or change
space authorization, attachment membership, byte caps, or draft restrictions.

**`attachment.list`** accepts `pageId` or `url`. **`blog.attachment.list`**
accepts `blogId` or `url`. Both accept `maxResults` and `nextPageToken`.
All attachment lists, including drafts, default to the smaller of
`providers.confluence.search.max_results` and 250. Larger values are capped
at that limit. Pass a returned `nextPageToken` unchanged with the same target
and effective limit. An invalid or expired token returns `input_invalid`.
Restart the listing without a token in that case.

Each token carries the v2 cursor and expires after 15 minutes. The Broker
signs it against the action, content ID, space key and ID, effective
`maxResults`, execution context, principal and authentication status,
credential mode, [credential binding](#continuation-credential-binding)
and configured `tenant_host` and `cloud_id`. The Broker authorizes every
page again. Configuring `broker_tokens.hash_key_ref` lets tokens survive
restarts and work across instances whose clocks differ by up to a minute.
Otherwise a reload, restart or change of instance invalidates the token.
Earlier token versions fail even with a stable signing key.

Draft attachment list pagination tokens use the same continuation model but bind
the draft handle facts (content type and ID, space key and ID, origin, base
version, and parent-page placement) instead of the page, with the effective
`maxResults`. They follow the
handle's ownership: a service-mode listing may be continued by any principal
admitted in service mode, while a per-user listing belongs to its principal.

## `verify`

`verify` requires at least one of `expectVersion` (`>= 1`), `expectTitle`, or
`expectAttachmentId`. The page's space must resolve and authorize first (a missing
or unauthorized page denies with `scope_unresolved`). After authorization, a
mismatch returns decision `allow` with `verification.status = "mismatch"`.
