# SonarQube Server provider

The built-in `sonarqube` provider reads project metadata, quality gate status,
measures, and issues from one configured SonarQube Server instance. It can add
issue comments and apply selected issue transitions. Broker grants authorize
individual actions on projects addressed by their exact SonarQube keys.

## Operator setup

```toml
[providers.sonarqube]
base_url = "https://sonar.example.test/sonarqube"
allowed_upstream_hosts = ["https://sonar.example.test/sonarqube/api/**"]
```

Use an HTTPS instance URL in production and include its context path if it has
one. The allowlist must cover the Web API routes under that instance URL. For
local development fixtures, the Broker accepts loopback HTTP.
[Configuration](configuration.md#providerssonarqube)

Configure a shared token, a personal credential connection, or both. Every
action uses the credential mode on the winning grant. The Broker sends the
selected SonarQube **User** token as a Bearer credential for project and issue
proof and the subsequent read or write. Configuration validation and caller
discovery are offline.
[SonarQube Web API authentication](https://docs.sonarsource.com/sonarqube-server/2026.4/extension-guide/web-api)

### Shared service token

Use a dedicated SonarQube account's User token for actions granted in
`credential_mode = "service"`.

```toml
[credentials.service.sonarqube]
type = "bearer_token"
token_ref = "env:SONARQUBE_USER_TOKEN"
```

### Personal User tokens

Use the Broker's managed store and credential encryption for personal tokens.
The connection selects the implicit `sonarqube-user-token` profile, displayed
as **SonarQube User token**.
[Credential connections](configuration.md#credential-connections)

```toml
[credentials.connections.sonarqube]
display_name = "SonarQube"

[credentials.per_user.sonarqube]
type = "connection"
connection = "sonarqube"
```

Enable self-service for the owner and give them an active SonarQube
`per_user` action grant. The owner opens **My access > Credentials** in the
portal, selects **SonarQube**, and saves their User token for the configured
instance. A winning `per_user` grant requires that principal's saved token.
A missing token returns `credential_not_found` on invocation.
[User credential setup](end-user-guide.md#store-a-credential-or-connect-oauth)

Saving is offline and leaves the token **Not verified**. On the saved
credential, enter the exact **Project key** of a private SonarQube project
and select **Verify project access**. The CLI can run the same check.

```bash
agent-access credentials verify sonarqube --project-key payments-api
```

The Broker checks for an applicable `per_user` action grant for the
credential owner on that project before reading the token. It uses the token
for one fresh `GET /api/components/show` request. A successful probe confirms
the exact main project root (`TRK`) with `visibility: "private"` and marks
the credential **Upstream verified**. The check establishes Browse access to
the specific private SonarQube project at verification time. SonarQube write
permissions and GitLab permissions require their own checks.
[SonarQube project permissions](https://docs.sonarsource.com/sonarqube-server/2026.4/project-administration/setting-project-permissions#project-level-permissions)

If SonarQube returns HTTP 401 or 403, the Broker records **Verification
failed**, the attempt time, and `upstream_unauthorized` or
`upstream_forbidden`, respectively. A check that receives HTTP 400 or 404,
finds a public or mismatched project, or receives invalid visibility fails
and preserves the credential's previous verification record.

Verification audit records the authorized project key and probe service,
plus upstream status and timing when available. The token and upstream
payload stay out of audit. [HTTP API reference](http-api.md)

### Upstream permissions and attribution

The account selected by the grant needs Browse on the target private projects.
Commenting requires authentication and Browse. Applying a transition also
requires Administer Issues. SonarQube attributes writes to the account that
owns the selected token. Broker audit records the calling principal and
verified target. SonarQube receives comments as entered. The Broker rejects
`sonarqube` entries in `[attribution.actions]`.

## Project grants

Use the resource type `sonarqube_project` and scope `project`. An exact
selector holds a case-sensitive project key of 1 to 400 ASCII letters, digits,
or the characters `.`, `-`, `_`, and `:`, with at least one non-digit.
The `all` selector covers present and future projects, including unregistered
ones, subject to the grant's group exclusions and the caller's token
restrictions. Each invocation specifies one `projectKey`. Project grants cover
main, branches, analyzed pull requests, and issues in that project according to
the permitted actions. The project key is the grant boundary for every action.

This TOML example uses existing Broker principals `alice` and `bob` in the
`default` execution context. Both can read one registered project. Bob has a
separate grant to add comments and apply transitions. The example uses the
shared token. Set `credential_mode = "per_user"` on a grant to use the
owner's saved token. For managed policy, create the resource and grants in the
administration portal.
[Resource policy](resources.md)

```toml
[[policy.resources]]
id = "sonarqube-payments"
resource_type = "sonarqube_project"
selector = { kind = "exact", value = "payments-api" }
allowed_execution_contexts = ["default"]

[[policy.grants]]
subjects = ["user:alice", "user:bob"]
service = "sonarqube"
actions = ["project.view", "issue.search", "issue.view"]
resources = { resource_ids = ["sonarqube-payments"] }
execution_contexts = ["default"]
credential_mode = "service"

[[policy.grants]]
subjects = ["user:bob"]
service = "sonarqube"
actions = ["issue.comment.add", "issue.transition.apply"]
resources = { resource_ids = ["sonarqube-payments"] }
execution_contexts = ["default"]
credential_mode = "service"
```

An exact selector follows the current holder of its key on the configured
instance. Renaming a project requires a grant matching its new key. Reusing a
key gives the replacement project any coverage that still matches that key.
Drain affected invocations and review grants, group exclusions, and token
restrictions before key reuse or instance replacement.

## Read actions

| Action | Inputs in addition to `projectKey` | Result |
| --- | --- | --- |
| `project.view` | None | Project name and available last analysis time for main. |
| `quality_gate.view` | Optional `branch` or `pullRequest` | Current quality gate status and conditions. |
| `measure.list` | Optional `branch` or `pullRequest`, and optional `metricKeys` | Selected metrics and available values. |
| `issue.view` | Required `issueKey` | One exact issue belonging to the authorized project and upstream transition names available to the selected SonarQube account. |
| `issue.search` | Optional `branch` or `pullRequest`, search filters, and pagination options | A page of issues in the selected ref. |

Use generic CLI invocation, HTTP, or MCP with the caller's runtime catalog.
[Provider discovery](providers.md#runtime-discovery)

For ref selection, omit both `branch` and `pullRequest` to select main or pass
one as a string. `branch` is a nonempty UTF-8 name of up to 255 bytes with
no leading or trailing whitespace or control characters. `pullRequest` is
the opaque SonarQube pull request key of 1 to 128 visible ASCII characters.
For example, `"pullRequest":"42"` selects the current analyzed results for a
GitLab merge request with SonarQube pull request key `"42"`. Those results can
include multiple issues, each with its own `issueKey`.

Broker admits the action and exact project before contacting SonarQube for
proof with `GET /api/components/show`. Proof requires a component with the
admitted key, qualifier `TRK`, and an empty `ancestors` array when present.
A pull request proof must echo its exact key. Branch proof accepts the matching
branch or main's response with no branch marker. Results include the proven
`branch` or `pullRequest` when available. After proof, the Broker submits any
further read with the exact project and applicable ref. Each upstream request
is attempted once, with a response capped at the lower of 2 MiB and
`limits.max_upstream_response_bytes`.

### Project view

```bash
agent-access invoke sonarqube.project.view --input-json '{"projectKey":"payments-api"}'
```

The read-only `project.view` action returns `projectKey` and `name`. The name
must contain 1 to 500 UTF-16 code units. When SonarQube supplies an analysis
timestamp, `lastAnalysisAt` contains the 24-character
`YYYY-MM-DDTHH:MM:SS±HHMM` value, such as `2026-12-04T14:52:00+0000`. Invalid
project metadata fails the whole read.

### Quality gates and measures

`quality_gate.view` returns `status` (including `NONE` when reported) and
`conditions`. Each condition includes `metricKey`, `status`, and, when
supplied, `comparator`, `errorThreshold`, and `actualValue`. Thresholds and
values retain SonarQube's string format.

`measure.list` defaults to `ncloc`, `coverage`, and
`duplicated_lines_density`. Supply a nonempty list of unique `metricKeys` to
choose among those three and `new_coverage` and `new_duplicated_lines_density`.
The Broker verifies the exact project component and any ref marker in the
response. `measures` contains available metrics in request order. Each entry
includes `metricKey` and one or both of the string values `value` and
`newCodeValue`.

### Issue lookup and MQR fields

`issue.view` looks up a single `issueKey` in the authorized project, including
issues on branches or pull requests. An issue key has 1 to 128 ASCII letters,
digits, `_` or `-`. The result requires exactly one issue with the requested
key and project. `upstreamTransitions` includes any of `accept`,
`falsepositive`, and `reopen` that SonarQube reports as available to the
account selected for the read. Applying one requires a separate
`issue.transition.apply` grant.

Issue results include the issue, project, component, and rule keys plus the
message. Optional details include workflow `status`, line, creation and update
times, and the branch or pull request key. For Multi-Quality Rule (MQR) triage,
use the reported `impacts` entries, each with `softwareQuality` and `severity`.
Legacy `severity` and `type` fields are included when supplied. Messages over
2,048 UTF-8 bytes are shortened at a character boundary and marked
`messageTruncated`.

### Issue search

```bash
agent-access invoke sonarqube.issue.search --input-json '{"projectKey":"payments-api","pullRequest":"42","issueStatuses":["OPEN"],"pageSize":25}'
```

| Optional input | Behavior |
| --- | --- |
| `issueStatuses` | Nonempty list of unique values from `OPEN`, `CONFIRMED`, `ACCEPTED`, `FALSE_POSITIVE`, `FIXED`, and `IN_SANDBOX`. |
| `newCodeOnly` | Defaults to false. Set true for main or a branch with both creation bounds omitted. A pull request search uses the pull request's new-code scope. |
| `createdFrom`, `createdBefore` | Inclusive lower and exclusive upper creation bounds in UTC `YYYY-MM-DDTHH:MM:SSZ`. When both are present the lower bound must precede the upper bound. Use the SonarQube Server clock to choose a valid lower bound. |
| `pageSize` | `1`, `10`, `25`, `50`, or `100`, defaulting to `25`. |
| `cursor` | Opaque `nextCursor` from the previous page of the same search. |

Each page queries one exact project and its selected ref in ascending
creation-date order. The Broker reauthorizes and verifies the project and ref
on every page, then requires every returned issue to belong to that scope.
A verification failure denies the entire page, including its continuation.

Pass `nextCursor` as `cursor` with the same project, ref, filters, and page size,
including after short or empty pages. The encrypted cursor binds the caller,
action, execution context, credential mode and kind, Server base URL, and
search inputs. All pages share the 15-minute deadline set on the first page.
The cursor belongs to the issuing Broker instance and its current runtime
generation. Multi-instance deployments need session affinity for pagination.
A different instance, reload, or restart makes the cursor invalid. If a cursor
returns `input_invalid`, start a fresh search by omitting `cursor`.

`windowLimited: true` marks the final reachable page when matches exceed the
10,000-result window. Start a fresh search with narrower filters to reach more
matches. Index changes can affect which issues appear on each page.

## Issue writes

| Action | Required inputs | Successful result |
| --- | --- | --- |
| `issue.comment.add` | `projectKey`, `issueKey`, `text` | The project and issue keys with an `applied_unverified` receipt. |
| `issue.transition.apply` | `projectKey`, `issueKey`, `transition` | The project and issue keys, resulting `status`, and an `applied` receipt. |

To write to a finding from a pull request analysis, use that pull request key
in `issue.search`, then pass the same `projectKey` and the returned
`issueKey` to the write. Writes use the exact issue's verified ref. The
Broker first verifies the project, then looks up the issue within it and
requires one result with the same key and owner. The selected credential
performs both checks and submits the single form-encoded POST.

### Add a comment

```bash
agent-access invoke sonarqube.issue.comment.add --input-json '{"projectKey":"payments-api","issueKey":"AY-opaque_123","text":"Reproduced on the current pull request."}'
```

Supply nonblank `text` of up to 8 KiB in UTF-8. Newline, carriage return, and
tab are the allowed control characters. The Broker sends the verified key in
`issue` and the caller's verbatim `text` to `POST /api/issues/add_comment`.
The Broker records the verified project and issue keys in audit and returns
those keys with the receipt. SonarQube acknowledges the comment by echoing the
issue's key, project, and ref identity. The receipt records that acknowledgment
as `applied_unverified` at `mutation_response`.

### Apply a transition

```bash
agent-access invoke sonarqube.issue.transition.apply --input-json '{"projectKey":"payments-api","issueKey":"AY-opaque_123","transition":"accept"}'
```

| `transition` | Expected resulting `status` |
| --- | --- |
| `accept` | `ACCEPTED` |
| `falsepositive` | `FALSE_POSITIVE` |
| `reopen` | `OPEN` |

The fresh issue lookup must report the transition as available to the account
selected for the write in the current issue state. The same rule covers
eligible issues in `IN_SANDBOX`, where `reopen` can move an issue to `OPEN`.
The Broker sends `issue` and `transition` to `POST /api/issues/do_transition`
and checks the returned issue key, project, ref identity, and expected status.

### Write receipts and uncertainty

SonarQube carries out the lookup and POST separately. Project or issue state
can change between them, and the write endpoint addresses the issue by its
opaque key. The Broker checks the response against the lookup and makes a
single POST attempt.

| Outcome | Broker reason and HTTP status | Receipt |
| --- | --- | --- |
| Project or issue preflight fails | The applicable read or scope outcome | — |
| Transition unavailable at lookup or transition POST returns HTTP 400 | `version_conflict`, 409 | — |
| Comment POST returns HTTP 400 | `input_invalid`, 400 | — |
| POST returns HTTP 403 or 404 | `upstream_forbidden`, 424 or `scope_unresolved`, 403 | — |
| POST returns a redirect or HTTP 5xx | `upstream_protocol_failed`, 502 or `upstream_failed`, 424 | `unknown` |
| POST connection fails or times out before a response | `upstream_connection_failed`, 502 or `upstream_timeout`, 504 | `not_applied` if proven unsent, otherwise `unknown` |
| POST returns 2xx with an unreadable or malformed response | The applicable response failure | `applied_unverified` |
| POST returns 2xx with unproven issue identity | `scope_unresolved`, 403 | `applied_unverified` |
| Transition POST returns a different final status for the verified issue | `mutation_verification_failed`, 409 | `applied_unverified` |

The shared `mutationStatus` and `retrySafe` fields describe what may have
applied. Only `not_applied` has `retrySafe: true`. `applied_unverified`
includes `verificationStage: "mutation_response"` and `safeLocators` from the
verified project and issue. Inspect the issue in SonarQube before repeating a
write with `unknown` or `applied_unverified`.
[Mutation receipts](http-api.md#mutation-receipts)

## Failures

Errors carry sanitized messages. The table covers provider action reads,
preflight, and the remaining upstream outcomes for POST requests. HTTP 4xx
responses to a POST, including 429 throttling, carry no mutation receipt.
[Personal credential verification outcomes](#personal-user-tokens)

| Upstream outcome | Broker reason | Broker HTTP status |
| --- | --- | --- |
| Unverified project or HTTP 400, 403, or 404 during project proof | `scope_unresolved` | 403 |
| Unverified issue ownership or ref, or HTTP 403 or 404 during exact issue lookup | `scope_unresolved` | 403 |
| HTTP 400 from the scoped issue search | `input_invalid` | 400 |
| HTTP 401 | `upstream_unauthorized` | 424 |
| HTTP 403 on quality gate, measure, or paged issue search read | `upstream_forbidden` | 424 |
| HTTP 404 on quality gate, measure, or paged issue search read | `resource_not_found` | 404 |
| HTTP 429 | `upstream_rate_limited` | 429 |
| Other HTTP 4xx or 5xx | `upstream_failed` | 424 |
| Redirect, invalid JSON, invalid projected metadata, or oversized response | `upstream_protocol_failed` | 502 |
| Request connection or response transfer failure | `upstream_connection_failed` | 502 |
| Request or response timeout | `upstream_timeout` | 504 |

For a valid upstream `Retry-After` on HTTP 429, the Broker reports a bounded
retry window. [Broker reason codes](http-api.md#reason-code-table)

## Verification

The deterministic tests use synthetic SonarQube HTTP responses modeled on
Server Enterprise Edition `2026.4.0.125744` in MQR mode. The Broker smoke
exercises project grant admission, project and issue proof, pull request
reads, MQR fields, search continuation, and write dispatch and receipts through
the production assembly.

```bash
cargo test --locked -p agent-access-sonarqube
cargo test --locked -p agent-access --test sonarqube_smoke
```

Qualify the deployed Server build and each enabled credential mode with two
private fixture projects, an analyzed branch, and an analyzed pull request.
For personal tokens, verify access to a granted private project through the
saved credential. Check that public projects and projects the owner cannot
Browse fail verification.
Verify the exact project and issue lookups, per-ref reads, the MQR fields and
pagination.
Exercise comments and each available transition on disposable issues, including
eligible sandboxed issues. Check that an action outside the caller's grant and
a write using an upstream token without the necessary SonarQube permission
leave the issue unchanged.
