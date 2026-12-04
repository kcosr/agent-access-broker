# SonarQube Server provider

The built-in `sonarqube` provider reads project metadata, quality gate status,
measures, and issues from one configured SonarQube Server instance. Broker grants
authorize individual actions on projects addressed by their exact SonarQube keys.

## Operator setup

```toml
[providers.sonarqube]
base_url = "https://sonar.example.test/sonarqube"
allowed_upstream_hosts = ["https://sonar.example.test/sonarqube/api/**"]

[credentials.service.sonarqube]
type = "bearer_token"
token_ref = "env:SONARQUBE_USER_TOKEN"
```

Use an HTTPS instance URL in production and include its context path if it has
one. The allowlist must cover the Web API routes under that instance URL. For
local development fixtures, the Broker accepts loopback HTTP. The Broker keeps
the token in its configured secret reference and sends it as a Bearer
credential on requests to the instance. [Configuration](configuration.md#providerssonarqube)

Use a dedicated SonarQube **User** token whose account has Browse permission
on the target private projects. The provider uses a static service credential
and grants select `credential_mode = "service"`. Configuration validation and
caller discovery are offline. An authorized read verifies access to the
requested project with that token. [SonarQube Web API authentication](https://docs.sonarsource.com/sonarqube-server/2026.4/extension-guide/web-api)

## Project grants

Use the resource type `sonarqube_project` and scope `project`. An exact
selector holds a case-sensitive project key of 1 to 400 ASCII letters, digits,
or the characters `.`, `-`, `_`, and `:`, with at least one non-digit.
The `all` selector covers present and future projects, including unregistered
ones, subject to the grant's group exclusions and the caller's token
restrictions. Each invocation specifies one `projectKey`. Project grants cover
main, branches, analyzed pull requests, and issues in that project according to
the permitted actions. The project key is the grant boundary for every action.

For TOML policy, grant access to one registered project with the following
resource and grant entries. For managed policy, register the resource and
grant in the administration portal. [Resource policy](resources.md)

```toml
[[policy.resources]]
id = "sonarqube-payments"
resource_type = "sonarqube_project"
selector = { kind = "exact", value = "payments-api" }
allowed_execution_contexts = ["default"]

[[policy.grants]]
subjects = ["user:alice"]
service = "sonarqube"
actions = ["project.view", "issue.search", "issue.view"]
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
| `issue.view` | Required `issueKey` | One exact issue belonging to the authorized project and upstream transition names available to the service account. |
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
service account.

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

## Failures

Errors carry sanitized messages.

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
reads, MQR fields, and search continuation through the production assembly.
Qualify the deployed Server build and service token with a private fixture
project and analyzed pull request.

```bash
cargo test --locked -p agent-access-sonarqube
cargo test --locked -p agent-access --test sonarqube_smoke
```
