# SonarQube Server provider

The built-in `sonarqube` provider reads project metadata from one configured
SonarQube Server instance. Broker grants authorize actions on projects addressed
by their exact SonarQube keys.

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
restrictions. Each invocation specifies one project key.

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
actions = ["project.view"]
resources = { resource_ids = ["sonarqube-payments"] }
execution_contexts = ["default"]
credential_mode = "service"
```

An exact selector follows the current holder of its key on the configured
instance. Renaming a project requires a grant matching its new key. Reusing a
key gives the replacement project any coverage that still matches that key.
Drain affected invocations and review grants, group exclusions, and token
restrictions before key reuse or instance replacement.

## Project view

```bash
agent-access invoke sonarqube.project.view --input-json '{"projectKey":"payments-api"}'
```

The read-only `project.view` action returns `projectKey` and `name`. The name
must contain 1 to 500 UTF-16 code units. When SonarQube supplies an analysis
timestamp, `lastAnalysisAt` contains the 24-character
`YYYY-MM-DDTHH:MM:SS±HHMM` value, such as `2026-12-04T14:52:00+0000`. Invalid
project metadata fails the whole read. Use generic CLI invocation, HTTP, or MCP
with the caller's runtime catalog. [Provider discovery](providers.md#runtime-discovery)

Broker authorizes the action and project before sending one
`GET /api/components/show` request. SonarQube must return a main project
component with the admitted key and qualifier `TRK`. If present, the
`ancestors` array must be empty. Each upstream response is capped at the
lower of 2 MiB and `limits.max_upstream_response_bytes`. The Broker makes a
single attempt.

### Failures

Errors carry sanitized messages. The Broker reports these outcomes for
`project.view`.

| Upstream outcome | Broker reason | Broker HTTP status |
| --- | --- | --- |
| Failed project proof or HTTP 400, 403, or 404 | `scope_unresolved` | 403 |
| HTTP 401 | `upstream_unauthorized` | 424 |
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
exercises project grant admission, project proof, and the result projection
through the production assembly. Qualify the deployed Server build and
service token with an authorized read of a private fixture project.

```bash
cargo test --locked -p agent-access-sonarqube
cargo test --locked -p agent-access --test sonarqube_smoke
```
