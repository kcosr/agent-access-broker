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

The read-only `project.view` action returns `projectKey`, `name`, and
`lastAnalysisAt` when SonarQube supplies an analysis timestamp. It is
available through generic CLI invocation, HTTP, and MCP using the caller's
runtime catalog. [Provider discovery](providers.md#runtime-discovery)

Broker authorizes the action and project before sending one
`GET /api/components/show` request. SonarQube must return a main project
component with the admitted key and qualifier `TRK`. If present, the
`ancestors` array must be empty. A failed project proof or a SonarQube HTTP
400, 403, or 404 at this step returns the same `scope_unresolved` denial.
Replies contain the projected fields and sanitized error messages. Each
upstream response is capped at the lower of 2 MiB and
`limits.max_upstream_response_bytes`. The Broker makes a single attempt and
rejects redirects.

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
