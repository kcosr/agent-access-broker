# Git HTTP Gateway

For opt-in proxy-attested authentication using a trusted identity fingerprint,
including administrator identity inventory and token-free Git access, see
[managed workspace identity](managed-identity.md). Explicit Broker access tokens
retain their existing authorization boundaries.
Normal Basic Broker-token requests can use the same gateway without trusted-caller headers.
Any context or fingerprint header requires a valid authorized caller credential,
even if token-free Git access is disabled. Header-free direct requests use the
configured conservative default or fail when context is required. Asserted callers
must supply context; fixed callers receive their configured context. A caller
credential alone does not replace a Git user's authentication. See
[trusted callers](trusted-callers.md) for the shared admission contract.
`X-Agent-Access-User` is rejected on Git; username assertions are HTTP MCP only.
The shared identity-access gate controls fingerprint Git access. Identity-token inventory removal
disables that token's fingerprint, while shared pause also blocks the human's username MCP
bindings. Disabling the human's identity token denies its fingerprint like an
unknown one (401 `gateway_auth_invalid`) and keeps the secret.
An opted-in gateway also admits a forwarded Broker-tools application key. It
rechecks full key activity and current application contexts, services and
read-only limits at admission and after waits. Shared pause stops that path;
changing the separate identity-token inventory does not. See
[forwarded application keys](applications.md#broker-tools-through-a-trusted-caller).
A [read-only identity path](managed-identity.md#read-only-paths) can fetch
(`repo.fetch` is classified as a read) but cannot push: `repo.push` is a write,
so both the receive-pack discovery GET and the receive-pack POST return 403
`service_action_denied` with reason `identity access is read-only` before the
command prefix or pack body is parsed and before any upstream credential is
resolved; the POST's unread body is only discarded (see
[refused pushes](#refused-pushes)). The denial's audit keeps the classified
repository scope. An explicit Basic Broker token keeps its own authority.
An issued agent token with `scopes.readOnly: true` also permits only granted
fetches and refuses receive-pack discovery/POST before parsing or forwarding,
using `service_action_denied` with message `broker token is read-only` and
`brokerToken` audit provenance. Current issuance permission does not affect
existing tokens. Direct-only caller secrets are invalid in the dedicated carrier here.

This document owns `[gateways]` entries with `kind = "git_http"`. Git HTTP
gateways are host-matched protocol surfaces on the gateway listener and are
used by ordinary Git clients. Shared provider concepts are in
[providers.md](providers.md); CLI credential and normal Git usage examples are in
[cli.md](cli.md).

Each `gateways.<name>` entry with `kind = "git_http"` becomes a host-matched
gateway service whose service name is the config key. It is not invoked through
`POST /v1/invoke` and there is no `agent-access git ...` wrapper. Users run
normal Git commands against a remote URL whose host matches one of the gateway's
`broker_hosts`, and the broker classifies the Git smart HTTP request into the
same service/action/scope policy model used by providers.

The shipped Broker assembly selects the linked `agent-access-git-http` module.
A custom assembly selects it with
`BrokerCompositionBuilder::gateway(&agent_access_git_http::GIT_HTTP_GATEWAY)`;
see [downstream assembly](downstream-assembly.md). Configuring `kind = "git_http"`
without that registration fails configuration validation. Each service uses the
strict `[gateways.<name>]` common settings and nested `[gateways.<name>.git]`
protocol settings. The module classifies Git requests and validates their
protocol data; the host owns caller identity, policy, credentials, transport,
limits and audit completion. The shared `git_repository` resource type also
serves GitLab REST and remains available independently of the Git module.

## Access surfaces and examples

Git HTTP gateways are used through ordinary Git smart HTTP clients. An
administrator supplies the gateway address and authentication setup. Gateways
and their policy actions are omitted from ordinary service/action lists and
describes over HTTP, CLI and MCP, and from invoke/send runtime specs. They remain
available in credential and OAuth setup, grants, token restrictions and audit.
Git smart HTTP reference discovery (`GET .../info/refs`) remains available to
authorized Git clients. The CLI can verify a credential and inspect resource
access when the gateway service ID is already known:

```bash
agent-access resource-access describe --service gitlab_git --action repo.fetch
# Verify your token for the gitlab credential connection through the gateway
agent-access --url http://127.0.0.1:8787 credentials verify gitlab --service gitlab_git --repository team/project
```

Explicit resource-access inspection still applies the caller's grants, context,
token restrictions and local credential readiness. Git smart HTTP reference
discovery (`info/refs`) is part of the Git protocol and remains available under
normal gateway authorization.

Git clients point at the gateway listener host, using
[native gateway HTTPS](operator-guide.md#listener-tls) or a TLS ingress that
routes to it. When prompted for HTTP Basic
credentials, use the configured username (`agent-access` by default) and an
`agent_invoke` broker token as the password:

```bash
git ls-remote https://git.example.com/team/project.git
git clone https://git.example.com/team/project
git -C project fetch origin
git -C project push origin HEAD:refs/heads/work/docs
```

Clone and remote URLs may include or omit the trailing `.git`. Both forms use
the same repository authorization and work for clone, fetch, and push. The broker
adds `.git` to the upstream repository path when needed; no configuration option
or Git `http.followRedirects` setting is required.

For normal unattended use, configure the native Agent Access credential helper
for the exact gateway host:

```bash
agent-access auth token set --token-stdin
git config --global --replace-all \
  credential.https://<brokered-git-host>.helper ""
git config --global --add \
  credential.https://<brokered-git-host>.helper \
  "!agent-access auth git-credential"
```

Replace `<brokered-git-host>` with the exact gateway hostname before running
these commands.

This is equivalent to:

```gitconfig
[credential "https://<brokered-git-host>"]
	helper =
	helper = "!agent-access auth git-credential"
```

The empty value resets helpers inherited for that URL. The Agent Access CLI then
returns username `agent-access` and resolves the password from its normal broker
identity-token sources. Git does not store a separate copy, so replacing the
token through `agent-access auth token set --token-stdin` takes effect on the
next Git command. Git requests to `store` or `erase` are consumed but do not
create, revoke, or clear Agent Access tokens; use `agent-access auth token clear`
to clear the configured token file. Because the helper's username is fixed, the
gateway must use `basic_broker_token_username = "agent-access"` (the default).

Never install this as a global unscoped helper:

```gitconfig
[credential]
	helper = "!agent-access auth git-credential"
```

The helper intentionally has no deployment hostname compiled into it. URL
scoping is therefore Git's boundary that prevents the broker token from being
offered to another HTTPS host. The helper still requires Git to supply nonempty
`protocol` and `host` fields so malformed requests fail closed.

The gateway listener is its own trusted-ingress surface. Its edge proxy must be a
[named trusted caller](trusted-callers.md). An asserted caller sends its private
`X-Agent-Access-Caller-Authorization` credential and replaces client context values
with one approved `X-Agent-Access-Context`. A fixed caller sends its credential and
omits the context header. Configure this separately from public `/v1` ingress;
that ingress does not protect the gateway port. The broker resolves
context before Basic-token lookup and policy planning, consumes the header
locally, and never forwards it to the upstream Git server. A token must allow
the resolved context as well as the gateway service, and the matching grant
must include that context.

An immutable token boundary may further limit the gateway to explicit actions
and resource/group reference selections. Tag creation requires both `repo.push`
and `repo.tag.create` in an explicit action list; a push-only token remains
branch-only even after its principal receives a tag grant. The broker checks
primary action ceilings before consuming a request body, then checks complete
push and supplemental authority after the bounded command preflight and before
opening the upstream connection. Current policy must
still independently authorize the operation; the token selector never creates
a grant or selects credentials.

## Actions and authentication

The gateway registers these policy actions when enabled in `[gateways.<name>.git]`:

| Action | Required scope type | Enabled by |
| --- | --- | --- |
| `repo.fetch` | `repository` | `allow_fetch = true` |
| `repo.push` | `repository` | `allow_push = true` |
| `repo.tag.create` | `repository` | `allow_push = true`; additionally requires `repo.push` on the same repository |

In the grant and token editors, select **Create tags** under
**Supplemental permissions** and select `repo.push` on the same repository.
The ordinary action columns' **All** and **None** controls leave this
permission unchanged. A read-only token cannot use either write.
`repo.tag.create` is a gateway action with `supplementalTo: "repo.push"`.
It uses the existing `git_repository` resources and
credential modes. A single grant may contain both actions, or separate grants
may supply them. Broker independently selects each action's ordinary winning
grant; both winners must select the same credential mode. A higher-ranked or
higher-priority incompatible winner cannot fall back to a lower compatible grant.
Mode mismatch returns HTTP 403 `service_action_denied` with “Required gateway
actions select incompatible credential modes.” before credential acquisition.

For example, these two managed grants allow Alice to push branches to A and B,
but create tags only in A. Assume the enabled resources `repo-a` and `repo-b`
select `team/project-a` and `team/project-b` in `internal`, the principal
`alice` exists, and `gitlab_git` has service credentials. Submit each object
separately to `POST /v1/admin/policy/grants`:

```json
{
  "grantId": "alice-push", "subjects": ["user:alice"], "service": "gitlab_git",
  "actions": ["repo.push"],
  "resources": {"resourceIds": ["repo-a", "repo-b"], "resourceGroupIds": []},
  "executionContexts": ["internal"], "credentialMode": "service", "status": "active"
}
```

```json
{
  "grantId": "alice-tags", "subjects": ["user:alice"], "service": "gitlab_git",
  "actions": ["repo.tag.create"],
  "resources": {"resourceIds": ["repo-a"], "resourceGroupIds": []},
  "executionContexts": ["internal"], "credentialMode": "service", "status": "active"
}
```

An explicit agent-token request can select both actions and both repositories:

```json
{
  "name": "git-work", "readOnly": false, "ttl": "1h",
  "allowedExecutionContexts": ["internal"], "allowedServices": ["gitlab_git"],
  "serviceRestrictions": {
    "gitlab_git": {
      "actions": ["repo.push", "repo.tag.create"],
      "resources": {"resourceIds": ["repo-a", "repo-b"], "resourceGroupIds": []}
    }
  }
}
```

The token resource restriction is service-wide; the tag grant supplies A-only
coverage. Neither grant implies fetch. Existing explicit token selections are
immutable: issue a replacement to add the tag action. Tokens following current
grants can gain it when policy changes. Token pickers show constituent permissions;
a tag-only grant or staged token selection is valid but does not authorize a push.
Effective token previews, My Access and known-service resource-access inspection
show the same-mode intersection. “Access coverage too complex to display” means
unknown coverage; it neither changes selections nor grants authority.

Git clients authenticate with HTTP Basic auth. The username must equal
`basic_broker_token_username` (default `agent-access`), and the password must be
a broker `agent_invoke` token. That broker token identifies the caller and is
checked before any upstream credential is selected. Explicit access inspection
through the public listener is context-specific too, so use the public trusted
entrypoint for the same execution context when checking repository access.

If the [identity store cannot verify the Broker token](http-api.md#broker-token-and-browser-session-availability),
the gateway returns HTTP 503 with `X-Agent-Access-Reason-Code: identity_unavailable`
and no `WWW-Authenticate` challenge. Git can reuse the same token after recovery
without asking the credential helper to erase it.

Every gateway response, including denials and upstream failures, carries
`Cache-Control: private, no-store` and `Pragma: no-cache`. The broker discards
upstream cache directives and `Expires`: repository discovery and other Git
responses must reach the broker for each caller's authorization decision.

## Paths, queries, and scopes

Supported Git smart HTTP routes are listed below. Each also accepts the
repository path without its trailing `.git`:

| Git request | Broker action |
| --- | --- |
| `GET /<repo>.git/info/refs?service=git-upload-pack` | `repo.fetch` |
| `POST /<repo>.git/git-upload-pack` | `repo.fetch` |
| `GET /<repo>.git/info/refs?service=git-receive-pack` | `repo.push` |
| `POST /<repo>.git/git-receive-pack` | `repo.push` |

The inbound `<repo>` path is decoded segment by segment, any trailing `.git` is
removed for policy matching, and the canonical repository fact is the
slash-joined path such as `team/project`. Encoded slash, encoded backslash, control
characters, dot segments, literal `%`, ambiguous interior `.git` repository
segments, malformed encoding, and invalid repository selector shapes are rejected
before upstream forwarding. Safe encoded characters are canonicalized before the
upstream URL is built, and discovery queries are reconstructed as exactly
`service=git-upload-pack` or `service=git-receive-pack`.

Upstream repository paths always end in `.git`, for discovery GETs and both
upload-pack and receive-pack POSTs. Any path prefix from `upstream_base_url` is
preserved: with `https://gitlab.example.com/git` as the base, either
`/team/project/info/refs` or `/team/project.git/info/refs` forwards to
`https://gitlab.example.com/git/team/project.git/info/refs`. This is the canonical
upstream format for every `git_http` gateway; the upstream must serve `.git`
smart HTTP endpoints. Redirects remain disabled (`redirect_policy = "none"`).

The gateway authorizes the canonical `repository` target through the same
`git_repository` resource entries used by GitLab REST. Exact selectors match one
path, namespace selectors match complete path segments including nested
subgroups, and all selectors match every repository. A selector for
`engineering/platform` covers `engineering/platform/api` but not
`engineering/platform-tools/api`. Group exclusions and token references use the
shared policy rules described in [resources.md](resources.md).

### Moved or renamed repositories

The gateway authorizes the repository path the Git client requests; it does
not look up the upstream project. GitLab serves a renamed, moved or
transferred project's repository at its old path, for fetch and push, until
another project, group or user takes that path, and only prints a message
asking to update the remote. A request for an old path is therefore
authorized as that old path: a resource entry or selector covering the old
path reaches the moved repository, while one covering only the new path
refuses the old remote. After a move, point remotes at the current path,
update or remove exact entries for the vacated path, and exclude it from
namespace and `all` selections that must no longer reach the moved
repository. GitLab REST instead
[authorizes the current path](providers-gitlab-rest.md#moved-or-renamed-projects).

## Push validation

For receive-pack POSTs, the broker parses the complete bounded command prefix
through its flush before resolving or sending upstream credentials. A tag create
is a validated `refs/tags/…` command with a zero old object ID and a nonzero new
object ID. It requires `repo.push` and `repo.tag.create` on the identical canonical
client-requested repository path. Branch-only pushes, receive-pack discovery and
exact flush-only probes require only `repo.push`.

Tag replacement, an update with equal nonzero IDs, and tag deletion always fail,
even with tag-create permission or `deny_delete_refs = false`. Both IDs zero is
malformed. Lightweight, annotated and signed tag objects, including tags pointing
to non-commit objects, are accepted; Broker keeps the pack opaque and does not
verify tag signatures. Signed push certificates remain unsupported.

The broker also refuses unsupported capabilities, ordinary ref deletion when
`deny_delete_refs = true` (the default), and configured `deny_ref_patterns`.
Tag replacement/deletion rules precede deny patterns; ordinary refs retain
deletion-before-pattern order. Structural validation completes before a retained
ref/capability refusal is used, so a later malformed command cannot supply a
partial inventory. A structurally complete inventory containing a tag create
requires the tag permission even when another command is locally refused. Host
authorization failures take precedence over local refusals. Structural failure
checks primary push authority without inferring a supplemental permission.

After preflight, one fresh policy snapshot supplies both decisions. Edits completed
during prefix reading affect that snapshot; later edits do not retroactively
invalidate its admitted decisions. Existing identity and credential checks still
apply. There is no guarantee that revocation stops an already admitted upload.
Read-only and other existing pre-body token refusals still do not poll the body.

Once all checks pass, one credential forwards the original whole POST exactly
once, including original command and pack bytes. A refused mixed branch/tag push
forwards none of it. Upstream may still partially apply an accepted multi-ref
request: local admission is not upstream atomicity, and the `atomic` capability
remains unsupported. Broker does not look up existing tags, split pushes or
retry pack POSTs; upstream's old-ID comparison handles concurrent creation.
Only the bounded command prefix is buffered; the remaining pack is streamed
under the request-body cap, idle timeout and total deadline.

Shallow clones may send leading `shallow` declarations before ref updates. The
broker validates their nonzero object IDs, includes them in the same prefix
limit, and forwards their original bytes unchanged. Malformed declarations,
declarations after a ref update, and prefixes without ref updates are rejected.

The one exception is Git's large-push probe. Before streaming a push request
larger than its `http.postBuffer` (1 MiB by default), Git sends a receive-pack
POST whose whole body is the flush packet `0000`. The broker accepts a body that
is exactly those four bytes followed by the end of the request, and treats it as
a push: it goes through the same authentication, invocation limit, read-only,
token caveat and `repo.push` grant checks, so a caller who cannot push gets the
push's refusal for the probe. It names no refs, so ref rules have nothing to
check. An accepted probe is forwarded upstream with the push's credential and
the upstream's answer is returned to Git. Its audit records carry
`providerAudit.git` with an empty `updates` list and `probe: true`. A flush
packet followed by any other byte is still rejected as a prefix without ref
updates (`git_pkt_line_malformed`).

### Refused pushes

When the broker answers an admitted pack POST before reading all of its body,
such as a push refused after its command prefix, by policy or by a read-only
path, or one whose upstream request failed or refused it before the whole pack
was sent, an HTTP/1.1 connection keeps reading and discarding the rest of the
body after the response. When the upstream request still holds the pack at
that point, the connection waits for it to let go, within the same bounds,
and then discards the rest; at the five-second limit it stops that request,
which forwards nothing more. The discarded bytes are never parsed or forwarded.
Discarding stops once 8 MiB have been read (the received frame that crosses
8 MiB is read whole), five seconds after the response or at the body deadline,
whichever comes first, and the request keeps its global and per-principal
concurrency slots until then. An upstream that answers successfully before it
has read the whole pack keeps receiving it until the push completes, and the
request keeps its slots until its response ends. When the rest of the body
arrives within those bounds, a Git client still sending its pack, or an HTTP
intermediary relaying it, reads the refusal instead of meeting a reset, and the
connection stays open. Otherwise the connection closes with the body unread, and
such a client can still see a transport error instead of the response. Refusals
before admission, including authentication, concurrency, rate and queue limits,
never read the body; a large push refused there can end in a closed connection
before the client reads the response. Git reports a failed pack POST by its HTTP
status, for example `error: RPC failed; HTTP 403`, without the gateway's message
line; the audit record carries the reason. Missing tag permission and incompatible
winning modes remain HTTP 403 host authorization failures. Native Git can also
show disconnect noise or `Everything up-to-date` while exiting nonzero; that text
does not prove success. Check the command exit status and correlate its Broker
request ID with the audit reason, primary `matchedGrant` and supplemental
`requiredActions`. No readable per-ref denial is promised for missing authority.

## Request representation headers

Upload-pack POSTs may carry a single `Content-Encoding: gzip` header. The broker
forwards that header upstream as canonical `gzip` and treats the request body as
opaque Git protocol bytes; it does not decompress, inspect, or rewrite the
upload-pack body. The configured request-body cap applies to the transmitted
compressed bytes, and any upstream decoded-size limits remain the upstream
server's responsibility.

After protocol inspection, pack POSTs discard trailing HTTP metadata without
changing or replaying their data bytes. Trailer fields never reach the upstream.

Discovery GET requests and receive-pack POSTs reject `Content-Encoding` after
the gateway request is authenticated and action-scoped, but before credentials
are resolved. Receive-pack compression is not supported because push bodies must
be parsed for ref and capability policy before upstream credentials can be used.
Any gateway request with a `Trailer` header is rejected before forwarding.

## Credentials, limits, and audit

Credential mode comes from the matched grant, as with providers. A `service`
gateway credential is shared for the gateway service. A `per_user` gateway
credential is what the gateway's
[credential connection](configuration.md#credential-connections) selects for
the calling principal: their stored token, or their OAuth connection when the
connection uses OAuth for them (see [OAuth connections](#oauth-connections)).
The gateway can have its own connection, whose `token_profiles` lists
`git-basic-api-token`, `git-bearer-token` or both (the gateway declares both,
so its own connection needs the list), or share another service's, such as the
`gitlab` connection of GitLab REST, so that one stored token or one OAuth
connection serves both. A connection shared with GitLab REST needs no list:
`gitlab-access-token` is the only type both accept. It cannot share a connection that lists a
route-bound profile, which only its declaring provider may present, such as
any Atlassian profile (`atlassian-api-token`, `atlassian-scoped-api-token`,
`atlassian-bearer-token`): validation rejects that connection, and forwarding
and verification refuse such a token before anything is sent. The self-service credential verifier checks
stored tokens; it requires a repository that the principal can fetch and uses
`streaming_idle_timeout_ms` for stalled upstream discovery headers or body
reads. A gateway with `allow_fetch = false` has no eligible credential-verification
probe. Token storage and OAuth connection setup remain available according to
the connection configuration.

The gateway presents a `basic_api_token` credential (a service credential, or a
basic-kind profile such as `git-basic-api-token`) as HTTP Basic with its own
stored username. It presents a `bearer_token` credential (a service credential,
or a bearer-kind profile such as `git-bearer-token` or `gitlab-access-token`)
as the gateway's `upstream_token_auth` setting selects:

| `upstream_token_auth` | Upstream header |
| --- | --- |
| Absent, or `{ scheme = "bearer" }` | `Authorization: Bearer <token>` |
| `{ scheme = "basic", username = "<name>" }` | `Authorization: Basic <base64 of name:token>` |

The setting applies to service and per-user bearer-kind credentials and to
OAuth access tokens alike; a basic credential keeps its stored username under
either scheme. `username` is
required with `basic` and rejected with `bearer`, and must be 1 to 64 printable
ASCII characters without a colon. Under `basic`, a token that is empty, longer
than 32,768 characters, or contains a space or other character outside visible
ASCII fails the request with `credential_invalid` before anything is sent.
Credential verification presents the credential exactly as forwarded requests
do.

GitLab's Git HTTP endpoint accepts only Basic credentials. With an access token
any non-empty username works, and `oauth2` is GitLab's convention; avoid
usernames GitLab treats specially, such as `gitlab-ci-token`. Either setup works
for a GitLab upstream:

- **A basic credential**: a `basic_api_token` service credential, or a
  gateway connection with the profile `git-basic-api-token`, holding the access
  token with any non-empty username, such as `oauth2`. A GitLab deploy token
  requires its own username, so use this setup for deploy tokens.
- **A bearer-kind credential presented as Basic**: a `bearer_token` service
  credential, or a connection with a bearer-kind profile, with the gateway set
  to `upstream_token_auth = { scheme = "basic", username = "oauth2" }`. Users
  store only the token. Sharing GitLab REST's `gitlab` connection gives each
  principal one GitLab token for REST and Git.

```toml
[gateways.gitlab_git]
kind = "git_http"
# ... broker_hosts, upstream_base_url and the other gateway keys
credential_modes = ["service", "per_user"]
upstream_token_auth = { scheme = "basic", username = "oauth2" }

[credentials.service.gitlab_git]
type = "bearer_token"
token_ref = "env:GITLAB_GIT_TOKEN"

# The connection GitLab REST also consumes (see providers-gitlab-rest.md),
# whose only possible type is gitlab-access-token.
[credentials.connections.gitlab]
display_name = "GitLab"

[credentials.per_user.gitlab_git]
type = "connection"
connection = "gitlab"
```

Grants stay per service: a GitLab REST grant does not authorize `repo.fetch`,
and the gateway's grants do not authorize GitLab REST actions.

Gateway responses are raw Git smart HTTP streams, not broker JSON envelopes.
That protocol passthrough behavior is unchanged by the Jira, Confluence, and
GitLab REST validation-message policy: upstream Git HTTP responses remain
bounded protocol responses and are not parsed into sanitized REST validation
messages. Broker-generated classifier, policy and credential failures remain
the plain-text gateway errors described in this document: one line with
`Content-Type: text/plain; charset=utf-8`, which Git shows as `remote:` output
when ref discovery fails. An upstream HTTP 429 is passed through
with its status; the Broker forwards the upstream `Retry-After` only as bounded
whole seconds (at most one day) and drops invalid values. The request's
terminal audit record reports `decision = "error"`,
`reasonCode = "upstream_rate_limited"`, `upstreamStatus = 429`, and
`providerAudit.gateway.phase = "failed"` rather than a completed allow.
Self-service credential verification that the upstream throttles returns
`upstream_rate_limited` with the same bounded wait.

Request and response byte caps inherit the global limits unless overridden on
the gateway. Inbound pack uploads have a total body deadline of
`limits.request_body_timeout_ms` (default five minutes), measured from ingress
admission;
continued progress does not extend it. Both uploads and downloads remain bounded
by `streaming_idle_timeout_ms` for stalled request uploads, upstream response
header waits, and response body streaming, plus byte caps, rate limits, and
concurrency limits. Downloads have no total transfer deadline.
Declared request lengths above the cap are refused before upstream dispatch.
An unfinished upload after dispatch records a partial or uncertain upstream
outcome. An existing upstream denial or error retains its decision and reason;
an otherwise successful transfer becomes an error. When response headers are
still pending, streamed body read and byte-cap failures return HTTP 502;
transport timeouts retain HTTP 504. Confirmed connection failures before any
byte handoff do not imply uncertain execution. The broker never retries a pack POST.

`git-upload-pack` and `git-receive-pack` POSTs are service invocations: each
POST is counted once against the caller's per-principal limit for the gateway's
service name (for example `gitlab_git`), after gateway authentication and
before token caveats, policy, credential selection, or any upstream request.
Only ref discovery (`GET .../info/refs`) is not counted. Every pack POST
counts, so one Git command usually costs more than one request:

- A protocol v2 fetch or clone (the default for current Git) sends a
  `command=ls-refs` POST, then one `command=fetch` POST per negotiation round.
  A protocol v2 `git ls-remote` sends the `ls-refs` POST.
- A protocol v0 or v1 fetch sends one upload-pack POST per negotiation round;
  its `git ls-remote` uses only discovery and is not counted.
- A push sends its receive-pack POST, preceded by a small
  [probe POST](#push-validation) when the request is larger than the client's
  `http.postBuffer`.

Size gateway limits for several POSTs per Git command. The built-in default
(100 per `1m`) leaves room; when lowering it, allow at least three or four
POSTs for each fetch, clone, or push expected in one window, plus more for
repositories whose fetches need several negotiation rounds. With no waiting,
a limit of 1 prevents protocol v2 fetches: the `ls-refs` POST spends the window
before the fetch POST. A positive `max_wait` can admit later POSTs after the
window allows them, subject to client and ingress deadlines. Set a gateway-specific
value with
`[limits.invocations.services.<gateway>]`; see
[configuration](configuration.md#service-invocation-limits). An optional
`[limits.invocations.aggregate.<gateway>]` requests/window pair caps pack POSTs
across all principals using that gateway service ID. Both personal and shared
allowances must permit admission; a personal override cannot bypass the shared
cap. Ref discovery remains uncharged. Waiting uses one budget and fair turns
among eligible personal FIFOs. It occurs before
consuming or forwarding the pack, retains existing request slots, and shares
the original ingress body deadline. Observed pending cancellation removes the
request without a charge or dispatch; delayed disconnect detection means a
client timeout alone cannot prove a push was not applied.

Configured personal allowances remain visible in `/v1/me.serviceLimits` and
administrator service-limits routes. Gateways are excluded from ordinary
service describe, so callers cannot observe live pack-POST queues or admission
estimates through HTTP, CLI or MCP discovery.

If that body deadline has already elapsed during initial admission, before a
rate grant or queue insertion, the pack POST returns HTTP 400
`gateway_request_body_denied` with the existing plain-text timeout error and
`X-Agent-Access-Reason-Code` header. This applies before, during or just after
the initial rate-settings read. No rate unit is charged; audit carries
`executionState: "not_dispatched"`, `retrySafe: true` and `deadlineKind: "body"`.
Git receives no JSON result. The status/reason alone is not proof of nonapplication;
use correlated audit evidence when needed. This proof covers only this attempt,
and any later attempt still depends on current identity, configuration and policy.

A refused or expired queued pack POST returns HTTP 429 with whole-second
`Retry-After`, `X-Agent-Access-Reason-Code: rate_limited`, and a plain-text message
identifying the effective rate, configured wait, limiting deadline, pending
count and next unreserved admission. Retry timing honors accepted waiters; do
not repeat still-pending calls. A future projected FIFO turn that cannot fit the
remaining deadline also uses this 429 outcome. The rejection is audited with the
resolved principal, the real gateway action, and `providerAudit.rateLimit`, whose
`limitScope` distinguishes `principal` and `service`. New contention can make
a queued POST infeasible and remove it with 429 before its unchanged deadline.

Credentialed forwarding submits `providerAudit.gateway.phase = "started"`
before sending upstream credentials. The separate terminal record carries
upstream status, duration and response byte metadata. Both submissions are
best effort. The broker attempts the terminal record even if the start was
lost. Request capacity remains held until response delivery and request
upload, including any bounded disposal, have finished. An upstream
that completes a 2xx response early can still leave an unfinished upload: if that
upload later fails, the terminal transfer audit is failed and preserves the
received `upstreamStatus`. The gateway does not replay the request after this
failure. Classifier denials before a gateway action is known use the synthetic
non-grantable action `gateway.classify`.

An admitted receive-pack POST keeps top-level action `repo.push` and one counted
admission regardless of tag count. A forwarded POST uses one credential binding
and one start/terminal lifecycle; pre-dispatch refusals acquire no credential.
The host-owned top-level `requiredActions` array contains at most one
supplemental result: `action`, `decision`, optional `reasonCode`, `matchedGrant`
(with grant identity/version), selected `credentialMode`, and `policyGeneration`.
It appears when the supplement was evaluated, including post-preflight denial
and started/terminal events; incomplete inventory asserts no supplemental decision.
The primary grant and credential fields keep their meaning, and a mode mismatch
never records a second credential. Protocol audit cannot overwrite this evidence.
Independent probes and follow-on requests retain their own request IDs and counts.

## OAuth connections

When the gateway's credential connection sets `oauth`, people (`user`
principals) present their OAuth connection to that registration and never a
stored token; service accounts and `system` principals store tokens of the
connection's `token_profiles`, and have no method without it, as
[oauth.md](oauth.md#credential-connections-and-shared-registrations) describes. A gateway whose `credential_modes` include `per_user` accepts
delegated credentials, so `config validate` accepts it on an OAuth connection
whose registration grants access to the gateway's `upstream_base_url`
instance; for a `gitlab` registration, that is the profile's `target`. For
GitLab, people connect once for GitLab REST and Git:

```toml
[credentials.connections.gitlab]
display_name = "GitLab"
token_profiles = ["gitlab-access-token"]   # service accounts' tokens
oauth = { registration = "gitlab", profile = "default" }

[credentials.per_user.gitlab_git]
type = "connection"
connection = "gitlab"

[gateways.gitlab_git]
kind = "git_http"
upstream_base_url = "https://gitlab.example.com"
credential_modes = ["per_user"]
upstream_token_auth = { scheme = "basic", username = "oauth2" }
# ... broker_hosts and the other gateway keys
```

Each Git HTTP request, ref discovery (`GET .../info/refs`) or pack POST, is
its own operation with its own OAuth lease and recovery budget. The gateway
acquires the caller's access after policy admits the request, then, immediately
before sending it, revalidates the access, renewing it when stale, and pins it
to the gateway's own `upstream_base_url` instance and the permission profile's
audience. It presents the access token as token material through
`upstream_token_auth`: with `{ scheme = "basic", username = "oauth2" }`,
GitLab receives `Authorization: Basic <base64 of oauth2:access-token>`.

When the upstream answers OAuth access with HTTP 401:

- **Ref discovery recovers once.** The gateway replaces the access, reusing a
  successor another request already obtained or refreshing, and sends the
  discovery request once more. A second 401 rejects the renewed access too.
- **Pack POSTs are never replayed.** For `git-upload-pack` and
  `git-receive-pack`, the gateway marks the access it presented as rejected,
  so the next request renews it, and fails the request without resending its
  body.

The gateway then answers HTTP 403 with
`X-Agent-Access-Reason-Code: credential_invalid` and a plain-text line naming
the portal reconnect, for example `GitLab rejected the connected account's
access and the Git request was not replayed; retry, and if it is rejected
again, reconnect it under My access > Credentials in the Agent Access Broker
portal`. It answers the same way when the connection needs reconnecting: the
person has not connected the account, a refresh was rejected with
`invalid_grant`, or a refresh's outcome is unknown, for example after a lost
response. Once the connection needs reconnecting, requests fail without
reaching the upstream Git endpoint, and the line reads `GitLab has no usable
connected account; connect or reconnect it under My access > Credentials in
the Agent Access Broker portal, then retry`, naming the connection's display
name. The gateway never answers these cases with 401, so Git neither prompts
again nor asks its credential helper to erase the Broker token; Git shows the
line as `remote:` output when ref discovery fails. A refresh another Broker
process is running (`concurrency_limited`) and a throttled refresh
(`upstream_rate_limited`, with `Retry-After`) answer HTTP 429, so the request
can be retried. A static credential's upstream 401 still passes through
unchanged.

GitLab invalidates both earlier tokens on every refresh, with no grace period,
so a request in flight while another request refreshes can meet a revoked
token. Ref discovery recovers with the successor; a pack POST fails with the
403 above and succeeds when Git is run again.

Audit records of a request on a personal credential connection carry
`credentialConnection` and `providerAudit.gateway.credentialMethod`, `oauth`
or `token`. Credential verification applies to stored tokens only; an OAuth
connection shows its state in the portal and is exercised by use.

## Deployment validation

Validate discovery and fetch against an authorized disposable repository through
the actual gateway ingress, using its URL-scoped credential helper. Check denial
for another repository and, when configured, a token or context outside its grant.
An authorized push test needs a throwaway branch: verify its ref changes, the
configured protected/delete/tag restrictions and terminal audit outcome, then
remove the branch through an authorized upstream cleanup path. With an OAuth
connection, fetch as a person who connected their account and as one who has
not, and check the second gets the 403 naming the portal reconnect without Git
prompting for credentials.

Exercise the installed proxy/TLS chain and invocation limits with ordinary Git,
since one command can issue multiple pack requests. A REST provider smoke cannot
validate this dedicated listener. Record whether fetch, push, trusted-caller and
token-free identity paths were tested; enable only the intended gateway actions.
