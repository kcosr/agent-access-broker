# Applications

An **application** can obtain a short-lived Broker token on a person's
behalf. The application opens a browser, the person signs in to the Broker
and approves, and the application exchanges the approval for a token.

- A **confidential client** can hold a client secret, such as a server-side
  job runner. It authenticates with HTTP Basic and can use its refresh token
  to obtain Broker tokens or access keys.
- An **installed application** is a public client, such as a program on the
  person's computer. It supplies a client ID and uses the authorization code
  and PKCE verifier to obtain a Broker token and a rotating refresh token.

In this document an *application* is the inbound client and an *application
access* is one person's approval of it. A *grant* is a sign-in under that
access and holds its refresh token. The Broker's outbound accounts at provider
services are called [credential connections](providers.md).

The Broker is the OAuth 2.0 authorization server. Both kinds of client use
authorization code with PKCE (S256). Operators can list clients individually
or allow unlisted installed applications under shared limits.

## What a connected application can do

A Broker token minted for an application is an ordinary `agent_invoke` token owned by the
person. It works on every path (HTTP API, CLI, MCP, Git gateway) and
is limited exactly as an issued agent token is:

- The person's current service grants decide what it may do. Connecting grants nothing.
- `allowedExecutionContexts` is the application's
  `allowed_execution_contexts`. List every execution context in which the
  application's tokens will be presented, by the application itself and by
  the agents it starts: a request in any other context is refused.
- `allowedServices` is the application's `allowed_services` when set.
- `readOnly` is true when the application's level is `read_only` **or** an
  administrator made this person's access read-only. Either one narrows; no
  setting widens the other.
- It expires `access_token_ttl` after it is minted.

Connecting is its own permission. A person can approve an application
independently of their agent-token issuance and self-service settings.
See [account roles and settings](roles.md).

A confidential registration can also name access key types. It can then
refresh for an `aab_ak_` key for a resolving service. Minting a usable key
requires a usable username and at least one type the person is eligible for.
A Broker-tools key also supports forwarded Broker access.
See [access key minting](#access-key-minting) and
[forwarded Broker access](#broker-tools-through-a-trusted-caller).

## Registering an application

Applications are operator-approved in the Broker's TOML and take effect at
startup and reload, like trusted callers:

```toml
[applications.example-runner]
display_name = "Example Runner"
client_secret_ref = "file:/etc/agent-access-broker/secrets/example-runner-client-secret"
redirect_uris = ["https://runner.example.test/auth/broker/callback"]
connect = "read_write"                    # none | read_only | read_write
allowed_execution_contexts = ["default"]
# access_key_types = ["inference"]        # IDs configured under access_key_types
access_token_ttl = "8h"
refresh_idle_ttl = "90d"
```

`client_type` defaults to `"confidential"`. Set `client_type = "public"`
for an installed application, and omit `client_secret_ref` and
`access_key_types`.

```toml
[applications.example-editor]
display_name = "Example Editor"
client_type = "public"
redirect_uris = ["http://127.0.0.1/callback", "http://localhost/callback"]
connect = "read_only"
allowed_execution_contexts = ["default"]
access_token_ttl = "8h"
# client_id_url = "https://editor.example.test/oauth/client.json"
```

The registration ID (`example-editor` here) is the client's OAuth
`client_id` when `client_id_url` is omitted. With `client_id_url` set,
the client sends that exact address and the Broker uses the registration
ID for access entries and audit. An installed application can omit
`redirect_uris` to allow any local return address. Set the list to restrict
local returns or allow a particular HTTPS return address.
See [configuration](configuration.md#applications) for prerequisites,
client address rules and limits.

`connect` sets the level for everyone using the registration.

| Level | Effect |
| --- | --- |
| `none` | Approval and minting are disabled. |
| `read_only` | Broker tokens and forwarded Broker access are read-only. |
| `read_write` | Broker tokens and forwarded Broker access follow the person's service grants, unless an administrator made that person's access read-only. |

A changed registration applies at startup and at the reload that admits it.
As soon as the new configuration is active, and before any further token is
minted, the Broker ends every live Broker token the registration would no
longer mint:

- all of the application's Broker tokens when it is removed or its level becomes
  `none`;
- its write-capable tokens when its level becomes `read_only`;
- every token whose execution contexts or services are not the
  registration's current `allowed_execution_contexts` and `allowed_services`;
- the tokens of a grant created under a different `client_type` or
  `client_id_url`. Reconciliation keeps the grant. A renewal under the
  changed registration cannot use it, so the person signs in again.

The same reconciliation ends application keys when the registration is
removed, its level becomes `none` or the key's grant no longer belongs to
the configured client. Resolution and forwarded-key admission use the
current read-only setting, contexts, services and key types. The reconciliation
result and credential-ending audit records count both kinds of ended
credential in `revokedTokens`. `liveTokenCount` counts unrevoked,
unexpired Broker tokens and application keys.

The same client can continue to refresh a usable grant under changed limits
as long as the registration permits connecting. Reconciliation preserves
tokens whose caveats still meet the new terms, including read-only tokens
when the registration allows writes. It runs after a configuration takes
effect. If reconciliation fails, the reload succeeds and reports
`applicationTokens.status: "failed"`. New tokens follow the new
registration, and the next reload or restart retries reconciliation. Key
lookup checks the current registration even if reconciliation failed. Startup
stops if this step fails, so it never serves with a token the configuration
no longer grants.
Removing a registration keeps each person's access row, shown to
administrators as unavailable. An existing confidential refresh token can
work again if the same confidential client is registered again. Pending
requests and unexchanged codes become invalid when the stored client ID
resolves to a different application or type, or the current registration
no longer accepts the return address.

### Unlisted applications

Set `[unlisted_applications].enabled = true` to allow installed applications
whose client IDs are unclaimed. All such clients use the shared application
**Unlisted applications** (`~unlisted`) and the limits set by that table.
Each person has one access for the shared application. The person's Enabled
and Read-only settings apply across their unlisted sign-ins. That access
holds up to 64 sign-ins, each with up to 16 live Broker tokens. See
[configuration](configuration.md#unlisted-applications).

A client ID resolves by the same rule at authorization, token exchange,
renewal, revocation and when checking pending requests and codes.

1. An exact match for a registration's `client_id_url` uses that registration.
2. A registration's ID uses that registration if it accepts the ID. When the
   registration sets `client_id_url`, the registration ID is refused and
   cannot match the shared application. A registration set to
   `connect = "none"` blocks sign-in under its accepted client ID.
3. With unlisted applications enabled, an otherwise unclaimed ID uses the
   shared application if it has one of the forms below. Otherwise the ID is
   unknown. The shared application's internal ID `~unlisted` is never a
   client ID.

| Client ID form | Requirements |
| --- | --- |
| Typed ID | 1 to 64 ASCII letters, digits, dots, underscores or hyphens. Prefixes `aab_`, `aac_` and `aar_` are reserved for credentials. |
| Client address | Canonical HTTPS URL up to 512 bytes, with a DNS host without a trailing dot and a path other than `/`. Credentials and fragments are refused. Its origin must differ from the portal and MCP origins. |

The client ID is an assertion the program supplies. The Broker uses the
exact ID for matching and does not contact the client address. An unlisted
application can return only to `http` on `127.0.0.1`, `[::1]` or `localhost`.
The return can use any port, path and query, with no credentials or fragment
and a maximum of 2,048 bytes. Invalid return addresses produce an error page
with no redirect.

Each unlisted sign-in records its exact client ID. A code presented under
a different client ID fails without spending the code. A refresh token
presented under a different client ID returns `invalid_grant` and leaves
the sign-in and its credentials intact. Both forms of token revocation
also require the exact ID of the sign-in that minted the credential.

Switching off unlisted applications, either by setting `enabled = false`
or removing the table, prevents new approvals and refreshes. Reconciliation
ends the shared application's live Broker tokens with reason
`connecting_disabled` and keeps the sign-ins. The access still has the name
**Unlisted applications**, type `public` and level `none`. While it is off,
the sign-ins keep their last-use times and have no idle expiry or lapse
purge. Switching it back on applies the current `refresh_idle_ttl` to the
retained last-use times. Grants within that limit can refresh again if the
client and access remain eligible. Narrowing the shared limits reconciles
credentials the same way as for a registration. If an unlisted client ID
becomes a registration's ID or client address, its old sign-ins cannot renew
and reconciliation ends their Broker tokens with reason `client_changed`.
The token endpoint returns
`invalid_client` if the ID no longer identifies an installed application
that accepts it, or `invalid_grant` if a public registration accepts it.
The person signs in again under the registration. Pending requests and
unexchanged codes for an unlisted client fail their binding check when it
becomes listed or when unlisted applications are switched off.

## The flow

An installed application starting with an HTTP MCP address can discover the
authorization server and its endpoints through the 401 challenge. See
[MCP sign-in](mcp.md#sign-in-from-an-mcp-client).

1. The application sends the person's browser to the authorization endpoint.
2. The Broker validates the request, stores it for 10 minutes and redirects
   the browser to the portal page `/ui/authorize/<request-id>`. A person who
   is not signed in signs in first and returns to that page.
3. The approval page shows the level and signed-in account and offers
   **Approve** and **Cancel**. It shows a listed application's name and,
   for a confidential client, its configured access key types. For a
   listed installed application it shows the return host, whether the
   return is local, and the registered client address when present. For
   an unlisted program, it asks **Connect a program that is not listed?**
   and shows the local return host and the exact **Client ID (not verified)**.
   A person who may not connect sees the reason and can return to the program.
4. The Broker returns the browser to the application's redirect URI with
   `iss` and either a one-use code or `error=access_denied`. The code is
   valid for 60 seconds for a confidential client and five minutes for an
   installed application. If the installed client asks for the return address
   from a browser on another machine, copy the full address back into that
   client within those five minutes.
5. The application exchanges the code and PKCE verifier for a Broker token
   and a refresh token. A confidential client authenticates with its secret.
   An installed application supplies its client ID.
6. Either client can obtain another Broker token with its refresh token.
   An installed application saves the refresh token returned with each
   answer. A confidential client may instead select an access key resource
   and continues using its original refresh token.

An existing sign-in keeps working while a new code awaits exchange.
Exchanging a confidential client's code replaces every prior grant on the
access, ends their credentials and cancels its other outstanding codes.
Exchanging an installed application's code adds a grant alongside
the others. At 64 grants on that access, the exchange ends the least
recently used grant and its Broker tokens in the same transaction. This
is ordered by earliest last use, earliest creation, then lowest grant ID.
A new grant's last use is its creation time. Both kinds of exchange
preserve the access ID and settings.
See [managing access](#managing-access).

## Wire contract

The authorization server's endpoints are on `browser_auth.public_origin`.
Its metadata publishes the endpoint URLs and accepted client authentication
methods. The separate protected resource documents are served on the MCP
address's origin. See [protected resource metadata](mcp.md#protected-resource-metadata).

### Metadata

`GET /.well-known/oauth-authorization-server` returns 200 with
`Cache-Control: no-store` while any application is registered or unlisted
applications are enabled, and 404 otherwise. No authentication is required.
This example includes an installed application registered with a client address.

```json
{
  "issuer": "https://broker.example.test",
  "authorization_endpoint": "https://broker.example.test/v1/applications/authorize",
  "token_endpoint": "https://broker.example.test/v1/applications/token",
  "revocation_endpoint": "https://broker.example.test/v1/applications/revoke",
  "introspection_endpoint": "https://broker.example.test/v1/applications/introspect",
  "access_key_resource": "urn:agent-access-broker:access-key",
  "access_key_broker_tools_resource": "urn:agent-access-broker:access-key:broker-tools",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
  "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
  "introspection_endpoint_auth_methods_supported": ["client_secret_basic"],
  "authorization_response_iss_parameter_supported": true,
  "client_id_metadata_document_supported": true
}
```

Both access-key resource URIs and
`authorization_response_iss_parameter_supported: true` are always advertised
in this document. The `issuer` matches `iss` on authorization returns and
the issuer in MCP's protected resource documents. Token and revocation
metadata include `none` while an installed application is listed or
unlisted applications are enabled.
`client_id_metadata_document_supported: true` is present while a
registration has `client_id_url` or unlisted applications are enabled. This
flag advertises that a client address can be used as a client ID. A
registration with `client_id_url` accepts only the exact configured address.
The Broker does not read a document at the client address. These capabilities
follow the active configuration after reload.
Introspection accepts only `client_secret_basic`. The MCP `broker` scope is
published in the protected resource documents. Client registration is
configured by the operator.

### Authorization request

A full-page browser `GET` of the authorization endpoint requires
`response_type=code`, `client_id`, `redirect_uri`, `code_challenge` and
`code_challenge_method=S256`. The challenge is the unpadded base64url
SHA-256 of the verifier (43 characters). The query is limited to 16 KiB,
with a 4 KiB limit per parameter. Unrecognized parameters are ignored.

Return addresses match exactly for confidential clients. A public
registration with `redirect_uris` accepts local HTTP returns whose host,
path and query match a listed address. The port can differ or be absent.
Each host form is matched separately. An HTTPS address must be listed and
match character for character. A public registration with no
`redirect_uris`, or any unlisted application, accepts any local address
under the [local return rules](#unlisted-applications). The approval and
exchange recheck the current return rules before proceeding.

Confidential clients supply `state` with 1 to 512 printable ASCII
characters. Installed applications can omit `state` and can send up to
1,024 printable ASCII characters when they include it. An empty value is
invalid. Confidential authorization requests with `scope` receive
`invalid_scope`. An installed application can send any `scope` value
within the parameter limits. Its token response supplies the one granted
scope, `broker`, which adds no access restriction.

An installed application can include `resource` to record its MCP address
with the sign-in. An invalid value returns `invalid_target`. See [MCP resource](#mcp-resource).

An unknown client ID, an unmatched `redirect_uri`, or a repeated or
oversized parameter produces an HTML error page (400). An unknown ID is
shown as plain text under **Client address** only if it meets the
[client address rules](#unlisted-applications). Other outcomes sent to the
validated return address carry
`iss` with the value of the metadata document's `issuer`, either `code` or
`error`, and the request's `state` when valid and present. Error codes
include `access_denied` for cancellation, `invalid_request` for a missing
or malformed parameter, and `server_error` for a server failure.

#### MCP resource

At authorization, code exchange or renewal an installed application can supply
`resource` equal to `[mcp].public_url`, optionally followed by
`/{service}` for a syntactically valid service name. The Broker ignores
scheme and host case, one trailing slash and the query. Fragments and other
addresses return `invalid_target`. On renewal the Broker classifies the
refresh token before enforcing the resource check. The grant records the
resource from the authorization request without its query. This value
describes the sign-in. The token works within the registration's and
person's limits on every supported Broker path.

### Token endpoint

`POST` with `Content-Type: application/x-www-form-urlencoded`. The
Broker identifies the client before inspecting a code or token.

| Request | Client identification |
| --- | --- |
| An `Authorization` header | The header must be HTTP Basic with the form-encoded confidential client ID and secret (RFC 6749 section 2.3.1). A missing or invalid Basic credential returns 401 `invalid_client` with the Basic challenge. After valid authentication, a form `client_id` or `client_secret` returns 400 `invalid_request`. |
| No `Authorization` header | A non-form, malformed or oversized body, or a `client_secret` field of any value, returns 400 `invalid_request`. A form without `client_id` returns 401 `invalid_client` with the Basic challenge. A `client_id` that does not name an installed application returns 400 `invalid_client`. |

#### Confidential clients

- `grant_type=authorization_code&code=...&redirect_uri=...&code_verifier=...`
- `grant_type=refresh_token&refresh_token=...`
- `grant_type=refresh_token&refresh_token=...&resource=...` for an access key.

A code exchange requires `redirect_uri` and refuses `resource` with
`invalid_request` before consuming the code. A refresh with no `resource`
mints a Broker token. A refresh with an access-key resource mints that type
of key. The successful Broker-token response has status 200 and
`Cache-Control: no-store`.

```json
{
  "access_token": "aab_ai_...",
  "token_type": "Bearer",
  "expires_in": 28800,
  "refresh_token": "aar_...",
  "principal_id": "usr-11111111-2222-4333-8444-555555555555",
  "principal_name": "Alex Example",
  "read_only": false
}
```

The code exchange supplies a non-rotating `refresh_token`. Each successful
refresh mints a new independent credential. A confidential refresh token
can work again after some `invalid_grant` responses, for example when an
administrator re-enables the access.

#### Installed applications

Use `grant_type=authorization_code` with the form fields `client_id`,
`code` and `code_verifier`. The Broker accepts an optional
`redirect_uri`, which must equal the authorization request's full return
address, including the port. It accepts any `scope` value within the size
limit and ignores unrecognized parameters. An optional `resource` uses the
[MCP address rules](#mcp-resource). An access-key resource returns
`invalid_target`.

To renew, send `grant_type=refresh_token` with `client_id` and
`refresh_token`. Renewal accepts the same optional `scope` and `resource`
as code exchange. The token endpoint validates any supplied `resource`.
The grant retains the resource from its authorization request.
For unlisted applications, exchange and renewal must present the exact
client ID used to authorize that sign-in.

A successful exchange or renewal returns status 200 and
`Cache-Control: no-store`. It includes the Broker-token fields shown
above, `"scope": "broker"` and a new `refresh_token`. A successful retry
returns the same current refresh token again.

#### Rotation and retries

An installed application's refresh token is `aar_` followed by the
unpadded base64url encoding of 48 bytes. The first 16 bytes identify the
grant and stay fixed. The other 32 bytes are the secret that changes on
rotation. Treat the whole token as a secret.

After identifying the client and validating the form, the Broker classifies
the token in the same transaction as renewal, before enforcing the resource
and grant eligibility checks.

| Presented token | Outcome |
| --- | --- |
| Unknown | A malformed token or a handle that matches no live grant for this application and client ID returns `invalid_grant` without affecting credentials. |
| Current | A successful mint generates a fresh secret and retires the presented token. A refused mint leaves the current token usable subject to the usual checks. |
| Retry | The immediately previous token, retired at most 60 seconds ago, can mint another Broker token under the usual checks. The answer carries the same current refresh token. The original 60-second window is unchanged. |
| Superseded | An older token retired at most 60 seconds ago returns `invalid_grant` and leaves the grant in place. |
| Reuse | Any other token carrying the handle of one of this client's live grants returns `invalid_grant`, ends the grant and all its Broker tokens, and is audited. This also applies if the access or person is disabled or the registration can no longer mint tokens. The person signs in again in that application. |

Two concurrent requests with the same current refresh token can both
succeed and receive the same new refresh token. If a renewal response
is lost, retry with the token used in that request within 60 seconds of its
retirement to recover the current one, provided the grant can still mint.

Both kinds of Broker-token response include `principal_id`,
`principal_name` and `read_only`. The `principal_name` is the person's
display name (at most 256 characters) or their principal ID.

#### Errors

Errors use RFC 6749 section 5.2 JSON, `{"error": "..."}`.

| Status | `error` | Meaning |
| --- | --- | --- |
| 401 | `invalid_client` | Invalid confidential credentials, or no `client_id` in the accepted unauthenticated form. Carries the Basic challenge. |
| 400 | `invalid_client` | The `client_id` in the unauthenticated form does not name an installed application. |
| 400 | `invalid_grant` | A code or refresh token is unknown, consumed, expired, or bound to a different client, return address or verifier. Renewal also fails for a lapsed grant, superseded or reused refresh token, disabled access or owner, or a registration with level `none`. |
| 400 | `invalid_request` | A missing, repeated or malformed parameter, non-form body or credentials supplied in the wrong place. |
| 400 | `invalid_target` | An unknown resource, or an access-key resource unavailable to the client. |
| 400 | `access_denied` | The person does not meet access-key standing or is eligible for none of the registration's key types. The refresh grant remains usable. |
| 429 | `token_limit` | The access already has 256 live application keys. Nothing is evicted; the client treats this as not retryable. |
| 400 | `unsupported_grant_type` | Any other `grant_type`. |
| 503 | `temporarily_unavailable` | Rate limited, a reload in progress, the store unavailable, or a confidential client's access already holds 256 live Broker tokens. Retry later. The Broker passes through a `Retry-After` header when it has one. |
| 500 | `server_error` | An internal failure. |

After request validation, the store consumes a code on its first presentation
by the client to which it was issued. A wrong return address or PKCE verifier
from that client still spends the code. Presentation by another client
returns `invalid_grant` and leaves the code available to its owner.
An installed application's exchange or renewal submits an attempt before
store work. Audit delivery never changes code consumption, grant state,
rotation or the response.

### Access key minting

A confidential client can mint a key by supplying one of the fixed resource
URIs advertised in metadata:

| Resource | Use |
| --- | --- |
| `urn:agent-access-broker:access-key` | A key for a resolving service only |
| `urn:agent-access-broker:access-key:broker-tools` | A key whose fingerprint a trusted caller may also forward to the Broker |

Success returns exactly `access_token`, `token_type` and `expires_in`, with
status 200 and `Cache-Control: no-store`:

```json
{"access_token":"aab_ak_...","token_type":"Bearer","expires_in":7200}
```

There are no principal members or refresh token in this response. The mint
names no types or lifetime. The Broker checks these conditions in order:

1. Client authentication and form: `invalid_client` (401) or `invalid_request` (400).
2. The resource is one of the two URIs: otherwise `invalid_target` (400).
3. The refresh grant and access are valid: otherwise `invalid_grant` (400).
   A disabled person fails here.
4. The registration names at least one key type: otherwise `invalid_target` (400).
5. The person's standing permits a key: otherwise `access_denied` (400).
   Missing or paused identity access, no username, a username awaiting
   confirmation or reserved by configuration, or membership in more than 256
   distinct active groups fails this check. Local memberships count in both
   switch states and Microsoft-linked memberships count while directory
   integration is on.
6. The person is eligible for at least one registered type: otherwise `access_denied` (400).
7. The access has fewer than 256 live application keys: otherwise `token_limit` (429).

The key's name is the registration ID. Its types are read at resolution from
the current registration and the person's current eligibility, including when
only some registered types are eligible. The types' `self_service` switches
do not limit application issuance. An existing approval can mint keys when
an administrator adds types; no new approval is required.

Expiry is fixed at mint to the smaller of `access_token_ttl` and the smallest
finite maximum among the registered types the person is eligible for. When
all those types are unlimited, `access_token_ttl` applies. Each returned
type's `validUntil` is the earlier of the key's expiry and its mint time plus
that type's current maximum; a type gained later uses the same mint time.
Removing or shortening a type can stop its use, and no configuration change
extends the key's own expiry. A key with no usable type is inactive.

### Broker tools through a trusted caller

Only a key minted with the Broker-tools resource stores a fingerprint for the
`X-AW-Identity-Token-SHA256` path. A caller with
`allow_forwarded_identity` can forward its fingerprint to identify the holder.
Identity-token lookup has precedence; a matched but disabled identity token
does not fall back to a key. The resolution route's fingerprint form reads identity tokens
only. The raw key is refused at every Broker credential boundary.

Each request uses the same contexts, services and effective read-only limits
as a Broker token minted for that access at that moment, through the
invocation ceiling. The caller's execution context must be allowed. This
applies to HTTP invocation and discovery and to each gateway whose own
`allow_forwarded_identity` is enabled. HTTP MCP and management refuse forwarded
keys; CLI and local stdio MCP can use the HTTP API through the trusted ingress.
An explicit principal credential in a request keeps precedence.

Admission and revalidation after waits both run the complete current key
active test. The private proof binds the person, identity-access gate, key,
fingerprint, access/version and current limits; an unchanged waiting request
remains admissible. Lookup records no usage and adds no membership renewal.
Audit source `forwarded_application_key` names `applicationId` and `keyId`,
without a token ID. Service, context and read-only denials use `identityAccess`
details. See [trusted callers](trusted-callers.md#ordinary-tokens-and-forwarded-fingerprints).

### Revocation

A confidential client sends `POST /v1/applications/revoke` with HTTP Basic
authentication and the form field `token`. An installed application sends
`client_id` and `token` without an `Authorization` header, using the same
form and client identification rules as the token endpoint. A successful
request returns 200 with `{}` for known and unknown tokens alike.

- A Broker token ends when it belongs to the client. For an installed
  application, the token's own grant must belong to that application and
  client ID. A confidential client can also revoke its application keys.
- An installed application's refresh token carrying the handle of one of
  its grants ends that grant and its Broker tokens, including for a lapsed
  grant that is still stored. A previous refresh token for that grant works
  for this purpose too. The access settings, other grants and outstanding
  codes stay in place.
- A confidential client's refresh token ends its grant and that grant's
  Broker tokens and access keys. If it was the last grant, the access
  disconnects under the same retention rules as a person's disconnect.
  See [managing access](#managing-access).

An unknown token or one minted through another client has no effect.
Revocation is final and safe to repeat. Only the request that revokes a
credential or ends a grant produces a revocation event. The Broker ignores
`token_type_hint`.

### Token status

`POST` to the advertised introspection endpoint with `token=<value>` and the
same confidential-client HTTP Basic authentication. An application can inspect
its own tokens across people. `token_type_hint` is ignored. The response has
`Cache-Control: no-store`, is at most 1 KiB, and is exactly one of:

```json
{"active":true,"exp":1796083200,"token_use":"access_key"}
```

```json
{"active":true,"exp":1796083200,"token_use":"broker"}
```

```json
{"active":false}
```

Key status runs the same complete active test as resolution. Broker-token
status checks stored revocation, expiry and pause, enabled access, the
credential's own grant and current registration terms. Status applies across
request execution contexts. Unknown, other-client and refresh tokens are
inactive. Status writes no last-use or refresh timestamp, renews no membership
and audits no ordinary answer.

Invalid client credentials return 401 `invalid_client` with
`WWW-Authenticate: Basic`; a missing or repeated `token`, a non-form body or
credentials in the body returns 400 `invalid_request`. Budget, store or reload
unavailability returns 503 `temporarily_unavailable`. Authentication and form
refusals are audited. Only a well-formed 200 `{"active":false}` means inactive.
A timeout, malformed answer or other status means unavailable; a 401 also
indicates a client configuration problem.

## Limits and retention

- The authorization, token, revocation and introspection endpoints count against
  `limits.auth_requests_per_source_per_minute` for the caller's address, as the
  sign-in routes do. Every request counts, whatever Broker token or browser
  session it also carries.
- At most 1,000 authorization requests are pending at once.
- A confidential client's access holds at most 256 live Broker tokens and,
  independently, 256 live application keys. A Broker-token mint at its cap returns 503
  `temporarily_unavailable`; a key mint at its cap returns 429 `token_limit`
  and evicts nothing. Application keys do not count toward the per-account
  limit of 100 portal/administrator keys.
- An installed application's access holds at most 64 grants. A further
  exchange ends the least recently used grant and its Broker tokens.
  Each grant holds at most 16 live Broker tokens. The next successful mint
  ends that grant's oldest live Broker token in the same transaction.
  Other grants keep their tokens.
- An installed application's grant lapses once it has been idle longer than
  the application's current `refresh_idle_ttl`, measured from its creation or
  last successful renewal. It can no longer renew.
  While any of its Broker tokens are live, the grant still counts toward
  the 64 and keeps the access connected. Lapsing lets those tokens run to
  their own deadlines. When none remain, the grant ceases to count and the
  retention purge removes it, preserving any outstanding codes and access
  settings. A code issued before the last grant lapsed remains exchangeable
  under the usual checks.
- Application Broker tokens and keys are absent from individual personal and
  administrative lists. Key-id reads and revocation treat application keys
  as not found, and they do not affect the Keys page's visibility or problem
  state. `liveTokenCount` shows the sum of unrevoked, unexpired Broker tokens
  and application keys; this display count does not combine the two caps.
  Username live/ended key counts include application keys. The rows
  are deleted once they have been expired or revoked for 7 days. Retention
  runs on authorization and token exchanges, and after successful installed
  refreshes. Audit records retain token or key IDs.
- An access that is neither connected nor restricted by an administrator,
  such as a first approval whose code was never exchanged, is deleted by the
  same retention once its code has expired and it has no live Broker tokens
  or application keys.

## What ends an application's tokens

| Event | Broker tokens | Access keys |
| --- | --- | --- |
| Disconnect or removal of the access | All live tokens for the access end in the same transaction | All live keys for the access end in the same transaction |
| Person or administrator removes one sign-in | Tokens of the removed grant end | Keys of the removed grant end |
| Confidential client's code exchange | Tokens from every prior grant on the access end | Keys from every prior grant on the access end |
| Confidential client's refresh-token revocation | Tokens of the revoked grant end | Keys of the revoked grant end |
| Installed application's refresh-token revocation or reuse | Tokens of the affected grant end | — |
| Installed application's exchange at the grant limit | Least recently used grant's tokens end | — |
| Installed application's mint at the per-grant token limit | That grant's oldest live Broker token ends | — |
| Access disabled by an administrator | Ended | Ended |
| Registration removed or set to `none` | Ended by reconciliation | Ended by reconciliation; current lookup also refuses them |
| Registration's client type or client address changed | Tokens of grants bound to the previous client end by reconciliation | Keys of grants bound to the previous client end by reconciliation |
| Unlisted applications switched off | The shared application's live tokens end by reconciliation | — |
| An unlisted client ID becomes listed | Only that client's unlisted Broker tokens end by reconciliation | — |
| Person disabled | Ended permanently | Inactive while disabled |
| Identity access paused | Unaffected | Inactive, including forwarded Broker access; usable again on resume if otherwise active |
| Registration made read-only, or contexts/services changed | Reconciled against current terms | Not revoked; forwarded-key requests use current limits |
| Access read-only setting changed | All its live Broker tokens end | Not revoked; forwarded-key requests use current limits |
| Registration's key types or a type's maximum changed | Unaffected | Current types and deadlines apply at lookup |
| Username changed or released | Unaffected | Inactive |
| Client revokes one credential | That credential only | That credential only |

Keys also require their own grant, an enabled access, a connecting registration,
usable unchanged username and at least one currently eligible type within its
deadline. A missing grant or a missing or disabled access yields `revoked`.
A removed or non-connecting registration yields `no_access_key_type`.

## Managing access

A person manages their own connected applications in **Account > Applications**
independently of self-service. The list and whole-access removal also accept a
`user_manage` token. Removing one sign-in requires a browser session and CSRF
protection.

| Method and route | Result |
| --- | --- |
| `GET /v1/applications/access` | `{access: [...]}` |
| `DELETE /v1/applications/access/{accessId}` | `{removed: true}` |
| `DELETE /v1/applications/access/{accessId}/grants/{grantId}` | `{removed: true}` |

Administrators manage a person's access, and auditors read it:

```bash
agent-access admin principals application-access list alice
agent-access admin principals application-access update alice ACCESS_ID --read-only true --expected-version 1
agent-access admin principals application-access update alice ACCESS_ID --enabled false --expected-version 2
agent-access admin principals application-access grants delete alice ACCESS_ID GRANT_ID
agent-access admin principals application-access delete alice ACCESS_ID --expected-version 3
```

The portal shows installed applications' sign-ins in the person's
**Account** and the administrator's **Access paths**. Each sign-in shows its
creation and last-use times, recorded MCP address when present, renewal
deadline when known and whether it has **Lapsed**. A listed sign-in can show its registered client
address. The **Unlisted applications** row shows each program's exact ID
under **Client ID (not verified)** and stays named while switched off.
Choose **Remove** next to a sign-in and confirm to end it. Confidential
clients have access-wide controls and a read-only renewal status in Account.
The `refreshIdleDeadline` for each grant follows its most recent successful
exchange or renewal. Viewing the deadline does not move it. For idle limits
longer than a week, the Broker warns seven days in advance. After lapse,
a reminder remains only while an issued token or application key is live.
The JSON list includes
`clientId` for every unlisted sign-in and for listed sign-ins with a
registered client address. See
[access and grant fields](http-api.md#application-access).

**Enabled** and **Read-only** only narrow what the application's level allows.
A disabled access cannot be refreshed or connected again until an
administrator enables it. Every actual settings change advances `version` once
and ends the access's live Broker tokens. Its keys end only when the update
disables the access. A change that alters nothing writes nothing.

Removing a listed sign-in ends its refresh token, Broker tokens and any
keys in the same transaction. The removal needs no `expectedVersion`.
Removing the last listed sign-in disconnects the application, cancels
outstanding codes and deletes any remaining lapsed grants. A whole-access
removal ends every stored grant, including lapsed grants absent from the
list. A confidential client's refresh-token revocation
also disconnects the application if it ends the last grant. An installed
application's own revocation or refresh-token reuse preserves outstanding
codes and access settings, including when it ends the last grant.

A disconnect by the person, or by removing the last listed sign-in,
preserves an administrator's restrictions.

- the access leaves the person's list, which holds only connected applications;
- an access that is enabled and not read-only is deleted;
- an access that is disabled or read-only is kept, disconnected, with its
  settings and its ID. The administrator's list still shows it, with
  `connected: false`. A later approval reuses it: a disabled access still
  cannot be connected, and a read-only one stays read-only.

`connected` is true while the access has a grant that still counts,
including a lapsed grant with a live Broker token. A pending approval
by itself leaves this field unchanged.
`connectedAt` is the time of the latest successful code exchange
(for an access that was never connected, the time of its first approval).

Only an administrator's delete removes a restricted access, after which the
person may connect afresh. `version` covers the Enabled and Read-only settings
alone: connecting and disconnecting do not change it, so they never cause or
hide a conflict with an administrator's edit. An edit to an access that was
deleted answers not found, and a later approval creates a new access with a
new ID, which a stale edit cannot reach. See the
[HTTP API](http-api.md#application-access) for the routes and fields.

## The consent routes

The portal's approval page uses two JSON routes. They require a signed-in
browser session; a bearer token cannot consent, whatever its class.

`GET /v1/applications/authorizations/{requestId}` returns

```json
{
  "applicationId": "example-runner",
  "applicationName": "Example Runner",
  "connect": "read_write",
  "readOnly": false,
  "accessKeyTypes": [{"id":"inference","displayName":"Model inference"}],
  "canConnect": true,
  "denialReason": null,
  "expiresAt": "2026-01-01T00:10:00Z"
}
```

`readOnly` is the effective Broker access level. `accessKeyTypes` lists the
current registration's type IDs and display names in configured order, or an
empty array. It does not filter by the person's eligibility; mint and
resolution enforce that separately. The page states that an administrator
can change the types. When `canConnect` is false,
`denialReason` is `connecting_disabled` (the level is `none`),
`access_disabled`, `not_human` or `account_disabled`.

For an installed application, the response also includes
`"clientType": "public"` and `returnTo` with the return address's kind and
host. For a local return address this is
`{"kind":"local","host":"127.0.0.1"}`. An HTTPS return address can produce
`{"kind":"address","host":"editor.example.test"}`. When the client uses an
HTTPS client address as its client ID, that address appears in `clientId`.
For an unlisted application, `applicationId` is `~unlisted` and
`applicationName` is `Unlisted applications`. `clientId` always contains the
exact typed ID or client address the program presented, and `returnTo.kind`
is `local`.

`POST /v1/applications/authorizations/{requestId}/decision` with
`{"decision": "approve", "principalId": "..."}` or
`{"decision": "cancel", "principalId": "..."}` and the CSRF header returns
`{decision, redirectTo}`. `principalId` is required: it is the account the
page showed the request to, which is the `principal` of the read above. When
the session that sends the decision belongs to another account, for example
after signing in again in another tab, the decision answers 409
`version_conflict` and changes nothing; the page reads the request again. The
page navigates to `redirectTo`. Cancellation returns
`error=access_denied` and the issuer in `iss`. A refused approval
answers 403 `application_access_denied` with `details.denialReason` and leaves
the request pending, so the person can still cancel back to the application.
An unknown, used or expired request answers 404
`application_authorization_invalid` on both routes. Both routes check that
the stored client still resolves to the same application and type, and that
the current application accepts the request's return address. An invalidated
request receives the same 404 before any return to the client.

## Audit

| Action | Recorded when |
| --- | --- |
| `applications.authorizations.decide` | A person approves or cancels, or an approval is refused. The record includes the unlisted client ID or the matched registration's client address when it has one. |
| `applications.token.attempted` | Before the store work for an installed application's code exchange or renewal. |
| `applications.token.issued` | Every mint records `grantId` and includes `clientId` for an unlisted client or a registered client address. Broker tokens also carry the grant type, access ID, token ID and caveats. For installed applications, `endedOldestBrokerToken` records whether the mint ended its grant's oldest live token. `refreshRetry` is true only when a retry returns the same current refresh token. Keys carry the application origin, access ID and key ID. |
| `applications.authorize.refused` | A refused authorization request. When the reason is `client_unknown`, the record includes `clientId` only for a valid client address. This is the address shown on the error page. |
| `applications.token.refused` | Refused token/revocation requests and introspection authentication or form refusals. The record carries a fixed reason and includes `clientId` for an identified unlisted client. A reuse refusal records `reason: "refresh_token_reuse"`, `grantId` and `revokedTokens`. |
| `applications.token.revoked` | A revocation that ended a credential or grant. Refresh-token revocation records `revoked: "refresh_token"`, `grantId` and `revokedTokens`. An eviction records the grant ID, count and reason `grant_limit_eviction`. |
| `applications.tokens.reconciled` | Startup or reload ended credentials the registration no longer permits. The record includes `revokedTokens`, counting both Broker tokens and keys, and a reason. `client_changed` identifies credentials whose grant no longer belongs to the configured client. |
| `applications.access.remove` | A person removes their own access. |
| `applications.grants.remove` | A person removes one sign-in. Preflight records the validated `accessId` and `grantId`. Completion adds the store-resolved `principal` and `applicationId`, `revokedTokens`, `connected`, `accessRemoved` and the removed grant's `clientId` when present. |
| `admin.principals.application_access.patch`, `.delete` | An administrator changes or removes an access, with the settings before and after. |
| `admin.principals.application_access.grants.delete` | An administrator removes one sign-in. The administrator is the actor. Preflight and refusal targets carry the validated path `principal`, `accessId` and `grantId`. Completion uses the same store-resolved fields as personal removal. |

Records name the application ID when known. Approval, denial, issuance,
refusal, revocation and single-sign-in removal completion for the shared
application carry its validated `clientId`. Unknown typed IDs stay out of
audit and the error page. Values beginning with `aab_`, `aac_` or `aar_`
are ineligible as typed IDs. Client
secrets, codes, PKCE verifiers, authorization request
IDs, refresh tokens and their handles, raw keys and their fingerprints, and
access tokens stay out of audit records, logs, errors and diagnostics.
The Broker returns issued credentials even if the completion record is
delayed or lost. If the response itself is lost, an installed application
can recover the current refresh token by retrying a committed rotation
within its original 60-second window.

## Security notes

- The client secret authenticates a confidential client. Keep it out of
  workloads and user-editable settings. See [trusted caller credentials](trusted-callers.md).
- Any program can present a public client ID. The person's approval and the
  PKCE verifier control issuance within the configured limits. The Broker
  makes no outbound request for sign-in.
- The Broker returns the authorization result to an address the current
  rules accept. The client checks `iss` against the metadata document's issuer.
- Register an HTTPS return address when you intend its recipient to complete
  the exchange and receive a Broker token using its PKCE verifier.
- Codes and refresh tokens use prefixes outside the `aab_` token namespace.
  The authorization server accepts them only for their protocol operations.
- For an installed application, retrying with the immediately previous
  refresh token within 60 seconds of rotation returns the same current
  token, so a lost response or two concurrent renewals need not end the
  sign-in. Only the current token starts a rotation, and presenting a
  retired token after its window ends a live sign-in at the token endpoint.
  Any refresh token issued for the sign-in can end it by revocation.
- The Broker stores keyed hashes of codes, current refresh tokens and
  installed applications' refresh handles. It honors retired-token records
  for 60 seconds after retirement and removes expired records at the next
  purge during token activity. The current token's secret is encrypted under
  a key derived from the latest retired token and the Broker's token hash key.
  A pending request's parameters are encrypted with a key derived from its ID,
  which the store does not hold.
- The approval is the person's own decision in their own browser session, with
  CSRF protection, for the account the page displayed. An administrator cannot
  connect an application for someone.
- Portal documents are served with `Referrer-Policy: no-referrer`, so the
  request ID in the approval page's address is not sent in the `Referer` of
  the requests that page makes.
