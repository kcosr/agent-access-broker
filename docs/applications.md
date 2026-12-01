# Applications

A registered **application** is a client that people use and that needs Broker
access on their behalf, such as a job runner that starts agents for the person
who is signed in to it. Instead of asking each person to paste a Broker token,
the application sends them to the Broker once. The person approves, and the
application then obtains fresh, short-lived Broker tokens or access keys for
its workloads. The person never holds those credentials.

In this document an *application* is the inbound client and an *application
access* is one person's approval of it. Both are unrelated to
[credential connections](providers.md), which are the Broker's outbound
accounts at provider services.

The Broker acts as an OAuth 2.0 authorization server for these applications:
authorization code with PKCE (S256), confidential preregistered clients,
`client_secret_basic`, refresh tokens that do not rotate, RFC 8414 metadata and
RFC 7009 revocation, fixed RFC 8707 resources and RFC 7662 token status.
Public clients, dynamic registration, scopes and MCP
client discovery are not implemented.

## What a connected application can do

A Broker token minted for an application is an ordinary `agent_invoke` token owned by the
person. It works on every path (HTTP API, CLI, MCP, Git gateway) and
is limited exactly as an issued agent token is:

- The person's current grants decide what it may do. Connecting grants nothing.
- `allowedExecutionContexts` is the application's
  `allowed_execution_contexts`. List every execution context in which the
  application's tokens will be presented, by the application itself and by
  the agents it starts: a request in any other context is refused.
- `allowedServices` is the application's `allowed_services` when set.
- `readOnly` is true when the application's level is `read_only` **or** an
  administrator made this person's access read-only. Either one narrows; no
  setting widens the other.
- It expires `access_token_ttl` after it is minted.

Connecting is its own permission. It does not depend on the person's
[agent-token issuance policy](roles.md) or on self-service: a person who may
not issue themselves a token can still connect an application, because they
never receive the token.

A registration can also name access key types. A refresh targeting one of the
two [access key resources](#access-key-minting) returns an `aab_ak_` key for a
resolving service. A key requires a usable username and at least one type the
person is eligible for; approval itself does not. The raw key is never a
Broker credential. A Broker-tools key also supports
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
# allowed_services = ["jira"]
# access_key_types = ["inference"]        # IDs configured under access_key_types
access_token_ttl = "8h"
refresh_idle_ttl = "90d"
```

See [configuration](configuration.md#applications) for every key, the
requirements on the rest of the configuration, and the client-secret rules.
The table name is the OAuth `client_id` and cannot begin with `aab_`.

`connect` is the level for everyone; a person does not choose it, and there is
no group setting:

| Level | Effect |
| --- | --- |
| `none` | Nobody can connect, and existing refresh tokens mint nothing. |
| `read_only` | Broker tokens and forwarded Broker access are read-only. |
| `read_write` | Broker tokens and forwarded Broker access follow the person's grants, unless an administrator made that person's access read-only. |

A changed registration applies at startup and at the reload that admits it.
As soon as the new configuration is active, and before any further token is
minted, the Broker ends every live Broker token the registration would no
longer mint:

- all of the application's Broker tokens when it is removed or its level becomes
  `none`;
- its write-capable tokens when its level becomes `read_only`;
- every token whose execution contexts or services are not the
  registration's current `allowed_execution_contexts` and `allowed_services`.

The same reconciliation ends application keys only when the registration is
removed or its level becomes `none`. Changes to read-only, contexts, services
or key types do not revoke keys: resolution and forwarded-key admission read the
current settings. The reconciliation result and credential-ending audit
records count ended Broker tokens **and** application keys in `revokedTokens`;
`liveTokenCount` counts unrevoked, unexpired Broker tokens and application keys.

Refresh tokens are unaffected, so the application obtains a token under the
new registration at its next request and nobody reconnects; a later widening
needs no reconnect either. A token that is merely narrower than the
registration, or that has a different remaining lifetime, is left alone. A
configuration that is rejected ends nothing. If ending the tokens fails after
the configuration became active, the reload still succeeds and reports
`applicationTokens.status: "failed"`; new tokens already follow the new
registration, and the next reload or restart ends the remaining ones. Key
lookup checks the current registration even if reconciliation failed. Startup
stops if this step fails, so it never serves with a token the configuration
no longer grants.
Removing a registration keeps each person's access row, shown to
administrators as unavailable; it mints nothing, and registering the same ID
again makes the same refresh tokens work. A redirect URI removed from the
registration is no longer used: pending approval requests and unexchanged
codes for it become invalid.

## The flow

1. The application sends the person's browser to the authorization endpoint.
2. The Broker validates the request, stores it for 10 minutes and redirects
   the browser to the portal page `/ui/authorize/<request-id>`. A person who
   is not signed in signs in first and returns to that page.
3. The page names the application, level and configured access key types,
   states that an administrator can change the types, and offers **Approve** and
   **Cancel**. A person who may not connect is told why and can only return to
   the application.
4. The Broker returns the browser to the application's redirect URI with a
   one-use code (valid 60 seconds) or `error=access_denied`.
5. The application exchanges the code, with its client secret and the PKCE
   verifier, for an access token and a refresh token.
6. Whenever it needs another credential, the application uses the refresh
   token, selecting a resource for an access key or omitting it for a Broker token.

An approval only issues the code. The code exchange is what connects: it
installs the new refresh token and, in the same transaction, ends the previous
refresh token, every Broker token and access key minted through it, and any code still
outstanding for that person and application. The last successful exchange is
therefore always the live grant. An approval whose code the application never
redeems (a closed tab, a client error, a superseded attempt) changes nothing:
an existing connection keeps working, and the approval expires with its code
after 60 seconds. Reconnecting keeps the access, its ID and its administrator
settings. Ending the consent, by the person or by the application, never lifts
an administrator's restriction; see [managing access](#managing-access).

## Wire contract

All endpoints are on the Broker's public origin
(`browser_auth.public_origin`). A client reads them from the metadata document
and does not hard-code the other paths.

### Metadata

`GET /.well-known/oauth-authorization-server`, unauthenticated, returns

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
  "token_endpoint_auth_methods_supported": ["client_secret_basic"],
  "revocation_endpoint_auth_methods_supported": ["client_secret_basic"],
  "introspection_endpoint_auth_methods_supported": ["client_secret_basic"]
}
```

Both resource URIs are always advertised while any application is registered.
The document answers 404 while no application is registered.

### Authorization request

A full-page browser `GET` of the authorization endpoint with `response_type=code`,
`client_id`, `redirect_uri`, `state`, `code_challenge` and
`code_challenge_method=S256`.

- An unknown `client_id`, a `redirect_uri` that is not exactly one of the
  registered URIs, or a repeated or oversized parameter is answered with an
  HTML error page (400) and never a redirect.
- Every other outcome returns to `redirect_uri` with the request's `state`:
  `code`, or `error`. `error` is `access_denied` (the person cancelled or may
  not connect), `invalid_scope` (a `scope` parameter was supplied; none is
  defined), `invalid_request` (a missing or malformed parameter, including a
  `response_type` other than `code` and a challenge method other than `S256`)
  or `server_error`.
- `state` is required: 1 to 512 printable ASCII characters. Without a valid
  one the error redirect carries no `state`.
- `code_challenge` is the unpadded base64url SHA-256 of the verifier (43
  characters).

### Token endpoint

`POST` with `Content-Type: application/x-www-form-urlencoded` and
`Authorization: Basic`, whose user and password are the form-urlencoded client
ID and client secret (RFC 6749 section 2.3.1).

- `grant_type=authorization_code&code=...&redirect_uri=...&code_verifier=...`
- `grant_type=refresh_token&refresh_token=...`
- `grant_type=refresh_token&refresh_token=...&resource=...` for an access key.

A code exchange or refresh without `resource` returns a Broker token, with
status 200 and `Cache-Control: no-store`:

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

- `refresh_token` is present only in the answer to `authorization_code`. It
  does not rotate.
- Every successful call mints a new, independent access token. Earlier ones
  stay valid until they expire or are revoked.
- `principal_id`, `principal_name` and `read_only` are in every Broker-token
  answer, including a refresh. `principal_name` is the person's display name, at most
  256 characters, or their principal ID when they have none; it is never
  empty.

Failure is RFC 6749 section 5.2 JSON, `{"error": "..."}`, and never a Broker
envelope:

| Status | `error` | Meaning |
| --- | --- | --- |
| 401 | `invalid_client` | Missing or wrong client credentials; carries `WWW-Authenticate: Basic`. |
| 400 | `invalid_grant` | The code or refresh token is unknown, used, expired, or was issued to another client, redirect URI or verifier; the access was removed or disabled; the person is disabled; the application's level is `none`; the refresh token was idle longer than `refresh_idle_ttl`. |
| 400 | `invalid_request` | A missing, repeated or malformed parameter, a body that is not a form, or client credentials in the body. |
| 400 | `invalid_target` | An unknown resource, or an access-key resource for a registration with no key types. |
| 400 | `access_denied` | The person does not meet access-key standing or is eligible for none of the registration's key types. The refresh grant remains usable. |
| 429 | `token_limit` | The access already has 256 live application keys. Nothing is evicted; the client treats this as not retryable. |
| 400 | `unsupported_grant_type` | Any other `grant_type`. |
| 503 | `temporarily_unavailable` | Rate limited, a reload in progress, the store unavailable, or the access already holds 256 live Broker tokens. Retry later; a `Retry-After` header is passed through when the Broker has one. |
| 500, 503 | `server_error` | An internal failure, including an unavailable audit log. Retry later. |

A code presented in a valid code-exchange form is consumed by its first
presentation, whatever the store outcome. A `resource` on a code exchange is
`invalid_request` and does not consume the code. After
`invalid_grant` on refresh the same refresh token can work again, for example
when an administrator enables the access again, so a client keeps it and asks
the person to reconnect only when they want to continue.

### Access key minting

A refresh accepts exactly one fixed resource URI, read from metadata:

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
   confirmation or reserved by configuration, or more than 64 active local
   groups fails this check.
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

`POST` to the revocation endpoint with the same client authentication and the
form field `token`. The answer is 200 whether or not the token was known.

- A Broker token or access key minted through this application: that credential ends.
- The refresh token: the person's consent for this application ends, with the
  refresh token and every Broker token and access key minted through it. The person approves again
  to reconnect.

An unknown token or one minted through another client has no effect. Repeating
a revocation is safe; revocation is final. `token_type_hint` is ignored.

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
status checks stored revocation, expiry and pause, a live access and current
registration terms; it does not check a request execution context. Unknown,
other-client and refresh tokens are inactive. Status writes no last-use or
refresh timestamp, renews no membership and audits no ordinary answer.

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
- One access holds at most 256 live Broker tokens and, independently, 256 live
  application keys. A Broker-token mint at its cap returns 503
  `temporarily_unavailable`; a key mint at its cap returns 429 `token_limit`
  and evicts nothing. Application keys do not count toward the per-account
  limit of 100 portal/administrator keys.
- Application Broker tokens and keys are absent from individual personal and
  administrative lists. Key-id reads and revocation treat application keys
  as not found, and they do not affect the Keys page's visibility or problem
  state. `liveTokenCount` shows the sum of unrevoked, unexpired Broker tokens
  and application keys; this display count does not combine the two caps.
  Username live/ended key counts include application keys. The rows
  are deleted once they have been expired or revoked for 7 days, by the next
  authorization or token request; audit records retain token or key IDs.
- An access that is neither connected nor restricted by an administrator,
  such as a first approval whose code was never exchanged, is deleted by the
  same retention once its code has expired and it has no live Broker tokens
  or application keys.

## What ends an application's tokens

| Event | Broker tokens | Access keys |
| --- | --- | --- |
| Disconnect, replacement code exchange, refresh-token revocation | Ended in the same transaction | Ended in the same transaction |
| Access disabled or removed by an administrator | Ended | Ended, before removal of the access row |
| Registration removed or set to `none` | Ended by reconciliation | Ended by reconciliation; current lookup also refuses them |
| Person disabled | Ended permanently | Inactive while disabled |
| Identity access paused | Unaffected | Inactive, including forwarded Broker access; usable again on resume if otherwise active |
| Registration made read-only, or contexts/services changed | Reconciled against current terms | Not revoked; forwarded-key requests use current limits |
| Access read-only setting changed | All its live Broker tokens end | Not revoked; forwarded-key requests use current limits |
| Registration's key types or a type's maximum changed | Unaffected | Current types and deadlines apply at lookup |
| Username changed or released | Unaffected | Inactive |
| Client revokes one credential | That credential only | That credential only |

Keys also require a connected, enabled access, a connecting registration,
usable unchanged username and at least one currently eligible type within its
deadline. A missing, disabled or disconnected access yields `revoked`; a
removed or non-connecting registration yields `no_access_key_type`.

## Managing access

A person sees and removes their own application access in the portal or with
a `user_manage` token; neither needs self-service:

| Method and route | Result |
| --- | --- |
| `GET /v1/applications/access` | `{access: [...]}` |
| `DELETE /v1/applications/access/{accessId}` | `{removed: true}` |

Administrators manage a person's access, and auditors read it:

```bash
agent-access admin principals application-access list alice
agent-access admin principals application-access update alice ACCESS_ID --read-only true --expected-version 1
agent-access admin principals application-access update alice ACCESS_ID --enabled false --expected-version 2
agent-access admin principals application-access delete alice ACCESS_ID --expected-version 3
```

**Enabled** and **Read-only** only narrow what the application's level allows.
A disabled access cannot be refreshed or connected again until an
administrator enables it. Every actual settings change advances `version` once
and ends the access's live Broker tokens. Its keys end only when the update
disables the access. A change that alters nothing writes nothing.

A person, and the application by revoking its refresh token, can end the
consent but cannot remove an administrator's restriction. When they
disconnect:

- the refresh token and every live Broker token and key end, and the access leaves the
  person's own list, which holds only connected applications;
- an access that is enabled and not read-only is deleted;
- an access that is disabled or read-only is kept, disconnected, with its
  settings and its ID. The administrator's list still shows it, with
  `connected: false`. A later approval reuses it: a disabled access still
  cannot be connected, and a read-only one stays read-only.

`connected` is true while the application holds a working refresh token: from
its first successful code exchange until a disconnect. It stays true through a
new approval, and a first approval is not connected until its code is
redeemed. `connectedAt` is the time of the latest successful code exchange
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

`POST /v1/applications/authorizations/{requestId}/decision` with
`{"decision": "approve", "principalId": "..."}` or
`{"decision": "cancel", "principalId": "..."}` and the CSRF header returns
`{decision, redirectTo}`. `principalId` is required: it is the account the
page showed the request to, which is the `principal` of the read above. When
the session that sends the decision belongs to another account, for example
after signing in again in another tab, the decision answers 409
`version_conflict` and changes nothing; the page reads the request again. The
page navigates to `redirectTo`. Cancel always returns the application
`error=access_denied`. A refused approval
answers 403 `application_access_denied` with `details.denialReason` and leaves
the request pending, so the person can still cancel back to the application.
An unknown, used or expired request answers 404
`application_authorization_invalid` on both routes. So does a request whose
application is no longer registered with the request's exact redirect URI:
neither an approval nor a cancellation returns the browser to an address the
operator removed.

## Audit

| Action | Recorded when |
| --- | --- |
| `applications.authorizations.decide` | A person approves or cancels, or an approval is refused. |
| `applications.token.issued` | Every mint: Broker tokens carry the grant type, access ID, token ID and caveats; keys carry the application origin, access ID and key ID. |
| `applications.authorize.refused` | A refused authorization request, with the application ID when the request named a registration. |
| `applications.token.refused` | Refused token/revocation requests and introspection authentication or form refusals. The record carries a fixed reason and never a supplied value. |
| `applications.token.revoked` | A revocation that ended a token or a consent. |
| `applications.tokens.reconciled` | A startup or reload ended credentials the registration no longer permits: one record per application with the reason and `revokedTokens`, counting both Broker tokens and keys. |
| `applications.access.remove` | A person removes their own access. |
| `admin.principals.application_access.patch`, `.delete` | An administrator changes or removes an access, with the settings before and after. |

Records name the application ID. Client secrets, codes, PKCE verifiers,
request IDs, refresh tokens, raw keys and their fingerprints, and access tokens never appear in audit records,
logs, errors or diagnostics. A token is committed before its audit record is
written; when that record cannot be written the request fails with
`server_error`, the credential is not returned, and the Broker does not retry.

## Security notes

- The client secret authenticates the application, not a person. Keep it out
  of workloads and user-editable settings, as for
  [trusted caller](trusted-callers.md) credentials.
- Redirect URIs are matched exactly, so a registered application cannot be
  used to deliver a code elsewhere.
- Codes, refresh tokens and client secrets use prefixes outside the `aab_`
  token namespace and are never accepted as caller credentials.
- Refresh tokens and codes are stored only as keyed hashes; a pending
  request's parameters are encrypted with a key derived from its ID, which the
  store does not hold.
- The approval is the person's own decision in their own browser session, with
  CSRF protection, for the account the page displayed. An administrator cannot
  connect an application for someone.
- Portal documents are served with `Referrer-Policy: no-referrer`, so the
  request ID in the approval page's address is not sent in the `Referer` of
  the requests that page makes.
