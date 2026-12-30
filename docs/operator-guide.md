# Operator guide

Use this guide to install and operate a managed production deployment. Start with
[the production sample](../agent-access-broker.production.sample.toml), then follow
[installation](#installation-and-first-start), [start and validate](#start-and-validate),
and [administrator onboarding](administrator-guide.md). The baseline denies all
provider access until integrations and grants are configured.

For daily operation, use [health and readiness](#health-and-readiness),
[reloads](#config-reload-operations), [audit](#audit-operations), and
[common failures](#common-failures). Before changing releases, read
[upgrade and rollback](#upgrade-and-rollback) and
[backup and restore](#backup-and-restore).

The [configuration reference](configuration.md) defines exact fields and bounds;
[design](design.md) explains the request model. The
[administrator guide](administrator-guide.md) covers principals, roles, resources,
grants, delegation, and offboarding. The [end-user guide](end-user-guide.md) is
suitable to hand to users after onboarding.

## Operating model

The broker has two pieces of durable state:

| State | Location | Notes |
| --- | --- | --- |
| Managed store | `[managed_store].path` SQLite database | Principals, groups, rights, broker-token hashes, credential metadata, and encrypted credential material. |
| Audit store | `[audit].path`: a SQLite audit database (`type = "sqlite"`) or JSONL files (`type = "jsonl"`) | Invocation, management, and reload audit records, separate from the managed store. The SQLite backend also serves audit queries (portal Audit and Activity pages, `agent-access audit`, `/v1/audit/*`). |

The managed store keeps operational state until an operator or principal deletes
it. Expired, paused, or revoked broker tokens remain inspectable; revocation does
not delete their metadata. Deleting a principal removes its dependent records.
Audit retention applies only to the audit store: the SQLite backend deletes
records older than `audit.retention_days`, and the JSONL backend deletes rotated
files older than it.

```mermaid
flowchart LR
    Agent[Approved agents] --> Public[Public listener /v1]
    User[Users and admins] --> Public
    AdminOps[Operator reload tooling] --> Public
    Public --> Broker[Broker runtime]
    Broker --> Store[(SQLite managed store)]
    Broker --> Audit[(Audit store: SQLite or JSONL)]
    Broker --> Spool[Upload spool]
    Broker --> Jira[Jira]
    Broker --> Confluence[Confluence]
    Broker --> Integrations[Other configured providers and imported integrations]
```

## Installation and first start

Prepare a supported host with the release `agent-access-broker` and `agent-access`
executables, the matching portal assets, native certificate roots, and a service
supervisor. Keep the broker, CLI/MCP agent images, and portal from the same reviewed
source revision. Use [native listener TLS](#listener-tls) or terminate HTTPS at
controlled ingress and restrict direct access to the loopback/backend port.

1. Provision a dedicated service account and broker-owned directories for managed
   state, audit, and upload spool. Use owner-only directory permissions (`0700`)
   and owner-only secret/database files (`0600`). Install code and portal assets
   separately, readable by the broker and writable only by deployment owners.
2. Copy the [production sample](../agent-access-broker.production.sample.toml) to
   `/etc/agent-access-broker/config.toml`. Set the stable node ID, public HTTPS
   browser origin, state paths (including the required
   `[limits].upload_spool_dir`), secret paths, and portal static directory. When
   using a reverse proxy, set `network.trusted_proxies` to its exact peer addresses; the sample uses
   `127.0.0.1/32`. Ingress must strip client-supplied `Forwarded` and
   `X-Forwarded-For`, then set the verified client address. Keep direct access to
   the backend restricted. Without proxy trust, clients share the ingress's
   authentication budgets and password-lockout source, and audit records its
   address. Direct connections use their actual TCP peer address. Address
   forwarding grants no principal or execution-context authority.
3. Generate four independent keys for credential encryption, token hashing,
   browser CSRF, and local-password pepper. The sample uses protected files under
   `/etc/agent-access-broker/secrets`. See [secret keys](#secret-keys). Supply any
   provider/OIDC/OAuth secrets through configured secret references as well.
4. For a new empty store only, set `managed_store.auto_migrate = true` and replace
   the initial-admin table with `mode = "create_if_empty"`, a principal ID, and a
   unique generated initial password. Replace the sample placeholder; configuration
   validation rejects it. Keep ingress restricted during bootstrap.
5. Run offline config validation as the intended service user, start one broker,
   and check readiness. Validation checks the config contract; it does not create
   databases, resolve every runtime dependency, test permissions/locks, or contact
   an upstream provider.
6. Complete the first password change in `/ui`, verify administrator access,
   then set `auto_migrate = false`. Disable initial-admin mode and remove both
   `principal_id` and `initial_password`; disabled mode rejects those fields.
   Validate and reload the steady-state config.
7. Configure provider integrations and onboard principals/resources/grants using
   the [administrator guide](administrator-guide.md). Verify a read with a bounded
   invocation token through the intended ingress before handing the service over.

A Rust release build does not include portal assets automatically. From source,
use the locked Rust build and explicit production provenance described below,
then build assets with `npm --prefix apps/portal ci` and
`npm --prefix apps/portal run build`. Install the complete `apps/portal/dist`
directory, including its hashed assets. `portal.static_dir` should contain only
public built assets; symlinks resolving outside its deployment root are not served.
Do not place secrets or private configuration in that directory.

### Service supervision example

Adapt this systemd unit to your installed paths and service account. Provision
its writable directories before enabling it. The example follows the production
sample's state root; if paths differ, update `ReadWritePaths` to cover each one.

```ini
[Unit]
Description=Agent Access Broker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=agent-access-broker
Group=agent-access-broker
UMask=0077
ExecStart=/opt/agent-access-broker/bin/agent-access-broker --config /etc/agent-access-broker/config.toml serve --listen 127.0.0.1:8787 --shutdown-timeout-ms 30000
ExecReload=/bin/kill -USR2 $MAINPID
Restart=on-failure
RestartSec=5s
TimeoutStopSec=70s
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/agent-access-broker

[Install]
WantedBy=multi-user.target
```

`ExecReload` signals admission; it does not wait for or prove reload success.
Inspect the `config_reload_completed` event or authenticated config status afterward.
Point service health checks at the public listener, and collect JSON stderr in
the service journal. A repeated state-lock startup failure needs ownership repair,
not a restart loop. Other supervisors should preserve the same user, working
paths, secret availability, signal handling, and shutdown budget.

## Production checklist

Before starting a managed deployment:

- Set `deployment.environment = "production"`.
- Use `identity.mode = "required"`.
- Configure `network.trusted_proxies` for the exact ingress peers and verify that
  ingress replaces untrusted forwarded-address headers with verified client
  addresses. Check distinct client sources in audit and authentication limits.
  See [network configuration](configuration.md#network).
- For context-aware authorization, configure `[execution_context]` and named
  `[identity.trusted_callers.<id>]` entries for each attesting service. Protected
  headers always require that caller's credential on public and Git listeners.
  Asserted ingress replaces client context values; fixed callers omit the context
  header. Header-free direct clients use only the configured direct default.
- For trusted username MCP, configure distinct direct/relayed caller transports
  and a namespace, then explicitly bind names to managed humans. Protect the
  launcher-selected username as well as its secret. Direct callers need fixed
  context; the user header is rejected outside `/mcp` and `/mcp/{service}`.
  Verify both authorized and unknown-name cases and shared identity-access pause.
- Configure a `broker_tokens` identity source when users and agents will
  authenticate with managed broker tokens.
- Configure `[managed_store]` with an absolute SQLite path.
- Configure `[broker_tokens]` with a 32-byte base64url hash key secret.
- Configure `[credential_encryption]` with at least one 32-byte base64url
  encryption key whenever `[managed_store]` is configured. Managed identity
  inventory requires it even before users save upstream credentials.
- Enable `[management]` only when the managed administration API is intended to
  be reachable on the public listener.
- For first-use browser administration, configure
  `[management.initial_admin] mode = "create_if_empty"` with a unique generated
  password kept in private configuration, only for an empty managed store. The
  broker forces password reset on
  first login and will not mutate that admin after any principal exists. Use
  this mode only for controlled first deployment or local development; do not
  expose a fresh broker to an untrusted network before the initial password is
  reset.
- For browser login, configure `[browser_auth]` with `public_origin`,
  `csrf_key_ref`, `[browser_auth.local_password].pepper_ref`, and the same
  managed-store/broker-token foundation used by management APIs. Admin-set
  local passwords default to temporary and require a user password change before
  self-service credential/token management unless explicitly overridden.
- For Microsoft login, use one single-tenant Entra Web app, keep local-password
  login enabled, register the broker's exact callback URI, request Security
  Group Object IDs in ID tokens, and keep delegated Graph data permissions absent.
  Store the Entra client secret and the broker's dedicated OIDC flow key in the
  configured secret manager.
- Local and Microsoft sign-in may coexist on one user. Enable or re-enable local
  sign-in explicitly with a fresh password and the separate-sign-in acknowledgment;
  reset works only on an active local method. A local password does not use
  Microsoft sign-in policies. With directory integration off, disabling the
  Microsoft account prevents renewal but leaves current grants in place until
  expiry, potentially indefinitely with `"never"`. With integration on, a
  confirmed Microsoft block disables the linked principal, including local
  sign-in. Disable the Broker principal directly for immediate denial.
- Microsoft membership renewal defaults to on with a finite lifetime. Keep
  the Entra app a Web client with public client flows disabled and grant
  admin consent for `offline_access` where users cannot consent. See
  [Microsoft membership renewal](#microsoft-membership-renewal).
- A successful local sign-in enrollment returns the temporary password even
  when audit delivery is delayed or unavailable. Do not repeat a successful
  enrollment to recreate a missing record.
- Keep at least one active managed principal with DB role `admin`. The store
  rejects disabling the last active admin, revoking its admin role, or disabling
  its local password; disabled users' token rows are retained but do not
  authenticate until the user is re-enabled.
- Create long-lived application identities as `service_account` principals in
  **Admin > Principals > Service accounts > Create service account** (or with `admin principals create
  <id> --kind service_account`). Administrators then assign groups, grants,
  credentials, and `agent_invoke` tokens through the same principal-management
  surfaces. Do not create a human password or Microsoft binding: the store
  rejects those operations and all management-token classes for service
  accounts.
- For the same-origin portal, configure `[portal]` with `mount_path = "/ui"`
  and an absolute `static_dir` containing the built `apps/portal` assets.
  From a repository checkout, build those assets with:

  ```bash
  npm --prefix apps/portal ci
  npm --prefix apps/portal run build
  ```

  The generated asset directory is `apps/portal/dist`; copy, sync, or point
  `[portal].static_dir` at that directory for the deployed broker. For local
  development or smoke evaluation, `scripts/start-admin-portal-fresh.sh` builds
  the portal and starts a disposable broker with portal config wired in.
  This launcher supports macOS and Linux and requires Python 3. Set
  `AAB_BROKER_BIN` to reuse a prebuilt broker or a custom Cargo target directory.
- Configure `[audit]` with `type = "sqlite"` to query audit records from the
  portal, CLI, and API, or `type = "jsonl"` when a log shipper consumes the
  files, and a `path` in a broker-owned directory.
- Set `deployment.node_id` explicitly wherever host names are not stable
  (containers) or not unique. It names the broker in every audit record and
  defaults to the host name; uniqueness across brokers is the operator's
  responsibility.
- Use dedicated broker-owned directories for the managed store, audit store, and
  upload spool. The broker creates new managed-store, audit, and spool paths with
  owner-only permissions on Unix (`0700` directories and `0600` files). Existing
  configured directories must already be broker-owned, owner-only, real
  directories; do not place managed-store, audit, or spool files directly in
  shared locations such as `/tmp`.
- Run one broker service instance for each managed-store/audit/spool state set.
  Multiple instances may run on the same host only when all three local state
  paths are disjoint.
- Before personal OAuth onboarding, enable the owner's self-service setting,
  configure a personal binding and assign a matching active `per_user` action
  grant directly or through a current group. See
  [personal OAuth setup](administrator-guide.md#enable-personal-oauth-connections).
- Keep `policy.default_decision = "deny"`.
- Configure `credentials.lookup.<service>` for Jira or Confluence whenever any
  lookup-backed grant for that service uses `credential_mode = "service"`.
  Per-user-only lookup-backed policy configurations use the caller's stored
  upstream credential for metadata lookup.
- Existing Jira `issue.create` grants and action-capable tokens cover the
  supported standard create fields in their authorized projects. Jira checks
  the selected credential's assignment and scheduling permissions, including
  for service-mode grants. [Jira standard create fields](providers-jira.md#create-with-standard-fields)
- Avoid anonymous identity in production unless this is an intentional and
  documented exception.

## Managed-store configuration

### Execution-context configuration

Configure a finite context registry and a conservative direct-client default.
The production sample uses exactly `default`; that value is a concrete context,
not a wildcard. Set the grant and resource contexts to the values intended for
each ingress path. Every new invocation token requires one or more effective
contexts; these caveats narrow access and do not authenticate the ingress.

For context-aware ingress, configure named [trusted callers](trusted-callers.md)
separately on public and Git paths. Asserted callers replace client context headers
with an approved value. Fixed callers omit the context header and receive their
configured context. Protected context/fingerprint headers always require the
caller credential. Header-free direct clients receive only `default_context`;
omitting it makes governed direct traffic fail with `execution_context_required`.
An asserted caller never inherits the direct default.

Before removing a context, repair active grants that reference it and review
existing token caveats. Active references block reload; tokens bound only to
retired contexts become stale. Stored token caveats cannot be amended. When
a stored token lacks valid `allowedExecutionContexts` or `readOnly`, strict
parsing denies it; issue a valid context-bound replacement. Validate
representative allowed/denied discovery, invocation, MCP,
Git, and audit behavior for every ingress path. See [resources](resources.md) for
resource/group exclusions and live context semantics.

## Secret keys

The broker token hash key and credential encryption keys are different secrets.
Generate them independently and store them in your platform secret manager.

For a new deployment using the production sample's file references, provision
`/etc/agent-access-broker/secrets` with owner-only permissions and broker-readable
ownership, then generate each key independently as the service user or assign the
new files to that user afterward. Run this only when initializing
new secret files; overwriting existing keys can invalidate tokens or destroy
access to stored credentials/passwords.

```bash
umask 077
for broker_key_name in credential-k1 token-hash-key browser-csrf-key password-pepper; do
  openssl rand -base64 32 | tr '+/' '-_' | tr -d '=' \
    > "/etc/agent-access-broker/secrets/$broker_key_name"
done
```

Each value must decode to exactly 32 bytes using unpadded base64url. Do not reuse
the broker token hash key as a credential encryption key, CSRF key, or local
password pepper.

The Microsoft client secret is an opaque nonempty string, not a generated
32-byte broker key. Put the secret **value** issued by Entra in the referenced
environment variable or file. Secret-ref values are trimmed when loaded. The
OIDC flow key, by contrast, must be an independent unpadded base64url value that
decodes to exactly 32 random bytes. Generate it independently with the same base64url recipe.

When rotating credential encryption keys:

1. Add the new key to `[[credential_encryption.keys]]`.
2. Set `[credential_encryption].active_key` to the new key id.
3. Reload or restart the broker.
4. Run `agent-access admin credentials rewrap --from-key <old-id> --to-key <new-id>`
   for each retained old key. Inspect the result and current used-key inventory.
5. Keep old keys configured until all credential material has been rewrapped and
   verified.

This operation also rewraps identity inventory, OAuth state, and private resource
attributes. Disabled Teams destinations still retain encrypted URLs and require
their keys for readiness and reveal. Rewrap preserves destination versions and
does not change the upstream Workflow URL. Replacing an actual URL is a separate
admin resource edit.

Broker token hash-key rotation is different: stored broker-token hashes depend
on that key. Rotating it invalidates lookup for existing token records. Plan replacement
token issuance as part of that change; credential rewrap does not convert hashes.

## Start and validate

Validate configs before shipping them:

```bash
agent-access-broker --config /etc/agent-access-broker/config.toml config validate
agent-access --config /etc/agent-access/config.toml config validate
```

Start the broker:

```bash
agent-access-broker --config /etc/agent-access-broker/config.toml serve \
  --listen 127.0.0.1:8787
```

Without `--config`, broker commands read the file named by
`AGENT_ACCESS_BROKER_CONFIG`, or else `/etc/agent-access/broker.toml`. Commands,
including `serve` and the default command, exit:

- `0` on success;
- `3` when the configuration cannot be read, parsed, or validated, or the
  compiled module composition is invalid;
- `2` for command-line syntax errors, or for `audit verify` without a SQLite
  audit store;
- `1` for any other failure, such as a held state lock, a listener that cannot
  bind, an out-of-range timeout or body-cap option, or a runtime error.

`serve` reports its failure on stderr as an `Error: …` line after the JSON
startup events.

The public listener exposes health, discovery, authenticated runtime specs,
invoke, self-service management, browser auth, and admin management routes under
`/v1`; when `[portal]` is enabled it also serves the same-origin portal under
`/ui`. Configure [native TLS](#listener-tls) or controlled HTTPS ingress, and
apply network exposure policy to this listener.

### Build provenance and deployed status

Production builds should inject immutable source provenance at compile time:

```text
AGENT_ACCESS_BUILD_COMMIT=<full lowercase 40- or 64-hex object ID>
AGENT_ACCESS_BUILD_PROVENANCE=release
AGENT_ACCESS_REQUIRE_BUILD_PROVENANCE=1
```

The build fails when release provenance is missing or inconsistent. Set
`AGENT_ACCESS_BUILD_PROVENANCE=release` only for a build from a clean checkout of
that exact commit, as the verifier below does: the `agent-access-broker`
executable then reports the commit as `evidence`-backed for itself, the host,
the SDK and every module it registers, which all come from this repository.
Without injected provenance, development builds are valid but report every
source revision as `unavailable` (`revision: null`).

An authenticated caller can verify the running binary with `agent-access broker
status` or `GET /v1/broker/status`. It requires a normal identity and request ID
but no admin right, provider grant, or execution context. The response names
the assembly (name, version, qualification label and source revision), the
linked host and SDK packages, and every compiled module package with its roles,
each with a source revision and its provenance, plus an inventory fingerprint
and the contract versions; see [the HTTP API](http-api.md) for the exact shape.
The module list is the compiled inventory, not the enabled configuration. The
upstream executable declares no qualification label, so it reports
`unqualified`; qualification evidence is the separate qualification receipt.

The `broker_starting` JSON event identifies the same executable with
`assemblyName`, `assemblyVersion`, `assemblyProvenance` (`evidence`,
`declared` or `unavailable`), `qualification`, and `inventoryFingerprint`, and
includes `assemblyRevision` only when a revision was supplied. The fingerprint
is the status's `inventoryFingerprint`: it covers the host, SDK and module
inventory with their revisions and provenance, and it does not change on reload.
The event also reports `configPath`, `publicListen`, `gatewayListen`,
`reloadTimeoutMs`, `shutdownTimeoutMs`, and `bodyHardCapBytes` when that cap is
set.

A distribution that assembles its own executable from the Broker host supplies
its own identity: its executable name and version, its qualification label,
its source revision and the revisions of the host and SDK it links, and a
provenance map keyed by the crate name and version of each registered module
package, each marked as declared or backed by its build evidence. The executable
exits `3` at startup, like an invalid composition, when that identity is
malformed or its map names an unregistered package, lists a package twice or
gives one conflicting revisions. Renaming the executable never changes where
the configuration, state, keys or locks are found, and its state locks still
exclude a differently named executable on the same state.

A source release follows the separate [prepare, qualify, and publish
workflow](release-readiness.md). Full qualification runs the native provenance
check below along with the other required gates. To verify a production binary
independently, use a clean checkout at a full commit or exact tag. As with the
other release entrypoints, inherited Git location/configuration overrides are
rejected and the actual repository root must match the verifier's source checkout:

```bash
node scripts/verify-release-provenance.mjs "<full-commit-or-exact-tag>"
```

The local verifier resolves the immutable commit and package version, then
checks `rustc -vV` and `cargo -V` against the exact `rust-toolchain.toml` pin.
It resolves the physical compiler and Cargo binaries from the reported sysroot,
rechecks their versions, and uses those absolute paths with Rust compiler
wrappers and extra Rust flags disabled. Nonempty ambient Rust/compiler/flag/
profile overrides are rejected, including common `CC`, `CXX`, `AR`, `CFLAGS`,
`CXXFLAGS`, `CPPFLAGS`, and `LDFLAGS` overrides and their host/target variants.
Unset rejected overrides before running this production check.

The build uses locked dependencies, the three provenance variables above, and
an explicit native host target under `target/<host-triple>/release`. The verifier
prints compiler/Cargo versions and paths plus paths and SHA-256 digests of
discovered Cargo configuration files. Before building, it runs
`cargo tree --locked --target <host-triple> -p agent-access-broker -p agent-access
-e normal,build --format '{p}\t{f}'` with the validated Cargo. Without dev edges
Cargo resolves no dev units, and `{f}` lists each package's resolved features,
including those a release package's default features enable. The check fails
when any package has the `test-support` feature or the graph links a workspace
crate whose `[package.metadata.agent-access] role` is `reference`. The verifier
also keeps each selected package's identity from that output, including its
source origin, so an optional dependency that only development features
activate is never counted. After
the build it rechecks the clean, unchanged `HEAD`, checks CLI startup with
`--help`, and starts the Broker on loopback with a temporary static identity.
Authenticated status must name the `agent-access-broker` assembly at the expected
version and report the expected commit as `evidence` for the assembly, host, SDK
and every module. Each stamped host, SDK and module package must resolve to
exactly one origin, a path package whose manifest Git tracks in the qualified
checkout; a same-version package from another source, or two origins sharing a
crate name and version, fails the check. Temporary processes and files are
cleaned up.

These checks do not establish a hermetic build. Cargo configuration includes,
profile/linker settings, native tools, build scripts, and system libraries are
not fully attested and can affect the output. Preserve the reported toolchain
and configuration inventory alongside qualification evidence and package metadata.

A configured remote build service is optional and selected explicitly:

```bash
BUILD_SERVICE_ENDPOINT="${BUILD_SERVICE_ENDPOINT:?Set BUILD_SERVICE_ENDPOINT}" \
node scripts/verify-release-provenance.mjs "<full-commit-or-exact-tag>" --build-service
```

The remote service must allowlist all three provenance variables for explicit
`build-cli --env` forwarding. This mode verifies copied-back executable startup
and Broker status, but the remote compiler, Cargo, and service configuration are
unverified. The checked local toolchain supplies metadata and the native target
only. An inherited `BUILD_SERVICE_ENABLED` alone does not select remote builds.
This separate remote check cannot substitute for native local release
qualification. Neither provenance mode creates archives, commits, tags, GitHub
releases, or uploads.

Runtime specs under `/v1/spec/*` require normal broker authentication, are
caller-filtered by token class, policy, service/action caveats, and management
rights, and return `Cache-Control: no-store`. Finite token resource values
remain request-time checks. Admin-only `visibility=all`
requests are intended for operator tooling and emit a structured security log
entry; monitor those events the same way you monitor other management surface
inspection.

If `[gateways]` are configured, bind protocol traffic on a separate listener:

```bash
agent-access-broker --config /etc/agent-access-broker/config.toml serve \
  --listen 127.0.0.1:8787 \
  --gateway-listen 127.0.0.1:8788
```

The gateway listener matches only configured gateway `broker_hosts`; it does
not serve public `/v1`, `/ui`, browser auth, self-service, or admin routes. Git
HTTP fetch and push forwarding are available for configured `repo.fetch` and
`repo.push` grants. Push receive-pack command prefixes are parsed before
upstream credential use so unsafe refs and capabilities are denied before
forwarding.

The gateway listener does not mount health or readiness endpoints. Use the
public listener's `/v1/healthz` and `/v1/readyz` routes for process/runtime
state, and use TCP or edge-proxy checks for gateway-port reachability.

### Listener TLS

The main listener (`--listen`, default `127.0.0.1:8787`) and optional gateway
listener (`--gateway-listen`) independently use HTTP or HTTPS. Enable HTTPS by
supplying both PEM paths for that listener:

```bash
agent-access-broker --config /etc/agent-access-broker/config.toml serve \
  --listen 0.0.0.0:8787 \
  --tls-cert-chain /etc/agent-access-broker/tls/public-chain.pem \
  --tls-private-key /etc/agent-access-broker/tls/public-key.pem \
  --gateway-listen 0.0.0.0:8788 \
  --gateway-tls-cert-chain /etc/agent-access-broker/tls/gateway-chain.pem \
  --gateway-tls-private-key /etc/agent-access-broker/tls/gateway-key.pem
```

To supply the file paths through the environment, use the
[listener path options](configuration.md#listener-transport). For example,
to serve HTTPS on the default listener, set the two paths before launch.

```bash
export PUBLIC_CHAIN_FILE=/etc/agent-access-broker/tls/public-chain.pem
export PUBLIC_KEY_FILE=/etc/agent-access-broker/tls/public-key.pem
agent-access-broker --config /etc/agent-access-broker/config.toml serve \
  --tls-cert-chain-path-env PUBLIC_CHAIN_FILE \
  --tls-private-key-path-env PUBLIC_KEY_FILE
```

The broker resolves each path at startup. Replace the files at the same
paths and reload to rotate the identity. Restart to pick up changed paths.

Omit a listener's TLS pair to serve HTTP on its address. Either listener can
use HTTPS while the other uses HTTP. Gateway TLS requires `--gateway-listen`;
an incomplete certificate/key pair is rejected. The two listeners may name the
same files if the certificate covers the names used by their clients. This
creates no additional listener: each port accepts its selected transport only,
with no protocol sniffing, redirect, or fallback from failed TLS to HTTP.
Startup validates all configured identities and binds all listeners before
serving any of them.

HTTPS supports TLS 1.2 and TLS 1.3 with HTTP/1.1 or HTTP/2 selected through ALPN.
A TLS client without ALPN uses HTTP/1.1. Plain HTTP listeners use HTTP/1.1.
For HTTP/2 the Broker requests `TCP_NODELAY` so that short writes can reach
the client promptly when it needs to update its receive window.
The main listener serves the same API,
MCP endpoint, browser routes, portal and health checks over either transport;
the gateway retains its own host-matched routes. TLS does not change
authentication, authorization, execution contexts or trusted-caller rules.
Client-address handling uses the actual TCP peer and the existing explicit
`network.trusted_proxies` policy.

Provide the leaf certificate first, followed by any intermediate certificates,
in one certificate-chain file of at most 512 KiB. The private-key file is at most
16 KiB and contains exactly one unencrypted PKCS#8 (`PRIVATE KEY`), PKCS#1
(`RSA PRIVATE KEY`) or SEC1 (`EC PRIVATE KEY`) PEM block. Certificate files
contain only `CERTIFICATE` blocks; both files allow only whitespace outside
their PEM blocks. Broker validates the certificate encoding and that the leaf
and private key match. It does not issue certificates, use ACME, or request
client certificates.

Both paths must name regular files and their final component must not be a
symlink. On Unix, the key must belong to the service user, have exactly `0600`
permissions and have one hard link. The certificate file must not be writable
by group or others; it may be publicly readable. Prefer absolute paths;
relative paths resolve from the process working directory. Keep key material
out of command arguments, logs and configuration text: these flags carry paths,
not PEM contents. `config validate` validates TOML, not these `serve` options;
TLS-file validation happens at startup and reload.

Private-CA and self-signed certificates are supported. Clients must trust the
appropriate issuer or certificate and verify the server name and validity
period. Broker does not require its own certificate to chain to its outbound
trust store. For the CLI, configure
[`service.tls.additional_ca_cert_files`](configuration.md#cli-client-config-and-config-validate)
while keeping certificate verification enabled. A reverse proxy connecting to
an HTTPS Broker listener likewise needs an HTTPS upstream with appropriate
certificate trust and name verification; preserve the original public Host.

For browser use, set `browser_auth.public_origin` to the canonical HTTPS origin,
including its port when non-default. That setting governs origin checks and
`Secure` cookies; listener TLS does not infer or replace it. When browsers use
a reverse proxy's existing public origin, changing only the proxy-to-Broker
transport does not change that origin or its browser-facing certificate.

Each HTTPS listener allows at most 64 handshakes at once, each with a five-second
deadline. A newly accepted socket is closed when capacity is full, without
queuing another task. Successful handshakes release that capacity, so established
HTTP/2 or MCP connections do not occupy handshake slots. Shutdown cancels pending
handshakes and drains established connections through the normal bounded shutdown.
Capacity is shared across all peers, including clients behind a proxy or NAT.
The `tls_handshake_capacity_exhausted` warning identifies the `public` or
`gateway` listener and reports rejections at most once per 30 seconds per
listener. Use ingress network access and connection-rate
controls when exposing listeners to untrusted clients.

Replace the certificate and key files at their configured paths, then trigger
[configuration reload](#config-reload-operations). Every reload reads both
configured identities even when the TOML text is unchanged. The complete
candidate, including all TLS material, must pass admission before the runtime
and identities are published together. A failure before publication preserves
the previous identities; post-publication reconciliation retains the ordinary
reload semantics. Connections accepted after successful publication use the new
identity; established connections continue normally. Changing bind addresses,
enabling or disabling TLS, or changing either file path requires restart.

### Local peer-credential socket

The Linux local listener serves operations performed as the calling OS user.
Configure `[local_socket]` with a path, `operations = ["identity_token"]` and
any service account names in `refused_os_accounts`. `serve --local-socket <path>`
overrides the configured path through reloads. Changes to effective local-socket
settings require restart; editing an overridden TOML path has no effect.
Managed identity authority, `[managed_store]` and `[credential_encryption]`
are required; `[broker_tokens]` is not.

Run the Broker in the host’s user namespace. Use a runtime directory owned by
its service account that local users may traverse, for example these unit settings:

```ini
RuntimeDirectory=agent-access-broker
RuntimeDirectoryMode=0755
```

Set `local_socket.path = "/run/agent-access-broker/local.sock"` to match. The
socket is mode 0666: access is decided from kernel peer credentials, not the
filesystem’s user identity. Keep the directory owned by the Broker service and
not writable by other users, and outside every workload mount. Inspect all
mount paths when enabling this operation. Do not grant another account write
access to the directory just to let it connect.

The server refuses UID 0, its own UID and listed accounts. It resolves the peer
UID to an OS name off the async workers under a bounded concurrency limit, then
requires that name to resolve back to the same UID. Only a human account with
that exact stored username can receive its existing token. Check
[username confirmation and offboarding](administrator-guide.md#local-os-account-access)
before enabling the listener. A missing token, paused or disabled account,
unconfirmed or reserved username, or more than 256 active groups counted for keys (including linked groups while directory integration is on) is refused.
The token’s **Broker tools** and **Read-only** settings do not affect this read.

A client can use `agent-access identity-token`, or override its socket with
`--socket <path>`. Success writes the credential and one newline to stdout;
failure writes a plain message to stderr and exits nonzero. Treat stdout as a
credential: pass it directly to the program that needs it, without logging or
printing it for inspection. The helper does not create or update token files.
The local operation requires a configured `[audit]` destination. Without one
it returns 503 `unavailable` and withholds the token. Once configured, an
authorized release proceeds even if the record cannot be stored. Monitor
[writer health and privileged losses](#writer-health-and-recovery).
Action `local.identity_token`
and `source.listener: "local"` identify the operation.
`providerAudit.localOperation` contains `uid`, `accountName`, `principalId` and
`outcome`; unknown identity fields are null. `reasonCode` is the wire refusal
code and is absent on success. Never put the token in a record.
See the [wire contract](http-api.md#local-identity-token).

The directory must already exist. Relative socket paths resolve from the
process working directory; parent traversal components (`..`) are refused.
The server refuses symlink components and unsafe ownership or write permissions; ancestors must belong to root or the
Broker, with no group/other write access except a root-owned sticky ancestor.
The final directory must not be group/other writable. Startup never removes a
preexisting socket path. Verify no Broker is using it before removing a stale
socket left by a stopped process, then restart. A preserved systemd runtime
directory (`RuntimeDirectoryPreserve=restart` or `yes`) can retain such a path
after a crash. Shutdown removes only the socket inode this process created.

The listener permits 32 concurrent connections globally, at most four per kernel
UID, and four concurrent blocking account lookups. Excess connections for one
UID are closed immediately. Global connection overload receives a best-effort
503 response without waiting for request bytes or a slow reader, with at most one
`local_socket_connections_full` warning per minute. Connection-level
accept errors retry immediately. Other accept failures are logged and retried
with a one-second backoff that shutdown can interrupt.

Each UID may send ten complete requests per fixed one-minute window. Further
requests receive 429 `rate_limited`, without an operation audit record; one
`local_socket_uid_rate_limited` warning is logged per window. For the first ten
operations, the server submits audit records for deferred delivery, including
root and own-UID refusals. The server
tracks at most 1,024 UID windows, expires idle windows after a minute, and closes
connections for new UIDs without a response if that bound is full, with at most
one `local_socket_uid_table_full` warning per minute. Existing UIDs retain their
budgets. These two warnings have independent windows and contain no peer,
account, request or token values. Neither refusal writes an operation audit.
Idle connections do not consume request rate or retain a window after they close.

These budgets apply to each kernel UID seen by the Broker, not to each actor or
login account. An account allowed to connect under multiple host UIDs, including
delegated subordinate-UID ranges, can consume a separate budget for each UID.
Such an actor can fill the global connection pool or UID table and deny other
local users service; its admitted requests can also produce audits across those
UIDs. Review host UID delegation and local socket reachability before enabling
this listener. The per-UID bounds do not isolate an actor with several UIDs.

The listener accepts one bodyless HTTP/1 request per connection, closes it after
the response, and bounds the head to 8 KiB, 32 headers and five seconds. A head
that never completes before disconnect, timeout, shutdown or its byte bound
produces no operation or audit. Response writes have a separate five-second
bound. These limits are fixed and separate from the public HTTP listener’s
admission pools.

### Process limits

Optional `serve` flags tune request, reload, and shutdown behavior:

| Flag | Default | Notes |
| --- | --- | --- |
| `--gateway-listen` | unset | Optional dedicated listener for host-matched gateway traffic. When unset, gateway config can validate but no gateway traffic listener is bound. |
| `--max-http-body-hard-cap-bytes` | `limits.max_http_body_bytes` | Transfer byte ceiling applied to public invoke and gateway readers, alongside smaller control-plane caps. Must be at least `limits.max_http_body_bytes` or the broker refuses to start. Surfaces as `bodyHardCapBytes` in the admin status response. |
| `--reload-timeout-ms` | `30000` | Bounds reload admission. Must be non-zero and no greater than `300000`. Surfaces as `reloadTimeoutMs` in the admin status response. |
| `--shutdown-timeout-ms` | `30000` | Bounds graceful process shutdown after `SIGTERM` or `SIGINT`. Must be non-zero and no greater than `300000`. Surfaces as `shutdownTimeoutMs` in the admin status response. |

The startup body hard cap defaults to the configured body limit. Set an explicit
larger `--max-http-body-hard-cap-bytes` only when a future reload needs a larger
transfer limit. Authentication bodies have a separate 16 KiB ceiling and
five-second receive maximum; control-plane JSON and management bodies use 1 MiB,
except authenticated imported-document uploads, which allow 4 MiB. Anonymous
uploads retain the 1 MiB cap. These management routes, including document uploads,
have a fifteen-second total receive maximum. A smaller
`limits.request_body_timeout_ms` applies too.
Invocation JSON, multipart files and Git uploads retain the configured transfer
cap and total receive deadline (five minutes by default). Public idle timing uses
`limits.streaming_idle_timeout_ms`; Git uses its matched gateway idle setting.
Health/readiness probes remain available when global concurrency is saturated.
Anonymous control-plane body reads can occupy at most a quarter of global slots
(minimum one), leaving capacity for authenticated traffic when the global limit
exceeds one.

Revocation, account disablement, and policy or ordinary credential changes apply
to newly admitted work. Already prepared requests retain their captured authority
and may complete after the change; several requests may already be prepared, up
to the concurrency limits. Upload deadlines bound caller-controlled delay but do
not cancel work already dispatched. If incident response requires stopping all
prepared work, stop ingress and terminate the Broker process before resuming with
the changed state; graceful draining permits admitted work to finish. Inspect
audit and upstream state for operations whose completion is uncertain. Delegated
OAuth and private-resource dispatch checks remain independently enforced.

On `SIGTERM` or `SIGINT`, the broker closes pending rate admission, removes
queued tickets without dispatch, and finalizes their outcomes before audit
shutdown. It stops accepting new public and gateway connections, cancels pending
TLS handshakes, and lets already
admitted work drain within `--shutdown-timeout-ms`,
then cuts off the connections still open. If the timeout is reached while
streaming downloads are still open, the broker cancels those streams and
attempts to submit their terminal records. Once the connections have ended,
the broker closes the HTTP MCP sessions
still open, within the remaining budget and at least 100 ms, without cancelling
admitted operations; a close that does not finish is logged as
`mcp_session_shutdown_unfinished`. Unix `SIGUSR2` reloads continue to work before shutdown starts; once
shutdown has started, reload signal handling exits and no new reload is
admitted. After in-flight operations drain, the broker stops command-import
processes, which can outlive the call that started them: every command process
group still running, including one whose call has already ended, is killed
with `SIGKILL`. Calls waiting for a concurrency slot keep waiting during the
operation drain; one its deadline stops reports the usual `unknown` outcome.
`operation_cancelled` with nothing applied is only the backstop for a call that
reaches its command after the command drain has begun. The broker waits within the
remaining budget, and at least 100 ms, until each process is reaped and its
concurrency slot released. Processes still unreaped are logged as
`command_process_shutdown_unfinished`. The audit writer gets the remaining
shutdown budget, with a minimum of 100 ms. On timeout, `audit_shutdown_failed`
reports the pending record and byte counts, including retired writers.
Pending records can be lost when the broker stops. A descendant that left its command's
process group is not killed. Command runs that fail log `command_import_failed`
with the failure category and exit status or signal; set the command's
`log_stderr` only while debugging, because the Broker cannot redact secrets a
command prints. Command download validation, decoding and hashing retain a
command budget unit after its process has been reaped, within the original
command deadline. A retained file is not an unfinished process. Once validated,
delivery releases the command budget and retains global/principal request
capacity instead, including any outstanding byte chunks. Size both worker and
delivery memory using the [command download bounds](command-imports.md#download-bounds).
The broker also gives Tokio blocking tasks up to
another `--shutdown-timeout-ms` after the in-runtime drain completes. For systemd, set
`TimeoutStopSec` to at least `2 * --shutdown-timeout-ms` plus a small scheduler
and process-exit margin so the broker can finish both bounded phases.

## Outbound certificate trust

The Broker defaults to the native CA store visible to its service process.
For an internal service such as CloudBees, install the issuing CA in that store
and reload the Broker. If managing a separate bundle is preferable, configure
`network.outbound_tls.trust = "system_plus_custom"` with an absolute
`ca_certificate` path. Use `custom` only when the bundle contains all roots
needed by every outbound service, including Microsoft sign-in if enabled.
See [outbound TLS configuration](configuration.md#networkoutbound_tls).

Run `agent-access-broker --config /path/to/broker.toml config validate` as the
service account with its certificate environment before reloading. Check
`SSL_CERT_FILE` and `SSL_CERT_DIR` if host `curl` works but Broker TLS fails.
They can change which roots the native loader sees. A changed bundle at the
same path is picked up by reload; a missing or malformed bundle rejects the
candidate and preserves the active trust snapshot.
Native-store read errors reject admission and identify the underlying error.
Unusable individual native certificates are skipped; startup and reload log a
warning with their count. `config validate` does not print this warning, but
rejects an empty usable native store. Custom bundles reject any invalid
certificate.

## Health and readiness

Use liveness for process supervision:

```bash
curl -fsS http://127.0.0.1:8787/v1/healthz
```

`GET /v1/healthz` always returns HTTP 200 with `{"status":"ok"}` when the
process can answer the route.

Use readiness before routing invoke traffic:

```bash
curl -fsS http://127.0.0.1:8787/v1/readyz
```

`GET /v1/readyz` returns HTTP 200 when runtime dependencies are ready and HTTP
503 otherwise. Readiness checks include the upload spool, managed store,
encryption keys, identity source readiness and configured credentials. Audit
delivery has [separate health and alerts](#writer-health-and-recovery). A
healthy readiness probe can coincide with a complete audit outage.

The optional gateway listener has no `/gateway-healthz` or `/gateway-readyz`
routes today. Do not point health probes at the gateway listener; use TCP or
edge reachability there and the public `/v1/readyz` route for broker readiness.

## Single-node ownership locks

`serve` fails closed before binding listeners unless it owns exclusive advisory
state locks for:

- `[managed_store].path`, when `[managed_store]` is configured;
- `[audit].path`, when `[audit]` is configured;
- `[limits].upload_spool_dir`, always.

The broker uses small sibling lock files for managed-store and audit files
(`<file>.agent-access.lock`) and `.agent-access-broker.spool.lock` inside the
upload spool directory. Lock files are owner-only regular files and contain
non-secret diagnostic metadata such as the holding executable's assembly name
and version (`program`, `programVersion`), PID, hostname, node ID, config path,
target paths, and lock file path. Lock file names do not depend on the
executable, so differently named broker executables cannot own the same state
at once. The offline
`agent-access-broker audit verify` command takes the audit lock too, so it
fails while a broker owns the audit database.

Lock-file existence alone is not a failure. If a broker exits or the host is
restored from backup, stale unlocked lock files can remain and the next broker
that acquires the advisory lock overwrites their metadata. When startup or
reload reports that a state lock is held, first find and stop the other live
broker process or correct the config so the two processes use disjoint state
sets. Deleting a lock file is not the normal recovery action and does not
release a lock held by a live process.

For systemd, configure one service unit per state set. Avoid restart loops that
hide a persistent lock conflict; a repeated state-lock startup failure usually
means another broker instance already owns the configured local state.

## Config reload operations

Config reload and status are admin-management routes on the public listener:

| Method | Path |
| --- | --- |
| `POST` | `/v1/admin/config/reload` |
| `GET` | `/v1/admin/config/status` |

Use the CLI with an admin-capable identity:

```bash
agent-access admin config status
agent-access admin config reload
```

Browser admins can also use the portal's **System** page (the gear in the Admin
top bar), which shows the runtime and the last reload attempt. The reload action
is state-changing, so browser requests require the CSRF token issued with the
session.

For headless service-manager reloads on Unix, send `SIGUSR2` to the broker
process. This is the preferred hook for `systemd` `ExecReload` because it does
not require an HTTP client.

Reload is atomic for new requests: a successful reload swaps in a new snapshot,
and a failed reload leaves the active snapshot unchanged. Concurrent reload
attempts return `reload_in_progress`.

The same reload path also rotates [listener TLS identities](#listener-tls) at
the process's configured file paths, even when the TOML content is unchanged.
If either identity or another candidate setting fails admission, neither TLS
identity changes. Listener addresses, TLS mode and file paths are process
settings and require restart.

Reload cannot change the audit backend or the node ID. Changing `audit.type`
(including adding or removing `[audit]`) or the effective
`deployment.node_id` fails with `config_admission_failed`; restart the broker
instead. The process shares a writer across unchanged reloads. A new
`audit.path` with the same type is opened and validated before activation.
The broker offers the reload record to both stores on a best-effort basis.
Queued records stay with their original destination. Reload never creates or
migrates a SQLite audit database, so select a database that a broker startup
already created and migrated. Audit query cursors stay valid across a reload
unless `audit.path` now names a different database.

A reload that removes a context referenced by an active TOML or managed grant
fails admission and leaves the active snapshot unchanged. Disabled or deleted
managed grants do not block removal, but remain visibly stale and cannot be
enabled until repaired. Stored token caveats do not block reload; tokens bound
only to retired values become stale and unusable.

## Service logs and correlation

`agent-access-broker serve` writes structured JSON tracing events to stderr.
`agent-access-broker config validate` keeps its human stdout/stderr behavior and
does not install the service subscriber.

Request traces record standard HTTP methods by name and extension methods as
`OTHER`, so caller-supplied method tokens do not enter diagnostics.

The default service filter is:

```text
agent_access_broker=info,agent_access_broker_host=info,agent_access_core=info,agent_access_provider=info,axum=warn,tower=warn
```

Override it with `RUST_LOG` using standard `tracing_subscriber::EnvFilter`
syntax. An invalid `RUST_LOG` does not prevent startup; the broker falls back to
the default and emits one `logging_filter_invalid` warning event. Process
lifecycle (`agent_access_broker_host::lifecycle`), HTTP, MCP, management,
gateway, and reload events use `agent_access_broker_host::…` targets. Target
directives match by prefix, so an `agent_access_broker` directive also covers
them; use the full module path to select one host module.

Microsoft OIDC exposes a permanent, opt-in identity diagnostic at the narrow
`agent_access_broker::handlers::oidc=debug` target. Enable it without enabling
debug output from dependencies or the rest of the broker:

```text
RUST_LOG=agent_access_broker=info,agent_access_broker_host=info,agent_access_core=info,agent_access_provider=info,agent_access_broker::handlers::oidc=debug,axum=warn,tower=warn
```

For systemd, set that value in an `Environment="RUST_LOG=..."` service drop-in,
then run `systemctl daemon-reload` and restart the broker. Follow and filter the
JSON events with, for example:

```bash
sudo journalctl -u agent-access-broker -f -o cat \
  | jq 'select(.event == "oidc_claims_observed")'
```

The `oidc_claims_observed` event is emitted only after the ID token and stable
Microsoft identity have been cryptographically validated. It covers successful
callbacks, pending-enrollment and JIT admission denials, incomplete group claims,
and store/conflict outcomes. Fields include the request IDs, canonical tenant and user Object IDs,
sanitized `name`, `preferredUsername`, and `email`, group-claim status, the
deduplicated claimed group Object IDs, admission outcome, and—on success—the
matched external groups and resulting broker/policy groups. These fields are
directory metadata and PII; apply appropriate journal access and retention.
The event never contains an ID/access token, authorization code, client secret,
flow key, state, nonce, PKCE value, cookie, session token, or raw JWT payload.
Durable audit records are unchanged.

An `admissionOutcome` of `pending_enrollment_owner_disabled` means the validated
email matched a pending reservation whose Broker account is disabled. Inspect
that account's status and enrollment; adding a group mapping will not bypass
the disabled owner. `jit_disabled` and `no_mapped_group` instead describe
unmatched JIT admission. All three return the external `oidc_admission_denied`
reason without exposing which account or reservation matched.

Example event:

```json
{"level":"INFO","target":"agent_access_broker_host::lifecycle","event":"broker_listening","nodeId":"broker-prod-1","listener":"public","address":"127.0.0.1:8787"}
```

The `http.request` span, the `broker_listening` and `config_reload_completed`
events, and audit writer, maintenance, and query failure events carry the broker's
`nodeId`, so logs from several brokers can be told apart. A `broker_listening`
event's `address` is the address its listener bound: with `--listen` port 0 it
names the port the system assigned.

Request spans and invoke/reload/audit/upstream events include
`agentRequestId`, `brokerRequestId`, `listener`, `service`, `action`,
`operation`, `principal`, `decision`, `reasonCode`, `http.statusCode`, and
`durationMs` when those values are known. Paths are logged as route templates
where possible; query strings, credentials, tokens, cookies, request/response
bodies, resource-scope values, and sensitive path values are not logged.

A failed provider parser or protocol stage may add the optional closed
`diagnosticCode` field to the terminal `invoke_completed` event. For example,
`draft_position_shape_invalid` identifies a malformed GitLab draft-position
readback without logging the position or draft body. Correlate the event
with the response using its `agentRequestId` and `brokerRequestId`.

Confluence `space.list` uses `confluence_space_list_*` diagnostic codes to
identify invalid collection shape, excessive result count, invalid or repeated
continuation cursors, invalid `id`, `key`, `name`, `type`, or `status`, and
duplicate IDs or keys. For example, `confluence_space_list_key_invalid` names
the rejected field without exposing its value or the upstream response body.

`diagnosticCode` is strictly an operator-log field. It is never returned in a
response envelope or result, set in an HTTP header or request span, or written
to durable audit records. Keep using the public `reasonCode` and safe result for
caller behavior; the internal code must not be copied into caller-visible or
audit records.

Confluence move proof failures have a separate protected audit record under
`locationAuthorization.rootVisibility`. The
`confluence_move_relation_unresolved` diagnostic identifies the configured
resource/group references for the required root that could not be checked.
`root_budget_exhausted` distinguishes bounded work from unconfirmed visibility;
an operation-wide limit may have no individual resource reference. A missing root
can be unreadable rather than deleted, especially with per-user credentials.
Because content identity carries no saved space, an unreadable required exclusion
can block moves anywhere in the site. Diagnose the account's visibility or
explicitly revise the policy; removing an exclusion broadens access. These facts
are protected audit data, not the operator-only `diagnosticCode` described above.

Content-constrained Confluence search performs sequential current metadata checks
before releasing results, with at least a content and space read in both initial
and final passes for each candidate. Account for upstream rate limits and client
request timeouts. Proof budgets can shorten a result page or deny a request that
cannot complete one candidate; a stale inaccessible indexed row can fail the whole
response. Pure scalar-space authority retains its single-query indexed path and
index-lag limitations. See [content access](confluence-content-access.md#search-and-discovery)
for the exact path selection and outcomes. No root-space cache or broader-query
fallback avoids these checks.

A provider outcome its contract does not allow logs a `provider_contract_failed`
warning with `service`, `action`, `phase` (`scope_resolution`,
`body_admission`, `invocation`, or `credential_verification`), `emission`
(`hook_failure`, `late_stream`, or `upstream_trace`) and a `diagnosticCode`
such as `provider_reason_host_only` or `provider_domain_reason_unregistered`.
The caller, stream audit record, or trace sees `broker_provider_contract_failed`
instead of the provider's reason, and the operation's `invoke_completed` event
carries the same `diagnosticCode` when an invocation hook was rejected. A trace classified
outside any provider hook logs `provider_hook_context_missing`.

A delegated OAuth connection that does not qualify for its permission profile
logs a `permission_ineligible` warning under `agent_access_core::oauth` at
consent and at target revalidation after a refresh, never on each lease check.
It names the registration and permission profile, whether the profile's target
was discovered, the requested scopes the token and the target lack, and the
discovered target IDs, without tokens, codes or secrets. See
[OAuth refresh and recovery](oauth.md#refresh-durability-and-recovery) for its
fields and [Atlassian connection failures](oauth.md#atlassian-connection-failures)
for the usual causes.

For Jira search result denials, `jira_search_issue_key_invalid`,
`jira_search_issue_project_mismatch`, and `jira_search_project_unauthorized`
distinguish metadata validation from project containment. The raw audit's
`providerAudit.searchResultValidation` supplies bounded masked identifier shapes,
fingerprints, and independent check results. See
[Jira search diagnostics](providers-jira.md#diagnosing-rejected-search-results)
for the fields and reproduction collection steps; debug logging is unnecessary.

The `jira_comment_adf_*` codes distinguish invalid comment ADF, unsupported
nodes or marks, and byte or complexity limits. The log carries a fixed category
without comment content. See [Jira comment body diagnostics](providers-jira.md#diagnosing-rejected-comment-bodies).

For correlation troubleshooting, start with the `agentRequestId` and
`brokerRequestId` in the CLI or HTTP response envelope, then search broker JSON
logs for either ID. Broker-owned upstream Jira, Confluence, GitLab REST, and
Provider requests also carry those IDs in `X-Agent-Access-Request-Id` and
`X-Agent-Access-Broker-Request-Id`, so upstream service logs can be joined to
broker events without forwarding authorization, identity-token, cookie, or
credential material. This release does not expose `/metrics` or a metrics
exporter; use JSON tracing plus the audit store until a dedicated metrics
surface is added.

## Audit operations

**Delivery is deferred and best effort.** Without `[audit]` the broker
disables auditing. With a destination configured, the broker immediately
offers redacted records to a bounded writer. Ordinary operations never wait
for writer capacity, storage or recovery. The caller receives the actual
outcome even during a complete audit outage. This includes authorization
refusals, provider calls, gateway traffic, sign-in, logout, one-time keys and
tokens, password changes, application access, local token release and reload.
The broker never repeats an operation to recover its audit history.

Only two administrative reads require confirmation when auditing is enabled.
After authorization and CSRF checks, `admin.principals.identity_token.reveal`
and `admin.policy.resources.attribute.reveal` must record an attempt before
decrypting plaintext. The broker gives the writer at most **one second total**
and fails immediately if delivery is known to be unavailable. Failure,
timeout or uncertainty returns 503 `audit_unavailable` without plaintext.
An expired attempt awaiting dispatch is skipped. A write already in progress
can finish late. Even a confirmed attempt leaves the outcome unknown until
there is independent evidence of completion. With auditing disabled, neither
read requires this confirmation. The [local socket](#local-peer-credential-socket)
has its own requirement for a configured destination.

When investigating a request, compare the response, current state, upstream
records and broker logs using request IDs. Never repeat a side effect just
because an audit record is missing. Review [delivery alerts](#writer-health-and-recovery)
before relying on the available history.

Agent-token issuance audit includes the authenticated actor, target owner,
token ID/class/name/expiry, allowed services and contexts, and
canonical per-service action/resource restrictions. Completion
`providerAudit.management.target` includes `boundary.readOnly` and
`issuanceAuthority` (`personal` or `administrative`). Personal success records
`agentTokenIssuancePolicy` with source and the complete enabled-context rows,
including each mode and winning group IDs captured inside the insertion
transaction. Administrative success identifies its separate authority.
Permission changes record the actual previous/current complete configured pairs;
principal creation records its initial pair, including defaults. No-op replacements
do not report a policy change. These records are globally scoped; context names
do not supply service scope. Personal refusal uses `token_issuance_denied` with
category `disabled`, `context_not_allowed`, or `read_only_required`. Audit never
includes the raw token secret.

Token insertion and submission of the completion record survive a client
disconnect. A committed issuance returns the one-time secret even when
audit delivery fails. If the response is lost, inspect and revoke any unused
token before deliberately issuing another. The managed and audit stores
commit independently.

Runtime denial continues to use existing reason codes:
`service_action_denied` for service/action/resource caveat rejection,
`scope_unresolved` when a restricted canonical scope cannot be resolved, and
`execution_context_denied` for context caveat rejection. A write refused on a
[read-only identity path](managed-identity.md#read-only-paths) is
`service_action_denied` with reason `identity access is read-only` and audit
`identityAccess: {readOnly, requestedService, requestedAction}`; attested
invocation records carry `identitySource.readOnlyAccess`. A write refused by a
token's stored ceiling uses `service_action_denied`, message `broker token is
read-only`, and `brokerToken` audit details with token ID, service, action and
`readOnly: true`; it does not masquerade as a trusted-path refusal.

Configure the audit store explicitly. The SQLite backend is a standalone
database that the portal, CLI, and API can query:

```toml
[deployment]
node_id = "broker-prod-1" # recommended; defaults to the host name

[audit]
type = "sqlite"
path = "/var/lib/agent-access-broker/audit/audit.sqlite"
retention_days = 30
queue_capacity = 1024
# terminal_queue_capacity defaults to limits.max_concurrent_requests.
durability = "write" # write | sync_data | sync_all
```

Use the JSONL backend instead when a log shipper consumes the files. JSONL
records cannot be queried through the broker:

```toml
[audit]
type = "jsonl"
path = "/var/log/agent-access/audit.jsonl"
rotate_bytes = 104857600 # JSONL only; 100 MiB default
retention_days = 30
durability = "write"
```

The backends are alternatives, not a pipeline: records go to exactly one, the
broker does not import JSONL history into SQLite, and changing `type` requires
a restart. Both write the same record JSON, and every record carries `auditId`
(unique per record) and `nodeId`, so records from several brokers can later be
merged without collisions.

Some operations report multiple phases. For example, password changes,
authenticated logout and resource changes submit an attempt and a separate
outcome. An attempt marked **Allowed** shows admission only. A completion
can arrive without a start, and an attempt can remain alone. Failed session
revocation still returns a sanitized error and retains the cookie for retry.
Resource and resource-group success records include safe event-time names
and changes searchable with SQLite. See the
[change-record contract](http-api.md#resource-and-resource-group-change-records)
and [portal walkthrough](portal-guide/auditor.md#follow-resource-and-resource-group-changes).

The writer handles storage off the request and streaming paths. It bounds
work by record count and serialized bytes, including outstanding batches and
retries. `queue_capacity` bounds ordinary work. Refusals have a separate cap.
`terminal_queue_capacity` protects completions and defaults to
`limits.max_concurrent_requests`. A smaller positive value is valid and can
increase losses in bursts. Stream starts reserve no future slot. A completion,
error, cancellation or client disconnect triggers its own submission even
when the start was dropped. See [audit settings](configuration.md#audit).

Durability applies only to records the writer actually writes, including
confirmation of the two plaintext attempts. An application crash can lose
pending records in every mode. JSONL `write` uses the page cache and both
sync modes cost a sync per record. SQLite `write` uses
`synchronous = NORMAL` and can lose recent commits on power loss.
`sync_data` and `sync_all` use `synchronous = FULL` and sync every batch
commit. `sync_all` also syncs the parent directory after database creation.

Use a dedicated parent directory for the audit store. On Unix, the broker
creates the parent directory owner-only and creates the JSONL file or SQLite
database with owner read/write permissions; it never follows a symlinked audit
path. Existing parent directories must already be broker-owned and owner-only,
and a SQLite database and its `-wal`/`-shm` sidecars must stay `0600` and owned
by the broker user. Invalid destinations, conflicting state locks and
incompatible SQLite schemas prevent startup. Permission or ownership drift
at runtime can interrupt delivery. Repair it promptly even if readiness and
ordinary traffic are healthy.

### Retention and maintenance

Both backends run retention at most once an hour on the writer thread.

- **JSONL** deletes rotated files (`<path>.<UTC timestamp>Z.<uuid>`) whose
  modification time is older than `retention_days`. Retention counts from a
  file's last write, so records stay until their file has rotated and then aged
  past `retention_days`. Only names that rotation produces are deleted, never
  the `.agent-access.lock` file or other files sharing the prefix. Monitor
  delivery failures and free space when pruning fails. After a crash, a file
  can end in a partial line. The writer rotates that file before appending
  a new record. Have the log shipper flag incomplete lines for review.
- **SQLite** deletes rows older than `retention_days` in transactions of at most
  2,000 rows, then runs optional compaction: full-text index merges, incremental
  vacuum when more than 25% of pages are free, `PRAGMA optimize`, and a passive
  WAL checkpoint. Each bounded step runs between queued audit work. A failed
  delete is retried independently of readiness. If optional maintenance
  fails, the writer logs
  `audit_maintenance_failed` with the `slice` and `sqliteErrorCode`, skips the
  rest of that cycle's optional work, and retries next cycle, and admin
  `config.status` reports it as `audit.maintenanceFailure` (`slice`,
  `errorCode`, `at`) until that slice next succeeds. When readers hold older
  snapshots, or the WAL stays above 256 MiB after the checkpoint, the writer
  logs `audit_wal_checkpoint_deferred` with `walBytes` and retries next cycle;
  long audit queries or an online backup cause this, and it needs attention
  only if it persists. The database file does not shrink below its high-water
  mark except through incremental vacuum.

### Writer health and recovery

Check `agent-access admin config status` and monitor `result.audit.delivery`
on each broker, separately from `/v1/readyz`. Alert on the following signals.

- A false `healthy`, rising `oldestPendingMs`, sustained `pending` or
  `pendingBytes`, and increases in `retries` indicate delivery problems.
  Use `lastSuccessAt` together with traffic and backlog. An idle broker
  can have an old success time.
- Increases in `dropped` indicate known losses. Treat `droppedPrivileged`
  as urgent, including possible unrecorded local token releases. Inspect
  `droppedRefusals`, `droppedCompletions`, `droppedOverload` and
  `droppedOversize` to identify affected work and causes. These breakdowns
  can overlap. Failed logins and authenticated policy denials share the
  bounded refusal queue. Heavy login failures can displace other denials.
  `droppedOversize` counts records rejected while measuring their
  serialized size at admission. Records that exceed the storage limit only
  after search text is added count toward `dropped` and their event class.
- An increase in `uncertain` means the writer cannot confirm whether a
  record reached storage. Use the `brokerRequestId` from an available loss
  diagnostic to inspect the request timeline or find JSONL records. The
  `auditId` identifies the same event across retries.
  An uncertain result alone cannot establish either delivery or loss.

Watch for `audit_delivery_lag` and `audit_delivery_recovered` on each node.
A separate, rate-limited `audit_event_lost` diagnostic flags individual losses
and uncertain writes. Alert immediately on `privileged=true`. Diagnostics can
also be dropped when logging is blocked.
The lag diagnostic reports aggregate counts and current failure classes
without storage error text. Check disk space, permissions, file ownership,
SQLite sidecars and JSONL rotation. The writer attempts recovery on a timer
even without traffic or health probes. SQLite tests a small synthetic write,
rolls it back and commits a [probe timestamp](database.md#writing-retention-and-maintenance).
A successful probe cannot guarantee free space for a large batch.

A recovered writer can submit a redacted `broker` event with action
`audit.gap`. Global administrators and auditors can review its `dropped` and
`uncertain` counts in `providerAudit`. The summary cannot recreate missing
records.
A process crash can lose the backlog, counters and even evidence of a gap.
Keep external alerts and incident records. If a writer exits, reload the
configuration or restart the broker to open a new writer.

### Verify a SQLite audit database

Startup checks only the audit database's catalog. To check the whole file,
stop the broker and run:

```bash
agent-access-broker --config /etc/agent-access-broker/config.toml audit verify
```

The command takes the audit state lock, so it fails while a broker owns the
database. It checks the catalog as startup does (without migrating), runs
`PRAGMA integrity_check` and the full-text index integrity check, prints each
result, and exits `0` when all pass, `1` when a check finds a problem, `2` when
audit is disabled or `type = "jsonl"`, and `3` for an invalid config. Startup
rejects a database with unknown or mismatched migrations; the broker never
resets or deletes audit data, so restore a good copy or point `audit.path` at a
new file.

### Query audit records

Audit queries need `audit.type = "sqlite"` and `[management]` enabled.
`agent-access admin config status` reports `nodeId` and `audit.type`; browser
sessions report `auditQueryable`. With JSONL or audit disabled, the query
routes are absent from the runtime catalog and return 404
`audit_query_unavailable`.

Results contain stored records only. A successful request can precede its
search result. Restart the search from the first page to catch late arrivals,
or refresh the request timeline. A missing record or phase leaves that part
of the history unknown. Visibility restrictions, retention and delivery
losses can all produce gaps.

Admins and auditors see every stored record, service policy managers see records for the services
they currently manage (including admin actions on those services, such as
manager assignments and credential changes), and every managed user with self-service enabled sees
records whose principal is their own. Admins use the portal's Admin > Audit page (service policy managers
see Audit beside Policies) or the admin CLI. Each command prints one page;
pass the previous page's `result.nextCursor` to continue with the same filters
and time window:

```bash
agent-access admin audit events list --since 24h --decision deny --service jira
agent-access admin audit events list --cursor "<result.nextCursor>"
agent-access admin audit requests inspect "<broker-request-id>"
```

The portal's **Service** filter matches the recorded service. **Broker** is
available in every visibility tier for internal activity; related-service tags
identify service-specific administration. CLI/API callers can additionally use
`--scope-service`/`scopeService` to combine calls and administration concerning
one service. Management admission rejections use `broker` in audit, HTTP rejection
envelopes, and the `request_limited` log field, without changing limiter keys or
visibility. Canonical broker action suggestions come from `/v1/audit/options`
or `/v1/admin/audit/options`, trimmed to the visibility tier. These reads do not
scan audit history, occupy audit reader connections, or write audit records.
The portal also offers configured provider actions; manual filters remain
usable for other values or when suggestions are unavailable.

Filters include time range, principal, service, action (exact or `prefix.*`),
decision, reason code, phase, token, grant, node, request ID, and full-text
`--query`. See [cli.md](cli.md) and [http-api.md](http-api.md#audit-queries)
for every option. Each SQLite audit store runs at most 4 queries at once with
16 waiting (more return 429 `concurrency_limited`), and a query that exceeds its
5-second budget returns 503 `audit_query_timeout`; narrow the filters.

Successful read-only management operations, audit queries included, are not
written to the audit store and emit no log event, so portal page loads do not
fill the store and the viewer and other reads keep working while audit writes
fail. Denied and failed reads, mutations, logins, reloads and invocations
submit records on a best-effort basis. Ordinary logged-out
session probes with no session cookie also write no audit record. Invalid or
expired presented cookies and admission rejections remain audited. Secret
reveals, the policy export (`admin.policy.grants.export`), credential
verification, live Microsoft directory searches and group member reads, and OAuth callbacks stay audited when they succeed. See
[http-api.md](http-api.md#management-audit) for the operations that are not
audited. Where per-read access records are required, keep access logs at the
fronting proxy.

Audit records intentionally omit upstream secret material, request bodies that
may contain secrets, and raw broker-token values. They do include principal,
groups, source, service, action, decision, reason code, matched policy grant,
resource scopes, credential mode, and provider-specific sanitized metadata.
Git gateway header denials can appear in two shapes. Pre-authentication
classifier denials, such as malformed `Git-Protocol` or POST `Content-Type`,
use anonymous principal context and synthetic `action = "gateway.classify"`.
Representation-header denials after the Git action is known, such as
unsupported `Content-Encoding` or `Trailer`, are authenticated and action-scoped
to `repo.fetch` or `repo.push` with `reasonCode = gateway_header_denied`.

## Backup and restore

Back up these items together:

- A consistent managed-store SQLite backup. Use SQLite online backup while
  running, or stop the broker before copying the database and any WAL/SHM files.
  Copying the database file alone during writes is not a consistent backup.
- The broker token hash key secret.
- Every credential encryption key still used by stored credentials, identity
  inventory, delegated connections, imported secret slots, or private resources,
  including disabled records. Also preserve the browser CSRF key and local-password
  pepper; losing the pepper prevents verification of existing local passwords.
- When Microsoft OIDC is enabled, the current client secret and dedicated flow
  key. Preserve the exact prior values only if still-live pending login flows
  must survive restoration.
- The broker config and CLI config used for the deployment, plus all referenced
  provider, OAuth client, and trusted-caller secrets needed to restore service.
- The audit store, if audit history must survive loss of the host. The managed
  store backup does not contain it.

Losing the credential encryption keys makes managed credential material
undecryptable. Losing the broker token hash key prevents stored broker tokens
from resolving. Losing only the SQLite file removes principals, rights, token
records, credential metadata, encrypted credential material, Microsoft login
links, external-group mappings, membership evidence, stored Microsoft refresh
tokens, and pending OIDC flows.

Back up a SQLite audit database with SQLite's online backup while the broker
runs, for example as the broker user, after provisioning the owner-only backup directory:

```bash
umask 077
sqlite3 /var/lib/agent-access-broker/state/managed-store.sqlite3 \
  ".backup '/var/backups/agent-access/managed-store.sqlite3'"
sqlite3 /var/lib/agent-access-broker/audit/audit.sqlite3 \
  ".backup '/var/backups/agent-access/audit.sqlite3'"
```

or copy the database with any `-wal` and `-shm` files while the broker is
stopped. For JSONL, copy the live file and its rotated files. Restore audit
files with owner-only permissions and broker ownership, and run `audit verify`
on a restored SQLite database before starting the broker. A restored copy keeps
its `database_id`, so audit query cursors issued for it remain valid. Do not
back up `*.agent-access.lock` files.

Restore the SQLite backup, broker config, and broker-token key as one matched
state set. A current valid Microsoft client secret and a new OIDC flow key may
be used if pending login flows are intentionally discarded; changing either
invalidates those flows. Changing `public_origin` also invalidates pending
flows. Changing `client_id` additionally invalidates Microsoft membership
evidence and Microsoft browser sessions, while changing `tenant_id` is rejected
as long as durable Microsoft login methods or group bindings exist. Restoring
never extends Microsoft membership evidence: expired evidence stays expired
until a new sign-in or, with membership renewal, a renewal replaces it. The
backup also restores the encrypted Microsoft refresh tokens it held, which need
their credential encryption keys; renewal resumes with each one that Microsoft
still honours, and a person without a restored token, or whose restored token
Microsoft rejects, signs in again. Restoring an older backup does not revoke
tokens stored since then at Microsoft; see
[revoking stored refresh tokens](#revoking-stored-refresh-tokens). If a
restored backup contains live browser sessions, restoring the matching
broker-token hash key preserves their token lookup, while normal session and
Microsoft-membership expiry checks still apply.
### Restore verification

1. Stop the broker and prevent automatic restart. Restore into broker-owned,
   owner-only directories with the matched configuration and secret material.
   An online-backup database is self-contained; do not pair it with unrelated
   stale WAL/SHM files from another snapshot.
2. Check the restored managed database using SQLite `PRAGMA integrity_check`;
   verify the audit database with `agent-access-broker --config <config> audit verify`
   while stopped. Do not modify schema ledgers or delete state to clear failures.
3. Validate configuration and start exactly one broker using a binary compatible
   with the restored schema. Check readiness, authenticated store/config status,
   release identity, local administrator login, credential-key readiness, and a
   representative authorized read through intended ingress.
4. Inspect retained tokens, disabled principals, Microsoft membership expiry,
   OAuth connections, private destinations, and audit continuity. A backup can
   resurrect tokens or grants changed after it was taken; reconcile those changes
   before reopening traffic. Revoke or replace credentials if exposure is possible.
5. Record the recovery point and any lost audit interval or unverified upstream
   mutations. Test recovery regularly using independent paths and an isolated
   listener; a second broker cannot share the production state set.

## Management bootstrap

**Before turning on directory integration, verify that an active administrator
can sign in with a local password and has no Microsoft login method.** Sign in
as that administrator and open an admin page. The directory never reads or
blocks a local-only account. When no administrator is active, signed-in users
see “This system needs attention. Please report it to an operator with audit
access.” Check the Broker log for `microsoft_directory_no_active_administrator`
at startup, reload and after directory refreshes. The audit entry for the
original Microsoft block identifies the account and the recovery procedure.

**If the Entra account can be recovered**, re-enable or restore the same object
in the configured tenant. Keep managed identity and Microsoft sign-in enabled.
The next successful timer read of that object by ID lifts Microsoft's block.
Allow one refresh interval (one hour by default), or five minutes after a pass
that could not reach Microsoft. Restarting Broker starts a pass immediately.
The administrator can then sign in again. An administrator-imposed disable
stays in effect.

**Temporarily promote an existing user in the managed database.** Use this
route when another active user can still sign in. It works with saved access-key
types. The blocked administrator remains disabled and directory integration
stays on.

Before you need recovery, rehearse the SQL steps once on a disposable copy
restored from a managed-store backup, using the recovery host’s own `sqlite3`.
Use the copy’s path in the command below. If the copy has an active
administrator, the final query should return no row. End the rehearsal with
`ROLLBACK;`.

1. Confirm the user's principal ID and that their sign-in method works.
   Stop the Broker and [back up the managed store](#backup-and-restore).
2. Save the SQL below in `promotion.sql`. Replace `<PRINCIPAL_ID>` with the
   verified Broker ID, keeping the single quotes. Check `sqlite3 -version`.
   The managed store uses partial indexes and requires SQLite 3.8.0 or later.
   If the system shell is older, use the path to a newer `sqlite3` executable
   in step 3. Keep one connection open for the entire transaction.
   [SQLite partial index support](https://www.sqlite.org/partialindex.html#supported_versions).

```sql
BEGIN IMMEDIATE;
CREATE TEMP TABLE recovery_user AS
SELECT principal_id, role AS previous_role,
       strftime('%Y-%m-%dT%H:%M:%SZ', 'now') AS changed_at
FROM principals
WHERE principal_id = '<PRINCIPAL_ID>' AND kind = 'user' AND status = 'active'
  AND role <> 'admin'
  AND NOT EXISTS (SELECT 1 FROM principals WHERE kind = 'user'
                  AND status = 'active' AND role = 'admin');
UPDATE principals SET role = 'admin', updated_at = (SELECT changed_at FROM recovery_user)
WHERE principal_id IN (SELECT principal_id FROM recovery_user);
CREATE TEMP VIEW promoted_user AS
SELECT r.principal_id, r.previous_role, r.changed_at
FROM recovery_user r JOIN main.principals p ON p.principal_id = r.principal_id
WHERE p.role = 'admin' AND p.updated_at = r.changed_at;
SELECT service FROM service_policy_management_assignments
WHERE principal_id IN (SELECT principal_id FROM promoted_user);
DELETE FROM service_policy_management_assignments
WHERE principal_id IN (SELECT principal_id FROM promoted_user);
UPDATE broker_tokens
SET revoked_at = (SELECT changed_at FROM promoted_user), revoked_by = 'operator-database-recovery'
WHERE principal_id IN (SELECT principal_id FROM promoted_user)
  AND token_class = 'admin' AND revoked_at IS NULL;
SELECT principal_id AS promoted_principal_id, previous_role, changed_at FROM promoted_user;
```

3. Run the file in batch mode with `-bail`. From a terminal, run the command
   below with the configured managed database path. It reads the SQL file first
   and then waits for your final statement on the same connection. Batch mode
   stops at the first SQL error and closing that connection rolls back the open
   transaction. An interactive shell can continue after errors.

   ```sh
   { cat promotion.sql && cat; } | stdbuf -oL sqlite3 -batch -bail /path/to/managed.sqlite
   ```

   Record any service names printed first. The final query must print exactly
   one row with the chosen ID, previous role and timestamp. Only after verifying
   that row and seeing no errors, type `COMMIT;`, press Enter, then Ctrl-D.
   For an empty or unexpected result, or any failed statement, type `ROLLBACK;`
   if the connection is still open, then Ctrl-D. Resolve the cause before retrying.

4. Record the principal ID, previous role and assignments, operator, time and
   reason in your incident log. Direct SQL produces no Broker audit record.
   The promotion revokes this person's outstanding admin-class tokens. Restart
   with the same managed configuration, sign in as that user and open an admin
   page. Repair or appoint a permanent administrator and verify their sign-in.
5. In the portal, have that administrator return the temporary administrator
   to their previous role and restore any recorded service-policy assignments.
   Issue replacement management tokens only if needed.

**Temporary TOML bootstrap** is the alternative when no usable account remains
and no principal or group has a saved access-key type setting. Disabling Microsoft sign-in revokes every Microsoft
browser session, deletes stored Microsoft membership renewal tokens, and clears
Microsoft-derived group evidence. After recovery, the first successful directory
refresh repopulates membership. People must sign in again for a new session.
If you later switch off directory integration, they need another Microsoft
sign-in to establish automatic renewal.

1. Save the working managed configuration and restrict access to the recovery
   listener. In a temporary copy, keep the same managed database, broker token
   hash key, credential encryption, audit, and local browser-password settings.
   Set both `directory_enabled` and `enabled` to `false` under
   `[browser_auth.oidc.microsoft]`.
2. Set `identity.authority = "toml"`. Replace the `broker_tokens` identity
   source with a `static_principals` source using a fresh protected token
   reference. Keep the separate `[broker_tokens]` table. Under `[management]`,
   set `enabled = true`, `allow_classless_admin_identities = true`, and
   `admin_principals` to a one-element array containing the static principal's name.
3. In that copy, omit `[usernames]`, `[access_key_types.*]`, `[applications.*]`,
   `[unlisted_applications]`, managed-only trusted callers and `[local_socket]`.
   Set `[imports].enabled = false` and omit its gateway bindings. If an
   OAuth registration requires Microsoft login binding, take that registration
   and its dependent connection configuration out of service for recovery.
   Removing the registration ends its connections and users must
   reconnect after restoration. Removing application registrations also ends
   their application-issued access keys. Validate with
   `agent-access-broker --config <recovery-config> config validate`, then start
   a single Broker on the existing store with that configuration.
4. Authenticate to the management API with the temporary static token. Create
   a new local user with DB role `admin` using `POST /v1/admin/principals`.
   Enable its local password using
   `POST /v1/admin/principals/{principal}/login-methods/local-password/enable`
   with a temporary password, `mustChangePassword: true` and
   `acknowledgeSeparateSignIn: true`. Leave this account without a Microsoft method.
5. Restore and validate the saved configuration with managed identity, the
   `broker_tokens` source, Microsoft sign-in and directory integration on,
   classless administration off, and no static source or static admin list.
   Restart the Broker, retire the temporary static token, and verify the new
   administrator can sign in locally, change the password, and open an admin
   page. Verify linked membership after the startup refresh.

**Bootstrap limitation.** If any principal or group has a saved access-key type
setting, keeping the type produces the validation error
`access_key_types requires identity.authority = "managed"`. Removing it produces
the startup error `access key type <type> is not in [access_key_types] and is
still named by …`. The options after losing the last administrator in this case
are restoring the same Entra account, promoting an existing user who can sign
in as described above, or restoring a backup that contains a usable administrator. See [restore verification](#restore-verification).

For an initial deployment with an empty store, use
`[management.initial_admin].mode = "create_if_empty"` and the browser portal.

After browser admin access is available, operators can issue short-lived setup
and admin management tokens from the portal in the **Management tokens** group
of a user's **Tokens** tab (Admin > Principals). Portal-issued raw token values
are shown once, browser session backing tokens are excluded from that list, and
raw `admin` token issuance requires the selected principal to be an active human
with DB role `admin` or `auditor`. The token follows the principal's current role;
an auditor token permits administrative reads without administrator mutations.

When `identity.authority = "managed"` and `policy.authority = "toml"`, every
non-anonymous `user:` and `group:` entry in each grant's `subjects` array must
already exist in the managed store at startup or reload. Create managed groups
before deploying TOML grants that reference them.

When `policy.authority = "managed"`, the broker rejects TOML `[[policy.grants]]`
and loads active service policy grants from the managed store. Startup and reload
fail candidate admission if those DB grants reference missing managed subjects,
unknown services or actions, unsupported credential modes, invalid scope values,
or invalid Git repository selectors. Operators should use the portal Admin >
Policies screen, the admin policy HTTP routes under `/v1/admin/policy/*`, or the
`agent-access admin policy` CLI to inspect, validate, create, update, enable,
disable, delete, or export managed grants; direct database writes are not a
supported management path.

For managed grant creation, service policy delegation, and user/workload onboarding,
follow the [administrator guide](administrator-guide.md). Provider-specific grant
and mutation semantics are in the [provider contracts](providers.md). Account
roles and token-class admission are defined in [roles](roles.md).

## Service invocation limits

Service invocations (`POST /v1/invoke`, HTTP MCP action tools, and Git gateway
pack POSTs) are limited per principal and service, with optional shared service
caps across principals; discovery, specs,
management, MCP protocol traffic, and Git ref discovery are not. Every Git pack
POST counts, including protocol v2 `ls-refs` POSTs, extra fetch negotiation
rounds, and a push's probe POST, so one fetch or clone typically costs two or
more. Size Git gateway limits for several POSTs per command; a limit of 1
without waiting prevents protocol v2 fetches (see
[Git HTTP gateway](git-http-gateway.md)). Principals behind one ingress
address, such as a shared ingress proxy, have independent windows. Set the common
default in `[limits.invocations]` and per-service values in
`[limits.invocations.services.<service>]`; see
[configuration](configuration.md#service-invocation-limits).

Per-principal overrides take precedence over the personal default and service
values. They never bypass a shared service cap. With
`identity.authority = "toml"`, configure them as
`[[limits.invocations.principal_overrides]]`. With managed identity, they live
in the managed store's `principal_service_limits` table (see
[database](database.md#principal-service-limits)) and apply to every principal
kind; TOML overrides are rejected. An override is accepted only for a
configured service. Overrides for a service later removed from config stay
stored but dormant and apply again if the service returns; they are deleted
with their principal.

Global administrators manage managed-store overrides from the **Limits** tab
of a user's or service account's page under Admin > Principals, with
`agent-access admin principals service-limits list|set|clear`, or through
`/v1/admin/principals/{principal}/service-limits[/{service}]` (see
[HTTP API](http-api.md#per-principal-overrides)). Each listing shows the
effective limit for every configured service and its `source` (`principal`,
`service`, or `default`). Writes are audited as
`admin.principals.service_limits.set` and `.clear`
with the target principal, service, and new values. These routes and commands
return `input_invalid` under TOML identity authority. Users see their own
effective limits, without the override distinction, on the portal Account page
and in `GET /v1/me` `serviceLimits` (`agent-access auth status`).

```bash
agent-access admin principals service-limits list alice
agent-access admin principals service-limits set alice jira --requests 10 --window 1m
agent-access admin principals service-limits clear alice jira
```

To cap combined traffic, add a separate TOML entry keyed by the exact service ID:

```toml
[limits.invocations.aggregate.jira]
requests = 200
window = "1m"
```

This caps all callers at 200 admitted Jira requests per trailing minute in one
Broker process, while their individual allowances still apply. The same setting
covers native SDK services, imported MCP/OpenAPI services, commands and gateway
service IDs. It has no personal override, inherited default or separate wait
budget. With no entry, the service has no shared cap. The portal's **Catalog >
service > Limits** tab displays the cap read-only for administrators and auditors;
change TOML and reload to update it. Imported managed rate settings do not replace
this cap.

Set optional `max_wait` in the service limit or `limits.invocations.default` to
hold calls in FIFO order per principal; omission resolves to `0s`, immediate rate
refusal. One waiting budget covers both personal and shared allowances, which
are charged together only when admitted. Eligible principals take round-robin
turns; a caller waiting for its personal quota or fresh settings does not block
others. The anonymous principal's traffic shares one FIFO and turn.
Principal overrides change requests/window only and inherit that waiting policy.
Imported services use their stored service ID in the same TOML table; their
managed rate setting overrides requests/window while the TOML wait survives
catalog edits. See [import setup](imported-services.md#operator-setup).
Waiting uses existing global/per-principal request slots (defaults 100/10), so it
can block new invocations across services or principals through concurrency
saturation. Shared rate caps do not provide concurrency isolation between services.
Wait estimates are not reservations: new contention or changed settings can make
a pending request infeasible, returning 429 before its original deadline without
charging either allowance. The waiting deadline is never extended.

Use `agent-access services describe SERVICE`, HTTP service detail or MCP
`services_describe` for invoke services' [live limits](http-api.md#live-service-limits): effective
personal and shared policy, personal counted/queued requests, the next joint
admission estimate and approximate principal occupancy. `blockingScope` identifies
personal or shared blockage. Describe has independent bounded capacity; lists and the
Account page remain static. Observations are local to one Broker process and
reserve no capacity.

Gateway services are excluded from describe, so callers cannot observe Git
pack-POST live queues or admission estimates. Configured allowances remain in
`/v1/me.serviceLimits` and administrator service-limits routes.

Allow waiting plus useful execution in client/proxy timeouts. CLI and local stdio
MCP use `[service].request_timeout_ms` (default `30000`); download body idle timeout
remains 30 seconds. The server's absolute body/operation deadline still applies.
A client timeout may leave the request queued or executing until the Broker
observes the disconnect; reconcile a mutation before resubmitting it.

Managed override changes reforecast pending requests without extending deadlines.
Managed import edits preserve compatible queued requests. A successful
configuration reload cancels pending admission without dispatch. Failed
reloads leave the queues unchanged. Already
admitted operations keep their existing ownership. Personal and shared histories
survive reloads and count-only changes. Lowering a count below current usage holds
new admission until enough history expires. A window change resets that history;
removing a shared cap discards its history and enabling it starts empty. Restart
clears all rate state. These are process-local invocation caps, not distributed
or persistent vendor quotas: one admitted request may make several upstream calls,
and the complete allowance can be consumed in a burst.

Accounting precedes service/action policy, so later-denied requests can consume
shared capacity. Keep personal limits low for callers that should contribute
little. A per-`anonymous` override requires `identity.authority = "toml"`;
managed identity does not support that override. To prevent anonymous charges,
set `identity.mode = "required"`, which rejects anonymous callers before rate
admission. If anonymous invocation is needed with managed identity, lower the
default or per-service personal limit; that also lowers other callers' allowances
unless they have an override. The
`managed_store.require_registered_principal_for_invocation` check follows rate
admission: it restricts execution but does not prevent these charges.
Shared rate refusals can disclose cap
policy and contention before a service grant is checked; numeric live availability
can reveal remaining shared capacity to callers who can describe the service.
See [residual risks](security-model.md#residual-risks).

## Output content contract upgrade

Upgrade the Broker, `agent-access` CLI/stdio adapter, SDK/conformance consumers,
all five access skills, saved request files and known HTTP/MCP consumers together.
The current versions are `agent-access.catalog.v3` and `agent-access.send.v2`.
Ordinary responses remain JSON, with one `{format,value}` at each declared body
field and Markdown preferred by default. Selector-less direct HTTP and HTTP MCP
callers receive this shape too; they have no catalog/send version field that can
shield an old response parser. Refresh MCP discovery and update callers to parse
the tagged body. There is no compatibility output or automatic migration.

Typed commands and `invoke` fetch the authenticated runtime catalog before
dispatch, including ordinary stdout output and body-free actions. Stdio
provider calls resolve one exact tool name on the same catalog route. Configure
a Broker identity token or authenticated ingress for CLI and local stdio provider
calls. An anonymous catalog request fails with HTTP 401 (CLI exit 6) before any
invocation, even if `identity.mode = "optional"` or `"anonymous"` permits anonymous
direct HTTP calls. Keep anonymous development calls on the HTTP API, or configure
a supported identity source and matching grants for CLI use. Setting
`--no-token` is suitable for provider calls only when the ingress supplies an
authenticated identity. See [client configuration](cli.md#config-env-and-default-precedence).

Replace `readContentFormat` with exact `outputContentFormat` when a particular
representation is required. Remove `responseFormat`; ordinary invocation results
are always JSON. Replace invocation `--read-content-format` with
`--output-content-format` and remove invocation `--output-format`. Spec commands
still accept `--output-format json`. Use concrete `adf` or `storage` when needed;
`native` is no longer a selector or response tag.

For client preferences, replace `[defaults].read_content_format` with
`preferred_output_content_format` and remove `[defaults].output_format`. Use
`AGENT_ACCESS_PREFERRED_OUTPUT_CONTENT_FORMAT` for the environment preference;
unset `AGENT_ACCESS_READ_CONTENT_FORMAT` and `AGENT_ACCESS_OUTPUT_FORMAT` entirely,
including empty definitions. Retired keys and either retired environment variable
cause every operational command's startup to exit 3 on stderr before network or
protocol output. Help/version remain independent of configuration. A later
stdio configuration reload error becomes a normal tool error and leaves the
process alive. Service preferences use the separate native-provider content key
`preferred_output_format`.

A valid unsupported preference falls back to the action's declared native format.
An exact unsupported request fails before provider lookup. A Markdown conversion
can exceed the existing output limit even when native source fits; use a separate
explicit native request for read recovery when appropriate. Do not replay writes:
a presentation-error result with `mutationStatus: "applied"` and
`retrySafe: false` means the write
completed but its response could not be produced. A client
`response_content_invalid` receipt similarly preserves known completion while
withholding unusable content. No new managed-store migration is required by these
format settings; other release migrations still follow the procedure below.

## Upgrade and rollback

Treat upgrades as a coordinated change to the broker, CLI/MCP clients, portal
assets, configuration, and persisted schema. Use matching clients that consume
`agent-access.catalog.v3`, including its required `scopedMcpName` and
`scopedMcpReady` metadata.

**Upgrade Broker discovery endpoints before the CLI.** Update every Broker
serving a client to support [prepared stdio discovery](http-api.md#prepared-stdio-discovery)
and [service summaries](http-api.md#compact-service-summaries). Preserve query
parameters at ingress and route continuation pages to the issuing Broker.
Then update the CLI and restart local MCP processes. Check `services list`,
`actions describe` for an authorized action and `tools/list` through a client.
Local initialization alone makes no Broker request. The CLI does not retry
with a full catalog. For rollback, restore the compatible CLI and restart
local MCP processes before reverting the Broker.

**Review audit delivery before upgrading.** Ordinary operations now continue
even when audit storage fails. Deployments based on the production sample
change behavior without a configuration error. Remove `audit.enqueue_timeout_ms`
from configurations copied from the full sample and from generated templates.
Keep the previous binary and its matching configuration. Replace alerts
based on readiness or request failures with [writer health and loss
monitoring](#writer-health-and-recovery). With auditing enabled, confirm
`audit_delivery_started` with `delivery = "deferred"` in startup logs. Check
`config.status`, perform a safe audited operation and confirm that the event
becomes visible.

For rollback, stop ingress, check the backlog and let the broker shut down
before starting the previous binary with its saved configuration. This
delivery change preserves the SQLite audit schema and existing history. Check
other managed-store and release-specific compatibility requirements below.
Rollback cannot restore lost records or undo operations completed during an
audit outage.

Review existing Jira `issue.view` grants and consumers before upgrading.
They now receive aggregate time, including time from restricted entries,
without separate worklog grants. Even a null aggregate marks the whole view
sensitive. Expect HTTP `Cache-Control: no-store`, MCP sensitivity pointers
and sensitive receipts for saved files. Check downstream caching and file
access. Grant [worklog actions](providers-jira.md#issue-worklogs) separately.
A service credential shares that account's visibility with every grantee.

Consider what callers can infer from `worklog.search` matches before granting
it. Use that action for worklog queries. Ordinary search records raw inputs,
including rejected queries. Grant worklog writes only to personal connections.
Check Jira's own versus all permissions, particularly for deletion.

1. Read [breaking changes](../CHANGELOG.md), the
   [schema model](database.md#schema-model), and release validation/limitations.
   Record the old and new binary versions, exact source commits, config, and
   dependency/toolchain provenance. Verify the candidate release-stamped binary.
2. Take a matched backup of managed state, audit, config, and all referenced
   secret keys. Confirm that the previous artifacts and backup can be restored.
   Exercise the upgrade against an independent restore with isolated paths and
   no production write credentials before the maintenance window.
3. Stop routing new agent work, drain/stop the broker, and deploy the matching
   binary and portal/client artifacts. One process must own the state set; this
   is not a shared-database rolling deployment.
4. Validate the new configuration with the new executable's `config validate`,
   which reports settings the release requires. For a supported managed-store
   forward migration, temporarily set `auto_migrate = true` for startup. Reload
   never migrates. Review startup migration output and authenticated
   `admin store status`.
5. Check liveness/readiness, admin/local login, release provenance, configured
   integrations, representative authorized reads and safe denial probes, and audit
   correlation. Test optional MCP/Git ingress separately if used.
6. Return `auto_migrate` to `false`, remove temporary bootstrap/recovery settings,
   validate/reload, confirm status, and resume traffic. Retain the pre-upgrade
   backup under your normal recovery policy.

Migration `026_trusted_user_identity` follows `025_principal_access`. It creates a
shared identity-access gate for every human, preserves existing inventory pause
state (including removed inventory), preserves encrypted inventory with an initial
revision, and creates no username bindings. Inspect gate metadata after upgrade,
then add intended exact namespace/name bindings explicitly. Inventory changes do
not pause or disable username access. Deploy matching portal/CLI artifacts for the
separate **Identity access**, bindings and **Identity token** controls. Review
[management API](http-api.md#administrator-identity-access-and-bindings) automation
against the current version-checked routes and
[breaking changes](../CHANGELOG.md) before enabling traffic.

Migration `027_command_imports` follows `026_trusted_user_identity`. It adds the
nullable accepted-metadata column for command imports and widens imported
credential slots to `basic_api_token`, copying every existing slot row unchanged.
Stored import credentials keep working without reentry; no operator action is
needed beyond the usual forward-migration steps.

Migration `028_oauth_revocations` follows `027_command_imports`. It adds the
`oauth_revocations` table, which keeps the encrypted tokens of OAuth families
the Broker ends until they are revoked at the provider (see
[remote revocation](oauth.md#remote-revocation)), and changes no existing row.
No operator action is needed beyond the usual forward-migration steps. Pending
revocations join key readiness, the used-key inventory and rewrap, so keep an
encryption key until `admin credentials rewrap` has moved them and readiness
passes without it. Rolling back across `028` needs the backup taken before it:
the previous binary refuses the migrated store. Revocations that were pending at
rollback are lost with the restored backup, and their tokens stay valid at the
provider; revoke the application there for the affected people.

Migration `029_identity_access_path_controls` follows `028_oauth_revocations`.
It adds the per-path **Enabled** and **Read-only** settings of
[managed identity](managed-identity.md#access-path-controls): `read_only` on
username bindings, and `enabled` and `read_only` on identity-token records. Access
is unchanged: existing binding Enabled values and shared pauses are kept, identity
tokens default to enabled, and Read-only defaults to off. It adds a
not-configured identity-token record (no secret) for each human without one and
leaves existing secrets, fingerprints and revisions unchanged; from this version
every human must have exactly one record, and a missing record fails readiness.
No operator action is needed beyond the usual forward-migration steps. Deploy the
matching portal and CLI, which change these settings with
`identity-bindings update` and `identity-token update`. Review CLI scripts that
change bindings against [breaking changes](../CHANGELOG.md). Rolling back
across `029` needs the backup taken before it: the previous binary refuses the
migrated store, and settings changed after the upgrade are lost with the restored
backup.

Migration `030_group_auto_enrollment` follows `029_identity_access_path_controls`.
It adds the managed-group setting for automatically adding new Microsoft users,
defaulting to off for every existing group. It does not change existing group
memberships or JIT admission. Deploy matching portal and CLI artifacts to manage
the setting. Administrators enable it per group after upgrade; no TOML change or
reload is needed. Rolling back across `030` requires the pre-migration backup,
as the previous binary refuses the migrated store.

Migration `031_oidc_membership_renewal` follows `030_group_auto_enrollment`.
It adds an empty table for the Microsoft refresh tokens that sign-in stores when
`browser_auth.oidc.microsoft.membership_renewal` is enabled, and changes no
existing data; no operator action is needed beyond the usual forward-migration
steps. Check the current
[membership renewal defaults](#microsoft-membership-renewal). The stored
tokens are encrypted under the credential key ring and join key readiness and
`admin credentials rewrap`. Rolling back across `031` needs the backup taken
before it: the previous binary refuses the migrated store. The restored backup
holds no tokens stored after it, but those tokens stay valid at Microsoft:
deleting the Broker's copy of a refresh token does not revoke it there, so
follow [revoking stored refresh tokens](#revoking-stored-refresh-tokens) when
that matters.

Migration `032_imported_source_documents` follows `031_oidc_membership_renewal`.
It adds an empty table for uploaded Swagger/OpenAPI definitions and leaves
existing imports unchanged. Apply the usual backup and forward-migration steps,
and deploy matching Broker, CLI and portal artifacts for the upload flow.
Uploaded documents are retained in the database and its backups; URL imports
continue to fetch only for discovery or manual refresh. Rolling back across
`032` requires the pre-migration backup, even if no document has been uploaded.
See [uploaded documents](imported-openapi.md#uploading-and-replacing-a-document).

Migration `035_imported_gateway_routes` adds durable routing generations for
OpenAPI HTTP gateway imports without rewriting existing plans or credential
rows. Back up the managed database before first startup with this binary;
`auto_migrate = true` admits the additive migration. Upgrade the Broker, CLI and
portal together for the explicit gateway and verification-capability contracts.
Retained gateway routes are rebuilt offline; a missing adapter/module leaves its
imports unavailable. Older binaries reject the newer migration ledger. Rollback
requires restoring the matching pre-upgrade database, configuration, keys,
binary and portal together; do not remove the table or edit migration history.
See [gateway route persistence](database.md#imported-service-records).

Migration `036_microsoft_enrollments` adds explicit pending tenant/email
reservations and the principal's durable Microsoft initial-group-assignment
marker. It creates no enrollment from existing profile email and marks every
existing principal processed, including never-used Microsoft links, without
backfilling groups. New principals start unprocessed and receive then-current
defaults at their first successful Microsoft sign-in, including prepared and
Object-ID-linked accounts. Back up before startup with `auto_migrate = true` and
upgrade Broker, CLI and portal together. Older binaries reject the newer ledger;
rollback requires the matching pre-migration database, configuration, keys and
binary. Do not drop the new table/column or edit migration history.

Migration `037_application_access` adds the tables behind
[registered applications](applications.md) and the nullable
`broker_tokens.application_access_id`. It changes no existing row, token or
setting, and nothing uses it until an `[applications.<id>]` table is
configured. Back up before startup with `auto_migrate = true` and upgrade
Broker and CLI together: the runtime catalog gains the `account_management`
route access, which an older CLI does not parse. Older binaries reject the
newer ledger; rollback requires the matching pre-migration database,
configuration, keys and binary. See
[application access storage](database.md#application-access).

Migration `040_access_keys` adds the tables for
[access keys and usernames](database.md#access-keys-and-usernames) and
the column `principals.account_username_mode`, in which every existing person
starts on `from_email`. The migration gives each existing service account
its username when its principal ID is valid and outside the reserved `aab_`
namespace, and names no person itself.
Nothing is derived until `[usernames].email_domains` is configured. Once
it is, the Broker names the existing people whose email is in a listed
domain shortly after it starts or reloads, in batches beside serving, and
submits an `account_usernames.assigned` audit record for each batch that named
somebody; a failed fill is logged as `account_username_fill_failed`, audited, and
tried again at the next reload or startup. Shutdown stops the fill between
batches after the committed batch submits its record. Names on
`[usernames].existing_usernames` are allocated but usable only after an
administrator confirms each account (see the
[administrator guide](administrator-guide.md#how-people-get-their-usernames)).
Once a person holds a username, a service account cannot be created under
that ID. It also adds
the tables for [access key types](roles.md#access-key-types), empty: no
account or group may hold any access key type until an administrator allows
it. Back up before startup with `auto_migrate = true`. Older binaries reject
the newer ledger; rollback requires the matching pre-migration database,
configuration, keys and binary.

Migration `041_application_access_keys` adds nullable immutable access links
and Broker-tools fingerprints to `access_keys`, with indexes for lookup,
per-access caps and retention. Existing keys and type links are unchanged.
Back up before startup with `auto_migrate = true` and upgrade Broker and portal
together for consent's `accessKeyTypes`. Older binaries reject the newer
ledger; rollback requires the matching pre-migration database, configuration,
keys and binary. Do not remove columns or edit the ledger. See
[application access storage](database.md#application-access).

Migration `042_application_grants` stores each connected access as a grant and
keeps its existing refresh token, Broker tokens and application keys usable.
Back up before starting the new Broker with `auto_migrate = true`. Upgrade
the Broker, CLI and portal together for sign-in listing and removal. Check
`agent-access admin store status` for `042_application_grants` and verify
refresh on the isolated restored copy. For rollback, restore the pre-042
database with its matching executable, configuration and keys. See
[application access storage](database.md#application-access).

Migration `043_application_client_ids` preserves existing sign-ins,
credentials and pending authorizations. It renames the grant's client
binding to `client_id` and removes unused columns. Back up before startup
with `auto_migrate = true` and check `agent-access admin store status` for
`043_application_client_ids`. For rollback, restore the matching pre-043
database, configuration, keys and executable. See
[application access storage](database.md#application-access).

**Credential resolution capacity.** Upgrade resolving services before the
Broker. Both access keys and identity tokens can now resolve for owners in
up to 256 distinct active groups. Otherwise valid credentials blocked only by
the previous 64-group limit work again on fresh lookup without reissue or a
new sign-in. Review those owners' grants before upgrading. Avoid running
mixed Broker versions while affected accounts are in use.

Allow 64 KiB per answer, including each answer in a
[snapshot](http-api.md#access-key-resolution-snapshots). Check the consumer’s
memory budget and both services' total snapshot byte and entry limits.
The default 8 MiB export cannot hold 1,024 keys whose owners each have
256 full-length group IDs. An oversized export fails in full with HTTP 409.
An older consumer may reject a large answer or keep using a cached identity
with stale permissions. Verify fresh lookups and successful snapshot
replacement. On rollback, downgrade the Broker first and reconcile large
cache entries, snapshots and consumer settings before downgrading consumers.

Back up before applying `044_access_key_snapshots` with `auto_migrate = true`. Existing access keys keep working on individual lookup. Before granting an export, account for any eligible older keys in that caller’s types. An export returning 409 `snapshot_incomplete` identifies a scope containing an eligible key that requires retirement or reissuance. A 409 `snapshot_capacity_exceeded` means the complete export exceeds its configured capacity. Adjust the scope or the limits before retrying. An older binary requires its matching pre-migration store and configuration. If restoring an older store loses export history, stop all serving instances, make a backup and reset the restored store’s export sequence before serving queries:

```sql
BEGIN IMMEDIATE;
UPDATE access_key_snapshot_sequence
SET stream_id = lower(hex(randomblob(16))), generation = zeroblob(8)
WHERE singleton = 1;
COMMIT;
```

Verify one updated row. Have consuming resolvers retire the prior binding and establish a fresh online baseline. See [snapshot storage](database.md#schema-model).

Migrations `045_microsoft_directory` and `046_microsoft_membership_lifetime`
preserve existing mappings and deadlines. Back up before upgrading with
`auto_migrate = true`. Upgrade the Broker and portal together. After startup,
check `agent-access admin store status` for `046_microsoft_membership_lifetime`.
For rollback, restore the matching pre-upgrade database, configuration, keys
and executable together. If the backup is at 044 or later and the Broker
served exports after it was taken, follow the
044 procedure above to reset the export sequence and establish a fresh baseline
with each consuming resolver before resuming queries.

**Before upgrading a Microsoft sign-in installation**, check
`[browser_auth.oidc.microsoft]`. An omitted `membership_renewal` now enables
automatic renewal with the default eight-hour lifetime or any other finite
lifetime. With directory integration off, check `offline_access` consent,
credential encryption and backups first. To keep interactive refresh only,
set `membership_renewal = false` before startup. Existing `false` settings
are respected. Neither Microsoft sign-in nor directory integration turns on
automatically. Anyone partway through Microsoft sign-in during the upgrade
may need to start that sign-in again. The migration preserves existing
browser sessions.

For [automatic renewal](#microsoft-membership-renewal), have users who rely
on Microsoft groups check **Account → Microsoft groups**. Anyone without a
usable credential signs in to the Broker with Microsoft once before the
displayed deadline. An existing browser session, a local login, consent to
another application or a GitLab connection cannot supply this credential.
Local-only users and service accounts require no action.

If a pre-release build recorded `044_microsoft_directory`, Broker refuses
startup with “managed store schema is not supported by this broker” and leaves
the database untouched. Restore the backup taken before that pre-release
upgrade, then upgrade the restored store with this build.

Accepted HTTP gateway response declarations containing `*/*` or `type/*` require
a Broker with [response media range support](http-gateway-setup.md#response-media-declarations),
without another database migration. Older binaries cannot load any retained
wildcard plan and leave the containing gateway service, including its other
actions, unavailable. Disabling, quarantining or retiring an individual action
does not remove its stored plan. Before downgrading, restore a compatible pre-wildcard
managed-state backup with matching configuration, keys and binaries using the
matched-backup procedure above.

Migrations `033_agent_token_issuance` and `034_agent_token_issuance_contexts`
require explicit context permission for new personal issuance; follow the
[issuance upgrade and recovery procedures](#agent-token-issuance-upgrade).

Command imports can opt resource types out of exclusions with
`supportsExclusions: false`. Before deploying a command version that cannot
enforce exclusions, remove every excluded group membership of its types, then
deploy, refresh and accept the new declaration. The Broker rejects acceptance
while such memberships remain. The command must reject unexpected `except`
boundaries during this interval; see [command authorization](command-imports.md#command-enforced-actions).

Once an import stores `supportsExclusions: false`, Broker versions predating
that field reject its persisted metadata. Rolling back to one of those versions
requires restoring the backup taken before the upgrade, with matching binaries,
configuration and keys. This metadata change needs no database migration; the
durable JSON contract still affects rollback. Existing imports whose capability
remains at the default `true` keep their previous serialized form.

Command downloads require an explicit `max_download_bytes` per approved command;
the setting has no default. Set it and compatible global download/upstream
response ceilings before accepting a `download: true` action. JSON-only commands
need no change. Removing the cap makes an import with enabled accepted downloads
unavailable on load/reload until the cap is restored or those actions are disabled
or quarantined. A process can exit before its timeout and still fail
`upstream_timeout` if validation/decode/hash crosses that deadline.

Accepted `download: true` definitions need no table migration. A Broker predating
the flag fails the entire containing service load as `invalid_data`, including
its other actions. Before rollback, remove those definitions through supported
administration on the newer Broker or restore a compatible database backup with
matching configuration and keys. Disabling a download alone does not remove its
stored definition. Existing ordinary JSON definitions retain their previous
serialized form.

Command actions that declare `audit` store it as `annotations.command.audit` in
their accepted definitions; actions without it keep their previous serialized
form, and no migration is needed. A Broker predating the field refuses such a
definition: an enabled action carrying it makes its whole import unavailable on
load and reload, and a disabled or quarantined one authorizes nothing. Before
rollback, refresh with a command build that declares no `audit` and accept it
on the newer Broker, or restore a compatible database backup with matching
configuration and keys.

Every raw download, including native downloads, has a 16,384-byte encoded
metadata-header cap. A refusal returns JSON `operation_failed` and leaves a
started/canceled transfer audit pair. Inspect the static
`raw_download_metadata_refused` warning for request IDs, service/action, category,
cap and encoded length or a labeled lower bound; it records no metadata contents.
Sensitive binary downloads carry `Cache-Control: no-store`. See
[raw download negotiation](http-api.md#raw-download-negotiation).

Databases predating `014_resource_policy_baseline` cannot be upgraded in place.
They are rejected without modification even with `auto_migrate = true`. Create a
fresh store at a new path, then reconstruct principals, credentials, resources,
groups, grants, and tokens through supported administration. Keep the previous
installation/state separately for rollback.

If verification fails, stop the new broker and restore the previous binary,
portal/client artifacts, matching config, managed-store backup, and keys. Restore
or preserve audit history according to the incident/recovery plan. Do not start
an older binary against a database that the new version migrated. There is no
down-migration contract, and deleting migration-ledger rows or editing tables is
not a supported rollback. Reconcile writes made after the backup and inspect
uncertain upstream outcomes before retrying operations.

### Credential connections

Personal credentials are configured as
[credential connections](configuration.md#credential-connections), which
replace the per-service personal credential settings. The change has no
managed-store migration: stored tokens, OAuth connections and credential rights
keep their rows, and only how the Broker selects them changes. The new binary
rejects the removed per-user types `managed_store` and `oauth` and the
`credential_name` and `profile` keys, so rewrite the configuration before
deploying it:

| Before | After | Stored data | Action |
| --- | --- | --- | --- |
| `[credentials.per_user.<svc>]` with `type = "managed_store"`, `profile = P` other than an Atlassian product profile, and `credential_name` `default` or unset | `[credentials.connections.<svc>]` with `token_profiles = ["P"]`, or no list when `P` is the only type its services accept, and `[credentials.per_user.<svc>]` with `type = "connection"` and `connection = "<svc>"` | Tokens read unchanged | None |
| Jira or Confluence per-user credentials with a product profile: `jira-cloud-api-token`, `confluence-cloud-api-token`, `jira-bearer-token` or `confluence-bearer-token` | `[credentials.connections.atlassian]` listing `"atlassian-api-token"` in `token_profiles` (or no list without a `cloud_id`), named by `[credentials.per_user.jira]` and `[credentials.per_user.confluence]`; through the Atlassian gateway, one connection per product listing `"atlassian-bearer-token"` | Tokens under the product profiles are not read, and stay listed for deletion | People store their Atlassian token once, one token where they stored two; administrators re-provision service accounts' tokens |
| `type = "managed_store"` with another `credential_name` | As above | Tokens under the other name are not read | People store their token again; administrators re-provision service accounts' |
| `type = "oauth"` with `provider = R` and `profile = Q` | `[credentials.connections.<svc>]` with `oauth = { registration = "R", profile = "Q" }` | OAuth connections unchanged, because the registration is unchanged | None |
| Separate `gitlab` and `gitlab_git` per-user credentials | One `gitlab` connection both name, with the gateway's `upstream_token_auth = { scheme = "basic", username = "oauth2" }` | `gitlab` tokens read; `gitlab_git` tokens not read | People who stored only a Git token store a GitLab token; administrators re-provision service accounts that had only Git tokens |
| Credential rights on a service and credential name | Rights on the connection and `default` | Rights on other names, or on services that no longer name a connection, have no effect | Administrators grant them again on the connection |
| Personal credential routes and CLI commands keyed by service and credential name | Keyed by connection; OAuth connect and disconnect keyed by registration | None | Update scripts and automation against the [HTTP API](http-api.md) and [CLI](cli.md) |

Jira and Confluence declare only the vendor-level Atlassian profiles
`atlassian-api-token` (an account email and classic API token, sent as Basic to
the site), `atlassian-scoped-api-token` (an account email and scoped API token,
sent as Basic through the Atlassian gateway) and `atlassian-bearer-token` (a
service account's bearer token, sent through the Atlassian gateway); see
[connection token types](#connection-token-types). `config validate` rejects a connection naming a
product profile and lists the profiles its services accept. Classic tokens are
account-wide, so one `atlassian` connection serves both products. Introduce it
under that new ID: the product rows then stay untouched until deleted, which
keeps rollback cheap.

Imported services need no configuration change. Each import with a personal
binding publishes its own connection under its service ID and keeps reading the
tokens and OAuth connections its users already have. OAuth consent flows left
pending by the previous version are discarded as if they had expired; their
users start consent again, and stored OAuth connections are unaffected. A connection ID must not
equal an imported service ID or a configured service or gateway that does not
use it, so choose new IDs accordingly.

A principal's kind now selects each connection's method. A connection whose
`token_profiles` lists one profile, or that implies it, behaves as the
per-service token did, for every kind of principal. Adding `oauth` to a
connection later moves people to OAuth: their stored tokens for it stay stored
but are no longer read, and remain listed for deletion, while service accounts
and `system` principals keep using tokens of `token_profiles`. No type is
implied beside `oauth`, so a connection that relied on its implicit type lists
it when `oauth` is added.
Stored tokens are not bound to an upstream: changing the base URL of a
connection's services sends the existing tokens to the new host, as changing a
provider's base URL always has.

To upgrade:

1. Take the matched backup described above, including the managed store and
   its encryption keys.
2. Rewrite the configuration following the table and validate it with the new
   binary's `config validate`.
3. Record existing credential rights with `agent-access admin rights list`.
   Note rights whose credential name is not `default`, or whose service will not
   name a connection, so you can grant them again on the connection.
4. Deploy the new binary, configuration and matching portal and CLI, following
   the procedure above.
5. Have people store or reconnect the credentials the portal shows as missing,
   and re-provision service accounts' tokens.
6. Optionally review and delete stored tokens the configuration no longer
   selects. They remain listed for their owners and administrators until
   deleted.

Credential connections add no migration of their own, so rolling back follows
the [general rollback rule](#upgrade-and-rollback): the store refuses a binary
whose schema predates the database's, and rolling back across any migration
needs the backup taken before it.

- **Immediate rollback**, before anything is written under the new version, is
  the previous binary with its previous configuration. Tokens the new
  configuration did not read become active again as stored, tokens stored under
  new connection IDs are ignored, and credential rights keep their stored keys.
- **Rollback after writes is not lossless.** Saving a connection's token
  replaces the principal's row for that connection in place, including its
  profile and secret. Deleting unselected tokens removes them, and reconnecting
  replaces an OAuth connection's tokens. Restore the backup, or have people store
  their tokens again.
- When a connection moves to a different token profile, listing both profiles
  during the change keeps existing tokens usable until each one is replaced. A
  connection holds one token per principal, so saving the new type replaces the
  old token in place, and that token is not kept for rollback. To keep the old
  tokens untouched until you delete them, introduce the new profile under a new
  connection ID instead.

### Connection token types

A credential connection lists the token profiles (token types) it accepts in
`token_profiles`, which applies to people when the connection has no `oauth`
and to service accounts and `system` principals unless
`service_account_token_profiles` overrides it. A connection without `oauth`
whose services accept only one type needs no list: that
[implicit type](configuration.md#the-implicit-token-type) applies to everyone. The
single `token_profile` key is removed and the new binary rejects it, so rewrite
each connection before deploying it:

| Before | After |
| --- | --- |
| `token_profile = P`, no `oauth` | `token_profiles = ["P"]`, or nothing when `P` is the connection's only possible type (such as `gitlab-access-token`, or `atlassian-api-token` without a `cloud_id`) |
| `token_profile = P` with `oauth` | `token_profiles = ["P"]` (people use OAuth) |
| `oauth` only | Unchanged |
| Atlassian `cloud_id` that is not a UUID | Fix it or remove it: `cloud_id` must be a UUID whenever it is set |
| Atlassian allowlist that does not cover an API base its credentials use | Add the base (see [route coverage](configuration.md#providersjira)) |
| Jira and Confluence sharing a token connection with different `cloud_id` values | Make the cloud IDs agree, or give each product its own connection |
| A Git gateway sharing a connection that lists an Atlassian profile | Give the Git gateway its own connection |
| Scripts and clients reading `profile`, `credentialKind` or `inputSchema` on `GET /v1/credentials/targets` targets and `GET /v1/credentials` connection rows, or the administrator equivalents | Read `tokenProfiles[]`: each accepted profile with its `label`, `credentialKind` and `inputSchema` |
| CLI scripts running `credentials put` or `admin credentials put` | Add `--profile <profile>` where the connection accepts several types |

`service_account_token_profiles` requires `token_profiles` and is rejected
beside `oauth`, where `token_profiles` already applies only to service accounts
and `system` principals. No type is implied beside `oauth`. A connection that
relies on its implicit type fails validation when a change gives its services
another possible type, such as setting an Atlassian `cloud_id`; list the
accepted types then. There is no managed-store migration. Stored tokens, credential rights
and OAuth connections are unchanged, and a token is read when its owner's list
accepts the profile it was stored as. A stored token whose type the owner's list
does not accept is kept, listed as retained and never read; listing the type
again uses it without re-entry. Service accounts and `system` principals share
one list, so changing a principal between those kinds keeps its token usable.

To move service accounts from one token type to another, list both types in
the list they use (`token_profiles`, or `service_account_token_profiles` where
it overrides it) during the move: each service account keeps
working with its stored type until an administrator stores the new one, which
replaces it in place. Then remove the old type; tokens still of it are retained
for review and deletion.

**Atlassian routes follow the token type.** Jira and Confluence no longer have
a provider-wide gateway mode switched on by `api.atlassian.com` in the
allowlist. Each credential takes its type's route: classic API tokens the
tenant host; scoped API tokens (`atlassian-scoped-api-token`, new),
service-account tokens and OAuth the Atlassian gateway, which `cloud_id`
enables. People on OAuth may therefore sit beside service accounts' classic
tokens, and classic and service-account tokens may coexist during a move
between them. Validation instead checks that the allowlist covers every API
base each configured credential uses on its route, which is new for site-only
deployments: an allowlist that misses a base, such as Confluence's
`wiki/api/v2/`, now fails `config validate` where those requests already
failed at run time. Allow `api.atlassian.com` for gateway credentials, the
tenant for classic tokens and Atlassian's media host for attachment downloads.
After the upgrade, outstanding Jira and Confluence list and search
continuations are refused once, because their route binding changed; repeat
the request without the token. Confluence draft handles keep working, except
gateway (bearer or OAuth) handles minted by 0.2.0 under a non-canonical
`cloud_id` spelling, which were already refused after the cloud ID became
canonical.

Rollback needs the previous binary and its previous configuration. Tokens
stored with a type the previous configuration does not name are listed there as
retained and not used, and a token replaced in place by another type is not
restored.

### GitLab remote revocation

GitLab OAuth connections revoke their tokens at GitLab when the Broker ends
them: disconnect, a replacing consent, an uncertain refresh and principal
disablement, which makes offboarding revoke automatically. A background worker
in each serving process retries what GitLab could not answer and, at startup,
resumes revocations a stopped process left pending; shutdown stops it, and the
next start revokes the cancelled pass's tokens again. Connection rows report
`remoteRevocation`; see [remote revocation](oauth.md#remote-revocation) for the
states and service log events.

- `failed` or `unconfirmed` rows need provider-side cleanup: the person revokes
  the Broker application in GitLab, or a GitLab administrator ends the
  application's tokens.
- Changing a GitLab registration's fingerprint (any field except the client
  secret), removing it or disabling OAuth ends its connections without
  revocation and fails pending revocations, because no configured client may
  be the one that issued the tokens. Have people disconnect first, or arrange
  the GitLab-side revocation.
- Revocation needs the GitLab `oauth/revoke` endpoint reachable through the
  registration's egress route, like the token endpoint.
- GitLab rejecting the application's client credentials (`invalid_client`,
  `unauthorized_client`) keeps each token pending on its retry schedule, up to
  its fifth try about 73 minutes after the first: correct the registration's
  client secret and reload within that time to let the revocations complete.

### Upgrade Jira issue edit grants

Existing project grants for `issue.update` authorize summary, description,
all supported standard edit fields, and every custom field the update
policy permits. Jira's Edit issue REST endpoint skips screen
visibility checks. Jira continues to enforce the selected account's
permissions. [Jira issue edits](providers-jira.md#issueupdate)

1. Review the effective Jira update grants and action-restricted tokens for
   the affected projects and principals before upgrading. Narrow or revoke
   permissions for callers who should lack the expanded edit authority.
   Replace tokens whose immutable restrictions need to change.
2. Pause clients that use the retired action before changing grants.
   Let in-flight requests finish or reconcile them before proceeding.
3. If an unreleased installation has `issue.custom_field.set` grants,
   use the old Broker to remove the retired action from every managed
   grant, including disabled and subjectless drafts. Preserve its other
   actions. Delete grants that contained only the retired action. Apply
   the same edits to static grants in the staged configuration. Stale grants
   fail startup policy validation with `action_unknown`.
4. Remove the old `providers.jira.custom_fields.allowed_field_ids` key
   from the staged configuration. Explicitly select approved IDs under
   `update_allowed_field_ids` for the expanded grant.
5. Activate the updated Broker with the staged configuration. Verify the
   effective grants and paired client requests before resuming clients.
   For rollback, start the prior Broker with its matching provider
   configuration and restore the corresponding client version and grants
   where needed.

### Agent token issuance upgrade

Upgrade Broker, CLI and portal together. Configured `agentTokenIssuance` is a
complete `{mode, allowedExecutionContexts}` object; enabled modes require explicit
contexts. Effective permission is `{source, contexts}`, with a mode and winning
group IDs per enabled context. API and CLI policy writes replace the complete
pair and are last-writer-wins. See [HTTP contracts](http-api.md) and
[CLI commands](cli.md).

Migration `034_agent_token_issuance_contexts` follows 033. Take the matched
pre-upgrade backup and retain the previous binary. Apply 034 at startup with
`auto_migrate = true` and the **unchanged pre-upgrade context registry**. The
transaction seeds each existing enabled account/group policy with all contexts
in that configuration, including inactive owners and groups without grants.
Inherit and Disabled retain empty lists. With no `[execution_context]` section,
the seed writes the real context `default`. Verify the resulting policies before
changing the registry, then return `auto_migrate` to `false`.

The seed runs only once, atomically with SQL, validation and the ledger update.
A failed 034 transaction leaves schema 033 intact; a concurrent initializer must
recheck the ledger before applying it. It preserves modes, account data and all
token rows byte-for-byte. Reopening, reloading or adding a context never expands
the saved lists. New accounts default to Inherit with no contexts and new groups
to Disabled with no contexts. Reload cannot apply pending migrations, and an
older binary refuses schema 034. Rollback requires the matching pre-upgrade backup
and binary, never a manual ledger edit.

### Issuance context retirement and recovery

Before removing a configured context, use normal account/group policy controls to
replace each applicable enabled policy with its intended remaining contexts. If
none remain, select Disabled, or Inherit for an account. Do not edit database
rows or rely on startup to trim them. Startup and candidate reload validate:

- Every principal reference under either identity authority, including inactive
  principals.
- Every managed group reference when the candidate uses managed identity,
  including disabled groups.
- Under TOML identity, managed groups remain structurally validated but dormant;
  they cannot contribute permission or block retirement. Group management remains
  unavailable under that authority. Policy authority does not change these rules.

If introducing an explicit registry after running without `[execution_context]`,
first add the desired contexts **alongside `default`** in `allowed_values`.
Preserve `default_context = "default"` while direct clients still depend on that
fallback, for example:

```toml
[execution_context]
allowed_values = ["default", "internal", "external"]
default_context = "default"
```

Reload, then explicitly edit every applicable policy to its intended contexts.
Only then remove `default`, after reviewing grants, resources, token usage and
caller configuration. At that point choose the intended new direct default, or
omit it if governed requests must have a trusted context. A new context appears
unchecked in administrator editors; no policy follows future registry additions.
Reordering the registry changes presentation only.

Before switching from TOML back to managed identity, check retained group policies.
A dormant group referencing a removed context blocks that switch. A rejected
reload preserves the active TOML runtime; a rejected startup refuses to run.
For either failure, temporarily restore the referenced names in the candidate
registry, switch to managed identity, edit the now-visible groups, then retire the
names. Alternatively, clean groups before switching away from managed identity.
Principal references must always be cleaned through the ordinary account controls.

Diagnostics identify bounded owner IDs and context names. Offline `config validate`
checks the file without opening the managed store, so it cannot detect stored
reference blockers. Startup/reload perform this additional check. A rejected
reload preserves the runtime, registry and aggregate invocation limiter state.
Changing issuance policy alone leaves existing tokens usable; removing a context
from configuration can invalidate existing tokens that name it. Plan replacements
before registry removal.

### Access key type retirement

Before removing an `[access_key_types.<id>]` table, have an administrator take
the ID out of every account's and every group's
[access key types](roles.md#access-key-types), `allow` and `deny`
lists alike, through the ordinary account and group controls; the
administrator guide gives the
[procedure](administrator-guide.md#retire-an-access-key-type). Do not edit
database rows or rely on startup to trim them. Startup and candidate reload
check every account's saved references, including disabled accounts, and
every group's, including disabled groups, against the candidate's
access key types. This is the rule that saved agent-token issuance policies
follow for a context removed from the registry.

The refusal is the configuration's. For each type it names the ID, the
number of account settings and of group settings that still name it, with
up to ten principal IDs and ten group IDs, and the number of unexpired,
unrevoked access keys that carry it, including keys without expiry. A reload answers 503
`config_admission_failed` with that text and preserves the running
generation. Startup prints it and exits with status 3, the status of an
invalid configuration, without serving. Offline `config validate` does not
open the managed store, so it cannot detect these references and passes on
the same file.

Access keys never block a retirement. Removing an access key type stops the
keys that carry only that access key type at the reload, without revoking
them. Restoring the same ID later makes them
usable again, subject to each key's own expiry, if any, and the type's
current maximum, for accounts that are allowed it then: no saved setting
names the restored ID, so it is on for nobody until an
administrator allows it again.

### Read-only token backfill and collision recovery

Migration `033_agent_token_issuance` follows `032_imported_source_documents`.
Take the matched pre-upgrade backup described above before attempting it, and
retain the previous binary. Deploy matching Broker, CLI and portal artifacts:
agent-token issue and preview bodies now require an explicit Boolean `readOnly`,
and CLI issuance requires `--read-only true|false` for `agent_invoke`.
Management token classes reject that flag/field.

Migration 033 initializes account modes to Inherit and group modes to Disabled.
After the complete upgrade, these have empty context lists. An administrator
must explicitly grant personal issuance permission, including for administrator
accounts. Roles, self-service and existing tokens remain unchanged. Configure
intended access after startup, for example (with `default` configured):

```bash
agent-access admin groups update engineering-readers --agent-token-issuance read_only --agent-token-issuance-context default
agent-access admin principals access set alice --agent-token-issuance inherit
agent-access admin principals access set automation-owner --agent-token-issuance write_capable --agent-token-issuance-context default
```

The group example assumes Alice is a current member. An explicit account
setting overrides every group; otherwise the most permissive active effective
managed group wins separately in each selected context. TOML identity groups do
not contribute. See
[issuance rules](roles.md#agent-token-issuance). Administrative issuance remains
available under administrator write authority independently of personal mode.

The migration adds `readOnly: false` to existing agent-token scopes objects to
preserve their behavior, including paused, expired and revoked tokens. It does
not repair malformed JSON, non-object scopes, missing/invalid contexts, unknown
members or invalid restrictions. These remain denied. After migration, the
current parser requires the Boolean; current-schema opens do not rewrite rows.

Before changing any token, the migration scans for an already present top-level
`readOnly` key. Any unrevoked collision aborts the whole migration, including
paused or expired tokens, and reports every colliding unrevoked token ID only.
A previously unsupported key must not become valid authority through the upgrade.
Already irrevocably revoked colliding rows remain byte-for-byte unchanged and
unusable. The migration never automatically repairs, revokes or deletes them.

For a collision failure:

1. Preserve failed startup evidence and the original store. Stop the failed new
   process. SQL, seed work, validation and ledger advancement have rolled back;
   the original store is unchanged at schema 032.
2. Start the previous binary against that unchanged store using its matching
   configuration. If the original store is suspect, restore the matched
   pre-upgrade backup first. Keep agent traffic drained during recovery.
3. Using administrator credentials and the previous CLI, revoke every reported
   ID; no owner lookup or direct database edit is needed:

   ```bash
   /path/to/previous/agent-access --config /secure/operator.toml \
     admin tokens revoke <token_id>
   ```

   The equivalent authenticated HTTP operation is
   `DELETE /v1/admin/tokens/{token_id}`. Revocation is permanent; do not attempt
   to alter the unsupported scopes or enable the token.
4. Stop the previous process, take a fresh matched pre-upgrade backup, then
   retry startup with the new binary and temporary `auto_migrate = true`.
   Irrevocably revoked collisions are preserved and no longer block migration.
5. Complete the usual readiness and access checks and restore `auto_migrate = false`.

After a successful migration the older binary refuses the newer schema.
Rollback requires the matching pre-upgrade database backup and binary; never
lower the ledger version in place.


## Common failures

A rate refusal identifies the personal or shared service allowance, the limiting
wait/body/operation budget and projected retry time after accepted waiters.
Audit and service events use `limitScope = "principal"` or `"service"`;
upstream throttling remains separate. A concurrency refusal has no retry time;
waiters may be holding the shared slots. Do not resubmit calls still pending.
Use service describe to inspect this principal's local queue and capacity.
For HTTP 429 responses, distinguish `rate_limited` from `concurrency_limited`,
and both from `upstream_rate_limited`, which means the upstream service or its
OAuth authorization server throttled the request rather than a Broker limit.
A delegated OAuth refresh paused after a failure that was not throttling
(transport errors, 5xx, rejected or invalid responses) reports that failure's
class, such as `upstream_connection_failed`, with `retryAfterSeconds` and
`retryAt`; check the connection's reason and the authorization server rather
than rate limits.
The `request_limited` and `auth_request_limited` service events identify the
`limitKind` and configured `limit`. `invocation_rate` identifies a service
invocation limit; its event also carries `limitScope`, `service`,
`windowSeconds`, `retryAfterSeconds`, `principal`, and `tokenId` (for broker
tokens), and the rejected request's audit record carries
`providerAudit.rateLimit`. Final audit records add `providerAudit.admission`
(`waited`, `waitedMilliseconds`, `outcome`); service events use `admissionWaited`,
`admissionWaitedMilliseconds` and `admissionOutcome`. Admission remains `admitted`
when a later phase fails, and stream/Git terminal records retain these facts.
`auth_source_rate` and `auth_principal_rate` identify
the independent authentication budgets used by login, anonymous traffic, and
invalid credentials. Discovery, spec, session, management, and MCP protocol
requests do not consume invocation budgets; all requests remain subject to
concurrency protection. See [limits](configuration.md#limits) before changing
thresholds; raising invocation limits does not raise login budgets.

| Reason code | Operator action |
| --- | --- |
| `managed_store_migration_required` | For a supported forward migration, back up the store and start once with `auto_migrate = true`; return it to `false` afterward. Reload does not migrate. For an unsupported older schema, restore a compatible backup or deliberately initialize a fresh empty store. See [database migrations](database.md#schema-model). |
| `managed_store_unavailable` | Check the SQLite path, parent directory, file permissions, locks, and disk health. |
| `config_admission_failed` during reload | Check candidate config runtime admission errors. If the error mentions a state lock, stop the process holding the candidate managed-store, audit, or upload-spool path, or change the candidate paths to a disjoint state set. Changes to `audit.type` or the node ID, and a SQLite `audit.path` that is missing or needs migration, require a restart. |
| `encryption_key_missing` | Restore or configure the key id referenced by stored credential material. |
| `encryption_key_invalid` | Replace malformed key material with a 32-byte base64url value. |
| `credential_decrypt_failed` | Check that the correct encryption key is configured and that the store was not restored from mismatched key material. |
| `audit_unavailable` | An administrative plaintext reveal could not confirm its audit attempt. Check the writer, queue pressure, disk space, file permissions, ownership and SQLite sidecars. See [Writer health and recovery](#writer-health-and-recovery). |
| `audit_query_unavailable` | Audit queries need `audit.type = "sqlite"`; JSONL and disabled audit are not queryable. Changing the type requires a restart. |
| `audit_query_timeout` | The audit query exceeded its 5-second budget. Narrow the time range or filters. |
| `input_invalid` with `cursor is invalid or stale` | The cursor belongs to another route, caller, or audit database (for example after `audit.path` changed). Repeat the query without `--cursor`. |
| `broker_token_not_found` | Confirm the caller is using the raw token shown at issuance time and that the hash key has not changed. |
| `token_issuance_denied` | Check `details.category`: `disabled` means no enabled context, `context_not_allowed` means a selected context has no permission, and `read_only_required` means a selected context requires Read-only. Existing tokens are unchanged. Administrative issuance uses its separate authority. |
| `service_action_denied` with `broker token is read-only` | The token's stored ceiling blocks this write. Changing issuance permission cannot change the token; an authorized owner or administrator must deliberately issue a replacement if writes are needed. |
| `broker_token_class_denied` | Use a token class allowed for the operation: `admin`, `user_manage`, or `agent_invoke`. |
| `caller_authentication_required` / `caller_authentication_invalid` | Configure the attesting service as a named trusted caller and verify its injected credential matches Broker's loaded secret. Protected context/fingerprint headers always require valid caller authentication. |
| `identity_assertion_invalid` / `identity_assertion_unsupported` | Check exact username/bearer fields, competing identity carriers, protected Connection/trailer fields, and that the request targets HTTP MCP. Never send the user header on REST, browser, management or Git routes. |
| `caller_user_assertion_denied` | The authenticated caller lacks a username namespace. Review its explicit capability; do not switch to a token fallback. |
| `identity_assertion_denied` | Administratively inspect the exact binding and whether it is enabled, namespace availability, human status and shared identity-access gate. Reinitialize MCP after identity transitions. The response deliberately does not identify which check denied access. |
| `identity_unavailable` | Restore managed-store or caller-security availability. Keep the existing token or session cookie and [verify it again](http-api.md#broker-token-and-browser-session-availability) after recovery. Preserve any earlier uncertain write outcome. |
| `caller_identity_forwarding_denied` | The caller may not forward principal identity. Use an ordinary Broker token, or review the operator-managed forwarding capability. |
| `execution_context_required` | Asserted callers must supply their approved context. Header-free direct clients need a configured `default_context`; asserted callers never inherit it. |
| `execution_context_invalid` | Check duplicate, malformed, or globally unknown context values. Fixed callers must omit context headers; asserted ingress must replace client values with one approved slug. |
| `execution_context_denied` | The context is outside the caller allowlist, token caveat, or matching grant. Issue a correctly narrowed token only after the principal has an active grant for that context. |
| `service_action_denied` with reason `identity access is read-only` | The request came through a read-only username binding, identity token or forwarded-key access and the action is classified as a write. Grants are not the cause. If the path must allow writes, an administrator clears its Read-only setting. For forwarded-key access, the registration's `connect = "read_only"` also imposes this limit; lifting it requires an operator configuration change. Imported actions count as writes until reviewed as reads. |
| `right_missing` | Review the classless static credential right for the exact principal and credential connection (credential name `default`), including expiry/revocation. Ordinary managed connection-token routes use `user_manage`/browser authority and per-user policy visibility. OAuth connect/reconnect uses a matching active `per_user` grant and a credential connection with OAuth instead of credential rights. Administrative credential routes use the administrator role separately. See [credential-right setup](administrator-guide.md#grant-personal-credential-rights). |
| `scope_unresolved` | Check provider input, locators, and scope resolvers. The broker could not derive an authorized resource scope. |
| `mutation_verification_failed` | A GitLab review write may already have applied, but readback could not prove the final state. Do not retry automatically; refresh through the safe result locators and reconcile first. |
| `oidc_unavailable` | Confirm Microsoft OIDC is enabled, both local secret refs resolve, outbound HTTPS to `login.microsoftonline.com` works, and Entra discovery/JWKS endpoints answer. The rest of the broker remains available; retry after the 30-second refresh throttle or reload after correcting local configuration. |
| `oidc_flow_invalid` or `oidc_flow_expired` | Start a new Microsoft login. The flow may have expired, already been consumed, lost its binding cookie, or been invalidated by reload/config generation change. |
| `oidc_provider_denied` | Review the Entra sign-in result, user/application assignment, consent, and tenant policy. Provider error details are intentionally not echoed as identity data. In an `oidc.membership.renewal_failed` record it means Microsoft rejected the renewal request itself (`request_rejected`); the service log's `error` and `errorCodes` identify the rejection. |
| `oidc_identity_invalid` | Check the configured tenant/client IDs, exact redirect URI, app registration, and Entra signing-key availability. A token with the wrong issuer, tenant, audience, nonce, subject, signature, or time window is rejected. |
| `oidc_group_claims_incomplete` | With directory integration off, malformed lists refuse login and an unprepared user cannot enroll on overage. Check the security groups emitted to this application. Directory mode ignores token group fields. |
| `oidc_admission_denied` | Check whether a matching pending enrollment belongs to a disabled account; its diagnostic outcome is `pending_enrollment_owner_disabled`, and group mappings cannot bypass it. For unmatched `jit_disabled`/`no_mapped_group` denials, review JIT configuration and active Entra-to-Broker group mapping, or explicitly prepare/link an existing principal. With directory integration on, a new user whose only mapping has never refreshed successfully or whose latest refresh failed can sign in once that mapping refreshes successfully. The administrator banner flags failed mappings. Use **Refresh now** on the affected group's Microsoft tab, then retry sign-in. An enabled matching pending owner or existing link permits complete empty/unmapped groups. |
| `oidc_login_method_conflict` | A Microsoft object or pending tenant/email is reserved elsewhere, the principal has a conflicting method/enrollment, the enrollment ID/revision is stale, or a tenant change conflicts with durable pending enrollments, bindings or methods. Inspect current state and deliberately edit, cancel, unlink or remove the conflicting object. |
| `oidc.membership.renewal_failed` audit records | A [membership renewal](#microsoft-membership-renewal) failed; `providerAudit.oidc.classification` says why. `oidc_sign_in_required` means Microsoft no longer honours the person's refresh token (inactivity, revoked sessions, a disabled account, removed consent): renewal ended and the person signs in again. `oidc_client_rejected` means Microsoft rejected the client ID or secret: correct `client_secret_ref` and reload; a blocked renewal is eligible again at least one hour after its failure (later for a longer `Retry-After` or a provider-wide 429 pause), when a request next needs it, so recovery can take longer than an hour. `oidc_unavailable`, `oidc_identity_invalid` and `oidc_group_claims_incomplete` keep renewal and retry as described there. |
| Microsoft sign-in asks for consent after enabling `membership_renewal` | Users cannot consent to `offline_access` in this tenant. Have an Entra administrator grant admin consent for it (see [Microsoft membership renewal](#microsoft-membership-renewal)), or turn `membership_renewal` off and reload. |
| `external_group_binding_conflict` | The Entra group Object ID already has a binding, or deletion was attempted while the binding was active. Reuse the existing mapping, or disable it before deleting it. |
| `local_login_locked` | The client's source (IPv4 address or IPv6 /64) reached `max_failed_attempts` for that principal. Only that source is locked, until `lockout_ttl` passes; the user can still sign in from other sources. If failures for the principal were already recorded from 256 other sources, further sources share one overflow counter, and its lockout blocks every source without a counter of its own, usually including the user's normal address. `admin principals password unlock <principal>` or the portal **Unlock** action (the user page's Overview tab) clears every source's lockout for the principal, including the overflow counter. Repeated lockouts from unfamiliar sources indicate password guessing. |

## Microsoft Entra OIDC setup and operation

### Register the application

Create one Microsoft Entra app registration for this broker deployment:

1. Choose **Accounts in this organizational directory only** (single tenant).
   Copy the Directory (tenant) ID and Application (client) ID as canonical
   lowercase UUIDs.
2. Add a **Web** redirect URI equal to
   `{public_origin}/v1/auth/oidc/microsoft/callback`. It must match exactly,
   including scheme, host, port, and path. Enable authorization-code flow and
   leave implicit ID-token and access-token grants disabled. Keep the
   registration a Web (confidential) client: leave **Allow public client
   flows** set to **No**, so Microsoft accepts the code, and any refresh token
   the Broker stores, only together with the client secret.
3. Create a client secret and store its value behind `client_secret_ref`.
4. In the app manifest set `groupMembershipClaims` to `SecurityGroup`. The
   broker consumes immutable group Object IDs from the ID token with directory
   integration off. With integration on it reads Graph membership.
5. On the Enterprise Application, set **Assignment required?** to **Yes**, then
   assign the intended pilot users or groups. This is an additional admission
   boundary; broker group mappings still control JIT admission and access.
6. Sign-in requires no delegated Microsoft Graph data permissions. The broker requests the OpenID
   scopes `openid profile email`, plus `offline_access` when
   [membership renewal](#microsoft-membership-renewal) is enabled and directory
   integration is off, and never
   expands group claims. The optional directory client uses separate application
   permissions, `User.Read.All` and `GroupMember.Read.All`, with administrator
   consent. See the turn-on procedure below.

With directory integration off, `SecurityGroup` can include nested security-group
membership. Users with enough
directory memberships for Entra to emit an overage or distributed-claim marker
can sign in to an existing or matching email-prepared account with no Microsoft
groups. The Broker clears Microsoft contributions immediately and retains
a usable renewal credential for retry with backoff. If the list remains too
large, restrict the groups emitted to the application or enable directory
integration. An unprepared user cannot
be provisioned on overage. The broker also rejects a complete claim containing more than 200 group
entries. A complete empty group list remains valid for an already linked or
matching email-prepared user and simply removes any prior Microsoft-derived
Broker-group contribution. With integration on, token groups and overage do
not change membership or retire renewal. Existing linked accounts sign in without
a Graph read. New and pending accounts are checked against the directory.

### Turn on directory integration

1. Verify an active administrator can sign in locally, reach an admin page,
   and has no Microsoft login method. The directory never blocks that account.
   Saved access-key type settings can prevent temporary TOML recovery if the
   last Microsoft-linked administrator is blocked. See
   [Management bootstrap](#management-bootstrap).
2. On the existing sign-in app registration, grant Microsoft Graph
   `User.Read.All` and `GroupMember.Read.All` as **application permissions** and
   grant tenant-wide admin consent. Confirm the Broker host can reach
   `graph.microsoft.com` over HTTPS with its configured outbound TLS roots.
   Before turn-on, confirm that the directory queries succeed against your own
   tenant using the app registration with those permissions.
3. Check the tenant and Microsoft user object ID on each linked Broker account
   against the directory. IDs typed before turn-on were never verified. A
   confirmed missing object or disabled account at refresh blocks the whole
   principal, including local-password sign-in, and ends its browser sessions,
   OAuth connections and application access tokens. Recovery requires
   fresh sign-in and reconnecting providers such as GitLab. Correct
   mistaken links before turn-on.
4. Set `[browser_auth.oidc.microsoft].directory_enabled = true`, validate the
   config, and reload. Check `microsoftDirectory.failingMappings` in config
   status, the administrator banner, and the service log for
   `microsoft_directory_read_failed`. Turn-on removes lapsed evidence and
   pauses renewal. Sign-in skips `offline_access` for membership and leaves
   saved renewal credentials alone. An outage alone cannot block a user. Sign-in grants
   last until their original expiry or eight hours after the switch,
   whichever comes first. Verify each mapping before that deadline.
   Only Graph-confirmed contributions qualify for access keys.
5. Correct consent or connectivity. If Graph refuses a mapping read, the timer
   still checks accounts by ID using the application's user permission. If a
   by-ID account read returns HTTP 401 or 403, the timer starts no further
   account reads in that pass. Completed results still apply if a token request
   fails. When no mapping succeeded, an app-token failure or an unavailable
   response from every mapping schedules another pass in five minutes (or the
   configured interval if shorter). The same retry applies when there are no
   active mappings and every individual account lookup is unavailable. A partial
   success or permanent mapping errors alone keep the normal interval. Use **Refresh now** on the group's Microsoft tab to
   retry its mappings, or restart to run a full pass immediately. To return
   to token-based membership, turn off only `directory_enabled` and reload.
   Microsoft groups immediately stop contributing to key resolution.
   Other Microsoft grants expire one configured finite lifetime after the
   last successful directory read, or eight hours after that read with
   `"never"`. Old or undated evidence may expire immediately. Restarting or
   toggling cannot extend an earlier deadline. Confirm `offline_access`
   consent before switch-off if renewal will resume. Users without a usable
   saved credential should sign in to the Broker with Microsoft before
   their deadline. Only a fresh complete sign-in list can be indefinite.

A newly created Entra account can briefly return `Request_ResourceNotFound`
while Microsoft replicates it. A single such by-ID answer blocks the account.
The next by-ID read that reports it enabled lifts the block. A first sign-in
checks the mappings that existed when its person read began. If a new mapping
is linked during that read and another match survives, sign-in proceeds and
the next refresh adds the new membership. If the new mapping was the only
qualifying group, JIT returns `oidc_admission_denied`. Sign in again once that
mapping shows a successful refresh.

Large tenants can have long passes. The timer reads accounts outside every
successful mapping individually. Each picker search submits an audit record,
and a members response can contain 10,000 entries.

### Enable the broker

Configure the existing managed browser-auth foundation, then add:

```toml
[browser_auth]
enabled = true
public_origin = "https://broker.example"
csrf_key_ref = "env:AGENT_ACCESS_BROWSER_CSRF_KEY"

[browser_auth.local_password]
enabled = true
pepper_ref = "env:AGENT_ACCESS_LOCAL_PASSWORD_PEPPER"

[browser_auth.oidc.microsoft]
enabled = true
tenant_id = "00000000-0000-0000-0000-000000000000"
client_id = "00000000-0000-0000-0000-000000000000"
client_secret_ref = "env:AGENT_ACCESS_MICROSOFT_OIDC_CLIENT_SECRET"
flow_key_ref = "env:AGENT_ACCESS_MICROSOFT_OIDC_FLOW_KEY"
flow_ttl = "10m"
max_pending_flows = 10000
jit_provisioning = true
external_membership_ttl = "8h"
membership_renewal = true
```

Microsoft OIDC also requires `identity.authority = "managed"`,
`[managed_store]`, `[broker_tokens]`, and `management.enabled = true`. The
complete field defaults and bounds are in [configuration.md](configuration.md#browser_auth).
Validate the config before reloading. After reload, an unauthenticated
`GET /v1/auth/session` reports `loginOptions.microsoft.enabled = true` and
`available = true` when discovery and signing keys are loaded.

Create mappings from Entra security-group Object IDs to existing broker groups:

```bash
agent-access admin groups external-group-bindings create broker-users \
  --external-group-id 11111111-1111-1111-1111-111111111111
agent-access admin groups external-group-bindings list broker-users
```

Bindings can be enabled, disabled, and deleted with the corresponding
`agent-access admin groups external-group-bindings` commands. A binding must be
disabled before it can be deleted. Several Entra groups may map to one broker
group; each Entra group Object ID may map only once. Disabling a broker group or
binding stops that mapping from authorizing. These mappings never grant the
managed `admin` role.

With directory integration on, the timer refreshes linked groups and accounts.
Use **Refresh now** on a group's Microsoft tab to read its active mappings.
A failed read keeps the mapping's last known members and raises the administrator
banner. Disabling the mapping removes its evidence and clears its contribution
to the warning.
With directory integration off, a complete Microsoft ID token supplies the
group list at sign-in or [on-demand renewal](#microsoft-membership-renewal).
After adding a user to an Entra group
or creating a mapping, have the user log out and complete a new Microsoft login
to publish fresh group evidence immediately; otherwise the change reaches the
Broker at the person's next renewal or sign-in. Disabling a mapping takes effect
immediately.

With directory integration off, administrators can prepare an ordinary user and its groups/grants before first
sign-in with explicit pending email enrollment, without directory lookup or an
Object ID. New-account enrollment requires the client to omit the principal ID;
the Broker generates `usr-<UUIDv4>` and returns it for later operations. Existing
IDs and enrollment attached to existing accounts remain unchanged. The portal
defaults to Microsoft enrollment and requires an explicit local-account choice
when local creation is intended, including when Microsoft is unavailable.
The matching validated tenant/token email consumes the reservation
and binds the immutable identity to that same account. Creation is approval;
there is no later approval gate. Profile email alone never authorizes matching.
Prepared and Object-ID-linked users do not require JIT or mapped-group admission.
With JIT enabled, an unmatched first login creates an opaque Broker principal
only when at least one active mapping reaches an active Broker group. See
[Microsoft onboarding](administrator-guide.md#microsoft-onboarding) for creation,
edit/cancel, disabled reservations and duplicate-account recovery.

With directory integration off, every successful Microsoft sign-in refreshes display name from the first usable
bounded `name`, `preferred_username`, then token `email`; no usable value keeps
the current name. This can replace administrator name edits. A usable token email updates the
profile at creation and subsequent sign-ins. A change in casing alone preserves
the username and its keys. Failed or
superseded callbacks and membership renewal never update names. With directory
integration on, the timer updates linked accounts from Graph. Adding or linking
an account, JIT creation and pending completion also read its directory profile.
An existing linked account's sign-in leaves its name and email alone.

Administrators may enable **Automatically add new Microsoft users** on one or
more managed groups, or use
`agent-access admin groups update <group> --auto-enroll-new-microsoft-users true`.
This database setting takes effect without reload and does not change sign-in
eligibility. For principals created after migration `036`, the first successful
Microsoft sign-in adds missing persistent local memberships in selected active
groups, including prepared and Object-ID-linked users. With directory integration
on, only Broker groups without a Microsoft mapping qualify for auto-enrollment. A durable marker is set
even when no groups qualify. Existing memberships retain attribution; principals
present at migration receive no backfill. Later sign-ins, unlink/relink and new
enrollment never restore removed memberships or repeat assignment. Disabled
groups retain the setting but pause assignment; re-enabling affects future first
Microsoft sign-ins without backfill. Clearing the setting leaves existing local
memberships intact.

Local memberships survive Microsoft membership expiry, removal, and provider
disable. This also applies when the selected group has an Entra mapping: the
local contribution remains after the Microsoft contribution ends. Follow
[Microsoft onboarding](administrator-guide.md#microsoft-onboarding) when
selecting groups and planning offboarding. To bind an existing principal directly:

```bash
agent-access admin principals login-methods oidc link alice \
  --user-object-id 22222222-2222-2222-2222-222222222222
agent-access admin principals login-methods oidc unlink alice
```

Use the immutable Entra user Object ID, not an email address or display name.
Cancel any pending email enrollment before Object-ID linking. Unlinking never
recreates pending enrollment.
Unlinking revokes that login method's browser sessions and removes its cached
Microsoft group contributions and any stored Microsoft refresh token; it leaves
local passwords, local groups, roles, direct grants, and non-browser broker
tokens unchanged. The portal exposes the same mapping and link operations.

### Reloads, provider outages, and disabling

Startup and reload resolve local secrets and attempt Microsoft discovery for up
to two seconds. A valid local configuration is admitted even if Microsoft is
temporarily unreachable: Microsoft login is reported unavailable while local
login, token authorization, broker requests, health, and readiness continue.
The next Microsoft login attempt retries discovery, with failed refresh attempts
throttled for 30 seconds.

Discovery and signing keys are held in memory. A callback or membership renewal
refreshes metadata older than one hour before token validation. An unknown
signing-key id triggers one throttled key refresh and one validation retry. If
refresh cannot complete, that Microsoft login fails, or that renewal is retried
as `unavailable`; existing local and token-based access is unaffected.

A successful config reload atomically replaces the runtime, and a failed reload
keeps the previous one. Changing effective Microsoft OIDC configuration or
secret material invalidates pending flows from the prior generation; editing a
secret reference without changing its resolved value does not. Changing
`client_id` also expires cached Microsoft membership, revokes Microsoft browser
sessions and deletes stored Microsoft refresh tokens. Reducing
`external_membership_ttl` clamps existing evidence to the shorter lifetime.
Increasing it, selecting `"never"`, restarting or changing directory mode
cannot extend an existing deadline or restore expired access.

When you switch from `"never"` to a finite lifetime, the Broker calculates
each deadline from the original sign-in. Lists older than that lifetime expire
on reload. Ask those users to sign in to the Broker with Microsoft again.
The Broker stored no renewal credential under `"never"`.

Changing `tenant_id` is rejected while a pending Microsoft enrollment, Microsoft
login method or external group binding exists; use a fresh managed store or
explicitly remove those durable objects
before intentionally moving to another tenant.

For an emergency local disable, set
`browser_auth.oidc.microsoft.enabled = false` and reload. Disabled configuration
does not resolve its Microsoft secrets or contact Microsoft. The disable expires
Microsoft-derived membership, revokes Microsoft browser sessions and deletes
stored Microsoft refresh tokens, while local login and local authorization
remain available. Re-enabling requires a new Microsoft login to restore current
group evidence and renewal. Pending email reservations remain intact, and a
paused reconciled provider still permits administrative preparation; they are
never retargeted automatically to another tenant.

### Microsoft membership renewal

With directory integration off, choose the sign-in policy under
`[browser_auth.oidc.microsoft]`. The [configuration reference](configuration.md#browser_auth)
lists the accepted durations.

| `external_membership_ttl` | `membership_renewal` | How groups stay current |
| --- | --- | --- |
| 15 minutes through 24 hours, default `"8h"` | Omitted or `true` | Microsoft sign-in requests `offline_access`. The Broker encrypts the returned refresh token for this login. Requests by the user or their agents can renew groups without another portal visit. |
| Finite | `false` | The user signs in to the Broker with Microsoft before expiry to maintain access. |
| `"never"` | Omitted or `false` | A fresh sign-in list lasts until replaced or withdrawn. Removed groups can keep granting access indefinitely. Remove any explicit `membership_renewal = true` before validating. |

With directory integration on, Graph supplies memberships. Sign-in skips
`offline_access` and renewal token capture. Existing usable credentials stay
encrypted while renewal is paused. Disabling renewal, including by choosing
`"never"`, deletes them even in directory mode.

Prepare for automatic renewal before enabling Microsoft sign-in, upgrading
or switching off directory integration.

1. Keep the app registration a Web client with **Allow public client flows**
   set to **No** and a current client secret (see
   [register the application](#register-the-application)). A stored refresh
   token is usable only together with that secret.
2. Where users cannot consent to the application themselves (user consent is
   restricted, or **Assignment required?** is **Yes** as recommended above), an
   Entra administrator adds the delegated `offline_access` permission under
   **API permissions** (Microsoft Graph, OpenId permissions) and selects
   **Grant admin consent** first. Otherwise every Microsoft sign-in stops at a
   consent prompt once the setting is on. `offline_access` is an OpenID scope,
   not a Graph data permission. Leave delegated Graph data permissions absent.
3. Choose a finite lifetime and omit `membership_renewal` or set it to
   `true`. Validate the configuration and reload. A change in effective
   renewal settings restarts pending Microsoft sign-ins without extending
   current group deadlines.
4. Ask people without a usable credential to sign in to the Broker with
   Microsoft once while directory integration is off. The person's
   **Overview** under **Sign-in methods** then shows "Groups renew
   automatically", and `agent-access admin principals login-methods list
   <principal>` reports the method's `oidc.membershipRenewal`.

Setting `membership_renewal = false` and reloading removes only the saved
membership renewal credentials. Current evidence keeps its deadline.

#### When renewal runs

Nothing runs in the background or on a timer. Renewal is part of identity
admission: it runs for a request authenticated as an enabled `user` whose
active Microsoft login method has a renewal record that has not ended, through
any credential the person uses: a browser session, any Broker token they own
(agent, user-manage or admin), their identity token or a trusted username
binding, or Git with a Basic token or a forwarded identity. HTTP invocation and
discovery (including `GET /v1/me`), runtime specs, management requests
(including the OAuth connection callback), `GET /v1/auth/session`, password
changes, HTTP MCP requests and Git gateway requests all admit it. Discovery
renews membership but still never contacts upstream services or refreshes OAuth
connections. Anonymous requests, service accounts, local
password login, the Microsoft callback and logout never renew, and an
administrator viewing another principal never renews that principal.

Let `ahead` be a quarter of `external_membership_ttl` (two hours for the
eight-hour default):

- Evidence valid for more than `ahead`: nothing happens.
- Evidence valid for `ahead` or less: the request proceeds at once with its
  current evidence, and a renewal starts alongside it when one may start and a
  redemption slot is free.
- Expired or absent evidence: the request joins a running renewal or starts
  one and waits for it, once and for at most 15 seconds, then checks its
  identity again before continuing: a Broker token, browser session or Git
  token is resolved again, so one revoked meanwhile fails, and an attested
  identity revalidates its original proof. A request that times out can use
  only independent grants. The renewal keeps running and later requests see
  its result. When no renewal may start, for example during a backoff, the
  request proceeds without waiting or using expired groups. A waiting
  request, including a browser session read, holds one of its principal's
  `max_concurrent_requests_per_principal` slots (on HTTP MCP, one of its
  `mcp.max_control_requests_per_principal` intake slots), so the person's
  excess requests are refused with `concurrency_limited` rather than queueing
  behind one slow renewal.

An active person is therefore usually renewed about every three quarters of the
TTL. For example, a list received at 08:00 with the default lifetime becomes
eligible at 14:00. A fresh list at 14:15 moves expiry to 22:15. If all
attempts fail, the original 16:00 deadline stands. A later request can retry
after backoff even after expiry. Idle users wait until another request.
Ordinary group expiry leaves sessions, application connections and provider
OAuth connections such as GitLab intact. A call that needs an expired grant
can fail. Check the result before repeating an operation that may have run.

Attempts are bounded:

- One renewal runs per login method at a time; other requests join it.
- At most eight redemptions run at once across the process. A waiting request
  queues for a slot within its 15 seconds (at most 256 queued renewals); a
  speculative renewal starts only when a slot is free.
- Attempts for one login method start at least 60 seconds apart. The Broker
  records each attempt's start before contacting Microsoft, so the interval
  holds across reloads, restarts and sign-ins.
- An HTTP 429 from Microsoft pauses every renewal start in the process until
  its `Retry-After` (seconds or an HTTP date), or for 60 seconds without one. A
  later, shorter value never shortens the pause.
- Renewal proceeds independently of audit delivery.

The redemption uses the same pinned HTTPS client as sign-in
(`login.microsoftonline.com` only, no redirects or proxy, 3-second connect and
10-second total timeouts, 256 KiB response bound) and posts the stored token to
the discovered token endpoint with the client ID and secret and the scopes
`openid profile email offline_access`. The new ID token must pass every
sign-in check and repeat the original sign-in token's `sub`, `aud`, `azp`
(present exactly when it was), `auth_time` if present, and nonce if present.

#### Renewal outcomes

| Microsoft's answer | Classification | Renewal afterwards | Next attempt |
| --- | --- | --- | --- |
| Valid ID token with complete groups | `renewed` | `active`; groups replace the evidence when the token is newer than every token observed for the method, otherwise the stored evidence is kept; a returned refresh token replaces the stored one | When the evidence is next within `ahead` |
| Newer ID token with recognized group overage | `groups_incomplete` | Microsoft contributions cleared. A usable credential permits retry. | After backoff and any provider delay |
| Valid ID token with malformed groups | `groups_incomplete` | Existing evidence retains its original deadline | After backoff |
| Valid ID token for another `sub` or user Object ID | `identity_mismatch` | Ended; token deleted | Next sign-in |
| Missing, invalid or stale ID token, unusable body, or an unexpected status (1xx, 3xx, a 2xx other than 200) | `invalid_response` | `blocked`; token kept | At least 1 hour, later for a longer `Retry-After` |
| 4xx except 429, with `invalid_grant`, `interaction_required`, `consent_required` or `login_required` | `sign_in_required` | Ended. Token deleted. | Check consent before the next Microsoft sign-in |
| 4xx `invalid_client` or `unauthorized_client` | `client_rejected` | `blocked`; token kept | At least 1 hour, later for a longer `Retry-After` |
| Any other 4xx, including an unreadable body | `request_rejected` | `blocked`; token kept | At least 1 hour, later for a longer `Retry-After` |
| HTTP 429 | `throttled` | `retrying`; token kept | Backoff, and never before `Retry-After` |
| No response, a 5xx, a 4xx `server_error` or `temporarily_unavailable`, or Microsoft discovery or signing keys unavailable | `unavailable` | `retrying`; token kept | Backoff, and never before `Retry-After` |

A stale ID token is one whose `iat` would leave its evidence already within
`ahead`. The backoff starts at 30 seconds and doubles per consecutive failure to
15 minutes, then varies by up to 20% either way, so it can reach 18 minutes. A
`blocked` renewal is eligible again at least one hour after the failure, or at
Microsoft's `Retry-After` when that is later, so a corrected client secret or a
reduced group count can recover without anyone signing in. Renewal still runs
only when a request needs it, and a provider-wide 429 pause can delay it
further, so fixing the cause does not guarantee recovery within an hour. No
failure extends evidence: it expires on schedule, and group-derived access
stops until a renewal or sign-in succeeds. A renewal whose result arrives after a sign-in, unlink,
principal disable, provider change or reload has changed what it started from
is discarded without writing anything.

#### What still requires sign-in

A person signs in with Microsoft again when:

- renewal has never run for them: no sign-in since `membership_renewal` was
  enabled, or Microsoft returned no refresh token (or one over 16 KiB), which
  the Broker records as not issued;
- Microsoft ends it (`sign_in_required`): the token went unused for about 90
  days, the account was disabled or deleted, an administrator revoked its
  sessions or reset its password, a Conditional Access or MFA change requires
  interaction, or consent was removed;
- Microsoft returned a token for another identity (`identity_mismatch`);
- the Broker deleted the stored token: the Microsoft method was unlinked, the
  principal was disabled (re-enabling does not restore renewal), Microsoft
  sign-in was disabled, its `client_id` changed, or `membership_renewal` was
  turned off.

Guests who sign in with email one-time passcodes receive 24-hour refresh tokens
and sign in daily. Signing out of the portal ends only that browser session;
renewal and the person's agents keep working. A `blocked` renewal needs an
operator or directory fix rather than a sign-in; meanwhile the person's
Microsoft groups lapse when their evidence expires.

#### Logs and audit

Every renewal attempt that reaches its outcome submits a record as
`oidc.membership.renewed` (decision `allow`) or `oidc.membership.renewal_failed`
(decision `deny`); see [Microsoft membership renewal](http-api.md#microsoft-membership-renewal)
for the record fields and reason codes. Renewals that are skipped or
superseded are logged, not audited. Renewal events use the
`agent_access_broker_host::membership_renewal` target:

- `oidc_membership_renewal` reports each attempt with `loginMethodId`,
  `trigger` (`expired` or `ahead`), `outcome` (`renewed`, `failed`,
  `superseded`, `write_failed` or `skipped`), `classification`, `evidence`
  (`replaced` or `kept_newer`), `durationMs`, `redemptionMs`, `httpStatus`,
  Microsoft's `error` reduced to the OAuth identifiers in the outcome table
  plus `invalid_request`, `invalid_scope` and `unsupported_grant_type` (any
  other value is `other`), up to eight numeric `errorCodes`, and
  `nextAttemptAfter`. A skipped attempt carries `reason`: `throttled`,
  `capacity`, `attempt_interval`, `evidence_current`,
  `not_due` (logged at debug level when a request finds the renewal in its
  backoff), `not_renewable`, `provider_changed`, `snapshot_changed`,
  `store_unavailable` or `shutdown`. A completed renewal logs at `info`,
  failures at `warn` and `write_failed` at `error`. Skips and superseded
  attempts log at `debug` except `store_unavailable`, which logs at `warn`.
- `oidc_membership_renewal_throttled` (warn) reports, once each time a 429 starts
  or extends the process-wide pause, the time until which no renewal starts.
- `oidc_membership_renewal_queue_full` (warn) reports, at most once a minute, that
  renewals are at capacity and requests with expired evidence proceed without
  renewal.
- `oidc_membership_renewal_unfinished` (error) names, at shutdown, each renewal
  that did not finish within the drain budget and its phase; one that commits
  afterwards has no audit record.
- `oidc_refresh_token_unusable` (warn) reports a refresh token that was empty
  or larger than 16 KiB, with its length: at sign-in (target
  `agent_access_broker::handlers::oidc`) the method is recorded as not issued,
  and at renewal the stored token is kept.

Logs and audit records never contain refresh, ID or access tokens, response
bodies or Microsoft's `error_description`; Microsoft group IDs appear only in the
debug-level `oidc_claims_observed` event. Graceful shutdown stops new
renewals, cancels those that have not yet submitted their outcome, and waits
within the shutdown budget for submitted outcomes. The writer drains
separately.

#### Revoking stored refresh tokens

The Broker never hands out stored refresh tokens, but its store, its backups and
a compromised host hold encrypted copies. Deleting the Broker's copy (unlinking
the method, disabling the principal, or turning `membership_renewal` off) stops
renewal but does not revoke the token at Microsoft, and Entra offers no
per-token revocation for this client. When stored tokens may be exposed
together with the credential key ring:

1. Rotate the Entra client secret and update `client_secret_ref`, then reload.
   Without the client secret a refresh token cannot be redeemed.
2. In Entra, use **Revoke sessions** for the affected users, or remove their
   consent to the application. Revoking a B2B guest may require action in the
   guest's home tenant.
3. Affected people sign in again to restore renewal.

## Service-specific MCP connections

Keep `mcp.public_url` at `/mcp` and permit `/mcp/<canonical-service-id>` through
the same ingress protections. Aggregate and service HTTP connections share
session/control pools; size them for clients times enabled services and restart
overlap. Local `mcp serve --service <id>` uses ordinary broker APIs and needs no
HTTP MCP session. Import detail exposes committed scoped readiness and separate
preview warnings. Invalid/reserved/duplicate names or size limits can make a
service view unavailable while aggregate use remains valid.
See [setup and troubleshooting](mcp.md#service-specific-connections).

## Teams Workflow destinations

Teams Workflow destinations require managed policy. Configure only their nonsecret
environment origins in `[providers.teams]`, then create exact destinations and
service-mode send grants through the dashboard or admin API/CLI. Do not add dummy
credentials. The resource editor supports explicit reveal/copy/replacement; saving
does not send a test message. Policy exports omit URLs, so database plus key-ring
backups are required to restore destinations. See
[Teams setup](providers-teams.md#operator-setup).

## Delegated OAuth operations

See [oauth.md](oauth.md) for registration, exact redirect, client secret, TLS,
on-demand refresh, reconnect and backup requirements. The test adapter requires
non-production fake-service opt-in. Configuring a different base URL does not
turn it into a Microsoft, Jira or GitLab adapter.

For personal Gmail, follow [the Google client setup and live smoke](providers-gmail.md).
A literal-loopback HTTP origin with explicit opt-in works through a browser-side
SSH tunnel; hosted origins use native HTTPS or trusted TLS ingress. Google reusable refresh material
survives transient failures with persisted cooldown; only a Google HTTP 429 is
reported as `upstream_rate_limited`, while the cooldown after a 5xx or transport
failure reports that failure's class. Invalid grants require owner reconnect. No Google credentials or account consent are provisioned by a build.

## Application operations

[Applications](applications.md) use individual `[applications.<id>]`
registrations or the shared `[unlisted_applications]` limits. These apply at
startup and reload. The Broker also loads the secrets of confidential clients.

### List an installed application

```toml
[applications.example-editor]
display_name = "Example Editor"
client_type = "public"
connect = "read_only"
allowed_execution_contexts = ["default"]
allowed_services = ["example-service"]
access_token_ttl = "8h"
refresh_idle_ttl = "30d"
```

Provide the person with the MCP address and this registration's client ID
(`example-editor`). If the application presents its own client address, add a
`client_id_url` such as `https://editor.example.test/oauth/client.json` and
use that exact address as the client ID. Omit `redirect_uris` to let the
program return to any local HTTP address. Set the list to constrain local
returns or approve an HTTPS return. An HTTPS return address gives its
recipient the authorization code. List it when you trust that recipient to
exchange the code and hold the Broker token.
Enable [MCP sign-in discovery](configuration.md#mcp) and permit the protected
resource metadata at the MCP origin and the authorization server routes at
the issuer origin. Use one origin for both when possible. Preserve the
client's `Authorization` header and MCP query through ingress.

Any program can present a public client ID. Set `connect`,
`allowed_services` and `allowed_execution_contexts` for the access you are
willing to grant after a person's approval. Include the context used by the
client and its agents. A service-specific MCP URL selects the tool view.
Broker tokens can also be presented to the HTTP API, CLI and Git gateway
within the registration limits and the person's service grants. Use
`connect = "read_only"` to permit read actions only. Administrators use
**Enabled** and **Read-only** to narrow one person's access and **Remove**
beside a sign-in to end it.
See [per-person application controls](administrator-guide.md#review-application-access).

An installed application's access holds up to 64 sign-ins, each with up to
16 live Broker tokens. A new exchange at the sign-in limit ends the least
recently used sign-in. A mint at the token limit ends that sign-in's oldest
live token. A sign-in past the active `refresh_idle_ttl` cannot renew. It
remains listed and counts while one of its Broker tokens is live. Retention
can remove it once all those tokens end. See
[limits and retention](applications.md#limits-and-retention).

### Enable unlisted applications

Set `[unlisted_applications].enabled = true` with a `connect` level and
`allowed_execution_contexts` to accept otherwise unclaimed client IDs.
The table sets a common ceiling for these sign-ins. Any program can present
an ID, and unlisted programs return only to a local HTTP address. Each
person has one shared application access, so its **Enabled** and **Read-only**
settings and 64-sign-in limit apply across all their unlisted clients.
Register a client separately for its own limits, an approved HTTPS return,
or `connect = "none"` to block that ID. Use a typed ID as the registration
key, or set `client_id_url` to the exact HTTPS client address. Matching a
registration takes precedence over the shared limits. See
[unlisted applications configuration](configuration.md#unlisted-applications).

Disable the shared application with `enabled = false` or remove the table
and reload. The reload ends its live Broker tokens and keeps the sign-ins
and last-use times. Idle expiry and its purge do not run for the shared
application while it is disabled. Re-enabling checks the retained last-use
times against the then-configured `refresh_idle_ttl`. Changing a shared
limit reconciles credentials against the new terms. Registering a previously
unlisted client ID ends only that client's unlisted Broker tokens with
`client_changed`. The person signs in again if the new registration permits
connecting. The person's **Unlisted applications** row remains in
**Access paths** while its sign-ins are retained. See
[shared per-person controls](administrator-guide.md#unlisted-applications).

Use a registration's `.mcp` table or `[unlisted_applications.mcp]` to set
HTTP MCP presentation defaults for the application's Broker tokens.
Endpoint query choices take precedence, and each unset setting falls back
independently to the usual defaults. See
[application MCP defaults](configuration.md#application-mcp-defaults).

### Configure confidential clients

- Create each client secret as 16 to 1,024 visible ASCII bytes, for example
  `openssl rand -base64 48 | tr -d '\n'`, in a file only the Broker can read,
  and give the same value to the application's operator out of band. It must
  differ from every other application's secret and trusted caller credential.
- Register the application's exact redirect URIs. Give its operator the
  Broker's public origin; the application reads every endpoint from
  `/.well-known/oauth-authorization-server`.
- Set `access_key_types` to the configured types the application's keys may
  carry (at most 16 distinct IDs). The current eligible subset is evaluated
  on every resolution and forwarded Broker request. No types means no key
  issuance. The type's `self_service` setting does not limit application minting;
  its maximum lifetime does. Application IDs cannot start with `aab_`.
- To rotate a secret, replace the file and reload; the old secret stops
  working at once and refresh tokens are unaffected.

### Change or remove a registration

- To stop an application for everyone, set `connect = "none"` or remove its
  table and reload. The reload ends every Broker token and key the application holds.
  The person's access is retained. A still-usable refresh token can mint
  again if the same registration returns and permits connecting.
- Narrowing takes effect at the reload that admits it, and at startup.
  Changing `connect` to `read_only` ends the application's write-capable
  Broker tokens; changing `allowed_execution_contexts` or `allowed_services`
  ends Broker tokens minted with the previous lists. Clients obtain new tokens
  at their next request with their existing refresh tokens. These changes
  preserve keys, and forwarded-key requests use the current limits. Changes
  to access key types preserve keys too. Resolution uses the current eligible
  types and deadlines. Changing `client_type` or `client_id_url` ends the
  affected sign-ins' credentials and records `client_changed`. Those sign-ins
  cannot refresh under the changed registration. The person signs in again.
  Each reload or startup that ended credentials writes one
  `applications.tokens.reconciled` audit record per application and reason.
  Its `revokedTokens` counts both Broker tokens and keys. The step runs once the new configuration
  is active and holds off token requests and further reloads until it has
  finished, even when the reload request itself is abandoned; a rejected
  reload ends nothing. If the step fails, the reload still succeeds, reports
  `applicationTokens.status: "failed"` in its result and in
  `lastReloadAttempt.message`, logs `application_token_reconciliation_failed`
  and writes an `applications.tokens.reconciled` audit record with decision
  `error`. Tokens minted from then on already follow the new registration;
  reload again, or restart, to end the remaining ones. Key evaluation always
  checks current access and registration state, so a failed reconciliation
  cannot keep a key active after its registration is removed or disabled.
- At startup the same step must succeed before the Broker serves. If it
  fails, startup stops with `application token reconciliation failed at
  startup`, after logging `application_token_reconciliation_failed` and
  submitting an audit event. A token minted under an earlier registration
  would otherwise keep authority the configuration no longer grants. Restore
  write access to the managed store (a locked or read-only database is the
  usual cause) and start again; nothing needs to be repaired by hand.
- Shutdown waits, within `--shutdown-timeout-ms`, for token requests,
  revocations and a reload's reconciliation that are still completing, even
  when their caller has disconnected. This lets them submit their outcomes
  before writer shutdown. The same wait covers a completing
  sign-in, an access key being created, and an administrator's change to a
  username, an access key, identity access or application access. One
  that does not finish in time is logged as
  `application_owner_shutdown_unfinalized`: its store change may have
  committed without its audit record.
- Changing `redirect_uris` invalidates pending approvals and unexchanged
  codes for addresses the current rules now reject. Leaving the list out
  allows any local return for a public client. A client type or client
  address change invalidates approvals and codes for the earlier client.
- A reload fences token requests: one admitted under the previous generation
  answers `temporarily_unavailable` and the application retries.
- The token, revocation, introspection and authorization endpoints share
  `limits.auth_requests_per_source_per_minute` per client address, whatever
  other Broker credential a request carries. An
  application that opens many sessions from one address may need a higher
  value. Plan for one key mint and revocation per workload and a status check
  at each turn or held-workload reuse; budget refusals answer
  `temporarily_unavailable`. The separate 256-live-key cap per access answers
  429 `token_limit`; clients must not retry it automatically or evict keys.
- Refresh-token hashes, pending requests and codes are managed-store data and
  are covered by its backups. Restoring an older backup can restore an access
  a person or administrator had removed; review application access after a
  restore.

Audit records use the actions listed in
[application audit](applications.md#audit).

## Imported service operations

Follow [imported service setup](imported-services.md) to enable the TOML gate,
allow exact MCP endpoints, and let base administrators create and review imports.
Definitions and encrypted service-owned tokens live in the managed database and
participate in its backup and credential-key lifecycle. Startup and reload use
accepted local definitions without contacting upstream discovery.

To stop access, disable an import in the portal or add its ID to
`imports.disabled_services` and reload. To stop all imports, set
`imports.enabled = false` and reload. Records and grants remain available for
inspection and maintenance. Retirement is permanent identity reservation, not
deletion. Review a refreshed preview before restoring quarantined actions;
existing grants may already refer to those actions.

## Related references

- Exact config schema: [configuration.md](configuration.md)
- HTTP routes, envelopes, and reason codes: [http-api.md](http-api.md)
- Managed store database and encryption model: [database.md](database.md)
- Managed store design: [design.md](design.md#persistent-storage-model)
- Administrator account/access workflows: [administrator-guide.md](administrator-guide.md)
- User credential/token workflows: [end-user-guide.md](end-user-guide.md)
- Provider behavior and limits: [providers.md](providers.md) and its linked
  provider-specific docs.
