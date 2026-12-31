# Release readiness

Prepare release metadata for review, qualify the final source commit, and publish
that exact qualified commit. This guide also covers distribution and administrator
acceptance. It describes required checks; only the recorded results establish
which checks a candidate passed. Preserve the exact commit, commands, results,
and limitations with each qualification.

Preparation, qualification, provenance verification, and publication reject
nonempty inherited Git location/index/object/configuration overrides, including
`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, and `GIT_CONFIG_*`. Unset these
before release work. Each entrypoint verifies that Git's actual repository root
matches the source checkout it operates on.

## Day-to-day changes

Each PR with user- or operator-visible changes updates `CHANGELOG.md` under
`Unreleased`, usually with one to three short bullets that describe the
resulting behavior and required upgrade action and end with the PR link.
Release preparation stamps these notes as the release notes. See the
[changelog rules](../AGENTS.md#changelog).

## Select the release

- Select a clean, reviewed commit and the intended workspace version. Ship the
  broker, CLI, and portal from the same revision. Catalog v3 requires a coordinated
  broker/CLI upgrade; do not reuse an older CLI or portal asset directory.
- Review the [release notes](../CHANGELOG.md), the current
  [database migration contract](database.md), and the installed configuration.
  Remove obsolete fields before validation. Back up the managed database,
  the shared audit database or each local audit store, and all required keys.
  Record the deployment ID, approved settings and build identities for
  recovery. Review the
  [PostgreSQL command reference](postgresql-commands.md) before changing
  the approved release or importing a stopped SQLite store.
- Plan the [upgrade and rollback](operator-guide.md#upgrade-and-rollback) together.
  An older binary may reject an upgraded database; restore the matched pre-upgrade
  configuration, state, keys, binaries, and portal when rollback requires it.

## Prepare release metadata

Start from a clean checkout on a preparation branch and select `major`,
`minor`, `patch`, or an explicit version. On the 0.x line, use `minor` when
`[Unreleased]` has breaking changes:

```bash
node scripts/prepare-release.mjs patch
```

Use `current` only when the workspace already has the intended version and its
release notes still need preparation; do not run it again for an already
prepared version. The script edits only `Cargo.toml`,
`Cargo.lock`, and `CHANGELOG.md`, stamps the release notes, and opens an empty
`Unreleased` section in the same change. It validates locked Cargo metadata and
restores the three files if preparation fails. Review and commit the change,
then merge it through the normal PR process. Preparation performs no commits,
tags, pushes, or publication. It first applies the
`node scripts/check-changelog.mjs` rules, refuses empty notes, and omits empty
category headings from the release.

## Qualify the candidate

Qualification requires `cargo-audit` (tested version 0.22.2, installed with
`cargo install --locked --version 0.22.2 cargo-audit`). Preflight records its
version and fails if it is unavailable. The required `dependency-advisories`
gate runs `python3 -B scripts/check-advisories.py`, which first rejects missing
or expired exception review dates, then runs `cargo audit --deny warnings`
against `Cargo.lock`, refreshing the
RustSec database and checking for yanked crates. Network access to the advisory
database and crates.io index is required; a failed fetch fails qualification.
Reviewed, dated exceptions are recorded in [`.cargo/audit.toml`](../.cargo/audit.toml).
Each ignored ID has an inline `# review-by: YYYY-MM-DD`; it remains valid through
that UTC date and fails the gate on the following day. Review the rationale
and dates with dependency changes.

Before installing portal dependencies, the required `portal-advisories`
check runs `npm audit` against `apps/portal/package-lock.json`. The command overrides
npm's offline mode and includes development, optional and peer dependencies
even in production environments.
A finding of low severity or higher, or a failed registry request, blocks
qualification. Review affected packages, update the lockfile in a PR and
rerun both audits. GitHub Actions runs both audits on pushes, pull requests
and weekly. Publication requires both checks on the final merged commit.

Use the pinned Rust/Cargo 1.99.1 toolchain in `rust-toolchain.toml`, Node.js 24.18.0,
npm 11.16.0, and Python 3.11 or newer. The workspace crates declare
`rust-version = "1.99"`; the tested Node.js and npm versions do not establish
minimum supported versions. Python's `sqlite3` module
must use SQLite 3.43 or newer with FTS5 `contentless_delete` support. Preflight
checks the version and exercises table creation, insertion, and deletion, so
required audit smoke coverage cannot silently skip on an older or feature-limited
SQLite build.

Install PostgreSQL 16 or later with its server tools, the `libpq` client
library and OpenSSL. Run qualification as a non-root user with a writable
temporary directory and loopback networking. Set `AGENT_ACCESS_TEST_PG_BIN`
to the directory containing `postgres`, `initdb` and `pg_ctl` if auto-discovery
through `PATH` or `pg_config --bindir` would select the wrong installation.
Preflight creates a temporary isolated server, connects as an unprivileged
role over verified TLS with SCRAM, checks the server version and shuts it
down. Qualification records the version number, TLS result and binary
directory and passes that directory to the Rust and portal tests.

Unix qualification also requires the `openssl` executable on `PATH` for the
native listener TLS gate. Preflight runs `openssl version` and records the
version in `qualification.json` before any gate starts; install OpenSSL if
that probe fails. The listener TLS gate is not applicable on Windows.

The Rust test gate requires cargo-nextest 0.9.150 or newer. Install the tested
version with `cargo install --locked --version 0.9.150 cargo-nextest`. Preflight
records its version and fails with installation instructions when it is missing
or too old. The gate runs sixteen tests concurrently without retries or fail-fast
and ignores default subset filters; Cargo doctests run in a separate required
gate. Plain Cargo runs the exact ignored Unix signal parent with
`--workspace --lib` to reuse the suite's build. Only the host library runs a test.

The public API gate also requires the `nightly-2026-07-13` Rust toolchain,
installed with rustup, and `cargo-public-api` 0.52.0 on `PATH`. Set
`AGENT_ACCESS_PUBLIC_API_RUSTUP_HOME` when the nightly is installed in a
different rustup home from the active one. Preflight records both versions in
`qualification.json` and fails if either tool is missing or has another version.
See the [inventory prerequisites](../api/README.md#prerequisites).

Preflight follows Cargo configuration includes and rejects configured target
runners so native Rust tests execute directly. This check does not fully attest
other Cargo configuration or the native build environment; the
[provenance limits](operator-guide.md#build-provenance-and-deployed-status) still
apply.

From the final clean merged commit, run:

```bash
node scripts/verify-release.mjs --output-dir /absolute/external/path
```

The output directory must be new or empty and outside the checkout. The driver
runs the required standalone Rust, crate-boundary, public API, downstream
consumer, portal build/unit/browser, script, documentation, changelog,
sample-config, Unix signal, native release-provenance, listener TLS, and notice
checks. It
writes `qualification.json`, per-gate logs, native Rust notices, and the downstream
consumer evidence in `downstream-consumer/`. The Rust test gate preserves its
JUnit report as `rust-tests.junit.xml` in the output directory and records its
path and SHA-256 digest in `qualification.json`, including when tests fail after
producing the report.
It fails on missing required prerequisites or failed gates; unavailable required
checks cannot become a passing qualification. Optional OAuth/live-provider
exclusions and platform applicability are recorded explicitly.

The driver accepts any clean branch or detached commit for PR validation and
rechecks that the source stays clean at the same full SHA throughout the gates.
A merge that changes the SHA needs a new qualification of the merged commit.
Qualification builds natively and locally. The separate optional remote
provenance verifier does not replace this qualification. The driver creates
local evidence; it does not commit, tag, push, publish, package archives, or run
administrator acceptance against a deployment.

### Required check scope

The commands below explain the qualification gates and help diagnose failures.
The real Git fixture requires Git with `git http-backend` and `ssh-keygen` for
its isolated signed tags; it contacts only its disposable local origin.
The qualification driver supplies the validated toolchain and explicit native
artifact paths. Running individual checks does not create the passing
`qualification.json` required by the publisher.

```bash
cargo fmt --check
python3 -B scripts/check-advisories.py
npm --prefix apps/portal audit --offline=false --package-lock-only --ignore-scripts \
  --include=dev --include=optional --include=peer --audit-level=low
cargo nextest run --locked --workspace --profile ci --test-threads 16 --retries 0 --no-fail-fast --no-tests fail --ignore-default-filter
cargo test --locked --workspace --doc --no-fail-fast -- --test-threads=4
BROKER_BUILD_TARGET="$(rustc -vV | sed -n 's/^host: //p')"
cargo build --locked --target-dir target --target "$BROKER_BUILD_TARGET"
cargo clippy --locked --all-targets --all-features -- -D warnings
npm --prefix apps/portal ci
npm --prefix apps/portal run build
npm --prefix apps/portal run test:unit
node --test scripts/*.test.mjs
node scripts/check-crate-boundaries.mjs
node scripts/public-api.mjs check
python3 scripts/generate-rust-notices.test.py
python3 scripts/release-prerequisites.test.py
python3 scripts/local-broker-process.test.py
python3 demo/seed-audit-showcase.test.py
node scripts/check-doc-links.mjs
node scripts/check-changelog.mjs
```

On Unix, also run the required isolated real-signal parent fixture:

```bash
cargo test --locked --workspace --lib lifecycle::tests::unix_signal_smoke_in_isolated_child_processes -- --ignored --exact
```

It tests SIGTERM/SIGINT shutdown and SIGUSR2 reload without live credentials.
The guarded child entrypoint remains ignored and must only run through the
parent. Do not use a broad `-- --ignored`, which also selects live smokes.
Qualification requires exactly one passing parent test, and the parent checks
that each child actually ran; an empty exact-name match fails the gate. Record
this fixture as not applicable on non-Unix platforms. Portal unit and browser
configurations also reject focused-only tests so they cannot silently narrow
the required suites.

The Unix `listener-tls` gate runs the separate production-executable HTTPS smoke
with Node.js and OpenSSL. It verifies TLS and HTTP/2 on the normal build rather
than relying on Cargo test dependency features. To run it directly against the
native binary built above:

```bash
node scripts/verify-listener-tls.mjs \
  --broker "$PWD/target/$BROKER_BUILD_TARGET/debug/agent-access-broker" \
  --output-dir /absolute/new-or-empty/listener-tls-evidence
```

It creates synthetic certificates and isolated Broker instances, exercises
certificate verification and transactional rotation, and terminates its own
processes. See [native listener TLS tests](testing.md#native-listener-tls).

Run the portal browser suite against the native candidate binaries produced by
the explicit build above. The target directory and host triple keep inherited
Cargo target settings from selecting an older artifact:

```bash
AAB_BROKER_BIN="$PWD/target/$BROKER_BUILD_TARGET/debug/agent-access-broker" \
AAB_CLI_BIN="$PWD/target/$BROKER_BUILD_TARGET/debug/agent-access" \
npm --prefix apps/portal run test:e2e
```

The browser suite requires its Playwright Chromium installation and system
libraries. See [testing](testing.md) for setup and exact test scope. Report an
unavailable dependency or environment-restricted test explicitly; do not claim
untested workflows passed. Live provider tests require separately configured
accounts and approved test resources. Run them only with the individually named
commands in the testing/provider guides; deterministic tests alone do not prove
compatibility with every upstream deployment.

The required downstream consumer gate stages a separately owned provider
repository and a downstream Broker distribution from the clean candidate commit,
builds and tests them and the candidate's CLI with `--locked --offline` against
the shared Cargo download cache, reviews their lockfiles, and runs the
assembled executable against a synthetic CloudBees CI controller through that
CLI. In the same stage it builds and tests the provider SDK and downstream
assembly guides' marked [code blocks](testing.md#guide-code-blocks), so a guide
whose code no longer builds against the candidate fails qualification. Every
locked crate must already be in the shared download cache, and no Cargo
configuration may apply under `$TMPDIR` besides the one the driver writes:

```bash
node scripts/verify-downstream-consumer.mjs --commit "$(git rev-parse HEAD)" \
  --evidence-dir /absolute/external/downstream-consumer
```

It pins upstream to a staged local clone. After publication, run it again with
`--source canonical` to qualify the canonical remote pin. See the
[fixture README](../tests/downstream-consumer/README.md).

Validate all three published configuration templates:

```bash
"target/$BROKER_BUILD_TARGET/debug/agent-access-broker" \
  --config agent-access-broker.sample.toml config validate
"target/$BROKER_BUILD_TARGET/debug/agent-access-broker" \
  --config agent-access-broker.production.sample.toml config validate
"target/$BROKER_BUILD_TARGET/debug/agent-access" --config agent-access.sample.toml config validate
```

Configuration validation checks schema and supported local validation rules.
It does not create a managed store, bootstrap an administrator, test a user's
credential, or prove the production ingress is secure. Rehearse a fresh
bootstrap with `store init`. For a SQLite migration, run `store import-sqlite`
against a separate empty PostgreSQL target and a protected copy of the stopped
source. Never initialize the import target first. Rehearse upgrades and
restores with isolated copies of existing state. Run `store verify` with the
same listener flags as `serve` and check the deployment ID on each host.

Complete qualification against the final clean candidate commit and freshly
built Broker, CLI, and portal from that commit. Preserve the receipt, each command
and exit code, source revision, toolchain, and limitation. Retain failed-run
evidence alongside accepted reruns. Further candidate edits or a different merge
SHA require new qualification. Keep optional OAuth/live-provider results and
platform-specific exclusions distinct from the required standalone gates.

### Public API compatibility

The required `public-api` gate runs `node scripts/public-api.mjs check`. It
regenerates the supported API inventory from the candidate and fails when it
differs from the checked-in `api/` files. The inventory covers the provider SDK
and the Broker host with and without `test-support`, the assembly's
`composition()` and `build_identity()`, the selection entry points of the shipped
natives, OAuth dialects and import adapters, and the workspace and third-party
types their signatures expose. It also records whether trait items are required
or provided and how types are constructed, which signatures alone omit. A
failure prints the differing lines; regenerate
with `node scripts/public-api.mjs update` only for a reviewed, intended change.

No released inventory precedes `0.2.0`, the first baseline, so the gate compares
the candidate with its own checked-in inventory rather than with an earlier
release. Before releasing on an existing compatible line, review
`git diff <previous-release-tag> -- api/`:

- A patch release must have no removed or changed lines: no removals and no
  signature, bound, feature, or public dependency changes.
- Review every addition. A new required trait method is breaking; a new default
  method is compatible only if it preserves the documented semantics.
- An incompatible change advances the 0.x minor version and documents the
  required source and behavior changes in the changelog.

The inventory diff is a compile-surface review. It does not replace descriptor,
lifecycle, or feature-behavior checks. See the
[inventory guide](../api/README.md) for its surfaces, file format, and update
procedure.

## Build and distribute

Production builds require immutable provenance. Follow
[build provenance](operator-guide.md#build-provenance-and-deployed-status) and
verify the broker's authenticated status from a clean checkout at the chosen
commit or exact tag. A development build that reports `unavailable` provenance is
not a verified production artifact. Qualification already runs this native local
check; it can also be run independently:

```bash
node scripts/verify-release-provenance.mjs <full-commit-or-exact-tag>
```

The local verifier checks the exact pinned compiler/Cargo versions and physical
paths, rejects ambient compiler/flag/profile overrides, rejects any resolved
`test-support` feature or `reference` crate in the release dependency graph,
checks that the stamped host, SDK and module packages resolve to tracked path
packages in the checkout, and builds both native executables under
`target/<host-triple>/release` with locked dependencies. It checks CLI startup
and authenticated Broker status and records discovered Cargo configuration
digests. These are bounded provenance checks, not a hermetic-build attestation; configuration includes, profile/linker settings, native tools,
build scripts, and system libraries are not fully attested. See the
[operator guide](operator-guide.md#build-provenance-and-deployed-status) for the
full contract. The optional `--build-service` check leaves remote compiler/Cargo
and service configuration unverified and cannot replace local qualification.

The release delivery must contain:

- The freshly built `agent-access-broker` and matching `agent-access` executables.
- The complete `apps/portal/dist` directory, including its `index.html`, hashed
  assets, and `licenses` directory, served from the configured `portal.static_dir`.
  Preserve `THIRD-PARTY-NOTICES.txt`, `THIRD-PARTY-MANIFEST.json`,
  `LICENSE-Agent-Access-Broker.txt`, `NOTICE-Agent-Access-Broker.txt`,
  `LICENSE-Inter.txt`, `LICENSE-JetBrainsMono.txt`, `LICENSE-IBMPlexSans.txt`,
  `LICENSE-IBMPlexMono.txt`, and `LICENSE-Lucide.txt` under `licenses`.
- The production broker and CLI sample configurations, administrator/operator/user
  guides, changelog, root `LICENSE` and `NOTICE`, and generated Rust executable
  `THIRD-PARTY-NOTICES.txt` and `rust-dependencies.json`.
- The source revision, platform/toolchain, build instructions, checksums, and
  validation results or limitations needed to identify and verify the package.

Using Python 3.11 or newer on the native release build host, generate Rust notices
for that host's target triple after the locked release build, then check both
notice sets in the assembled package. The `--target` value must equal the host
reported by `rustc -vV`; cross-compilation notice generation is unsupported:

```bash
python3 scripts/generate-rust-notices.py --target <rust-target-triple> --output-dir /absolute/path/to/package
python3 scripts/generate-rust-notices.py --target <rust-target-triple> --output-dir /absolute/path/to/package --check
npm --prefix apps/portal run check:notices -- /absolute/path/to/package/portal
```

The Rust inventory follows Cargo metadata from Broker and CLI production roots,
excludes dev dependency edges, and labels normal and build/proc-macro dependency
paths separately. Workspace feature unification can conservatively include unused
crates or features; this is not an exact static-link inventory. It uses locked,
offline native-platform metadata and cached source license files. Run
`cargo fetch --locked --target <rust-target-triple>` first if sources are missing.
Missing licenses, changed supplemental records, and stale output fail the check.
Review pinned supplemental notices when updating dependencies. The inventory does
not cover the Rust standard library/toolchain, system libraries, portal assets,
or separately distributed executables; assess their notices for the package too.

Portal notice validation checks required notice files and the emitted JavaScript
and CSS file inventory and digests. Use package file checksums to verify HTML,
font, and image payloads too. Preserve both generated notice sets in the final
distribution and repeat the checks after extraction. See
[shared UI source and licensing](workbench-vendoring.md) for snapshot provenance.

Keep credentials, private configuration, databases, logs, tokens, and compiler or
dependency caches out of distribution artifacts. Qualification creates evidence
and notices; archive assembly and extraction checks remain separate packaging
work. The publisher creates the source tag and release notes without attaching
a complete runtime package. Native Linux validation does not establish
compatibility with a different Linux distribution or architecture.

## Administrator acceptance

Follow the [operator guide](operator-guide.md) and
[administrator guide](administrator-guide.md) to verify the deployed environment:

1. Confirm the HTTPS origin, restricted listener access, immutable portal assets,
   owner-only state/key directories, and required identity. Check `/v1/healthz`
   on each host. Expect `/v1/readyz` to return 200 only on the serving Broker
   and 503 on each standby. Verify authenticated status and build provenance.
   When using ingress, verify `network.trusted_proxies` names its exact peers,
   ingress strips client-supplied forwarded-address headers and sets verified
   addresses, and audit distinguishes clients through that ingress. Direct
   connections retain their TCP peer address. Confirm a client's failed
   logins do not lock out the same account from a different resolved source.
2. For a new store using `[management.initial_admin]`, change the initial
   password and create a second recovery administrator. Remove the bootstrap
   fields on every host and advance `managed_store.configuration_revision`
   once. Apply the [configuration change](configuration.md#managed-configuration-changes)
   and verify administrator access. After an import, verify the retained
   administrators and their recovery access.
3. Add one integration, a narrowly scoped resource and read grant, a user-owned
   credential or approved service credential, and explicit personal Read-only
   issuance permission for an explicit configured context. Verify a mixed-group
   policy resolves separately by context, and a token spanning Read-only and
   Write-capable contexts requires Read-only. Issue a finite read-only token with
   Follow current grants; verify an authorized read and a denied write even with
   a write grant. Disable new issuance and confirm that the existing token and
   MCP session still work and the token can be paused, resumed or revoked.
   Verify denied issuance contexts, resource/context invocation access, and the
   separate administrative issuance path. After an upgrade, verify the migrated
   context lists before changing the registry.
4. Verify that an auditor can inspect administration and audit but cannot mutate,
   reveal credentials, run credential verification, or discover an import.
   Verify a service policy manager can change only directly assigned services.
5. Pause or revoke the test token and confirm access stops. Allow a bounded
   wait for delivery and confirm the records contain the intended principal,
   context, decision and request IDs without passwords, execution credentials
   or private resource attributes. Check [audit health](operator-guide.md#writer-health-and-recovery)
   separately from readiness. Exercise delivery failures in an isolated fixture
   using the [audit test matrix](testing.md#audit-store-and-viewer-matrix).
6. Restore managed access and audit history separately in isolation.
   For PostgreSQL audit, verify the UUID and roles, read restored events and
   [rehearse retention](postgresql-audit.md#schedule-retention) on the copy.
   Confirm that the approved deployment can start
   and read the restored principals, grants and encrypted credentials with
   the retained keys. Record the recovery owners and retention policy.
7. For a multi-host deployment, follow the [availability guide](availability.md)
   to stop the serving Broker during a controlled test. Confirm traffic
   reaches the newly ready Broker, only one host serves after the original
   returns and the proxy never retries a mutation. In an isolated rehearsal,
   repeat the handoff with a stalled audit writer. Confirm that draining
   operations permits surrender. Inspect both hosts' local files or check
   shared history for late events from the previous writer.

## Publishing

Only when publication is intended, use the passing qualification for the exact
prepared release commit:

```bash
node scripts/release.mjs --qualification /absolute/external/path/qualification.json
```

The publisher verifies the receipt's full SHA, version, and required gates. It
requires a clean `main` matching freshly fetched `origin/main` and that qualified
SHA. It creates an annotated tag at the qualified commit and pushes only the
tag, then creates a GitHub draft using the prepared version notes. It waits up to
about 15 seconds for the draft to appear in GitHub's release list, verifies it,
and publishes it. It does not edit source, commit, push `main`, or reopen the
changelog after tagging.

If publication fails, matching tags and drafts are preserved. Retry with the same
qualification only when the existing tag and draft metadata match the same SHA,
version, and notes. Existing published releases are never overwritten.

After publication, rerun the [downstream consumer check](#required-check-scope)
from the same clean checkout with `--source canonical` and a new evidence
directory to qualify the canonical remote pin:

```bash
node scripts/verify-downstream-consumer.mjs --commit "$(git rev-parse HEAD)" \
  --evidence-dir /absolute/external/downstream-canonical --source canonical
```

See the [release procedure](../AGENTS.md#release-procedure). Preparation,
qualification, and publication do not deploy or restart a service.
