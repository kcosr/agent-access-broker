import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { REQUIRED_RELEASE_CHECKS, validateQualification } from "./release-qualification.mjs";
import { assertNoGitOverrides } from "./release-environment.mjs";
import { assertQualificationSource, assertUnixSignalTestExecuted, parseQualificationArguments, qualificationOutputDirectory,
  clearNextestJUnit, inspectCargoAuditToolchain, inspectNextestToolchain, inspectOpenSslToolchain, MINIMUM_NEXTEST_VERSION, preserveNextestJUnit,
  qualificationPlan, runQualification } from "./verify-release.mjs";

const root = fileURLToPath(new URL("..", import.meta.url));
const commit = "a".repeat(40);
const version = "0.1.0";
const nativeTarget = "x86_64-unknown-linux-gnu";
const qualified = () => ({ schemaVersion: 1, status: "passed", sourceClean: true, commit, version,
  platform: "linux", target: nativeTarget, startedAt: "2026-10-10T01:00:00.000Z", finishedAt: "2026-10-10T02:00:00.000Z",
  checks: REQUIRED_RELEASE_CHECKS.map((id) => ({ id, status: "passed", exitCode: 0, command: ["checked-command"] })) });
const temporary = (t) => {
  const directory = mkdtempSync(path.join(tmpdir(), "broker-qualification-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
};

test("advisory preflight records cargo-audit and explains missing installations", () => {
  const inspect = (output) => inspectCargoAuditToolchain(root, {
    cargo: "/fixture/cargo",
    run(command, args, options) {
      assert.equal(command, "/fixture/cargo");
      assert.deepEqual(args, ["audit", "--version"]);
      assert.equal(options.cwd, root);
      if (output instanceof Error) throw output;
      return output;
    },
  });
  assert.equal(inspect("cargo-audit 0.22.2\n"), "cargo-audit 0.22.2");
  for (const output of [new Error("ENOENT"), "\n"]) {
    assert.throws(() => inspect(output), /cargo-audit is required.*cargo install/);
  }
});

test("advisory qualification fetches current findings and is mandatory for publication", (t) => {
  const plan = qualificationPlan({ root, outputDir: temporary(t), commit, target: nativeTarget, cargo: "fixture-cargo" });
  assert.deepEqual(plan[0], {
    id: "dependency-advisories", command: ["python3", "-B", "scripts/check-advisories.py", "--cargo", "fixture-cargo"],
  });
  for (const id of ["dependency-advisories", "portal-advisories"]) {
    for (const status of ["failed", "skipped", "not-applicable"]) {
      const report = qualified();
      Object.assign(report.checks.find((entry) => entry.id === id), { status });
      assert.throws(() => validateQualification(report, { commit, version }), new RegExp(id));
    }
    const oldReport = qualified();
    oldReport.checks = oldReport.checks.filter((entry) => entry.id !== id);
    assert.throws(() => validateQualification(oldReport, { commit, version }), /missing required/);
  }
});

test("portal audit includes development tools and runs before installation on every platform", (t) => {
  const args = ["npm", "--prefix", "apps/portal", "audit", "--offline=false", "--package-lock-only", "--ignore-scripts",
    "--include=dev", "--include=optional", "--include=peer", "--audit-level=low"];
  const workflow = readFileSync(path.join(root, ".github/workflows/advisories.yml"), "utf8");
  assert.ok(workflow.replace(/\s+/g, " ").includes(args.join(" ")));
  for (const platform of ["linux", "darwin", "win32"]) {
    const plan = qualificationPlan({ root, outputDir: temporary(t), commit, target: nativeTarget, platform });
    const index = plan.findIndex((check) => check.id === "portal-advisories");
    assert.ok(index >= 0 && index < plan.findIndex((check) => check.id === "portal-dependencies"));
    assert.deepEqual(plan[index].command, platform === "win32" ? ["cmd.exe", "/d", "/s", "/c", args.join(" ")] : args);
  }
});

test("advisory exceptions have enforced, tested review deadlines", () => {
  execFileSync(process.platform === "win32" ? "python" : "python3",
    ["-B", "scripts/check-advisories.test.py"], { cwd: root, stdio: "pipe" });
  const workflow = readFileSync(path.join(root, ".github/workflows/advisories.yml"), "utf8");
  assert.match(workflow, /run: python3 -B scripts\/check-advisories\.py/);
});

test("OpenSSL preflight records its version and explains unavailable Unix installations", () => {
  const env = { PATH: "/fixture/bin" };
  const inspect = (output) => inspectOpenSslToolchain(root, {
    platform: "linux", env,
    run(command, args, options) {
      assert.equal(command, "openssl");
      assert.deepEqual(args, ["version"]);
      assert.equal(options.cwd, root);
      assert.equal(options.env, env);
      assert.equal(options.timeout, 5_000);
      if (output instanceof Error) throw output;
      return output;
    },
  });
  assert.equal(inspect("OpenSSL 3.5.5 27 Jan 2026\n"), "OpenSSL 3.5.5 27 Jan 2026");
  for (const output of [new Error("ENOENT"), new Error("version command failed"),
    new Error("ETIMEDOUT"), "\n"]) {
    assert.throws(() => inspect(output), /OpenSSL is required.*install OpenSSL.*openssl version.*PATH/);
  }
  assert.equal(inspectOpenSslToolchain(root, { platform: "win32", run() {
    assert.fail("Windows qualification must not require the Unix-only TLS prerequisite");
  } }), null);
});

test("qualification checks and records OpenSSL before toolchain inspection or any gate", {
  skip: process.platform === "win32" ? "OpenSSL is a Unix qualification prerequisite" : false,
}, (t) => {
  const directory = temporary(t);
  const checkout = path.join(directory, "checkout");
  const bin = path.join(directory, "bin");
  mkdirSync(checkout);
  mkdirSync(bin);
  const git = (...args) => execFileSync("git", args, { cwd: checkout, stdio: "ignore" });
  git("init");
  writeFileSync(path.join(checkout, "source.txt"), "fixture intentionally has no Rust toolchain configuration\n");
  git("add", "source.txt");
  git("-c", "user.name=Qualification Test", "-c", "user.email=qualification@example.test", "commit", "-m", "fixture");
  const openssl = path.join(bin, "openssl");
  const env = { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH ?? ""}` };
  writeFileSync(openssl, `#!${process.execPath}\nprocess.exit(1);\n`, { mode: 0o700 });
  const missingOutput = path.join(directory, "missing-evidence");
  assert.throws(() => runQualification({ root: checkout, outputDir: missingOutput, env }), /OpenSSL is required.*install OpenSSL/);
  const missing = JSON.parse(readFileSync(path.join(missingOutput, "qualification.json"), "utf8"));
  assert.equal(missing.status, "failed");
  assert.deepEqual(missing.checks, []);
  assert.match(missing.error, /OpenSSL is required.*install OpenSSL/);

  writeFileSync(openssl, `#!${process.execPath}\nconsole.log("OpenSSL fixture-version");\n`, { mode: 0o700 });
  const recordedOutput = path.join(directory, "recorded-evidence");
  assert.throws(() => runQualification({ root: checkout, outputDir: recordedOutput, env }), /rust-toolchain\.toml/);
  const recorded = JSON.parse(readFileSync(path.join(recordedOutput, "qualification.json"), "utf8"));
  assert.equal(recorded.prerequisites.opensslVersion, "OpenSSL fixture-version");
  assert.deepEqual(recorded.checks, []);
});

test("nextest preflight records a supported version and explains missing or old installations", () => {
  const env = { PATH: "/fixture/bin" };
  const inspect = (output) => inspectNextestToolchain(root, {
    cargo: "/fixture/cargo", env,
    run(command, args, options) {
      assert.equal(command, "/fixture/cargo");
      assert.deepEqual(args, ["nextest", "--version"]);
      assert.equal(options.cwd, root);
      assert.equal(options.env, env);
      if (output instanceof Error) throw output;
      return output;
    },
  });
  assert.deepEqual(inspect("cargo-nextest 0.9.150 (example 2026-10-26)\nrelease: 0.9.150\n"), {
    version: "0.9.150", minimumVersion: MINIMUM_NEXTEST_VERSION,
  });
  assert.equal(inspect("cargo-nextest 0.9.151\n").version, "0.9.151");
  for (const output of [new Error("not installed"), "cargo-nextest 0.9.149\n",
    "cargo-nextest 0.9.150-rc.1\n", "cargo-nextest unrecognized\n", "unrelated 0.9.150\n"]) {
    assert.throws(() => inspect(output), /cargo-nextest 0\.9\.150 or newer is required; install the tested version with cargo install --locked --version 0\.9\.150 cargo-nextest/);
  }
});

test("the Unix signal gate requires exactly the named parent across workspace libraries", () => {
  const empty = "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 33 filtered out; finished in 0.00s\n";
  const summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 32 filtered out; finished in 0.01s\n";
  const parent = `running 1 test\ntest lifecycle::tests::unix_signal_smoke_in_isolated_child_processes ... ok\n${summary}`;
  assert.doesNotThrow(() => assertUnixSignalTestExecuted(parent));
  assert.doesNotThrow(() => assertUnixSignalTestExecuted(empty + parent + empty));
  for (const output of [
    "", empty + empty, summary, parent.replace(summary, empty), parent.replace("isolated", "other"),
    parent + parent, parent + summary, parent + "test other ... ok\n",
    parent + empty.replace("0 ignored", "1 ignored"), parent.replace("0 measured", "1 measured"),
    parent.replace("... ok", "... ignored"), parent + empty.replace("ok. 0 passed; 0 failed", "FAILED. 0 passed; 1 failed"),
  ]) assert.throws(() => assertUnixSignalTestExecuted(output), /exactly one passing parent test/);
});

test("nextest evidence excludes a stale report and preserves a fresh failure report outside target", (t) => {
  const directory = temporary(t);
  const checkout = path.join(directory, "checkout");
  const target = path.join(checkout, "target", "nextest", "ci");
  const evidence = path.join(directory, "evidence");
  mkdirSync(target, { recursive: true });
  mkdirSync(evidence);
  const source = path.join(target, "junit.xml");
  writeFileSync(source, "stale report");
  clearNextestJUnit(checkout);
  assert.equal(preserveNextestJUnit(checkout, evidence), null, "a build failure need not have a report");
  assert.throws(() => preserveNextestJUnit(checkout, evidence, { required: true }), /did not produce/);

  const report = '<testsuites tests="1" failures="1"><testsuite name="current-run"/></testsuites>\n';
  writeFileSync(source, report);
  const artifact = preserveNextestJUnit(checkout, evidence);
  assert.equal(artifact.path, "rust-tests.junit.xml");
  assert.equal(artifact.sha256, createHash("sha256").update(report).digest("hex"));
  assert.equal(artifact.sizeBytes, Buffer.byteLength(report));
  rmSync(path.join(checkout, "target"), { recursive: true });
  assert.equal(readFileSync(path.join(evidence, artifact.path), "utf8"), report);
});

test("nextest evidence never overwrites a preserved report", (t) => {
  const directory = temporary(t);
  const target = path.join(directory, "target", "nextest", "ci");
  const evidence = path.join(directory, "evidence");
  mkdirSync(target, { recursive: true });
  mkdirSync(evidence);
  writeFileSync(path.join(target, "junit.xml"), "new report");
  const destination = path.join(evidence, "rust-tests.junit.xml");
  writeFileSync(destination, "previous evidence");
  assert.throws(() => preserveNextestJUnit(directory, evidence), /EEXIST/);
  assert.equal(readFileSync(destination, "utf8"), "previous evidence");
});

test("publication rejects stale, failed, incomplete, duplicate, and skipped qualification evidence", () => {
  assert.equal(validateQualification(qualified(), { commit, version }).commit, commit);
  const corruptions = [
    (report) => { report.commit = "b".repeat(40); },
    (report) => { report.version = "0.2.0"; },
    (report) => { report.status = "failed"; },
    (report) => { report.sourceClean = false; },
    (report) => { report.checks.pop(); },
    (report) => { report.checks[0] = report.checks[1]; },
    (report) => { report.checks[0].exitCode = 1; },
    (report) => { report.checks[0].status = "skipped"; },
    (report) => { report.checks[0].command = []; },
    (report) => { report.finishedAt = "2026-10-09T02:00:00.000Z"; },
  ];
  for (const corrupt of corruptions) {
    const report = qualified();
    corrupt(report);
    assert.throws(() => validateQualification(report, { commit, version }));
  }
  const windows = qualified();
  windows.platform = "win32";
  windows.target = "x86_64-pc-windows-msvc";
  Object.assign(windows.checks.find((check) => check.id === "unix-signals"), { status: "not-applicable", exitCode: null });
  Object.assign(windows.checks.find((check) => check.id === "listener-tls"), { status: "not-applicable", exitCode: null });
  validateQualification(windows, { commit, version });
  windows.platform = "linux";
  assert.throws(() => validateQualification(windows, { commit, version }), /unix-signals/);
});

test("qualification preserves prior evidence and refuses paths inside the checkout, including symlinks", (t) => {
  const directory = temporary(t);
  const checkout = path.join(directory, "checkout");
  mkdirSync(checkout);
  const output = path.join(directory, "evidence");
  assert.equal(qualificationOutputDirectory(checkout, output), output);
  assert.throws(() => qualificationOutputDirectory(checkout, "relative"), /absolute/);
  assert.throws(() => qualificationOutputDirectory(checkout, path.join(checkout, "ignored-output")), /outside/);
  const alias = path.join(directory, "checkout-alias");
  symlinkSync(checkout, alias, process.platform === "win32" ? "junction" : "dir");
  assert.throws(() => qualificationOutputDirectory(checkout, path.join(alias, "new-output")), /outside/);
  mkdirSync(output);
  writeFileSync(path.join(output, "earlier.log"), "keep this evidence");
  assert.throws(() => qualificationOutputDirectory(checkout, output), /preserve earlier evidence/);
  assert.equal(readFileSync(path.join(output, "earlier.log"), "utf8"), "keep this evidence");
  assert.deepEqual(parseQualificationArguments(["--output-dir", output]), { outputDir: output });
  for (const args of [[], ["--output-dir", "relative"], ["--skip-browser", output]]) {
    assert.throws(() => parseQualificationArguments(args), /Usage/);
  }
});

test("qualification uses required native/browser gates and fresh paths without publication commands", (t) => {
  const outputDir = temporary(t);
  const plan = qualificationPlan({ root, outputDir, commit, target: nativeTarget, platform: "linux" });
  assert.equal(plan.length, REQUIRED_RELEASE_CHECKS.length);
  for (const id of ["rust-tests", "rust-doctests", "rust-build", "rust-clippy", "unix-signals"]) {
    const check = plan.find((entry) => entry.id === id);
    assert.ok(check.command.includes("--locked"));
    assert.equal(check.command[check.command.indexOf("--target") + 1], nativeTarget);
    assert.equal(check.command[check.command.indexOf("--target-dir") + 1], "target");
  }
  const rust = plan.find((entry) => entry.id === "rust-tests");
  assert.deepEqual(rust.command.slice(0, 3), ["cargo", "nextest", "run"]);
  for (const [flag, value] of [["--profile", "ci"], ["--test-threads", "16"], ["--retries", "0"], ["--no-tests", "fail"]]) {
    assert.equal(rust.command[rust.command.indexOf(flag) + 1], value);
  }
  assert.ok(rust.command.includes("--no-fail-fast"));
  assert.ok(rust.command.includes("--ignore-default-filter"));
  const doctests = plan.find((entry) => entry.id === "rust-doctests");
  assert.deepEqual(doctests.command.slice(0, 2), ["cargo", "test"]);
  for (const flag of ["--workspace", "--doc", "--no-fail-fast"]) assert.ok(doctests.command.includes(flag));
  const signals = plan.find((entry) => entry.id === "unix-signals");
  assert.deepEqual(signals.command.slice(-7), [
    "--workspace", "--lib", "lifecycle::tests::unix_signal_smoke_in_isolated_child_processes",
    "--", "--ignored", "--exact", "--color=never",
  ]);
  const boundaries = plan.find((entry) => entry.id === "crate-boundaries");
  assert.deepEqual(boundaries.command, [process.execPath, "scripts/check-crate-boundaries.mjs"]);
  assert.equal(boundaries.cargo, true);
  const publicApi = plan.find((entry) => entry.id === "public-api");
  assert.deepEqual(publicApi.command, [process.execPath, "scripts/public-api.mjs", "check"]);
  assert.equal(publicApi.cargo, undefined, "the inventory selects its own pinned nightly, not the release toolchain");
  assert.deepEqual(plan.find((entry) => entry.id === "changelog").command, [process.execPath, "scripts/check-changelog.mjs"]);
  const downstream = plan.findIndex((entry) => entry.id === "downstream-consumer");
  assert.equal(downstream, plan.findIndex((entry) => entry.id === "rust-build") + 1);
  assert.deepEqual(plan[downstream].command, [process.execPath, "scripts/verify-downstream-consumer.mjs", "--commit", commit,
    "--evidence-dir", path.join(outputDir, "downstream-consumer")]);
  assert.equal(plan[downstream].cargo, undefined);
  const browser = plan.find((entry) => entry.id === "portal-browser");
  assert.equal(browser.binaries.brokerBinary, path.join(root, "target", nativeTarget, "debug", "agent-access-broker"));
  assert.ok(plan.find((entry) => entry.id === "browser-prerequisites").command.at(-1).includes("chromium.launch"));
  assert.ok(plan.find((entry) => entry.id === "release-provenance").command.includes(commit));
  const tlsIndex = plan.findIndex((entry) => entry.id === "listener-tls");
  assert.equal(tlsIndex, plan.findIndex((entry) => entry.id === "release-provenance") + 1);
  assert.deepEqual(plan[tlsIndex].command, [process.execPath, "scripts/verify-listener-tls.mjs", "--broker",
    path.join(root, "target", nativeTarget, "release", "agent-access-broker"),
    "--output-dir", path.join(outputDir, "listener-tls")]);
  assert.ok(plan.every((entry) => !entry.command.some((argument) => argument === "gh" || argument === "push" || argument === "tag")));
  const windows = qualificationPlan({ root, outputDir, commit, target: "x86_64-pc-windows-msvc", platform: "win32" });
  assert.equal(windows.filter((entry) => entry.notApplicable).map((entry) => entry.id).join(","), "unix-signals,listener-tls");
  assert.deepEqual(windows.find((entry) => entry.id === "portal-dependencies").command, ["cmd.exe", "/d", "/s", "/c", "npm --prefix apps/portal ci"]);
});

test("qualification detects a changed or dirty source and retains a failed report without running gates", (t) => {
  const directory = temporary(t);
  const checkout = path.join(directory, "checkout");
  mkdirSync(checkout);
  const git = (...args) => execFileSync("git", args, { cwd: checkout, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  git("init");
  writeFileSync(path.join(checkout, "source.txt"), "committed\n");
  git("add", "source.txt");
  git("-c", "user.name=Qualification Test", "-c", "user.email=qualification@example.test", "commit", "-m", "fixture");
  const revision = git("rev-parse", "HEAD");
  assertQualificationSource(checkout, revision);
  for (const name of ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
    "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL", "GIT_OBJECT_DIRECTORY"]) {
    assert.throws(() => assertQualificationSource(checkout, revision, { ...process.env, [name]: "decoy-or-secret" }), /Git repository\/index\/config overrides/);
    try { assertNoGitOverrides({ [name]: "decoy-or-secret" }); }
    catch (error) { assert.ok(!error.message.includes("decoy-or-secret")); }
  }
  assert.throws(() => assertQualificationSource(checkout, commit), /same clean commit/);
  writeFileSync(path.join(checkout, "source.txt"), "uncommitted\n");
  assert.throws(() => assertQualificationSource(checkout, revision), /same clean commit/);
  const outputDir = path.join(directory, "failed-evidence");
  assert.throws(() => runQualification({ root: checkout, outputDir }), /same clean commit/);
  const report = JSON.parse(readFileSync(path.join(outputDir, "qualification.json"), "utf8"));
  assert.equal(report.status, "failed");
  assert.equal(report.commit, revision);
  assert.equal(report.sourceClean, false);
  assert.deepEqual(report.checks, []);
  assert.equal(readFileSync(path.join(checkout, "source.txt"), "utf8"), "uncommitted\n");
  assert.throws(() => validateQualification(report, { commit: revision, version }));
});

test("qualification forwards compiler overrides to nextest after its subcommand", (t) => {
  const compilerArgs = ["--config", 'build.rustc="/compiler with spaces/rustc"',
    "--config", 'build.rustdoc="/compiler with spaces/rustdoc"'];
  const cargo = "/toolchain/cargo";
  const plan = qualificationPlan({ root, outputDir: temporary(t), commit,
    target: nativeTarget, cargo, compilerArgs });
  const nextest = plan.find((entry) => entry.id === "rust-tests");
  assert.deepEqual(nextest.command.slice(0, 3 + compilerArgs.length), [cargo, "nextest", "run", ...compilerArgs]);
  assert.equal(nextest.command[3 + compilerArgs.length], "--locked");
  const doctests = plan.find((entry) => entry.id === "rust-doctests");
  assert.deepEqual(doctests.command.slice(0, 2 + compilerArgs.length), [cargo, ...compilerArgs, "test"]);
});
