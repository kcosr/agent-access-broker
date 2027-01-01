// A private PostgreSQL cluster per real-server fixture. Configuration rewrites
// retain the deployment identity and explicitly advance the settings revision.
import { execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const tool = fileURLToPath(new URL("./local_postgresql.py", import.meta.url));
const fixtures = new Map();

function postgres(command, directory) {
  return execFileSync("python3", [tool, command, directory], { encoding: "utf8", timeout: 90_000 });
}

export function managedSettings(root) {
  const key = resolve(root);
  if (!fixtures.has(key)) {
    const directory = join(mkdtempSync(join(key, "postgresql-")), "cluster");
    const settings = postgres("create", directory);
    fixtures.set(key, { directory, settings, revision: 0 });
  }
  const fixture = fixtures.get(key);
  fixture.revision += 1;
  return `${fixture.settings}configuration_revision = ${fixture.revision}`;
}

export function initializeManagedStore(binary, config, flags, cwd, env) {
  const key = dirname(resolve(config));
  if (!fixtures.has(key)) throw new Error("Missing PostgreSQL fixture for the managed Broker");
  try {
    execFileSync(binary, ["--config", config, "store", ...flags, "init"], {
      cwd, env, stdio: ["ignore", "ignore", "pipe"], timeout: 60_000
    });
  } catch {
    stopManagedStore(key);
    throw new Error("The Broker could not initialize its private PostgreSQL fixture");
  }
}

export function setLookupFailure(root, enabled) {
  const fixture = fixtures.get(resolve(root));
  if (!fixture) throw new Error("Missing PostgreSQL fixture for the lookup fault");
  postgres(enabled ? "fail-lookup" : "restore-lookup", fixture.directory);
}

export function stopManagedStore(root) {
  const key = resolve(root);
  const fixture = fixtures.get(key);
  if (!fixture) return;
  postgres("stop", fixture.directory);
  fixtures.delete(key);
}

export function stopAllManagedStores() {
  for (const root of fixtures.keys()) stopManagedStore(root);
}

process.once("exit", stopAllManagedStores);
