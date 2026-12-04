import { test, expect, type Page } from "@playwright/test";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { promises as fs } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import os from "node:os";
import path from "node:path";
import type { CredentialList } from "../src/types";
import { brokerBinary, portalDist, repoRoot } from "./support/binaries";
import { startBroker } from "./support/broker-process";
import { releaseTestRoot } from "./support/test-root";

const ADMIN_PASSWORD = "fixture-admin-initial-password";
const ADMIN_UPDATED = "fixture-admin-updated-password";
const USER_PASSWORD = "fixture-casey-password";
const USER_TOKEN = "fixture-casey-sonarqube-user-token";
const PROJECT = "payments-api";

let root = "";
let baseUrl = "";
let broker: ChildProcessWithoutNullStreams | undefined;
const logs: string[] = [];
const requests: Array<{ method?: string; url?: string; authorization?: string }> = [];
const sonar = createServer((request, response) => {
  requests.push({ method: request.method, url: request.url, authorization: request.headers.authorization });
  if (request.method !== "GET" || request.url !== `/sonar/api/components/show?component=${PROJECT}`
      || request.headers.authorization !== `Bearer ${USER_TOKEN}`) {
    response.writeHead(403).end();
    return;
  }
  response.writeHead(200, { "Content-Type": "application/json" }).end(
    JSON.stringify({ component: { key: PROJECT, qualifier: "TRK", name: "Payments API" } })
  );
});

test.beforeAll(async () => {
  root = await fs.mkdtemp(path.join(os.tmpdir(), "aab-sonar-"));
  const fixtureFile = (name: string) => path.join(root, name);
  for (const key of ["encryption", "hash", "csrf", "pepper"]) {
    await fs.writeFile(fixtureFile(key), randomBytes(32).toString("base64url"));
  }
  await once(sonar.listen(0, "127.0.0.1"), "listening");
  const upstream = `http://127.0.0.1:${(sonar.address() as AddressInfo).port}/sonar`;
  ({ child: broker, baseUrl } = await startBroker({
    binary: brokerBinary,
    cwd: repoRoot,
    env: { ...process.env, NO_PROXY: "127.0.0.1" },
    timeoutMs: 60_000,
    onOutput: (text) => logs.push(text),
    configure: async (_port, url) => {
      const config = fixtureFile("broker.toml");
      await fs.writeFile(config, `
[deployment]
environment = "development"
[identity]
mode = "required"
authority = "managed"
[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"
[managed_store]
type = "sqlite"
path = ${JSON.stringify(fixtureFile("store.sqlite"))}
auto_migrate = true
[credential_encryption]
active_key = "k1"
[[credential_encryption.keys]]
id = "k1"
provider = "file"
path = ${JSON.stringify(fixtureFile("encryption"))}
[broker_tokens]
hash_key_ref = ${JSON.stringify(`file:${fixtureFile("hash")}`)}
[browser_auth]
enabled = true
public_origin = "${url}"
csrf_key_ref = ${JSON.stringify(`file:${fixtureFile("csrf")}`)}
[browser_auth.local_password]
enabled = true
pepper_ref = ${JSON.stringify(`file:${fixtureFile("pepper")}`)}
[portal]
enabled = true
mount_path = "/ui"
static_dir = ${JSON.stringify(portalDist)}
[management]
enabled = true
[management.initial_admin]
mode = "create_if_empty"
principal_id = "admin"
initial_password = "${ADMIN_PASSWORD}"
[providers.sonarqube]
base_url = "${upstream}"
allowed_upstream_hosts = ["${upstream}/api/**"]
[credentials.connections.sonarqube]
display_name = "SonarQube"
[credentials.per_user.sonarqube]
type = "connection"
connection = "sonarqube"
[policy]
authority = "managed"
default_decision = "deny"
[limits]
upload_spool_dir = ${JSON.stringify(fixtureFile("spool"))}
[audit]
type = "jsonl"
path = ${JSON.stringify(fixtureFile("audit.jsonl"))}
`);
      return config;
    }
  }));
});

test.afterAll(async ({}, testInfo) => {
  if (broker && broker.exitCode === null && broker.signalCode === null) {
    const stopped = once(broker, "exit");
    broker.kill("SIGTERM");
    const timer = setTimeout(() => broker?.kill("SIGKILL"), 5000);
    await stopped;
    clearTimeout(timer);
  }
  if (sonar.listening) {
    const stopped = once(sonar, "close");
    sonar.close();
    await stopped;
  }
  await releaseTestRoot(root, testInfo, logs.join(""));
});

type Session = { csrfHeader: string; csrfToken: string; passwordChangeRequired?: boolean };

async function signIn(page: Page, principalId: string, password: string): Promise<Session> {
  const response = await page.request.post(`${baseUrl}/v1/auth/local/login`, {
    headers: { Origin: baseUrl, "X-Agent-Access-Request-Id": randomUUID() },
    data: { principalId, password, returnTo: "/ui" }
  });
  const envelope = await response.json();
  expect(response.ok(), `Sign-in status for ${principalId}`).toBe(true);
  expect(envelope.ok).toBe(true);
  return envelope.result;
}

async function manage<T>(page: Page, session: Session, apiPath: string, method = "GET", body?: unknown): Promise<T> {
  const response = await page.request.fetch(`${baseUrl}${apiPath}`, {
    method,
    headers: { Origin: baseUrl, "X-Agent-Access-Request-Id": randomUUID(), [session.csrfHeader]: session.csrfToken },
    data: body
  });
  const envelope = await response.json();
  expect(response.ok(), `${method} ${apiPath}: ${envelope.error?.message ?? response.status()}`).toBe(true);
  expect(envelope.ok).toBe(true);
  return envelope.result;
}

test("a user saves a SonarQube token and uses it for a granted project read", async ({ browser, page }) => {
  const admin = await (await browser.newContext()).newPage();
  const initialSession = await signIn(admin, "admin", ADMIN_PASSWORD);
  expect(initialSession.passwordChangeRequired).toBe(true);
  await manage(admin, initialSession, "/v1/auth/local/password/change", "POST", {
    currentPassword: ADMIN_PASSWORD,
    newPassword: ADMIN_UPDATED
  });
  await admin.context().clearCookies();
  const adminSession = await signIn(admin, "admin", ADMIN_UPDATED);
  await manage(admin, adminSession, "/v1/admin/principals", "POST", {
    principalId: "casey", kind: "user", displayName: "Casey"
  });
  await manage(admin, adminSession, "/v1/admin/principals/casey/login-methods/local-password/enable", "POST", {
    password: USER_PASSWORD, mustChangePassword: false, acknowledgeSeparateSignIn: true
  });
  await manage(admin, adminSession, "/v1/admin/policy/resources", "POST", {
    id: "payments", displayName: "Payments API", resourceType: "sonarqube_project",
    selector: { kind: "exact", value: PROJECT }, allowedExecutionContexts: ["default"], enabled: true
  });
  await manage(admin, adminSession, "/v1/admin/policy/grants", "POST", {
    grantId: "payments-reader", subjects: ["user:casey"], service: "sonarqube", actions: ["project.view"],
    executionContexts: ["default"], resources: { resourceIds: ["payments"], resourceGroupIds: [] },
    credentialMode: "per_user", status: "active"
  });
  await manage(admin, adminSession, "/v1/admin/principals/casey/access", "PATCH", {
    agentTokenIssuance: { mode: "read_only", allowedExecutionContexts: ["default"] }
  });
  await admin.context().close();

  const session = await signIn(page, "casey", USER_PASSWORD);
  await page.goto(`${baseUrl}/ui/credentials`);
  const row = page.getByRole("table", { name: "Credentials", exact: true }).getByRole("row")
    .filter({ has: page.getByRole("rowheader", { name: "SonarQube", exact: true }) });
  await expect(row).toContainText("Not saved");
  await row.getByRole("link", { name: "SonarQube", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "SonarQube credential", exact: true });
  await expect(drawer.getByRole("combobox", { name: "Token type", exact: true })).toHaveCount(0);
  const tokenField = drawer.getByLabel("SonarQube bearer token", { exact: true });
  await expect(tokenField).toHaveCSS("-webkit-text-security", "disc");
  await tokenField.fill(USER_TOKEN);
  await drawer.getByRole("button", { name: "Save credential", exact: true }).click();
  await expect(row).toContainText("Not verified");
  await expect(row).toContainText("SonarQube User token");
  await expect(drawer.getByRole("button", { name: "Verify", exact: true })).toHaveCount(0);
  const statusFilter = page.getByRole("group", { name: "Credential status", exact: true });
  await expect(statusFilter.getByRole("button", { name: /^Needs attention/ })).toContainText("0");
  const tabs = page.getByRole("navigation", { name: "My access", exact: true });
  await expect(tabs.getByRole("link", { name: "Credentials", exact: true })).toBeVisible();
  await tabs.getByRole("link", { name: "Access", exact: true }).click();
  const access = page.getByRole("main", { name: "Access", exact: true });
  const accessTable = access.getByRole("table", { name: "Access", exact: true });
  await expect(accessTable).toContainText("SonarQube");
  await expect(access.getByText(/credentials? (is|are) not verified/)).toHaveCount(0);
  await accessTable.getByRole("link", { name: "project.view", exact: true }).click();
  const accessDrawer = page.getByRole("complementary", { name: "project.view on SonarQube", exact: true });
  await expect(accessDrawer.getByText("Not verified", { exact: true })).toHaveClass(/\bwb-tone-neutral\b/);
  expect(requests).toEqual([]);

  const stored = await manage<CredentialList>(page, session, "/v1/credentials");
  expect(stored.connections.find((connection) => connection.connection === "sonarqube")?.credential)
    .toMatchObject({ ownerPrincipal: "casey", profile: "sonarqube-user-token", credentialKind: "bearer_token" });
  expect(JSON.stringify(stored)).not.toContain(USER_TOKEN);
  const { token } = await manage<{ token: string }>(page, session, "/v1/tokens", "POST", {
    name: "sonar-reader", ttl: "8h", readOnly: true, allowedServices: ["sonarqube"], allowedExecutionContexts: ["default"]
  });
  const response = await fetch(`${baseUrl}/v1/invoke/sonarqube/project.view`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}`, "X-Agent-Access-Request-Id": randomUUID() },
    body: JSON.stringify({ inputs: { projectKey: PROJECT } })
  });
  const envelope = await response.json();
  expect(response.ok, JSON.stringify(envelope)).toBe(true);
  expect(envelope.result).toMatchObject({ projectKey: PROJECT, name: "Payments API" });
  expect(requests).toEqual([
    { method: "GET", url: `/sonar/api/components/show?component=${PROJECT}`, authorization: `Bearer ${USER_TOKEN}` }
  ]);
});
