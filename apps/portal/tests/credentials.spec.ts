import { test, expect, type Page } from "@playwright/test";
import { createServer, type Server } from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { RESOURCE_TYPES } from "../unit/resource-types.fixture";
import { ownerAccess } from "./support/owner-access";
import type { AccountAccess, AccessReminder, CredentialExpiration } from "../src/types";
import { portalDist } from "./support/binaries";
import type { AdminOAuthConnectionTarget, ConnectionCredential, CredentialConnection, CredentialTarget, OAuthConnectionTarget } from "../src/types";

// Deterministic browser contract for the one Credentials list: one row per
// credential connection naming the entitled services it serves, one row per
// OAuth registration (administrators can disconnect; auditors read) whose status
// flags a remote revocation that needs cleanup, retained stored rows deleted
// by ID, and the token type a connection accepting several asks the saver to
// choose. The real-store flows live in portal.spec.ts and
// my-access-metadata.spec.ts.
let server: Server;
let baseUrl: string;
const envelope = (result: unknown) => ({ ok: true, result });
const stamp = { createdAt: "2026-10-01T00:00:00Z", updatedAt: "2026-10-01T00:00:00Z", createdBy: "viewer", updatedBy: "viewer" };
const rest = { service: "gitlab", displayName: "GitLab REST", credentialVerificationSupported: true, credentialVerificationInputs: [] };
const git = { service: "gitlab_git", displayName: "GitLab Git", credentialVerificationSupported: true, credentialVerificationInputs: ["repository"] };
const mail = { service: "gmail", displayName: "Gmail", credentialVerificationSupported: true, credentialVerificationInputs: [] };
const gateway = { service: "inventory", displayName: "Inventory gateway", credentialVerificationSupported: false, credentialVerificationInputs: [] };
const fields = [{ name: "token", required: true, secret: true, prompt: "GitLab bearer token", inputMethods: ["prompt", "env", "file", "stdin"] }];
const gitlabProfile = {
  profile: "gitlab-access-token", label: null, credentialKind: "bearer_token",
  inputSchema: { connection: "gitlab", profile: "gitlab-access-token", credentialKind: "bearer_token", fields }
};
const target = { connection: "gitlab", displayName: "GitLab", consumers: [rest, git], otherConsumers: 1, tokenProfiles: [gitlabProfile] };
const token = { credentialId: "credential-gitlab", ownerPrincipal: "viewer", ownerKind: "user", connection: "gitlab", profile: "gitlab-access-token", label: null, credentialKind: "bearer_token", metadata: {}, expiration: "unknown", status: "active", verificationStatus: "upstream_verified", lastVerifiedAt: stamp.updatedAt, ...stamp };
const retained = { credentialId: "credential-old-git", ownerPrincipal: "viewer", ownerKind: "user", service: "gitlab_git", name: "default", profile: "git-basic-api-token", label: null, credentialKind: "basic_api_token", metadata: {}, expiration: "unknown", status: "active", ...stamp };
const credentials = {
  connections: [
    { connection: "gitlab", displayName: "GitLab", method: "token", consumers: [rest, git], otherConsumers: 1, tokenProfiles: [gitlabProfile], registration: null, remoteRevocation: null, credential: token },
    { connection: "gmail", displayName: "Gmail", method: "oauth", consumers: [mail], otherConsumers: 0, tokenProfiles: [], registration: "google", remoteRevocation: "not_requested", credential: null }
  ],
  retained: [retained]
};
const oauthConnections = [{
  registration: "google", displayName: "Gmail", connectionDescription: "Read and manage your mailbox", consumers: [mail], otherConsumers: 1,
  permissionProfile: "mail", scopeMode: "explicit", requestedScopes: ["openid"], target: "me", canConnect: true, connectUnavailableReason: null, canDisconnect: true,
  remoteRevocation: "not_requested",
  connection: { connectionId: "connection-google", subjectId: "subject", displayName: "morgan@example.test", status: "ready", reason: null, targets: [] }
}, {
  // GitLab revokes the tokens of the connections the broker ends; this
  // owner's last one lost the outcome of a token renewal.
  registration: "gitlab", displayName: "GitLab account", connectionDescription: "Lets agents act as your GitLab account.", consumers: [rest, git], otherConsumers: 0,
  permissionProfile: "default", scopeMode: "explicit", requestedScopes: ["api", "write_repository"], target: "https://gitlab.example.test", canConnect: true, connectUnavailableReason: null, canDisconnect: false,
  remoteRevocation: "unconfirmed",
  connection: { connectionId: null, subjectId: null, displayName: null, status: "disconnected", reason: null, targets: [] }
}];

test.beforeAll(async () => {
  server = createServer(async (request, response) => {
    const pathname = new URL(request.url!, "http://localhost").pathname;
    const asset = pathname.startsWith("/ui/assets/") ? pathname.slice(4) : "index.html";
    try {
      const content = await readFile(path.join(portalDist, asset));
      response.setHeader("content-type", asset.endsWith(".js") ? "text/javascript" : asset.endsWith(".css") ? "text/css" : "text/html");
      response.end(content);
    } catch { response.writeHead(404).end(); }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

test.afterAll(async () => {
  await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
});

/**
 * What the mocked Broker lists: the signed-in user's credentials and targets,
 * and the service account `bot`'s. Save and verify callbacks update a
 * fixture's credential state.
 */
type Lists = {
  credentials: unknown;
  targets: unknown[];
  botCredentials: unknown;
  botTargets: unknown[];
  ownOAuth?: OAuthConnectionTarget[];
  adminOAuth?: AdminOAuthConnectionTarget[];
  adminCredentials?: unknown;
  oauthUnavailable?: boolean;
  disconnectFailure?: boolean;
  principalDisabled?: boolean;
  onPut?: (pathname: string, body: { profile: string; secret: Record<string, string>; metadata: CredentialExpiration }) => void;
  access?: () => AccountAccess;
  onVerify?: () => ConnectionCredential;
};

/**
 * A user with self-service, or an administrator or auditor managing the
 * service account `bot` or the user `morgan`; records every broker read path
 * and every write as `METHOD path` with its body.
 */
async function fixture(page: Page, role: "user" | "admin" | "auditor" = "user", start = "/ui/credentials", lists: Lists = { credentials, targets: [target], botCredentials, botTargets: [] }) {
  const session = { authenticated: true, principal: "viewer", role, selfServiceEnabled: true, policyManagementServices: [], auditQueryable: false, csrfHeader: "x-csrf-token", csrfToken: "test-csrf", signInMethods: { localPassword: "active", microsoft: "absent" }, loginOptions: { localPassword: { enabled: true } }, tokenIssuancePolicy: { selfAgentInvoke: { access: { source: "user", contexts: [{ executionContext: "default", mode: "write_capable", groupIds: [] }] }, defaultTtl: "1h", maxTtl: "8h", options: ["1h"] } } };
  const managedOAuth = structuredClone(lists.adminOAuth ?? morganOAuth);
  const writes: Array<{ request: string; body: unknown }> = [];
  const reads: string[] = [];
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    if (request.method() !== "GET") writes.push({ request: `${request.method()} ${pathname}`, body: request.postDataJSON() });
    else reads.push(pathname);
    if (request.method() === "PUT") lists.onPut?.(pathname, request.postDataJSON());
    let result: unknown = [];
    if (pathname === "/v1/auth/session") result = session;
    else if (pathname === "/v1/resource-types") result = { resourceTypes: RESOURCE_TYPES };
    else if (pathname === "/v1/me") {
      const include = new URL(request.url()).searchParams.get("include");
      return route.fulfill({ json: { serviceLimits: [], access: include === "access" ? lists.access?.() ?? ownerAccess(session.principal) : undefined } });
    }
    else if (pathname === "/v1/tokens/options") result = { policyGeneration: 1, agentTokenIssuancePolicy: { source: "user", contexts: [{ executionContext: "default", mode: "write_capable", groupIds: [] }] }, executionContexts: ["default"], services: [], resources: [], resourceGroups: [] };
    else if (pathname === "/v1/credentials/targets") result = lists.targets;
    else if (pathname === "/v1/credentials") result = lists.credentials;
    else if (pathname === "/v1/oauth/connections") result = lists.ownOAuth ?? oauthConnections;
    else if (lists.onVerify && request.method() === "POST" && pathname.endsWith("/verify")) result = lists.onVerify();
    else if (pathname === "/v1/credentials/connections/gitlab/verify") result = { ...token, probeService: "gitlab_git" };
    else if (pathname === `/v1/credentials/retained/${retained.credentialId}`) result = retained;
    else if (pathname === "/v1/oauth/connections/google") result = { disconnected: true, remoteRevocation: "revoked" };
    else if (pathname === "/v1/admin/config/status") result = { identityAuthority: "managed", policyAuthority: "managed", generation: 1, loadedAt: stamp.createdAt, configHash: "fixture" };
    else if (pathname === "/v1/admin/principals/bot") result = bot;
    else if (pathname === "/v1/admin/principals/bot/credentials") result = lists.botCredentials;
    else if (pathname === "/v1/admin/principals/bot/credentials/targets") result = lists.botTargets;
    else if (pathname === "/v1/admin/principals/bot/credentials/connections/jira") result = botToken;
    else if (pathname === "/v1/admin/principals/morgan") result = lists.principalDisabled ? { ...morgan, status: "disabled", selfServiceEnabled: false } : morgan;
    else if (pathname === "/v1/admin/principals/morgan/credentials") result = lists.adminCredentials ?? morganCredentials;
    else if (pathname === "/v1/admin/principals/morgan/oauth/connections") {
      if (lists.oauthUnavailable) {
        await route.fulfill({ status: 503, json: { ok: false, reasonCode: "oauth_storage_unavailable", error: { message: "OAuth status is unavailable" } } });
        return;
      }
      result = managedOAuth;
    } else if (pathname.startsWith("/v1/admin/principals/morgan/oauth/connections/") && request.method() === "DELETE") {
      if (lists.disconnectFailure) {
        await route.fulfill({ status: 503, json: { ok: false, reasonCode: "oauth_storage_unavailable", error: { message: "OAuth disconnect is unavailable" } } });
        return;
      }
      const registration = decodeURIComponent(pathname.split("/").at(-1)!);
      const connection = managedOAuth.find((entry) => entry.registration === registration)!;
      connection.connection = null;
      connection.canDisconnect = false;
      connection.remoteRevocation = "revoked";
      result = { disconnected: true, remoteRevocation: "revoked" };
    }
    await route.fulfill({ json: envelope(result) });
  });
  await page.goto(`${baseUrl}${start}`);
  return { writes, reads, errors };
}

// A service account that lost every grant on the jira connection still owns its active token.
const bot = { principalId: "bot", kind: "service_account", role: "user", selfServiceEnabled: false, displayName: "Build bot", groups: [], status: "active", ...stamp, signInMethods: { localPassword: "absent", microsoft: "absent" }, agentTokenIssuance: { mode: "inherit", allowedExecutionContexts: [] }, agentTokenIssuancePolicy: { source: "default", contexts: [] }, groupMemberships: [], policyReferenceSections: [], activePolicyGroupSubjects: [] };
const botToken = { credentialId: "credential-bot-jira", ownerPrincipal: "bot", ownerKind: "user", connection: "jira", profile: "atlassian-api-token", label: null, credentialKind: "basic_api_token", metadata: {}, expiration: "unknown", status: "active", verificationStatus: "not_verified", ...stamp };
const botCredentials = {
  connections: [{ connection: "jira", displayName: "Jira", method: "token", consumers: [], otherConsumers: 1, tokenProfiles: [{ profile: "atlassian-api-token", label: null, credentialKind: "basic_api_token", inputSchema: { connection: "jira", profile: "atlassian-api-token", credentialKind: "basic_api_token", fields: [] } }], registration: null, credential: botToken }],
  retained: []
};

// A user whose connections use OAuth: GitLab's last ended connection lost a
// renewal's outcome; Morgan lost every grant on GitLab Ops, whose revocation
// failed, so it stays listed for the provider-side cleanup.
const morgan = { ...bot, principalId: "morgan", kind: "user", selfServiceEnabled: true, displayName: "Morgan" };
const oauthRow = (connection: string, displayName: string, registration: string, consumers: (typeof rest)[], otherConsumers: number, remoteRevocation: string) =>
  ({ connection, displayName, method: "oauth", consumers, otherConsumers, tokenProfiles: [], registration, remoteRevocation, credential: null });
const morganCredentials = {
  connections: [
    oauthRow("gitlab", "GitLab", "gitlab", [rest, git], 0, "unconfirmed"),
    oauthRow("gmail", "Gmail", "google", [mail], 0, "not_requested"),
    oauthRow("gitlab_ops", "GitLab Ops", "gitlab-ops", [], 1, "failed")
  ],
  retained: []
};

// The dedicated admin endpoint includes current metadata, independently of
// the generic credential list, and omits personal connect controls.
const morganOAuth: AdminOAuthConnectionTarget[] = [
  {
    registration: "gitlab", displayName: "GitLab", connectionDescription: "GitLab account access", consumers: [rest, git], otherConsumers: 0,
    permissionProfile: "default", scopeMode: "explicit", requestedScopes: ["api", "write_repository"], target: "https://gitlab.example.test", canDisconnect: true, remoteRevocation: "unconfirmed",
    connection: { connectionId: "morgan-gitlab", subjectId: "morgan-upstream", displayName: "Morgan upstream", status: "ready", reason: null, targets: [] }
  },
  {
    registration: "google", displayName: "Gmail", connectionDescription: "Mailbox access", consumers: [mail], otherConsumers: 0,
    permissionProfile: "mail", scopeMode: "explicit", requestedScopes: ["openid"], target: "me", canDisconnect: true, remoteRevocation: "not_requested",
    connection: { connectionId: "morgan-google", subjectId: "morgan-mail", displayName: "morgan@example.test", status: "ready", reason: null, targets: [] }
  },
  {
    registration: "gitlab-ops", displayName: "GitLab Ops", connectionDescription: null, consumers: [], otherConsumers: 1,
    permissionProfile: null, scopeMode: null, requestedScopes: [], target: null, canDisconnect: false, remoteRevocation: "failed", connection: null
  }
];

const list = (page: Page) => page.getByRole("table", { name: "Credentials", exact: true });
const row = (page: Page, name: string) => list(page).getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
/** A row's Status cell, its first data cell (the connection name is the row header). */
const statusCell = (page: Page, name: string) => row(page, name).getByRole("cell").first();

function cloudbeesCredentialFixture(controllers: string[], ownerPrincipal = "viewer") {
  const target: CredentialTarget = {
    connection: "builds",
    displayName: "CloudBees CI",
    consumers: [{
      service: "cloudbees_ci",
      displayName: "CloudBees CI",
      credentialVerificationSupported: true,
      credentialVerificationInputs: ["controller", "job"],
      credentialVerificationControllers: controllers
    }],
    otherConsumers: 0,
    tokenProfiles: [{
      profile: "cloudbees-ci-api-token",
      label: null,
      credentialKind: "basic_api_token",
      inputSchema: {
        connection: "builds",
        profile: "cloudbees-ci-api-token",
        credentialKind: "basic_api_token",
        fields: [
          { name: "username", required: true, secret: false, prompt: "CloudBees username", inputMethods: ["prompt"] },
          { name: "token", required: true, secret: true, prompt: "CloudBees API token", inputMethods: ["prompt"] }
        ]
      }
    }]
  };
  const credential: ConnectionCredential = {
    ...stamp,
    credentialId: "credential-cloudbees",
    connection: target.connection,
    ownerPrincipal,
    ownerKind: "user",
    profile: "cloudbees-ci-api-token",
    label: null,
    credentialKind: "basic_api_token",
    metadata: {},
    expiration: "unknown",
    status: "active",
    verificationStatus: "not_verified"
  };
  const connection: CredentialConnection = { ...target, method: "token", registration: null, remoteRevocation: null, credential };
  const credentials = { connections: [connection], retained: [] };
  function onVerify() {
    connection.credential = {
      ...credential,
      verificationStatus: "upstream_verified",
      lastVerificationAttemptAt: stamp.updatedAt,
      lastVerifiedAt: stamp.updatedAt,
      probeService: "cloudbees_ci"
    };
    return connection.credential;
  }
  return { target, credential, connection, credentials, onVerify };
}

test("one row per connection names the services it serves and verifies through a Git service", async ({ page }, testInfo) => {
  const { writes, errors } = await fixture(page);
  await expect(page.getByRole("main", { name: "Credentials" })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("credentials-list.png"), fullPage: true });
  const gitlab = row(page, "GitLab");
  await expect(gitlab).toContainText("GitLab REST, GitLab Git and 1 other service");
  await expect(gitlab).toContainText("Upstream verified");
  await expect(gitlab).toContainText("gitlab-access-token");
  await gitlab.getByRole("link", { name: "GitLab", exact: true }).click();
  await expect(page).toHaveURL(/\/ui\/credentials\?credential=gitlab$/);
  const drawer = page.getByRole("complementary", { name: "GitLab credential", exact: true });
  await expect(drawer.getByText("Also used by 1 other service you are not granted.")).toBeVisible();
  // GitLab REST has an identity probe, so plain Verify lets the broker choose; Git needs a repository.
  await expect(drawer.getByRole("button", { name: "Verify", exact: true })).toHaveCount(2);
  await drawer.getByRole("textbox", { name: "Repository" }).fill("team/project");
  await drawer.getByRole("region", { name: "Verify through Git" }).getByRole("button", { name: "Verify", exact: true }).click();
  await expect.poll(() => writes.find((write) => write.request === "POST /v1/credentials/connections/gitlab/verify")?.body).toEqual({ service: "gitlab_git", repository: "team/project" });
  await expect(drawer.getByLabel("GitLab bearer token", { exact: true })).toBeVisible();
  await page.screenshot({ path: testInfo.outputPath("credentials-connection-drawer.png"), fullPage: true });
  // One accepted token type: nothing to choose, and the replacement names that type.
  await expect(drawer.getByLabel("Token type")).toHaveCount(0);
  await drawer.getByLabel("GitLab bearer token", { exact: true }).fill("synthetic-gitlab-token");
  await drawer.getByRole("button", { name: "Replace credential", exact: true }).click();
  await expect.poll(() => writes.find((write) => write.request === "PUT /v1/credentials/connections/gitlab")?.body).toEqual({ profile: "gitlab-access-token", secret: { token: "synthetic-gitlab-token" }, metadata: {} });
  expect(errors).toEqual([]);
});

test("CloudBees saves offline and verifies an exact job on a selected controller", async ({ page }) => {
  const cloudbees = cloudbeesCredentialFixture(["release-ci", "team-ci"]);
  cloudbees.connection.credential = null;
  const { writes, errors } = await fixture(page, "user", "/ui/credentials", {
    credentials: cloudbees.credentials,
    targets: [cloudbees.target],
    botCredentials,
    botTargets: [],
    ownOAuth: [],
    onPut: () => { cloudbees.connection.credential = cloudbees.credential; },
    onVerify: cloudbees.onVerify
  });
  const ci = row(page, "CloudBees CI");
  await ci.getByRole("link", { name: "CloudBees CI", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "CloudBees CI credential", exact: true });
  const check = drawer.getByRole("region", { name: "Verify job access", exact: true });
  await expect(check).toHaveCount(0);
  await drawer.getByLabel("CloudBees username", { exact: true }).fill("viewer");
  await drawer.getByLabel("CloudBees API token", { exact: true }).fill("synthetic-cloudbees-token");
  await drawer.getByRole("button", { name: "Save credential", exact: true }).click();
  await expect(ci).toContainText("Not verified");
  expect(writes).toEqual([{
    request: "PUT /v1/credentials/connections/builds",
    body: { profile: "cloudbees-ci-api-token", secret: { username: "viewer", token: "synthetic-cloudbees-token" }, metadata: {} }
  }]);
  const attention = page.getByRole("group", { name: "Credential status", exact: true }).getByRole("button", { name: /^Needs attention/ });
  await expect(attention).toContainText("1");
  await expect(drawer.getByRole("button", { name: "Verify", exact: true })).toHaveCount(0);
  const controller = check.getByRole("combobox", { name: "Controller", exact: true });
  await expect(controller).toHaveValue("");
  await expect(controller.locator("option")).toHaveText(["Select a controller", "release-ci", "team-ci"]);
  const verify = check.getByRole("button", { name: "Verify job access", exact: true });
  const job = "payments/feature%2FBranch";
  await check.getByRole("textbox", { name: "Job path", exact: true }).fill(`  ${job}  `);
  await expect(verify).toBeDisabled();
  await controller.selectOption("team-ci");
  await verify.click();
  await expect.poll(() => writes.at(-1)).toEqual({
    request: "POST /v1/credentials/connections/builds/verify",
    body: { service: "cloudbees_ci", controller: "team-ci", job }
  });
  await expect(page.getByText("Job access verified", { exact: true })).toBeVisible();
  await expect(ci).toContainText("Upstream verified");
  await expect(attention).toContainText("0");
  expect(errors).toEqual([]);
});

test("CloudBees does not offer verification when the owner has no eligible controller", async ({ page }) => {
  const cloudbees = cloudbeesCredentialFixture([]);
  const { writes } = await fixture(page, "user", "/ui/credentials", {
    credentials: cloudbees.credentials, targets: [cloudbees.target], botCredentials, botTargets: [], ownOAuth: []
  });
  await row(page, "CloudBees CI").getByRole("link", { name: "CloudBees CI", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "CloudBees CI credential", exact: true });
  await expect(drawer.getByRole("button", { name: /^Verify/ })).toHaveCount(0);
  await expect(drawer.getByText("Not verified", { exact: true })).toHaveClass(/\bwb-tone-neutral\b/);
  await expect(drawer.getByRole("button", { name: "Replace credential", exact: true })).toBeVisible();
  expect(writes).toEqual([]);
});

for (const role of ["admin", "auditor"] as const) {
  test(`CloudBees job verification respects ${role} access to the owner's credential`, async ({ page }) => {
    const cloudbees = cloudbeesCredentialFixture(["team-ci"], "morgan");
    const { writes, errors } = await fixture(page, role, "/ui/admin/principals/morgan/credentials", {
      credentials, targets: [target], botCredentials, botTargets: [],
      adminCredentials: cloudbees.credentials, adminOAuth: [], onVerify: cloudbees.onVerify
    });
    const ci = row(page, "CloudBees CI");
    await ci.getByRole("link", { name: "CloudBees CI", exact: true }).click();
    const drawer = page.getByRole("complementary", { name: "CloudBees CI credential", exact: true });
    const check = drawer.getByRole("region", { name: "Verify job access", exact: true });
    if (role === "auditor") {
      await expect(check).toHaveCount(0);
      expect(writes).toEqual([]);
    } else {
      await expect(check.getByRole("combobox", { name: "Controller", exact: true })).toHaveValue("team-ci");
      const verify = check.getByRole("button", { name: "Verify job access", exact: true });
      await expect(verify).toBeDisabled();
      await check.getByRole("textbox", { name: "Job path", exact: true }).fill("payments/build-api");
      await verify.click();
      await expect.poll(() => writes.at(-1)).toEqual({
        request: "POST /v1/admin/principals/morgan/credentials/connections/builds/verify",
        body: { service: "cloudbees_ci", controller: "team-ci", job: "payments/build-api" }
      });
      await expect(ci).toContainText("Upstream verified");
    }
    expect(errors).toEqual([]);
  });
}

test("gateway credentials remain editable without an active Verify probe", async ({ page }) => {
  const gatewayTarget = { ...target, consumers: [gateway] };
  const gatewayCredentials = { connections: [{ ...credentials.connections[0], consumers: [gateway] }], retained: [] };
  const { errors, writes } = await fixture(page, "user", "/ui/credentials", {
    credentials: gatewayCredentials, targets: [gatewayTarget], botCredentials, botTargets: []
  });
  await row(page, "GitLab").getByRole("link", { name: "GitLab", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "GitLab credential", exact: true });
  await expect(drawer).toContainText("Inventory gateway");
  await expect(drawer.getByRole("button", { name: "Verify", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("region", { name: "Verify through Git", exact: true })).toHaveCount(0);
  await expect(drawer.getByLabel("GitLab bearer token", { exact: true })).toBeEditable();
  await expect(drawer.getByRole("button", { name: "Replace credential", exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  expect(errors).toEqual([]);
});

test("a mixed gateway and Git connection keeps only its eligible verification", async ({ page }) => {
  const mixedTarget = { ...target, consumers: [gateway, git] };
  const mixedCredentials = { connections: [{ ...credentials.connections[0], consumers: [gateway, git] }], retained: [] };
  const { errors, writes } = await fixture(page, "user", "/ui/credentials", {
    credentials: mixedCredentials, targets: [mixedTarget], botCredentials, botTargets: []
  });
  await row(page, "GitLab").getByRole("link", { name: "GitLab", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "GitLab credential", exact: true });
  await expect(drawer.getByRole("button", { name: "Verify", exact: true })).toHaveCount(1);
  const verifier = drawer.getByRole("region", { name: "Verify through Git", exact: true });
  await verifier.getByRole("textbox", { name: "Repository", exact: true }).fill("team/project");
  await verifier.getByRole("button", { name: "Verify", exact: true }).click();
  await expect.poll(() => writes.find((write) => write.request.endsWith("/verify"))?.body).toEqual({ service: "gitlab_git", repository: "team/project" });
  expect(errors).toEqual([]);
});

test("OAuth connections are one row per registration and disconnect names every affected service", async ({ page }) => {
  const { writes } = await fixture(page);
  const gmail = row(page, "Gmail");
  await expect(gmail).toHaveCount(1);
  await expect(gmail).toContainText("Connected");
  await expect(gmail).toContainText("morgan@example.test");
  // What connecting allows is in the drawer; the list has no Permissions column.
  // Columns hidden by width still count.
  await expect(list(page).getByRole("columnheader", { includeHidden: true })).toHaveText(["Status", "Connection", "Used by", "Method", "Verified", "Expiration", "Row actions"]);
  await expect(gmail).not.toContainText("Read and manage your mailbox");
  await gmail.getByRole("link", { name: "Gmail", exact: true }).click();
  await expect(page.getByRole("complementary", { name: "Gmail credential", exact: true })).toContainText("Read and manage your mailbox");
  await gmail.getByRole("button", { name: "Disconnect", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect account?", exact: true });
  await expect(confirm).toContainText("Gmail and 1 other service stop using this account.");
  await expect(confirm).toContainText("Where the provider supports it, the broker also revokes the account's tokens there.");
  await confirm.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect.poll(() => writes.map((write) => write.request)).toContain("DELETE /v1/oauth/connections/google");
  await expect(page.getByText("Account disconnected. Access through the broker has ended, and the provider revoked every token the broker held for the account.")).toBeVisible();
});

test("an OAuth connection's unconfirmed remote revocation shows in its status, with the provider-side action in its tooltip and drawer", async ({ page }) => {
  const { errors } = await fixture(page);
  const gitlab = row(page, "GitLab account");
  await expect(gitlab).toHaveCount(1);
  // The connection's own status stays beside the revocation problem.
  const status = statusCell(page, "GitLab account");
  await expect(status).toContainText("Not connected");
  const badge = status.getByText("Revocation unconfirmed", { exact: true });
  await expect(badge).toBeVisible();
  // The state concerns the connection the broker ended, not current access.
  await expect(badge).toHaveAttribute("title", /outcome was lost for an ended connection.*Preferences › Applications › Authorized applications/);
  await expect(gitlab).not.toContainText("outcome was lost");
  await expect(row(page, "Gmail")).not.toContainText("Revocation");
  await expect(page.getByRole("group", { name: "Credential status" }).getByRole("button", { name: /^Needs attention/ })).toContainText("1");
  await gitlab.getByRole("link", { name: "GitLab account", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "GitLab account credential", exact: true });
  await expect(drawer).toContainText("Revocation unconfirmed. A token renewal's outcome was lost for an ended connection");
  await expect(drawer).toContainText("Preferences › Applications › Authorized applications");
  expect(errors).toEqual([]);
});

test("a retained stored credential is deleted by its ID", async ({ page }) => {
  const { writes } = await fixture(page);
  const stored = row(page, "gitlab_git/default");
  await expect(stored).toContainText("Not used");
  await page.getByRole("group", { name: "Credential status" }).getByRole("button", { name: /^Not used/ }).click();
  await expect(list(page).getByRole("row").filter({ has: page.getByRole("link") })).toHaveCount(1);
  await stored.getByRole("link", { name: "gitlab_git/default", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "gitlab_git/default credential", exact: true });
  await expect(drawer).toContainText("git-basic-api-token");
  await drawer.getByRole("button", { name: "Delete", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Delete stored credential?", exact: true });
  await confirm.getByRole("button", { name: "Delete credential", exact: true }).click();
  await expect.poll(() => writes.map((write) => write.request)).toContain(`DELETE /v1/credentials/retained/${retained.credentialId}`);
});

test("an administrator sees a principal's active token after it lost every grant and can delete it", async ({ page }) => {
  const { writes, errors } = await fixture(page, "admin", "/ui/admin/principals/bot/credentials");
  const jira = row(page, "Jira");
  await expect(jira).toContainText("Not verified");
  await expect(jira).toContainText("No current grants");
  await expect(jira).toContainText("atlassian-api-token");
  await jira.getByRole("link", { name: "Jira", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "Jira credential", exact: true });
  await expect(drawer.getByText("No service this account is granted uses this connection now.")).toBeVisible();
  await expect(drawer.getByText("Also used by 1 other service this account is not granted.")).toBeVisible();
  // Verification needs a grant on a consuming service; no token form without a target.
  await expect(drawer.getByRole("button", { name: "Verify", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: /credential$/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Delete", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Delete credential?", exact: true }).getByRole("button", { name: "Delete credential", exact: true }).click();
  await expect.poll(() => writes.map((write) => write.request)).toContain("DELETE /v1/admin/principals/bot/credentials/connections/jira");
  expect(errors).toEqual([]);
});

for (const role of ["admin", "auditor"] as const) {
  test(`an ${role} sees the user's current OAuth account and revocation, with role-appropriate actions`, async ({ page }, testInfo) => {
    const { writes, reads, errors } = await fixture(page, role, "/ui/admin/principals/morgan/credentials");
    const gitlab = row(page, "GitLab");
    await expect(gitlab).toContainText("Connected");
    await expect(gitlab).toContainText("GitLab REST and GitLab Git");
    await expect(gitlab).toContainText("OAuth · Morgan upstream");
    const badge = statusCell(page, "GitLab").getByText("Revocation unconfirmed", { exact: true });
    await expect(badge).toBeVisible();
    await expect(badge).toHaveAttribute("title", /outcome was lost for an ended connection.*The user morgan must revoke.*Preferences › Applications › Authorized applications/);
    await expect(gitlab).not.toContainText("outcome was lost");
    await expect(row(page, "Gmail")).not.toContainText("Revocation");
    const cleanup = row(page, "GitLab Ops");
    await expect(cleanup).toContainText("No current grants");
    await expect(cleanup).toContainText("Not connected");
    await expect(statusCell(page, "GitLab Ops").getByText("Revocation failed", { exact: true })).toBeVisible();
    await expect(list(page).getByRole("button", { name: /^(Connect account|Reconnect|Return to authorization tab|Delete)$/ })).toHaveCount(0);
    await expect(list(page).getByRole("button", { name: "Disconnect", exact: true })).toHaveCount(role === "admin" ? 2 : 0);
    await page.screenshot({ path: testInfo.outputPath(`credentials-administered-oauth-${role}.png`), fullPage: true });

    await page.getByRole("group", { name: "Credential status" }).getByRole("button", { name: /^Needs attention/ }).click();
    await expect(list(page).getByRole("row").filter({ has: page.getByRole("link") })).toHaveCount(2);
    await expect(row(page, "Gmail")).toHaveCount(0);
    await gitlab.getByRole("link", { name: "GitLab", exact: true }).click();
    const drawer = page.getByRole("complementary", { name: "GitLab credential", exact: true });
    await expect(drawer).toContainText("OAuth registration gitlab");
    await expect(drawer).toContainText("Morgan upstream");
    await expect(drawer).toContainText("Revocation unconfirmed. A token renewal's outcome was lost for an ended connection");
    await expect(drawer).toContainText("Only the user can connect or reconnect this account. Administrators can disconnect it.");
    await expect(drawer.getByText("GitLab Git", { exact: false })).toBeVisible();
    await expect(drawer.getByRole("button", { name: "Disconnect", exact: true })).toHaveCount(role === "admin" ? 1 : 0);
    await page.screenshot({ path: testInfo.outputPath(`credentials-administered-oauth-${role}-drawer.png`), fullPage: true });
    expect(reads).toContain("/v1/admin/principals/morgan/oauth/connections");
    expect(reads).not.toContain("/v1/oauth/connections");
    expect(writes).toEqual([]);
    expect(errors).toEqual([]);
  });
}

test("an administrator disconnects through the same confirmation, naming the user and refreshing their status", async ({ page }) => {
  const { writes, errors } = await fixture(page, "admin", "/ui/admin/principals/morgan/credentials");
  const gitlab = row(page, "GitLab");
  await gitlab.getByRole("button", { name: "Disconnect", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect account?", exact: true });
  await expect(confirm).toContainText("Disconnect morgan's GitLab connection from the broker?");
  await expect(confirm).toContainText("GitLab REST and GitLab Git stop using this account.");
  await expect(confirm).toContainText("The user can connect again while permitted by their account settings and grants.");
  await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
  expect(writes).toEqual([]);
  await gitlab.getByRole("button", { name: "Disconnect", exact: true }).click();
  await confirm.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(confirm).toHaveCount(0);
  await expect(gitlab).toContainText("Not connected");
  await expect(gitlab.getByRole("button", { name: "Disconnect", exact: true })).toHaveCount(0);
  await expect(row(page, "Gmail")).toContainText("Connected");
  await expect(page.getByText("Account disconnected for morgan. Access through the broker has ended, and the provider revoked every token the broker held for the account.")).toBeVisible();
  expect(writes.map((write) => write.request)).toEqual(["DELETE /v1/admin/principals/morgan/oauth/connections/gitlab"]);
  expect(errors).toEqual([]);
});

test("failed administrative disconnect stays inside the shared confirmation and preserves the connection", async ({ page }) => {
  const { writes, errors } = await fixture(page, "admin", "/ui/admin/principals/morgan/credentials", { credentials, targets: [target], botCredentials, botTargets: [], disconnectFailure: true });
  await row(page, "GitLab").getByRole("button", { name: "Disconnect", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect account?", exact: true });
  await confirm.getByRole("button", { name: "Disconnect", exact: true }).click();
  await expect(confirm.getByRole("alert")).toHaveText("OAuth disconnect is unavailable");
  await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(row(page, "GitLab")).toContainText("Connected");
  expect(writes).toHaveLength(1);
  expect(errors).toEqual([]);
});

test("OAuth status failure remains explicit while stored credentials stay available", async ({ page }) => {
  const lists = { credentials, targets: [target], botCredentials, botTargets: [], adminCredentials: botCredentials, oauthUnavailable: true };
  const { writes, errors } = await fixture(page, "admin", "/ui/admin/principals/morgan/credentials", lists);
  await expect(page.getByText("OAuth connection status unavailable", { exact: true })).toBeVisible();
  await expect(row(page, "Jira")).toContainText("Not verified");
  await expect(row(page, "GitLab")).toHaveCount(0);
  await expect(page.getByText("Not connected", { exact: true })).toHaveCount(0);
  // Recovery uses the administrative query and restores status/action data.
  lists.oauthUnavailable = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(row(page, "GitLab")).toContainText("Connected");
  await expect(page.getByText("OAuth connection status unavailable", { exact: true })).toHaveCount(0);
  expect(writes).toEqual([]);
  expect(errors).toEqual([]);
});

test("a disabled user retains revocation-only OAuth rows without connect or disconnect controls", async ({ page }) => {
  const { writes, errors } = await fixture(page, "admin", "/ui/admin/principals/morgan/credentials", { credentials, targets: [target], botCredentials, botTargets: [], adminOAuth: [morganOAuth[2]], principalDisabled: true });
  await expect(row(page, "GitLab Ops")).toContainText("Not connected");
  await expect(row(page, "GitLab Ops")).toContainText("Revocation failed");
  await expect(row(page, "GitLab")).toHaveCount(0);
  await expect(list(page).getByRole("button", { name: /^(Connect account|Reconnect|Disconnect)$/ })).toHaveCount(0);
  expect(writes).toEqual([]);
  expect(errors).toEqual([]);
});

// Token types. The Git gateway's two unlabelled types differ in kind: Basic
// asks for a username and token, bearer for the token only. The conformance
// provider's two types carry labels.
const inputMethods = ["prompt", "env", "file", "stdin"];
/** A token type with the fields the Broker's input schema gives its kind. */
function tokenType(connection: string, display: string, profile: string, label: string | null, credentialKind: "basic_api_token" | "bearer_token") {
  const tokenField = { name: "token", required: true, secret: true, prompt: `${display} ${credentialKind === "basic_api_token" ? "API" : "bearer"} token`, inputMethods };
  const fields = credentialKind === "basic_api_token" ? [{ name: "username", required: true, secret: false, prompt: `${display} username`, inputMethods }, tokenField] : [tokenField];
  return { profile, label, credentialKind, inputSchema: { connection, profile, credentialKind, fields } };
}
type TokenType = ReturnType<typeof tokenType>;
const gitBearer = tokenType("git", "Git", "git-bearer-token", null, "bearer_token");
const gitBasic = tokenType("git", "Git", "git-basic-api-token", null, "basic_api_token");
const apiToken = tokenType("conformance", "Conformance", "api_token", "API token", "bearer_token");
const routedToken = tokenType("conformance", "Conformance", "routed_token", "Routed token", "bearer_token");
const conformance = { service: "conformance", displayName: "Conformance", credentialVerificationSupported: true, credentialVerificationInputs: [] };
const storedToken = (connection: string, type: TokenType, ownerPrincipal = "viewer") =>
  ({ credentialId: `credential-${ownerPrincipal}-${connection}`, ownerPrincipal, ownerKind: "user", connection, profile: type.profile, label: type.label, credentialKind: type.credentialKind, metadata: {}, expiration: "unknown", status: "active", verificationStatus: "not_verified", ...stamp });
const tokenRow = (connection: string, displayName: string, consumers: (typeof rest)[], tokenProfiles: TokenType[], credential: ReturnType<typeof storedToken> | null) =>
  ({ connection, displayName, method: "token", consumers, otherConsumers: 0, tokenProfiles, registration: null, remoteRevocation: null, credential });
const targetOf = (row: ReturnType<typeof tokenRow>) =>
  ({ connection: row.connection, displayName: row.displayName, consumers: row.consumers, otherConsumers: row.otherConsumers, tokenProfiles: row.tokenProfiles });

/**
 * Lists whose `owner` connections are `rows`, with targets, retained rows and
 * a PUT that stores the saved type as the connection's token, as the Broker
 * does.
 */
function tokenTypeLists(owner: "viewer" | "bot", rows: ReturnType<typeof tokenRow>[], retainedRows: unknown[] = []): Lists {
  const list = { connections: rows, retained: retainedRows };
  const lists: Lists = {
    credentials: owner === "viewer" ? list : { connections: [], retained: [] },
    targets: owner === "viewer" ? rows.map(targetOf) : [],
    botCredentials: owner === "bot" ? list : botCredentials,
    botTargets: owner === "bot" ? rows.map(targetOf) : [],
    onPut: (pathname, body) => {
      const row = rows.find((candidate) => pathname.endsWith(`/credentials/connections/${candidate.connection}`));
      const type = row?.tokenProfiles.find((candidate) => candidate.profile === body.profile);
      if (row && type) row.credential = storedToken(row.connection, type, owner);
    }
  };
  return lists;
}

test("a connection accepting several token types asks for one, and its fields and saved type follow the choice", async ({ page }, testInfo) => {
  const gitRow = tokenRow("git", "Git", [git], [gitBearer, gitBasic], null);
  const { writes, errors } = await fixture(page, "user", "/ui/credentials", tokenTypeLists("viewer", [gitRow]));
  const gitConnection = row(page, "Git");
  await expect(gitConnection).toContainText("Not saved");
  await expect(gitConnection).toContainText("2 token types");
  await gitConnection.getByRole("link", { name: "Git", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "Git credential", exact: true });
  const type = drawer.getByRole("combobox", { name: "Token type", exact: true });
  const save = drawer.getByRole("button", { name: "Save credential", exact: true });

  // A first save chooses explicitly: nothing is preselected, no fields show, and saving waits.
  await expect(type).toHaveValue("");
  await expect(type.locator("option")).toHaveText(["Choose a token type", "git-bearer-token", "git-basic-api-token"]);
  await expect(drawer.getByRole("textbox")).toHaveCount(0);
  await expect(save).toBeDisabled();
  // Leaving the select without a type marks it invalid, keyboard only.
  await type.focus();
  await page.keyboard.press("Tab");
  await expect(type).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByText("Choose a token type.", { exact: true })).toBeVisible();
  await expect(type).toHaveAccessibleDescription(/Choose a token type\./);
  await page.screenshot({ path: testInfo.outputPath("credentials-token-type-required.png"), fullPage: true });

  // The keyboard chooses a type; the Basic type asks for a username and token.
  await type.focus();
  await page.keyboard.press("ArrowDown");
  await expect(type).toHaveValue("git-bearer-token");
  await expect(type).not.toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByLabel("Git bearer token", { exact: true })).toBeVisible();
  await expect(drawer.getByLabel("Git username", { exact: true })).toHaveCount(0);
  await drawer.getByLabel("Git bearer token", { exact: true }).fill("synthetic-git-token");
  await drawer.getByRole("radio", { name: /^No expiration/ }).check();
  await type.selectOption("git-basic-api-token");
  await expect(drawer.getByRole("radio", { name: /^Unknown/ })).toBeChecked();
  await expect(drawer.getByLabel("Git username", { exact: true })).toHaveValue("");
  // The token both types share keeps its value.
  await expect(drawer.getByLabel("Git API token", { exact: true })).toHaveValue("synthetic-git-token");
  await expect(save).toBeDisabled();
  await drawer.getByLabel("Git username", { exact: true }).fill("casey@example.test");
  await save.click();
  await expect.poll(() => writes.filter((write) => write.request === "PUT /v1/credentials/connections/git").map((write) => write.body)).toEqual([
    { profile: "git-basic-api-token", secret: { username: "casey@example.test", token: "synthetic-git-token" }, metadata: {} }
  ]);
  await expect(gitConnection).toContainText("Not verified");
  await expect(gitConnection).toContainText("git-basic-api-token");

  // Replacing preselects the stored type; another type replaces it, sending only that type's fields.
  const replace = drawer.getByRole("button", { name: "Replace credential", exact: true });
  await expect(type).toHaveValue("git-basic-api-token");
  await expect(type.locator("option")).toHaveText(["git-bearer-token", "git-basic-api-token"]);
  await expect(drawer.getByText("The fields to fill in follow the token type.", { exact: true })).toBeVisible();
  await type.selectOption("git-bearer-token");
  await expect(type).toHaveAccessibleDescription("Saving replaces the stored token, of type git-basic-api-token, with a token of this type.");
  await expect(drawer.getByLabel("Git username", { exact: true })).toHaveCount(0);
  await drawer.getByLabel("Git bearer token", { exact: true }).fill("synthetic-bearer-token");
  await page.screenshot({ path: testInfo.outputPath("credentials-token-type-replace.png"), fullPage: true });
  await replace.click();
  await expect.poll(() => writes.filter((write) => write.request === "PUT /v1/credentials/connections/git").map((write) => write.body)).toHaveLength(2);
  expect(writes.filter((write) => write.request === "PUT /v1/credentials/connections/git")[1].body).toEqual({ profile: "git-bearer-token", secret: { token: "synthetic-bearer-token" }, metadata: {} });
  await expect(gitConnection).toContainText("git-bearer-token");
  await expect(type).toHaveValue("git-bearer-token");
  await expect(drawer.getByRole("definition").filter({ hasText: "git-bearer-token" })).toHaveText("git-bearer-token");
  expect(errors).toEqual([]);
});

test("stored tokens show their type's label, and a token of a type no longer accepted is a Not used row", async ({ page }, testInfo) => {
  const alerts = { service: "alerts", displayName: "Alerts", credentialVerificationSupported: true, credentialVerificationInputs: [] };
  // The conformance connection stores a routed token; the alerts connection
  // now accepts only routed tokens, so its stored API token is kept but not used.
  const rows = [
    tokenRow("conformance", "Conformance", [conformance], [apiToken, routedToken], storedToken("conformance", routedToken)),
    tokenRow("alerts", "Alerts", [alerts], [routedToken], null)
  ];
  const kept = { credentialId: "credential-old-alerts", ownerPrincipal: "viewer", ownerKind: "user", service: "alerts", name: "default", profile: "api_token", label: "API token", credentialKind: "bearer_token", metadata: {}, expiration: "unknown", status: "active", ...stamp };
  const { writes, errors } = await fixture(page, "user", "/ui/credentials", tokenTypeLists("viewer", rows, [kept]));
  await expect(row(page, "Conformance")).toContainText("Routed token");
  await expect(row(page, "Conformance")).not.toContainText("routed_token");
  await expect(row(page, "Alerts")).toContainText("Not saved");
  await expect(row(page, "Alerts")).toContainText("Routed token");
  const notUsed = row(page, "alerts/default");
  await expect(notUsed).toContainText("Not used");
  await expect(notUsed).toContainText("API token");
  // The filter matches a type's label and profile.
  await page.getByPlaceholder("Filter credentials…").fill("api_token");
  await expect(list(page).getByRole("row").filter({ has: page.getByRole("link") })).toHaveCount(2);
  await page.getByPlaceholder("Filter credentials…").fill("");

  await row(page, "Conformance").getByRole("link", { name: "Conformance", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "Conformance credential", exact: true });
  await expect(drawer.getByRole("definition").filter({ hasText: "Routed token" })).toHaveText("Routed token routed_token");
  const type = drawer.getByRole("combobox", { name: "Token type", exact: true });
  await expect(type).toHaveValue("routed_token");
  await expect(type.locator("option")).toHaveText(["API token", "Routed token"]);
  await page.screenshot({ path: testInfo.outputPath("credentials-token-type-label.png"), fullPage: true });

  await notUsed.getByRole("link", { name: "alerts/default", exact: true }).click();
  const retainedDrawer = page.getByRole("complementary", { name: "alerts/default credential", exact: true });
  await expect(retainedDrawer).toContainText("its connection no longer accepts its token type from this account");
  await expect(retainedDrawer.getByRole("definition").filter({ hasText: "API token" })).toHaveText("API token api_token");
  await expect(retainedDrawer.getByRole("combobox")).toHaveCount(0);
  await page.screenshot({ path: testInfo.outputPath("credentials-token-type-not-used.png"), fullPage: true });
  await retainedDrawer.getByRole("button", { name: "Delete", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Delete stored credential?", exact: true }).getByRole("button", { name: "Delete credential", exact: true }).click();
  await expect.poll(() => writes.map((write) => write.request)).toContain("DELETE /v1/credentials/retained/credential-old-alerts");
  expect(errors).toEqual([]);
});

test("an administrator chooses a service account's token type", async ({ page }) => {
  const rows = [tokenRow("conformance", "Conformance", [conformance], [apiToken, routedToken], null)];
  const { writes, errors } = await fixture(page, "admin", "/ui/admin/principals/bot/credentials", tokenTypeLists("bot", rows));
  const connection = row(page, "Conformance");
  await expect(connection).toContainText("2 token types");
  await connection.getByRole("link", { name: "Conformance", exact: true }).click();
  const drawer = page.getByRole("complementary", { name: "Conformance credential", exact: true });
  const type = drawer.getByRole("combobox", { name: "Token type", exact: true });
  await expect(type).toHaveValue("");
  await expect(drawer.getByRole("button", { name: "Save credential", exact: true })).toBeDisabled();
  await type.selectOption({ label: "API token" });
  await drawer.getByLabel("Conformance bearer token", { exact: true }).fill("synthetic-service-token");
  await drawer.getByRole("button", { name: "Save credential", exact: true }).click();
  await expect.poll(() => writes.find((write) => write.request === "PUT /v1/admin/principals/bot/credentials/connections/conformance")?.body).toEqual({
    profile: "api_token",
    secret: { token: "synthetic-service-token" },
    metadata: {}
  });
  await expect(connection).toContainText("API token");
  await expect(type).toHaveValue("api_token");
  expect(errors).toEqual([]);
});

const warning: AccessReminder = {
  id: "notice-1", severity: "warning", code: "credential_expiring",
  message: "GitLab expires soon.", deadline: "2027-01-07T12:00:00Z",
  services: ["gitlab", "gitlab_git"], servicesTruncated: false,
  action: { label: "Review credential", href: "/ui/credentials?credential=gitlab" }
};
const keyWarning: AccessReminder = {
  ...warning, id: "notice-2", severity: "warning", code: "access_key_expiring",
  message: "Laptop loses Inference access on Jan 8. Git access continues.",
  deadline: "2027-01-08T12:00:00Z", services: [], action: { label: "Review keys", href: "/ui/keys" }
};
const accessLists = (access: () => AccountAccess): Lists => ({ credentials, targets: [target], botCredentials, botTargets: [], ownOAuth: [], access });
const returnToPortal = (page: Page) => page.evaluate(() => window.dispatchEvent(new Event("focus")));

test.describe("full replacement and local cutoff", () => {
  test.use({ timezoneId: "America/New_York" });

  test("a replacement requires token entry and an unambiguous future instant, and clears the old reminder", async ({ page }) => {
    const stored = { ...token, expiration: "expired", metadata: { expiresAt: "2026-12-01T12:00:00Z" } };
    let replaced = false;
    const { writes, errors } = await fixture(page, "user", "/ui/credentials", {
      ...accessLists(() => ownerAccess("viewer", {
        asOf: "2027-01-01T12:00:00Z", notifications: replaced ? [] : [{ ...warning, code: "credential_expired", severity: "error", message: "GitLab expired." }]
      })),
      credentials: { connections: [{ ...credentials.connections[0], credential: stored }], retained: [] },
      onPut: (_path, body) => {
        replaced = true;
        stored.expiration = "scheduled";
        stored.metadata = { expiresAt: body.metadata.expiresAt! };
        stored.verificationStatus = "not_verified";
      }
    });
    const banner = page.locator(".pt-reminder-banner");
    await expect(banner).toContainText("GitLab expired.");
    await expect(banner.getByRole("button")).toHaveCount(0);
    await expect(statusCell(page, "GitLab")).toContainText("Expired");
    await banner.getByRole("link", { name: "Review credential" }).click();
    const drawer = page.getByRole("complementary", { name: "GitLab credential" });
    const replace = drawer.getByRole("button", { name: "Replace credential", exact: true });
    const secret = drawer.getByLabel("GitLab bearer token", { exact: true });
    await expect(secret).toHaveValue("");
    await expect(drawer).toContainText("Saving resets its verification status.");
    await expect(drawer).toContainText("removes the current Broker cutoff");
    await expect(drawer.getByRole("radio", { name: /^Unknown/ })).toBeChecked();
    await drawer.getByRole("radio", { name: /^No expiration/ }).check();
    await expect(replace).toBeDisabled();
    await drawer.getByRole("radio", { name: "Expires on" }).check();
    await secret.fill("synthetic-replacement");
    const date = drawer.getByLabel("Expiration date", { exact: true });
    const time = drawer.getByLabel("Expiration time", { exact: true });
    await date.fill("2028-03-12");
    await expect(replace).toBeDisabled();
    await time.fill("02:30");
    await expect(drawer).toContainText("This local time does not exist");
    await expect(replace).toBeDisabled();
    await date.fill("2028-11-05");
    await time.fill("01:30");
    await expect(drawer).toContainText("This time occurs twice");
    await expect(replace).toBeDisabled();
    const offset = drawer.getByLabel("Time offset");
    await offset.selectOption("2028-11-05T06:30:00.000Z");
    await expect(drawer).toContainText("America/New_York · 2028-11-05 06:30 UTC");
    expect(writes).toEqual([]);
    await replace.click();
    await expect(banner).toHaveCount(0);
    await expect(secret).toHaveValue("");
    await expect(drawer.getByRole("radio", { name: /^Unknown/ })).toBeChecked();
    await expect(statusCell(page, "GitLab")).toContainText("Not verified");
    expect(writes).toEqual([{
      request: "PUT /v1/credentials/connections/gitlab",
      body: { profile: "gitlab-access-token", secret: { token: "synthetic-replacement" }, metadata: { expiresAt: "2028-11-05T06:30:00.000Z" } }
    }]);
    expect(errors).toEqual([]);
  });
});

test("warnings stay visible across navigation and reload, and escalation preserves the draft", async ({ page }) => {
  let access = ownerAccess("viewer", { notifications: [warning, keyWarning] });
  const { errors } = await fixture(page, "user", "/ui/credentials", accessLists(() => access));
  const banner = page.locator(".pt-reminder-banner");
  await expect(banner).toContainText("2 access reminders");
  await expect(banner).toContainText(warning.message);
  await expect(banner.getByRole("button")).toHaveCount(0);
  await expect(banner.getByRole("link")).toHaveCount(1);
  await page.reload();
  await expect(banner).toContainText(warning.message);
  await banner.getByRole("link", { name: "Review", exact: true }).click();
  const review = page.getByRole("region", { name: "Access reminders", exact: true });
  await expect(review.getByRole("listitem")).toHaveCount(2);
  await expect(review).toContainText("gitlab, gitlab_git");
  await expect(review).not.toContainText("and more");
  await expect(review).toContainText("Laptop loses Inference access");
  await expect(review.getByRole("link", { name: "Review keys" })).toHaveAttribute("href", "/ui/keys");
  await expect(banner).toHaveCount(0);
  await review.getByRole("link", { name: "Review credential" }).click();
  await expect(banner).toContainText("2 access reminders");
  await expect(banner).toContainText(warning.message);
  const tokenInput = page.getByLabel("GitLab bearer token", { exact: true });
  await tokenInput.fill("synthetic-draft");
  access = ownerAccess("viewer", { notifications: [{ ...warning, severity: "error", message: "Reconnect your account." }] });
  await returnToPortal(page);
  await expect(banner).toContainText("Reconnect your account.");
  await expect(banner.getByRole("button")).toHaveCount(0);
  await expect(tokenInput).toHaveValue("synthetic-draft");
  await expect(tokenInput).toBeFocused();
  expect(errors).toEqual([]);
});

test("a foreground boundary refreshes credential status and a failed read removes stale private reminders", async ({ page }) => {
  const stored = { ...token, expiration: "expiring_soon", metadata: { expiresAt: "2035-01-01T12:00:02Z" } };
  let access = ownerAccess("viewer", { notifications: [warning], asOf: "2035-01-01T12:00:00Z", nextChangeAt: stored.metadata.expiresAt });
  await page.clock.install();
  const { errors } = await fixture(page, "user", "/ui/credentials", {
    ...accessLists(() => access),
    credentials: { connections: [{ ...credentials.connections[0], credential: stored }], retained: [] }
  });
  const banner = page.locator(".pt-reminder-banner");
  await expect(banner).toContainText(warning.message);
  await expect(banner.getByRole("link", { name: "Review credential" })).toBeVisible();
  await expect(banner.getByRole("button")).toHaveCount(0);
  await expect(row(page, "GitLab")).toContainText("Expires soon");
  stored.expiration = "expired";
  access = ownerAccess("viewer", { notifications: [{ ...warning, id: "expired", severity: "error", message: "GitLab stopped working." }] });
  await page.clock.fastForward(3_000);
  await expect(banner).toContainText("GitLab stopped working.");
  await expect(statusCell(page, "GitLab")).toContainText("Expired");
  await page.clock.fastForward(1_100);
  await page.route("**/v1/me?include=access", route => route.fulfill({ status: 503, json: { ok: false } }), { times: 1 });
  await returnToPortal(page);
  await expect(banner).toContainText("Some access information is unavailable");
  await expect(page.getByText("GitLab stopped working.")).toHaveCount(0);
  await expect(banner.getByRole("link")).toHaveCount(0);
  access = ownerAccess("viewer", { status: "partial", notifications: [keyWarning] });
  await banner.getByRole("button", { name: "Retry" }).click();
  await expect(banner).toContainText(keyWarning.message);
  await expect(banner).toContainText("Some access information is unavailable");
  expect(errors).toEqual([]);
});

test("Account shows the most urgent 100 in server order, limits services and ignores foreign action URLs", async ({ page }) => {
  const notices = Array.from({ length: 100 }, (_, index) => ({ ...warning, id: String(index), message: `Check connection ${index + 1}` }));
  notices[0] = { ...warning, id: "error", severity: "error", servicesTruncated: true, message: "<b>Unavailable</b>", action: { label: "Unsafe", href: "https://outside.example.test/" } };
  const { errors } = await fixture(page, "user", "/ui/account", accessLists(() => ownerAccess("viewer", { notifications: notices, notificationCount: 103 })));
  const review = page.getByRole("region", { name: "Access reminders" });
  await expect(review).toContainText("Showing the 100 most urgent of 103 reminders");
  await expect(review.getByRole("listitem")).toHaveCount(100);
  const first = review.getByRole("listitem").first();
  await expect(first).toContainText("<b>Unavailable</b>");
  await expect(first).toContainText("gitlab, gitlab_git and more");
  await expect(first.getByRole("link")).toHaveCount(0);
  expect(errors).toEqual([]);
});
