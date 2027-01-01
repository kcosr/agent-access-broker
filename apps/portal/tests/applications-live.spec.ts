// Real Broker and SQLite acceptance of application access in the portal.
// Playwright serves the applications' callback pages. The tests drive the
// client side of OAuth over HTTP and approve and remove access in the portal.
import { expect, test, type Browser, type BrowserContext, type Locator, type Page, type Response as PlaywrightResponse, type Route } from "@playwright/test";
import type { ChildProcessWithoutNullStreams } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { ApplicationAccess, ConfigStatusResult } from "../src/types";
import { brokerBinary, portalDist, repoRoot } from "./support/binaries";
import { managedSettings, startBroker, stopBroker } from "./support/broker-process";
import { releaseTestRoot } from "./support/test-root";

test.describe.configure({ mode: "serial" });

const ADMIN_PASSWORD = "admin-password";
const ADMIN_UPDATED = "admin-password-updated";
const USER = "alex";
const USER_PASSWORD = "alex-password-value";
const RUNNER = { id: "example-runner", name: "Example Runner", callback: "https://runner.example.test/auth/broker/callback" };
const NOTES = { id: "example-notes", name: "Example Notes", callback: "https://notes.example.test/auth/broker/callback" };
type Application = typeof RUNNER & { clientType?: "public"; clientAddress?: string };
type Client = Omit<Application, "name">;
const EDITOR: Application = {
  id: "example-editor", name: "Example Editor", clientType: "public", callback: "http://127.0.0.1:43117/editor/oauth-return"
};
const ASSISTANT: Application = {
  id: "example-assistant",
  name: "Example Assistant",
  clientType: "public",
  clientAddress: "https://assistant.example.test/client.json",
  callback: "https://assistant.example.test/desktop/oauth-return?flow=desktop-fixture"
};
const UNLISTED = { id: "~unlisted", name: "Unlisted applications" };
const UNLISTED_USER = "jamie";
const UNLISTED_CLIENTS: readonly Client[] = [
  {
    id: "example-unlisted-address",
    clientType: "public",
    clientAddress: "https://unlisted.example.test/oauth/Client.json?edition=Desktop&mode=full",
    callback: "http://127.0.0.1:43183/unlisted-address/private-return?flow=address-fixture"
  },
  {
    id: "example-Notebook.v2",
    clientType: "public",
    callback: "http://localhost:43184/unlisted-id/private-return?flow=typed-fixture"
  }
];
const APPROVAL_WARNING = "Approve only if you started this sign-in yourself, in a program you trust, and do not pass the address the browser shows next to anyone else.";

let broker: ChildProcessWithoutNullStreams | undefined;
let root = "";
let baseUrl = "";
const logs: string[] = [];
const secrets = new Map<string, string>();
/** The person's and the administrator's browsers, kept signed in across the tests. */
let person: BrowserContext;
let administrator: BrowserContext;
/** What the first application holds after the person approved it. */
let runnerRefreshToken = "";
/** The person's access for the first application, which later approvals reuse. */
let runnerAccessId = "";

test.beforeAll(async ({ browser }) => {
  await fs.access(path.join(portalDist, "index.html"));
  root = await fs.mkdtemp(path.join(os.tmpdir(), "aab-applications-"));
  for (const [index, name] of ["encryption", "hash", "csrf", "pepper"].entries()) {
    await fs.writeFile(path.join(root, name), Buffer.alloc(32, index + 1).toString("base64url"));
  }
  await fs.writeFile(path.join(root, "fake-token"), "synthetic-fake-service-token");
  for (const application of [RUNNER, NOTES]) {
    secrets.set(application.id, `client-${randomBytes(24).toString("hex")}`);
    await fs.writeFile(path.join(root, `${application.id}-secret`), secrets.get(application.id)!);
  }
  const configure = async (_port: number, url: string) => {
    baseUrl = url;
    return writeConfig({ runnerCallback: RUNNER.callback, runnerConnect: "read_write" });
  };
  ({ child: broker } = await startBroker({
    binary: brokerBinary,
    configure,
    cwd: repoRoot,
    env: { ...process.env, RUST_LOG: "agent_access_broker=warn,agent_access_core=warn" },
    readinessHeaders: () => ({ "X-Agent-Access-Request-Id": randomUUID() }),
    timeoutMs: 60_000,
    onOutput: (text) => logs.push(text)
  }));
  administrator = await newContext(browser);
  person = await newContext(browser);
  // The administrator creates a person whose self-service is off.
  const page = await administrator.newPage();
  await signInAsAdmin(page);
  await page.goto(`${baseUrl}/ui/admin/principals`);
  await manage(page, "/v1/admin/principals", { method: "POST", body: { principalId: USER, kind: "user", displayName: "Alex Example" } });
  await manage(page, `/v1/admin/principals/${USER}/login-methods/local-password/enable`, { method: "POST", body: { password: USER_PASSWORD, mustChangePassword: false, acknowledgeSeparateSignIn: true } });
  await manage(page, `/v1/admin/principals/${USER}/access`, { method: "PATCH", body: { selfServiceEnabled: false } });
  await page.close();
});

test.afterEach(async ({}, testInfo) => {
  if (testInfo.status !== testInfo.expectedStatus) {
    await testInfo.attach("broker.log", { body: logs.join(""), contentType: "text/plain" });
  }
});

test.afterAll(async ({}, testInfo) => {
  await person?.close();
  await administrator?.close();
  if (broker) await stopBroker(broker);
  await releaseTestRoot(root, testInfo, logs.join(""));
});

/** Writes the Broker's fixture configuration and returns its path. */
async function writeConfig(settings: {
  runnerCallback: string;
  runnerConnect: "read_write" | "read_only";
  registrations?: "none" | "notes";
  unlistedEnabled?: boolean;
}) {
  const quoted = (relative: string) => JSON.stringify(path.join(root, relative));
  const file = path.join(root, "broker.toml");
  const notes = `
[applications.${NOTES.id}]
display_name = "${NOTES.name}"
client_secret_ref = "file:${root}/${NOTES.id}-secret"
redirect_uris = ["${NOTES.callback}"]
connect = "read_only"
allowed_execution_contexts = ["default"]
access_token_ttl = "1h"
`;
  const registrations = settings.registrations === "none" ? "" : settings.registrations === "notes" ? notes : `
[applications.${RUNNER.id}]
display_name = "${RUNNER.name}"
client_secret_ref = "file:${root}/${RUNNER.id}-secret"
redirect_uris = ["${settings.runnerCallback}"]
connect = "${settings.runnerConnect}"
access_key_types = ["inference"]
allowed_execution_contexts = ["default"]
access_token_ttl = "1h"
${notes}
[applications.${EDITOR.id}]
display_name = "${EDITOR.name}"
client_type = "public"
redirect_uris = ["http://127.0.0.1/editor/oauth-return"]
connect = "read_write"
allowed_execution_contexts = ["default"]
access_token_ttl = "1h"
[applications.${ASSISTANT.id}]
display_name = "${ASSISTANT.name}"
client_type = "public"
client_id_url = "${ASSISTANT.clientAddress}"
redirect_uris = ["${ASSISTANT.callback}"]
connect = "read_write"
allowed_execution_contexts = ["default"]
access_token_ttl = "1h"
`;
  const unlisted = settings.unlistedEnabled === undefined ? "" : `
[unlisted_applications]
enabled = ${settings.unlistedEnabled}
connect = "read_only"
allowed_execution_contexts = ["default"]
allowed_services = ["fake"]
[providers.fake]
[credentials.service.fake]
type = "bearer_token"
token_ref = "file:${root}/fake-token"
`;
  await fs.writeFile(file, `
[deployment]
environment = "development"
enable_fake_service = ${settings.unlistedEnabled !== undefined}
[identity]
mode = "required"
authority = "managed"
[[identity.sources]]
name = "broker"
type = "broker_tokens"
header = "Authorization"
scheme = "Bearer"
${managedSettings(root)}
[execution_context]
allowed_values = ["default"]
default_context = "default"
[credential_encryption]
active_key = "k1"
[[credential_encryption.keys]]
id = "k1"
provider = "file"
path = ${quoted("encryption")}
[broker_tokens]
hash_key_ref = "file:${root}/hash"
[browser_auth]
enabled = true
public_origin = "${baseUrl}"
csrf_key_ref = "file:${root}/csrf"
[browser_auth.local_password]
enabled = true
pepper_ref = "file:${root}/pepper"
[portal]
enabled = true
mount_path = "/ui"
static_dir = ${JSON.stringify(portalDist)}
[mcp]
enabled = true
public_url = "${baseUrl}/mcp"
[management]
enabled = true
[management.initial_admin]
mode = "create_if_empty"
principal_id = "admin"
initial_password = "${ADMIN_PASSWORD}"
[access_key_types.inference]
display_name = "Model inference"
lifetime_options = ["1h"]
default_lifetime = "1h"
self_service = false
${registrations}
${unlisted}
[policy]
authority = "managed"
default_decision = "deny"
[audit]
type = "sqlite"
path = ${quoted("audit.sqlite")}
[limits]
upload_spool_dir = ${quoted("spool")}
`);
  return file;
}

/** A browser whose only non-Broker destination is the applications' redirect addresses. */
async function newContext(browser: Browser) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const callbackPage = (route: Route) =>
    route.fulfill({ contentType: "text/html", body: "<!doctype html><title>Application</title><h1>Back in the application</h1>" });
  await context.route(/^https:\/\/(runner|notes|assistant)\.example\.test\//, callbackPage);
  await context.route(`${EDITOR.callback}**`, callbackPage);
  await context.route((url) => UNLISTED_CLIENTS.some((client) => url.href.startsWith(client.callback)), callbackPage);
  return context;
}

async function signIn(page: Page, principalId: string, password: string) {
  const response = await page.request.post(`${baseUrl}/v1/auth/local/login`, {
    headers: { Origin: baseUrl, "X-Agent-Access-Request-Id": randomUUID() },
    data: { principalId, password, returnTo: "/ui" }
  });
  const body = await response.json();
  return response.ok() && body.ok ? (body.result as { passwordChangeRequired?: boolean; csrfHeader: string; csrfToken: string }) : null;
}

async function signInAsAdmin(page: Page) {
  const session = await signIn(page, "admin", ADMIN_PASSWORD);
  expect(session?.passwordChangeRequired).toBe(true);
  const change = await page.request.post(`${baseUrl}/v1/auth/local/password/change`, {
    headers: { Origin: baseUrl, "X-Agent-Access-Request-Id": randomUUID(), [session!.csrfHeader]: session!.csrfToken },
    data: { currentPassword: ADMIN_PASSWORD, newPassword: ADMIN_UPDATED }
  });
  expect(change.ok()).toBe(true);
}

/** A management call from the signed-in browser session (same origin, CSRF header). */
async function manage<T>(page: Page, apiPath: string, init: { method?: string; body?: unknown } = {}) {
  return page.evaluate(
    async ({ apiPath, init }) => {
      const session = await (await fetch("/v1/auth/session", { credentials: "same-origin" })).json();
      const headers: Record<string, string> = { Accept: "application/json", "X-Agent-Access-Request-Id": crypto.randomUUID() };
      if (init.body !== undefined) headers["Content-Type"] = "application/json";
      headers[session.result.csrfHeader] = session.result.csrfToken;
      const response = await fetch(apiPath, { method: init.method ?? "GET", credentials: "same-origin", headers, body: init.body === undefined ? undefined : JSON.stringify(init.body) });
      const envelope = await response.json();
      if (!response.ok || !envelope.ok) throw new Error(envelope.error?.message ?? `Management request failed: ${apiPath}`);
      return envelope.result;
    },
    { apiPath, init }
  ) as Promise<T>;
}

/** What the application keeps for one authorization request. */
type Attempt = { application: Client; state: string; verifier: string; url: string };

function clientId(application: Client) {
  return application.clientAddress ?? application.id;
}

/** The authorization request an application sends the person's browser with. */
function authorizationRequest(application: Client, resource?: string, endpoint = `${baseUrl}/v1/applications/authorize`): Attempt {
  const verifier = randomBytes(32).toString("base64url");
  const state = `state-${randomBytes(8).toString("hex")}`;
  const query = new URLSearchParams({
    response_type: "code",
    client_id: clientId(application),
    redirect_uri: application.callback,
    state,
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256"
  });
  if (resource) query.set("resource", resource);
  return { application, state, verifier, url: `${endpoint}?${query}` };
}

/** The application's token endpoint call with the client identification for its type. */
async function tokenRequest(application: Client, form: Record<string, string>, endpoint = `${baseUrl}/v1/applications/token`) {
  const headers: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    "X-Agent-Access-Request-Id": randomUUID()
  };
  const body = new URLSearchParams(form);
  if (application.clientType === "public") {
    body.set("client_id", clientId(application));
  } else {
    headers.Authorization = `Basic ${Buffer.from(`${application.id}:${secrets.get(application.id)}`).toString("base64")}`;
  }
  const response = await fetch(endpoint, {
    method: "POST", headers, body
  });
  return { status: response.status, body: await response.json() as Record<string, unknown> };
}

/** Waits for the top-level navigation that carries a decision back to the application. */
async function returnedTo(page: Page, attempt: Attempt, act: () => Promise<void>) {
  const arrival = page.waitForRequest((request) => request.url().startsWith(attempt.application.callback));
  await act();
  const request = await arrival;
  expect(request.method()).toBe("GET");
  expect(request.isNavigationRequest()).toBe(true);
  expect(request.resourceType()).toBe("document");
  expect(request.frame()).toBe(page.mainFrame());
  await expect(page.getByRole("heading", { name: "Back in the application", exact: true })).toBeVisible();
  const outcome = new URL(page.url());
  const configured = new URL(attempt.application.callback);
  expect(outcome.origin).toBe(configured.origin);
  expect(outcome.pathname).toBe(configured.pathname);
  for (const [key, value] of configured.searchParams) expect(outcome.searchParams.get(key)).toBe(value);
  expect(outcome.searchParams.get("state")).toBe(attempt.state);
  return outcome.searchParams;
}

function consent(page: Page) {
  return page.getByRole("main", { name: "Application request", exact: true });
}

function applicationsSection(page: Page) {
  return page.getByRole("region", { name: "Applications", exact: true });
}

function accessPaths(page: Page) {
  return page.getByRole("region", { name: "Identity access", exact: true }).getByRole("table", { name: "Access paths", exact: true });
}

/** The application's whole connection: request, the person's approval in `page`, and the code exchange. */
async function connect(page: Page, application: Client, resource?: string) {
  const attempt = authorizationRequest(application, resource);
  await page.goto(attempt.url);
  return approveAndExchange(page, attempt);
}

async function approveAndExchange(page: Page, attempt: Attempt, tokenEndpoint?: string) {
  const approve = consent(page).getByRole("button", { name: "Approve", exact: true });
  const outcome = await returnedTo(page, attempt, () => approve.click());
  expect(outcome.get("iss")).toBe(baseUrl);
  expect(outcome.has("code")).toBe(true);
  const { application } = attempt;
  const exchange = await tokenRequest(application, { grant_type: "authorization_code", code: outcome.get("code")!, redirect_uri: application.callback, code_verifier: attempt.verifier }, tokenEndpoint);
  expect(exchange.status).toBe(200);
  return exchange.body;
}

async function signIns(row: Locator, application: Pick<Application, "name">) {
  const cell = row.locator("xpath=following-sibling::tr[1]").getByRole("cell");
  await expect(cell).toHaveCount(1);
  await expect(cell).toHaveAttribute("colspan", "6");
  return cell.getByRole("list", { name: `Sign-ins for ${application.name}`, exact: true });
}

function signInItem(page: Page, list: Locator, identifier: string) {
  return list.getByRole("listitem").filter({ has: page.getByText(identifier, { exact: true }) });
}

async function removeSignIn(page: Page, list: Locator, identifier: string, last?: boolean) {
  const item = signInItem(page, list, identifier);
  await item.getByRole("button", { name: `Remove sign-in for ${identifier}`, exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Remove sign-in?", exact: true });
  if (last !== undefined) {
    await expect(confirm.getByText("Removing this last sign-in disconnects the application.", { exact: false })).toHaveCount(last ? 1 : 0);
  }
  await confirm.getByRole("button", { name: "Remove sign-in", exact: true }).click();
  await expect(item).toHaveCount(0);
  await expect(page.getByText("Sign-in removed", { exact: true }).last()).toBeVisible();
}

async function mcpStatus(accessToken: unknown) {
  // MCP authenticates the token before rejecting a standalone GET.
  const response = await fetch(`${baseUrl}/mcp`, {
    headers: { Authorization: `Bearer ${String(accessToken)}`, "X-Agent-Access-Request-Id": randomUUID() }
  });
  await response.arrayBuffer();
  return response.status;
}

const MCP_VERSION = "2025-11-25";
const MCP_INITIALIZE = {
  jsonrpc: "2.0", id: 1, method: "initialize",
  params: { protocolVersion: MCP_VERSION, capabilities: {}, clientInfo: { name: "example-unlisted-program", version: "1" } }
};

function postMcp(address: string, message: unknown, headers: Record<string, string> = {}) {
  return fetch(address, {
    method: "POST",
    headers: {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "MCP-Protocol-Version": MCP_VERSION,
      "X-Agent-Access-Request-Id": randomUUID(),
      ...headers
    },
    body: JSON.stringify(message)
  });
}

async function mcpResult<T>(response: Response): Promise<T> {
  expect(response.status).toBe(200);
  const body = await response.text();
  const data = body.split("\n").find((line) => line.startsWith("data:"))?.slice(5) ?? body;
  const reply = JSON.parse(data) as { error?: unknown; result?: T };
  expect(reply.error).toBeUndefined();
  expect(reply.result).toBeDefined();
  return reply.result!;
}

async function discoverMcpAuthorization(address: string) {
  const rejection = await postMcp(address, MCP_INITIALIZE);
  expect(rejection.status).toBe(401);
  const challenge = rejection.headers.get("www-authenticate");
  await rejection.arrayBuffer();
  expect(challenge).toMatch(/^Bearer /);
  const pointer = new URL(challenge!.match(/resource_metadata="([^"]+)"/)![1]);
  expect(pointer.origin).toBe(baseUrl);
  const resource = await fetch(pointer);
  expect(resource.status).toBe(200);
  const resourceMetadata = await resource.json() as { authorization_servers: [string] };
  expect(resourceMetadata).toMatchObject({ resource: address, authorization_servers: [baseUrl], scopes_supported: ["broker"] });
  const [issuer] = resourceMetadata.authorization_servers;
  const authorization = await fetch(new URL("/.well-known/oauth-authorization-server", issuer));
  expect(authorization.status).toBe(200);
  const metadata = await authorization.json() as {
    issuer: string;
    authorization_endpoint: string;
    token_endpoint: string;
    token_endpoint_auth_methods_supported: string[];
    client_id_metadata_document_supported: boolean;
  };
  expect(metadata.issuer).toBe(baseUrl);
  expect(metadata.token_endpoint_auth_methods_supported).toContain("none");
  expect(metadata.client_id_metadata_document_supported).toBe(true);
  for (const endpoint of [metadata.authorization_endpoint, metadata.token_endpoint]) expect(new URL(endpoint).origin).toBe(baseUrl);
  return metadata;
}

async function exerciseMcpRead(address: string, token: unknown) {
  const authorization = { Authorization: `Bearer ${String(token)}` };
  const initialized = await postMcp(address, MCP_INITIALIZE, authorization);
  expect((await mcpResult<{ protocolVersion: string }>(initialized)).protocolVersion).toBe(MCP_VERSION);
  const session = initialized.headers.get("mcp-session-id");
  expect(session).toBeTruthy();
  const headers = { ...authorization, "Mcp-Session-Id": session! };
  const notification = await postMcp(address, { jsonrpc: "2.0", method: "notifications/initialized" }, headers);
  expect(notification.status).toBe(202);
  await notification.arrayBuffer();
  const listing = await postMcp(address, { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }, headers);
  const { tools } = await mcpResult<{ tools: { name: string; _meta?: Record<string, unknown> }[] }>(listing);
  const echo = tools.find((tool) => tool._meta?.["agent-access/service"] === "fake" && tool._meta["agent-access/action"] === "echo");
  expect(echo).toBeDefined();
  const message = "Read from the unlisted program fixture";
  const call = await postMcp(address, {
    jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: echo!.name, arguments: { inputs: { project: "TEST", message } } }
  }, headers);
  expect(await mcpResult(call)).toMatchObject({ isError: false, structuredContent: { result: { message, principal: UNLISTED_USER } } });
  const closed = await fetch(address, {
    method: "DELETE",
    headers: { ...headers, "MCP-Protocol-Version": MCP_VERSION, "X-Agent-Access-Request-Id": randomUUID() }
  });
  expect(closed.status).toBe(202);
  await closed.arrayBuffer();
}

function refreshApplication(application: Client, token: unknown, tokenEndpoint?: string) {
  return tokenRequest(application, { grant_type: "refresh_token", refresh_token: String(token) }, tokenEndpoint);
}

/** The person's stored access for one application, as the administrator reads it. */
async function storedAccess(page: Page, application: Pick<Application, "id">, principal = USER) {
  const { access } = await manage<{ access: ApplicationAccess[] }>(page, `/v1/admin/principals/${principal}/application-access`);
  return access.find((item) => item.applicationId === application.id);
}

/** Removes an application from the person's own list; the confirmation mentions an administrator's restriction only when there is one. */
async function removeOwn(page: Page, name: string, restricted: boolean) {
  await page.goto(`${baseUrl}/ui/account`);
  const row = applicationsSection(page).getByRole("row", { name: new RegExp(`^${name}`) });
  await row.getByRole("button", { name: `Remove ${name}`, exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Remove application?", exact: true });
  await expect(confirm).toContainText("This ends its access at once");
  await expect(confirm.getByText("The restriction an administrator set stays in place if you connect it again.", { exact: false })).toHaveCount(restricted ? 1 : 0);
  await confirm.getByRole("button", { name: "Remove application", exact: true }).click();
  await expect(row).toHaveCount(0);
}

function guardPage(page: Page) {
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error" && /Content Security Policy|Refused to (apply|load|execute)/i.test(message.text())) problems.push(message.text());
  });
  return problems;
}

test("a person without self-service signs in from the request, approves, and sees the application once it has connected", async () => {
  const page = await person.newPage();
  const problems = guardPage(page);
  const attempt = authorizationRequest(RUNNER);
  // The application sends the browser to the Broker, which hands the request to the portal.
  await page.goto(attempt.url);
  await expect(page).toHaveURL(/\/ui\/authorize\/[A-Za-z0-9_-]{43}$/);
  const consentUrl = page.url();
  await expect(page.getByRole("heading", { name: "Sign in", exact: true })).toBeVisible();
  await expect(page.getByText("Sign in to review an application’s request to act as you.", { exact: true })).toBeVisible();
  await page.getByLabel("Principal", { exact: true }).fill(USER);
  await page.getByLabel("Password", { exact: true }).fill(USER_PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  // Sign-in returns to the same request.
  await expect(consent(page).getByRole("heading", { name: "Connect Example Runner?", exact: true })).toBeVisible();
  expect(page.url()).toBe(consentUrl);
  await expect(consent(page)).toContainText("Read and write");
  await expect(consent(page)).toContainText("Access key types");
  await expect(consent(page)).toContainText("Model inference (inference)");
  await expect(consent(page)).toContainText("An administrator can change the types.");
  await expect(consent(page)).toContainText("Alex Example · alex");
  await expect(consent(page).getByText(APPROVAL_WARNING, { exact: true })).toHaveCount(0);
  await expect(consent(page).getByText("Browser returns", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expect(page.getByRole("link")).toHaveCount(0);
  const approve = consent(page).getByRole("button", { name: "Approve", exact: true });
  const outcome = await returnedTo(page, attempt, () => approve.dblclick());
  expect(outcome.get("error")).toBeNull();
  const code = outcome.get("code");
  expect(code).toBeTruthy();
  // The answered request is a plain error page.
  await page.goto(consentUrl);
  await expect(consent(page).getByRole("heading", { name: "This request is no longer valid", exact: true })).toBeVisible();
  await expect(consent(page).getByRole("button")).toHaveCount(0);
  // An approval alone connects nothing: without self-service the portal home is Account, and it lists no application yet.
  await page.goto(`${baseUrl}/ui`);
  await expect(page).toHaveURL(/\/ui\/account$/);
  await expect(page.getByText("Self-service is disabled for your account.", { exact: true })).toBeVisible();
  await expect(applicationsSection(page).getByRole("heading", { name: "No applications connected", exact: true })).toBeVisible();
  // The application exchanges the code; the person never holds the token.
  const exchange = await tokenRequest(RUNNER, { grant_type: "authorization_code", code: code!, redirect_uri: RUNNER.callback, code_verifier: attempt.verifier });
  expect(exchange.status).toBe(200);
  expect(exchange.body).toMatchObject({ token_type: "Bearer", principal_id: USER, principal_name: "Alex Example", read_only: false });
  runnerRefreshToken = String(exchange.body.refresh_token);
  await page.reload();
  const row = applicationsSection(page).getByRole("row", { name: /^Example Runner/ });
  await expect(row.getByRole("cell")).toContainText(["Read and write", "Connected"]);
  await expect(row.getByRole("cell").nth(3)).toHaveText("1");
  expect(problems).toEqual([]);
  await page.close();
});

test("cancelling returns access_denied and creates no access", async () => {
  const page = await person.newPage();
  const attempt = authorizationRequest(NOTES);
  await page.goto(attempt.url);
  // Already signed in: the request opens directly, at the application's read-only level.
  await expect(consent(page).getByRole("heading", { name: "Connect Example Notes?", exact: true })).toBeVisible();
  await expect(consent(page)).toContainText("Read-only");
  await expect(consent(page)).toContainText("Access key types");
  await expect(consent(page).getByText("None", { exact: true })).toBeVisible();
  await expect(consent(page)).toContainText("It can read what you can read, and cannot make changes.");
  const cancel = consent(page).getByRole("button", { name: "Cancel", exact: true });
  const outcome = await returnedTo(page, attempt, () => cancel.click());
  expect(outcome.get("error")).toBe("access_denied");
  expect(outcome.get("code")).toBeNull();
  await page.goto(`${baseUrl}/ui/account`);
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Runner/ })).toBeVisible();
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Notes/ })).toHaveCount(0);
  await page.close();
});

test("an administrator narrows and disables the access from the person's Access paths", async () => {
  const page = await administrator.newPage();
  const problems = guardPage(page);
  await page.goto(`${baseUrl}/ui/admin/principals/${USER}`);
  const row = accessPaths(page).getByRole("row", { name: /^Example Runner/ });
  await expect(row).toContainText("Application · Level: read and write · 1 live token");
  await expect(row).toContainText("Connected");
  const enabled = row.getByRole("switch", { name: "Application Example Runner enabled", exact: true });
  const readOnly = row.getByRole("switch", { name: "Application Example Runner read-only", exact: true });
  await expect(enabled).toBeChecked();
  await expect(readOnly).not.toBeChecked();
  // Read-only narrows the application's level and ends the tokens it holds.
  await readOnly.click();
  await expect(readOnly).toBeChecked();
  await expect(row).toContainText("0 live tokens");
  const narrowed = await tokenRequest(RUNNER, { grant_type: "refresh_token", refresh_token: runnerRefreshToken });
  expect(narrowed.status).toBe(200);
  expect(narrowed.body).toMatchObject({ principal_id: USER, read_only: true });
  // Disabled stops the application for this person.
  await enabled.click();
  await expect(enabled).not.toBeChecked();
  await expect(row).toContainText("Disabled by an administrator");
  const refused = await tokenRequest(RUNNER, { grant_type: "refresh_token", refresh_token: runnerRefreshToken });
  expect(refused).toEqual({ status: 400, body: { error: "invalid_grant" } });
  const stored = await storedAccess(page, RUNNER);
  expect(stored).toMatchObject({ enabled: false, readOnly: true, effectiveReadOnly: true, connected: true, version: 3, liveTokenCount: 0 });
  runnerAccessId = stored!.accessId;
  expect(problems).toEqual([]);
  await page.close();
});

test("a person whose access is disabled is told why and can only return to the application", async () => {
  const page = await person.newPage();
  const attempt = authorizationRequest(RUNNER);
  await page.goto(attempt.url);
  await expect(consent(page).getByRole("heading", { name: "You can’t connect Example Runner", exact: true })).toBeVisible();
  await expect(consent(page).getByText("An administrator disabled your access for this application.", { exact: true })).toBeVisible();
  await expect(consent(page).getByRole("button")).toHaveText(["Return to Example Runner", "Use a different account"]);
  const back = consent(page).getByRole("button", { name: "Return to Example Runner", exact: true });
  const outcome = await returnedTo(page, attempt, () => back.click());
  expect(outcome.get("error")).toBe("access_denied");
  await page.close();
});

test("a read-only restriction survives the person's Remove and is reused by the next approval", async () => {
  const admin = await administrator.newPage();
  await admin.goto(`${baseUrl}/ui/admin/principals/${USER}`);
  const adminRow = accessPaths(admin).getByRole("row", { name: /^Example Runner/ });
  const enabled = adminRow.getByRole("switch", { name: "Application Example Runner enabled", exact: true });
  const readOnly = adminRow.getByRole("switch", { name: "Application Example Runner read-only", exact: true });
  // Enabled again, still read-only.
  await enabled.click();
  await expect(enabled).toBeChecked();
  await expect(adminRow).toContainText("Connected");
  // The person sees the narrowed level and removes the application.
  const page = await person.newPage();
  await page.goto(`${baseUrl}/ui/account`);
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Runner/ }).getByRole("cell")).toContainText(["Read-only", "Connected"]);
  await removeOwn(page, "Example Runner", true);
  await expect(applicationsSection(page).getByRole("heading", { name: "No applications connected", exact: true })).toBeVisible();
  expect(await tokenRequest(RUNNER, { grant_type: "refresh_token", refresh_token: runnerRefreshToken })).toEqual({ status: 400, body: { error: "invalid_grant" } });
  // The administrator still has the row, not connected, with its settings and version.
  await admin.reload();
  await expect(adminRow).toContainText("Not connected");
  await expect(adminRow).toContainText("Application · Level: read and write · 0 live tokens");
  await expect(enabled).toBeChecked();
  await expect(readOnly).toBeChecked();
  expect(await storedAccess(admin, RUNNER)).toMatchObject({ accessId: runnerAccessId, enabled: true, readOnly: true, connected: false, version: 4 });
  // Approving again offers the restricted level, and connects only when the application redeems the code.
  const attempt = authorizationRequest(RUNNER);
  await page.goto(attempt.url);
  await expect(consent(page).getByRole("heading", { name: "Connect Example Runner?", exact: true })).toBeVisible();
  await expect(consent(page)).toContainText("Read-only");
  await expect(consent(page)).toContainText("It can read what you can read, and cannot make changes.");
  const approve = consent(page).getByRole("button", { name: "Approve", exact: true });
  const outcome = await returnedTo(page, attempt, () => approve.click());
  await page.goto(`${baseUrl}/ui/account`);
  await expect(applicationsSection(page).getByRole("heading", { name: "No applications connected", exact: true })).toBeVisible();
  expect(await storedAccess(admin, RUNNER)).toMatchObject({ accessId: runnerAccessId, connected: false });
  const exchange = await tokenRequest(RUNNER, { grant_type: "authorization_code", code: outcome.get("code")!, redirect_uri: RUNNER.callback, code_verifier: attempt.verifier });
  expect(exchange.status).toBe(200);
  expect(exchange.body).toMatchObject({ principal_id: USER, read_only: true });
  runnerRefreshToken = String(exchange.body.refresh_token);
  await page.reload();
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Runner/ }).getByRole("cell")).toContainText(["Read-only", "Connected"]);
  // The same row, connected again, with the same settings and version.
  await admin.reload();
  await expect(adminRow).toContainText("Connected");
  await expect(adminRow).toContainText("1 live token");
  await expect(readOnly).toBeChecked();
  expect(await storedAccess(admin, RUNNER)).toMatchObject({ accessId: runnerAccessId, enabled: true, readOnly: true, connected: true, version: 4 });
  await page.close();
  await admin.close();
});

test("a disabled access stays disabled after the person's Remove until an administrator removes it", async () => {
  const admin = await administrator.newPage();
  await admin.goto(`${baseUrl}/ui/admin/principals/${USER}`);
  const adminRow = accessPaths(admin).getByRole("row", { name: /^Example Runner/ });
  const enabled = adminRow.getByRole("switch", { name: "Application Example Runner enabled", exact: true });
  await enabled.click();
  await expect(enabled).not.toBeChecked();
  await expect(adminRow).toContainText("Disabled by an administrator");
  // The person can still remove it from their list, which does not lift the restriction.
  const page = await person.newPage();
  await page.goto(`${baseUrl}/ui/account`);
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Runner/ })).toContainText("Disabled by an administrator");
  await removeOwn(page, "Example Runner", true);
  await admin.reload();
  await expect(adminRow).toContainText("Not connected");
  await expect(enabled).not.toBeChecked();
  await expect(adminRow.getByRole("switch", { name: "Application Example Runner read-only", exact: true })).toBeChecked();
  expect(await storedAccess(admin, RUNNER)).toMatchObject({ accessId: runnerAccessId, enabled: false, readOnly: true, connected: false, version: 5 });
  // Connecting is still refused.
  const refused = authorizationRequest(RUNNER);
  await page.goto(refused.url);
  await expect(consent(page).getByRole("heading", { name: "You can’t connect Example Runner", exact: true })).toBeVisible();
  await expect(consent(page).getByText("An administrator disabled your access for this application.", { exact: true })).toBeVisible();
  const back = consent(page).getByRole("button", { name: "Return to Example Runner", exact: true });
  expect((await returnedTo(page, refused, () => back.click())).get("error")).toBe("access_denied");
  // Only the administrator's Remove clears the restriction.
  await adminRow.getByRole("button", { name: "Remove application Example Runner", exact: true }).click();
  const confirm = admin.getByRole("alertdialog", { name: "Remove application access?", exact: true });
  await expect(confirm).toContainText("It is not connected; this clears the settings kept for it, so a later connection starts afresh.");
  await confirm.getByRole("button", { name: "Remove access", exact: true }).click();
  await expect(adminRow).toHaveCount(0);
  // The person connects afresh, unrestricted, as a new access.
  const attempt = authorizationRequest(RUNNER);
  await page.goto(attempt.url);
  await expect(consent(page).getByRole("heading", { name: "Connect Example Runner?", exact: true })).toBeVisible();
  await expect(consent(page)).toContainText("Read and write");
  const approve = consent(page).getByRole("button", { name: "Approve", exact: true });
  const outcome = await returnedTo(page, attempt, () => approve.click());
  const exchange = await tokenRequest(RUNNER, { grant_type: "authorization_code", code: outcome.get("code")!, redirect_uri: RUNNER.callback, code_verifier: attempt.verifier });
  expect(exchange.body).toMatchObject({ principal_id: USER, read_only: false });
  runnerRefreshToken = String(exchange.body.refresh_token);
  const fresh = await storedAccess(admin, RUNNER);
  expect(fresh).toMatchObject({ enabled: true, readOnly: false, connected: true, version: 1 });
  expect(fresh!.accessId).not.toBe(runnerAccessId);
  await page.close();
  await admin.close();
});

test("an application whose level is read-only is shown as fixed, and removing an unrestricted access deletes it", async () => {
  const page = await person.newPage();
  const exchange = await connect(page, NOTES);
  expect(exchange).toMatchObject({ principal_id: USER, read_only: true });
  // The administrator sees the level as fixed, not as a setting.
  const admin = await administrator.newPage();
  await admin.goto(`${baseUrl}/ui/admin/principals/${USER}`);
  const notes = accessPaths(admin).getByRole("row", { name: /^Example Notes/ });
  await expect(notes).toContainText("Application · Level: read-only · 1 live token");
  await expect(notes).toContainText("Fixed by the application’s level");
  await expect(notes.getByRole("switch")).toHaveCount(1);
  // The person removes it; nothing restricted it, so the confirmation says no more and the row is gone for everyone.
  await page.goto(`${baseUrl}/ui/account`);
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Notes/ }).getByRole("cell")).toContainText(["Read-only", "Connected"]);
  await removeOwn(page, "Example Notes", false);
  await expect(applicationsSection(page).getByRole("row", { name: /^Example Runner/ })).toBeVisible();
  expect(await tokenRequest(NOTES, { grant_type: "refresh_token", refresh_token: String(exchange.refresh_token) })).toEqual({ status: 400, body: { error: "invalid_grant" } });
  await admin.reload();
  await expect(accessPaths(admin).getByRole("row", { name: /^Example Runner/ })).toBeVisible();
  await expect(notes).toHaveCount(0);
  await page.close();
  await admin.close();
});

test("an auditor reads a person's application access without controls", async ({ browser }) => {
  const admin = await administrator.newPage();
  await admin.goto(`${baseUrl}/ui/admin/principals`);
  await manage(admin, "/v1/admin/principals", { method: "POST", body: { principalId: "sam", kind: "user", displayName: "Sam Example" } });
  await manage(admin, "/v1/admin/principals/sam/login-methods/local-password/enable", { method: "POST", body: { password: USER_PASSWORD, mustChangePassword: false, acknowledgeSeparateSignIn: true } });
  await manage(admin, "/v1/admin/principals/sam/access", { method: "PATCH", body: { role: "auditor" } });
  await admin.close();
  const context = await newContext(browser);
  const auditor = await context.newPage();
  expect(await signIn(auditor, "sam", USER_PASSWORD)).not.toBeNull();
  await auditor.goto(`${baseUrl}/ui/admin/principals/${USER}`);
  const row = accessPaths(auditor).getByRole("row", { name: /^Example Runner/ });
  await expect(row).toContainText("Application · Level: read and write · 1 live token");
  await expect(row.getByRole("cell")).toHaveText(["Connected", "Enabled", "Full access", "1", ""]);
  await expect(accessPaths(auditor).getByRole("switch")).toHaveCount(0);
  await expect(accessPaths(auditor).getByRole("button")).toHaveCount(0);
  await context.close();
});

test("an account switched under an open request is shown before anything is sent, and a refused decision is not replayed", async ({ browser }) => {
  // "sam" exists since the auditor test. This browser starts as Alex.
  const context = await newContext(browser);
  const page = await context.newPage();
  const admin = await administrator.newPage();
  await admin.goto(`${baseUrl}/ui/admin/principals`);
  const accessOf = (principal: string) => manage<{ access: ApplicationAccess[] }>(admin, `/v1/admin/principals/${principal}/application-access`).then((result) => result.access.filter((item) => item.applicationId === NOTES.id));
  /** The account each decision named, as the page sent it. */
  const decisions: unknown[] = [];
  page.on("request", (request) => { if (request.url().endsWith("/decision")) decisions.push(request.postDataJSON().principalId); });
  const visited: string[] = [];
  page.on("request", (request) => { if (request.url().startsWith("https://")) visited.push(request.url()); });
  const warning = "You are now signed in as a different account than this page showed. Nothing was sent. Check “Signed in as” before you answer.";

  // 1. The cookie changes while the page shows Alex; the page checks before it sends.
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const first = authorizationRequest(NOTES);
  await page.goto(first.url);
  await expect(consent(page)).toContainText("Alex Example · alex");
  expect(await signIn(page, "sam", USER_PASSWORD)).not.toBeNull();
  await consent(page).getByRole("button", { name: "Approve", exact: true }).click();
  await expect(consent(page)).toContainText("Sam Example · sam");
  await expect(consent(page).getByRole("status")).toHaveText(warning);
  expect(decisions).toEqual([]);

  // 2. The cookie changes between that check and the decision: the Broker refuses Alex's CSRF token under Sam's session.
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const second = authorizationRequest(NOTES);
  await page.goto(second.url);
  await expect(consent(page)).toContainText("Alex Example · alex");
  await page.route("**/v1/applications/authorizations/*/decision", async (route) => {
    // Sign in as Sam in the same browser; the request continues with the cookie the browser holds now.
    expect(await signIn(page, "sam", USER_PASSWORD)).not.toBeNull();
    await route.continue();
  }, { times: 1 });
  const answered = page.waitForResponse((response) => response.url().endsWith("/decision"));
  await consent(page).getByRole("button", { name: "Approve", exact: true }).click();
  const refusal = await answered;
  expect(refusal.status()).toBe(403);
  expect(await refusal.json()).toMatchObject({ ok: false, reasonCode: "csrf_invalid" });
  await expect(consent(page)).toContainText("Sam Example · sam");
  await expect(consent(page).getByRole("status")).toHaveText(warning);
  expect(decisions).toEqual([USER]);
  // Nobody was connected and the browser went nowhere.
  expect(visited).toEqual([]);
  expect(await accessOf("sam")).toEqual([]);
  expect(await accessOf(USER)).toEqual([]);

  // 3. The same race, but the decision arrives with Sam's own valid CSRF token: only the account it names stops it.
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const third = authorizationRequest(NOTES);
  await page.goto(third.url);
  await expect(consent(page)).toContainText("Alex Example · alex");
  await page.route("**/v1/applications/authorizations/*/decision", async (route) => {
    const sam = await signIn(page, "sam", USER_PASSWORD);
    expect(sam).not.toBeNull();
    // The page's decision, unchanged, reaches the real Broker under Sam's session: Sam's cookie and Sam's CSRF token.
    const request = route.request();
    const response = await page.request.post(request.url(), {
      headers: { Origin: baseUrl, "Content-Type": "application/json", "X-Agent-Access-Request-Id": randomUUID(), [sam!.csrfHeader]: sam!.csrfToken },
      data: request.postData()!
    });
    await route.fulfill({ response });
  }, { times: 1 });
  const conflicted = page.waitForResponse((response) => response.url().endsWith("/decision"));
  await consent(page).getByRole("button", { name: "Approve", exact: true }).click();
  const conflict = await conflicted;
  expect(await conflict.json()).toMatchObject({ ok: false, reasonCode: "version_conflict" });
  expect(conflict.status()).toBe(409);
  await expect(consent(page)).toContainText("Sam Example · sam");
  await expect(consent(page).getByRole("status")).toHaveText(warning);
  expect(decisions).toEqual([USER, USER]);
  expect(visited).toEqual([]);
  expect(await accessOf("sam")).toEqual([]);
  expect(await accessOf(USER)).toEqual([]);
  // Sam's own explicit answer on the page that names Sam is what counts; the refused request stayed pending.
  const cancel = consent(page).getByRole("button", { name: "Cancel", exact: true });
  expect((await returnedTo(page, third, () => cancel.click())).get("error")).toBe("access_denied");
  expect(decisions).toEqual([USER, USER, "sam"]);
  expect(await accessOf("sam")).toEqual([]);
  await admin.close();
  await context.close();
});

test("a reload that narrows the registration ends its tokens, and a request for a removed redirect address is invalid", async () => {
  // Two requests are waiting for the person's answer when the operator changes the registration.
  const approving = await person.newPage();
  await approving.goto(authorizationRequest(RUNNER).url);
  await expect(consent(approving).getByRole("heading", { name: "Connect Example Runner?", exact: true })).toBeVisible();
  const cancelling = await person.newPage();
  await cancelling.goto(authorizationRequest(RUNNER).url);
  await expect(consent(cancelling).getByRole("heading", { name: "Connect Example Runner?", exact: true })).toBeVisible();
  const visited: string[] = [];
  for (const page of [approving, cancelling]) page.on("request", (request) => { if (request.url().startsWith("https://")) visited.push(request.url()); });
  // The level becomes read-only and the redirect address is replaced.
  await writeConfig({ runnerCallback: "https://runner.example.test/auth/broker/moved", runnerConnect: "read_only" });
  const admin = await administrator.newPage();
  const problems = guardPage(admin);
  // Check the values from the portal's own status reads, including the refresh after reload.
  const statusUrl = `${baseUrl}/v1/admin/config/status`;
  async function expectRuntime(response: PlaywrightResponse) {
    expect(response.ok()).toBe(true);
    const { nodeId, generation, policyGeneration } = (await response.json()).result as ConfigStatusResult;
    const runtime = admin.getByRole("region", { name: "Runtime", exact: true });
    const value = (label: string) => runtime.getByText(label, { exact: true }).locator("xpath=following-sibling::dd[1]");
    await expect(value("Node ID")).toHaveText(nodeId);
    await expect(value("Generation")).toHaveText(String(generation));
    await expect(value("Policy generation")).toHaveText(String(policyGeneration));
    return { nodeId, generation, policyGeneration };
  }
  const initialStatus = admin.waitForResponse(statusUrl);
  await admin.goto(`${baseUrl}/ui/admin/system`);
  const before = await expectRuntime(await initialStatus);
  const storage = admin.getByRole("region", { name: "PostgreSQL cache and connections" });
  await expect(storage).toContainText("Request cache");
  await expect(storage).toContainText(/\d+ of \d+ allocated/);
  await expect(storage).toContainText("Policy and imports");
  await expect(storage).not.toContainText("New requests requiring this policy are refused");
  await admin.getByRole("button", { name: "Reload config", exact: true }).click();
  const refreshedStatus = admin.waitForResponse(statusUrl);
  await admin.getByRole("alertdialog", { name: "Reload broker configuration?", exact: true }).getByRole("button", { name: "Reload config", exact: true }).click();
  // The reload reports the write-capable token it ended.
  await expect(admin.getByText("Config reloaded · generation 2. Ended application tokens: example-runner 1 (registration narrowed)", { exact: true })).toBeVisible();
  await expect(admin.getByRole("region", { name: "Last reload", exact: true })).toContainText("Applied");
  await expect(storage).toContainText("Ordinary data pool");
  const after = await expectRuntime(await refreshedStatus);
  expect(after).toEqual({ ...before, generation: before.generation + 1 });
  // Neither answer returns the browser to the address the operator removed.
  await consent(approving).getByRole("button", { name: "Approve", exact: true }).click();
  await expect(consent(approving).getByRole("heading", { name: "This request is no longer valid", exact: true })).toBeVisible();
  await consent(cancelling).getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(consent(cancelling).getByRole("heading", { name: "This request is no longer valid", exact: true })).toBeVisible();
  await expect(consent(cancelling).getByRole("button")).toHaveCount(0);
  await cancelling.reload();
  await expect(consent(cancelling).getByRole("heading", { name: "This request is no longer valid", exact: true })).toBeVisible();
  expect(visited).toEqual([]);
  // The access stays connected with no live token, at the new fixed level; its refresh token now mints read-only tokens.
  await admin.goto(`${baseUrl}/ui/admin/principals/${USER}`);
  const row = accessPaths(admin).getByRole("row", { name: /^Example Runner/ });
  await expect(row).toContainText("Application · Level: read-only · 0 live tokens");
  await expect(row).toContainText("Connected");
  await expect(row).toContainText("Fixed by the application’s level");
  const refreshed = await tokenRequest(RUNNER, { grant_type: "refresh_token", refresh_token: runnerRefreshToken });
  expect(refreshed.status).toBe(200);
  expect(refreshed.body).toMatchObject({ principal_id: USER, read_only: true });
  expect(problems).toEqual([]);
  await approving.close();
  await cancelling.close();
  await admin.close();
});

// The request ID is in the page's address. The Broker serves portal documents
// with `Referrer-Policy: no-referrer`; without it the browser would send that
// address as the Referer of the page's own asset and API requests.
test("the request ID never travels in a Referer header", async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const attempt = authorizationRequest(NOTES);
  const referers: { url: string; referer: string }[] = [];
  page.on("request", (request) => {
    const referer = request.headers().referer;
    if (referer) referers.push({ url: request.url(), referer });
  });
  const requested: string[] = [];
  page.on("request", (request) => requested.push(new URL(request.url()).pathname));
  await page.goto(attempt.url);
  await expect(consent(page).getByRole("heading", { name: "Connect Example Notes?", exact: true })).toBeVisible();
  const consentUrl = page.url();
  const requestId = new URL(consentUrl).pathname.split("/").pop()!;
  expect(requestId).toMatch(/^[A-Za-z0-9_-]{43}$/);
  // Opened directly, then reloaded: the document, its assets and its API calls.
  const opened = await page.goto(consentUrl);
  expect.soft(opened!.headers()["referrer-policy"], "the portal document's Referrer-Policy").toBe("no-referrer");
  await expect(consent(page).getByRole("heading", { name: "Connect Example Notes?", exact: true })).toBeVisible();
  const reloaded = await page.reload();
  expect.soft(reloaded!.headers()["referrer-policy"], "the reloaded portal document's Referrer-Policy").toBe("no-referrer");
  await expect(consent(page).getByRole("heading", { name: "Connect Example Notes?", exact: true })).toBeVisible();
  // The final navigation to the application's redirect address.
  const cancel = consent(page).getByRole("button", { name: "Cancel", exact: true });
  await returnedTo(page, attempt, () => cancel.click());
  // The page did load assets and call the API, and the application's address was reached.
  expect(requested.some((pathname) => pathname.startsWith("/ui/assets/"))).toBe(true);
  expect(requested).toContain(`/v1/applications/authorizations/${requestId}`);
  expect(requested).toContain(`/v1/applications/authorizations/${requestId}/decision`);
  expect(requested).toContain(new URL(NOTES.callback).pathname);
  const leaked = referers.filter((entry) => entry.referer.includes(requestId)).map((entry) => new URL(entry.url).pathname.replace(requestId, "<request>"));
  expect([...new Set(leaked)], "requests whose Referer carried the request ID").toEqual([]);
  await context.close();
});

test("an installed application's approval shows its local return host and returns the code to the program", async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const attempt = authorizationRequest(EDITOR);
  await page.goto(attempt.url);
  const review = consent(page);
  await expect(review.getByRole("heading", { name: "Connect Example Editor?", exact: true })).toBeVisible();
  await expect(review).not.toContainText("not listed");
  await expect(review.getByText("To a program on this computer (127.0.0.1)", { exact: true })).toBeVisible();
  await expect(review.getByText(APPROVAL_WARNING, { exact: true })).toBeVisible();
  await expect(review.getByText("Client address", { exact: true })).toHaveCount(0);
  await expect(review).toContainText("Alex Example · alex");
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expect(page.getByRole("link")).toHaveCount(0);
  await expect(review).not.toContainText("43117");
  await expect(review).not.toContainText("/editor/oauth-return");
  await expect(review).not.toContainText(new URL(page.url()).pathname.split("/").pop()!);
  const exchange = await approveAndExchange(page, attempt);
  expect(exchange).toMatchObject({ token_type: "Bearer", scope: "broker", principal_id: USER });
  expect(await mcpStatus(exchange.access_token)).toBe(405);
  await context.close();
});

test("a listed installed application shows its HTTPS return host and Account removes its two sign-ins separately", async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const aggregate = `${baseUrl}/mcp`;
  const service = `${baseUrl}/mcp/example-service`;
  const attempt = authorizationRequest(ASSISTANT, `${aggregate}?outputSchemas=on`);
  await page.goto(attempt.url);
  const review = consent(page);
  await expect(review.getByRole("heading", { name: "Connect Example Assistant?", exact: true })).toBeVisible();
  await expect(review).not.toContainText("not listed");
  await expect(review.getByText("assistant.example.test", { exact: true })).toBeVisible();
  await expect(review.getByText(ASSISTANT.clientAddress!, { exact: true })).toBeVisible();
  await expect(review.getByText(APPROVAL_WARNING, { exact: true })).toBeVisible();
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expect(page.getByRole("link")).toHaveCount(0);
  await expect(review).not.toContainText("/desktop/oauth-return");
  await expect(review).not.toContainText("desktop-fixture");
  await expect(review).not.toContainText(new URL(page.url()).pathname.split("/").pop()!);
  const first = await approveAndExchange(page, attempt);
  const second = await connect(page, ASSISTANT, service);
  for (const exchange of [first, second]) expect(await mcpStatus(exchange.access_token)).toBe(405);

  await page.goto(`${baseUrl}/ui/account`);
  const row = applicationsSection(page).getByRole("row", { name: /^Example Assistant/ });
  await expect(row.getByRole("button", { name: "Remove Example Assistant", exact: true })).toBeVisible();
  const list = await signIns(row, ASSISTANT);
  await expect(list.getByRole("listitem")).toHaveCount(2);
  for (const resource of [aggregate, service]) {
    const item = list.getByRole("listitem").filter({ has: page.getByText(resource, { exact: true }) });
    await expect(item.getByText(ASSISTANT.clientAddress!, { exact: true })).toBeVisible();
    await expect(item).toContainText("Created");
    await expect(item).toContainText("Last used");
    await expect(item).toContainText("Renewal deadline");
    await expect(item.locator("time[datetime]")).toHaveCount(3);
  }
  await expect(list).not.toContainText("outputSchemas=on");

  await removeSignIn(page, list, service);
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(aggregate, { exact: true })).toBeVisible();
  expect(await refreshApplication(ASSISTANT, second.refresh_token)).toEqual({ status: 400, body: { error: "invalid_grant" } });
  expect(await mcpStatus(second.access_token)).toBe(401);
  expect(await mcpStatus(first.access_token)).toBe(405);

  await removeSignIn(page, list, aggregate);
  await expect(row).toHaveCount(0);
  expect(await refreshApplication(ASSISTANT, first.refresh_token)).toEqual({ status: 400, body: { error: "invalid_grant" } });
  expect(await mcpStatus(first.access_token)).toBe(401);
  await context.close();
});

test("Access paths lists installed sign-ins for an auditor and lets an administrator remove one", async ({ browser }) => {
  const context = await newContext(browser);
  const page = await context.newPage();
  expect(await signIn(page, USER, USER_PASSWORD)).not.toBeNull();
  const firstAddress = `${baseUrl}/mcp/example-first`;
  const secondAddress = `${baseUrl}/mcp/example-second`;
  const first = await connect(page, ASSISTANT, firstAddress);
  const second = await connect(page, ASSISTANT, secondAddress);

  const admin = await administrator.newPage();
  await admin.goto(`${baseUrl}/ui/admin/principals`);
  await manage(admin, "/v1/admin/principals", { method: "POST", body: { principalId: "taylor", kind: "user", displayName: "Taylor Example" } });
  await manage(admin, "/v1/admin/principals/taylor/login-methods/local-password/enable", { method: "POST", body: { password: USER_PASSWORD, mustChangePassword: false, acknowledgeSeparateSignIn: true } });
  await manage(admin, "/v1/admin/principals/taylor/access", { method: "PATCH", body: { role: "auditor" } });

  const auditorContext = await newContext(browser);
  const auditor = await auditorContext.newPage();
  expect(await signIn(auditor, "taylor", USER_PASSWORD)).not.toBeNull();
  const accessPage = `${baseUrl}/ui/admin/principals/${USER}`;
  await auditor.goto(accessPage);
  const auditList = await signIns(accessPaths(auditor).getByRole("row", { name: /^Example Assistant/ }), ASSISTANT);
  await expect(auditList.getByRole("listitem")).toHaveCount(2);
  await expect(auditList.getByText(firstAddress, { exact: true })).toBeVisible();
  await expect(auditList.getByText(secondAddress, { exact: true })).toBeVisible();
  await expect(auditList.getByRole("button")).toHaveCount(0);
  await auditorContext.close();

  await admin.goto(accessPage);
  const row = accessPaths(admin).getByRole("row", { name: /^Example Assistant/ });
  await expect(row.getByRole("switch", { name: "Application Example Assistant enabled", exact: true })).toBeChecked();
  await expect(row.getByRole("switch", { name: "Application Example Assistant read-only", exact: true })).not.toBeChecked();
  await expect(row.getByRole("button", { name: "Remove application Example Assistant", exact: true })).toBeVisible();
  const list = await signIns(row, ASSISTANT);
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByText(ASSISTANT.clientAddress!, { exact: true })).toHaveCount(2);
  await removeSignIn(admin, list, firstAddress);
  await expect(list.getByRole("listitem")).toHaveCount(1);
  await expect(list.getByText(secondAddress, { exact: true })).toBeVisible();
  await expect(row).toContainText("Connected");
  expect(await refreshApplication(ASSISTANT, first.refresh_token)).toEqual({ status: 400, body: { error: "invalid_grant" } });
  expect(await mcpStatus(first.access_token)).toBe(401);
  expect(await mcpStatus(second.access_token)).toBe(405);
  await admin.close();
  await context.close();
});

test("unlisted programs sign in over MCP and each sign-in can be removed from Account or Access paths", async ({ browser }) => {
  const admin = await administrator.newPage();
  const context = await newContext(browser);
  const page = await context.newPage();
  const problems = guardPage(page);
  const account = `${baseUrl}/ui/account`;
  const adminAccess = `${baseUrl}/ui/admin/principals/${UNLISTED_USER}`;
  const resource = `${baseUrl}/mcp/fake`;
  const runner = { runnerCallback: RUNNER.callback, runnerConnect: "read_write" as const };

  await test.step("show the empty Applications section when only unlisted programs can sign in", async () => {
    await admin.goto(`${baseUrl}/ui/admin/principals`);
    await writeConfig({ ...runner, registrations: "none", unlistedEnabled: true });
    await manage(admin, "/v1/admin/config/reload", { method: "POST" });
    await manage(admin, "/v1/admin/principals", { method: "POST", body: { principalId: UNLISTED_USER, kind: "user", displayName: "Jamie Example" } });
    await manage(admin, `/v1/admin/principals/${UNLISTED_USER}/login-methods/local-password/enable`, { method: "POST", body: { password: USER_PASSWORD, mustChangePassword: false, acknowledgeSeparateSignIn: true } });
    await manage(admin, "/v1/admin/policy/resources", {
      method: "POST",
      body: { id: "unlisted-read-fixture", resourceType: "fake_project", selector: { kind: "exact", value: "TEST" }, allowedExecutionContexts: ["default"] }
    });
    await manage(admin, "/v1/admin/policy/grants", {
      method: "POST",
      body: {
        grantId: "unlisted-read-fixture", subjects: [`user:${UNLISTED_USER}`], service: "fake", actions: ["echo"],
        credentialMode: "service", executionContexts: ["default"], resources: { resourceIds: ["unlisted-read-fixture"], resourceGroupIds: [] }, status: "active"
      }
    });
    expect(await signIn(page, UNLISTED_USER, USER_PASSWORD)).not.toBeNull();
    await page.goto(account);
    await expect(applicationsSection(page).getByRole("heading", { name: "No applications connected", exact: true })).toBeVisible();
  });

  const clients = await test.step("discover MCP sign-in, approve both programs, list and read tools, and renew", async () => {
    const metadata = await discoverMcpAuthorization(resource);
    const signedIn = [];
    for (const client of UNLISTED_CLIENTS) {
      const attempt = authorizationRequest(client, resource, metadata.authorization_endpoint);
      await page.goto(attempt.url);
      const review = consent(page);
      await expect(review.getByRole("heading", { name: "Connect a program that is not listed?", exact: true })).toBeVisible();
      const consentUrl = page.url();
      const requestId = new URL(consentUrl).pathname.split("/").pop()!;
      expect(requestId).toMatch(/^[A-Za-z0-9_-]{43}$/);
      await expect(review.getByText("Your administrator has not listed this program.", { exact: false })).toBeVisible();
      await expect(review.getByText("Client ID (not verified)", { exact: true })).toBeVisible();
      await expect(review.getByText("The program gave the Broker this ID. The Broker cannot check it.", { exact: false })).toBeVisible();
      await expect(review.getByText(clientId(client), { exact: true })).toBeVisible();
      await expect(review.getByText("Client address", { exact: true })).toHaveCount(0);
      if (client.clientAddress) await expect(review.getByText(new URL(client.clientAddress).hostname, { exact: true })).toHaveCount(0);
      const callback = new URL(client.callback);
      await expect(review.getByText(`To a program on this computer (${callback.hostname})`, { exact: true })).toBeVisible();
      await expect(review.getByText(APPROVAL_WARNING, { exact: true })).toBeVisible();
      await expect(review).toContainText("Jamie Example · jamie");
      await expect(review).toContainText("Read-only");
      await expect(page.getByRole("navigation")).toHaveCount(0);
      await expect(page.getByRole("link")).toHaveCount(0);
      for (const hidden of [UNLISTED.name, UNLISTED.id, callback.port, callback.pathname, callback.search, attempt.state, requestId]) {
        await expect(review).not.toContainText(hidden);
      }

      const decided = page.waitForRequest((request) => request.url().endsWith(`/authorizations/${requestId}/decision`));
      const first = await approveAndExchange(page, attempt, metadata.token_endpoint);
      expect((await decided).postDataJSON()).toEqual({ decision: "approve", principalId: UNLISTED_USER });
      expect(first).toMatchObject({ token_type: "Bearer", scope: "broker", principal_id: UNLISTED_USER, read_only: true });
      await exerciseMcpRead(resource, first.access_token);
      const renewed = await refreshApplication(client, first.refresh_token, metadata.token_endpoint);
      expect(renewed.status).toBe(200);
      expect(renewed.body).toMatchObject({ token_type: "Bearer", scope: "broker", principal_id: UNLISTED_USER, read_only: true });
      expect(renewed.body.refresh_token === first.refresh_token).toBe(false);
      expect(await mcpStatus(renewed.body.access_token)).toBe(405);
      signedIn.push({ client, tokens: renewed.body });

      await page.goto(consentUrl);
      await expect(review.getByRole("heading", { name: "This request is no longer valid", exact: true })).toBeVisible();
      await expect(review.getByRole("button")).toHaveCount(0);
    }
    return signedIn;
  });

  await test.step("remove each client separately from the person's Account", async () => {
    await page.goto(account);
    const row = applicationsSection(page).getByRole("row", { name: /^Unlisted applications/ });
    await expect(row.getByRole("rowheader")).toContainText(UNLISTED.name);
    await expect(row.getByRole("button", { name: `Remove ${UNLISTED.name}`, exact: true })).toBeVisible();
    const list = await signIns(row, UNLISTED);
    await expect(list.getByRole("listitem")).toHaveCount(2);
    for (const { client } of clients) {
      const item = signInItem(page, list, clientId(client));
      await expect(item.getByText(clientId(client), { exact: true })).toBeVisible();
      await expect(item.getByText(resource, { exact: true })).toBeVisible();
      await expect(item).toContainText("Client ID (not verified)");
      await expect(item).not.toContainText("Client address");
      await expect(item).toContainText("Renewal deadline");
      await expect(item.locator("time[datetime]")).toHaveCount(3);
    }
    const [first, last] = clients;
    await removeSignIn(page, list, clientId(first.client), false);
    await expect(list.getByRole("listitem")).toHaveCount(1);
    await expect(signInItem(page, list, clientId(last.client))).toBeVisible();
    expect(await refreshApplication(first.client, first.tokens.refresh_token)).toEqual({ status: 400, body: { error: "invalid_grant" } });
    expect(await mcpStatus(first.tokens.access_token)).toBe(401);
    expect(await mcpStatus(last.tokens.access_token)).toBe(405);

    await removeSignIn(page, list, clientId(last.client), true);
    await expect(row).toHaveCount(0);
    await expect(applicationsSection(page).getByRole("heading", { name: "No applications connected", exact: true })).toBeVisible();
    expect(await refreshApplication(last.client, last.tokens.refresh_token)).toEqual({ status: 400, body: { error: "invalid_grant" } });
    expect(await mcpStatus(last.tokens.access_token)).toBe(401);
  });

  await test.step("an administrator removes one sign-in and the remaining one stays named when switched off", async () => {
    const [addressed, typed] = UNLISTED_CLIENTS;
    const first = await connect(page, addressed, resource);
    const last = await connect(page, typed, resource);
    await admin.goto(adminAccess);
    const adminRow = accessPaths(admin).getByRole("row", { name: /^Unlisted applications/ });
    await expect(adminRow).toContainText("Application · Level: read-only · 2 live tokens");
    const adminList = await signIns(adminRow, UNLISTED);
    await expect(adminList.getByRole("listitem")).toHaveCount(2);
    for (const client of UNLISTED_CLIENTS) {
      await expect(signInItem(admin, adminList, clientId(client))).toContainText("Client ID (not verified)");
    }
    await removeSignIn(admin, adminList, clientId(addressed), false);
    await expect(signInItem(admin, adminList, clientId(typed))).toBeVisible();
    expect(await refreshApplication(addressed, first.refresh_token)).toEqual({ status: 400, body: { error: "invalid_grant" } });
    expect(await mcpStatus(first.access_token)).toBe(401);
    expect(await mcpStatus(last.access_token)).toBe(405);

    // Keep a separate registration so the application routes still exist.
    await writeConfig({ ...runner, registrations: "notes", unlistedEnabled: false });
    await manage(admin, "/v1/admin/config/reload", { method: "POST" });
    await admin.reload();
    await page.goto(account);
    const ownRow = applicationsSection(page).getByRole("row", { name: /^Unlisted applications/ });
    await expect(ownRow.getByRole("cell", { name: "Not available", exact: true })).toBeVisible();
    for (const row of [ownRow, adminRow]) {
      await expect(row).toContainText("Connecting turned off");
      await expect(row).not.toContainText(UNLISTED.id);
      const list = await signIns(row, UNLISTED);
      await expect(list.getByText(clientId(typed), { exact: true })).toBeVisible();
      await expect(list).toContainText("0 live tokens");
    }
    expect(await storedAccess(admin, UNLISTED, UNLISTED_USER)).toMatchObject({
      applicationName: UNLISTED.name, clientType: "public", connect: "none", connected: true, liveTokenCount: 0
    });
    expect(await mcpStatus(last.access_token)).toBe(401);
    expect(await refreshApplication(typed, last.refresh_token)).toEqual({ status: 400, body: { error: "invalid_client" } });
    for (const client of UNLISTED_CLIENTS) {
      const response = await page.goto(authorizationRequest(client).url);
      expect(response?.status()).toBe(400);
      await expect(page.getByRole("heading", { name: "Authorization request refused", exact: true })).toBeVisible();
      await expect(page.getByText(clientId(client), { exact: true })).toHaveCount(client.clientAddress ? 1 : 0);
    }
  });

  expect(problems).toEqual([]);
  await admin.close();
  await context.close();
});
