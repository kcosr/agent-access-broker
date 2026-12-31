import { expect, test, type Page, type Locator } from "@playwright/test";
import { createHash } from "node:crypto";
import type { ImportAuthentication, ImportDefinition, ImportPreviewResult } from "../src/import-types";
import { ADMIN_SESSION } from "./support/command-import-api";
import { servePortalAssets, type PortalAssets } from "./support/portal-assets";
import { GATEWAY_BINDING } from "../unit/gateway-import.fixture";

// Mocked management contracts for source choice and uncertain upload recovery.
// imports-openapi-upload-live.spec.ts exercises real retained-source discovery and grants.
let assets: PortalAssets;
test.beforeAll(async () => { assets = await servePortalAssets(); });
test.afterAll(async () => { await assets.close(); });
const raw = '\n {"swagger":"2.0","info":{"title":"café","version":"1"},"paths":{}}\n';
const file = (name = "inventory.json", text = raw) => ({ name, mimeType: "application/json", buffer: Buffer.from(text) });

function draft(definition: ImportDefinition): ImportPreviewResult {
  return {
    catalogRevision: 4, operatorAllowed: true, importAuthentication: [], affectedGrants: [], affectedGrantsByAction: {}, preview: null,
    scopedMcp: definition.adapterKind === "openapi_gateway" ? null : { ready: false, issues: [{ code: "service_unavailable", actions: [] }], truncated: false }, scopedMcpWarnings: [],
    service: { definition, status: "draft", version: 1, actions: [], slotVersions: {}, credentialInputs: {}, createdAt: "", updatedAt: "", createdBy: "admin", updatedBy: "admin" }
  };
}

async function mockApi(page: Page, gateway = false) {
  const api = {
    current: null as ImportPreviewResult | null,
    session: { ...ADMIN_SESSION },
    authentication: [] as ImportAuthentication[],
    operatorEnabled: true,
    binding: { ...GATEWAY_BINDING },
    availableKinds: gateway ? ["openapi_gateway"] : ["openapi_http"],
    created: [] as ImportDefinition[],
    uploads: [] as { body: Buffer; query: URLSearchParams; headers: Record<string, string> }[],
    failNext: "" as "" | "reject" | "lost" | "conflict",
    events: [] as string[],
    reads: 0,
    errors: [] as string[]
  };
  page.on("pageerror", (error) => api.errors.push(error.message));
  await page.route("**/v1/**", async (route) => {
    const request = route.request(), url = new URL(request.url()), method = request.method(), pathname = url.pathname;
    let result: unknown = [];
    if (pathname === "/v1/auth/session") result = api.session;
    else if (pathname === "/v1/resource-types" || pathname === "/v1/me") {
      await route.fulfill({ json: pathname === "/v1/me" ? { principal: api.session.principal, serviceLimits: [] } : { resourceTypes: [] } });
      return;
    } else if (pathname === "/v1/admin/imports") {
      if (method === "POST") {
        const definition = request.postDataJSON() as ImportDefinition;
        api.created.push(definition);
        api.current = draft(definition);
        result = api.current;
      } else result = { catalogRevision: api.current?.catalogRevision ?? 4, operatorEnabled: api.operatorEnabled, gatewayBindings: gateway ? [{ ...api.binding, available: api.binding.available && !api.current }] : [], availableKinds: api.availableKinds, commandImports: [], importAuthentication: api.authentication, services: api.current ? [api.current.service] : [] };
    } else if (pathname === "/v1/admin/imports/inventory/document" && method === "PUT") {
      api.events.push("upload");
      const body = request.postDataBuffer()!;
      api.uploads.push({ body, query: url.searchParams, headers: request.headers() });
      const failure = api.failNext;
      api.failNext = "";
      if (failure === "reject") {
        await route.fulfill({ status: 400, json: { ok: false, error: { message: "Document was refused by the Broker" } } });
        return;
      }
      const current = api.current!;
      if (failure === "conflict") {
        current.service.version++;
        current.catalogRevision++;
        current.service.document = { filename: "colleague.json", byteLength: 100, sha256: "c".repeat(64) };
        current.service.definition.connectionSettings.securityScheme = "colleagueAuth";
      }
      if (url.searchParams.get("expectedVersion") !== String(current.service.version) || url.searchParams.get("expectedCatalogRevision") !== String(current.catalogRevision)) {
        await route.fulfill({ status: 409, json: { ok: false, error: { message: "Import changed; reload current state" } } });
        return;
      }
      current.service.version++;
      current.catalogRevision++;
      current.service.document = { filename: url.searchParams.get("filename")!, byteLength: body.length, sha256: createHash("sha256").update(body).digest("hex") };
      current.preview = { service: "inventory", serviceVersion: current.service.version, catalogRevision: current.catalogRevision, configRevision: "config", credentialVersions: {}, manifestHash: "manifest", createdAt: "", expiresAt: "", createdBy: "admin", manifest: { protocolVersion: "2.0", metadata: {}, tools: [] } };
      if (failure === "lost") { await route.abort("connectionreset"); return; }
      result = current;
    } else if (pathname === "/v1/admin/imports/inventory/preview") { api.reads++; api.events.push("read"); result = api.current; }
    else if (pathname === "/v1/admin/imports/inventory/discover") result = api.current;
    else if (pathname === "/v1/admin/policy/catalog") result = { services: [], resources: [], resourceGroups: [], executionContexts: { allowedValues: ["internal"], defaultContext: "internal", contextRequired: false }, subjects: { users: [], groups: [], anonymous: false } };
    else if (pathname === "/v1/admin/policy/status") result = { policyGeneration: 1, writable: true, authority: "managed", counts: { active: 0, disabled: 0, deleted: 0 }, managementScope: { kind: "global" } };
    else if (pathname.endsWith("/audit/options")) result = { services: [] };
    else if (pathname.endsWith("/audit/events")) result = { records: [], nextCursor: null };
    await route.fulfill({ json: { ok: true, result } });
  });
  return api;
}

async function openCreate(page: Page, gateway = false): Promise<Locator> {
  await page.goto(`${assets.baseUrl}/ui/admin/catalog?import=1`);
  const dialog = page.getByRole("dialog", { name: "Import service", exact: true });
  if (gateway) {
    await dialog.getByLabel("Approved gateway binding", { exact: true }).selectOption("inventory");
    await dialog.getByLabel("Upstream authentication", { exact: true }).selectOption("anonymous");
  } else {
    await dialog.getByLabel("Service ID").fill("inventory");
    await dialog.getByLabel("API base URL").fill("https://api.example.test/v1");
  }
  await dialog.getByLabel("Display name").fill("Inventory");
  return dialog;
}

async function reconnect(page: Page) {
  await page.clock.setFixedTime(new Date(await page.evaluate(() => Date.now()) + 120_000));
  await page.evaluate(() => { window.dispatchEvent(new Event("offline")); window.dispatchEvent(new Event("online")); });
}

test("new import waits for the available types before accepting a service ID", async ({ page }) => {
  const api = await mockApi(page);
  let release!: () => void;
  const settings = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/v1/admin/imports", async (route) => {
    await settings;
    await route.fallback();
  });
  const dialog = page.getByRole("dialog", { name: "Import service", exact: true });
  try {
    await page.goto(`${assets.baseUrl}/ui/admin/catalog?import=1`);
    await expect(dialog).toBeVisible();
    await expect(dialog.getByLabel("Service ID")).toHaveCount(0);
    await expect(dialog.getByRole("status")).toHaveText("Loading import settings…");
  } finally {
    release();
  }
  await dialog.getByLabel("Service ID").fill("inventory");
  await dialog.getByLabel("Display name").fill("Inventory");
  await dialog.getByLabel("API base URL").fill("https://api.example.test/v1");
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
  await dialog.getByRole("button", { name: "Create draft" }).click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  expect(api.created).toMatchObject([{ service: "inventory", adapterKind: "openapi_http" }]);
  expect(api.uploads).toHaveLength(1);
  expect(api.errors).toEqual([]);
});

test("new import lets the administrator close and retry unavailable settings from the sidebar", async ({ page }) => {
  const api = await mockApi(page);
  let release!: () => void;
  const settings = new Promise<void>((resolve) => { release = resolve; });
  let retryDone!: () => void;
  const retrySettings = new Promise<void>((resolve) => { retryDone = resolve; });
  let failures = 0;
  await page.route("**/v1/admin/imports", async (route) => {
    await (failures ? retrySettings : settings);
    await route.fulfill({ status: 503, json: { ok: false, error: { message: `Settings unavailable (${++failures})` } } });
  }, { times: 2 });
  const open = page.getByRole("complementary", { name: "Catalog" }).getByRole("button", { name: "Import service", exact: true });
  const dialog = page.getByRole("dialog", { name: "Import service", exact: true });
  try {
    await page.goto(`${assets.baseUrl}/ui/admin/catalog`);
    await open.click();
    await expect(dialog.getByRole("status")).toHaveText("Loading import settings…");
    await expect(dialog.getByLabel("Service ID")).toHaveCount(0);
  } finally {
    release();
  }
  await expect(dialog.getByRole("alert")).toContainText("Settings unavailable (1)");
  const retry = dialog.getByRole("button", { name: "Retry" });
  try {
    await retry.click();
    await expect(retry).toHaveAttribute("aria-busy", "true");
    await expect(retry).toBeFocused();
  } finally {
    retryDone();
  }
  await expect(dialog.getByRole("alert")).toContainText("Settings unavailable (2)");
  await expect(retry).toBeFocused();
  await expect(dialog.getByLabel("Service ID")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(open).toBeFocused();
  await open.click();
  await dialog.getByRole("button", { name: "Retry" }).click();
  await expect(dialog.getByLabel("API base URL")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(open).toBeFocused();
  expect(api.created).toEqual([]);
  expect(api.errors).toEqual([]);
});

test("new import keeps the recovered operator settings visible on the next refresh", async ({ page }) => {
  const api = await mockApi(page);
  api.availableKinds = [];
  await page.route("**/v1/admin/imports", (route) =>
    route.fulfill({ status: 503, json: { ok: false, error: { message: "Settings unavailable" } } }), { times: 1 });
  await page.goto(`${assets.baseUrl}/ui/admin/catalog?import=1`);
  const dialog = page.getByRole("dialog", { name: "Import service", exact: true });
  await dialog.getByRole("button", { name: "Retry" }).click();
  const notice = dialog.getByRole("status");
  await expect(notice).toContainText("No import types are enabled");

  let release!: () => void;
  const settings = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/v1/admin/imports", async (route) => {
    await settings;
    await route.fallback();
  }, { times: 1 });
  api.availableKinds = ["openapi_http"];
  try {
    const refresh = page.waitForRequest("**/v1/admin/imports");
    await reconnect(page);
    await refresh;
    await expect(page.locator("main .wb-progress.is-active")).toHaveCount(1);
    await expect(notice).toContainText("No import types are enabled");
    await expect(dialog.getByRole("alert")).toHaveCount(0);
  } finally {
    release();
  }
  await expect(dialog.getByLabel("API base URL")).toBeVisible();
  expect(api.created).toEqual([]);
  expect(api.errors).toEqual([]);
});

test("new import preserves the current draft when the operator changes the available types", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  const type = dialog.getByLabel("Import type", { exact: true });
  const create = dialog.getByRole("button", { name: "Create draft" });
  await dialog.getByLabel("Invocation limit").fill("42");
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
  await dialog.getByLabel("Upstream authentication", { exact: true }).selectOption("anonymous");
  const changeKinds = async (kinds: string[]) => {
    api.availableKinds = kinds;
    // Reconnecting refreshes stale catalog data.
    await reconnect(page);
  };
  await changeKinds(["mcp_http", "openapi_http"]);
  await expect(type.locator("option")).toHaveCount(2);
  await expect(type).toHaveValue("openapi");
  await expect(dialog.getByLabel("Service ID")).toHaveValue("inventory");
  await expect(create).toBeEnabled();
  await changeKinds(["openapi_gateway"]);
  await expect(create).toBeDisabled();
  await expect(dialog.getByLabel("Exposure").locator("option:checked")).toContainText("unavailable");
  await changeKinds(["mcp_http"]);
  await expect(create).toBeDisabled();
  await expect(type.locator("option:checked")).toContainText("unavailable");
  await expect(dialog.getByLabel("Service ID")).toHaveValue("inventory");
  await changeKinds(["openapi_http"]);
  await expect(create).toBeEnabled();
  await expect(dialog.getByLabel("API base URL")).toHaveValue("https://api.example.test/v1");
  await expect(dialog.getByLabel("Display name")).toHaveValue("Inventory");
  await expect(dialog.getByLabel("Invocation limit")).toHaveValue("42");
  await expect(dialog.getByLabel("Upstream authentication", { exact: true })).toHaveValue("anonymous");
  await create.click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  expect(api.created).toMatchObject([{ service: "inventory", adapterKind: "openapi_http" }]);
  expect(api.uploads.map(upload => upload.body)).toEqual([file().buffer]);
  expect(api.errors).toEqual([]);
});

test("new import retains the draft while retrying a failed settings refresh", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  const create = dialog.getByRole("button", { name: "Create draft" });
  await page.route("**/v1/admin/imports", route => route.fulfill({ status: 503, body: "" }), { times: 1 });
  await reconnect(page);
  await expect(dialog.getByRole("alert")).toContainText("temporarily unavailable");
  await expect(dialog.getByLabel("Service ID")).toHaveValue("inventory");
  await expect(create).toBeDisabled();
  api.operatorEnabled = false;
  await dialog.getByRole("button", { name: "Retry" }).click();
  await expect(dialog).toContainText("Imports are disabled");
  await expect(create).toBeDisabled();
  api.operatorEnabled = true;
  await reconnect(page);
  await expect(create).toBeEnabled();
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  await expect(dialog.getByLabel("Service ID")).toHaveValue("inventory");
  expect(api.created).toEqual([]);
});

test("new import waits for the next administrator’s settings and discards the previous draft", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  api.session.principal = "another-admin";
  api.availableKinds = ["mcp_http"];
  let release!: () => void;
  const settings = new Promise<void>(resolve => { release = resolve; });
  await page.route("**/v1/admin/imports", async route => {
    await settings;
    await route.fallback();
  });
  try {
    await reconnect(page);
    await expect(dialog.getByRole("status")).toHaveText("Loading import settings…");
    await expect(dialog.getByLabel("Service ID")).toHaveCount(0);
  } finally {
    release();
  }
  await expect(dialog.getByLabel("Import type", { exact: true })).toHaveValue("mcp_http");
  await expect(dialog.getByLabel("Service ID")).toHaveValue("");
  await expect(dialog.getByLabel("Display name")).toHaveValue("");
  expect(api.created).toEqual([]);
  expect(api.errors).toEqual([]);
});

test("new import keeps the selected OAuth profile but requires current approval", async ({ page }) => {
  const api = await mockApi(page);
  const resource = "https://tools.example.test/mcp";
  const profile = { id: "read", scopeMode: "explicit" as const, scopes: ["metrics.read"] };
  const registration = { id: "tools", issuer: "https://login.example.test", resource, permissionProfiles: [profile] };
  api.authentication = [{ importKind: "mcp_http", dialectId: "tools_oauth", registrations: [registration] }];
  api.availableKinds = ["mcp_http"];
  await page.goto(`${assets.baseUrl}/ui/admin/catalog?import=1`);
  const dialog = page.getByRole("dialog", { name: "Import service", exact: true });
  await dialog.getByLabel("Service ID").fill("metrics");
  await dialog.getByLabel("Display name").fill("Metrics");
  await dialog.getByLabel("HTTP MCP endpoint").fill(resource);
  await dialog.getByLabel("Personal credentials for each user").check();
  await dialog.getByLabel("Personal authentication").selectOption("oauth");
  await dialog.getByLabel("OAuth registration").selectOption("tools");
  const permissions = dialog.getByLabel("Permission profile");
  await permissions.selectOption("read");
  const create = dialog.getByRole("button", { name: "Create draft" });
  await expect(create).toBeEnabled();
  registration.permissionProfiles = [];
  await reconnect(page);
  await expect(create).toBeDisabled();
  await expect(permissions.locator("option:checked")).toContainText("unavailable");
  registration.permissionProfiles = [profile];
  await reconnect(page);
  await expect(create).toBeEnabled();
  await expect(permissions).toHaveValue("read");
  await expect(dialog.getByLabel("Service ID")).toHaveValue("metrics");
  expect(api.created).toEqual([]);
});

for (const step of ["creation", "upload"]) {
  test(`new import ${step} is not replayed for another administrator after a CSRF refresh`, async ({ page }) => {
    const api = await mockApi(page);
    const dialog = await openCreate(page);
    await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
    await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
    let attempts = 0;
    const endpoint = step === "creation" ? "**/v1/admin/imports" : "**/v1/admin/imports/inventory/document?*";
    await page.route(endpoint, route => {
      if (route.request().method() === "GET") return route.fallback();
      attempts++;
      api.session.principal = "another-admin";
      return route.fulfill({ status: 403, json: { ok: false, reasonCode: "csrf_invalid", error: { message: "Refresh session" } } });
    });
    await dialog.getByRole("button", { name: "Create draft" }).click();
    await expect(dialog.getByLabel("Service ID")).toHaveValue("");
    expect(attempts).toBe(1);
    expect(api.created).toHaveLength(step === "creation" ? 0 : 1);
    expect(api.uploads).toEqual([]);
  });
}

test("new import can still complete after the same administrator’s CSRF token rotates", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  await dialog.getByLabel("OpenAPI / Swagger definition URL").fill("https://docs.example.test/openapi.json");
  await page.route("**/v1/admin/imports", route => {
    api.session.csrfToken = "rotated";
    return route.fulfill({ status: 403, json: { ok: false, reasonCode: "csrf_invalid", error: { message: "Refresh session" } } });
  }, { times: 1 });
  await dialog.getByRole("button", { name: "Create draft" }).click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  expect(api.created).toHaveLength(1);
});

test("new import requires an available binding and explicit approval of a changed destination", async ({ page }) => {
  const api = await mockApi(page, true);
  const dialog = await openCreate(page, true);
  const create = dialog.getByRole("button", { name: "Create draft" });
  api.binding.available = false;
  await reconnect(page);
  await expect(create).toBeDisabled();
  api.binding.available = true;
  api.binding.endpoint = "https://changed.example.test/api";
  await reconnect(page);
  const binding = dialog.getByLabel("Approved gateway binding", { exact: true });
  await expect(binding.locator("option:checked")).toContainText("Destination changed");
  await expect(create).toBeDisabled();
  await binding.selectOption("inventory");
  await expect(dialog.getByLabel("API base URL")).toHaveValue(api.binding.endpoint);
  await expect(dialog.getByLabel("Display name")).toHaveValue("Inventory");
  await expect(create).toBeEnabled();
  expect(api.created).toEqual([]);
});

test("source changes preserve local drafts and upload only exact file bytes and upload settings", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  await dialog.getByLabel("OpenAPI / Swagger definition URL").fill("https://docs.example.test/private.json");
  await dialog.getByLabel("Definition authentication").selectOption("raw_header");
  await dialog.getByLabel("Definition token header").fill("X-Document-Key");
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await expect(dialog.getByLabel("API base URL")).toHaveValue("https://api.example.test/v1");
  await expect(dialog.getByLabel("Definition authentication")).toHaveCount(0);
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file("café & notes.json"));
  await expect(dialog).toContainText("Swagger 2.0");
  await dialog.getByRole("button", { name: "From URL", exact: true }).click();
  await expect(dialog.getByLabel("OpenAPI / Swagger definition URL")).toHaveValue("https://docs.example.test/private.json");
  await expect(dialog.getByLabel("Definition authentication")).toHaveValue("raw_header");
  await expect(dialog.getByLabel("Definition token header")).toHaveValue("X-Document-Key");
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await expect(dialog).toContainText("café & notes.json");
  await dialog.getByRole("button", { name: "Create draft" }).click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  expect(api.created).toHaveLength(1);
  expect(api.created[0]).toMatchObject({ endpoint: "https://api.example.test/v1", connectionSettings: { definitionSource: "upload" }, discovery: { kind: "anonymous" } });
  expect(api.created[0].connectionSettings).toEqual({ definitionSource: "upload" });
  expect(api.uploads).toHaveLength(1);
  expect(api.uploads[0].body.equals(Buffer.from(raw))).toBe(true);
  expect(api.uploads[0].query.get("filename")).toBe("café & notes.json");
  expect(api.uploads[0].headers["content-type"]).toBe("application/json");
  expect(api.uploads[0].headers["x-csrf-token"]).toBe("fixture");
  await expect(page.getByText("café & notes.json", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Load saved definition", exact: true })).toBeEnabled();
  await expect(page.getByRole("button", { name: "Set discovery token", exact: true })).toHaveCount(0);
  expect(api.errors).toEqual([]);
});

test("browse, drop, replace and remove enforce one bounded JSON source before creation", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  const input = dialog.getByLabel("Choose specification JSON file");
  await input.setInputFiles(file("bad.json", "not JSON"));
  await expect(dialog).toContainText("Choose a valid UTF-8 JSON specification.");
  await expect(dialog.getByRole("button", { name: "Create draft" })).toBeDisabled();
  await input.setInputFiles({ name: "large.json", mimeType: "application/json", buffer: Buffer.alloc(4 * 1024 * 1024 + 1) });
  await expect(dialog).toContainText("no larger than 4 MiB");
  const dropped = await page.evaluateHandle((text) => {
    const transfer = new DataTransfer();
    transfer.items.add(new File([text], "dropped.json", { type: "application/json" }));
    return transfer;
  }, raw);
  await dialog.locator(".pt-import-file-area").dispatchEvent("drop", { dataTransfer: dropped });
  await dropped.dispose();
  await expect(dialog).toContainText("dropped.json");
  await expect(dialog.getByRole("button", { name: "Create draft" })).toBeEnabled();
  const chooser = page.waitForEvent("filechooser");
  await dialog.getByRole("button", { name: "Replace file" }).click();
  await (await chooser).setFiles(file("replacement.json", '{"openapi":"3.1.1"}'));
  await expect(dialog).toContainText("OpenAPI 3.1.1");
  await expect(dialog).not.toContainText("dropped.json");
  const multiple = await page.evaluateHandle((text) => {
    const transfer = new DataTransfer();
    for (const name of ["one.json", "two.json"]) transfer.items.add(new File([text], name));
    return transfer;
  }, raw);
  await dialog.locator(".pt-import-file-area").dispatchEvent("drop", { dataTransfer: multiple });
  await multiple.dispose();
  await expect(dialog).toContainText("Choose one specification file.");
  await expect(dialog.getByRole("button", { name: "Create draft" })).toBeDisabled();
  await dialog.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(dialog).not.toContainText("replacement.json");
  await expect(dialog).not.toContainText("Choose one specification file.");
  await dialog.getByRole("button", { name: "Create draft" }).click();
  await expect(dialog).toContainText("Choose a JSON specification file.");
  expect(api.created).toHaveLength(0);
  expect(api.uploads).toHaveLength(0);
  expect(api.errors).toEqual([]);
});

for (const gateway of [false, true]) for (const failure of ["reject", "lost"] as const) {
  test(`${gateway ? "Gateway" : "Actions/tools"}: a ${failure === "lost" ? "lost committed response" : "refused upload"} keeps one draft and requires visible current state before retry`, async ({ page }) => {
    const api = await mockApi(page, gateway);
    api.failNext = failure;
    const dialog = await openCreate(page, gateway);
    await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
    await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
    await dialog.getByRole("button", { name: "Create draft" }).click();
    const retry = page.getByRole("dialog", { name: "Upload definition", exact: true });
    await expect(retry).toContainText("The upload was not confirmed");
    await expect(retry.getByRole("button", { name: "Open draft" })).toBeVisible();
    await expect(retry.getByRole("button", { name: "Upload and review" })).toBeDisabled();
    expect(api.created).toHaveLength(1);
    expect(api.uploads).toHaveLength(1);
    const reads = api.reads;
    // A concurrent administrator can advance both fences while the recovery dialog is open.
    api.current!.service.version += 3;
    api.current!.catalogRevision += 2;
    const version = api.current!.service.version, revision = api.current!.catalogRevision;
    await retry.getByRole("button", { name: "Reload current state" }).click();
    await expect(retry).toContainText(`Service revision ${version} · Catalog revision ${revision}`);
    await expect(retry).toContainText("Current state reloaded");
    if (gateway) {
      await expect(retry).toContainText("Upstream authentication: Anonymous");
      await expect(retry).not.toContainText("This service no longer permits document uploads");
      expect(api.created[0].connectionSettings).toEqual({ definitionSource: "upload", executionAuthentication: "anonymous" });
    }
    if (failure === "lost") await expect(retry.getByLabel("Stored definition document")).toContainText("inventory.json");
    expect(api.reads).toBeGreaterThan(reads);
    expect(api.uploads).toHaveLength(1);
    await expect(retry.getByRole("button", { name: "Upload and review" })).toBeEnabled();
    const eventCount = api.events.length;
    await retry.getByRole("button", { name: "Upload and review" }).click();
    await expect(page).toHaveURL(/\/services\/inventory\/import$/);
    expect(api.events[eventCount]).toBe("upload");
    expect(api.uploads).toHaveLength(2);
    expect(api.uploads[1].query.get("expectedVersion")).toBe(String(version));
    expect(api.uploads[1].query.get("expectedCatalogRevision")).toBe(String(revision));
    expect(api.created).toHaveLength(1);
    expect(api.errors).toEqual([]);
  });
}

test("a gateway can replace its uploaded definition and review the replacement", async ({ page }) => {
  const api = await mockApi(page, true);
  const create = await openCreate(page, true);
  await create.getByRole("button", { name: "Upload file", exact: true }).click();
  await create.getByLabel("Choose specification JSON file").setInputFiles(file());
  await create.getByRole("button", { name: "Create draft" }).click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  await page.getByRole("button", { name: "Upload replacement", exact: true }).click();
  const replacement = page.getByRole("dialog", { name: "Upload replacement definition", exact: true });
  await expect(replacement).toContainText("Upstream authentication: Anonymous");
  await replacement.getByLabel("Choose specification JSON file").setInputFiles(file("replacement.json"));
  await expect(replacement.getByRole("button", { name: "Upload and review" })).toBeEnabled();
  await replacement.getByRole("button", { name: "Upload and review" }).click();
  await expect(page.getByRole("dialog", { name: "Review discovered operations", exact: true })).toBeVisible();
  expect(api.created).toHaveLength(1);
  expect(api.uploads).toHaveLength(2);
  expect(api.uploads[1].query.get("filename")).toBe("replacement.json");
  expect(api.uploads[1].body.equals(Buffer.from(raw))).toBe(true);
  expect(api.current!.service.definition.adapterKind).toBe("openapi_gateway");
  expect(api.errors).toEqual([]);
});

test("opening a draft after a lost response reveals the stored document without replaying its upload", async ({ page }) => {
  const api = await mockApi(page);
  api.failNext = "lost";
  const dialog = await openCreate(page);
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
  await dialog.getByRole("button", { name: "Create draft" }).click();
  await page.getByRole("dialog", { name: "Upload definition", exact: true }).getByRole("button", { name: "Open draft" }).click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  await expect(page.getByText("inventory.json", { exact: false })).toBeVisible();
  await expect(page.getByRole("button", { name: "Review preview", exact: true })).toBeEnabled();
  expect(api.created).toHaveLength(1);
  expect(api.uploads).toHaveLength(1);
  expect(api.errors).toEqual([]);
});

test("a concurrent replacement must be displayed before retry and later changes still conflict with the displayed versions", async ({ page }) => {
  const api = await mockApi(page);
  let dialog = await openCreate(page);
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
  await dialog.getByRole("button", { name: "Create draft" }).click();
  await expect(page).toHaveURL(/\/services\/inventory\/import$/);
  await page.getByRole("button", { name: "Upload replacement", exact: true }).click();
  dialog = page.getByRole("dialog", { name: "Upload replacement definition", exact: true });
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file("replacement.json"));
  api.failNext = "conflict";
  await dialog.getByRole("button", { name: "Upload and review" }).click();
  await expect(dialog.getByRole("alert")).toContainText("Import changed");
  await expect(dialog.getByRole("button", { name: "Upload and review" })).toBeDisabled();
  await expect(dialog.getByLabel("Stored definition document")).toContainText("inventory.json");
  expect(api.uploads).toHaveLength(2);
  await dialog.getByRole("button", { name: "Reload current state" }).click();
  await expect(dialog.getByLabel("Stored definition document")).toContainText("colleague.json");
  await expect(dialog).toContainText("API security scheme: colleagueAuth");
  await expect(dialog.getByRole("group", { name: "Specification file", exact: true })).toContainText("replacement.json");
  const version = api.current!.service.version, revision = api.current!.catalogRevision;
  await expect(dialog).toContainText(`Service revision ${version} · Catalog revision ${revision}`);
  await expect(dialog.getByRole("button", { name: "Upload and review" })).toBeEnabled();
  // A later change must conflict, rather than being silently overwritten by a hidden pre-PUT read.
  api.current!.service.version++;
  api.current!.catalogRevision++;
  api.current!.service.document!.filename = "later.json";
  const eventCount = api.events.length;
  await dialog.getByRole("button", { name: "Upload and review" }).click();
  await expect(dialog.getByRole("button", { name: "Reload current state" })).toBeVisible();
  expect(api.events[eventCount]).toBe("upload");
  expect(api.uploads).toHaveLength(3);
  expect(api.uploads[2].query.get("expectedVersion")).toBe(String(version));
  expect(api.uploads[2].query.get("expectedCatalogRevision")).toBe(String(revision));
  expect(api.current!.service.document!.filename).toBe("later.json");
  await dialog.getByRole("button", { name: "Reload current state" }).click();
  await expect(dialog.getByLabel("Stored definition document")).toContainText("later.json");
  await dialog.getByRole("button", { name: "Upload and review" }).click();
  await expect(page.getByRole("dialog", { name: "Review discovered operations", exact: true })).toBeVisible();
  expect(api.current!.service.document!.filename).toBe("replacement.json");
  expect(api.created).toHaveLength(1);
  expect(api.errors).toEqual([]);
});

test("reloading a concurrently changed source prevents an upload into a URL import", async ({ page }) => {
  const api = await mockApi(page);
  const dialog = await openCreate(page);
  await dialog.getByRole("button", { name: "Upload file", exact: true }).click();
  await dialog.getByLabel("Choose specification JSON file").setInputFiles(file());
  api.failNext = "reject";
  await dialog.getByRole("button", { name: "Create draft" }).click();
  const retry = page.getByRole("dialog", { name: "Upload definition", exact: true });
  await expect(retry.getByRole("button", { name: "Reload current state" })).toBeVisible();
  api.current!.service.definition.connectionSettings = { definitionUrl: "https://docs.example.test/api.json" };
  api.current!.service.version++;
  await retry.getByRole("button", { name: "Reload current state" }).click();
  await expect(retry).toContainText("Definition source: From URL");
  await expect(retry).toContainText("This service no longer permits document uploads");
  await expect(retry.getByRole("button", { name: "Upload and review" })).toBeDisabled();
  expect(api.created).toHaveLength(1);
  expect(api.uploads).toHaveLength(1);
  expect(api.errors).toEqual([]);
});
