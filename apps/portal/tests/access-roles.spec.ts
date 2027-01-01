import { test, expect, type Page } from "@playwright/test";
import { createServer, type Server } from "node:http";
import { readFile } from "node:fs/promises";
import path from "node:path";
import type { AddressInfo } from "node:net";
import type { ManagedStorageStatus, PrincipalRole } from "../src/types";
import { portalDist } from "./support/binaries";
import { ownerAccess } from "./support/owner-access";

let server: Server;
let baseUrl: string;
const envelope = (result: unknown) => ({ ok: true, result });
const principal = (id = "target") => ({ principalId: id, kind: "user", role: "user", selfServiceEnabled: true, displayName: id, groups: [], status: "active", createdAt: "2026-09-29T00:00:00Z", updatedAt: "2026-09-29T00:00:00Z", createdBy: "admin", signInMethods: { localPassword: "active", microsoft: "absent" }, agentTokenIssuance: { mode: "inherit", allowedExecutionContexts: [] }, agentTokenIssuancePolicy: { source: "default", contexts: [] }, groupMemberships: [], policyReferenceSections: [], activePolicyGroupSubjects: [] });
const storage: ManagedStorageStatus = {
  sampledAt: "2026-09-29T12:01:22Z",
  requestSnapshot: {
    state: "present", fullReadAgeMs: 82000, dirtyKeys: 3, reloadFailed: 0,
    pollIntervalMs: 5000, refreshIntervalMs: 240000, maxAgeMs: 300000
  },
  dataPool: { size: 4, maxSize: 8, available: 3, waiting: 0 },
  policyConfirmation: { state: "confirmed", available: true, ageMs: 7000, maxAgeMs: null }
};
const config = {
  nodeId: "broker-west", policyGeneration: 42, managedStorage: storage,
  identityAuthority: "managed", policyAuthority: "managed", generation: 1, loadedAt: "2026-09-29T00:00:00Z", configHash: "fixture",
  ownership: {
    role: "serving", generation: 19, approvedConfigurationRevision: 8, appliedConfigurationRevision: 8,
    keySetRevision: 5, admissionRevision: 14, lastRenewalAgeMs: 300, reconciliation: "complete"
  }
};
const catalog = { services: [{ service: "jira", displayName: "Jira", surface: "http", actions: [{ action: "read", description: "Read", readOnly: true, requiredScopeTypes: [], credentialModes: ["service"] }], resourceScopes: {}, configuredCredentialModes: ["service"] }], subjects: { users: [], groups: [], anonymous: false }, resources: [], resourceGroups: [], executionContexts: { allowedValues: ["default"], defaultContext: "default" } };
const options = { policyGeneration: 1, agentTokenIssuancePolicy: { source: "user", contexts: [{ executionContext: "default", mode: "write_capable", groupIds: [] }] }, executionContexts: ["default"], services: [], resources: [], resourceGroups: [] };
const grant = { grantRef: "managed-read", grantId: "managed-read", writable: true, version: 1, subjects: ["user:target"], service: "jira", actions: ["read"], credentialMode: "service", executionContexts: ["default"], status: "active", resources: { resourceIds: [], resourceGroupIds: [] } };

test.beforeAll(async () => {
  server = createServer(async (request, response) => {
    const pathname = new URL(request.url!, "http://localhost").pathname;
    const asset = pathname.startsWith("/ui/assets/") ? pathname.slice(4) : "index.html";
    try { const content = await readFile(path.join(portalDist, asset)); response.setHeader("content-type", asset.endsWith(".js") ? "text/javascript" : asset.endsWith(".css") ? "text/css" : "text/html"); response.end(content); } catch { response.writeHead(404).end(); }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  baseUrl = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
test.afterAll(async () => { await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve())); });

async function fixture(page: Page, role: PrincipalRole, selfServiceEnabled: boolean, services = ["jira"]) {
  const session = { authenticated: true, principal: "viewer", role, selfServiceEnabled, policyManagementServices: role === "service_policy_manager" ? services : [], auditQueryable: true, csrfHeader: "x-csrf-token", csrfToken: "test-csrf", signInMethods: { localPassword: "active", microsoft: "absent" }, loginOptions: { localPassword: { enabled: true } }, tokenIssuancePolicy: { selfAgentInvoke: { access: { source: "user", contexts: [{ executionContext: "default", mode: "write_capable", groupIds: [] }] }, defaultTtl: "1h", maxTtl: "8h", options: ["1h"] } } };
  const requests: string[] = [];
  const mutations: string[] = [];
  await page.route("**/v1/**", async (route) => {
    const pathname = new URL(route.request().url()).pathname;
    requests.push(pathname);
    if (route.request().method() !== "GET" && !pathname.endsWith("/effective-access")) mutations.push(pathname);
    let result: unknown = [];
    if (pathname === "/v1/auth/session") result = session;
    else if (pathname === "/v1/me") return route.fulfill({ json: { serviceLimits: [], access: new URL(route.request().url()).searchParams.has("include") ? ownerAccess(session.principal) : undefined } });
    else if (pathname === "/v1/credentials") result = { connections: [], retained: [] };
    else if (pathname === "/v1/admin/config/status") result = config;
    else if (pathname === "/v1/admin/principals") result = [principal()];
    else if (pathname === "/v1/admin/principals/target") result = principal();
    else if (pathname.endsWith("/login-methods")) result = [{ method: "local_password", status: "active" }];
    else if (pathname.endsWith("/identity-token")) result = { principalId: "target", configured: true, enabled: false, readOnly: true, revision: 1, updatedAt: "2026-10-10T00:00:00Z" };
    else if (pathname.endsWith("/identity-access")) result = { principalId: "target", incarnation: "gate-fixture", paused: false, version: 1, updatedAt: "2026-10-10T00:00:00Z", updatedBy: "admin" };
    else if (pathname.endsWith("/identity-bindings")) result = { bindings: [{ bindingId: "binding-fixture", principalId: "target", namespace: "retired_namespace", username: "Alice", enabled: true, readOnly: false, version: 3, createdAt: "2026-10-10T00:00:00Z", createdBy: "admin", updatedAt: "2026-10-10T00:00:00Z", updatedBy: "admin", namespaceAvailable: false }], configuredNamespaces: [{ namespace: "managed_linux", credentialTransports: ["authorization_user", "caller_authorization"] }] };
    else if (pathname.endsWith("/application-access")) result = { access: [] };
    else if (pathname === "/v1/admin/policy/status") result = { ...config, writable: true, policyGeneration: 1, counts: { active: 1, disabled: 0, deleted: 0 }, managementScope: { kind: "global" } };
    else if (pathname === "/v1/admin/policy/catalog") result = catalog;
    else if (pathname === "/v1/admin/access-key-types") result = { accessKeyTypes: [] };
    else if (pathname === "/v1/admin/policy/grants") result = [grant];
    else if (pathname.endsWith("/effective-access")) result = { policyGeneration: 1, access: [] };
    else if (pathname.endsWith("/tokens/options") || pathname.endsWith("/agent-tokens/options")) result = options;
    else if (pathname === "/v1/admin/imports") result = { catalogRevision: 1, operatorEnabled: false, gatewayBindings: [], availableKinds: [], importAuthentication: [], services: [] };
    else if (pathname === "/v1/resource-types") result = { resourceTypes: [] };
    else if (pathname.endsWith("/audit/options")) result = { services: [] };
    else if (pathname.endsWith("/audit/events")) result = { records: [], nextCursor: null };
    await route.fulfill({ json: envelope(result) });
  });
  return { session, requests, mutations };
}

for (const entry of ["/ui", "/ui/login"]) {
  test(`session outage at ${entry} shows a retry and recovers sign-in options`, async ({ page }) => {
    let unavailable = true;
    await page.route("**/v1/auth/session", (route) => route.fulfill(unavailable
      ? { status: 503, json: { ok: false, error: { message: "Session service unavailable" } } }
      : { json: envelope({ authenticated: false, loginOptions: { localPassword: { enabled: true } } }) }));
    await page.goto(`${baseUrl}${entry}`);
    await expect(page.getByText("Couldn’t connect to the broker", { exact: true })).toBeVisible();
    await expect(page.getByText("No browser sign-in method is enabled for this broker.", { exact: true })).toHaveCount(0);
    unavailable = false;
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.getByLabel("Principal", { exact: true })).toBeVisible();
    await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
  });
}

for (const role of ["user", "auditor", "service_policy_manager", "admin"] as const) {
  test(`${role} with self-service disabled has no personal navigation or requests`, async ({ page }) => {
    const model = await fixture(page, role, false);
    await page.goto(`${baseUrl}/ui`);
    await expect(page).toHaveURL(role === "user" ? /\/ui\/account$/ : /\/ui\/admin\/policies$/);
    await expect(page.getByRole("navigation", { name: "My access", exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "My access", exact: true })).toHaveCount(0);
    await page.goto(`${baseUrl}/ui/tokens`);
    await expect(page.getByText("Page not found", { exact: true })).toBeVisible();
    await page.goto(`${baseUrl}/ui/account`);
    await expect(page.getByLabel("Current password", { exact: true })).toBeVisible();
    await expect(page.getByText("Self-service is disabled for your account.", { exact: true })).toBeVisible();
    expect(model.requests.filter((url) => /^\/v1\/(tokens|credentials|oauth|audit)(\/|$)/.test(url))).toEqual([]);
  });
}

test("Auditor inspects managed grants, principals, tokens and system without admin actions", async ({ page }) => {
  const model = await fixture(page, "auditor", true);
  const errors: string[] = []; page.on("pageerror", (error) => errors.push(error.message));
  await page.goto(`${baseUrl}/ui/admin/policies`);
  await expect(page.getByRole("navigation", { name: "Admin", exact: true }).getByRole("link")).toHaveText(["Policies", "Principals", "Catalog", "Audit"]);
  await expect(page.getByRole("link", { name: "Create grant", exact: true })).toHaveCount(0);
  await page.goto(`${baseUrl}/ui/admin/policies/managed-read/edit`);
  await expect(page.getByText("This grant is read-only.", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Save grant", exact: true })).toHaveCount(0);
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  await expect(page.getByRole("region", { name: "Identity token", exact: true })).toContainText("Broker tools is off. This setting does not stop access through resolving services.");
  // Auditors see every access path and its settings, without controls.
  const paths = page.getByRole("table", { name: "Access paths", exact: true });
  await expect(paths.getByRole("row")).toHaveCount(3);
  await expect(paths.getByRole("row").nth(1)).toHaveAccessibleName(/^Identity token/);
  await expect(paths.getByRole("row", { name: /^Identity token/ })).toContainText(/Configured\s*Broker tools\s*Off\s*Read-only\s*1/);
  await expect(paths.getByRole("row", { name: /^retired_namespace\/Alice/ })).toContainText(/Namespace unavailable\s*Enabled\s*Full access\s*3/);
  await expect(paths.getByRole("switch")).toHaveCount(0);
  for (const name of ["Pause identity access", "Add binding", "Delete binding retired_namespace/Alice", "Reveal identity token", "Copy identity token", "Save access", "Reset local password", "Disable user", "Save profile"]) await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Add username binding", exact: true })).toHaveCount(0);
  await expect(page.getByRole("form", { name: "Add username binding", exact: true })).toHaveCount(0);
  await expect(page.getByLabel("Exact username", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("checkbox", { name: "Read-only", exact: true })).toHaveCount(0);
  await page.goto(`${baseUrl}/ui/admin/principals/target/tokens`);
  for (const name of ["Issue token", "Issue setup token", "Issue admin token"]) await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
  await page.goto(`${baseUrl}/ui/admin/system`);
  await expect(page.getByRole("button", { name: "Refresh", exact: true })).toBeVisible();
  const runtime = page.getByRole("region", { name: "Runtime", exact: true });
  await expect(runtime.getByText("broker-west", { exact: true })).toBeVisible();
  await expect(runtime.getByText("42", { exact: true })).toBeVisible();
  await expect(page.getByText("PostgreSQL ownership", { exact: true })).toBeVisible();
  await expect(page.getByText("300 ms before refresh", { exact: true })).toBeVisible();
  await expect(page.getByText("Last confirmed 7s before sample", { exact: true })).toBeVisible();
  await expect(page.getByText("Complete", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Reload config", exact: true })).toHaveCount(0);
  await page.goto(`${baseUrl}/ui/tokens`);
  await expect(page.getByRole("button", { name: "Issue token", exact: true }).first()).toBeEnabled();
  await page.getByRole("button", { name: "Issue token", exact: true }).first().click();
  await expect(page).toHaveURL(/\/ui\/tokens\/new/);
  await expect(page.getByRole("heading", { name: "Issue agent token", exact: true })).toBeVisible();
  expect(model.mutations).toEqual([]);
  expect(errors).toEqual([]);
});

for (const { role, identityAuthority } of [
  { role: "auditor", identityAuthority: "managed" },
  { role: "admin", identityAuthority: "toml" }
] as const) {
  test(`${role} cannot change Microsoft enrollment with ${identityAuthority} identity authority`, async ({ page }) => {
    const model = await fixture(page, role, false);
    await page.route("**/v1/admin/config/status", (route) => route.fulfill({ json: envelope({ ...config, identityAuthority }) }));
    await page.route("**/v1/admin/groups/onboarding", (route) => route.fulfill({ json: envelope({
      groupId: "onboarding", displayName: "Onboarding", status: "disabled", autoEnrollNewMicrosoftUsers: identityAuthority === "managed", agentTokenIssuance: { mode: "disabled", allowedExecutionContexts: [] }, memberCount: 0, members: [], policyReferenceSections: []
    }) }));
    await page.goto(`${baseUrl}/ui/admin/groups/onboarding`);
    const enrollment = page.getByRole("checkbox", { name: "Automatically add new Microsoft users", exact: true });
    await expect(enrollment).toBeDisabled();
    if (identityAuthority === "managed") {
      await expect(enrollment).toBeChecked();
      await expect(page.getByText("Enrollment is paused while this group is disabled.", { exact: false })).toBeVisible();
    } else {
      await expect(enrollment).not.toBeChecked();
      await expect(page.getByText("Group writes are unavailable while identity authority is toml.", { exact: true })).toBeVisible();
    }
    expect(model.mutations).toEqual([]);
  });
}

test("mapped groups explain durable local membership when Microsoft enrollment is enabled", async ({ page }) => {
  const model = await fixture(page, "admin", false);
  await page.route("**/v1/auth/session", (route) => route.fulfill({ json: envelope({ ...model.session, loginOptions: { ...model.session.loginOptions, microsoft: { enabled: true } } }) }));
  await page.route("**/v1/admin/groups/onboarding", (route) => route.fulfill({ json: envelope({
    groupId: "onboarding", displayName: "Onboarding", status: "active", autoEnrollNewMicrosoftUsers: true, agentTokenIssuance: { mode: "disabled", allowedExecutionContexts: [] }, memberCount: 0, members: [], policyReferenceSections: []
  }) }));
  await page.route("**/v1/admin/groups/onboarding/external-group-bindings", (route) => route.fulfill({ json: envelope([
    { bindingId: "mapping", externalGroupId: "00000000-0000-0000-0000-000000000123", groupId: "onboarding", status: "active", createdAt: "2026-10-20T00:00:00Z", createdBy: "admin", updatedAt: "2026-10-20T00:00:00Z", updatedBy: "admin" }
  ]) }));
  await page.goto(`${baseUrl}/ui/admin/groups/onboarding/microsoft`);
  await expect(page.getByText("That local membership survives loss or expiry of Microsoft group membership.", { exact: false })).toBeVisible();
  await expect(page.getByRole("table", { name: "Microsoft group mappings", exact: true })).toContainText("00000000-0000-0000-0000-000000000123");
});

for (const role of ["admin", "auditor"] as const) {
  test(`${role} sees directory membership and its permitted group controls`, async ({ page }) => {
    const model = await fixture(page, role, false);
    const group = "00000000-0000-0000-0000-000000000123";
    let refreshes = 0;
    await page.route("**/v1/auth/session", route => route.fulfill({json:envelope({...model.session,loginOptions:{...model.session.loginOptions,microsoft:{enabled:true}}})}));
    await page.route("**/v1/admin/config/status", route => route.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true,failingMappings:1}})}));
    await page.route("**/v1/admin/groups/onboarding", route => route.fulfill({json:envelope({
      groupId:"onboarding",displayName:"Onboarding",status:"active",linked:true,memberCount:2,
      autoEnrollNewMicrosoftUsers:true,agentTokenIssuance:{mode:"disabled",allowedExecutionContexts:[]},
      members:[{principalId:"target",displayName:"Target",membership:{source:"microsoft",microsoft:[],local:null}},
        {principalId:"prepared",displayName:"Prepared locally",membership:{source:"local",microsoft:[],local:{addedBy:"admin",addedAt:"2026-10-20T02:04:06Z"}}}],
      policyReferenceSections:[]
    })}));
    await page.route("**/external-group-bindings",route=>route.fulfill({json:envelope([{
      bindingId:"mapping",externalGroupId:group,groupId:"onboarding",status:"active",directoryName:"Entra Readers",
      directoryRefreshedAt:"2026-10-20T02:04:06Z",directoryError:"directory_unavailable"
    }])}));
    await page.route("**/directory-refresh",route=>{refreshes++;return route.fulfill({json:envelope([])});});
    await page.route(`**/microsoft/groups/${group}/members`,route=>route.fulfill({json:envelope({
      group:{objectId:group,displayName:"Entra Readers"},count:3,
      members:[{objectId:group,principalId:"target",displayName:"Target",mail:null,accountEnabled:true},
        {objectId:"00000000-0000-0000-0000-000000000124",principalId:"other",displayName:"Other",mail:null,accountEnabled:true},
        {objectId:"00000000-0000-0000-0000-000000000125",principalId:"prepared",displayName:"Directory person",mail:"prepared@example.test",accountEnabled:true}]
    })}));
    await page.goto(`${baseUrl}/ui/admin/groups/onboarding/microsoft`);
    await expect(page.getByText("Entra Readers",{exact:true})).toBeVisible();
    const mapping = page.getByRole("row").filter({hasText:"Entra Readers"});
    await expect(mapping).toContainText("Last successful refresh");
    await expect(mapping.locator('time[datetime="2026-10-20T02:04:06.000Z"]')).toBeVisible();
    await expect(mapping.getByText(/The last refresh could not reach Microsoft/)).toHaveText(role === "admin"
      ? "The last refresh could not reach Microsoft. It will retry automatically, or you can press Refresh now."
      : "The last refresh could not reach Microsoft. It will retry automatically.");
    const banner = page.locator(".wb-banner").filter({hasText:"The directory refresh updates membership for enabled group links."});
    const table = page.getByRole("table", {name:"Microsoft group mappings"});
    for (const width of [1440, 1024]) {
      await page.setViewportSize({width,height:900});
      const bannerBox = await banner.boundingBox();
      const tableBox = await table.boundingBox();
      const inset = await table.getByRole("columnheader").first().evaluate(el => parseFloat(getComputedStyle(el).paddingLeft));
      expect(Math.abs(bannerBox!.x - tableBox!.x - inset)).toBeLessThanOrEqual(1);
      expect(Math.abs(bannerBox!.width - tableBox!.width + 2 * inset)).toBeLessThanOrEqual(1);
      expect(tableBox!.y - bannerBox!.y - bannerBox!.height).toBeGreaterThan(4);
      for (const cell of await mapping.locator("th, td").all()) await expect(cell).toHaveCSS("vertical-align","top");
    }
    const live = page.getByRole("button",{name:"Members in Microsoft",exact:true});
    const refresh = page.getByRole("button",{name:"Refresh now",exact:true});
    if(role==="admin"){
      await expect(page.getByText("Microsoft directory refresh failed",{exact:true})).toBeVisible();
      await live.click();
      await expect(page.getByRole("table",{name:"Members in Microsoft"})).toContainText("Entra");
      const prepared = page.getByRole("table",{name:"Members in Microsoft"}).getByRole("row").filter({hasText:"prepared@example.test"});
      await expect(prepared).toHaveCount(1);
      await expect(prepared.getByText("Both",{exact:true})).toBeVisible();
      await expect(page.getByRole("row").filter({hasText:"Other"})).toContainText("Not in group");
      await page.getByRole("button", {name:"Close Members in Microsoft"}).click();
      await expect(page.getByRole("table", {name:"Members in Microsoft"})).toHaveCount(0);
      await refresh.click();
      await expect.poll(()=>refreshes).toBe(1);
      await page.goto(`${baseUrl}/ui/admin/groups/onboarding`);
      const autoEnroll = page.getByRole("checkbox",{name:"Automatically add new Microsoft users"});
      await expect(autoEnroll).toBeChecked();
      await expect(autoEnroll).toHaveAccessibleDescription("Automatic local enrollment is ignored for Microsoft-linked groups.");
      await autoEnroll.uncheck();
      await expect(autoEnroll).toBeDisabled();
    }else{
      await expect(live).toHaveCount(0);
      await expect(refresh).toHaveCount(0);
      await expect(page.locator("main .wb-toolbar")).toHaveCount(0);
      await expect(page.getByText("Microsoft directory refresh failed",{exact:true})).toHaveCount(0);
    }
    await page.goto(`${baseUrl}/ui/admin/groups/onboarding/members`);
    await expect(page.getByText("Entra",{exact:true})).toBeVisible();
  });
}

test("the group list hides zero local members and live Microsoft membership belongs to its group", async ({ page }) => {
  const model = await fixture(page, "admin", false);
  const groups = ["previous", "current", "manual"].map((groupId, count) => ({
    groupId, displayName: groupId, status: "active", linked: groupId !== "manual", memberCount: 3,
    localMemberCount: count, failingMappingCount: count, members: [], policyReferenceSections: [],
    autoEnrollNewMicrosoftUsers: false, agentTokenIssuance: { mode: "disabled", allowedExecutionContexts: [] }
  }));
  await page.route("**/v1/auth/session", route => route.fulfill({json: envelope({
    ...model.session, loginOptions: {...model.session.loginOptions, microsoft: {enabled: true}}
  })}));
  await page.route("**/v1/admin/config/status", route => route.fulfill({json: envelope({
    ...config,microsoftDirectory:{enabled:true,failingMappings:0}
  })}));
  await page.route("**/v1/admin/groups", route => route.fulfill({json: envelope(groups)}));
  for (const group of groups) {
    await page.route(`**/v1/admin/groups/${group.groupId}`, route => route.fulfill({json: envelope(group)}));
    await page.route(`**/v1/admin/groups/${group.groupId}/external-group-bindings`, route => route.fulfill({json: envelope([{
      groupId:group.groupId,bindingId:group.groupId,externalGroupId:group.groupId,status:"active",directoryName:group.displayName
    }])}));
  }
  await page.route("**/microsoft/groups/current/members", route => route.fulfill({json: envelope({
    group:{objectId:"current",displayName:"Current source"},count:1,
    members:[{objectId:"person",displayName:"Current-only person",accountEnabled:true}]
  })}));
  await page.goto(`${baseUrl}/ui/admin/principals?kind=groups`);
  const table = page.getByRole("table",{name:"Groups",exact:true});
  await expect(table.getByRole("row").filter({hasText:"previous"}).getByText("Linked", {exact:true})).toBeVisible();
  await expect(table.getByRole("row").filter({hasText:"manual"}).getByText("Linked", {exact:true})).toHaveCount(0);
  await expect(table.getByRole("row").filter({hasText:"previous"})).not.toContainText("0 local members");
  await expect(table.getByRole("row").filter({hasText:"current"})).toContainText("1 local member");

  const currentRow = table.getByRole("row").filter({hasText:"current"});
  await expect(currentRow.getByRole("rowheader")).toContainText("Linked");
  await expect(currentRow.getByRole("rowheader")).toContainText("Refresh failed");
  await expect(currentRow.getByRole("cell").filter({hasText:"Refresh failed"})).toHaveCount(0);
  await expect(table.getByRole("row").filter({hasText:"previous"})).not.toContainText("Refresh failed");

  await page.goto(`${baseUrl}/ui/admin/groups/previous/microsoft`);
  const live = page.getByRole("button",{name:"Members in Microsoft",exact:true});
  await expect(live).toBeVisible();
  // Visit another instance of the route in the same SPA, then return to the cached group.
  await page.evaluate(() => {
    history.pushState({}, "", "/ui/admin/groups/current/microsoft");
    dispatchEvent(new PopStateEvent("popstate"));
  });
  await expect(page.getByRole("table",{name:"Microsoft group mappings"})).toContainText("current");
  await live.click();
  const guest = page.getByRole("row").filter({hasText:"Current-only person"});
  await expect(guest.getByText("Entra",{exact:true})).toBeVisible();
  await expect(guest.getByText("No Broker account",{exact:true})).toBeVisible();
  await page.goBack();
  await expect(page.getByRole("table",{name:"Microsoft group mappings"})).toContainText("previous");
  await expect(page.getByText("Current-only person")).toHaveCount(0);
});

for (const role of ["admin", "auditor"] as const) {
  test(`${role} sees no human identity sections or requests for a system principal`, async ({ page }) => {
    const model = await fixture(page, role, false);
    await page.route("**/v1/admin/principals/target", (route) => route.fulfill({ json: envelope({ ...principal(), kind: "system" }) }));
    await page.goto(`${baseUrl}/ui/admin/principals/target`);
    await expect(page.getByRole("heading", { name: "Profile", exact: true })).toBeVisible();
    for (const name of ["Identity access", "Identity token"]) {
      await expect(page.getByRole("heading", { name, exact: true })).toHaveCount(0);
    }
    expect(model.requests.filter((url) => /\/identity-(?:access|bindings|token)$/.test(url))).toEqual([]);
  });
}

test("scope-less managers land on a supported empty view without policy fetches", async ({ page }) => {
  const model = await fixture(page, "service_policy_manager", false, []);
  await page.goto(`${baseUrl}/ui`);
  await expect(page.getByText("No services assigned", { exact: true })).toBeVisible();
  expect(model.requests.filter((url) => url.startsWith("/v1/admin/policy/"))).toEqual([]);
});

test("identity pause works without inventory and a stale gate refreshes without replay", async ({ page }) => {
  await fixture(page, "admin", false);
  let access = { principalId: "target", incarnation: "gate-fixture", paused: false, version: 4, updatedAt: "2026-10-10T00:00:00Z", updatedBy: "admin" };
  const writes: unknown[] = [];
  await page.route("**/v1/admin/principals/target/identity-token", (route) => route.fulfill({ json: envelope({ principalId: "target", configured: false, enabled: true, readOnly: false, revision: 1, updatedAt: "2026-10-10T00:00:00Z" }) }));
  await page.route("**/v1/admin/principals/target/identity-access", async (route) => {
    if (route.request().method() === "PATCH") {
      const body = route.request().postDataJSON();
      writes.push(body);
      if (writes.length === 1) {
        access = { ...access, version: 5 };
        await route.fulfill({ status: 409, json: { ok: false, reasonCode: "identity_version_conflict", error: { message: "Version changed" } } });
        return;
      }
      access = { ...access, paused: body.paused, version: access.version + 1 };
    }
    await route.fulfill({ json: envelope(access) });
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  const identity = page.getByRole("region", { name: "Identity access", exact: true });
  const inventory = page.getByRole("region", { name: "Identity token", exact: true });
  await expect(inventory).toContainText("Not configured");
  await expect(inventory.getByRole("button", { name: /Pause|Resume/ })).toHaveCount(0);
  await identity.getByRole("button", { name: "Pause identity access", exact: true }).click();
  await expect(identity.getByRole("alert")).toHaveText("Identity settings changed. Review the refreshed state before trying again.");
  await expect(identity).toContainText("Version 5");
  expect(writes).toEqual([{ paused: true, expectedVersion: 4 }]);
  await identity.getByRole("button", { name: "Pause identity access", exact: true }).click();
  await expect(identity.getByRole("button", { name: "Resume identity access", exact: true })).toBeVisible();
  expect(writes).toEqual([{ paused: true, expectedVersion: 4 }, { paused: true, expectedVersion: 5 }]);
  await expect(inventory).toContainText("Not configured");
  await expect(identity).toContainText("Issued Broker tokens and browser sign-in remain available.");
});

test("username bindings preserve exact names, namespace availability, read-only creation and version checks", async ({ page }) => {
  await fixture(page, "admin", false);
  const binding = { bindingId: "new-binding", principalId: "target", namespace: "managed_linux", username: "Alice+01@example.test", enabled: true, readOnly: false, version: 1, createdAt: "2026-10-10T00:00:00Z", createdBy: "admin", updatedAt: "2026-10-10T00:00:00Z", updatedBy: "admin", namespaceAvailable: true };
  let bindings: typeof binding[] = [];
  const writes: unknown[] = [];
  let patchConflict = true;
  let deleteConflict = true;
  const conflict = { status: 409, json: { ok: false, reasonCode: "identity_version_conflict", error: { message: "Version changed" } } };
  await page.route("**/v1/admin/principals/target/identity-bindings**", async (route) => {
    const request = route.request();
    if (request.method() === "GET") {
      await route.fulfill({ json: envelope({ bindings, configuredNamespaces: [{ namespace: "managed_linux", credentialTransports: ["authorization_user", "caller_authorization"] }] }) });
      return;
    }
    const body = request.postDataJSON();
    writes.push({ method: request.method(), body, query: new URL(request.url()).search });
    if (request.method() === "POST") bindings = [{ ...binding, ...body }];
    if (request.method() === "PATCH") {
      // Another administrator changes the binding before the first Read-only change.
      if (patchConflict && "readOnly" in body) {
        patchConflict = false;
        bindings = [{ ...bindings[0]!, version: bindings[0]!.version + 1 }];
        await route.fulfill(conflict);
        return;
      }
      const { expectedVersion: _expected, ...change } = body;
      bindings = [{ ...bindings[0]!, ...change, version: bindings[0]!.version + 1, namespaceAvailable: false }];
    }
    if (request.method() === "DELETE") {
      if (deleteConflict) {
        deleteConflict = false;
        bindings = [{ ...bindings[0]!, version: bindings[0]!.version + 1 }];
        await route.fulfill(conflict);
        return;
      }
      bindings = [];
    }
    await route.fulfill({ json: envelope(bindings[0] ?? {}) });
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  const identity = page.getByRole("region", { name: "Identity access", exact: true });
  const paths = identity.getByRole("table", { name: "Access paths", exact: true });
  await expect(paths.getByRole("row")).toHaveCount(2);
  await expect(identity.getByText("No username bindings.", { exact: true })).toBeVisible();
  // Without an approved application nothing about applications is shown.
  await expect(identity.getByText(/An application the person approved/)).toHaveCount(0);
  // The create fields are their own titled form below the table, not settings of the table.
  await expect(identity.getByRole("heading", { name: "Add username binding", exact: true, level: 4 })).toBeVisible();
  const create = identity.getByRole("form", { name: "Add username binding", exact: true });
  await expect(create).toHaveAccessibleDescription("Trusted callers configured with the namespace can then attest this person on HTTP MCP by presenting the exact username.");
  await expect(create.getByRole("button")).toHaveText(["Add binding"]);
  await create.getByLabel("Identity namespace", { exact: true }).selectOption("managed_linux");
  await create.getByLabel("Exact username", { exact: true }).fill(" Alice ");
  await expect(create.getByRole("button", { name: "Add binding", exact: true })).toBeDisabled();
  await expect(create.getByText("Enter an exact username using the allowed characters; spaces are not removed.", { exact: true })).toBeVisible();
  await create.getByLabel("Exact username", { exact: true }).fill(binding.username);
  const createReadOnly = create.getByRole("checkbox", { name: "Read-only", exact: true });
  await expect(createReadOnly).not.toBeChecked();
  await createReadOnly.check();
  await create.getByRole("button", { name: "Add binding", exact: true }).click();
  const name = `managed_linux/${binding.username}`;
  const row = paths.getByRole("row", { name: new RegExp(`^${name.replace(/[.+]/g, "\\$&")}`) });
  const enabled = row.getByRole("switch", { name: `Binding ${name} enabled`, exact: true });
  const readOnly = row.getByRole("switch", { name: `Binding ${name} read-only`, exact: true });
  await expect(enabled).toBeChecked();
  await expect(readOnly).toBeChecked();
  await expect(createReadOnly).not.toBeChecked();
  await expect(create.getByLabel("Exact username", { exact: true })).toHaveValue("");
  // The identity token stays the first row.
  await expect(paths.getByRole("row").nth(1)).toHaveAccessibleName(/^Identity token/);
  await enabled.click();
  await expect(enabled).not.toBeChecked();
  await expect(row).toContainText("Namespace unavailable");
  await enabled.click();
  await expect(enabled).toBeChecked();
  await expect(readOnly).toBeChecked();
  // A stale version refreshes the row and asks for a fresh change; nothing is replayed.
  await readOnly.click();
  await expect(identity.getByText("Identity settings changed. Review the refreshed state before trying again.", { exact: true })).toBeVisible();
  await expect(row).toContainText(/Namespace unavailable\s*4\s*Delete$/);
  await expect(readOnly).toBeChecked();
  expect(writes).toHaveLength(4);
  await readOnly.click();
  await expect(readOnly).not.toBeChecked();
  await expect(enabled).toBeChecked();
  await row.getByRole("button", { name: `Delete binding ${name}`, exact: true }).click();
  await page.getByRole("alertdialog", { name: "Delete username binding?", exact: true }).getByRole("button", { name: "Delete binding", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(identity.getByText("Identity settings changed. Review the refreshed state before trying again.", { exact: true })).toBeVisible();
  expect(writes).toHaveLength(6);
  await row.getByRole("button", { name: `Delete binding ${name}`, exact: true }).click();
  await page.getByRole("alertdialog", { name: "Delete username binding?", exact: true }).getByRole("button", { name: "Delete binding", exact: true }).click();
  await expect(identity.getByText("No username bindings.", { exact: true })).toBeVisible();
  await expect(paths.getByRole("row")).toHaveCount(2);
  expect(writes).toEqual([
    { method: "POST", body: { namespace: "managed_linux", username: binding.username, readOnly: true }, query: "" },
    { method: "PATCH", body: { enabled: false, expectedVersion: 1 }, query: "" },
    { method: "PATCH", body: { enabled: true, expectedVersion: 2 }, query: "" },
    { method: "PATCH", body: { readOnly: false, expectedVersion: 3 }, query: "" },
    { method: "PATCH", body: { readOnly: false, expectedVersion: 4 }, query: "" },
    { method: "DELETE", body: null, query: "?expectedVersion=5" },
    { method: "DELETE", body: null, query: "?expectedVersion=6" }
  ]);
});

test("without configured namespaces the add-binding heading explains why there is no form", async ({ page }) => {
  await fixture(page, "admin", false);
  await page.route("**/v1/admin/principals/target/identity-bindings", (route) => route.fulfill({ json: envelope({ bindings: [], configuredNamespaces: [] }) }));
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  const identity = page.getByRole("region", { name: "Identity access", exact: true });
  await expect(identity.getByRole("heading", { name: "Add username binding", exact: true, level: 4 })).toBeVisible();
  await expect(identity.getByText("No username identity namespaces are configured. Configure a trusted caller before adding a binding.", { exact: true })).toBeVisible();
  await expect(identity.getByRole("form", { name: "Add username binding", exact: true })).toHaveCount(0);
  await expect(identity.getByLabel("Exact username", { exact: true })).toHaveCount(0);
  await expect(identity.getByRole("button", { name: "Add binding", exact: true })).toHaveCount(0);
});

test("the identity token is the first, undeletable access path and its toggles send the current revision", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.setViewportSize({ width: 1024, height: 800 });
  await fixture(page, "admin", false);
  let token = { principalId: "target", configured: true, enabled: true, readOnly: false, revision: 4, updatedAt: "2026-10-10T00:00:00Z" };
  const writes: unknown[] = [];
  let conflict = true;
  await page.route("**/v1/admin/principals/target/identity-token", async (route) => {
    if (route.request().method() === "PATCH") {
      const body = route.request().postDataJSON();
      writes.push(body);
      if (conflict) {
        // Another administrator made the token read-only first.
        conflict = false;
        token = { ...token, readOnly: true, revision: token.revision + 1 };
        await route.fulfill({ status: 409, json: { ok: false, reasonCode: "identity_version_conflict", error: { message: "identity token revision changed" } } });
        return;
      }
      const { expectedRevision: _expected, ...change } = body;
      token = { ...token, ...change, revision: token.revision + 1 };
    }
    await route.fulfill({ json: envelope(token) });
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  const identity = page.getByRole("region", { name: "Identity access", exact: true });
  const secret = page.getByRole("region", { name: "Identity token", exact: true });
  const paths = identity.getByRole("table", { name: "Access paths", exact: true });
  const row = paths.getByRole("row").nth(1);
  await expect(row).toHaveAccessibleName(/^Identity token Built-in/);
  await expect(row.getByRole("button")).toHaveCount(0);
  const enabled = row.getByRole("switch", { name: "Broker tools", exact: true });
  const readOnly = row.getByRole("switch", { name: "Identity token read-only", exact: true });
  await expect(enabled).toBeChecked();
  await expect(readOnly).not.toBeChecked();
  await expect(row).toContainText("Broker tools");
  await expect(identity).toContainText("Resolving services ignore this switch and Read-only.");
  await expect(row).toContainText(/Configured[\s\S]*4$/);
  await enabled.click();
  await expect(identity.getByRole("alert")).toHaveText("Identity settings changed. Review the refreshed state before trying again.");
  await expect(readOnly).toBeChecked();
  await expect(enabled).toBeChecked();
  await expect(row).toContainText(/Configured[\s\S]*5$/);
  expect(writes).toEqual([{ enabled: false, expectedRevision: 4 }]);
  await enabled.click();
  await expect(enabled).not.toBeChecked();
  await expect(identity.getByRole("alert")).toHaveCount(0);
  await expect(secret).toContainText("Broker tools is off. This setting does not stop access through resolving services.");
  await readOnly.click();
  await expect(readOnly).not.toBeChecked();
  await expect(row).toContainText(/Configured[\s\S]*7$/);
  expect(writes).toEqual([{ enabled: false, expectedRevision: 4 }, { enabled: false, expectedRevision: 5 }, { readOnly: false, expectedRevision: 6 }]);
  // Secret management stays in the identity-token section, whatever the path settings.
  await expect(secret.getByRole("button", { name: "Reveal identity token", exact: true })).toBeEnabled();
  await expect(secret.getByRole("button", { name: "Generate token", exact: true })).toBeEnabled();
  await expect(secret.getByRole("button", { name: "Remove token", exact: true })).toBeEnabled();
  await expect(identity.getByRole("button", { name: "Pause identity access", exact: true })).toBeVisible();
  // The table and form fit a 1024px window without horizontal scrolling.
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true);
  expect(await paths.evaluate((table) => table.parentElement!.scrollWidth <= table.parentElement!.clientWidth + 1)).toBe(true);
  expect(errors).toEqual([]);
});

test("System shows the serving lease alongside a PostgreSQL audit outage", async ({ page }) => {
  await fixture(page, "admin", false);
  await page.route("**/v1/admin/config/status", (route) => route.fulfill({
    json: envelope({
      ...config,
      audit: {
        type: "postgresql",
        delivery: {
          healthy: false, lastSuccessAt: null, pending: 5, pendingBytes: 2048, oldestPendingMs: 1500,
          retries: 8, dropped: 3, droppedPrivileged: 1, uncertain: 2
        }
      }
    })
  }));
  await page.goto(`${baseUrl}/ui/admin/system`);
  await expect(page.getByText("Serving", { exact: true })).toBeVisible();
  await expect(page.getByText("PostgreSQL", { exact: true })).toBeVisible();
  await expect(page.getByText("Unhealthy", { exact: true })).toBeVisible();
  await expect(page.getByText("Uncertain writes", { exact: true })).toBeVisible();
});

test("System refreshes the local cache and pool sample and hides it on failure", async ({ page }) => {
  await fixture(page, "admin", false);
  let sample = storage;
  let failed = false;
  let reads = 0;
  await page.route("**/v1/admin/config/status", (route) => {
    reads++;
    return route.fulfill(failed
      ? { status: 503, json: { ok: false, error: { message: "Status unavailable" } } }
      : { json: envelope({ ...config, managedStorage: sample }) });
  });
  await page.goto(`${baseUrl}/ui/admin/system`);
  const section = page.getByRole("region", { name: "PostgreSQL cache and connections" });
  const refresh = page.getByRole("button", { name: "Refresh", exact: true });
  await expect(section).toContainText("Full read 1m 22s before sample · 3 keys use live lookups");
  await expect(section).toContainText("4 of 8 allocated · 3 available · 0 waiting");
  await expect(section.locator("time")).toHaveAttribute("datetime", storage.sampledAt);
  expect(reads).toBe(1);
  sample = {
    ...storage,
    requestSnapshot: { ...storage.requestSnapshot, state: "absent", fullReadAgeMs: null, dirtyKeys: null },
    policyConfirmation: { state: "pending", available: false, ageMs: null, maxAgeMs: 120000 }
  };
  await refresh.click();
  await expect(section).toContainText("No snapshot · Using live lookups");
  await expect(section).toContainText("Awaiting confirmation · Limit 2m");
  await expect(section).toContainText("New requests requiring this policy are refused");
  sample = { ...storage, policyConfirmation: { state: "delayed", available: true, ageMs: 127000, maxAgeMs: null } };
  await refresh.click();
  await expect(section).toContainText("Check delayed Last confirmed 2m 7s before sample");
  await expect(section).not.toContainText("refused");
  sample = { ...storage, policyConfirmation: { state: "delayed", available: false, ageMs: 129000, maxAgeMs: null } };
  await refresh.click();
  await expect(section).toContainText("Check delayed Last confirmed 2m 9s before sample");
  await expect(section).toContainText("New requests requiring this policy are refused");
  sample = {
    ...storage,
    requestSnapshot: { ...storage.requestSnapshot, state: "expired", fullReadAgeMs: 311000, dirtyKeys: 0 },
    policyConfirmation: { state: "expired", available: false, ageMs: 127000, maxAgeMs: 120000 }
  };
  await refresh.click();
  await expect(section).toContainText("Full read 5m 11s before sample · Using live lookups");
  await expect(section).toContainText("Expired Last confirmed 2m 7s before sample · Limit 2m");
  await expect(section).toContainText("New requests requiring this policy are refused");
  await page.setViewportSize({ width: 360, height: 740 });
  expect(await section.evaluate(el => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth + 1)).toBe(true);
  failed = true;
  await refresh.click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(section).toHaveCount(0);
  expect(reads).toBe(6);
});

test("System distinguishes the owner lease from a static runtime", async ({ page }) => {
  await fixture(page, "admin", false);
  let managed = true;
  await page.route("**/v1/admin/config/status", (route) => route.fulfill({
    json: envelope({
      ...config,
      policyAuthority: "toml",
      managedStorage: managed ? { ...storage, policyConfirmation: null } : null,
      ownership: managed ? { ...config.ownership, reconciliation: "pending" } : null
    })
  }));
  await page.goto(`${baseUrl}/ui/admin/system`);
  await expect(page.getByText("Pending", { exact: true })).toBeVisible();
  await expect(page.getByText("19", { exact: true })).toBeVisible();
  await expect(page.getByText("Request cache", { exact: true })).toBeVisible();
  await expect(page.getByText("Policy and imports", { exact: true })).toHaveCount(0);
  managed = false;
  await page.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(page.getByText("PostgreSQL ownership", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Request cache", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Runtime", { exact: true })).toBeVisible();
});

for (const { outcome, status, reasonCode, message } of [
  { outcome: "Rejected", status: 400, reasonCode: "config_validation_failed", message: "Configuration is invalid" },
  { outcome: "Failed", status: 503, reasonCode: "config_admission_failed", message: "Shared settings require revision 9" },
  { outcome: "status unavailable", status: 503, reasonCode: "managed_store_unavailable", message: "Reload outcome unconfirmed" },
  { outcome: "forbidden", status: 403, reasonCode: "admin_required", message: "Administrator access required" },
  { outcome: "Applied", status: 504, reasonCode: null, message: "The broker is temporarily unavailable (HTTP 504). Check the broker or its reverse proxy." }
]) {
  test(`System keeps the reload error and refreshes status only for an authorized attempt (${outcome})`, async ({ page }) => {
    await fixture(page, "admin", false);
    await page.goto(`${baseUrl}/ui/admin/system`);
    const lastReload = page.getByRole("region", { name: "Last reload" });
    await expect(lastReload).toContainText("No reload attempts");

    let attempts = 0;
    let refreshes = 0;
    await page.route("**/v1/admin/config/reload", route => {
      attempts++;
      // A proxy timeout can hide a successful reload.
      return route.fulfill(status === 504 ? { status, body: "" } : { status, json: { ok: false, reasonCode, error: { message } } });
    });
    await page.route("**/v1/admin/config/status", route => {
      refreshes++;
      const generation = outcome === "Applied" ? 2 : 1;
      const lastReloadAttempt = {
        trigger: "admin_http", attemptedAt: storage.sampledAt, reasonCode,
        decision: outcome === "Applied" ? "allow" : outcome === "Rejected" ? "deny" : "error",
        previousGeneration: 1, activeGeneration: generation, message: outcome === "Applied" ? null : message
      };
      return route.fulfill(outcome === "status unavailable"
        ? { status: 503, json: { ok: false, error: { message: "Status unavailable" } } }
        : { json: envelope({ ...config, generation, lastReloadAttempt }) });
    });
    await page.getByRole("button", { name: "Reload config", exact: true }).click();
    const dialog = page.getByRole("alertdialog");
    await dialog.getByRole("button", { name: "Reload config" }).click();
    await expect(dialog.getByRole("alert")).toHaveText(message);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    if (outcome === "status unavailable") {
      await expect(page.getByRole("alert")).toContainText("Status unavailable");
      await expect(page.getByRole("region", { name: "PostgreSQL ownership" })).toHaveCount(0);
    } else {
      await expect(lastReload).toContainText(outcome === "forbidden" ? "No reload attempts" : outcome);
      if (outcome === "Rejected" || outcome === "Failed") await expect(lastReload).toContainText(message);
    }
    expect(refreshes).toBe(outcome === "forbidden" ? 0 : 1);
    expect(attempts).toBe(1);
  });
}

test("a CSRF refresh cannot repeat a reload for a different administrator", async ({ page }) => {
  const model = await fixture(page, "admin", false);
  await page.goto(`${baseUrl}/ui/admin/system`);
  await expect(page.getByText("broker-west")).toBeVisible();
  let attempts = 0;
  await page.route("**/v1/admin/config/reload", route => {
    attempts++;
    model.session.principal = "another-admin";
    return route.fulfill({ status: 403, json: { ok: false, reasonCode: "csrf_invalid", error: { message: "Refresh session" } } });
  });
  await page.route("**/v1/admin/config/status", route => route.fulfill({ json: envelope({ ...config, nodeId: "broker-east" }) }));
  await page.getByRole("button", { name: "Reload config", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Reload config" }).click();
  await expect(page.getByText("broker-east")).toBeVisible();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  expect(attempts).toBe(1);
});

test("authorization denial refreshes the session and closes stale mutation dialogs without replay", async ({ page }) => {
  const model = await fixture(page, "admin", false);
  let attempts = 0;
  await page.route("**/v1/admin/config/reload", async (route) => {
    attempts++; model.session.role = "auditor";
    await route.fulfill({ status: 403, json: { ok: false, reasonCode: "admin_required", error: { message: "Administrator access required" } } });
  });
  await page.goto(`${baseUrl}/ui/admin/system`);
  await page.getByRole("button", { name: "Reload config", exact: true }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: /Reload/ }).click();
  await expect(page.getByText("Auditor · read-only", { exact: true })).toBeVisible();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reload config", exact: true })).toHaveCount(0);
  expect(attempts).toBe(1);
});

test("account access edits preview scope deletion and preserve an independent self-service flag", async ({ page }) => {
  await fixture(page, "admin", true);
  const target = { ...principal(), role: "service_policy_manager" };
  let updated: unknown;
  await page.route("**/v1/admin/principals/target", (route) => route.fulfill({ json: envelope(target) }));
  await page.route("**/v1/admin/policy/service-managers", (route) => route.fulfill({ json: envelope(["jira", "gitlab"].map((service) => ({ assignmentId: service, service, principalId: "target", principalStatus: "active", serviceConfigured: true, createdAt: "2026-09-29T00:00:00Z", createdBy: "admin" }))) }));
  await page.route("**/v1/admin/principals/target/access", async (route) => {
    updated = route.request().postDataJSON();
    Object.assign(target, updated);
    await route.fulfill({ json: envelope(target) });
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  await page.getByLabel("Role", { exact: true }).selectOption("auditor");
  await page.getByLabel("Self-service enabled", { exact: true }).uncheck();
  await page.getByRole("button", { name: "Save access", exact: true }).click();
  const confirmation = page.getByRole("alertdialog", { name: "Update account access?", exact: true });
  await expect(confirmation).toContainText("jira, gitlab");
  await expect(confirmation).toContainText("administrative API tokens");
  await confirmation.getByRole("button", { name: "Update access", exact: true }).click();
  await expect.poll(() => updated).toEqual({ role: "auditor", selfServiceEnabled: false });
  await expect(page.getByLabel("Role", { exact: true })).toHaveValue("auditor");
  await expect(page.getByLabel("Self-service enabled", { exact: true })).not.toBeChecked();
});

test("a manager role can change when policy is file-owned and assignments cannot be listed", async ({ page }) => {
  await fixture(page, "admin", true);
  const target = { ...principal(), role: "service_policy_manager" };
  let updated: unknown;
  let assignmentReads = 0;
  await page.route("**/v1/admin/config/status", (route) => route.fulfill({ json: envelope({ ...config, policyAuthority: "toml" }) }));
  await page.route("**/v1/admin/principals/target", (route) => route.fulfill({ json: envelope(target) }));
  await page.route("**/v1/admin/policy/service-managers", async (route) => {
    assignmentReads++;
    await route.fulfill({ status: 400, json: { ok: false, reasonCode: "managed_policy_required", error: { message: "Managed policy is required" } } });
  });
  await page.route("**/v1/admin/principals/target/access", async (route) => {
    updated = route.request().postDataJSON();
    Object.assign(target, updated);
    await route.fulfill({ json: envelope(target) });
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  await expect(page.getByText("Service management assignments are available only when identity and policy are managed.", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Save managed services", exact: true })).toHaveCount(0);
  await page.getByLabel("Role", { exact: true }).selectOption("auditor");
  await page.getByRole("button", { name: "Save access", exact: true }).click();
  const confirmation = page.getByRole("alertdialog", { name: "Update account access?", exact: true });
  await expect(confirmation).toContainText("Any stored direct management assignments will be removed.");
  await expect(confirmation).toContainText("Assignment names are unavailable while policy is file-owned.");
  await confirmation.getByRole("button", { name: "Update access", exact: true }).click();
  await expect.poll(() => updated).toEqual({ role: "auditor" });
  await expect(page.getByLabel("Role", { exact: true })).toHaveValue("auditor");
  expect(assignmentReads).toBe(0);
});

test("failed managed assignment reads block role-change confirmation and can be retried", async ({ page }) => {
  await fixture(page, "admin", true);
  let unavailable = true;
  await page.route("**/v1/admin/principals/target", (route) => route.fulfill({ json: envelope({ ...principal(), role: "service_policy_manager" }) }));
  await page.route("**/v1/admin/policy/service-managers", (route) => route.fulfill(unavailable
    ? { status: 503, json: { ok: false, reasonCode: "internal_error", error: { message: "Manager assignments unavailable" } } }
    : { json: envelope([{ assignmentId: "jira", service: "jira", principalId: "target", principalStatus: "active", serviceConfigured: true, createdAt: "2026-09-29T00:00:00Z", createdBy: "admin" }]) }));
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  await page.getByLabel("Role", { exact: true }).selectOption("auditor");
  await expect(page.getByText("Manager assignments unavailable", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Save access", exact: true })).toBeDisabled();
  unavailable = false;
  await page.getByRole("button", { name: "Retry", exact: true }).first().click();
  await page.getByRole("button", { name: "Save access", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Update account access?", exact: true })).toContainText("Direct management assignments will be removed: jira.");
});

test("manager services are selected directly on the account and allow several services", async ({ page }) => {
  await fixture(page, "admin", true);
  const target = { ...principal(), role: "service_policy_manager" };
  const assigned: string[] = [];
  await page.route("**/v1/admin/principals/target", (route) => route.fulfill({ json: envelope(target) }));
  await page.route("**/v1/admin/policy/catalog", (route) => route.fulfill({ json: envelope({ ...catalog, services: [...catalog.services, { ...catalog.services[0], service: "gitlab", displayName: "GitLab" }] }) }));
  await page.route("**/v1/admin/policy/service-managers", (route) => route.fulfill({ json: envelope(assigned.map((service) => ({ assignmentId: service, service, principalId: "target", principalStatus: "active", serviceConfigured: true, createdAt: "2026-09-29T00:00:00Z", createdBy: "admin" }))) }));
  await page.route("**/v1/admin/policy/services/*/managers/target", async (route) => {
    expect(route.request().method()).toBe("PUT");
    assigned.push(new URL(route.request().url()).pathname.split("/")[5]!);
    await route.fulfill({ json: envelope({}) });
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  await page.getByRole("checkbox", { name: "Jira", exact: true }).check();
  await page.getByRole("checkbox", { name: "GitLab", exact: true }).check();
  await page.getByRole("button", { name: "Save managed services", exact: true }).click();
  await expect.poll(() => assigned.slice().sort()).toEqual(["gitlab", "jira"]);
  await expect(page.getByRole("checkbox", { name: "Jira", exact: true })).toBeChecked();
  await expect(page.getByRole("checkbox", { name: "GitLab", exact: true })).toBeChecked();
});

test("Auditor direct creation URLs and the command palette expose no administrative mutations", async ({ page }) => {
  await fixture(page, "auditor", false);
  await page.goto(`${baseUrl}/ui/admin/policies/new`);
  await expect(page.getByText("Page not found", { exact: true })).toBeVisible();
  for (const path of ["/ui/admin/catalog?import=1", "/ui/admin/catalog/resources?item=new", "/ui/admin/catalog/resource-groups?item=new"]) {
    await page.goto(`${baseUrl}${path}`);
    await expect(page.getByRole("dialog")).toHaveCount(0);
  }
  await page.goto(`${baseUrl}/ui/admin/principals`);
  await page.getByRole("button", { name: "Search or jump to…", exact: false }).click();
  for (const label of ["Create user", "Create service account", "Create group", "Create grant", "Issue agent token", "Reload runtime configuration", "Import service"]) {
    await expect(page.getByRole("option", { name: label, exact: false })).toHaveCount(0);
  }
});

test("Auditor can inspect a stored import preview while discovery and acceptance stay unavailable", async ({ page }) => {
  const model = await fixture(page, "auditor", false);
  const definition = { action: "inspect", description: "Inspect the imported service", source: { toolName: "inspect" }, inputSchema: { type: "object" }, annotations: {}, readOnly: true };
  const imported = {
    definition: { service: "metrics", displayName: "Metrics", adapterKind: "mcp_http", endpoint: "https://example.test/mcp", executionBindings: [], connectionSettings: {}, discovery: { kind: "anonymous" }, transportAuth: false },
    status: "draft", version: 1, actions: [], slotVersions: {}, credentialInputs: {}, createdAt: "2026-09-29T00:00:00Z", updatedAt: "2026-09-29T00:00:00Z", createdBy: "admin", updatedBy: "admin"
  };
  const data = {
    service: imported, operatorAllowed: false, catalogRevision: 1, scopedMcp: { ready: false, issues: [], truncated: false }, scopedMcpWarnings: [], importAuthentication: [], affectedGrants: [], affectedGrantsByAction: {},
    preview: { service: "metrics", serviceVersion: 1, catalogRevision: 1, configRevision: "fixture", credentialVersions: {}, manifestHash: "fixture-preview", manifest: { protocolVersion: "fixture", metadata: {}, tools: [{ definition, unsupportedReason: null, readOnlyHint: true }] }, createdAt: "2026-09-29T00:00:00Z", expiresAt: "2026-09-30T00:00:00Z", createdBy: "admin" }
  };
  await page.route("**/v1/admin/imports", (route) => route.fulfill({ json: envelope({ catalogRevision: 1, operatorEnabled: false, gatewayBindings: [], availableKinds: [], importAuthentication: [], services: [imported] }) }));
  await page.route("**/v1/admin/imports/metrics/preview", (route) => route.fulfill({ json: envelope(data) }));
  await page.goto(`${baseUrl}/ui/admin/catalog/services/metrics/import`);
  await page.getByRole("button", { name: "Review preview", exact: true }).click();
  const preview = page.getByRole("dialog", { name: "Review discovered tools", exact: true });
  await expect(preview).toContainText("Inspect the imported service");
  await expect(preview.getByRole("button", { name: "Accept selected tools", exact: true })).toHaveCount(0);
  for (const field of await preview.locator("input:not([type=search]), select").all()) await expect(field).toBeDisabled();
  await preview.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(preview).toHaveCount(0);
  for (const name of ["Discover tools", "Edit configuration", "Enable", "Disable", "Retire"]) await expect(page.getByRole("button", { name, exact: true })).toHaveCount(0);
  expect(model.mutations).toEqual([]);
});

test("Microsoft group picker previews current membership and permits linking a group too large to preview", async ({page}) => {
  const model = await fixture(page,"admin",false);
  const objectId = "00000000-0000-0000-0000-000000000123";
  await page.route("**/v1/auth/session", route => route.fulfill({json:envelope({...model.session,loginOptions:{...model.session.loginOptions,microsoft:{enabled:true}}})}));
  await page.route("**/v1/admin/config/status", route => route.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true,failingMappings:0}})}));
  const pendingId = "usr-e436541c-3824-4240-94c7-c7ed54bdd70f";
  const members = [0,2,3].map(i=>({
    principalId:i === 0 ? pendingId : `person-${i}`,
    displayName:i === 0 ? "Prepared locally" : `person-${i}`,
    membership:{source:"local",microsoft:[],local:{addedBy:"admin",addedAt:"2026-10-20T02:04:06Z"}}
  }));
  await page.route("**/v1/admin/groups/onboarding", route => route.fulfill({json:envelope({
    groupId:"onboarding",displayName:"Onboarding",status:"active",linked:false,memberCount:members.length,
    agentTokenIssuance:{mode:"disabled",allowedExecutionContexts:[]},autoEnrollNewMicrosoftUsers:false,members,policyReferenceSections:[],
  })}));
  const writes: unknown[] = [];
  let finishRetry!: () => void;
  const retry = new Promise<void>(resolve => { finishRetry = resolve; });
  await page.route("**/external-group-bindings", async route => {
    if (route.request().method() === "POST") {
      writes.push(route.request().postDataJSON());
      if (writes.length === 1) return route.fulfill({status:503,json:{ok:false,error:{message:"Link unavailable"}}});
      await retry;
    }
    return route.fulfill({json:envelope([])});
  });
  await page.route("**/directory/microsoft/groups?q=*", route => route.fulfill({json:envelope({results:[
    {objectId, displayName:"Finance",mappedGroupId:null},{objectId:"blocked",displayName:"Already mapped",mappedGroupId:"staff"},
  ]})}));
  let tooLarge = false;
  let previewUnavailable = false;
  let singleMember = false;
  await page.route(`**/microsoft/groups/${objectId}/members`, route => previewUnavailable ? route.fulfill({status:503,json:{ok:false,reasonCode:"directory_unavailable"}}) : tooLarge
    ? route.fulfill({status:400,json:{ok:false,reasonCode:"directory_too_large",message:"too large"}})
    : singleMember ? route.fulfill({json:envelope({group:{objectId,displayName:"Finance"},count:1,
        members:[{principalId:pendingId,objectId:"o0",displayName:"person-0",accountEnabled:true}]})})
    : route.fulfill({json:envelope({group:{objectId,displayName:"Finance"},count:4,
      members:[...[pendingId,"person-1","person-2"].map((principalId,i)=>({principalId,objectId:`o${i}`,displayName:`person-${i}`,mail:`person${i}.directory-user@engineering.example.test`,accountEnabled:i!==1})),
        {principalId:null,objectId:"unowned",displayName:"Guest",mail:null,accountEnabled:true}]})}));
  await page.goto(`${baseUrl}/ui/admin/groups/onboarding/members`);
  const unlinked = page.getByRole("table",{name:"Members",exact:true});
  await expect(unlinked.getByText("Prepared locally")).toBeVisible();
  await expect(unlinked.getByRole("columnheader",{name:"Source"})).toHaveCount(0);
  await expect(unlinked.getByText(/^(Local|Entra|Both)$/)).toHaveCount(0);
  await page.getByRole("link",{name:"Microsoft mappings"}).click();
  const search = page.getByRole("combobox",{name:"Microsoft security group"});
  const create = page.getByRole("button",{name:"Link group"});
  await expect(page.getByText("Pick a Microsoft security group to link.")).toBeVisible();
  await expect(page.getByRole("button",{name:"Refresh now"})).toHaveCount(0);
  await search.fill("Fi");
  await expect(page.getByRole("option",{name:/Already mapped/})).toBeDisabled();
  await page.getByRole("option",{name:/Finance/}).click();
  await expect(page.getByText(objectId,{exact:true})).toBeVisible();
  const pickerBox = await search.boundingBox();
  const createBox = await create.boundingBox();
  expect(Math.abs(pickerBox!.y - createBox!.y)).toBeLessThan(5);
  await create.click();
  const preview=page.getByRole("dialog",{name:"Confirm group link"});
  // The members route resolves the reservation to the local principal ID.
  const prepared = preview.getByRole("row").filter({hasText:pendingId});
  await expect(prepared).toHaveCount(1);
  await expect(prepared.getByText("Both",{exact:true})).toBeVisible();
  await expect(preview.getByText("Prepared locally",{exact:true})).toHaveCount(0);
  for (const [person, source] of [["person-0","Both"],["person-1","Entra"],["person-2","Both"],["person-3","Local"],["Guest","Entra"]]) {
    await expect(preview.getByRole("row").filter({hasText:person}).getByText(source!,{exact:true})).toBeVisible();
  }
  await expect(preview.getByRole("row").filter({hasText:"person-1"})).toContainText("Disabled");
  await expect(preview.getByRole("row").filter({hasText:"Guest"})).toContainText("No Broker account");
  await expect(preview.getByText("4 members in Microsoft")).toBeVisible();
  const table = preview.getByRole("table", {name:"Microsoft group preview"});
  for (const width of [1440, 1024, 901]) {
    await page.setViewportSize({width, height:900});
    await expect(table.getByRole("columnheader")).toHaveText(["Name", "Email", "Microsoft account", "Broker account", "Membership"]);
    const accountId = prepared.getByTitle(pendingId);
    await expect(accountId).toHaveCSS("font-family", /mono/i);
    await expect(accountId).toHaveCSS("white-space", "nowrap");
    await expect(accountId).toHaveCSS("text-overflow", "ellipsis");
    expect(await accountId.evaluate(el => el.scrollWidth > el.clientWidth)).toBe(true);
    const markers = table.getByRole("cell", {name:/^(Local|Entra|Both)$/});
    await expect(markers).toHaveCount(5);
    for (const marker of await markers.all()) {
      await expect(marker).toBeInViewport({ratio:1});
    }
    expect(await table.evaluate(node => {
      for (let container = node.parentElement; container; container = container.parentElement) {
        if (container.scrollWidth > container.clientWidth + 1) return false;
        if (container.getAttribute("role") === "dialog") break;
      }
      return true;
    }), `confirmation table fits at ${width}px`).toBe(true);
  }
  expect(writes).toEqual([]);
  await preview.getByRole("button",{name:"Back"}).click();
  singleMember=true;
  await create.click();
  await expect(preview.getByText("1 member in Microsoft", {exact:true})).toBeVisible();
  await preview.getByRole("button",{name:"Back"}).click();
  // A match past the preview limit must still appear once as Both, never as Local.
  await page.route(`**/microsoft/groups/${objectId}/members`, route => route.fulfill({json:envelope({
    group: {objectId, displayName: "Finance"}, count: 10_000,
    members: Array.from({length: 10_000}, (_, i) => ({
      objectId: `object-${i}`, displayName: `Member ${i}`, mail: null, accountEnabled: true,
      principalId: i === 0 ? pendingId : i === 9_999 ? "person-2" : null
    }))
  })}), {times: 1});
  await create.click();
  await expect(preview).toContainText("10000 members in Microsoft");
  await expect(preview).toContainText("9498 more members in Microsoft");
  await expect(table.locator("tbody tr")).toHaveCount(503);
  await expect(table.getByText("Member 500", {exact: true})).toBeVisible();
  await expect(table.getByText("Member 501", {exact: true})).toHaveCount(0);
  await expect(table.locator("tr").filter({hasText: "Member 9999"})).toContainText("Both");
  await expect(table.locator("tr").filter({hasText: "person-3"})).toContainText("Local");
  await preview.getByRole("button",{name:"Back"}).click();
  previewUnavailable=true;
  await create.click();
  const failed = preview.getByText("Microsoft could not return the member list. Choose Link group to continue without a preview.");
  await expect(failed).toBeVisible();
  await expect(preview.locator(".wb-tone-danger > svg")).toBeVisible();
  await expect(preview.getByRole("button",{name:"Link group"})).toBeEnabled();
  await preview.getByRole("button",{name:"Back"}).click();
  previewUnavailable=false;
  tooLarge=true;
  await page.getByRole("button",{name:"Link group"}).click();
  await expect(preview.locator(".wb-tone-warning").getByText(/10,000 members or 100 pages/)).toBeVisible();
  await expect(preview.locator(".wb-tone-warning > svg")).toBeVisible();
  await expect(preview).toContainText("Linking it prevents manual additions, and membership cannot sync while the group exceeds either limit.");
  await preview.getByRole("button",{name:"Link group"}).click();
  await expect(preview.getByText("Link unavailable")).toBeVisible();
  await preview.getByRole("button",{name:"Link group"}).click();
  await expect.poll(()=>writes).toEqual([{externalGroupId:objectId},{externalGroupId:objectId}]);
  await expect(preview.getByText("Link unavailable")).toHaveCount(0);
  finishRetry();
  await expect(preview).toHaveCount(0);
});

for (const role of ["admin","auditor"] as const) {
  test(`${role} viewing a disabled Microsoft login gets the permitted picker controls`, async ({page}) => {
    const model = await fixture(page, role, false);
    const id = "00000000-0000-0000-0000-000000000099";
    await page.route("**/v1/auth/session", route => route.fulfill({json:envelope({...model.session,loginOptions:{microsoft:{enabled:true}}})}));
    await page.route("**/v1/admin/config/status",route=>route.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true}})}));
    await page.route("**/target/login-methods",route=>route.fulfill({json:envelope([
      {method:"oidc",status:"disabled",oidc:{provider:"microsoft",tenantId:"tenant",userObjectId:id}},
    ])}));
    const otherOwner = "usr-5d0b8e93-1ca6-41c3-b048-ded9aa0cf12a";
    await page.route(`**/v1/admin/principals/${otherOwner}`, route => route.fulfill({json:envelope({...principal(otherOwner),displayName:"Alex Broker"})}));
    await page.route("**/directory/microsoft/users?q=*",route=>route.fulfill({json:envelope({results:[
      {objectId:id,displayName:"Ada Directory",userPrincipalName:"ada@tenant.example",linkedPrincipalId:"target",accountEnabled:true},
      {objectId:"other",displayName:"Ada Directory",mail:"other@tenant.example",linkedPrincipalId:otherOwner,accountEnabled:true},
    ]})}));
    await page.goto(`${baseUrl}/ui/admin/principals/target`);
    await expect(page.getByText(id,{exact:true})).toBeVisible();
    const picker = page.getByRole("combobox",{name:"Microsoft user"});
    if (role === "auditor") {
      await expect(picker).toHaveCount(0);
      return;
    }
    await picker.fill("Ada");
    const owned = page.getByRole("option",{name:/Ada Directory.*other@tenant.example.*Already linked to Alex Broker/});
    await expect(owned).toBeDisabled();
    await expect(owned).not.toContainText(otherOwner);
    await page.getByRole("option",{name:/Ada Directory.*ada@tenant.example/}).click();
    await expect(page.getByText("Microsoft user",{exact:true})).toBeVisible();
    await expect(page.getByText("ada@tenant.example",{exact:true})).toBeVisible();
    await expect(page.getByText("Confirm Principal ID",{exact:true})).toBeVisible();
    await expect(page.getByLabel("Confirm Principal ID")).toHaveAttribute("placeholder","Type the principal ID");
    await page.getByLabel("Confirm Principal ID").fill("target");
    await page.getByRole("checkbox",{name:/Allow this Microsoft account/}).check();
    const linking = page.waitForRequest(request => request.method() === "PUT" && request.url().endsWith("/target/login-methods/oidc/microsoft"));
    await page.getByRole("button",{name:"Link Microsoft sign-in"}).click();
    expect((await linking).postDataJSON()).toEqual({userObjectId:id});
  });
}

test("linking preserves the username, warns about Microsoft blocks and confirms only the selected user", async ({page}) => {
  const model = await fixture(page, "admin", false);
  const person = {...principal(), displayName: "Jamie", email: "old@example.test", accountUsername: {
    name: {accountUsername: "old"}, mode: "from_email", liveKeys: 2, state: "usable"
  }};
  await page.route("**/v1/auth/session", route => route.fulfill({json: envelope({...model.session, loginOptions: {microsoft: {enabled: true}}})}));
  await page.route("**/v1/admin/config/status", route => route.fulfill({json: envelope({...config, microsoftDirectory: {enabled: true}})}));
  await page.route("**/v1/admin/principals/target", route => route.fulfill({json: envelope(person)}));
  await page.route("**/directory/microsoft/users?q=*", route => route.fulfill({json: envelope({results: [
    {objectId: "disabled", displayName: "Jamie Former", mail: "former@example.test", accountEnabled: false},
    {objectId: "enabled", displayName: "Jamie Current", mail: "new@example.test", accountEnabled: true}
  ]})}));
  const writes: unknown[] = [];
  await page.route("**/target/login-methods/oidc/microsoft", route => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({json: envelope({method: "oidc", status: "active",
      accountUsernameChange: {before: person.accountUsername.name, after: person.accountUsername.name, renamed: false, endedKeys: 0}
    })});
  });
  await page.goto(`${baseUrl}/ui/admin/principals/target`);
  const signIn = page.getByRole("region", {name: "Sign-in methods"});
  await expect(signIn).toContainText("Broker blocks all sign-in, including local passwords");
  await expect(signIn).not.toContainText("Linking Microsoft keeps");
  await expect(signIn).toContainText("keeps any existing username");
  await expect(signIn).toContainText("ends browser sessions and provider OAuth connections");
  await expect(signIn).not.toContainText("active access keys stop working");
  const picker = signIn.getByRole("combobox", {name: "Microsoft user"});
  const confirmId = signIn.getByLabel("Confirm Principal ID");
  const acknowledge = signIn.getByRole("checkbox", {name: /Allow this Microsoft account/});
  const link = signIn.getByRole("button", {name: "Link Microsoft sign-in"});
  await picker.fill("Jamie");
  await page.getByRole("option", {name: /Jamie Former.*Disabled in Microsoft/}).click();
  await expect(signIn).toContainText("Broker will block this account immediately");
  await confirmId.fill("target");
  await acknowledge.check();
  await expect(link).toBeEnabled();
  await picker.fill("Jamie");
  await page.getByRole("option", {name: /Jamie Current/}).click();
  await expect(confirmId).toHaveValue("");
  await expect(acknowledge).not.toBeChecked();
  await expect(link).toBeDisabled();
  await expect(signIn).not.toContainText("Broker will block this account immediately");
  await confirmId.fill("target");
  await acknowledge.check();
  await link.click();
  await expect(signIn).toContainText("The username stayed old. No access keys ended.");
  expect(writes).toEqual([{userObjectId: "enabled"}]);
});

test("Create user sends only the picked Microsoft identity and account settings", async ({page}) => {
  await fixture(page,"admin",false);
  const objectId="00000000-0000-0000-0000-000000000099";
  await page.route("**/v1/admin/config/status",r=>r.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true,failingMappings:0},microsoftEnrollment:{available:true}})}));
  await page.route("**/directory/microsoft/users?q=*",r=>r.fulfill({json:envelope({results:[{objectId,displayName:"Ada Directory",mail:"ada@example.test",linkedPrincipalId:null,accountEnabled:false}]})}));
  let body: Record<string,unknown> | undefined;
  await page.route("**/v1/admin/principals",r=>{
    if(r.request().method()==="POST"){
      body=r.request().postDataJSON();
      return r.fulfill({json:envelope(principal("created"))});
    }
    return r.fulfill({json:envelope([principal()])});
  });
  await page.goto(`${baseUrl}/ui/admin/principals`);
  await page.getByRole("button",{name:"Create user",exact:true}).click();
  const dialog=page.getByRole("dialog",{name:"Create user",exact:true});
  await expect(dialog.getByLabel("Microsoft email")).toHaveCount(0);
  await expect(dialog.getByLabel("Display name")).toHaveCount(0);
  await dialog.getByRole("combobox",{name:"Microsoft user"}).fill("Ada");
  await page.getByRole("option",{name:/Ada Directory.*Disabled in Microsoft/}).click();
  await expect(dialog.getByText("ada@example.test",{exact:true})).toBeVisible();
  await expect(dialog).toContainText("Broker will block this account immediately");
  await dialog.getByRole("button",{name:"Create user"}).click();
  await expect.poll(()=>body?.microsoftUserObjectId).toBe(objectId);
  for (const field of ["principalId","displayName","email","externalSubject","microsoftEnrollment"]) expect(body).not.toHaveProperty(field);
});

test("directory search distinguishes a failure from an empty result and clears it on the next input", async ({page}) => {
  await fixture(page,"admin",false);
  await page.route("**/v1/admin/config/status", route => route.fulfill({
    json:envelope({...config,microsoftDirectory:{enabled:true},microsoftEnrollment:{available:true}})
  }));
  await page.route("**/directory/microsoft/users?q=*", route => {
    const query = new URL(route.request().url()).searchParams.get("q");
    if (query === "many") return route.fulfill({json:envelope({results:Array.from({length:20}, (_,i) =>
      ({objectId:`person-${i}`, displayName:`Person ${i}`, mail:`person${i}@example.test`}))})});
    return query === "offline" ? route.fulfill({status:503,json:{ok:false,reasonCode:"directory_unavailable"}}) :
      route.fulfill({json:envelope({results:[]})});
  });
  await page.goto(`${baseUrl}/ui/admin/principals`);
  await page.getByRole("button",{name:"Create user",exact:true}).click();
  const picker = page.getByRole("combobox",{name:"Microsoft user"});
  await picker.fill("many");
  const list = page.locator(".wb-listbox");
  await expect(list.getByRole("option")).toHaveCount(21);
  const listBox = await list.boundingBox();
  const footerBox = await page.getByRole("dialog").locator(".wb-modal-foot").boundingBox();
  expect(listBox!.y + listBox!.height).toBeLessThan(footerBox!.y);
  const failure = page.getByText("Could not search the Microsoft directory. Try again.",{exact:true});
  await picker.fill("offline");
  const errorRow = page.getByRole("option", {name:"Could not search the Microsoft directory. Try again."});
  await expect(errorRow).toBeDisabled();
  await expect(errorRow.locator("svg")).toBeVisible();
  await expect(errorRow).toHaveCSS("opacity", "1");
  const errorColor = await errorRow.evaluate(el => {
    const sample = document.createElement("span");
    sample.style.color = "var(--wb-danger-text)";
    el.append(sample);
    const color = getComputedStyle(sample).color;
    sample.remove();
    return color;
  });
  await expect(errorRow).toHaveCSS("color", errorColor);
  await expect(page.getByText("No matches",{exact:true})).toHaveCount(0);
  await picker.fill("a");
  await expect(failure).toHaveCount(0);
  await picker.fill("absent");
  await expect(page.locator(".wb-listbox").getByText("No matches",{exact:true})).toBeVisible();
  await picker.fill("offline");
  await expect(failure).toBeVisible();
  await picker.press("Escape");
  await expect(failure).toHaveCount(0);
});

test("disabled mappings explain their refresh errors without offering Refresh now", async ({page}) => {
  const model = await fixture(page,"admin",false);
  await page.route("**/v1/auth/session", route => route.fulfill({json:envelope({
    ...model.session,loginOptions:{...model.session.loginOptions,microsoft:{enabled:true}}
  })}));
  await page.route("**/v1/admin/config/status", route => route.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true}})}));
  await page.route("**/v1/admin/groups/onboarding", route => route.fulfill({json:envelope({
    groupId:"onboarding",displayName:"Onboarding",status:"active",linked:true,memberCount:0,
    agentTokenIssuance:{mode:"disabled",allowedExecutionContexts:[]},autoEnrollNewMicrosoftUsers:false,members:[],policyReferenceSections:[]
  })}));
  const errors = [
    ["directory_unavailable", "The last refresh could not reach Microsoft. Refreshes resume when this link is enabled."],
    ["directory_object_not_found", "Microsoft could not find this group. Check its object ID."],
    ["directory_not_security_group", "Microsoft requires a security group. Check the group type."],
    ["directory_too_large", "This group exceeds the limit of 10,000 members or 100 pages. Link a smaller security group."],
  ] as const;
  await page.route("**/external-group-bindings", route => route.fulfill({json:envelope(errors.map(([code],i) => ({
    bindingId:`binding-${i}`,groupId:"onboarding",externalGroupId:`group-${i}`,status:"disabled",directoryName:`Directory group ${i}`,
    directoryError:code,directoryRefreshedAt:null
  })))}));
  await page.goto(`${baseUrl}/ui/admin/groups/onboarding/microsoft`);
  const table = page.getByRole("table",{name:"Microsoft group mappings"});
  for (const [code, message] of errors) {
    await expect(table.getByText(message, {exact: true})).toBeVisible();
    await expect(table.getByTitle(code)).toHaveCount(0);
  }
  await expect(table.getByText("No successful refresh yet.")).toHaveCount(4);
  await expect(page.getByRole("button",{name:"Refresh now"})).toHaveCount(0);
});

test("a user's groups show each membership source and omit linked groups from the add picker", async ({page}) => {
  await fixture(page,"admin",false);
  await page.route("**/v1/admin/config/status", route => route.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true,failingMappings:0}})}));
  const memberships = ["local","microsoft","local_and_microsoft"].map((source,i) => ({
    groupId:`source-${i}`, effective:true, source, microsoft:[], local:source==="microsoft" ? null : {createdBy:"admin",createdAt:"2026-10-20T00:00:00Z"}
  }));
  const groups = [...memberships.map(m=>m.groupId), "available-group", "linked-group"].map(groupId=>({
    groupId, displayName:groupId, status:"active", linked:groupId!=="available-group", memberCount:0
  }));
  await page.route("**/v1/admin/principals/target", route=>route.fulfill({json:envelope({...principal(), groupMemberships:memberships})}));
  await page.route("**/v1/admin/groups", route=>route.fulfill({json:envelope(groups)}));
  await page.goto(`${baseUrl}/ui/admin/principals/target/groups`);
  for (const [i, label] of ["Local","Entra","Both"].entries()) {
    await expect(page.getByRole("row").filter({hasText:`source-${i}`}).getByText(label,{exact:true})).toBeVisible();
  }
  await page.getByRole("combobox",{name:"Group",exact:true}).click();
  await expect(page.getByRole("option",{name:/available-group/})).toBeVisible();
  await expect(page.getByRole("option",{name:/linked-group/})).toHaveCount(0);
  await page.getByRole("combobox",{name:"Group",exact:true}).press("Escape");

  await page.route("**/v1/admin/principals/target/groups/source-2", route => {
    memberships[2] = {...memberships[2]!, local:null, source:"microsoft"};
    return route.fulfill({json:envelope({removed:true,effectiveMembershipRemains:true})});
  });
  const both = page.getByRole("row").filter({hasText:"source-2"});
  await both.hover();
  await both.getByRole("button",{name:"Remove source-2"}).click();
  const confirm = page.getByRole("alertdialog", {name:"Remove group?"});
  await expect(confirm).toContainText("Any current Microsoft membership in this group still applies.");
  await confirm.getByRole("button",{name:"Remove group",exact:true}).click();
  await expect(page.getByText("Local membership removed. Microsoft membership remains effective through its group mapping.")).toBeVisible();
  await expect(both.getByText("Entra",{exact:true})).toBeVisible();
});

test("group creation prefills the directory name and a full picker page asks for more text", async ({page}) => {
  await fixture(page,"admin",false);
  await page.route("**/v1/admin/config/status", route=>route.fulfill({json:envelope({...config,microsoftDirectory:{enabled:true,failingMappings:0}})}));
  await page.route("**/directory/microsoft/groups?q=*", route=>route.fulfill({json:envelope({
    results:Array.from({length:20},(_,i)=>({objectId:`00000000-0000-0000-0000-${String(i+1).padStart(12,"0")}`,displayName:`Finance ${i+1}`,mappedGroupId:null}))
  })}));
  await page.goto(`${baseUrl}/ui/admin/principals?kind=groups`);
  await page.getByRole("button",{name:"Create group",exact:true}).click();
  const dialog=page.getByRole("dialog",{name:"Create group"});
  const enrollment = dialog.getByRole("checkbox", {name:"Automatically add new Microsoft users"});
  await expect(enrollment).toHaveAccessibleDescription(/Local membership lasts until removed/);
  await expect(dialog.getByLabel("Display name")).toHaveValue("");
  await dialog.getByRole("combobox",{name:"Microsoft security group"}).fill("Fi");
  const prompt = page.getByRole("listbox").getByRole("option").last();
  await expect(prompt).toHaveText("Showing 20 results. Type more to narrow the search.");
  await expect(prompt).toBeDisabled();
  await page.getByRole("option",{name:/Finance 12/}).click();
  await expect(dialog.getByLabel("Display name")).toHaveValue("Finance 12");
  const id = dialog.getByText("00000000-0000-0000-0000-000000000012", {exact:true});
  await expect(id).toBeVisible();
  await expect(id).toHaveCSS("font-family", /mono/i);
  await expect(enrollment).toHaveAccessibleDescription("Automatic local enrollment is ignored for Microsoft-linked groups.");
  await expect(page.getByText("Showing 20 results. Type more to narrow the search.")).toHaveCount(0);
});
