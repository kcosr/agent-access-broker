import { ownerAccess } from "./support/owner-access";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { AgentTokenOptions, AuditRecord } from "../src/types";
import { independentEffectiveAccess } from "../unit/access.fixture";
import { servePortalAssets, type PortalAssets } from "./support/portal-assets";

// The phone layout (the chromium-phone project: touch, mobile viewport) against
// explicit API fixtures. Below 900px the narrow bar and its Menu replace the top
// bar; 915x412 landscape keeps the top bar. Positions are checked with bounding
// boxes and hit tests, since the app frame clips what overflows it.
let assets: PortalAssets;
let baseUrl: string;
const envelope = (result: unknown) => ({ ok: true, result });
const stamp = { createdAt: "2026-10-14T00:00:00Z", updatedAt: "2026-10-14T00:00:00Z", createdBy: "admin", updatedBy: "admin" };
const access = { source: "user", contexts: [{ executionContext: "default", mode: "write_capable", groupIds: [] }] };
const session = {
  authenticated: true, principal: "admin", displayName: "Ada Admin", role: "admin", selfServiceEnabled: true, policyManagementServices: [], auditQueryable: true,
  csrfHeader: "x-csrf-token", csrfToken: "fixture", signInMethods: { localPassword: "active", microsoft: "absent" }, loginOptions: { localPassword: { enabled: true } },
  tokenIssuancePolicy: { selfAgentInvoke: { access, defaultTtl: "1h", maxTtl: "8h", options: ["1h", "8h"] } }
};
const principal = (id: string, displayName: string) => ({ principalId: id, kind: "user", role: "user", selfServiceEnabled: true, displayName, groups: [], status: "active", signInMethods: { localPassword: "active", microsoft: "absent" }, agentTokenIssuance: { mode: "inherit", allowedExecutionContexts: [] }, agentTokenIssuancePolicy: { source: "default", contexts: [] }, groupMemberships: [], policyReferenceSections: [], activePolicyGroupSubjects: [], ...stamp });
const config = { identityAuthority: "managed", policyAuthority: "managed", nodeId: "n".repeat(128), generation: 3, policyGeneration: 1, loadedAt: stamp.createdAt, configHash: "fixture" };
// Two services with an action of the same name: ungrouped Access must keep them apart.
const resourceAction = (action: string, readOnly: boolean) => ({ scope: "resource" as const, action, readOnly, description: `${action} description`, executionContexts: ["default"], requiredScopeTypes: ["project"], resourceType: "jira_project" as const, effectiveAccessByExecutionContext: { default: [{ included: [{ kind: "all" as const }], excluded: [] }] } });
const options: AgentTokenOptions = {
  policyGeneration: 1, agentTokenIssuancePolicy: access as AgentTokenOptions["agentTokenIssuancePolicy"], executionContexts: ["default"],
  resources: [{ id: "project", displayName: "Example project", resourceType: "jira_project", selector: { kind: "exact", value: "EXAMPLE" }, allowedExecutionContexts: ["default"], enabled: true }],
  resourceGroups: [],
  services: [
    { service: "jira", displayName: "Jira", brokerHosts: [], executionContexts: ["default"], actions: [resourceAction("issue.view", true), resourceAction("issue.create", false)] },
    { service: "tracker", displayName: "Tracker", brokerHosts: [], executionContexts: ["default"], actions: [resourceAction("issue.view", true), resourceAction("record.update", false)] }
  ],
  mcp: null
};
const catalog = {
  services: [
    { service: "jira", displayName: "Jira", surface: "http", actions: [{ action: "issue.view", description: "View an issue", readOnly: true, requiredScopeTypes: [], credentialModes: ["service"] }], resourceScopes: {}, configuredCredentialModes: ["service"] },
    { service: "tracker", displayName: "Tracker", surface: "http", actions: [{ action: "issue.view", description: "View a record", readOnly: true, requiredScopeTypes: [], credentialModes: ["service"] }], resourceScopes: {}, configuredCredentialModes: ["service"] }
  ],
  subjects: { users: [], groups: [], anonymous: false }, resources: [], resourceGroups: [], executionContexts: { allowedValues: ["default"], defaultContext: "default" }
};
const grant = (grantRef: string, service: string) => ({ grantRef, grantId: grantRef, writable: true, version: 1, subjects: ["user:alice"], service, actions: ["issue.view"], credentialMode: "service", executionContexts: ["default"], status: "active", resources: { resourceIds: [], resourceGroupIds: [] } });
const token = { tokenId: "9d7e4b1a-2c3f-4e5d-8a6b-7c8d9e0f1a2b", principalId: "admin", name: "laptop-cli", tokenClass: "agent_invoke", scopes: { readOnly: false, allowedExecutionContexts: ["default"] }, createdAt: stamp.createdAt, createdBy: "admin", expiresAt: "2027-01-14T00:00:00Z" };
const record = (id: string, service: string, action: string, decision = "allow"): AuditRecord => ({ auditId: id, nodeId: "fixture", timestamp: new Date().toISOString(), agentRequestId: id, brokerRequestId: `request-${id}`, principal: "admin", service, action, decision } as AuditRecord);
const records = [record("login", "broker", "auth.local.login"), record("grant", "broker", "admin.policy.grants.create"), record("view", "tracker", "issue.view", "deny"), record("failed", "jira", "issue.create", "error")];

async function fixture(page: Page) {
  const model = { signedIn: true, logouts: 0, errors: [] as string[] };
  page.on("pageerror", (error) => model.errors.push(error.message));
  await page.route("**/v1/**", async (route) => {
    const request = route.request();
    const pathname = new URL(request.url()).pathname;
    let result: unknown = [];
    if (pathname === "/v1/auth/session") result = model.signedIn ? session : { authenticated: false, loginOptions: { localPassword: { enabled: true } } };
    else if (pathname === "/v1/auth/logout") {
      model.logouts++;
      model.signedIn = false;
      result = { authenticated: false, loginOptions: { localPassword: { enabled: true } } };
    } else if (pathname === "/v1/resource-types") return route.fulfill({ json: { resourceTypes: [] } });
    // A discovery route: its body is the result itself, without an envelope.
    else if (pathname === "/v1/me") return route.fulfill({ json: { access: ownerAccess(session.principal), serviceLimits: [{ service: "jira", requests: 1000, windowSeconds: 60 }, { service: "tracker-with-a-long-service-identifier", requests: 250000, windowSeconds: 86400 }] } });
    else if (pathname === "/v1/credentials") result = { connections: [], retained: [] };
    else if (pathname === "/v1/tokens/options") result = options;
    else if (pathname === "/v1/tokens/effective-access") result = independentEffectiveAccess(options);
    else if (pathname.endsWith("/effective-access")) result = { policyGeneration: 1, access: [] };
    else if (pathname === "/v1/tokens") result = [token];
    else if (pathname === "/v1/admin/config/status") result = config;
    else if (pathname === "/v1/admin/policy/status") result = { ...config, writable: true, policyGeneration: 1, counts: { active: 2, disabled: 0, deleted: 0 }, managementScope: { kind: "global" } };
    else if (pathname === "/v1/admin/policy/catalog") result = catalog;
    else if (pathname === "/v1/admin/policy/grants") result = [grant("jira-issue-readers", "jira"), grant("tracker-issue-readers", "tracker")];
    else if (pathname === "/v1/admin/principals") result = [principal("admin", "Ada Admin"), principal("alice", "Alice Example")];
    else if (pathname === "/v1/admin/access-key-types") result = { accessKeyTypes: [] };
    else if (pathname === "/v1/admin/imports") result = { catalogRevision: 1, operatorEnabled: false, gatewayBindings: [], availableKinds: [], importAuthentication: [], services: [] };
    else if (pathname.endsWith("/audit/options")) result = { services: [{ service: "broker", actions: ["auth.local.login"] }] };
    else if (pathname.endsWith("/audit/events")) result = { items: records, nextCursor: null };
    await route.fulfill({ json: envelope(result) });
  });
  return model;
}

test.beforeAll(async () => {
  assets = await servePortalAssets();
  baseUrl = assets.baseUrl;
});
test.afterAll(async () => {
  await assets.close();
});

const ADMIN_SECTIONS = ["Policies", "Principals", "Catalog", "Audit"];
const SELF_SECTIONS = ["Access", "Tokens", "Credentials", "Activity"];
/** The main pane's name where it differs from the section's. */
const SECTION_MAIN: Record<string, string> = { Catalog: "Services" };
const PAGES = [
  { path: "/ui/admin/policies", main: "Policies" },
  { path: "/ui/admin/principals", main: "Principals" },
  { path: "/ui/admin/catalog", main: "Services" },
  { path: "/ui/admin/audit", main: "Audit" },
  { path: "/ui/access?group=none", main: "Access" },
  { path: "/ui/tokens", main: "Tokens" },
  { path: "/ui/account", main: "Account" }
];
const VIEWPORTS = [
  { width: 360, height: 740 },
  { width: 412, height: 915 },
  { width: 480, height: 1040 },
  { width: 915, height: 412 }
];

/** The bar: the narrow bar on phones, the top bar in landscape above 900px. */
const bar = (page: Page) => page.getByRole("banner");

/** Fully inside the viewport, and the element a tap at its centre reaches. */
async function expectTappable(control: Locator) {
  await expect(control).toBeVisible();
  const placement = await control.evaluate((element) => {
    const box = element.getBoundingClientRect();
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return {
      inside: box.left >= -0.5 && box.top >= -0.5 && box.right <= window.innerWidth + 0.5 && box.bottom <= window.innerHeight + 0.5 && box.width > 0 && box.height > 0,
      onTop: hit !== null && (hit === element || element.contains(hit))
    };
  });
  expect(placement, await control.evaluate((element) => element.outerHTML.slice(0, 160))).toEqual({ inside: true, onTop: true });
}

/**
 * Content of the main pane that is clipped or wider than the pane: a table must
 * fit or scroll in a wrapper of its own, and nothing else may run past the pane
 * or be cut off by an ancestor that clips (truncation with an ellipsis aside).
 */
function layoutProblems(page: Page) {
  return page.getByRole("main").evaluate((main) => {
    const problems: string[] = [];
    const right = main.getBoundingClientRect().right + 1;
    const describe = (element: Element) => `${element.tagName.toLowerCase()} "${(element.textContent ?? "").trim().slice(0, 40)}"`;
    const shown = (element: Element) => {
      const box = element.getBoundingClientRect();
      return box.width > 1 && box.height > 1 && element.checkVisibility();
    };
    /** Inside a horizontally scrolling wrapper that holds only it (a table scroller, a tab strip). */
    const ownScroller = (element: Element) => {
      for (let node = element.parentElement; node && node !== main; node = node.parentElement) {
        const style = getComputedStyle(node);
        if ((style.overflowX === "auto" || style.overflowX === "scroll") && node.getBoundingClientRect().width < main.getBoundingClientRect().width - 1) return true;
      }
      return false;
    };
    for (const table of main.querySelectorAll("table")) {
      if (!shown(table)) continue;
      const scroller = table.parentElement;
      const style = scroller ? getComputedStyle(scroller) : null;
      const wrapped = scroller && style && (style.overflowX === "auto" || style.overflowX === "scroll") && scroller.children.length === 1;
      if (!wrapped && table.getBoundingClientRect().right > right) problems.push(`table ${table.getAttribute("aria-label") ?? describe(table)} is ${Math.round(table.getBoundingClientRect().width)}px wide`);
      if (!wrapped && scroller && (getComputedStyle(scroller).overflowX === "hidden" || getComputedStyle(scroller).overflowX === "clip") && table.scrollWidth > scroller.clientWidth + 1) problems.push(`table ${describe(table)} is clipped`);
    }
    for (const element of main.querySelectorAll("*")) {
      if (!shown(element) || element.closest("table") || ownScroller(element)) continue;
      const style = getComputedStyle(element);
      if (element.getBoundingClientRect().right > right) problems.push(`${describe(element)} runs past the pane`);
      else if ((style.overflowX === "hidden" || style.overflowX === "clip") && style.textOverflow !== "ellipsis" && !element.matches("input, textarea, select") && element.scrollWidth > element.clientWidth + 1 && ![...element.children].some((child) => getComputedStyle(child).textOverflow === "ellipsis")) problems.push(`${describe(element)} is clipped`);
    }
    return [...new Set(problems)];
  });
}

async function openMenu(page: Page) {
  await bar(page).getByRole("button", { name: "Menu", exact: true }).tap();
  await expect(page.getByRole("button", { name: "Close menu", exact: true })).toBeVisible();
}

test("System fits a maximum-length node ID on a phone", async ({ page }) => {
  const model = await fixture(page);
  await page.goto(`${baseUrl}/ui/admin/system`);
  await expect(page.getByText(config.nodeId, { exact: true })).toBeVisible();
  expect(await layoutProblems(page)).toEqual([]);
  expect(model.errors).toEqual([]);
});

for (const viewport of VIEWPORTS) {
  const narrow = viewport.width <= 900;
  test.describe(`${viewport.width}x${viewport.height}`, () => {
    test.use({ viewport });

    test("every page keeps its bar controls on screen and fits its tables and settings rows", async ({ page }) => {
      const model = await fixture(page);
      for (const { path, main } of PAGES) {
        await page.goto(`${baseUrl}${path}`);
        await expect(page.getByRole("main", { name: main, exact: true })).toBeVisible();
        await expect(page.getByRole("main").getByRole("table").first()).toBeVisible();
        if (narrow) await expect(page.getByRole("button", { name: "Menu", exact: true })).toBeVisible();
        const controls = bar(page).locator("a:visible, button:visible");
        expect(await controls.count()).toBeGreaterThanOrEqual(narrow ? 4 : 6);
        for (const control of await controls.all()) await expectTappable(control);
        expect(await layoutProblems(page), path).toEqual([]);
      }
      expect(model.errors).toEqual([]);
    });

    test("tables keep services, row actions and actions in view", async ({ page }) => {
      const model = await fixture(page);
      await page.goto(`${baseUrl}/ui/access?group=none`);
      const accessTable = page.getByRole("table", { name: "Access", exact: true });
      // Same-named actions of two services: the service stays beside each on phones.
      await expect(accessTable.getByRole("row", { name: /issue\.view/ })).toHaveCount(2);
      if (narrow) {
        await expect(accessTable.getByRole("columnheader", { name: "Service" })).toBeVisible();
        for (const name of ["Jira", "Tracker"]) await expect(accessTable.getByRole("cell", { name, exact: true }).first()).toBeVisible();
      }
      await page.goto(`${baseUrl}/ui/tokens`);
      for (const name of ["Pause laptop-cli", "Revoke laptop-cli"]) {
        const button = page.getByRole("button", { name, exact: true });
        await expectTappable(button);
        // Touch screens have no hover to reveal row actions; they stay shown.
        expect(await button.evaluate((element) => getComputedStyle(element.closest(".wb-row-actions") ?? element).opacity)).toBe("1");
      }
      await page.goto(`${baseUrl}/ui/admin/audit`);
      const auditTable = page.getByRole("table", { name: "Audit records", exact: true });
      // Decisions keep a shape cue, not only a colour: each phone row shows its decision's icon.
      if (narrow) for (const decision of ["Allowed", "Denied"]) await expect(auditTable.getByRole("img", { name: decision, exact: true }).first()).toBeVisible();
      for (const action of ["auth.local.login", "issue.view", "issue.create"]) {
        const link = auditTable.getByRole("link", { name: new RegExp(`^${action.replace(".", "\\.")} on `) }).first();
        await expectTappable(link);
        expect(await link.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
      }
      expect(model.errors).toEqual([]);
    });

    test("every section of both spaces is reachable", async ({ page }) => {
      const model = await fixture(page);
      for (const [landing, space, sections] of [["/ui/admin/policies", "Admin", ADMIN_SECTIONS], ["/ui/access", "My access", SELF_SECTIONS]] as const) {
        await page.goto(`${baseUrl}${landing}`);
        const navigation = page.getByRole("navigation", { name: space, exact: true });
        if (!narrow) await expect(navigation).toBeVisible();
        for (const section of sections) {
          if (narrow) {
            await openMenu(page);
            const link = page.getByRole("navigation", { name: space, exact: true }).getByRole("link", { name: section, exact: true });
            await link.scrollIntoViewIfNeeded();
            await expectTappable(link);
            await link.tap();
            await expect(page.getByRole("button", { name: "Close menu", exact: true })).toHaveCount(0);
          } else {
            const tab = navigation.getByRole("link", { name: section, exact: true });
            if (await tab.isVisible()) {
              await expectTappable(tab);
              await tab.tap();
            } else {
              const more = navigation.getByRole("button", { name: "More", exact: true });
              await expectTappable(more);
              await more.tap();
              const item = page.getByRole("menuitem", { name: section, exact: true });
              await expectTappable(item);
              await item.tap();
            }
          }
          await expect(page.getByRole("main", { name: SECTION_MAIN[section] ?? section, exact: true })).toBeVisible();
          if (narrow) await expect(bar(page)).toContainText(section);
        }
      }
      if (narrow) {
        // The space switch leads to the other space from the menu.
        await openMenu(page);
        const admin = page.getByRole("navigation", { name: "Space", exact: true }).getByRole("link", { name: "Admin", exact: true });
        await expectTappable(admin);
        await admin.tap();
        await expect(page.getByRole("main", { name: "Policies", exact: true })).toBeVisible();
      }
      expect(model.errors).toEqual([]);
    });

    test("Sign out is reachable from the Account menu", async ({ page }) => {
      const model = await fixture(page);
      await page.goto(`${baseUrl}/ui/admin/policies`);
      await expect(page.getByRole("main", { name: "Policies", exact: true })).toBeVisible();
      const account = bar(page).getByRole("button", { name: "Account", exact: true });
      await expectTappable(account);
      await account.tap();
      const signOut = page.getByRole("menuitem", { name: "Sign out", exact: true });
      await expectTappable(signOut);
      await signOut.tap();
      await expect(page.getByLabel("Principal", { exact: true })).toBeVisible();
      expect(model.logouts).toBe(1);
      expect(model.errors).toEqual([]);
    });

    test("a row drawer opens over the page and closes", async ({ page }) => {
      const model = await fixture(page);
      await page.goto(`${baseUrl}/ui/admin/policies`);
      await page.getByRole("table", { name: "Grants", exact: true }).getByRole("link", { name: "jira-issue-readers", exact: true }).tap();
      const drawer = page.getByRole("complementary", { name: /jira-issue-readers/ });
      await expect(drawer).toBeVisible();
      const box = await drawer.boundingBox();
      if (narrow) expect(box).toEqual({ x: 0, y: 0, width: viewport.width, height: viewport.height });
      else expect(box!.x + box!.width).toBeLessThanOrEqual(viewport.width + 0.5);
      const close = drawer.getByRole("button", { name: "Close", exact: true });
      await expectTappable(close);
      await close.tap();
      await expect(drawer).toHaveCount(0);
      await expect(page.getByRole("main", { name: "Policies", exact: true })).toBeVisible();
      expect(model.errors).toEqual([]);
    });
  });
}

test("Bastion emblem and platform Back dismissal close overlays one layer at a time", async ({ page }) => {
  await page.setViewportSize({ width: 412, height: 915 });
  await page.addInitScript(() => {
    type Watcher = EventTarget & { destroy(): void; requestClose(): void };
    const host = window as Window & { CloseWatcher?: new () => Watcher; dismissPortalLayer?: () => boolean };
    const { CloseWatcher } = host;
    if (!CloseWatcher) throw new Error("Expected Chromium to support CloseWatcher");
    let active: Watcher | undefined;
    host.CloseWatcher = class extends CloseWatcher {
      constructor() {
        super();
        active = this;
        this.addEventListener("close", () => {
          if (active === this) active = undefined;
        });
      }

      override destroy() {
        if (active === this) active = undefined;
        super.destroy();
      }
    };
    host.dismissPortalLayer = () => {
      if (!active) return false;
      active.requestClose();
      return true;
    };
  });
  const dismiss = () => page.evaluate(() => (window as Window & { dismissPortalLayer?: () => boolean }).dismissPortalLayer?.());
  const model = await fixture(page);
  await page.goto(`${baseUrl}/ui/admin/policies`);
  await expect(page.getByRole("main", { name: "Policies", exact: true })).toBeVisible();

  await expect(page.locator('link[rel="icon"]')).toHaveAttribute("href", /^data:image\/svg\+xml,/);
  await expect(bar(page).locator(".pt-broker-mark")).toBeVisible();

  // Open a drawer over Policies, then dismiss it via CloseWatcher without leaving the page.
  await page.getByRole("table", { name: "Grants", exact: true }).getByRole("link", { name: "jira-issue-readers", exact: true }).tap();
  const drawer = page.getByRole("complementary", { name: /jira-issue-readers/ });
  await expect(drawer).toBeVisible();
  expect(await dismiss()).toBe(true);
  await expect(drawer).toHaveCount(0);
  await expect(page).toHaveURL(/\/ui\/admin\/policies$/);

  // Open the narrow Menu sheet and its Theme menu, then dismiss them one layer at a time.
  await openMenu(page);
  const closeMenu = page.getByRole("button", { name: "Close menu", exact: true });
  await expect(closeMenu).toBeVisible();
  const themeTrigger = page.getByRole("button", { name: /^Theme:/ });
  await themeTrigger.tap();
  const themeMenu = page.getByRole("menu", { name: "Theme", exact: true });
  await expect(themeMenu).toBeVisible();

  expect(await dismiss()).toBe(true);
  await expect(themeMenu).toHaveCount(0);
  await expect(closeMenu).toBeVisible();

  expect(await dismiss()).toBe(true);
  await expect(closeMenu).toHaveCount(0);
  expect(await dismiss()).toBe(false);
  expect(model.errors).toEqual([]);
});

for (const colorScheme of ["light", "dark"] as const) {
  test(`access reminders wrap and a credential’s expiration stays visible on a phone in ${colorScheme} mode`, async ({ page }) => {
    const model = await fixture(page);
    await page.emulateMedia({ colorScheme });
    const deadline = "2031-04-09T15:52:00Z";
    const longName = "Personal".repeat(32);
    const notice = {
      id: "phone-notice", code: "credential_expiring", severity: "warning" as const,
      message: `${longName} expires soon.`, deadline, services: ["jira"], servicesTruncated: false,
      action: { label: "Review credential", href: "/ui/credentials?credential=tracker" }
    };
    await page.route("**/v1/me?include=access", route => route.fulfill({ json: {
      access: ownerAccess(session.principal, { notifications: [notice, { ...notice, id: "key-warning" }] }), serviceLimits: []
    } }));
    await page.route("**/v1/credentials", route => route.fulfill({ json: envelope({
      connections: [{
        connection: "tracker", method: "token", displayName: "Tracker", consumers: [], otherConsumers: 0, tokenProfiles: [],
        credential: {
          ...stamp, credentialId: "fixture", profile: "api", label: null, credentialKind: "bearer_token",
          status: "active", metadata: { expiresAt: deadline }, expiration: "expiring_soon"
        }
      }], retained: []
    }) }));
    await page.goto(`${baseUrl}/ui/credentials`);
    const banner = page.locator(".pt-reminder-banner");
    await expect(banner).toContainText(notice.message);
    await expect(banner.getByRole("button")).toHaveCount(0);
    await expect(banner.getByRole("link")).toHaveCount(1);
    const review = banner.getByRole("link", { name: "Review", exact: true });
    await expectTappable(review);
    await expect(page.locator(".pt-credential-name time")).toBeVisible();
    await expect(page.locator(".pt-expiration-cell time")).toBeHidden();
    await review.tap();
    const account = page.getByRole("region", { name: "Access reminders", exact: true });
    await expect(account.getByRole("listitem")).toHaveCount(2);
    await expect(account).toContainText(longName);
    expect(await account.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
    await account.getByRole("link", { name: "Review credential" }).first().tap();
    const drawer = page.getByRole("complementary", { name: "Tracker credential" });
    await expect(drawer).toBeVisible();
    await expect(drawer.locator(`time[datetime="${deadline}"]`)).toBeVisible();
    expect(model.errors).toEqual([]);
  });
}
