import { beforeEach, expect, test, vi } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { ApiError } from "../src/api";
import type { PolicyGrantRecord } from "../src/types";

const mocks = vi.hoisted(() => ({
  oauthConnections: vi.fn(), admin: vi.fn(), console: vi.fn(), agentTokenOptions: vi.fn(), session: vi.fn(), accessKeys: vi.fn(),
  disableGrant: vi.fn(), addMember: vi.fn(), addGroup: vi.fn(), setAccess: vi.fn(), configReload: vi.fn(),
  toast: vi.fn(), navigate: vi.fn(), runtime: vi.fn(), getSession: vi.fn()
}));
vi.mock("../src/data/invalidation", () => ({ usePortalInvalidation: () => mocks }));
const admin = { authenticated: true, role: "admin", principal: "admin" };
vi.mock("../src/app/session", async importOriginal => ({
  ...await importOriginal<typeof import("../src/app/session")>(),
  useSession: () => ({ attempt: (operation: (session: object) => unknown) => operation(admin), session: admin, getSession: mocks.getSession })
}));
vi.mock("../src/app/modal", () => ({ useModal: () => ({ setModal: vi.fn(), confirm: vi.fn() }) }));
vi.mock("../src/workbench", () => ({ useToast: () => mocks.toast }));
vi.mock("react-router", () => ({ useNavigate: () => mocks.navigate }));
vi.mock("../src/api", async importOriginal => ({ ...await importOriginal<typeof import("../src/api")>(), brokerApi: {
  adminDisablePolicyGrant: mocks.disableGrant,
  adminAddGroupMember: mocks.addMember,
  adminAddGroup: mocks.addGroup,
  adminSetAccess: mocks.setAccess,
  adminConfigReload: mocks.configReload
} }));
import { usePolicyActions } from "../src/mutations/policy";
import { useGroupActions } from "../src/mutations/groups";
import { usePrincipalActions } from "../src/mutations/principals";
import { useRuntimeActions } from "../src/mutations/runtime";

function actionsFrom<T>(hook: () => T): T {
  let actions: T;
  function Capture() { actions = hook(); return null; }
  renderToStaticMarkup(createElement(Capture));
  return actions!;
}

beforeEach(() => {
  vi.clearAllMocks();
  mocks.getSession.mockReturnValue(admin);
  mocks.configReload.mockResolvedValue({ generation: 2 });
});

test("disabling a grant refreshes personal OAuth eligibility", async () => {
  await actionsFrom(usePolicyActions).setEnabled({ writable: true, version: 1, grantRef: "personal-metrics" } as PolicyGrantRecord, false);
  expect(mocks.disableGrant).toHaveBeenCalledWith(admin, "personal-metrics", 1);
  expect(mocks.oauthConnections).toHaveBeenCalledOnce();
});

test("membership changes through either principal or group controls refresh personal OAuth eligibility and access keys", async () => {
  await actionsFrom(useGroupActions).addMember("readers", "admin");
  expect(mocks.addMember).toHaveBeenCalledOnce();
  expect(mocks.oauthConnections).toHaveBeenCalledTimes(1);
  // A group's access key types decide what the signed-in person may hold.
  expect(mocks.accessKeys).toHaveBeenCalledTimes(1);
  await actionsFrom(usePrincipalActions).addGroup("admin", "readers");
  expect(mocks.addGroup).toHaveBeenCalledOnce();
  expect(mocks.oauthConnections).toHaveBeenCalledTimes(2);
  expect(mocks.accessKeys).toHaveBeenCalledTimes(2);
});

test("self-service changes refresh personal OAuth targets", async () => {
  await actionsFrom(usePrincipalActions).setAccess("admin", { selfServiceEnabled: false });
  expect(mocks.setAccess).toHaveBeenCalledOnce();
  expect(mocks.oauthConnections).toHaveBeenCalledTimes(1);
  expect(mocks.accessKeys).toHaveBeenCalledOnce();
});

test("a successful reload refreshes the session, admin data, OAuth targets and access keys", async () => {
  await actionsFrom(useRuntimeActions).reload();
  expect(mocks.configReload).toHaveBeenCalledOnce();
  expect(mocks.session).toHaveBeenCalledOnce();
  expect(mocks.runtime).not.toHaveBeenCalled();
  expect(mocks.admin).toHaveBeenCalledOnce();
  expect(mocks.oauthConnections).toHaveBeenCalledOnce();
  expect(mocks.accessKeys).toHaveBeenCalledOnce();
});

test("failed grant changes do not invalidate successful connection state", async () => {
  mocks.disableGrant.mockRejectedValueOnce(new Error("update rejected"));
  await expect(actionsFrom(usePolicyActions).setEnabled({ writable: true, version: 1, grantRef: "personal-metrics" } as PolicyGrantRecord, false)).rejects.toThrow("update rejected");
  expect(mocks.oauthConnections).not.toHaveBeenCalled();
});

test.each([
  ["status unknown", new TypeError("Connection lost"), admin, 1],
  ["expired", new ApiError("Expired", 401), admin, 0],
  ["forbidden", new ApiError("Forbidden", 403), admin, 0],
  ["signed out", new Error("Failed"), { authenticated: false }, 0],
  ["changed principal", new Error("Failed"), { ...admin, principal: "other" }, 0],
  ["changed role", new Error("Failed"), { ...admin, role: "auditor" }, 0],
  ["password lock", new Error("Failed"), { ...admin, passwordChangeRequired: true }, 0]
] as const)("a failed reload refreshes only the same authorized viewer’s status (%s)", async (_, error, current, reads) => {
  const actions = actionsFrom(useRuntimeActions);
  mocks.configReload.mockImplementationOnce(async () => {
    mocks.getSession.mockReturnValue(current);
    throw error;
  });
  await expect(actions.reload()).rejects.toBe(error);
  expect(mocks.configReload).toHaveBeenCalledOnce();
  expect(mocks.runtime).toHaveBeenCalledTimes(reads);
  expect(mocks.session).not.toHaveBeenCalled();
  expect(mocks.admin).not.toHaveBeenCalled();
  expect(mocks.oauthConnections).not.toHaveBeenCalled();
  expect(mocks.toast).not.toHaveBeenCalled();
});
