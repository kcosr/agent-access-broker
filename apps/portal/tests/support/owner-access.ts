import type { AccountAccess } from "../../src/types";

/** The scheduling and reminder portion of a synthetic browser owner read. */
export function ownerAccess(principal: string, changes: Partial<AccountAccess> = {}): AccountAccess {
  return {
    scope: "account",
    profile: { principal, authentication: "browser_session" },
    status: "complete",
    asOf: new Date().toISOString(),
    nextChangeAt: null,
    notificationCount: changes.notifications?.length ?? 0,
    notifications: [],
    ...changes
  };
}
