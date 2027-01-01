import { describe, expect, test, vi } from "vitest";
import { accessDelay, reminderAction, scheduleAccessRefresh, warningKey } from "../src/lib/access-reminders";
import { expirationEntry, localInstants, savedExpiration, UNKNOWN_EXPIRATION } from "../src/lib/expiration";
import type { AccessReminder, AccountAccess } from "../src/types";

const first: AccessReminder = {
  id: "first", severity: "warning", code: "credential_expiring", deadline: "2027-01-08T01:00:00Z",
  message: "Review this credential.", services: ["jira"], servicesTruncated: false, action: null
};
const second = { ...first, id: "second" };
const summary: AccountAccess = {
  asOf: "2027-01-01T12:00:00Z", nextChangeAt: "2027-01-08T01:00:00Z", scope: "account",
  profile: { principal: "alex", authentication: "browser_session" }, status: "complete", notificationCount: 2, notifications: [first, second]
};

describe("credential expiration", () => {
  test("undated choices have distinct metadata and malformed stored dates require attention", () => {
    expect(expirationEntry(UNKNOWN_EXPIRATION, 0).metadata).toEqual({});
    expect(expirationEntry({ ...UNKNOWN_EXPIRATION, choice: "never" }, 0).metadata).toEqual({ neverExpires: true });
    expect(savedExpiration({ expiration: "unknown", metadata: { expiresAt: null } })).toBe("unknown");
    expect(savedExpiration({ expiration: "unknown", metadata: { expiresAt: "unreadable" } })).toBe("invalid");
    expect(savedExpiration({ expiration: "unknown", metadata: { neverExpires: false } })).toBe("invalid");
  });

  test("local entry requires a real future date and explicit time", () => {
    const input = { ...UNKNOWN_EXPIRATION, choice: "date" as const, date: "2030-01-05" };
    expect(expirationEntry(input, 0).metadata).toBeNull();
    expect(localInstants("2030-02-29", "11:30")).toEqual([]);
    const date = new Date(2030, 0, 5, 11, 30);
    const entry = { ...input, time: "11:30" };
    expect(expirationEntry(entry, date.getTime()).metadata).toBeNull();
    expect(expirationEntry(entry, date.getTime() - 1).metadata).toEqual({ expiresAt: date.toISOString() });
  });
});

describe("owner access reminders", () => {
  test("collapse is insensitive to order and expands for new occurrences, errors or incomplete reads", () => {
    const key = warningKey(summary);
    expect(key).toBeTruthy();
    expect(warningKey({ ...summary, notifications: [second, first] })).toBe(key);
    expect(warningKey({ ...summary, notifications: [second, { ...first, id: "replacement" }] })).not.toBe(key);
    expect(warningKey({ ...summary, notifications: [{ ...first, severity: "error" }] })).toBeNull();
    expect(warningKey({ ...summary, status: "partial" })).toBeNull();
  });

  test("only owner destinations and the intended selectors are accepted", () => {
    for (const href of ["/ui/keys", "/ui/credentials?credential=oauth%3Agitlab", "/ui/tokens?token=1224", "/ui/account#applications", "/ui/account#profile"]) {
      expect(reminderAction({ href, label: "Review" })?.href).toBe(href);
    }
    for (const href of ["https://example.test", "//other.test", "/ui/admin/policies", "/ui/tokens?token=1&next=2", "/ui/keys?key=1", "/ui/credentials/../admin"]) {
      expect(reminderAction({ href, label: "Review" })).toBeNull();
    }
  });

  test("server-relative waits have a minimum delay, rearm at the timer limit and do not poll", () => {
    expect(accessDelay(summary)).toBe(157 * 3_600_000);
    expect(accessDelay({ ...summary, nextChangeAt: null })).toBeNull();
    expect(accessDelay({ ...summary, nextChangeAt: "2027-01-01T12:00:00.001Z" })).toBe(1_000);
    vi.useFakeTimers();
    vi.stubGlobal("window", { setTimeout, clearTimeout });
    try {
      const refresh = vi.fn();
      const cancel = scheduleAccessRefresh(3_000_000_000, refresh);
      vi.advanceTimersByTime(2_999_999_999);
      expect(refresh).not.toHaveBeenCalled();
      vi.advanceTimersByTime(1);
      expect(refresh).toHaveBeenCalledOnce();
      cancel();
      scheduleAccessRefresh(2_000, refresh)();
      vi.advanceTimersByTime(1_000_000);
      expect(refresh).toHaveBeenCalledOnce();
    } finally {
      vi.unstubAllGlobals();
      vi.useRealTimers();
    }
  });
});
