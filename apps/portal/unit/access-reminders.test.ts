import { describe, expect, test, vi } from "vitest";
import { AccessRefreshSchedule, accessDelay, reminderAction, scheduleAccessRefresh, warningKey } from "../src/lib/access-reminders";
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

  test("focus and visibility within a second share a refresh without losing the next boundary", () => {
    const schedule = new AccessRefreshSchedule();
    schedule.observe({ ...summary, nextChangeAt: "2027-01-01T12:00:05Z" }, 100);
    expect(schedule.claim(200)).toBe(true);
    expect(schedule.claim(1_199)).toBe(false);
    expect(schedule.remaining(1_199)).toBe(3_901);
    expect(schedule.claim(1_200)).toBe(true);
    schedule.observe({ ...summary, asOf: "2027-01-01T12:00:01Z", nextChangeAt: "2027-01-01T12:00:05Z" }, 1_200);
    expect(schedule.remaining(1_200)).toBe(4_000);
    expect(schedule.claim(2_200)).toBe(true);
  });

  test("failure, partial and unavailable responses back off to one minute and a complete read resets the delay", () => {
    const schedule = new AccessRefreshSchedule();
    let now = 10;
    for (const delay of [2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000]) {
      const result = delay === 2_000 ? undefined : { ...summary, status: delay === 4_000 ? "partial" as const : "unavailable" as const };
      schedule.observe(result, now);
      expect(schedule.remaining(now)).toBe(delay);
      expect(schedule.claim(now + delay - 1)).toBe(false);
      now += delay;
      expect(schedule.claim(now)).toBe(true);
    }
    schedule.observe({ ...summary, nextChangeAt: null }, now);
    expect(schedule.remaining(now)).toBeNull();
    schedule.observe(undefined, now);
    expect(schedule.remaining(now)).toBe(2_000);
    // Manual Retry bypasses the automatic gate.
    schedule.observe(summary, now + 100);
    expect(schedule.claim(now + 1_000)).toBe(true);
  });

  test("a repeated, unadvanced boundary backs off until the server moves forward", () => {
    const schedule = new AccessRefreshSchedule();
    const stuck = { ...summary, nextChangeAt: "2027-01-01T12:00:00.001Z" };
    schedule.observe(stuck, 0);
    expect(schedule.remaining(0)).toBe(1_000);
    schedule.observe(stuck, 1_000);
    expect(schedule.remaining(1_000)).toBe(2_000);
    schedule.observe(stuck, 3_000);
    expect(schedule.remaining(3_000)).toBe(4_000);
    schedule.observe({ ...summary, asOf: "2027-01-01T12:00:01Z", nextChangeAt: "2027-01-01T12:00:02Z" }, 7_000);
    expect(schedule.remaining(7_000)).toBe(1_000);
  });
});
