import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, test } from "vitest";
import { MembershipSource } from "../src/features/principals/principal-groups";
import { formatDateTime } from "../src/workbench";
import type { MicrosoftMembership, MicrosoftMembershipRenewal } from "../src/types";
import { microsoftRenewalStatus, ownMicrosoftMembershipStatus } from "../src/lib/microsoft-membership";

const RENEWED = "2026-10-21T08:00:00Z";
const NEXT = "2026-10-21T09:00:00Z";
const FAILED = "2026-10-21T08:30:00Z";
const VALID_UNTIL = "2026-10-21T16:00:00Z";
const NOW = Date.parse("2026-10-21T10:00:00Z");

function renewal(overrides: Partial<MicrosoftMembershipRenewal>): MicrosoftMembershipRenewal {
  return { state: "active", lastRenewedAt: null, nextAttemptAfter: null, lastFailure: null, ...overrides };
}

describe("administrator renewal status", () => {
  test("show the deadline on a mapping only when it has one", () => {
    const badge = (directory: boolean, validUntil: string | null) =>
      renderToStaticMarkup(createElement(MembershipSource, {
        directory,
        membership: {
          groupId: "readers", effective: true, source: "microsoft", local: null,
          microsoft: [{ bindingId: "binding", externalGroupId: "external", observedAt: RENEWED, validUntil, current: true }]
        }
      }));
    for (const directory of [false, true]) {
      expect(badge(directory, null)).toContain("no scheduled expiry");
      expect(badge(directory, VALID_UNTIL)).toContain(`valid until ${formatDateTime(VALID_UNTIL)}`);
    }
  });

  test("shows nothing without a renewal record", () => {
    expect(microsoftRenewalStatus(null)).toBeNull();
    expect(microsoftRenewalStatus(undefined)).toBeNull();
  });

  test("active renewal names the last renewal", () => {
    expect(microsoftRenewalStatus(renewal({ lastRenewedAt: RENEWED }))).toEqual({
      tone: "success",
      text: `Groups renew automatically (last renewed ${formatDateTime(RENEWED)})`
    });
    expect(microsoftRenewalStatus(renewal({}))).toEqual({
      tone: "success",
      text: "Groups renew automatically (not renewed since sign-in)"
    });
  });

  test("retrying renewal names the failure and the next attempt", () => {
    for (const [code, reason] of [
      ["unavailable", "Microsoft is unavailable"],
      ["throttled", "Microsoft is throttling requests"]
    ] as const) {
      expect(
        microsoftRenewalStatus(renewal({ state: "retrying", lastRenewedAt: RENEWED, nextAttemptAfter: NEXT, lastFailure: { code, at: FAILED } }))
      ).toEqual({ tone: "warning", text: `Renewal retrying: ${reason} (next attempt ${formatDateTime(NEXT)})` });
    }
  });

  test("blocked renewal names its reason and the hourly retry", () => {
    for (const [code, reason] of [
      ["groups_incomplete", "Microsoft reported an incomplete group list"],
      ["client_rejected", "Microsoft rejected the Broker's client credentials"],
      ["request_rejected", "Microsoft rejected the renewal request"],
      ["invalid_response", "Microsoft returned a response the Broker could not accept"]
    ] as const) {
      expect(microsoftRenewalStatus(renewal({ state: "blocked", nextAttemptAfter: NEXT, lastFailure: { code, at: FAILED } }))).toEqual({
        tone: "danger",
        text: `Renewal blocked: ${reason} (next attempt ${formatDateTime(NEXT)})`
      });
    }
  });

  test("ended renewals say what restores it", () => {
    expect(microsoftRenewalStatus(renewal({ state: "sign_in_required", lastRenewedAt: RENEWED }))).toEqual({
      tone: "warning",
      text: "Sign-in required to renew groups"
    });
    expect(microsoftRenewalStatus(renewal({ state: "not_issued" }))).toEqual({
      tone: "neutral",
      text: "Not available: Microsoft returned no refresh token"
    });
    expect(microsoftRenewalStatus(renewal({ state: "identity_mismatch" }))).toEqual({
      tone: "danger",
      text: "Sign-in required to renew groups: Microsoft returned a different identity"
    });
  });
});

describe("own Microsoft groups", () => {
  const membership = (state: MicrosoftMembershipRenewal["state"] | null, validUntil: string | null = VALID_UNTIL): MicrosoftMembership => ({
    validUntil,
    directory: false,
    renewalEnabled: true,
    groupsReceived: true,
    renewal: state === null ? null : renewal({ state })
  });
  const until = `Microsoft group access expires ${formatDateTime(VALID_UNTIL)}.`;

  test("say groups renew automatically while renewal is active or retrying", () => {
    for (const state of ["active", "retrying"] as const) {
      expect(ownMicrosoftMembershipStatus(membership(state), NOW)).toEqual({
        tone: "success",
        text: `${until} Groups renew automatically while you or your agents use the Broker.`
      });
    }
  });

  test("point a blocked renewal at the administrator", () => {
    expect(ownMicrosoftMembershipStatus(membership("blocked"), NOW)).toEqual({
      tone: "warning",
      text: `${until} Automatic renewal is blocked. Ask your administrator for help.`
    });
  });

  test("ask for Broker sign-in before expiry when renewal ended or an upgrade lacks a credential", () => {
    for (const state of ["sign_in_required", "identity_mismatch", "not_issued", null] as const) {
      expect(ownMicrosoftMembershipStatus(membership(state), NOW)).toEqual({
        tone: "warning",
        text: `${until} Sign in to the Broker with Microsoft for automatic renewal. If this message persists, ask your administrator to check consent.`
      });
    }
  });

  test("distinguish an existing deadline from fresh groups with no scheduled expiry", () => {
    const manual = { ...membership(null), renewalEnabled: false };
    expect(ownMicrosoftMembershipStatus(manual, NOW)).toEqual({
      tone: "neutral",
      text: `${until} Sign in to the Broker with Microsoft to refresh your groups.`
    });
    expect(ownMicrosoftMembershipStatus({ ...manual, validUntil: null }, NOW)).toEqual({
      tone: "neutral",
      text: "No scheduled expiry. Your next Microsoft sign-in to the Broker updates these groups."
    });
  });

  test("show the transfer deadline even without token evidence and avoid sign-in advice in directory mode", () => {
    const transfer = { ...membership(null), groupsReceived: null };
    expect(ownMicrosoftMembershipStatus(transfer, NOW).text).toContain(until);
    const directory = { ...transfer, directory: true };
    expect(ownMicrosoftMembershipStatus(directory, NOW)).toEqual({
      tone: "warning",
      text: `Access through groups awaiting directory confirmation expires ${formatDateTime(VALID_UNTIL)}. Ask your administrator to check the Broker directory refresh.`
    });
    expect(ownMicrosoftMembershipStatus({ ...directory, validUntil: null }, NOW).text).toContain("updated from Microsoft");
  });

  test("missing groups distinguish automatic recovery, persistent overage and required sign-in", () => {
    const missing = { ...membership(null), validUntil: null, groupsReceived: false };
    const persistent = renewal({ state: "blocked", lastFailure: { code: "groups_incomplete", at: FAILED } });
    for (const [record, message] of [
      [renewal({}), "retry automatically during use"],
      [renewal({ state: "retrying", nextAttemptAfter: NEXT }), formatDateTime(NEXT)],
      [persistent, "Too many Microsoft groups. Ask an administrator to review group settings."],
      [renewal({ state: "blocked", lastFailure: { code: "client_rejected", at: FAILED } }), "Automatic renewal is blocked"],
      [renewal({ state: "not_issued" }), "new Microsoft sign-in"],
      [null, "new Microsoft sign-in"]
    ] as const) {
      const status = ownMicrosoftMembershipStatus({ ...missing, renewal: record }, NOW);
      expect(status.tone).toBe("warning");
      expect(status.text).toContain(message);
      expect(microsoftRenewalStatus(record, false)).toEqual(status);
    }
    expect(ownMicrosoftMembershipStatus({ ...missing, renewal: persistent, directory: true }, NOW).text).toContain("updated from Microsoft");
    expect(microsoftRenewalStatus(renewal({}), true)?.text).toContain("Groups renew automatically");
  });

  test("report expired and absent group evidence", () => {
    for (const state of ["active", "retrying", "sign_in_required"] as const) {
      const status = ownMicrosoftMembershipStatus(membership(state, NEXT), NOW);
      expect(status.tone).toBe("warning");
      expect(status.text).toContain(`expired ${formatDateTime(NEXT)}`);
    }
    const transferred = { ...membership(null, null), groupsReceived: null };
    expect(ownMicrosoftMembershipStatus(transferred, NOW).text).toContain("No current group list from Microsoft sign-in. Sign in to the Broker with Microsoft");
  });
});
