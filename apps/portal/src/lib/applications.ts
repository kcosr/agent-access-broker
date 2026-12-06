// Applications: the consent page's wording and checks, and how one
// person's application access is described. Pure helpers, no JSX.
import { ApiError } from "../api";
import type { BadgeTone } from "../app-types";
import type { ApplicationAccess, ApplicationGrant, ApplicationTokensOutcome, RouteCatalog } from "../types";

/** A pending request's ID as the broker issues it: 43 unpadded base64url characters. */
const AUTHORIZATION_REQUEST_ID = /^[A-Za-z0-9_-]{43}$/;

export const UNLISTED_CLIENT_ID_LABEL = "Client ID (not verified)";

export function isUnlistedApplication(applicationId: string) {
  return applicationId === "~unlisted";
}

export function validAuthorizationRequestId(value: string | undefined): value is string {
  return value !== undefined && AUTHORIZATION_REQUEST_ID.test(value);
}

/**
 * Whether the caller's runtime catalog lists the personal application routes.
 * The broker lists them while an application is registered or unlisted applications are enabled.
 */
export function catalogListsApplications(catalog: RouteCatalog) {
  return Array.isArray(catalog.routes) && catalog.routes.some((route) => route.operation === "applications.access.list");
}

/** The level a person's tokens have, in the words every application view uses. */
export function applicationLevelLabel(readOnly: boolean) {
  return readOnly ? "Read-only" : "Read and write";
}

/** The access level, or null when the application is unavailable or connecting is turned off. */
export function applicationAccessLevel(access: Pick<ApplicationAccess, "applicationAvailable" | "connect" | "effectiveReadOnly">) {
  return access.applicationAvailable && access.connect !== "none" ? applicationLevelLabel(access.effectiveReadOnly) : null;
}

/** What that level lets the application do, for the consent page. */
export function applicationLevelMeaning(readOnly: boolean) {
  return readOnly ? "It can read what you can read, and cannot make changes." : "It can read and make changes, as you can.";
}

const DENIAL_MESSAGES: Record<string, string> = {
  connecting_disabled: "Connecting this application is turned off on this broker.",
  access_disabled: "An administrator disabled your access for this application.",
  not_human: "Only a person’s account can connect an application, and this is a service account.",
  account_disabled: "Your broker account is disabled."
};

/** One plain sentence for why the signed-in account may not connect; unknown reasons get a general one. */
export function applicationDenialMessage(reason: string | null | undefined) {
  return (reason && Object.hasOwn(DENIAL_MESSAGES, reason) ? DENIAL_MESSAGES[reason] : undefined) ?? "The broker does not allow this account to connect the application.";
}

/** The reason carried by a refused approval (403 `application_access_denied`), else null. */
export function refusedApprovalReason(error: unknown) {
  if (!(error instanceof ApiError) || error.reasonCode !== "application_access_denied") return null;
  const reason = error.details?.denialReason;
  return typeof reason === "string" ? reason : "";
}

/**
 * A decision the broker refused because the browser's session is not the one
 * the page sent it for: another account than the one the request was shown
 * to (409 `version_conflict`), a rotated or foreign CSRF token, an ended
 * session, or a required password change. Such a decision is never sent
 * again by itself.
 */
export function decisionSessionChanged(error: unknown) {
  return error instanceof ApiError && (error.status === 401 || ["version_conflict", "csrf_invalid", "identity_required", "broker_token_expired", "broker_token_revoked", "password_change_required"].includes(error.reasonCode ?? ""));
}

/** The request is unknown, already answered or expired (404 `application_authorization_invalid`). */
export function authorizationInvalid(error: unknown) {
  return error instanceof ApiError && error.reasonCode === "application_authorization_invalid";
}

/**
 * The application address a decision returns to, when it is an absolute web
 * address the browser may open as a page; anything else is refused.
 */
export function applicationRedirectTarget(redirectTo: unknown) {
  if (typeof redirectTo !== "string") return null;
  try {
    const url = new URL(redirectTo);
    return url.protocol === "https:" || url.protocol === "http:" ? url.toString() : null;
  } catch {
    return null;
  }
}

/** The access label, using the ID for an unavailable listed application. */
export function applicationAccessName(access: Pick<ApplicationAccess, "applicationName" | "applicationId">) {
  if (isUnlistedApplication(access.applicationId)) return "Unlisted applications";
  return access.applicationName ?? access.applicationId;
}

export type ApplicationAccessState = { label: string; tone: BadgeTone };

/**
 * The one state shown for an access. A person's own list holds only connected
 * rows; an administrator also sees a row that is not connected: one kept for
 * its restriction after a disconnect, or a first approval the application has
 * not finished connecting.
 */
export function applicationAccessState(access: Pick<ApplicationAccess, "applicationAvailable" | "connect" | "enabled" | "connected">): ApplicationAccessState {
  if (!access.applicationAvailable) return { label: "Application unavailable", tone: "warning" };
  if (!access.connected) return { label: "Not connected", tone: "neutral" };
  if (!access.enabled) return { label: "Disabled by an administrator", tone: "warning" };
  if (access.connect === "none") return { label: "Connecting turned off", tone: "warning" };
  return { label: "Connected", tone: "success" };
}

/** The operator's level for the application, for the administrator's row. */
export function applicationLevelSummary(connect: ApplicationAccess["connect"]) {
  if (connect === "read_write") return "Level: read and write";
  if (connect === "read_only") return "Level: read-only";
  if (connect === "none") return "Level: none";
  return "Level: not available";
}

export function liveTokenSummary(count: number) {
  return `${count} live ${count === 1 ? "token" : "tokens"}`;
}

export const APPLICATION_ACCESS_RESTRICTION_NOTICE = "The restriction an administrator set stays in place if you connect it again.";

export function applicationGrantRemovalBody(access: ApplicationAccess, grant: ApplicationGrant, audience: "personal" | "administrator") {
  const resource = grant.resource ? ` at ${grant.resource}` : "";
  const signIn = isUnlistedApplication(access.applicationId) && grant.clientId
    ? `the sign-in with unverified client ID ${grant.clientId}`
    : `this sign-in for ${applicationAccessName(access)}`;
  const body = `Remove ${signIn}${resource}? Its tokens stop working immediately.`;
  if (access.grants.length !== 1) return body;
  const notice = audience === "administrator"
    ? "The restriction an administrator set stays in place if they connect it again."
    : APPLICATION_ACCESS_RESTRICTION_NOTICE;
  const restriction = applicationAccessRestricted(access) ? ` ${notice}` : "";
  return `${body} Removing this last sign-in disconnects the application.${restriction}`;
}

/** An administrator restricted this access; the restriction outlasts a disconnect. */
export function applicationAccessRestricted(access: Pick<ApplicationAccess, "enabled" | "readOnly">) {
  return !access.enabled || access.readOnly;
}

const RECONCILIATION_REASONS: Record<string, string> = {
  registration_removed: "no longer registered",
  connecting_disabled: "connecting turned off",
  registration_narrowed: "registration narrowed"
};

/**
 * What a reload did to application tokens, for the reload notice: null when
 * it ended none. A failure leaves the new configuration active.
 */
export function applicationTokensNotice(outcome: ApplicationTokensOutcome | undefined): { failed: boolean; text: string } | null {
  if (!outcome) return null;
  if (outcome.status === "failed") return { failed: true, text: "Application tokens the new configuration no longer allows were not ended; the next reload or restart tries again." };
  if (outcome.status !== "reconciled" || !Array.isArray(outcome.applications) || outcome.applications.length === 0) return null;
  const ended = outcome.applications.map((application) => {
    const reason = Object.hasOwn(RECONCILIATION_REASONS, application.reason) ? RECONCILIATION_REASONS[application.reason] : application.reason.replaceAll("_", " ");
    const name = applicationAccessName({ applicationId: application.applicationId, applicationName: null });
    return `${name} ${application.revokedTokens} (${reason})`;
  });
  return { failed: false, text: `Ended application tokens: ${ended.join(", ")}` };
}
