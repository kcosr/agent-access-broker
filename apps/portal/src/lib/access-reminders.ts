import { ROUTE } from "../app/paths";
import type { AccessReminder, AccountAccess } from "../types";

/** Only the owner destinations supported by this portal. */
export function reminderAction(action: AccessReminder["action"]) {
  if (!action) return null;
  const { href } = action;
  if (href === ROUTE.account || href === `${ROUTE.account}#applications` || href === `${ROUTE.account}#profile` || href === ROUTE.keys) return action;
  if (/^\/ui\/(?:tokens(?:\?token=[\w.:%~-]+)?|credentials(?:\?credential=[\w.:%~-]+)?)$/.test(href)) return action;
  return null;
}

/** Keep the server's urgency order. The collapse choice covers only this set of warnings. */
export function warningKey(access: AccountAccess | undefined) {
  if (!access?.notifications.length || access.status !== "complete" || access.notifications.some(item => item.severity === "error")) return null;
  return JSON.stringify([access.notificationCount, access.notifications.map(item => item.id).sort()]);
}

/** Timer durations are measured from the response clock, independent of client clock skew. */
export function accessDelay(access: Pick<AccountAccess, "asOf" | "nextChangeAt">) {
  if (!access.nextChangeAt) return null;
  const delay = Date.parse(access.nextChangeAt) - Date.parse(access.asOf);
  return Number.isFinite(delay) && delay > 0 ? Math.max(delay, 1_000) : null;
}

/** Browser timers take a signed 32-bit interval. Long waits rearm without sending a request. */
export function scheduleAccessRefresh(delay: number, refresh: () => void) {
  let timer: number;
  const at = Date.now() + delay;
  function arm() {
    const remaining = at - Date.now();
    if (remaining <= 0) refresh();
    else timer = window.setTimeout(arm, Math.min(remaining, 2_000_000_000));
  }
  arm();
  return () => window.clearTimeout(timer);
}
