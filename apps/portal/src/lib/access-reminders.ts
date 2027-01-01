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
  // The server can distinguish two instants in the same millisecond.
  return Number.isFinite(delay) && delay >= 0 ? Math.max(delay, 1_000) : null;
}

/** One schedule per signed-in viewer. Foreground events and the timer use the
 * same gate. An explicit Retry goes straight to the account query. */
export class AccessRefreshSchedule {
  private lastRequest = -Infinity;
  private lastClock = -Infinity;
  private lastBoundary: number | null = null;
  private lastDue: number | null = null;
  private due: number | null = null;
  private backoff = 0;
  private retryAt = -Infinity;

  observe(access: Pick<AccountAccess, "asOf" | "nextChangeAt" | "status"> | undefined, receivedAt: number) {
    const clock = access ? Date.parse(access.asOf) : NaN;
    const boundary = access?.nextChangeAt ? Date.parse(access.nextChangeAt) : null;
    const delay = access && accessDelay(access);
    // A focus refresh well before a deadline normally returns that same
    // deadline. Back off if a due boundary or the result clock is stuck.
    const repeated = boundary !== null && boundary === this.lastBoundary &&
      (clock <= this.lastClock || (this.lastDue !== null && receivedAt >= this.lastDue));
    const complete = access?.status === "complete" && Number.isFinite(clock) && (boundary === null || delay != null);
    if (complete && !repeated) {
      this.backoff = 0;
      this.retryAt = -Infinity;
      this.due = delay == null ? null : receivedAt + delay;
    } else {
      this.backoff = Math.min(60_000, Math.max(2_000, this.backoff * 2));
      this.retryAt = receivedAt + this.backoff;
      this.due = complete && delay != null ? Math.max(this.retryAt, receivedAt + delay) : this.retryAt;
    }
    if (complete) {
      this.lastClock = clock;
      this.lastBoundary = boundary;
      this.lastDue = delay == null ? null : receivedAt + delay;
    }
  }

  claim(now: number) {
    if (now < this.lastRequest + 1_000 || now < this.retryAt) return false;
    this.lastRequest = now;
    return true;
  }

  remaining(now: number) {
    return this.due === null ? null : Math.max(0, this.due - now, this.lastRequest + 1_000 - now);
  }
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
