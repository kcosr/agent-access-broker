import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useOwnAccountDetails, useQueryAccess } from "../data/queries";
import { AccessRefreshSchedule, scheduleAccessRefresh, warningKey } from "../lib/access-reminders";
import { portalQueryKeys } from "../lib/portal-queries";
import type { AccountAccess } from "../types";

type OwnerAccess = {
  account: ReturnType<typeof useOwnAccountDetails>;
  access: AccountAccess | undefined;
  clock: number | undefined;
  incomplete: boolean;
  collapsed: boolean;
  collapse: (() => void) | null;
};

const OwnerContext = createContext<OwnerAccess | null>(null);
export const useOwnerAccess = () => useContext(OwnerContext);

/** Mounted once across My access pages, keyed by the signed-in viewer. */
export function OwnerAccessProvider({ children }: { children: ReactNode }) {
  const { viewer } = useQueryAccess();
  const client = useQueryClient();
  const account = useOwnAccountDetails(true, true);
  const { query } = account;
  const result = query.isError ? undefined : query.data?.access;
  const access = result?.status === "unavailable" ? undefined : result;
  const asOf = Date.parse(access?.asOf ?? "");
  const clock = Number.isFinite(asOf) ? asOf : undefined;
  const incomplete = !query.isPending && access?.status !== "complete";
  const key = warningKey(access);
  const [collapsedKey, setCollapsedKey] = useState<string | null>(null);
  const collapsed = Boolean(key && key === collapsedKey);
  useEffect(() => { if (!collapsed) setCollapsedKey(null); }, [collapsed]);

  // Only active, permitted projections are refetched. A boundary can expire
  // a credential, end a key type or change a sign-in even with no banner.
  const refresh = useCallback(() => {
    if (document.visibilityState !== "visible") return;
    void client.invalidateQueries({ queryKey: portalQueryKeys.me(viewer) }, { cancelRefetch: false });
    // A retry of an incomplete summary must not repeatedly fetch every list.
    if (incomplete) return;
    for (const queryKey of [
      portalQueryKeys.consoleSelf(viewer), portalQueryKeys.oauthConnections(viewer),
      portalQueryKeys.accessKeysRoot(viewer), portalQueryKeys.applicationAccess(viewer)
    ]) void client.invalidateQueries({ queryKey }, { cancelRefetch: false });
  }, [client, viewer, incomplete]);

  const [schedule] = useState(() => new AccessRefreshSchedule());
  const receivedAt = query.isError ? query.errorUpdatedAt : query.dataUpdatedAt;
  useEffect(() => {
    if (!query.isPending) schedule.observe(access, receivedAt);
  }, [schedule, access, receivedAt, query.isPending]);
  useEffect(() => {
    if (query.isPending || query.isFetching) return;
    let cancel: (() => void) | undefined;
    function arm() {
      const remaining = schedule.remaining(Date.now());
      if (remaining !== null && document.visibilityState === "visible") {
        cancel = scheduleAccessRefresh(remaining, request);
      }
    }
    function request() {
      if (document.visibilityState !== "visible") return;
      cancel?.();
      if (schedule.claim(Date.now())) refresh();
      else arm();
    }
    const visibility = () => {
      cancel?.();
      if (document.visibilityState === "visible") request();
    };
    arm();
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("focus", request);
    return () => {
      cancel?.();
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("focus", request);
    };
  }, [schedule, access, receivedAt, query.isPending, query.isFetching, refresh]);

  // Preserve one live region across route changes. Announce only newly
  // observed issues, including a warning that has escalated to an error.
  const previous = useRef(new Set<string>());
  const [announcement, setAnnouncement] = useState<{ id: string; text: string } | null>(null);
  useEffect(() => {
    if (!access) {
      setAnnouncement(null);
      return;
    }
    const seen = new Set<string>();
    const added = access.notifications.filter(item => {
      const id = `${item.severity}:${item.id}`;
      seen.add(id);
      return !previous.current.has(id);
    });
    if (access.status !== "complete" || access.notificationCount > access.notifications.length) {
      for (const id of previous.current) seen.add(id);
    }
    previous.current = seen;
    if (added.length) {
      const first = added[0];
      const count = added.length === 1 ? "A new access reminder" : `${added.length} new access reminders`;
      const severity = first.severity === "error" ? "Action needed" : "Upcoming deadline";
      setAnnouncement({ id: `${first.severity}:${first.id}`, text: `${count}. ${severity}. Review your account.` });
    } else if (!access.notifications.length) setAnnouncement(null);
  }, [access]);

  return (
    <OwnerContext.Provider value={{ account, access, clock, incomplete, collapsed, collapse: key ? () => setCollapsedKey(key) : null }}>
      <div className="wb-sr-only" role="status" aria-atomic="true">{announcement ? <span key={announcement.id}>{announcement.text}</span> : null}</div>
      {children}
    </OwnerContext.Provider>
  );
}
