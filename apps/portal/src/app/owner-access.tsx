import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { useOwnAccountDetails, useQueryAccess } from "../data/queries";
import { accessDelay, scheduleAccessRefresh, warningKey } from "../lib/access-reminders";
import { portalQueryKeys } from "../lib/portal-queries";
import type { AccountAccess } from "../types";

type OwnerAccess = {
  account: ReturnType<typeof useOwnAccountDetails>;
  access: AccountAccess | undefined;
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
  const incomplete = !query.isPending && access?.status !== "complete";
  const key = warningKey(access);
  const [collapsedKey, setCollapsedKey] = useState<string | null>(null);
  const collapsed = Boolean(key && key === collapsedKey);
  useEffect(() => { if (!collapsed) setCollapsedKey(null); }, [collapsed]);

  // Only active, permitted projections are refetched. A boundary can expire
  // a credential, end a key type or change a sign-in even with no banner.
  const refresh = useCallback(() => {
    if (document.visibilityState !== "visible") return;
    for (const queryKey of [
      portalQueryKeys.me(viewer), portalQueryKeys.consoleSelf(viewer), portalQueryKeys.oauthConnections(viewer),
      portalQueryKeys.accessKeysRoot(viewer), portalQueryKeys.applicationAccess(viewer)
    ]) void client.invalidateQueries({ queryKey }, { cancelRefetch: false });
  }, [client, viewer]);

  useEffect(() => {
    let cancel: (() => void) | undefined;
    const delay = access && accessDelay(access);
    if (delay != null && !query.isFetching && document.visibilityState === "visible") {
      const elapsed = Math.max(0, Date.now() - query.dataUpdatedAt);
      cancel = scheduleAccessRefresh(Math.max(1_000, delay - elapsed), refresh);
    }
    const visibility = () => {
      cancel?.();
      if (document.visibilityState === "visible") refresh();
    };
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("focus", refresh);
    return () => {
      cancel?.();
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("focus", refresh);
    };
  }, [access, query.dataUpdatedAt, query.isFetching, refresh]);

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
    <OwnerContext.Provider value={{ account, access, incomplete, collapsed, collapse: key ? () => setCollapsedKey(key) : null }}>
      <div className="wb-sr-only" role="status" aria-atomic="true">{announcement ? <span key={announcement.id}>{announcement.text}</span> : null}</div>
      {children}
    </OwnerContext.Provider>
  );
}
