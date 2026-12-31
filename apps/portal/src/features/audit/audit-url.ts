// URL state for the audit views: server-side filters and the open record
// (`?request=<brokerRequestId>&record=<auditId>`). The URL is the source of
// truth; filter edits replace the history entry, opening a record pushes one.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useLocation, useNavigate, useNavigationType } from "react-router";
import { useLiveLocationGetter, useLivePopSeq } from "../../app/live-location";
import {
  DEFAULT_AUDIT_FILTERS,
  NO_AUDIT_OPEN,
  auditFiltersProblem,
  auditFiltersSearch,
  auditPageSearch,
  parseAuditFilters,
  parseAuditOpen,
  type AuditFilters,
  type AuditOpen,
  type AuditScope
} from "../../lib/audit";

/** Parameters the embedded (user page) view owns; everything else in the URL belongs to the page. */
const EMBEDDED_KEYS = ["range", "from", "to", "decision", "q", "request", "record"] as const;

export type AuditUrlOptions = {
  scope: AuditScope;
  /**
   * Embedded on a principal's page: the principal is fixed (never in the URL),
   * only range, decision, and search are read, and other page parameters are kept.
   */
  principalId?: string;
};

export type AuditFiltersPatch = Partial<AuditFilters> | ((current: AuditFilters) => Partial<AuditFilters>);

function withSearch(current: string, next: string, embedded: boolean) {
  if (!embedded) return next;
  const params = new URLSearchParams(current);
  for (const key of EMBEDDED_KEYS) params.delete(key);
  for (const [key, value] of new URLSearchParams(next)) params.append(key, value);
  const query = params.toString();
  return query ? `?${query}` : "";
}

function parseFiltersForScope(search: string, scope: AuditScope, principalId: string | undefined): AuditFilters {
  const parsed = parseAuditFilters(search, scope);
  if (principalId === undefined) return parsed;
  const { range, from, to, decision, q } = parsed;
  return { ...DEFAULT_AUDIT_FILTERS, range, from, to, decision, q, principal: principalId };
}

function buildSearch(currentSearch: string, nextFilters: AuditFilters, nextOpen: AuditOpen, scope: AuditScope, embedded: boolean) {
  return withSearch(currentSearch, auditPageSearch(embedded ? { ...nextFilters, principal: "" } : nextFilters, scope, nextOpen), embedded);
}

export function useAuditUrl({ scope, principalId }: AuditUrlOptions) {
  const location = useLocation();
  const navigationType = useNavigationType();
  const navigate = useNavigate();
  const getLiveLocation = useLiveLocationGetter();
  const embedded = principalId !== undefined;
  const filters = useMemo<AuditFilters>(() => parseFiltersForScope(location.search, scope, principalId), [location.search, scope, principalId]);
  const open = useMemo(() => parseAuditOpen(location.search), [location.search]);
  /** The applied filters as a key (the table's cursor resets when it changes). */
  const filtersKey = auditFiltersSearch(filters, scope);
  const [problem, setProblem] = useState<string | null>(null);

  // Track active route/view identity, committed history key, and monotonic
  // router POP sequence so stale callbacks cannot write across route, scope,
  // principal or POP boundaries (including a rapid PUSH -> POP returning to
  // the same history key before React commits the intermediate PUSH). State is
  // adjusted during render (React's commit-safe pattern) and refs sync in
  // useLayoutEffect so abandoned concurrent renders never advance draft
  // generations early.
  const identity = `${location.pathname}\0${scope}\0${principalId ?? ""}`;
  const livePopSeq = useLivePopSeq();
  const [draftReset, setDraftReset] = useState(() => ({
    identity,
    key: location.key,
    popSeq: livePopSeq,
    generation: 0
  }));
  let searchGeneration = draftReset.generation;
  if (draftReset.identity !== identity) {
    searchGeneration += 1;
    setDraftReset({ identity, key: location.key, popSeq: livePopSeq, generation: searchGeneration });
  } else if (livePopSeq !== null) {
    if (draftReset.popSeq !== livePopSeq || draftReset.key !== location.key) {
      if (draftReset.popSeq !== livePopSeq) searchGeneration += 1;
      setDraftReset({ identity, key: location.key, popSeq: livePopSeq, generation: searchGeneration });
    }
  } else if (draftReset.key !== location.key) {
    if (navigationType === "POP") searchGeneration += 1;
    setDraftReset({ identity, key: location.key, popSeq: null, generation: searchGeneration });
  }

  const identityRef = useRef(identity);
  const committedKeyRef = useRef(location.key);
  const committedPopSeqRef = useRef(livePopSeq);
  const searchGenerationRef = useRef(searchGeneration);
  useLayoutEffect(() => {
    identityRef.current = identity;
    committedKeyRef.current = location.key;
    committedPopSeqRef.current = livePopSeq;
    if (searchGeneration > searchGenerationRef.current) {
      searchGenerationRef.current = searchGeneration;
    }
  }, [identity, location.key, livePopSeq, searchGeneration]);

  const bumpSearchGeneration = useCallback((next?: { key?: string; popSeq?: number | null }) => {
    searchGenerationRef.current += 1;
    const generation = searchGenerationRef.current;
    setDraftReset((current) => ({
      identity: current.identity,
      key: next?.key ?? current.key,
      popSeq: next?.popSeq !== undefined ? next.popSeq : current.popSeq,
      generation: Math.max(current.generation, generation)
    }));
    return generation;
  }, []);

  const searchFor = useCallback(
    (nextFilters: AuditFilters, nextOpen: AuditOpen) => buildSearch(location.search, nextFilters, nextOpen, scope, embedded),
    [location.search, scope, embedded]
  );

  // Read live router state once per user action and verify this hook's route,
  // scope and principal are still active.
  const readLive = useCallback(() => {
    if (identityRef.current !== identity) return null;
    const live = getLiveLocation();
    if (live.location.pathname !== location.pathname) return null;
    if (live.popSeq !== null) {
      if (live.popSeq !== committedPopSeqRef.current) {
        committedPopSeqRef.current = live.popSeq;
        committedKeyRef.current = live.location.key;
        bumpSearchGeneration({ key: live.location.key, popSeq: live.popSeq });
      }
    } else if (live.historyAction === "POP" && live.location.key !== committedKeyRef.current) {
      committedKeyRef.current = live.location.key;
      bumpSearchGeneration({ key: live.location.key });
    }
    return live.location;
  }, [identity, getLiveLocation, location.pathname, bumpSearchGeneration]);

  // Omit `flushSync`: React Router 8.5.5 updates `router.state.location`
  // synchronously for these loader-less routes, while flushing DOM updates
  // synchronously inside blur events would tear down click targets before click.
  const goLive = useCallback(
    (live: { pathname: string; search: string; state: unknown }, search: string, history: "push" | "replace") => {
      if (search === live.search) return;
      navigate({ pathname: live.pathname, search }, { replace: history === "replace", state: live.state, preventScrollReset: true });
    },
    [navigate]
  );

  // Normalize the address bar to the parsed filters (drops unknown or invalid values).
  // Stays asynchronous and skips if the router has already moved past this location.
  const canonical = embedded ? location.search : searchFor(filters, open);
  useEffect(() => {
    if (canonical === location.search) return;
    const live = getLiveLocation().location;
    if (live.key !== location.key || live.pathname !== location.pathname || live.search !== location.search) return;
    navigate({ pathname: live.pathname, search: canonical }, { replace: true, state: live.state, preventScrollReset: true });
  }, [canonical, location.key, location.pathname, location.search, getLiveLocation, navigate]);

  /** Applies filter changes (server-side, single-valued); invalid combinations are reported instead. */
  const setFilters = useCallback(
    (patch: AuditFiltersPatch) => {
      const live = readLive();
      if (!live) return false;
      const currentFilters = parseFiltersForScope(live.search, scope, principalId);
      const currentOpen = parseAuditOpen(live.search);
      const resolved = typeof patch === "function" ? patch(currentFilters) : patch;
      const next = { ...currentFilters, ...resolved, ...(embedded ? { principal: principalId } : {}) };
      const issue = auditFiltersProblem(next);
      setProblem(issue);
      if (issue) return false;
      goLive(live, buildSearch(live.search, next, currentOpen, scope, embedded), "replace");
      return true;
    },
    [readLive, scope, principalId, embedded, goLive]
  );

  /** Applies a search callback only if its draft generation has not been superseded by clear, POP or identity change. */
  const setSearch = useCallback(
    (q: string, generation: number) => {
      const live = readLive();
      if (!live || generation !== searchGenerationRef.current) return false;
      return setFilters({ q });
    },
    [readLive, setFilters]
  );

  const clearFilters = useCallback(() => {
    const live = readLive();
    if (!live) return;
    setProblem(null);
    bumpSearchGeneration();
    const currentOpen = parseAuditOpen(live.search);
    const cleared = { ...DEFAULT_AUDIT_FILTERS, ...(embedded ? { principal: principalId } : {}) };
    goLive(live, buildSearch(live.search, cleared, currentOpen, scope, embedded), "replace");
  }, [readLive, bumpSearchGeneration, embedded, principalId, scope, goLive]);

  const setOpen = useCallback(
    (next: AuditOpen | null, history: "push" | "replace" = "push") => {
      const live = readLive();
      if (!live) return;
      const currentFilters = parseFiltersForScope(live.search, scope, principalId);
      goLive(live, buildSearch(live.search, currentFilters, next ?? NO_AUDIT_OPEN, scope, embedded), history);
    },
    [readLive, scope, principalId, embedded, goLive]
  );

  /** Toggles a record row open or closed against the live URL open state. */
  const toggleOpen = useCallback(
    (record: { brokerRequestId: string; auditId: string }) => {
      const live = readLive();
      if (!live) return;
      const currentFilters = parseFiltersForScope(live.search, scope, principalId);
      const currentOpen = parseAuditOpen(live.search);
      const nextOpen =
        currentOpen.record === record.auditId ? NO_AUDIT_OPEN : { request: record.brokerRequestId, record: record.auditId };
      goLive(live, buildSearch(live.search, currentFilters, nextOpen, scope, embedded), "push");
    },
    [readLive, scope, principalId, embedded, goLive]
  );

  /** Row link: opens the record, or closes it when it is already open. */
  const recordHref = useCallback(
    (record: { brokerRequestId: string; auditId: string }) =>
      `${location.pathname}${searchFor(filters, open.record === record.auditId ? NO_AUDIT_OPEN : { request: record.brokerRequestId, record: record.auditId })}`,
    [location.pathname, searchFor, filters, open.record]
  );

  const searchResetKey = `${identity}\0${searchGeneration}`;

  return {
    scope,
    embedded,
    filters,
    filtersKey,
    open,
    problem,
    setProblem,
    setFilters,
    setSearch,
    clearFilters,
    setOpen,
    toggleOpen,
    recordHref,
    searchGeneration,
    searchResetKey
  };
}

export type AuditUrl = ReturnType<typeof useAuditUrl>;
