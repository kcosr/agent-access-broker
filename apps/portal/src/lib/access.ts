import type { AgentTokenOptions, ConnectionConsumer, EffectiveAccessItem, EffectiveAccessResult, EffectiveAccessScope, SupplementalAccess } from "../types";

/**
 * Service display names from the services consuming the principal's credential
 * connections, then from its token options (both independent of the request's
 * execution context). Services missing from both keep their ID.
 */
export function serviceDisplayNames(options: AgentTokenOptions | null, connections: ReadonlyArray<{ consumers: ConnectionConsumer[] }> = []): Map<string, string> {
  const names = new Map<string, string>();
  for (const connection of connections) for (const consumer of connection.consumers) if (consumer.displayName) names.set(consumer.service, consumer.displayName);
  for (const service of options?.services ?? []) if (service.displayName) names.set(service.service, service.displayName);
  return names;
}

/** Each granted service's actions, from the token options (for "All N granted actions"). */
export function grantedServiceActions(options: AgentTokenOptions | null): Map<string, string[]> {
  return new Map((options?.services ?? []).map((service) => [service.service, service.actions.map((action) => action.action)]));
}

export type AccessActionSummary = {
  action: string;
  description: string;
  /** Explicitly classified read-only; anything else may write. */
  readOnly: boolean;
  supplementalTo?: string;
  contexts: string[];
  coverage: EffectiveAccessScope;
};
export type AccessServiceSummary = { service: string; actions: AccessActionSummary[] };

function hasCoverage(coverage: EffectiveAccessScope): boolean {
  return coverage.scope === "unscoped" ||
    (coverage.projectionStatus === "too_complex") ||
    coverage.clauses.length > 0;
}

/** Presentation-only grouping of effective coverage, with constituent options used only for metadata. */
export function buildAccessSummary(options: AgentTokenOptions, result: EffectiveAccessResult, executionContext: string | null = null): AccessServiceSummary[] {
  const services = new Map<string, Map<string, AccessActionSummary>>();
  for (const { service, action, executionContext: context, ...coverage } of result.access) {
    if (executionContext !== null && context !== executionContext) continue;
    if (!hasCoverage(coverage)) continue;
    const metadata = options.services.find((entry) => entry.service === service)?.actions.find((entry) => entry.action === action);
    const actions = services.get(service) ?? new Map<string, AccessActionSummary>();
    services.set(service, actions);
    const key = JSON.stringify([action, coverage]);
    const supplementalTo = coverage.scope === "resource" ? coverage.supplementalTo : undefined;
    const existing = actions.get(key);
    if (existing) {
      if (!existing.contexts.includes(context)) existing.contexts.push(context);
    } else actions.set(key, {
      action,
      description: metadata?.description ?? "",
      readOnly: metadata?.readOnly === true,
      ...(supplementalTo ? { supplementalTo } : {}),
      contexts: [context],
      coverage
    });
  }
  return [...services].map(([service, actions]) => ({ service, actions: [...actions.values()] }));
}

/**
 * One row of an effective-access listing: every action in `actions` has
 * exactly these clauses in every context in `contexts`.
 */
export type EffectiveAccessRow = {
  service: string;
  actions: string[];
  contexts: string[];
  coverage: EffectiveAccessScope;
};

/**
 * Merges the broker's per-(action, context) effective access into compact
 * rows without losing or blurring anything: an action's contexts merge only
 * when their resource type and clauses are identical, and actions merge only
 * when their merged contexts and clauses are identical, so each row states
 * the exact access of every action × context pair it covers, and each pair
 * appears in exactly one row. Services, actions, and contexts keep the
 * broker's order.
 */
export function mergeEffectiveAccess(items: EffectiveAccessItem[]): EffectiveAccessRow[] {
  const coverageOf = ({ service: _service, action: _action, executionContext: _context, ...coverage }: EffectiveAccessItem): EffectiveAccessScope => coverage;
  const signature = (item: EffectiveAccessItem) => JSON.stringify(coverageOf(item));
  // service -> action -> clause signature -> contexts (insertion-ordered maps)
  const services = new Map<string, Map<string, Map<string, { contexts: string[]; item: EffectiveAccessItem }>>>();
  for (const item of items) {
    if (!hasCoverage(item)) continue;
    const actions = services.get(item.service) ?? new Map<string, Map<string, { contexts: string[]; item: EffectiveAccessItem }>>();
    services.set(item.service, actions);
    const bySignature = actions.get(item.action) ?? new Map<string, { contexts: string[]; item: EffectiveAccessItem }>();
    actions.set(item.action, bySignature);
    const key = signature(item);
    const entry = bySignature.get(key);
    if (entry) {
      if (!entry.contexts.includes(item.executionContext)) entry.contexts.push(item.executionContext);
    } else bySignature.set(key, { contexts: [item.executionContext], item });
  }
  const rows: EffectiveAccessRow[] = [];
  for (const [service, actions] of services) {
    const merged = new Map<string, EffectiveAccessRow>();
    for (const [action, bySignature] of actions) {
      for (const [key, { contexts, item }] of bySignature) {
        const rowKey = JSON.stringify([contexts, key]);
        const row = merged.get(rowKey);
        if (row) row.actions.push(action);
        else merged.set(rowKey, { service, actions: [action], contexts, coverage: coverageOf(item) });
      }
    }
    rows.push(...merged.values());
  }
  return rows;
}

/** Compact only reads with identical context, mode, domain, status and boundaries. */
export function mergeSupplementalAccess(items: SupplementalAccess[]) {
  const rows = new Map<string, Omit<SupplementalAccess, "action"> & { actions: string[] }>();
  for (const { action, ...detail } of items) {
    const key = JSON.stringify(detail);
    const row = rows.get(key);
    if (row) row.actions.push(action);
    else rows.set(key, { ...detail, actions: [action] });
  }
  return [...rows.values()];
}
