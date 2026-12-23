import type { ResourcesCheckedBy } from "../types";

/** Classification describes upstream effects; it never changes a grant's actions. */
export type ClassifiedAction = { action: string; description?: string; supplementalTo?: string; readOnly?: boolean; available?: boolean; unavailableReason?: string; resourcesCheckedBy?: ResourcesCheckedBy; requiredScopeTypes?: string[] };

export function supplementalActionLabel(action: ClassifiedAction): string | null {
  if (!action.supplementalTo) return null;
  return action.action === "repo.tag.create" && action.supplementalTo === "repo.push"
    ? "Create tags (requires Push on the same repository)"
    : `Requires ${action.supplementalTo} on the same resource`;
}

export function actionSelectionCounts(available: readonly ClassifiedAction[], selected: readonly string[]) {
  const reviewedReads = new Set(available.filter((action) => action.readOnly === true).map((action) => action.action));
  const selectedActions = [...new Set(selected)];
  const readOnly = selectedActions.filter((action) => reviewedReads.has(action)).length;
  return { readOnly, writeCapable: selectedActions.length - readOnly };
}

/** Bulk selection changes only the visible identities, preserving hidden choices. */
export function selectMatchingActions(selected: readonly string[], matching: readonly string[], checked: boolean) {
  if (checked) return [...new Set([...selected, ...matching])];
  const removed = new Set(matching);
  return selected.filter((action) => !removed.has(action));
}

export function grantActionGroups(available: readonly ClassifiedAction[], selected: readonly string[], search: string, separateUnscoped = false) {
  const known = new Set(available.map((action) => action.action));
  const choices: ClassifiedAction[] = [
    ...available,
    ...[...new Set(selected)].filter((action) => !known.has(action)).map((action) => ({ action, description: "Not configured", available: false, unavailableReason: "Not in the current catalog" })),
  ];
  const query = search.trim().toLowerCase();
  // Each grant has one resource selection. Tokens can follow multiple grants.
  const unscoped = (action: ClassifiedAction) => action.requiredScopeTypes?.length === 0;
  const split = separateUnscoped && available.some(unscoped) && available.some((action) => action.requiredScopeTypes?.length);
  return (split ? [false, true] : [false]).flatMap((withoutResources) => {
    const blocked = split && available.some((action) => selected.includes(action.action) && unscoped(action) !== withoutResources);
    return [true, false].map((readOnly) => {
      const all = choices.filter((action) => (action.readOnly === true) === readOnly && (!split || unscoped(action) === withoutResources));
      return {
        readOnly,
        label: readOnly ? "Read-only" : "Write-capable",
        withoutResources,
        blocked,
        selected: all.filter((action) => selected.includes(action.action)).length,
        total: all.length,
        matching: all.filter((action) => !query || `${action.action} ${action.description ?? ""}`.toLowerCase().includes(query)),
      };
    }).filter((group) => !withoutResources || group.total > 0);
  });
}
