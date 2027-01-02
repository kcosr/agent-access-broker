import type { PolicyServiceCatalog, ResourcesCheckedBy, SupplementalPermission } from "../types";

/** A choice in the grant or token editor. Only its canonical ID enters the selection. */
export type ClassifiedAction = {
  action: string;
  description?: string;
  supplementalTo?: string;
  permission?: SupplementalPermission;
  readOnly?: boolean;
  available?: boolean;
  unavailableReason?: string;
  resourcesCheckedBy?: ResourcesCheckedBy;
  requiredScopeTypes?: string[];
};

export function permissionChoice(permission: SupplementalPermission) {
  return {
    action: permission.id,
    description: permission.description,
    readOnly: permission.readOnly,
    requiredScopeTypes: [...new Set(permission.bindings.map((binding) => binding.resourceScope))],
    credentialModes: [...new Set(permission.bindings.flatMap((binding) => binding.credentialModes))],
    permission
  };
}

type PolicyChoice = ClassifiedAction & {
  credentialModes: string[];
  requiredScopeTypes: string[];
  lookupRequired?: boolean;
};

/** Keep permission bindings out of executable action catalogs. */
export function policyChoices(service: PolicyServiceCatalog | null): PolicyChoice[] {
  if (!service) return [];
  if (!service.supplementalPermissions?.length) return service.actions;
  const permissions = service.supplementalPermissions.map((permission) => ({
    ...permissionChoice(permission),
    available: service.available,
    unavailableReason: service.unavailableReason
  }));
  return [...service.actions, ...permissions];
}

export function isSupplemental(choice: ClassifiedAction): boolean {
  return Boolean(choice.permission || choice.supplementalTo);
}

/** Unknown retained IDs stay with ordinary actions and retain the conservative write classification. */
export function splitSelection(available: readonly ClassifiedAction[], selected: readonly string[]) {
  const permissions = available.filter((choice) => isSupplemental(choice) && selected.includes(choice.action));
  const ids = new Set(permissions.map((choice) => choice.action));
  return { permissions, actions: selected.filter((id) => !ids.has(id)) };
}

/** This local dependency check never attempts to infer effective coverage. */
export function missingRead(available: readonly ClassifiedAction[], selected: readonly string[]) {
  const enabled = new Set(available.filter((choice) => choice.available !== false && selected.includes(choice.action)).map((choice) => choice.action));
  return available.some(({ permission }) => permission && selected.includes(permission.id) &&
    !permission.bindings.some((binding) => binding.actions.some((id) => enabled.has(id))));
}

function isTagPermission(choice: ClassifiedAction) {
  return choice.action === "repo.tag.create" && choice.supplementalTo === "repo.push";
}

export function choiceLabel(choice: ClassifiedAction): string {
  if (choice.permission) return choice.permission.label;
  return isTagPermission(choice) ? "Create tags" : choice.action;
}

export function choiceDescription(choice: ClassifiedAction): string {
  if (choice.available === false) return `Unavailable · ${choice.unavailableReason ?? "Not currently executable"}`;
  if (choice.supplementalTo) {
    if (isTagPermission(choice)) return "Requires Push on the same repository.";
    return `Requires ${choice.supplementalTo} on the same resource.`;
  }
  return choice.description ?? "";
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
  function group(label: string, all: ClassifiedAction[], withoutResources: boolean, supplemental = false) {
    return {
      label,
      supplemental,
      withoutResources,
      blocked: split && available.some((action) => selected.includes(action.action) && unscoped(action) !== withoutResources),
      selected: all.filter((action) => selected.includes(action.action)).length,
      total: all.length,
      matching: all.filter((choice) => !query || `${choice.action} ${choiceLabel(choice)} ${choiceDescription(choice)} ${choice.description ?? ""}`.toLowerCase().includes(query)),
    };
  }
  const groups = (split ? [false, true] : [false]).flatMap((withoutResources) => {
    const actions = choices.filter((action) => !isSupplemental(action) && (!split || unscoped(action) === withoutResources));
    return [
      group("Read-only", actions.filter((action) => action.readOnly === true), withoutResources),
      group("Write-capable", actions.filter((action) => action.readOnly !== true), withoutResources)
    ].filter((group) => !withoutResources || group.total > 0);
  });
  const permissions = choices.filter(isSupplemental);
  if (permissions.length) groups.push(group("Supplemental permissions", permissions, false, true));
  return groups;
}
