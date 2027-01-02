import type { AgentTokenIssueBody, AgentTokenOptions, AgentTokenServiceOption, ResourceSelection, TokenEffectiveAccessBody, TokenTtlPolicy } from "../types";
import { permissionChoice, type ClassifiedAction } from "./grant-actions";
import { agentTokenSelectedActions, availableAgentTokenActions, buildAgentTokenServiceRestrictions } from "./helpers";

/** Owner-scoped editor state. Live grant options and the owner are kept separately. */
export type AgentTokenDraft = {
  readOnly: boolean;
  name: string;
  lifetime: string;
  accessMode: "policy" | "restricted";
  selectedExecutionContexts: string[];
  selectedServices: string[];
  selectedActions: Record<string, string[]>;
  resourceSelections: Record<string, ResourceSelection | undefined>;
};

export function createAgentTokenDraft(options: AgentTokenOptions, ttlPolicy: TokenTtlPolicy, services: string[] = [], executionContexts = options.executionContexts): AgentTokenDraft {
  const selectedServices = [...new Set(services)].filter((service) => options.services.some((option) => option.service === service));
  return {
    name: "",
    readOnly: true,
    lifetime: ttlPolicy.defaultTtl ?? ttlPolicy.options[0] ?? "",
    // A stale service link must still require an explicit boundary choice.
    accessMode: services.length ? "restricted" : "policy",
    selectedExecutionContexts: [...executionContexts],
    selectedServices,
    selectedActions: Object.fromEntries(selectedServices.map((service) => [
      service,
      availableAgentTokenActions(options, service, executionContexts)
        .filter((action) => !action.supplementalTo && action.readOnly === true)
        .map((action) => action.action),
    ])),
    resourceSelections: {},
  };
}

/** The editor section an issue belongs to; `service:<id>` is one selected service. */
export type AgentTokenDraftField = "name" | "lifetime" | "contexts" | "services" | `service:${string}`;
export type AgentTokenDraftIssue = { field: AgentTokenDraftField; message: string };
type InvalidDraft = { valid: false; issues: AgentTokenDraftIssue[] };
export type AgentTokenBoundaryResult = { valid: true; boundary: TokenEffectiveAccessBody } | InvalidDraft;
export type AgentTokenIssuanceResult = { valid: true; body: AgentTokenIssueBody } | InvalidDraft;

/** Structural validation is shared by preview and issue; empty resource restrictions are valid. */
export function buildAgentTokenBoundary(draft: AgentTokenDraft, options: AgentTokenOptions): AgentTokenBoundaryResult {
  const issues: AgentTokenDraftIssue[] = [];
  if (!draft.selectedExecutionContexts.length) issues.push({ field: "contexts", message: "Select at least one execution context." });
  if (draft.accessMode === "restricted") {
    if (!draft.selectedServices.length) issues.push({ field: "services", message: "Select at least one service." });
    for (const service of draft.selectedServices) {
      if (agentTokenSelectedActions(draft.selectedActions, service).length) continue;
      const name = options.services.find((option) => option.service === service)?.displayName ?? service;
      issues.push({ field: `service:${service}`, message: `Select at least one action for ${name}.` });
    }
  }
  if (issues.length) return { valid: false, issues };
  return {
    valid: true,
    boundary: {
      readOnly: draft.readOnly,
      allowedExecutionContexts: [...draft.selectedExecutionContexts],
      ...(draft.accessMode === "restricted" ? {
        allowedServices: [...draft.selectedServices],
        serviceRestrictions: buildAgentTokenServiceRestrictions(draft.selectedServices, draft.selectedActions, draft.resourceSelections, options),
      } : {}),
    },
  };
}

/** Issuance adds form requirements without making the preview depend on name or lifetime. */
export function buildAgentTokenIssuance(draft: AgentTokenDraft, options: AgentTokenOptions, ttlPolicy: TokenTtlPolicy): AgentTokenIssuanceResult {
  const boundary = buildAgentTokenBoundary(draft, options);
  const issues: AgentTokenDraftIssue[] = [];
  if (!draft.name.trim()) issues.push({ field: "name", message: "Enter a token name." });
  if (!draft.lifetime || !ttlPolicy.options.includes(draft.lifetime)) issues.push({ field: "lifetime", message: "Choose an available token lifetime." });
  if (!boundary.valid) issues.push(...boundary.issues);
  if (draft.selectedExecutionContexts.some((context) => !options.executionContexts.includes(context))) issues.push({ field: "contexts", message: "Remove execution contexts that are no longer granted." });
  if (draft.readOnly && draft.accessMode === "restricted") {
    for (const service of draft.selectedServices) {
      const actions = tokenServiceChoices(options.services.find((option) => option.service === service));
      const writes = agentTokenSelectedActions(draft.selectedActions, service).filter((id) => actions.some((action) => action.action === id && action.readOnly !== true));
      if (writes.length) issues.push({ field: `service:${service}`, message: `Remove write actions from the read-only token: ${writes.join(", ")}.` });
    }
  }
  if (!boundary.valid || issues.length) return { valid: false, issues };
  return {
    valid: true,
    body: {
      ...boundary.boundary,
      name: draft.name.trim(),
      ...(draft.lifetime === "never" ? { never: true } : { ttl: draft.lifetime }),
    },
  };
}

/** The same canonical identifiers are accepted in a service restriction. */
export function tokenServiceChoices(service: AgentTokenServiceOption | undefined): (ClassifiedAction & { executionContexts: string[] })[] {
  if (!service) return [];
  return [
    ...service.actions,
    ...(service.supplementalPermissions ?? []).map((permission) => ({
      ...permissionChoice(permission),
      executionContexts: permission.executionContexts
    }))
  ];
}

/** Keep selected unavailable actions removable, with their reviewed effects when still known. */
export function tokenActionChoices(options: AgentTokenOptions, service: string, contexts: string[], selected: string[], readOnly = false): ClassifiedAction[] {
  const actions = tokenServiceChoices(options.services.find((option) => option.service === service));
  const known = new Set(actions.map((action) => action.action));
  const choices: ClassifiedAction[] = actions.flatMap((action) => {
    const inContext = action.executionContexts.some((context) => contexts.includes(context));
    if (!inContext && !selected.includes(action.action)) return [];
    const available = inContext && (!readOnly || action.readOnly === true);
    return [{
      action: action.action,
      description: action.description,
      ...(action.supplementalTo ? { supplementalTo: action.supplementalTo } : {}),
      ...(action.permission ? { permission: action.permission } : {}),
      readOnly: action.readOnly,
      available,
      ...(available ? {} : { unavailableReason: !inContext ? "Not available in the selected execution contexts" : "Not allowed by the token’s read-only restriction" }),
    }];
  });
  for (const action of new Set(selected)) {
    if (!known.has(action)) choices.push({ action, available: false, unavailableReason: "Not currently granted" });
  }
  return choices;
}

const LIFETIME_UNITS: Record<string, string> = { s: "second", m: "minute", h: "hour", d: "day" };

/** "8h" reads "8 hours"; other configured spellings are shown as written. */
export function lifetimeLabel(lifetime: string) {
  if (lifetime === "never") return "Never expires";
  const match = /^(\d+)([smhd])$/.exec(lifetime);
  if (!match) return lifetime;
  const count = Number(match[1]);
  return `${count} ${LIFETIME_UNITS[match[2]]}${count === 1 ? "" : "s"}`;
}
