import type { AgentTokenOptions, EffectiveAccessItem, EffectiveAccessResult } from "../src/types";

/** Effective responses for the independent-action fixtures in grouping tests. */
export function independentEffectiveAccess(options: AgentTokenOptions): EffectiveAccessResult {
  const access: EffectiveAccessItem[] = [];
  for (const service of options.services) for (const action of service.actions) {
    if (action.supplementalTo) throw new Error("Compound fixtures need independently authored effective coverage");
    for (const executionContext of action.executionContexts) {
      if (!options.executionContexts.includes(executionContext) || !service.executionContexts.includes(executionContext)) continue;
      const identity = { service: service.service, action: action.action, executionContext };
      if (action.scope === "unscoped") access.push({ ...identity, scope: "unscoped" });
      else if (action.scope === "resource") access.push({ ...identity, scope: "resource", resourceType: action.resourceType, clauses: action.effectiveAccessByExecutionContext[executionContext] ?? [] });
      else {
        const location = action.effectiveAccessByExecutionContext[executionContext];
        if (location) access.push({ ...identity, scope: "location", ...location });
      }
    }
  }
  return { policyGeneration: options.policyGeneration, access };
}
