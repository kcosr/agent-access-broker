// The effective-access listing merges contexts and actions only when their
// clauses are identical, so every (action, context) pair keeps its exact access.
import { describe, expect, it } from "vitest";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { buildAccessSummary, mergeEffectiveAccess } from "../src/lib/access";
import { EffectiveAccessSummary } from "../src/components/effective-access";
import { indexResourceTypes, ResourceTypesProvider } from "../src/lib/resource-types";
import type { AgentTokenOptions, EffectiveAccessClause, EffectiveAccessItem, EffectiveAccessResult } from "../src/types";
import { coverageLabels } from "../src/lib/resource-labels";
import { tokenActionChoices } from "../src/lib/token-draft";
import { buildAgentTokenServiceRestrictions } from "../src/lib/helpers";
import { RESOURCE_TYPES } from "./resource-types.fixture";

const sbc: EffectiveAccessClause[] = [{ included: [{ kind: "exact", value: "SBC" }], excluded: [] }];
const eng: EffectiveAccessClause[] = [{ included: [{ kind: "exact", value: "ENG" }], excluded: [] }];
const item = (action: string, executionContext: string, clauses: EffectiveAccessClause[], service = "jira"): Extract<EffectiveAccessItem, {scope: "resource"; clauses: EffectiveAccessClause[]}> => ({ scope: "resource" as const,
  service,
  action,
  executionContext,
  resourceType: "jira_project",
  clauses
});

/** Every (service, action, context) pair a set of rows states, with its clauses. */
function expand(rows: ReturnType<typeof mergeEffectiveAccess>) {
  return rows
    .flatMap((row) => row.actions.flatMap((action) => row.contexts.map((context) => `${row.service}:${action}:${context}=${JSON.stringify(row.coverage)}`)))
    .sort();
}

describe("merged effective access", () => {
  it("distinguishes a single grant's constituent tag coverage from compound access", () => {
    const result: EffectiveAccessResult = { policyGeneration: 3, access: [{
      ...item("repo.tag.create", "internal", sbc, "git"), resourceType: "git_repository", supplementalTo: "repo.push"
    }] };
    const html = renderToStaticMarkup(createElement(EffectiveAccessSummary, { result, constituent: true }));
    expect(html).toContain("This preview shows this grant’s permissions");
    expect(html).toContain("same winning credential mode");
    expect(html).not.toContain("No access currently");
    expect(renderToStaticMarkup(createElement(EffectiveAccessSummary, { result, constituent: false }))).not.toContain("This preview shows this grant’s permissions");
    expect(renderToStaticMarkup(createElement(EffectiveAccessSummary, { result: { policyGeneration: 3, access: [item("issue.view", "internal", sbc)] }, constituent: true }))).not.toContain("This preview shows this grant’s permissions");
  });

  it("retains unknown compound coverage without displaying constituent or partial reach", () => {
    const options: AgentTokenOptions = {
      policyGeneration: 3, agentTokenIssuancePolicy: { source: "user", contexts: [] },
      executionContexts: ["internal", "external"], resources: [], resourceGroups: [], mcp: null,
      services: [{ service: "git", displayName: "Git", brokerHosts: [], executionContexts: ["internal", "external"], actions: [{
        action: "repo.tag.create", supplementalTo: "repo.push", description: "Create tags", readOnly: false,
        requiredScopeTypes: ["repository"], scope: "resource", resourceType: "git_repository", executionContexts: ["internal", "external"],
        effectiveAccessByExecutionContext: { internal: [{ included: [{ kind: "all" }], excluded: [] }], external: sbc }
      }] }]
    };
    const unknown: EffectiveAccessItem = { service: "git", action: "repo.tag.create", executionContext: "internal", scope: "resource", resourceType: "git_repository", supplementalTo: "repo.push", projectionStatus: "too_complex", reasonCode: "resource_access_too_complex" };
    const result: EffectiveAccessResult = { policyGeneration: 4, access: [unknown,
      { ...item("repo.tag.create", "external", [], "git"), resourceType: "git_repository", supplementalTo: "repo.push", projectionStatus: "complete" },
      { ...item("repo.push", "internal", sbc, "git"), resourceType: "git_repository" }
    ] };
    const summary = buildAccessSummary(options, result);
    expect(summary[0].actions.map((action) => [action.action, action.contexts])).toEqual([["repo.tag.create", ["internal"]], ["repo.push", ["internal"]]]);
    expect(coverageLabels(indexResourceTypes(RESOURCE_TYPES), summary[0].actions[0].coverage)).toEqual(["Access coverage too complex to display"]);
    const html = renderToStaticMarkup(createElement(EffectiveAccessSummary, { result }));
    expect(html).toContain("Access coverage too complex to display");
    expect(html).toContain("repo.<wbr/>push");
    expect(html).not.toContain("All Git repositories");
    // An effective-display failure cannot erase staged token choices or add Push.
    expect(tokenActionChoices(options, "git", ["internal"], ["repo.tag.create"])[0]).toMatchObject({ available: true, supplementalTo: "repo.push" });
    expect(buildAgentTokenServiceRestrictions(["git"], { git: ["repo.tag.create"] }, { git: { resourceIds: ["repo-a"], resourceGroupIds: [] } }, options)).toEqual({ git: { actions: ["repo.tag.create"], resources: { resourceIds: ["repo-a"], resourceGroupIds: [] } } });
  });

  it("merges an action's contexts with identical clauses", () => {
    const rows = mergeEffectiveAccess([item("attachment.add", "internal", sbc), item("attachment.add", "external", sbc)]);
    expect(rows).toEqual([{ service: "jira", actions: ["attachment.add"], contexts: ["internal", "external"], coverage: { scope: "resource", resourceType: "jira_project", clauses: sbc } }]);
  });

  it("keeps contexts apart when their clauses differ", () => {
    const rows = mergeEffectiveAccess([item("issue.view", "default", sbc), item("issue.view", "internal", eng)]);
    expect(rows.map((row) => [row.actions, row.contexts])).toEqual([
      [["issue.view"], ["default"]],
      [["issue.view"], ["internal"]]
    ]);
  });

  it("merges actions only when their contexts and clauses are identical", () => {
    const items = [
      item("issue.view", "default", sbc),
      item("issue.view", "internal", sbc),
      item("issue.create", "default", sbc),
      item("issue.create", "internal", eng),
      item("search", "default", sbc),
      item("search", "internal", sbc),
      item("comment.add", "default", sbc)
    ];
    const rows = mergeEffectiveAccess(items);
    expect(rows.map((row) => [row.actions, row.contexts, row.coverage.scope === "resource" && row.coverage.projectionStatus !== "too_complex" ? row.coverage.clauses : null])).toEqual([
      [["issue.view", "search"], ["default", "internal"], sbc],
      [["issue.create", "comment.add"], ["default"], sbc],
      [["issue.create"], ["internal"], eng]
    ]);
    // Nothing is lost or added: the rows state exactly the input pairs.
    expect(expand(rows)).toEqual(items.map((entry) => `jira:${entry.action}:${entry.executionContext}=${JSON.stringify({scope: entry.scope, resourceType: entry.resourceType, clauses: entry.clauses})}`).sort());
  });

  it("treats a different resource type or exclusion as different access", () => {
    const withExclusion: EffectiveAccessClause[] = [{ included: [{ kind: "all" }], excluded: [{ kind: "exact", value: "SECRET" }] }];
    const withRequestExclusion: EffectiveAccessClause[] = [{ included: [{ kind: "all" }], excluded: [], excludedRequests: [{ included: [{ kind: "exact", value: "SECRET" }], excluded: [] }] }];
    const plain: EffectiveAccessClause[] = [{ included: [{ kind: "all" }], excluded: [] }];
    const rows = mergeEffectiveAccess([
      item("a", "default", plain),
      item("a", "internal", withExclusion),
      item("a", "external", withRequestExclusion),
      { service: "jira", action: "b", executionContext: "default", scope: "unscoped" }
    ]);
    expect(rows).toHaveLength(4);
  });

  it("keeps services apart and in order", () => {
    const rows = mergeEffectiveAccess([item("page.view", "default", sbc, "confluence"), item("issue.view", "default", sbc), item("search", "default", sbc, "confluence")]);
    expect(rows.map((row) => [row.service, row.actions])).toEqual([
      ["confluence", ["page.view", "search"]],
      ["jira", ["issue.view"]]
    ]);
  });

  it("renders one table row per merged row, with service headers only for several services", () => {
    const render = (access: EffectiveAccessItem[]) =>
      renderToStaticMarkup(
        createElement(
          ResourceTypesProvider,
          { value: indexResourceTypes(RESOURCE_TYPES) },
          createElement(EffectiveAccessSummary, { result: { policyGeneration: 3, access }, serviceNames: new Map([["jira", "Jira"]]) })
        )
      );
    const single = render([item("attachment.add", "internal", sbc), item("attachment.add", "external", sbc)]);
    expect(single.match(/<tr>/g)).toHaveLength(2);
    expect(single).toContain("<span>internal</span>, <span>external</span>");
    expect(single).not.toContain("rowgroup");
    const several = render([item("issue.view", "default", sbc), item("page.view", "default", sbc, "confluence")]);
    expect(several.match(/scope="rowgroup"/g)).toHaveLength(2);
    expect(several).toContain("Jira");
  });

  it("names a row that covers every granted action of its service, and lists the rest", () => {
    const render = (access: EffectiveAccessItem[], granted: string[]) =>
      renderToStaticMarkup(
        createElement(
          ResourceTypesProvider,
          { value: indexResourceTypes(RESOURCE_TYPES) },
          createElement(EffectiveAccessSummary, { result: { policyGeneration: 3, access }, grantedActions: new Map([["jira", granted]]) })
        )
      );
    const all = render([item("issue.view", "default", sbc), item("search", "default", sbc)], ["issue.view", "search"]);
    // A disclosure: the names are one keyboard-operable click away.
    expect(all).toMatch(/<details class="wb-disclosure pt-access-all"><summary><svg[^>]*>.*?<\/svg>All 2 granted actions<\/summary>.*issue\.<wbr\/>view.*search.*<\/details>/);
    // A row missing one granted action (different access in that context) lists its actions.
    const split = render([item("issue.view", "default", sbc), item("search", "default", eng)], ["issue.view", "search"]);
    expect(split).not.toContain("granted actions");
    expect(split).toContain("issue.<wbr/>view");
  });
});
