import { independentEffectiveAccess } from "./access.fixture";
import { describe, expect, test } from "vitest";
import { buildAccessSummary } from "../src/lib/access";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { AccessClause } from "../src/components/effective-access";
import { coverageLabels, resourceLabel, resourceSelectionLabels, selectorLabel } from "../src/lib/resource-labels";
import { indexResourceTypes, namespaceCoverage, NO_RESOURCE_TYPES, ResourceTypesProvider, resourceTypeLabel, selectorPlaceholder } from "../src/lib/resource-types";
import type { AgentTokenActionOption, AgentTokenOptions, ResourceRecord } from "../src/types";
import { RESOURCE_TYPES } from "./resource-types.fixture";

const types = indexResourceTypes(RESOURCE_TYPES);

const options: AgentTokenOptions = {
  policyGeneration: 4, agentTokenIssuancePolicy: { source: "user", contexts: [{ executionContext: "internal", mode: "write_capable", groupIds: [] }, { executionContext: "external", mode: "write_capable", groupIds: [] }] }, resources: [], resourceGroups: [], executionContexts: ["internal", "external"],
  services: [{ service: "gitlab", displayName: "Gitlab", brokerHosts: [], executionContexts: ["internal", "external"], actions: [{ scope: "resource" as const,
    action: "repository.tree", description: "Read files", readOnly: true, resourceType: "git_repository", requiredScopeTypes: ["repository"], executionContexts: ["internal", "external"],
    effectiveAccessByExecutionContext: {
      internal: [{ included: [{ kind: "all" }], excluded: [] }],
      external: [
        { included: [{ kind: "all" }], excluded: [{ kind: "namespace", value: "private" }] },
        { included: [{ kind: "exact", value: "private/approved" }], excluded: [] }
      ]
    }
  }] }],
  mcp: null
};

function scopedAction(options: AgentTokenOptions): Extract<AgentTokenActionOption, { scope: "resource" }> {
  const action = options.services[0].actions[0];
  if (action.scope !== "resource") throw new Error("Expected resource fixture");
  return action;
}

describe("effective access presentation", () => {
  test("preserves separate grant clauses instead of applying exclusions globally", () => {
    const external = buildAccessSummary(options, independentEffectiveAccess(options), "external")[0].actions[0];
    expect(external.coverage).toMatchObject({ scope: "resource", clauses: scopedAction(options).effectiveAccessByExecutionContext.external });
    expect(coverageLabels(types, external.coverage)).toEqual([
      "All Git repositories except Repositories under private", "private/approved"
    ]);
  });

  test("combines contexts only when their compiled boundaries match", () => {
    expect(buildAccessSummary(options, independentEffectiveAccess(options))[0].actions).toHaveLength(2);
    const identical = structuredClone(options);
    scopedAction(identical).effectiveAccessByExecutionContext.external = scopedAction(identical).effectiveAccessByExecutionContext.internal;
    expect(buildAccessSummary(identical, independentEffectiveAccess(identical))[0].actions[0].contexts).toEqual(["internal", "external"]);
  });

  test("retains whole-request conditions separately from resource exclusions", () => {
    const conditional = structuredClone(options);
    const clause = scopedAction(conditional).effectiveAccessByExecutionContext.external[0];
    clause.excludedRequests = [{ included: [{ kind: "namespace", value: "engineering" }], excluded: [] }];
    const coverage = buildAccessSummary(conditional, independentEffectiveAccess(conditional), "external")[0].actions[0].coverage;
    if (coverage.scope !== "resource" || coverage.projectionStatus === "too_complex") throw new Error("Expected complete resource coverage");
    const displayed = coverage.clauses[0];
    expect(displayed.excludedRequests).toEqual(clause.excludedRequests);
    expect(displayed.excluded).toEqual([{ kind: "namespace", value: "private" }]);
    const markup = renderToStaticMarkup(createElement(ResourceTypesProvider, { value: types }, createElement(AccessClause, { type: "git_repository", clause: displayed })));
    expect(markup).toContain("Does not apply when every requested resource is within:");
    expect(markup).toContain("Repositories under engineering");
  });

  test("keeps empty effective access empty", () => {
    const empty = structuredClone(options);
    scopedAction(empty).effectiveAccessByExecutionContext = {};
    expect(buildAccessSummary(empty, independentEffectiveAccess(empty))).toEqual([]);
    expect(buildAccessSummary(options, independentEffectiveAccess(options), "missing")).toEqual([]);
  });

  test("labels wildcard coverage without enumerating catalog resources", () => {
    const resource: ResourceRecord = { id: "spaces", resourceType: "confluence_space", selector: { kind: "all" }, allowedExecutionContexts: ["internal"], enabled: true, version: 1 };
    expect(resourceLabel(types, resource)).toBe("All Confluence spaces");
    expect(resourceLabel(types, { ...resource, displayName: "Documentation" })).toBe("Documentation · All Confluence spaces");
    expect(resourceSelectionLabels(types, { resourceIds: ["spaces"], resourceGroupIds: ["docs"] }, { resources: [resource], resourceGroups: [{ id: "docs", name: "Engineering docs" }] })).toEqual(["All Confluence spaces", "Engineering docs"]);
  });

  test("labels CloudBees CI job and controller coverage", () => {
    expect(selectorLabel(types, "cloudbees_ci_job", { kind: "exact", value: "team-ci/payments/build-api" })).toBe("team-ci/payments/build-api");
    expect(selectorLabel(types, "cloudbees_ci_job", { kind: "namespace", value: "team-ci" })).toBe("Jobs under team-ci");
    expect(selectorLabel(types, "cloudbees_ci_job", { kind: "namespace", value: "team-ci/payments" })).toBe("Jobs under team-ci/payments");
    expect(selectorLabel(types, "cloudbees_ci_job", { kind: "all" })).toBe("All CloudBees CI jobs");
  });

  test("labels types the broker does not describe by their raw id", () => {
    expect(resourceTypeLabel(types, "retired_type")).toBe("retired_type");
    expect(selectorLabel(types, "retired_type", { kind: "all" })).toBe("All retired_type");
    expect(selectorLabel(types, "retired_type", { kind: "namespace", value: "team" })).toBe("retired_type under team");
    expect(selectorLabel(NO_RESOURCE_TYPES, "git_repository", { kind: "exact", value: "engineering/payments" })).toBe("engineering/payments");
  });
});

describe("resource type metadata", () => {
  test("offers namespace coverage only for types with namespace selectors", () => {
    expect(namespaceCoverage(types, "git_repository")?.label).toBe("Repositories under a namespace");
    expect(namespaceCoverage(types, "cloudbees_ci_job")?.label).toBe("Jobs under a controller or folder");
    expect(namespaceCoverage(types, "jira_project")).toBeUndefined();
    expect(namespaceCoverage(types, "retired_type")).toBeUndefined();
  });

  test("uses broker examples as identifier placeholders", () => {
    expect(selectorPlaceholder(types, "git_repository", "exact")).toBe("engineering/payments");
    expect(selectorPlaceholder(types, "git_repository", "namespace")).toBe("engineering/platform");
    expect(selectorPlaceholder(types, "oauth_collection", "exact")).toBe("alpha");
    expect(selectorPlaceholder(types, "retired_type", "exact")).toBeUndefined();
  });
});

test("scope-free actions remain visible with explicit action grants", () => {
  const gmail: AgentTokenOptions = {policyGeneration:1,agentTokenIssuancePolicy:{ source: "user", contexts: [{ executionContext: "internal", mode: "write_capable", groupIds: [] }, { executionContext: "external", mode: "write_capable", groupIds: [] }] },resources:[],resourceGroups:[],executionContexts:["default"],services:[{service:"gmail",displayName:"Gmail",brokerHosts:[],executionContexts:["default"],actions:[{ scope: "unscoped" as const,action:"thread.trash",readOnly:false,description:"Trash",requiredScopeTypes:[],executionContexts:["default"],}]}],mcp:null};
  expect(buildAccessSummary(gmail, independentEffectiveAccess(gmail))[0].actions[0]).toMatchObject({action:"thread.trash",coverage:{scope:"unscoped"},contexts:["default"]});
});
