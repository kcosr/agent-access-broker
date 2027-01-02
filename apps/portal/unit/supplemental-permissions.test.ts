import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { GrantActionSelector } from "../src/components/grant-actions";
import { EffectiveAccessSummary } from "../src/components/effective-access";
import { grantIsReadOnly } from "../src/features/policies/grant-effects";
import { actionsPreview } from "../src/features/policies/grant-format";
import { grantActionGroups, policyChoices, selectMatchingActions } from "../src/lib/grant-actions";
import { commonCredentialModes, isActionOnlyGrant, policyGrantBody, policyGrantDraft, policyGrantDraftForSubject } from "../src/lib/helpers";
import { mergeSupplementalAccess } from "../src/lib/access";
import { buildAgentTokenIssuance, createAgentTokenDraft, tokenActionChoices } from "../src/lib/token-draft";
import type { AgentTokenOptions, PolicyCatalogResult, SupplementalAccess, SupplementalPermission } from "../src/types";

const permission: SupplementalPermission = {
  id: "mentions.resolve", label: "Resolve mentions", readOnly: true,
  description: "Automatically fill in missing names on pages, blogs, comments and replies the reader can access.",
  bindings: [
    { resourceScope: "page_location", credentialModes: ["service", "per_user"], actions: ["page.view", "page.footer_comment.view"] },
    { resourceScope: "blog_location", credentialModes: ["per_user"], actions: ["blog.view"] }
  ]
};
const service = "wiki";
const catalog: PolicyCatalogResult = {
  resources: [], resourceGroups: [], subjects: { users: [], groups: [], anonymous: false },
  executionContexts: { allowedValues: ["internal"], defaultContext: "internal", contextRequired: false },
  services: [{
    service, displayName: "Wiki", surface: "rest", resourceScopes: {}, lookupCredentialConfigured: false,
    configuredCredentialModes: ["per_user", "service"], supplementalPermissions: [permission],
    actions: [
      ...permission.bindings.flatMap((binding) => binding.actions.map((action) => ({
        action, description: "Read", inputSchema: {}, readOnly: true, lookupRequired: true,
        requiredScopeTypes: [binding.resourceScope], credentialModes: binding.credentialModes
      }))),
      { action: "account.view", description: "Account", inputSchema: {}, readOnly: true, lookupRequired: false, requiredScopeTypes: [], credentialModes: ["per_user"] }
    ]
  }]
};
const choices = policyChoices(catalog.services[0]);
const selected = [permission.id];

test("both domains share one searchable permission outside ordinary bulk controls", () => {
  const groups = grantActionGroups(choices, selected, "", true);
  const supplemental = groups.filter((group) => group.supplemental);
  expect(supplemental).toHaveLength(1);
  expect(supplemental[0]).toMatchObject({ total: 1, selected: 1, blocked: false });
  expect(groups.filter((group) => group.withoutResources).every((group) => group.blocked)).toBe(true);
  expect(grantActionGroups(choices, ["account.view"], "", true).at(-1)?.blocked).toBe(true);
  const all = groups[0].matching.map((choice) => choice.action);
  expect(all).toEqual(["page.view", "page.footer_comment.view", "blog.view"]);
  expect(selectMatchingActions([...selected, ...all], all, false)).toEqual(selected);
  for (const query of [permission.id, permission.label.toUpperCase()]) {
    expect(grantActionGroups(choices, selected, query).at(-1)?.matching.map((choice) => choice.action)).toEqual(selected);
  }
  const html = renderToStaticMarkup(createElement(GrantActionSelector, { available: choices, selected, disabled: false, onChange: () => undefined }));
  expect(html.match(/aria-label="Resolve mentions"/g)).toHaveLength(1);
  expect(html).toContain("Requires a matching read");
  expect(html).toContain(permission.description);
  expect(html.match(/>All<\/button>/g)).toHaveLength(2);
});

test("a separate permission grant retains resource scope and supported modes without acquiring a read", () => {
  const draft = policyGrantDraftForSubject(catalog, "user:alex");
  expect(draft.actions).toEqual([]);
  const grant = { ...draft, actions: selected, credentialMode: "service" };
  expect(isActionOnlyGrant(catalog.services[0], grant)).toBe(false);
  expect(grantIsReadOnly(grant, catalog)).toBe(true);
  expect(actionsPreview(grant, catalog).text).toBe(permission.label);
  expect(commonCredentialModes(catalog.services[0], [...selected, "blog.view"])).toEqual(["per_user"]);
  const resources = { resourceIds: ["engineering"], resourceGroupIds: [] };
  expect(policyGrantBody({ ...grant, resources }, catalog).body).toMatchObject({ actions: selected, credentialMode: "service", resources });
  expect(policyGrantBody({ ...grant, actions: ["page.mentions.view"] }, catalog).body).toBeNull();
});

test("an unavailable service keeps its permission removable without allowing new selections", () => {
  const available = policyChoices({ ...catalog.services[0], available: false, unavailableReason: "Service unavailable" });
  const input = (values: string[]) => renderToStaticMarkup(createElement(GrantActionSelector, {
    available, selected: values, disabled: false, onChange: () => undefined
  })).match(/<input[^>]*aria-label="Resolve mentions"[^>]*>/)?.[0];
  expect(input([])).toContain('disabled=""');
  expect(input(selected)).toContain('checked=""');
  expect(input(selected)).not.toContain('disabled=""');
});

test("a disabled legacy selection remains visible and removable as a write-capable unknown", () => {
  const stale = "page.mentions.view";
  const grant = { service, actions: [stale], status: "disabled", grantRef: "legacy", writable: true, subjects: ["user:alex"],
    executionContexts: ["internal"], credentialMode: "service", resources: { resourceIds: ["engineering"], resourceGroupIds: [] }, version: 1 };
  const draft = policyGrantDraft(catalog, "edit", grant);
  const html = renderToStaticMarkup(createElement(GrantActionSelector, { available: choices, selected: draft.actions, disabled: false, onChange: () => undefined }));
  const checkbox = html.match(/<input[^>]*aria-label="page\.mentions\.view"[^>]*>/)?.[0];
  expect(checkbox).toContain('checked=""');
  expect(checkbox).not.toContain('disabled=""');
  expect(html).toContain("Not in the current catalog");
  expect(grantIsReadOnly({ service, actions: [stale] }, catalog)).toBe(false);
  const actions = selectMatchingActions([...draft.actions, ...selected], [stale], false);
  expect(policyGrantBody({ ...draft, actions }, catalog).body).toMatchObject({ actions: selected, status: "disabled", expectedVersion: 1 });
});

test("restricted token prefills stay read-only and only carry explicitly selected permissions", () => {
  const options: AgentTokenOptions = {
    policyGeneration: 4, executionContexts: ["internal", "external"], resources: [], resourceGroups: [],
    mcp: null, agentTokenIssuancePolicy: { source: "user", contexts: [] },
    services: [{
      service, displayName: "Wiki", brokerHosts: [], executionContexts: ["internal", "external"],
      actions: [{ action: "page.view", readOnly: true, description: "Read", scope: "location", domain: "page",
        resourceTypes: ["confluence_space"], executionContexts: ["internal", "external"], requiredScopeTypes: ["page_location"], effectiveAccessByExecutionContext: {} }],
      supplementalPermissions: [{ ...permission, executionContexts: ["internal"] }]
    }]
  };
  const ttl = { defaultTtl: "1h", maxTtl: "1h", options: ["1h"] };
  const draft = createAgentTokenDraft(options, ttl, [service]);
  expect(draft.selectedActions).toEqual({ wiki: ["page.view"] });
  const actions = [...selected, "page.view"];
  const issued = buildAgentTokenIssuance({ ...draft, name: "docs", selectedActions: { wiki: actions } }, options, ttl);
  expect(issued).toMatchObject({ valid: true, body: { readOnly: true, serviceRestrictions: { wiki: { actions } } } });
  expect(tokenActionChoices(options, service, ["external"], [], true).map((choice) => choice.action)).toEqual(["page.view"]);
  expect(tokenActionChoices(options, service, ["external"], actions, true).at(-1)).toMatchObject({ action: permission.id, available: false, readOnly: true });
});

test("the effective view keeps each permission separate from primary access and distinguishes impossible and unknown coverage", () => {
  const entry = {
    service, action: "page.view", permission: permission.id, executionContext: "internal", credentialMode: "per_user", state: "at_invocation",
    domain: "page",
    coverage: { resourceTypes: ["confluence_space"], domain: "page", enforcement: "request", containmentVerification: "at_invocation", projectionStatus: "complete",
      boundaries: [{ included: [{ resourceType: "confluence_space", selector: { kind: "exact", value: "ENG" } }], excluded: [] }],
      clauses: [{ required: [0], excludedRequests: [], credentialMode: "per_user" }] }
  } satisfies SupplementalAccess;
  const supplementalPermissions: SupplementalAccess[] = [
    entry, { ...entry, action: "page.footer_comment.view" },
    { ...entry, domain: "blog", action: "blog.view", coverage: undefined },
    { ...entry, executionContext: "other", state: "not_usable", coverage: { ...entry.coverage, projectionStatus: "complete", boundaries: [], clauses: [] } },
    { ...entry, credentialMode: "service", state: "unknown", coverage: { ...entry.coverage, projectionStatus: "too_complex", reasonCode: "resource_access_too_complex" } }
  ];
  const rows = mergeSupplementalAccess(supplementalPermissions);
  expect(rows).toHaveLength(4);
  expect(rows[0].actions).toEqual(["page.view", "page.footer_comment.view"]);
  const html = renderToStaticMarkup(createElement(EffectiveAccessSummary, { result: { policyGeneration: 5, access: [], supplementalPermissions } }));
  for (const label of ["Verified at invocation", "Not usable with this read", "Unknown", "ENG", "internal · blog · per_user", "Supplemental permissions"]) expect(html).toContain(label);
  expect(html).not.toContain("Action grant");
});
