// Effective access: resource clauses as readable alternatives, and a preview
// that asks the broker what a grant or token boundary currently allows.
import { Fragment, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { brokerApi } from "../api";
import type { EffectiveAccessClause, EffectiveAccessScope, EffectiveAccessResult, GrantEffectiveAccessBody, ResourceType, SupplementalAccess, TokenEffectiveAccessBody } from "../types";
import { ACTION_GRANT_LABEL } from "../lib/helpers";
import { mergeEffectiveAccess, mergeSupplementalAccess } from "../lib/access";
import { ActionName } from "./action-name";
import { ServiceLabel } from "./service-label";
import { clauseLabel, coverageLabels } from "../lib/resource-labels";
import { useResourceTypes } from "../lib/resource-types";
import { portalQueryKeys } from "../lib/portal-queries";
import { useSession } from "../app/session";
import { Disclosure, EmptyState, ErrorState, Icon, SkeletonBlock } from "../workbench";

/** One clause: its inclusions minus exclusions, and whole-request conditions. */
export function AccessClause({ type, clause, alternative = false }: { type: ResourceType; clause: EffectiveAccessClause; alternative?: boolean }) {
  const types = useResourceTypes();
  return (
    <li>
      <span>
        {alternative ? "Or: " : ""}
        {clauseLabel(types, type, clause)}
      </span>
      {clause.excludedRequests?.map((boundary, index) => (
        <div className="pt-clause-note" key={index}>
          Does not apply when every requested resource is within: {clauseLabel(types, type, boundary)}.
        </div>
      ))}
    </li>
  );
}

/** Every alternative clause an action allows (or "Action grant" for actions without resources). */
export function AccessClauses({ type, clauses }: { type: ResourceType | null; clauses: EffectiveAccessClause[] }) {
  if (type === null) return <span>{ACTION_GRANT_LABEL}</span>;
  return (
    <>
      {clauses.length > 1 ? <div className="pt-clause-note">For actions on specific resources, all targets must fit one alternative. Collection results can match any alternative.</div> : null}
      <ul className="pt-clauses">
        {clauses.map((clause, index) => (
          <AccessClause type={type} clause={clause} alternative={index > 0} key={index} />
        ))}
      </ul>
    </>
  );
}

/** Location expressions retain each conjunction, local exclusion and precedence condition. */
export function AccessCoverage({ coverage }: { coverage: EffectiveAccessScope }) {
  const types = useResourceTypes();
  if (coverage.scope === "unscoped") return <span>{ACTION_GRANT_LABEL}</span>;
  if (coverage.scope === "resource") {
    if (coverage.projectionStatus === "too_complex") return <p className="pt-prose">Access coverage too complex to display. Existing selections still apply; current policy is checked at invocation.</p>;
    return <AccessClauses type={coverage.resourceType} clauses={coverage.clauses} />;
  }
  if (coverage.projectionStatus === "complete" && coverage.clauses.length === 0) return <span>No access currently</span>;
  const rootVisibilityWarning = coverage.requiresRuntimeRootVisibility
    ? <p className="pt-clause-note">Moves require runtime visibility of relevant excluded roots. This offline preview does not check whether those roots are current or readable. A stale, absent or unreadable root can block moves throughout the site. A root may be unreadable because the selected user legitimately lacks access. An administrator can inspect protected diagnostics and deliberately adjust visibility or policy when appropriate.</p>
    : null;
  if (coverage.projectionStatus === "too_complex") return <div className="flex flex-col gap-2"><p className="pt-prose">Coverage preview unavailable. Existing selections still apply; current policy is checked at invocation.</p>{rootVisibilityWarning}</div>;
  return <div className="flex flex-col gap-2">
    <p className="pt-clause-note">{coverage.enforcement === "results"
      ? "Search combines grants in precedence order. It stops before the first band containing a different credential mode. The token limits the combined scope."
      : "One grant must cover the whole operation. Subject rank and priority choose the winner; a narrower location does not take precedence. Current location is checked at invocation."}</p>
    <ul className="pt-clauses">{coverageLabels(types, coverage).map((label, index) => <li key={index}>{label}</li>)}</ul>
    {coverage.domain === "page_destination" ? <p className="pt-clause-note">Creating a child requires space or subtree coverage. An exact parent does not grant child creation.</p> : null}
    {coverage.domain === "page_move" ? <p className="pt-clause-note">A move must cover the entire current and proposed subtree, destination and anchor. Unreadable or hidden excluded roots can prevent the move.</p> : null}
    {rootVisibilityWarning}
  </div>;
}

/** Action names that wrap between names (and after dots within a long one). */
function ActionList({ actions }: { actions: string[] }) {
  return (
    <ul className="pt-action-names">
      {actions.map((action) => (
        <li key={action}>
          <ActionName action={action} />
        </li>
      ))}
    </ul>
  );
}

/** Rows naming more actions than this start collapsed to their count. */
const LISTED_ACTIONS = 6;

const permissionStates = {
  at_invocation: "Verified at invocation",
  not_usable: "Not usable with this read",
  unknown: "Unknown"
};

/** Retain empty and unknown proofs separately, outside executable action counts. */
export function SupplementalCoverage({ items }: { items: SupplementalAccess[] }) {
  const types = useResourceTypes();
  return (
    <div className="flex flex-col gap-2">
      {mergeSupplementalAccess(items).map((row) => (
        <div key={JSON.stringify([row.service, row.permission, row.actions, row.executionContext, row.credentialMode])}>
          <span className="wb-mono">{row.service} · {row.permission}</span> · {permissionStates[row.state]}
          <div className="pt-clause-note">{row.executionContext} · {row.domain} · {row.credentialMode}</div>
          <ActionList actions={row.actions} />
          {row.state === "at_invocation" && row.coverage ? (
            <ul className="pt-clauses">
              {coverageLabels(types, { scope: "location", ...row.coverage }).map((label, index) => <li key={index}>{label}</li>)}
            </ul>
          ) : null}
        </div>
      ))}
    </div>
  );
}

/**
 * What a grant or token allows now, as a compact table: one row per set of
 * actions and contexts with identical resources (see `mergeEffectiveAccess`),
 * grouped by service when there are several. `serviceNames` maps service IDs
 * to display names. `grantedActions` maps a service to the actions granted on
 * it (the grant's, or the principal's from the token options): a row covering
 * exactly those reads "All N granted actions", a disclosure that lists them;
 * other rows with many actions collapse to their count the same way.
 */
export function EffectiveAccessSummary({
  result,
  serviceNames,
  grantedActions,
  constituent = false
}: {
  result: EffectiveAccessResult;
  serviceNames?: ReadonlyMap<string, string> | undefined;
  grantedActions?: ReadonlyMap<string, readonly string[]> | undefined;
  constituent?: boolean;
}) {
  const rows = mergeEffectiveAccess(result.access);
  const everyGrantedAction = (service: string, actions: string[]) => {
    const all = new Set(grantedActions?.get(service) ?? []);
    return all.size > 1 && actions.length === all.size && actions.every((action) => all.has(action));
  };
  const services = [...new Set(rows.map((row) => row.service))];
  return (
    <div className="flex flex-col gap-3">
      <p className="pt-prose">Current access at policy generation {result.policyGeneration}. Later policy changes apply to subsequent requests.</p>
      {constituent && result.access.some((entry) => entry.scope === "resource" && entry.supplementalTo) ? <p className="pt-prose">This preview shows this grant’s permissions. Supplemental actions also need their primary permission on the same resource, with the same winning credential mode.</p> : null}
      {rows.length === 0 ? (
        <EmptyState compact icon="ban" title="No access currently" />
      ) : (
        <table className="pt-access-table">
          <thead>
            <tr>
              <th scope="col">Actions</th>
              <th scope="col">Contexts</th>
              <th scope="col">Resources</th>
            </tr>
          </thead>
          {services.map((service) => (
            <tbody key={service}>
              {services.length > 1 ? (
                <tr className="pt-access-group">
                  <th scope="rowgroup" colSpan={3}>
                    <ServiceLabel service={service} name={serviceNames?.get(service)} />
                  </th>
                </tr>
              ) : null}
              {rows
                .filter((row) => row.service === service)
                .map((row) => (
                  <tr key={`${row.actions.join(",")}|${row.contexts.join(",")}`}>
                    <th scope="row" className="pt-access-actions">
                      {everyGrantedAction(row.service, row.actions) || row.actions.length > LISTED_ACTIONS ? (
                        // Collapsed, but one keyboard-operable click away.
                        <Disclosure className="pt-access-all" summary={everyGrantedAction(row.service, row.actions) ? `All ${row.actions.length} granted actions` : `${row.actions.length} actions`}>
                          <ActionList actions={row.actions} />
                        </Disclosure>
                      ) : (
                        <ActionList actions={row.actions} />
                      )}
                    </th>
                    <td className="pt-access-contexts">
                      {row.contexts.map((context, index) => (
                        <Fragment key={context}>
                          {index > 0 ? ", " : null}
                          <span>{context}</span>
                        </Fragment>
                      ))}
                    </td>
                    <td>
                      <AccessCoverage coverage={row.coverage} />
                    </td>
                  </tr>
                ))}
            </tbody>
          ))}
        </table>
      )}
      {result.supplementalPermissions?.length ? (
        <section>
          <h4 className="wb-label-caps">Supplemental permissions</h4>
          <SupplementalCoverage items={result.supplementalPermissions} />
        </section>
      ) : null}
    </div>
  );
}

type PreviewInput = { grant: GrantEffectiveAccessBody; token?: undefined; principalId?: undefined } | { token: TokenEffectiveAccessBody; grant?: undefined; principalId?: string };

function useEffectiveAccess(input: PreviewInput, enabled: boolean) {
  const { session, runQuery } = useSession();
  return useQuery({
    queryKey: [...portalQueryKeys.effectiveAccessRoot, session.principal, input.principalId, input.grant ?? input.token],
    enabled,
    queryFn: () =>
      runQuery((current) =>
        input.grant ? brokerApi.grantEffectiveAccess(current, input.grant) : brokerApi.tokenEffectiveAccess(current, input.token, input.principalId)
      )
  });
}

type PreviewNames = {
  serviceNames?: ReadonlyMap<string, string> | undefined;
  grantedActions?: ReadonlyMap<string, readonly string[]> | undefined;
};

function PreviewBody({ input, enabled, serviceNames, grantedActions }: { input: PreviewInput; enabled: boolean } & PreviewNames) {
  const query = useEffectiveAccess(input, enabled);
  if (query.isPending) return <SkeletonBlock lines={3} label="Loading current access" />;
  if (query.isError) return <ErrorState compact error={query.error} title="Couldn’t load current access" onRetry={() => void query.refetch()} retrying={query.isFetching} />;
  return (
    <EffectiveAccessSummary
      result={query.data}
      serviceNames={serviceNames}
      grantedActions={input.grant ? new Map([[input.grant.service, input.grant.actions]]) : grantedActions}
      constituent={Boolean(input.grant)}
    />
  );
}

/** Collapsed "Effective access" disclosure that loads when opened. */
export function EffectiveAccessDisclosure({
  summary = "Effective access",
  serviceNames,
  grantedActions,
  ...input
}: PreviewInput & { summary?: ReactNode } & PreviewNames) {
  const [open, setOpen] = useState(false);
  return (
    <details className="wb-disclosure" open={open} onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <Icon name="chevron-right" />
        {summary}
      </summary>
      {open ? <PreviewBody input={input} enabled={open} serviceNames={serviceNames} grantedActions={grantedActions} /> : null}
    </details>
  );
}

/** Always-on preview (drawers, the grant editor). */
export function EffectiveAccessPanel({ serviceNames, grantedActions, ...input }: PreviewInput & PreviewNames) {
  return <PreviewBody input={input} enabled serviceNames={serviceNames} grantedActions={grantedActions} />;
}
