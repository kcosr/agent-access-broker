import { TokenEffect } from "./token-effect";
// A token's immutable boundary: services, contexts, and per-service restrictions.
import type { AgentTokenOptions, BrokerTokenRecord, ResourceCatalog } from "../../types";
import { tokenAllowedServiceItems, tokenAllowedServicesSummary, tokenExecutionContextsSummary, tokenStatus } from "../../lib/helpers";
import { choiceLabel, splitSelection } from "../../lib/grant-actions";
import { tokenServiceChoices } from "../../lib/token-draft";
import { serviceDisplayNames } from "../../lib/access";
import { ServiceLabel } from "../../components/service-label";
import { resourceSelectionLabels } from "../../lib/resource-labels";
import { useResourceTypes } from "../../lib/resource-types";
import { KeyValue } from "../../workbench";

/** `contexts={false}` when the surrounding view already shows the token's contexts. */
export function TokenBoundary({ record, options, contexts = true }: { record: BrokerTokenRecord; options?: AgentTokenOptions | ResourceCatalog | null; contexts?: boolean }) {
  const types = useResourceTypes();
  const restrictions = record.scopes.serviceRestrictions;
  // Display names from the token options (an admin's resource catalog has none: IDs stay).
  const catalog = options && "services" in options ? options : null;
  const names = serviceDisplayNames(catalog);
  const name = (service: string) => names.get(service) ?? service;
  const allowed = tokenAllowedServiceItems(record);
  const summary = tokenAllowedServicesSummary(record);
  return (
    <div className="flex flex-col gap-3">
      <KeyValue
        items={[
          record.tokenClass === "agent_invoke" ? { label: "Restriction", value: <TokenEffect readOnly={record.scopes.readOnly} quiet /> } : null,
          { label: "Services", value: allowed ? allowed.map(name).join(", ") : summary === "All configured" ? "All services its grants allow" : summary },
          contexts
            ? {
                label: "Contexts",
                value: <span className="wb-mono">{tokenExecutionContextsSummary(record, options && "executionContexts" in options ? options.executionContexts : undefined)}</span>
              }
            : null
        ]}
      />
      {!restrictions ? (
        <p className="pt-prose">{record.scopes.readOnly === true ? "Read actions and resources allowed by current grants." : "Actions and resources allowed by current grants, within this token’s restrictions."}</p>
      ) : (
        Object.entries(restrictions).map(([service, restriction]) => {
          const choices = tokenServiceChoices(catalog?.services.find((item) => item.service === service));
          const { actions, permissions } = splitSelection(choices, restriction.actions);
          return (
            <fieldset className="pt-fieldset" key={service}>
              <legend>
                <ServiceLabel service={service} name={names.get(service)} />
              </legend>
              <KeyValue
                items={[
                  actions.length ? { label: "Actions", value: <span className="wb-mono">{actions.join(", ")}</span> } : null,
                  permissions.length ? { label: "Supplemental permissions", value: permissions.map((choice) => `${choiceLabel(choice)} (${choice.action})`).join(", ") } : null,
                  {
                    label: "Resources",
                    value:
                      restriction.resources === undefined
                        ? "Follow available grants"
                        : resourceSelectionLabels(types, restriction.resources, options).join(", ") || "No access currently"
                  }
                ]}
              />
              {choices.some((choice) => choice.permission && !restriction.actions.includes(choice.action)) ? (
                <p className="wb-field-hint">Issue a new token to include additional supplemental permissions.</p>
              ) : null}
            </fieldset>
          );
        })
      )}
      <p className="pt-prose">
        {tokenStatus(record) === "Active"
          ? "The boundary cannot be edited. Current grants and resource-group membership are evaluated on every request."
          : `No access currently: this token is ${tokenStatus(record).toLowerCase()}.`}
      </p>
    </div>
  );
}
