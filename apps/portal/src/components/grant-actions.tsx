// Grant action selection in read-only and write-capable columns, and the
// write-capability badge shown for a selection. A command import's actions
// also say whether the Broker or the command checks their resources.
import { useId, useState } from "react";
import { actionSelectionCounts, choiceDescription, choiceLabel, grantActionGroups, missingRead, selectMatchingActions, splitSelection, type ClassifiedAction } from "../lib/grant-actions";
import { Badge, Button, Checkbox, FilterInput } from "../workbench";
import { ActionName } from "./action-name";

export const ACTION_COLUMNS_HINT = "All / None apply to the matching actions in that column. Actions without reviewed read-only metadata are write-capable.";

const CHECKED_BY: Record<NonNullable<ClassifiedAction["resourcesCheckedBy"]>, string> = { broker: "Broker", command: "Command" };

export function GrantActionSelector({
  available,
  selected,
  disabled,
  filterLabel = "Filter actions",
  separateUnscoped = false,
  hint = true,
  commandCaveatId,
  onChange
}: {
  available: readonly ClassifiedAction[];
  selected: string[];
  disabled: boolean;
  filterLabel?: string;
  separateUnscoped?: boolean;
  /** False when the page explains All / None once for several selectors. */
  hint?: boolean;
  /** The element explaining what a command must enforce, which command-checked actions point to. */
  commandCaveatId?: string | undefined;
  onChange: (selected: string[]) => void;
}) {
  const id = useId();
  const [search, setSearch] = useState("");
  const groups = grantActionGroups(available, selected, search, separateUnscoped);
  return (
    <div className="pt-action-selector">
      <FilterInput value={search} onChange={setSearch} placeholder="Filter actions…" label={filterLabel} hotkey={null} />
      {hint ? <p className="pt-prose">{ACTION_COLUMNS_HINT}</p> : null}
      {groups.some((group) => group.withoutResources) ? <p className="pt-prose">Use separate grants for actions with and without resources. Clear your selected actions to switch between them.</p> : null}
      <div className="pt-action-columns">
        {groups.map((group) => {
          const matching = group.matching.map((action) => action.action);
          const selectable = group.matching.filter((action) => action.available !== false).map((action) => action.action);
          const category = group.label.toLowerCase();
          const suffix = group.withoutResources ? " without resources" : "";
          const groupId = `${id}-${group.supplemental ? "supplemental" : category}${group.withoutResources ? "-without-resources" : ""}`;
          return (
            <div className={group.supplemental ? "pt-action-column pt-action-supplemental" : group.withoutResources ? "pt-action-column pt-action-unscoped" : "pt-action-column"} role="group" aria-labelledby={groupId} key={groupId}>
              <div className="pt-action-column-head">
                <span className="wb-label-caps" id={groupId}>
                  {group.label}{suffix}
                </span>
                <span className="pt-action-column-count wb-small wb-muted mr-auto">
                  {group.selected} of {group.total}
                </span>
                {!disabled && !group.supplemental ? (
                  <span className="pt-action-column-buttons">
                    <Button
                      size="sm"
                      aria-label={`Select all matching ${category} actions${suffix}`}
                      disabled={group.blocked || selectable.every((action) => selected.includes(action))}
                      onClick={() => onChange(selectMatchingActions(selected, selectable, true))}
                    >
                      All
                    </Button>
                    <Button
                      size="sm"
                      aria-label={`Select none of the matching ${category} actions${suffix}`}
                      disabled={!matching.some((action) => selected.includes(action))}
                      onClick={() => onChange(selectMatchingActions(selected, matching, false))}
                    >
                      None
                    </Button>
                  </span>
                ) : null}
              </div>
              <div className="pt-action-list">
                {group.matching.length === 0 ? <span className="wb-small wb-muted">{group.supplemental ? "No matching permissions." : "No matching actions."}</span> : null}
                {group.matching.map((action) => (
                  <Checkbox
                    key={action.action}
                    aria-label={choiceLabel(action)}
                    aria-describedby={action.resourcesCheckedBy === "command" ? commandCaveatId : undefined}
                    label={
                      <span className="wb-mono">
                        <ActionName action={choiceLabel(action)} />
                      </span>
                    }
                    // Ordinary action descriptions are clamped. The title shows the full text.
                    description={
                      <span title={choiceDescription(action)}>
                        {action.resourcesCheckedBy ? <b>Resources checked by: {CHECKED_BY[action.resourcesCheckedBy]}. </b> : null}
                        {choiceDescription(action)}
                      </span>
                    }
                    checked={selected.includes(action.action)}
                    disabled={disabled || ((group.blocked || action.available === false) && !selected.includes(action.action))}
                    onChange={(event) => onChange(selectMatchingActions(selected, [action.action], event.target.checked))}
                  />
                ))}
              </div>
            </div>
          );
        })}
      </div>
      {missingRead(available, selected) ? <p className="wb-field-hint" role="status">Requires a matching read. {separateUnscoped ? "It can be in a separate grant." : "Include a matching read in this restriction."}</p> : null}
    </div>
  );
}

/** "Write-capable" badge when any selected action is write-capable; missing metadata never claims read-only. */
export function WriteCapability({ available, selected }: { available: readonly ClassifiedAction[]; selected: readonly string[] }) {
  if (!selected.length) return null;
  const parts = splitSelection(available, selected);
  const actions = actionSelectionCounts(available, parts.actions);
  const label = [
    `${actions.readOnly} read-only ${actions.readOnly === 1 ? "action" : "actions"}`,
    `${actions.writeCapable} write-capable ${actions.writeCapable === 1 ? "action" : "actions"}`,
    ...(parts.permissions.length ? [`${parts.permissions.length} supplemental ${parts.permissions.length === 1 ? "permission" : "permissions"}`] : [])
  ].join(", ");
  if (!actions.writeCapable && !parts.permissions.some((choice) => choice.readOnly !== true)) {
    return (
      <Badge variant="outline" title={label}>
        Read-only
      </Badge>
    );
  }
  return (
    <Badge tone="warning" icon="pencil" title={label}>
      Write-capable<span className="wb-sr-only">: {label}</span>
    </Badge>
  );
}
