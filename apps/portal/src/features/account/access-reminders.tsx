import { useEffect } from "react";
import { useLocation } from "react-router";
import { ROUTE } from "../../app/paths";
import { useOwnerAccess } from "../../app/owner-access";
import { useSession } from "../../app/session";
import { reminderAction } from "../../lib/access-reminders";
import { canUseSelfService } from "../../lib/capabilities";
import { localDeadline } from "../../lib/expiration";
import { Badge, Banner, Button, SettingsSection, useAppShell } from "../../workbench";

function Incomplete() {
  const owner = useOwnerAccess();
  if (!owner?.incomplete) return null;
  const { query } = owner.account;
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span>Some access information is unavailable.</span>
      <Button size="sm" pending={query.isFetching} onClick={() => void query.refetch()}>Retry</Button>
    </div>
  );
}

export function AccessBanner() {
  const owner = useOwnerAccess();
  const narrow = useAppShell()?.narrow;
  const first = owner?.access?.notifications[0];
  if (!owner || (!first && !owner.incomplete)) return null;
  const count = owner.access?.notificationCount ?? 0;
  const action = count === 1 && first && !narrow && !owner.collapsed ? reminderAction(first.action) : null;
  const label = `${count} access ${count === 1 ? "reminder" : "reminders"}`;
  if (owner.collapsed) {
    return (
      <div className="pt-reminder-compact">
        <Button size="sm" icon="alert" href={ROUTE.account}>Review {label}</Button>
      </div>
    );
  }
  return (
    <Banner
      slim
      className="pt-reminder-banner"
      tone={first?.severity === "error" ? "danger" : first ? "warning" : "neutral"}
      actions={first ? (
        <>
          <Button size="sm" href={action?.href ?? ROUTE.account}>{action?.label ?? "Review"}</Button>
          {owner.collapse ? <Button size="sm" variant="ghost" onClick={owner.collapse}>Collapse</Button> : null}
        </>
      ) : null}
    >
      {first ? (
        <div className="pt-reminder-summary">
          {count > 1 ? <strong>{label} · </strong> : null}
          {first.message}
        </div>
      ) : null}
      <Incomplete />
    </Banner>
  );
}

export function AccessReminders({ keys }: { keys: boolean }) {
  const owner = useOwnerAccess();
  const { session } = useSession();
  const access = owner?.access;
  if (!owner?.incomplete && !access?.notificationCount) return null;
  const count = access?.notificationCount ?? 0;
  const reminders = access?.notifications ?? [];
  return (
    <SettingsSection id="access-reminders" title="Access reminders" actions={count ? <Badge>{count}</Badge> : undefined}>
      <Incomplete />
      {count > reminders.length ? (
        <div className="flex flex-wrap items-center gap-2">
          <span>Showing the {reminders.length} most urgent of {count} reminders.</span>
          {canUseSelfService(session) ? (
            <>
              <Button size="sm" href={ROUTE.credentials}>Credentials</Button>
              <Button size="sm" href={ROUTE.tokens}>Tokens</Button>
            </>
          ) : null}
          {keys ? <Button size="sm" href={ROUTE.keys}>Keys</Button> : null}
        </div>
      ) : null}
      {reminders.length ? (
        <ul className="pt-reminders" role="list" aria-label="Access reminders">
          {reminders.map(item => {
            const action = reminderAction(item.action);
            return (
              <li key={item.id}>
                <div className="flex-1 min-w-0">
                  <Badge tone={item.severity === "error" ? "danger" : "warning"}>{item.severity === "error" ? "Action needed" : "Upcoming"}</Badge>
                  <p>{item.message}</p>
                  {item.deadline ? <time className="wb-small wb-fg-2" dateTime={item.deadline}>{localDeadline(item.deadline)}</time> : null}
                  {item.services.length ? (
                    <p className="wb-small wb-muted">Services · {item.services.join(", ")}{item.servicesTruncated ? " and more" : null}</p>
                  ) : null}
                </div>
                {action ? <Button size="sm" href={action.href}>{action.label}</Button> : null}
              </li>
            );
          })}
        </ul>
      ) : null}
    </SettingsSection>
  );
}

/** Follow an explicit reminder link once when its account section is available. */
export function useAccountAnchor(id: "profile" | "applications", available: boolean) {
  const { hash, key } = useLocation();
  useEffect(() => {
    if (!available || hash !== `#${id}`) return;
    const target = document.getElementById(id);
    if (target) {
      target.tabIndex = -1;
      target.focus({ preventScroll: true });
      target.scrollIntoView({ block: "start" });
    }
  }, [id, available, hash, key]);
}
