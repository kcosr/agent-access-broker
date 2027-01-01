import { useId } from "react";
import { UNLISTED_CLIENT_ID_LABEL, applicationAccessName, isUnlistedApplication, liveTokenSummary } from "../../lib/applications";
import type { ApplicationAccess, ApplicationGrant } from "../../types";
import { Badge, Button, Time } from "../../workbench";
import { localDeadline } from "../../lib/expiration";

export function GrantRenewal({ grant }: { grant: ApplicationGrant }) {
  const deadline = grant.refreshIdleDeadline;
  if (!deadline && !grant.lapsed) return null;
  return (
    <span className="block wb-small wb-fg-2">
      {grant.lapsed ? <Badge tone="warning" title="This sign-in can no longer renew">Lapsed</Badge> : "Renewal deadline"}
      {deadline ? <> · <time dateTime={deadline}>{localDeadline(deadline)}</time></> : null}
    </span>
  );
}

type SignInActions = {
  busy: boolean;
  onRemove?: (grant: ApplicationGrant) => void;
};

export function ApplicationSignInRow({ access, columnCount, busy, onRemove }: SignInActions & { access: ApplicationAccess; columnCount: number }) {
  if (access.clientType !== "public" || !access.grants.length) return null;
  const unlisted = isUnlistedApplication(access.applicationId);
  return (
    <tr>
      <td colSpan={columnCount} className="pt-application-sign-ins-cell">
        <ul className="pt-application-sign-ins" role="list" aria-label={`Sign-ins for ${applicationAccessName(access)}`}>
          {access.grants.map((grant) => <ApplicationSignIn key={grant.grantId} grant={grant} unlisted={unlisted} busy={busy} onRemove={onRemove} />)}
        </ul>
      </td>
    </tr>
  );
}

function ApplicationSignIn({ grant, unlisted, busy, onRemove }: SignInActions & { grant: ApplicationGrant; unlisted: boolean }) {
  const dates = useId();
  const signInLabel = (unlisted ? grant.clientId : undefined) ?? grant.resource;
  return (
    <li className="pt-application-sign-in">
      <div className="pt-application-sign-in-details wb-small wb-muted">
        {grant.resource ? <div>MCP address <span className="wb-num inline-block max-w-full">{grant.resource}</span></div> : null}
        {grant.clientId ? <div>{unlisted ? UNLISTED_CLIENT_ID_LABEL : "Client address"} <span className="wb-num inline-block max-w-full">{grant.clientId}</span></div> : null}
        <div id={dates} className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
          <span>Created <Time value={grant.createdAt} format="datetime" /></span>
          <span>Last used <Time value={grant.lastUsedAt} format="datetime" /></span>
          <span>{liveTokenSummary(grant.liveTokenCount)}</span>
          <GrantRenewal grant={grant} />
        </div>
      </div>
      {onRemove ? (
        <Button
          size="sm"
          variant="danger-ghost"
          disabled={busy}
          aria-label={signInLabel ? `Remove sign-in for ${signInLabel}` : "Remove sign-in"}
          aria-describedby={dates}
          onClick={() => onRemove(grant)}
        >
          Remove
        </Button>
      ) : null}
    </li>
  );
}
