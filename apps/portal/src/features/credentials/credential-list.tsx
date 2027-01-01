// Credential connections of the signed-in user (My access › Credentials) or an
// administered principal (the user page's Credentials tab): one row per
// connection with a stored token form, one per OAuth registration, and one per
// retained stored credential the configuration no longer selects. A drawer
// stores, replaces, verifies, deletes, connects or disconnects; an
// administrator can also disconnect a principal's OAuth account.
import { canWriteSubject } from "../../lib/capabilities";
import { useSession } from "../../app/session";
import { useOwnerAccess } from "../../app/owner-access";
import { useEffect, useMemo, useState } from "react";
import type { ConnectionCredential, CredentialConnection, CredentialList, CredentialMetadata, CredentialTarget, CredentialTokenProfile, CredentialVerificationInput, AdminOAuthConnectionTarget, OAuthConnectionTarget, RetainedCredential } from "../../types";
import { credentialStatus, errorMessage } from "../../lib/helpers";
import type { CredentialExpiration } from "../../types";
import { expirationEntry, UNKNOWN_EXPIRATION } from "../../lib/expiration";
import { ExpirationFields, SavedExpiration } from "./expiration";
import {
  chosenTokenType,
  connectionTokenType,
  consumerSummary,
  credentialNeedsAttention,
  credentialTone,
  initialTokenType,
  jobVerificationConsumer,
  oauthRowKey,
  projectKeyConsumers,
  repositoryConsumers,
  directVerificationConsumers,
  retainedRowKey,
  tokenFormReady,
  tokenTypeName,
  tokenTypeValues
} from "../../lib/credentials";
import { urlParam } from "../../lib/url-state";
import {
  Badge,
  Button,
  type DataColumn,
  DataTable,
  Drawer,
  DrawerSection,
  EmptyState,
  ErrorState,
  Field,
  FilterInput,
  Icon,
  Input,
  KeyValue,
  ListFooter,
  Seg,
  Select,
  StateCell,
  StatePill,
  Time,
  type Tone,
  Toolbar,
  ToolbarRow,
  ToolbarSummary
} from "../../workbench";
import { sortRows } from "../../lib/table-sort";
import type { AccountSubject } from "../../app/active-route";
import { useActionRunner } from "../../app/actions";
import { useTableUrlState } from "../../app/list-state";
import { useModal } from "../../app/modal";
import { useConsoleData, useOAuthConnections, useAdminOAuthConnections } from "../../data/queries";
import { useCredentialActions } from "../../mutations/credentials";
import { CredentialFields } from "../../components/credential-fields";
import { FormError } from "../../components/form";
import {
  AUTHORIZATION_TAB_NOTICE,
  OAuthConnectionButtons,
  OAuthConnectionDetails,
  oauthAccountLabel,
  oauthConnected,
  oauthConnectionStatus,
  oauthRemoteRevocation,
  oauthRevocationNeedsAttention,
  useOAuthConnectionActions
} from "../../components/oauth-connections";

const FILTERS = ["all", "attention", "missing", "unused"] as const;

export const CREDENTIAL_STATE = {
  status: urlParam.oneOf(FILTERS, "all"),
  sort: urlParam.sort(["service", "verified"]),
  q: urlParam.text(),
  credential: urlParam.text()
};

/**
 * One list row: a connection storing a token (`key` is the connection ID), a
 * connection offering this principal no method, an OAuth registration
 * (`oauth:<registration>`: the signed-in user's own, or an administered
 * principal's), or a retained stored row (`retained:<credentialId>`).
 */
export type CredentialRow =
  | { kind: "token"; key: string; connection: CredentialConnection; target: CredentialTarget | undefined }
  | { kind: "unavailable"; key: string; connection: CredentialConnection }
  | { kind: "oauth"; key: string; oauth: OAuthConnectionTarget | AdminOAuthConnectionTarget }
  | { kind: "retained"; key: string; credential: RetainedCredential };

function RowExpiration({ row }: { row: CredentialRow }) {
  if (row.kind === "oauth" && row.oauth.connection?.connectionId) return <span className="wb-muted">Automatic</span>;
  const credential = row.kind === "token" ? row.connection.credential : row.kind === "retained" ? row.credential : undefined;
  return credential ? <SavedExpiration credential={credential} /> : null;
}

function rowName(row: CredentialRow) {
  switch (row.kind) {
    case "token":
    case "unavailable":
      return row.connection.displayName;
    case "oauth":
      return row.oauth.displayName;
    case "retained":
      return `${row.credential.service}/${row.credential.name}`;
  }
}

function rowConsumers(row: CredentialRow) {
  switch (row.kind) {
    case "token":
    case "unavailable":
      return consumerSummary(row.connection.consumers, row.connection.otherConsumers);
    case "oauth":
      return consumerSummary(row.oauth.consumers, row.oauth.otherConsumers);
    case "retained":
      return "";
  }
}

/**
 * The row's status; OAuth always spells out the connection state.
 */
function rowState(row: CredentialRow): { label: string; tone: Tone; quiet: boolean } {
  switch (row.kind) {
    case "token": {
      const label = credentialStatus(row.connection.credential);
      return { label, tone: credentialTone(row.connection), quiet: label === "Upstream verified" || label === "Local verified" };
    }
    case "unavailable":
      return { label: "Unavailable", tone: "neutral", quiet: false };
    case "oauth": {
      const status = oauthConnectionStatus(row.oauth);
      return { label: status.label, tone: status.tone, quiet: false };
    }
    case "retained":
      return { label: "Not used", tone: "neutral", quiet: false };
  }
}

/**
 * A failed or unconfirmed remote revocation of the ended connections of an
 * OAuth row, which the row's status shows beside the connection status, with
 * its explanation as the tooltip. Pending and successful revocations show
 * only in the drawer.
 */
function rowRevocationProblem(row: CredentialRow, principal?: string) {
  if (row.kind === "oauth") return oauthRevocationNeedsAttention(row.oauth.remoteRevocation) ? oauthRemoteRevocation(row.oauth, principal) : null;
  return null;
}

export function needsAttention(row: CredentialRow) {
  if (row.kind === "token") return credentialNeedsAttention(row.connection);
  if (row.kind === "oauth") {
    // An ended connection whose upstream revocation failed or is unconfirmed
    // needs provider-side cleanup, whatever the current connection's status.
    if (oauthRevocationNeedsAttention(row.oauth.remoteRevocation)) return true;
    return row.oauth.connection?.status === "reconnect_required" || row.oauth.connection?.status === "operator_action_required";
  }
  return false;
}

/** Whether the row counts toward "set up". */
function isSettable(row: CredentialRow) {
  return row.kind === "token" || row.kind === "oauth";
}

function isMissing(row: CredentialRow) {
  if (row.kind === "token") return !row.connection.credential;
  if (row.kind === "oauth") return !oauthConnected(row.oauth);
  return false;
}

/** A token type's profile ID and label, as the filter matches them. */
function tokenTypeSearchText(entry: { profile: string; label: string | null }) {
  return `${entry.profile} ${entry.label ?? ""}`;
}

/**
 * The text the filter matches: the row key, name, consumers, and its token
 * types (stored and accepted, by profile and label) or OAuth registration and
 * connections.
 */
function rowSearchText(row: CredentialRow) {
  let detail = "";
  if (row.kind === "token") {
    const { credential, tokenProfiles } = row.connection;
    detail = [...(credential ? [credential] : []), ...tokenProfiles].map(tokenTypeSearchText).join(" ");
  } else if (row.kind === "retained") detail = tokenTypeSearchText(row.credential);
  return `${row.key} ${rowName(row)} ${rowConsumers(row)} ${detail}`.toLowerCase();
}

/**
 * The list rows: token and unavailable connections, OAuth registrations (the
 * signed-in user's or the administered principal's dedicated OAuth list),
 * then retained stored rows.
 */
export function credentialRows(targets: CredentialTarget[], credentials: CredentialList, oauth: Array<OAuthConnectionTarget | AdminOAuthConnectionTarget> | undefined): CredentialRow[] {
  const byConnection = new Map(targets.map((target) => [target.connection, target]));
  return [
    ...credentials.connections.flatMap<CredentialRow>((connection) => {
      if (connection.method === "token") return [{ kind: "token", key: connection.connection, connection, target: byConnection.get(connection.connection) }];
      if (connection.method === "unavailable") return [{ kind: "unavailable", key: connection.connection, connection }];
      // OAuth connections appear once per registration, from the OAuth rows.
      return [];
    }),
    ...(oauth ?? []).map<CredentialRow>((target) => ({ kind: "oauth", key: oauthRowKey(target.registration), oauth: target })),
    ...credentials.retained.map<CredentialRow>((credential) => ({ kind: "retained", key: retainedRowKey(credential.credentialId), credential }))
  ];
}

/** The toolbar's counts. */
export function credentialCounts(rows: CredentialRow[]) {
  return {
    all: rows.length,
    settable: rows.filter(isSettable).length,
    attention: rows.filter(needsAttention).length,
    missing: rows.filter(isMissing).length,
    unused: rows.filter((row) => row.kind === "retained").length
  };
}

export function useCredentialList(subject: AccountSubject) {
  const data = useConsoleData(subject);
  const ownOAuth = useOAuthConnections(!subject.administered);
  const adminOAuth = useAdminOAuthConnections(subject.principalId, subject.administered);
  const oauth = subject.administered ? adminOAuth : ownOAuth;
  const connections = useOAuthConnectionActions("/ui/credentials", undefined, subject);
  const rows = useMemo(
    () => credentialRows(data.targets, data.credentials, oauth.isError ? undefined : oauth.data),
    [data.targets, data.credentials, oauth.data, oauth.isError]
  );
  const filter = (state: { status: (typeof FILTERS)[number]; q: string }) => {
    const query = state.q.trim().toLowerCase();
    return rows.filter((row) => {
      if (state.status === "attention" && !needsAttention(row)) return false;
      if (state.status === "missing" && !isMissing(row)) return false;
      if (state.status === "unused" && row.kind !== "retained") return false;
      return !query || rowSearchText(row).includes(query);
    });
  };
  const list = useTableUrlState(CREDENTIAL_STATE, "credential");
  const shown = sortRows(
    filter(list.state),
    list.state.sort,
    (row, key) => (key === "verified" ? (row.kind === "token" ? row.connection.credential?.lastVerifiedAt : undefined) : rowName(row)),
    (a, b) => Number(a.kind === "retained") - Number(b.kind === "retained") || rowName(a).localeCompare(rowName(b)) || a.key.localeCompare(b.key)
  );
  const counts = credentialCounts(rows);
  const open = list.openId ? rows.find((row) => row.key === list.openId) ?? null : null;
  return { subject, data, oauth, connections, rows, list, shown, counts, open };
}

export type CredentialListModel = ReturnType<typeof useCredentialList>;

export function CredentialToolbar({ model }: { model: CredentialListModel }) {
  const { list, counts } = model;
  return (
    <Toolbar>
      <ToolbarRow>
        <Seg
          label="Credential status"
          value={list.state.status}
          onChange={(status) => list.setState({ status, credential: "" })}
          options={[
            { value: "all", label: "All", count: counts.all },
            { value: "attention", label: "Needs attention", icon: "alert", tone: "warning", count: counts.attention },
            { value: "missing", label: "Not set up", count: counts.missing },
            ...(counts.unused ? [{ value: "unused" as const, label: "Not used", count: counts.unused }] : [])
          ]}
        />
        <FilterInput value={list.state.q} onChange={(q) => list.setState({ q })} placeholder="Filter credentials…" debounceMs={150} />
        {counts.settable ? (
          <ToolbarSummary grow>
            <b>{counts.settable - counts.missing}</b> of {counts.settable} set up
          </ToolbarSummary>
        ) : null}
      </ToolbarRow>
    </Toolbar>
  );
}

export function CredentialRows({ model }: { model: CredentialListModel }) {
  const { data, oauth, connections, rows, list, shown, subject } = model;
  const actions = useCredentialActions(subject);
  const writable = canWriteSubject(useSession().session, subject);
  const { confirm } = useModal();
  const filtered = Boolean(list.state.q || list.state.status !== "all");
  const principal = subject.administered ? subject.principalId : undefined;
  const oauthError = oauth.isError ? (
    <ErrorState compact title="OAuth connection status unavailable" error={oauth.error} onRetry={() => void oauth.refetch()} retrying={oauth.isFetching} />
  ) : undefined;
  const columns = useMemo<DataColumn<CredentialRow>[]>(
    () => [
      {
        key: "status",
        header: "Status",
        cell: (row) => {
          const state = rowState(row);
          return <StateCell label={state.label} tone={state.tone} quiet={state.quiet} />;
        },
        extra: (row) => {
          const revocation = rowRevocationProblem(row, principal);
          return revocation ? (
            <Badge tone={revocation.tone} title={revocation.message}>
              {revocation.label}
            </Badge>
          ) : null;
        }
      },
      {
        key: "service",
        header: "Connection",
        primary: true,
        sortable: true,
        truncate: true,
        minWidth: "14ch",
        className: "pt-credential-name",
        cell: (row) => <span className={row.kind === "retained" ? "wb-mono" : undefined}>{rowName(row)}</span>,
        extra: (row) => <span className="wb-small"><RowExpiration row={row} /></span>
      },
      {
        key: "consumers",
        header: "Used by",
        priority: 2,
        truncate: true,
        minWidth: "14ch",
        cell: (row) => {
          if (row.kind === "retained") return <span className="wb-muted">Not used</span>;
          // Without an entitled service, the drawer counts the others.
          const entitled = row.kind === "oauth" ? row.oauth.consumers : row.connection.consumers;
          return entitled.length ? rowConsumers(row) : <span className="wb-muted">No current grants</span>;
        }
      },
      {
        key: "method",
        header: "Method",
        priority: 4,
        truncate: true,
        minWidth: "10ch",
        className: "wb-cell-muted",
        cell: (row) => {
          if (row.kind === "token") return connectionTokenType(row.connection);
          if (row.kind === "retained") return tokenTypeName(row.credential);
          if (row.kind === "oauth") {
            return (
              <span>
                OAuth · <span>{oauthAccountLabel(row.oauth)}</span>
              </span>
            );
          }
          return "None for this account";
        }
      },
      {
        key: "error",
        header: "Last error",
        priority: 3,
        className: "wb-cell-mono",
        // Only a token whose verification failed has one.
        hideWhenEmpty: true,
        cell: (row) => {
          const credential = row.kind === "token" ? row.connection.credential : null;
          return credential?.verificationStatus === "verification_failed" ? credential.lastVerificationErrorCode ?? "" : "";
        }
      },
      {
        key: "verified",
        header: "Verified",
        sortable: true,
        firstSortDir: "desc",
        priority: 2,
        cell: (row) => {
          if (row.kind !== "token") return null;
          const credential = row.connection.credential;
          return credential?.lastVerifiedAt ? <Time value={credential.lastVerifiedAt} /> : <span className="wb-muted">{credential ? "Never" : ""}</span>;
        }
      },
      {
        key: "expiration",
        header: "Expiration",
        priority: 3,
        wrap: true,
        maxWidth: "24ch",
        minWidth: "14ch",
        className: "pt-expiration-cell",
        cell: (row) => <RowExpiration row={row} />
      },
      {
        key: "row-actions",
        header: <span className="wb-sr-only">Row actions</span>,
        className: "wb-cell-actions",
        hideWhenEmpty: true,
        cell: (row) => {
          // Owners connect/reconnect; administrators can also disconnect.
          if (row.kind === "oauth") {
            if (subject.administered && (!writable || !row.oauth.canDisconnect || !oauthConnected(row.oauth))) return null;
            return <OAuthConnectionButtons target={row.oauth} connections={connections} subject={subject} />;
          }
          if (row.kind === "retained" && writable) {
            return (
              <Button size="sm" variant="danger-ghost" icon="trash" onClick={() => confirmRetainedDelete(confirm, row.credential, () => actions.removeRetained(row.credential))}>
                Delete
              </Button>
            );
          }
          return null;
        }
      }
    ],
    [connections, actions, writable, confirm, subject.administered, principal]
  );
  return (
    <>
      {connections.pending ? (
        <p className="wb-small wb-muted">
          Finish or close the open authorization tab before connecting another account. {AUTHORIZATION_TAB_NOTICE}
        </p>
      ) : null}
      {subject.administered && rows.some((row) => row.kind === "oauth") ? <p className="wb-small wb-muted">Only the user can connect or reconnect an OAuth account. Administrators can disconnect it; auditors can view its status.</p> : null}
      <DataTable
        label="Credentials"
        rows={shown}
        rowId={(row) => row.key}
        columns={columns}
        sort={list.state.sort}
        onSortChange={(sort) => list.setState({ sort })}
        activeId={list.openId}
        rowHref={(row) => list.itemHref(row.key)}
        onRowFollow={(row) => list.open(row.key, "replace")}
        cursorResetKey={`${list.state.status}|${list.state.q}|${list.state.sort?.key ?? ""}:${list.state.sort?.dir ?? ""}`}
        rowDim={(row) => row.kind === "retained" || row.kind === "unavailable" || isMissing(row)}
        loading={data.loading || (rows.length === 0 && oauth.isLoading) || (data.query.isError && data.query.isFetching)}
        error={
          data.query.isError ? (
            <ErrorState compact title="Couldn’t load credentials" error={data.query.error} onRetry={() => void data.query.refetch()} retrying={data.query.isFetching} />
          ) : undefined
        }
        empty={
          oauth.isError && rows.length === 0 ? oauthError : filtered && rows.length > 0 ? (
            <EmptyState
              compact
              icon="search"
              title="No matching credentials"
              actions={
                <Button icon="x" onClick={() => list.setState({ q: "", status: "all" })}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState compact icon="lock" title="No credential connections">
              {subject.administered
                ? "No service this principal is granted needs a credential the principal can store."
                : "No service you are granted needs a credential from you. Services that do appear here."}
            </EmptyState>
          )
        }
        bleed
      />
      {shown.length > 0 ? <ListFooter /> : null}
      {rows.length > 0 || data.query.isError ? oauthError : null}
    </>
  );
}

function confirmRetainedDelete(confirm: ReturnType<typeof useModal>["confirm"], credential: CredentialMetadata, onConfirm: () => Promise<void>) {
  confirm({
    title: "Delete stored credential?",
    body: `Delete the stored ${credential.service}/${credential.name} credential? No service uses it under the current configuration. Its upstream secret is not revoked.`,
    confirmLabel: "Delete credential",
    onConfirm
  });
}

export function CredentialDrawer({ model }: { model: CredentialListModel }) {
  const { open, list } = model;
  if (!open) return null;
  const state = rowState(open);
  const kicker =
    open.kind === "retained" ? (
      <>
        <Icon name="lock" /> Stored credential <span className="wb-num">{open.credential.credentialId}</span>
      </>
    ) : open.kind === "oauth" ? (
      <>
        <Icon name="link" /> OAuth registration <span className="wb-num">{open.oauth.registration}</span>
      </>
    ) : (
      <>
        <Icon name="lock" /> Credential connection <span className="wb-num">{open.connection.connection}</span>
      </>
    );
  return (
    <Drawer
      resetKey={open.key}
      onClose={list.close}
      returnFocus={list.returnFocus}
      label={`${rowName(open)} credential`}
      kicker={kicker}
      title={rowName(open)}
      meta={
        <>
          <StatePill tone={state.tone}>{state.label}</StatePill>
          {open.kind === "token" && connectionTokenType(open.connection) ? <span>{connectionTokenType(open.connection)}</span> : null}
          {open.kind === "retained" ? <span>{tokenTypeName(open.credential)}</span> : null}
        </>
      }
      actions={<DrawerActions model={model} row={open} />}
    >
      <DrawerBody model={model} row={open} />
    </Drawer>
  );
}

function DrawerActions({ model, row }: { model: CredentialListModel; row: CredentialRow }) {
  const { subject, connections } = model;
  const actions = useCredentialActions(subject);
  const writable = canWriteSubject(useSession().session, subject);
  const { confirm } = useModal();
  const runner = useActionRunner();
  if (row.kind === "oauth") return <OAuthConnectionButtons target={row.oauth} connections={connections} subject={subject} />;
  if (row.kind === "retained") {
    return writable ? (
      <Button variant="danger-ghost" icon="trash" onClick={() => confirmRetainedDelete(confirm, row.credential, () => actions.removeRetained(row.credential))}>
        Delete
      </Button>
    ) : null;
  }
  if (row.kind !== "token" || !row.connection.credential || !writable) return null;
  const connection = row.connection;
  // Scoped verification uses its own form.
  const direct = directVerificationConsumers(connection.consumers).length > 0;
  const services = consumerSummary(connection.consumers, connection.otherConsumers);
  return (
    <>
      {direct ? (
        <Button icon="shield-check" pending={runner.isPending("verify")} onClick={() => void runner.run("verify", () => actions.verify(connection.connection))}>
          Verify
        </Button>
      ) : null}
      <Button
        variant="danger-ghost"
        icon="trash"
        onClick={() =>
          confirm({
            title: "Delete credential?",
            body: `Delete the stored ${connection.displayName} credential? ${services ? `${services} can no longer use it` : "No service can use it"} until a new one is saved. Its upstream secret is not revoked.`,
            confirmLabel: "Delete credential",
            onConfirm: () => actions.remove(connection.connection)
          })
        }
      >
        Delete
      </Button>
    </>
  );
}

function UsedBy({ consumers, otherConsumers, administered }: Pick<CredentialConnection, "consumers" | "otherConsumers"> & { administered: boolean }) {
  const holder = administered ? "this account is" : "you are";
  return (
    <DrawerSection title="Used by">
      {consumers.length ? (
        <ul className="pt-links">
          {consumers.map((consumer) => (
            <li key={consumer.service}>
              {consumer.displayName} <span className="wb-num wb-muted">{consumer.service}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="wb-small wb-muted">No service {holder} granted uses this connection now.</p>
      )}
      {otherConsumers ? <p className="wb-small wb-muted">Also used by {otherConsumers} other {otherConsumers === 1 ? "service" : "services"} {holder} not granted.</p> : null}
    </DrawerSection>
  );
}

function DrawerBody({ model, row }: { model: CredentialListModel; row: CredentialRow }) {
  const { subject, connections } = model;
  const actions = useCredentialActions(subject);
  const writable = canWriteSubject(useSession().session, subject);
  if (row.kind === "oauth") {
    const target = row.oauth;
    return (
      <>
        <DrawerSection title="Account">
          <OAuthConnectionDetails target={target} pending={connections.pending === target.registration} principal={subject.administered ? subject.principalId : undefined} />
        </DrawerSection>
        <UsedBy consumers={target.consumers} otherConsumers={target.otherConsumers} administered={subject.administered} />
        <DrawerSection title="How this works">
          <p className="wb-small wb-fg-2">
            {subject.administered ? "Only the user can connect or reconnect this account. Administrators can disconnect it. " : null}
            Connecting authorizes the broker for every service using this connection. Disconnecting removes the broker’s copy for all of them. Where the provider supports it, the broker
            also revokes the disconnected tokens there; otherwise consent at the provider is not removed.
          </p>
        </DrawerSection>
      </>
    );
  }
  if (row.kind === "retained") {
    const credential = row.credential;
    return (
      <>
        <DrawerSection title="Not used">
          <p className="wb-small wb-fg-2">
            The configuration no longer selects this stored credential: its connection no longer accepts its token type from this account, its service now uses
            another connection, its name is retired, or its connection uses OAuth for this account. No service reads it. A token kept for its type is used again,
            without re-entry, once its connection accepts that type again. Delete it when it is no longer needed.
          </p>
        </DrawerSection>
        <DrawerSection title="Stored credential">
          <KeyValue
            items={[
              { label: "Stored service", value: <span className="wb-mono">{credential.service}</span> },
              { label: "Expiration", value: <SavedExpiration credential={credential} /> },
              { label: "Name", value: <span className="wb-mono">{credential.name}</span> },
              { label: "Token type", value: <TokenTypeName entry={credential} /> },
              { label: "Kind", value: <span className="wb-mono">{credential.credentialKind}</span> },
              { label: "Updated", value: <><Time value={credential.updatedAt} format="datetime" /> <span className="wb-muted">by {credential.updatedBy}</span></> }
            ]}
          />
        </DrawerSection>
      </>
    );
  }
  if (row.kind === "unavailable") {
    return (
      <>
        <DrawerSection title="Unavailable">
          <p className="wb-small wb-fg-2">This connection offers no personal credential for this kind of account, so its services cannot run with personal credentials for it.</p>
        </DrawerSection>
        <UsedBy consumers={row.connection.consumers} otherConsumers={row.connection.otherConsumers} administered={subject.administered} />
      </>
    );
  }
  const connection = row.connection;
  const credential = connection.credential;
  const jobConsumer = jobVerificationConsumer(connection.consumers);
  const verify = (input: CredentialVerificationInput) => actions.verify(connection.connection, input);
  return (
    <>
      {credential ? (
        // The header's pill shows the status; this section holds its details.
        <DrawerSection title="Details">
          <KeyValue
            items={[
              { label: "Last checked", value: <Time value={credential.lastVerificationAttemptAt} format="datetime" fallback="Never" /> },
              { label: "Last verified", value: <Time value={credential.lastVerifiedAt} format="datetime" fallback="Never" /> },
              { label: "Expiration", value: <SavedExpiration credential={credential} /> },
              credential.lastVerificationErrorCode ? { label: "Last error", value: <span className="wb-mono">{credential.lastVerificationErrorCode}</span> } : null,
              { label: "Updated", value: <><Time value={credential.updatedAt} format="datetime" /> <span className="wb-muted">by {credential.updatedBy}</span></> },
              { label: "Token type", value: <TokenTypeName entry={credential} /> },
              { label: "Kind", value: <span className="wb-mono">{credential.credentialKind}</span> }
            ]}
          />
        </DrawerSection>
      ) : null}
      <UsedBy consumers={connection.consumers} otherConsumers={connection.otherConsumers} administered={subject.administered} />
      {writable && credential ? (
        <>
          <ScopedVerification connection={connection} field="repository" onVerify={verify} />
          <ScopedVerification connection={connection} field="projectKey" onVerify={verify} />
          {jobConsumer ? (
            <JobVerification
              key={JSON.stringify([subject.principalId, connection.connection, jobConsumer.service, jobConsumer.credentialVerificationControllers])}
              service={jobConsumer.service}
              controllers={jobConsumer.credentialVerificationControllers}
              onVerify={verify}
            />
          ) : null}
        </>
      ) : null}
      {writable && row.target ? (
        <DrawerSection title={credential ? "Replace credential" : "Save a credential"}>
          {credential ? (
            <p className="wb-small wb-fg-2">
              To change this setting, enter the token again. You can use the same token if you still have it. Saving resets its verification status.
            </p>
          ) : null}
          {/* A stored token of another type restarts the form on that type. */}
          <CredentialForm key={`${row.key}:${credential?.profile ?? ""}`} target={row.target} stored={credential} onSave={(type, values, expiration) => actions.save(connection.connection, type, values, expiration)} />
        </DrawerSection>
      ) : null}
    </>
  );
}

function ScopedVerification({ connection, field, onVerify }: {
  connection: CredentialConnection;
  field: "repository" | "projectKey";
  onVerify: (input: CredentialVerificationInput) => Promise<void>;
}) {
  const git = field === "repository";
  const consumers = git ? repositoryConsumers(connection.consumers) : projectKeyConsumers(connection.consumers);
  const runner = useActionRunner();
  const first = consumers[0]?.service ?? "";
  const [service, setService] = useState(first);
  const [locator, setLocator] = useState("");
  // Another connection opening resets the form.
  useEffect(() => {
    setService(first);
    setLocator("");
  }, [connection.connection, first]);
  const consumer = consumers.find((item) => item.service === service) ?? consumers[0];
  if (!consumer) return null;
  const target = locator.trim();
  return (
    <DrawerSection title={git ? "Verify through Git" : "Verify project access"}>
      <form
        className="wb-form-row"
        onSubmit={(event) => {
          event.preventDefault();
          if (target) void runner.run("verify", () => onVerify({ service: consumer.service, [field]: target }));
        }}
      >
        {consumers.length > 1 ? (
          <Field label={git ? "Git service" : "Service"}>
            <Select value={consumer.service} onChange={(event) => setService(event.target.value)}>
              {consumers.map((item) => (
                <option key={item.service} value={item.service}>
                  {item.displayName}
                </option>
              ))}
            </Select>
          </Field>
        ) : null}
        <Field label={git ? "Repository" : "Project key"} hint={
          git
            ? `A repository the credential should reach through ${consumer.displayName}, as namespace/repository.`
            : `Use the exact key of a private project covered by your per-user ${consumer.displayName} grant.`
        }>
          <Input mono value={locator} onChange={(event) => setLocator(event.target.value)} placeholder={git ? "namespace/repository" : undefined} autoCapitalize="none" spellCheck={false} />
        </Field>
        <Button type="submit" icon="shield-check" disabled={!target} pending={runner.isPending("verify")}>
          {git ? "Verify" : "Verify project access"}
        </Button>
      </form>
    </DrawerSection>
  );
}

function JobVerification({ service, controllers, onVerify }: {
  service: string;
  controllers: string[];
  onVerify: (input: CredentialVerificationInput) => Promise<void>;
}) {
  const runner = useActionRunner();
  const [controller, setController] = useState(controllers.length === 1 ? controllers[0] : "");
  const [job, setJob] = useState("");
  const target = job.trim();
  const ready = controllers.includes(controller) && target.length > 0;
  return (
    <DrawerSection title="Verify job access">
      <form
        className="wb-form-row"
        onSubmit={(event) => {
          event.preventDefault();
          if (ready) void runner.run("verify", () => onVerify({ service, controller, job: target }));
        }}
      >
        <Field label="Controller">
          <Select value={controller} onChange={(event) => setController(event.target.value)}>
            {controllers.length > 1 ? <option value="" disabled>Select a controller</option> : null}
            {controllers.map((alias) => <option key={alias} value={alias}>{alias}</option>)}
          </Select>
        </Field>
        <Field label="Job path" hint="Full job name under the controller, such as payments/build-api.">
          <Input mono value={job} onChange={(event) => setJob(event.target.value)} autoCapitalize="none" spellCheck={false} />
        </Field>
        <Button type="submit" icon="shield-check" disabled={!ready} pending={runner.isPending("verify")}>
          Verify job access
        </Button>
      </form>
    </DrawerSection>
  );
}

/** A token type's label beside its profile ID, or the profile ID alone when it has no label. */
function TokenTypeName({ entry }: { entry: { profile: string; label: string | null } }) {
  if (!entry.label) return <span className="wb-mono">{entry.profile}</span>;
  return (
    <>
      {entry.label} <span className="wb-mono wb-muted">{entry.profile}</span>
    </>
  );
}

/**
 * Secret entry for one connection's token; values never leave this form except
 * in the save request. A connection accepting several token types asks for one
 * first, with none chosen for a first save and the stored token's when
 * replacing; the fields follow the chosen type's input schema.
 */
function CredentialForm({
  target,
  stored,
  onSave
}: {
  target: CredentialTarget;
  stored: ConnectionCredential | null;
  onSave: (type: CredentialTokenProfile, values: Record<string, string>, expiration: CredentialExpiration) => Promise<void>;
}) {
  const accepted = target.tokenProfiles;
  const choosing = accepted.length > 1;
  const [chosen, setChosen] = useState(() => initialTokenType(accepted, stored?.profile));
  const type = chosenTokenType(accepted, chosen);
  const [values, setValues] = useState<Record<string, string>>(() => (type ? tokenTypeValues(type, {}) : {}));
  const [typeTouched, setTypeTouched] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expiration, setExpiration] = useState(UNKNOWN_EXPIRATION);
  const owner = useOwnerAccess();
  const skew = owner?.access ? Date.parse(owner.access.asOf) - owner.account.query.dataUpdatedAt : 0;
  const now = Date.now() + skew;
  const ready = tokenFormReady(type, values) && Boolean(expirationEntry(expiration, now).metadata);
  const typeError = choosing && !type && typeTouched ? "Choose a token type." : undefined;
  const typeHint =
    stored && type && type.profile !== stored.profile
      ? `Saving replaces the stored token, of type ${tokenTypeName(stored)}, with a token of this type.`
      : "The fields to fill in follow the token type.";
  return (
    <form
      className="wb-form-stack"
      autoComplete="off"
      onSubmit={async (event) => {
        event.preventDefault();
        if (!type) setTypeTouched(true);
        const entry = expirationEntry(expiration, Date.now() + skew);
        if (!entry.metadata) return setError(entry.error ?? "Check the expiration.");
        if (pending || !tokenFormReady(type, values)) return;
        setPending(true);
        setError(null);
        try {
          await onSave(type, values, entry.metadata);
          setValues(tokenTypeValues(type, {}));
          setExpiration(UNKNOWN_EXPIRATION);
        } catch (failure) {
          setError(errorMessage(failure));
        } finally {
          setPending(false);
        }
      }}
    >
      {choosing ? (
        <Field label="Token type" hint={typeHint} error={typeError}>
          <Select
            value={type?.profile ?? ""}
            required
            disabled={pending}
            onChange={(event) => {
              const next = chosenTokenType(accepted, event.target.value);
              setChosen(event.target.value);
              setExpiration(UNKNOWN_EXPIRATION);
              setError(null);
              // The fields both types share, such as the token, keep their values.
              if (next) setValues(tokenTypeValues(next, values));
            }}
            onBlur={() => setTypeTouched(true)}
          >
            {type ? null : (
              <option value="" disabled>
                Choose a token type
              </option>
            )}
            {accepted.map((entry) => (
              <option key={entry.profile} value={entry.profile}>
                {tokenTypeName(entry)}
              </option>
            ))}
          </Select>
        </Field>
      ) : null}
      {type ? <CredentialFields descriptor={type.inputSchema} values={values} onChange={setValues} disabled={pending} /> : null}
      {type ? <ExpirationFields input={expiration} onChange={(value) => { setExpiration(value); setError(null); }} stored={stored} disabled={pending} now={now} /> : null}
      <FormError error={error} />
      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={!ready} pending={pending}>
          {stored ? "Replace credential" : "Save credential"}
        </Button>
      </div>
    </form>
  );
}
