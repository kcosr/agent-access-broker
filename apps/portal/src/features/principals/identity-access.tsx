import { useId, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { ApiError, brokerApi } from "../../api";
import { useSession } from "../../app/session";
import { useModal } from "../../app/modal";
import { AdminButton, AdminForm, AdminOnly } from "../../components/admin-access";
import { FormError } from "../../components/form";
import { useAdminApplicationAccess, useIdentityAccess, useIdentityBindings, useIdentityToken } from "../../data/queries";
import { usePortalInvalidation } from "../../data/invalidation";
import { applicationAccessName, applicationAccessState, applicationGrantRemovalBody, applicationLevelSummary, liveTokenSummary } from "../../lib/applications";
import { canWriteAdmin } from "../../lib/capabilities";
import { errorMessage } from "../../lib/helpers";
import { validIdentityUsername } from "../../lib/identity-access";
import { portalQueryKeys, viewerKey } from "../../lib/portal-queries";
import type { ApplicationAccess, ApplicationGrant, IdentityPathSettings, IdentityTokenMetadata, PrincipalUsernameBinding } from "../../types";
import { Badge, Button, Checkbox, ErrorState, Input, Select, SettingsRow, SettingsSection, SkeletonBlock, Switch, Time, useToast } from "../../workbench";
import { ApplicationSignInRow } from "../applications/application-sign-ins";

const conflictMessage = "Identity settings changed. Review the refreshed state before trying again.";
const applicationConflictMessage = "Application access changed. Review the refreshed state before trying again.";

export function IdentityAccessSection({ principalId, principalActive }: { principalId: string; principalActive: boolean }) {
  const { session, attempt } = useSession();
  const queryClient = useQueryClient();
  const invalidate = usePortalInvalidation();
  const toast = useToast();
  const query = useIdentityAccess(principalId);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const access = query.data;

  async function togglePause() {
    if (!access) return;
    setPending(true);
    setError(null);
    try {
      const result = await attempt((current) => brokerApi.adminSetIdentityAccess(current, principalId, { paused: !access.paused, expectedVersion: access.version }));
      queryClient.setQueryData(portalQueryKeys.identityAccess(viewerKey(session), principalId), result);
      // A pause stops every access key of the person, and a resume restores them:
      // the account's views and the person's own (when it is the viewer) follow.
      invalidate.admin();
      invalidate.accessKeys();
      toast(result.paused ? "Identity access paused" : "Identity access resumed", { tone: "success" });
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 409) {
        await query.refetch();
        setError(conflictMessage);
      } else setError(errorMessage(failure));
    } finally {
      setPending(false);
    }
  }

  return (
    <SettingsSection
      title="Identity access"
      description="Pause trusted username, fingerprint and resolved identity-token access together. Issued Broker tokens and browser sign-in remain available."
      actions={access ? <Badge tone={access.paused ? "warning" : "neutral"}>{access.paused ? "Paused" : "Not paused"}</Badge> : null}
    >
      {query.isError ? <ErrorState title="Couldn’t load identity access" error={query.error} onRetry={() => void query.refetch()} retrying={query.isFetching} /> : access ? (
        <>
          <SettingsRow label="Shared pause" group help="Resolving services apply the pause at their next check. Work already admitted can finish.">
            <AdminButton icon={access.paused ? "play" : "pause"} pending={pending} disabled={query.isFetching} onClick={() => void togglePause()}>
              {access.paused ? "Resume identity access" : "Pause identity access"}
            </AdminButton>
            <span className="wb-muted">Version {access.version} · Updated <Time value={access.updatedAt} format="datetime" /> by {access.updatedBy}</span>
          </SettingsRow>
          {!principalActive ? <p className="pt-prose">This principal is disabled. Identity access also requires an active principal.</p> : null}
          <FormError error={error} />
        </>
      ) : <SkeletonBlock lines={2} />}
      <AccessPaths principalId={principalId} paused={access?.paused} />
    </SettingsSection>
  );
}

/** The identity token, always first and never deletable, then each username binding and each application the person approved. */
function AccessPaths({ principalId, paused }: { principalId: string; paused?: boolean | undefined }) {
  const { session, attempt } = useSession();
  const writable = canWriteAdmin(session);
  const queryClient = useQueryClient();
  const { confirm, closeModal } = useModal();
  const toast = useToast();
  const tokenQuery = useIdentityToken(principalId);
  const bindingsQuery = useIdentityBindings(principalId);
  const applicationsQuery = useAdminApplicationAccess(principalId);
  const addHeading = useId();
  const addDescription = useId();
  const [namespace, setNamespace] = useState("");
  const [username, setUsername] = useState("");
  const [readOnly, setReadOnly] = useState(false);
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const token = tokenQuery.data;
  const data = bindingsQuery.data;
  const applications = applicationsQuery.data;
  const busy = pending !== null || tokenQuery.isFetching || bindingsQuery.isFetching || applicationsQuery.isFetching;
  const namespaceAvailable = data?.configuredNamespaces.some((entry) => entry.namespace === namespace) ?? false;
  const usernameInvalid = username.length > 0 && !validIdentityUsername(username);

  async function updateToken(metadata: IdentityTokenMetadata, change: IdentityPathSettings) {
    setPending("token");
    setError(null);
    try {
      const result = await attempt((current) => brokerApi.adminUpdateIdentityToken(current, principalId, { ...change, expectedRevision: metadata.revision }));
      queryClient.setQueryData<IdentityTokenMetadata>(portalQueryKeys.identityToken(viewerKey(session), principalId), result);
      toast("Identity token updated", { tone: "success" });
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 409) {
        await tokenQuery.refetch();
        setError(conflictMessage);
      } else setError(errorMessage(failure));
    } finally {
      setPending(null);
    }
  }

  async function mutateBinding(action: "create" | "update" | "delete", binding?: PrincipalUsernameBinding, change?: IdentityPathSettings) {
    setPending(binding?.bindingId ?? "create");
    setError(null);
    try {
      await attempt<unknown>((current) => {
        if (action === "create") return brokerApi.adminCreateIdentityBinding(current, principalId, { namespace, username, readOnly });
        if (!binding) throw new Error("Select a username binding.");
        return action === "delete"
          ? brokerApi.adminDeleteIdentityBinding(current, principalId, binding.bindingId, binding.version)
          : brokerApi.adminUpdateIdentityBinding(current, principalId, binding.bindingId, { ...change, expectedVersion: binding.version });
      });
      if (action === "create") {
        setUsername("");
        setReadOnly(false);
      }
      toast(action === "create" ? "Username binding added" : action === "delete" ? "Username binding deleted" : "Username binding updated", { tone: "success" });
      await bindingsQuery.refetch();
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 409) {
        await bindingsQuery.refetch();
        // A fresh version needs a fresh deliberate action, including a fresh deletion confirmation.
        if (action === "delete") closeModal();
        setError(action === "create" ? errorMessage(failure) : conflictMessage);
      } else if (action === "delete") throw failure;
      else setError(errorMessage(failure));
    } finally {
      setPending(null);
    }
  }

  async function mutateApplication(action: "update" | "delete", access: ApplicationAccess, change?: IdentityPathSettings) {
    setPending(access.accessId);
    setError(null);
    try {
      await attempt<unknown>((current) => action === "delete"
        ? brokerApi.adminRemoveApplicationAccess(current, principalId, access.accessId, access.version)
        : brokerApi.adminUpdateApplicationAccess(current, principalId, access.accessId, { ...change, expectedVersion: access.version }));
      toast(action === "delete" ? "Application access removed" : "Application access updated", { tone: "success" });
      await applicationsQuery.refetch();
    } catch (failure) {
      // A stale version, or an access that is already gone: show the current rows.
      if (failure instanceof ApiError && (failure.status === 409 || failure.status === 404)) {
        await applicationsQuery.refetch();
        // A fresh version needs a fresh deliberate action, including a fresh removal confirmation.
        if (action === "delete") closeModal();
        setError(failure.status === 409 ? applicationConflictMessage : errorMessage(failure));
      } else if (action === "delete") throw failure;
      else setError(errorMessage(failure));
    } finally {
      setPending(null);
    }
  }

  function removeGrant(access: ApplicationAccess, grant: ApplicationGrant) {
    confirm({
      title: "Remove sign-in?",
      body: applicationGrantRemovalBody(access, grant, "administrator"),
      confirmLabel: "Remove sign-in",
      tone: "danger",
      onConfirm: async () => {
        setPending(grant.grantId);
        setError(null);
        try {
          await attempt((current) => brokerApi.adminRemoveApplicationGrant(current, principalId, access.accessId, grant.grantId));
        } catch (failure) {
          if (!(failure instanceof ApiError && failure.reasonCode === "application_access_not_found")) throw failure;
        } finally {
          await applicationsQuery.refetch();
          if (principalId === session.principal) {
            void queryClient.invalidateQueries({ queryKey: portalQueryKeys.applicationAccess(viewerKey(session)) });
          }
          setPending(null);
        }
        toast("Sign-in removed", { tone: "success" });
      }
    });
  }

  const loadFailure = tokenQuery.isError ? tokenQuery : bindingsQuery.isError ? bindingsQuery : applicationsQuery.isError ? applicationsQuery : null;
  return (
    <div className="mt-6">
      <h3 className="wb-settings-sec-title">Access paths</h3>
      <p className="pt-prose">
        Each path has its own controls. A read-only path can list and call only actions classified as reads, within this person’s grants. Changing a
        setting ends the path’s open MCP sessions.
      </p>
      <p className="pt-prose mt-2">Broker tools controls Broker access only. Resolving services ignore this switch and Read-only.</p>
      <p className="pt-prose mt-2">Usernames match exactly, including case. Disabled bindings reserve their names. To rename or reassign a name, delete its binding and create a new one.</p>
      {applications?.length ? (
        <p className="pt-prose mt-2">
          An application the person approved obtains its own tokens for them. Its Read-only setting only narrows the application’s level, and changing a setting or removing the
          access ends the tokens it holds at once.
        </p>
      ) : null}
      {paused ? <p className="pt-prose mt-2">The shared identity pause currently blocks every access path.</p> : null}
      {loadFailure ? <ErrorState title="Couldn’t load access paths" error={loadFailure.error} onRetry={() => void loadFailure.refetch()} retrying={loadFailure.isFetching} /> : token && data && applications ? (
        <>
          <div className="wb-table-card overflow-x-auto mt-3">
            <table className="wb-table" aria-label="Access paths">
              <thead>
                <tr>
                  <th scope="col">Access path</th>
                  <th scope="col">Status</th>
                  <th scope="col">Enabled</th>
                  <th scope="col">Read-only</th>
                  <th scope="col">Version</th>
                  <th scope="col"><span className="wb-sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <th scope="row" className="pt-identity-path">
                    <span className="pt-identity-path-name">Identity token</span>
                    <span className="wb-small wb-muted">Built-in · fingerprint access</span>
                  </th>
                  <td><Badge tone={token.configured ? "success" : "neutral"}>{token.configured ? "Configured" : "Not configured"}</Badge></td>
                  <td>
                    <span className="pt-identity-path">
                      <span className="wb-small wb-muted">Broker tools</span>
                      <PathSetting writable={writable} label="Broker tools" checked={token.enabled} on="On" off="Off" disabled={busy} onChange={(enabled) => void updateToken(token, { enabled })} />
                    </span>
                  </td>
                  <td>
                    <PathSetting writable={writable} label="Identity token read-only" checked={token.readOnly} on="Read-only" off="Full access" disabled={busy} onChange={(value) => void updateToken(token, { readOnly: value })} />
                  </td>
                  <td>{token.revision}</td>
                  <td />
                </tr>
                {data.bindings.map((binding) => {
                  const name = `${binding.namespace}/${binding.username}`;
                  return (
                    <tr key={binding.bindingId}>
                      <th scope="row" className="pt-identity-path">
                        <span className="pt-identity-path-name wb-num">{name}</span>
                        <span className="wb-small wb-muted">Username binding</span>
                      </th>
                      <td><Badge tone={binding.namespaceAvailable ? "neutral" : "warning"}>{binding.namespaceAvailable ? "Namespace available" : "Namespace unavailable"}</Badge></td>
                      <td>
                        <PathSetting writable={writable} label={`Binding ${name} enabled`} checked={binding.enabled} on="Enabled" off="Disabled" disabled={busy} onChange={(enabled) => void mutateBinding("update", binding, { enabled })} />
                      </td>
                      <td>
                        <PathSetting writable={writable} label={`Binding ${name} read-only`} checked={binding.readOnly} on="Read-only" off="Full access" disabled={busy} onChange={(value) => void mutateBinding("update", binding, { readOnly: value })} />
                      </td>
                      <td>{binding.version}</td>
                      <td className="wb-cell-actions">
                        <div className="flex justify-end gap-1">
                          <AdminButton size="sm" variant="danger-ghost" disabled={busy} aria-label={`Delete binding ${name}`} onClick={() => confirm({
                            title: "Delete username binding?",
                            body: `Delete ${name}? This frees the name for a new binding and ends access through this binding. Issued Broker tokens and the identity token remain unchanged.`,
                            confirmLabel: "Delete binding",
                            tone: "danger",
                            onConfirm: () => mutateBinding("delete", binding)
                          })}>Delete</AdminButton>
                        </div>
                      </td>
                    </tr>
                  );
                })}
                {applications.map((access) => (
                  <ApplicationAccessRow
                    key={access.accessId}
                    access={access}
                    writable={writable}
                    busy={busy}
                    onChange={(change) => void mutateApplication("update", access, change)}
                    onRemoveGrant={(grant) => removeGrant(access, grant)}
                    onRemove={() => confirm({
                      title: "Remove application access?",
                      body: access.connected
                        ? `Remove ${applicationAccessName(access)} for this person? This ends its access at once: every token it holds for them stops working. They can connect it again later.`
                        : `Remove ${applicationAccessName(access)} for this person? It is not connected; this clears the settings kept for it, so a later connection starts afresh.`,
                      confirmLabel: "Remove access",
                      tone: "danger",
                      onConfirm: () => mutateApplication("delete", access)
                    })}
                  />
                ))}
              </tbody>
            </table>
          </div>
          {!data.bindings.length ? <p className="pt-prose mt-2">No username bindings.</p> : null}
          <AdminOnly>
            <h4 id={addHeading} className="pt-section-title pt-binding-add-title">Add username binding</h4>
            {data.configuredNamespaces.length ? (
              <AdminForm className="pt-binding-add" aria-labelledby={addHeading} aria-describedby={addDescription} onSubmit={(event) => { event.preventDefault(); if (namespaceAvailable && validIdentityUsername(username) && pending === null) void mutateBinding("create"); }}>
                <p id={addDescription} className="pt-prose">Trusted callers configured with the namespace can then attest this person on HTTP MCP by presenting the exact username.</p>
                <SettingsRow label="Identity namespace" help="Namespaces are configured by trusted callers on the broker.">
                  <Select value={namespace} onChange={(event) => setNamespace(event.target.value)} disabled={pending !== null} options={[
                    { value: "", label: "Choose a namespace" },
                    ...data.configuredNamespaces.map((entry) => ({ value: entry.namespace, label: `${entry.namespace} (${entry.credentialTransports.map((transport) => transport === "authorization_user" ? "direct" : "forwarded").join(", ")})` }))
                  ]} />
                </SettingsRow>
                <SettingsRow label="Exact username" help="1–128 ASCII letters, digits, periods, underscores, @, + or -. Spaces are not allowed.">
                  <Input mono value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="off" spellCheck={false} aria-invalid={usernameInvalid} disabled={pending !== null} />
                </SettingsRow>
                <SettingsRow label="Read-only" help="The binding can list and call only actions classified as reads. You can change this later.">
                  <Checkbox checked={readOnly} onChange={(event) => setReadOnly(event.target.checked)} disabled={pending !== null} />
                </SettingsRow>
                <FormError error={usernameInvalid ? "Enter an exact username using the allowed characters; spaces are not removed." : null} />
                <div className="wb-settings-actions"><AdminButton type="submit" icon="plus" pending={pending === "create"} disabled={!namespaceAvailable || !validIdentityUsername(username) || busy}>Add binding</AdminButton></div>
              </AdminForm>
            ) : <p className="pt-prose">No username identity namespaces are configured. Configure a trusted caller before adding a binding.</p>}
          </AdminOnly>
          <FormError error={error} />
        </>
      ) : <SkeletonBlock lines={3} />}
    </div>
  );
}

/**
 * One application the person approved. Read-only only narrows: when the
 * application's level is read-only the row is read-only whatever its own
 * setting, so that is shown as fixed. A row that is not connected was kept
 * for its settings, which stay editable; removing it clears them.
 */
export function ApplicationAccessRow({ access, writable, busy, onChange, onRemove, onRemoveGrant }: {
  access: ApplicationAccess;
  writable: boolean;
  busy: boolean;
  onChange: (change: IdentityPathSettings) => void;
  onRemove: () => void;
  onRemoveGrant: (grant: ApplicationGrant) => void;
}) {
  const name = applicationAccessName(access);
  const state = applicationAccessState(access);
  return (
    <>
      <tr>
        <th scope="row" className="pt-identity-path">
          <span className={access.applicationName === null ? "pt-identity-path-name wb-num" : "pt-identity-path-name"}>{name}</span>
          <span className="wb-small wb-muted">Application · {applicationLevelSummary(access.connect)} · {liveTokenSummary(access.liveTokenCount)}</span>
        </th>
        <td><Badge tone={state.tone}>{state.label}</Badge></td>
        <td>
          <PathSetting writable={writable} label={`Application ${name} enabled`} checked={access.enabled} on="Enabled" off="Disabled" disabled={busy} onChange={(enabled) => onChange({ enabled })} />
        </td>
        <td>
          {access.connect === "read_only" ? (
            <span className="pt-identity-path">
              <span>Read-only</span>
              <span className="wb-small wb-muted">Fixed by the application’s level</span>
            </span>
          ) : (
            <PathSetting writable={writable} label={`Application ${name} read-only`} checked={access.readOnly} on="Read-only" off="Full access" disabled={busy} onChange={(readOnly) => onChange({ readOnly })} />
          )}
        </td>
        <td>{access.version}</td>
        <td className="wb-cell-actions">
          {writable ? (
            <div className="flex justify-end gap-1">
              <Button size="sm" variant="danger-ghost" disabled={busy} aria-label={`Remove application ${name}`} onClick={onRemove}>Remove</Button>
            </div>
          ) : null}
        </td>
      </tr>
      <ApplicationSignInRow access={access} columnCount={6} busy={busy} onRemove={writable ? onRemoveGrant : undefined} />
    </>
  );
}

/** One Enabled or Read-only setting: a switch for administrators, its state as text for auditors. */
function PathSetting({ writable, label, checked, on, off, disabled, onChange }: {
  writable: boolean;
  label: string;
  checked: boolean;
  on: string;
  off: string;
  disabled: boolean;
  onChange: (checked: boolean) => void;
}) {
  if (!writable) return <span>{checked ? on : off}</span>;
  return <Switch size="sm" aria-label={label} checked={checked} disabled={disabled} onChange={(event) => onChange(event.target.checked)} />;
}
