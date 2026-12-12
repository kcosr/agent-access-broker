import { useQueryClient } from "@tanstack/react-query";
import { memo, useCallback, useEffect, useRef, useState } from "react";
import { ApiError, brokerApi } from "../../api";
import { useSession } from "../../app/session";
import { FormError } from "../../components/form";
import { DIRECTORY_LIMIT_MESSAGE, errorMessage, identityDisplayName } from "../../lib/helpers";
import { portalQueryKeys, viewerKey } from "../../lib/portal-queries";
import type { DirectoryChoice, DirectoryMemberList, GroupMemberRecord, GroupRecord, PrincipalRecord } from "../../types";
import { Badge, Banner, Button, Combobox, type ComboOption, DataTable, Modal, plural } from "../../workbench";

export function DirectoryPicker({ kind, value, onChange, disabled, allowOwner }: {
  kind: "users" | "groups";
  value: string;
  onChange: (value: string, name: string) => void;
  disabled?: boolean;
  allowOwner?: string;
}) {
  const { session, attempt } = useSession();
  const viewer = viewerKey(session);
  const cache = useQueryClient();
  const choices = useRef(new Map<string, DirectoryChoice>());
  const [picked, setPicked] = useState<DirectoryChoice | null>(null);
  const loadOptions = useCallback(async (query: string, signal: AbortSignal) => {
    try {
      const { results } = await attempt(session => brokerApi.directorySearch(session, kind, query, signal));
      if (signal.aborted) return [];
      const principals = cache.getQueryData<PrincipalRecord[]>(portalQueryKeys.adminPrincipals(viewer));
      const groups = cache.getQueryData<GroupRecord[]>(portalQueryKeys.adminGroups(viewer));
      const options: ComboOption[] = await Promise.all(results.map(async row => {
        const owner = row.linkedPrincipalId ?? row.mappedGroupId;
        let ownerName = owner;
        if (row.linkedPrincipalId) {
          const id = row.linkedPrincipalId;
          ownerName = identityDisplayName(principals?.find(p => p.principalId === id)?.displayName);
          if (!ownerName) {
            const detail = await cache.fetchQuery({
              queryKey: portalQueryKeys.adminPrincipal(viewer, id),
              queryFn: () => attempt(current => brokerApi.adminPrincipal(current, id)),
              staleTime: 60_000,
              retry: false,
            }).catch(() => null);
            ownerName = identityDisplayName(detail?.displayName) || detail?.accountUsername?.name?.accountUsername || id;
          }
        } else if (row.mappedGroupId) {
          ownerName = identityDisplayName(groups?.find(g => g.groupId === row.mappedGroupId)?.displayName) || row.mappedGroupId;
        }
        const linked = ownerName ? `Already linked to ${ownerName}` : "";
        const identity = row.mail || row.userPrincipalName || row.objectId;
        return {
          value: row.objectId,
          label: kind === "groups" && linked ? `${row.displayName} · ${linked}` : row.displayName,
          description: kind === "users"
            ? [identity, row.accountEnabled === false && "Disabled in Microsoft", linked].filter(Boolean).join(" · ")
            : identity,
          disabled: Boolean(owner && owner !== allowOwner),
        };
      }));
      if (signal.aborted) return [];
      choices.current = new Map(results.map(row => [row.objectId, row]));
      if (results.length === 20) {
        options.push({ value: "more-results", label: "Showing 20 results. Type more to narrow the search.", disabled: true });
      }
      return options;
    } catch {
      if (signal.aborted) return [];
      return [{ value: "search-failed", label: "Could not search the Microsoft directory. Try again.", icon: "alert-circle", disabled: true } satisfies ComboOption];
    }
  }, [attempt, cache, viewer, kind, allowOwner]);
  const detail = picked?.objectId === value ? picked.mail || picked.userPrincipalName || picked.objectId : null;
  return <div className="pt-directory-picker min-w-0">
    <Combobox aria-label={kind === "users" ? "Microsoft user" : "Microsoft security group"}
      placeholder={kind === "users" ? "Search Microsoft users…" : "Search Microsoft security groups…"}
      value={value || null} onChange={id => {
        const choice = id ? choices.current.get(id) ?? null : null;
        setPicked(choice);
        onChange(id ?? "", choice?.displayName ?? "");
      }}
      minQuery={2} debounceMs={300} loadOptions={loadOptions} disabled={disabled} />
    {detail && detail !== picked?.displayName ? <div className="mt-1 break-all wb-muted">
      {detail === picked?.objectId ? <span className="wb-num">{detail}</span> : detail}
    </div> : null}
    {picked?.objectId === value && picked.accountEnabled === false &&
      <Banner tone="warning" slim live>Disabled in Microsoft. Saving will immediately block this Broker account.</Banner>}
  </div>;
}

export function ConfirmDirectoryGroup({ objectId, name, members, onClose, onConfirm }: {
  objectId: string; name: string; members?: GroupMemberRecord[]; onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const { attempt } = useSession();
  const [list, setList] = useState<DirectoryMemberList | null>(null);
  const [readError, setReadError] = useState<"too-large" | "unavailable" | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    setList(null);
    setReadError(null);
    void attempt(session => brokerApi.directoryMembers(session, objectId, controller.signal)).then(
      result => { if (!controller.signal.aborted) setList(result); },
      failure => {
        if (!controller.signal.aborted) setReadError(
          failure instanceof ApiError && failure.reasonCode === "directory_too_large" ? "too-large" : "unavailable"
        );
      },
    );
    return () => controller.abort();
  }, [attempt, objectId]);
  async function save() {
    if (saving || (!list && !readError)) return;
    setSaveError(null);
    setSaving(true);
    try { await onConfirm(); } catch (failure) { setSaveError(errorMessage(failure)); setSaving(false); }
  }
  return <Modal open title="Confirm group link" description={name} size="lg" className="pt-directory-confirm" dismissible={!saving} onClose={onClose}
    onSubmit={() => void save()} footer={<>
      <Button onClick={onClose} disabled={saving}>Back</Button>
      <Button type="submit" variant="primary" disabled={!list && !readError} pending={saving}>Link group</Button>
    </>}>
    {list ? <>
      <p className="pt-prose">{list.count} {plural(list.count, "member")} in Microsoft</p>
      <DirectoryMembersTable list={list} members={members} preview />
    </> : readError === "too-large" ? (
      <Banner tone="warning">{DIRECTORY_LIMIT_MESSAGE} Linking it prevents manual additions, and membership cannot sync while the group exceeds either limit.</Banner>
    ) : readError ? (
      <Banner tone="danger" live>Microsoft could not return the member list. Choose Link group to continue without a preview.</Banner>
    ) : <p role="status">Reading members from Microsoft…</p>}
    <FormError error={saveError} />
  </Modal>;
}

const PREVIEW_ENTRA_LIMIT = 500;

export const DirectoryMembersTable = memo(function DirectoryMembersTable({ list, members = [], preview = false }: {
  list: DirectoryMemberList; members?: GroupMemberRecord[]; preview?: boolean;
}) {
  const memberships = new Map(members.map(member => [member.principalId, member.membership]));
  function isLocal(principalId: string | null) {
    const source = principalId ? memberships.get(principalId)?.source : null;
    return source === "local" || source === "local_and_microsoft";
  }
  // Keep the comparison complete for every local member, even at the end of a large group.
  let entraOnly = 0;
  const visible = preview
    ? list.members.filter(member => isLocal(member.principalId) || ++entraOnly <= PREVIEW_ENTRA_LIMIT)
    : list.members;
  const omitted = list.members.length - visible.length;
  const rows = visible.map(member => {
    let source = "Entra";
    if (isLocal(member.principalId)) source = "Both";
    else if (!preview && member.principalId && !memberships.get(member.principalId)) source = "Not in group";
    return {
      id: member.objectId, name: member.displayName, email: member.mail, principal: member.principalId,
      status: member.accountEnabled ? "Enabled" : "Disabled", source,
    };
  });
  if (preview) {
    const listed = new Set(rows.map(row => row.principal));
    for (const member of members) {
      if (listed.has(member.principalId) || !isLocal(member.principalId)) continue;
      rows.push({ id: `local:${member.principalId}`, name: member.displayName || member.principalId, email: member.email ?? null,
        principal: member.principalId, status: "—", source: "Local" });
    }
  }
  return <>
    {omitted > 0 && <p className="pt-prose">Showing all local members and the first {PREVIEW_ENTRA_LIMIT} Entra-only members. {omitted} more {plural(omitted, "member")} in Microsoft.</p>}
    <DataTable label={preview ? "Microsoft group preview" : "Members in Microsoft"} rows={rows} rowId={row => row.id}
      columns={[
        {key:"name",header:"Name",wrap:true,grow:1,cell:row=>row.name},
        {key:"email",header:"Email",wrap:true,grow:2,cell:row=>row.email},
        {key:"status",header:"Microsoft account",cell:row=>row.status === "Disabled" ? <Badge tone="danger">Disabled</Badge> : row.status},
        {key:"principal",header:"Broker account",cell:row=>row.principal
          ? <span className="pt-directory-account-id wb-num" title={row.principal}>{row.principal}</span>
          : "No Broker account"},
        {key:"source",header:"Membership",cell:row=>row.source === "Not in group" ? row.source : <Badge>{row.source}</Badge>},
      ]} />
  </>;
});
