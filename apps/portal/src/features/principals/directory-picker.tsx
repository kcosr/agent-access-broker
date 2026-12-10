import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, brokerApi } from "../../api";
import { useSession } from "../../app/session";
import { FormError } from "../../components/form";
import { errorMessage } from "../../lib/helpers";
import type { DirectoryChoice, DirectoryMemberList, GroupMemberRecord } from "../../types";
import { Badge, Button, Combobox, DataTable, Modal } from "../../workbench";

export function DirectoryPicker({ kind, value, onChange, disabled, allowOwner }: {
  kind: "users" | "groups";
  value: string;
  onChange: (value: string, name: string) => void;
  disabled?: boolean;
  allowOwner?: string;
}) {
  const { attempt } = useSession();
  const choices = useRef(new Map<string, DirectoryChoice>());
  const [error, setError] = useState<string | null>(null);
  const [limited, setLimited] = useState(false);
  const loadOptions = useCallback(async (query: string, signal: AbortSignal) => {
    setError(null);
    setLimited(false);
    try {
      const { results } = await attempt(session => brokerApi.directorySearch(session, kind, query, signal));
      if (signal.aborted) return [];
      choices.current = new Map(results.map(row => [row.objectId, row]));
      setLimited(results.length === 20);
      return results.map(row => {
        const owner = row.linkedPrincipalId ?? row.mappedGroupId;
        return { value: row.objectId, label: row.displayName,
          description: owner ? `Already linked to ${owner}` : row.mail ?? row.userPrincipalName ?? row.objectId,
          disabled: Boolean(owner && owner !== allowOwner) };
      });
    } catch (failure) {
      if (!signal.aborted) setError(errorMessage(failure));
      return [];
    }
  }, [attempt, kind, allowOwner]);
  return <>
    <Combobox aria-label={kind === "users" ? "Microsoft user" : "Microsoft security group"}
      placeholder={kind === "users" ? "Search Microsoft users…" : "Search Microsoft security groups…"}
      value={value || null} onChange={id => onChange(id ?? "", choices.current.get(id ?? "")?.displayName ?? "")}
      minQuery={2} debounceMs={300} loadOptions={loadOptions} disabled={disabled} />
    {limited ? <p className="pt-prose">Showing 20 results. Type more to narrow the search.</p> : null}
    <FormError error={error} />
  </>;
}

export function ConfirmDirectoryGroup({ objectId, name, members = [], onClose, onConfirm }: {
  objectId: string; name: string; members?: GroupMemberRecord[]; onClose: () => void;
  onConfirm: () => Promise<void>;
}) {
  const { attempt } = useSession();
  const [list, setList] = useState<DirectoryMemberList | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    setList(null);
    setReadError(null);
    void attempt(session => brokerApi.directoryMembers(session, objectId, controller.signal)).then(
      result => { if (!controller.signal.aborted) setList(result); },
      failure => {
        if (!controller.signal.aborted) setReadError(failure instanceof ApiError && failure.reasonCode === "directory_too_large"
          ? "This group exceeds the 10,000-member limit. You can still link it."
          : `Could not preview members. You can still link this group. ${errorMessage(failure)}`);
      },
    );
    return () => controller.abort();
  }, [attempt, objectId]);
  const localMembers = new Map(members
    .filter(member => member.membership?.source === "local" || member.membership?.source === "local_and_microsoft")
    .map(member => [member.principalId, member]));
  const directoryMembers = list?.members ?? [];
  const listed = new Set(directoryMembers.map(member => member.principalId));
  const preview = directoryMembers.map(member => {
    const alsoLocal = member.principalId && localMembers.has(member.principalId);
    return {
      id: member.objectId, name: member.displayName, email: member.mail,
      principal: member.principalId ?? "No Broker account", status: member.accountEnabled ? "Enabled" : "Disabled",
      source: alsoLocal ? "Both" : "Entra",
    };
  });
  for (const member of localMembers.values()) {
    if (listed.has(member.principalId)) continue;
    preview.push({
      id: `local:${member.principalId}`, name: member.displayName || member.principalId, email: member.email ?? null,
      principal: member.principalId, status: "—", source: "Local",
    });
  }
  async function save() {
    if (saving || (!list && !readError)) return;
    setSaveError(null);
    setSaving(true);
    try { await onConfirm(); } catch (failure) { setSaveError(errorMessage(failure)); setSaving(false); }
  }
  return <Modal open title="Confirm Microsoft group" description={name} dismissible={!saving} onClose={onClose}
    onSubmit={() => void save()} footer={<>
      <Button onClick={onClose} disabled={saving}>Back</Button>
      <Button type="submit" variant="primary" disabled={!list && !readError} pending={saving}>Link group</Button>
    </>}>
    {list ? <>
      <p className="pt-prose">{list.count} members in Microsoft</p>
      <DataTable label="Microsoft group preview" rows={preview} rowId={row => row.id}
        columns={[
          {key:"person",header:"Name",cell:row=>row.name},
          {key:"mail",header:"Email",cell:row=>row.email},
          {key:"status",header:"Microsoft account",cell:row=>row.status},
          {key:"principal",header:"Broker account",cell:row=>row.principal},
          {key:"source",header:"Membership",cell:row=><Badge>{row.source}</Badge>},
        ]} />
    </> : readError ? <p className="pt-prose">{readError}</p> : <p role="status">Reading members from Microsoft…</p>}
    <FormError error={saveError} />
  </Modal>;
}
