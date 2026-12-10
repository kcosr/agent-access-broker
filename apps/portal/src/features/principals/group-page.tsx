import { ConfirmDirectoryGroup, DirectoryPicker } from "./directory-picker";
import { brokerApi } from "../../api";
import { canWriteAdmin } from "../../lib/capabilities";
import type { DirectoryMemberList } from "../../types";
import { issuanceSettingBlocker } from "../../lib/token-issuance-policy";
import { accessDraftPatch } from "../../lib/access-draft";
import { accessKeyTypeSettingBlocker } from "../../lib/access-keys";
import { useAccessDraft } from "./use-access-draft";
import { AccessDraftConflict, TokenIssuanceControls, useIssuanceRegistry } from "./token-issuance-controls";
import type { GroupAccessKeyTypes, GroupAgentTokenIssuanceSetting, GroupRecord } from "../../types";
import { GroupAccessKeyTypeChecks } from "./access-key-type-settings";
import { AdminButton, AdminForm, AdminIconButton } from "../../components/admin-access";
// Admin › Principals › a group: header and URL-driven tabs (Overview,
// Members, Grants, and Microsoft mappings when Microsoft sign-in is configured).
import { useEffect, useState, type ReactNode } from "react";
import { useLocation, useParams } from "react-router";
import type { ExternalGroupBinding, GroupDetail, GroupMemberRecord } from "../../types";
import { errorMessage, identityDisplayName, principalIdentityLabel } from "../../lib/helpers";
import { urlParam, urlStateSearch, useUrlState } from "../../lib/url-state";
import { sortRows } from "../../lib/table-sort";
import { MembershipSource } from "./principal-groups";
import { GroupEnrollmentCheckbox } from "./group-enrollment";
import {
  Badge,
  Banner,
  Button,
  Combobox,
  type DataColumn,
  DataTable,
  EmptyState,
  ErrorState,
  findRowTarget,
  IconButton,
  Input,
  KeyValue,
  LinkTabs,
  List,
  Main,
  PageHeader,
  plural,
  SettingsPage,
  SettingsRow,
  SettingsSection,
  SkeletonBlock,
  StateCell,
  Textarea,
  Time,
  Toolbar,
  ToolbarRow,
  ToolbarSummary,
  useToast
} from "../../workbench";
import { FormError } from "../../components/form";
import { useActionRunner } from "../../app/actions";
import { paths, type GroupTab } from "../../app/paths";
import { useSession } from "../../app/session";
import { PortalPage } from "../../app/top-bar";
import { NotFoundPage } from "../../app/gate";
import {
  useAdminAccessKeyTypes,
  useAdminGroup,
  useAdminPrincipals,
  useConfigStatus,
  useExternalGroupBindings,
  usePolicyCatalog,
  usePolicyGrants,
  usePolicyStatus,
  writeAuthorities
} from "../../data/queries";
import { groupProfilePatch, useGroupActions } from "../../mutations/groups";
import { GrantDrawer } from "../policies/policies-page";
import { GrantReferences, GrantReferencesToolbar, referenceRows } from "./policy-references";

const GRANT_STATE = { grant: urlParam.text() };
const MEMBER_STATE = { sort: urlParam.sort(["name", "id"]) };

export function GroupPage() {
  const { session } = useSession();
  const { groupId = "", tab = "overview" } = useParams();
  const query = useAdminGroup(groupId);
  const microsoft = Boolean(session.loginOptions?.microsoft?.enabled);
  const tabs: GroupTab[] = ["overview", "members", "grants", ...(microsoft ? (["microsoft"] as const) : [])];
  if (!tabs.includes(tab as GroupTab)) return <NotFoundPage />;
  if (query.isPending || !query.data || (query.isError && tab !== "overview")) {
    return (
      <PortalPage>
        <Main label="Group">
          <List>
            {query.isPending ? (
              <SkeletonBlock lines={6} />
            ) : query.isError && !/not.found|404/i.test(String(query.error)) ? (
              <ErrorState error={query.error} onRetry={() => void query.refetch()} retrying={query.isFetching} />
            ) : (
              <EmptyState
                icon="users"
                title="Group not found"
                actions={
                  <Button href={paths.principals("groups")} icon="arrow-left">
                    Back to groups
                  </Button>
                }
              >
                {groupId} does not exist.
              </EmptyState>
            )}
          </List>
        </Main>
      </PortalPage>
    );
  }
  const props = { group: query.data, tab: tab as GroupTab, tabs };
  if (tab === "members") return <MembersTab {...props} />;
  if (tab === "grants") return <GrantsTab {...props} />;
  if (tab === "microsoft") return <MicrosoftTab key={groupId} {...props} />;
  return <OverviewTab {...props} />;
}

type TabProps = { group: GroupDetail; tab: GroupTab; tabs: GroupTab[] };

const TAB_LABEL: Record<GroupTab, string> = { overview: "Overview", members: "Members", grants: "Grants", microsoft: "Microsoft mappings" };

function GroupFrame({ group, tab, tabs, toolbar, drawer, tint = false, children }: TabProps & { toolbar?: ReactNode; drawer?: ReactNode; tint?: boolean; children: ReactNode }) {
  const groups = useGroupActions();
  const { groupWritesEnabled } = writeAuthorities(useConfigStatus().data);
  const runner = useActionRunner();
  const name = identityDisplayName(group.displayName);
  const active = group.status === "active";
  const grantCount = referenceRows(group.policyReferenceSections).length;
  return (
    <PortalPage drawer={drawer}>
      <Main
        label={name || group.groupId}
        tint={tint}
        toolbar={
          <PageHeader
            back={{ href: paths.principals("groups"), label: "Groups" }}
            title={name || group.groupId}
            meta={
              <>
                <Badge variant="outline">Group</Badge>
                <Badge tone={active ? "success" : "muted"} variant="dot">
                  {group.status}
                </Badge>
                <span className="wb-num">{group.groupId}</span>
                <span className="wb-sep">·</span>
                <span>
                  {group.memberCount} {plural(group.memberCount, "member")}
                </span>
              </>
            }
            actions={
              <>
                {/* The Grants tab has its own Create grant in its toolbar. */}
                {tab !== "grants" ? (
                  <AdminButton
                    icon="plus"
                    href={paths.grantNew({ subject: `group:${group.groupId}`, returnTo: paths.group(group.groupId, "grants") })}
                  >
                    Create grant
                  </AdminButton>
                ) : null}
                <AdminButton
                  variant={active ? "danger-ghost" : "default"}
                  icon={active ? "pause" : "play"}
                  disabled={!groupWritesEnabled}
                  pending={runner.isPending("status")}
                  onClick={() => (active ? groups.confirmDisable(group.groupId) : void runner.run("status", () => groups.patch(group.groupId, { status: "active" })))}
                >
                  {active ? "Disable" : "Enable"}
                </AdminButton>
              </>
            }
          >
            <LinkTabs
              label="Group sections"
              items={tabs.map((item) => ({
                href: paths.group(group.groupId, item),
                label: TAB_LABEL[item],
                current: item === tab,
                count: item === "members" ? group.memberCount : item === "grants" ? grantCount : undefined
              }))}
            />
          </PageHeader>
        }
        header={toolbar}
      >
        {children}
      </Main>
    </PortalPage>
  );
}

function OverviewTab(props: TabProps) {
  const { group } = props;
  const groups = useGroupActions();
  const config = useConfigStatus().data;
  const directory = config?.microsoftDirectory?.enabled;
  const managedMembers = directory && group.linked;
  const { groupWritesEnabled, identityAuthority } = writeAuthorities(config);
  const [displayName, setDisplayName] = useState(group.displayName ?? "");
  const [description, setDescription] = useState(group.description ?? "");
  const [autoEnrollNewMicrosoftUsers, setAutoEnrollNewMicrosoftUsers] = useState(group.autoEnrollNewMicrosoftUsers);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    setDisplayName(group.displayName ?? "");
    setDescription(group.description ?? "");
    setAutoEnrollNewMicrosoftUsers(group.autoEnrollNewMicrosoftUsers);
  }, [group.groupId, group.displayName, group.description, group.autoEnrollNewMicrosoftUsers]);
  const patch = groupProfilePatch(group, { displayName, description, autoEnrollNewMicrosoftUsers });
  const dirty = Object.keys(patch).length > 0;
  return (
    <GroupFrame {...props} tint>
      <SettingsPage>
        {!groupWritesEnabled && identityAuthority !== "unknown" ? (
          <Banner tone="warning" slim>
            Group writes are unavailable while identity authority is {identityAuthority}.
          </Banner>
        ) : null}
        <SettingsSection title="Profile">
          <AdminForm
            onSubmit={async (event) => {
              event.preventDefault();
              if (!dirty) return;
              setPending(true);
              setError(null);
              try {
                await groups.patch(group.groupId, patch);
              } catch (failure) {
                setError(errorMessage(failure));
              } finally {
                setPending(false);
              }
            }}
          >
            <SettingsRow label="Group ID" help="The stable identifier grants refer to.">
              <span className="wb-num">{group.groupId}</span>
            </SettingsRow>
            <SettingsRow label="Display name">
              <Input className="flex-1" value={displayName} onChange={(event) => setDisplayName(event.target.value)} disabled={!groupWritesEnabled} />
            </SettingsRow>
            <SettingsRow label="Description" alignTop>
              <Textarea className="flex-1" rows={3} value={description} onChange={(event) => setDescription(event.target.value)} disabled={!groupWritesEnabled} />
            </SettingsRow>
            <SettingsRow label="Microsoft enrollment" group alignTop>
              <GroupEnrollmentCheckbox directory={Boolean(directory)} linked={Boolean(managedMembers)} checked={autoEnrollNewMicrosoftUsers}
                onChange={(event) => setAutoEnrollNewMicrosoftUsers(event.target.checked)} disabled={!groupWritesEnabled || (Boolean(managedMembers) && !autoEnrollNewMicrosoftUsers)} paused={group.autoEnrollNewMicrosoftUsers && group.status !== "active"} />
            </SettingsRow>
            <FormError error={error} />
            <div className="wb-settings-actions">
              <AdminButton type="submit" variant="primary" disabled={!groupWritesEnabled || !dirty} pending={pending}>
                Save group
              </AdminButton>
            </div>
          </AdminForm>
        </SettingsSection>
        <GroupTokenIssuance key={group.groupId} group={group} enabled={groupWritesEnabled} identityAuthority={identityAuthority} />
        <SettingsSection title="History">
          <KeyValue
            items={[
              { label: "Members", value: group.memberCount },
              group.createdAt ? { label: "Created", value: <><Time value={group.createdAt} format="datetime" />{group.createdBy ? <span className="wb-muted"> by {group.createdBy}</span> : null}</> } : null,
              group.updatedAt ? { label: "Updated", value: <><Time value={group.updatedAt} format="datetime" />{group.updatedBy ? <span className="wb-muted"> by {group.updatedBy}</span> : null}</> } : null
            ]}
          />
        </SettingsSection>
      </SettingsPage>
    </GroupFrame>
  );
}

function MembersTab(props: TabProps) {
  const { group } = props;
  const groups = useGroupActions();
  const principals = useAdminPrincipals().data ?? [];
  const config = useConfigStatus().data;
  const directory = config?.microsoftDirectory?.enabled;
  const managedMembers = directory && group.linked;
  const { groupWritesEnabled, identityAuthority } = writeAuthorities(config);
  const [member, setMember] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [state, setState] = useUrlState(MEMBER_STATE);
  const memberName = (item: GroupMemberRecord) => identityDisplayName(item.displayName) || item.principalId;
  const members = sortRows(
    group.members,
    state.sort,
    (item, key) => (key === "id" ? item.principalId : memberName(item)),
    (a, b) => memberName(a).localeCompare(memberName(b)) || a.principalId.localeCompare(b.principalId)
  );
  const columns: DataColumn<GroupMemberRecord>[] = [
    {
      key: "status",
      header: "Status",
      cell: (item) => {
        const status = item.status ?? "active";
        return <StateCell label={status === "active" ? "Active" : status[0]!.toUpperCase() + status.slice(1)} tone={status === "active" ? "success" : "muted"} quiet={status === "active"} />;
      }
    },
    { key: "name", header: "Name", primary: true, sortable: true, truncate: true, minWidth: "16ch", cell: memberName },
    { key: "id", header: "Principal ID", sortable: true, priority: 2, truncate: true, minWidth: "12ch", className: "wb-cell-mono", cell: (item) => item.principalId },
    {
      key: "kind",
      header: "Kind",
      priority: 3,
      cell: (item) => (item.kind === "service_account" ? "Service account" : item.kind === "system" ? "System" : "User")
    },
    { key: "email", header: "Email", priority: 4, truncate: true, minWidth: "12ch", cell: (item) => item.email ?? "" },
    ...(!directory || group.linked ? [
      { key: "source", header: "Source", cell: (item: GroupMemberRecord) => <MembershipSource membership={item.membership} directory={directory} /> }
    ] : []),
    {
      key: "added",
      header: "Added",
      priority: 3,
      cell: (item) => (item.membership?.local ? <Time value={item.membership.local.addedAt} /> : null)
    },
    {
      key: "remove",
      header: <span className="wb-sr-only">Row actions</span>,
      className: "wb-cell-actions",
      cell: (item) =>
        item.membership?.local ? (
          <div className="wb-row-actions">
            <AdminIconButton
              size="sm"
              icon="x"
              label={`Remove ${item.principalId}`}
              disabled={!groupWritesEnabled}
              onClick={() => groups.confirmRemoveMember(group.groupId, item.principalId)}
            />
          </div>
        ) : null
    }
  ];
  const local = new Set(group.members.filter((item) => item.membership?.local).map((item) => item.principalId));
  const available = principals.filter((principal) => !local.has(principal.principalId));
  const toolbar = (
    <Toolbar>
      <ToolbarRow>
        {managedMembers ? <span>Microsoft manages new members of this group. Existing local members can be removed.</span> : <AdminForm
          className="flex flex-1 flex-wrap items-center gap-2"
          onSubmit={async (event) => {
            event.preventDefault();
            if (!member) return;
            setPending(true);
            setError(null);
            try {
              await groups.addMember(group.groupId, member);
              setMember(null);
            } catch (failure) {
              setError(errorMessage(failure));
            } finally {
              setPending(false);
            }
          }}
        >
          <div className="w-full max-w-72">
            <Combobox
              aria-label="Principal to add"
              placeholder={groupWritesEnabled ? "Add a member…" : `Read-only under ${identityAuthority} identity authority`}
              value={member}
              onChange={setMember}
              allowCustom
              disabled={!groupWritesEnabled}
              options={available.map((principal) => ({ value: principal.principalId, label: principalIdentityLabel(principal.principalId, principal.displayName || principal.email) }))}
            />
          </div>
          <AdminButton type="submit" icon="plus" disabled={!member} pending={pending}>
            Add member
          </AdminButton>
          <FormError error={error} />
        </AdminForm>}
        <ToolbarSummary>
          <b>{group.members.length}</b> {plural(group.members.length, "member")}
        </ToolbarSummary>
      </ToolbarRow>
    </Toolbar>
  );
  return (
    <GroupFrame {...props} toolbar={toolbar}>
      <List full>
        <DataTable
          label="Members"
          rows={members}
          rowId={(item) => item.principalId}
          columns={columns}
          rowHref={(item) => paths.principal(item.principalId)}
          rowDim={(item) => Boolean(item.status && item.status !== "active")}
          sort={state.sort}
          onSortChange={(sort) => setState({ sort })}
          cursorResetKey={`${state.sort?.key ?? ""}:${state.sort?.dir ?? ""}`}
          empty={<EmptyState compact icon="users" title="No members" />}
          bleed
        />
      </List>
    </GroupFrame>
  );
}

function GrantsTab(props: TabProps) {
  const { group } = props;
  const catalog = usePolicyCatalog().data ?? null;
  const grants = usePolicyGrants();
  const status = usePolicyStatus().data;
  const location = useLocation();
  const [state, setState] = useUrlState(GRANT_STATE);
  const open = state.grant ? grants.data?.find((grant) => grant.grantRef === state.grant) ?? null : null;
  const count = referenceRows(group.policyReferenceSections).length;
  return (
    <GroupFrame
      {...props}
      toolbar={<GrantReferencesToolbar subject={`group:${group.groupId}`} writable={Boolean(status?.writable)} policyAuthority={status?.policyAuthority ?? "unknown"} count={count} />}
      drawer={
        open ? (
          <GrantDrawer
            grant={open}
            catalog={catalog}
            onClose={() => setState({ grant: "" }, { history: "push" })}
            returnFocus={() => findRowTarget(open.grantRef)}
            writableAuthority={Boolean(status?.writable)}
          />
        ) : null
      }
    >
      <List full>
        <GrantReferences
          sections={group.policyReferenceSections}
          grants={grants.data ?? []}
          catalog={catalog}
          writable={Boolean(status?.writable)}
          grantHref={(grantRef) => `${location.pathname}${urlStateSearch(GRANT_STATE, location.search, { grant: state.grant === grantRef ? "" : grantRef })}`}
          openGrant={state.grant || null}
          onFollow={(grantRef) => setState({ grant: grantRef }, { history: "replace" })}
        />
      </List>
    </GroupFrame>
  );
}

function mappingErrorMessage(binding: ExternalGroupBinding, admin: boolean) {
  switch (binding.directoryError) {
    case "directory_unavailable": {
      const retry = binding.status !== "active" ? "Refreshes resume when this mapping is enabled."
        : admin ? "It will retry automatically, or you can press Refresh now."
        : "It will retry automatically.";
      return `The last refresh could not reach Microsoft. ${retry}`;
    }
    case "directory_object_not_found":
      return "Microsoft could not find this group during the last refresh. Check that the object ID matches a group in Entra.";
    case "directory_not_security_group":
      return "Microsoft reported that this group is not a security group. Check its type in Entra and link a security group.";
    case "directory_too_large":
      return "The last refresh exceeded the 10,000-member limit. Reduce the group’s membership in Entra or link a smaller security group.";
    default:
      return "The directory refresh failed.";
  }
}

function MicrosoftTab(props: TabProps) {
  const { group } = props;
  const groups = useGroupActions();
  const config = useConfigStatus().data;
  const { groupWritesEnabled, identityAuthority } = writeAuthorities(config);
  const bindings = useExternalGroupBindings(group.groupId, identityAuthority === "managed");
  const {session, attempt} = useSession();
  const directory = config?.microsoftDirectory?.enabled;
  const admin = canWriteAdmin(session);
  const memberSources = new Map(group.members.map((member) => [member.principalId, member.membership]));
  const [live, setLive] = useState<DirectoryMemberList | null>(null);
  const runner = useActionRunner();
  const toast = useToast();
  const [objectId, setObjectId] = useState("");
  const [directoryName, setDirectoryName] = useState("");
  const [confirming, setConfirming] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const rows: ExternalGroupBinding[] = bindings.data ?? [];
  const toolbar = admin ? (
    <Toolbar>
      <ToolbarRow>
        <AdminForm
          className="flex flex-1 flex-wrap items-start gap-2"
          onSubmit={async (event) => {
            event.preventDefault();
            if (!objectId.trim()) return;
            if (directory) { setConfirming(true); return; }
            setPending(true);
            setError(null);
            try {
              await groups.createMapping(group.groupId, objectId.trim());
              setObjectId("");
            } catch (failure) {
              setError(errorMessage(failure));
            } finally {
              setPending(false);
            }
          }}
        >
          {directory ? <div className="min-w-0 w-full max-w-md">
            <DirectoryPicker kind="groups" value={objectId} disabled={!groupWritesEnabled} onChange={(id,name) => { setObjectId(id); setDirectoryName(name); }} />
          </div> : <Input
            mono
            className="w-full max-w-80"
            aria-label="Microsoft Group Object ID"
            placeholder="00000000-0000-0000-0000-000000000000"
            value={objectId}
            onChange={(event) => setObjectId(event.target.value)}
            disabled={!groupWritesEnabled}
          />}
          <AdminButton type="submit" icon="plus" disabled={!groupWritesEnabled || !objectId.trim()} pending={pending}>
            Create mapping
          </AdminButton>
          <FormError error={error} />
        </AdminForm>
      </ToolbarRow>
    </Toolbar>
  ) : null;
  return (
    <GroupFrame {...props} toolbar={toolbar}>
      <div className={directory ? "pt-header-banners pt-mapping-banners" : "pt-header-banners"}>
        <Banner tone={directory ? "info" : "warning"} slim actions={directory && admin && rows.some(binding => binding.status === "active") ? (
          <AdminButton pending={runner.isPending("refresh")} onClick={() => void runner.run("refresh", async () => {
            await groups.refreshDirectory(group.groupId);
            setLive(null);
          })}>Refresh now</AdminButton>
        ) : null}>
          {directory ? "The directory refresh updates membership for enabled mappings." : "Enabling a mapping lets future eligible Microsoft sign-ins receive this broker group and its existing grants."}
        </Banner>
        {group.autoEnrollNewMicrosoftUsers && rows.length > 0 ? (
          <Banner tone="warning" slim>
            {directory ? "Automatic local enrollment is ignored while this group has a Microsoft mapping." : "Automatic enrollment also gives eligible accounts local membership in this group once at their first successful Microsoft sign-in, including prepared accounts. That local membership survives loss or expiry of Microsoft group membership."}
          </Banner>
        ) : null}
      </div>
      <List full>
        {identityAuthority !== "managed" ? (
          <EmptyState icon="users" title="Mappings need managed identity">
            Microsoft group mappings are available when identity authority is managed.
          </EmptyState>
        ) : (
          <DataTable
            label="Microsoft group mappings"
            className={directory ? "pt-directory-mappings" : undefined}
            rows={rows}
            rowId={(binding) => binding.bindingId}
            columns={[
              {
                key: "status",
                header: "Status",
                cell: (binding) => <StateCell label={binding.status === "active" ? "Active" : "Disabled"} tone={binding.status === "active" ? "success" : "muted"} quiet={binding.status === "active"} />
              },
              {
                key: "object",
                header: directory ? "Microsoft group" : "Microsoft group Object ID",
                primary: true,
                wrap: Boolean(directory),
                cell: (binding) => <div className="grid gap-1">
                  {directory && binding.directoryName ? <strong>{binding.directoryName}</strong> : null}
                  <span className="wb-cell-mono">{binding.externalGroupId}</span>
                  {directory ? <span className="wb-muted">{binding.directoryRefreshedAt
                    ? <>Last successful refresh <Time value={binding.directoryRefreshedAt} /></>
                    : "No successful refresh yet."}</span> : null}
                  {directory && binding.directoryError ? <span className="pt-error" title={binding.directoryError}>
                    {mappingErrorMessage(binding, admin)}
                  </span> : null}
                </div>
              },
              {
                key: "updated",
                header: "Updated",
                priority: 2,
                cell: (binding) => <Time value={binding.updatedAt} />
              },
              { key: "by", header: "By", priority: 3, truncate: true, minWidth: "10ch", cell: (binding) => binding.updatedBy },
              {
                key: "row-actions",
                header: <span className="wb-sr-only">Row actions</span>,
                className: "wb-cell-actions",
                cell: (binding) => (
                  <span className="wb-btn-group">
                    {directory && admin ? (
                      <AdminButton size="sm" pending={runner.isPending("members")} onClick={() => void runner.run("members", async () => {
                        setLive(null);
                        setLive(await attempt(current => brokerApi.directoryMembers(current, binding.externalGroupId)));
                      })}>Members in Microsoft</AdminButton>
                    ) : null}
                    <IconButton
                      size="sm"
                      icon="copy"
                      label={`Copy Microsoft group Object ID ${binding.externalGroupId}`}
                      onClick={() => void navigator.clipboard.writeText(binding.externalGroupId).then(() => toast("Object ID copied"))}
                    />
                    <AdminButton
                      size="sm"
                      disabled={!groupWritesEnabled}
                      pending={runner.isPending(binding.bindingId)}
                      onClick={() =>
                        void runner.run(binding.bindingId, () => groups.setMappingStatus(group.groupId, binding.bindingId, binding.status === "active" ? "disabled" : "active"))
                      }
                    >
                      {binding.status === "active" ? "Disable" : "Enable"}
                    </AdminButton>
                    <AdminIconButton
                      size="sm"
                      icon="trash"
                      label={`Delete mapping ${binding.externalGroupId}`}
                      title={binding.status === "active" ? "Disable before deleting" : "Delete mapping"}
                      disabled={!groupWritesEnabled || binding.status === "active"}
                      onClick={() => groups.confirmDeleteMapping(group.groupId, binding.bindingId)}
                    />
                  </span>
                )
              }
            ]}
            rowDim={(binding) => binding.status !== "active"}
            loading={bindings.isPending || (bindings.isError && bindings.isFetching)}
            error={
              bindings.isError ? (
                <ErrorState compact title="Couldn’t load Microsoft mappings" error={bindings.error} onRetry={() => void bindings.refetch()} retrying={bindings.isFetching} />
              ) : undefined
            }
            empty={
              <EmptyState compact icon="link" title="No Microsoft group mappings">
                {admin ? directory ? "Pick a Microsoft security group to create a mapping." : "Create a mapping with a Microsoft group Object ID." : null}
              </EmptyState>
            }
            bleed
          />
        )}
      </List>
      {confirming && directory && admin && <ConfirmDirectoryGroup objectId={objectId} name={directoryName} members={group.members}
        onClose={() => setConfirming(false)} onConfirm={async () => {
          await groups.createMapping(group.groupId, objectId);
          setConfirming(false); setObjectId(""); setLive(null);
        }} />}
      {live && directory && admin ? <List full><SettingsSection title={`Members in Microsoft · ${live.group.displayName} (${live.count})`}
        actions={<IconButton icon="x" label="Close Members in Microsoft" onClick={() => setLive(null)} />}>
        <DataTable label="Members in Microsoft" rows={live.members} rowId={row=>row.objectId}
          columns={[
            {key:"name",header:"Name",cell:row=>row.displayName},
            {key:"email",header:"Email",cell:row=>row.mail},
            {key:"status",header:"Microsoft account",cell:row=>row.accountEnabled ? "Enabled" : "Disabled"},
            {key:"source",header:"Membership",cell:row=>{
              if (!row.principalId) return "No Broker account";
              const membership = memberSources.get(row.principalId);
              if (!membership) return "Not in group";
              return <Badge>{membership.source === "local" || membership.source === "local_and_microsoft" ? "Both" : "Entra"}</Badge>;
            }}
          ]}/>
      </SettingsSection></List> : null}
    </GroupFrame>
  );
}

function GroupTokenIssuance({ group, enabled, identityAuthority }: { group: GroupRecord; enabled: boolean; identityAuthority: string }) {
  const actions = useGroupActions();
  const directory = useConfigStatus().data?.microsoftDirectory?.enabled;
  // The access key types this group allows, while a type is configured; saved with token issuance.
  // A failed read shows its error, never choices from a stale list.
  const types = useAdminAccessKeyTypes();
  const keyTypes = types.isError ? [] : types.data ?? [];
  const keysShown = keyTypes.length > 0 && Boolean(group.accessKeyTypes);
  const fields = (value: GroupRecord) => ({ agentTokenIssuance: value.agentTokenIssuance, ...(keysShown && value.accessKeyTypes ? { accessKeyTypes: value.accessKeyTypes } : {}) });
  const draft = useAccessDraft(fields(group));
  const record = useAdminGroup(group.groupId);
  const registry = useIssuanceRegistry();
  const policyError = issuanceSettingBlocker(draft.value.agentTokenIssuance, registry.contexts);
  const keyTypeError = keysShown && draft.value.accessKeyTypes ? accessKeyTypeSettingBlocker(draft.value.accessKeyTypes, group.accessKeyTypes, keyTypes) : null;
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  return <SettingsSection title="Token issuance" description="Disabled does not override permission from another group. A user’s explicit setting wins.">
    {enabled ? <AdminForm onSubmit={async (event) => {
      event.preventDefault();
      if (pending || policyError || keyTypeError || draft.conflicts.length || !draft.changed) return;
      setPending(true); setError(null);
      try {
        const refreshed = await record.refetch({ throwOnError: true });
        if (!refreshed.data) throw new Error("Current group settings are unavailable.");
        const current = draft.refresh(fields(refreshed.data));
        if (current.conflicts.length) throw new Error("Review the changed saved settings before saving.");
        const patch = accessDraftPatch(current);
        if (Object.keys(patch).length) {
          const saved = await actions.patch(group.groupId, patch);
          draft.committed(fields(saved));
        }
      }
      // A refused save may name a type a reload elsewhere removed: reading the list again shows it for removal.
      catch (failure) { setError(errorMessage(failure)); void registry.query.refetch(); void record.refetch(); if (keysShown) void types.refetch(); } finally { setPending(false); }
    }}>
      <SettingsRow label="Agent token issuance" alignTop help={group.status !== "active" ? "This group’s contribution is inactive while the group is disabled. Its setting is retained." : "The most permissive active group contributes the inherited permission."}>
        <TokenIssuanceControls group value={draft.value.agentTokenIssuance} registry={registry} disabled={pending} onChange={(value) => draft.edit({ ...draft.value, agentTokenIssuance: value as GroupAgentTokenIssuanceSetting })} />
      </SettingsRow>
      {types.isError ? (
        <SettingsRow label="Access key types" group alignTop>
          <ErrorState compact title="Couldn’t load access key types" error={types.error} onRetry={() => void types.refetch()} retrying={types.isFetching} />
        </SettingsRow>
      ) : keysShown && draft.value.accessKeyTypes ? (
        <SettingsRow label="Access key types" group alignTop help={directory ? "A group can allow a type. Local and Microsoft-linked membership both count." : "A group allows a type or says nothing about it; it cannot deny one. Only local membership, held in the broker, counts: membership that comes only from a Microsoft group mapping does not."}>
          <div className="wb-form-stack">
            <GroupAccessKeyTypeChecks types={keyTypes} value={draft.value.accessKeyTypes as GroupAccessKeyTypes} saved={group.accessKeyTypes!} disabled={pending} onChange={(value) => draft.edit({ ...draft.value, accessKeyTypes: value })} />
            <p className="wb-field-hint">A member may hold a type when any of their groups allows it, unless their own account says Allow or Deny. Unticking a type stops members left without permission from using it through their existing keys.</p>
          </div>
        </SettingsRow>
      ) : null}
      <AccessDraftConflict conflict={draft.conflicts.length > 0} kept={draft.kept} discard={() => { draft.discard(); setError(null); }} keep={() => { draft.keep(); setError(null); }} />
      {record.isError ? <ErrorState compact title="Couldn’t refresh saved group settings" error={record.error} onRetry={() => void record.refetch()} /> : null}
      <FormError error={error} />
      <div className="wb-settings-actions"><AdminButton type="submit" variant="primary" pending={pending} disabled={!draft.changed || draft.conflicts.length > 0 || Boolean(policyError) || Boolean(keyTypeError)}>Save token issuance</AdminButton></div>
    </AdminForm> : <p className="pt-prose">Group token issuance is unavailable under {identityAuthority} identity authority.</p>}
  </SettingsSection>;
}
