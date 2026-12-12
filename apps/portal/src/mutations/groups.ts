// Administrator mutations on groups, their local members, and Microsoft group
// mappings. Mutations reject on failure; callers show the error.
import { useMemo } from "react";
import { useNavigate } from "react-router";
import { brokerApi } from "../api";
import { useToast } from "../workbench";
import { paths } from "../app/paths";
import { useSession } from "../app/session";
import { useModal } from "../app/modal";
import { usePortalInvalidation } from "../data/invalidation";
import type { GroupAccessKeyTypes, GroupAgentTokenIssuanceSetting, GroupRecord } from "../types";

export type GroupPatch = { displayName?: string | null; description?: string | null; status?: string; autoEnrollNewMicrosoftUsers?: boolean; agentTokenIssuance?: GroupAgentTokenIssuanceSetting; accessKeyTypes?: GroupAccessKeyTypes };
export type NewGroup = { groupId: string; externalGroupId?: string; displayName: string; description: string; autoEnrollNewMicrosoftUsers: boolean; agentTokenIssuance: GroupAgentTokenIssuanceSetting };

export function groupProfilePatch(group: Pick<GroupRecord, "displayName" | "description" | "autoEnrollNewMicrosoftUsers">, draft: Omit<NewGroup, "groupId" | "agentTokenIssuance">): GroupPatch {
  const patch: GroupPatch = {};
  if (draft.displayName !== (group.displayName ?? "")) patch.displayName = draft.displayName || null;
  if (draft.description !== (group.description ?? "")) patch.description = draft.description || null;
  if (draft.autoEnrollNewMicrosoftUsers !== group.autoEnrollNewMicrosoftUsers) patch.autoEnrollNewMicrosoftUsers = draft.autoEnrollNewMicrosoftUsers;
  return patch;
}

export function useGroupActions() {
  const { attempt } = useSession();
  const toast = useToast();
  const { setModal, confirm } = useModal();
  const invalidate = usePortalInvalidation();
  const navigate = useNavigate();

  return useMemo(() => {
    function refreshMembership() {
      invalidate.oauthConnections();
      invalidate.admin();
      invalidate.agentTokenOptions();
      // A group's access key types decide what its members may hold, the signed-in administrator included.
      invalidate.accessKeys();
      void invalidate.session();
    }

    async function create(input: NewGroup) {
      const groupId = input.groupId.trim();
      await attempt((current) =>
        brokerApi.adminCreateGroup(current, {
          groupId,
          ...(input.externalGroupId ? { externalGroupId: input.externalGroupId } : {}),
          displayName: input.displayName.trim() || undefined,
          description: input.description.trim() || undefined,
          autoEnrollNewMicrosoftUsers: input.autoEnrollNewMicrosoftUsers,
          agentTokenIssuance: input.agentTokenIssuance
        })
      );
      toast("Group created", { tone: "success" });
      setModal(null);
      refreshMembership();
      navigate(paths.group(groupId));
    }

    async function patch(groupId: string, change: GroupPatch) {
      const saved = await attempt((current) => brokerApi.adminPatchGroup(current, groupId, change));
      toast(change.status === "disabled" ? "Group disabled" : change.status === "active" ? "Group enabled" : "Group saved", { tone: "success" });
      refreshMembership();
      return saved;
    }

    function confirmDisable(groupId: string) {
      confirm({
        title: "Disable group?",
        body: `Grants that name ${groupId} stop applying to its members until it is enabled again. Memberships are kept. Automatic enrollment of new Microsoft users is paused while the group is disabled.`,
        confirmLabel: "Disable group",
        onConfirm: () => patch(groupId, { status: "disabled" })
      });
    }

    async function addMember(groupId: string, principalId: string) {
      await attempt((current) => brokerApi.adminAddGroupMember(current, groupId, principalId));
      toast("Member added", { tone: "success" });
      refreshMembership();
    }

    async function removeMember(groupId: string, principalId: string) {
      const removed = await attempt((current) => brokerApi.adminRemoveGroupMember(current, groupId, principalId));
      toast(
        removed.effectiveMembershipRemains
          ? "Local membership removed. Microsoft membership remains effective through its group mapping."
          : "Member removed",
        { tone: "success" }
      );
      refreshMembership();
    }

    function confirmRemoveMember(groupId: string, principalId: string) {
      confirm({ title: "Remove member?", body: `Remove ${principalId} from ${groupId}?`, confirmLabel: "Remove member", onConfirm: () => removeMember(groupId, principalId) });
    }

    async function refreshDirectory(groupId: string) {
      await attempt(current => brokerApi.refreshDirectoryGroup(current,groupId));
      refreshMembership();
    }

    async function createMapping(groupId: string, externalGroupId: string) {
      await attempt((current) => brokerApi.adminCreateExternalGroupBinding(current, groupId, externalGroupId));
      toast("Microsoft group mapping created", { tone: "success" });
      refreshMembership();
    }

    async function setMappingStatus(groupId: string, bindingId: string, status: "active" | "disabled") {
      await attempt((current) => brokerApi.adminPatchExternalGroupBinding(current, groupId, bindingId, status));
      toast(status === "active" ? "Microsoft group mapping enabled" : "Microsoft group mapping disabled", { tone: "success" });
      refreshMembership();
    }

    async function deleteMapping(groupId: string, bindingId: string) {
      await attempt((current) => brokerApi.adminDeleteExternalGroupBinding(current, groupId, bindingId));
      toast("Microsoft group mapping deleted", { tone: "success" });
      refreshMembership();
    }

    function confirmDeleteMapping(groupId: string, bindingId: string) {
      confirm({
        title: "Delete Microsoft group mapping?",
        body: "Future Microsoft logins will no longer receive this broker group through it.",
        confirmLabel: "Delete mapping",
        onConfirm: () => deleteMapping(groupId, bindingId)
      });
    }

    return { refreshDirectory, create, patch, confirmDisable, addMember, removeMember, confirmRemoveMember, createMapping, setMappingStatus, deleteMapping, confirmDeleteMapping };
  }, [attempt, toast, setModal, confirm, invalidate, navigate]);
}
