// Runtime configuration reload.
import { useMemo } from "react";
import { ApiError, brokerApi } from "../api";
import { applicationTokensNotice } from "../lib/applications";
import { viewerKey } from "../lib/portal-queries";
import { useToast } from "../workbench";
import { isSessionFailure, useSession } from "../app/session";
import { useModal } from "../app/modal";
import { usePortalInvalidation } from "../data/invalidation";

export function useRuntimeActions() {
  const { attempt, session, getSession } = useSession();
  const viewer = viewerKey(session);
  const toast = useToast();
  const { confirm } = useModal();
  const invalidate = usePortalInvalidation();

  return useMemo(() => {
    async function reload() {
      const status = await attempt((current) => {
        // A CSRF refresh may have switched accounts since confirmation.
        if (viewerKey(current) !== viewer) throw new Error("The signed-in account changed. Review System again.");
        return brokerApi.adminConfigReload(current);
      }).catch((error: unknown) => {
        // A failed reload can still update Last reload. Keep the original error in the dialog.
        const authFailure = isSessionFailure(error) || (error instanceof ApiError && error.status === 403);
        const current = getSession();
        if (!authFailure && !current.passwordChangeRequired && viewerKey(current) === viewer) invalidate.runtime();
        throw error;
      });
      await invalidate.session();
      invalidate.admin();
      invalidate.console();
      invalidate.oauthConnections();
      // Access key types and usernames come from the configuration.
      invalidate.accessKeys();
      const tokens = applicationTokensNotice(status.applicationTokens);
      const reloaded = `Config reloaded · generation ${status.generation}`;
      if (!tokens) toast(reloaded, { tone: "success" });
      // The configuration is active either way; a failed token step is retried by the next reload.
      else toast(`${reloaded}. ${tokens.text}`, { tone: tokens.failed ? "error" : "success", duration: 8000 });
    }

    function confirmReload() {
      confirm({
        title: "Reload broker configuration?",
        body: "The broker validates the configuration on disk and switches to it if it is valid. In-flight requests finish on the current generation.",
        confirmLabel: "Reload config",
        tone: "primary",
        onConfirm: reload
      });
    }

    return { reload, confirmReload };
  }, [attempt, toast, confirm, invalidate, viewer, getSession]);
}
