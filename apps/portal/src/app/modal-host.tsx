// Renders the open app-wide modal with the data and mutations it needs.
import type { ModalState } from "../app-types";
import { tokenExecutionContextsSummary } from "../lib/helpers";
import { Chip, ConfirmDialog, KeyValue, Time } from "../workbench";
import { SecretRevealModal } from "../components/secret-reveal";
import { useManagementTokenActions } from "../mutations/tokens";
import { ManagementTokenModal } from "../features/tokens/management-token-modal";
import { TokenBoundary } from "../features/tokens/token-boundary";
import { McpSetup, tokenMcpUrl } from "../features/tokens/mcp-setup";
import { CreateGroupModal, CreatePrincipalModal } from "../features/principals/create-modals";
import { AssignManagerModal } from "../features/policies/assign-manager-modal";
import { useModal } from "./modal";

export function ModalHost() {
  const { modal } = useModal();
  return modal ? <OpenModal modal={modal} /> : null;
}

function OpenModal({ modal }: { modal: Exclude<ModalState, null> }) {
  const { closeModal, setModal } = useModal();
  switch (modal.type) {
    case "managementToken":
      return <ManagementTokenIssue modal={modal} />;
    case "createPrincipal":
      return <CreatePrincipalModal kind={modal.kind} onClose={closeModal} />;
    case "createGroup":
      return <CreateGroupModal onClose={closeModal} />;
    case "assignManager":
      return <AssignManagerModal service={modal.service} onClose={closeModal} />;
    case "passwordReveal":
      return (
        <SecretRevealModal
          title={modal.action === "created" ? "User created" : modal.action === "enabled" ? "Local password sign-in enabled" : "Local password reset"}
          secretLabel="Temporary password"
          secret={modal.password}
          onClose={() => { closeModal(); modal.afterClose?.(); }}
          details={
            <KeyValue
              items={[
                { label: "Principal", value: <span className="wb-num">{modal.principalId}</span> },
                { label: "Next local sign-in", value: "Must change this password" }
              ]}
            />
          }
        />
      );
    case "reveal": {
      const mcpUrl = tokenMcpUrl(modal.record, modal.options);
      return (
        <SecretRevealModal
          title="Token created"
          secretLabel="Token"
          secret={modal.token}
          onClose={closeModal}
          size={mcpUrl ? "lg" : "md"}
          details={
            <>
              <KeyValue
                items={[
                  { label: "Owner", value: <span className="wb-num">{modal.principalId ?? modal.record.principalId}</span> },
                  { label: "Token class", value: <span className="wb-num">{modal.record.tokenClass}</span> },
                  { label: "Token ID", value: <span className="wb-num">{modal.record.tokenId}</span> },
                  { label: "Expires", value: modal.record.expiresAt ? <Time value={modal.record.expiresAt} format="datetime" /> : "Never" },
                  modal.record.tokenClass === "agent_invoke"
                    ? { label: "Contexts", value: <span className="wb-mono">{tokenExecutionContextsSummary(modal.record, modal.options?.executionContexts)}</span> }
                    : null
                ]}
              />
              {modal.record.tokenClass === "agent_invoke" ? (
                <TokenBoundary record={modal.record} options={modal.options} contexts={false} />
              ) : null}
            </>
          }
        >
          {mcpUrl ? <McpSetup url={mcpUrl} token={modal.token} /> : null}
        </SecretRevealModal>
      );
    }
    case "accessKeyReveal":
      return (
        <SecretRevealModal
          // Another key never inherits this dialog's state, such as Copied.
          key={modal.record.keyId}
          title="Access key created"
          secretLabel="Access key"
          secret={modal.key}
          onClose={closeModal}
          details={
            <KeyValue
              labelWidth={120}
              items={[
                { label: "Owner", value: modal.ownerName === modal.record.principalId ? <span className="wb-num">{modal.record.principalId}</span> : <>{modal.ownerName} <span className="wb-num wb-muted">{modal.record.principalId}</span></> },
                { label: "Gives access to", value: <span className="wb-inline pt-key-pills pt-key-pills--wrap">{modal.typeLabels.map((item) => <Chip key={item.id}>{item.label}</Chip>)}</span> },
                { label: "Key ID", value: <span className="wb-num">{modal.record.keyId}</span> },
                { label: "Username", value: <span className="wb-mono">{modal.username}</span> },
                { label: "Expires", value: modal.record.expiresAt === null ? "Never" : <Time value={modal.record.expiresAt} format="datetime" /> }
              ]}
            />
          }
        />
      );
    case "confirm":
      return (
        // Close only this confirmation: its action may already have opened the next dialog (a one-time secret).
        <ConfirmDialog
          open
          onClose={() => setModal((current) => (current === modal ? null : current))}
          title={modal.title}
          confirmLabel={modal.confirmLabel}
          tone={modal.tone}
          onConfirm={modal.onConfirm}
        >
          {modal.body ? <p>{modal.body}</p> : null}
        </ConfirmDialog>
      );
  }
}

function ManagementTokenIssue({ modal }: { modal: Extract<ModalState, { type: "managementToken" }> }) {
  const { closeModal } = useModal();
  const actions = useManagementTokenActions();
  return (
    <ManagementTokenModal
      principalId={modal.principalId}
      tokenClass={modal.tokenClass}
      ttlPolicy={modal.ttlPolicy}
      onClose={closeModal}
      onIssue={(name, lifetime) => actions.issue(modal.principalId, modal.tokenClass, name, lifetime)}
    />
  );
}
