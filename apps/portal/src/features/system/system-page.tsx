import { AdminButton } from "../../components/admin-access";
import type { ManagedStorageStatus } from "../../types";
import { formatBytes, formatDurationMs } from "../../lib/helpers";
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  formatDateTime,
  KeyValue,
  Main,
  SettingsPage,
  SettingsSection,
  SkeletonBlock,
  StatePill,
  Time,
  Toolbar,
  ToolbarRow,
  ToolbarTitle
} from "../../workbench";
import { PortalPage } from "../../app/top-bar";
import { useConfigStatus } from "../../data/queries";
import { useRuntimeActions } from "../../mutations/runtime";

// These ages are measured at sample time. Keep seconds visible near an expiry boundary.
function sampleAge(ms: number) {
  if (ms < 1000) return formatDurationMs(ms);
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m` + (seconds % 60 ? ` ${seconds % 60}s` : "");
}

function requestCache(cache: ManagedStorageStatus["requestSnapshot"]) {
  if (cache.state === "absent") return "No snapshot · Using live lookups";
  const age = `Full read ${sampleAge(cache.fullReadAgeMs)} before sample`;
  if (cache.state === "expired") return <><Badge tone="warning">Expired</Badge> {age} · Using live lookups</>;
  const { dirtyKeys } = cache;
  if (!dirtyKeys) return `Present · ${age}`;
  return `Present · ${age} · ${dirtyKeys} ${dirtyKeys === 1 ? "key uses" : "keys use"} live lookups`;
}

function StorageStatus({ storage }: { storage: ManagedStorageStatus }) {
  const { sampledAt, requestSnapshot, dataPool, policyConfirmation: policy } = storage;
  const warning = policy?.state === "delayed" ? "Check delayed" : policy?.state === "expired" ? "Expired" : null;
  return (
    <SettingsSection
      title="PostgreSQL cache and connections"
      description={<>Sampled on this broker · <time dateTime={sampledAt}>{formatDateTime(sampledAt, { seconds: true })}</time></>}
    >
      <KeyValue
        labelWidth={170}
        className="max-sm:grid-cols-1 max-sm:gap-y-1 max-sm:[&>dd]:mb-1"
        items={[
          { label: "Request cache", value: requestCache(requestSnapshot) },
          {
            label: "Ordinary data pool",
            value: `${dataPool.size} of ${dataPool.maxSize} allocated · ${dataPool.available} available · ${dataPool.waiting} waiting (approx.)`
          },
          policy && {
            label: "Policy and imports",
            value: (
              <>
                {warning && <><Badge tone={policy.available ? "warning" : "danger"}>{warning}</Badge>{" "}</>}
                {policy.ageMs === null ? "Awaiting confirmation" : `Last confirmed ${sampleAge(policy.ageMs)} before sample`}
                {policy.maxAgeMs !== null && ` · Limit ${sampleAge(policy.maxAgeMs)}`}
                {!policy.available && <>{" "}<strong>New requests requiring this policy are refused.</strong></>}
              </>
            )
          }
        ]}
      />
    </SettingsSection>
  );
}

export function SystemPage() {
  const config = useConfigStatus();
  const runtime = useRuntimeActions();
  const loading = config.isPending || config.isPlaceholderData;
  const status = loading ? undefined : config.data;
  const ownership = status?.ownership;
  const attempt = status?.lastReloadAttempt;
  const audit = status?.audit;
  const delivery = audit?.delivery;
  return (
    <PortalPage>
      <Main
        tint
        label="System"
        refetching={config.isFetching && !loading}
        toolbar={
          <Toolbar>
            <ToolbarRow>
              <ToolbarTitle>System</ToolbarTitle>
              <span className="wb-spacer" />
              <Button icon="refresh" onClick={() => void config.refetch()} pending={config.isFetching}>
                Refresh
              </Button>
              <AdminButton variant="primary" icon="upload" onClick={runtime.confirmReload} disabled={!status}>
                Reload config
              </AdminButton>
            </ToolbarRow>
          </Toolbar>
        }
      >
        <SettingsPage>
          {loading ? (
            <SkeletonBlock lines={8} />
          ) : config.isError ? (
            <ErrorState error={config.error} onRetry={() => void config.refetch()} retrying={config.isFetching} />
          ) : status ? (
            <>
              <SettingsSection title="Runtime" description="The broker configuration currently in effect.">
                <KeyValue
                  labelWidth={160}
                  items={[
                    { label: "Node ID", value: <span className="wb-mono">{status.nodeId}</span> },
                    { label: "Generation", value: <b>{status.generation}</b> },
                    { label: "Policy generation", value: status.policyGeneration },
                    { label: "Loaded", value: <Time value={status.loadedAt} format="datetime" /> },
                    { label: "Config hash", value: <span className="wb-num">{status.configHash}</span> },
                    { label: "Identity authority", value: <span className="wb-mono">{status.identityAuthority}</span> },
                    { label: "Policy authority", value: <span className="wb-mono">{status.policyAuthority}</span> },
                    { label: "Request body cap", value: formatBytes(status.bodyHardCapBytes) },
                    { label: "Reload timeout", value: formatDurationMs(status.reloadTimeoutMs) },
                    { label: "Shutdown timeout", value: formatDurationMs(status.shutdownTimeoutMs) }
                  ]}
                />
              </SettingsSection>
              {ownership ? (
                <SettingsSection
                  title="PostgreSQL ownership"
                  description="The broker serving this request held the lease when you loaded this page. Refresh to check again."
                  actions={<StatePill tone="success">Serving</StatePill>}
                >
                  <KeyValue
                    labelWidth={170}
                    items={[
                      { label: "Lease generation", value: ownership.generation },
                      { label: "Last renewal", value: `${formatDurationMs(ownership.lastRenewalAgeMs)} before refresh` },
                      { label: "Approved revision", value: ownership.approvedConfigurationRevision },
                      { label: "Applied revision", value: ownership.appliedConfigurationRevision },
                      { label: "Key set revision", value: ownership.keySetRevision },
                      { label: "Admission revision", value: ownership.admissionRevision },
                      { label: "Reconciliation", value: ownership.reconciliation === "complete" ? "Complete" : "Pending" }
                    ]}
                  />
                </SettingsSection>
              ) : null}
              {status.managedStorage ? <StorageStatus storage={status.managedStorage} /> : null}
              {audit && delivery ? (
                <SettingsSection
                  title="Audit delivery"
                  description="Records can arrive late or be lost even when the broker is ready. Refresh to check again."
                  actions={<StatePill tone={delivery.healthy ? "success" : "danger"}>{delivery.healthy ? "Healthy" : "Unhealthy"}</StatePill>}
                >
                  <KeyValue
                    labelWidth={160}
                    items={[
                      { label: "Destination", value: { sqlite: "SQLite", jsonl: "JSONL", postgresql: "PostgreSQL" }[audit.type] },
                      { label: "Last success", value: delivery.lastSuccessAt ? <Time value={delivery.lastSuccessAt} format="datetime" /> : "None" },
                      { label: "Pending", value: `${delivery.pending} (${formatBytes(delivery.pendingBytes)})` },
                      { label: "Oldest pending", value: delivery.oldestPendingMs === null ? "None" : formatDurationMs(delivery.oldestPendingMs) },
                      { label: "Retries", value: delivery.retries },
                      { label: "Dropped", value: delivery.dropped },
                      { label: "Privileged drops", value: delivery.droppedPrivileged },
                      { label: "Uncertain writes", value: delivery.uncertain }
                    ]}
                  />
                </SettingsSection>
              ) : null}
              <SettingsSection
                title="Last reload"
                actions={attempt ? <StatePill tone={attempt.decision === "allow" ? "success" : "danger"}>{attempt.decision === "allow" ? "Applied" : attempt.decision === "deny" ? "Rejected" : "Failed"}</StatePill> : null}
              >
                {attempt ? (
                  <KeyValue
                    labelWidth={160}
                    items={[
                      { label: "Attempted", value: <Time value={attempt.attemptedAt} format="datetime" /> },
                      { label: "Trigger", value: <span className="wb-mono">{attempt.trigger}</span> },
                      { label: "Decision", value: <Badge tone={attempt.decision === "allow" ? "success" : "danger"}>{attempt.decision}</Badge> },
                      { label: "Reason", value: attempt.reasonCode ? <span className="wb-mono">{attempt.reasonCode}</span> : <span className="wb-muted">None</span> },
                      { label: "Generation", value: `${attempt.previousGeneration} → ${attempt.activeGeneration}` },
                      { label: "Candidate hash", value: attempt.candidateConfigHash ? <span className="wb-num">{attempt.candidateConfigHash}</span> : <span className="wb-muted">None</span> },
                      { label: "Message", value: attempt.message ?? <span className="wb-muted">None</span> }
                    ]}
                  />
                ) : (
                  <EmptyState compact icon="history" title="No reload attempts">
                    No reload has been attempted since this broker process started.
                  </EmptyState>
                )}
              </SettingsSection>
            </>
          ) : null}
        </SettingsPage>
      </Main>
    </PortalPage>
  );
}
