import { AdminButton } from "../../components/admin-access";
// A service page's Limits tab: where the service's invocation limits come from.
import type { ImportPreviewResult } from "../../import-types";
import { formatServiceLimit } from "../../lib/service-limits";
import { Button, KeyValue, SettingsPage, SettingsSection } from "../../workbench";
import { paths } from "../../app/paths";
import type { CatalogService } from "./catalog-data";

export function LimitsTab({ service, data, onEdit }: { service: CatalogService; data: ImportPreviewResult | null; onEdit: () => void }) {
  const imported = service.imported;
  const limit = (data?.service ?? imported)?.definition.invocationLimit;
  const aggregate = service.catalog?.aggregateInvocationLimit;
  const canEdit = Boolean(data && data.operatorAllowed && data.service.status !== "retired");
  return (
    <SettingsPage>
      {imported ? (
        <SettingsSection
          title="Invocation limit"
          description="Applies to each principal."
          actions={
            <AdminButton icon="pencil" onClick={onEdit} disabled={!canEdit} title={canEdit ? undefined : "The configuration cannot be edited right now."}>
              Edit in import configuration
            </AdminButton>
          }
        >
          <KeyValue
            labelWidth={160}
            items={[
              { label: "Service limit", value: limit ? formatServiceLimit(limit) : <span className="wb-muted">Broker default</span> },
              { label: "Overrides", value: "Per-principal overrides live on each principal's Limits tab." }
            ]}
          />
        </SettingsSection>
      ) : (
        <SettingsSection title="Invocation limits">
          <div className="pt-catalog-flow">
            <p className="pt-prose">Set in the configuration file (<span className="wb-mono">[limits.invocations]</span>); read-only here.</p>
            <Button icon="users" href={paths.principals()}>
              Open Principals
            </Button>
          </div>
        </SettingsSection>
      )}
      <SettingsSection title="Shared service cap">
        <KeyValue
          labelWidth={160}
          items={[
            { label: "Rate", value: !service.catalog ? <span className="wb-muted">Policy unavailable</span> : aggregate ? formatServiceLimit(aggregate) : <span className="wb-muted">No shared cap</span> },
            { label: "Configuration", value: <span>Broker TOML (<span className="wb-mono">[limits.invocations.aggregate.{service.service}]</span>)</span> }
          ]}
        />
      </SettingsSection>
      {service.catalog?.surface === "gateway" || imported?.definition.adapterKind === "openapi_gateway" ? (
        <SettingsSection title="Gateway waiting and transfer limits" description="Set in the configuration file; read-only here.">
        </SettingsSection>
      ) : null}
    </SettingsPage>
  );
}
