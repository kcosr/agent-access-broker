// Admin › Catalog › Access key types: the types the configuration defines,
// read-only. Who may hold each type is set on groups and accounts.
import { accessKeyLifetimeLabel } from "../../lib/access-keys";
import { Badge, EmptyState, ErrorState, Main, plural, SettingsPage, SettingsSection, SkeletonBlock, Toolbar, ToolbarRow, ToolbarTitle } from "../../workbench";
import { useAdminAccessKeyTypes } from "../../data/queries";
import { CatalogFrame } from "./catalog-frame";

export function AccessKeyTypesPage() {
  const types = useAdminAccessKeyTypes();
  const list = types.data ?? [];
  return (
    <CatalogFrame section={{ kind: "accessKeyTypes" }}>
      <Main
        tint
        label="Access key types"
        refetching={types.isFetching && !types.isPending}
        toolbar={<Toolbar><ToolbarRow><ToolbarTitle>Access key types</ToolbarTitle></ToolbarRow></Toolbar>}
      >
        <SettingsPage>
          {types.isPending ? (
            <SkeletonBlock lines={6} label="Loading access key types" />
          ) : types.isError ? (
            <ErrorState title="Couldn’t load access key types" error={types.error} onRetry={() => void types.refetch()} retrying={types.isFetching} />
          ) : (
            <SettingsSection
              title="Configured types"
              description="Defined in the configuration file; read-only here."
              actions={<Badge>{list.length} {plural(list.length, "type")}</Badge>}
            >
              {list.length === 0 ? (
                <EmptyState compact icon="key" title="No access key types" />
              ) : (
                <div className="wb-table-card overflow-x-auto">
                  <table className="wb-table pt-key-type-table pt-key-type-table--catalog" aria-label="Configured access key types">
                    <thead>
                      <tr>
                        <th scope="col">Access key type</th>
                        <th scope="col">ID</th>
                        <th scope="col">Lifetime options</th>
                        <th scope="col">Default lifetime</th>
                        <th scope="col">People can issue it themselves</th>
                      </tr>
                    </thead>
                    <tbody>
                      {list.map((type) => (
                        <tr key={type.id}>
                          <th scope="row" className="pt-key-type-cell">
                            <span className="pt-key-type-name">{type.displayName}</span>
                            {type.description ? <span className="wb-small wb-muted pt-key-type-line">{type.description}</span> : null}
                          </th>
                          <td className="wb-mono">{type.id}</td>
                          <td>{type.lifetimeOptions.map(accessKeyLifetimeLabel).join(", ")}</td>
                          <td>{accessKeyLifetimeLabel(type.defaultLifetime)}</td>
                          <td><Badge tone={type.selfService ? "success" : "neutral"}>{type.selfService ? "Yes" : "No"}</Badge></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </SettingsSection>
          )}
        </SettingsPage>
      </Main>
    </CatalogFrame>
  );
}
