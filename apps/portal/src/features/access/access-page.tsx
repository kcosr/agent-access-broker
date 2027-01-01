// My access › Access: what your agent tokens can reach, by service.
import { List, Main } from "../../workbench";
import { PortalPage } from "../../app/top-bar";
import { useSelfSubject } from "../../app/active-route";
import { AccessDrawer, AccessRows, AccessSidebar, AccessToolbar, useAccessList } from "./access-list";

export function AccessPage() {
  const model = useAccessList(useSelfSubject());
  return (
    <PortalPage sidebar={<AccessSidebar model={model} />} drawer={model.open ? <AccessDrawer model={model} /> : null}>
      <Main
        label="Access"
        toolbar={<AccessToolbar model={model} />}
        refetching={(model.options.query.isFetching || model.data.query.isFetching) && !model.options.loading}
      >
        <List full>
          <AccessRows model={model} />
        </List>
      </Main>
    </PortalPage>
  );
}
