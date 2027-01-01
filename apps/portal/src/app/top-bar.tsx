import { canWriteAdmin, canViewAdmin, canUseSelfService } from "../lib/capabilities";
// The portal frame. Wide: a top bar with the brand, space switch, the space's
// tabs, search, status, theme, System, and the account menu. Narrow (phones):
// a bar with the brand, the section, search and the account menu, and a menu
// with the space switch, the space's sections, status, theme and System.
import type { ReactNode } from "react";
import { useNavigate } from "react-router";
import {
  AppShell,
  Badge,
  Banner,
  IconButton,
  Menu,
  NavTab,
  NavTabs,
  SegLinks,
  SidebarFoot,
  SidebarItem,
  SidebarNav,
  SidebarToggle,
  SidebarTop,
  Spacer,
  ThemeMenu,
  TopBar,
  TopSearch,
  TopStatus,
  formatDateTime,
  useAppShell,
  useToast,
  type SidebarItemProps
} from "../workbench";
import { BrokerBrand } from "../components/broker-brand";
import { credentialCounts, credentialRows } from "../features/credentials/credential-list";
import { AccessBanner } from "../features/account/access-reminders";
import { useOwnerAccess } from "./owner-access";
import { identityDisplayName } from "../lib/helpers";
import { useConfigStatus, useConsoleData, useOAuthConnections, useOwnAccessKeysNav, useOwnAccountDetails, usePolicyStatus } from "../data/queries";
import { useAuthActions } from "../mutations/auth";
import { useActiveRoute, useSelfSubject } from "./active-route";
import { usePalette } from "./palette";
import { ROUTE } from "./paths";
import { useSession } from "./session";
import { ADMIN_TABS, KEYS_TAB, SELF_TABS, hasAdminSpace, landingPath, spaceTabs, type SpaceKey, type TabKey } from "./spaces";
import { usePortalTheme } from "./theme";

const SIDEBAR_KEY = "aab.portal.sidebar-width";
/** Below this width the narrow bar and its menu replace the top bar. */
const NARROW = "(max-width: 900px)";

/**
 * A portal page: the app frame with the top bar, an optional sidebar, and an
 * optional drawer. While the password-change lock is on, the frame keeps the
 * minimal top bar at every width.
 */
export function PortalPage({ sidebar, drawer, children }: { sidebar?: ReactNode; drawer?: ReactNode; children: ReactNode }) {
  const nav = usePortalNav();
  const { session } = useSession();
  const admin = !nav.locked && canWriteAdmin(session);
  const directory = useConfigStatus(admin).data?.microsoftDirectory;
  const owner = useOwnerAccess();
  const basic = useOwnAccountDetails(!nav.locked && !owner);
  const { notice, systemAttention } = owner?.account ?? basic;
  return (
    <AppShell
      topBar={<PortalTopBar nav={nav} />}
      sidebar={sidebar}
      sidebarStorageKey={SIDEBAR_KEY}
      drawer={drawer}
      narrow={nav.locked ? undefined : NARROW}
      narrowMenu="sheet"
      narrowBar={<PortalNarrowBar nav={nav} />}
      narrowNav={<PortalNarrowNav nav={nav} />}
    >
      {!nav.locked && systemAttention ? (
        <Banner tone="warning"><strong>This system needs attention.</strong>{" "}Please report it to an operator with audit access.</Banner>
      ) : null}
      {admin && directory?.enabled && directory.failingMappings > 0 ? (
        <Banner tone="warning" title="Microsoft directory refresh failed">
          {directory.failingMappings} {directory.failingMappings === 1 ? "group link needs" : "group links need"} attention. See the Microsoft mappings tab on the affected groups.
        </Banner>
      ) : null}
      {notice ? (
        <Banner tone="warning" title="Your account username changed">
          {notice.currentName
            ? <>Your username changed from <strong>{notice.previousName}</strong> to <strong>{notice.currentName}</strong>. </>
            : <>Your previous username was <strong>{notice.previousName}</strong>. You currently have no username. </>}
          {notice.endedKeys} {notice.endedKeys === 1 ? "access key no longer works." : "access keys no longer work."}{" "}
          {notice.currentName
            ? "Revoke the affected keys and create replacements."
            : "Revoke the affected keys and contact an administrator for a username before creating replacements."}{" "}
          This notice clears when all affected keys have been revoked or have expired.
        </Banner>
      ) : null}
      {owner && nav.tab !== "account" ? <AccessBanner /> : null}
      {children}
    </AppShell>
  );
}

type PortalNav = ReturnType<typeof usePortalNav>;

/** What the top bar and the narrow menu show: the space, its tabs, and the space switch. */
function usePortalNav() {
  const { session } = useSession();
  const route = useActiveRoute();
  const locked = Boolean(session.passwordChangeRequired);
  const space: SpaceKey = route?.space ?? (hasAdminSpace(session) ? "admin" : "self");
  const keys = useOwnAccessKeysNav(!locked);
  const tabs = locked ? [] : spaceTabs(space, session, keys);
  const attention = useCredentialAttention(!locked && space === "self" && canUseSelfService(session));
  return {
    session,
    locked,
    space,
    tab: route?.tab,
    tabs,
    attention,
    spaceSwitch: !locked && hasAdminSpace(session) && (canUseSelfService(session) || keys),
    selfLanding: canUseSelfService(session) ? ROUTE.access : ROUTE.keys,
    auditor: !locked && space === "admin" && session.role === "auditor",
    system: !locked && canViewAdmin(session)
  };
}

/** The Credentials attention count, for a NavTab or a SidebarItem. */
function attentionCount(nav: PortalNav, key: TabKey) {
  return key === "credentials" && nav.attention > 0 ? nav.attention : undefined;
}

/** Admin | My access: navigation links with the segmented look. */
function SpaceSwitch({ nav, full = false }: { nav: PortalNav; full?: boolean }) {
  return (
    <SegLinks
      label="Space"
      size="sm"
      full={full}
      items={[
        { href: ROUTE.policies, label: "Admin", current: nav.space === "admin" },
        { href: nav.selfLanding, label: "My access", current: nav.space === "self" }
      ]}
    />
  );
}

function SystemLink({ nav }: { nav: PortalNav }) {
  return <IconButton href={ROUTE.system} icon="gear" label="System" aria-current={nav.tab === "system" ? "page" : undefined} />;
}

function AuditorBadge() {
  return <Badge variant="outline">Auditor · read-only</Badge>;
}

function PortalTopBar({ nav }: { nav: PortalNav }) {
  const { mode, setMode } = usePortalTheme();
  const { openPalette } = usePalette();
  return (
    <TopBar>
      <SidebarToggle />
      <BrokerBrand href={landingPath(nav.session)} />
      {nav.spaceSwitch ? <SpaceSwitch nav={nav} /> : null}
      {nav.tabs.length ? (
        <NavTabs label={nav.space === "admin" ? "Admin" : "My access"}>
          {nav.tabs.map((tab) => {
            const count = attentionCount(nav, tab.key);
            return (
              <NavTab
                key={tab.key}
                href={tab.href}
                icon={tab.icon}
                current={nav.tab === tab.key}
                {...(count
                  ? { count, countTone: "warning" as const, countLabel: `${count} ${count === 1 ? "credential needs" : "credentials need"} attention` }
                  : {})}
              >
                {tab.label}
              </NavTab>
            );
          })}
        </NavTabs>
      ) : null}
      {nav.auditor ? <AuditorBadge /> : null}
      <Spacer />
      {!nav.locked ? <TopSearch onClick={openPalette} placeholder="Search or jump to…" /> : null}
      {!nav.locked ? <RuntimeStatus /> : null}
      <ThemeMenu mode={mode} onChange={setMode} />
      {nav.system ? <SystemLink nav={nav} /> : null}
      <AccountMenu />
    </TopBar>
  );
}

/** The current section's name, for the narrow bar. */
function sectionTitle(tab: TabKey | undefined) {
  if (tab === "account") return "Account";
  if (tab === "system") return "System";
  return [...SELF_TABS, KEYS_TAB, ...ADMIN_TABS].find((item) => item.key === tab)?.label ?? "Agent Access Broker";
}

/** The narrow bar after Menu: the brand's mark, the section, search, and the account menu. */
function PortalNarrowBar({ nav }: { nav: PortalNav }) {
  const { openPalette } = usePalette();
  return (
    <>
      <BrokerBrand href={landingPath(nav.session)} />
      <b className="wb-truncate">{sectionTitle(nav.tab)}</b>
      <Spacer />
      <TopSearch onClick={openPalette} placeholder="Search or jump to…" />
      <AccountMenu />
    </>
  );
}

/** The narrow menu's navigation: the space switch, the space's sections, then status, theme, System and the auditor badge. */
function PortalNarrowNav({ nav }: { nav: PortalNav }) {
  const { mode, setMode } = usePortalTheme();
  return (
    <>
      {nav.spaceSwitch ? (
        <SidebarTop>
          <SpaceSwitch nav={nav} full />
        </SidebarTop>
      ) : null}
      {nav.tabs.length ? (
        <SidebarNav label={nav.space === "admin" ? "Admin" : "My access"}>
          {nav.tabs.map((tab) => {
            const count = attentionCount(nav, tab.key);
            return (
              <SidebarItem
                key={tab.key}
                href={tab.href}
                icon={tab.icon}
                label={tab.label}
                current={nav.tab === tab.key}
                {...(count ? { count, countTone: "warning" as const } : {})}
              />
            );
          })}
        </SidebarNav>
      ) : null}
      <SidebarFoot>
        <RuntimeStatus />
        <Spacer />
        <ThemeMenu mode={mode} onChange={setMode} />
        {nav.system ? <SystemLink nav={nav} /> : null}
        {nav.auditor ? <AuditorBadge /> : null}
      </SidebarFoot>
    </>
  );
}

/**
 * A sidebar item that acts on click instead of linking (an in-page anchor, a
 * list switch): in the narrow layout it closes the menu before acting.
 */
export function SidebarAction({ onClick, ...item }: SidebarItemProps & { onClick: () => void }) {
  const shell = useAppShell();
  return (
    <SidebarItem
      {...item}
      onClick={() => {
        shell?.closeMenu("main");
        onClick();
      }}
    />
  );
}

/** Count the exact rows offered by the Needs attention filter. */
function useCredentialAttention(enabled: boolean) {
  const data = useConsoleData(useSelfSubject(), enabled);
  const oauth = useOAuthConnections(enabled);
  return enabled ? credentialCounts(credentialRows(data.targets, data.credentials, oauth.isError ? undefined : oauth.data)).attention : 0;
}

function RuntimeStatus() {
  const { session } = useSession();
  const navigate = useNavigate();
  const admin = canViewAdmin(session);
  const config = useConfigStatus(admin).data;
  const policy = usePolicyStatus(!admin && hasAdminSpace(session)).data;
  if (admin && config) {
    const failed = config.lastReloadAttempt && config.lastReloadAttempt.decision !== "allow";
    return (
      <TopStatus
        tone={failed ? "warning" : "success"}
        label={failed ? `Reload failed · gen ${config.generation}` : `Config gen ${config.generation}`}
        shortLabel={failed ? "Reload failed" : `gen ${config.generation}`}
        detail={`Config generation ${config.generation} loaded ${formatDateTime(config.loadedAt)} · identity ${config.identityAuthority} · policy ${config.policyAuthority}`}
        onClick={() => navigate(ROUTE.system)}
      />
    );
  }
  if (policy) {
    return (
      <TopStatus
        tone={policy.writable ? "success" : "neutral"}
        label={`Policy gen ${policy.policyGeneration}`}
        shortLabel={`gen ${policy.policyGeneration}`}
        detail={`Policy generation ${policy.policyGeneration} · policy authority ${policy.policyAuthority}${policy.writable ? "" : " (read-only)"}`}
      />
    );
  }
  return null;
}

function AccountMenu() {
  const { session } = useSession();
  const { logout } = useAuthActions();
  const toast = useToast();
  const name = identityDisplayName(session.displayName) || session.principal || "Account";
  return (
    <Menu
      label="Account"
      items={[
        { type: "heading", label: name, sub: session.principal !== name ? session.principal : session.email ?? undefined },
        { type: "separator" },
        { id: "account", label: "Account settings", icon: "user", href: ROUTE.account },
        {
          id: "shortcuts",
          label: "Keyboard shortcuts",
          icon: "command",
          onSelect: () => toast("Ctrl K search · / filter · j k move · ↵ open · Esc close", { duration: 6000 })
        },
        { type: "separator" },
        { id: "signout", label: "Sign out", icon: "log-out", onSelect: () => void logout() }
      ]}
      trigger={(props) => <IconButton {...props} icon="user" label="Account" />}
    />
  );
}
