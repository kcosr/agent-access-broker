// Per-domain portal queries. Each hook gates itself on the session so a page
// can call it unconditionally; disabled queries still return cached data.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { brokerApi } from "../api";
import type {
  AccessKeyOptions,
  AccessKeyType,
  AccessKeysPage,
  ApplicationAccess,
  ApplicationAuthorization,
  AdminBrokerTokenRecord,
  AgentTokenOptions,
  BrokerTokenRecord,
  ConfigStatusResult,
  CredentialList,
  CredentialTarget,
  ExternalGroupBinding,
  EffectiveAccessResult,
  GroupDetail,
  GroupRecord,
  IdentityTokenMetadata,
  PrincipalIdentityAccess,
  PrincipalIdentityBindingsResponse,
  LoginMethodRecord,
  MeResult,
  OAuthConnectionTarget,
  AdminOAuthConnectionTarget,
  PolicyCatalogResult,
  PolicyGrantRecord,
  PolicyStatusResult,
  PrincipalDetail,
  PrincipalRecord,
  ResourceTypeMetadata,
  ResourceGroupRecord,
  ResourceRecord,
  ResourceUsedBy,
  ServiceLimit,
  ServicePolicyManagerAssignment,
} from "../types";
import type { ImportListResult, ImportPreviewResult } from "../import-types";
import { portalQueryKeys, viewerKey } from "../lib/portal-queries";
import { EMPTY_CREDENTIAL_LIST } from "../lib/credentials";
import { catalogListsApplications } from "../lib/applications";
import { accessKeysShown, catalogListsAccessKeys } from "../lib/access-keys";
import { indexResourceTypes, NO_RESOURCE_TYPES, type ResourceTypes } from "../lib/resource-types";
import { canViewAdmin, canUseSelfService, hasPolicyScope } from "../lib/capabilities";
import { useSession } from "../app/session";
import type { AccountSubject } from "../app/active-route";

export type ConsoleData = {
  /** Connections whose token can be stored now, with their input form. */
  targets: CredentialTarget[];
  /** The principal's credential connections and retained stored rows. */
  credentials: CredentialList;
  tokens: BrokerTokenRecord[];
};

type AdminUserData = {
  methods: LoginMethodRecord[];
  userTokens: AdminBrokerTokenRecord[];
};

/** Session facts every query gate uses. */
export function useQueryAccess() {
  const { session, runQuery } = useSession();
  const signedIn = session.authenticated && !session.passwordChangeRequired;
  return {
    session,
    runQuery,
    viewer: viewerKey(session),
    signedIn,
    admin: signedIn && canViewAdmin(session),
    selfService: signedIn && canUseSelfService(session),
    policy: signedIn && hasPolicyScope(session)
  };
}

/**
 * Registered resource types change only with the broker build and when a
 * command import is accepted, which refetches them (`useImportActions`). Group
 * editors refresh them on opening, on request and after a rejected save to
 * expose changes made by other operators.
 */
export function useResourceTypesQuery(): ResourceTypes {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  const query = useQuery<ResourceTypeMetadata[], Error, ResourceTypes>({
    queryKey: portalQueryKeys.resourceTypes(viewer),
    enabled: signedIn,
    staleTime: Infinity,
    queryFn: () => runQuery(() => brokerApi.resourceTypes()),
    select: indexResourceTypes
  });
  return query.data ?? NO_RESOURCE_TYPES;
}

/** Per-service URL entry is management-only and scoped by the broker. */
export function useResourceLocations() {
  const { viewer, policy, runQuery } = useQueryAccess();
  return useQuery({
    queryKey: portalQueryKeys.resourceLocations(viewer),
    enabled: policy,
    queryFn: () => runQuery((session) => brokerApi.resourceLocations(session))
  });
}

/**
 * Credential targets, credential connections, and tokens (including revoked and expired
 * ones; views filter by status) for the signed-in user or an administered
 * principal. Service names and action classifications come from the targets
 * and the token options, never from agent discovery (`/v1/services`), which
 * depends on the request's execution context.
 */
export function useConsoleData(subject: AccountSubject, enabled = true) {
  const { viewer, selfService, admin, runQuery } = useQueryAccess();
  const principalId = subject.principalId;
  const self = useQuery<ConsoleData>({
    queryKey: portalQueryKeys.consoleSelf(viewer),
    enabled: enabled && selfService && !subject.administered,
    queryFn: () =>
      runQuery((current) =>
        Promise.all([
          brokerApi.credentialTargets(current),
          brokerApi.credentials(current),
          brokerApi.tokens(current, true, true)
        ]).then(([targets, credentials, tokens]) => ({ targets, credentials, tokens }))
      )
  });
  const managed = useQuery<ConsoleData>({
    queryKey: portalQueryKeys.consoleManaged(viewer, principalId),
    enabled: enabled && admin && subject.administered && Boolean(principalId),
    queryFn: () =>
      runQuery((current) =>
        Promise.all([
          brokerApi.adminPrincipalCredentialTargets(current, principalId),
          brokerApi.adminPrincipalCredentials(current, principalId),
          brokerApi.adminPrincipalAgentTokens(current, principalId, true, true)
        ]).then(([targets, credentials, tokens]) => ({ targets, credentials, tokens }))
      )
  });
  const query = subject.administered ? managed : self;
  return {
    query,
    targets: query.data?.targets ?? [],
    credentials: query.data?.credentials ?? EMPTY_CREDENTIAL_LIST,
    tokens: query.data?.tokens ?? [],
    loading: query.isPending && query.fetchStatus !== "idle"
  };
}

/**
 * Token issuance choices for the signed-in user or a managed principal: the
 * granted services (with display names and broker hosts) and actions (with
 * their read-only classification), independent of the request's context.
 */
export function useAgentTokenOptions(subject: AccountSubject, enabled = true, refreshOnMount = false) {
  const { viewer, selfService, admin, runQuery } = useQueryAccess();
  const principalId = subject.principalId;
  const self = useQuery<AgentTokenOptions>({
    queryKey: portalQueryKeys.selfAgentTokenOptions(viewer),
    refetchOnMount: refreshOnMount ? "always" : true,
    enabled: enabled && selfService && !subject.administered,
    queryFn: () => runQuery((current) => brokerApi.agentTokenOptions(current))
  });
  const managed = useQuery<AgentTokenOptions>({
    queryKey: portalQueryKeys.managedAgentTokenOptions(viewer, principalId),
    refetchOnMount: refreshOnMount ? "always" : true,
    enabled: enabled && admin && subject.administered && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminPrincipalAgentTokenOptions(current, principalId))
  });
  const query = subject.administered ? managed : self;
  return { query, options: query.data ?? null, loading: query.isPending && query.fetchStatus !== "idle" };
}

/** My Access uses the complete follow-grants projection, independently of token issuance choices. */
export function useAccountEffectiveAccess(subject: AccountSubject, options: AgentTokenOptions | null) {
  const { viewer, selfService, admin, runQuery } = useQueryAccess();
  const boundary = { readOnly: false, allowedExecutionContexts: options?.executionContexts ?? [] };
  const noContexts = options !== null && options.executionContexts.length === 0;
  const query = useQuery<EffectiveAccessResult>({
    queryKey: [...portalQueryKeys.effectiveAccessRoot, "account", viewer, subject.administered ? subject.principalId : "self", options?.policyGeneration, boundary],
    enabled: Boolean(options) && !noContexts && (subject.administered ? admin && Boolean(subject.principalId) : selfService),
    queryFn: () => runQuery((current) => brokerApi.tokenEffectiveAccess(current, boundary, subject.administered ? subject.principalId : undefined))
  });
  return { query, result: noContexts ? { policyGeneration: options.policyGeneration, access: [] } : query.data ?? null, loading: query.isPending && query.fetchStatus !== "idle" };
}

/**
 * The signed-in user's own `/v1/me` (per-service limits). Sessions that must
 * change their password are rejected there, and limits can change at any
 * time, so this refetches on every visit.
 */
export function useOwnServiceLimits(enabled: boolean) {
  const { viewer, selfService, runQuery } = useQueryAccess();
  const query = useQuery<MeResult>({
    queryKey: portalQueryKeys.me(viewer),
    enabled: selfService && enabled,
    staleTime: 0,
    queryFn: () => runQuery(() => brokerApi.me())
  });
  return { query, limits: query.data?.serviceLimits ?? null, loading: query.isLoading };
}

/**
 * The signed-in user's username notice and Microsoft membership from the same `/v1/me`
 * query, which any signed-in session may read. `/v1/me` first waits for the
 * renewal of expired groups, so the window it reports reflects that renewal.
 */
export function useOwnAccountDetails(enabled: boolean) {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  const query = useQuery<MeResult>({
    queryKey: portalQueryKeys.me(viewer),
    enabled: signedIn && enabled,
    staleTime: 60_000,
    refetchInterval: q => q.state.data?.systemAttention ? 5_000 : 60_000,
    queryFn: () => runQuery(() => brokerApi.me())
  });
  return { query, systemAttention: query.data?.systemAttention === true, membership: query.data?.microsoftMembership ?? null, notice: query.data?.accountUsernameNotice ?? null };
}

export function useAdminPrincipals(enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<PrincipalRecord[]>({
    queryKey: portalQueryKeys.adminPrincipals(viewer),
    enabled: admin && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminPrincipals(current))
  });
}

export function useAdminGroups(enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<GroupRecord[]>({
    queryKey: portalQueryKeys.adminGroups(viewer),
    enabled: admin && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminGroups(current))
  });
}

export function usePolicyStatus(enabled = true) {
  const { viewer, policy, runQuery } = useQueryAccess();
  return useQuery<PolicyStatusResult>({
    queryKey: portalQueryKeys.policyStatus(viewer),
    enabled: policy && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminPolicyStatus(current))
  });
}

export function usePolicyCatalog(enabled = true) {
  const { viewer, policy, runQuery } = useQueryAccess();
  return useQuery<PolicyCatalogResult>({
    queryKey: portalQueryKeys.policyCatalog(viewer),
    enabled: policy && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminPolicyCatalog(current))
  });
}

export function usePolicyGrants(enabled = true) {
  const { viewer, policy, runQuery } = useQueryAccess();
  return useQuery<PolicyGrantRecord[]>({
    queryKey: portalQueryKeys.policyGrants(viewer),
    enabled: policy && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminPolicyGrants(current))
  });
}

/** Deleted grants (the default list omits them); loaded only when a view asks. */
export function useDeletedPolicyGrants(enabled: boolean) {
  const { viewer, policy, runQuery } = useQueryAccess();
  return useQuery<PolicyGrantRecord[]>({
    queryKey: portalQueryKeys.deletedPolicyGrants(viewer),
    enabled: policy && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminPolicyGrants(current, { status: "deleted" }))
  });
}

export function useServicePolicyManagers(enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ServicePolicyManagerAssignment[]>({
    queryKey: portalQueryKeys.servicePolicyManagers(viewer),
    enabled: admin && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminServicePolicyManagers(current))
  });
}

export function useConfigStatus(enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ConfigStatusResult>({
    queryKey: portalQueryKeys.configStatus(viewer),
    enabled: admin && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.adminConfigStatus(current))
  });
}

/** Identity and policy write authorities; `unknown` while they load. */
export function writeAuthorities(config: ConfigStatusResult | null | undefined, policyStatus?: PolicyStatusResult | null) {
  const identityAuthority = config?.identityAuthority ?? "unknown";
  return {
    identityAuthority,
    groupWritesEnabled: identityAuthority === "managed",
    policyAuthority: policyStatus?.policyAuthority ?? config?.policyAuthority ?? "unknown",
    policyWritesEnabled: Boolean(policyStatus?.writable)
  };
}

/** `refreshOnMount`: read again on every visit, as a form that starts from it needs. */
export function useAdminPrincipal(principalId: string, enabled = true, refreshOnMount = false) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<PrincipalDetail>({
    queryKey: portalQueryKeys.adminPrincipal(viewer, principalId),
    enabled: admin && enabled && Boolean(principalId),
    refetchOnMount: refreshOnMount ? "always" : true,
    queryFn: () => runQuery((current) => brokerApi.adminPrincipal(current, principalId))
  });
}

/** Login enrollment must remain available independently of token/credential reads. */
export function useAdminLoginMethods(principalId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<LoginMethodRecord[]>({
    queryKey: [...portalQueryKeys.adminPrincipal(viewer, principalId), "login-methods"],
    enabled: admin && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminLoginMethods(current, principalId))
  });
}

/** Login methods and management tokens shown on the admin user page. */
export function useAdminUserDetail(principalId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<AdminUserData>({
    queryKey: portalQueryKeys.adminUserDetail(viewer, principalId),
    enabled: admin && Boolean(principalId),
    queryFn: () =>
      runQuery((current) =>
        Promise.all([
          brokerApi.adminLoginMethods(current, principalId),
          brokerApi.adminTokens(current, principalId)
        ]).then(([methods, userTokens]) => ({ methods, userTokens }))
      )
  });
}

export function useAdminGroup(groupId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<GroupDetail>({
    queryKey: portalQueryKeys.adminGroupDetail(viewer, groupId),
    enabled: admin && Boolean(groupId),
    queryFn: () => runQuery((current) => brokerApi.adminGroup(current, groupId))
  });
}

export function useExternalGroupBindings(groupId: string, enabled: boolean) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ExternalGroupBinding[]>({
    queryKey: portalQueryKeys.adminExternalGroupBindings(viewer, groupId),
    enabled: admin && enabled && Boolean(groupId),
    queryFn: () => runQuery((current) => brokerApi.adminExternalGroupBindings(current, groupId))
  });
}

/** Identity token metadata only; revealed values stay in the mounted view. */
export function useIdentityToken(principalId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<IdentityTokenMetadata>({
    queryKey: portalQueryKeys.identityToken(viewer, principalId),
    enabled: admin && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminIdentityToken(current, principalId))
  });
}

export function useIdentityAccess(principalId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<PrincipalIdentityAccess>({
    queryKey: portalQueryKeys.identityAccess(viewer, principalId),
    enabled: admin && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminIdentityAccess(current, principalId))
  });
}

export function useIdentityBindings(principalId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<PrincipalIdentityBindingsResponse>({
    queryKey: portalQueryKeys.identityBindings(viewer, principalId),
    enabled: admin && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminIdentityBindings(current, principalId))
  });
}

/** Per-principal service limits; fetched only under managed identity authority. */
export function useServiceLimits(principalId: string, enabled: boolean) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ServiceLimit[]>({
    queryKey: portalQueryKeys.serviceLimits(viewer, principalId),
    enabled: admin && enabled && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminServiceLimits(current, principalId))
  });
}

export type ResourceCatalogData = { resources: ResourceRecord[]; resourceGroups: ResourceGroupRecord[] };

/** Full resource and resource-group records (administrators). */
export function useResourceCatalog(enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ResourceCatalogData>({
    queryKey: portalQueryKeys.resourceCatalog(viewer),
    enabled: admin && enabled,
    placeholderData: keepPreviousData,
    queryFn: () =>
      runQuery((current) =>
        Promise.all([brokerApi.resources(current), brokerApi.resourceGroups(current)]).then(([resources, resourceGroups]) => ({ resources, resourceGroups }))
      )
  });
}

export function useResourceUsedBy(kind: "resources" | "resource-groups", id: string, enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ResourceUsedBy>({
    queryKey: portalQueryKeys.resourceUsedBy(viewer, kind, id),
    enabled: admin && enabled && Boolean(id),
    staleTime: 0,
    queryFn: () => runQuery((current) => brokerApi.resourceUsedBy(current, kind, id))
  });
}

export function useImports(enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ImportListResult>({
    queryKey: portalQueryKeys.imports(viewer),
    enabled: admin && enabled,
    placeholderData: keepPreviousData,
    queryFn: () => runQuery((current) => brokerApi.imports(current))
  });
}

export function useImportPreview(service: string, enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ImportPreviewResult>({
    queryKey: portalQueryKeys.importPreview(viewer, service),
    enabled: admin && enabled && Boolean(service),
    queryFn: () => runQuery((current) => brokerApi.importPreview(current, service))
  });
}

/** The signed-in user's OAuth registrations, one row each. */
export function useOAuthConnections(enabled = true) {
  const { viewer, selfService, runQuery } = useQueryAccess();
  return useQuery<OAuthConnectionTarget[]>({
    queryKey: portalQueryKeys.oauthConnections(viewer),
    enabled: selfService && enabled,
    queryFn: () => runQuery((current) => brokerApi.oauthConnections(current))
  });
}

/** An administered principal's OAuth registrations, independently of stored tokens. */
export function useAdminOAuthConnections(principalId: string, enabled = true) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<AdminOAuthConnectionTarget[]>({
    queryKey: portalQueryKeys.adminOAuthConnections(viewer, principalId),
    enabled: admin && enabled && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminPrincipalOAuthConnections(current, principalId))
  });
}

/**
 * Whether the runtime catalog offers application routes. They are listed when
 * a registration exists or unlisted applications are enabled. Each visit
 * asks again because a broker reload can change the catalog.
 */
export function useApplicationsRegistered(enabled = true) {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  return useQuery<boolean>({
    queryKey: portalQueryKeys.applicationsRegistered(viewer),
    enabled: signedIn && enabled,
    staleTime: 0,
    queryFn: () => runQuery(() => brokerApi.routeCatalog()).then(catalogListsApplications)
  });
}

/** The signed-in person's own application access; self-service does not gate it. */
export function useOwnApplicationAccess(enabled = true) {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  return useQuery<ApplicationAccess[]>({
    queryKey: portalQueryKeys.applicationAccess(viewer),
    enabled: signedIn && enabled,
    staleTime: 0,
    queryFn: () => runQuery((current) => brokerApi.applicationAccess(current))
  });
}

/**
 * One pending application request. It is never cached across visits or
 * refetched in the background: an answered or expired request must not
 * reappear, and a request that has been shown must not change on its own.
 */
export function useApplicationAuthorization(requestId: string) {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  return useQuery<ApplicationAuthorization>({
    queryKey: portalQueryKeys.applicationAuthorization(viewer, requestId),
    enabled: signedIn,
    staleTime: Infinity,
    gcTime: 0,
    queryFn: () => runQuery((current) => brokerApi.applicationAuthorization(current, requestId))
  });
}

export function useAdminApplicationAccess(principalId: string) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<ApplicationAccess[]>({
    queryKey: portalQueryKeys.adminApplicationAccess(viewer, principalId),
    enabled: admin && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminApplicationAccess(current, principalId))
  });
}

/**
 * Whether the caller's runtime catalog lists the personal access key routes:
 * it does only while an access key type is configured. The portal reads the
 * catalog and never probes the routes. `fresh` refetches on every visit (the
 * Keys pages); the navigation reuses an answer for a minute.
 */
export function useAccessKeysOffered(enabled = true, fresh = false) {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  return useQuery<boolean>({
    queryKey: portalQueryKeys.accessKeysOffered(viewer),
    enabled: signedIn && enabled,
    staleTime: fresh ? 0 : 60_000,
    refetchOnMount: fresh ? "always" : true,
    queryFn: () => runQuery(() => brokerApi.routeCatalog()).then(catalogListsAccessKeys)
  });
}

/** The signed-in person's access key options; asked only once the catalog offers the routes. Self-service does not gate it. */
export function useOwnAccessKeyOptions(offered: boolean, fresh = false) {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  return useQuery<AccessKeyOptions>({
    queryKey: portalQueryKeys.accessKeyOptions(viewer),
    enabled: signedIn && offered,
    staleTime: fresh ? 0 : 60_000,
    refetchOnMount: fresh ? "always" : true,
    queryFn: () => runQuery((current) => brokerApi.accessKeyOptions(current))
  });
}

/** Whether the person's navigation shows Keys: the catalog offers the routes and their options say there is something to show. */
export function useOwnAccessKeysNav(enabled = true) {
  const offered = useAccessKeysOffered(enabled);
  const options = useOwnAccessKeyOptions(enabled && offered.data === true);
  return enabled && offered.data === true && accessKeysShown(options.data);
}

/** One page of the signed-in person’s keys, revoked and expired ones included. */
export function useOwnAccessKeys(enabled = true, cursor = "") {
  const { viewer, signedIn, runQuery } = useQueryAccess();
  return useQuery<AccessKeysPage>({
    queryKey: portalQueryKeys.ownAccessKeys(viewer, cursor),
    gcTime: 0,
    enabled: signedIn && enabled,
    staleTime: 0,
    queryFn: () => runQuery((current) => brokerApi.accessKeys(current, cursor))
  });
}

/** The access key types the configuration defines (administrators and auditors). */
export function useAdminAccessKeyTypes(enabled = true, refreshOnMount = false) {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<AccessKeyType[]>({
    queryKey: portalQueryKeys.adminAccessKeyTypes(viewer),
    enabled: admin && enabled,
    refetchOnMount: refreshOnMount ? "always" : true,
    queryFn: () => runQuery((current) => brokerApi.adminAccessKeyTypes(current))
  });
}

/** One account's access keys, revoked and expired ones included (administrators and auditors). */
export function useAdminPrincipalAccessKeys(principalId: string, enabled = true, cursor = "") {
  const { viewer, admin, runQuery } = useQueryAccess();
  return useQuery<AccessKeysPage>({
    queryKey: portalQueryKeys.adminAccessKeys(viewer, principalId, cursor),
    gcTime: 0,
    enabled: admin && enabled && Boolean(principalId),
    queryFn: () => runQuery((current) => brokerApi.adminAccessKeys(current, principalId, cursor))
  });
}
