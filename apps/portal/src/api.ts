import type { GroupAccessKeyTypes, GroupAgentTokenIssuanceSetting, PrincipalAccessKeyTypes, PrincipalAgentTokenIssuanceSetting } from "./types";
import type { AccessKeyIssueBody, AccessKeyOptions, AccessKeyType, AccessKeysPage, AccountUsernameChange, AccountUsernameSetBody, IssuedAccessKey, PrincipalAccountUsername, RevokedAccessKey } from "./types";
import type { ImportAcceptResult, ImportActionStatus, ImportChangeBlocked, ImportClassificationChange, ImportDefinition, ImportListResult, ImportPreviewResult, ImportPurpose, ImportRecordResult, ImportResourceTypeIds, ImportSelection, ImportServiceStatus, ImportVersions } from "./import-types";
import type { ResourceLocationService, ResourceLocationRequest, NormalizedResourceLocation, CatalogMutation, ResourceRecord, ResourceGroupRecord, ResourceWriteBody, ResourceGroupWriteBody, ResourceUsedBy, EffectiveAccessResult, GrantEffectiveAccessBody, TokenEffectiveAccessBody } from "./types";
import type {
  CredentialExpiration,
  ApplicationAccess,
  ApplicationAuthorization,
  ApplicationDecision,
  RouteCatalog,
  IdentityPathSettings,
  IdentityTokenMetadata,
  PrincipalIdentityAccess,
  PrincipalIdentityBindingsResponse,
  PrincipalUsernameBinding,
  MeResult,
  AgentTokenIssueBody,
  AgentTokenOptions,
  AdminBrokerTokenRecord,
  AuditEventsPage,
  AuditOptions,
  AuditRequestTimeline,
  BrokerTokenRecord,
  ConfigReloadResult,
  ConfigStatusResult,
  ConnectionCredential,
  CredentialList,
  CredentialMetadata,
  CredentialTarget,
  CredentialInputSchema,
  CredentialVerificationInput,
  GroupDetail,
  ExternalGroupBinding,
  GroupRecord,
  IssuedAdminBrokerToken,
  IssuedBrokerToken,
  LoginMethodRecord,
  MicrosoftEnrollment,
  PolicyCatalogResult,
  PolicyGrantRecord,
  PolicyGrantWriteBody,
  PolicyMutationResult,
  PolicyStatusResult,
  PolicyValidationResult,
  PrincipalRecord,
  PrincipalCreateBody,
  PrincipalRole,
  PrincipalDetail,
  ResourceTypeMetadata,
  ServiceLimit,
  ServiceLimitInput,
  ServicePolicyManagerAssignment,
  ServicePolicyManagerDeleteResult,
  Session,
} from "./types";

type AuthEnvelope<T> = {
  ok: boolean;
  reasonCode?: string;
  requestId?: string;
  brokerRequestId?: string;
  result?: T;
  error?: { message: string };
};

type ManagementEnvelope<T> = {
  ok: boolean;
  decision: string;
  reasonCode?: string;
  requestId: string;
  brokerRequestId: string;
  operation: string;
  principal: string;
  target?: { conflict?: unknown; classificationChanges?: ImportClassificationChange[] } & ImportChangeBlocked;
  details?: Record<string, unknown>;
  result?: T;
  error?: { message: string };
};

type ResponseEnvelope = {
  ok?: boolean;
  decision?: string;
  reasonCode?: string;
  reason?: string;
  agentRequestId?: string;
  brokerRequestId?: string;
  error?: { message: string };
};

type JsonBody = Record<string, unknown>;

/**
 * Portal pages the broker may return to after an OAuth consent: Credentials,
 * or the imported service's Import tab in Catalog (the broker appends the service).
 */
export type OAuthReturnPath = "/ui/credentials" | "/ui/admin/catalog";

export class ApiError extends Error {
  readonly status: number;
  readonly reasonCode?: string;
  readonly requestId?: string;
  readonly brokerRequestId?: string;
  readonly conflict?: unknown;
  /** What a refused import change would leave invalid. */
  readonly blocked?: ImportChangeBlocked;
  /** An import acceptance refused until its effect on existing grants is confirmed: the broker's classification changes for the submitted selections. */
  readonly classificationChanges?: ImportClassificationChange[];
  /** A management refusal's structured details, such as why an application may not be connected. */
  readonly details?: Record<string, unknown>;

  constructor(message: string, status: number, reasonCode?: string, requestId?: string, brokerRequestId?: string, conflict?: unknown, blocked?: ImportChangeBlocked, classificationChanges?: ImportClassificationChange[], details?: Record<string, unknown>) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.reasonCode = reasonCode;
    this.requestId = requestId;
    this.brokerRequestId = brokerRequestId;
    this.conflict = conflict;
    this.blocked = blocked;
    this.classificationChanges = classificationChanges;
    this.details = details;
  }
}

/** A management target's lists of what blocks an import change, when present. */
function importChangeBlocked(target: ManagementEnvelope<unknown>["target"]): ImportChangeBlocked | undefined {
  const affectedGrants = Array.isArray(target?.affectedGrants) ? target.affectedGrants : [];
  const resources = Array.isArray(target?.resources) ? target.resources : [];
  const resourceGroups = Array.isArray(target?.resourceGroups) ? target.resourceGroups : [];
  return affectedGrants.length || resources.length || resourceGroups.length ? { affectedGrants, resources, resourceGroups } : undefined;
}

function requestId() {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  if (typeof globalThis.crypto?.getRandomValues === "function") {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  return `req-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 14)}`;
}

function jsonHeaders(session?: Session, body?: BodyInit | null) {
  const headers = new Headers();
  headers.set("Accept", "application/json");
  headers.set("X-Agent-Access-Request-Id", requestId());
  if (body) {
    headers.set("Content-Type", "application/json");
  }
  if (session?.csrfHeader && session.csrfToken) {
    headers.set(session.csrfHeader, session.csrfToken);
  }
  return headers;
}

async function parseJson<T>(response: Response): Promise<T | null> {
  const text = await response.text();
  const outage = response.status === 502 || response.status === 503 || response.status === 504;
  if (!text && !outage) return null;
  try {
    return JSON.parse(text) as T;
  } catch {
    // During a handoff the listener can return an empty response or the
    // proxy can serve its own HTML. Preserve structured Broker errors above.
    if (outage) {
      throw new ApiError(
        `The broker is temporarily unavailable (HTTP ${response.status}). Check the broker or its reverse proxy.`,
        response.status
      );
    }
    throw new ApiError(
      `The broker returned an unreadable response (HTTP ${response.status}). Check the broker or its reverse proxy.`,
      response.status
    );
  }
}

function messageFromEnvelope(body: AuthEnvelope<unknown> | ManagementEnvelope<unknown> | ResponseEnvelope | null) {
  return body?.error?.message ?? (body && "reason" in body ? body.reason : undefined) ?? "Request failed";
}

async function authRequest<T>(path: string, init: RequestInit = {}, session?: Session): Promise<T> {
  const body = init.body ?? null;
  const response = await fetch(path, {
    ...init,
    headers: jsonHeaders(session, body),
    credentials: "same-origin"
  });
  const envelope = await parseJson<AuthEnvelope<T>>(response);
  if (!response.ok || !envelope?.ok || envelope.result === undefined) {
    throw new ApiError(
      messageFromEnvelope(envelope),
      response.status,
      envelope?.reasonCode,
      envelope?.requestId,
      envelope?.brokerRequestId
    );
  }
  return envelope.result;
}

async function managementRequest<T>(path: string, init: RequestInit = {}, session?: Session): Promise<T> {
  return (await managementEnvelope<T>(path, init, session)).result;
}

/** A successful management envelope: the result and the principal the broker answered for. */
async function managementEnvelope<T>(path: string, init: RequestInit = {}, session?: Session): Promise<{ result: T; principal: string }> {
  const body = init.body ?? null;
  const response = await fetch(path, {
    ...init,
    headers: jsonHeaders(session, body),
    credentials: "same-origin"
  });
  const envelope = await parseJson<ManagementEnvelope<T>>(response);
  if (!response.ok || !envelope?.ok || envelope.result === undefined) {
    throw new ApiError(
      messageFromEnvelope(envelope),
      response.status,
      envelope?.reasonCode,
      envelope?.requestId,
      envelope?.brokerRequestId,
      envelope?.target?.conflict,
      importChangeBlocked(envelope?.target),
      Array.isArray(envelope?.target?.classificationChanges) ? envelope.target.classificationChanges : undefined,
      envelope?.details && typeof envelope.details === "object" ? envelope.details : undefined
    );
  }
  return { result: envelope.result, principal: envelope.principal };
}

async function discoveryRequest<T>(path: string): Promise<T> {
  const response = await fetch(path, {
    headers: jsonHeaders(),
    credentials: "same-origin"
  });
  const body = await parseJson<T | ResponseEnvelope>(response);
  if (!response.ok) {
    const envelope = body as ResponseEnvelope | null;
    throw new ApiError(
      messageFromEnvelope(envelope),
      response.status,
      envelope?.reasonCode,
      envelope?.agentRequestId,
      envelope?.brokerRequestId
    );
  }
  return body as T;
}

function enc(value: string) {
  return encodeURIComponent(value);
}

function verifyInit(input: CredentialVerificationInput = {}): RequestInit {
  const body: CredentialVerificationInput = {};
  if (input.service) body.service = input.service;
  if (input.repository) body.repository = input.repository;
  if (input.projectKey) body.projectKey = input.projectKey;
  if (input.controller) body.controller = input.controller;
  if (input.job) body.job = input.job;
  return { method: "POST", body: JSON.stringify(body) };
}

function connectionPath(connection: string) {
  return `/v1/credentials/connections/${enc(connection)}`;
}

function adminConnectionPath(principalId: string, connection: string) {
  return `/v1/admin/principals/${enc(principalId)}/credentials/connections/${enc(connection)}`;
}

/** The token-storing body: the schema's fields under `secret`, with the connection's profile. */
function credentialPutInit(profile: string, secret: JsonBody, metadata: CredentialExpiration): RequestInit {
  return { method: "PUT", body: JSON.stringify({ profile, secret, metadata }) };
}

export const brokerApi = {
  imports: (session: Session) => managementRequest<ImportListResult>("/v1/admin/imports", {}, session),
  createImport: (session: Session, definition: ImportDefinition) => managementRequest<ImportRecordResult>("/v1/admin/imports", { method: "POST", body: JSON.stringify(definition) }, session),
  importDetail: (session: Session, service: string) => managementRequest<ImportRecordResult>(`/v1/admin/imports/${enc(service)}`, {}, session),
  updateImport: (session: Session, service: string, body: ImportVersions & { definition: ImportDefinition; confirmAffectedGrants: boolean }) => managementRequest<ImportRecordResult>(`/v1/admin/imports/${enc(service)}`, { method: "PATCH", body: JSON.stringify(body) }, session),
  importPreview: (session: Session, service: string) => managementRequest<ImportPreviewResult>(`/v1/admin/imports/${enc(service)}/preview`, {}, session),
  discoverImport: (session: Session, service: string, versions: ImportVersions) => managementRequest<ImportPreviewResult>(`/v1/admin/imports/${enc(service)}/discover`, { method: "POST", body: JSON.stringify(versions) }, session),
  uploadImportDocument: (session: Session, service: string, versions: ImportVersions, file: File) => {
    const query = new URLSearchParams({ expectedVersion: String(versions.expectedVersion), expectedCatalogRevision: String(versions.expectedCatalogRevision), filename: file.name });
    // Send the File unchanged: duplicate JSON members and exact bytes belong to Broker validation.
    return managementRequest<ImportPreviewResult>(`/v1/admin/imports/${enc(service)}/document?${query}`, { method: "PUT", body: file }, session);
  },
  acceptImport: (session: Session, service: string, body: ImportVersions & { manifestHash: string; selections: ImportSelection[]; confirmAffectedGrants: boolean; resourceTypeIds?: ImportResourceTypeIds }) => managementRequest<ImportAcceptResult>(`/v1/admin/imports/${enc(service)}/accept`, { method: "POST", body: JSON.stringify(body) }, session),
  setImportStatus: (session: Session, service: string, body: ImportVersions & { status: Exclude<ImportServiceStatus, "draft">; confirm: boolean }) => managementRequest<ImportRecordResult>(`/v1/admin/imports/${enc(service)}/status`, { method: "POST", body: JSON.stringify(body) }, session),
  setImportActionStatus: (session: Session, service: string, action: string, body: ImportVersions & { status: Exclude<ImportActionStatus, "quarantined">; confirm: boolean }) => managementRequest<ImportRecordResult>(`/v1/admin/imports/${enc(service)}/actions/${enc(action)}/status`, { method: "POST", body: JSON.stringify(body) }, session),
  writeImportToken: (session: Session, service: string, purpose: ImportPurpose, body: ImportVersions & { token: string; username?: string }) => managementRequest<ImportRecordResult>(`/v1/admin/imports/${enc(service)}/credentials/${purpose}`, { method: "PUT", body: JSON.stringify(body) }, session),
  deleteImportToken: (session: Session, service: string, purpose: ImportPurpose, versions: ImportVersions) => managementRequest<ImportRecordResult>(`/v1/admin/imports/${enc(service)}/credentials/${purpose}`, { method: "DELETE", body: JSON.stringify(versions) }, session),
  oauthConnections(session: Session) {
    return managementRequest<import("./types").OAuthConnectionTarget[]>("/v1/oauth/connections", {}, session);
  },
  adminPrincipalOAuthConnections(session: Session, principal: string) {
    return managementRequest<import("./types").AdminOAuthConnectionTarget[]>(`/v1/admin/principals/${enc(principal)}/oauth/connections`, {}, session);
  },
  adminPrincipalOAuthDisconnect(session: Session, principal: string, registration: string) {
    return managementRequest<{ disconnected: boolean; remoteRevocation: import("./types").RemoteRevocation }>(`/v1/admin/principals/${enc(principal)}/oauth/connections/${enc(registration)}`, { method: "DELETE" }, session);
  },
  /** Starts consent for a registration; `importedService` names the import an administrator discovers through. */
  oauthConnect(session: Session, registration: string, intent: "connect" | "reconnect" | "replace_account", returnPath?: OAuthReturnPath, importedService?: string) {
    return managementRequest<{ authorizationUrl: string; expiresAt: number }>("/v1/oauth/connect", {
      method: "POST", body: JSON.stringify({ registration, intent, returnPath, importedService })
    }, session);
  },
  oauthDisconnect(session: Session, registration: string) {
    return managementRequest<{ disconnected: boolean; remoteRevocation: import("./types").RemoteRevocation }>(`/v1/oauth/connections/${enc(registration)}`, { method: "DELETE" }, session);
  },
  resources: (session: Session) => managementRequest<ResourceRecord[]>("/v1/admin/policy/resources", {}, session),
  resourceGroups: (session: Session) => managementRequest<ResourceGroupRecord[]>("/v1/admin/policy/resource-groups", {}, session),
  revealResourceAttribute: (session: Session, id: string, attribute: string) => managementRequest<{ value: string }>(`/v1/admin/policy/resources/${enc(id)}/attributes/${enc(attribute)}/reveal`, { method: "POST", cache: "no-store" }, session),
  saveResource: (session: Session, body: ResourceWriteBody, id?: string) => managementRequest<CatalogMutation<ResourceRecord>>(`/v1/admin/policy/resources${id ? `/${enc(id)}` : ""}`, { method: id ? "PATCH" : "POST", body: JSON.stringify(body) }, session),
  saveResourceGroup: (session: Session, body: ResourceGroupWriteBody, id?: string) => managementRequest<CatalogMutation<ResourceGroupRecord>>(`/v1/admin/policy/resource-groups${id ? `/${enc(id)}` : ""}`, { method: id ? "PATCH" : "POST", body: JSON.stringify(body) }, session),
  resourceUsedBy: (session: Session, kind: "resources" | "resource-groups", id: string) => managementRequest<ResourceUsedBy>(`/v1/admin/policy/${kind}/${enc(id)}/used-by`, {}, session),
  deleteResourceEntry: (session: Session, kind: "resources" | "resource-groups", id: string, expectedVersion: number) => managementRequest<CatalogMutation<null>>(`/v1/admin/policy/${kind}/${enc(id)}?expectedVersion=${expectedVersion}`, { method: "DELETE" }, session),
  resourceLocations: (session: Session) => managementRequest<{ services: ResourceLocationService[] }>("/v1/admin/policy/resource-locations", {}, session),
  normalizeResourceLocation: (session: Session, body: ResourceLocationRequest) => managementRequest<NormalizedResourceLocation>("/v1/admin/policy/resource-locations/normalize", { method: "POST", body: JSON.stringify(body) }, session),
  grantEffectiveAccess: (session: Session, body: GrantEffectiveAccessBody) => managementRequest<EffectiveAccessResult>("/v1/admin/policy/effective-access", { method: "POST", body: JSON.stringify(body) }, session),
  tokenEffectiveAccess: (session: Session, body: TokenEffectiveAccessBody, principalId?: string) => managementRequest<EffectiveAccessResult>(principalId ? `/v1/admin/principals/${enc(principalId)}/agent-token-effective-access` : "/v1/tokens/effective-access", { method: "POST", body: JSON.stringify(body) }, session),
  session: () => authRequest<Session>("/v1/auth/session"),
  login: (principalId: string, password: string, returnTo: string) =>
    authRequest<Session>("/v1/auth/local/login", {
      method: "POST",
      body: JSON.stringify({ principalId, password, returnTo })
    }),
  changePassword: (session: Session, currentPassword: string, newPassword: string) =>
    authRequest<Session>(
      "/v1/auth/local/password/change",
      {
        method: "POST",
        body: JSON.stringify({ currentPassword, newPassword })
      },
      session
    ),
  logout: (session: Session) => authRequest<Session>("/v1/auth/logout", { method: "POST" }, session),
  me: (includeAccess = false) => discoveryRequest<MeResult>(includeAccess ? "/v1/me?include=access" : "/v1/me"),
  // The runtime spec catalog describes every registered resource type to any
  // signed-in caller; the admin policy catalog carries the same list.
  resourceTypes: () =>
    discoveryRequest<{ resourceTypes: ResourceTypeMetadata[] }>("/v1/resource-types").then((result) => result.resourceTypes),
  credentialTargets: (session: Session) => managementRequest<CredentialTarget[]>("/v1/credentials/targets", {}, session),
  credentials: (session: Session) => managementRequest<CredentialList>("/v1/credentials", {}, session),
  saveCredential: (session: Session, connection: string, profile: string, secret: JsonBody, metadata: CredentialExpiration) =>
    managementRequest<ConnectionCredential>(connectionPath(connection), credentialPutInit(profile, secret, metadata), session),
  verifyCredential: (session: Session, connection: string, input?: CredentialVerificationInput) =>
    managementRequest<ConnectionCredential>(`${connectionPath(connection)}/verify`, verifyInit(input), session),
  deleteCredential: (session: Session, connection: string) =>
    managementRequest<ConnectionCredential>(connectionPath(connection), { method: "DELETE" }, session),
  deleteRetainedCredential: (session: Session, credentialId: string) =>
    managementRequest<CredentialMetadata>(`/v1/credentials/retained/${enc(credentialId)}`, { method: "DELETE" }, session),
  tokens: (session: Session, includeRevoked: boolean, includeExpired: boolean) => {
    const params = new URLSearchParams();
    if (includeRevoked) params.set("includeRevoked", "true");
    if (includeExpired) params.set("includeExpired", "true");
    const query = params.toString();
    return managementRequest<BrokerTokenRecord[]>(`/v1/tokens${query ? `?${query}` : ""}`, {}, session);
  },
  agentTokenOptions: (session: Session) =>
    managementRequest<AgentTokenOptions>("/v1/tokens/options", {}, session),
  issueToken: (
    session: Session,
    body: AgentTokenIssueBody
  ) =>
    managementRequest<IssuedBrokerToken>(
      "/v1/tokens",
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  inspectToken: (session: Session, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(`/v1/tokens/${enc(tokenId)}`, {}, session),
  revokeToken: (session: Session, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(`/v1/tokens/${enc(tokenId)}`, { method: "DELETE" }, session),
  pauseToken: (session: Session, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(`/v1/tokens/${enc(tokenId)}/pause`, { method: "POST" }, session),
  resumeToken: (session: Session, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(`/v1/tokens/${enc(tokenId)}/resume`, { method: "POST" }, session),
  adminPrincipals: (session: Session) =>
    managementRequest<PrincipalRecord[]>("/v1/admin/principals", {}, session),
  adminGroups: (session: Session) => managementRequest<GroupRecord[]>("/v1/admin/groups", {}, session),
  adminGroup: (session: Session, groupId: string) =>
    managementRequest<GroupDetail>(`/v1/admin/groups/${enc(groupId)}`, {}, session),
  refreshDirectoryGroup: (session: Session, groupId: string) =>
    managementRequest<ExternalGroupBinding[]>(`/v1/admin/groups/${enc(groupId)}/directory-refresh`, {method:"POST"},session),
  directorySearch: (session: Session, kind: "users" | "groups", query: string, signal: AbortSignal) =>
    managementRequest<{ results: import("./types").DirectoryChoice[] }>(
      `/v1/admin/directory/microsoft/${kind}?q=${enc(query)}`, { signal }, session),
  directoryMembers: (session: Session, objectId: string, signal?: AbortSignal) =>
    managementRequest<import("./types").DirectoryMemberList>(`/v1/admin/directory/microsoft/groups/${enc(objectId)}/members`, signal ? {signal} : {},session),
  adminExternalGroupBindings: (session: Session, groupId: string) =>
    managementRequest<ExternalGroupBinding[]>(
      `/v1/admin/groups/${enc(groupId)}/external-group-bindings`,
      {},
      session
    ),
  adminCreateExternalGroupBinding: (session: Session, groupId: string, externalGroupId: string) =>
    managementRequest<ExternalGroupBinding>(
      `/v1/admin/groups/${enc(groupId)}/external-group-bindings`,
      { method: "POST", body: JSON.stringify({ externalGroupId }) },
      session
    ),
  adminPatchExternalGroupBinding: (
    session: Session,
    groupId: string,
    bindingId: string,
    status: "active" | "disabled"
  ) =>
    managementRequest<ExternalGroupBinding>(
      `/v1/admin/groups/${enc(groupId)}/external-group-bindings/${enc(bindingId)}`,
      { method: "PATCH", body: JSON.stringify({ status }) },
      session
    ),
  adminDeleteExternalGroupBinding: (session: Session, groupId: string, bindingId: string) =>
    managementRequest<{ deleted: boolean }>(
      `/v1/admin/groups/${enc(groupId)}/external-group-bindings/${enc(bindingId)}`,
      { method: "DELETE" },
      session
    ),
  adminCreateGroup: (
    session: Session,
    body: { groupId: string; externalGroupId?: string; displayName?: string; description?: string; autoEnrollNewMicrosoftUsers?: boolean; agentTokenIssuance?: GroupAgentTokenIssuanceSetting; accessKeyTypes?: GroupAccessKeyTypes }
  ) =>
    managementRequest<GroupRecord>(
      "/v1/admin/groups",
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  adminPatchGroup: (
    session: Session,
    groupId: string,
    body: { displayName?: string | null; description?: string | null; status?: string; autoEnrollNewMicrosoftUsers?: boolean; agentTokenIssuance?: GroupAgentTokenIssuanceSetting; accessKeyTypes?: GroupAccessKeyTypes }
  ) =>
    managementRequest<GroupRecord>(
      `/v1/admin/groups/${enc(groupId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(body)
      },
      session
    ),
  adminAddGroupMember: (session: Session, groupId: string, principalId: string) =>
    managementRequest<{ ok: boolean }>(
      `/v1/admin/groups/${enc(groupId)}/members/${enc(principalId)}`,
      { method: "PUT" },
      session
    ),
  adminRemoveGroupMember: (session: Session, groupId: string, principalId: string) =>
    managementRequest<{ removed: boolean; effectiveMembershipRemains: boolean }>(
      `/v1/admin/groups/${enc(groupId)}/members/${enc(principalId)}`,
      { method: "DELETE" },
      session
    ),
  adminConfigStatus: (session: Session) =>
    managementRequest<ConfigStatusResult>("/v1/admin/config/status", {}, session),
  adminConfigReload: (session: Session) =>
    managementRequest<ConfigReloadResult>(
      "/v1/admin/config/reload",
      { method: "POST" },
      session
    ),
  adminPrincipal: (session: Session, principalId: string) =>
    managementRequest<PrincipalDetail>(`/v1/admin/principals/${enc(principalId)}`, {}, session),
  adminCreatePrincipal: (
    session: Session,
    body: PrincipalCreateBody
  ) =>
    managementRequest<PrincipalRecord>(
      "/v1/admin/principals",
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  adminIdentityToken: (session: Session, principalId: string) =>
    managementRequest<IdentityTokenMetadata>(`/v1/admin/principals/${enc(principalId)}/identity-token`, { cache: "no-store" }, session),
  adminRevealIdentityToken: (session: Session, principalId: string) =>
    managementRequest<{ token: string }>(`/v1/admin/principals/${enc(principalId)}/identity-token/reveal`, { method: "POST", cache: "no-store" }, session),
  adminSetIdentityToken: (session: Session, principalId: string, token: string) =>
    managementRequest<IdentityTokenMetadata>(`/v1/admin/principals/${enc(principalId)}/identity-token`, { method: "PUT", body: JSON.stringify({ token }) }, session),
  adminIdentityTokenAction: (session: Session, principalId: string, action: "generate" | "remove") =>
    managementRequest<IdentityTokenMetadata>(`/v1/admin/principals/${enc(principalId)}/identity-token${action === "remove" ? "" : `/${action}`}`, { method: action === "remove" ? "DELETE" : "POST" }, session),
  adminIdentityAccess: (session: Session, principalId: string) =>
    managementRequest<PrincipalIdentityAccess>(`/v1/admin/principals/${enc(principalId)}/identity-access`, { cache: "no-store" }, session),
  adminSetIdentityAccess: (session: Session, principalId: string, body: { paused: boolean; expectedVersion: number }) =>
    managementRequest<PrincipalIdentityAccess>(`/v1/admin/principals/${enc(principalId)}/identity-access`, { method: "PATCH", body: JSON.stringify(body) }, session),
  adminIdentityBindings: (session: Session, principalId: string) =>
    managementRequest<PrincipalIdentityBindingsResponse>(`/v1/admin/principals/${enc(principalId)}/identity-bindings`, { cache: "no-store" }, session),
  adminUpdateIdentityToken: (session: Session, principalId: string, body: IdentityPathSettings & { expectedRevision: number }) =>
    managementRequest<IdentityTokenMetadata>(`/v1/admin/principals/${enc(principalId)}/identity-token`, { method: "PATCH", body: JSON.stringify(body) }, session),
  adminCreateIdentityBinding: (session: Session, principalId: string, body: { namespace: string; username: string; readOnly: boolean }) =>
    managementRequest<PrincipalUsernameBinding>(`/v1/admin/principals/${enc(principalId)}/identity-bindings`, { method: "POST", body: JSON.stringify(body) }, session),
  adminUpdateIdentityBinding: (session: Session, principalId: string, bindingId: string, body: IdentityPathSettings & { expectedVersion: number }) =>
    managementRequest<PrincipalUsernameBinding>(`/v1/admin/principals/${enc(principalId)}/identity-bindings/${enc(bindingId)}`, { method: "PATCH", body: JSON.stringify(body) }, session),
  adminDeleteIdentityBinding: (session: Session, principalId: string, bindingId: string, expectedVersion: number) =>
    managementRequest<{ deleted: true }>(`/v1/admin/principals/${enc(principalId)}/identity-bindings/${enc(bindingId)}?expectedVersion=${expectedVersion}`, { method: "DELETE" }, session),
  adminServiceLimits: (session: Session, principalId: string) =>
    managementRequest<ServiceLimit[]>(`/v1/admin/principals/${enc(principalId)}/service-limits`, {}, session),
  adminSetServiceLimit: (session: Session, principalId: string, service: string, limit: ServiceLimitInput) =>
    managementRequest<ServiceLimit>(
      `/v1/admin/principals/${enc(principalId)}/service-limits/${enc(service)}`,
      { method: "PUT", body: JSON.stringify({ requests: limit.requests, windowSeconds: limit.windowSeconds }) },
      session
    ),
  adminClearServiceLimit: (session: Session, principalId: string, service: string) =>
    managementRequest<ServiceLimit>(
      `/v1/admin/principals/${enc(principalId)}/service-limits/${enc(service)}`,
      { method: "DELETE" },
      session
    ),
  adminPatchPrincipal: (
    session: Session,
    principalId: string,
    body: { displayName?: string | null; email?: string | null; status?: string }
  ) =>
    // `accountUsernameChange` says what an email change did to a person's username; null when no person's email changed.
    managementRequest<PrincipalRecord & { accountUsernameChange?: AccountUsernameChange | null }>(
      `/v1/admin/principals/${enc(principalId)}`,
      {
        method: "PATCH",
        body: JSON.stringify(body)
      },
      session
    ),
  adminSetAccess: (session: Session, principalId: string, body: { role?: PrincipalRole; selfServiceEnabled?: boolean; agentTokenIssuance?: PrincipalAgentTokenIssuanceSetting; accessKeyTypes?: PrincipalAccessKeyTypes }) =>
    managementRequest<PrincipalRecord>(`/v1/admin/principals/${enc(principalId)}/access`, { method: "PATCH", body: JSON.stringify(body) }, session),
  adminAddGroup: (session: Session, principalId: string, group: string) =>
    managementRequest<{ ok: boolean }>(
      `/v1/admin/principals/${enc(principalId)}/groups/${enc(group)}`,
      { method: "PUT" },
      session
    ),
  adminRemoveGroup: (session: Session, principalId: string, group: string) =>
    managementRequest<{ removed: boolean; effectiveMembershipRemains: boolean }>(
      `/v1/admin/principals/${enc(principalId)}/groups/${enc(group)}`,
      { method: "DELETE" },
      session
    ),
  adminLoginMethods: (session: Session, principalId: string) =>
    managementRequest<LoginMethodRecord[]>(
      `/v1/admin/principals/${enc(principalId)}/login-methods`,
      {},
      session
    ),
  adminResetLocalPassword: (session: Session, principalId: string, password: string, mustChangePassword = true) =>
    managementRequest<LoginMethodRecord>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/local-password`,
      {
        method: "PUT",
        body: JSON.stringify({ password, mustChangePassword })
      },
      session
    ),
  adminEnableLocalPassword: (session: Session, principalId: string, password: string, mustChangePassword = true) =>
    managementRequest<LoginMethodRecord>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/local-password/enable`,
      { method: "POST", body: JSON.stringify({ password, mustChangePassword, acknowledgeSeparateSignIn: true }) },
      session
    ),
  adminDisableLocalPassword: (session: Session, principalId: string) =>
    managementRequest<LoginMethodRecord>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/local-password`,
      { method: "DELETE" },
      session
    ),
  adminMicrosoftEnrollment: (session: Session, principalId: string) =>
    managementRequest<MicrosoftEnrollment | null>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/oidc/microsoft/enrollment`, {}, session
    ),
  adminCreateMicrosoftEnrollment: (session: Session, principalId: string, email: string) =>
    managementRequest<MicrosoftEnrollment>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/oidc/microsoft/enrollment`,
      { method: "POST", body: JSON.stringify({ email }) }, session
    ),
  adminEditMicrosoftEnrollment: (session: Session, principalId: string, body: { enrollmentId: string; expectedRevision: number; email: string }) =>
    managementRequest<MicrosoftEnrollment>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/oidc/microsoft/enrollment`,
      { method: "PATCH", body: JSON.stringify(body) }, session
    ),
  adminCancelMicrosoftEnrollment: (session: Session, principalId: string, fence: { enrollmentId: string; expectedRevision: number }) =>
    managementRequest<{ cancelled: boolean }>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/oidc/microsoft/enrollment?enrollmentId=${enc(fence.enrollmentId)}&expectedRevision=${enc(String(fence.expectedRevision))}`,
      { method: "DELETE" }, session
    ),
  adminLinkMicrosoftLogin: (session: Session, principalId: string, userObjectId: string) =>
    managementRequest<LoginMethodRecord & { accountUsernameChange?: AccountUsernameChange | null }>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/oidc/microsoft`,
      { method: "PUT", body: JSON.stringify({ userObjectId }) },
      session
    ),
  adminUnlinkMicrosoftLogin: (session: Session, principalId: string) =>
    managementRequest<{ unlinked: boolean }>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/oidc/microsoft`,
      { method: "DELETE" },
      session
    ),
  adminUnlockLocalPassword: (session: Session, principalId: string) =>
    managementRequest<LoginMethodRecord>(
      `/v1/admin/principals/${enc(principalId)}/login-methods/local-password/unlock`,
      { method: "POST" },
      session
    ),
  adminTokens: (session: Session, principalId?: string) => {
    const query = principalId ? `?principal=${enc(principalId)}` : "";
    return managementRequest<AdminBrokerTokenRecord[]>(`/v1/admin/tokens${query}`, {}, session);
  },
  adminPrincipalIssueToken: (
    session: Session,
    principalId: string,
    body: { name: string; tokenClass: "user_manage" | "admin"; ttl: string; scopes: Record<string, never> }
  ) =>
    managementRequest<IssuedAdminBrokerToken>(
      `/v1/admin/principals/${enc(principalId)}/tokens`,
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  adminToken: (session: Session, tokenId: string) =>
    managementRequest<AdminBrokerTokenRecord>(`/v1/admin/tokens/${enc(tokenId)}`, {}, session),
  adminRevokeToken: (session: Session, tokenId: string) =>
    managementRequest<AdminBrokerTokenRecord>(
      `/v1/admin/tokens/${enc(tokenId)}`,
      { method: "DELETE" },
      session
    ),
  adminPrincipalCredentialInputSchema: (session: Session, principalId: string, connection: string, profile: string) =>
    managementRequest<CredentialInputSchema>(`/v1/admin/principals/${encodeURIComponent(principalId)}/credentials/connections/${encodeURIComponent(connection)}/input-schema?profile=${encodeURIComponent(profile)}`, {}, session),
  adminPrincipalCredentialTargets: (session: Session, principalId: string) =>
    managementRequest<CredentialTarget[]>(
      `/v1/admin/principals/${enc(principalId)}/credentials/targets`,
      {},
      session
    ),
  adminPrincipalSaveCredential: (session: Session, principalId: string, connection: string, profile: string, secret: JsonBody, metadata: CredentialExpiration) =>
    managementRequest<ConnectionCredential>(adminConnectionPath(principalId, connection), credentialPutInit(profile, secret, metadata), session),
  adminPrincipalVerifyCredential: (session: Session, principalId: string, connection: string, input?: CredentialVerificationInput) =>
    managementRequest<ConnectionCredential>(`${adminConnectionPath(principalId, connection)}/verify`, verifyInit(input), session),
  adminPrincipalDeleteCredential: (session: Session, principalId: string, connection: string) =>
    managementRequest<ConnectionCredential>(adminConnectionPath(principalId, connection), { method: "DELETE" }, session),
  adminPrincipalAgentTokens: (session: Session, principalId: string, includeRevoked: boolean, includeExpired: boolean) => {
    const params = new URLSearchParams();
    if (includeRevoked) params.set("includeRevoked", "true");
    if (includeExpired) params.set("includeExpired", "true");
    const query = params.toString();
    return managementRequest<BrokerTokenRecord[]>(
      `/v1/admin/principals/${enc(principalId)}/agent-tokens${query ? `?${query}` : ""}`,
      {},
      session
    );
  },
  adminPrincipalAgentTokenOptions: (session: Session, principalId: string) =>
    managementRequest<AgentTokenOptions>(
      `/v1/admin/principals/${enc(principalId)}/agent-token-options`,
      {},
      session
    ),
  adminPrincipalIssueAgentToken: (
    session: Session,
    principalId: string,
    body: AgentTokenIssueBody
  ) =>
    managementRequest<IssuedBrokerToken>(
      `/v1/admin/principals/${enc(principalId)}/agent-tokens`,
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  adminPrincipalInspectAgentToken: (session: Session, principalId: string, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(
      `/v1/admin/principals/${enc(principalId)}/agent-tokens/${enc(tokenId)}`,
      {},
      session
    ),
  adminPrincipalRevokeAgentToken: (session: Session, principalId: string, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(
      `/v1/admin/principals/${enc(principalId)}/agent-tokens/${enc(tokenId)}`,
      { method: "DELETE" },
      session
    ),
  adminPrincipalPauseAgentToken: (session: Session, principalId: string, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(
      `/v1/admin/principals/${enc(principalId)}/agent-tokens/${enc(tokenId)}/pause`,
      { method: "POST" },
      session
    ),
  adminPrincipalResumeAgentToken: (session: Session, principalId: string, tokenId: string) =>
    managementRequest<BrokerTokenRecord>(
      `/v1/admin/principals/${enc(principalId)}/agent-tokens/${enc(tokenId)}/resume`,
      { method: "POST" },
      session
    ),
  /** A principal's credential list, in the shape of its own `GET /v1/credentials`. */
  adminPrincipalCredentials: (session: Session, principalId: string) =>
    managementRequest<CredentialList>(`/v1/admin/principals/${enc(principalId)}/credentials`, {}, session),
  adminDeleteCredential: (session: Session, credentialId: string) =>
    managementRequest<CredentialMetadata>(`/v1/admin/credentials/${enc(credentialId)}`, { method: "DELETE" }, session),
  adminPolicyStatus: (session: Session) =>
    managementRequest<PolicyStatusResult>("/v1/admin/policy/status", {}, session),
  adminPolicyCatalog: (session: Session) =>
    managementRequest<PolicyCatalogResult>("/v1/admin/policy/catalog", {}, session),
  adminServicePolicyManagers: (session: Session, service?: string) => {
    const params = new URLSearchParams();
    if (service) params.set("service", service);
    const query = params.toString();
    return managementRequest<ServicePolicyManagerAssignment[]>(
      `/v1/admin/policy/service-managers${query ? `?${query}` : ""}`,
      {},
      session
    );
  },
  adminGrantServicePolicyManager: (
    session: Session,
    service: string,
    principalId: string
  ) =>
    managementRequest<ServicePolicyManagerAssignment>(
      `/v1/admin/policy/services/${enc(service)}/managers/${enc(principalId)}`,
      { method: "PUT" },
      session
    ),
  adminRevokeServicePolicyManager: (
    session: Session,
    service: string,
    principalId: string
  ) =>
    managementRequest<ServicePolicyManagerDeleteResult>(
      `/v1/admin/policy/services/${enc(service)}/managers/${enc(principalId)}`,
      { method: "DELETE" },
      session
    ),
  adminPolicyGrants: (
    session: Session,
    filters: { subject?: string; service?: string; executionContext?: string; status?: string } = {}
  ) => {
    const params = new URLSearchParams();
    if (filters.subject) params.set("subject", filters.subject);
    if (filters.service) params.set("service", filters.service);
    if (filters.executionContext) params.set("executionContext", filters.executionContext);
    if (filters.status) params.set("status", filters.status);
    const query = params.toString();
    return managementRequest<PolicyGrantRecord[]>(
      `/v1/admin/policy/grants${query ? `?${query}` : ""}`,
      {},
      session
    );
  },
  adminPolicyGrant: (session: Session, grantRef: string) =>
    managementRequest<PolicyGrantRecord>(`/v1/admin/policy/grants/${enc(grantRef)}`, {}, session),
  adminCreatePolicyGrant: (session: Session, body: PolicyGrantWriteBody) =>
    managementRequest<PolicyMutationResult>(
      "/v1/admin/policy/grants",
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  adminPatchPolicyGrant: (session: Session, grantRef: string, body: PolicyGrantWriteBody) =>
    managementRequest<PolicyMutationResult>(
      `/v1/admin/policy/grants/${enc(grantRef)}`,
      {
        method: "PATCH",
        body: JSON.stringify(body)
      },
      session
    ),
  adminValidatePolicyGrant: (session: Session, body: PolicyGrantWriteBody) =>
    managementRequest<PolicyValidationResult>(
      "/v1/admin/policy/grants/validate",
      {
        method: "POST",
        body: JSON.stringify(body)
      },
      session
    ),
  adminEnablePolicyGrant: (session: Session, grantRef: string, expectedVersion: number) =>
    managementRequest<PolicyMutationResult>(
      `/v1/admin/policy/grants/${enc(grantRef)}/enable`,
      {
        method: "POST",
        body: JSON.stringify({ expectedVersion })
      },
      session
    ),
  adminDisablePolicyGrant: (session: Session, grantRef: string, expectedVersion: number) =>
    managementRequest<PolicyMutationResult>(
      `/v1/admin/policy/grants/${enc(grantRef)}/disable`,
      {
        method: "POST",
        body: JSON.stringify({ expectedVersion })
      },
      session
    ),
  adminAddPolicyGrantSubject: (
    session: Session,
    grantRef: string,
    expectedVersion: number,
    subject: string
  ) =>
    managementRequest<PolicyMutationResult>(
      `/v1/admin/policy/grants/${enc(grantRef)}/subjects`,
      {
        method: "POST",
        body: JSON.stringify({ expectedVersion, subject })
      },
      session
    ),
  adminRemovePolicyGrantSubject: (
    session: Session,
    grantRef: string,
    expectedVersion: number,
    subject: string,
    lastSubjectBehavior: "reject" | "disable_grant" = "reject"
  ) =>
    managementRequest<PolicyMutationResult>(
      `/v1/admin/policy/grants/${enc(grantRef)}/subjects/remove`,
      {
        method: "POST",
        body: JSON.stringify({ expectedVersion, subject, lastSubjectBehavior })
      },
      session
    ),
  adminDeletePolicyGrant: (session: Session, grantRef: string, expectedVersion: number) =>
    managementRequest<PolicyMutationResult>(
      `/v1/admin/policy/grants/${enc(grantRef)}?expectedVersion=${enc(String(expectedVersion))}`,
      { method: "DELETE" },
      session
    ),
  // The caller-filtered runtime catalog. Rendered auth descriptions are not needed.
  routeCatalog: () => discoveryRequest<RouteCatalog>("/v1/spec/catalog?auth=omit"),
  /** The request, with the account the broker showed it to (the envelope's principal). */
  applicationAuthorization: async (session: Session, requestId: string): Promise<ApplicationAuthorization> => {
    const { result, principal } = await managementEnvelope<Omit<ApplicationAuthorization, "principal">>(`/v1/applications/authorizations/${enc(requestId)}`, { cache: "no-store" }, session);
    if (typeof principal !== "string" || !principal) throw new ApiError("The broker did not say which account the request was shown to.", 502);
    return { ...result, principal };
  },
  /** `principalId` is the account the page displayed; the broker refuses a decision from any other session. */
  decideApplicationAuthorization: (session: Session, requestId: string, decision: ApplicationDecision["decision"], principalId: string) =>
    managementRequest<ApplicationDecision>(`/v1/applications/authorizations/${enc(requestId)}/decision`, { method: "POST", cache: "no-store", body: JSON.stringify({ decision, principalId }) }, session),
  applicationAccess: (session: Session) =>
    managementRequest<{ access: ApplicationAccess[] }>("/v1/applications/access", { cache: "no-store" }, session).then((result) => result.access),
  removeApplicationAccess: (session: Session, accessId: string) =>
    managementRequest<{ removed: true }>(`/v1/applications/access/${enc(accessId)}`, { method: "DELETE" }, session),
  removeApplicationGrant: (session: Session, accessId: string, grantId: string) =>
    managementRequest<{ removed: true }>(`/v1/applications/access/${enc(accessId)}/grants/${enc(grantId)}`, { method: "DELETE" }, session),
  adminApplicationAccess: (session: Session, principalId: string) =>
    managementRequest<{ access: ApplicationAccess[] }>(`/v1/admin/principals/${enc(principalId)}/application-access`, { cache: "no-store" }, session).then((result) => result.access),
  adminUpdateApplicationAccess: (session: Session, principalId: string, accessId: string, body: IdentityPathSettings & { expectedVersion: number }) =>
    managementRequest<ApplicationAccess>(`/v1/admin/principals/${enc(principalId)}/application-access/${enc(accessId)}`, { method: "PATCH", body: JSON.stringify(body) }, session),
  adminRemoveApplicationAccess: (session: Session, principalId: string, accessId: string, expectedVersion: number) =>
    managementRequest<{ removed: true }>(`/v1/admin/principals/${enc(principalId)}/application-access/${enc(accessId)}?expectedVersion=${expectedVersion}`, { method: "DELETE" }, session),
  adminRemoveApplicationGrant: (session: Session, principalId: string, accessId: string, grantId: string) =>
    managementRequest<{ removed: true }>(`/v1/admin/principals/${enc(principalId)}/application-access/${enc(accessId)}/grants/${enc(grantId)}`, { method: "DELETE" }, session),
  // A person's own access keys: browser session only, not gated by self-service.
  accessKeyOptions: (session: Session) =>
    managementRequest<AccessKeyOptions>("/v1/access-keys/options", { cache: "no-store" }, session),
  /** One page of the person's keys, including revoked and expired keys. */
  accessKeys: (session: Session, cursor = "") => {
    const query = new URLSearchParams(cursor ? { cursor, limit: "50" } : { includeRevoked: "true", includeExpired: "true", limit: "50" });
    return managementRequest<AccessKeysPage>(`/v1/access-keys?${query}`, { cache: "no-store" }, session);
  },
  issueAccessKey: (session: Session, body: AccessKeyIssueBody) =>
    managementRequest<IssuedAccessKey>("/v1/access-keys", { method: "POST", cache: "no-store", body: JSON.stringify(body) }, session),
  revokeAccessKey: (session: Session, keyId: string) =>
    managementRequest<RevokedAccessKey>(`/v1/access-keys/${enc(keyId)}`, { method: "DELETE" }, session),
  adminAccessKeyTypes: (session: Session) =>
    managementRequest<{ accessKeyTypes: AccessKeyType[] }>("/v1/admin/access-key-types", {}, session).then((result) => result.accessKeyTypes),
  /** One page of an account's keys. The continuation carries its owner and filters. */
  adminAccessKeys: (session: Session, principalId: string, cursor = "") => {
    const query = new URLSearchParams(cursor ? { cursor, limit: "50" } : { principal: principalId, includeRevoked: "true", includeExpired: "true", limit: "50" });
    return managementRequest<AccessKeysPage>(`/v1/admin/access-keys?${query}`, { cache: "no-store" }, session);
  },
  adminIssueAccessKey: (session: Session, principalId: string, body: AccessKeyIssueBody) =>
    managementRequest<IssuedAccessKey>(`/v1/admin/principals/${enc(principalId)}/access-keys`, { method: "POST", cache: "no-store", body: JSON.stringify(body) }, session),
  adminRevokeAccessKey: (session: Session, keyId: string) =>
    managementRequest<RevokedAccessKey>(`/v1/admin/access-keys/${enc(keyId)}`, { method: "DELETE" }, session),
  adminSetAccountUsername: (session: Session, principalId: string, body: AccountUsernameSetBody) =>
    managementRequest<PrincipalAccountUsername & { accountUsernameChange: AccountUsernameChange }>(`/v1/admin/principals/${enc(principalId)}/account-username`, { method: "PUT", body: JSON.stringify(body) }, session),
  adminConfirmAccountUsername: (session: Session, principalId: string, accountUsername: string) =>
    managementRequest<PrincipalAccountUsername>(`/v1/admin/principals/${enc(principalId)}/account-username/confirm`, { method: "POST", body: JSON.stringify({ accountUsername }) }, session),
  auditOptions: (session: Session, scope: "admin" | "self") =>
    managementRequest<AuditOptions>(scope === "admin" ? "/v1/admin/audit/options" : "/v1/audit/options", {}, session),
  /** One page of audit records. `params` are sent as given: callers omit empty filters. */
  auditEvents: (session: Session, scope: "admin" | "self", params: Record<string, string>) => {
    const query = new URLSearchParams(params).toString();
    const base = scope === "admin" ? "/v1/admin/audit/events" : "/v1/audit/events";
    return managementRequest<AuditEventsPage>(`${base}${query ? `?${query}` : ""}`, {}, session);
  },
  auditRequest: (session: Session, scope: "admin" | "self", brokerRequestId: string) =>
    managementRequest<AuditRequestTimeline>(
      `${scope === "admin" ? "/v1/admin/audit/requests" : "/v1/audit/requests"}/${enc(brokerRequestId)}`,
      {},
      session
    )
};
