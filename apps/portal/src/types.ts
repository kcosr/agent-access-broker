export type ThemeMode = "light" | "dark";

export type TokenTtlPolicy = {
  defaultTtl: string | null;
  maxTtl: string | null;
  options: string[];
};

export type AgentTokenIssuanceMode = "disabled" | "read_only" | "write_capable";
export type PrincipalAgentTokenIssuance = AgentTokenIssuanceMode | "inherit";
export type PrincipalAgentTokenIssuanceSetting = {
  mode: PrincipalAgentTokenIssuance;
  allowedExecutionContexts: string[];
};
export type GroupAgentTokenIssuanceSetting = {
  mode: AgentTokenIssuanceMode;
  allowedExecutionContexts: string[];
};
export type AgentTokenIssuancePolicy = {
  source: "user" | "groups" | "default";
  contexts: {
    executionContext: string;
    mode: "read_only" | "write_capable";
    groupIds: string[];
  }[];
};

export type TokenIssuancePolicy = {
  selfAgentInvoke?: TokenTtlPolicy & { access: AgentTokenIssuancePolicy };
  administered?: {
    agentInvoke: TokenTtlPolicy;
    userManage: TokenTtlPolicy;
    admin: TokenTtlPolicy;
  };
};

/** Registered resource type id; the broker publishes the registered set as `resourceTypes`. */
export type ResourceType = string;

/** Broker-provided description of a registered resource type. */
export type ResourceTypeMetadata = {
  id: ResourceType;
  label: string;
  pluralLabel: string;
  example: string;
  selectors: string[];
  /** Whether resources of this type may be excluded by resource groups. */
  supportsExclusions: boolean;
  attributes?: ResourceAttributeMetadata[];
  /** Present only when the type accepts namespace selectors. */
  namespace?: { label: string; membersLabel: string; example: string };
  subtree?: { label: string; membersLabel: string; example: string };
  /** The imported service that declares the type. */
  importedService?: string;
  /** Present when the declaring import no longer does: the type accepts no new resources. */
  removed?: true;
};

export type OAuthScopeMode = "explicit" | "server_default";

/** A service consuming a credential connection, as list and target rows name it. */
export type ConnectionConsumer = {
  service: string;
  displayName: string;
  /** Whether this service offers credential verification, independently of its form inputs. */
  credentialVerificationSupported: boolean;
  /** Inputs verifying through this service needs besides the credential (a Git gateway: `repository`); empty when none. */
  credentialVerificationInputs: string[];
  /** Controller aliases available for job credential verification by this credential's owner. */
  credentialVerificationControllers?: string[];
};

/** One OAuth registration the signed-in user's credential connections use. */
/**
 * What the broker knows about revoking the owner's ended token families of
 * a registration at the provider, most severe of several reported.
 * `not_requested` when nothing was kept for revocation, as for providers the
 * broker cannot revoke tokens at.
 */
export type RemoteRevocation = "not_requested" | "pending" | "revoked" | "failed" | "unconfirmed";
export type OAuthConnectionTarget = {
  registration: string;
  /** The first selecting connection's display name. */
  displayName: string;
  /** What connecting allows, as a consuming service's backend describes it. */
  connectionDescription: string | null;
  /** Consuming services the user may set up through. */
  consumers: ConnectionConsumer[];
  /** Consuming services the connection serves too, which the user is not entitled to. */
  otherConsumers: number;
  /**
   * Null, like `scopeMode` and `target`, on a cleanup-only row for a
   * registration no credential connection selects any more: its consented
   * profile is unknown.
   */
  permissionProfile: string | null;
  scopeMode: OAuthScopeMode | null;
  requestedScopes: string[];
  target: string | null;
  canConnect: boolean;
  connectUnavailableReason: null | "no_personal_access" | "service_unavailable" | "login_binding_required";
  canDisconnect: boolean;
  remoteRevocation: RemoteRevocation;
  connection: null | {
    connectionId: string | null;
    subjectId: string | null;
    displayName: string | null;
    status: "ready" | "reconnect_required" | "operator_action_required" | "disconnected";
    reason: string | null;
    targets: Array<{ id: string; name: string; audience: string; scopes: string[] }>;
  };
};
/** Administrative OAuth metadata omits the owner-only consent controls. */
export type AdminOAuthConnectionTarget = Omit<OAuthConnectionTarget, "canConnect" | "connectUnavailableReason">;

export type ScalarResourceSelector = { kind: "exact" | "namespace"; value: string } | { kind: "all" };
export type ResourceSelector = ScalarResourceSelector | { kind: "subtree"; value: string };
export type ResourceSelection = { resourceIds: string[]; resourceGroupIds: string[] };
export type ResourceDefinition = {
  id: string; resourceType: ResourceType; selector: ResourceSelector;
  displayName?: string | null; browserUrl?: string | null; allowedExecutionContexts: string[]; enabled: boolean;
};
export type ResourceAttributeMetadata = { name: string; label: string; description: string; required: boolean; secret: boolean };
/** Who created and last changed a managed catalog entry (catalog management reads; absent from policy catalogs). */
export type CatalogStamp = { createdAt?: string; createdBy?: string; updatedAt?: string; updatedBy?: string };
export type ResourceRecord = ResourceDefinition & CatalogStamp & { version: number; configuredAttributes?: string[] };
export type ResourceGroupRecord = {
  id: string; name: string; includedResourceIds: string[]; excludedResourceIds: string[];
  version: number;
} & CatalogStamp;
export type ResourceGroupSummary = Pick<ResourceGroupRecord, "id" | "name">;
export type ResourceCatalog = { resources: ResourceDefinition[]; resourceGroups: ResourceGroupSummary[] };
export type CatalogMutation<T> = { record: T; previousRevision: { generation: number }; revision: { generation: number } };
export type ResourceWriteBody = Omit<ResourceRecord, "id" | "version" | "configuredAttributes" | keyof CatalogStamp> & { id?: string; expectedVersion?: number; attributes?: Record<string, string> };
export type ResourceGroupWriteBody = Omit<ResourceGroupRecord, "id" | "version" | keyof CatalogStamp> & { id?: string; expectedVersion?: number };

export type AgentTokenOptions = {
  agentTokenIssuancePolicy: AgentTokenIssuancePolicy;
  policyGeneration: number;
  resources: ResourceDefinition[];
  resourceGroups: ResourceGroupSummary[];
  executionContexts: string[];
  services: AgentTokenServiceOption[];
  /**
   * The HTTP MCP endpoint that accepts an issued token as `Authorization:
   * Bearer`; null when no suitable endpoint is configured.
   */
  mcp: AgentTokenMcpEndpoint | null;
};

export type AgentTokenMcpEndpoint = { url: string };

/** One policy selection can enhance multiple reads with different scopes. */
export type SupplementalPermission = {
  id: string;
  label: string;
  description: string;
  readOnly: boolean;
  bindings: { resourceScope: string; actions: string[]; credentialModes: string[] }[];
};

/**
 * A service the principal holds grants for. Display name and broker hosts do
 * not depend on the caller's execution context (unlike agent discovery).
 */
export type AgentTokenServiceOption = {
  service: string;
  displayName: string;
  /** Hosts agents use for a gateway service (e.g. Git over HTTP); empty otherwise. */
  brokerHosts: string[];
  executionContexts: string[];
  actions: AgentTokenActionOption[];
  supplementalPermissions?: (SupplementalPermission & { executionContexts: string[] })[];
};

export type EffectiveAccessClause = { included: ScalarResourceSelector[]; excluded: ScalarResourceSelector[]; excludedRequests?: EffectiveAccessClause[] };
export type TypedResourceSelector = { resourceType: ResourceType; selector: ResourceSelector };
export type LocationBoundary = { included: TypedResourceSelector[]; excluded: TypedResourceSelector[] };
export type LocationClause = { required: number[]; excludedRequests: number[]; credentialMode: string };
export type LocationAccessDetail = {
  resourceTypes: ResourceType[];
  domain: string;
  enforcement: "request" | "results";
  containmentVerification: "at_invocation";
  requiresRuntimeRootVisibility?: boolean;
} & ({ projectionStatus: "complete"; boundaries: LocationBoundary[]; clauses: LocationClause[] }
  | { projectionStatus: "too_complex"; reasonCode: "resource_access_too_complex" });
export type LocationAccess = { scope: "location" } & LocationAccessDetail;
export type EffectiveResourceAccess = { scope: "resource"; resourceType: ResourceType } & (
  | { supplementalTo?: string; projectionStatus?: never; clauses: EffectiveAccessClause[] }
  | { supplementalTo: string; projectionStatus: "complete"; clauses: EffectiveAccessClause[] }
  | { supplementalTo: string; projectionStatus: "too_complex"; reasonCode: "resource_access_too_complex" }
);
export type EffectiveAccessScope = { scope: "unscoped" } | EffectiveResourceAccess | LocationAccess;
export type EffectiveAccessItem = { service: string; action: string; executionContext: string } & EffectiveAccessScope;
export type ResourceLocationService = {
  service: string; resourceTypes: ResourceType[]; siteHost: string;
  locationKinds: string[]; coverageKinds: string[]; normalizationRoute: string;
};
export type ResourceLocationRequest = { service: string; url: string; coverage: "space" | "exact" | "subtree" };
export type NormalizedResourceLocation = {
  resourceType: ResourceType; selector: ResourceSelector; locationKind: string;
  verification: "not_checked";
};
export type SupplementalAccess = {
  service: string;
  permission: string;
  action: string;
  executionContext: string;
  credentialMode: string;
  domain: string;
  state: "not_usable" | "at_invocation" | "unknown";
  coverage?: LocationAccessDetail;
};
export type EffectiveAccessResult = {
  policyGeneration: number;
  access: EffectiveAccessItem[];
  supplementalPermissions?: SupplementalAccess[];
};
export type GrantEffectiveAccessBody = { service: string; credentialMode: string; actions: string[]; executionContexts: string[]; resources: ResourceSelection };
export type TokenEffectiveAccessBody = Pick<AgentTokenIssueBody, "readOnly" | "allowedServices" | "allowedExecutionContexts" | "serviceRestrictions">;
export type ResourceUsage = { kind: string; id: string; service?: string | null; principalId?: string | null; viaGroupId?: string | null; effect?: string | null };
export type ResourceUsedBy = ResourceUsage[];

export type AgentTokenActionOption = {
  action: string;
  description: string;
  /** The primary permission required alongside this supplemental action on the same resource. */
  supplementalTo?: string;
  /** True only when the action is explicitly classified read-only. */
  readOnly: boolean;
  requiredScopeTypes: string[];
  executionContexts: string[];
} & (
  | { scope: "unscoped" }
  | { scope: "resource"; resourceType: ResourceType; effectiveAccessByExecutionContext: Record<string, EffectiveAccessClause[]> }
  | { scope: "location"; resourceTypes: ResourceType[]; domain: string; effectiveAccessByExecutionContext: Record<string, LocationAccessDetail> }
);

export type AgentTokenServiceRestriction = {
  actions: string[];
  resources?: ResourceSelection;
};

export type AgentTokenIssueBody = {
  readOnly: boolean;
  name: string;
  ttl?: string;
  never?: boolean;
  allowedServices?: string[];
  allowedExecutionContexts: string[];
  serviceRestrictions?: Record<string, AgentTokenServiceRestriction>;
};

export type SignInMethods = {
  localPassword: "absent" | "active" | "disabled";
  microsoft: "absent" | "active" | "disabled";
};

export type Session = {
  signInMethods?: SignInMethods;
  authenticated: boolean;
  principal?: string;
  displayName?: string | null;
  email?: string | null;
  groups?: string[];
  tokenClass?: string;
  loginMethod?: string;
  expiresAt?: string;
  passwordChangeRequired?: boolean;
  role?: PrincipalRole;
  selfServiceEnabled?: boolean;
  policyManagementServices?: string[];
  csrfHeader?: string;
  csrfToken?: string;
  tokenIssuancePolicy?: TokenIssuancePolicy;
  /** Management is enabled and the configured audit destination supports queries. */
  auditQueryable?: boolean;
  returnTo?: string;
  loginOptions?: {
    localPassword?: { enabled: boolean };
    microsoft?: {
      enabled: boolean;
      available: boolean;
      displayName: string;
      startPath: string;
    };
  };
};

export type CredentialInputField = {
  name: string;
  required: boolean;
  secret: boolean;
  prompt: string;
  description?: string;
  inputMethods?: string[];
};

export type CredentialInputPolicy = "token_header" | "http_basic" | "command_stdin";

/** Broker-derived input contract; never a writable credential kind selector. */
export type CredentialInputDescriptor = {
  credentialKind: string;
  inputPolicy?: CredentialInputPolicy;
  fields: CredentialInputField[];
};

export type CredentialInputSchema = CredentialInputDescriptor & {
  connection: string;
  profile: string;
};

/** A token profile (token type) a connection accepts from the principal, with its input form. */
export type CredentialTokenProfile = {
  profile: string;
  /** The name a consuming service declares; show the profile when null. */
  label: string | null;
  credentialKind: string;
  inputSchema: CredentialInputSchema;
};

/** A credential connection whose token the principal can store now. */
export type CredentialTarget = {
  connection: string;
  displayName: string;
  consumers: ConnectionConsumer[];
  otherConsumers: number;
  /** The token profiles the principal may store, in configuration order; never empty. */
  tokenProfiles: CredentialTokenProfile[];
};

/** Lifecycle and verification fields every stored credential has. */
export type CredentialExpiration =
  | { expiresAt?: never; neverExpires?: never }
  | { expiresAt: string; neverExpires?: never }
  | { neverExpires: true; expiresAt?: never };

export type CredentialState = {
  credentialId: string;
  ownerPrincipal: string;
  ownerKind: string;
  profile: string;
  credentialKind: string;
  metadata: Record<string, unknown>;
  expiration: "unknown" | "never" | "scheduled" | "expiring_soon" | "expired";
  status: string;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  updatedBy: string;
  lastUsedAt?: string | null;
  lastVerifiedAt?: string | null;
  verificationStatus?: string | null;
  lastVerificationAttemptAt?: string | null;
  lastVerificationErrorCode?: string | null;
};

/** A stored row with its stored service column and name (retained-row deletes). */
export type CredentialMetadata = CredentialState & { service: string; name: string };

/** The label a consumer of the row's connection declares for its stored profile; show the profile when null. */
type StoredProfileLabel = { label: string | null };

/** A stored row the configuration no longer selects, as the credential list reports it. */
export type RetainedCredential = CredentialMetadata & StoredProfileLabel;

/** A connection's active token, keyed by its connection. */
export type ConnectionCredential = CredentialState &
  StoredProfileLabel & {
    connection: string;
    /** The consumer whose probe answered the latest verification; `null` for a local check. */
    probeService?: string | null;
  };

export type CredentialMethod = "token" | "oauth" | "unavailable";

/** One credential connection of the principal, whatever its method. */
export type CredentialConnection = {
  connection: string;
  displayName: string;
  method: CredentialMethod;
  consumers: ConnectionConsumer[];
  otherConsumers: number;
  /** The token profiles the principal may store, for the token method; empty otherwise. */
  tokenProfiles: CredentialTokenProfile[];
  registration: string | null;
  /** For the OAuth method, as `GET /v1/oauth/connections` reports it. */
  remoteRevocation: RemoteRevocation | null;
  credential: ConnectionCredential | null;
};

/** `GET /v1/credentials`: the caller's connections and the stored rows the configuration no longer selects. */
export type CredentialList = {
  connections: CredentialConnection[];
  retained: RetainedCredential[];
};

export type CredentialVerificationInput = {
  /** The consuming service to verify through. */
  service?: string;
  repository?: string;
  projectKey?: string;
  controller?: string;
  job?: string;
};

export type BrokerTokenRecord = {
  tokenId: string;
  principalId: string;
  name: string;
  tokenClass: string;
  scopes: {
    /** Explicit on valid agent-token scopes; absent on management or retained invalid scopes. */
    readOnly?: boolean;
    allowedServices?: string[];
    allowedExecutionContexts?: string[];
    serviceRestrictions?: Record<string, AgentTokenServiceRestriction>;
    [key: string]: unknown;
  };
  createdAt: string;
  expiresAt?: string | null;
  pausedAt?: string | null;
  pausedBy?: string | null;
  revokedAt?: string | null;
  revokedBy?: string | null;
  lastUsedAt?: string | null;
  createdBy: string;
};

export type AdminBrokerTokenRecord = BrokerTokenRecord & {
  browserSession: boolean;
};

export type PrincipalRole = "user" | "auditor" | "service_policy_manager" | "admin";

export type PrincipalKind = "user" | "service_account" | "system";

export type PrincipalCreateBody = {
  displayName?: string;
  email?: string;
  role?: PrincipalRole;
  selfServiceEnabled?: boolean;
  agentTokenIssuance?: PrincipalAgentTokenIssuanceSetting;
} & (
  | { kind: "user"; microsoftUserObjectId: string; principalId?: never; microsoftEnrollment?: never }
  | { kind: "user"; microsoftEnrollment: { email: string }; principalId?: never }
  | { kind: "user" | "service_account"; principalId: string; microsoftEnrollment?: never }
);

export type MicrosoftEnrollment = {
  enrollmentId: string;
  principalId: string;
  tenantId: string;
  matchEmail: string;
  revision: number;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  updatedBy: string;
};

export type PrincipalRecord = {
  /** Present on administration list and detail responses. */
  microsoftBlockedAt?: string | null;
  microsoftEnrollment: MicrosoftEnrollment | null;
  signInMethods: SignInMethods;
  principalId: string;
  kind: PrincipalKind;
  displayName?: string | null;
  email?: string | null;
  externalSubject?: string | null;
  status: string;
  groups: string[];
  role: PrincipalRole;
  selfServiceEnabled: boolean;
  agentTokenIssuance: PrincipalAgentTokenIssuanceSetting;
  /** Which access key types the account overrides (principal detail and the access PATCH response). */
  accessKeyTypes?: PrincipalAccessKeyTypes;
  createdAt: string;
  updatedAt: string;
  disabledAt?: string | null;
  createdBy: string;
};

export type GroupRecord = {
  linked?: boolean;
  localMemberCount?: number;
  failingMappingCount?: number;
  agentTokenIssuance: GroupAgentTokenIssuanceSetting;
  /** The access key types the group allows. */
  accessKeyTypes?: GroupAccessKeyTypes;
  groupId: string;
  displayName?: string | null;
  description?: string | null;
  status: string;
  autoEnrollNewMicrosoftUsers: boolean;
  createdAt?: string | null;
  createdBy?: string | null;
  updatedAt?: string | null;
  updatedBy?: string | null;
  disabledAt?: string | null;
  memberCount: number;
};

export type GroupMemberRecord = {
  principalId: string;
  kind?: string | null;
  displayName?: string | null;
  email?: string | null;
  status?: string | null;
  createdAt?: string | null;
  createdBy?: string | null;
  membership?: GroupMembershipProvenance | null;
};

export type DirectoryChoice = {
  objectId: string;
  displayName: string;
  /** User search results only. */
  accountEnabled?: boolean;
  mail?: string | null;
  userPrincipalName?: string | null;
  linkedPrincipalId?: string | null;
  mappedGroupId?: string | null;
};
export type DirectoryMember = { objectId: string; displayName: string; mail: string | null; accountEnabled: boolean; principalId: string | null };
export type DirectoryMemberList = { group: {objectId: string; displayName: string}; count: number; members: DirectoryMember[] };

export type ExternalGroupBinding = {
  directoryName?: string | null;
  directoryRefreshedAt?: string | null;
  directoryError?: string | null;
  bindingId: string;
  externalGroupId: string;
  groupId: string;
  status: "active" | "disabled";
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
};

export type GroupMembershipProvenance = {
  groupId: string;
  effective: boolean;
  source: string;
  local: { addedAt: string; addedBy: string } | null;
  microsoft: Array<{
    bindingId: string;
    externalGroupId: string;
    observedAt: string;
    validUntil: string | null;
    current: boolean;
  }>;
};

export type GroupPolicyReference = {
  grantRef: string;
  writable: boolean;
  grantId?: string | null;
  index?: number | null;
  subjects: string[];
  service: string;
  actions: string[];
  executionContexts: string[];
  credentialMode: string;
  priority?: number | null;
  resources: ResourceSelection;
  status: string;
  description?: string | null;
  version?: number | null;
  updatedAt?: string | null;
  updatedBy?: string | null;
  derivedViaSubjects?: string[];
  derivedViaGroups?: string[];
};

export type PolicyReferenceSection = {
  kind: string;
  title: string;
  subject?: string | null;
  subjectRuntimeEligible: boolean;
  runtimeIneligibleReason?: string | null;
  references: GroupPolicyReference[];
};

export type GroupDetail = GroupRecord & {
  members: GroupMemberRecord[];
  policyReferenceSections: PolicyReferenceSection[];
};

export type PrincipalDetail = PrincipalRecord & {
  /** Present during a Microsoft block. False when an administrator also disabled the account. */
  microsoftLiftsDisable?: boolean;
  agentTokenIssuancePolicy: AgentTokenIssuancePolicy;
  /** The server's per-type decision for every configured access key type. */
  accessKeyTypePolicy?: AccessKeyTypePolicy;
  /** A person's or service account's username; null for other kinds. */
  accountUsername?: PrincipalAccountUsername | null;
  /** Why no access key of the account can work now, when the cause is in the account; null otherwise and for other kinds. */
  accessKeyProblem?: AccessKeyAccountProblem | null;
  groupMemberships: GroupMembershipProvenance[];
  activePolicyGroupSubjects: string[];
  policyReferenceSections: PolicyReferenceSection[];
};

export type LoginMethodRecord = {
  loginMethodId: string;
  principalId: string;
  method: string;
  externalProvider?: string | null;
  externalSubject?: string | null;
  oidc?: {
    provider: "microsoft";
    tenantId: string;
    userObjectId: string;
    /** Group renewal of this Microsoft method; null when it has no renewal record. */
    membershipRenewal: MicrosoftMembershipRenewal | null;
    groupsReceived: boolean | null;
  };
  status: string;
  passwordSetAt?: string | null;
  mustChangePassword: boolean;
  /** Whether any source is currently locked out of this local password. */
  locked: boolean;
  /** Latest active lockout expiry across sources. */
  lockedUntil?: string | null;
  createdAt: string;
  updatedAt: string;
  createdBy: string;
  updatedBy: string;
};

export type IssuedBrokerToken = {
  token: string;
  record: BrokerTokenRecord;
};

export type IssuedAdminBrokerToken = {
  token: string;
  record: AdminBrokerTokenRecord;
};

export type IdentitySummary = {
  principal: string;
  groups: string[];
  policyGroups?: string[];
  authenticated: boolean;
  /** Present for a trusted fingerprint identity: whether its access path is read-only. */
  readOnlyAccess?: boolean;
  /** Present for a parsed issued agent token; independent of trusted access paths. */
  brokerToken?: { readOnly: boolean };
};

/** The limit a caller sees for one visible service on `/v1/me`; no default/override distinction. */
export type SelfServiceLimit = {
  service: string;
  requests: number;
  windowSeconds: number;
};

/** One occurrence in the current viewer's access read. */
export type AccessReminder = {
  id: string;
  code: string;
  severity: "error" | "warning";
  message: string;
  deadline: string | null;
  services: string[];
  servicesTruncated: boolean;
  action: { label: string; href: string } | null;
};

/** The portal uses only the owner's reminders and server clock from the access summary. */
export type AccountAccess = {
  scope: "account" | "caller";
  profile: { principal: string; authentication: string };
  asOf: string;
  nextChangeAt: string | null;
  status: "complete" | "partial" | "unavailable";
  notificationCount: number;
  notifications: AccessReminder[];
};

/** `GET /v1/me` supplies the caller's identity, service limits and optional access report. */
export type MeResult = IdentitySummary & {
  access?: AccountAccess;
  /** Present only for an authenticated caller. */
  systemAttention?: boolean;
  serviceLimits: SelfServiceLimit[];
  /** Present when the caller's principal has a Microsoft login method. */
  microsoftMembership?: MicrosoftMembership;
  accountUsernameNotice: { previousName: string; currentName: string | null; endedKeys: number } | null;
};

/** A renewal record's state; an ended renewal reports why it ended. */
export type MicrosoftMembershipRenewalState = "active" | "retrying" | "blocked" | "sign_in_required" | "not_issued" | "identity_mismatch";

/** Why the latest renewal attempt of a `retrying` or `blocked` record failed. */
export type MicrosoftMembershipRenewalFailureCode =
  | "groups_incomplete"
  | "client_rejected"
  | "request_rejected"
  | "invalid_response"
  | "throttled"
  | "unavailable";

/** Renewal of one Microsoft login method's group evidence. */
export type MicrosoftMembershipRenewal = {
  state: MicrosoftMembershipRenewalState;
  lastRenewedAt: string | null;
  nextAttemptAfter: string | null;
  lastFailure: { code: MicrosoftMembershipRenewalFailureCode; at: string } | null;
};

/** `/v1/me` `microsoftMembership`: the caller's Microsoft group evidence window and its renewal. */
export type MicrosoftMembership = {
  directory: boolean;
  groupsReceived: boolean | null;
  /** Configured for this provider. Directory integration pauses renewal. */
  renewalEnabled: boolean;
  /** Earliest deadline, including a transfer between membership sources. */
  validUntil: string | null;
  renewal: MicrosoftMembershipRenewal | null;
};

/** Admin view of a principal's effective limit for one configured service. */
export type ServiceLimit = SelfServiceLimit & {
  /** The configuration tier supplying the effective rate. */
  source: "principal" | "service" | "default";
};

export type ServiceLimitInput = {
  requests: number;
  windowSeconds: number;
};


export type ConfigReloadAttempt = {
  trigger: string;
  attemptedAt: string;
  decision: string;
  reasonCode?: string | null;
  candidateConfigHash?: string | null;
  previousGeneration: number;
  activeGeneration: number;
  message?: string | null;
};

export type OwnershipStatus = {
  role: "serving";
  generation: number;
  approvedConfigurationRevision: number;
  appliedConfigurationRevision: number;
  keySetRevision: number;
  admissionRevision: number;
  lastRenewalAgeMs: number;
  reconciliation: "complete" | "pending";
};

export type ManagedStorageStatus = {
  sampledAt: string;
  requestSnapshot: {
    pollIntervalMs: number;
    refreshIntervalMs: number;
    maxAgeMs: number;
    reloadFailed: number;
  } & (
    | { state: "absent"; fullReadAgeMs: null; dirtyKeys: null }
    | { state: "present" | "expired"; fullReadAgeMs: number; dirtyKeys: number }
  );
  dataPool: { size: number; maxSize: number; available: number; waiting: number };
  policyConfirmation: {
    state: "pending" | "confirmed" | "delayed" | "expired";
    available: boolean;
    ageMs: number | null;
    maxAgeMs: number | null;
  } | null;
};

export type ConfigStatusResult = {
  nodeId: string;
  policyGeneration: number;
  ownership: OwnershipStatus | null;
  managedStorage: ManagedStorageStatus | null;
  audit: {
    type: "sqlite" | "jsonl" | "postgresql";
    delivery: {
      healthy: boolean;
      pending: number;
      pendingBytes: number;
      oldestPendingMs: number | null;
      lastSuccessAt: string | null;
      retries: number;
      dropped: number;
      droppedPrivileged: number;
      uncertain: number;
    };
  } | null;
  microsoftDirectory: { enabled: boolean; failingMappings: number };
  microsoftEnrollment: { available: boolean; tenantId: string | null };
  generation: number;
  configHash: string;
  loadedAt: string;
  identityAuthority: string;
  policyAuthority: string;
  bodyHardCapBytes: number;
  reloadTimeoutMs: number;
  shutdownTimeoutMs: number;
  lastReloadAttempt?: ConfigReloadAttempt | null;
};

/**
 * The application tokens a reload ended because the new registration no
 * longer mints them, or that this step failed (the configuration is active
 * either way).
 */
export type ApplicationTokensOutcome =
  | { status: "reconciled"; applications: { applicationId: string; reason: string; revokedTokens: number }[] }
  | { status: "failed" };

export type ConfigReloadResult = Omit<ConfigStatusResult, "ownership" | "managedStorage" | "microsoftDirectory" | "microsoftEnrollment"> & {
  previousGeneration: number;
  previousConfigHash: string;
  applicationTokens?: ApplicationTokensOutcome;
};

export type PolicyGrantCounts = {
  active: number;
  disabled: number;
  deleted: number;
};

export type PolicyStatusResult = {
  identityAuthority: string;
  policyAuthority: string;
  writable: boolean;
  defaultDecision: string;
  configGeneration: number;
  policyGeneration: number;
  counts: PolicyGrantCounts;
  lastUpdatedAt?: string | null;
  lastUpdatedBy?: string | null;
  managementScope?:
    | { kind: "global" }
    | { kind: "services"; services: string[] };
};

export type ServicePolicyManagerAssignment = {
  assignmentId: string;
  service: string;
  principalId: string;
  displayName?: string | null;
  principalStatus: string;
  serviceConfigured: boolean;
  createdAt: string;
  createdBy: string;
};

export type ServicePolicyManagerDeleteResult = {
  removed: boolean;
};

export type PolicyCatalogSubject = {
  principalId?: string;
  groupId?: string;
  displayName?: string | null;
  status: string;
};

export type PolicyScopeCatalog =
  | { matching: "scalar"; resourceType: ResourceType; selectors: string[] }
  | { matching: "containment"; domain: string; selectorsByType: Record<ResourceType, string[]>; containerTypes: ResourceType[]; targetKinds: string[]; ancestorKinds: string[]; effects: string[] };

export type PolicyActionCatalog = {
  available?: boolean;
  unavailableReason?: string;
  action: string;
  readOnly: boolean;
  description: string;
  supplementalTo?: string;
  requiredScopeTypes: string[];
  /** Explicit live enumeration under this action's own permissions. */
  listingOf?: ResourceType;
  credentialModes: string[];
  lookupRequired: boolean;
  inputSchema: Record<string, unknown>;
  /** A command import's action: whether the Broker or the command checks its resources. */
  resourcesCheckedBy?: ResourcesCheckedBy;
};

/** `broker` checks the resources an action names before it runs; `command` enforces the caller's grants itself. */
export type ResourcesCheckedBy = "broker" | "command";

export type PolicyServiceCatalog = {
  available?: boolean;
  unavailableReason?: string;
  service: string;
  displayName: string;
  surface: string;
  gatewayKind?: string | null;
  brokerHosts?: string[];
  credentialVerificationSupported?: boolean;
  credentialVerificationInputs?: string[];
  actions: PolicyActionCatalog[];
  supplementalPermissions?: SupplementalPermission[];
  resourceScopes: Record<string, PolicyScopeCatalog>;
  /** Configured combined invocation allowance; no live usage is exposed here. */
  aggregateInvocationLimit?: { requests: number; windowSeconds: number };
  configuredCredentialModes: string[];
  lookupCredentialConfigured: boolean;
};

export type PolicyCatalogResult = {
  resources: ResourceDefinition[];
  resourceGroups: ResourceGroupRecord[];
  services: PolicyServiceCatalog[];
  executionContexts: {
    allowedValues: string[];
    defaultContext?: string | null;
    contextRequired: boolean;
  };
  subjects: {
    users: PolicyCatalogSubject[];
    groups: PolicyCatalogSubject[];
    anonymous: boolean;
  };
};

export type PolicyGrantRecord = {
  grantRef: string;
  writable: boolean;
  grantId?: string | null;
  index?: number | null;
  grantOrder?: number | null;
  subjects: string[];
  service: string;
  actions: string[];
  executionContexts: string[];
  resources: ResourceSelection;
  credentialMode: string;
  priority?: number | null;
  status: string;
  description?: string | null;
  version?: number | null;
  createdAt?: string | null;
  createdBy?: string | null;
  updatedAt?: string | null;
  updatedBy?: string | null;
  disabledAt?: string | null;
  deletedAt?: string | null;
};

export type PolicyValidationMessage = {
  field: string;
  code: string;
  message: string;
};

export type PolicyValidationResult = {
  valid: boolean;
  errors: PolicyValidationMessage[];
  warnings: PolicyValidationMessage[];
};

export type PolicyGrantWriteBody = {
  grantId?: string;
  expectedVersion?: number;
  subjects?: string[];
  service?: string;
  actions?: string[];
  executionContexts?: string[];
  resources?: ResourceSelection;
  credentialMode?: string;
  priority?: number | null;
  status?: string;
  description?: string | null;
};

export type PolicyMutationResult = {
  previousRevision: {
    generation: number;
    updatedAt: string;
    updatedBy: string;
  };
  revision: {
    generation: number;
    updatedAt: string;
    updatedBy: string;
  };
  grant: ManagedPolicyGrant;
  activeGrants: ManagedPolicyGrant[];
};

/** A managed-store grant as policy mutations return it: identified by `grantId` (its grant reference). */
export type ManagedPolicyGrant = Omit<PolicyGrantRecord, "grantRef" | "writable" | "grantId" | "index"> & { grantId: string };

/** Every human has exactly one identity-token record; `configured` reports whether it stores a secret. */
export type IdentityTokenMetadata = {
  principalId: string;
  configured: boolean;
  enabled: boolean;
  readOnly: boolean;
  revision: number;
  updatedAt: string;
};

/** A partial Enabled/Read-only change to one access path; at least one setting is required. */
export type IdentityPathSettings = {
  enabled?: boolean;
  readOnly?: boolean;
};

export type PrincipalIdentityAccess = {
  principalId: string;
  incarnation: string;
  paused: boolean;
  version: number;
  updatedAt: string;
  updatedBy: string;
};

export type PrincipalUsernameBinding = {
  bindingId: string;
  principalId: string;
  namespace: string;
  username: string;
  enabled: boolean;
  readOnly: boolean;
  version: number;
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  updatedBy: string;
  namespaceAvailable: boolean;
};

export type PrincipalIdentityBindingsResponse = {
  bindings: PrincipalUsernameBinding[];
  configuredNamespaces: {
    namespace: string;
    credentialTransports: ("authorization_user" | "caller_authorization")[];
  }[];
};

/** The level an operator set for a registered application, for everyone. */
export type ApplicationConnectLevel = "none" | "read_only" | "read_write";

export type ApplicationClientType = "public" | "confidential";

/** Why a person may not connect an application; the broker may add reasons. */
export type ApplicationDenialReason = "connecting_disabled" | "access_disabled" | "not_human" | "account_disabled";

/** A pending request from an application to act as the signed-in person. */
export type ApplicationAuthorization = {
  /**
   * The account the broker showed the request to: the `principal` of the
   * read's envelope. The page displays it and sends it back with the decision.
   */
  principal: string;
  applicationId: string;
  applicationName: string;
  connect: ApplicationConnectLevel;
  /** Effective Broker access ceiling; the person does not choose it. */
  readOnly: boolean;
  /** Current registered types, in configured order; eligibility is checked at mint. */
  accessKeyTypes: { id: string; displayName: string }[];
  canConnect: boolean;
  denialReason: ApplicationDenialReason | null;
  expiresAt: string;
  /** Installed applications include the return host. Unlisted clients and clients registered by address include their client ID. */
  clientType?: "public";
  clientId?: string;
  returnTo?: { kind: "local" | "address"; host: string };
};

/** The person's answer and the application address the browser returns to. */
export type ApplicationDecision = {
  decision: "approve" | "cancel";
  redirectTo: string;
};

/** A sign-in under an application access. */
export type ApplicationGrant = {
  grantId: string;
  clientId?: string;
  resource?: string;
  createdAt: string;
  lastUsedAt: string;
  lapsed: boolean;
  refreshIdleDeadline: string | null;
  liveTokenCount: number;
};

/** One person's access for a listed application or the shared unlisted application. */
export type ApplicationAccess = {
  accessId: string;
  principalId: string;
  applicationId: string;
  /** Null while the application is not registered. */
  applicationName: string | null;
  applicationAvailable: boolean;
  /** The registration's client type or the type shared by its listed grants. */
  clientType: ApplicationClientType | null;
  grants: ApplicationGrant[];
  /** The application's current level; null while it is not registered. */
  connect: ApplicationConnectLevel | null;
  enabled: boolean;
  /** This person's own setting; it only narrows the application's level. */
  readOnly: boolean;
  /** Tokens are read-only: the level is `read_only` or this access is read-only. */
  effectiveReadOnly: boolean;
  version: number;
  /**
   * Whether a grant still counts for the access. A person's own list holds only
   * connected rows. An administrator also sees a row kept for its restriction
   * after a disconnect, and a first approval awaiting its exchange.
   */
  connected: boolean;
  createdAt: string;
  /** The latest successful code exchange (the first approval while never connected). */
  connectedAt: string;
  updatedAt: string;
  updatedBy: string;
  lastUsedAt: string | null;
  /** Unexpired, unrevoked tokens the application holds; no token list shows them. Can be 0 while connected. */
  liveTokenCount: number;
};

/** The caller-filtered runtime catalog's HTTP routes; the portal reads only their operations. */
export type RouteCatalog = {
  routes: { operation: string }[];
};

/** One action input the broker copied into an audit record. `value` is the
 * supplied JSON (integers beyond ±(2^53−1) as decimal strings); `truncated`
 * marks a value the broker cut to its 1 KiB storage bound. */
export type AuditInputValue = {
  input: string;
  label: string;
  value: unknown;
  truncated?: boolean;
};

/** One stored audit record, exactly as the broker wrote it. Only the fields
 * the viewer reads are typed; everything else stays reachable as JSON. */
export type AuditRecord = {
  auditId: string;
  nodeId: string;
  timestamp: string;
  agentRequestId: string;
  brokerRequestId: string;
  principal: string;
  principalSubject?: string | null;
  groups?: string[];
  service: string;
  action: string;
  resourceScopes?: Record<string, string[]>;
  matchedGrant?: {
    grantId?: string | null;
    configIndex?: number | null;
    grantVersion?: number | null;
    policyGeneration?: number | null;
    subject?: string | null;
    priority?: number | null;
    executionContexts?: string[];
    [key: string]: unknown;
  } | null;
  credentialMode?: string | null;
  /** Host-owned supplemental decisions; never a second invocation or credential. */
  requiredActions?: {
    action: string;
    decision: "allow" | "deny" | "error";
    reasonCode?: string | null;
    matchedGrant?: AuditRecord["matchedGrant"];
    credentialMode?: string | null;
    policyGeneration: number;
  }[];
  decision: "allow" | "deny" | "error";
  reasonCode?: string | null;
  upstreamStatus?: number | null;
  upstreamDurationMs?: number | null;
  objectIds?: unknown;
  identitySource?: {
    name: string;
    type: string;
    tokenClass?: string | null;
    tokenId?: string | null;
    /** The header and scheme the credential arrived in; a portal browser session records `Cookie` and `cookie`. */
    tokenHeader?: string;
    tokenScheme?: string;
    /** Present for attested identities: whether the admitted access path was read-only. */
    readOnlyAccess?: boolean;
    [key: string]: unknown;
  } | null;
  source?: { listener?: string; remote?: string; proxyChain?: string[]; [key: string]: unknown } | null;
  executionContext?: string | null;
  /** Inputs the action opts into audit, in declaration order; absent when none. Read through `auditInputs()`. */
  auditInputs?: AuditInputValue[];
  providerAudit?: Record<string, unknown> | null;
  configGeneration?: number | null;
  policyGeneration?: number | null;
  [key: string]: unknown;
};

export type AuditEventsPage = {
  items: AuditRecord[];
  nextCursor: string | null;
};

/** Canonical broker audit actions relevant to this caller's visibility tier. */
export type AuditOptions = {
  services: { service: string; actions: string[] }[];
};

export type AuditRequestTimeline = {
  brokerRequestId: string;
  items: AuditRecord[];
};

// ---------- usernames and access keys

/** A configured access key type: what an access key can give access to. */
export type AccessKeyType = {
  id: string;
  displayName: string;
  /** Plain text for people, such as where to point their tool; null when the configuration gives none. */
  description: string | null;
  /** Configured lifetime strings, in the order people see them. */
  lifetimeOptions: string[];
  defaultLifetime: string;
  /** Whether a person who may hold the type may issue keys of it for themselves. */
  selfService: boolean;
};

/** Why a person cannot issue an access key of any type now (options `refusal`): what an issue request of theirs would answer. */
export type AccessKeyRefusal = "principal_disabled" | "identity_access_paused" | "identity_access_missing" | "owner_kind" | "no_account_username" | "account_username_awaiting_confirmation" | "account_username_reserved" | "group_limit_exceeded";

/**
 * Why no access key of a person can work, when only an administrator can remove the cause (options `problem`);
 * null when `refusal` names a disabled account or identity access that is paused or missing, and for a person
 * with nothing to issue and no key.
 */
export type AccessKeyProblem = "no_account_username" | "account_username_awaiting_confirmation" | "account_username_reserved" | "group_limit_exceeded";

/**
 * Why no access key of an account can work, as administrators read it on the
 * account's detail (`accessKeyProblem`): the status every key of the account lists.
 */
export type AccessKeyAccountProblem = AccessKeyProblem | "principal_disabled" | "identity_access_paused" | "identity_access_missing";

export type AccountUsernameMode = "from_email" | "manual";
export type AccountUsernameState = "usable" | "awaiting_confirmation" | "reserved" | "conflict" | "none";
export type AccountUsernameReason = "no_email" | "email_unusable" | "domain_not_listed" | "name_invalid" | "name_reserved" | "name_taken" | "not_set" | "not_yet_assigned" | "id_unusable";
export type AccountUsernameConflict = { accountUsername: string; heldBy: string };

/** A person's own access key options: what they may hold and issue now. */
export type AccessKeyOptions = {
  accountUsername: {
    name: string | null;
    state: AccountUsernameState;
    mode: AccountUsernameMode | null;
    reason: AccountUsernameReason | null;
    fromEmail: { accountUsername: string | null; reason: AccountUsernameReason | null } | null;
  } | null;
  refusal: AccessKeyRefusal | null;
  /** The types the person's access key type setting allows; they issue only those with `selfService`. */
  accessKeyTypes: AccessKeyType[];
  hasSelfServiceType: boolean;
  hasKeys: boolean;
  problem: AccessKeyProblem | null;
};

/** A stored access key, without its secret. */
export type AccessKeyRecord = {
  keyId: string;
  principalId: string;
  name: string;
  origin: "portal" | "administrator" | "application";
  /** The type IDs the key carries, in request order. */
  accessKeyTypes: string[];
  usernameIncarnation: string;
  createdAt: string;
  createdBy: string;
  /** Null means this key has no expiry. */
  expiresAt: string | null;
  revokedAt: string | null;
  revokedBy: string | null;
  lastUsedAt: string | null;
};

/** `active`, or why the key does not resolve now. */
export type AccessKeyStatus = "active" | "revoked" | "expired" | "principal_disabled" | "identity_access_paused" | "identity_access_missing" | "no_account_username" | "account_username_awaiting_confirmation" | "account_username_reserved" | "username_incarnation_changed" | "group_limit_exceeded" | "no_access_key_type";

/** A listed access key: its record with what it would resolve as now. */
/** One bounded page, with an opaque continuation that keeps the initial filters. */
export type AccessKeysPage = { keys: AccessKeyView[]; nextCursor: string | null };

export type AccessKeyView = AccessKeyRecord & {
  status: AccessKeyStatus;
  usableAccessKeyTypes: { name: string; validUntil: string | null }[];
  /** Every type the key carries, in the key's order; `held` is the resolution's per-type decision. */
  accessKeyTypeStates: { id: string; displayName: string | null; held: boolean }[];
  access: "full" | "partial" | "none";
};

export type AccessKeyIssueBody = { name: string; accessKeyTypes: string[]; lifetime: string };
export type IssuedAccessKey = { key: string; record: AccessKeyRecord };
export type RevokedAccessKey = { revoked: true; newlyRevoked: boolean; record: AccessKeyRecord };

/** One allocation of a username. */
export type AccountUsernameRecord = {
  principalId: string;
  accountUsername: string;
  holderKind: "user" | "service_account";
  incarnation: string;
  origin: "derived" | "administrator" | "service_account";
  assignedAt: string;
  assignedBy: string;
  confirmedAt: string | null;
  confirmedBy: string | null;
  state: "usable" | "awaiting_confirmation" | "reserved";
};

/** A person's or service account's username, as administrators see it. */
export type PrincipalAccountUsername = {
  principalId: string;
  holderKind: "user" | "service_account";
  displayName: string | null;
  email: string | null;
  mode: AccountUsernameMode | null;
  state: AccountUsernameState;
  reason: AccountUsernameReason | null;
  name: AccountUsernameRecord | null;
  conflict: AccountUsernameConflict | null;
  fromEmail: { accountUsername: string | null; reason: AccountUsernameReason | null; conflict: AccountUsernameConflict | null } | null;
  liveKeys: number;
};

/** What a request did to a person's username. */
export type AccountUsernameChange = {
  previousMode: AccountUsernameMode;
  mode: AccountUsernameMode;
  before: AccountUsernameRecord | null;
  after: AccountUsernameRecord | null;
  renamed: boolean;
  endedKeys: number;
  reason: AccountUsernameReason | null;
  conflict: AccountUsernameConflict | null;
};

export type AccountUsernameSetBody = { mode: "from_email" } | { mode: "manual"; accountUsername?: string | null };

/** An account's access key type setting: types it overrides; the rest follow its groups. */
export type PrincipalAccessKeyTypes = { allow: string[]; deny: string[] };
/** A group's access key type setting: the types it allows. A group cannot deny. */
export type GroupAccessKeyTypes = { allow: string[] };

/** The resolved policy: one row per configured type, as the server decides it. */
export type AccessKeyTypePolicy = {
  accessKeyTypes: { accessKeyType: string; allowed: boolean; source: "account" | "groups" | "none"; groupIds: string[] }[];
};
