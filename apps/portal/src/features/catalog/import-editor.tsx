import { AdminButton } from "../../components/admin-access";
// The import editor: creates an imported service draft or edits one, for HTTP
// MCP, OpenAPI and local command adapters. Service ID and endpoint (or
// command) are fixed after creation; adapter settings and credential delivery
// are fixed once actions are accepted.
import { useState, type ReactNode } from "react";
import type { ImportAuthentication, ImportDefinition, ImportGatewayBinding, ImportPreviewResult } from "../../import-types";
import { importSourceKey } from "../../lib/imports";
import { importAuthenticationFor, importCredentialBindings, importOAuthError, matchingImportRegistrations, retainedImportBinding, type ImportPersonalAuth } from "../../lib/import-credentials";
import { GATEWAY_AUTHORITY_NOTICE, GATEWAY_BODY_NOTICE, GATEWAY_TEMPLATE_NOTICE, OPENAPI_ACTIONS_KIND, OPENAPI_GATEWAY_KIND, gatewayConnectionSettings, gatewayIngressLabel, isAnonymousOpenApi, isOpenApiImport, openApiBindings, openApiConnectionSettings, openApiDelivery, openApiDocumentSource, openApiExposureLabel, openApiSchemeLabel, openApiSecuritySchemes, type OpenApiExposure } from "../../lib/import-openapi";
import type { OpenApiDocumentFile } from "../../lib/import-document";
import { COMMAND_KIND, CREDENTIAL_KIND_LABEL, commandBindings, commandEndpoint, commandName, credentialModesText } from "../../lib/import-command";
import { errorMessage } from "../../lib/helpers";
import { Banner, Button, Checkbox, Field, Input, Seg, Select } from "../../workbench";
import { FormError } from "../../components/form";
import { adapterLabel } from "./catalog-data";
import { modalFrame, type EditorFrame } from "./catalog-ui";
import { ImportDocumentFile, ImportDocumentSummary, useImportDocumentFile } from "./import-document-file";

export type ImportEditorProps = {
  /** The signed-in administrator (per-user discovery uses their credentials). */
  principal: string;
  /** The service being edited; absent when importing a new service. */
  data?: ImportPreviewResult | undefined;
  /** The Broker's import-authentication projection, grouped by import kind. */
  authentication: ImportAuthentication[];
  availableKinds: string[];
  /** Command names the operator approved for command imports. */
  commandImports?: string[];
  /** Operator-approved gateway identities; unavailable entries cannot create a new import. */
  gatewayBindings?: ImportGatewayBinding[];
  /** Imports are enabled by operator configuration (new imports only). */
  operatorEnabled?: boolean;
  onClose: () => void;
  onSave: (definition: ImportDefinition, confirmAffectedGrants: boolean, document?: OpenApiDocumentFile) => Promise<unknown>;
  frame?: EditorFrame;
};

const SERVICE_ID = /^[a-z][a-z0-9_-]*$/;

function isUrl(value: string) {
  try {
    const url = new URL(value.trim());
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

/** Shared field checks: identity, endpoint, and the optional invocation limit. */
function commonIssues(draft: { creating: boolean; name: string; label: string; endpoint: string; requests: string; windowSeconds: string }, endpointLabel: string) {
  const issues: Record<string, string> = {};
  if (draft.creating) {
    if (!draft.name.trim()) issues.name = "Enter a service ID.";
    else if (draft.name.trim().length > 63 || !SERVICE_ID.test(draft.name.trim())) issues.name = "Use up to 63 lowercase letters, digits, hyphens or underscores, starting with a letter.";
    if (!isUrl(draft.endpoint)) issues.endpoint = `Enter the ${endpointLabel} as an http(s) URL.`;
  }
  if (!draft.label.trim()) issues.label = "Enter a display name.";
  if (draft.requests.trim()) {
    const requests = Number(draft.requests);
    const window = Number(draft.windowSeconds);
    if (!Number.isInteger(requests) || requests < 1 || requests > 1_000_000) issues.requests = "Use a whole number from 1 to 1,000,000.";
    if (!Number.isInteger(window) || window < 1 || window > 86_400) issues.windowSeconds = "Use a whole number of seconds from 1 to 86,400.";
  }
  return issues;
}

function invocationLimit(requests: string, windowSeconds: string) {
  return requests.trim() ? { invocationLimit: { requests: Number(requests), windowSeconds: Number(windowSeconds) } } : {};
}

/** Pending/error state and submit plumbing shared by both adapter forms. */
function useSave(onSave: ImportEditorProps["onSave"], onClose: () => void) {
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [attempted, setAttempted] = useState(false);
  async function submit(issues: Record<string, string>, definition: () => ImportDefinition, confirmed: boolean, document?: OpenApiDocumentFile) {
    setAttempted(true);
    if (Object.keys(issues).length) return;
    setPending(true);
    setError(null);
    try {
      await onSave(definition(), confirmed, document);
      onClose();
    } catch (failure) {
      setError(errorMessage(failure));
      setPending(false);
    }
  }
  return { pending, error, attempted, submit };
}

function EditorFooter({ onClose, pending, disabled, editing }: { onClose: () => void; pending: boolean; disabled: boolean; editing: boolean }) {
  return (
    <>
      <Button onClick={onClose} disabled={pending}>
        Cancel
      </Button>
      <AdminButton type="submit" variant="primary" disabled={disabled} pending={pending}>
        {editing ? "Save configuration" : "Create draft"}
      </AdminButton>
    </>
  );
}

function LimitFields({
  requests,
  windowSeconds,
  onRequests,
  onWindow,
  disabled,
  issues
}: {
  requests: string;
  windowSeconds: string;
  onRequests: (value: string) => void;
  onWindow: (value: string) => void;
  disabled: boolean;
  issues: Record<string, string>;
}) {
  return (
    <div className="pt-catalog-row">
      <Field label="Invocation limit" optional hint="Requests per window for each principal; blank uses the broker default." error={issues.requests}>
        <Input type="number" inputMode="numeric" min={1} max={1000000} value={requests} disabled={disabled} onChange={(event) => onRequests(event.target.value)} />
      </Field>
      <Field label="Window in seconds" error={issues.windowSeconds}>
        <Input type="number" inputMode="numeric" min={1} max={86400} value={windowSeconds} disabled={disabled} onChange={(event) => onWindow(event.target.value)} />
      </Field>
    </div>
  );
}

function AffectedGrantsCheck({ count, checked, onChange, disabled }: { count: number; checked: boolean; onChange: (checked: boolean) => void; disabled: boolean }) {
  if (!count) return null;
  return (
    <Banner tone="warning" slim title="Existing grants">
      <Checkbox
        label={`I reviewed the ${count} existing grant(s) that this configuration may affect.`}
        checked={checked}
        disabled={disabled}
        onChange={(event) => {
          event.stopPropagation();
          onChange(event.target.checked);
        }}
      />
    </Banner>
  );
}

/** Import type picker plus the form for the chosen adapter kind. */
export function ImportEditor(props: ImportEditorProps) {
  const { data, availableKinds } = props;
  const old = data?.service.definition;
  // A refetch may change the options, but only the administrator can switch
  // adapters and replace a draft that is already open.
  const [kind, setKind] = useState(() => old?.adapterKind ?? (availableKinds.includes("mcp_http") ? "mcp_http" : availableKinds[0] ?? ""));
  const families = [...new Set(availableKinds.map((value) => isOpenApiImport(value) ? "openapi" : value))];
  const family = isOpenApiImport(kind) ? "openapi" : kind;
  const kindPicker = (disabled: boolean) => (
    <Field label="Import type" hint={old ? "The import type is fixed after creation." : undefined}>
      <Select value={family} disabled={disabled || Boolean(old)} onChange={(event) => setKind(event.target.value === "openapi" ? availableKinds.includes(OPENAPI_ACTIONS_KIND) ? OPENAPI_ACTIONS_KIND : OPENAPI_GATEWAY_KIND : event.target.value)}>
        {!kind ? <option value="">No import types enabled</option> : null}
        {kind && !families.includes(family) ? <option value={family} disabled>{isOpenApiImport(kind) ? "OpenAPI / Swagger" : kind} (unavailable)</option> : null}
        {families.map((value) => (
          <option key={value} value={value}>
            {value === "openapi" ? "OpenAPI / Swagger" : adapterLabel(value)}
          </option>
        ))}
      </Select>
    </Field>
  );
  if (isOpenApiImport(kind)) return <OpenApiImportForm key={kind} {...props} kind={kind} onKind={setKind} kindPicker={kindPicker} />;
  if (kind === COMMAND_KIND) return <CommandImportForm {...props} kindPicker={kindPicker} />;
  return <McpImportForm {...props} kind={kind} kindPicker={kindPicker} />;
}

function McpImportForm({
  principal,
  data,
  authentication: groups,
  availableKinds,
  operatorEnabled = true,
  onClose,
  onSave,
  frame = modalFrame,
  kind,
  kindPicker
}: ImportEditorProps & { kind: string; kindPicker: (disabled: boolean) => ReactNode }) {
  const old = data?.service.definition;
  const mutable = !data || (data.service.status === "draft" && data.service.actions.length === 0);
  const personalBinding = old?.executionBindings.find((binding) => binding.ownerMode === "per_user");
  // The OAuth companion of the selected import kind; a stored binding naming
  // another dialect, or a kind without one, is retained unchanged.
  const authentication = importAuthenticationFor(groups, kind);
  const retainable = retainedImportBinding(personalBinding, authentication);
  const [name, setName] = useState(old?.service ?? "");
  const [label, setLabel] = useState(old?.displayName ?? "");
  const [endpoint, setEndpoint] = useState(old?.endpoint ?? "");
  const [shared, setShared] = useState(!old || old.executionBindings.some((binding) => binding.ownerMode === "service"));
  const [personal, setPersonal] = useState(Boolean(personalBinding));
  const [personalAuth, setPersonalAuth] = useState<ImportPersonalAuth>(retainable ? "retained" : personalBinding?.mechanism ?? "static_token");
  const [registrationId, setRegistrationId] = useState(personalBinding?.registrationId ?? "");
  const [profile, setProfile] = useState(personalBinding?.profile ?? "");
  const delivery = old?.executionBindings[0]?.delivery;
  const [header, setHeader] = useState(delivery?.kind === "raw_header" ? delivery.name : "");
  const [raw, setRaw] = useState(delivery?.kind === "raw_header");
  const [discovery, setDiscovery] = useState(old?.discovery.kind ?? "execution");
  const [discoveryPrincipal, setDiscoveryPrincipal] = useState(old?.discovery.kind === "per_user" ? old.discovery.principal : principal);
  const [transport, setTransport] = useState(old?.transportAuth ?? false);
  const [requests, setRequests] = useState(String(old?.invocationLimit?.requests ?? ""));
  const [windowSeconds, setWindowSeconds] = useState(String(old?.invocationLimit?.windowSeconds ?? 60));
  const [confirmed, setConfirmed] = useState(false);
  const save = useSave(onSave, onClose);
  const busy = save.pending;

  const oauth = personal && personalAuth === "oauth";
  const approved = matchingImportRegistrations(authentication, endpoint);
  const registration = approved.find((entry) => entry.id === registrationId);
  const permissionProfile = registration?.permissionProfiles.find((entry) => entry.id === profile);
  const bindings = importCredentialBindings(
    old?.executionBindings ?? [],
    {
      shared,
      personal,
      personalAuth,
      registrationId,
      profile,
      delivery: raw ? { kind: "raw_header", name: header.trim() } : { kind: "bearer" }
    },
    authentication
  );
  const supportedPersonal = bindings.some((binding) => binding.ownerMode === "per_user" && binding.status === "configured");
  const authError = oauth ? importOAuthError(authentication, endpoint, registrationId, profile, raw, transport) : null;
  const bindingChanged = Boolean(old && importSourceKey(old.executionBindings) !== importSourceKey(bindings));
  const affected = bindingChanged ? data?.affectedGrants ?? [] : [];
  const retainedMissingRegistration = Boolean(oauth && authError && !bindingChanged && personalBinding);

  const issues = commonIssues({ creating: !old, name, label, endpoint, requests, windowSeconds }, "HTTP MCP endpoint");
  if (raw && !header.trim()) issues.header = "Enter the header that carries the execution token.";
  if (discovery === "per_user" && !discoveryPrincipal.trim()) issues.principal = "Sign in again to use your personal credentials.";
  const shown = save.attempted ? issues : {};
  const blocked =
    !kind ||
    (!old && (!operatorEnabled || !availableKinds.includes(kind))) ||
    (!shared && !personal) ||
    (Boolean(authError) && !retainedMissingRegistration) ||
    (discovery === "execution" && !shared) ||
    (discovery === "per_user" && !supportedPersonal) ||
    (affected.length > 0 && !confirmed);

  function definition(): ImportDefinition {
    return {
      service: name.trim(),
      displayName: label.trim(),
      endpoint: endpoint.trim(),
      adapterKind: kind,
      connectionSettings: old?.connectionSettings ?? {},
      executionBindings: bindings,
      discovery: discovery === "per_user" ? { kind: "per_user", principal: discoveryPrincipal.trim() } : { kind: discovery },
      transportAuth: transport,
      ...invocationLimit(requests, windowSeconds)
    };
  }

  const body = (
    <div className="wb-form-stack pt-catalog-form" onChange={() => setConfirmed(false)}>
      {!old && !operatorEnabled ? (
        <Banner tone="warning" slim>
          Imports are disabled by operator configuration.
        </Banner>
      ) : null}
      {kindPicker(busy)}
      <div className="pt-catalog-row">
        <Field label="Service ID" hint={old ? "Fixed after creation." : "Lowercase; used in grants and agent calls."} error={shown.name}>
          <Input mono required maxLength={63} value={name} disabled={Boolean(old) || busy} onChange={(event) => setName(event.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Display name" error={shown.label}>
          <Input required maxLength={256} value={label} disabled={busy} onChange={(event) => setLabel(event.target.value)} />
        </Field>
      </div>
      <Field
        label="HTTP MCP endpoint"
        hint="The endpoint must be allowed by operator configuration. Service ID and endpoint are fixed after creation; credential delivery is fixed after accepting actions."
        error={shown.endpoint}
      >
        <Input mono required type="url" placeholder="https://mcp.example.test/mcp" value={endpoint} disabled={Boolean(old) || busy} onChange={(event) => setEndpoint(event.target.value)} spellCheck={false} />
      </Field>
      {old && mutable ? (
        <Banner tone="warning" slim>
          Changing token delivery removes stored execution and discovery tokens. Set them again after saving. Existing personal credentials must be removed first.
        </Banner>
      ) : null}
      <fieldset className="pt-fieldset">
        <legend>Execution credentials</legend>
        <Checkbox
          label="Shared service token"
          checked={shared}
          disabled={busy || old?.executionBindings.some((binding) => binding.ownerMode === "service")}
          onChange={(event) => setShared(event.target.checked)}
        />
        <Checkbox label="Personal credentials for each user" checked={personal} disabled={busy || Boolean(personalBinding)} onChange={(event) => setPersonal(event.target.checked)} />
        {personal ? (
          <>
            <Field label="Personal authentication">
              <Select
                value={personalAuth}
                disabled={busy}
                onChange={(event) => {
                  const value = event.target.value as ImportPersonalAuth;
                  setPersonalAuth(value);
                  if (value === "oauth" && mutable) {
                    setRaw(false);
                    setTransport(false);
                  }
                }}
              >
                <option value="static_token">Static token</option>
                <option value="oauth" disabled={(!mutable && raw) || !authentication}>
                  OAuth connection
                </option>
                {retainable ? <option value="retained">{`Retain unavailable binding${personalBinding?.adapterId ? ` (${personalBinding.adapterId})` : ""}`}</option> : null}
              </Select>
            </Field>
            {!mutable && raw ? <p className="pt-prose wb-small">OAuth requires Bearer delivery. Create a new service identity to change this header destination.</p> : null}
            {oauth ? (
              <>
                <div className="pt-catalog-row">
                  <Field label="OAuth registration">
                    <Select
                      value={registrationId}
                      disabled={busy}
                      onChange={(event) => {
                        setRegistrationId(event.target.value);
                        setProfile("");
                      }}
                    >
                      <option value="">Select an approved registration</option>
                      {registrationId && !registration ? <option value={registrationId}>{registrationId} (unavailable)</option> : null}
                      {approved.map((entry) => (
                        <option key={entry.id} value={entry.id}>
                          {entry.id}
                        </option>
                      ))}
                    </Select>
                  </Field>
                  <Field label="Permission profile">
                    <Select value={profile} disabled={busy || !registration} onChange={(event) => setProfile(event.target.value)}>
                      <option value="">Select approved permissions</option>
                      {profile && !permissionProfile ? <option value={profile}>{profile} (unavailable)</option> : null}
                      {registration?.permissionProfiles.map((entry) => (
                        <option key={entry.id} value={entry.id}>
                          {entry.id}
                        </option>
                      ))}
                    </Select>
                  </Field>
                </div>
                {registration ? (
                  <p className="pt-prose wb-small pt-catalog-break">
                    Authorization server: <span className="wb-mono">{registration.issuer}</span>
                    <br />
                    Resource: <span className="wb-mono">{registration.resource}</span>
                  </p>
                ) : null}
                {permissionProfile ? <p className="pt-prose wb-small">{permissionProfile.scopeMode === "server_default" ? "Server-default permissions" : `Requested scopes: ${permissionProfile.scopes.join(", ")}`}</p> : null}
                {authError ? (
                  <Banner tone="warning" slim>
                    {authError}
                    {retainedMissingRegistration ? " The existing binding is retained and remains unavailable." : ""}
                  </Banner>
                ) : null}
              </>
            ) : null}
          </>
        ) : null}
        <p className="pt-prose wb-small">
          Grants select one supported mode. Personal credentials never fall back to a shared token. Each user connects their own OAuth account from Credentials.
        </p>
        <div className="pt-catalog-row">
          <Field label="Credential delivery">
            <Select
              disabled={!mutable || busy || oauth}
              value={raw ? "raw" : "bearer"}
              onChange={(event) => {
                setRaw(event.target.value === "raw");
                if (event.target.value !== "raw") setTransport(false);
              }}
            >
              <option value="bearer">Authorization: Bearer</option>
              <option value="raw">Dedicated header</option>
            </Select>
          </Field>
          {raw ? (
            <Field label="Execution token header" error={shown.header}>
              <Input mono required value={header} disabled={!mutable || busy} onChange={(event) => setHeader(event.target.value)} spellCheck={false} />
            </Field>
          ) : null}
        </div>
        {raw ? <Checkbox label="Separate transport bearer token" checked={transport} disabled={busy || oauth} onChange={(event) => setTransport(event.target.checked)} /> : null}
      </fieldset>
      <Field label="Discovery credential">
        <Select
          value={discovery}
          disabled={busy}
          onChange={(event) => {
            setDiscovery(event.target.value as typeof discovery);
            if (event.target.value === "per_user") setDiscoveryPrincipal(principal);
          }}
        >
          <option value="execution" disabled={!shared}>
            Shared execution token
          </option>
          <option value="slot">Separate discovery token</option>
          <option value="per_user" disabled={!supportedPersonal}>
            An administrator's personal credentials
          </option>
        </Select>
      </Field>
      {discovery === "per_user" ? (
        <Field
          label="Discovery principal ID"
          hint={`Save the draft, then ${oauth ? "connect your OAuth account" : "set your personal token"} to discover tools before granting access.`}
          error={shown.principal}
        >
          <Input mono required readOnly value={discoveryPrincipal} disabled={busy} />
        </Field>
      ) : null}
      <LimitFields requests={requests} windowSeconds={windowSeconds} onRequests={setRequests} onWindow={setWindowSeconds} disabled={busy} issues={shown} />
      <AffectedGrantsCheck count={affected.length} checked={confirmed} onChange={setConfirmed} disabled={busy} />
      <FormError error={save.error} />
    </div>
  );

  return frame({
    title: data ? "Edit imported service" : "Import service",
    body,
    footer: <EditorFooter onClose={onClose} pending={busy} disabled={blocked} editing={Boolean(data)} />,
    onSubmit: () => void save.submit(issues, definition, confirmed),
    onClose,
    pending: busy
  });
}

function OpenApiImportForm({
  data,
  availableKinds,
  gatewayBindings = [],
  operatorEnabled = true,
  onClose,
  onSave,
  frame = modalFrame,
  kindPicker,
  kind,
  onKind
}: ImportEditorProps & { kind: OpenApiExposure; onKind: (kind: OpenApiExposure) => void; kindPicker: (disabled: boolean) => ReactNode }) {
  const old = data?.service.definition;
  const mutable = !data || (data.service.status === "draft" && data.service.actions.length === 0);
  const gateway = kind === OPENAPI_GATEWAY_KIND;
  const [name, setName] = useState(old?.service ?? "");
  const [label, setLabel] = useState(old?.displayName ?? "");
  const [endpoint, setEndpoint] = useState(old?.endpoint ?? "");
  const [source, setSource] = useState(() => openApiDocumentSource(old?.connectionSettings));
  const documentFile = useImportDocumentFile();
  const [definitionUrl, setDefinitionUrl] = useState(old?.connectionSettings.definitionUrl ?? "");
  const [documentAuth, setDocumentAuth] = useState(old?.connectionSettings.definitionAuthKind ?? "none");
  const [documentHeader, setDocumentHeader] = useState(old?.connectionSettings.definitionAuthHeader ?? "");
  const [securityScheme, setSecurityScheme] = useState(old?.connectionSettings.securityScheme ?? "");
  const [shared, setShared] = useState(!old || old.executionBindings.some((binding) => binding.ownerMode === "service"));
  const [personal, setPersonal] = useState(Boolean(old?.executionBindings.some((binding) => binding.ownerMode === "per_user")));
  const [authentication, setAuthentication] = useState<"anonymous" | "static">(old && isAnonymousOpenApi(old) ? "anonymous" : "static");
  const [requests, setRequests] = useState(String(old?.invocationLimit?.requests ?? ""));
  const [windowSeconds, setWindowSeconds] = useState(String(old?.invocationLimit?.windowSeconds ?? 60));
  const [confirmed, setConfirmed] = useState(false);
  const save = useSave(onSave, onClose);
  const busy = save.pending;
  const binding = gatewayBindings.find((candidate) => candidate.service === name);
  const anonymous = authentication === "anonymous";

  const schemes = openApiSecuritySchemes(data?.preview?.manifest);
  const selectedScheme = schemes.find((scheme) => scheme.name === securityScheme);
  const delivery = mutable && selectedScheme ? openApiDelivery(selectedScheme) : old?.executionBindings[0]?.delivery ?? { kind: "bearer" as const };
  const bindings = anonymous ? [] : openApiBindings(old?.executionBindings ?? [], shared, personal, delivery);
  const affected = old && importSourceKey(old.executionBindings) !== importSourceKey(bindings) ? data?.affectedGrants ?? [] : [];
  const unknownNewScheme = !anonymous && Boolean(securityScheme && !selectedScheme && securityScheme !== old?.connectionSettings.securityScheme);

  const issues = commonIssues({ creating: !old, name, label, endpoint, requests, windowSeconds }, "API base URL");
  if (gateway && !old && (!binding || !binding.available)) issues.binding = "Select an unused, approved gateway binding.";
  if (source === "url" && mutable && !isUrl(definitionUrl)) issues.definitionUrl = "Enter the OpenAPI / Swagger definition URL as an http(s) URL.";
  if (source === "url" && mutable && documentAuth === "raw_header" && !documentHeader.trim()) issues.documentHeader = "Enter the header that carries the discovery token.";
  if (source === "upload" && !old && !documentFile.selected) issues.documentFile = "Choose a JSON specification file.";
  if (source === "upload" && !old && (documentFile.reading || documentFile.error)) issues.documentFile = documentFile.error ?? "Wait for the specification file to finish loading.";
  const shown = save.attempted ? issues : {};
  const blocked = (!old && (!operatorEnabled || !availableKinds.includes(kind))) || (!anonymous && !shared && !personal) || Boolean(issues.binding) || unknownNewScheme || (affected.length > 0 && !confirmed) || (source === "upload" && !old && (documentFile.reading || Boolean(documentFile.error)));

  function definition(): ImportDefinition {
    const draft = { source, definitionUrl, definitionAuthKind: documentAuth, definitionAuthHeader: documentHeader, securityScheme };
    return {
      service: name.trim(),
      displayName: label.trim(),
      adapterKind: kind,
      endpoint: endpoint.trim(),
      connectionSettings: gateway ? gatewayConnectionSettings(old?.connectionSettings, mutable, draft, authentication) : openApiConnectionSettings(old?.connectionSettings, mutable, draft, authentication),
      executionBindings: bindings,
      discovery: { kind: source === "upload" || documentAuth === "none" ? "anonymous" : "slot" },
      transportAuth: false,
      ...invocationLimit(requests, windowSeconds)
    };
  }

  const body = (
    <div className="wb-form-stack pt-catalog-form" onChange={() => setConfirmed(false)}>
      {!old && !operatorEnabled ? (
        <Banner tone="warning" slim>
          Imports are disabled by operator configuration.
        </Banner>
      ) : null}
      {kindPicker(busy)}
      <Field label="Exposure" hint={old ? "Fixed after creation. Create a separate service to use the other mode." : "Choose how clients use this API. This cannot change after creation."}>
        <Select value={kind} disabled={busy || Boolean(old)} onChange={(event) => { if (isOpenApiImport(event.target.value)) onKind(event.target.value); }}>
          {[OPENAPI_ACTIONS_KIND, OPENAPI_GATEWAY_KIND].map((mode) => <option key={mode} value={mode} disabled={!availableKinds.includes(mode)}>{openApiExposureLabel(mode as OpenApiExposure)}{!availableKinds.includes(mode) ? " (unavailable)" : ""}</option>)}
        </Select>
      </Field>
      {gateway ? <>
        <Banner tone="info" slim>{GATEWAY_AUTHORITY_NOTICE}</Banner>
        <Field label="Approved gateway binding" hint="The operator reserves the service ID, gateway hosts and upstream API base URL." error={shown.binding}>
          <Select value={name} disabled={busy || Boolean(old)} onChange={(event) => {
            const selected = gatewayBindings.find((candidate) => candidate.service === event.target.value && candidate.available);
            setName(selected?.service ?? "");
            setEndpoint(selected?.endpoint ?? "");
          }}>
            <option value="">Select an approved binding</option>
            {old && !binding ? <option value={old.service}>{old.service} (binding unavailable)</option> : null}
            {gatewayBindings.map((candidate) => <option key={candidate.service} value={candidate.service} disabled={!candidate.available && candidate.service !== old?.service} title={!old && !candidate.available ? candidate.unavailableReason ?? "Unavailable" : undefined}>{candidate.service} · {candidate.brokerHosts.join(", ")}{!candidate.available && candidate.service !== old?.service ? " (unavailable)" : ""}</option>)}
          </Select>
        </Field>
        {!old ? gatewayBindings.filter((candidate) => !candidate.available && candidate.unavailableReason).map((candidate) => <p key={candidate.service} className="pt-prose wb-small"><span className="wb-mono">{candidate.service}</span>: {candidate.unavailableReason}</p>) : null}
        {!old && !gatewayBindings.some((candidate) => candidate.available) ? <p className="pt-catalog-warn">No unused gateway binding is available. Ask the operator to reserve an identity, gateway hostname and approved API destination.</p> : null}
        {old && !binding ? <p className="pt-catalog-warn">The operator binding is unavailable. The import and its grants are retained, but requests cannot execute.</p> : null}
        {binding ? <p className="pt-prose wb-small">Broker ingress: {gatewayIngressLabel(binding)}. Native clients use {binding.brokerHosts.join(", ")}; the API authentication below is presented only to the upstream.</p> : null}
      </> : null}
      <div className="pt-catalog-row">
        <Field label="Service ID" hint={gateway ? "Reserved by the selected gateway binding." : old ? "Fixed after creation." : "Lowercase; used in grants and agent calls."} error={shown.name}>
          <Input mono required maxLength={63} value={name} disabled={gateway || Boolean(old) || busy} onChange={(event) => setName(event.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Display name" error={shown.label}>
          <Input required maxLength={256} value={label} disabled={busy} onChange={(event) => setLabel(event.target.value)} />
        </Field>
      </div>
      <Field label="API base URL" hint="API calls go here. This destination must be allowed by your operator." error={shown.endpoint}>
        <Input mono required type="url" placeholder="https://api.example.test/v1" value={endpoint} disabled={gateway || Boolean(old) || busy} onChange={(event) => setEndpoint(event.target.value)} spellCheck={false} />
      </Field>
      <fieldset className="pt-fieldset">
        <legend>Definition document</legend>
        <Seg label="Definition source" value={source} onChange={setSource} full options={[
          { value: "url", label: "From URL", icon: "link", disabled: !mutable || busy },
          { value: "upload", label: "Upload file", icon: "upload", disabled: !mutable || busy }
        ]} />
        {source === "url" ? <>
          <Field
            label="OpenAPI / Swagger definition URL"
            hint="This document URL must also be allowed by your operator. OpenAPI 3.1 and Swagger 2.0 JSON are supported."
            error={shown.definitionUrl}
          >
            <Input mono required type="url" placeholder="https://docs.example.test/openapi.json" value={definitionUrl} disabled={!mutable || busy} onChange={(event) => setDefinitionUrl(event.target.value)} spellCheck={false} />
          </Field>
          <div className="pt-catalog-row">
            <Field label="Definition authentication">
              <Select value={documentAuth} disabled={busy || !mutable} onChange={(event) => setDocumentAuth(event.target.value)}>
                <option value="none">Public document (no credentials)</option>
                <option value="bearer">Separate discovery Bearer token</option>
                <option value="raw_header">Separate discovery header token</option>
                <option value="basic">Separate discovery Basic credential</option>
              </Select>
            </Field>
            {documentAuth === "raw_header" ? (
              <Field label="Definition token header" error={shown.documentHeader}>
                <Input mono required value={documentHeader} disabled={busy || !mutable} onChange={(event) => setDocumentHeader(event.target.value)} spellCheck={false} />
              </Field>
            ) : null}
          </div>
          <p className="pt-prose wb-small">{documentAuth === "none" ? "Loading this document sends no credentials." : "Save the draft, then set its discovery credential. It only reads the definition document."}</p>
          {old && openApiDocumentSource(old.connectionSettings) === "upload" ? <p className="pt-catalog-warn">Saving this source change removes the stored uploaded document.</p> : null}
        </> : !old ? <ImportDocumentFile value={documentFile} disabled={busy} missing={Boolean(shown.documentFile)} /> : <>
          {data.service.document ? <ImportDocumentSummary document={data.service.document} /> : null}
          <p className="pt-prose wb-small">{data.service.document ? "The uploaded definition is retained. Upload a replacement from Discovery and review to refresh its operations." : "Save configuration, then upload a specification from Discovery and review."}</p>
          <p className="pt-prose wb-small wb-muted">No document URL or discovery credential needed.</p>
        </>}
      </fieldset>
      {old && mutable ? (
        <Banner tone="warning" slim>
          Changing definition settings or API credential delivery removes stored execution and discovery credentials. Set them again after saving. Existing personal credentials must be
          removed first.
        </Banner>
      ) : null}
      <fieldset className="pt-fieldset">
        <legend>Upstream API authentication</legend>
        <Field label="Upstream authentication" hint="Broker ingress still requires an authenticated caller and grants.">
          <Select value={authentication} disabled={busy || !mutable} onChange={(event) => setAuthentication(event.target.value as "anonymous" | "static")}>
            <option value="static">Static credential</option>
            <option value="anonymous">Anonymous upstream</option>
          </Select>
        </Field>
        {anonymous ? <p className="pt-prose wb-small">No upstream credential is sent. Accept only operations whose definition permits anonymous access; grants use service mode. Broker tokens and trusted identity remain local to the Broker.</p> : <>
        <Checkbox
          label="Shared service credential"
          checked={shared}
          disabled={busy || old?.executionBindings.some((binding) => binding.ownerMode === "service")}
          onChange={(event) => setShared(event.target.checked)}
        />
        <Checkbox
          label="Personal credentials for each user"
          checked={personal}
          disabled={busy || old?.executionBindings.some((binding) => binding.ownerMode === "per_user")}
          onChange={(event) => setPersonal(event.target.checked)}
        />
        <p className="pt-prose wb-small">
          API calls use static credentials. Grants select shared or personal credentials. Personal credentials never fall back to a shared credential. Existing credential modes are retained.
        </p>
        <Field label="API security scheme">
          <Select value={securityScheme} disabled={busy || !mutable || !schemes.length} onChange={(event) => setSecurityScheme(event.target.value)}>
            <option value="">{schemes.length ? "Select a scheme from the definition" : "Load the definition to discover schemes"}</option>
            {securityScheme && !selectedScheme ? <option value={securityScheme}>{securityScheme} (retained)</option> : null}
            {schemes.map((scheme) => (
              <option key={scheme.name} value={scheme.name}>
                {openApiSchemeLabel(scheme)}
              </option>
            ))}
          </Select>
        </Field>
        {securityScheme ? (
          <p className="pt-prose wb-small">
            Credential delivery: {delivery.kind === "raw_header" ? delivery.name : delivery.kind === "basic" ? "Authorization: Basic" : "Authorization: Bearer"}.{mutable ? " Save changes, then refresh the definition to review operations." : ""}
          </p>
        ) : (
          <p className="pt-prose wb-small">Create the draft and load its definition first. Operations remain unavailable until you select an API security scheme and refresh.</p>
        )}
        {!mutable && selectedScheme && importSourceKey(delivery) !== importSourceKey(openApiDelivery(selectedScheme)) ? (
          <Banner tone="warning" slim>
            The discovered scheme now uses different credential delivery. Create a new service to use that destination.
          </Banner>
        ) : null}
        </>}
        {!mutable ? <p className="pt-prose wb-small">The definition settings and credential delivery are fixed after accepting actions. Create a new service to change them.</p> : null}
        {gateway ? <p className="pt-prose wb-small">This gateway import has no active credential verification probe. Static credential storage and compatibility checks still apply; delegated OAuth is not supported for OpenAPI imports.</p> : null}
      </fieldset>
      {gateway ? <>
        <Banner tone="warning" slim>{GATEWAY_BODY_NOTICE}</Banner>
        <p className="pt-prose wb-small">{GATEWAY_TEMPLATE_NOTICE}</p>
        <p className="pt-prose wb-small">Administrators supply the gateway address and authentication setup to native clients. This service is not advertised in ordinary agent discovery or exposed as MCP tools.</p>
      </> : null}
      <LimitFields requests={requests} windowSeconds={windowSeconds} onRequests={setRequests} onWindow={setWindowSeconds} disabled={busy} issues={shown} />
      <AffectedGrantsCheck count={affected.length} checked={confirmed} onChange={setConfirmed} disabled={busy} />
      <FormError error={save.error} />
    </div>
  );

  return frame({
    title: data ? "Edit imported service" : "Import service",
    body,
    footer: <EditorFooter onClose={onClose} pending={busy} disabled={blocked} editing={Boolean(data)} />,
    onSubmit: () => void save.submit(issues, definition, confirmed, source === "upload" && !old ? documentFile.selected ?? undefined : undefined),
    onClose,
    pending: busy
  });
}

/**
 * A local command: an operator-approved name (never a path) and the credential
 * modes the command takes, or none. Discovery runs `describe` without
 * credentials; the manifest then decides the credential kind, and accepted
 * imports keep their modes within its declaration.
 */
function CommandImportForm({
  data,
  availableKinds,
  commandImports = [],
  operatorEnabled = true,
  onClose,
  onSave,
  frame = modalFrame,
  kindPicker
}: ImportEditorProps & { kindPicker: (disabled: boolean) => ReactNode }) {
  const old = data?.service.definition;
  const mutable = !data || (data.service.status === "draft" && data.service.actions.length === 0);
  const accepted = data?.service.acceptedMetadata;
  const has = (mode: "service" | "per_user") => Boolean(old?.executionBindings.some((binding) => binding.ownerMode === mode));
  // Accepted imports keep their stored modes and may add only declared ones.
  const offered = (mode: "service" | "per_user") => mutable || (!has(mode) && Boolean(accepted?.credential?.modes.includes(mode)));
  // A single approved command is preselected for a new import.
  const initialCommand = old ? commandName(old.endpoint) ?? "" : commandImports.length === 1 ? commandImports[0]! : "";
  const [command, setCommand] = useState(initialCommand);
  const [name, setName] = useState(old?.service ?? initialCommand);
  const [nameEdited, setNameEdited] = useState(Boolean(old));
  const [label, setLabel] = useState(old?.displayName ?? "");
  const [shared, setShared] = useState(has("service"));
  const [personal, setPersonal] = useState(has("per_user"));
  const [requests, setRequests] = useState(String(old?.invocationLimit?.requests ?? ""));
  const [windowSeconds, setWindowSeconds] = useState(String(old?.invocationLimit?.windowSeconds ?? 60));
  const [confirmed, setConfirmed] = useState(false);
  const save = useSave(onSave, onClose);
  const busy = save.pending;

  const bindings = commandBindings(old?.executionBindings ?? [], shared, personal);
  const affected = old && importSourceKey(old.executionBindings) !== importSourceKey(bindings) ? data?.affectedGrants ?? [] : [];
  const approved = !command || commandImports.includes(command);
  const issues = commonIssues({ creating: false, name, label, endpoint: "", requests, windowSeconds }, "command");
  if (!old) {
    if (!name.trim()) issues.name = "Enter a service ID.";
    else if (name.trim().length > 63 || !SERVICE_ID.test(name.trim())) issues.name = "Use up to 63 lowercase letters, digits, hyphens or underscores, starting with a letter.";
    if (!command) issues.command = "Choose an approved command.";
  }
  const shown = save.attempted ? issues : {};
  const blocked = (!old && (!operatorEnabled || !availableKinds.includes(COMMAND_KIND) || !commandImports.length || !approved)) || (affected.length > 0 && !confirmed);
  const modes = accepted ? accepted.credential : undefined;
  // The credential the manifest declares, once a discovery has read it: the
  // accepted one, else the pending preview's; null declares none.
  const declared = accepted ? accepted.credential : data?.preview?.manifest.serviceMetadata?.credential;
  const undeclared = declared === undefined ? [] : bindings.map((binding) => binding.ownerMode).filter((mode) => !declared?.modes.includes(mode));

  function definition(): ImportDefinition {
    return {
      service: name.trim(),
      displayName: label.trim(),
      adapterKind: COMMAND_KIND,
      endpoint: old?.endpoint ?? commandEndpoint(command),
      connectionSettings: {},
      executionBindings: bindings,
      discovery: { kind: "anonymous" },
      transportAuth: false,
      ...invocationLimit(requests, windowSeconds)
    };
  }

  const body = (
    <div className="wb-form-stack pt-catalog-form" onChange={() => setConfirmed(false)}>
      {!old && !operatorEnabled ? (
        <Banner tone="warning" slim>
          Imports are disabled by operator configuration.
        </Banner>
      ) : !old && !commandImports.length ? (
        <Banner tone="warning" slim title="No approved commands">
          An operator approves each command in Broker configuration under <span className="wb-mono">[command_imports.&lt;name&gt;]</span>, then reloads.
        </Banner>
      ) : null}
      {kindPicker(busy)}
      <Field label="Command" hint={old ? "Fixed after creation." : "Commands the operator approved by name. The Broker runs the configured executable; its path is not shown."} error={shown.command}>
        <Select
          value={command}
          disabled={Boolean(old) || busy || !commandImports.length}
          onChange={(event) => {
            setCommand(event.target.value);
            // Until edited, the service ID follows the command name, which has the same grammar.
            if (!nameEdited) setName(event.target.value);
          }}
        >
          {!old ? <option value="">{commandImports.length ? "Select an approved command" : "No approved commands"}</option> : null}
          {command && !approved ? <option value={command}>{command} (no longer approved)</option> : null}
          {commandImports.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </Select>
      </Field>
      {old && !approved ? (
        <Banner tone="warning" slim>
          Operator configuration no longer approves this command. Its definitions, grants and credentials are retained, but it cannot run.
        </Banner>
      ) : null}
      <div className="pt-catalog-row">
        <Field label="Service ID" hint={old ? "Fixed after creation." : "Lowercase; used in grants and agent calls."} error={shown.name}>
          <Input
            mono
            required
            maxLength={63}
            value={name}
            disabled={Boolean(old) || busy}
            onChange={(event) => {
              setName(event.target.value);
              setNameEdited(true);
            }}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        <Field label="Display name" error={shown.label}>
          <Input required maxLength={256} value={label} disabled={busy} onChange={(event) => setLabel(event.target.value)} />
        </Field>
      </div>
      <fieldset className="pt-fieldset">
        <legend>Execution credentials</legend>
        {accepted && !modes ? (
          <p className="pt-prose wb-small">The accepted manifest declares no credential. Grants use service mode, and calls carry no credential.</p>
        ) : (
          <>
            <Checkbox label="Shared service credential" checked={shared} disabled={busy || !offered("service")} onChange={(event) => setShared(event.target.checked)} />
            <Checkbox label="Personal credentials for each user" checked={personal} disabled={busy || !offered("per_user")} onChange={(event) => setPersonal(event.target.checked)} />
            <p className="pt-prose wb-small">
              {declared === null
                ? "The command's manifest declares no credential: clear both modes."
                : declared
                  ? `The command's manifest declares a ${CREDENTIAL_KIND_LABEL[declared.kind].toLowerCase()} credential in ${credentialModesText(declared.modes)} mode.${
                      modes ? " Existing credential modes are retained; only declared modes can be added." : ""
                    }`
                  : shared || personal
                    ? "Choose the modes the command's manifest declares; discovery fails otherwise. Personal credentials never fall back to a shared credential."
                    : "No credential: for a command that needs none. Grants then use service mode and calls carry no credential."}
            </p>
            {undeclared.length ? (
              <Banner tone="warning" slim>
                The manifest does not declare {credentialModesText(undeclared)} mode
                {declared ? `; it declares ${credentialModesText(declared.modes)} only` : ""}. Discovery and acceptance fail until the modes match.
              </Banner>
            ) : null}
          </>
        )}
        <p className="pt-prose wb-small">Credentials reach the command only in the request on its stdin, never in arguments or its environment.</p>
      </fieldset>
      <LimitFields requests={requests} windowSeconds={windowSeconds} onRequests={setRequests} onWindow={setWindowSeconds} disabled={busy} issues={shown} />
      <AffectedGrantsCheck count={affected.length} checked={confirmed} onChange={setConfirmed} disabled={busy} />
      <FormError error={save.error} />
    </div>
  );

  return frame({
    title: data ? "Edit imported service" : "Import service",
    body,
    footer: <EditorFooter onClose={onClose} pending={busy} disabled={blocked} editing={Boolean(data)} />,
    onSubmit: () => void save.submit(issues, definition, confirmed),
    onClose,
    pending: busy
  });
}
