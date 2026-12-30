//! The host-owned credential a gateway request presents.
//!
//! Imported gateways select an explicit anonymous or static execution binding.
//! Static delivery uses that binding's Basic, Bearer or header placement, without
//! Git token-profile rules. Each request retains its admitted publication fence;
//! a personal token also retains its exact credential ID and material version.
//! The host rechecks those proofs before dispatch and never resolves replacement
//! material for an already prepared request.
//!
//! A static credential (a service credential, or the caller's stored token)
//! is presented as `upstream_token_auth` configures. When the caller's
//! credential connection selects OAuth, the request presents the operation's
//! OAuth lease instead: acquired after policy, then revalidated and pinned to
//! the gateway's own upstream authority immediately before each upstream
//! attempt, and presented as token material through the same
//! `upstream_token_auth`.
//!
//! Each Git HTTP request, ref discovery or pack POST, is its own operation
//! with its own lease and 401-recovery budget. The host recovers ref
//! discovery once from an upstream 401; a pack POST rejects the access it
//! presented and fails without replaying its body. A connection that needs
//! reconnecting, and access the upstream rejects, are reported as
//! `credential_invalid` (HTTP 403) with a message naming the portal
//! reconnect, never as 401, so Git neither prompts again nor has a credential
//! helper erase the Broker token.
//!
//! A static credential lent as a token profile is presented only when some
//! service this generation publishes declares the profile and none marks it
//! route-bound ([`BrokerRuntime::check_gateway_presentable`]); forwarding and
//! Git verification refuse any other before anything is sent.
use super::lookup_access::PreScopeLookup;
use super::{BrokerRuntime, PreparedGatewayOperation};
use crate::gateway_token_auth::{gateway_delegated_authorization, gateway_upstream_authorization};
use crate::oauth::OAuthError;
use crate::{GatewayConfig, IdentityContext, Selection};
use agent_access_provider::{
    CorrelationContext, DelegatedAccessError, DelegatedCredential, ExecutionAccess,
    ExecutionCredential, ProviderError, ReasonCode, UpstreamAuthority, UpstreamAuthorization,
};
use serde_json::{Value, json};

/// Where a person reconnects a credential connection.
const PORTAL_RECONNECT: &str = "under My access > Credentials in the Agent Access Broker portal";

/// The credential a prepared gateway request presents upstream.
type Dispatch = Option<std::sync::Arc<super::dispatch::RequestDispatch>>;

pub(super) enum GatewayAccess {
    None(Dispatch),
    Static(ExecutionCredential, Dispatch),
    ImportedStatic {
        dispatch: Dispatch,
        credential: ExecutionCredential,
        placement: agent_access_provider::CredentialPlacement,
        personal_fence: Option<
            Box<(
                crate::ManagedStore,
                crate::managed_store::CredentialMaterialFence,
            )>,
        >,
    },
    Delegated(GatewayDelegatedAccess),
}

impl GatewayAccess {
    pub(super) fn dispatch(&self) -> Option<&std::sync::Arc<super::dispatch::RequestDispatch>> {
        match self {
            Self::Static(_, proof)
            | Self::None(proof)
            | Self::ImportedStatic {
                dispatch: proof, ..
            } => proof.as_ref(),
            Self::Delegated(access) => access.dispatch.as_ref(),
        }
    }

    async fn recheck_imported_material(&self) -> Result<(), ProviderError> {
        if let Self::ImportedStatic {
            personal_fence: Some(material),
            ..
        } = self
        {
            let (store, fence) = material.as_ref().clone();
            if !store
                .snapshot_fence_current(&fence)
                .map_err(super::provider_error_from_managed_store)?
            {
                store
                    .validate_credential_material_fence(&fence)
                    .await
                    .map_err(super::provider_error_from_managed_store)?;
            }
        }
        Ok(())
    }
}

/// The caller's OAuth lease for one gateway request.
pub(super) struct GatewayDelegatedAccess {
    dispatch: Dispatch,
    credential: DelegatedCredential,
    /// The audience of the OAuth permission profile the connection selects.
    audience: String,
    /// The credential connection's display name, which failures name.
    connection: String,
}

/// The authorization one upstream attempt of a gateway request presents.
/// It exposes no material.
pub struct GatewayUpstreamPresentation {
    authorization: Option<UpstreamAuthorization>,
    /// The delegated access version presented; `None` for a static
    /// credential.
    delegated_version: Option<String>,
}

impl GatewayUpstreamPresentation {
    /// The exact OAuth access version this attempt will send.
    pub fn delegated_version(&self) -> Option<&str> {
        self.delegated_version.as_deref()
    }

    /// Host-only: attach with the SDK's host-only
    /// [`authorize_host_request`](agent_access_provider::host::authorize_host_request).
    pub fn authorization(&self) -> Option<&UpstreamAuthorization> {
        self.authorization.as_ref()
    }

    /// Whether this presents the caller's OAuth access, whose upstream 401
    /// the host answers through
    /// [`PreparedGatewayOperation::recover_upstream_presentation`] or
    /// [`PreparedGatewayOperation::reject_upstream_presentation`]. A static
    /// Git credential's 401 passes through unchanged; other protocols may
    /// request the host's upstream-authentication failure translation.
    pub fn is_delegated(&self) -> bool {
        self.delegated_version.is_some()
    }
}

/// How the gateway answers an upstream 401 to OAuth access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayUpstreamRejection {
    /// Ref discovery was rejected again after its one recovery.
    AfterRecovery,
    /// A pack POST was rejected; its body is never replayed.
    NotReplayed,
}

impl BrokerRuntime {
    /// The credential a gateway request presents, once policy selected
    /// `credential_mode`. A `per_user` mode whose connection selects OAuth
    /// acquires the caller's lease here, after policy; any other selection
    /// reads the static credential.
    pub(super) async fn resolve_gateway_access(
        &self,
        service: &str,
        action: &str,
        credential_mode: &str,
        identity: &IdentityContext,
        correlation: &CorrelationContext,
    ) -> Result<GatewayAccess, ProviderError> {
        if self.imported_catalog.service(service).is_some() {
            use crate::imports::ImportedCredentialDelivery;
            use agent_access_provider::CredentialPlacement;
            let binding = self.imported_gateway_execution_binding(service, credential_mode)?;
            let delivery = match binding {
                super::GatewayExecutionBinding::Anonymous => {
                    return Ok(GatewayAccess::None(
                        self.anonymous_dispatch(service, action, identity),
                    ));
                }
                super::GatewayExecutionBinding::Static(delivery) => delivery,
            };
            let placement = match delivery {
                ImportedCredentialDelivery::Basic => CredentialPlacement::basic(),
                ImportedCredentialDelivery::Bearer => CredentialPlacement::bearer(),
                ImportedCredentialDelivery::RawHeader { name } => {
                    CredentialPlacement::header(name.parse().map_err(|_| {
                        ProviderError::deny(
                            ReasonCode::CredentialInvalid,
                            "credential placement is invalid",
                        )
                    })?)
                }
                _ => {
                    return Err(ProviderError::deny(
                        ReasonCode::CredentialInvalid,
                        "credential placement is unsupported",
                    ));
                }
            };
            let (credential, personal_fence) = if credential_mode == "per_user" {
                let (credential, fence) = self
                    .select_request_credential(
                        service,
                        identity,
                        self.resolve_gateway_connection_token(service, identity),
                    )
                    .await?;
                let store = self.managed_store.clone().ok_or_else(|| {
                    ProviderError::error(
                        ReasonCode::ManagedStoreUnavailable,
                        "credential store is unavailable",
                    )
                })?;
                (credential, Some(Box::new((store, fence))))
            } else {
                (
                    self.resolve_imported_execution_credential(service, credential_mode, identity)
                        .await?,
                    None,
                )
            };
            return Ok(GatewayAccess::ImportedStatic {
                dispatch: self.selected_dispatch(
                    service,
                    action,
                    identity,
                    credential_mode,
                    personal_fence.as_ref().map(|m| m.1.clone()),
                ),
                credential,
                placement,
                personal_fence,
            });
        }
        let descriptor = self
            .services
            .get(service)
            .map(|descriptor| &descriptor.credentials);
        let oauth = (credential_mode == "per_user")
            .then(|| self.personal_selection(service, identity))
            .flatten()
            .and_then(|(connection, selection)| match selection {
                Selection::OAuth(oauth) => Some((
                    oauth,
                    connection
                        .config
                        .display_name
                        .clone()
                        .unwrap_or_else(|| connection.id.to_owned()),
                )),
                _ => None,
            });
        let (access, material) = self
            .resolve_execution_credential_after_policy(
                descriptor,
                service,
                action,
                credential_mode,
                identity,
                correlation,
                &PreScopeLookup::None,
            )
            .await
            .map_err(|error| match &oauth {
                Some((_, connection)) => gateway_lease_failure(connection, error),
                None => error,
            })?;
        match (access, oauth) {
            (ExecutionAccess::None, _)
                if descriptor.is_some_and(|descriptor| !descriptor.execution_required) =>
            {
                Ok(GatewayAccess::None(
                    self.anonymous_dispatch(service, action, identity),
                ))
            }
            (ExecutionAccess::Static(credential), _) => {
                self.check_gateway_presentable(&credential)?;
                Ok(GatewayAccess::Static(
                    credential,
                    self.selected_dispatch(service, action, identity, credential_mode, material),
                ))
            }
            (ExecutionAccess::Delegated(credential), Some((oauth, connection))) => {
                let audience = self
                    .config
                    .oauth
                    .registrations
                    .get(&oauth.registration)
                    .and_then(|registration| registration.permission_profiles.get(&oauth.profile))
                    .map(|profile| profile.audience.clone())
                    .ok_or_else(|| {
                        ProviderError::deny(
                            ReasonCode::CredentialNotProvisioned,
                            "the gateway's OAuth permission profile is not configured",
                        )
                    })?;
                Ok(GatewayAccess::Delegated(GatewayDelegatedAccess {
                    dispatch: self.delegated_dispatch(service, action, identity, &credential),
                    credential,
                    audience,
                    connection,
                }))
            }
            _ => Err(ProviderError::deny(
                ReasonCode::CredentialNotProvisioned,
                "the Git gateway has no upstream credential to present",
            )),
        }
    }
}

impl BrokerRuntime {
    /// Refuses a static credential a Git gateway must not present: one lent
    /// as a token profile that a service this generation publishes marks
    /// route-bound (any declaration marking it is enough), or that no published
    /// service declares. A credential without a profile is presented by its
    /// kind. Forwarding checks it before the upstream authorization is
    /// built, and Git verification before its probe.
    pub(super) fn check_gateway_presentable(
        &self,
        credential: &ExecutionCredential,
    ) -> Result<(), ProviderError> {
        let Some(profile) = credential.profile() else {
            return Ok(());
        };
        match crate::connections::profile_route_binding(
            self.services.values().map(AsRef::as_ref),
            profile,
        ) {
            Some(false) => Ok(()),
            Some(true) => Err(ProviderError::deny(
                ReasonCode::CredentialInvalid,
                "the credential's token profile is route-bound: only the service declaring it may present it, so the Git gateway refuses it",
            )),
            None => Err(ProviderError::deny(
                ReasonCode::CredentialInvalid,
                "no configured service declares the credential's token profile, so the Git gateway refuses it",
            )),
        }
    }
}

impl PreparedGatewayOperation {
    /// Host-only final check against the captured publication and personal
    /// material proofs. This performs no locking or database work.
    pub fn validate_dispatch(&self) -> Result<(), ProviderError> {
        if let Some(proof) = self.access.dispatch() {
            proof.check_selected()?;
        }
        if let Some(fence) = &self.imported_fence {
            fence.validate()?;
        }
        if let GatewayAccess::ImportedStatic {
            personal_fence: Some(material),
            ..
        } = &self.access
        {
            let (_, fence) = material.as_ref();
            fence
                .validate_current()
                .map_err(super::provider_error_from_managed_store)?;
        }
        Ok(())
    }

    /// Host-only final metadata check for selected personal material, off the
    /// async executor, before the final identity revalidation. After all awaits,
    /// recheck the cheap dispatch and identity proofs immediately before sending.
    /// Local material mutations retire the captured proof across later awaits;
    /// no replacement credential is resolved.
    pub async fn recheck_imported_material(&self) -> Result<(), ProviderError> {
        self.access.recheck_imported_material().await
    }

    /// Host-only: the authorization the request's next upstream attempt
    /// presents for `gateway`, the configuration the request is forwarded
    /// with. OAuth access is revalidated, renewing it when stale, and pinned
    /// to `gateway`'s upstream authority immediately before it is presented.
    pub async fn upstream_presentation(
        &self,
        gateway: &GatewayConfig,
    ) -> Result<GatewayUpstreamPresentation, ProviderError> {
        self.validate_dispatch()?;
        match &self.access {
            GatewayAccess::None(_) => Ok(GatewayUpstreamPresentation {
                authorization: None,
                delegated_version: None,
            }),
            GatewayAccess::Static(credential, _) => Ok(GatewayUpstreamPresentation {
                authorization: Some(gateway_upstream_authorization(
                    &gateway.upstream_token_auth,
                    credential,
                )?),
                delegated_version: None,
            }),
            GatewayAccess::ImportedStatic {
                credential,
                placement,
                ..
            } => Ok(GatewayUpstreamPresentation {
                authorization: Some(credential.authorization_as(placement).map_err(|_| {
                    ProviderError::deny(
                        ReasonCode::CredentialInvalid,
                        "credential cannot be presented for the selected binding",
                    )
                })?),
                delegated_version: None,
            }),
            GatewayAccess::Delegated(delegated) => delegated.present(gateway).await,
        }
    }

    /// Record the exact version sent upstream. A newer version installed by
    /// another request is unaffected. A failed write must stop recovery.
    pub async fn reject_upstream_presentation(
        &self,
        presentation: &GatewayUpstreamPresentation,
    ) -> Result<(), ProviderError> {
        let (GatewayAccess::Delegated(delegated), Some(version)) =
            (&self.access, presentation.delegated_version.as_deref())
        else {
            return Err(ProviderError::deny(
                ReasonCode::CredentialInvalid,
                "the upstream rejected the gateway credential",
            ));
        };
        delegated.credential.mark_rejected(version).await
    }

    /// Ref discovery only. Record the rejection before replacing the access,
    /// reusing a successor another request already obtained when possible.
    /// The request's lease recovers at most once.
    pub async fn recover_upstream_presentation(
        &self,
        gateway: &GatewayConfig,
        presentation: &GatewayUpstreamPresentation,
    ) -> Result<GatewayUpstreamPresentation, ProviderError> {
        let GatewayAccess::Delegated(delegated) = &self.access else {
            return Err(ProviderError::deny(
                ReasonCode::CredentialInvalid,
                "a static gateway credential is not recovered",
            ));
        };
        self.reject_upstream_presentation(presentation).await?;
        delegated
            .credential
            .recover_after_unauthorized()
            .await
            .map_err(|error| gateway_lease_failure(&delegated.connection, error))?;
        delegated.present(gateway).await
    }

    /// A definitive 401 remains a terminal denial even when recording the
    /// rejected version fails. Keep Git from prompting for another token.
    pub fn upstream_rejection_error(&self, rejection: GatewayUpstreamRejection) -> ProviderError {
        let GatewayAccess::Delegated(delegated) = &self.access else {
            return ProviderError::deny(
                ReasonCode::CredentialInvalid,
                "the upstream rejected the gateway credential",
            );
        };
        let connection = &delegated.connection;
        ProviderError::deny(
            ReasonCode::CredentialInvalid,
            match rejection {
                GatewayUpstreamRejection::AfterRecovery => format!(
                    "{connection} rejected the connected account's renewed access; reconnect it {PORTAL_RECONNECT}, then retry"
                ),
                GatewayUpstreamRejection::NotReplayed => format!(
                    "{connection} rejected the connected account's access and the Git request was not replayed; retry, and if it is rejected again, reconnect it {PORTAL_RECONNECT}"
                ),
            },
        )
    }

    /// `audit` with `gateway.credentialMethod`, how the caller's credential
    /// connection authenticated the request: `oauth` or `token`. Requests on
    /// service credentials add nothing.
    pub(super) fn with_credential_method(&self, mut audit: Value) -> Value {
        if self.credential_mode == "per_user"
            && let Some(gateway) = audit.get_mut("gateway").and_then(Value::as_object_mut)
        {
            let method = match self.access {
                GatewayAccess::None(_) => "none",
                GatewayAccess::Static(..) | GatewayAccess::ImportedStatic { .. } => "token",
                GatewayAccess::Delegated(_) => "oauth",
            };
            gateway.insert("credentialMethod".to_string(), json!(method));
        }
        audit
    }

    /// `error` with [`Self::with_credential_method`] applied to its audit.
    pub(super) fn with_error_credential_method(&self, mut error: ProviderError) -> ProviderError {
        if let Some(audit) = error.audit.take() {
            error.audit = Some(Box::new(self.with_credential_method(*audit)));
        }
        error
    }
}

impl GatewayDelegatedAccess {
    async fn present(
        &self,
        gateway: &GatewayConfig,
    ) -> Result<GatewayUpstreamPresentation, ProviderError> {
        let access = self
            .credential
            .revalidated_access_for(&gateway_target(&gateway.upstream_base_url)?, &self.audience)
            .await
            .map_err(|error| match error {
                DelegatedAccessError::Revalidation(failure) => {
                    gateway_lease_failure(&self.connection, failure)
                }
                _ => ProviderError::deny(
                    ReasonCode::CredentialInvalid,
                    "the OAuth access is not for the gateway's upstream",
                ),
            })?;
        Ok(GatewayUpstreamPresentation {
            authorization: Some(gateway_delegated_authorization(
                &gateway.upstream_token_auth,
                &access,
            )?),
            delegated_version: Some(access.version().to_owned()),
        })
    }
}

/// The target a gateway pins OAuth access to: the normalized origin and
/// instance path of its own `upstream_base_url`. Offline validation already
/// requires a connection's OAuth registration to grant exactly this
/// authority, through the registration's dialect, so the pin holds for any
/// dialect without core knowing it.
fn gateway_target(upstream_base_url: &str) -> Result<String, ProviderError> {
    let authority = UpstreamAuthority::from_base_url(upstream_base_url).map_err(|_| {
        ProviderError::error(
            ReasonCode::GatewayUpstreamDenied,
            "gateway upstream base URL is invalid",
        )
    })?;
    Ok(format!(
        "{}{}",
        authority.origin(),
        authority.instance_path()
    ))
}

/// A lease failure as the gateway reports it: a connection that needs
/// reconnecting, including after a refresh whose outcome is unknown, names
/// the portal reconnect. Other failures, such as refresh in progress or
/// throttled, keep their classification and retry metadata.
fn gateway_lease_failure(connection: &str, error: ProviderError) -> ProviderError {
    let reconnect = error.reason_code() == ReasonCode::CredentialInvalid
        && [
            OAuthError::ReconnectRequired.code(),
            OAuthError::RefreshUncertain.code(),
        ]
        .contains(&error.message.as_str());
    if !reconnect {
        return error;
    }
    ProviderError::deny(
        ReasonCode::CredentialInvalid,
        format!(
            "{connection} has no usable connected account; connect or reconnect it {PORTAL_RECONNECT}, then retry"
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_access_provider::Decision;

    #[tokio::test(flavor = "current_thread")]
    async fn imported_material_recheck_keeps_tokio_timers_live_while_store_is_locked() {
        use base64::Engine;
        use std::time::Duration;
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let registry = crate::ConfiguredExecutionContexts::from_config(None).unwrap();
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        store
            .create_principal(
                crate::PrincipalWriteRequest {
                    principal_id: "alice".into(),
                    kind: "user".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".into(),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: None,
                    agent_token_issuance: crate::PrincipalAgentTokenIssuanceSetting::default(),
                },
                &registry,
            )
            .await
            .unwrap();
        let key_path = temp.path().join("key");
        std::fs::write(
            &key_path,
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7u8; 32]),
        )
        .unwrap();
        let ring = crate::CredentialKeyRing::load(&crate::CredentialEncryptionConfig {
            active_key: "key".into(),
            keys: vec![crate::CredentialEncryptionKeyConfig {
                id: "key".into(),
                provider: "file".into(),
                env: None,
                path: Some(key_path.display().to_string()),
            }],
        })
        .unwrap();
        store
            .upsert_user_credential(
                &ring,
                crate::CredentialWriteRequest {
                    owner_principal_id: "alice".into(),
                    service: "inventory".into(),
                    name: "default".into(),
                    profile: "token".into(),
                    credential_kind: "bearer_token".into(),
                    secret: json!({"token":"fixture"}),
                    metadata: json!({}),
                    actor: "admin".into(),
                },
                crate::CredentialManagementPurpose::Administrative,
            )
            .await
            .unwrap();
        let (credential, fence) = store
            .resolve_user_credential_with_material_fence(
                &ring,
                "alice",
                "inventory",
                "default",
                &["token".into()],
                None,
            )
            .await
            .unwrap();
        let access = GatewayAccess::ImportedStatic {
            dispatch: None,
            credential,
            placement: agent_access_provider::CredentialPlacement::bearer(),
            personal_fence: Some(Box::new((store.clone(), fence.clone()))),
        };
        let mut blocker = store.pg_client().await;
        let tx = blocker.transaction().await.unwrap();
        tx.batch_execute("LOCK TABLE credentials IN ACCESS EXCLUSIVE MODE")
            .await
            .unwrap();
        fence.validate_current().unwrap();
        let recheck = access.recheck_imported_material();
        tokio::pin!(recheck);
        tokio::select! {
            biased;
            result = &mut recheck => panic!("locked store check completed before its release: {result:?}"),
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        tx.rollback().await.unwrap();
        recheck.await.unwrap();
    }

    #[test]
    fn only_reconnect_states_name_the_portal_reconnect() {
        for state in [OAuthError::ReconnectRequired, OAuthError::RefreshUncertain] {
            let failure = gateway_lease_failure(
                "GitLab",
                ProviderError::deny(ReasonCode::CredentialInvalid, state.code()),
            );
            assert_eq!(failure.decision(), Decision::Deny);
            assert_eq!(failure.reason_code(), ReasonCode::CredentialInvalid);
            assert_eq!(
                failure.message,
                "GitLab has no usable connected account; connect or reconnect it under My access > Credentials in the Agent Access Broker portal, then retry"
            );
        }
        for kept in [
            ProviderError::error(
                ReasonCode::ConcurrencyLimited,
                OAuthError::RefreshBusy.code(),
            ),
            ProviderError::deny(ReasonCode::CredentialInvalid, OAuthError::Storage.code()),
            ProviderError::deny(
                ReasonCode::VersionConflict,
                OAuthError::ConsentPending.code(),
            ),
        ] {
            let message = kept.message.clone();
            assert_eq!(gateway_lease_failure("GitLab", kept).message, message);
        }
    }

    #[test]
    fn the_pin_is_the_gateway_upstream_instance() {
        for (base, target) in [
            (
                "https://GitLab.example.com:443/",
                "https://gitlab.example.com",
            ),
            (
                "https://gitlab.example.com/git/root/",
                "https://gitlab.example.com/git/root",
            ),
        ] {
            assert_eq!(gateway_target(base).unwrap(), target);
        }
        assert_eq!(
            gateway_target("not a url").unwrap_err().reason_code(),
            ReasonCode::GatewayUpstreamDenied
        );
    }
}
