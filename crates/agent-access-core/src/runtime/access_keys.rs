//! Credential resolution against one runtime generation.
use super::*;
use crate::AccessKeyResolution;

impl BrokerRuntime {
    /// Resolve a human identity-token fingerprint using only this generation's
    /// managed identity authority. No Broker-token signing key is required.
    pub async fn resolve_identity_token_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<crate::IdentityTokenResolution, ManagedStoreError> {
        let store = self.managed_store().ok_or_else(|| {
            ManagedStoreError::Unavailable(
                "identity-token resolution requires managed_store".into(),
            )
        })?;
        store.resolve_identity_token_fingerprint(fingerprint).await
    }

    /// Whose access key `raw_token` is under this generation's access key types
    /// and username settings. See `ManagedStore::resolve_access_key`.
    pub async fn resolve_access_key(
        &self,
        raw_token: &str,
    ) -> Result<AccessKeyResolution, ManagedStoreError> {
        let (store, hasher) = self.access_key_authority()?;
        store
            .resolve_access_key(
                hasher,
                &self.access_key_types,
                &|id| self.applications.registration(id),
                raw_token,
            )
            .await
    }

    /// Resolve the presented bearer and read its ordering stamp from one authority view.
    /// The host authenticates and selects this runtime under its publication guard.
    pub async fn resolve_access_key_ordered(
        &self,
        raw_token: &str,
    ) -> Result<(crate::ResolutionStamp, AccessKeyResolution), ManagedStoreError> {
        let (store, hasher) = self.access_key_authority()?;
        store
            .resolve_access_key_ordered(
                hasher,
                &self.access_key_types,
                &|id| self.applications.registration(id),
                raw_token,
            )
            .await
    }

    /// Reserve a consistent export cut. The host may release its caller-security
    /// publication guard before scanning this cut.
    pub async fn begin_access_key_resolution_snapshot(
        &self,
    ) -> Result<crate::AccessKeySnapshotCut, ManagedStoreError> {
        let (store, _) = self.access_key_authority()?;
        store
            .begin_access_key_resolution_snapshot(&self.access_key_types)
            .await
    }

    fn access_key_authority(
        &self,
    ) -> Result<(&ManagedStore, &BrokerTokenHasher), ManagedStoreError> {
        self.managed_store()
            .zip(self.broker_token_hasher())
            .ok_or_else(|| {
                ManagedStoreError::Unavailable(
                    "access keys require managed_store and broker_tokens".into(),
                )
            })
    }

    /// The response to a request that the pool or the rate of the
    /// resolution route turned away: the envelope of
    /// [`Self::admission_limit_error_response`], with no audit record. A
    /// refusal by a limit is logged by the caller.
    pub fn access_key_resolution_limit_response(
        operation: OperationContext,
        error: ProviderError,
    ) -> BrokerResponse<Value> {
        trusted_callers::PreDispatchFailure::Admission
            .apply(Self::access_key_resolution_error_response(operation, error))
    }

    /// A failed caller check on the resolution route, without an audit write.
    pub fn access_key_resolution_caller_error_response(
        operation: OperationContext,
        failure: IdentityFailure,
    ) -> BrokerResponse<Value> {
        trusted_callers::PreDispatchFailure::for_identity_failure(&failure).apply(
            Self::access_key_resolution_error_response(operation, failure.provider_error()),
        )
    }

    /// A resolution refusal or failure. Identifying a key is unaudited;
    /// the resolving service records its own decisions.
    pub fn access_key_resolution_error_response(
        operation: OperationContext,
        error: ProviderError,
    ) -> BrokerResponse<Value> {
        let reason_code = error.reason_code();
        BrokerResponse {
            retry_after_seconds: None,
            status: reason_code.http_status(),
            envelope: ResponseEnvelope {
                agent_request_id: operation.agent_request_id,
                broker_request_id: operation.broker_request_id,
                decision: error.decision(),
                service: operation.service,
                action: operation.action,
                resource_scopes: ResourceScopes::new(),
                reason_code: Some(reason_code.into()),
                reason: Some(error.message.clone()),
                result: error.result.map(|value| *value),
                error: Some(crate::ErrorBody {
                    message: error.message,
                }),
            },
            stream: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // All four futures can be spawned by the host request executor.
    const _: fn(&BrokerRuntime) = |runtime| {
        fn assert_send(_: impl Send) {}
        assert_send(runtime.resolve_identity_token_fingerprint("sample"));
        assert_send(runtime.resolve_access_key("sample"));
        assert_send(runtime.resolve_access_key_ordered("sample"));
        assert_send(runtime.begin_access_key_resolution_snapshot());
    };

    /// The broker-token identity source claims every `aab_` token, looks it
    /// up in the Broker token table only, and so refuses an access key as
    /// an unknown Broker token. The static source refuses the access-key
    /// namespace even when its token map contains the supplied value.
    #[tokio::test]
    async fn identity_sources_refuse_a_live_access_key() {
        let registry = crate::ConfiguredExecutionContexts::from_config(None).unwrap();
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        store
            .create_principal(
                crate::PrincipalWriteRequest {
                    principal_id: "robot".into(),
                    kind: "service_account".into(),
                    display_name: None,
                    email: None,
                    external_subject: None,
                    created_by: "admin".into(),
                    role: crate::PrincipalRole::User,
                    self_service_enabled: Some(false),
                    agent_token_issuance: Default::default(),
                },
                &registry,
            )
            .await
            .unwrap();
        let hasher = crate::test_token_hasher();
        let access_key_types = crate::AccessKeyTypes::for_test([crate::AccessKeyType {
            id: "inference".into(),
            display_name: "Inference".into(),
            description: None,
            lifetime_options: vec!["600s".into(), "1h".into()],
            default_lifetime: "1h".into(),
            self_service: false,
        }]);
        store
            .set_principal_access_key_types_for_test(
                "robot",
                &["inference"],
                &[],
                &access_key_types,
            )
            .await;
        let issued = store
            .mint_administrator_access_key(
                &hasher,
                &access_key_types,
                &crate::AdministratorAccessKeyRequest {
                    principal_id: "robot".into(),
                    name: "nightly job".into(),
                    access_key_types: vec!["inference".into()],
                    lifetime: "600s".into(),
                    created_by: "admin".into(),
                },
            )
            .await
            .unwrap()
            .unwrap();
        assert!(
            store
                .resolve_access_key(&hasher, &access_key_types, &|_| None, &issued.key)
                .await
                .unwrap()
                .is_active()
        );

        let broker_tokens = BrokerTokensSource {
            store: store.clone(),
            hasher,
            execution_context: None,
        };
        assert!(matches!(
            broker_tokens.resolve(&issued.key, true).await,
            Err(IdentityFailure::BrokerTokenNotFound)
        ));
        let static_principals = StaticPrincipalsSource {
            tokens: [
                issued.key.as_str(),
                "aab_ak_malformed",
                "static-principal-token",
            ]
            .into_iter()
            .map(|token| {
                (
                    token.to_string(),
                    StaticPrincipalIdentity {
                        principal: "robot".into(),
                    },
                )
            })
            .collect(),
            store: Some(store),
        };
        assert!(matches!(
            static_principals.resolve("static-principal-token").await,
            Ok(SourceResolution::Resolved(identity, None)) if identity.principal == "robot"
        ));
        assert!(matches!(
            static_principals.resolve(&issued.key).await,
            Ok(SourceResolution::NoMatch)
        ));
        assert!(matches!(
            static_principals.resolve("aab_ak_malformed").await,
            Ok(SourceResolution::NoMatch)
        ));
    }
}
