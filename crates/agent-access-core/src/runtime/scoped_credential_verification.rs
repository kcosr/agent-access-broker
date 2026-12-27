//! Local authorization and dispatch for exact native credential probes.
use super::*;

#[derive(Clone, Copy)]
enum ProbeKind {
    Project,
    Job,
}

impl ProbeKind {
    fn target_name(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Job => "job",
        }
    }

    fn scope(self, credentials: &CredentialDescriptor) -> Option<&'static str> {
        match self {
            Self::Project => credentials.project_verification_scope,
            Self::Job => credentials.job_verification_scope,
        }
    }
}

struct ScalarProbe<'a> {
    descriptor: &'a ServiceDescriptor,
    provider: &'a dyn Provider,
    scope: &'static str,
    resource_type: &'a ResourceTypeDescriptor,
    kind: ProbeKind,
}

impl BrokerRuntime {
    fn scalar_verification(
        &self,
        service: &str,
        kind: ProbeKind,
    ) -> Result<ScalarProbe<'_>, ProviderError> {
        let unavailable = || {
            ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                format!(
                    "service has no eligible {} credential verification consumer",
                    kind.target_name()
                ),
            )
        };
        let provider = self.providers.get(service);
        let descriptor = self
            .services
            .get(service)
            .filter(|descriptor| {
                descriptor.credentials.verification_supported
                    && (provider.is_some() || self.gateway_config(service).is_some())
            })
            .ok_or_else(unavailable)?;
        let scope = kind.scope(&descriptor.credentials).ok_or_else(|| {
            ProviderError::deny(
                ReasonCode::InputInvalid,
                "credential verification input is not supported for service",
            )
        })?;
        let provider = provider.ok_or_else(unavailable)?;
        let resource_type = descriptor
            .resource_scopes
            .get(scope)
            .and_then(ResourceScopeCapabilities::as_scalar)
            .and_then(|(resource_type, _)| self.resource_types.get(resource_type))
            .ok_or_else(unavailable)?;
        Ok(ScalarProbe {
            descriptor,
            provider: provider.as_ref(),
            scope,
            resource_type,
            kind,
        })
    }

    fn scalar_verification_candidates<'a>(
        &'a self,
        probe: &'a ScalarProbe<'_>,
        identity: &'a IdentityContext,
        policy_snapshot: Arc<PolicySnapshot>,
    ) -> impl Iterator<Item = PolicyCandidate> + 'a {
        probe
            .descriptor
            .actions
            .iter()
            .filter(move |action| {
                action.resource_scope.as_deref() == Some(probe.scope)
                    && action
                        .credential_modes
                        .iter()
                        .any(|mode| mode == "per_user")
            })
            .flat_map(move |action| {
                self.policy_candidates_for_action_across_contexts(
                    &policy_snapshot,
                    identity,
                    &probe.descriptor.service,
                    &action.action,
                )
            })
            .filter(|candidate| candidate.credential_mode == "per_user")
    }

    fn authorize_scalar_verification(
        &self,
        probe: &ScalarProbe<'_>,
        identity: &IdentityContext,
        target: String,
        invalid_target_message: &'static str,
    ) -> Result<(), ProviderError> {
        if !probe.resource_type.accepts(&ResourceSelector::Exact {
            value: target.clone(),
        }) {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                invalid_target_message,
            ));
        }
        let policy_snapshot = self.admitted_policy_snapshot()?;
        let scopes = ResourceScopes::from([(probe.scope.to_owned(), vec![target])]);
        if !self
            .scalar_verification_candidates(probe, identity, policy_snapshot)
            .any(|candidate| candidate_authorizes_scopes(&candidate, &scopes))
        {
            let kind = probe.kind.target_name();
            return Err(ProviderError::deny(
                ReasonCode::ServiceActionDenied,
                format!("{kind} credential verification requires a per_user grant for the {kind}"),
            ));
        }
        Ok(())
    }

    /// Checks project verification authority locally for the credential
    /// owner. An applicable per-user grant may authorize the exact key in
    /// any configured execution context.
    pub fn preflight_project_credential_verification(
        &self,
        service: &str,
        identity: &IdentityContext,
        project_key: &str,
    ) -> Result<(), ProviderError> {
        let probe = self.scalar_verification(service, ProbeKind::Project)?;
        self.authorize_scalar_verification(
            &probe,
            identity,
            project_key.to_owned(),
            "projectKey must be a valid exact project key",
        )
    }

    /// Checks the credential owner's authority for one exact job on a
    /// configured controller before management reads the stored credential.
    pub fn preflight_job_credential_verification(
        &self,
        service: &str,
        identity: &IdentityContext,
        controller: &str,
        job: &str,
    ) -> Result<(), ProviderError> {
        let probe = self.scalar_verification(service, ProbeKind::Job)?;
        if !is_service_name(controller) {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "controller must be a valid controller alias",
            ));
        }
        self.authorize_scalar_verification(
            &probe,
            identity,
            format!("{controller}/{job}"),
            "job must be a valid exact job path",
        )?;
        if !probe
            .provider
            .resource_roots(probe.resource_type.id())
            .iter()
            .any(|alias| alias == controller)
        {
            return Err(ProviderError::deny(
                ReasonCode::InputInvalid,
                "controller is not configured for this service",
            ));
        }
        Ok(())
    }

    /// Configured job verification controller aliases whose namespace the
    /// credential owner can reach through an applicable per-user grant.
    /// `None` means the service does not support job verification.
    pub fn job_verification_controllers(
        &self,
        service: &str,
        identity: &IdentityContext,
    ) -> Option<Vec<String>> {
        let probe = self.scalar_verification(service, ProbeKind::Job).ok()?;
        let candidates = self
            .scalar_verification_candidates(&probe, identity, self.policy_snapshot())
            .collect::<Vec<_>>();
        let mut aliases = probe.provider.resource_roots(probe.resource_type.id());
        aliases.retain(|alias| {
            if !is_service_name(alias)
                || !probe.resource_type.accepts(&ResourceSelector::Namespace {
                    value: alias.clone(),
                })
            {
                return false;
            }
            let root = ResourceBoundary {
                included: vec![ScalarResourceSelector::Namespace {
                    value: alias.clone(),
                }],
                excluded: Vec::new(),
            };
            candidates
                .iter()
                .any(|candidate| candidate.boundary.intersects(&root))
        });
        aliases.sort_unstable();
        aliases.dedup();
        Some(aliases)
    }

    /// Verifies the credential owner's stored token against one authorized
    /// project. Rechecks project authority just before running the probe.
    pub async fn verify_project_credential(
        &self,
        service: &str,
        credential: &ExecutionCredential,
        identity: &IdentityContext,
        project_key: &str,
        correlation: CorrelationContext,
    ) -> Result<ProviderCredentialVerification, ProviderError> {
        self.preflight_project_credential_verification(service, identity, project_key)?;
        let provider = &self.providers[service];
        self.run_credential_verification_hook(
            service,
            &correlation,
            provider.verify_project_credential(credential, project_key, &correlation),
        )
        .await
    }

    /// Verifies the credential owner's stored token against one authorized
    /// job. Rechecks job authority just before running the probe.
    pub async fn verify_job_credential(
        &self,
        service: &str,
        credential: &ExecutionCredential,
        identity: &IdentityContext,
        controller: &str,
        job: &str,
        correlation: CorrelationContext,
    ) -> Result<ProviderCredentialVerification, ProviderError> {
        self.preflight_job_credential_verification(service, identity, controller, job)?;
        let provider = &self.providers[service];
        self.run_credential_verification_hook(
            service,
            &correlation,
            provider.verify_job_credential(credential, controller, job, &correlation),
        )
        .await
    }
}
