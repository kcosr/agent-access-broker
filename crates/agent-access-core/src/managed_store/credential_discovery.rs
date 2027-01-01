//! Request-local discovery of personal token slots. Never retain the opened
//! value, update usage, or inspect the user's other credentials.
use super::*;
use crate::oauth::{OAuthError, SlotMetadata};

pub(crate) struct TokenCheck<'a> {
    pub profiles: &'a [String],
    pub requirement: Option<crate::imports::ImportedCredentialRequirement>,
}

pub(crate) struct TokenInspection {
    /// Retained profiles leave the current slot unconfigured.
    pub generation: Option<String>,
    /// None indicates invalid stored metadata. An absent date is Unknown.
    pub expiration: Option<CredentialExpiration>,
    pub availability: Result<(), ManagedStoreError>,
}

pub(crate) type TokenResult = Result<TokenInspection, ManagedStoreError>;

impl TokenCheck<'_> {
    pub(super) fn inspect(
        &self,
        ring: &CredentialKeyRing,
        row: &EncryptedCredentialRow,
        now: DateTime<Utc>,
    ) -> TokenResult {
        if row.status != "active" {
            return Err(ManagedStoreError::CredentialNotFound);
        }
        // A retained profile is not the selected personal token. Preserve
        // the existing discovery refusal without disclosing its dates.
        if !self.profiles.contains(&row.profile) {
            return Ok(TokenInspection {
                generation: None,
                expiration: Some(CredentialExpiration::Unknown),
                availability: Err(ManagedStoreError::CredentialInvalid(
                    "stored credential profile is not one the configuration accepts".into(),
                )),
            });
        }
        let (expiration, availability) = match credential_expiration(&row.metadata) {
            Err(error) => (None, Err(error)),
            Ok(expiration) => {
                let checked = if expiration
                    .deadline()
                    .is_some_and(|deadline| deadline <= now)
                {
                    Err(ManagedStoreError::CredentialExpired)
                } else {
                    execution_credential_from_encrypted_row_with_imported_contract(
                        ring,
                        row,
                        self.profiles,
                        self.requirement.as_ref(),
                    )
                    .map(drop)
                };
                (Some(expiration), checked)
            }
        };
        Ok(TokenInspection {
            generation: Some(row.material_version.clone()),
            expiration,
            availability,
        })
    }
}

impl ManagedStore {
    /// The lookup and the import predicate use one read-only snapshot. Read
    /// only the requested connection IDs, in bounded groups. A missing row
    /// is distinct from an incomplete read or a mismatched contract.
    pub(crate) async fn inspect_discovery_tokens(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        requests: &BTreeMap<String, TokenCheck<'_>>,
        now: DateTime<Utc>,
    ) -> Result<BTreeMap<String, TokenResult>, ManagedStoreError> {
        validate_principal_id(owner)?;
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let mut inspections = BTreeMap::new();
            let services = requests.keys().cloned().collect::<Vec<_>>();
            for chunk in services.chunks(64) {
                let names = chunk.to_vec();
                let rows = conn.fetch(
                    "SELECT c.credential_id,c.owner_principal_id,c.owner_kind,c.service,c.name,
                            c.profile,c.credential_kind,c.metadata_json,c.secret_backend,c.secret_ref,
                            c.material_version,c.status,m.secret_ciphertext,m.secret_nonce,m.key_id,
                            wanted.service, EXISTS(SELECT FROM imported_services i WHERE i.service=wanted.service)
                     FROM unnest($2::text[]) AS wanted(service)
                     LEFT JOIN credentials c ON c.owner_kind='user' AND c.owner_principal_id=$1
                         AND c.service=wanted.service AND c.name=$3
                     LEFT JOIN credential_secret_material m ON m.secret_ref=c.secret_ref",
                    bind![owner, names, crate::CONNECTION_CREDENTIAL_NAME],
                    |row| {
                        let name: String = row.get(15)?;
                        let check = requests.get(&name).ok_or_else(DriverError::failed)?;
                        let result = if row.get::<bool>(16)? != check.requirement.is_some() {
                            Err(imported_contract_mismatch())
                        } else if row.get::<Option<String>>(0)?.is_none() {
                            Err(ManagedStoreError::CredentialNotFound)
                        } else {
                            encrypted_credential_from_row(row)
                                .map_err(sql_unavailable)
                                .and_then(|row| check.inspect(ring, &row, now))
                        };
                        Ok((name, result))
                    },
                ).await?;
                for row in rows {
                    let (name, inspected) = row?;
                    inspections.insert(name, inspected);
                }
            }
            Ok(inspections)
        }.await;
        conn.finish(result).await
    }
}

type Slots = BTreeMap<String, Result<Arc<SlotMetadata>, OAuthError>>;

impl ManagedStore {
    /// Inspect only registrations selected for this principal. Keep each
    /// failure separate and check the active owner and fingerprint exactly as
    /// in the single-slot read. Only non-secret metadata leaves the read.
    pub(crate) async fn inspect_discovery_oauth(
        &self,
        ring: &CredentialKeyRing,
        owner: &str,
        registrations: &BTreeMap<String, String>,
    ) -> Result<Slots, OAuthError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            oauth::active(&conn, owner).await?;
            let mut slots = Slots::new();
            let ids = registrations.keys().cloned().collect::<Vec<_>>();
            for chunk in ids.chunks(64) {
                let names = chunk.to_vec();
                let rows = conn.fetch(
                    "SELECT s.owner_principal_id,s.registration_id,s.generation,s.config_fingerprint,
                            s.key_id,s.nonce,s.ciphertext,wanted.id,r.fingerprint
                     FROM unnest($2::text[]) AS wanted(id)
                     LEFT JOIN oauth_registrations r ON r.registration_id=wanted.id
                     LEFT JOIN oauth_slots s ON s.owner_principal_id=$1 AND s.registration_id=wanted.id",
                    bind![owner, names],
                    |row| {
                        let id: String = row.get(7)?;
                        let fingerprint: Option<String> = row.get(8)?;
                        let inspected = if fingerprint.as_ref() != registrations.get(&id) {
                            Err(OAuthError::Stale)
                        } else if row.get::<Option<String>>(0)?.is_none() {
                            Err(OAuthError::ReconnectRequired)
                        } else {
                            oauth::from_row(row)
                                .map_err(sql_unavailable)
                                .and_then(|row| oauth::decrypt(ring, &row))
                                .map(|slot| Arc::new(SlotMetadata::from_slot(&slot)))
                                .map_err(OAuthError::from)
                        };
                        Ok((id, inspected))
                    },
                ).await?;
                for row in rows {
                    let (name, slot) = row?;
                    slots.insert(name, slot);
                }
            }
            Ok(slots)
        }.await;
        oauth::finish(conn, result).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn discovery_batches_only_requested_token_slots_for_the_selected_owner() {
        let (_dir, store, ring) = oauth::test_fixture().await;
        for (owner, service) in [("user", "slot-0"), ("admin", "slot-1"), ("user", "hidden")] {
            store
                .upsert_user_credential(
                    &ring,
                    CredentialWriteRequest {
                        owner_principal_id: owner.into(),
                        service: service.into(),
                        name: crate::CONNECTION_CREDENTIAL_NAME.into(),
                        profile: "token".into(),
                        credential_kind: "bearer_token".into(),
                        secret: serde_json::json!({"token": "synthetic"}),
                        metadata: serde_json::json!({"neverExpires": true}),
                        actor: "admin".into(),
                    },
                    CredentialManagementPurpose::Administrative,
                )
                .await
                .unwrap();
        }
        let profiles = vec!["token".to_string()];
        let requests = (0..65)
            .map(|i| {
                (
                    format!("slot-{i}"),
                    TokenCheck {
                        profiles: &profiles,
                        requirement: None,
                    },
                )
            })
            .collect();
        let facts = query::BUSINESS_READS
            .scope(Default::default(), async {
                let facts = store
                    .inspect_discovery_tokens(&ring, "user", &requests, Utc::now())
                    .await
                    .unwrap();
                query::BUSINESS_READS.with(|trace| assert_eq!(trace.take().len(), 2));
                facts
            })
            .await;
        assert_eq!(facts.len(), 65);
        assert!(!facts.contains_key("hidden"));
        let active = facts["slot-0"].as_ref().unwrap();
        assert_eq!(active.expiration, Some(CredentialExpiration::Never));
        assert!(active.availability.is_ok());
        assert!(active.generation.is_some());
        for name in ["slot-1", "slot-64"] {
            assert!(matches!(
                facts.get(name),
                Some(Err(ManagedStoreError::CredentialNotFound))
            ));
        }
    }
}
