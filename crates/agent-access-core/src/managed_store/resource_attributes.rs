//! Private, versioned resource configuration. Plaintext never enters catalog records.
use super::*;
use agent_access_provider::ResourceAttributes;

pub(super) struct AttributeRow {
    pub(super) resource_id: String,
    pub(super) resource_type: String,
    pub(super) name: String,
    pub(super) material_version: String,
    pub(super) key_id: String,
    pub(super) nonce: Vec<u8>,
    pub(super) ciphertext: Vec<u8>,
}

impl ManagedStore {
    /// Admin-only at the HTTP boundary; callers must pre-audit before decryption.
    pub async fn reveal_resource_attribute(
        &self,
        resource_id: &str,
        name: &str,
        ring: &CredentialKeyRing,
    ) -> Result<String, ManagedStoreError> {
        let conn = self.begin(Class::Snapshot).await?;
        let result = async {
            let row = rows(&conn, Some(resource_id))
                .await?
                .into_iter()
                .find(|row| row.name == name)
                .ok_or(ManagedStoreError::ResourceNotFound)?;
            decrypt(ring, &row)
        }
        .await;
        conn.finish(result).await
    }

    /// Revalidate precisely the binding admitted by policy. Never refresh a stale
    /// binding onto a newly configured endpoint, even when the alias is unchanged.
    pub async fn resolve_resource_attributes(
        &self,
        binding: &ResourceAttributeBinding,
        context: &str,
        ring: &CredentialKeyRing,
    ) -> Result<ResourceAttributes, ManagedStoreError> {
        let tx = self.begin(Class::Snapshot).await?;
        let staged = async {
            let record = resources::resource_metadata_by_id(&tx, &binding.resource_id).await?;
            let material = rows(&tx, Some(&binding.resource_id)).await?;
            open_selected(&record, &material, binding, context, ring)
        }
        .await;
        tx.finish(staged).await
    }
}

fn open_selected(
    record: &ManagedResourceRecord,
    material: &[AttributeRow],
    binding: &ResourceAttributeBinding,
    context: &str,
    ring: &CredentialKeyRing,
) -> Result<ResourceAttributes, ManagedStoreError> {
    let definition = &record.definition;
    if record.version != binding.resource_version
        || definition.resource_type != binding.resource_type
        || definition.selector
            != (ResourceSelector::Exact {
                value: binding.selector_value.clone(),
            })
    {
        return Err(ManagedStoreError::VersionConflict);
    }
    if !definition.enabled
        || !definition
            .allowed_execution_contexts
            .iter()
            .any(|value| value == context)
        || binding.material_versions.is_empty()
    {
        return Err(input_invalid(
            "resource private configuration is unavailable",
        ));
    }
    let material_versions = material
        .iter()
        .map(|row| (row.name.clone(), row.material_version.clone()))
        .collect::<BTreeMap<_, _>>();
    if material_versions != binding.material_versions {
        return Err(ManagedStoreError::VersionConflict);
    }
    let mut result = BTreeMap::new();
    for row in material {
        result.insert(row.name.clone(), decrypt(ring, row)?);
    }
    Ok(ResourceAttributes::from(result))
}

/// Only resources that have private attributes need staging. The policy
/// binding and every material version are checked before decryption.
pub(super) struct Projection(BTreeMap<String, Arc<SelectedResource>>);
struct SelectedResource {
    metadata: ManagedResourceRecord,
    attributes: Vec<AttributeRow>,
}

#[derive(Default)]
pub(super) struct ProjectionBuilder {
    projected: BTreeMap<String, SelectedResource>,
}

impl ProjectionBuilder {
    pub(super) fn resources_sql() -> String {
        format!(
            "SELECT {} FROM main.resources r
            WHERE EXISTS (SELECT FROM main.resource_secret_material m WHERE m.resource_id=r.resource_id)",
            resources::RESOURCE_RECORD_COLUMNS
        )
    }

    pub(super) const fn attributes_sql() -> &'static str {
        ALL_RESOURCE_ATTRIBUTES_SQL
    }

    pub(super) fn push_resource(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut request_snapshot::Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let record = resources::resource_record_from_row(&Record(row))?;
        self.projected.insert(
            record.definition.id.clone(),
            SelectedResource {
                metadata: record,
                attributes: Vec::new(),
            },
        );
        Ok(())
    }

    pub(super) fn push_attribute(
        &mut self,
        row: tokio_postgres::Row,
        budget: &mut request_snapshot::Budget,
    ) -> Result<(), ManagedStoreError> {
        budget.charge(&row)?;
        let attribute = attribute_row_from_row(&Record(row))?;
        self.projected
            .get_mut(&attribute.resource_id)
            .ok_or(ManagedStoreError::ResourceNotFound)?
            .attributes
            .push(attribute);
        Ok(())
    }

    pub(super) fn finish(self) -> Projection {
        Projection(
            self.projected
                .into_iter()
                .map(|(id, row)| (id, Arc::new(row)))
                .collect(),
        )
    }
}

impl ManagedStore {
    pub(crate) fn snapshot_resource_attributes(
        &self,
        principal: &str,
        binding: &ResourceAttributeBinding,
        context: &str,
        ring: &CredentialKeyRing,
    ) -> Option<Result<ResourceAttributes, ManagedStoreError>> {
        if !self.snapshot_agent_matches(principal) {
            return None;
        }
        let row = self.with_request_view(|view| {
            let row = view.resources.0.get(&binding.resource_id).cloned();
            if row.is_none() {
                self.record_snapshot_missing_resource();
            }
            row
        })??;
        self.record_snapshot_resource_hit();
        Some(open_selected(
            &row.metadata,
            &row.attributes,
            binding,
            context,
            ring,
        ))
    }
}

/// One resource entry a command-import call admitted: the enabled exact
/// entry holding `selector_value` in the call's context, as the admission
/// snapshot published it, with the identity fence of its stored row and its
/// attribute binding when it had private attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdmittedResourceEntry {
    pub resource_id: String,
    pub resource_type: ResourceType,
    pub selector_value: String,
    pub display_name: Option<String>,
    pub fence: ResourceFence,
    pub binding: Option<ResourceAttributeBinding>,
}

/// The decrypted private attributes of one command resource, zeroized on
/// drop.
pub(crate) type CommandResourceAttributes = BTreeMap<String, zeroize::Zeroizing<String>>;

impl ManagedStore {
    /// Revalidates every entry a command-import call admitted, in one
    /// transaction, and decrypts the attributes of those that had any: each
    /// entry must still be the same stored row (its version, which every
    /// change advances, and its creation time, so a row recreated in a later
    /// second is a different entry), with the admitted display name, the
    /// same enabled exact entry in `context`, and its private attributes
    /// exactly the admitted versions, or still none. A row recreated within
    /// the same second identical in every field the request passes is the
    /// same entry to the request. A replaced or changed entry
    /// fails `VersionConflict` or `InputInvalid`; nothing is refreshed onto a
    /// replacement. Values are decrypted straight into zeroizing storage.
    pub(crate) async fn resolve_command_resources(
        &self,
        entries: &[AdmittedResourceEntry],
        context: &str,
        ring: &CredentialKeyRing,
    ) -> Result<Vec<CommandResourceAttributes>, ManagedStoreError> {
        let tx = self.begin(Class::Snapshot).await?;
        let staged = async {
            let mut resolved = Vec::with_capacity(entries.len());
            for entry in entries {
                let record = resources::resource_metadata_by_id(&tx, &entry.resource_id).await?;
                let definition = &record.definition;
                if record.version != entry.fence.version
                    || record.created_at != entry.fence.created_at
                    || definition.display_name != entry.display_name
                    || definition.resource_type != entry.resource_type
                    || definition.selector
                        != (ResourceSelector::Exact {
                            value: entry.selector_value.clone(),
                        })
                {
                    return Err(ManagedStoreError::VersionConflict);
                }
                if !definition.enabled
                    || !definition
                        .allowed_execution_contexts
                        .iter()
                        .any(|value| value == context)
                {
                    return Err(input_invalid("resource is unavailable in this context"));
                }
                let material = rows(&tx, Some(&entry.resource_id)).await?;
                let material_versions = material
                    .iter()
                    .map(|row| (row.name.clone(), row.material_version.clone()))
                    .collect::<BTreeMap<_, _>>();
                let admitted = entry
                    .binding
                    .as_ref()
                    .map(|binding| binding.material_versions.clone())
                    .unwrap_or_default();
                if material_versions != admitted {
                    return Err(ManagedStoreError::VersionConflict);
                }
                let mut values = CommandResourceAttributes::new();
                for row in material {
                    values.insert(
                        row.name.clone(),
                        zeroize::Zeroizing::new(decrypt(ring, &row)?),
                    );
                }
                resolved.push(values);
            }
            Ok(resolved)
        }
        .await;
        tx.finish(staged).await
    }
}

pub(super) async fn versions(
    conn: &Session,
    resource_id: &str,
) -> Result<BTreeMap<String, String>, ManagedStoreError> {
    let statement = "SELECT attribute_name,material_version FROM resource_secret_material WHERE resource_id=$1 ORDER BY attribute_name";
    conn.fetch(statement, bind![resource_id], |row| {
        Ok((row.get(0)?, row.get(1)?))
    })
    .await
    .map_err(sql_unavailable)?
    .collect::<Result<_, _>>()
    .map_err(sql_unavailable)
}

/// One metadata-only read for catalog/list callers, regardless of resource count.
pub(super) async fn catalog_versions(
    conn: &Session,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, ManagedStoreError> {
    let statement = "SELECT resource_id,attribute_name,material_version FROM resource_secret_material ORDER BY resource_id,attribute_name";
    let rows = conn
        .fetch(statement, bind![], |row| {
            Ok((
                row.get::<String>(0)?,
                row.get::<String>(1)?,
                row.get::<String>(2)?,
            ))
        })
        .await
        .map_err(sql_unavailable)?;
    let mut result: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for row in rows {
        let (resource, attribute, version) = row.map_err(sql_unavailable)?;
        result
            .entry(resource)
            .or_default()
            .insert(attribute, version);
    }
    Ok(result)
}

pub(super) async fn write(
    conn: &Session,
    record: &ManagedResourceRecord,
    attributes: &ResourceAttributes,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    if attributes.is_empty() {
        return Ok(());
    }
    if !matches!(record.definition.selector, ResourceSelector::Exact { .. }) {
        return Err(input_invalid(
            "private resource attributes require an exact selector",
        ));
    }
    let ring = ring.ok_or_else(|| {
        ManagedStoreError::EncryptionKeyMissing("resource attribute key ring".into())
    })?;
    for (name, value) in attributes.iter() {
        if name.is_empty()
            || name.len() > 64
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || value.trim().is_empty()
            || value.len() > 8192
        {
            return Err(input_invalid("invalid private resource attribute"));
        }
        let mut row = AttributeRow {
            resource_id: record.definition.id.clone(),
            resource_type: record.definition.resource_type.as_str().into(),
            name: name.to_owned(),
            material_version: Uuid::new_v4().to_string(),
            key_id: ring.active_key_id().into(),
            nonce: Vec::new(),
            ciphertext: Vec::new(),
        };
        let encrypted = encrypt(ring, &row, value)?;
        row.nonce = encrypted.nonce;
        row.ciphertext = encrypted.ciphertext;
        conn.execute(
            "INSERT INTO resource_secret_material(resource_id,attribute_name,material_version,key_id,nonce,ciphertext) VALUES($1,$2,$3,$4,$5,$6)
             ON CONFLICT(resource_id,attribute_name) DO UPDATE SET material_version=excluded.material_version,key_id=excluded.key_id,nonce=excluded.nonce,ciphertext=excluded.ciphertext",
            bind![row.resource_id,row.name,row.material_version,row.key_id,row.nonce,row.ciphertext],
        ).await.map_err(sql_unavailable)?;
    }
    Ok(())
}

const RESOURCE_ATTRIBUTES_BY_ID_SQL: &str = "SELECT m.resource_id,r.resource_type,m.attribute_name,m.material_version,m.key_id,m.nonce,m.ciphertext
    FROM resource_secret_material m JOIN resources r ON r.resource_id=m.resource_id
    WHERE m.resource_id=$1 ORDER BY m.attribute_name";
const ALL_RESOURCE_ATTRIBUTES_SQL: &str = "SELECT m.resource_id,r.resource_type,m.attribute_name,m.material_version,m.key_id,m.nonce,m.ciphertext
    FROM resource_secret_material m JOIN resources r ON r.resource_id=m.resource_id
    ORDER BY m.resource_id,m.attribute_name";

async fn rows(
    conn: &Session,
    resource_id: Option<&str>,
) -> Result<Vec<AttributeRow>, ManagedStoreError> {
    // Separate SQL shapes let SQLite use the resource key for dispatch/reveal.
    // An optional-filter OR here would scan unrelated encrypted rows.
    let sql = if resource_id.is_some() {
        RESOURCE_ATTRIBUTES_BY_ID_SQL
    } else {
        ALL_RESOURCE_ATTRIBUTES_SQL
    };
    let statement = sql;
    let rows = match resource_id {
        Some(id) => {
            conn.fetch(statement, bind![id], attribute_row_from_row)
                .await
        }
        None => conn.fetch(statement, bind![], attribute_row_from_row).await,
    }
    .map_err(sql_unavailable)?;
    collect_rows(rows)
}

fn attribute_row_from_row(row: &Record) -> Decoded<AttributeRow> {
    Ok(AttributeRow {
        resource_id: row.get(0)?,
        resource_type: row.get(1)?,
        name: row.get(2)?,
        material_version: row.get(3)?,
        key_id: row.get(4)?,
        nonce: row.get(5)?,
        ciphertext: row.get(6)?,
    })
}

fn aad(row: &AttributeRow) -> Result<Vec<u8>, ManagedStoreError> {
    // JSON tuple encoding is unambiguous even when fields contain delimiters.
    // Row version is intentionally absent: metadata changes do not reencrypt.
    serde_json::to_vec(&(
        "aab-resource-attribute:v1",
        &row.resource_id,
        &row.resource_type,
        &row.name,
        &row.material_version,
        &row.key_id,
    ))
    .map_err(|_| ManagedStoreError::CredentialEncryptFailed)
}
fn encrypt(
    ring: &CredentialKeyRing,
    row: &AttributeRow,
    value: &str,
) -> Result<EncryptedSecret, ManagedStoreError> {
    let key = ring
        .keys
        .get(&row.key_id)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key_id.clone()))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: value.as_bytes(),
                aad: &aad(row)?,
            },
        )
        .map_err(|_| ManagedStoreError::CredentialEncryptFailed)?;
    Ok(EncryptedSecret {
        key_id: row.key_id.clone(),
        nonce: nonce.to_vec(),
        ciphertext,
    })
}
pub(super) fn decrypt(
    ring: &CredentialKeyRing,
    row: &AttributeRow,
) -> Result<String, ManagedStoreError> {
    let key = ring
        .keys
        .get(&row.key_id)
        .ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key_id.clone()))?;
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let nonce: [u8; 12] = row
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    let value = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &row.ciphertext,
                aad: &aad(row)?,
            },
        )
        .map_err(|_| ManagedStoreError::CredentialDecryptFailed)?;
    String::from_utf8(value).map_err(|_| ManagedStoreError::CredentialDecryptFailed)
}

pub(super) async fn check_ready(
    conn: &Session,
    ring: Option<&CredentialKeyRing>,
) -> Result<(), ManagedStoreError> {
    // Disabled resources retain secrets and must still be decryptable/revealable.
    for row in rows(conn, None).await? {
        let ring =
            ring.ok_or_else(|| ManagedStoreError::EncryptionKeyMissing(row.key_id.clone()))?;
        decrypt(ring, &row)?;
    }
    Ok(())
}

pub(super) async fn rewrap(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<u64, ManagedStoreError> {
    let mut pages = rewrap::Pages::<(String, String)>::new(
        store,
        from,
        "SELECT count(*) FROM resource_secret_material WHERE key_id=$1",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = tx
                .fetch(
                    "SELECT m.resource_id,r.resource_type,m.attribute_name,m.material_version,
                        m.key_id,m.nonce,m.ciphertext
                 FROM resource_secret_material m JOIN resources r ON r.resource_id=m.resource_id
                 WHERE m.key_id=$1 AND ($2 IS NULL OR (m.resource_id,m.attribute_name)>($2,$3))
                 ORDER BY m.resource_id,m.attribute_name LIMIT $4 FOR UPDATE OF m",
                    bind![from, after.map(|k| &k.0), after.map(|k| &k.1), limit],
                    attribute_row_from_row,
                )
                .await?;
            let mut changes = rewrap::Pairs::default();
            for row in rows {
                let mut row = row?;
                let plaintext = zeroize::Zeroizing::new(decrypt(ring, &row)?);
                row.key_id = to.into();
                let encrypted = encrypt(ring, &row, &plaintext)?;
                changes.push(
                    row.resource_id,
                    row.name,
                    row.material_version,
                    row.nonce,
                    encrypted,
                );
            }
            changes
                .apply(
                    tx,
                    from,
                    to,
                    "UPDATE resource_secret_material AS m
                 SET key_id=$2, nonce=p.nonce, ciphertext=p.ciphertext
                 FROM unnest($3,$4,$5,$6,$7,$8)
                   AS p(id,name,version,previous,nonce,ciphertext)
                 WHERE m.resource_id=p.id AND m.attribute_name=p.name
                   AND m.material_version=p.version AND m.key_id=$1 AND m.nonce=p.previous",
                )
                .await
        }
        .await;
        pages.finish(transaction, result).await?;
    }
    let (written, _) = pages.counts();
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SECRET: &str =
        "https://environment.environment.api.powerplatform.com/private-path?sig=secret-sentinel";

    async fn fixture() -> (tempfile::TempDir, ManagedStore, CredentialKeyRing) {
        let temp = tempfile::TempDir::new().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let store = crate::postgresql::test_support::ManagedFixture::new()
            .await
            .store();
        let ring = CredentialKeyRing {
            active_key: "old".into(),
            keys: Arc::new(BTreeMap::from([
                ("old".into(), [7; 32]),
                ("new".into(), [8; 32]),
            ])),
        };
        store.configure_identity_token_encryption(Some(ring.clone()));
        (temp, store, ring)
    }
    fn accept(
        _: &[ManagedPolicyGrantRecord],
        _: &ManagedPolicyRevision,
        _: &ManagedPolicySubjectCatalog,
        _: &ManagedResourceCatalog,
    ) -> Result<(), ManagedStoreError> {
        Ok(())
    }
    fn attributes(value: &str) -> ResourceAttributes {
        ResourceAttributes::from(BTreeMap::from([("webhookUrl".into(), value.into())]))
    }
    fn create(id: &str) -> CreateResourceRequest {
        CreateResourceRequest {
            id: Some(id.into()),
            display_name: None,
            browser_url: None,
            resource_type: ResourceType::from_static("test_destination"),
            selector: ResourceSelector::Exact { value: id.into() },
            allowed_execution_contexts: vec!["internal".into()],
            enabled: true,
            attributes: attributes(SECRET),
            created_by: "admin".into(),
        }
    }
    fn patch(version: i64) -> PatchResourceRequest {
        PatchResourceRequest {
            id: "release".into(),
            expected_version: version,
            display_name: None,
            browser_url: None,
            resource_type: None,
            selector: None,
            allowed_execution_contexts: None,
            enabled: None,
            attributes: ResourceAttributes::default(),
            updated_by: "admin".into(),
        }
    }

    #[tokio::test]
    async fn catalog_metadata_groups_attributes_and_dispatch_reads_only_its_binding() {
        let (_temp, store, ring) = fixture().await;
        let mut release = create("release");
        release.attributes = ResourceAttributes::from(BTreeMap::from([
            ("webhookUrl".into(), SECRET.into()),
            ("secondary".into(), "private-secondary-value".into()),
        ]));
        let created = store.create_resource(release, accept).await.unwrap();
        let binding = created.catalog.attribute_bindings[0].clone();
        let mut other = create("other");
        other.enabled = false;
        store.create_resource(other, accept).await.unwrap();
        let mut empty = create("empty");
        empty.attributes = ResourceAttributes::default();
        store.create_resource(empty, accept).await.unwrap();

        let records = store.resources().await.unwrap();
        assert_eq!(
            records
                .iter()
                .map(|record| (
                    record.definition.id.as_str(),
                    record
                        .configured_attributes
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>(),
                ))
                .collect::<Vec<_>>(),
            [
                ("empty", vec![]),
                ("other", vec!["webhookUrl"]),
                ("release", vec!["secondary", "webhookUrl"]),
            ]
        );
        let catalog = store.load_policy_snapshot().await.unwrap().catalog;
        assert_eq!(catalog.attribute_bindings.len(), 2);
        assert_eq!(catalog.attribute_bindings[1], binding);
        assert_eq!(catalog.attribute_bindings[0].resource_id, "other");
        assert_eq!(catalog.attribute_bindings[0].material_versions.len(), 1);

        // Catalog/list read metadata only, including for disabled resources.
        store.pg_client().await.execute("UPDATE resource_secret_material SET ciphertext=decode(repeat('00',length(ciphertext)),'hex') WHERE resource_id='other'",&[]).await.unwrap();
        assert_eq!(store.resources().await.unwrap(), records);
        assert_eq!(store.load_policy_snapshot().await.unwrap().catalog, catalog);
        assert!(
            store
                .reveal_resource_attribute("other", "webhookUrl", &ring)
                .await
                .is_err()
        );

        // An unrelated malformed row must not be decoded under the dispatch
        // lock. The complete catalog still rejects the corruption when loaded.
        store.pg_client().await.execute("UPDATE resources SET allowed_execution_contexts_json='[42]' WHERE resource_id='other'",&[]).await.unwrap();
        assert!(store.resources().await.is_err());
        assert_eq!(store.resource("release").await.unwrap(), records[2]);
        assert_eq!(
            store
                .resolve_resource_attributes(&binding, "internal", &ring)
                .await
                .unwrap()
                .get("webhookUrl"),
            Some(SECRET)
        );
        assert!(matches!(
            store.resource("missing").await,
            Err(ManagedStoreError::ResourceNotFound)
        ));
    }

    #[tokio::test]
    async fn exact_attribute_lookup_uses_resource_indexes_without_full_scans() {
        let (_temp, store, _) = fixture().await;
        store
            .create_resource(create("release"), accept)
            .await
            .unwrap();
        let conn = store.pg_client().await;
        let details: Vec<String> = conn
            .query(
                &format!("EXPLAIN (COSTS OFF) {RESOURCE_ATTRIBUTES_BY_ID_SQL}"),
                &[&"release"],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        assert!(
            details
                .iter()
                .any(|line| line.contains("resource_secret_material_pkey")),
            "{details:?}"
        );
        assert!(
            details.iter().any(|line| line.contains("resources_pkey")),
            "{details:?}"
        );
        assert!(
            details.iter().all(|line| !line.contains("Seq Scan")),
            "{details:?}"
        );
    }

    #[tokio::test]
    async fn private_material_is_encrypted_redacted_and_atomic_with_resource_versions() {
        let (_temp, store, ring) = fixture().await;
        let created = store
            .create_resource(create("release"), accept)
            .await
            .unwrap();
        assert_eq!(created.record.configured_attributes, ["webhookUrl"]);
        assert!(
            !serde_json::to_string(&created.record)
                .unwrap()
                .contains(SECRET)
        );
        let exported = serde_json::to_string(&store.load_policy_export().await.unwrap()).unwrap();
        assert!(!exported.contains(SECRET));
        assert!(!exported.contains("attributeBindings"));
        assert!(!format!("{:?}", create("release")).contains(SECRET));
        let ciphertext: Vec<u8> = {
            let row = store
                .pg_client()
                .await
                .query_one("SELECT ciphertext FROM resource_secret_material", &[])
                .await
                .unwrap();
            row.get(0)
        };
        assert!(
            !ciphertext
                .windows(SECRET.len())
                .any(|bytes| bytes == SECRET.as_bytes())
        );
        let binding = created.catalog.attribute_bindings[0].clone();
        assert_eq!(
            store
                .resolve_resource_attributes(&binding, "internal", &ring)
                .await
                .unwrap()
                .get("webhookUrl"),
            Some(SECRET)
        );
        assert!(
            store
                .resolve_resource_attributes(&binding, "external", &ring)
                .await
                .is_err()
        );
        assert_eq!(
            store
                .reveal_resource_attribute("release", "webhookUrl", &ring)
                .await
                .unwrap(),
            SECRET
        );

        let mut replacement = patch(1);
        replacement.attributes = attributes("replacement-sentinel");
        assert!(
            store
                .patch_resource(replacement.clone(), |_, _, _, _| Err(input_invalid(
                    "reject"
                )))
                .await
                .is_err()
        );
        assert_eq!(store.resource("release").await.unwrap().version, 1);
        assert_eq!(store.policy_revision().await.unwrap(), created.revision);
        assert_eq!(
            store
                .resolve_resource_attributes(&binding, "internal", &ring)
                .await
                .unwrap()
                .get("webhookUrl"),
            Some(SECRET)
        );
        let replaced = store
            .patch_resource(replacement.clone(), accept)
            .await
            .unwrap();
        assert_eq!(replaced.record.version, 2);
        assert_ne!(
            replaced.catalog.attribute_bindings[0].material_versions,
            binding.material_versions
        );
        assert!(matches!(
            store
                .resolve_resource_attributes(&binding, "internal", &ring)
                .await,
            Err(ManagedStoreError::VersionConflict)
        ));
        assert!(matches!(
            store.patch_resource(replacement, accept).await,
            Err(ManagedStoreError::VersionConflict)
        ));
        let mut metadata = patch(2);
        metadata.display_name = Some(Some("Friendly".into()));
        let updated = store.patch_resource(metadata, accept).await.unwrap();
        assert_eq!(
            updated.catalog.attribute_bindings[0].material_versions,
            replaced.catalog.attribute_bindings[0].material_versions
        );
        assert_eq!(
            store
                .reveal_resource_attribute("release", "webhookUrl", &ring)
                .await
                .unwrap(),
            "replacement-sentinel"
        );
        let mut incompatible = patch(3);
        incompatible.selector = Some(ResourceSelector::All);
        assert!(store.patch_resource(incompatible, accept).await.is_err());
        let mut incompatible = patch(3);
        incompatible.resource_type = Some(ResourceType::from_static("another_type"));
        assert!(store.patch_resource(incompatible, accept).await.is_err());
        store
            .delete_resource(
                DeleteResourceRequest {
                    id: "release".into(),
                    expected_version: 3,
                    updated_by: "admin".into(),
                },
                accept,
            )
            .await
            .unwrap();
        assert_eq!(
            count_table(&store.test_writer().await, "resource_secret_material")
                .await
                .unwrap(),
            0
        );
        assert!(
            store
                .resolve_resource_attributes(
                    &updated.catalog.attribute_bindings[0],
                    "internal",
                    &ring
                )
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn stale_disabled_and_ineligible_bindings_are_refused_before_decryption() {
        let (_temp, store, ring) = fixture().await;
        let binding = |catalog: &ManagedResourceCatalog, id: &str| {
            catalog
                .attribute_bindings
                .iter()
                .find(|binding| binding.resource_id == id)
                .unwrap()
                .clone()
        };
        // A metadata-only patch leaves "release" enabled, context-eligible and
        // on the same material; only the resource version moves on.
        let stale = binding(
            &store
                .create_resource(create("release"), accept)
                .await
                .unwrap()
                .catalog,
            "release",
        );
        let mut rename = patch(1);
        rename.display_name = Some(Some("Release alerts".into()));
        let current = binding(
            &store.patch_resource(rename, accept).await.unwrap().catalog,
            "release",
        );
        assert_eq!(current.material_versions, stale.material_versions);
        assert_ne!(current.resource_version, stale.resource_version);
        store
            .create_resource(create("paused"), accept)
            .await
            .unwrap();
        let mut pause = patch(1);
        pause.id = "paused".into();
        pause.enabled = Some(false);
        let disabled = binding(
            &store.patch_resource(pause, accept).await.unwrap().catalog,
            "paused",
        );
        // Material that can no longer be decrypted: reaching decryption
        // reports CredentialDecryptFailed rather than a fence failure.
        store
            .pg_client()
            .await
            .execute(
                "UPDATE resource_secret_material SET nonce=decode(repeat('00',12),'hex')",
                &[],
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .resolve_resource_attributes(&current, "internal", &ring)
                .await,
            Err(ManagedStoreError::CredentialDecryptFailed)
        ));
        // A stale version is refused before decryption on its own.
        let result = store
            .resolve_resource_attributes(&stale, "internal", &ring)
            .await;
        assert!(
            matches!(result, Err(ManagedStoreError::VersionConflict)),
            "{result:?}"
        );
        // So are a disabled resource and an ineligible context.
        for (binding, context) in [(&disabled, "internal"), (&current, "external")] {
            let result = store
                .resolve_resource_attributes(binding, context, &ring)
                .await;
            assert!(
                matches!(result, Err(ManagedStoreError::InputInvalid(_))),
                "{result:?}"
            );
        }
    }

    #[tokio::test]
    async fn disabled_material_participates_in_readiness_key_accounting_and_rewrap() {
        let (_temp, store, ring) = fixture().await;
        let mut request = create("release");
        request.enabled = false;
        let created = store.create_resource(request, accept).await.unwrap();
        let binding = created.catalog.attribute_bindings[0].clone();
        assert!(
            store
                .resolve_resource_attributes(&binding, "internal", &ring)
                .await
                .is_err()
        );
        store.check_ready(Some(&ring)).await.unwrap();
        assert!(store.check_ready(None).await.is_err());
        assert_eq!(store.active_credential_key_ids().await.unwrap(), ["old"]);
        let summary = store
            .rewrap_credentials(&ring, "old", "new", "admin")
            .await
            .unwrap();
        assert_eq!(summary.rewrapped, 1);
        assert_eq!(
            store
                .load_policy_snapshot()
                .await
                .unwrap()
                .catalog
                .attribute_bindings[0],
            binding
        );
        let new_ring = CredentialKeyRing {
            active_key: "new".into(),
            keys: Arc::new(BTreeMap::from([("new".into(), [8; 32])])),
        };
        store.check_ready(Some(&new_ring)).await.unwrap();
        assert_eq!(store.active_credential_key_ids().await.unwrap(), ["new"]);
        assert_eq!(
            store
                .reveal_resource_attribute("release", "webhookUrl", &new_ring)
                .await
                .unwrap(),
            SECRET
        );
        let reopened = store.for_reload();
        drop(store);
        reopened.check_ready(Some(&new_ring)).await.unwrap();
        assert_eq!(
            reopened
                .reveal_resource_attribute("release", "webhookUrl", &new_ring)
                .await
                .unwrap(),
            SECRET
        );
    }

    #[tokio::test]
    async fn ciphertext_authenticates_resource_type_field_material_and_key_binding() {
        let (_temp, store, ring) = fixture().await;
        store
            .create_resource(create("release"), accept)
            .await
            .unwrap();
        let conn = store.pg_client().await;
        for field in 0..5 {
            let mut row = rows(&store.test_writer().await, Some("release"))
                .await
                .unwrap()
                .remove(0);
            match field {
                0 => row.resource_id = "another".into(),
                1 => row.resource_type = "another_type".into(),
                2 => row.name = "anotherField".into(),
                3 => row.material_version = "another-version".into(),
                _ => row.key_id = "new".into(),
            }
            assert!(matches!(
                decrypt(&ring, &row),
                Err(ManagedStoreError::CredentialDecryptFailed)
            ));
        }
        conn.execute(
            "UPDATE resource_secret_material SET nonce=decode(repeat('00',12),'hex')",
            &[],
        )
        .await
        .unwrap();
        assert!(matches!(
            check_ready(&store.test_writer().await, Some(&ring)).await,
            Err(ManagedStoreError::CredentialDecryptFailed)
        ));
    }
}
