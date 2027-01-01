//! Rewrite credential material in primary-key order. A stale metadata
//! reference counts as a conflict. It must never select different ciphertext.
use super::*;

pub(super) async fn rotate(
    store: &ManagedStore,
    ring: &CredentialKeyRing,
    from: &str,
    to: &str,
) -> Result<(u64, u64), ManagedStoreError> {
    let mut pages = rewrap::Pages::<String>::new(
        store,
        from,
        "SELECT count(*) FROM credential_secret_material m
           JOIN credentials c USING (credential_id)
          WHERE m.key_id=$1 AND c.status='active'",
    )
    .await?;
    while let Some((transaction, after, limit)) = pages.next().await? {
        let tx = &transaction;
        let result = async {
            let rows = tx
                .fetch(
                    "SELECT c.credential_id, c.owner_principal_id, c.owner_kind, c.service, c.name,
                            c.profile, c.credential_kind, c.metadata_json, c.secret_backend, c.secret_ref,
                            c.material_version, c.status, m.secret_ciphertext, m.secret_nonce,
                            m.key_id, m.secret_ref=c.secret_ref
                       FROM credential_secret_material m
                       JOIN credentials c USING (credential_id)
                      WHERE m.key_id=$1 AND c.status='active'
                        AND ($2 IS NULL OR c.credential_id>$2)
                      ORDER BY c.credential_id LIMIT $3 FOR UPDATE OF m",
                    bind![from, after, limit],
                    |record| Ok((encrypted_credential_from_row(record)?, record.get::<bool>(15)?)),
                )
                .await?;
            let mut changes = rewrap::Changes::default();
            let mut last = None;
            let mut visited = 0;
            let mut ids = Vec::new();
            let mut refs = Vec::new();
            for row in rows {
                let (row, matches) = row?;
                last = Some(row.credential_id.clone());
                visited += 1;
                if !matches {
                    continue;
                }
                let mut aad = credential_aad(&row);
                let secret = ring.decrypt(from, &row.secret_nonce, &row.secret_ciphertext, &aad)?;
                aad.key_id = to.to_owned();
                let encrypted = ring.encrypt_with_key(to, &secret, &aad)?;
                ids.push(row.credential_id);
                refs.push(row.secret_ref);
                changes.push(row.secret_nonce, encrypted);
            }
            let written = if ids.is_empty() {
                0
            } else {
                tx.execute(
                    "UPDATE credential_secret_material m
                        SET secret_ciphertext=p.ciphertext, secret_nonce=p.nonce, key_id=$7, updated_at=$8
                       FROM unnest($1,$2,$3,$4,$5) AS p(id, reference, previous, nonce, ciphertext)
                      WHERE m.credential_id=p.id AND m.secret_ref=p.reference
                        AND m.key_id=$6 AND m.secret_nonce=p.previous",
                    bind![ids, refs, changes.previous, changes.nonces, changes.ciphertexts, from, to, now_string()],
                ).await?
            };
            if written != ids.len() as u64 {
                return Err(ManagedStoreError::VersionConflict);
            }
            Ok(rewrap::Page { last, visited, written })
        }.await;
        pages.finish(transaction, result).await?;
    }
    Ok(pages.counts())
}
