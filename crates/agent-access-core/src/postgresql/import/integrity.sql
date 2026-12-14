-- For a complete, read-only SQLite 046 snapshot. Run integrity_check and
-- foreign_key_check first. The original trigger preconditions do not repair
-- rows that predate a trigger or were inserted with validation disabled.
SELECT EXISTS (SELECT 1 FROM policy_revisions WHERE id=1 AND generation>=0)
   AND EXISTS (SELECT 1 FROM imported_catalog_revision WHERE singleton=1)
   AND EXISTS (SELECT 1 FROM access_key_snapshot_sequence WHERE singleton=1)
   AND NOT EXISTS (
       SELECT 1 FROM principals p
       LEFT JOIN principal_identity_access a USING(principal_id)
       LEFT JOIN principal_identity_tokens t USING(principal_id)
       WHERE (p.kind='user') <> (a.principal_id IS NOT NULL)
          OR (p.kind='user') <> (t.principal_id IS NOT NULL)
   )
   AND NOT EXISTS (
       SELECT 1 FROM principal_username_bindings b JOIN principals p USING(principal_id)
       WHERE p.kind<>'user'
   )
   AND NOT EXISTS (
       SELECT 1 FROM access_keys k JOIN principals p USING(principal_id)
       WHERE p.kind<>'user' AND (p.kind<>'service_account' OR k.origin<>'administrator')
   )
   AND NOT EXISTS (
       SELECT 1 FROM account_usernames a JOIN principals p ON a.account_username=p.principal_id
       WHERE p.kind='service_account' AND p.principal_id<>a.principal_id
   )
   AND NOT EXISTS (
       SELECT 1 FROM account_usernames a JOIN principals p USING(principal_id)
       WHERE a.holder_kind<>p.kind
   )
   AND NOT EXISTS (
       SELECT 1 FROM pending_microsoft_enrollments e JOIN principals p USING(principal_id)
       WHERE p.kind<>'user' OR EXISTS (
           SELECT 1 FROM principal_login_methods l WHERE l.principal_id=e.principal_id
            AND l.method='oidc' AND l.external_provider='microsoft'
       )
   )
   AND NOT EXISTS (
       SELECT 1 FROM application_access a JOIN principals p USING(principal_id)
       WHERE p.kind<>'user'
   )
   AND NOT EXISTS (
       SELECT 1 FROM broker_tokens WHERE application_access_id IS NOT NULL AND token_class<>'agent_invoke'
   )
   AND NOT EXISTS (
       SELECT 1 FROM access_keys t WHERE t.origin<>'application' AND NOT EXISTS (
           SELECT 1 FROM access_key_type_links e WHERE e.key_id=t.key_id
       )
   )
   AND NOT EXISTS (
       SELECT 1 FROM credentials c LEFT JOIN credential_secret_material m ON m.credential_id=c.credential_id
       WHERE c.status='active' AND (m.secret_ref IS NOT c.secret_ref OR m.backend IS NOT c.secret_backend)
   )
   AND NOT EXISTS (
       SELECT 1 FROM credential_secret_material m LEFT JOIN credentials c ON c.credential_id=m.credential_id
       WHERE m.secret_ref IS NOT c.secret_ref OR m.backend IS NOT c.secret_backend
   )
   AND NOT EXISTS (
       SELECT 1 FROM application_authorization_requests WHERE length(encrypted_payload)<16
   )
   AND NOT EXISTS (
       SELECT 1 FROM application_grant_retired_tokens WHERE retry_secret_nonce IS NOT NULL
         AND (length(retry_secret_nonce)<>12 OR length(retry_secret_ciphertext)<>48)
   )
