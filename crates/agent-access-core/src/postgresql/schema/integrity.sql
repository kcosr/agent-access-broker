-- Relationships that a single FK or CHECK cannot describe. Revoked and
-- historical grant links are intentionally retained after a grant is gone.
-- The last allocated identity can be higher than all surviving rows after
-- pruning or rollback. Read both sequences without consuming either.
WITH flow AS (
    SELECT last_value - (NOT is_called)::int AS high
    FROM main.oidc_authorization_flows_flow_sequence_seq
), request AS (
    SELECT last_value - (NOT is_called)::int AS high
    FROM main.application_authorization_requests_request_sequence_seq
)
SELECT (SELECT high < 9223372036854775807 FROM flow)
   AND (SELECT high < 9223372036854775807 FROM request)
   AND NOT EXISTS (
    SELECT FROM main.oidc_authorization_flows
    WHERE flow_sequence < 1 OR flow_sequence > (SELECT high FROM flow)
) AND NOT EXISTS (
    SELECT FROM main.oidc_subject_flow_watermarks WHERE last_flow_sequence > (SELECT high FROM flow)
) AND NOT EXISTS (
    SELECT FROM main.application_authorization_requests
    WHERE request_sequence < 1 OR request_sequence > (SELECT high FROM request)
) AND NOT EXISTS (
    SELECT FROM main.principals p
    LEFT JOIN main.principal_identity_access a USING (principal_id)
    LEFT JOIN main.principal_identity_tokens t USING (principal_id)
    WHERE (p.kind = 'user') <> (a.principal_id IS NOT NULL)
       OR (p.kind = 'user') <> (t.principal_id IS NOT NULL)
) AND NOT EXISTS (
    SELECT FROM main.principal_username_bindings b JOIN main.principals p USING (principal_id)
    WHERE p.kind <> 'user'
) AND NOT EXISTS (
    SELECT FROM main.application_access a JOIN main.principals p USING (principal_id)
    WHERE p.kind <> 'user'
) AND NOT EXISTS (
    SELECT FROM main.broker_tokens WHERE application_access_id IS NOT NULL AND token_class <> 'agent_invoke'
) AND NOT EXISTS (
    SELECT FROM main.access_keys t WHERE t.origin <> 'application' AND NOT EXISTS (
        SELECT FROM main.access_key_type_links e WHERE e.key_id = t.key_id
    )
) AND NOT EXISTS (
    SELECT FROM main.access_keys k JOIN main.principals p USING (principal_id)
    WHERE p.kind <> 'user' AND (p.kind <> 'service_account' OR k.origin <> 'administrator')
) AND NOT EXISTS (
    SELECT FROM main.account_usernames a JOIN main.principals p ON a.account_username = p.principal_id
    WHERE p.kind = 'service_account' AND p.principal_id <> a.principal_id
) AND NOT EXISTS (
    SELECT FROM main.account_usernames a JOIN main.principals p USING (principal_id)
    WHERE p.kind <> a.holder_kind
) AND NOT EXISTS (
    SELECT FROM main.pending_microsoft_enrollments e JOIN main.principals p USING (principal_id)
    WHERE p.kind <> 'user' OR EXISTS (
        SELECT FROM main.principal_login_methods l WHERE l.principal_id = e.principal_id
        AND l.method = 'oidc' AND l.external_provider = 'microsoft'
    )
) AND NOT EXISTS (
    SELECT FROM main.credentials c LEFT JOIN main.credential_secret_material m
    ON m.credential_id = c.credential_id
    WHERE c.status = 'active' AND (
        m.secret_ref IS DISTINCT FROM c.secret_ref OR m.backend IS DISTINCT FROM c.secret_backend
        OR octet_length(m.secret_nonce) <> 12 OR octet_length(m.secret_ciphertext) < 16
    )
) AND NOT EXISTS (
    SELECT FROM main.credential_secret_material m LEFT JOIN main.credentials c
    ON m.credential_id = c.credential_id
    WHERE m.secret_ref IS DISTINCT FROM c.secret_ref OR m.backend IS DISTINCT FROM c.secret_backend
) AND NOT EXISTS (
    SELECT FROM main.application_grant_retired_tokens
    WHERE retry_secret_nonce IS NOT NULL
      AND (octet_length(retry_secret_nonce) <> 12 OR octet_length(retry_secret_ciphertext) <> 48)
) AND NOT EXISTS (
    SELECT FROM main.application_authorization_requests WHERE octet_length(encrypted_payload) < 16
) AND NOT EXISTS (
    SELECT FROM main.imported_actions WHERE definition_hash <> encode(main.value_digest(definition_json), 'hex')
) AND NOT EXISTS (
    SELECT FROM main.imported_source_documents WHERE sha256 <> encode(sha256(content), 'hex')
) AND NOT EXISTS (
    SELECT FROM main.imported_gateway_routes WHERE content_hash <> encode(main.value_digest(manifest_json), 'hex')
)
