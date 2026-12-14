-- Install only after imported rows are complete. In particular the principal
-- creation hooks must never replace a copied incarnation or issue a token.
CREATE FUNCTION main.reject_mutation() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'invalid managed record change'
        USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
END;
$$;

CREATE FUNCTION main.require_human() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM main.principals WHERE principal_id = NEW.principal_id AND kind = 'user') THEN
        RAISE EXCEPTION 'human principal required'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER principal_identity_access_require_human
    BEFORE INSERT ON main.principal_identity_access FOR EACH ROW EXECUTE FUNCTION main.require_human();
CREATE TRIGGER principal_identity_tokens_require_human
    BEFORE INSERT ON main.principal_identity_tokens FOR EACH ROW EXECUTE FUNCTION main.require_human();
CREATE TRIGGER principal_username_bindings_require_human
    BEFORE INSERT ON main.principal_username_bindings FOR EACH ROW EXECUTE FUNCTION main.require_human();
CREATE TRIGGER application_access_require_human
    BEFORE INSERT ON main.application_access FOR EACH ROW EXECUTE FUNCTION main.require_human();

-- Retain 128 random bits as lowercase hexadecimal. Derive them from two
-- independent UUIDs to avoid including their fixed version and variant bits.
CREATE FUNCTION main.new_incarnation() RETURNS text
LANGUAGE sql VOLATILE SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
    SELECT left(encode(sha256(uuid_send(gen_random_uuid()) || uuid_send(gen_random_uuid())), 'hex'), 32)
$$;

CREATE FUNCTION main.create_identity_access() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO main.principal_identity_access
        (principal_id, incarnation, paused, version, updated_at, updated_by)
    VALUES (NEW.principal_id, main.new_incarnation(), 0, 1, NEW.updated_at, NEW.created_by);
    RETURN NEW;
END;
$$;
CREATE TRIGGER principal_identity_access_on_user_create
    AFTER INSERT ON main.principals FOR EACH ROW WHEN (NEW.kind = 'user')
    EXECUTE FUNCTION main.create_identity_access();

CREATE FUNCTION main.create_identity_token() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    INSERT INTO main.principal_identity_tokens (principal_id, revision, updated_at, enabled, read_only)
    VALUES (NEW.principal_id, 1, NEW.updated_at, 1, 0);
    RETURN NEW;
END;
$$;
CREATE TRIGGER principal_identity_tokens_on_user_create
    AFTER INSERT ON main.principals FOR EACH ROW WHEN (NEW.kind = 'user')
    EXECUTE FUNCTION main.create_identity_token();

CREATE FUNCTION main.change_identity_status() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE main.principal_identity_access
        SET version = version + 1, updated_at = NEW.updated_at, updated_by = 'system:principal_status'
        WHERE principal_id = NEW.principal_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing human identity access'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER principal_identity_access_on_status_change
    AFTER UPDATE OF status ON main.principals FOR EACH ROW
    WHEN (NEW.kind = 'user' AND OLD.status <> NEW.status)
    EXECUTE FUNCTION main.change_identity_status();

CREATE TRIGGER principal_identity_access_preserve_human_kind
    BEFORE UPDATE OF kind ON main.principals FOR EACH ROW
    WHEN (OLD.kind <> NEW.kind AND (OLD.kind = 'user' OR NEW.kind = 'user'))
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER principal_username_bindings_immutable_identity
    BEFORE UPDATE OF binding_id, principal_id, namespace, username
    ON main.principal_username_bindings FOR EACH ROW
    WHEN (NEW.binding_id <> OLD.binding_id OR NEW.principal_id <> OLD.principal_id
          OR NEW.namespace <> OLD.namespace OR NEW.username <> OLD.username)
    EXECUTE FUNCTION main.reject_mutation();

CREATE FUNCTION main.require_pending_enrollment() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        IF NEW.enrollment_id <> OLD.enrollment_id OR NEW.principal_id <> OLD.principal_id
            OR NEW.tenant_id <> OLD.tenant_id OR NEW.created_at <> OLD.created_at
            OR NEW.created_by <> OLD.created_by THEN
            RAISE EXCEPTION 'immutable enrollment identity'
                USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
        END IF;
    END IF;
    IF NOT EXISTS (SELECT FROM main.principals WHERE principal_id = NEW.principal_id AND kind = 'user')
        OR EXISTS (SELECT FROM main.principal_login_methods WHERE principal_id = NEW.principal_id
                   AND method = 'oidc' AND external_provider = 'microsoft') THEN
        RAISE EXCEPTION 'invalid enrollment principal'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER pending_microsoft_enrollment_insert
    BEFORE INSERT ON main.pending_microsoft_enrollments FOR EACH ROW
    EXECUTE FUNCTION main.require_pending_enrollment();
CREATE TRIGGER pending_microsoft_enrollment_update
    BEFORE UPDATE ON main.pending_microsoft_enrollments FOR EACH ROW
    EXECUTE FUNCTION main.require_pending_enrollment();

CREATE FUNCTION main.require_no_enrollment() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    subject_id text;
BEGIN
    IF TG_TABLE_NAME = 'principals' AND TG_OP = 'UPDATE' THEN
        subject_id := OLD.principal_id;
    ELSE
        subject_id := NEW.principal_id;
    END IF;
    IF EXISTS (SELECT FROM main.pending_microsoft_enrollments
               WHERE principal_id = subject_id) THEN
        RAISE EXCEPTION 'pending enrollment requires an unbound human principal'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER microsoft_login_method_pending_insert
    BEFORE INSERT ON main.principal_login_methods FOR EACH ROW
    WHEN (NEW.method = 'oidc' AND NEW.external_provider = 'microsoft')
    EXECUTE FUNCTION main.require_no_enrollment();
CREATE TRIGGER microsoft_login_method_pending_update
    BEFORE UPDATE ON main.principal_login_methods FOR EACH ROW
    WHEN (NEW.method = 'oidc' AND NEW.external_provider = 'microsoft')
    EXECUTE FUNCTION main.require_no_enrollment();
CREATE TRIGGER microsoft_enrollment_principal_kind_update
    BEFORE UPDATE OF kind ON main.principals FOR EACH ROW WHEN (NEW.kind <> 'user')
    EXECUTE FUNCTION main.require_no_enrollment();

CREATE FUNCTION main.require_username_holder() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM main.principals WHERE principal_id = NEW.principal_id
                   AND kind = NEW.holder_kind) THEN
        RAISE EXCEPTION 'username holder mismatch'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER account_usernames_require_holder
    BEFORE INSERT ON main.account_usernames FOR EACH ROW
    EXECUTE FUNCTION main.require_username_holder();

CREATE TRIGGER account_usernames_immutable_allocation
    BEFORE UPDATE OF account_username, principal_id, holder_kind, incarnation, origin, assigned_at, assigned_by
    ON main.account_usernames FOR EACH ROW
    WHEN (NEW.account_username <> OLD.account_username OR NEW.principal_id <> OLD.principal_id
          OR NEW.holder_kind <> OLD.holder_kind OR NEW.incarnation <> OLD.incarnation
          OR NEW.origin <> OLD.origin OR NEW.assigned_at <> OLD.assigned_at OR NEW.assigned_by <> OLD.assigned_by)
    EXECUTE FUNCTION main.reject_mutation();

CREATE FUNCTION main.require_free_service_account_id() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF EXISTS (SELECT FROM main.account_usernames WHERE account_username = NEW.principal_id
               AND (TG_OP = 'INSERT' OR principal_id <> NEW.principal_id)) THEN
        RAISE EXCEPTION 'service account ID is held as a username'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER account_usernames_service_account_id_free_on_create
    BEFORE INSERT ON main.principals FOR EACH ROW WHEN (NEW.kind = 'service_account')
    EXECUTE FUNCTION main.require_free_service_account_id();
CREATE TRIGGER account_usernames_service_account_id_free_on_kind_change
    BEFORE UPDATE OF kind ON main.principals FOR EACH ROW
    WHEN (NEW.kind = 'service_account' AND OLD.kind <> NEW.kind)
    EXECUTE FUNCTION main.require_free_service_account_id();

CREATE FUNCTION main.assign_service_account_name() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF octet_length(NEW.principal_id) BETWEEN 1 AND 256
        AND NEW.principal_id !~ '[^A-Za-z0-9._@+-]'
        AND NEW.principal_id <> 'anonymous' AND substr(NEW.principal_id, 1, 4) <> 'aab_' THEN
        INSERT INTO main.account_usernames
            (account_username, principal_id, holder_kind, incarnation, origin, assigned_at, assigned_by)
        VALUES (NEW.principal_id, NEW.principal_id, 'service_account', main.new_incarnation(),
                'service_account', NEW.updated_at,
                CASE WHEN TG_OP = 'INSERT' THEN NEW.created_by ELSE 'system:principal_kind' END);
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER account_usernames_on_service_account_create
    AFTER INSERT ON main.principals FOR EACH ROW WHEN (NEW.kind = 'service_account')
    EXECUTE FUNCTION main.assign_service_account_name();
CREATE TRIGGER account_usernames_on_service_account_kind_assigned
    AFTER UPDATE OF kind ON main.principals FOR EACH ROW
    WHEN (NEW.kind = 'service_account' AND OLD.kind <> NEW.kind)
    EXECUTE FUNCTION main.assign_service_account_name();

CREATE FUNCTION main.remove_service_account_name() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    DELETE FROM main.account_usernames
        WHERE principal_id = NEW.principal_id AND holder_kind = 'service_account';
    RETURN NEW;
END;
$$;
CREATE TRIGGER account_usernames_on_service_account_kind_removed
    AFTER UPDATE OF kind ON main.principals FOR EACH ROW
    WHEN (OLD.kind = 'service_account' AND OLD.kind <> NEW.kind)
    EXECUTE FUNCTION main.remove_service_account_name();

CREATE FUNCTION main.require_key_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT FROM main.principals WHERE principal_id = NEW.principal_id AND (
        (NEW.origin = 'administrator' AND kind IN ('user', 'service_account')) OR
        (NEW.origin IN ('portal', 'application') AND kind = 'user'))) THEN
        RAISE EXCEPTION 'access key origin mismatch'
            USING ERRCODE = '23514', CONSTRAINT = TG_NAME;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER access_keys_origin_matches_owner
    BEFORE INSERT ON main.access_keys FOR EACH ROW EXECUTE FUNCTION main.require_key_owner();

CREATE TRIGGER access_keys_immutable_identity
    BEFORE UPDATE OF key_id, key_hash, principal_id, origin, username_incarnation, created_at, created_by, expires_at
    ON main.access_keys FOR EACH ROW
    WHEN (NEW.key_id <> OLD.key_id OR NEW.key_hash <> OLD.key_hash OR NEW.principal_id <> OLD.principal_id
          OR NEW.origin <> OLD.origin OR NEW.username_incarnation <> OLD.username_incarnation
          OR NEW.created_at <> OLD.created_at OR NEW.created_by <> OLD.created_by
          OR NEW.expires_at IS DISTINCT FROM OLD.expires_at)
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER access_keys_revocation_is_final
    BEFORE UPDATE OF revoked_at, revoked_by ON main.access_keys FOR EACH ROW
    WHEN (OLD.revoked_at IS NOT NULL AND (NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
          OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by))
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER access_keys_immutable_application
    BEFORE UPDATE OF application_access_id, broker_tools_fingerprint ON main.access_keys FOR EACH ROW
    WHEN (NEW.application_access_id IS DISTINCT FROM OLD.application_access_id
          OR NEW.broker_tools_fingerprint IS DISTINCT FROM OLD.broker_tools_fingerprint)
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER access_keys_immutable_application_grant
    BEFORE UPDATE OF application_grant_id ON main.access_keys FOR EACH ROW
    WHEN (NEW.application_grant_id IS DISTINCT FROM OLD.application_grant_id)
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER access_keys_immutable_cache_fingerprint
    BEFORE UPDATE OF cache_fingerprint ON main.access_keys FOR EACH ROW
    WHEN (NEW.cache_fingerprint IS DISTINCT FROM OLD.cache_fingerprint)
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER application_access_immutable_identity
    BEFORE UPDATE OF access_id, principal_id, application_id ON main.application_access FOR EACH ROW
    WHEN (NEW.access_id <> OLD.access_id OR NEW.principal_id <> OLD.principal_id OR NEW.application_id <> OLD.application_id)
    EXECUTE FUNCTION main.reject_mutation();

CREATE TRIGGER broker_tokens_immutable_application_grant
    BEFORE UPDATE OF application_grant_id ON main.broker_tokens FOR EACH ROW
    WHEN (NEW.application_grant_id IS DISTINCT FROM OLD.application_grant_id)
    EXECUTE FUNCTION main.reject_mutation();

CREATE FUNCTION main.revoke_application_tokens() RETURNS trigger
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    UPDATE main.broker_tokens SET revoked_at = NEW.updated_at, revoked_by = 'system:principal_status'
        WHERE principal_id = NEW.principal_id AND application_access_id IS NOT NULL AND revoked_at IS NULL;
    RETURN NEW;
END;
$$;
CREATE TRIGGER application_access_tokens_on_principal_disable
    AFTER UPDATE OF status ON main.principals FOR EACH ROW
    WHEN (NEW.status = 'disabled' AND OLD.status <> 'disabled')
    EXECUTE FUNCTION main.revoke_application_tokens();
