-- Replace the access table without its inline UNIQUE refresh-token column.
-- Copy codes to the replacement parent before dropping the old tables, so
-- their ON DELETE CASCADE cannot discard an outstanding exchange.
CREATE TABLE application_access_new (
  access_id TEXT PRIMARY KEY NOT NULL,
  principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE CASCADE,
  application_id TEXT NOT NULL CHECK(length(CAST(application_id AS BLOB)) BETWEEN 1 AND 64),
  enabled INTEGER NOT NULL CHECK(enabled IN (0, 1)),
  read_only INTEGER NOT NULL CHECK(read_only IN (0, 1)),
  version INTEGER NOT NULL CHECK(typeof(version) = 'integer' AND version > 0),
  created_at TEXT NOT NULL,
  connected_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  last_used_at TEXT,
  UNIQUE(principal_id, application_id)
);

INSERT INTO application_access_new
SELECT access_id, principal_id, application_id, enabled, read_only, version,
       created_at, connected_at, updated_at, updated_by, last_used_at
FROM application_access;

CREATE TABLE application_grants (
  grant_id TEXT PRIMARY KEY NOT NULL,
  access_id TEXT NOT NULL REFERENCES application_access_new(access_id) ON DELETE CASCADE,
  rotates INTEGER NOT NULL CHECK(rotates IN (0, 1)),
  client_id_url TEXT CHECK(length(CAST(client_id_url AS BLOB)) BETWEEN 1 AND 512),
  client_name TEXT CHECK(length(CAST(client_name AS BLOB)) BETWEEN 1 AND 128),
  resource TEXT,
  created_at TEXT NOT NULL,
  last_used_at TEXT NOT NULL,
  refresh_token_hash TEXT NOT NULL UNIQUE,
  refresh_handle_hash TEXT UNIQUE,
  CHECK((refresh_handle_hash IS NOT NULL) = rotates)
);

CREATE INDEX idx_application_grants_access
  ON application_grants(access_id, last_used_at, created_at, grant_id);
CREATE UNIQUE INDEX idx_application_grants_confidential_access
  ON application_grants(access_id) WHERE rotates = 0;

-- The former connection time is the grant's creation. A random UUIDv4
-- gives each migrated grant an identity separate from the access.
INSERT INTO application_grants
  (grant_id, access_id, rotates, created_at, last_used_at, refresh_token_hash)
SELECT lower(hex(randomblob(4))) || '-' || lower(hex(randomblob(2))) || '-4' ||
       substr(lower(hex(randomblob(2))), 2) || '-' ||
       substr('89ab', 1 + (random() & 3), 1) || substr(lower(hex(randomblob(2))), 2) ||
       '-' || lower(hex(randomblob(6))),
       access_id, 0, connected_at, COALESCE(last_used_at, connected_at), refresh_token_hash
FROM application_access WHERE refresh_token_hash IS NOT NULL;

CREATE TABLE application_authorization_codes_new (
  code_hash TEXT PRIMARY KEY NOT NULL,
  access_id TEXT NOT NULL REFERENCES application_access_new(access_id) ON DELETE CASCADE,
  application_id TEXT NOT NULL CHECK(length(CAST(application_id AS BLOB)) BETWEEN 1 AND 64),
  client_id TEXT NOT NULL CHECK(length(CAST(client_id AS BLOB)) BETWEEN 1 AND 512),
  client_type TEXT NOT NULL CHECK(client_type IN ('confidential', 'public')),
  client_name TEXT CHECK(length(CAST(client_name AS BLOB)) BETWEEN 1 AND 128),
  resource TEXT,
  redirect_uri TEXT NOT NULL CHECK(length(CAST(redirect_uri AS BLOB)) BETWEEN 1 AND 2048),
  code_challenge TEXT NOT NULL CHECK(length(code_challenge) = 43),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  CHECK(expires_at > created_at)
);

INSERT INTO application_authorization_codes_new
  (code_hash, access_id, application_id, client_id, client_type, redirect_uri, code_challenge,
   created_at, expires_at, consumed_at)
SELECT code_hash, access_id, application_id, application_id, 'confidential', redirect_uri,
       code_challenge, created_at, expires_at, consumed_at
FROM application_authorization_codes;

DROP TABLE application_authorization_codes;
DROP TABLE application_access;
ALTER TABLE application_access_new RENAME TO application_access;
ALTER TABLE application_authorization_codes_new RENAME TO application_authorization_codes;

CREATE TRIGGER application_access_require_human
BEFORE INSERT ON application_access
WHEN NOT EXISTS (SELECT 1 FROM principals WHERE principal_id = NEW.principal_id AND kind = 'user')
BEGIN
  SELECT RAISE(ABORT, 'application access requires a human principal');
END;

CREATE TRIGGER application_access_immutable_identity
BEFORE UPDATE OF access_id, principal_id, application_id ON application_access
WHEN NEW.access_id <> OLD.access_id OR NEW.principal_id <> OLD.principal_id
  OR NEW.application_id <> OLD.application_id
BEGIN
  SELECT RAISE(ABORT, 'application access identity is immutable');
END;

CREATE INDEX idx_application_authorization_codes_access
  ON application_authorization_codes(access_id);

CREATE TABLE application_authorization_requests_new (
  request_sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  request_hash BLOB NOT NULL UNIQUE CHECK(length(request_hash) = 32),
  application_id TEXT NOT NULL CHECK(length(CAST(application_id AS BLOB)) BETWEEN 1 AND 64),
  client_id TEXT NOT NULL CHECK(length(CAST(client_id AS BLOB)) BETWEEN 1 AND 512),
  client_type TEXT NOT NULL CHECK(client_type IN ('confidential', 'public')),
  description_attempts INTEGER NOT NULL DEFAULT 0
    CHECK(typeof(description_attempts) = 'integer' AND description_attempts BETWEEN 0 AND 3),
  description_name TEXT CHECK(length(CAST(description_name AS BLOB)) BETWEEN 1 AND 128),
  encrypted_payload BLOB NOT NULL CHECK(length(encrypted_payload) BETWEEN 1 AND 16384),
  encryption_nonce BLOB NOT NULL CHECK(length(encryption_nonce) = 12),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  CHECK(expires_at > created_at)
);

INSERT INTO application_authorization_requests_new
  (request_sequence, request_hash, application_id, client_id, client_type, encrypted_payload,
   encryption_nonce, created_at, expires_at, consumed_at)
SELECT request_sequence, request_hash, application_id, application_id, 'confidential',
       encrypted_payload, encryption_nonce, created_at, expires_at, consumed_at
FROM application_authorization_requests;

-- Keep the sequence even when later requests were already purged.
DELETE FROM sqlite_sequence WHERE name = 'application_authorization_requests_new';
INSERT INTO sqlite_sequence (name, seq)
SELECT 'application_authorization_requests_new', seq FROM sqlite_sequence
WHERE name = 'application_authorization_requests';

DROP TABLE application_authorization_requests;
ALTER TABLE application_authorization_requests_new RENAME TO application_authorization_requests;

CREATE INDEX idx_application_authorization_requests_pending_expiry
  ON application_authorization_requests(expires_at, request_sequence) WHERE consumed_at IS NULL;

-- Only the latest retired token may carry the sealed current secret. The
-- other recent hashes still identify superseded tokens within the retry window.
CREATE TABLE application_grant_retired_tokens (
  grant_id TEXT NOT NULL REFERENCES application_grants(grant_id) ON DELETE CASCADE,
  refresh_token_hash TEXT NOT NULL,
  retired_at TEXT NOT NULL,
  retry_secret_nonce BLOB,
  retry_secret_ciphertext BLOB,
  PRIMARY KEY (grant_id, refresh_token_hash),
  CHECK((retry_secret_nonce IS NULL) = (retry_secret_ciphertext IS NULL))
);

CREATE UNIQUE INDEX idx_application_grant_retired_tokens_retry
  ON application_grant_retired_tokens(grant_id) WHERE retry_secret_ciphertext IS NOT NULL;
CREATE INDEX idx_application_grant_retired_tokens_expiry
  ON application_grant_retired_tokens(retired_at);

-- Credentials retain their grant IDs even after the grant is deleted.
-- Older credentials with no surviving access grant keep a null grant link.
ALTER TABLE broker_tokens ADD COLUMN application_grant_id TEXT
  CHECK(application_grant_id IS NULL OR (application_access_id IS NOT NULL AND token_class = 'agent_invoke'));
ALTER TABLE access_keys ADD COLUMN application_grant_id TEXT
  CHECK(application_grant_id IS NULL OR (application_access_id IS NOT NULL AND origin = 'application'));

UPDATE broker_tokens AS t SET application_grant_id = g.grant_id
FROM application_grants g WHERE g.access_id = t.application_access_id;
UPDATE access_keys AS k SET application_grant_id = g.grant_id
FROM application_grants g WHERE g.access_id = k.application_access_id AND k.origin = 'application';

CREATE INDEX idx_broker_tokens_application_grant
  ON broker_tokens(application_grant_id) WHERE application_grant_id IS NOT NULL;
CREATE INDEX idx_access_keys_application_grant
  ON access_keys(application_grant_id) WHERE application_grant_id IS NOT NULL;

CREATE TRIGGER broker_tokens_immutable_application_grant
BEFORE UPDATE OF application_grant_id ON broker_tokens
WHEN NEW.application_grant_id IS NOT OLD.application_grant_id
BEGIN
  SELECT RAISE(ABORT, 'Broker token application grant is immutable');
END;

CREATE TRIGGER access_keys_immutable_application_grant
BEFORE UPDATE OF application_grant_id ON access_keys
WHEN NEW.application_grant_id IS NOT OLD.application_grant_id
BEGIN
  SELECT RAISE(ABORT, 'access key application grant is immutable');
END;
