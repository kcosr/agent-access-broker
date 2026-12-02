-- Like broker_tokens.application_access_id, this link deliberately has no
-- foreign key. Ended keys retain it after their access is removed.
ALTER TABLE access_keys ADD COLUMN application_access_id TEXT;

-- Only an application key minted for Broker tools has a fingerprint.
-- The raw key is never a Broker credential.
ALTER TABLE access_keys ADD COLUMN broker_tools_fingerprint TEXT
  CHECK(broker_tools_fingerprint IS NULL OR origin = 'application');

CREATE INDEX idx_access_keys_application_access
  ON access_keys(application_access_id) WHERE application_access_id IS NOT NULL;
CREATE UNIQUE INDEX idx_access_keys_broker_tools_fingerprint
  ON access_keys(broker_tools_fingerprint) WHERE broker_tools_fingerprint IS NOT NULL;

CREATE TRIGGER access_keys_immutable_application
BEFORE UPDATE OF application_access_id, broker_tools_fingerprint ON access_keys
WHEN NEW.application_access_id IS NOT OLD.application_access_id
  OR NEW.broker_tools_fingerprint IS NOT OLD.broker_tools_fingerprint
BEGIN
  SELECT RAISE(ABORT, 'access key application is immutable');
END;
