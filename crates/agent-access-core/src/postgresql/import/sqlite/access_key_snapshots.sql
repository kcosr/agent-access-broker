-- Raw bearers never enter the store. Older and application keys have no export fingerprint.
ALTER TABLE access_keys ADD COLUMN cache_fingerprint BLOB
    CHECK (cache_fingerprint IS NULL OR
           (origin IN ('portal', 'administrator') AND typeof(cache_fingerprint) = 'blob' AND length(cache_fingerprint) = 32));
CREATE UNIQUE INDEX access_keys_cache_fingerprint ON access_keys(cache_fingerprint)
    WHERE cache_fingerprint IS NOT NULL;
CREATE TRIGGER access_keys_immutable_cache_fingerprint
BEFORE UPDATE OF cache_fingerprint ON access_keys
WHEN OLD.cache_fingerprint IS NOT NEW.cache_fingerprint
BEGIN
    SELECT RAISE(ABORT, 'access key cache fingerprint is immutable');
END;
CREATE INDEX access_key_type_links_by_type ON access_key_type_links(access_key_type, key_id);

-- Unsigned, big-endian generation. Zero precedes the first export.
CREATE TABLE access_key_snapshot_sequence (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    stream_id TEXT NOT NULL CHECK (length(stream_id) = 32 AND stream_id NOT GLOB '*[^0-9a-f]*'),
    generation BLOB NOT NULL CHECK (typeof(generation) = 'blob' AND length(generation) = 8)
);
INSERT INTO access_key_snapshot_sequence VALUES (1,lower(hex(randomblob(16))),zeroblob(8));
