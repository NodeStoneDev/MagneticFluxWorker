-- Content-addressed asset lifecycle. The Worker is the sole authority for
-- deciding when immutable bucket objects (torrents, NSCI documents and normal
-- direct files) may be deleted. Pointer objects (latest.json and signatures)
-- remain owned by the existing publication flow.
--
-- Time conventions:
--   * asset_reservations.expires_at is epoch milliseconds.
--   * all other lifecycle timestamps are ISO-8601 UTC strings.

-- Each publication attempt uses a fresh token. Asset mutations run after the
-- guarded revisions update and are conditional on this token, so a losing
-- concurrent completion cannot replace another publisher's references.
ALTER TABLE revisions ADD COLUMN last_publish_token TEXT;

-- One row per currently active (bucket, namespace, protocol) publication.
-- Historical manifests are not retained: clients that cached an old manifest
-- recover by refreshing on a missing-object response.
CREATE TABLE asset_manifests (
  bucket_name TEXT NOT NULL,
  namespace TEXT NOT NULL,
  protocol TEXT NOT NULL,
  revision INTEGER NOT NULL,
  nscl_sha256 TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (bucket_name, namespace, protocol)
);

-- Canonical immutable object metadata. state:
--   reserved          uploaded/intended by a provider lease, not yet published
--   available         published and currently referenced
--   retiring          zero active references, waiting out the grace period
--   deleting          GC claimed it for deletion; retryable if R2 fails
--   deleted           R2 delete confirmed; may be re-uploaded into reserved
--   legacy_protected  pre-lifecycle object with no known manifest reference
CREATE TABLE storage_objects (
  bucket_name TEXT NOT NULL,
  object_key TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('torrent', 'nsci', 'direct_file')),
  digest TEXT NOT NULL,
  size_bytes INTEGER,
  state TEXT NOT NULL CHECK (
    state IN ('reserved', 'available', 'retiring', 'deleting', 'deleted', 'legacy_protected')
  ),
  created_at TEXT NOT NULL,
  verified_at TEXT,
  unreferenced_at TEXT,
  delete_after TEXT,
  deleted_at TEXT,
  PRIMARY KEY (bucket_name, object_key)
);

CREATE INDEX idx_storage_objects_state_due ON storage_objects (state, delete_after);

-- Active references only. Every currently published manifest contributes its
-- externalized asset objects; inline integrated payloads do not.
CREATE TABLE asset_refs (
  bucket_name TEXT NOT NULL,
  namespace TEXT NOT NULL,
  protocol TEXT NOT NULL,
  object_key TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('torrent', 'nsci', 'direct_file')),
  digest TEXT NOT NULL,
  PRIMARY KEY (bucket_name, namespace, protocol, object_key)
);

CREATE INDEX idx_asset_refs_object ON asset_refs (bucket_name, object_key);

-- A provider's temporary claim to an object slot while it uploads and
-- publishes. Rows are deleted on successful complete and otherwise become
-- inactive when their lease expires. GC treats both active refs and active
-- reservations as protection.
CREATE TABLE asset_reservations (
  lease_id TEXT NOT NULL,
  bucket_name TEXT NOT NULL,
  object_key TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('torrent', 'nsci', 'direct_file')),
  digest TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (lease_id, bucket_name, object_key)
);

CREATE INDEX idx_asset_reservations_expires ON asset_reservations (expires_at);
CREATE INDEX idx_asset_reservations_object ON asset_reservations (bucket_name, object_key);
