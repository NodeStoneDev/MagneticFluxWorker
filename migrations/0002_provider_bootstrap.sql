-- Provider bootstrap state: the provider config stored per machine and the
-- encrypted S3-compatible bucket credentials served through
-- GET /v1/provider/bootstrap.
--
-- bucket_credentials is keyed by the bucket alias used in machines.buckets.
-- access_key_enc / secret_key_enc hold base64(nonce || ciphertext || tag) of
-- AES-256-GCM ciphertext; the AAD is "magneticflux:s3:<bucket_name>:<field>"
-- with field = access_key | secret_key.

ALTER TABLE machines ADD COLUMN config_json TEXT;
ALTER TABLE machines ADD COLUMN config_version INTEGER NOT NULL DEFAULT 0;

CREATE TABLE bucket_credentials (
  bucket_name TEXT PRIMARY KEY,
  endpoint TEXT NOT NULL,
  region TEXT NOT NULL,
  s3_bucket TEXT NOT NULL,
  prefix TEXT NOT NULL DEFAULT '',
  force_path_style INTEGER NOT NULL DEFAULT 1,
  access_key_enc TEXT NOT NULL,
  secret_key_enc TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
