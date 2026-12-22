-- MagneticFlux control-plane schema (Cloudflare D1 / SQLite).
--
-- Time conventions:
--   * leases.acquired_at / heartbeat_at / expires_at are integer epoch milliseconds.
--   * created_at, revoked_at, signed_at and last_published_at are ISO-8601 UTC strings.
--   * signature_log.generate_date is the normalized UTC date written into the
--     Minisign trusted comment (YYYY-MM-DDTHH:MM:SSZ).

CREATE TABLE machines (
  id TEXT PRIMARY KEY,
  name TEXT UNIQUE NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  generated_by TEXT UNIQUE NOT NULL,
  namespace TEXT NOT NULL,
  buckets TEXT NOT NULL, -- JSON array of bucket names
  can_force INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE TABLE revisions (
  namespace TEXT PRIMARY KEY,
  published_revision INTEGER NOT NULL DEFAULT 0,
  highest_signed_revision INTEGER NOT NULL DEFAULT 0,
  last_trigger_digest TEXT,
  last_published_at TEXT,
  last_published_by TEXT,
  -- Active publication claim: while set, the lease holder is writing the final
  -- R2 pointers for publish_claim_revision; locks/sign/complete are blocked
  -- until publication commits (or an operator runs reset-claim after stopping
  -- the old provider).
  publish_claim_lease_id TEXT,
  publish_claim_revision INTEGER,
  publish_claim_at INTEGER
);

CREATE TABLE leases (
  namespace TEXT PRIMARY KEY,
  lease_id TEXT UNIQUE NOT NULL,
  machine_id TEXT NOT NULL,
  revision INTEGER NOT NULL,
  trigger_digest TEXT NOT NULL,
  force INTEGER NOT NULL DEFAULT 0,
  acquired_at INTEGER NOT NULL,
  heartbeat_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE signature_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  signed_at TEXT NOT NULL,
  machine_id TEXT,
  generated_by TEXT,
  namespace TEXT,
  revision INTEGER,
  generate_date TEXT,
  lease_id TEXT,
  bucket TEXT,
  protocol TEXT,
  nscl_sha256 TEXT,
  success INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX idx_leases_machine_id ON leases (machine_id);
CREATE INDEX idx_leases_expires_at ON leases (expires_at);
CREATE INDEX idx_signature_log_lease ON signature_log (lease_id, revision, success);
CREATE INDEX idx_signature_log_namespace ON signature_log (namespace, revision);
CREATE INDEX idx_signature_log_machine ON signature_log (machine_id, signed_at);
CREATE INDEX idx_signature_log_signed_at ON signature_log (signed_at);
