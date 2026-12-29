/**
 * Minimal structural subset of the Cloudflare D1 binding used by this Worker.
 *
 * Keeping our own interface (instead of pulling in the whole D1Database type)
 * lets tests drive the Worker with a small node:sqlite shim. The real binding
 * is structurally compatible at runtime.
 */
export interface D1RunMeta {
  changes?: number;
  last_row_id?: number;
  [key: string]: unknown;
}

export interface D1Result<T = Record<string, unknown>> {
  success: boolean;
  results?: T[];
  meta?: D1RunMeta;
}

export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean; meta?: D1RunMeta }>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatement;
  batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]>;
}

/** Worker bindings and plain-text variables (see wrangler.toml). */
export interface Env {
  DB: D1DatabaseLike;
  R2_BINDINGS?: string;
  MINISIGN_PUBLIC_KEY?: string;
  /** Secret. base64 of the 158-byte unencrypted Minisign secret key. */
  MINISIGN_PRIVATE_KEY?: string;
  LEASE_TTL_SECONDS?: string;
  HEARTBEAT_INTERVAL_SECONDS?: string;
  MAX_CLOCK_SKEW_SECONDS?: string;
  ALLOWED_PROTOCOLS?: string;
  MAX_ITEMS?: string;
  MAX_NSCL_BYTES?: string;
  /** Positive integer seconds; defaults to 86400. */
  BOOTSTRAP_REFRESH_SECONDS?: string;
  /** "dry-run" (default) only reports lifecycle candidates; "delete" enables R2 deletion. */
  ASSET_GC_MODE?: string;
  /** Secret. base64 of exactly 32 bytes used to decrypt bucket_credentials. */
  CREDENTIAL_ENCRYPTION_KEY?: string;
  /** Additional bindings (e.g. the R2 buckets named by R2_BINDINGS). */
  [binding: string]: unknown;
}

/**
 * Minimal structural subset of the Workers R2Bucket binding used by pointer
 * publication and the asset lifecycle (upload checks, deletion, inventory).
 */
export interface R2BucketLike {
  put(
    key: string,
    value: Uint8Array,
    options?: { httpMetadata?: { contentType?: string } },
  ): Promise<unknown>;
  head(key: string): Promise<{ key?: string; size?: number } | null>;
  delete(key: string): Promise<void>;
  list(options?: { cursor?: string; limit?: number }): Promise<{
    objects: Array<{ key: string; size?: number }>;
    truncated: boolean;
    cursor?: string;
  }>;
}

export interface MachineRow {
  id: string;
  name: string;
  token_hash: string;
  generated_by: string;
  namespace: string;
  buckets: string;
  can_force: number;
  enabled: number;
  created_at: string;
  revoked_at: string | null;
  config_json: string | null;
  config_version: number;
}

/** Encrypted S3-compatible credentials for one bucket alias (bucket_credentials). */
export interface BucketCredentialRow {
  bucket_name: string;
  endpoint: string;
  region: string;
  s3_bucket: string;
  prefix: string;
  force_path_style: number;
  access_key_enc: string;
  secret_key_enc: string;
  updated_at: string;
}

export interface RevisionRow {
  namespace: string;
  published_revision: number;
  highest_signed_revision: number;
  last_trigger_digest: string | null;
  last_published_at: string | null;
  last_published_by: string | null;
  publish_claim_lease_id: string | null;
  publish_claim_revision: number | null;
  publish_claim_at: number | null;
}

export interface LeaseRow {
  namespace: string;
  lease_id: string;
  machine_id: string;
  revision: number;
  trigger_digest: string;
  force: number;
  acquired_at: number;
  heartbeat_at: number;
  expires_at: number;
}

export interface LeaseWithHolderRow extends LeaseRow {
  holder_generated_by: string | null;
}

export interface SignatureLogRow {
  id: number;
  signed_at: string;
  machine_id: string | null;
  generated_by: string | null;
  namespace: string | null;
  revision: number | null;
  generate_date: string | null;
  lease_id: string | null;
  bucket: string | null;
  protocol: string | null;
  nscl_sha256: string | null;
  success: number;
}
