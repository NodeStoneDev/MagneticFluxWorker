import { type Config, type R2BindingConfig } from "./config";
import { ApiError } from "./errors";
import { utf8Decode } from "./hex";
import { isPlainObject } from "./http";
import { isoFromMs } from "./time";
import type {
  D1DatabaseLike,
  D1PreparedStatement,
  Env,
  LeaseRow,
  R2BucketLike,
} from "./types";

export type AssetKind = "torrent" | "nsci" | "direct_file";

export interface AssetRef {
  bucket: string;
  key: string;
  kind: AssetKind;
  digest: string;
}

export interface AssetManifestInput {
  bucket: string;
  protocol: string;
  manifestBytes: Uint8Array;
  nsclSha256: string;
}

export interface StorageObjectRow {
  bucket_name: string;
  object_key: string;
  kind: AssetKind;
  digest: string;
  size_bytes: number | null;
  state: "reserved" | "available" | "retiring" | "deleting" | "deleted" | "legacy_protected";
  created_at: string;
  verified_at: string | null;
  unreferenced_at: string | null;
  delete_after: string | null;
  deleted_at: string | null;
}

interface LeaseForAssets {
  lease_id: string;
  namespace: string;
  machine_id: string;
  revision: number;
  expires_at: number;
}

interface ReservationInput {
  bucket: string;
  key: string;
  kind: AssetKind;
  digest: string;
  size?: number | null;
}

export interface ReservedAssetItem extends ReservationInput {
  exists: boolean;
}

export const ASSET_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
export const MAX_ASSET_RESERVE_ITEMS = 256;

const HASH = "[0-9a-f]{64}";
const TORRENT_KEY_RE = new RegExp(`^assets/torrents/(${HASH})\\.torrent$`);
const NSCI_KEY_RE = new RegExp(`^assets/nsci/(${HASH})\\.json$`);
const DIRECT_KEY_RE = new RegExp(`^assets/files/(${HASH})$`);

/** Canonical immutable object key inside one bucket binding (prefix included). */
export function canonicalAssetKey(prefix: string, kind: AssetKind, digest: string): string {
  const base = prefix === "" ? "" : `${prefix}/`;
  if (kind === "torrent") return `${base}assets/torrents/${digest}.torrent`;
  if (kind === "nsci") return `${base}assets/nsci/${digest}.json`;
  return `${base}assets/files/${digest}`;
}

/** Parse only the three canonical asset paths; pointer and arbitrary URLs are not lifecycle assets. */
export function parseCanonicalAssetKey(
  prefix: string,
  key: string,
): { kind: AssetKind; digest: string } | null {
  const base = prefix === "" ? "" : `${prefix}/`;
  if (!key.startsWith(base)) return null;
  const relative = key.slice(base.length);
  let match = TORRENT_KEY_RE.exec(relative);
  if (match) return { kind: "torrent", digest: match[1]! };
  match = NSCI_KEY_RE.exec(relative);
  if (match) return { kind: "nsci", digest: match[1]! };
  match = DIRECT_KEY_RE.exec(relative);
  if (match) return { kind: "direct_file", digest: match[1]! };
  return null;
}

function bindingFor(config: Config, bucket: string): R2BindingConfig {
  const mapping = config.r2Bindings[bucket];
  if (!mapping) {
    throw new ApiError(
      500,
      "r2_binding_missing",
      `no R2 binding is configured for bucket "${bucket}" (add it to R2_BINDINGS)`,
      { bucket },
    );
  }
  return mapping;
}

/** Resolve one bucket binding for lifecycle work. Missing bindings are configuration errors. */
export function resolveBucket(env: Env, config: Config, bucket: string): R2BucketLike {
  const mapping = bindingFor(config, bucket);
  const candidate = env[mapping.binding];
  if (
    candidate === null ||
    candidate === undefined ||
    (typeof candidate !== "object" && typeof candidate !== "function") ||
    typeof (candidate as { put?: unknown }).put !== "function" ||
    typeof (candidate as { head?: unknown }).head !== "function" ||
    typeof (candidate as { delete?: unknown }).delete !== "function" ||
    typeof (candidate as { list?: unknown }).list !== "function"
  ) {
    throw new ApiError(
      500,
      "r2_binding_missing",
      `R2 binding "${mapping.binding}" required for bucket "${bucket}" is not available in this Worker environment`,
      { bucket, binding: mapping.binding },
    );
  }
  return candidate as R2BucketLike;
}

/**
 * Extract canonical external objects referenced by one validated NSCL manifest.
 * Inline integrated payloads are not bucket objects and do not create refs.
 */
export function extractAssetRefs(
  manifestBytes: Uint8Array,
  bucket: string,
  prefix: string,
): AssetRef[] {
  const doc: unknown = JSON.parse(utf8Decode(manifestBytes));
  if (!isPlainObject(doc) || !isPlainObject(doc.assets)) return [];
  const refs = new Map<string, AssetRef>();
  const add = (kind: AssetKind, digest: string): void => {
    const key = canonicalAssetKey(prefix, kind, digest);
    refs.set(key, { bucket, key, kind, digest });
  };

  const torrents = doc.assets.torrents;
  if (isPlainObject(torrents)) {
    for (const [hash, rawEntry] of Object.entries(torrents)) {
      if (!/^[0-9a-f]{64}$/.test(hash) || !isPlainObject(rawEntry)) continue;
      const delivery = rawEntry.delivery;
      if (!isPlainObject(delivery)) continue;
      const hasUrls = Array.isArray(delivery.url) && delivery.url.length > 0;
      const hasIntegrated = Object.prototype.hasOwnProperty.call(delivery, "integrated");
      // A magnet-only torrent still names a canonical .torrent object uploaded
      // by the provider. A purely integrated torrent does not.
      if (hasUrls || !hasIntegrated) add("torrent", hash);
    }
  }

  const nsci = typeof doc.nsci === "string" && /^sha256:[0-9a-f]{64}$/.test(doc.nsci)
    ? doc.nsci.slice("sha256:".length)
    : null;
  const directFile = doc.assets.direct_file;
  if (isPlainObject(directFile)) {
    for (const [hash, rawEntry] of Object.entries(directFile)) {
      if (!/^[0-9a-f]{64}$/.test(hash) || !isPlainObject(rawEntry)) continue;
      const delivery = rawEntry.delivery;
      if (!isPlainObject(delivery)) continue;
      if (!Array.isArray(delivery.url) || delivery.url.length === 0) continue;
      add(hash === nsci ? "nsci" : "direct_file", hash);
    }
  }
  return [...refs.values()];
}

function leaseLost(): ApiError {
  return new ApiError(409, "lease_lost", "lease is missing, expired, or owned by another machine");
}

function objectConflict(ref: AssetRef, row: StorageObjectRow): ApiError {
  return new ApiError(409, "asset_conflict", "asset registry metadata conflicts with the request", {
    bucket: ref.bucket,
    key: ref.key,
    registeredKind: row.kind,
    requestedKind: ref.kind,
    registeredDigest: row.digest,
    requestedDigest: ref.digest,
  });
}

function objectUnavailable(ref: AssetRef, state: string): ApiError {
  return new ApiError(409, "asset_unavailable", `asset object is ${state} and cannot be reserved`, {
    bucket: ref.bucket,
    key: ref.key,
    state,
  });
}

const STORAGE_READ_CHUNK = 50;

function objectMapKey(bucket: string, key: string): string {
  return `${bucket}\u0000${key}`;
}

async function readObjects(
  db: D1DatabaseLike,
  refs: readonly Pick<AssetRef, "bucket" | "key">[],
): Promise<Map<string, StorageObjectRow>> {
  const keysByBucket = new Map<string, Set<string>>();
  for (const ref of refs) {
    let keys = keysByBucket.get(ref.bucket);
    if (!keys) {
      keys = new Set();
      keysByBucket.set(ref.bucket, keys);
    }
    keys.add(ref.key);
  }
  const rows = new Map<string, StorageObjectRow>();
  for (const [bucket, keys] of keysByBucket) {
    const values = [...keys];
    for (let offset = 0; offset < values.length; offset += STORAGE_READ_CHUNK) {
      const chunk = values.slice(offset, offset + STORAGE_READ_CHUNK);
      const placeholders = chunk.map(() => "?").join(", ");
      const result = await db
        .prepare(
          `SELECT bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at,
                  unreferenced_at, delete_after, deleted_at
             FROM storage_objects WHERE bucket_name = ? AND object_key IN (${placeholders})`,
        )
        .bind(bucket, ...chunk)
        .all<StorageObjectRow>();
      for (const row of result.results ?? []) {
        rows.set(objectMapKey(row.bucket_name, row.object_key), row);
      }
    }
  }
  return rows;
}

function validateReservationLease(lease: LeaseForAssets | null, machineId: string, nowMs: number): LeaseForAssets {
  if (!lease || lease.machine_id !== machineId || lease.expires_at <= nowMs) throw leaseLost();
  return lease;
}

interface RefsManifest {
  refs: AssetRef[];
}

async function readObject(
  db: D1DatabaseLike,
  bucket: string,
  key: string,
): Promise<StorageObjectRow | null> {
  return db
    .prepare(
      `SELECT bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at,
              unreferenced_at, delete_after, deleted_at
         FROM storage_objects WHERE bucket_name = ? AND object_key = ?`,
    )
    .bind(bucket, key)
    .first<StorageObjectRow>();
}

/**
 * Reserve upload slots for canonical immutable objects. Existing available or
 * protected objects are reported as `exists: true`, so providers can skip the
 * upload; a deleted tombstone is recycled into `reserved`.
 */
export async function reserveAssets(
  env: Env,
  config: Config,
  machineId: string,
  leaseId: string,
  items: readonly ReservationInput[],
  nowMs: number,
): Promise<{ expiresAt: number; items: ReservedAssetItem[] }> {
  const lease = validateReservationLease(
    await env.DB.prepare(
      "SELECT lease_id, namespace, machine_id, revision, expires_at FROM leases WHERE lease_id = ?",
    )
      .bind(leaseId)
      .first<LeaseForAssets>(),
    machineId,
    nowMs,
  );
  const nowIso = isoFromMs(nowMs);
  const statements: D1PreparedStatement[] = [];
  const result: ReservedAssetItem[] = [];

  for (const item of items) {
    const ref: AssetRef = { bucket: item.bucket, key: item.key, kind: item.kind, digest: item.digest };
    const existing = await readObject(env.DB, ref.bucket, ref.key);
    let exists = false;
    let kind = ref.kind;
    let digest = ref.digest;
    let size = item.size ?? null;

    if (existing && (existing.kind !== ref.kind || existing.digest !== ref.digest)) {
      throw objectConflict(ref, existing);
    }
    if (item.kind !== "torrent" && item.kind !== "nsci" && item.kind !== "direct_file") {
      throw new ApiError(400, "invalid_asset_kind", "asset kind must be torrent, nsci, or direct_file");
    }

    if (!existing) {
      statements.push(
        env.DB.prepare(
          `INSERT INTO storage_objects
             (bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at,
              unreferenced_at, delete_after, deleted_at)
           VALUES (?, ?, ?, ?, ?, 'reserved', ?, NULL, NULL, NULL, NULL)
           ON CONFLICT(bucket_name, object_key) DO NOTHING`,
        ).bind(ref.bucket, ref.key, ref.kind, ref.digest, size, nowIso),
      );
    } else if (existing.state === "deleting") {
      throw objectUnavailable(ref, existing.state);
    } else if (existing.state === "deleted") {
      statements.push(
        env.DB.prepare(
          `UPDATE storage_objects
              SET kind = ?, digest = ?, size_bytes = ?, state = 'reserved', created_at = ?,
                  verified_at = NULL, unreferenced_at = NULL, delete_after = NULL, deleted_at = NULL
            WHERE bucket_name = ? AND object_key = ? AND state = 'deleted'`,
        ).bind(ref.kind, ref.digest, size, nowIso, ref.bucket, ref.key),
      );
    } else {
      kind = existing.kind;
      digest = existing.digest;
      if (size === null) size = existing.size_bytes;
      exists = ["available", "retiring", "legacy_protected"].includes(existing.state);
      if (existing.state === "reserved") {
        // A retry may reserve an object already uploaded by an earlier attempt.
        // The bucket head is authoritative; the row remains reserved until a
        // successful publication commit makes it available.
        exists = (await resolveBucket(env, config, ref.bucket).head(ref.key)) !== null;
      }
      if (existing.state === "reserved" && size !== existing.size_bytes) {
        statements.push(
          env.DB.prepare(
            `UPDATE storage_objects SET size_bytes = ? WHERE bucket_name = ? AND object_key = ? AND state = 'reserved'`,
          ).bind(size, ref.bucket, ref.key),
        );
      }
    }

    statements.push(
      env.DB.prepare(
        `INSERT INTO asset_reservations
           (lease_id, bucket_name, object_key, kind, digest, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(lease_id, bucket_name, object_key) DO UPDATE SET
           kind = excluded.kind, digest = excluded.digest, expires_at = excluded.expires_at`,
      ).bind(lease.lease_id, ref.bucket, ref.key, kind, digest, lease.expires_at, nowIso),
    );
    result.push({ ...item, kind, digest, size, exists });
  }

  if (statements.length > 0) await env.DB.batch(statements);
  return { expiresAt: lease.expires_at, items: result };
}

/**
 * Validate and hold every object a new manifest set references. Must run
 * before the publication claim and pointer writes. Active reservations from
 * the provider's upload phase remain valid; complete additionally holds all
 * referenced objects under its lease until the D1 commit.
 */
export async function preparePublicationAssets(
  env: Env,
  config: Config,
  buckets: ReadonlyMap<string, R2BucketLike>,
  manifests: readonly AssetManifestInput[],
  lease: LeaseRow,
  nowMs: number,
): Promise<AssetRef[]> {
  const refsByKey = new Map<string, AssetRef>();
  for (const manifest of manifests) {
    const mapping = bindingFor(config, manifest.bucket);
    for (const ref of extractAssetRefs(manifest.manifestBytes, manifest.bucket, mapping.prefix)) {
      refsByKey.set(`${ref.bucket}\u0000${ref.key}`, ref);
    }
  }
  const refs = [...refsByKey.values()];
  const nowIso = isoFromMs(nowMs);
  const holdStatements: D1PreparedStatement[] = [];
  const bucketFor = (bucket: string): R2BucketLike => {
    const found = buckets.get(bucket);
    if (!found) {
      throw new ApiError(500, "r2_binding_missing", `R2 binding is unavailable for bucket "${bucket}"`, { bucket });
    }
    return found;
  };

  // One publication can reference dozens of assets. Resolve the registry
  // rows and bucket heads in batches instead of serializing per-object D1/R2
  // round trips inside the request deadline.
  const existingByKey = await readObjects(env.DB, refs);
  const bucketHeads = await Promise.all(refs.map((ref) => bucketFor(ref.bucket).head(ref.key)));

  for (const [index, ref] of refs.entries()) {
    const existing = existingByKey.get(objectMapKey(ref.bucket, ref.key)) ?? null;
    if (existing && (existing.kind !== ref.kind || existing.digest !== ref.digest)) {
      throw objectConflict(ref, existing);
    }
    if (existing && (existing.state === "deleting" || existing.state === "deleted")) {
      throw objectUnavailable(ref, existing.state);
    }
    // The registry is not a cache of bucket truth: verify every referenced object
    // before claiming, including previously available/retiring/legacy objects.
    if (bucketHeads[index] === null) {
      if (existing?.state === "reserved") {
        throw new ApiError(409, "asset_missing", "reserved asset object has not been uploaded to the bucket", {
          bucket: ref.bucket,
          key: ref.key,
        });
      }
      if (existing) {
        throw new ApiError(409, "asset_missing", "registered asset object is missing from the bucket", {
          bucket: ref.bucket,
          key: ref.key,
        });
      }
      throw new ApiError(409, "asset_missing", "manifest references an asset object that is not in the bucket", {
        bucket: ref.bucket,
        key: ref.key,
      });
    }
    if (!existing) {
      holdStatements.push(
        env.DB.prepare(
          `INSERT INTO storage_objects
             (bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at,
              unreferenced_at, delete_after, deleted_at)
           VALUES (?, ?, ?, ?, NULL, 'available', ?, ?, NULL, NULL, NULL)
           ON CONFLICT(bucket_name, object_key) DO NOTHING`,
        ).bind(ref.bucket, ref.key, ref.kind, ref.digest, nowIso, nowIso),
      );
    }
    holdStatements.push(
      env.DB.prepare(
        `INSERT INTO asset_reservations
           (lease_id, bucket_name, object_key, kind, digest, expires_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(lease_id, bucket_name, object_key) DO UPDATE SET
           kind = excluded.kind, digest = excluded.digest, expires_at = excluded.expires_at`,
      ).bind(lease.lease_id, ref.bucket, ref.key, ref.kind, ref.digest, lease.expires_at, nowIso),
    );
  }
  if (holdStatements.length > 0) await env.DB.batch(holdStatements);

  // Re-check after holds are visible: GC will not claim an object with an
  // active reservation, but an in-flight claim that started before our hold
  // may already have moved it to deleting/deleted.
  const heldByKey = await readObjects(env.DB, refs);
  for (const ref of refs) {
    const current = heldByKey.get(objectMapKey(ref.bucket, ref.key)) ?? null;
    if (!current || current.state === "deleting" || current.state === "deleted" || current.state === "reserved") {
      if (current?.state === "reserved") continue;
      throw objectUnavailable(ref, current?.state ?? "missing");
    }
  }
  return refs;
}

/**
 * Statements appended to the complete D1 batch: replace active refs for each
 * published (bucket, namespace, protocol), revive newly referenced objects,
 * then start the seven-day clock for objects that lost their last reference.
 */
export function assetCommitStatements(
  env: Env,
  config: Config,
  namespace: string,
  manifests: readonly AssetManifestInput[],
  lease: LeaseRow,
  nowMs: number,
  commitToken: string,
): D1PreparedStatement[] {
  const nowIso = isoFromMs(nowMs);
  const deleteAfter = isoFromMs(nowMs + ASSET_GRACE_MS);
  const statements: D1PreparedStatement[] = [];
  // Commit, then run these statements in the same D1 batch. Every mutation is
  // conditional on the token written by the guarded revisions update, so a
  // completion that loses the guard leaves all asset tables untouched.
  const committed = "EXISTS (SELECT 1 FROM revisions WHERE namespace = ? AND last_publish_token = ?)";
  const committedBinds = [namespace, commitToken];

  // A successful publication supplies every bucket x allowed protocol for the
  // namespace, so replace its complete active set and drop metadata for any
  // protocol or bucket that is no longer published.
  statements.push(
    env.DB.prepare(`DELETE FROM asset_refs WHERE namespace = ? AND ${committed}`).bind(
      namespace,
      ...committedBinds,
    ),
  );
  statements.push(
    env.DB.prepare(`DELETE FROM asset_manifests WHERE namespace = ? AND ${committed}`).bind(
      namespace,
      ...committedBinds,
    ),
  );
  for (const manifest of manifests) {
    statements.push(
      env.DB.prepare(
        `INSERT INTO asset_manifests
           (bucket_name, namespace, protocol, revision, nscl_sha256, updated_at)
         SELECT ?, ?, ?, ?, ?, ?
          WHERE ${committed}
         ON CONFLICT(bucket_name, namespace, protocol) DO UPDATE SET
           revision = excluded.revision, nscl_sha256 = excluded.nscl_sha256, updated_at = excluded.updated_at`,
      ).bind(
        manifest.bucket,
        namespace,
        manifest.protocol,
        lease.revision,
        manifest.nsclSha256,
        nowIso,
        ...committedBinds,
      ),
    );
  }

  const uniqueObjects = new Map<string, AssetRef>();
  for (const manifest of manifests) {
    const mapping = bindingFor(config, manifest.bucket);
    for (const ref of extractAssetRefs(manifest.manifestBytes, manifest.bucket, mapping.prefix)) {
      uniqueObjects.set(`${ref.bucket}\u0000${ref.key}`, ref);
      statements.push(
        env.DB.prepare(
          `INSERT INTO asset_refs
             (bucket_name, namespace, protocol, object_key, kind, digest)
           SELECT ?, ?, ?, ?, ?, ?
            WHERE ${committed}`,
        ).bind(
          ref.bucket,
          namespace,
          manifest.protocol,
          ref.key,
          ref.kind,
          ref.digest,
          ...committedBinds,
        ),
      );
    }
  }

  for (const obj of uniqueObjects.values()) {
    statements.push(
      env.DB.prepare(
        `UPDATE storage_objects
            SET state = 'available', verified_at = ?, unreferenced_at = NULL, delete_after = NULL, deleted_at = NULL
          WHERE bucket_name = ? AND object_key = ?
            AND state IN ('available', 'retiring', 'legacy_protected', 'reserved') AND ${committed}`,
      ).bind(nowIso, obj.bucket, obj.key, ...committedBinds),
    );
  }

  // All reservations for this lease belong to the publication that is now
  // committing. Leftover reservation rows not referenced by the manifests
  // become orphan candidates for the next GC sweep.
  statements.push(
    env.DB.prepare(`DELETE FROM asset_reservations WHERE lease_id = ? AND ${committed}`).bind(
      lease.lease_id,
      ...committedBinds,
    ),
  );

  statements.push(
    env.DB.prepare(
      `UPDATE storage_objects AS so
          SET state = 'retiring', unreferenced_at = ?, delete_after = ?
        WHERE so.state = 'available'
          AND NOT EXISTS (
            SELECT 1 FROM asset_refs ar
             WHERE ar.bucket_name = so.bucket_name AND ar.object_key = so.object_key
          )
          AND NOT EXISTS (
            SELECT 1 FROM asset_reservations r
              JOIN leases l ON l.lease_id = r.lease_id
             WHERE r.bucket_name = so.bucket_name AND r.object_key = so.object_key
               AND l.expires_at > ?
          )
          AND ${committed}`,
    ).bind(nowIso, deleteAfter, nowMs, ...committedBinds),
  );
  return statements;
}

function isNotFoundError(error: unknown): boolean {
  if (typeof error !== "object" || error === null) return false;
  const candidate = error as { status?: unknown; message?: unknown; name?: unknown };
  if (candidate.status === 404) return true;
  const text = `${String(candidate.name ?? "")} ${String(candidate.message ?? "")}`.toLowerCase();
  return text.includes("404") || text.includes("not found") || text.includes("nosuchkey");
}

function activeReservationSql(alias: string): string {
  return `NOT EXISTS (
    SELECT 1 FROM asset_reservations ${alias}
      JOIN leases l_${alias} ON l_${alias}.lease_id = ${alias}.lease_id
     WHERE ${alias}.bucket_name = so.bucket_name AND ${alias}.object_key = so.object_key
       AND l_${alias}.expires_at > ?
  )`;
}

function noRefsSql(): string {
  return `NOT EXISTS (
    SELECT 1 FROM asset_refs ar
     WHERE ar.bucket_name = so.bucket_name AND ar.object_key = so.object_key
  )`;
}

export interface AssetGcCandidate {
  bucket: string;
  key: string;
  state: string;
  deleteAfter: string | null;
}

export interface AssetGcResult {
  now: string;
  dryRun: boolean;
  wouldRetire: AssetGcCandidate[];
  wouldDelete: AssetGcCandidate[];
  wouldRetryDelete: AssetGcCandidate[];
  retired: number;
  deleted: Array<{ bucket: string; key: string }>;
  failed: Array<{ bucket: string; key: string; error: string }>;
}

interface KeyRow {
  bucket_name: string;
  object_key: string;
  state: string;
  delete_after: string | null;
}

/**
 * One GC pass. dryRun reports candidates without changing D1 or R2. In delete
 * mode objects with zero refs and no active reservation enter retiring for
 * exactly seven days; due objects are claimed with a CAS, deleted from R2,
 * then marked deleted. R2 not-found counts as deleted; other errors leave the
 * object in deleting for the next pass.
 */
export async function runAssetGc(
  env: Env,
  config: Config,
  options: { nowMs: number; dryRun?: boolean; batchSize?: number },
): Promise<AssetGcResult> {
  const dryRun = options.dryRun !== false;
  const nowMs = options.nowMs;
  const nowIso = isoFromMs(nowMs);
  const deleteAfter = isoFromMs(nowMs + ASSET_GRACE_MS);
  const batchSize = Math.max(1, Math.min(options.batchSize ?? 100, 1000));
  const result: AssetGcResult = {
    now: nowIso,
    dryRun,
    wouldRetire: [],
    wouldDelete: [],
    wouldRetryDelete: [],
    retired: 0,
    deleted: [],
    failed: [],
  };

  const unreferencedWhere = `so.state IN ('available', 'reserved') AND ${noRefsSql()} AND ${activeReservationSql("r_unref")}`;
  const retiringListSql = `SELECT so.bucket_name, so.object_key, so.state, so.delete_after
      FROM storage_objects so
     WHERE ${unreferencedWhere}
     ORDER BY so.bucket_name, so.object_key LIMIT ?`;

  if (dryRun) {
    const retireRows = await env.DB.prepare(retiringListSql).bind(nowMs, batchSize).all<KeyRow>();
    result.wouldRetire = retireRows.results.map((row) => ({
      bucket: row.bucket_name,
      key: row.object_key,
      state: row.state,
      deleteAfter: row.delete_after,
    }));
    const dueRows = await env.DB.prepare(
      `SELECT so.bucket_name, so.object_key, so.state, so.delete_after
         FROM storage_objects so
        WHERE so.state = 'retiring' AND so.delete_after <= ? AND ${noRefsSql()} AND ${activeReservationSql("r_due")}
        ORDER BY so.bucket_name, so.object_key LIMIT ?`,
    )
      .bind(nowIso, nowMs, batchSize)
      .all<KeyRow>();
    result.wouldDelete = dueRows.results.map((row) => ({
      bucket: row.bucket_name,
      key: row.object_key,
      state: row.state,
      deleteAfter: row.delete_after,
    }));
    const retryRows = await env.DB.prepare(
      `SELECT so.bucket_name, so.object_key, so.state, so.delete_after
         FROM storage_objects so
        WHERE so.state = 'deleting' AND ${noRefsSql()} AND ${activeReservationSql("r_retry")}
        ORDER BY so.bucket_name, so.object_key LIMIT ?`,
    )
      .bind(nowMs, batchSize)
      .all<KeyRow>();
    result.wouldRetryDelete = retryRows.results.map((row) => ({
      bucket: row.bucket_name,
      key: row.object_key,
      state: row.state,
      deleteAfter: row.delete_after,
    }));
    return result;
  }

  // Remove reservation rows belonging to expired or already-released leases;
  // their objects are now ordinary unreferenced candidates in the sweep.
  await env.DB.prepare(
    `DELETE FROM asset_reservations
      WHERE NOT EXISTS (
        SELECT 1 FROM leases l WHERE l.lease_id = asset_reservations.lease_id AND l.expires_at > ?
      )`,
  )
    .bind(nowMs)
    .run();

  const swept = await env.DB.prepare(
    `UPDATE storage_objects AS so
        SET state = 'retiring', unreferenced_at = ?, delete_after = ?
      WHERE ${unreferencedWhere}`,
  )
    .bind(deleteAfter, deleteAfter, nowMs)
    .run();
  result.retired = swept.meta?.changes ?? 0;

  const dueRows = await env.DB.prepare(
    `SELECT so.bucket_name, so.object_key, so.state, so.delete_after
       FROM storage_objects so
      WHERE so.state = 'retiring' AND so.delete_after <= ? AND ${noRefsSql()} AND ${activeReservationSql("r_due")}
      ORDER BY so.bucket_name, so.object_key LIMIT ?`,
  )
    .bind(nowIso, nowMs, batchSize)
    .all<KeyRow>();
  const retryRows = await env.DB.prepare(
    `SELECT so.bucket_name, so.object_key, so.state, so.delete_after
       FROM storage_objects so
      WHERE so.state = 'deleting' AND ${noRefsSql()} AND ${activeReservationSql("r_retry")}
      ORDER BY so.bucket_name, so.object_key LIMIT ?`,
  )
    .bind(nowMs, batchSize)
    .all<KeyRow>();

  const deleteOne = async (row: KeyRow): Promise<void> => {
    try {
      const bucket = resolveBucket(env, config, row.bucket_name);
      await bucket.delete(row.object_key);
    } catch (error) {
      if (!isNotFoundError(error)) {
        result.failed.push({
          bucket: row.bucket_name,
          key: row.object_key,
          error: error instanceof Error ? error.message : String(error),
        });
        return;
      }
    }
    await env.DB.prepare(
      `UPDATE storage_objects SET state = 'deleted', deleted_at = ?
        WHERE bucket_name = ? AND object_key = ? AND state = 'deleting'`,
    )
      .bind(nowIso, row.bucket_name, row.object_key)
      .run();
    result.deleted.push({ bucket: row.bucket_name, key: row.object_key });
  };

  for (const row of dueRows.results) {
    const claimed = await env.DB.prepare(
      `UPDATE storage_objects AS so SET state = 'deleting'
        WHERE so.bucket_name = ? AND so.object_key = ? AND so.state = 'retiring' AND so.delete_after <= ?
          AND ${noRefsSql()} AND ${activeReservationSql("r_cas")}`,
    )
      .bind(row.bucket_name, row.object_key, nowIso, nowMs)
      .run();
    if ((claimed.meta?.changes ?? 0) !== 1) continue;
    await deleteOne(row);
  }
  for (const row of retryRows.results) {
    await deleteOne(row);
  }
  return result;
}

export interface AssetInventoryBucket {
  bucket: string;
  bucketAssetKeys: number;
  unregistered: string[];
  missing: string[];
}

export interface AssetInventoryAudit {
  buckets: AssetInventoryBucket[];
}

/**
 * Register canonical bucket objects that predate lifecycle tracking as
 * permanently protected legacy rows. Must only be called in delete mode,
 * before GC, so these objects can never be mistaken for unreferenced ones.
 */
export async function registerLegacyAssets(
  env: Env,
  config: Config,
  nowIso: string,
): Promise<Array<{ bucket: string; key: string }>> {
  const registered: Array<{ bucket: string; key: string }> = [];
  for (const [bucketName, mapping] of Object.entries(config.r2Bindings)) {
    const bucket = resolveBucket(env, config, bucketName);
    const known = await env.DB.prepare(
      "SELECT object_key FROM storage_objects WHERE bucket_name = ?",
    )
      .bind(bucketName)
      .all<{ object_key: string }>();
    const existing = new Set(known.results.map((row) => row.object_key));
    let cursor: string | undefined;
    do {
      const page = await bucket.list(cursor === undefined ? { limit: 1000 } : { limit: 1000, cursor });
      for (const object of page.objects) {
        if (existing.has(object.key)) continue;
        const parsed = parseCanonicalAssetKey(mapping.prefix, object.key);
        if (!parsed) continue;
        await env.DB.prepare(
          `INSERT INTO storage_objects
             (bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at)
           VALUES (?, ?, ?, ?, ?, 'legacy_protected', ?, NULL)
           ON CONFLICT(bucket_name, object_key) DO NOTHING`,
        )
          .bind(
            bucketName,
            object.key,
            parsed.kind,
            parsed.digest,
            typeof object.size === "number" ? object.size : null,
            nowIso,
          )
          .run();
        existing.add(object.key);
        registered.push({ bucket: bucketName, key: object.key });
      }
      if (!page.truncated) break;
      cursor = page.cursor;
      if (!cursor) break;
    } while (true);
  }
  return registered;
}

/**
 * Compare the bucket's canonical asset keys with D1. Read-only; unknown keys
 * are reported, never deleted. Registered available/retiring/legacy_protected
 * objects absent from the bucket are reported as missing.
 */
export async function auditAssetInventory(
  env: Env,
  config: Config,
): Promise<AssetInventoryAudit> {
  const buckets: AssetInventoryBucket[] = [];
  for (const [bucketName, mapping] of Object.entries(config.r2Bindings)) {
    const bucket = resolveBucket(env, config, bucketName);
    const bucketKeys = new Set<string>();
    let cursor: string | undefined;
    do {
      const page = await bucket.list(cursor === undefined ? { limit: 1000 } : { limit: 1000, cursor });
      for (const object of page.objects) {
        if (parseCanonicalAssetKey(mapping.prefix, object.key)) bucketKeys.add(object.key);
      }
      if (!page.truncated) break;
      cursor = page.cursor;
      if (!cursor) break;
    } while (true);

    const rows = await env.DB.prepare(
      "SELECT object_key, state FROM storage_objects WHERE bucket_name = ?",
    )
      .bind(bucketName)
      .all<{ object_key: string; state: string }>();
    const registered = new Map(rows.results.map((row) => [row.object_key, row.state]));
    const unregistered = [...bucketKeys].filter((key) => !registered.has(key)).sort();
    const missing = rows.results
      .filter(
        (row) =>
          ["available", "retiring", "legacy_protected"].includes(row.state) &&
          !bucketKeys.has(row.object_key),
      )
      .map((row) => row.object_key)
      .sort();
    buckets.push({ bucket: bucketName, bucketAssetKeys: bucketKeys.size, unregistered, missing });
  }
  return { buckets };
}
