import {
  assetCommitStatements,
  preparePublicationAssets,
  type AssetManifestInput,
} from "../assets";
import { getRevisions, sha256Hex, type RequestContext } from "../auth";
import { decodeBase64Strict } from "../base64";
import {
  ConfigError,
  REVISIONED_SIGNATURE_PROTOCOL,
  type R2BindingConfig,
} from "../config";
import { ApiError, invalidRequest } from "../errors";
import { isSingleLine, utf8Decode } from "../hex";
import { isPlainObject, jsonResponse, readJsonObject, requireIntegerField, requireStringField } from "../http";
import { buildTrustedComment, buildUntrustedComment, isValidMinisignPublicKey, verifyMinisig } from "../minisign";
import { decodeAndValidateNscl, expectedFiletype } from "../nscl";
import { pointerKeys, publishClaimOf, publishInProgressError } from "../publish";
import { isoFromMs } from "../time";
import type { LeaseRow, R2BucketLike, RevisionRow, Env } from "../types";

/**
 * /v1/locks/complete — publishes the final pointer objects for one revision.
 *
 * The provider supplies the exact signed manifests (the final `latest.json`
 * bytes) and their `.minisig` files; the Worker verifies everything, claims the
 * publication atomically, writes ONLY the final pointers to R2
 * (`<prefix>/<protocol>/<namespace>/latest.json` and its signature: revisioned
 * `latest.json.<revision>.minisig` for v012, legacy `latest.json.minisig` for
 * v010/v011), and finally commits the D1 watermark. The claim is retained on
 * any R2 failure so that a retry cannot interleave with a half-published state;
 * an operator clears it with `machine.mjs reset-claim` after stopping the old
 * provider.
 */

const MINISIG_MAX_BYTES = 4096;

const LEASE_SELECT =
  "SELECT namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at FROM leases WHERE lease_id = ?";

const CLAIM_SQL = `UPDATE revisions
    SET publish_claim_lease_id = ?, publish_claim_revision = ?, publish_claim_at = ?
  WHERE namespace = ? AND published_revision < ? AND publish_claim_lease_id IS NULL
    AND EXISTS (SELECT 1 FROM leases WHERE lease_id = ? AND machine_id = ? AND revision = ? AND expires_at > ?)`;

const COMMIT_REVISION_SQL = `UPDATE revisions
    SET published_revision = ?, last_trigger_digest = ?, last_published_at = ?, last_published_by = ?,
        publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL,
        last_publish_token = ?
  WHERE namespace = ? AND published_revision < ?
    AND publish_claim_lease_id = ? AND publish_claim_revision = ?`;

const DELETE_LEASE_SQL = `DELETE FROM leases
  WHERE lease_id = ? AND machine_id = ? AND revision = ?
    AND EXISTS (
      SELECT 1 FROM revisions r
       WHERE r.namespace = ? AND r.published_revision >= ? AND r.publish_claim_lease_id IS NULL
    )`;

interface VerifiedManifest {
  bucket: string;
  protocol: string;
  filetype: string;
  manifestBytes: Uint8Array;
  signatureBytes: Uint8Array;
}

interface PublishedObject {
  bucket: string;
  protocol: string;
  manifestKey: string;
  signatureKey: string;
}

function completedBody(state: Pick<RevisionRow, "published_revision" | "last_published_at" | "last_published_by">) {
  return {
    completed: true,
    publishedRevision: state.published_revision,
    publishedAt: state.last_published_at,
    publishedBy: state.last_published_by,
  };
}

function leaseLost(): ApiError {
  return new ApiError(409, "lease_lost", "lease is missing, expired, or owned by another machine");
}

function revisionMismatch(leaseRevision: number, requestedRevision: number): ApiError {
  return new ApiError(409, "revision_mismatch", "requested revision does not match the lease revision", {
    leaseRevision,
    requestedRevision,
  });
}

function invalidMinisig(index: number, bucket: string, protocol: string, reason: string): ApiError {
  return new ApiError(400, "invalid_minisig", `manifest signature is invalid: ${reason}`, {
    index,
    bucket,
    protocol,
    field: "minisig",
    reason,
  });
}

/** Strictly decode the base64-wrapped 4-line .minisig file. */
function decodeMinisigFile(minisigB64: string, index: number, bucket: string, protocol: string): Uint8Array {
  const bytes = decodeBase64Strict(minisigB64);
  if (bytes === null) {
    throw new ApiError(400, "invalid_base64", "minisig must be standard base64", {
      index,
      bucket,
      protocol,
      field: "minisig",
    });
  }
  if (bytes.length > MINISIG_MAX_BYTES) {
    throw invalidMinisig(index, bucket, protocol, "encoded signature file is too large");
  }
  let text: string;
  try {
    text = utf8Decode(bytes);
  } catch {
    throw invalidMinisig(index, bucket, protocol, "signature file is not valid UTF-8");
  }
  if (text.includes("\r")) {
    throw invalidMinisig(index, bucket, protocol, "signature file must use LF line endings");
  }
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  if (lines.length !== 4 || text.endsWith("\n\n")) {
    throw invalidMinisig(index, bucket, protocol, "signature file must contain exactly 4 lines");
  }
  return bytes;
}

/**
 * Validate the manifests array: exact coverage of machine.buckets x
 * config.allowedProtocols, NSCL payload checks (no clock-skew re-enforcement at
 * complete time), and minisig verification against the pinned public key with
 * comments exactly equal to the expected strings derived from the NSCL fields.
 */
function validateManifests(
  raw: unknown,
  ctx: RequestContext,
  lease: LeaseRow,
  minisigPublicKey: string,
): VerifiedManifest[] {
  const { config, machine, nowMs } = ctx;
  if (!Array.isArray(raw)) {
    throw invalidRequest("manifests must be an array", { field: "manifests" });
  }

  const expectedPairs: Array<{ bucket: string; protocol: string }> = [];
  for (const bucket of machine.buckets) {
    for (const protocol of config.allowedProtocols) {
      expectedPairs.push({ bucket, protocol });
    }
  }

  const seen = new Set<string>();
  const verified: VerifiedManifest[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item = raw[i];
    if (!isPlainObject(item)) {
      throw invalidRequest(`manifests[${i}] must be an object`, { index: i });
    }
    const bucket = item.bucket;
    if (typeof bucket !== "string" || bucket.length === 0) {
      throw invalidRequest(`manifests[${i}].bucket must be a non-empty string`, { index: i, field: "bucket" });
    }
    const protocol = item.protocol;
    if (typeof protocol !== "string" || protocol.length === 0) {
      throw invalidRequest(`manifests[${i}].protocol must be a non-empty string`, { index: i, field: "protocol" });
    }
    const nscl = item.nscl;
    if (typeof nscl !== "string") {
      throw invalidRequest(`manifests[${i}].nscl must be a base64 string`, { index: i, field: "nscl" });
    }
    const minisig = item.minisig;
    if (typeof minisig !== "string") {
      throw invalidRequest(`manifests[${i}].minisig must be a base64 string`, { index: i, field: "minisig" });
    }
    if (!isSingleLine(bucket)) {
      throw invalidRequest(`manifests[${i}].bucket must be a single line`, { index: i, field: "bucket" });
    }
    if (!isSingleLine(protocol)) {
      throw invalidRequest(`manifests[${i}].protocol must be a single line`, { index: i, field: "protocol" });
    }
    if (!machine.buckets.includes(bucket)) {
      throw new ApiError(403, "bucket_not_allowed", "bucket is not assigned to this machine", { index: i, bucket });
    }
    if (!config.allowedProtocols.includes(protocol)) {
      throw new ApiError(400, "protocol_not_allowed", "protocol is not allowed", { index: i, protocol });
    }
    const filetype = expectedFiletype(protocol);
    if (filetype === undefined) {
      throw new ApiError(400, "protocol_not_allowed", "protocol has no known NSCL filetype", { index: i, protocol });
    }
    const dedupeKey = `${bucket}\u0000${protocol}`;
    if (seen.has(dedupeKey)) {
      throw new ApiError(400, "duplicate_manifest", "manifests must not repeat the same bucket and protocol", {
        index: i,
        bucket,
        protocol,
      });
    }
    seen.add(dedupeKey);

    const decoded = decodeAndValidateNscl({ bucket, protocol, nscl }, i, {
      config,
      machine,
      revision: lease.revision,
      nowMs,
      enforceClockSkew: false,
    });
    const signatureBytes = decodeMinisigFile(minisig, i, bucket, protocol);
    let signatureOk = false;
    let signatureError = "signature verification failed";
    try {
      const verifiedSig = verifyMinisig(minisigPublicKey, decoded.bytes, utf8Decode(signatureBytes));
      const expectedUntrusted = buildUntrustedComment(machine.generatedBy, bucket, decoded.filetype);
      const expectedTrusted = buildTrustedComment(
        machine.namespace,
        lease.revision,
        decoded.utcDate,
        protocol,
        bucket,
      );
      if (verifiedSig.untrustedComment !== expectedUntrusted) {
        signatureError = "untrusted comment does not match the expected comment";
      } else if (verifiedSig.trustedComment !== expectedTrusted) {
        signatureError = "trusted comment does not match the expected comment";
      } else {
        signatureOk = true;
      }
    } catch (error) {
      signatureError = error instanceof Error ? error.message : "signature verification failed";
    }
    if (!signatureOk) throw invalidMinisig(i, bucket, protocol, signatureError);

    verified.push({
      bucket,
      protocol,
      filetype: decoded.filetype,
      manifestBytes: decoded.bytes,
      signatureBytes,
    });
  }

  const missing = expectedPairs.filter((pair) => !seen.has(`${pair.bucket}\u0000${pair.protocol}`));
  if (missing.length > 0) {
    throw new ApiError(
      400,
      "manifests_incomplete",
      "manifests must cover every bucket and allowed protocol exactly once",
      { missing },
    );
  }
  return verified;
}

/** Resolve each bucket's R2 binding from the Worker env; missing config is a clear 500. */
function resolveR2Bindings(buckets: readonly string[], env: Env, config: RequestContext["config"]): Map<string, R2BucketLike> {
  const resolved = new Map<string, R2BucketLike>();
  for (const bucket of buckets) {
    if (resolved.has(bucket)) continue;
    const mapping: R2BindingConfig | undefined = config.r2Bindings[bucket];
    if (!mapping) {
      throw new ApiError(
        500,
        "r2_binding_missing",
        `no R2 binding is configured for bucket "${bucket}" (add it to R2_BINDINGS)`,
        { bucket },
      );
    }
    const candidate = env[mapping.binding];
    if (
      candidate === null ||
      candidate === undefined ||
      (typeof candidate !== "object" && typeof candidate !== "function") ||
      typeof (candidate as { put?: unknown }).put !== "function"
    ) {
      throw new ApiError(
        500,
        "r2_binding_missing",
        `R2 binding "${mapping.binding}" required for bucket "${bucket}" is not available in this Worker environment`,
        { bucket, binding: mapping.binding },
      );
    }
    resolved.set(bucket, candidate as R2BucketLike);
  }
  return resolved;
}

interface PutStep {
  bucket: string;
  protocol: string;
  object: "manifest" | "signature";
  key: string;
  body: Uint8Array;
  contentType: string;
}

/** R2 put order per manifest: v012 signature first then manifest; legacy manifest first then signature. */
function buildPutSteps(item: VerifiedManifest, object: PublishedObject): PutStep[] {
  const manifestStep: PutStep = {
    bucket: item.bucket,
    protocol: item.protocol,
    object: "manifest",
    key: object.manifestKey,
    body: item.manifestBytes,
    contentType: "application/json; charset=utf-8",
  };
  const signatureStep: PutStep = {
    bucket: item.bucket,
    protocol: item.protocol,
    object: "signature",
    key: object.signatureKey,
    body: item.signatureBytes,
    contentType: "text/plain; charset=utf-8",
  };
  return item.protocol === REVISIONED_SIGNATURE_PROTOCOL
    ? [signatureStep, manifestStep]
    : [manifestStep, signatureStep];
}

export async function handleComplete(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, config, machine, nowMs } = ctx;
  const body = await readJsonObject(request);
  const leaseId = requireStringField(body, "leaseId");
  const revision = requireIntegerField(body, "revision", 1);
  const rawManifests = body.manifests;

  // 1. Idempotent completion: once the requested revision (or a newer one) is
  //    published, report success without lease checks, R2 writes or state changes.
  const state = await getRevisions(env.DB, machine.namespace);
  if (state && state.published_revision >= revision) {
    return jsonResponse(completedBody(state));
  }
  // 2. An active publication claim blocks every completion attempt until it is
  //    committed or an operator clears it (reset-claim) after stopping the old
  //    provider.
  const activeClaim = state ? publishClaimOf(state) : null;
  if (activeClaim) throw publishInProgressError(activeClaim);

  // 3. Lease must be active, owned by this machine, and for the requested revision.
  const lease = await env.DB.prepare(LEASE_SELECT).bind(leaseId).first<LeaseRow>();
  if (!lease || lease.machine_id !== machine.id || lease.expires_at <= nowMs) throw leaseLost();
  if (lease.revision !== revision) throw revisionMismatch(lease.revision, revision);

  // 4. The pinned public key is needed to verify the provider's manifests.
  if (!isValidMinisignPublicKey(config.minisignPublicKey)) {
    throw new ConfigError("MINISIGN_PUBLIC_KEY is missing or is not a valid minisign public key");
  }

  // 5. Resolve R2 bindings before claiming, so misconfiguration fails cleanly
  //    without leaving a publish claim behind. Every machine bucket needs one.
  const buckets = resolveR2Bindings(machine.buckets, env, config);

  // 6. Validate manifests: coverage + NSCL checks + minisig verification with
  //    exact comment matching. Nothing is claimed or written before this passes.
  const manifests = validateManifests(rawManifests, ctx, lease, config.minisignPublicKey);

  // 7. Signing guards: the revision must have been signed (highest_signed_revision
  //    raised by /v1/sign), and THIS lease must have at least one successful
  //    signature row for this revision (a reused revision must be re-signed under
  //    the current lease).
  if (!state || state.highest_signed_revision < revision) {
    throw new ApiError(409, "not_signed", "this revision has not been signed; call /v1/sign first");
  }
  const signed = await env.DB.prepare(
    "SELECT 1 AS ok FROM signature_log WHERE lease_id = ? AND revision = ? AND success = 1 LIMIT 1",
  )
    .bind(leaseId, revision)
    .first<{ ok: number }>();
  if (!signed) {
    throw new ApiError(409, "not_signed", "no successful signature has been recorded for this lease and revision");
  }

  // 8. Validate and hold immutable assets before claiming. A missing object or
  //    an unavailable/deleting object leaves no publication claim behind.
  const assetManifests: AssetManifestInput[] = await Promise.all(
    manifests.map(async (item) => ({
      bucket: item.bucket,
      protocol: item.protocol,
      manifestBytes: item.manifestBytes,
      nsclSha256: await sha256Hex(item.manifestBytes),
    })),
  );
  await preparePublicationAssets(env, config, buckets, assetManifests, lease, nowMs);

  // 9. Atomically claim publication. The guard re-checks published_revision,
  //    claim emptiness, and that our lease is still live.
  const claimedAtMs = nowMs;
  const claimResult = await env.DB.prepare(CLAIM_SQL)
    .bind(leaseId, revision, claimedAtMs, machine.namespace, revision, leaseId, machine.id, revision, nowMs)
    .run();
  if ((claimResult.meta?.changes ?? 0) !== 1) {
    const fresh = await getRevisions(env.DB, machine.namespace);
    if (fresh && fresh.published_revision >= revision) return jsonResponse(completedBody(fresh));
    const freshClaim = fresh ? publishClaimOf(fresh) : null;
    if (freshClaim) throw publishInProgressError(freshClaim);
    const freshLease = await env.DB.prepare(LEASE_SELECT).bind(leaseId).first<LeaseRow>();
    if (!freshLease || freshLease.machine_id !== machine.id || freshLease.expires_at <= nowMs) throw leaseLost();
    throw new ApiError(409, "busy", "publication could not be claimed because of a concurrent state change; retry");
  }

  // 10. Write the final pointer objects. Only latest.json + its .minisig are
  //    written here; immutable objects (.torrent, assets, ...) are uploaded by
  //    the provider directly. Order per manifest: v012 signature first then
  //    manifest; v010/v011 manifest first then signature.
  const objects: PublishedObject[] = manifests.map((item) => {
    const mapping = config.r2Bindings[item.bucket] as R2BindingConfig;
    return { bucket: item.bucket, protocol: item.protocol, ...pointerKeys(mapping, item.protocol, machine.namespace, revision) };
  });
  for (let i = 0; i < manifests.length; i++) {
    const item = manifests[i] as VerifiedManifest;
    const object = objects[i] as PublishedObject;
    const target = buckets.get(item.bucket) as R2BucketLike;
    for (const step of buildPutSteps(item, object)) {
      try {
        await target.put(step.key, step.body, { httpMetadata: { contentType: step.contentType } });
      } catch (error) {
        console.error(`R2 put failed for bucket=${step.bucket} protocol=${step.protocol} key=${step.key}`, error);
        // The claim is intentionally retained: nothing in D1 advances, and a
        // retry complete returns publish_in_progress until an operator runs
        // reset-claim (after stopping this provider) and restarts.
        throw new ApiError(
          502,
          "r2_write_failed",
          "failed to write publication objects to R2; the publish claim is retained and needs operator recovery",
          { bucket: step.bucket, protocol: step.protocol, object: step.object, key: step.key },
        );
      }
    }
  }

  // 11. Commit: guarded revisions update (clear claim), token-gated asset refs
  //     and guarded lease delete in one D1 batch. A failed guard leaves asset
  //     tables untouched; a later statement failure rolls the whole batch back.
  const publishedAt = isoFromMs(nowMs);
  const commitToken = crypto.randomUUID();
  const assetStatements = assetCommitStatements(
    env,
    config,
    machine.namespace,
    assetManifests,
    lease,
    nowMs,
    commitToken,
  );
  const commitResults = await env.DB.batch([
    env.DB.prepare(COMMIT_REVISION_SQL).bind(
      revision,
      lease.trigger_digest,
      publishedAt,
      machine.generatedBy,
      commitToken,
      machine.namespace,
      revision,
      leaseId,
      revision,
    ),
    ...assetStatements,
    env.DB.prepare(DELETE_LEASE_SQL).bind(leaseId, machine.id, revision, machine.namespace, revision),
  ]);
  const commitResult = commitResults[0];
  if ((commitResult?.meta?.changes ?? 0) !== 1) {
    const fresh = await getRevisions(env.DB, machine.namespace);
    if (fresh && fresh.published_revision >= revision) return jsonResponse(completedBody(fresh));
    const freshClaim = fresh ? publishClaimOf(fresh) : null;
    console.error(
      `publication commit did not land for namespace=${machine.namespace} revision=${revision} lease=${leaseId}; R2 objects were already written`,
    );
    if (freshClaim && freshClaim.leaseId === leaseId) {
      throw new ApiError(
        500,
        "publish_commit_failed",
        "R2 objects were written but the D1 publication update did not land; the publish claim is retained",
        { leaseId, revision },
      );
    }
    throw new ApiError(
      409,
      "publish_claim_lost",
      "R2 objects were written but the publish claim was cleared or replaced before the D1 commit; recover with reset-claim",
      {
        leaseId,
        revision,
        activeClaim: freshClaim
          ? { leaseId: freshClaim.leaseId, revision: freshClaim.revision, claimedAt: freshClaim.claimedAt }
          : null,
      },
    );
  }

  return jsonResponse({
    completed: true,
    publishedRevision: revision,
    publishedAt,
    publishedBy: machine.generatedBy,
    objects,
  });
}
