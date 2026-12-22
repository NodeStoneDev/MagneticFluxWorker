import { getRevisions, sha256Hex, type RequestContext } from "../auth";
import { decodeAndValidateNscl, expectedFiletype } from "../nscl";
import { ApiError, invalidRequest } from "../errors";
import { isPlainObject, jsonResponse, readJsonObject, requireIntegerField, requireStringField } from "../http";
import { isSingleLine } from "../hex";
import {
  buildTrustedComment,
  buildUntrustedComment,
  getSigningKey,
  signMinisig,
  verifyMinisig,
} from "../minisign";
import { publishClaimOf, publishInProgressError } from "../publish";
import { isoFromMs } from "../time";
import type { LeaseRow } from "../types";

interface SignedItem {
  bucket: string;
  protocol: string;
  minisig: string;
  sha256: string;
  utcDate: string;
  bytes: Uint8Array;
}

export async function handleSign(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, config, machine, nowMs } = ctx;
  const body = await readJsonObject(request);
  const leaseId = requireStringField(body, "leaseId");
  const revision = requireIntegerField(body, "revision", 1);
  if (!Array.isArray(body.items)) {
    throw invalidRequest("items must be an array", { field: "items" });
  }
  const rawItems = body.items as unknown[];

  // The lease is checked before item-level validation so a stale machine always
  // learns that it lost the lease rather than why its payload was rejected.
  const lease = await env.DB.prepare(
    "SELECT namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at FROM leases WHERE lease_id = ?",
  )
    .bind(leaseId)
    .first<LeaseRow>();
  if (!lease || lease.machine_id !== machine.id || lease.expires_at <= nowMs) {
    throw new ApiError(409, "lease_lost", "lease is missing, expired, or owned by another machine");
  }

  // While a publication claim is active, no further signatures may be issued.
  const state = await getRevisions(env.DB, lease.namespace);
  const claim = state ? publishClaimOf(state) : null;
  if (claim) throw publishInProgressError(claim);

  if (lease.revision !== revision) {
    throw new ApiError(409, "revision_mismatch", "requested revision does not match the lease revision", {
      leaseRevision: lease.revision,
      requestedRevision: revision,
    });
  }

  if (rawItems.length === 0 || rawItems.length > config.maxItems) {
    throw invalidRequest(`items must contain between 1 and ${config.maxItems} entries`, {
      field: "items",
      maxItems: config.maxItems,
    });
  }

  const seen = new Set<string>();
  const items: SignedItem[] = [];
  for (let i = 0; i < rawItems.length; i++) {
    const raw = rawItems[i];
    if (!isPlainObject(raw)) {
      throw invalidRequest(`items[${i}] must be an object`, { index: i });
    }
    const bucket = raw.bucket;
    if (typeof bucket !== "string" || bucket.length === 0) {
      throw invalidRequest(`items[${i}].bucket must be a non-empty string`, { index: i, field: "bucket" });
    }
    const protocol = raw.protocol;
    if (typeof protocol !== "string" || protocol.length === 0) {
      throw invalidRequest(`items[${i}].protocol must be a non-empty string`, { index: i, field: "protocol" });
    }
    const nscl = raw.nscl;
    if (typeof nscl !== "string") {
      throw invalidRequest(`items[${i}].nscl must be a base64 string`, { index: i, field: "nscl" });
    }
    if (!isSingleLine(bucket)) {
      throw invalidRequest(`items[${i}].bucket must be a single line`, { index: i, field: "bucket" });
    }
    if (!machine.buckets.includes(bucket)) {
      throw new ApiError(403, "bucket_not_allowed", "bucket is not assigned to this machine", { index: i, bucket });
    }
    if (!config.allowedProtocols.includes(protocol)) {
      throw new ApiError(400, "protocol_not_allowed", "protocol is not allowed", { index: i, protocol });
    }
    if (expectedFiletype(protocol) === undefined) {
      throw new ApiError(400, "protocol_not_allowed", "protocol has no known NSCL filetype", { index: i, protocol });
    }
    const dedupeKey = `${bucket}\u0000${protocol}`;
    if (seen.has(dedupeKey)) {
      throw new ApiError(400, "duplicate_item", "items must not repeat the same bucket and protocol", {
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
      enforceClockSkew: true,
    });
    items.push({
      bucket,
      protocol,
      minisig: "",
      sha256: await sha256Hex(decoded.bytes),
      utcDate: decoded.utcDate,
      bytes: decoded.bytes,
    });
  }

  // Every string interpolated into a signature comment must be a single line.
  if (!isSingleLine(machine.generatedBy) || !isSingleLine(machine.namespace)) {
    throw new ApiError(500, "internal_error", "machine identity cannot be used in a signature comment");
  }

  const keyResult = getSigningKey(env.MINISIGN_PUBLIC_KEY, env.MINISIGN_PRIVATE_KEY);
  if (!keyResult.ok || !keyResult.key) {
    console.error(`signing key unavailable: ${keyResult.error ?? "unknown error"}`);
    throw new ApiError(500, "signing_unavailable", "the signing key is not configured or is invalid");
  }
  const key = keyResult.key;

  for (const item of items) {
    const filetype = expectedFiletype(item.protocol) as string;
    const params = {
      generatedBy: machine.generatedBy,
      namespace: machine.namespace,
      bucket: item.bucket,
      protocol: item.protocol,
      filetype,
      revision: lease.revision,
      utcDate: item.utcDate,
    };
    let minisig: string;
    try {
      minisig = signMinisig(key, item.bytes, params);
    } catch (error) {
      console.error("minisig signing failed", error);
      throw new ApiError(500, "signing_self_check_failed", "failed to produce a signature");
    }
    // Self-check with the pinned public key before anything is recorded or returned.
    try {
      const verified = verifyMinisig(key.publicKeyString, item.bytes, minisig);
      const expectedTrusted = buildTrustedComment(
        machine.namespace,
        lease.revision,
        item.utcDate,
        item.protocol,
        item.bucket,
      );
      const expectedUntrusted = buildUntrustedComment(machine.generatedBy, item.bucket, filetype);
      if (verified.trustedComment !== expectedTrusted || verified.untrustedComment !== expectedUntrusted) {
        throw new Error("signature comments do not match the expected comments");
      }
    } catch (error) {
      console.error("minisig self-check failed", error);
      throw new ApiError(500, "signing_self_check_failed", "produced signature failed self-verification");
    }
    item.minisig = minisig;
  }

  // Atomically: raise highest_signed_revision (never lower it) and record one
  // audit row per signed item. Every statement is guarded by the same "we still
  // hold this unexpired lease and no publication claim is active" conditions, so
  // a lease that expired or was claimed after the read above can neither produce
  // signatures nor write log rows.
  const signedAt = isoFromMs(nowMs);
  const leaseGuard =
    "EXISTS (SELECT 1 FROM leases WHERE lease_id = ? AND machine_id = ? AND revision = ? AND expires_at > ?)";
  const statements = [
    env.DB.prepare(
      `UPDATE revisions SET highest_signed_revision = MAX(highest_signed_revision, ?)
        WHERE namespace = ? AND publish_claim_lease_id IS NULL AND ${leaseGuard}`,
    ).bind(lease.revision, machine.namespace, leaseId, machine.id, lease.revision, nowMs),
    ...items.map((item) =>
      env.DB.prepare(
        `INSERT INTO signature_log
           (signed_at, machine_id, generated_by, namespace, revision, generate_date, lease_id, bucket, protocol, nscl_sha256, success)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1
          WHERE ${leaseGuard}
            AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.namespace = ? AND r.publish_claim_lease_id IS NOT NULL)`,
      ).bind(
        signedAt,
        machine.id,
        machine.generatedBy,
        machine.namespace,
        lease.revision,
        item.utcDate,
        leaseId,
        item.bucket,
        item.protocol,
        item.sha256,
        leaseId,
        machine.id,
        lease.revision,
        nowMs,
        machine.namespace,
      ),
    ),
  ];
  const results = await env.DB.batch(statements);
  if ((results[0]?.meta?.changes ?? 0) !== 1) {
    // The guarded batch wrote nothing: either a publication claim became active
    // or the lease expired/was replaced between the read and the batch.
    const freshState = await getRevisions(env.DB, machine.namespace);
    const freshClaim = freshState ? publishClaimOf(freshState) : null;
    if (freshClaim) throw publishInProgressError(freshClaim);
    throw new ApiError(409, "lease_lost", "lease is missing, expired, or owned by another machine");
  }

  return jsonResponse({
    leaseId,
    revision: lease.revision,
    signatures: items.map((item) => ({ bucket: item.bucket, protocol: item.protocol, minisig: item.minisig })),
  });
}
