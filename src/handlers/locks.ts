import { getRevisions, type Machine, type RequestContext } from "../auth";
import { ApiError } from "../errors";
import {
  jsonResponse,
  readJsonObject,
  requireBooleanFieldIfPresent,
  requireIntegerField,
  requireStringField,
} from "../http";
import { publishClaimOf, publishInProgressError, type ClaimColumns } from "../publish";
import { isoFromMs } from "../time";
import type { D1DatabaseLike, LeaseRow, LeaseWithHolderRow, RevisionRow } from "../types";

export const TRIGGER_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

/**
 * Atomic lease acquisition.
 *
 * One statement both reserves the next revision and takes the lease:
 *   - the SELECT only produces a row while revisions.published_revision still
 *     equals the caller's baseRevision and no publication claim is active, so a
 *     concurrent publish/claim cannot be raced;
 *   - the revision is REUSED from an existing expired lease when that lease's
 *     revision is still above published_revision (whether or not it was signed);
 *     otherwise it is max(published_revision, highest_signed_revision) + 1;
 *   - the ON CONFLICT ... WHERE clause replaces the row only when the existing
 *     lease is expired (expires_at <= now), so an unexpired lease is never
 *     stolen.
 * meta.changes === 1 therefore means "we now hold the lease for that revision".
 * A 0-change result is resolved by re-reading state and re-evaluating.
 */
const ACQUIRE_LEASE_SQL = `
INSERT INTO leases (namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at)
SELECT ?, ?, ?,
       COALESCE(
         (SELECT CASE WHEN l.revision > r.published_revision THEN l.revision END
            FROM leases l WHERE l.namespace = r.namespace),
         MAX(r.published_revision, r.highest_signed_revision) + 1
       ),
       ?, ?, ?, ?, ?
  FROM revisions r
 WHERE r.namespace = ? AND r.published_revision = ? AND r.publish_claim_lease_id IS NULL
ON CONFLICT(namespace) DO UPDATE SET
  lease_id = excluded.lease_id,
  machine_id = excluded.machine_id,
  revision = excluded.revision,
  trigger_digest = excluded.trigger_digest,
  force = excluded.force,
  acquired_at = excluded.acquired_at,
  heartbeat_at = excluded.heartbeat_at,
  expires_at = excluded.expires_at
WHERE leases.expires_at <= ?
  AND NOT EXISTS (
    SELECT 1 FROM revisions r2
     WHERE r2.namespace = leases.namespace AND r2.publish_claim_lease_id IS NOT NULL
  )
`;

const MAX_ACQUIRE_ATTEMPTS = 8;

async function readLease(db: D1DatabaseLike, namespace: string): Promise<LeaseWithHolderRow | null> {
  return db
    .prepare(
      `SELECT l.namespace, l.lease_id, l.machine_id, l.revision, l.trigger_digest, l.force,
              l.acquired_at, l.heartbeat_at, l.expires_at, m.generated_by AS holder_generated_by
         FROM leases l
         LEFT JOIN machines m ON m.id = l.machine_id
        WHERE l.namespace = ?`,
    )
    .bind(namespace)
    .first<LeaseWithHolderRow>();
}

function holderOf(lease: LeaseWithHolderRow): string {
  return lease.holder_generated_by ?? lease.machine_id;
}

function lockHeldError(lease: LeaseWithHolderRow): ApiError {
  return new ApiError(409, "lock_held", "another lease is currently active for this namespace", {
    holder: holderOf(lease),
    expiresAt: isoFromMs(lease.expires_at),
  });
}

function acquiredBody(lease: LeaseRow, publishedRevision: number, ctx: RequestContext) {
  return {
    state: "acquired",
    leaseId: lease.lease_id,
    revision: lease.revision,
    namespace: lease.namespace,
    generatedBy: ctx.machine.generatedBy,
    expiresAt: isoFromMs(lease.expires_at),
    heartbeatIntervalSeconds: ctx.config.heartbeatIntervalSeconds,
    leaseTtlSeconds: ctx.config.leaseTtlSeconds,
    publishedRevision,
  };
}

function staleRevisionError(state: RevisionRow): ApiError {
  return new ApiError(409, "stale_revision", "baseRevision does not match the currently published revision", {
    publishedRevision: state.published_revision,
    highestSignedRevision: state.highest_signed_revision,
  });
}

function isIdempotentRetry(lease: LeaseRow, machine: Machine, triggerDigest: string, forceFlag: number): boolean {
  return (
    lease.machine_id === machine.id && lease.trigger_digest === triggerDigest && Number(lease.force) === forceFlag
  );
}

export async function handleAcquire(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, config, machine, nowMs } = ctx;
  const body = await readJsonObject(request);
  const namespace = requireStringField(body, "namespace");
  const triggerDigest = requireStringField(body, "triggerDigest");
  const baseRevision = requireIntegerField(body, "baseRevision", 0);
  const force = requireBooleanFieldIfPresent(body, "force");
  if (!TRIGGER_DIGEST_RE.test(triggerDigest)) {
    throw new ApiError(400, "invalid_request", "triggerDigest must match sha256:<64 lowercase hex>", {
      field: "triggerDigest",
    });
  }
  if (namespace !== machine.namespace) {
    throw new ApiError(403, "namespace_mismatch", "namespace does not match this machine's namespace", {
      namespace: machine.namespace,
    });
  }
  if (force && !machine.canForce) {
    throw new ApiError(403, "force_not_allowed", "this machine is not allowed to acquire a forced lease");
  }

  const forceFlag = force ? 1 : 0;
  const leaseTtlMs = config.leaseTtlSeconds * 1000;

  for (let attempt = 0; attempt < MAX_ACQUIRE_ATTEMPTS; attempt++) {
    const state = await getRevisions(env.DB, machine.namespace);
    if (!state) {
      throw new ApiError(409, "not_bootstrapped", "namespace has not been bootstrapped", {
        namespace: machine.namespace,
      });
    }
    if (state.published_revision !== baseRevision) throw staleRevisionError(state);

    // While a publication claim is active, nobody may acquire (including the
    // claimant retrying): the claim snapshot blocks all lock/dedupe handling.
    // The stale_revision check stays first so baseRevision semantics are unchanged.
    const claim = publishClaimOf(state);
    if (claim) throw publishInProgressError(claim);

    const existing = await readLease(env.DB, machine.namespace);
    if (existing && existing.expires_at > nowMs) {
      if (isIdempotentRetry(existing, machine, triggerDigest, forceFlag)) {
        return jsonResponse(acquiredBody(existing, state.published_revision, ctx));
      }
      throw lockHeldError(existing);
    }

    // Dedupe: the same trigger already produced the currently published revision.
    // Forced acquires skip this check (an operator re-run of the same trigger).
    if (!force && state.last_trigger_digest === triggerDigest) {
      return jsonResponse({
        state: "already_published",
        publishedRevision: state.published_revision,
        publishedAt: state.last_published_at,
        publishedBy: state.last_published_by,
        triggerDigest,
      });
    }

    const leaseId = crypto.randomUUID();
    const result = await env.DB.prepare(ACQUIRE_LEASE_SQL)
      .bind(
        machine.namespace,
        leaseId,
        machine.id,
        triggerDigest,
        forceFlag,
        nowMs,
        nowMs,
        nowMs + leaseTtlMs,
        machine.namespace,
        baseRevision,
        nowMs,
      )
      .run();
    if ((result.meta?.changes ?? 0) === 1) {
      const lease = await readLease(env.DB, machine.namespace);
      if (!lease || lease.lease_id !== leaseId) {
        throw new Error("acquired lease disappeared before it could be read back");
      }
      return jsonResponse(acquiredBody(lease, state.published_revision, ctx));
    }
    // Lost a race: loop and re-evaluate against fresh state.
  }

  throw new ApiError(409, "busy", "could not acquire the lease because of concurrent updates; retry");
}

export async function handleHeartbeat(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, config, machine, nowMs } = ctx;
  const body = await readJsonObject(request);
  const leaseId = requireStringField(body, "leaseId");
  const expiresAt = nowMs + config.leaseTtlSeconds * 1000;
  // Sliding expiry: only an unexpired lease owned by this machine is extended.
  const result = await env.DB.prepare(
    "UPDATE leases SET heartbeat_at = ?, expires_at = ? WHERE lease_id = ? AND machine_id = ? AND expires_at > ?",
  )
    .bind(nowMs, expiresAt, leaseId, machine.id, nowMs)
    .run();
  if ((result.meta?.changes ?? 0) !== 1) {
    throw new ApiError(409, "lease_lost", "lease is missing, expired, or owned by another machine");
  }
  // Keep upload reservations on the same sliding expiry as their lease. GC
  // also joins leases directly, so a failed bookkeeping update here cannot
  // expose reserved objects to deletion.
  await env.DB.prepare("UPDATE asset_reservations SET expires_at = ? WHERE lease_id = ?")
    .bind(expiresAt, leaseId)
    .run();
  return jsonResponse({
    leaseId,
    expiresAt: isoFromMs(expiresAt),
    heartbeatIntervalSeconds: config.heartbeatIntervalSeconds,
    leaseTtlSeconds: config.leaseTtlSeconds,
  });
}

/** Row shape for the post-delete claim check in release. */
interface ReleaseProbeRow extends ClaimColumns {
  lease_id: string;
}

export async function handleRelease(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, machine } = ctx;
  const body = await readJsonObject(request);
  const leaseId = requireStringField(body, "leaseId");
  // Delete only this machine's lease, and never while it holds an active
  // publication claim (refuse with publish_in_progress instead).
  const result = await env.DB.prepare(
    `DELETE FROM leases
      WHERE lease_id = ? AND machine_id = ?
        AND NOT EXISTS (
          SELECT 1 FROM revisions r
           WHERE r.namespace = leases.namespace AND r.publish_claim_lease_id = leases.lease_id
        )`,
  )
    .bind(leaseId, machine.id)
    .run();
  if ((result.meta?.changes ?? 0) === 1) {
    await env.DB.prepare("DELETE FROM asset_reservations WHERE lease_id = ?").bind(leaseId).run();
    return jsonResponse({ released: true });
  }
  // Either the lease is missing / not ours (idempotent no-op) or it holds a
  // publish claim (refused).
  const probe = await env.DB.prepare(
    `SELECT l.lease_id, r.publish_claim_lease_id, r.publish_claim_revision, r.publish_claim_at
       FROM leases l
       JOIN revisions r ON r.namespace = l.namespace
      WHERE l.lease_id = ?`,
  )
    .bind(leaseId)
    .first<ReleaseProbeRow>();
  if (probe && probe.publish_claim_lease_id === leaseId) {
    const claim = publishClaimOf(probe);
    if (claim) throw publishInProgressError(claim);
  }
  return jsonResponse({ released: false });
}
