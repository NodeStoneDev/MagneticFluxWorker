import { getRevisions, type RequestContext } from "../auth";
import { ApiError } from "../errors";
import { jsonResponse } from "../http";
import { publishClaimOf } from "../publish";
import { isoFromMs } from "../time";
import type { LeaseWithHolderRow } from "../types";

export async function handleStatus(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, machine, nowMs } = ctx;
  const url = new URL(request.url);
  for (const requested of url.searchParams.getAll("namespace")) {
    if (requested !== machine.namespace) {
      throw new ApiError(403, "namespace_mismatch", "namespace does not match this machine's namespace", {
        namespace: machine.namespace,
      });
    }
  }

  const state = await getRevisions(env.DB, machine.namespace);
  // Only surface an unexpired lease. The lease id is never exposed here; a
  // publish claim (in progress) is reported separately with its lease id.
  const lease = await env.DB.prepare(
    `SELECT l.namespace, l.lease_id, l.machine_id, l.revision, l.trigger_digest, l.force,
            l.acquired_at, l.heartbeat_at, l.expires_at, m.generated_by AS holder_generated_by
       FROM leases l
       LEFT JOIN machines m ON m.id = l.machine_id
      WHERE l.namespace = ? AND l.expires_at > ?`,
  )
    .bind(machine.namespace, nowMs)
    .first<LeaseWithHolderRow>();

  return jsonResponse({
    namespace: machine.namespace,
    publishedRevision: state ? state.published_revision : 0,
    highestSignedRevision: state ? state.highest_signed_revision : 0,
    lastTriggerDigest: state ? state.last_trigger_digest : null,
    lastPublishedAt: state ? state.last_published_at : null,
    lastPublishedBy: state ? state.last_published_by : null,
    activeLease: lease
      ? {
          holder: lease.holder_generated_by ?? lease.machine_id,
          revision: lease.revision,
          acquiredAt: isoFromMs(lease.acquired_at),
          expiresAt: isoFromMs(lease.expires_at),
        }
      : null,
    publishInProgress: state ? publishClaimOf(state) : null,
    machine: {
      name: machine.name,
      generatedBy: machine.generatedBy,
      namespace: machine.namespace,
      buckets: machine.buckets,
      canForce: machine.canForce,
    },
  });
}
