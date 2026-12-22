import { REVISIONED_SIGNATURE_PROTOCOL, type R2BindingConfig } from "./config";
import { ApiError } from "./errors";
import { isoFromMs } from "./time";
import type { RevisionRow } from "./types";

export interface PublishClaim {
  leaseId: string;
  revision: number;
  claimedAt: string;
}

export type ClaimColumns = Pick<
  RevisionRow,
  "publish_claim_lease_id" | "publish_claim_revision" | "publish_claim_at"
>;

/** The active publication claim on a revisions row, or null. */
export function publishClaimOf(state: ClaimColumns): PublishClaim | null {
  if (state.publish_claim_lease_id === null || state.publish_claim_lease_id === undefined) return null;
  return {
    leaseId: state.publish_claim_lease_id,
    revision: state.publish_claim_revision ?? 0,
    claimedAt: isoFromMs(state.publish_claim_at ?? 0),
  };
}

export function publishInProgressError(claim: PublishClaim): ApiError {
  return new ApiError(
    409,
    "publish_in_progress",
    "a publication is in progress for this namespace; acquiring, signing and releasing are blocked until it completes",
    { leaseId: claim.leaseId, revision: claim.revision, claimedAt: claim.claimedAt },
  );
}

/**
 * Final pointer keys for one (bucket, protocol) pair.
 *   manifest:  [prefix/]<protocol>/<namespace>/latest.json
 *   signature: v012 -> <manifestKey>.<revision>.minisig
 *              v010/v011 (legacy) -> <manifestKey>.minisig
 */
export function pointerKeys(
  binding: R2BindingConfig,
  protocol: string,
  namespace: string,
  revision: number,
): { manifestKey: string; signatureKey: string } {
  const prefix = binding.prefix !== "" ? `${binding.prefix}/` : "";
  const manifestKey = `${prefix}${protocol}/${namespace}/latest.json`;
  const signatureKey =
    protocol === REVISIONED_SIGNATURE_PROTOCOL
      ? `${manifestKey}.${revision}.minisig`
      : `${manifestKey}.minisig`;
  return { manifestKey, signatureKey };
}
