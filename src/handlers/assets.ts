import {
  MAX_ASSET_RESERVE_ITEMS,
  parseCanonicalAssetKey,
  reserveAssets,
  type AssetKind,
} from "../assets";
import type { RequestContext } from "../auth";
import { ApiError, invalidRequest } from "../errors";
import { isPlainObject, jsonResponse, readJsonObject, requireStringField } from "../http";
import { isoFromMs } from "../time";

interface ParsedItem {
  bucket: string;
  key: string;
  kind: AssetKind;
  digest: string;
  size?: number | null;
}

/** POST /v1/assets/reserve — announce immutable objects before upload/publication. */
export async function handleReserveAssets(request: Request, ctx: RequestContext): Promise<Response> {
  const { env, config, machine, nowMs } = ctx;
  const body = await readJsonObject(request);
  const leaseId = requireStringField(body, "leaseId");
  const rawItems = body.items;
  if (!Array.isArray(rawItems) || rawItems.length === 0) {
    throw invalidRequest("items must be a non-empty array", { field: "items" });
  }
  if (rawItems.length > MAX_ASSET_RESERVE_ITEMS) {
    throw invalidRequest(`items must contain at most ${MAX_ASSET_RESERVE_ITEMS} entries`, {
      field: "items",
      maximum: MAX_ASSET_RESERVE_ITEMS,
    });
  }

  const parsed: ParsedItem[] = [];
  const seen = new Set<string>();
  for (let index = 0; index < rawItems.length; index++) {
    const raw = rawItems[index];
    if (!isPlainObject(raw)) throw invalidRequest(`items[${index}] must be an object`, { index });
    const bucket = requireStringField(raw, "bucket");
    const key = requireStringField(raw, "key");
    const kind = requireStringField(raw, "kind");
    const digest = requireStringField(raw, "digest");
    if (!machine.buckets.includes(bucket)) {
      throw new ApiError(403, "bucket_not_allowed", "bucket is not assigned to this machine", { index, bucket });
    }
    const mapping = config.r2Bindings[bucket];
    if (!mapping) {
      throw new ApiError(
        500,
        "r2_binding_missing",
        `no R2 binding is configured for bucket "${bucket}" (add it to R2_BINDINGS)`,
        { bucket },
      );
    }
    if (kind !== "torrent" && kind !== "nsci" && kind !== "direct_file") {
      throw invalidRequest("kind must be torrent, nsci, or direct_file", { index, field: "kind" });
    }
    if (!/^[0-9a-f]{64}$/.test(digest)) {
      throw invalidRequest("digest must be 64 lowercase hex characters", { index, field: "digest" });
    }
    const canonical = parseCanonicalAssetKey(mapping.prefix, key);
    if (!canonical || canonical.kind !== kind || canonical.digest !== digest) {
      throw invalidRequest("key does not match the canonical asset path for kind and digest", {
        index,
        field: "key",
      });
    }
    let size: number | null | undefined;
    if (raw.size !== undefined) {
      if (typeof raw.size !== "number" || !Number.isSafeInteger(raw.size) || raw.size < 0) {
        throw invalidRequest("size must be a non-negative safe integer", { index, field: "size" });
      }
      size = raw.size;
    }
    const identity = `${bucket}\u0000${key}`;
    if (seen.has(identity)) {
      throw invalidRequest("items must not repeat the same bucket and key", { index, field: "key" });
    }
    seen.add(identity);
    parsed.push({ bucket, key, kind, digest, size });
  }

  const reserved = await reserveAssets(env, config, machine.id, leaseId, parsed, nowMs);
  return jsonResponse({
    leaseId,
    expiresAt: isoFromMs(reserved.expiresAt),
    items: reserved.items.map((item) => ({
      bucket: item.bucket,
      key: item.key,
      kind: item.kind,
      digest: item.digest,
      exists: item.exists,
    })),
  });
}
