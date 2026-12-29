import { auditAssetInventory, registerLegacyAssets, runAssetGc } from "./assets";
import { readConfig } from "./config";
import type { Env } from "./types";

/** Daily scheduled pass: dry-run by default; set ASSET_GC_MODE=delete to enable deletion. */
export async function runScheduledMaintenance(env: Env, nowMs = Date.now()) {
  const config = readConfig(env);
  const dryRun = config.assetGcMode !== "delete";
  const legacyRegistered = dryRun
    ? []
    : await registerLegacyAssets(env, config, new Date(nowMs).toISOString());
  const gc = await runAssetGc(env, config, { nowMs, dryRun });
  const inventory = await auditAssetInventory(env, config);
  console.log(
    JSON.stringify({
      event: "asset_maintenance",
      mode: config.assetGcMode,
      now: gc.now,
      gc: {
        dryRun: gc.dryRun,
        wouldRetire: gc.wouldRetire.length,
        wouldDelete: gc.wouldDelete.length,
        wouldRetryDelete: gc.wouldRetryDelete.length,
        retired: gc.retired,
        deleted: gc.deleted.length,
        failed: gc.failed.length,
      },
      legacyRegistered: legacyRegistered.length,
      inventory: inventory.buckets.map((entry) => ({
        bucket: entry.bucket,
        bucketAssetKeys: entry.bucketAssetKeys,
        unregistered: entry.unregistered.length,
        missing: entry.missing.length,
      })),
    }),
  );
  return { gc, inventory, legacyRegistered };
}
