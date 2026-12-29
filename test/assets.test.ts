import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ASSET_GRACE_MS,
  auditAssetInventory,
  canonicalAssetKey,
  parseCanonicalAssetKey,
  runAssetGc,
} from "../src/assets";
import { readConfig } from "../src/config";
import { runScheduledMaintenance } from "../src/maintenance";
import {
  T0,
  acquireOk,
  advance,
  completeViaApi,
  createHarness,
  insertMachine,
  installClock,
  digestOf,
  makeNsclText,
  nowMs,
  publishFlow,
  seedRevision,
  sha256HexNode,
  uninstallClock,
  type ApiResponse,
  type Harness,
  type HarnessOptions,
  type PublishFlowResult,
} from "./helpers/worker";
import { expectError } from "./helpers/expect";

beforeEach(() => installClock());
afterEach(() => uninstallClock());

const TTL_MS = 900_000;
const iso = (ms: number) => new Date(ms).toISOString();
const utf8 = (text: string) => new TextEncoder().encode(text);
const HASH_T = "a".repeat(64);
const HASH_NSCI = "b".repeat(64);
const HASH_DIRECT = "c".repeat(64);
const UNKNOWN = "d".repeat(64);
const TORRENT_REL = canonicalAssetKey("", "torrent", HASH_T);
const NSCI_REL = canonicalAssetKey("", "nsci", HASH_NSCI);
const DIRECT_REL = canonicalAssetKey("", "direct_file", HASH_DIRECT);
const ASSET_RELS = [TORRENT_REL, NSCI_REL, DIRECT_REL];

function keysFor(prefix: string): string[] {
  return [
    canonicalAssetKey(prefix, "torrent", HASH_T),
    canonicalAssetKey(prefix, "nsci", HASH_NSCI),
    canonicalAssetKey(prefix, "direct_file", HASH_DIRECT),
  ];
}

function itemsFor(prefix = "") {
  return [
    {
      bucket: "asxz-r2",
      key: canonicalAssetKey(prefix, "torrent", HASH_T),
      kind: "torrent" as const,
      digest: HASH_T,
      size: 11,
    },
    {
      bucket: "asxz-r2",
      key: canonicalAssetKey(prefix, "nsci", HASH_NSCI),
      kind: "nsci" as const,
      digest: HASH_NSCI,
      size: 22,
    },
    {
      bucket: "asxz-r2",
      key: canonicalAssetKey(prefix, "direct_file", HASH_DIRECT),
      kind: "direct_file" as const,
      digest: HASH_DIRECT,
      size: 33,
    },
  ];
}

function makeAssetsDoc(
  revision: number,
  options: { namespace?: string; generatedBy?: string; generateDate?: string } = {},
): string {
  return makeNsclText({
    revision,
    protocol: "v012",
    namespace: options.namespace,
    generatedBy: options.generatedBy,
    generateDate: options.generateDate,
    extra: {
      nsci: `sha256:${HASH_NSCI}`,
      assets: {
        torrents: {
          [HASH_T]: {
            delivery: {
              url: [`https://cdn.example.com/torrents/${HASH_T}.torrent`],
              magnetic: `magnet:?xt=urn:btmh:1220${HASH_T}&tr=https://tracker.example/announce`,
            },
          },
        },
        direct_file: {
          [HASH_NSCI]: {
            delivery: { url: [`https://cdn.example.com/nsci/${HASH_NSCI}.json`] },
          },
          [HASH_DIRECT]: {
            delivery: { url: [`https://cdn.example.com/files/${HASH_DIRECT}`] },
            size: 33,
          },
        },
      },
    },
  });
}

function makeInlineDoc(
  revision: number,
  options: { namespace?: string; generatedBy?: string } = {},
): string {
  return makeNsclText({
    revision,
    protocol: "v012",
    namespace: options.namespace,
    generatedBy: options.generatedBy,
  });
}

interface PublishAssetsOptions {
  prefix?: string;
  namespace?: string;
  generatedBy?: string;
  token?: string;
  docFor?: (revision: number) => string;
  items?: ReturnType<typeof itemsFor>;
  reserve?: boolean;
  upload?: boolean;
  baseRevision?: number;
}

interface PublishedAssets {
  ready: PublishFlowResult;
  done: ApiResponse;
  reserveResponse?: ApiResponse;
  keys: string[];
}

async function publishAssets(h: Harness, options: PublishAssetsOptions = {}): Promise<PublishedAssets> {
  const prefix = options.prefix ?? "";
  const keys = keysFor(prefix);
  const docFor =
    options.docFor ??
    ((revision: number) =>
      makeAssetsDoc(revision, { namespace: options.namespace, generatedBy: options.generatedBy }));
  const ready = await publishFlow(h, {
    protocols: ["v012"],
    namespace: options.namespace,
    docNamespace: options.namespace,
    token: options.token,
    baseRevision: options.baseRevision,
    triggerDigest: digestOf(`asset-test-${publishCounter++}`),
    nsclFor: ({ revision }) => docFor(revision),
  });
  let reserveResponse: ApiResponse | undefined;
  if (options.reserve !== false) {
    reserveResponse = await h.post(
      "/v1/assets/reserve",
      { leaseId: ready.leaseId, items: options.items ?? itemsFor(prefix) },
      options.token === undefined ? {} : { token: options.token },
    );
    expect(reserveResponse.status, reserveResponse.text).toBe(200);
  }
  if (options.upload !== false) {
    for (const key of keys) await h.r2.put(key, utf8(`bytes:${key}`));
  }
  const done = await completeViaApi(
    h,
    ready.leaseId,
    ready.revision,
    ready.manifests,
    options.token === undefined ? {} : { token: options.token },
  );
  return { ready, done, reserveResponse, keys };
}

let publishCounter = 0;

describe("canonical asset keys", () => {
  it("builds and parses only the three canonical immutable object paths", () => {
    expect(TORRENT_REL).toBe(`assets/torrents/${HASH_T}.torrent`);
    expect(NSCI_REL).toBe(`assets/nsci/${HASH_NSCI}.json`);
    expect(DIRECT_REL).toBe(`assets/files/${HASH_DIRECT}`);
    expect(parseCanonicalAssetKey("", TORRENT_REL)).toEqual({ kind: "torrent", digest: HASH_T });
    expect(parseCanonicalAssetKey("flux", `flux/${NSCI_REL}`)).toEqual({ kind: "nsci", digest: HASH_NSCI });
    expect(parseCanonicalAssetKey("flux", DIRECT_REL)).toBeNull();
    expect(parseCanonicalAssetKey("", "assets/torrents/XYZ.torrent")).toBeNull();
    expect(parseCanonicalAssetKey("", "v012/minecraft/latest.json")).toBeNull();
    expect(parseCanonicalAssetKey("", `assets/files/${HASH_DIRECT}.bin`)).toBeNull();
  });
});

describe("POST /v1/assets/reserve", () => {
  it("requires authentication and a live lease", async () => {
    const h = await createHarness();
    const lease = await acquireOk(h);
    const body = { leaseId: lease.leaseId, items: [itemsFor("")[0]!] };
    expectError(await h.post("/v1/assets/reserve", body, { token: null }), 401, "unauthorized");
    expectError(await h.post("/v1/assets/reserve", { ...body, leaseId: "missing" }), 409, "lease_lost");
    expectError(await h.post("/v1/assets/reserve", { items: body.items }), 400, "invalid_request");
  });

  it("rejects malformed, noncanonical, duplicate, and excess items without reserving anything", async () => {
    const h = await createHarness();
    const lease = await acquireOk(h);
    const valid = itemsFor("")[0]!;
    const post = (items: unknown) => h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items });
    expectError(await post([]), 400, "invalid_request");
    expectError(await post([{ ...valid, bucket: "other" }]), 403, "bucket_not_allowed");
    expectError(await post([{ ...valid, key: `assets/torrents/${HASH_T}` }]), 400, "invalid_request");
    expectError(await post([{ ...valid, kind: "nsci" }]), 400, "invalid_request");
    expectError(await post([{ ...valid, digest: HASH_T.toUpperCase() }]), 400, "invalid_request");
    expectError(await post([{ ...valid, size: -1 }]), 400, "invalid_request");
    expectError(await post([valid, valid]), 400, "invalid_request");
    expectError(await post(Array.from({ length: 257 }, (_, i) => ({
      ...valid,
      key: `assets/torrents/${i.toString(16).padStart(64, "0")}.torrent`,
    }))), 400, "invalid_request");
    expect(h.select("SELECT * FROM storage_objects")).toHaveLength(0);
    expect(h.select("SELECT * FROM asset_reservations")).toHaveLength(0);
  });

  it("reserves new slots, reports already uploaded objects, and recycles deleted tombstones", async () => {
    const h = await createHarness();
    const lease = await acquireOk(h);
    const items = itemsFor("");
    const first = await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items });
    expect(first.status, first.text).toBe(200);
    expect(first.json.leaseId).toBe(lease.leaseId);
    expect(first.json.expiresAt).toBe(iso(T0 + TTL_MS));
    expect(first.json.items.map((item: any) => item.exists)).toEqual([false, false, false]);
    expect(h.select("SELECT state FROM storage_objects")).toEqual([
      { state: "reserved" },
      { state: "reserved" },
      { state: "reserved" },
    ]);
    expect(h.select("SELECT * FROM asset_reservations")).toHaveLength(3);

    await h.r2.put(TORRENT_REL, utf8("uploaded"));
    const second = await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items });
    expect(second.status, second.text).toBe(200);
    expect(second.json.items.map((item: any) => item.exists)).toEqual([true, false, false]);

    h.raw("UPDATE storage_objects SET state = 'deleted', deleted_at = ? WHERE object_key = ?", iso(T0), TORRENT_REL);
    const recycled = await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items: [items[0]!] });
    expect(recycled.status, recycled.text).toBe(200);
    expect(recycled.json.items[0].exists).toBe(false);
    expect(h.select("SELECT state FROM storage_objects WHERE object_key = ?", TORRENT_REL)).toEqual([
      { state: "reserved" },
    ]);

    h.raw("UPDATE storage_objects SET state = 'deleting' WHERE object_key = ?", NSCI_REL);
    const unavailable = await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items: [items[1]!] });
    expectError(unavailable, 409, "asset_unavailable");
  });

  it("rejects an expired lease even when the row still exists", async () => {
    const h = await createHarness();
    const lease = await acquireOk(h);
    advance(TTL_MS);
    expectError(
      await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items: [itemsFor("")[0]!] }),
      409,
      "lease_lost",
    );
    expect(h.select("SELECT * FROM asset_reservations")).toHaveLength(0);
  });
});

describe("complete with immutable assets", () => {
  it("records active refs, manifest metadata, and revives reserved objects atomically", async () => {
    const h = await createHarness();
    const published = await publishAssets(h);
    expect(published.done.status, published.done.text).toBe(200);
    const objects = h.select<any>("SELECT * FROM storage_objects ORDER BY object_key");
    expect(objects.map((row) => row.state)).toEqual(["available", "available", "available"]);
    expect(objects.map((row) => row.object_key)).toEqual([...ASSET_RELS].sort());
    expect(h.select<any>("SELECT object_key, kind, digest FROM asset_refs ORDER BY object_key")).toEqual([
      { object_key: DIRECT_REL, kind: "direct_file", digest: HASH_DIRECT },
      { object_key: NSCI_REL, kind: "nsci", digest: HASH_NSCI },
      { object_key: TORRENT_REL, kind: "torrent", digest: HASH_T },
    ]);
    expect(h.select<any>("SELECT * FROM asset_manifests")).toEqual([
      {
        bucket_name: "asxz-r2",
        namespace: "minecraft",
        protocol: "v012",
        revision: 7,
        nscl_sha256: sha256HexNode(published.ready.nsclTexts[0]!),
        updated_at: iso(T0),
      },
    ]);
    expect(h.select("SELECT * FROM asset_reservations")).toHaveLength(0);
    expect(h.leaseRows()).toHaveLength(0);
    expect(h.r2.store.has("v012/minecraft/latest.json")).toBe(true);
    expect(h.r2.store.has("v012/minecraft/latest.json.7.minisig")).toBe(true);
  });

  it("leaves refs, manifests, states, and reservations untouched when the commit guard loses", async () => {
    let h!: Harness;
    let fired = false;
    h = await createHarness({
      allowedProtocols: "v012",
      hooks: {
        beforeStatement: (info) => {
          if (
            !fired &&
            info.sql.includes("SET published_revision = ?") &&
            info.sql.includes("publish_claim_lease_id = NULL")
          ) {
            fired = true;
            h.raw(
              "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = ?",
              h.namespace,
            );
          }
        },
      },
    });
    const ready = await publishFlow(h, {
      protocols: ["v012"],
      nsclFor: ({ revision }) => makeAssetsDoc(revision),
      triggerDigest: digestOf("asset-commit-guard-loss"),
    });
    const reserved = await h.post("/v1/assets/reserve", {
      leaseId: ready.leaseId,
      items: itemsFor(""),
    });
    expect(reserved.status, reserved.text).toBe(200);
    for (const key of ASSET_RELS) await h.r2.put(key, utf8(`bytes:${key}`));

    const res = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    expectError(res, 409, "publish_claim_lost");
    expect(fired).toBe(true);
    expect(h.select("SELECT * FROM asset_refs")).toEqual([]);
    expect(h.select("SELECT * FROM asset_manifests")).toEqual([]);
    expect(h.select("SELECT state FROM storage_objects")).toEqual([
      { state: "reserved" },
      { state: "reserved" },
      { state: "reserved" },
    ]);
    expect(h.select<{ n: number }>("SELECT COUNT(*) AS n FROM asset_reservations")[0]?.n).toBe(3);
  });

  it("adopts already-uploaded objects when the provider did not call reserve", async () => {
    const h = await createHarness();
    for (const key of ASSET_RELS) await h.r2.put(key, utf8(`adopted:${key}`));
    const published = await publishAssets(h, { reserve: false, upload: false });
    expect(published.done.status, published.done.text).toBe(200);
    expect(h.select("SELECT state FROM storage_objects")).toHaveLength(3);
    expect(h.select("SELECT state FROM storage_objects WHERE state = 'available'")).toHaveLength(3);
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(3);
    expect(h.select("SELECT * FROM asset_reservations")).toHaveLength(0);
  });

  it("adopts more than one read chunk of already-uploaded objects", async () => {
    const h = await createHarness();
    const hashes = Array.from({ length: 61 }, (_, index) => index.toString(16).padStart(64, "0"));
    const keys = hashes.map((hash) => canonicalAssetKey("", "torrent", hash));
    const allKeys = [...keys, NSCI_REL];
    for (const key of allKeys) await h.r2.put(key, utf8(`bytes:${key}`));
    const doc = (revision: number) =>
      makeNsclText({
        revision,
        protocol: "v012",
        extra: {
          nsci: `sha256:${HASH_NSCI}`,
          assets: {
            torrents: Object.fromEntries(
              hashes.map((hash) => [
                hash,
                { delivery: { url: [`https://cdn.example.com/torrents/${hash}.torrent`] } },
              ]),
            ),
            direct_file: {
              [HASH_NSCI]: {
                delivery: { url: [`https://cdn.example.com/nsci/${HASH_NSCI}.json`] },
              },
            },
          },
        },
      });
    const ready = await publishFlow(h, {
      protocols: ["v012"],
      triggerDigest: digestOf("asset-many-objects"),
      nsclFor: ({ revision }) => doc(revision),
    });
    const done = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    expect(done.status, done.text).toBe(200);
    expect(h.select<{ n: number }>("SELECT COUNT(*) AS n FROM asset_refs")[0]?.n).toBe(allKeys.length);
    expect(h.select<{ n: number }>("SELECT COUNT(*) AS n FROM storage_objects WHERE state = 'available'")[0]?.n).toBe(
      allKeys.length,
    );
  });

  it("uses the bucket binding prefix for storage keys while pointers keep their normal prefix", async () => {
    const h = await createHarness({
      r2Bindings: JSON.stringify({ "asxz-r2": { binding: "MANIFESTS", prefix: "flux" } }),
    });
    const published = await publishAssets(h, { prefix: "flux" });
    expect(published.done.status, published.done.text).toBe(200);
    const refs = h.select<any>("SELECT object_key FROM asset_refs ORDER BY object_key");
    expect(refs.map((row) => row.object_key)).toEqual(ASSET_RELS.map((key) => `flux/${key}`).sort());
    expect(h.r2.store.has("flux/v012/minecraft/latest.json")).toBe(true);
    expect(h.r2.store.has("flux/v012/minecraft/latest.json.7.minisig")).toBe(true);
    expect(h.r2.store.has(TORRENT_REL)).toBe(false);
  });

  it("stores a manifest row but no refs for an inline-only v0.12 manifest", async () => {
    const h = await createHarness();
    const ready = await publishFlow(h, { protocols: ["v012"] });
    const done = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    expect(done.status, done.text).toBe(200);
    expect(h.select("SELECT * FROM storage_objects")).toHaveLength(0);
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(0);
    expect(h.select<any>("SELECT revision, bucket_name, protocol FROM asset_manifests")).toEqual([
      { revision: 7, bucket_name: "asxz-r2", protocol: "v012" },
    ]);
  });

  it("fails before claiming when a referenced object is missing", async () => {
    const h = await createHarness();
    const ready = await publishFlow(h, {
      protocols: ["v012"],
      nsclFor: ({ revision }) => makeAssetsDoc(revision),
    });
    const failed = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    const error = expectError(failed, 409, "asset_missing");
    expect(error.details).toEqual({ bucket: "asxz-r2", key: TORRENT_REL });
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      highest_signed_revision: 7,
      publish_claim_lease_id: null,
      publish_claim_revision: null,
    });
    expect(h.leaseRow(ready.leaseId)).toBeTruthy();
    expect(h.select("SELECT * FROM storage_objects")).toHaveLength(0);
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(0);
  });

  it("fails before claiming when a reserved object was never uploaded", async () => {
    const h = await createHarness();
    const ready = await publishFlow(h, {
      protocols: ["v012"],
      nsclFor: ({ revision }) => makeAssetsDoc(revision),
    });
    const reserved = await h.post("/v1/assets/reserve", { leaseId: ready.leaseId, items: itemsFor("") });
    expect(reserved.status, reserved.text).toBe(200);
    const failed = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    expectError(failed, 409, "asset_missing");
    expect(h.revisionRow().publish_claim_lease_id).toBeNull();
    expect(h.select<any>("SELECT state FROM storage_objects")).toEqual([
      { state: "reserved" },
      { state: "reserved" },
      { state: "reserved" },
    ]);
    expect(h.leaseRow(ready.leaseId)).toBeTruthy();
  });

  it("fails before claiming when a previously available object disappeared from the bucket", async () => {
    const h = await createHarness();
    const first = await publishAssets(h);
    expect(first.done.status, first.done.text).toBe(200);
    h.r2.store.delete(TORRENT_REL);

    const second = await publishAssets(h, { upload: false });
    const error = expectError(second.done, 409, "asset_missing");
    expect(error.details).toEqual({ bucket: "asxz-r2", key: TORRENT_REL });
    expect(h.revisionRow()).toMatchObject({
      published_revision: 7,
      highest_signed_revision: 8,
      publish_claim_lease_id: null,
    });
    expect(h.leaseRow(second.ready.leaseId)).toBeTruthy();
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(3);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "available" }]);
  });

  it.each(["deleting", "deleted"] as const)("rejects a referenced object in state %s before claiming", async (state) => {
    const h = await createHarness();
    for (const key of ASSET_RELS) await h.r2.put(key, utf8("present"));
    h.raw(
      `INSERT INTO storage_objects
         (bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at, unreferenced_at, delete_after, deleted_at)
       VALUES ('asxz-r2', ?, 'torrent', ?, 11, ?, ?, NULL, NULL, NULL, NULL)`,
      TORRENT_REL,
      HASH_T,
      state,
      iso(T0),
    );
    const ready = await publishFlow(h, {
      protocols: ["v012"],
      nsclFor: ({ revision }) => makeAssetsDoc(revision),
    });
    const failed = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    const error = expectError(failed, 409, "asset_unavailable");
    expect(error.details).toMatchObject({ bucket: "asxz-r2", key: TORRENT_REL, state });
    expect(h.revisionRow().publish_claim_lease_id).toBeNull();
  });
});

describe("global asset references", () => {
  it("keeps an object available while another namespace references it", async () => {
    const h = await createHarness();
    const main = await publishAssets(h);
    expect(main.done.status, main.done.text).toBe(200);

    const other = insertMachine(h, { namespace: "other", token: "mf_other_token", id: "machine-other" });
    seedRevision(h, { published: 6, highestSigned: 6 }, "other");
    const otherFirst = await publishAssets(h, {
      namespace: "other",
      generatedBy: other.generatedBy,
      token: other.token,
      upload: false,
      baseRevision: 6,
    });
    expect(otherFirst.done.status, otherFirst.done.text).toBe(200);
    expect(otherFirst.reserveResponse?.status).toBe(200);
    expect(otherFirst.reserveResponse?.json.items.every((item: any) => item.exists)).toBe(true);
    expect(h.select<any>("SELECT DISTINCT namespace FROM asset_refs ORDER BY namespace")).toEqual([
      { namespace: "minecraft" },
      { namespace: "other" },
    ]);

    // Dropping minecraft's refs must not retire objects still referenced by other.
    const mainInline = await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    expect(mainInline.done.status, mainInline.done.text).toBe(200);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "available" }]);
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(3);

    // Dropping the last namespace retires them with the standard grace period.
    const otherInline = await publishAssets(h, {
      namespace: "other",
      generatedBy: other.generatedBy,
      token: other.token,
      baseRevision: 7,
      docFor: (revision) => makeInlineDoc(revision, { namespace: "other", generatedBy: other.generatedBy }),
      reserve: false,
      upload: false,
    });
    expect(otherInline.done.status, otherInline.done.text).toBe(200);
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(0);
    expect(h.select<any>("SELECT state, delete_after FROM storage_objects")).toEqual([
      { state: "retiring", delete_after: iso(T0 + ASSET_GRACE_MS) },
      { state: "retiring", delete_after: iso(T0 + ASSET_GRACE_MS) },
      { state: "retiring", delete_after: iso(T0 + ASSET_GRACE_MS) },
    ]);
  });
});

describe("asset lifecycle GC", () => {
  it("retires zero-reference objects, reports in dry-run, and deletes only after seven days", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    await publishAssets(h);
    const early = await runAssetGc(h.env, config, { nowMs: T0, dryRun: true });
    expect(early.wouldRetire).toEqual([]);
    expect(early.wouldDelete).toEqual([]);

    const inline = await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    expect(inline.done.status, inline.done.text).toBe(200);
    expect(h.select<any>("SELECT state, delete_after FROM storage_objects")).toEqual(
      ASSET_RELS.map(() => ({ state: "retiring", delete_after: iso(T0 + ASSET_GRACE_MS) })),
    );

    const beforeDue = await runAssetGc(h.env, config, {
      nowMs: T0 + ASSET_GRACE_MS - 1,
      dryRun: true,
    });
    expect(beforeDue.wouldDelete).toEqual([]);
    const dueDry = await runAssetGc(h.env, config, { nowMs: T0 + ASSET_GRACE_MS, dryRun: true });
    expect(dueDry.wouldDelete.map((row) => row.key).sort()).toEqual([...ASSET_RELS].sort());
    expect(h.r2.deletes).toEqual([]);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "retiring" }]);

    const real = await runAssetGc(h.env, config, { nowMs: T0 + ASSET_GRACE_MS, dryRun: false });
    expect(real.deleted.map((row) => row.key).sort()).toEqual([...ASSET_RELS].sort());
    expect(real.failed).toEqual([]);
    expect(h.r2.deletes.sort()).toEqual([...ASSET_RELS].sort());
    expect(h.select<any>("SELECT state, deleted_at FROM storage_objects")).toEqual(
      ASSET_RELS.map(() => ({ state: "deleted", deleted_at: iso(T0 + ASSET_GRACE_MS) })),
    );
    const after = await runAssetGc(h.env, config, { nowMs: T0 + ASSET_GRACE_MS + 1000, dryRun: true });
    expect(after.wouldDelete).toEqual([]);
  });

  it("cancels retirement when a new manifest references the objects before the deadline", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    await publishAssets(h);
    const inline = await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    expect(inline.done.status, inline.done.text).toBe(200);

    advance(6 * 24 * 60 * 60 * 1000);
    const revived = await publishAssets(h, { upload: false });
    expect(revived.done.status, revived.done.text).toBe(200);
    expect(revived.reserveResponse?.json.items.map((item: any) => item.exists)).toEqual([true, true, true]);
    expect(h.select<any>("SELECT state, unreferenced_at, delete_after FROM storage_objects")).toEqual(
      ASSET_RELS.map(() => ({ state: "available", unreferenced_at: null, delete_after: null })),
    );
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(3);

    const pastOldDeadline = await runAssetGc(h.env, config, {
      nowMs: T0 + ASSET_GRACE_MS + 60_000,
      dryRun: false,
    });
    expect(pastOldDeadline.deleted).toEqual([]);
    expect(h.r2.deletes).toEqual([]);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "available" }]);
  });

  it("protects due retiring objects while a live lease reservation exists", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    await publishAssets(h);
    await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    advance(ASSET_GRACE_MS);
    const lease = await acquireOk(h);
    const reserved = await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items: itemsFor("") });
    expect(reserved.status, reserved.text).toBe(200);
    expect(reserved.json.items.map((item: any) => item.exists)).toEqual([true, true, true]);

    const held = await runAssetGc(h.env, config, { nowMs: nowMs(), dryRun: false });
    expect(held.deleted).toEqual([]);
    expect(h.r2.deletes).toEqual([]);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "retiring" }]);

    advance(TTL_MS);
    const expired = await runAssetGc(h.env, config, { nowMs: nowMs(), dryRun: false });
    expect(expired.deleted).toHaveLength(3);
    expect(h.r2.deletes).toHaveLength(3);
  });

  it("retries a failed R2 delete without retiring the other deletions", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    await publishAssets(h);
    await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    h.r2.failDeleteOn = (key) => key === TORRENT_REL;
    const first = await runAssetGc(h.env, config, {
      nowMs: T0 + ASSET_GRACE_MS,
      dryRun: false,
    });
    expect(first.deleted).toHaveLength(2);
    expect(first.failed).toHaveLength(1);
    expect(first.failed[0]).toMatchObject({ bucket: "asxz-r2", key: TORRENT_REL });
    expect(h.select<any>("SELECT state FROM storage_objects WHERE object_key = ?", TORRENT_REL)).toEqual([
      { state: "deleting" },
    ]);
    expect(h.r2.store.has(TORRENT_REL)).toBe(true);
    expect(h.r2.store.has(NSCI_REL)).toBe(false);

    h.r2.failDeleteOn = null;
    const retry = await runAssetGc(h.env, config, {
      nowMs: T0 + ASSET_GRACE_MS + 60_000,
      dryRun: false,
    });
    expect(retry.failed).toEqual([]);
    expect(retry.deleted).toEqual([{ bucket: "asxz-r2", key: TORRENT_REL }]);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "deleted" }]);
    expect(h.r2.store.has(TORRENT_REL)).toBe(false);
  });

  it("treats an R2 404 delete as success", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    await publishAssets(h);
    await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    h.r2.failDeleteOn = () => true;
    h.r2.deleteError = Object.assign(new Error("NoSuchKey"), { status: 404 });
    const result = await runAssetGc(h.env, config, {
      nowMs: T0 + ASSET_GRACE_MS,
      dryRun: false,
    });
    expect(result.deleted).toHaveLength(3);
    expect(result.failed).toEqual([]);
    expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "deleted" }]);
  });

  it("retires orphan reservations only after their lease expires", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    const lease = await acquireOk(h);
    for (const key of ASSET_RELS) await h.r2.put(key, utf8("orphan"));
    expect((await h.post("/v1/assets/reserve", { leaseId: lease.leaseId, items: itemsFor("") })).status).toBe(200);
    const active = await runAssetGc(h.env, config, { nowMs: T0, dryRun: true });
    expect(active.wouldRetire).toEqual([]);

    const expiredAt = T0 + TTL_MS;
    const dry = await runAssetGc(h.env, config, { nowMs: expiredAt, dryRun: true });
    expect(dry.wouldRetire.map((row) => row.key).sort()).toEqual([...ASSET_RELS].sort());
    const real = await runAssetGc(h.env, config, { nowMs: expiredAt, dryRun: false });
    expect(real.retired).toBe(3);
    expect(real.deleted).toEqual([]);
    expect(h.select<any>("SELECT state, delete_after FROM storage_objects")).toEqual(
      ASSET_RELS.map(() => ({ state: "retiring", delete_after: iso(expiredAt + ASSET_GRACE_MS) })),
    );
    const tooEarly = await runAssetGc(h.env, config, {
      nowMs: expiredAt + ASSET_GRACE_MS - 1,
      dryRun: false,
    });
    expect(tooEarly.deleted).toEqual([]);
    const due = await runAssetGc(h.env, config, {
      nowMs: expiredAt + ASSET_GRACE_MS,
      dryRun: false,
    });
    expect(due.deleted).toHaveLength(3);
  });

  it("never automatically deletes legacy_protected objects and revives them on adoption", async () => {
    const h = await createHarness();
    const config = readConfig(h.env);
    for (const key of ASSET_RELS) await h.r2.put(key, utf8("legacy"));
    h.raw(
      `INSERT INTO storage_objects
         (bucket_name, object_key, kind, digest, size_bytes, state, created_at, verified_at, unreferenced_at, delete_after, deleted_at)
       VALUES ('asxz-r2', ?, 'torrent', ?, 6, 'legacy_protected', ?, NULL, NULL, NULL, NULL)`,
      TORRENT_REL,
      HASH_T,
      iso(T0),
    );
    const untouched = await runAssetGc(h.env, config, {
      nowMs: T0 + 100 * 24 * 60 * 60 * 1000,
      dryRun: false,
    });
    expect(untouched.deleted).toEqual([]);
    expect(untouched.retired).toBe(0);
    expect(h.r2.deletes).toEqual([]);
    expect(h.select<any>("SELECT state FROM storage_objects")).toEqual([{ state: "legacy_protected" }]);

    const adopted = await publishAssets(h, { upload: false });
    expect(adopted.done.status, adopted.done.text).toBe(200);
    expect(adopted.reserveResponse?.json.items[0].exists).toBe(true);
    expect(h.select<any>("SELECT state FROM storage_objects WHERE object_key = ?", TORRENT_REL)).toEqual([
      { state: "available" },
    ]);
    expect(h.select("SELECT * FROM asset_refs")).toHaveLength(3);
  });
});

describe("asset inventory and scheduled maintenance", () => {
  it("reports unregistered bucket assets and missing registered objects without deleting", async () => {
    const h = await createHarness();
    await publishAssets(h);
    const config = readConfig(h.env);
    const unknownKey = `assets/torrents/${UNKNOWN}.torrent`;
    await h.r2.put(unknownKey, utf8("unknown"));
    h.r2.store.delete(DIRECT_REL);
    const audit = await auditAssetInventory(h.env, config);
    expect(audit.buckets).toHaveLength(1);
    expect(audit.buckets[0]).toMatchObject({
      bucket: "asxz-r2",
      bucketAssetKeys: 3,
      unregistered: [unknownKey],
      missing: [DIRECT_REL],
    });
    expect(h.r2.deletes).toEqual([]);
    expect(h.r2.store.has(unknownKey)).toBe(true);
  });

  it("runs report-only by default and deletes from the scheduled pass only in delete mode", async () => {
    const h = await createHarness();
    await publishAssets(h);
    await publishAssets(h, {
      docFor: (revision) => makeInlineDoc(revision),
      reserve: false,
      upload: false,
    });
    advance(ASSET_GRACE_MS);
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    try {
      const dry = await runScheduledMaintenance(h.env, nowMs());
      expect(dry.gc.dryRun).toBe(true);
      expect(dry.gc.deleted).toEqual([]);
      expect(dry.inventory.buckets[0]?.missing).toEqual([]);
      expect(h.r2.deletes).toEqual([]);
      expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "retiring" }]);

      h.env.ASSET_GC_MODE = "delete";
      const real = await runScheduledMaintenance(h.env, nowMs());
      expect(real.gc.dryRun).toBe(false);
      expect(real.gc.deleted).toHaveLength(3);
      expect(h.r2.deletes).toHaveLength(3);
      expect(h.select<any>("SELECT DISTINCT state FROM storage_objects")).toEqual([{ state: "deleted" }]);
    } finally {
      log.mockRestore();
    }
  });

  it("registers pre-existing canonical objects as legacy_protected only in delete mode", async () => {
    const h = await createHarness();
    const legacyKey = `assets/torrents/${UNKNOWN}.torrent`;
    const nonCanonicalKey = "assets/notes.txt";
    await h.r2.put(legacyKey, utf8("legacy"));
    await h.r2.put(nonCanonicalKey, utf8("not an asset"));
    const log = vi.spyOn(console, "log").mockImplementation(() => undefined);
    try {
      const dry = await runScheduledMaintenance(h.env, nowMs());
      expect(dry.legacyRegistered).toEqual([]);
      expect(h.select("SELECT * FROM storage_objects")).toEqual([]);

      h.env.ASSET_GC_MODE = "delete";
      const real = await runScheduledMaintenance(h.env, nowMs());
      expect(real.legacyRegistered).toEqual([{ bucket: "asxz-r2", key: legacyKey }]);
      expect(
        h.select<any>("SELECT object_key, state, kind, digest FROM storage_objects"),
      ).toEqual([{ object_key: legacyKey, state: "legacy_protected", kind: "torrent", digest: UNKNOWN }]);
      expect(h.r2.store.has(legacyKey)).toBe(true);
      expect(h.r2.store.has(nonCanonicalKey)).toBe(true);
    } finally {
      log.mockRestore();
    }
  });
});
