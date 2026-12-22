import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  T0,
  acquireOk,
  advance,
  base64,
  buildManifest,
  completeViaApi,
  craftMinisigText,
  createHarness,
  digestOf,
  fromBase64,
  installClock,
  makeSignItem,
  manifestsFromSign,
  sha256HexNode,
  signViaApi,
  uninstallClock,
  type ApiResponse,
  type BuiltManifest,
  type CompleteManifest,
  type Harness,
  type HarnessOptions,
  type SignItem,
} from "./helpers/worker";
import type { D1Hooks } from "./helpers/d1";
import { FakeR2, TEST_KEY_2 } from "./helpers/env";
import { expectError } from "./helpers/expect";

let errorSpy: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  installClock();
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
});

afterEach(() => {
  errorSpy.mockRestore();
  uninstallClock();
});

const TTL_MS = 900_000;
const iso = (ms: number) => new Date(ms).toISOString();
const utf8 = (text: string) => new TextEncoder().encode(text);
const decodeText = (b64: string) => new TextDecoder().decode(fromBase64(b64));
const TRIGGER = digestOf("complete-lease");
const CLAIM_COMMIT_MARKER = "publish_claim_lease_id = NULL";

interface ReadyOptions {
  buckets?: string[];
  protocols?: string[];
  generateDate?: string;
  triggerDigest?: string;
}

interface Ready {
  leaseId: string;
  revision: number;
  items: SignItem[];
  manifests: CompleteManifest[];
}

/** Acquire revision 7 and sign every (bucket, protocol) pair for the machine. */
async function readyToPublish(h: Harness, options: ReadyOptions = {}): Promise<Ready> {
  const lease = await acquireOk(h, { triggerDigest: options.triggerDigest ?? TRIGGER });
  const protocols = options.protocols ?? (h.env.ALLOWED_PROTOCOLS as string).split(",");
  const buckets = options.buckets ?? h.buckets;
  const items: SignItem[] = [];
  for (const bucket of buckets) {
    for (const protocol of protocols) {
      items.push(
        makeSignItem({
          bucket,
          protocol,
          revision: lease.revision,
          generateDate: options.generateDate ?? iso(T0),
        }),
      );
    }
  }
  const sign = await signViaApi(h, lease.leaseId, lease.revision, items);
  expect(sign.status, sign.text).toBe(200);
  return {
    leaseId: lease.leaseId,
    revision: lease.revision,
    items,
    manifests: manifestsFromSign(sign, items),
  };
}

function expectNothingPublished(
  h: Harness,
  checks: { r2?: FakeR2; r2Puts?: number; highestSigned?: number; leaseId?: string; signedRows?: number } = {},
): void {
  const rows = checks.r2 ? checks.r2.puts : h.r2.puts;
  expect(rows, "R2 puts").toHaveLength(checks.r2Puts ?? 0);
  expect(h.revisionRow()).toMatchObject({
    published_revision: 6,
    highest_signed_revision: checks.highestSigned ?? 7,
    last_trigger_digest: null,
    last_published_at: null,
    last_published_by: null,
    publish_claim_lease_id: null,
    publish_claim_revision: null,
    publish_claim_at: null,
  });
  if (checks.leaseId !== undefined) expect(h.leaseRow(checks.leaseId)).toBeDefined();
  if (checks.signedRows !== undefined) expect(h.signatureRows()).toHaveLength(checks.signedRows);
}

describe("POST /v1/locks/complete happy path", () => {
  it("publishes legacy pointers to R2, commits the watermark and clears the lease", async () => {
    const h = await createHarness({ allowedProtocols: "v010,v011" });
    const ready = await readyToPublish(h);
    // The Worker's signatures must be byte-identical to an independent signer
    // with the same key (Ed25519 is deterministic).
    for (const manifest of ready.manifests) {
      const independent = buildManifest({
        bucket: manifest.bucket,
        protocol: manifest.protocol,
        revision: ready.revision,
        nsclText: decodeText(manifest.nscl),
      });
      expect(decodeText(manifest.minisig), manifest.protocol).toBe(independent.minisigText);
    }

    const res = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json).toEqual({
      completed: true,
      publishedRevision: 7,
      publishedAt: iso(T0),
      publishedBy: "test-provider",
      objects: [
        {
          bucket: "asxz-r2",
          protocol: "v010",
          manifestKey: "v010/minecraft/latest.json",
          signatureKey: "v010/minecraft/latest.json.minisig",
        },
        {
          bucket: "asxz-r2",
          protocol: "v011",
          manifestKey: "v011/minecraft/latest.json",
          signatureKey: "v011/minecraft/latest.json.minisig",
        },
      ],
    });

    // Legacy order: manifest then signature, for each protocol in request order.
    expect(h.r2.puts.map((put) => put.key)).toEqual([
      "v010/minecraft/latest.json",
      "v010/minecraft/latest.json.minisig",
      "v011/minecraft/latest.json",
      "v011/minecraft/latest.json.minisig",
    ]);
    for (const manifest of ready.manifests) {
      const manifestPut = h.r2.get(`${manifest.protocol}/minecraft/latest.json`)!;
      const signaturePut = h.r2.get(`${manifest.protocol}/minecraft/latest.json.minisig`)!;
      expect(manifestPut.bytes).toEqual(fromBase64(manifest.nscl));
      expect(signaturePut.bytes).toEqual(fromBase64(manifest.minisig));
      expect(manifestPut.contentType).toBe("application/json; charset=utf-8");
      expect(signaturePut.contentType).toBe("text/plain; charset=utf-8");
      expect(manifestPut.bucket).toBe("MANIFESTS");
    }

    expect(h.revisionRow()).toMatchObject({
      published_revision: 7,
      highest_signed_revision: 7,
      last_trigger_digest: TRIGGER,
      last_published_at: iso(T0),
      last_published_by: "test-provider",
      publish_claim_lease_id: null,
      publish_claim_revision: null,
      publish_claim_at: null,
    });
    expect(h.leaseRow(ready.leaseId)).toBeNull();
    expect(h.leaseRows()).toHaveLength(0);
    expect(h.signatureRows()).toHaveLength(2);

    const status = await h.get("/v1/status");
    expect(status.status).toBe(200);
    expect(status.json).toMatchObject({
      publishedRevision: 7,
      highestSignedRevision: 7,
      lastTriggerDigest: TRIGGER,
      lastPublishedAt: iso(T0),
      lastPublishedBy: "test-provider",
      activeLease: null,
      publishInProgress: null,
    });
  });

  it("publishes v012 with the revisioned signature name and signature-first ordering", async () => {
    const h = await createHarness({ allowedProtocols: "v012" });
    const ready = await readyToPublish(h);
    const res = await completeViaApi(h, ready.leaseId, ready.revision, ready.manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json.objects).toEqual([
      {
        bucket: "asxz-r2",
        protocol: "v012",
        manifestKey: "v012/minecraft/latest.json",
        signatureKey: "v012/minecraft/latest.json.7.minisig",
      },
    ]);
    expect(h.r2.puts.map((put) => put.key)).toEqual([
      "v012/minecraft/latest.json.7.minisig",
      "v012/minecraft/latest.json",
    ]);
    expect(h.r2.get("v012/minecraft/latest.json")!.bytes).toEqual(fromBase64(ready.manifests[0]!.nscl));
    expect(h.r2.get("v012/minecraft/latest.json.7.minisig")!.bytes).toEqual(
      fromBase64(ready.manifests[0]!.minisig),
    );
    expect(h.revisionRow()).toMatchObject({ published_revision: 7, highest_signed_revision: 7 });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("publishes exact manifest bytes including unusual JSON formatting", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const prettyText =
      '{\n  "revision": 7,\n  "generateDate": "2026-12-22T10:00:00.123Z",\n  "namespace": "minecraft",\n' +
      '  "generatedBy": "test-provider",\n  "filetype": "nscl/v0.11",\n  "items": [1, 2]\n}\n';
    const pretty = buildManifest({ protocol: "v011", revision: 7, nsclText: prettyText });
    const res = await completeViaApi(h, ready.leaseId, 7, [pretty]);
    expect(res.status, res.text).toBe(200);
    expect(h.r2.get("v011/minecraft/latest.json")!.bytes).toEqual(utf8(prettyText));
    expect(h.r2.get("v011/minecraft/latest.json.minisig")!.bytes).toEqual(utf8(pretty.minisigText));
  });

  it("routes each bucket through its own R2 binding and prefix", async () => {
    const backup = new FakeR2("MANIFESTS_BACKUP");
    const h = await createHarness({
      buckets: ["asxz-r2", "backup-r2"],
      allowedProtocols: "v011",
      r2Bindings: JSON.stringify({
        "asxz-r2": { binding: "MANIFESTS", prefix: "" },
        "backup-r2": { binding: "MANIFESTS_BACKUP", prefix: "flux" },
      }),
      extraBindings: { MANIFESTS_BACKUP: backup },
    });
    const ready = await readyToPublish(h);
    const res = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json.objects).toEqual([
      {
        bucket: "asxz-r2",
        protocol: "v011",
        manifestKey: "v011/minecraft/latest.json",
        signatureKey: "v011/minecraft/latest.json.minisig",
      },
      {
        bucket: "backup-r2",
        protocol: "v011",
        manifestKey: "flux/v011/minecraft/latest.json",
        signatureKey: "flux/v011/minecraft/latest.json.minisig",
      },
    ]);
    expect(h.r2.puts.map((put) => put.key)).toEqual([
      "v011/minecraft/latest.json",
      "v011/minecraft/latest.json.minisig",
    ]);
    expect(backup.puts.map((put) => put.key)).toEqual([
      "flux/v011/minecraft/latest.json",
      "flux/v011/minecraft/latest.json.minisig",
    ]);
    expect(backup.get("flux/v011/minecraft/latest.json")!.bytes).toEqual(fromBase64(ready.manifests[1]!.nscl));
    expect(h.revisionRow()).toMatchObject({ published_revision: 7, last_trigger_digest: TRIGGER });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("does not re-enforce clock skew at complete time", async () => {
    const h = await createHarness({ allowedProtocols: "v011", leaseTtlSeconds: "7200" });
    const ready = await readyToPublish(h); // signed with generateDate = T0
    // Advance the clock by one hour: the signed manifest is now far outside the
    // sign-time skew window, but completion must still accept it.
    advance(3_600_000);
    const old = buildManifest({
      protocol: "v011",
      revision: 7,
      nsclText: decodeText(ready.manifests[0]!.nscl),
    });
    const res = await completeViaApi(h, ready.leaseId, 7, [old]);
    expect(res.status, res.text).toBe(200);
    expect(res.json.publishedRevision).toBe(7);
    expect(h.r2.get("v011/minecraft/latest.json")!.bytes).toEqual(old.nsclBytes);
  });
});

describe("POST /v1/locks/complete idempotency", () => {
  it("returns success without touching R2 or leases when the revision is already published", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const first = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    expect(first.status).toBe(200);
    expect(h.r2.puts).toHaveLength(2);

    const again = await h.post("/v1/locks/complete", { leaseId: ready.leaseId, revision: 7 });
    expect(again.status).toBe(200);
    expect(again.json).toEqual({
      completed: true,
      publishedRevision: 7,
      publishedAt: iso(T0),
      publishedBy: "test-provider",
    });
    expect(h.r2.puts).toHaveLength(2);
    expect(h.revisionRow()).toMatchObject({ published_revision: 7, last_trigger_digest: TRIGGER });

    // Unknown lease, missing manifests, expired time: the published revision wins.
    advance(TTL_MS * 2);
    const unknown = await h.post("/v1/locks/complete", { leaseId: "never-existed", revision: 7 });
    expect(unknown.status).toBe(200);
    expect(unknown.json).toEqual({
      completed: true,
      publishedRevision: 7,
      publishedAt: iso(T0),
      publishedBy: "test-provider",
    });
    expect(h.r2.puts).toHaveLength(2);
  });

  it("treats requests below the published revision as already completed", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const res = await h.post("/v1/locks/complete", { leaseId: "whatever", revision: 6, manifests: [] });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      completed: true,
      publishedRevision: 6,
      publishedAt: null,
      publishedBy: null,
    });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });

  it("completes an older revision while a newer one is published", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    h.raw("UPDATE revisions SET published_revision = 9, last_published_at = ?, last_published_by = 'later' WHERE namespace = ?", iso(T0 + 1000), h.namespace);
    const res = await h.post("/v1/locks/complete", { leaseId: "gone", revision: 7, manifests: [] });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      completed: true,
      publishedRevision: 9,
      publishedAt: iso(T0 + 1000),
      publishedBy: "later",
    });
    expect(h.r2.puts).toHaveLength(0);
  });
});

describe("POST /v1/locks/complete validation", () => {
  it("rejects malformed bodies and invalid top-level fields", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    expectError(await h.call("POST", "/v1/locks/complete", { rawBody: "{oops" }), 400, "invalid_json");
    expectError(await h.call("POST", "/v1/locks/complete", { rawBody: "[]" }), 400, "invalid_json");
    expectError(await h.call("POST", "/v1/locks/complete", { rawBody: '"x"' }), 400, "invalid_json");
    for (const field of ["leaseId", "revision"]) {
      const body: Record<string, unknown> = { leaseId: "x", revision: 7, manifests: [] };
      delete body[field];
      const error = expectError(await h.post("/v1/locks/complete", body), 400, "invalid_request");
      expect(error.details).toEqual({ field });
    }
    for (const revision of [0, -1, 1.5, "7", null, true]) {
      const error = expectError(
        await h.post("/v1/locks/complete", { leaseId: "x", revision, manifests: [] }),
        400,
        "invalid_request",
      );
      expect(error.details).toEqual({ field: "revision" });
    }
    expect(h.r2.puts).toHaveLength(0);
  });

  it("rejects non-array and malformed manifest entries without claiming or writing", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const valid = ready.manifests[0]!;

    const missing = expectError(
      await h.post("/v1/locks/complete", { leaseId: ready.leaseId, revision: 7 }),
      400,
      "invalid_request",
    );
    expect(missing.details).toEqual({ field: "manifests" });
    for (const manifests of ["nope", 1, {}, null]) {
      const error = expectError(
        await h.post("/v1/locks/complete", { leaseId: ready.leaseId, revision: 7, manifests }),
        400,
        "invalid_request",
      );
      expect(error.details).toEqual({ field: "manifests" });
    }

    const cases: Array<{ item: unknown; details: Record<string, unknown> }> = [
      { item: null, details: { index: 0 } },
      { item: "str", details: { index: 0 } },
      { item: [], details: { index: 0 } },
      { item: { ...valid, bucket: "" }, details: { index: 0, field: "bucket" } },
      { item: { ...valid, bucket: 7 }, details: { index: 0, field: "bucket" } },
      { item: { ...valid, bucket: "bad\nbucket" }, details: { index: 0, field: "bucket" } },
      { item: { ...valid, protocol: "" }, details: { index: 0, field: "protocol" } },
      { item: { ...valid, protocol: "v0\n11" }, details: { index: 0, field: "protocol" } },
      { item: { ...valid, nscl: 7 }, details: { index: 0, field: "nscl" } },
      { item: { ...valid, minisig: null }, details: { index: 0, field: "minisig" } },
    ];
    for (const c of cases) {
      const error = expectError(
        await h.post("/v1/locks/complete", { leaseId: ready.leaseId, revision: 7, manifests: [c.item] }),
        400,
        "invalid_request",
      );
      expect(error.details).toMatchObject(c.details);
    }
    // The second entry's index is reported.
    const second = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [valid, { ...valid, protocol: 9 }],
      }),
      400,
      "invalid_request",
    );
    expect(second.details).toMatchObject({ index: 1, field: "protocol" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });

  it("rejects manifest bucket/protocol mismatches, duplicates and missing coverage", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const m = ready.manifests[0]!;

    const badBucket = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, bucket: "other-r2" }],
      }),
      403,
      "bucket_not_allowed",
    );
    expect(badBucket.details).toEqual({ index: 0, bucket: "other-r2" });

    for (const protocol of ["v999", "v010", "V011"]) {
      const res = await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, protocol }],
      });
      const error = expectError(res, 400, "protocol_not_allowed");
      expect(error.details).toEqual({ index: 0, protocol });
    }
    const duplicate = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [m, m],
      }),
      400,
      "duplicate_manifest",
    );
    expect(duplicate.details).toEqual({ index: 1, bucket: "asxz-r2", protocol: "v011" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });

    // Missing coverage with two allowed protocols.
    const h2 = await createHarness({ allowedProtocols: "v010,v011" });
    const full = await readyToPublish(h2);
    const missingOne = expectError(
      await h2.post("/v1/locks/complete", {
        leaseId: full.leaseId,
        revision: 7,
        manifests: [full.manifests[1]],
      }),
      400,
      "manifests_incomplete",
    );
    expect(missingOne.details).toEqual({ missing: [{ bucket: "asxz-r2", protocol: "v010" }] });
    const missingAll = expectError(
      await h2.post("/v1/locks/complete", { leaseId: full.leaseId, revision: 7, manifests: [] }),
      400,
      "manifests_incomplete",
    );
    expect(missingAll.details).toEqual({
      missing: [
        { bucket: "asxz-r2", protocol: "v010" },
        { bucket: "asxz-r2", protocol: "v011" },
      ],
    });
    expectNothingPublished(h2, { leaseId: full.leaseId, signedRows: 2 });
  });

  it("rejects incomplete coverage across multiple buckets", async () => {
    const backup = new FakeR2("MANIFESTS_BACKUP");
    const h = await createHarness({
      buckets: ["asxz-r2", "backup-r2"],
      allowedProtocols: "v011",
      r2Bindings: JSON.stringify({
        "asxz-r2": { binding: "MANIFESTS", prefix: "" },
        "backup-r2": { binding: "MANIFESTS_BACKUP", prefix: "" },
      }),
      extraBindings: { MANIFESTS_BACKUP: backup },
    });
    const lease = await acquireOk(h, { triggerDigest: TRIGGER });
    const item = makeSignItem({ bucket: "asxz-r2", protocol: "v011", revision: lease.revision, generateDate: iso(T0) });
    const sign = await signViaApi(h, lease.leaseId, lease.revision, [item]);
    expect(sign.status).toBe(200);
    const manifests = manifestsFromSign(sign, [item]);
    const error = expectError(
      await completeViaApi(h, lease.leaseId, lease.revision, manifests),
      400,
      "manifests_incomplete",
    );
    expect(error.details).toEqual({ missing: [{ bucket: "backup-r2", protocol: "v011" }] });
    expectNothingPublished(h, { leaseId: lease.leaseId, signedRows: 1 });
    expect(backup.puts).toHaveLength(0);
  });

  it("rejects malformed or forged minisig files", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const m = ready.manifests[0]!;
    const built = buildManifest({
      protocol: "v011",
      revision: 7,
      nsclText: decodeText(m.nscl),
    });
    const lines = built.minisigText.split("\n");
    const expectMinisig = async (
      minisig: string,
      reasonPart?: string,
      code = "invalid_minisig",
    ): Promise<void> => {
      const res = await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, minisig }],
      });
      const error = expectError(res, 400, code);
      expect(error.details).toMatchObject({ index: 0, bucket: "asxz-r2", protocol: "v011" });
      if (reasonPart !== undefined) {
        expect(error.details.field).toBe("minisig");
        expect(String(error.details.reason)).toContain(reasonPart);
      }
    };

    const badBase64Error = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, minisig: "not base64!!" }],
      }),
      400,
      "invalid_base64",
    );
    expect(badBase64Error.details).toEqual({ index: 0, bucket: "asxz-r2", protocol: "v011", field: "minisig" });
    await expectMinisig(base64(new Uint8Array([0xff, 0xfe, 0x00])));
    await expectMinisig(base64("a".repeat(5000)), "too large");
    await expectMinisig(base64(built.minisigText.replaceAll("\n", "\r\n")), "LF line endings");
    await expectMinisig(base64(lines.slice(0, 3).join("\n") + "\n"), "exactly 4 lines");
    await expectMinisig(base64(built.minisigText + "\n"), "exactly 4 lines");
    await expectMinisig(base64(built.minisigText.replace(/\n/g, "")), "exactly 4 lines");

    // Valid signatures with attacker-chosen comments must still be rejected.
    const wrongUntrusted = craftMinisigText(
      built.nsclBytes,
      "signature from evil for bucket asxz-r2 (nscl/v0.11)",
      built.trustedComment,
    );
    await expectMinisig(base64(wrongUntrusted), "untrusted comment does not match the expected comment");
    const wrongTrusted = craftMinisigText(
      built.nsclBytes,
      built.untrustedComment,
      "namespace:minecraft revision:7 date:2026-12-22T10:00:01Z protocol:v011 bucket:asxz-r2",
    );
    await expectMinisig(base64(wrongTrusted), "trusted comment does not match the expected comment");

    // Signature made by a different key.
    const foreignKey = buildManifest({
      protocol: "v011",
      revision: 7,
      nsclText: built.nsclText,
      key: TEST_KEY_2,
    });
    await expectMinisig(foreignKey.minisig);

    // A tampered signature line (file signature) or global signature line.
    const flipLine = (index: number): string => {
      const copy = [...lines];
      const bytes = fromBase64(copy[index]!);
      bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 0x01;
      copy[index] = base64(bytes);
      return base64(copy.join("\n"));
    };
    const tamperedFileSig = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, minisig: flipLine(1) }],
      }),
      400,
      "invalid_minisig",
    );
    expect(tamperedFileSig.details).toMatchObject({ index: 0, field: "minisig" });
    const tamperedGlobalSig = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, minisig: flipLine(3) }],
      }),
      400,
      "invalid_minisig",
    );
    expect(tamperedGlobalSig.details).toMatchObject({ index: 0, field: "minisig" });

    // Trusted comment edited in place (without re-signing the global signature).
    const editedComment = [...lines];
    editedComment[2] = built.trustedComment.replace("bucket:asxz-r2", "bucket:other-r2").replace(
      "trusted comment: ",
      "trusted comment: ",
    );
    // Rebuild line 3 with the correct "trusted comment: " prefix.
    editedComment[2] = `trusted comment: ${editedComment[2]}`;
    const edited = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, minisig: base64(editedComment.join("\n")) }],
      }),
      400,
      "invalid_minisig",
    );
    expect(edited.details).toMatchObject({ index: 0, field: "minisig" });

    // Manifest bytes changed after signing (still valid NSCL JSON).
    const tamperedBytes = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...m, nscl: base64(decodeText(m.nscl) + " ") }],
      }),
      400,
      "invalid_minisig",
    );
    expect(tamperedBytes.details).toMatchObject({ index: 0, field: "minisig" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });

  it("rejects manifests whose NSCL content is invalid, even when correctly signed", async () => {
    const h = await createHarness({ allowedProtocols: "v011", maxNsclBytes: "4096" });
    const ready = await readyToPublish(h);
    const cases: Array<{ name: string; manifest: CompleteManifest; status: number; code: string; field: string }> = [
      {
        name: "wrong filetype",
        manifest: buildManifest({ protocol: "v011", revision: 7, nscl: { filetype: "nscl/v0.10" } }),
        status: 400,
        code: "invalid_nscl",
        field: "filetype",
      },
      {
        name: "wrong namespace",
        manifest: buildManifest({ protocol: "v011", revision: 7, nscl: { namespace: "other" } }),
        status: 400,
        code: "invalid_nscl",
        field: "namespace",
      },
      {
        name: "wrong generatedBy",
        manifest: buildManifest({ protocol: "v011", revision: 7, nscl: { generatedBy: "someone-else" } }),
        status: 400,
        code: "invalid_nscl",
        field: "generatedBy",
      },
      {
        name: "wrong revision 8",
        manifest: buildManifest({ protocol: "v011", revision: 7, nscl: { revision: 8 } }),
        status: 400,
        code: "invalid_nscl",
        field: "revision",
      },
      {
        name: "string revision",
        manifest: buildManifest({ protocol: "v011", revision: 7, nscl: { revision: "7" } }),
        status: 400,
        code: "invalid_nscl",
        field: "revision",
      },
      {
        name: "invalid generateDate",
        manifest: buildManifest({
          protocol: "v011",
          revision: 7,
          nsclText: JSON.stringify({
            filetype: "nscl/v0.11",
            namespace: "minecraft",
            generatedBy: "test-provider",
            generateDate: "not-a-date",
            revision: 7,
          }),
          utcDate: iso(T0),
        }),
        status: 400,
        code: "invalid_nscl",
        field: "generateDate",
      },
      {
        name: "non-object JSON document",
        manifest: buildManifest({
          protocol: "v011",
          revision: 7,
          nsclText: "[]",
          utcDate: iso(T0),
        }),
        status: 400,
        code: "invalid_nscl",
        field: "document",
      },
      {
        name: "missing filetype",
        manifest: buildManifest({
          protocol: "v011",
          revision: 7,
          nsclText: JSON.stringify({
            namespace: "minecraft",
            generatedBy: "test-provider",
            generateDate: iso(T0),
            revision: 7,
          }),
          utcDate: iso(T0),
        }),
        status: 400,
        code: "invalid_nscl",
        field: "filetype",
      },
    ];
    for (const c of cases) {
      const res = await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [c.manifest],
      });
      const error = expectError(res, c.status, c.code);
      expect(error.details, c.name).toMatchObject({ index: 0, bucket: "asxz-r2", protocol: "v011", field: c.field });
    }

    // Bad base64 / empty payloads / oversize payloads in manifests.
    const badBase64 = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [{ ...ready.manifests[0]!, nscl: "not base64!!" }],
      }),
      400,
      "invalid_base64",
    );
    expect(badBase64.details).toEqual({ index: 0, bucket: "asxz-r2", protocol: "v011" });
    const oversize = expectError(
      await h.post("/v1/locks/complete", {
        leaseId: ready.leaseId,
        revision: 7,
        manifests: [buildManifest({ protocol: "v011", revision: 7, nscl: { extra: { pad: "x".repeat(5000) } } })],
      }),
      413,
      "nscl_too_large",
    );
    expect(oversize.details).toMatchObject({ index: 0, bucket: "asxz-r2", protocol: "v011" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });
});

describe("POST /v1/locks/complete signing guards", () => {
  it("rejects completion when nothing has been signed for the lease", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const lease = await acquireOk(h, { triggerDigest: TRIGGER });
    const manifest = buildManifest({ protocol: "v011", revision: 7, nscl: { generateDate: iso(T0) } });
    const error = expectError(await completeViaApi(h, lease.leaseId, 7, [manifest]), 409, "not_signed");
    expect(error.details).toBeUndefined();
    expectNothingPublished(h, { leaseId: lease.leaseId, highestSigned: 6, signedRows: 0 });
  });

  it("requires a signature row for this lease even when the revision was signed under an earlier lease", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    // Simulate a reused revision: highest_signed_revision is still 7, but the
    // only signature rows belong to the previous lease.
    h.raw("DELETE FROM signature_log");
    const error = expectError(
      await completeViaApi(h, ready.leaseId, 7, ready.manifests),
      409,
      "not_signed",
    );
    expect(error.message).toContain("this lease");
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 0 });
  });
});

describe("POST /v1/locks/complete lease failures", () => {
  it("returns lease_lost for unknown, foreign and expired leases", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    const other = { token: "mf_token_other" } as const;
    // Register a second machine directly.
    h.raw(
      "INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at) VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, NULL)",
      "machine-id-2",
      "machine-b",
      sha256HexNode(other.token),
      "provider-b",
      "minecraft",
      JSON.stringify(["asxz-r2"]),
      "2026-01-01T00:00:00.000Z",
    );

    expectError(await h.post("/v1/locks/complete", { leaseId: "missing", revision: 7, manifests: [] }), 409, "lease_lost");
    expectError(
      await completeViaApi(h, ready.leaseId, 7, ready.manifests, { token: other.token }),
      409,
      "lease_lost",
    );
    const mismatch = expectError(
      await completeViaApi(h, ready.leaseId, 9, []),
      409,
      "revision_mismatch",
    );
    expect(mismatch.details).toEqual({ leaseRevision: 7, requestedRevision: 9 });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });

    advance(TTL_MS);
    expectError(
      await completeViaApi(h, ready.leaseId, 7, ready.manifests),
      409,
      "lease_lost",
    );
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });
});

describe("POST /v1/locks/complete R2 configuration", () => {
  it("returns 500 r2_binding_missing when a bucket has no R2_BINDINGS entry, without claiming", async () => {
    const backup = new FakeR2("MANIFESTS_BACKUP");
    const h = await createHarness({
      buckets: ["asxz-r2", "backup-r2"],
      allowedProtocols: "v011",
      extraBindings: { MANIFESTS_BACKUP: backup },
    });
    const ready = await readyToPublish(h);
    const error = expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 500, "r2_binding_missing");
    expect(error.details).toEqual({ bucket: "backup-r2" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 2 });
    expect(backup.puts).toHaveLength(0);
  });

  it("returns 500 r2_binding_missing when the named binding is not attached", async () => {
    const h = await createHarness({
      allowedProtocols: "v011",
      r2Bindings: JSON.stringify({ "asxz-r2": { binding: "NOPE", prefix: "" } }),
    });
    const ready = await readyToPublish(h);
    const error = expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 500, "r2_binding_missing");
    expect(error.details).toEqual({ bucket: "asxz-r2", binding: "NOPE" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });

  it("returns 500 r2_binding_missing when R2 is not bound at all", async () => {
    const h = await createHarness({ allowedProtocols: "v011", attachR2: false });
    const ready = await readyToPublish(h);
    const error = expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 500, "r2_binding_missing");
    expect(error.details).toEqual({ bucket: "asxz-r2", binding: "MANIFESTS" });
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });

  it("returns 500 invalid_configuration for a malformed R2_BINDINGS variable", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    // Config is parsed on every request, so corrupt the variable after signing.
    h.env.R2_BINDINGS = "not json";
    expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 500, "invalid_configuration");
    expectNothingPublished(h, { leaseId: ready.leaseId, signedRows: 1 });
  });
});

describe("POST /v1/locks/complete publication claims", () => {
  it("blocks concurrent completes with publish_in_progress while R2 writes are in flight", async () => {
    const h = await createHarness({ allowedProtocols: "v010,v011" });
    const ready = await readyToPublish(h);
    let nested: ApiResponse | undefined;
    h.r2.onPut = async (key) => {
      if (nested === undefined && key.endsWith("latest.json")) {
        nested = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
      }
    };
    const first = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    expect(first.status, first.text).toBe(200);
    expect(nested).toBeDefined();
    const nestedError = expectError(nested!, 409, "publish_in_progress");
    expect(nestedError.details).toEqual({ leaseId: ready.leaseId, revision: 7, claimedAt: iso(T0) });
    expect(h.r2.puts).toHaveLength(4);
    expect(h.revisionRow()).toMatchObject({ published_revision: 7, publish_claim_lease_id: null });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("handles two simultaneous complete requests without duplicate R2 writes", async () => {
    const h = await createHarness({ allowedProtocols: "v010,v011" });
    const ready = await readyToPublish(h);
    const [a, b] = await Promise.all([
      completeViaApi(h, ready.leaseId, 7, ready.manifests),
      completeViaApi(h, ready.leaseId, 7, ready.manifests),
    ]);
    const statuses = [a.status, b.status].sort((x, y) => x - y);
    expect(statuses[0]).toBe(200);
    for (const res of [a, b]) {
      if (res.status !== 200) {
        expect([409]).toContain(res.status);
        expect(["publish_in_progress", "busy", "lease_lost"]).toContain(res.json.error.code);
      } else {
        expect(res.json.completed).toBe(true);
      }
    }
    expect(h.r2.puts).toHaveLength(4);
    expect(h.r2.keys().sort()).toEqual([
      "v010/minecraft/latest.json",
      "v010/minecraft/latest.json.minisig",
      "v011/minecraft/latest.json",
      "v011/minecraft/latest.json.minisig",
    ]);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 7,
      last_trigger_digest: TRIGGER,
      publish_claim_lease_id: null,
    });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("retains the claim when an R2 put fails and blocks retries until an operator resets it", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    h.r2.failOn = (key) => key.endsWith(".minisig");
    const failed = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    const error = expectError(failed, 502, "r2_write_failed");
    expect(error.details).toEqual({
      bucket: "asxz-r2",
      protocol: "v011",
      object: "signature",
      key: "v011/minecraft/latest.json.minisig",
    });
    // The manifest pointer was already written; the signature was not.
    expect(h.r2.keys()).toEqual(["v011/minecraft/latest.json"]);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      highest_signed_revision: 7,
      last_trigger_digest: null,
      last_published_at: null,
      last_published_by: null,
      publish_claim_lease_id: ready.leaseId,
      publish_claim_revision: 7,
      publish_claim_at: T0,
    });
    expect(h.leaseRow(ready.leaseId)).toBeDefined();
    expect(h.signatureRows()).toHaveLength(1);

    // Retrying after the failure (even after lease expiry) hits the claim.
    h.r2.failOn = null;
    advance(TTL_MS);
    const retry = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    const retryError = expectError(retry, 409, "publish_in_progress");
    expect(retryError.details).toEqual({ leaseId: ready.leaseId, revision: 7, claimedAt: iso(T0) });
    expect(h.r2.puts).toHaveLength(1);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      publish_claim_lease_id: ready.leaseId,
      publish_claim_revision: 7,
    });
    expect(h.leaseRow(ready.leaseId)).toBeDefined();
  });

  it("blocks signing while a claim is stuck and keeps the claim after an R2 failure on the first put", async () => {
    const h = await createHarness({ allowedProtocols: "v012" });
    const ready = await readyToPublish(h);
    h.r2.failOn = (key) => key.endsWith(".7.minisig");
    const failed = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    const error = expectError(failed, 502, "r2_write_failed");
    expect(error.details).toEqual({
      bucket: "asxz-r2",
      protocol: "v012",
      object: "signature",
      key: "v012/minecraft/latest.json.7.minisig",
    });
    expect(h.r2.puts).toHaveLength(0);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      publish_claim_lease_id: ready.leaseId,
      publish_claim_revision: 7,
    });
    const signAgain = await signViaApi(h, ready.leaseId, 7, ready.items);
    expectError(signAgain, 409, "publish_in_progress");
    expect(h.signatureRows()).toHaveLength(1);
  });
});

describe("POST /v1/locks/complete recovery", () => {
  it("recovers after reset-claim with the same lease (retry succeeds)", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    h.r2.failOn = (key) => key.endsWith("latest.json");
    expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 502, "r2_write_failed");
    expect(h.r2.puts).toHaveLength(0);

    h.raw(
      "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = ? AND publish_claim_lease_id = ? AND publish_claim_revision = ?",
      h.namespace,
      ready.leaseId,
      7,
    );
    expect(h.revisionRow().publish_claim_lease_id).toBeNull();
    h.r2.failOn = null;
    const retried = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    expect(retried.status, retried.text).toBe(200);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 7,
      last_trigger_digest: TRIGGER,
      last_published_at: iso(T0),
      last_published_by: "test-provider",
      publish_claim_lease_id: null,
      publish_claim_revision: null,
      publish_claim_at: null,
    });
    expect(h.r2.keys()).toEqual(["v011/minecraft/latest.json", "v011/minecraft/latest.json.minisig"]);
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("recovers after reset-claim and lease expiry by reusing the reserved revision", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    h.r2.failOn = (key) => key.endsWith("latest.json");
    expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 502, "r2_write_failed");
    h.raw(
      "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = ?",
      h.namespace,
    );
    h.r2.failOn = null;
    advance(TTL_MS);

    const next = await acquireOk(h, { triggerDigest: digestOf("second-attempt") });
    expect(next.leaseId).not.toBe(ready.leaseId);
    expect(next.revision).toBe(7); // reserved revision reused, since 7 > published 6
    expect(h.leaseRows()).toHaveLength(1);

    const items = [makeSignItem({ protocol: "v011", revision: 7, generateDate: iso(T0) })];
    const sign = await signViaApi(h, next.leaseId, 7, items);
    expect(sign.status).toBe(200);
    const completed = await completeViaApi(h, next.leaseId, 7, manifestsFromSign(sign, items));
    expect(completed.status, completed.text).toBe(200);
    expect(completed.json.publishedRevision).toBe(7);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 7,
      highest_signed_revision: 7,
      last_trigger_digest: digestOf("second-attempt"),
      publish_claim_lease_id: null,
    });
    expect(h.signatureRows()).toHaveLength(2);
  });

  it("recovers after reset-claim, release and re-acquire by moving to the next revision", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const ready = await readyToPublish(h);
    h.r2.failOn = (key) => key.endsWith("latest.json");
    expectError(await completeViaApi(h, ready.leaseId, 7, ready.manifests), 502, "r2_write_failed");
    h.raw(
      "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = ?",
      h.namespace,
    );
    h.r2.failOn = null;

    const released = await h.post("/v1/locks/release", { leaseId: ready.leaseId });
    expect(released.status).toBe(200);
    expect(released.json).toEqual({ released: true });

    const next = await acquireOk(h, { triggerDigest: digestOf("next-revision") });
    expect(next.revision).toBe(8); // max(published 6, highest_signed 7) + 1

    const items = [makeSignItem({ protocol: "v011", revision: 8, generateDate: iso(T0) })];
    const sign = await signViaApi(h, next.leaseId, 8, items);
    expect(sign.status, sign.text).toBe(200);
    const completed = await completeViaApi(h, next.leaseId, 8, manifestsFromSign(sign, items));
    expect(completed.status, completed.text).toBe(200);
    expect(completed.json).toMatchObject({ completed: true, publishedRevision: 8, publishedAt: iso(T0) });
    expect(h.revisionRow()).toMatchObject({
      published_revision: 8,
      highest_signed_revision: 8,
      last_trigger_digest: digestOf("next-revision"),
    });
    expect(h.leaseRows()).toHaveLength(0);
  });
});

describe("POST /v1/locks/complete commit guards", () => {
  it("reports publish_commit_failed and retains the claim when the D1 commit does not land", async () => {
    let h!: Harness;
    let targetLeaseId = "";
    let fired = false;
    const hooks: D1Hooks = {
      beforeStatement: (info) => {
        if (!fired && info.sql.includes(CLAIM_COMMIT_MARKER) && info.sql.includes("SET published_revision = ?")) {
          fired = true;
          // Make the guarded UPDATE miss while the row still exists.
          h.raw(
            "UPDATE revisions SET publish_claim_lease_id = 'foreign-claim', publish_claim_revision = 7, publish_claim_at = ? WHERE namespace = ?",
            999,
            h.namespace,
          );
        }
      },
      afterStatement: (info) => {
        if (fired && info.sql.includes(CLAIM_COMMIT_MARKER) && info.sql.includes("SET published_revision = ?")) {
          // Put our claim back without publishing: simulates a lost commit guard
          // while this lease still owns the (uncommitted) claim.
          h.raw(
            "UPDATE revisions SET publish_claim_lease_id = ?, publish_claim_revision = 7, publish_claim_at = ? WHERE namespace = ?",
            targetLeaseId,
            T0,
            h.namespace,
          );
        }
      },
    };
    h = await createHarness({ allowedProtocols: "v011", hooks });
    const ready = await readyToPublish(h);
    targetLeaseId = ready.leaseId;
    const res = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    const error = expectError(res, 500, "publish_commit_failed");
    expect(error.details).toEqual({ leaseId: ready.leaseId, revision: 7 });
    expect(fired).toBe(true);
    expect(h.r2.puts).toHaveLength(2);
    // The claim is retained for operator recovery and nothing was published.
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      highest_signed_revision: 7,
      last_trigger_digest: null,
      last_published_at: null,
      last_published_by: null,
      publish_claim_lease_id: ready.leaseId,
      publish_claim_revision: 7,
      publish_claim_at: T0,
    });
    expect(h.leaseRow(ready.leaseId)).toBeDefined();
  });

  it("reports publish_claim_lost when the claim is cleared before the D1 commit", async () => {
    let h!: Harness;
    let fired = false;
    const hooks: D1Hooks = {
      beforeStatement: (info) => {
        if (!fired && info.sql.includes(CLAIM_COMMIT_MARKER) && info.sql.includes("SET published_revision = ?")) {
          fired = true;
          h.raw(
            "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = ?",
            h.namespace,
          );
        }
      },
    };
    h = await createHarness({ allowedProtocols: "v011", hooks });
    const ready = await readyToPublish(h);
    const res = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    const error = expectError(res, 409, "publish_claim_lost");
    expect(error.details).toEqual({ leaseId: ready.leaseId, revision: 7, activeClaim: null });
    expect(fired).toBe(true);
    expect(h.r2.puts).toHaveLength(2);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      publish_claim_lease_id: null,
      last_trigger_digest: null,
    });
    // The guarded lease delete did not run because the revision is not published.
    expect(h.leaseRow(ready.leaseId)).toBeDefined();
  });

  it("reports publish_claim_lost with the competing claim when another claim replaced ours", async () => {
    let h!: Harness;
    let fired = false;
    const hooks: D1Hooks = {
      beforeStatement: (info) => {
        if (!fired && info.sql.includes(CLAIM_COMMIT_MARKER) && info.sql.includes("SET published_revision = ?")) {
          fired = true;
          h.raw(
            "UPDATE revisions SET publish_claim_lease_id = 'other-lease', publish_claim_revision = 7, publish_claim_at = ? WHERE namespace = ?",
            4242,
            h.namespace,
          );
        }
      },
    };
    h = await createHarness({ allowedProtocols: "v011", hooks });
    const ready = await readyToPublish(h);
    const res = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    const error = expectError(res, 409, "publish_claim_lost");
    expect(error.details).toEqual({
      leaseId: ready.leaseId,
      revision: 7,
      activeClaim: { leaseId: "other-lease", revision: 7, claimedAt: iso(4242) },
    });
    // Another lease's claim protects the lease rows from being deleted.
    expect(h.leaseRow(ready.leaseId)).toBeDefined();
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      publish_claim_lease_id: "other-lease",
      publish_claim_revision: 7,
      publish_claim_at: 4242,
    });
  });

  it("returns success with the newer state when another completion published ahead of our commit", async () => {
    let h!: Harness;
    let fired = false;
    const hooks: D1Hooks = {
      beforeStatement: (info) => {
        if (!fired && info.sql.includes(CLAIM_COMMIT_MARKER) && info.sql.includes("SET published_revision = ?")) {
          fired = true;
          h.raw(
            "UPDATE revisions SET published_revision = 8, last_trigger_digest = ?, last_published_at = ?, last_published_by = 'other-provider', publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = ?",
            digestOf("other-trigger"),
            iso(T0 + 5000),
            h.namespace,
          );
        }
      },
    };
    h = await createHarness({ allowedProtocols: "v011", hooks });
    const ready = await readyToPublish(h);
    const res = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json).toEqual({
      completed: true,
      publishedRevision: 8,
      publishedAt: iso(T0 + 5000),
      publishedBy: "other-provider",
    });
    expect(fired).toBe(true);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 8,
      last_trigger_digest: digestOf("other-trigger"),
      last_published_by: "other-provider",
      publish_claim_lease_id: null,
    });
    // The guarded lease delete ran once the published revision reached 7.
    expect(h.leaseRow(ready.leaseId)).toBeNull();
  });

  it("still completes when the lease expires after the claim was taken", async () => {
    let h!: Harness;
    let targetLeaseId = "";
    let fired = false;
    const hooks: D1Hooks = {
      beforeStatement: (info) => {
        if (!fired && info.sql.includes(CLAIM_COMMIT_MARKER) && info.sql.includes("SET published_revision = ?")) {
          fired = true;
          h.raw("UPDATE leases SET expires_at = ? WHERE lease_id = ?", T0 - 1, targetLeaseId);
        }
      },
    };
    h = await createHarness({ allowedProtocols: "v011", hooks });
    const ready = await readyToPublish(h);
    targetLeaseId = ready.leaseId;
    const res = await completeViaApi(h, ready.leaseId, 7, ready.manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json.publishedRevision).toBe(7);
    expect(fired).toBe(true);
    expect(h.revisionRow()).toMatchObject({
      published_revision: 7,
      last_trigger_digest: TRIGGER,
      publish_claim_lease_id: null,
    });
    expect(h.leaseRows()).toHaveLength(0);
  });
});
