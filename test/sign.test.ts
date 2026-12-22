import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import nacl from "tweetnacl";
import { blake2b } from "blakejs";
import { verifyMinisig } from "../src/minisign";
import {
  T0,
  acquireOk,
  advance,
  base64,
  createHarness,
  digestOf,
  fromBase64,
  installClock,
  insertMachine,
  makeNsclText,
  makeSignItem,
  sha256HexNode,
  signViaApi,
  uninstallClock,
  type Harness,
  type HarnessOptions,
  type SignItem,
  type SignItemOptions,
} from "./helpers/worker";
import { TEST_KEY, TEST_KEY_2 } from "./helpers/env";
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

interface SignSetup {
  h: Harness;
  leaseId: string;
  revision: number;
}

async function setup(options: HarnessOptions = {}): Promise<SignSetup> {
  const h = await createHarness({ allowedProtocols: "v010,v011", ...options });
  const lease = await acquireOk(h, { triggerDigest: digestOf("sign-lease") });
  return { h, leaseId: lease.leaseId, revision: lease.revision };
}

function signItemFor(revision: number, overrides: Omit<SignItemOptions, "revision"> = {}): SignItem {
  return makeSignItem({ revision, protocol: "v011", generateDate: iso(T0), ...overrides });
}

function rawItem(protocol: string, text: string, bucket = "asxz-r2"): SignItem {
  return { bucket, protocol, nscl: base64(text) };
}

function docWithout(revision: number, field: string): string {
  const doc: Record<string, unknown> = {
    filetype: "nscl/v0.11",
    namespace: "minecraft",
    generatedBy: "test-provider",
    generateDate: iso(T0),
    revision,
  };
  delete doc[field];
  return JSON.stringify(doc);
}

function expectNoSignatureSideEffects(h: Harness): void {
  expect(h.signatureRows()).toHaveLength(0);
  expect(h.revisionRow()).toMatchObject({
    published_revision: 6,
    highest_signed_revision: 6,
    last_trigger_digest: null,
    last_published_at: null,
    last_published_by: null,
  });
}

describe("POST /v1/sign happy path", () => {
  it("signs multiple items in request order and records the audit log", async () => {
    const { h, leaseId } = await setup();
    const items: SignItem[] = [
      signItemFor(7, { protocol: "v011" }),
      signItemFor(7, { protocol: "v010" }),
    ];
    const res = await signViaApi(h, leaseId, 7, items);
    expect(res.status).toBe(200);
    expect(res.json.leaseId).toBe(leaseId);
    expect(res.json.revision).toBe(7);
    expect(res.json.signatures).toHaveLength(2);
    expect(res.json.signatures.map((s: any) => [s.bucket, s.protocol])).toEqual([
      ["asxz-r2", "v011"],
      ["asxz-r2", "v010"],
    ]);
    expect(Object.keys(res.json.signatures[0]).sort()).toEqual(["bucket", "minisig", "protocol"]);

    for (let i = 0; i < items.length; i++) {
      const item = items[i]!;
      const minisig = res.json.signatures[i].minisig as string;
      const filetype = item.protocol === "v011" ? "nscl/v0.11" : "nscl/v0.10";
      const lines = minisig.split("\n");
      expect(lines).toHaveLength(5); // 4 lines, each terminated with \n
      expect(lines[4]).toBe("");
      expect(lines[0]).toBe(`untrusted comment: signature from test-provider for bucket asxz-r2 (${filetype})`);
      expect(lines[2]).toBe(
        `trusted comment: namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:${item.protocol} bucket:asxz-r2`,
      );
      expect(minisig.endsWith("\n")).toBe(true);
      expect(minisig.includes("\r")).toBe(false);

      // Structure: "ED" || keynum(8) || Ed25519 signature(64)
      const signatureBinary = fromBase64(lines[1]!);
      expect(signatureBinary).toHaveLength(74);
      expect(signatureBinary[0]).toBe(0x45);
      expect(signatureBinary[1]).toBe(0x44);
      expect(Array.from(signatureBinary.slice(2, 10))).toEqual(Array.from(TEST_KEY.keynum));
      const sig64 = signatureBinary.slice(10);
      const globalSig = fromBase64(lines[3]!);
      expect(globalSig).toHaveLength(64);

      // Independent verification with tweetnacl/blakejs directly.
      const bytes = fromBase64(item.nscl);
      expect(nacl.sign.detached.verify(blake2b(bytes, undefined, 64), sig64, TEST_KEY.keyPair.publicKey)).toBe(true);
      const trustedBody = lines[2]!.slice("trusted comment: ".length);
      const globalMessage = new Uint8Array(64 + trustedBody.length);
      globalMessage.set(sig64, 0);
      globalMessage.set(new TextEncoder().encode(trustedBody), 64);
      expect(nacl.sign.detached.verify(globalMessage, globalSig, TEST_KEY.keyPair.publicKey)).toBe(true);

      // The Worker's own verifier agrees.
      const verified = verifyMinisig(TEST_KEY.publicKeyString, bytes, minisig);
      expect(verified.untrustedComment).toBe(lines[0]!.slice("untrusted comment: ".length));
      expect(verified.trustedComment).toBe(trustedBody);
      expect(verified.keyIdHex).toBe(Buffer.from(TEST_KEY.keynum).toString("hex"));
    }

    // highest_signed_revision raised; published state untouched.
    expect(h.revisionRow()).toMatchObject({
      published_revision: 6,
      highest_signed_revision: 7,
      last_trigger_digest: null,
      last_published_at: null,
      last_published_by: null,
      publish_claim_lease_id: null,
    });

    const rows = h.signatureRows();
    expect(rows).toHaveLength(2);
    rows.forEach((row, i) => {
      const item = items[i]!;
      expect(row).toMatchObject({
        signed_at: iso(T0),
        machine_id: h.machineId,
        generated_by: "test-provider",
        namespace: "minecraft",
        revision: 7,
        generate_date: "2026-12-22T10:00:00Z",
        lease_id: leaseId,
        bucket: "asxz-r2",
        protocol: item.protocol,
        nscl_sha256: sha256HexNode(fromBase64(item.nscl)),
        success: 1,
      });
      expect(row.nscl_sha256).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  it("signs the exact decoded bytes and normalizes fractional/offset dates to UTC seconds", async () => {
    const { h, leaseId } = await setup();
    // Deliberately unusual formatting, field order, extra fields and trailing newline.
    const nsclText =
      '{\n  "revision": 7,\n  "generateDate": "2026-12-22T18:00:00.987654+08:00",\n  "extra": [1, 2, 3],\n' +
      '  "namespace": "minecraft",\n  "generatedBy": "test-provider",\n  "filetype": "nscl/v0.11"\n}\n';
    const item = rawItem("v011", nsclText);
    const res = await signViaApi(h, leaseId, 7, [item]);
    expect(res.status).toBe(200);
    const minisig = res.json.signatures[0].minisig as string;
    const lines = minisig.split("\n");
    expect(lines[2]).toBe(
      "trusted comment: namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2",
    );
    const bytes = new TextEncoder().encode(nsclText);
    expect(fromBase64(item.nscl)).toEqual(bytes);
    expect(verifyMinisig(TEST_KEY.publicKeyString, bytes, minisig).trustedComment).toBe(lines[2]!.slice(17));
    expect(h.signatureRows()[0]).toMatchObject({
      nscl_sha256: sha256HexNode(bytes),
      generate_date: "2026-12-22T10:00:00Z",
    });
    // Re-serializing the JSON would change those bytes, so the sha256 proves raw bytes were used.
    expect(sha256HexNode(JSON.stringify(JSON.parse(nsclText)))).not.toBe(sha256HexNode(bytes));
  });

  it("truncates fractional seconds instead of rounding the trusted comment date", async () => {
    const { h, leaseId } = await setup();
    const item = signItemFor(7, { generateDate: "2026-12-22T09:59:59.999Z" });
    const res = await signViaApi(h, leaseId, 7, [item]);
    expect(res.status).toBe(200);
    expect(res.json.signatures[0].minisig).toContain(" date:2026-12-22T09:59:59Z ");
  });

  it("accepts lowercase t/z RFC3339 timestamps like Go's time.RFC3339", async () => {
    const { h, leaseId } = await setup();
    const item = signItemFor(7, { generateDate: "2026-12-22t10:00:00.500z" });
    const res = await signViaApi(h, leaseId, 7, [item]);
    expect(res.status).toBe(200);
    expect(res.json.signatures[0].minisig).toContain(" date:2026-12-22T10:00:00Z ");
  });

  it("signs a v012 (nscl/v0.12) item when v012 is allowed", async () => {
    const { h, leaseId } = await setup({ allowedProtocols: "v012" });
    const item = signItemFor(7, { protocol: "v012", filetype: "nscl/v0.12", generateDate: iso(T0) });
    const res = await signViaApi(h, leaseId, 7, [item]);
    expect(res.status).toBe(200);
    const minisig = res.json.signatures[0].minisig as string;
    expect(minisig).toContain("(nscl/v0.12)\n");
    expect(minisig).toContain(" protocol:v012 bucket:asxz-r2\n");
    expect(verifyMinisig(TEST_KEY.publicKeyString, fromBase64(item.nscl), minisig).trustedComment).toBe(
      "namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v012 bucket:asxz-r2",
    );
  });

  it("allows multiple sign calls under one lease and keeps highest_signed monotonic", async () => {
    const { h, leaseId } = await setup();
    const first = await signViaApi(h, leaseId, 7, [signItemFor(7, { protocol: "v011" })]);
    expect(first.status).toBe(200);
    const second = await signViaApi(h, leaseId, 7, [signItemFor(7, { protocol: "v010" })]);
    expect(second.status).toBe(200);
    expect(h.signatureRows()).toHaveLength(2);
    expect(h.revisionRow()).toMatchObject({ highest_signed_revision: 7, published_revision: 6 });

    // A pre-existing higher highest_signed_revision is never lowered.
    const { h: h2, leaseId: leaseId2 } = await setup();
    h2.raw("UPDATE revisions SET highest_signed_revision = 9 WHERE namespace = ?", h2.namespace);
    const res = await signViaApi(h2, leaseId2, 7, [signItemFor(7)]);
    expect(res.status).toBe(200);
    expect(h2.revisionRow().highest_signed_revision).toBe(9);
  });
});

describe("POST /v1/sign request validation", () => {
  it("rejects malformed bodies and missing/invalid top-level fields", async () => {
    const { h, leaseId } = await setup();
    expectError(await h.call("POST", "/v1/sign", { rawBody: "{oops" }), 400, "invalid_json");
    expectError(await h.post("/v1/sign", []), 400, "invalid_json");
    expectError(await h.post("/v1/sign", "str"), 400, "invalid_json");

    for (const field of ["leaseId", "revision", "items"]) {
      const body: Record<string, unknown> = { leaseId, revision: 7, items: [] };
      delete body[field];
      const error = expectError(await h.post("/v1/sign", body), 400, "invalid_request");
      expect(error.details).toEqual({ field });
    }
    for (const revision of [0, -1, 1.5, "7", null, true]) {
      const error = expectError(await h.post("/v1/sign", { leaseId, revision, items: [] }), 400, "invalid_request");
      expect(error.details).toEqual({ field: "revision" });
    }
    expectError(await h.post("/v1/sign", { leaseId, revision: 7, items: {} }), 400, "invalid_request");
    expectError(await h.post("/v1/sign", { leaseId, revision: 7 }), 400, "invalid_request");
    expectError(await h.post("/v1/sign", { leaseId: 123, revision: 7, items: [] }), 400, "invalid_request");
    expectNoSignatureSideEffects(h);
  });

  it("validates the item count against MAX_ITEMS and rejects empty items", async () => {
    const { h, leaseId } = await setup({ maxItems: "1" });
    const emptyError = expectError(await h.post("/v1/sign", { leaseId, revision: 7, items: [] }), 400, "invalid_request");
    expect(emptyError.details).toMatchObject({ field: "items", maxItems: 1 });
    const two = [signItemFor(7, { protocol: "v011" }), signItemFor(7, { protocol: "v010" })];
    const tooMany = expectError(await h.post("/v1/sign", { leaseId, revision: 7, items: two }), 400, "invalid_request");
    expect(tooMany.details).toMatchObject({ field: "items", maxItems: 1 });
    expectNoSignatureSideEffects(h);
  });

  it("rejects malformed item shapes with 400 invalid_request", async () => {
    const { h, leaseId } = await setup();
    const valid = signItemFor(7);
    const cases: Array<{ item: unknown; details: Record<string, unknown> }> = [
      { item: null, details: { index: 0 } },
      { item: "nope", details: { index: 0 } },
      { item: { ...valid, bucket: "" }, details: { index: 0, field: "bucket" } },
      { item: { ...valid, bucket: 7 }, details: { index: 0, field: "bucket" } },
      { item: { ...valid, bucket: "bad\nbucket" }, details: { index: 0, field: "bucket" } },
      { item: { ...valid, protocol: "" }, details: { index: 0, field: "protocol" } },
      { item: { ...valid, protocol: null }, details: { index: 0, field: "protocol" } },
      { item: { ...valid, nscl: 123 }, details: { index: 0, field: "nscl" } },
    ];
    for (const c of cases) {
      const res = await h.post("/v1/sign", { leaseId, revision: 7, items: [c.item] });
      const error = expectError(res, 400, "invalid_request");
      expect(error.details).toMatchObject(c.details);
    }
    // Errors on later items report the right index.
    const secondBad = await h.post("/v1/sign", { leaseId, revision: 7, items: [valid, { ...valid, protocol: 5 }] });
    expect(expectError(secondBad, 400, "invalid_request").details).toMatchObject({ index: 1, field: "protocol" });
    expectNoSignatureSideEffects(h);
  });

  it("rejects buckets not assigned to the machine (403) and disallowed protocols (400)", async () => {
    const { h, leaseId } = await setup();
    const badBucket = await signViaApi(h, leaseId, 7, [signItemFor(7, { bucket: "backup-r2" })]);
    const bucketError = expectError(badBucket, 403, "bucket_not_allowed");
    expect(bucketError.details).toEqual({ index: 0, bucket: "backup-r2" });

    for (const protocol of ["v999", "v012", "V011", "v011 ", ""]) {
      const item = signItemFor(7, { protocol });
      const res = await signViaApi(h, leaseId, 7, [item]);
      if (protocol === "") {
        expectError(res, 400, "invalid_request");
      } else {
        const error = expectError(res, 400, "protocol_not_allowed");
        expect(error.details).toEqual({ index: 0, protocol });
      }
    }
    expectNoSignatureSideEffects(h);
  });

  it("rejects duplicate bucket+protocol pairs", async () => {
    const { h, leaseId } = await setup();
    const first = signItemFor(7, { protocol: "v011" });
    const second = signItemFor(7, { protocol: "v011", generateDate: iso(T0 - 1000) });
    const res = await signViaApi(h, leaseId, 7, [first, second]);
    const error = expectError(res, 400, "duplicate_item");
    expect(error.details).toEqual({ index: 1, bucket: "asxz-r2", protocol: "v011" });
    expectNoSignatureSideEffects(h);
  });

  it("rejects non-standard base64 and empty payloads", async () => {
    const { h, leaseId } = await setup();
    const badValues = [
      "not base64!!",
      "abc",
      "ab-_",
      "aGVs bG8=",
      "aGVsbG8", // missing padding
      "aGVsbG8==",
      "==== ",
      "aGVsbG8=\n",
    ];
    for (const nscl of badValues) {
      const res = await signViaApi(h, leaseId, 7, [{ bucket: "asxz-r2", protocol: "v011", nscl }]);
      const error = expectError(res, 400, "invalid_base64");
      expect(error.details).toEqual({ index: 0, bucket: "asxz-r2", protocol: "v011" });
    }
    // Empty base64 decodes to zero bytes: valid base64, invalid JSON document.
    const empty = await signViaApi(h, leaseId, 7, [{ bucket: "asxz-r2", protocol: "v011", nscl: "" }]);
    expect(expectError(empty, 400, "invalid_nscl").details).toMatchObject({ field: "document" });
    expectNoSignatureSideEffects(h);
  });

  it("rejects oversized NSCL payloads with 413 and accepts the exact limit", async () => {
    const base = makeNsclText({ revision: 7, protocol: "v011", generateDate: iso(T0) });
    const exact = base + " ".repeat(20);
    const limit = new TextEncoder().encode(exact).length;
    const { h, leaseId } = await setup({ maxNsclBytes: String(limit) });
    const okItem = rawItem("v011", exact);
    expect((await signViaApi(h, leaseId, 7, [okItem])).status).toBe(200);

    const { h: h2, leaseId: leaseId2 } = await setup({ maxNsclBytes: String(limit - 1) });
    const res = await signViaApi(h2, leaseId2, 7, [okItem]);
    const error = expectError(res, 413, "nscl_too_large");
    expect(error.details).toMatchObject({ index: 0, bucket: "asxz-r2", protocol: "v011", maxBytes: limit - 1 });
    expect(error.details.size).toBeGreaterThan(limit - 1);
    expectNoSignatureSideEffects(h2);
  });
});

describe("POST /v1/sign NSCL content validation", () => {
  it("rejects non-object JSON documents", async () => {
    const { h, leaseId } = await setup();
    for (const text of ["not json", "", "[1,2]", "null", '"string"', "7"]) {
      const res = await signViaApi(h, leaseId, 7, [rawItem("v011", text)]);
      const error = expectError(res, 400, "invalid_nscl");
      expect(error.details).toMatchObject({ index: 0, bucket: "asxz-r2", protocol: "v011", field: "document" });
    }
    expectNoSignatureSideEffects(h);
  });

  it("rejects missing or non-string required fields and non-integer revisions", async () => {
    const { h, leaseId } = await setup();
    const cases: Array<{ name: string; text: string; field: string }> = [
      ...["filetype", "namespace", "generatedBy", "generateDate", "revision"].map((field) => ({
        name: `missing ${field}`,
        text: docWithout(7, field),
        field,
      })),
      { name: "filetype number", text: JSON.stringify({ filetype: 11, namespace: "minecraft", generatedBy: "test-provider", generateDate: iso(T0), revision: 7 }), field: "filetype" },
      { name: "namespace null", text: JSON.stringify({ filetype: "nscl/v0.11", namespace: null, generatedBy: "test-provider", generateDate: iso(T0), revision: 7 }), field: "namespace" },
      { name: "generatedBy array", text: JSON.stringify({ filetype: "nscl/v0.11", namespace: "minecraft", generatedBy: ["x"], generateDate: iso(T0), revision: 7 }), field: "generatedBy" },
      { name: "generateDate number", text: JSON.stringify({ filetype: "nscl/v0.11", namespace: "minecraft", generatedBy: "test-provider", generateDate: 123, revision: 7 }), field: "generateDate" },
      { name: "revision string", text: JSON.stringify({ filetype: "nscl/v0.11", namespace: "minecraft", generatedBy: "test-provider", generateDate: iso(T0), revision: "7" }), field: "revision" },
      { name: "revision float", text: JSON.stringify({ filetype: "nscl/v0.11", namespace: "minecraft", generatedBy: "test-provider", generateDate: iso(T0), revision: 7.5 }), field: "revision" },
      { name: "revision bool", text: JSON.stringify({ filetype: "nscl/v0.11", namespace: "minecraft", generatedBy: "test-provider", generateDate: iso(T0), revision: true }), field: "revision" },
    ];
    for (const c of cases) {
      const res = await signViaApi(h, leaseId, 7, [rawItem("v011", c.text)]);
      const error = expectError(res, 400, "invalid_nscl");
      expect(error.details, c.name).toMatchObject({ index: 0, field: c.field });
    }
    expectNoSignatureSideEffects(h);
  });

  it("rejects mismatched filetype, namespace, generatedBy and revision", async () => {
    const { h, leaseId } = await setup();
    const cases: Array<{ name: string; item: SignItem; field: string }> = [
      { name: "v010 filetype under v011", item: signItemFor(7, { filetype: "nscl/v0.10" }), field: "filetype" },
      { name: "v011 filetype under v010", item: signItemFor(7, { protocol: "v010", filetype: "nscl/v0.11" }), field: "filetype" },
      { name: "v012 filetype under v011", item: signItemFor(7, { filetype: "nscl/v0.12" }), field: "filetype" },
      { name: "empty filetype", item: signItemFor(7, { filetype: "" }), field: "filetype" },
      { name: "wrong namespace", item: signItemFor(7, { namespace: "other" }), field: "namespace" },
      { name: "empty namespace", item: signItemFor(7, { namespace: "" }), field: "namespace" },
      { name: "wrong generatedBy", item: signItemFor(7, { generatedBy: "someone-else" }), field: "generatedBy" },
      { name: "empty generatedBy", item: signItemFor(7, { generatedBy: "" }), field: "generatedBy" },
      { name: "revision 6", item: signItemFor(6), field: "revision" },
      { name: "revision 8", item: signItemFor(8), field: "revision" },
      { name: "revision 0", item: signItemFor(0), field: "revision" },
    ];
    for (const c of cases) {
      const res = await signViaApi(h, leaseId, 7, [c.item]);
      const error = expectError(res, 400, "invalid_nscl");
      expect(error.details, c.name).toMatchObject({ index: 0, field: c.field });
    }
    expectNoSignatureSideEffects(h);
  });

  it("rejects invalid RFC3339 generateDate formats", async () => {
    const { h, leaseId } = await setup({ maxClockSkewSeconds: "100000000" });
    const bad = [
      "",
      "not-a-date",
      "2026-12-22 10:00:00Z",
      "2026-12-22T10:00:00",
      "2026-12-22",
      "2026-02-30T10:00:00Z",
      "2026-13-01T10:00:00Z",
      "2026-12-22T24:00:00Z",
      "2026-12-22T10:60:00Z",
      "2026-12-22T10:00:60Z",
      "2026-12-22T10:00:00+24:00",
      "2026-12-22T10:00:00+08:60",
      "2026-12-22T10:00:00+0800",
      "2026-12-22T10:00:00.Z",
    ];
    for (const generateDate of bad) {
      const res = await signViaApi(h, leaseId, 7, [signItemFor(7, { generateDate })]);
      const error = expectError(res, 400, "invalid_nscl");
      expect(error.details, generateDate).toMatchObject({ index: 0, field: "generateDate" });
    }
    expectNoSignatureSideEffects(h);
  });

  it("enforces the clock skew window inclusive of the boundary", async () => {
    const { h, leaseId } = await setup();
    const accepted = [
      iso(T0 - 900_000),
      iso(T0 + 900_000),
      new Date(T0 - 900_000 + 1).toISOString(), // .001 after the edge? T0-899999 => inside
    ];
    for (const generateDate of accepted) {
      const res = await signViaApi(h, leaseId, 7, [signItemFor(7, { generateDate })]);
      expect(res.status, generateDate).toBe(200);
    }
    const rejected = [
      iso(T0 - 900_001),
      iso(T0 + 900_001),
      "2026-12-22T09:44:59.999Z", // 900.001s before T0
      "2026-12-22T10:15:00.001Z", // 900.001s after T0
    ];
    for (const generateDate of rejected) {
      const res = await signViaApi(h, leaseId, 7, [signItemFor(7, { generateDate })]);
      const error = expectError(res, 400, "invalid_nscl");
      expect(error.details, generateDate).toMatchObject({ index: 0, field: "generateDate" });
      expect(error.details.reason).toContain("clock skew");
    }
  });

  it("respects a custom MAX_CLOCK_SKEW_SECONDS", async () => {
    const { h, leaseId } = await setup({ maxClockSkewSeconds: "10" });
    expect((await signViaApi(h, leaseId, 7, [signItemFor(7, { generateDate: iso(T0 - 10_000) })])).status).toBe(200);
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7, { generateDate: iso(T0 - 11_000) })]);
    expect(expectError(res, 400, "invalid_nscl").details.reason).toContain("clock skew of 10 seconds");
  });
});

describe("POST /v1/sign lease, claim and race failures", () => {
  it("returns lease_lost for unknown leases and other machines' leases", async () => {
    const { h, leaseId } = await setup();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    expectError(await signViaApi(h, "missing-lease", 7, [signItemFor(7)]), 409, "lease_lost");
    const foreign = await signViaApi(h, leaseId, 7, [signItemFor(7)], { token: other.token });
    expectError(foreign, 409, "lease_lost");
    expectNoSignatureSideEffects(h);
  });

  it("returns lease_lost for an expired lease and writes nothing", async () => {
    const { h, leaseId } = await setup();
    advance(TTL_MS);
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
    expectError(res, 409, "lease_lost");
    expectNoSignatureSideEffects(h);
  });

  it("returns revision_mismatch when the requested revision differs from the lease", async () => {
    const { h, leaseId } = await setup();
    for (const revision of [6, 8, 99]) {
      const res = await signViaApi(h, leaseId, revision, [signItemFor(7)]);
      const error = expectError(res, 409, "revision_mismatch");
      expect(error.details).toEqual({ leaseRevision: 7, requestedRevision: revision });
    }
    // Lease/revision checks happen before item validation.
    expectError(await signViaApi(h, leaseId, 8, []), 409, "revision_mismatch");
    expectNoSignatureSideEffects(h);
  });

  it("rejects signing while a publish claim is active", async () => {
    const { h, leaseId } = await setup();
    h.raw(
      "UPDATE revisions SET publish_claim_lease_id = ?, publish_claim_revision = 7, publish_claim_at = ? WHERE namespace = ?",
      leaseId,
      1234,
      h.namespace,
    );
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
    const error = expectError(res, 409, "publish_in_progress");
    expect(error.details).toEqual({ leaseId, revision: 7, claimedAt: iso(1234) });
    // Claim check comes before revision mismatch and item validation.
    expectError(await signViaApi(h, leaseId, 8, []), 409, "publish_in_progress");
    expectNoSignatureSideEffects(h);
  });

  it("returns lease_lost and writes nothing when a lease expires before the batch", async () => {
    const { h, leaseId } = await setup();
    let injected = false;
    h.d1.hooks.beforeStatement = (info) => {
      if (!injected && info.sql.includes("UPDATE revisions SET highest_signed_revision")) {
        injected = true;
        h.raw("UPDATE leases SET expires_at = ? WHERE lease_id = ?", T0 - 1, leaseId);
      }
    };
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
    expect(injected).toBe(true);
    expectError(res, 409, "lease_lost");
    expectNoSignatureSideEffects(h);
    expect(h.leaseRow(leaseId)!.expires_at).toBe(T0 - 1);
  });

  it("returns lease_lost and writes nothing when the lease is deleted before the batch", async () => {
    const { h, leaseId } = await setup();
    let injected = false;
    h.d1.hooks.beforeStatement = (info) => {
      if (!injected && info.sql.includes("UPDATE revisions SET highest_signed_revision")) {
        injected = true;
        h.raw("DELETE FROM leases WHERE lease_id = ?", leaseId);
      }
    };
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
    expectError(res, 409, "lease_lost");
    expectNoSignatureSideEffects(h);
  });

  it("returns publish_in_progress and writes nothing when a claim appears before the batch", async () => {
    const { h, leaseId } = await setup();
    let injected = false;
    h.d1.hooks.beforeStatement = (info) => {
      if (!injected && info.sql.includes("UPDATE revisions SET highest_signed_revision")) {
        injected = true;
        h.raw(
          "UPDATE revisions SET publish_claim_lease_id = 'other-lease', publish_claim_revision = 7, publish_claim_at = ? WHERE namespace = ?",
          555,
          h.namespace,
        );
      }
    };
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
    const error = expectError(res, 409, "publish_in_progress");
    expect(error.details).toEqual({ leaseId: "other-lease", revision: 7, claimedAt: iso(555) });
    expectNoSignatureSideEffects(h);
  });

  it("rolls back the whole batch when a D1 statement fails (no partial log rows)", async () => {
    const { h, leaseId } = await setup();
    h.d1.hooks.beforeStatement = (info) => {
      if (info.inBatch && info.sql.includes("INSERT INTO signature_log")) {
        throw new Error("simulated D1 failure");
      }
    };
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7, { protocol: "v011" }), signItemFor(7, { protocol: "v010" })]);
    expectError(res, 500, "internal_error");
    expectNoSignatureSideEffects(h);
  });
});

describe("POST /v1/sign signing key failures", () => {
  function corruptPrivateKey(mutate: (raw: Uint8Array) => void): string {
    const raw = new Uint8Array(TEST_KEY.raw);
    mutate(raw);
    return Buffer.from(raw).toString("base64");
  }

  it("returns 500 signing_unavailable when the secret is missing", async () => {
    const { h, leaseId } = await setup({ privateKey: "" });
    const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
    expectError(res, 500, "signing_unavailable");
    expectNoSignatureSideEffects(h);

    const { h: h2, leaseId: leaseId2 } = await setup();
    delete h2.env.MINISIGN_PRIVATE_KEY;
    expectError(await signViaApi(h2, leaseId2, 7, [signItemFor(7)]), 500, "signing_unavailable");
    expectNoSignatureSideEffects(h2);
  });

  it("returns 500 signing_unavailable for wrong, corrupted, encrypted or mismatched keys", async () => {
    const variants: Array<{ name: string; options: HarnessOptions }> = [
      {
        name: "wrong key pair",
        options: { privateKey: TEST_KEY_2.privateKeyB64 },
      },
      {
        name: "checksum corruption",
        options: { privateKey: corruptPrivateKey((raw) => (raw[157] ^= 0x01)) },
      },
      {
        name: "encrypted kdf",
        options: { privateKey: corruptPrivateKey((raw) => (raw[2] = 0x53)) }, // "Sc" (scrypt)
      },
      {
        name: "truncated",
        options: { privateKey: base64("short") },
      },
      {
        name: "not base64",
        options: { privateKey: "@@@not-base64@@@" },
      },
      {
        name: "pinned public key mismatch",
        options: { publicKey: TEST_KEY_2.publicKeyString },
      },
      {
        name: "malformed pinned public key",
        options: { publicKey: "definitely not a public key" },
      },
    ];
    for (const variant of variants) {
      const { h, leaseId } = await setup(variant.options);
      const res = await signViaApi(h, leaseId, 7, [signItemFor(7)]);
      const error = expectError(res, 500, "signing_unavailable");
      expect(error.details, variant.name).toBeUndefined();
      expect(res.text, variant.name).not.toContain(TEST_KEY.privateKeyB64);
      expect(res.text, variant.name).not.toContain(TEST_KEY_2.privateKeyB64);
      expect(res.text, variant.name).not.toMatch(/checksum|corrupted|passphrase|keynum|seed/i);
      expectNoSignatureSideEffects(h);
    }
  });
});
