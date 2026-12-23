import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  T0,
  acquireOk,
  base64,
  completeViaApi,
  createHarness,
  digestOf,
  installClock,
  makeSignItem,
  manifestsFromSign,
  signViaApi,
  uninstallClock,
  type ApiResponse,
  type Harness,
} from "./helpers/worker";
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

const iso = (ms: number) => new Date(ms).toISOString();
const INDEX_HASH = "a".repeat(64);
const TORRENT_HASH = "b".repeat(64);
const DIRECT_FILE_HASH = "c".repeat(64);
const INDEX_PAYLOAD = base64(JSON.stringify({ raw_kv: {} }));

type Doc = Record<string, any>;

function validV012(overrides: Doc = {}): Doc {
  return {
    filetype: "nscl/v0.12",
    namespace: "minecraft",
    generatedBy: "test-provider",
    generateDate: iso(T0),
    revision: 7,
    nsci: `sha256:${INDEX_HASH}`,
    assets: {
      torrents: {},
      direct_file: {
        [INDEX_HASH]: { delivery: { integrated: { payload: INDEX_PAYLOAD } } },
      },
    },
    ...overrides,
  };
}

function torrentEntry(hash = TORRENT_HASH): Doc {
  return {
    delivery: {
      url: [`https://cdn.example.com/torrents/${hash}.torrent`],
      magnetic: `magnet:?xt=urn:btmh:1220${hash}&dn=test&tr=https://tracker.example/announce`,
    },
  };
}

async function setup(options: Parameters<typeof createHarness>[0] = {}): Promise<{
  h: Harness;
  leaseId: string;
  revision: number;
}> {
  const h = await createHarness({ allowedProtocols: "v012", ...options });
  const lease = await acquireOk(h, { triggerDigest: digestOf("v012-lease") });
  return { h, leaseId: lease.leaseId, revision: lease.revision };
}

function signText(h: Harness, leaseId: string, revision: number, text: string, protocol = "v012"): Promise<ApiResponse> {
  return signViaApi(h, leaseId, revision, [{ bucket: "asxz-r2", protocol, nscl: base64(text) }]);
}

function signDoc(h: Harness, leaseId: string, revision: number, doc: Doc): Promise<ApiResponse> {
  return signText(h, leaseId, revision, JSON.stringify(doc));
}

function expectNsclError(
  res: ApiResponse,
  field: string | RegExp,
  reason?: RegExp,
  details: Record<string, unknown> = {},
): void {
  const error = expectError(res, 400, "invalid_nscl");
  expect(error.details).toMatchObject({ index: 0, bucket: "asxz-r2", protocol: "v012", ...details });
  if (typeof field === "string") expect(error.details.field).toBe(field);
  else expect(error.details.field).toMatch(field);
  if (reason) expect(error.details.reason).toMatch(reason);
}

describe("v0.12 revision lexical validation", () => {
  it("accepts a normal JSON integer revision (including whitespace around the literal)", async () => {
    const { h, leaseId, revision } = await setup();
    const res = await signDoc(h, leaseId, revision, validV012());
    expect(res.status, res.text).toBe(200);
    expect(res.json.signatures[0].minisig).toContain(" protocol:v012 bucket:asxz-r2\n");

    const spaced = JSON.stringify(validV012()).replace('"revision":7', '"revision": 7');
    expect(spaced).not.toBe(JSON.stringify(validV012()));
    const res2 = await signText(h, leaseId, revision, spaced);
    expect(res2.status, res2.text).toBe(200);
  });

  it.each([
    ["negative integer", '"revision":-1', /shortest decimal/],
    ["negative zero", '"revision":-0', /shortest decimal/],
    ["decimal fraction", '"revision":7.0', /shortest decimal/],
    ["decimal exponent", '"revision":7e0', /shortest decimal/],
    ["equivalent exponent", '"revision":1e2', /shortest decimal/],
    ["string", '"revision":"7"', /shortest decimal/],
    ["null", '"revision":null', /shortest decimal/],
    ["float", '"revision":7.5', /shortest decimal/],
    ["boolean", '"revision":true', /shortest decimal/],
  ])("rejects %s revision", async (_name, replacement, reason) => {
    const { h, leaseId, revision } = await setup();
    const text = JSON.stringify(validV012()).replace('"revision":7', replacement);
    const res = await signText(h, leaseId, revision, text);
    expectNsclError(res, "revision", reason);
    expect(h.signatureRows()).toHaveLength(0);
  });

  it("rejects missing, duplicate, unsafe, and mismatched revisions", async () => {
    const { h, leaseId, revision } = await setup();

    const missing = validV012();
    delete missing.revision;
    expectNsclError(
      await signDoc(h, leaseId, revision, missing),
      "revision",
      /required|integer/,
    );

    const base = JSON.stringify(validV012());
    const duplicate = base.replace('"revision":7,', '"revision":7,"revision":7,');
    expect(duplicate).not.toBe(base);
    expectNsclError(await signText(h, leaseId, revision, duplicate), "revision", /exactly once/);

    const unsafe = base.replace('"revision":7', '"revision":9007199254740992');
    expectNsclError(await signText(h, leaseId, revision, unsafe), "revision", /safe integer/);

    const mismatched = JSON.stringify(validV012({ revision: 8 }));
    expectNsclError(await signText(h, leaseId, revision, mismatched), "revision", /lease revision/);
    expect(h.signatureRows()).toHaveLength(0);
  });
});

describe("v0.12 nsci and assets validation", () => {
  it("accepts valid torrent and direct_file entries with url/integrated/magnetic", async () => {
    const { h, leaseId, revision } = await setup();
    const doc = validV012({
      web_seed_mirrors: {
        "piston-data.mojang.com": [{ to: ["https://mirror.example"] }],
      },
    });
    doc.assets.torrents[TORRENT_HASH] = torrentEntry();
    doc.assets.direct_file[INDEX_HASH] = {
      delivery: {
        integrated: { payload: INDEX_PAYLOAD },
        url: ["${PROVIDER_URL}/files/${NAMESPACE}/${REVISION}/index.json?token=abc"],
      },
      size: 0,
    };
    doc.assets.direct_file[DIRECT_FILE_HASH] = {
      delivery: { url: ["https://cdn.example.com/files/${NAMESPACE}/file.bin"] },
      size: 1234,
    };
    const res = await signDoc(h, leaseId, revision, doc);
    expect(res.status, res.text).toBe(200);
  });

  it.each([
    ["missing nsci", (d: Doc) => delete d.nsci, "nsci", /required/],
    ["non-string nsci", (d: Doc) => (d.nsci = 5), "nsci", /string/],
    ["short nsci", (d: Doc) => (d.nsci = "sha256:abc"), "nsci", /sha256/],
    ["uppercase pointer", (d: Doc) => (d.nsci = `sha256:${"A".repeat(64)}`), "nsci", /sha256/],
    ["non-sha256 prefix", (d: Doc) => (d.nsci = `sha512:${INDEX_HASH}`), "nsci", /sha256/],
    [
      "nsci not in direct_file",
      (d: Doc) => (d.nsci = `sha256:${"c".repeat(64)}`),
      "nsci",
      /reference/,
    ],
    ["missing assets", (d: Doc) => delete d.assets, "assets", /required/],
    ["assets not object", (d: Doc) => (d.assets = []), "assets", /object/],
    ["missing torrents", (d: Doc) => delete d.assets.torrents, "assets.torrents", /required/],
    ["missing direct_file", (d: Doc) => delete d.assets.direct_file, "assets.direct_file", /required/],
    ["torrents not object", (d: Doc) => (d.assets.torrents = []), "assets.torrents", /object/],
    ["direct_file not object", (d: Doc) => (d.assets.direct_file = null), "assets.direct_file", /object/],
    [
      "invalid torrent InfoHash key",
      (d: Doc) => (d.assets.torrents["XYZ"] = torrentEntry()),
      "assets.torrents.XYZ",
      /InfoHash/,
    ],
    [
      "invalid direct_file SHA-256 key",
      (d: Doc) => (d.assets.direct_file["XYZ"] = { delivery: { url: ["https://x.example/f"] } }),
      "assets.direct_file.XYZ",
      /SHA-256/,
    ],
    [
      "hash in both containers",
      (d: Doc) => (d.assets.torrents[INDEX_HASH] = torrentEntry(INDEX_HASH)),
      `assets.direct_file.${INDEX_HASH}`,
      /both/,
    ],
    [
      "torrent entry not object",
      (d: Doc) => (d.assets.torrents[TORRENT_HASH] = null),
      `assets.torrents.${TORRENT_HASH}`,
      /object/,
    ],
    [
      "torrent entry missing delivery",
      (d: Doc) => (d.assets.torrents[TORRENT_HASH] = {}),
      `assets.torrents.${TORRENT_HASH}.delivery`,
      /required/,
    ],
    [
      "torrent delivery not object",
      (d: Doc) => (d.assets.torrents[TORRENT_HASH] = { delivery: [] }),
      `assets.torrents.${TORRENT_HASH}.delivery`,
      /object/,
    ],
    [
      "empty delivery",
      (d: Doc) => (d.assets.torrents[TORRENT_HASH] = { delivery: {} }),
      `assets.torrents.${TORRENT_HASH}.delivery`,
      /at least one/,
    ],
    [
      "direct entry not object",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH] = "x"),
      `assets.direct_file.${INDEX_HASH}`,
      /object/,
    ],
    [
      "direct entry missing delivery",
      (d: Doc) => delete d.assets.direct_file[INDEX_HASH].delivery,
      `assets.direct_file.${INDEX_HASH}.delivery`,
      /required/,
    ],
    [
      "direct entry magnetic",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.magnetic = "magnet:?xt=urn:btmh:1220" + INDEX_HASH + "&tr=x"),
      `assets.direct_file.${INDEX_HASH}.delivery.magnetic`,
      /not allowed/,
    ],
    [
      "negative size",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].size = -1),
      `assets.direct_file.${INDEX_HASH}.size`,
      /non-negative integer/,
    ],
    [
      "fractional size",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].size = 1.5),
      `assets.direct_file.${INDEX_HASH}.size`,
      /non-negative integer/,
    ],
    [
      "string size",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].size = "1"),
      `assets.direct_file.${INDEX_HASH}.size`,
      /non-negative integer/,
    ],
  ])("rejects %s", async (_name, mutate, field, reason) => {
    const { h, leaseId, revision } = await setup();
    const doc = validV012();
    mutate(doc);
    expectNsclError(await signDoc(h, leaseId, revision, doc), field, reason);
    expect(h.signatureRows()).toHaveLength(0);
  });

  it.each([
    [
      "integrated type field",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.integrated.type = "index"),
      "assets.direct_file." + INDEX_HASH + ".delivery.integrated.type",
      /only contains payload/,
    ],
    [
      "integrated not object",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.integrated = "abc"),
      "assets.direct_file." + INDEX_HASH + ".delivery.integrated",
      /object/,
    ],
    [
      "integrated missing payload",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.integrated = {}),
      "assets.direct_file." + INDEX_HASH + ".delivery.integrated.payload",
      /required/,
    ],
    [
      "integrated non-string payload",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.integrated.payload = 1),
      "assets.direct_file." + INDEX_HASH + ".delivery.integrated.payload",
      /base64 string/,
    ],
    [
      "integrated invalid base64 payload",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.integrated.payload = "not base64!!"),
      "assets.direct_file." + INDEX_HASH + ".delivery.integrated.payload",
      /standard base64/,
    ],
    [
      "url not array",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = "https://x.example/f"),
      "assets.direct_file." + INDEX_HASH + ".delivery.url",
      /array/,
    ],
    [
      "url entry non-string",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = [1]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /string/,
    ],
    [
      "relative delivery url",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = ["/relative"]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /absolute/,
    ],
    [
      "non-http delivery url",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = ["ftp://x.example/f"]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /absolute/,
    ],
    [
      "userinfo in delivery url",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = ["https://user:pass@x.example/f"]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /userinfo/,
    ],
    [
      "unknown variable in delivery url",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = ["${UNKNOWN}/f"]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /unknown URL variable/,
    ],
    [
      "malformed variable in delivery url",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = ["${namespace}/f"]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /malformed/,
    ],
    [
      "escaped variable left unresolved",
      (d: Doc) => (d.assets.direct_file[INDEX_HASH].delivery.url = ["https://x.example/$${NAMESPACE}"]),
      "assets.direct_file." + INDEX_HASH + ".delivery.url[0]",
      /unresolved/,
    ],
    [
      "torrent delivery with only an empty url list",
      (d: Doc) => (d.assets.torrents[TORRENT_HASH] = { delivery: { url: [] } }),
      "assets.torrents." + TORRENT_HASH + ".delivery",
      /at least one/,
    ],
    [
      "magnetic non-string",
      (d: Doc) => (d.assets.torrents[TORRENT_HASH] = { delivery: { magnetic: 5 } }),
      "assets.torrents." + TORRENT_HASH + ".delivery.magnetic",
      /string/,
    ],
    [
      "magnetic wrong infohash",
      (d: Doc) =>
        (d.assets.torrents[TORRENT_HASH] = {
          delivery: { magnetic: `magnet:?xt=urn:btmh:1220${INDEX_HASH}&tr=https://tracker.example/a` },
        }),
      "assets.torrents." + TORRENT_HASH + ".delivery.magnetic",
      /xt=urn:btmh:1220/,
    ],
    [
      "magnetic missing tracker",
      (d: Doc) =>
        (d.assets.torrents[TORRENT_HASH] = {
          delivery: { magnetic: `magnet:?xt=urn:btmh:1220${TORRENT_HASH}&dn=x` },
        }),
      "assets.torrents." + TORRENT_HASH + ".delivery.magnetic",
      /tr=/,
    ],
  ])("rejects delivery %s", async (_name, mutate, field, reason) => {
    const { h, leaseId, revision } = await setup();
    const doc = validV012();
    mutate(doc);
    expectNsclError(await signDoc(h, leaseId, revision, doc), field, reason);
    expect(h.signatureRows()).toHaveLength(0);
  });
});

describe("v0.12 web_seed_mirrors validation", () => {
  it("accepts valid mount tables, empty lists, templates and ignored invalid from values", async () => {
    const { h, leaseId, revision } = await setup();
    const doc = validV012({
      web_seed_mirrors: {
        "piston-data.mojang.com": [
          {
            to: ["https://mirror.example", "https://mirror2.example/${NAMESPACE}/${REVISION}", "${MANIFEST_URL}/files"],
            note: "main",
            ignored_field: { anything: true },
          },
          { from: "releases/", to: [] },
          { from: "libraries/", to: ["${PROVIDER_URL}/mc"], note: "" },
          // Invalid `from` syntax never matches but must not invalidate the host list (§3.5).
          { from: "/leading", to: ["https://a.example"] },
          { from: "a//b", to: [] },
          { from: "a/./b", to: [] },
          { from: "a/../b", to: [] },
          { from: ".", to: [] },
          { from: "..", to: [] },
        ],
        "cdn.example:8443": [],
      },
      unknown_top_level_field: { ignored: true },
    });
    const res = await signDoc(h, leaseId, revision, doc);
    expect(res.status, res.text).toBe(200);
  });

  it.each([
    ["null field", null, "web_seed_mirrors", /object/],
    ["array field", [], "web_seed_mirrors", /object/],
    ["string field", "x", "web_seed_mirrors", /object/],
    ["host value null", { "piston.example": null }, "web_seed_mirrors.piston.example", /array/],
    ["host value object", { "piston.example": {} }, "web_seed_mirrors.piston.example", /array/],
    ["host value string", { "piston.example": "x" }, "web_seed_mirrors.piston.example", /array/],
    ["mount non-object", { "piston.example": [null] }, "web_seed_mirrors.piston.example[0]", /mount object/],
    ["mount array", { "piston.example": [[]] }, "web_seed_mirrors.piston.example[0]", /mount object/],
    ["missing to", { "piston.example": [{}] }, "web_seed_mirrors.piston.example[0].to", /required/],
    [
      "to non-array",
      { "piston.example": [{ to: "https://m.example" }] },
      "web_seed_mirrors.piston.example[0].to",
      /array/,
    ],
    [
      "to entry non-string",
      { "piston.example": [{ to: [1] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /string/,
    ],
    [
      "from non-string",
      { "piston.example": [{ from: 1, to: [] }] },
      "web_seed_mirrors.piston.example[0].from",
      /string/,
    ],
    [
      "note non-string",
      { "piston.example": [{ to: [], note: null }] },
      "web_seed_mirrors.piston.example[0].note",
      /string/,
    ],
    [
      "duplicate from",
      { "piston.example": [{ from: "x/", to: [] }, { from: "x/", to: [] }] },
      "web_seed_mirrors.piston.example[1].from",
      /unique/,
    ],
    [
      "duplicate omitted and empty from",
      { "piston.example": [{ to: [] }, { from: "", to: [] }] },
      "web_seed_mirrors.piston.example[1].from",
      /unique/,
    ],
    [
      "relative base",
      { "piston.example": [{ to: ["/relative"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /absolute/,
    ],
    [
      "ftp base",
      { "piston.example": [{ to: ["ftp://m.example"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /absolute/,
    ],
    [
      "userinfo base",
      { "piston.example": [{ to: ["https://u:p@m.example"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /userinfo/,
    ],
    [
      "query base",
      { "piston.example": [{ to: ["https://m.example/base?x=1"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /query string/,
    ],
    [
      "fragment base",
      { "piston.example": [{ to: ["https://m.example/base#frag"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /fragment/,
    ],
    [
      "trailing slash base",
      { "piston.example": [{ to: ["https://m.example/"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /end with a slash/,
    ],
    [
      "unknown variable base",
      { "piston.example": [{ to: ["${UNKNOWN}/base"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /unknown URL variable/,
    ],
    [
      "malformed variable base",
      { "piston.example": [{ to: ["https://m.example/${namespace}"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /malformed/,
    ],
    [
      "unresolved variable base",
      { "piston.example": [{ to: ["https://m.example/$${NAMESPACE}"] }] },
      "web_seed_mirrors.piston.example[0].to[0]",
      /unresolved/,
    ],
  ])("rejects %s", async (_name, mirrors, field, reason) => {
    const { h, leaseId, revision } = await setup();
    expectNsclError(await signDoc(h, leaseId, revision, validV012({ web_seed_mirrors: mirrors })), field, reason);
    expect(h.signatureRows()).toHaveLength(0);
  });
});

describe("v0.12 protocol allow-list and completion naming", () => {
  it("accepts only v012 under the default test configuration", async () => {
    const h = await createHarness();
    const lease = await acquireOk(h, { triggerDigest: digestOf("default-protocols") });
    const v012 = makeSignItem({ protocol: "v012", revision: lease.revision, generateDate: iso(T0) });
    expect((await signViaApi(h, lease.leaseId, lease.revision, [v012])).status).toBe(200);

    const v011 = makeSignItem({ protocol: "v011", revision: lease.revision, generateDate: iso(T0) });
    const error = expectError(await signViaApi(h, lease.leaseId, lease.revision, [v011]), 400, "protocol_not_allowed");
    expect(error.details).toMatchObject({ index: 0, protocol: "v011" });

    const legacy = await createHarness({ allowedProtocols: "v010,v011" });
    const legacyLease = await acquireOk(legacy, { triggerDigest: digestOf("legacy-protocols") });
    const rejected = makeSignItem({ protocol: "v012", revision: legacyLease.revision, generateDate: iso(T0) });
    expectError(
      await signViaApi(legacy, legacyLease.leaseId, legacyLease.revision, [rejected]),
      400,
      "protocol_not_allowed",
    );
  });

  it("writes the revisioned v012 signature object first and reports its key", async () => {
    const h = await createHarness({
      allowedProtocols: "v012",
      revision: { published: 7, highestSigned: 7 },
    });
    const lease = await acquireOk(h, { triggerDigest: digestOf("v012-complete") });
    expect(lease.revision).toBe(8);
    const item = makeSignItem({ protocol: "v012", revision: lease.revision, generateDate: iso(T0) });
    const sign = await signViaApi(h, lease.leaseId, lease.revision, [item]);
    expect(sign.status, sign.text).toBe(200);
    expect(sign.json.signatures[0].minisig).toContain(
      "trusted comment: namespace:minecraft revision:8 date:2026-12-22T10:00:00Z protocol:v012 bucket:asxz-r2\n",
    );

    const manifests = manifestsFromSign(sign, [item]);
    const res = await completeViaApi(h, lease.leaseId, lease.revision, manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json.objects).toEqual([
      {
        bucket: "asxz-r2",
        protocol: "v012",
        manifestKey: "v012/minecraft/latest.json",
        signatureKey: "v012/minecraft/latest.json.8.minisig",
      },
    ]);
    expect(h.r2.keys()).toEqual([
      "v012/minecraft/latest.json.8.minisig",
      "v012/minecraft/latest.json",
    ]);
    expect(h.revisionRow()).toMatchObject({ published_revision: 8, highest_signed_revision: 8 });
  });

  it("rejects a malformed v012 manifest at complete without writing to R2", async () => {
    const { h, leaseId, revision } = await setup();
    const item = makeSignItem({ protocol: "v012", revision, generateDate: iso(T0) });
    const sign = await signViaApi(h, leaseId, revision, [item]);
    expect(sign.status, sign.text).toBe(200);
    const [manifest] = manifestsFromSign(sign, [item]);
    const doc = JSON.parse(new TextDecoder().decode(Buffer.from(item.nscl, "base64"))) as Doc;
    doc.web_seed_mirrors = { "piston.example": null };
    const malformed = { ...manifest!, nscl: base64(JSON.stringify(doc)) };

    expectNsclError(
      await completeViaApi(h, leaseId, revision, [malformed]),
      "web_seed_mirrors.piston.example",
      /array/,
    );
    expect(h.r2.puts).toHaveLength(0);
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 7 });
  });
});
