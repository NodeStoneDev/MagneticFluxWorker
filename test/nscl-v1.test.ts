import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { expectedFiletype } from "../src/nscl";
import { pointerKeys } from "../src/publish";
import { expectError } from "./helpers/expect";
import {
  T0,
  acquireOk,
  base64,
  completeViaApi,
  createHarness,
  digestOf,
  installClock,
  manifestsFromSign,
  signViaApi,
  uninstallClock,
} from "./helpers/worker";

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
const INDEX_PAYLOAD = base64(JSON.stringify({ raw_kv: {} }));

function v1Document(revision: number) {
  return {
    filetype: "nscl/v1",
    namespace: "minecraft",
    generatedBy: "test-provider",
    generateDate: iso(T0),
    revision,
    nsci: `sha256:${INDEX_HASH}`,
    assets: {
      torrents: {
        [TORRENT_HASH]: {
          delivery: {
            url: [`${"$"}{MANIFEST_URL}/torrents/${TORRENT_HASH}.torrent`],
            magnetic: `magnet:?xt=urn:btmh:1220${TORRENT_HASH}&dn=test&tr=https://tracker.example/announce`,
          },
        },
      },
      direct_file: {
        [INDEX_HASH]: { delivery: { integrated: { payload: INDEX_PAYLOAD } } },
      },
    },
  };
}

describe("NCP v1 protocol in the Worker", () => {
  it("maps v1 to nscl/v1 and uses revisioned pointer names", () => {
    expect(expectedFiletype("v1")).toBe("nscl/v1");
    expect(pointerKeys({ binding: "MANIFESTS", prefix: "flux" }, "v1", "minecraft", 8)).toEqual({
      manifestKey: "flux/v1/minecraft/latest.json",
      signatureKey: "flux/v1/minecraft/latest.json.8.minisig",
    });
  });

  it("signs and completes a v1 manifest under /v1/", async () => {
    const h = await createHarness({ allowedProtocols: "v1", revision: { published: 7, highestSigned: 7 } });
    const lease = await acquireOk(h, { triggerDigest: digestOf("v1-complete") });
    expect(lease.revision).toBe(8);
    const item = { bucket: "asxz-r2", protocol: "v1", nscl: base64(JSON.stringify(v1Document(lease.revision))) };
    const sign = await signViaApi(h, lease.leaseId, lease.revision, [item]);
    expect(sign.status, sign.text).toBe(200);
    expect(sign.json.signatures[0].minisig).toContain("protocol:v1 bucket:asxz-r2");

    const manifests = manifestsFromSign(sign, [item]);
    const res = await completeViaApi(h, lease.leaseId, lease.revision, manifests);
    expect(res.status, res.text).toBe(200);
    expect(res.json.objects).toEqual([
      {
        bucket: "asxz-r2",
        protocol: "v1",
        manifestKey: "v1/minecraft/latest.json",
        signatureKey: "v1/minecraft/latest.json.8.minisig",
      },
    ]);
    expect(h.r2.keys()).toEqual([
      "v1/minecraft/latest.json.8.minisig",
      "v1/minecraft/latest.json",
    ]);
  });

  it("rejects an old filetype under protocol v1", async () => {
    const h = await createHarness({ allowedProtocols: "v1" });
    const lease = await acquireOk(h, { triggerDigest: digestOf("v1-filetype") });
    const doc = { ...v1Document(lease.revision), filetype: "nscl/v0.12" };
    const item = { bucket: "asxz-r2", protocol: "v1", nscl: base64(JSON.stringify(doc)) };
    const res = await signViaApi(h, lease.leaseId, lease.revision, [item]);
    const error = expectError(res, 400, "invalid_nscl");
    expect(error.details).toMatchObject({ protocol: "v1", field: "filetype" });
  });
});
