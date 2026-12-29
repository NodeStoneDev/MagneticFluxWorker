import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handleRequest } from "../src/index";
import {
  parsePublicSignaturesLimit,
  PUBLIC_SIGNATURES_DEFAULT_LIMIT,
  PUBLIC_SIGNATURES_MAX_LIMIT,
} from "../src/public";
import type { Env, SignatureLogRow } from "../src/types";
import { expectError } from "./helpers/expect";
import {
  createHarness,
  installClock,
  seedRevision,
  uninstallClock,
  type ApiResponse,
  type Harness,
} from "./helpers/worker";

beforeEach(() => {
  installClock();
});

afterEach(() => {
  uninstallClock();
  vi.restoreAllMocks();
});

const PUBLIC_CACHE = "public, max-age=30";
const SIGNATURE_FIELDS = [
  "id",
  "signedAt",
  "namespace",
  "revision",
  "protocol",
  "generatedBy",
  "generateDate",
  "nsclSha256",
  "success",
];

function expectPublicHeaders(res: { headers: Headers }, cache: "public" | "no-store"): void {
  expect(res.headers.get("access-control-allow-origin")).toBe("*");
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("content-type")).toBe("application/json; charset=utf-8");
  expect(res.headers.get("cache-control")).toBe(cache === "public" ? PUBLIC_CACHE : "no-store");
}

interface SeedSignatureOptions {
  signedAt?: string;
  machineId?: string | null;
  generatedBy?: string | null;
  namespace?: string | null;
  revision?: number | null;
  generateDate?: string | null;
  leaseId?: string | null;
  bucket?: string | null;
  protocol?: string | null;
  nsclSha256?: string | null;
  success?: number;
}

function seedSignature(h: Harness, options: SeedSignatureOptions = {}): number {
  const result = h.d1.raw
    .prepare(
      `INSERT INTO signature_log
         (signed_at, machine_id, generated_by, namespace, revision, generate_date, lease_id, bucket, protocol, nscl_sha256, success)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      options.signedAt ?? "2026-12-22T10:00:00.000Z",
      options.machineId === undefined ? "internal-machine-id" : options.machineId,
      options.generatedBy === undefined ? "provider-one" : options.generatedBy,
      options.namespace === undefined ? "minecraft" : options.namespace,
      options.revision === undefined ? 1 : options.revision,
      options.generateDate === undefined ? "2026-12-22T10:00:00Z" : options.generateDate,
      options.leaseId === undefined ? "internal-lease-id" : options.leaseId,
      options.bucket === undefined ? "internal-bucket" : options.bucket,
      options.protocol === undefined ? "v012" : options.protocol,
      options.nsclSha256 === undefined ? "a".repeat(64) : options.nsclSha256,
      options.success === undefined ? 1 : options.success,
    );
  return Number(result.lastInsertRowid);
}

function signatureQuery(h: Harness) {
  const matches = h.d1.queries.filter((query) => query.sql.includes("FROM signature_log"));
  const last = matches[matches.length - 1];
  if (!last) throw new Error("expected a signature_log query");
  return last;
}

describe("public access", () => {
  it("serves /public/v1/signatures without auth, ignoring invalid Authorization and requiring no config", async () => {
    const h = await createHarness({ revision: false, allowedProtocols: "", privateKey: "" });
    const id = seedSignature(h);

    const anonymous = await h.get("/public/v1/signatures", { token: null });
    expect(anonymous.status).toBe(200);
    expectPublicHeaders(anonymous, "public");
    expect(anonymous.json.items).toHaveLength(1);
    expect(anonymous.json.items[0].id).toBe(id);

    const invalidAuth = await h.get("/public/v1/signatures", {
      token: null,
      headers: { authorization: "Bearer definitely-not-a-real-token" },
    });
    const malformedAuth = await h.get("/public/v1/signatures", {
      token: null,
      headers: { authorization: "Basic dXNlcjpwYXNz" },
    });
    const emptyAuth = await h.get("/public/v1/signatures", {
      token: null,
      headers: { authorization: "" },
    });
    const validAuth = await h.get("/public/v1/signatures");
    for (const res of [invalidAuth, malformedAuth, emptyAuth, validAuth]) {
      expect(res.status).toBe(200);
      expectPublicHeaders(res, "public");
      expect(res.json).toEqual(anonymous.json);
    }

    const trailingSlash = await h.get("/public/v1/signatures/", { token: null });
    expect(trailingSlash.status).toBe(200);
    expect(trailingSlash.json).toEqual(anonymous.json);
    expectPublicHeaders(trailingSlash, "public");

    // Only DB is bound: no config vars, signing keys, R2 or machine records.
    const minimalEnv: Env = { DB: h.d1 };
    const direct = await handleRequest(
      new Request("https://flux.nodest.one/public/v1/signatures"),
      minimalEnv,
    );
    expect(direct.status).toBe(200);
    expectPublicHeaders(direct, "public");
    expect(await direct.json()).toEqual(anonymous.json);
  });

  it("keeps /v1 authentication and /healthz behavior unchanged", async () => {
    const h = await createHarness();

    const protectedRoutes: Array<[string, string]> = [
      ["GET", "/v1/status"],
      ["GET", "/v1/provider/bootstrap"],
      ["POST", "/v1/locks/acquire"],
      ["POST", "/v1/sign"],
    ];
    for (const [method, path] of protectedRoutes) {
      const missing = await h.call(method, path, { token: null });
      expectError(missing, 401, "unauthorized");
      expect(missing.headers.get("access-control-allow-origin")).toBeNull();
      const invalid = await h.call(method, path, {
        token: null,
        headers: { authorization: "Bearer invalid-token" },
      });
      expectError(invalid, 401, "unauthorized");
    }

    const ok = await h.get("/v1/status");
    expect(ok.status).toBe(200);
    expect(ok.json.namespace).toBe("minecraft");
    expect(ok.headers.get("access-control-allow-origin")).toBeNull();

    const health = await h.get("/healthz", { token: null });
    expect(health.status).toBe(200);
    expect(health.json).toEqual({ status: "ok" });
    const healthPost = await h.post("/healthz", { anything: true }, { token: null });
    expectError(healthPost, 405, "method_not_allowed");
    expect(healthPost.headers.get("allow")).toBe("GET");

    // Only /public and /public/* gain public CORS behavior.
    const lookalike = await h.get("/publicity", { token: null });
    expectError(lookalike, 404, "not_found");
    expect(lookalike.headers.get("access-control-allow-origin")).toBeNull();
  });
});

describe("GET /public/v1/signatures", () => {
  it("uses default 30, honors custom limits, caps at 100 and binds LIMIT", async () => {
    const h = await createHarness({ revision: false });
    const base = Date.parse("2026-01-01T00:00:00.000Z");
    for (let i = 0; i < 105; i += 1) {
      seedSignature(h, { signedAt: new Date(base + i * 1000).toISOString(), revision: i });
    }

    const defaultRes = await h.get("/public/v1/signatures", { token: null });
    expect(defaultRes.status).toBe(200);
    expectPublicHeaders(defaultRes, "public");
    expect(defaultRes.json.items).toHaveLength(30);
    expect(defaultRes.json.items.map((item: { id: number }) => item.id)).toEqual(
      Array.from({ length: 30 }, (_, index) => 105 - index),
    );
    const defaultQuery = signatureQuery(h);
    expect(defaultQuery.sql.replace(/\s+/g, " ")).toContain(
      "FROM signature_log WHERE success = 1 ORDER BY signed_at DESC, id DESC LIMIT ?",
    );
    expect(defaultQuery.params).toEqual([30]);

    const cases: Array<[number, number, number]> = [
      [1, 1, 105],
      [37, 37, 69],
      [100, 100, 6],
    ];
    for (const [limit, expectedLength, expectedLastId] of cases) {
      const res = await h.get(`/public/v1/signatures?limit=${limit}`, { token: null });
      expect(res.status).toBe(200);
      expectPublicHeaders(res, "public");
      expect(res.json.items).toHaveLength(expectedLength);
      expect(res.json.items[0].id).toBe(105);
      expect(res.json.items[res.json.items.length - 1].id).toBe(expectedLastId);
      const query = signatureQuery(h);
      expect(query.sql).toMatch(/LIMIT \?/);
      expect(query.params).toEqual([limit]);
    }
  });

  it("returns only success=1 rows, orders by signed_at DESC then id DESC, and supports empty results", async () => {
    const h = await createHarness({ revision: false });

    const empty = await h.get("/public/v1/signatures", { token: null });
    expect(empty.status).toBe(200);
    expect(empty.json).toEqual({ items: [] });
    expectPublicHeaders(empty, "public");

    const olderFirst = seedSignature(h, {
      signedAt: "2026-12-22T10:00:00.000Z",
      namespace: "older-first",
    });
    const olderTie = seedSignature(h, {
      signedAt: "2026-12-22T10:00:00.000Z",
      namespace: "older-tie",
    });
    const newer = seedSignature(h, {
      signedAt: "2026-12-22T10:00:01.000Z",
      namespace: "newer",
    });
    seedSignature(h, {
      signedAt: "2026-12-22T10:00:09.000Z",
      namespace: "failed-newest",
      success: 0,
    });
    const oldest = seedSignature(h, {
      signedAt: "2026-12-21T10:00:00.000Z",
      namespace: "oldest",
    });

    const res = await h.get("/public/v1/signatures", { token: null });
    expect(res.status).toBe(200);
    expect(res.json.items.map((item: { id: number }) => item.id)).toEqual([
      newer,
      olderTie,
      olderFirst,
      oldest,
    ]);
    expect(
      res.json.items.map((item: { namespace: string | null }) => item.namespace),
    ).toEqual(["newer", "older-tie", "older-first", "oldest"]);
    expect(res.json.items.every((item: { success: unknown }) => item.success === true)).toBe(true);
  });

  it("maps rows through an explicit whitelist and never exposes internal columns or extra row fields", async () => {
    const h = await createHarness({
      revision: false,
      hooks: {
        afterStatement(info, result) {
          if (info.sql.includes("FROM signature_log")) {
            for (const row of result.results ?? []) {
              Object.assign(row, {
                machine_id: "HOOK_MACHINE_SENTINEL",
                lease_id: "HOOK_LEASE_SENTINEL",
                bucket: "HOOK_BUCKET_SENTINEL",
                token: "HOOK_TOKEN_SENTINEL",
                config: "HOOK_CONFIG_SENTINEL",
                extra_column: "HOOK_EXTRA_SENTINEL",
              });
            }
          }
        },
      },
    });
    const nullId = seedSignature(h, {
      signedAt: "2026-12-22T10:00:01.000Z",
      machineId: "INTERNAL_MACHINE_SENTINEL_NULL",
      generatedBy: null,
      namespace: null,
      revision: null,
      generateDate: null,
      leaseId: "INTERNAL_LEASE_SENTINEL_NULL",
      bucket: "INTERNAL_BUCKET_SENTINEL_NULL",
      protocol: null,
      nsclSha256: null,
      success: 1,
    });
    const fullId = seedSignature(h, {
      signedAt: "2026-12-22T10:00:02.000Z",
      machineId: "INTERNAL_MACHINE_SENTINEL",
      generatedBy: "provider-visible",
      namespace: "minecraft",
      revision: 7,
      generateDate: "2026-12-22T10:00:02Z",
      leaseId: "INTERNAL_LEASE_SENTINEL",
      bucket: "INTERNAL_BUCKET_SENTINEL",
      protocol: "v012",
      nsclSha256: "b".repeat(64),
      success: 1,
    });

    const stored = h.select<SignatureLogRow>("SELECT * FROM signature_log WHERE id = ?", fullId)[0]!;
    expect(stored.machine_id).toBe("INTERNAL_MACHINE_SENTINEL");
    expect(stored.lease_id).toBe("INTERNAL_LEASE_SENTINEL");
    expect(stored.bucket).toBe("INTERNAL_BUCKET_SENTINEL");

    const res = await h.get("/public/v1/signatures", { token: null });
    expect(res.status).toBe(200);
    expectPublicHeaders(res, "public");
    expect(Object.keys(res.json)).toEqual(["items"]);
    expect(res.json.items).toEqual([
      {
        id: fullId,
        signedAt: "2026-12-22T10:00:02.000Z",
        namespace: "minecraft",
        revision: 7,
        protocol: "v012",
        generatedBy: "provider-visible",
        generateDate: "2026-12-22T10:00:02Z",
        nsclSha256: "b".repeat(64),
        success: true,
      },
      {
        id: nullId,
        signedAt: "2026-12-22T10:00:01.000Z",
        namespace: null,
        revision: null,
        protocol: null,
        generatedBy: null,
        generateDate: null,
        nsclSha256: null,
        success: true,
      },
    ]);
    expect(Object.keys(res.json.items[0])).toEqual(SIGNATURE_FIELDS);
    expect(typeof res.json.items[0].id).toBe("number");
    expect(typeof res.json.items[0].revision).toBe("number");
    expect(typeof res.json.items[0].success).toBe("boolean");
    expect(res.json.items[1].id).toBeTypeOf("number");
    expect(res.json.items[1].success).toBe(true);
    for (const forbidden of [
      "INTERNAL_MACHINE_SENTINEL",
      "INTERNAL_LEASE_SENTINEL",
      "INTERNAL_BUCKET_SENTINEL",
      "HOOK_",
      "machine_id",
      "lease_id",
      "bucket",
      "token",
      "config",
    ]) {
      expect(res.text).not.toContain(forbidden);
    }
  });

  it("strictly validates the raw query before any database access", async () => {
    const h = await createHarness({ revision: false });
    const invalidQueries = [
      "?limit=0",
      "?limit=00",
      "?limit=01",
      "?limit=001",
      "?limit=010",
      "?limit=+1",
      "?limit=%2B1",
      "?limit=-1",
      "?limit=1.0",
      "?limit=1.5",
      "?limit=1e2",
      "?limit=1E2",
      "?limit=101",
      "?limit=999",
      "?limit=1000",
      "?limit=",
      "?limit",
      "?limit=%20",
      "?limit=5%20",
      "?limit=５",
      "?limit=٢",
      "?limit=%EF%BC%95",
      "?limit=5&limit=5",
      "?limit=5&limit=6",
      "?limit=5&foo=bar",
      "?foo=bar&limit=5",
      "?foo=bar",
      "?limit=5&",
      "?&limit=5",
      "?limit=5&&limit=6",
      "?limit=5;foo=bar",
      "?LIMIT=5",
      "?limit=5=6",
      "?limit=5%26limit=6",
      "?limit=1%00",
      "?%6Cimit=5",
      "?limit=100000000000000000000000000",
    ];
    for (const query of invalidQueries) {
      const res = await h.get(`/public/v1/signatures${query}`, { token: null });
      expect(res.status, `query ${query}`).toBe(400);
      expectError(res, 400, "invalid_request");
      expectPublicHeaders(res, "no-store");
      expect(res.json.error.details).toEqual({ field: "limit" });
      expect(res.text).not.toContain("foo=bar");
    }
    expect(h.d1.queries).toEqual([]);
  });

  it("exposes the limit parser with canonical 1..100 boundaries", () => {
    expect(PUBLIC_SIGNATURES_DEFAULT_LIMIT).toBe(30);
    expect(PUBLIC_SIGNATURES_MAX_LIMIT).toBe(100);
    expect(parsePublicSignaturesLimit("")).toBe(30);
    expect(parsePublicSignaturesLimit("?limit=1")).toBe(1);
    expect(parsePublicSignaturesLimit("?limit=30")).toBe(30);
    expect(parsePublicSignaturesLimit("?limit=100")).toBe(100);
    for (const query of [
      "?limit=0",
      "?limit=01",
      "?limit=+1",
      "?limit=1.0",
      "?limit=1e2",
      "?limit=101",
      "?limit=1000",
      "?limit=",
      "?foo=1",
      "?limit=1&limit=2",
    ]) {
      expect(() => parsePublicSignaturesLimit(query), query).toThrow();
    }
  });
});

describe("GET /public/v1/namespaces", () => {
  it("lists only namespaces with published_revision > 0 in ascending order and only that field", async () => {
    const h = await createHarness({
      revision: false,
      hooks: {
        afterStatement(info, result) {
          if (info.sql.includes("FROM revisions")) {
            for (const row of result.results ?? []) {
              Object.assign(row, {
                published_revision: 999,
                machine: "HOOK_NAMESPACE_SENTINEL",
                extra_column: "HOOK_EXTRA_NAMESPACE_SENTINEL",
              });
            }
          }
        },
      },
    });
    seedRevision(h, { published: 2, lastPublishedBy: "INTERNAL_NS_SENTINEL" }, "zeta");
    seedRevision(h, { published: 1, lastPublishedBy: "INTERNAL_NS_SENTINEL" }, "alpha");
    seedRevision(
      h,
      { published: 5, highestSigned: 7, lastPublishedBy: "INTERNAL_NS_SENTINEL" },
      "beta",
    );
    seedRevision(
      h,
      { published: 0, highestSigned: 3, lastPublishedBy: "INTERNAL_NS_SENTINEL" },
      "zero-published",
    );
    seedRevision(
      h,
      { published: -1, highestSigned: 3, lastPublishedBy: "INTERNAL_NS_SENTINEL" },
      "negative-published",
    );

    const res = await h.get("/public/v1/namespaces", { token: null });
    expect(res.status).toBe(200);
    expectPublicHeaders(res, "public");
    expect(res.json).toEqual({ namespaces: ["alpha", "beta", "zeta"] });
    expect(Object.keys(res.json)).toEqual(["namespaces"]);
    expect(res.json.namespaces.every((namespace: unknown) => typeof namespace === "string")).toBe(
      true,
    );
    for (const forbidden of ["SENTINEL", "published", "revision", "machine", "lastPublished"]) {
      expect(res.text).not.toContain(forbidden);
    }
    const queries = h.d1.queries.filter((query) => query.sql.includes("FROM revisions"));
    expect(queries).toHaveLength(1);
    expect(queries[0]!.sql.replace(/\s+/g, " ")).toContain(
      "FROM revisions WHERE published_revision > 0 ORDER BY namespace ASC",
    );

    const invalidAuth = await h.get("/public/v1/namespaces", {
      token: null,
      headers: { authorization: "Bearer invalid-token" },
    });
    expect(invalidAuth.status).toBe(200);
    expect(invalidAuth.json).toEqual(res.json);
    expectPublicHeaders(invalidAuth, "public");
    const trailingSlash = await h.get("/public/v1/namespaces/", { token: null });
    expect(trailingSlash.status).toBe(200);
    expect(trailingSlash.json).toEqual(res.json);
  });

  it("returns an empty list when no namespace has a published revision", async () => {
    const h = await createHarness({ revision: false });
    const empty = await h.get("/public/v1/namespaces", { token: null });
    expect(empty.status).toBe(200);
    expect(empty.json).toEqual({ namespaces: [] });
    expectPublicHeaders(empty, "public");

    seedRevision(h, { published: 0, highestSigned: 9 }, "draft");
    const stillEmpty = await h.get("/public/v1/namespaces", { token: null });
    expect(stillEmpty.status).toBe(200);
    expect(stillEmpty.json).toEqual({ namespaces: [] });
  });
});

describe("public routing and error handling", () => {
  it("rejects non-GET methods on known public routes with 405 and Allow: GET", async () => {
    const h = await createHarness();
    const methods = ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"];
    for (const path of ["/public/v1/signatures", "/public/v1/namespaces"]) {
      for (const method of methods) {
        const res = await h.call(method, path, { token: null });
        expect(res.status, `${method} ${path}`).toBe(405);
        const error = expectError(res, 405, "method_not_allowed");
        expect(error.details).toBeUndefined();
        expect(res.headers.get("allow")).toBe("GET");
        expectPublicHeaders(res, "no-store");
      }
    }
    const withValidToken = await h.post("/public/v1/signatures", { limit: 1 });
    expect(withValidToken.status).toBe(405);
    expect(withValidToken.headers.get("allow")).toBe("GET");
    expectPublicHeaders(withValidToken, "no-store");
    expect(h.d1.queries).toEqual([]);
  });

  it("returns 404 not_found with public headers for unknown /public paths", async () => {
    const h = await createHarness();
    const paths = [
      "/public",
      "/public/",
      "/public/unknown",
      "/public/v1/signatures/extra",
      "/public/v1/namespaces/extra",
      "/public//signatures",
      "/public/api/v1/status",
    ];
    for (const path of paths) {
      const res = await h.get(path, { token: null });
      expect(res.status, path).toBe(404);
      const error = expectError(res, 404, "not_found");
      expect(error.details).toBeUndefined();
      expect(res.headers.get("allow")).toBeNull();
      expectPublicHeaders(res, "no-store");
    }
    expect(h.d1.queries).toEqual([]);
  });

  it("returns 404 for legacy unversioned paths and unknown versions on every method without DB access", async () => {
    const h = await createHarness();
    const paths = [
      "/public/signatures",
      "/public/signatures/",
      "/public/signatures?limit=1",
      "/public/namespaces",
      "/public/namespaces/",
      "/public/v1",
      "/public/v1/",
      "/public/v1/unknown",
      "/public/v2/signatures",
      "/public/v2/namespaces",
      "/public/v0/signatures",
      "/public/V1/signatures",
    ];
    const methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"];
    for (const path of paths) {
      for (const method of methods) {
        const res = await h.call(method, path, { token: null });
        expect(res.status, `${method} ${path}`).toBe(404);
        const error = expectError(res, 404, "not_found");
        expect(error.details, `${method} ${path}`).toBeUndefined();
        expect(res.headers.get("allow"), `${method} ${path}`).toBeNull();
        expectPublicHeaders(res, "no-store");
      }
    }
    expect(h.d1.queries).toEqual([]);
  });

  it("returns a generic 500 with public headers when D1 fails", async () => {
    const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
    const cases = [
      { path: "/public/v1/signatures", marker: "signature_log" },
      { path: "/public/v1/namespaces", marker: "FROM revisions" },
    ];
    for (const { path, marker } of cases) {
      const h = await createHarness({
        hooks: {
          beforeStatement(info) {
            if (info.sql.includes(marker)) {
              throw new Error("SECRET_DB_DETAIL_42: SELECT failed at /internal/path");
            }
          },
        },
      });
      const res = await h.get(path, { token: null });
      expect(res.status, path).toBe(500);
      const error = expectError(res, 500, "internal_error");
      expect(error.message).toBe("internal server error");
      expect(error.details).toBeUndefined();
      expectPublicHeaders(res, "no-store");
      expect(res.text).not.toContain("SECRET_DB_DETAIL");
      expect(res.text).not.toContain("SELECT");
      expect(res.text).not.toContain("/internal/path");
    }
    expect(consoleError).toHaveBeenCalled();
  });
});
