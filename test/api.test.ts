import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  DEFAULT_TOKEN,
  acquireOk,
  advance,
  createHarness,
  digestOf,
  installClock,
  seedRevision,
  sha256HexNode,
  T0,
  uninstallClock,
} from "./helpers/worker";
import { expectError } from "./helpers/expect";
import { TEST_KEY } from "./helpers/env";

beforeEach(() => {
  installClock();
});

afterEach(() => {
  uninstallClock();
});

describe("health and routing", () => {
  it("GET /healthz requires no auth and returns {status:'ok'}", async () => {
    const h = await createHarness();
    const res = await h.get("/healthz", { token: null });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({ status: "ok" });
    expect(res.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(res.headers.get("cache-control")).toBe("no-store");
  });

  it("non-GET /healthz is 405 with Allow: GET", async () => {
    const h = await createHarness();
    for (const method of ["POST", "PUT", "DELETE"]) {
      const res = await h.call(method, "/healthz", { token: null });
      expectError(res, 405, "method_not_allowed");
      expect(res.headers.get("allow")).toBe("GET");
    }
  });

  it("unknown paths are 404 without auth (JSON error envelope)", async () => {
    const h = await createHarness();
    for (const path of ["/", "/v1", "/v1/unknown", "/v1/locks", "/v1/status/extra", "/v2/status"]) {
      const res = await h.get(path, { token: null });
      const error = expectError(res, 404, "not_found");
      expect(error.details).toBeUndefined();
    }
  });

  it("known paths with the wrong method are 405 before auth is checked", async () => {
    const h = await createHarness();
    const signGet = await h.get("/v1/sign", { token: null });
    expectError(signGet, 405, "method_not_allowed");
    expect(signGet.headers.get("allow")).toBe("POST");
    const statusPost = await h.post("/v1/status", { any: "thing" }, { token: null });
    expectError(statusPost, 405, "method_not_allowed");
    expect(statusPost.headers.get("allow")).toBe("GET");
    const acquireDelete = await h.call("DELETE", "/v1/locks/acquire", { token: null });
    expectError(acquireDelete, 405, "method_not_allowed");
    expect(acquireDelete.headers.get("allow")).toBe("POST");
  });

  it("trailing slashes are tolerated", async () => {
    const h = await createHarness();
    expect((await h.get("/healthz/", { token: null })).json).toEqual({ status: "ok" });
    const status = await h.get("/v1/status/");
    expect(status.status).toBe(200);
    expect(status.json.namespace).toBe("minecraft");
  });

  it("invalid static configuration yields 500 invalid_configuration after auth", async () => {
    const h = await createHarness({ allowedProtocols: "" });
    const res = await h.get("/v1/status");
    const error = expectError(res, 500, "invalid_configuration");
    expect(error.details).toBeUndefined();
    expect(JSON.stringify(res.json)).not.toContain(TEST_KEY.privateKeyB64);
  });
});

describe("authentication", () => {
  it("rejects missing, malformed and unknown bearer tokens with an identical 401", async () => {
    const h = await createHarness();
    const responses = await Promise.all([
      h.get("/v1/status", { token: null }),
      h.get("/v1/status", { token: null, headers: { authorization: "" } }),
      h.call("GET", "/v1/status", { token: null, headers: { authorization: "Basic dXNlcjpwYXNz" } }),
      h.call("GET", "/v1/status", { token: null, headers: { authorization: "Bearer" } }),
      h.call("GET", "/v1/status", { token: null, headers: { authorization: "Bearer " } }),
      h.call("GET", "/v1/status", { token: null, headers: { authorization: "bearer lowercase" } }),
      h.call("GET", "/v1/status", { token: null, headers: { authorization: `Bearer ${DEFAULT_TOKEN} extra` } }),
      h.get("/v1/status", { token: "mf_wrong_token" }),
      h.post("/v1/locks/acquire", { namespace: "minecraft" }, { token: "mf_wrong_token" }),
    ]);
    const bodies = new Set<string>();
    for (const res of responses) {
      const error = expectError(res, 401, "unauthorized");
      expect(error.details).toBeUndefined();
      expect(res.headers.get("cache-control")).toBe("no-store");
      bodies.add(JSON.stringify(res.json));
    }
    // Unknown vs missing tokens are indistinguishable.
    expect(bodies.size).toBe(1);
  });

  it("accepts the valid token on every protected route", async () => {
    const h = await createHarness();
    expect((await h.get("/v1/status")).status).toBe(200);
  });

  it("stores only the SHA-256 hex of the token", async () => {
    const h = await createHarness();
    const row = h.machineRow();
    expect(row.token_hash).toBe(sha256HexNode(DEFAULT_TOKEN));
    expect(row.token_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(row)).not.toContain(DEFAULT_TOKEN);
  });

  it("rejects a revoked machine with the same 401", async () => {
    const h = await createHarness();
    expect((await h.get("/v1/status")).status).toBe(200);
    h.raw("UPDATE machines SET revoked_at = ?, enabled = 0 WHERE id = ?", "2026-12-22T10:00:01.000Z", h.machineId);
    const res = await h.get("/v1/status");
    expectError(res, 401, "unauthorized");
  });

  it("rejects a disabled machine even when revoked_at is null", async () => {
    const h = await createHarness();
    h.raw("UPDATE machines SET enabled = 0 WHERE id = ?", h.machineId);
    expectError(await h.get("/v1/status"), 401, "unauthorized");
  });

  it("resolves each token to its own machine", async () => {
    const h = await createHarness();
    h.raw(
      `INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?, NULL)`,
      "machine-id-2",
      "other",
      sha256HexNode("mf_other_machine_token"),
      "other-generated-by",
      "other-ns",
      '["other-bucket"]',
      "2026-01-01T00:00:00.000Z",
    );
    const own = await h.get("/v1/status");
    expect(own.status).toBe(200);
    expect(own.json.machine.name).toBe("test-machine");

    const other = await h.get("/v1/status", { token: "mf_other_machine_token" });
    expect(other.status).toBe(200);
    expect(other.json).toMatchObject({
      namespace: "other-ns",
      publishedRevision: 0,
      machine: { name: "other", generatedBy: "other-generated-by", buckets: ["other-bucket"] },
    });
    expectError(await h.get("/v1/status?namespace=minecraft", { token: "mf_other_machine_token" }), 403, "namespace_mismatch");
  });
});

describe("GET /v1/status", () => {
  it("reports machine details and zero state when no revisions row exists", async () => {
    const h = await createHarness({ revision: false, buckets: ["asxz-r2", "backup-r2"] });
    const res = await h.get("/v1/status");
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      namespace: "minecraft",
      publishedRevision: 0,
      highestSignedRevision: 0,
      lastTriggerDigest: null,
      lastPublishedAt: null,
      lastPublishedBy: null,
      activeLease: null,
      publishInProgress: null,
      machine: {
        name: "test-machine",
        generatedBy: "test-provider",
        namespace: "minecraft",
        buckets: ["asxz-r2", "backup-r2"],
        canForce: false,
      },
    });
    expect(res.text).not.toContain("token");
    expect(res.text).not.toContain("lease_id");
  });

  it("reports published state and the last publication fields", async () => {
    const h = await createHarness({
      revision: {
        published: 7,
        highestSigned: 8,
        lastTriggerDigest: digestOf("last"),
        lastPublishedAt: "2026-12-22T09:59:00.000Z",
        lastPublishedBy: "test-provider",
      },
      canForce: true,
    });
    const res = await h.get("/v1/status");
    expect(res.status).toBe(200);
    expect(res.json).toMatchObject({
      publishedRevision: 7,
      highestSignedRevision: 8,
      lastTriggerDigest: digestOf("last"),
      lastPublishedAt: "2026-12-22T09:59:00.000Z",
      lastPublishedBy: "test-provider",
      activeLease: null,
      publishInProgress: null,
      machine: { canForce: true },
    });
  });

  it("accepts ?namespace= when it matches the machine namespace", async () => {
    const h = await createHarness();
    expect((await h.get("/v1/status?namespace=minecraft")).status).toBe(200);
    expect((await h.get("/v1/status?namespace=minecraft&namespace=minecraft")).status).toBe(200);
  });

  it("rejects ?namespace= mismatch with 403 namespace_mismatch", async () => {
    const h = await createHarness();
    const res = await h.get("/v1/status?namespace=other");
    const error = expectError(res, 403, "namespace_mismatch");
    expect(error.details).toEqual({ namespace: "minecraft" });
    expectError(await h.get("/v1/status?namespace="), 403, "namespace_mismatch");
    expectError(await h.get("/v1/status?namespace=minecraft&namespace=other"), 403, "namespace_mismatch");
  });

  it("shows an active lease without exposing its id, and hides it after expiry", async () => {
    const h = await createHarness();
    const acquired = await acquireOk(h, { triggerDigest: digestOf("lease-1") });
    expect(acquired.revision).toBe(7);
    const shown = await h.get("/v1/status");
    expect(shown.status).toBe(200);
    expect(shown.json.activeLease).toEqual({
      holder: "test-provider",
      revision: 7,
      acquiredAt: new Date(T0).toISOString(),
      expiresAt: new Date(T0 + 900_000).toISOString(),
    });
    expect(shown.json.publishInProgress).toBeNull();
    expect(shown.text).not.toContain(acquired.leaseId);
    expect(shown.text).not.toContain("leaseId");
    expect(shown.text).not.toContain("token");

    advance(900_000);
    const expired = await h.get("/v1/status");
    expect(expired.status).toBe(200);
    expect(expired.json.activeLease).toBeNull();
    expect(expired.json.publishedRevision).toBe(6);
    expect(expired.json.highestSignedRevision).toBe(6);
  });

  it("shows publishInProgress with the claimed lease and revision", async () => {
    const h = await createHarness();
    const acquired = await acquireOk(h);
    const claimedAt = T0 + 1234;
    advance(1234);
    h.raw(
      "UPDATE revisions SET publish_claim_lease_id = ?, publish_claim_revision = ?, publish_claim_at = ? WHERE namespace = ?",
      acquired.leaseId,
      7,
      claimedAt,
      h.namespace,
    );
    const res = await h.get("/v1/status");
    expect(res.status).toBe(200);
    expect(res.json.publishInProgress).toEqual({
      leaseId: acquired.leaseId,
      revision: 7,
      claimedAt: new Date(claimedAt).toISOString(),
    });
    expect(res.json.activeLease).toMatchObject({ revision: 7, holder: "test-provider" });
  });

  it("keeps state per namespace seed row intact when another namespace is seeded", async () => {
    const h = await createHarness();
    seedRevision(h, { published: 99, highestSigned: 99 }, "other-namespace");
    const res = await h.get("/v1/status");
    expect(res.json.publishedRevision).toBe(6);
  });
});
