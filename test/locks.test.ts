import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  DEFAULT_NAMESPACE,
  T0,
  acquireOk,
  advance,
  createHarness,
  digestOf,
  installClock,
  insertMachine,
  nowMs,
  seedRevision,
  uninstallClock,
  type Harness,
} from "./helpers/worker";
import { expectError } from "./helpers/expect";

beforeEach(() => {
  installClock();
});

afterEach(() => {
  uninstallClock();
});

const TTL_MS = 900_000;
const iso = (ms: number) => new Date(ms).toISOString();

function rawLease(
  h: Harness,
  options: {
    leaseId: string;
    machineId?: string;
    revision: number;
    triggerDigest?: string;
    force?: number;
    acquiredAt?: number;
    expiresAt?: number;
    namespace?: string;
  },
): void {
  h.raw(
    `INSERT INTO leases (namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    options.namespace ?? h.namespace,
    options.leaseId,
    options.machineId ?? h.machineId,
    options.revision,
    options.triggerDigest ?? digestOf("raw-lease"),
    options.force ?? 0,
    options.acquiredAt ?? T0,
    options.acquiredAt ?? T0,
    options.expiresAt ?? T0 + TTL_MS,
  );
}

function acquireBody(h: Harness, overrides: Record<string, unknown> = {}) {
  return {
    namespace: h.namespace,
    baseRevision: h.revisionRow().published_revision,
    triggerDigest: digestOf(),
    ...overrides,
  };
}

describe("POST /v1/locks/acquire validation", () => {
  it("rejects malformed JSON and missing fields with 400 invalid_request", async () => {
    const h = await createHarness();
    expectError(await h.call("POST", "/v1/locks/acquire", { rawBody: "{not json" }), 400, "invalid_json");
    for (const field of ["namespace", "triggerDigest", "baseRevision"]) {
      const body: Record<string, unknown> = acquireBody(h);
      delete body[field];
      const error = expectError(await h.post("/v1/locks/acquire", body), 400, "invalid_request");
      expect(error.details).toEqual({ field });
    }
    expectError(await h.post("/v1/locks/acquire", []), 400, "invalid_json");
  });

  it("validates triggerDigest format", async () => {
    const h = await createHarness();
    const bad = [
      "sha256:",
      "sha256:" + "A".repeat(64),
      "sha256:" + "a".repeat(63),
      "sha256:" + "a".repeat(65),
      "sha512:" + "a".repeat(64),
      "a".repeat(64),
      " sha256:" + "a".repeat(64),
      "sha256:" + "a".repeat(64) + " ",
    ];
    for (const triggerDigest of bad) {
      const error = expectError(
        await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest })),
        400,
        "invalid_request",
      );
      expect(error.details).toEqual({ field: "triggerDigest" });
    }
    expectError(
      await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: 42 })),
      400,
      "invalid_request",
    );
  });

  it("validates baseRevision is a non-negative integer", async () => {
    const h = await createHarness();
    for (const baseRevision of [-1, 1.5, "6", null, true, Number.MAX_SAFE_INTEGER + 2]) {
      const error = expectError(
        await h.post("/v1/locks/acquire", acquireBody(h, { baseRevision })),
        400,
        "invalid_request",
      );
      expect(error.details).toEqual({ field: "baseRevision" });
    }
  });

  it("validates force is a boolean when present", async () => {
    const h = await createHarness({ canForce: true });
    for (const force of ["true", 1, 0, null, {}]) {
      const error = expectError(
        await h.post("/v1/locks/acquire", acquireBody(h, { force })),
        400,
        "invalid_request",
      );
      expect(error.details).toEqual({ field: "force" });
    }
  });

  it("rejects a namespace that is not the machine namespace (403)", async () => {
    const h = await createHarness();
    const error = expectError(
      await h.post("/v1/locks/acquire", acquireBody(h, { namespace: "other" })),
      403,
      "namespace_mismatch",
    );
    expect(error.details).toEqual({ namespace: "minecraft" });
  });

  it("rejects force=true when the machine lacks can_force (403)", async () => {
    const h = await createHarness({ canForce: false });
    expectError(await h.post("/v1/locks/acquire", acquireBody(h, { force: true })), 403, "force_not_allowed");
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("returns 409 not_bootstrapped when no revisions row exists", async () => {
    const h = await createHarness({ revision: false });
    const error = expectError(
      await h.post("/v1/locks/acquire", { namespace: "minecraft", baseRevision: 0, triggerDigest: digestOf() }),
      409,
      "not_bootstrapped",
    );
    expect(error.details).toEqual({ namespace: "minecraft" });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("returns 409 stale_revision with published/highest details", async () => {
    const h = await createHarness({ revision: { published: 6, highestSigned: 8 } });
    const stale = expectError(await h.post("/v1/locks/acquire", acquireBody(h, { baseRevision: 5 })), 409, "stale_revision");
    expect(stale.details).toEqual({ publishedRevision: 6, highestSignedRevision: 8 });
    const ahead = expectError(await h.post("/v1/locks/acquire", acquireBody(h, { baseRevision: 7 })), 409, "stale_revision");
    expect(ahead.details).toEqual({ publishedRevision: 6, highestSignedRevision: 8 });
    expect(h.leaseRows()).toHaveLength(0);
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 8 });
  });
});

describe("POST /v1/locks/acquire behaviour", () => {
  it("acquires revision published+1 without changing revisions", async () => {
    const h = await createHarness();
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("first") }));
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      state: "acquired",
      leaseId: res.json.leaseId,
      revision: 7,
      namespace: "minecraft",
      generatedBy: "test-provider",
      expiresAt: iso(T0 + TTL_MS),
      heartbeatIntervalSeconds: 180,
      leaseTtlSeconds: 900,
      publishedRevision: 6,
    });
    expect(res.json.leaseId).toMatch(/^[0-9a-f-]{36}$/);

    const lease = h.leaseRow(res.json.leaseId)!;
    expect(lease).toEqual({
      namespace: "minecraft",
      lease_id: res.json.leaseId,
      machine_id: h.machineId,
      revision: 7,
      trigger_digest: digestOf("first"),
      force: 0,
      acquired_at: T0,
      heartbeat_at: T0,
      expires_at: T0 + TTL_MS,
    });
    const revisions = h.revisionRow();
    expect(revisions).toMatchObject({
      namespace: "minecraft",
      published_revision: 6,
      highest_signed_revision: 6,
      last_trigger_digest: null,
      last_published_at: null,
      last_published_by: null,
      publish_claim_lease_id: null,
    });
  });

  it("allocates max(published, highest_signed)+1 when no pending lease exists", async () => {
    const h = await createHarness({ revision: { published: 6, highestSigned: 9 } });
    const acquired = await acquireOk(h);
    expect(acquired.revision).toBe(10);
    expect(acquired.body.publishedRevision).toBe(6);
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 9 });
  });

  it("honours custom TTL and heartbeat interval configuration", async () => {
    const h = await createHarness({ leaseTtlSeconds: "60", heartbeatIntervalSeconds: "20" });
    const res = await h.post("/v1/locks/acquire", acquireBody(h));
    expect(res.status).toBe(200);
    expect(res.json.expiresAt).toBe(iso(T0 + 60_000));
    expect(res.json.leaseTtlSeconds).toBe(60);
    expect(res.json.heartbeatIntervalSeconds).toBe(20);
  });

  it("is idempotent for the same machine, triggerDigest and force", async () => {
    const h = await createHarness();
    const body = acquireBody(h, { triggerDigest: digestOf("retry") });
    const first = await h.post("/v1/locks/acquire", body);
    expect(first.status).toBe(200);
    advance(100_000);
    const second = await h.post("/v1/locks/acquire", body);
    expect(second.status).toBe(200);
    expect(second.json).toEqual({
      ...first.json,
      heartbeatIntervalSeconds: 180,
      leaseTtlSeconds: 900,
    });
    expect(second.json.leaseId).toBe(first.json.leaseId);
    expect(second.json.revision).toBe(7);
    expect(h.leaseRows()).toHaveLength(1);
    expect(h.leaseRow(first.json.leaseId)!.expires_at).toBe(T0 + TTL_MS);
    expect(h.revisionRow().published_revision).toBe(6);
  });

  it("returns lock_held for a different trigger from the same machine", async () => {
    const h = await createHarness();
    const first = await acquireOk(h, { triggerDigest: digestOf("one") });
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("two") }));
    const error = expectError(res, 409, "lock_held");
    expect(error.details).toEqual({ holder: "test-provider", expiresAt: iso(T0 + TTL_MS) });
    expect(h.leaseRow(first.leaseId)).not.toBeNull();
  });

  it("returns lock_held for other machines and never discloses the lease id", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const first = await acquireOk(h, { triggerDigest: digestOf("mine") });
    const res = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digestOf("theirs") }),
    });
    const error = expectError(res, 409, "lock_held");
    expect(error.details).toEqual({ holder: "test-provider", expiresAt: iso(T0 + TTL_MS) });
    expect(res.text).not.toContain(first.leaseId);
  });

  it("returns lock_held even for the same trigger from another machine", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const digest = digestOf("shared");
    await acquireOk(h, { triggerDigest: digest });
    const res = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digest }),
    });
    expectError(res, 409, "lock_held");
  });

  it("treats force differences as a different acquisition", async () => {
    const h = await createHarness({ canForce: true });
    const digest = digestOf("forced");
    const forced = await acquireOk(h, { triggerDigest: digest, force: true });
    expect(forced.body.revision).toBe(7);
    expect(h.leaseRow(forced.leaseId)!.force).toBe(1);

    const unforced = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digest }));
    expectError(unforced, 409, "lock_held");

    const retry = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digest, force: true }));
    expect(retry.status).toBe(200);
    expect(retry.json.leaseId).toBe(forced.leaseId);
  });

  it("reports already_published for a deduplicated trigger without creating a lease", async () => {
    const digest = digestOf("already");
    const h = await createHarness({
      revision: {
        published: 6,
        highestSigned: 6,
        lastTriggerDigest: digest,
        lastPublishedAt: "2026-12-22T09:00:00.000Z",
        lastPublishedBy: "test-provider",
      },
    });
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digest }));
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      state: "already_published",
      publishedRevision: 6,
      publishedAt: "2026-12-22T09:00:00.000Z",
      publishedBy: "test-provider",
      triggerDigest: digest,
    });
    expect(h.leaseRows()).toHaveLength(0);
    expect(h.revisionRow().published_revision).toBe(6);
  });

  it("manages already_published even when an expired lease row is present", async () => {
    const digest = digestOf("already-expired");
    const h = await createHarness({
      revision: { published: 6, highestSigned: 6, lastTriggerDigest: digest },
    });
    rawLease(h, { leaseId: "expired-lease", revision: 7, expiresAt: T0 });
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digest }));
    expect(res.status).toBe(200);
    expect(res.json.state).toBe("already_published");
    expect(h.leaseRow("expired-lease")!.revision).toBe(7);
  });

  it("bypasses dedupe for a force-capable machine using force=true", async () => {
    const digest = digestOf("forced-rerun");
    const h = await createHarness({
      canForce: true,
      revision: { published: 6, highestSigned: 6, lastTriggerDigest: digest },
    });
    const forced = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digest, force: true }));
    expect(forced.status).toBe(200);
    expect(forced.json.state).toBe("acquired");
    expect(forced.json.revision).toBe(7);

    // Without force the very same machine is still deduplicated.
    const h2 = await createHarness({
      canForce: true,
      revision: { published: 6, highestSigned: 6, lastTriggerDigest: digest },
    });
    const unforced = await h2.post("/v1/locks/acquire", acquireBody(h2, { triggerDigest: digest }));
    expect(unforced.status).toBe(200);
    expect(unforced.json.state).toBe("already_published");
  });
});

describe("lease expiry, takeover and revision reuse", () => {
  it("keeps a lease until exactly expires_at, then allows takeover with the same revision", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const first = await acquireOk(h, { triggerDigest: digestOf("lease-1") });

    advance(TTL_MS - 1);
    const stillHeld = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digestOf("lease-2") }),
    });
    expectError(stillHeld, 409, "lock_held");
    expect(stillHeld.json.error.details.expiresAt).toBe(iso(T0 + TTL_MS));

    advance(1); // now === expires_at => expired
    const takeover = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digestOf("lease-2") }),
    });
    expect(takeover.status).toBe(200);
    expect(takeover.json.state).toBe("acquired");
    expect(takeover.json.revision).toBe(7); // reused: expired before sign
    expect(takeover.json.generatedBy).toBe("provider-b");
    expect(takeover.json.expiresAt).toBe(iso(nowMs() + TTL_MS));
    expect(takeover.json.leaseId).not.toBe(first.leaseId);
    expect(takeover.json.publishedRevision).toBe(6);

    expect(h.leaseRows()).toHaveLength(1);
    const lease = h.leaseRow(takeover.json.leaseId)!;
    expect(lease.machine_id).toBe(other.id);
    expect(lease.revision).toBe(7);
    expect(lease.acquired_at).toBe(nowMs());
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 6 });
  });

  it("reuses an expired lease revision even after it was signed (before completion)", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const first = await acquireOk(h, { triggerDigest: digestOf("signed-then-expired") });
    // Simulate signing under the first lease (raises highest_signed_revision to 7).
    h.raw("UPDATE revisions SET highest_signed_revision = 7 WHERE namespace = ?", h.namespace);
    h.raw(
      `INSERT INTO signature_log (signed_at, machine_id, generated_by, namespace, revision, generate_date, lease_id, bucket, protocol, nscl_sha256, success)
       VALUES (?, ?, ?, ?, 7, ?, ?, 'asxz-r2', 'v011', ?, 1)`,
      iso(T0),
      h.machineId,
      h.generatedBy,
      h.namespace,
      iso(T0),
      first.leaseId,
      "0".repeat(64),
    );
    advance(TTL_MS);
    const second = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digestOf("takeover") }),
    });
    expect(second.status).toBe(200);
    expect(second.json.revision).toBe(7); // reused, not bumped to 8
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 7 });
  });

  it("reuses an pending lease revision when highest_signed is already higher", async () => {
    const h = await createHarness({ revision: { published: 6, highestSigned: 9 } });
    rawLease(h, { leaseId: "pending-lease", revision: 8, expiresAt: T0 - 1 });
    const acquired = await acquireOk(h, { triggerDigest: digestOf("reuse-8") });
    expect(acquired.revision).toBe(8);
  });

  it("ignores a stale expired lease revision that is not above published_revision", async () => {
    const h = await createHarness({ revision: { published: 7, highestSigned: 9 } });
    rawLease(h, { leaseId: "stale-lease", revision: 7, expiresAt: T0 - 1 });
    const acquired = await acquireOk(h, { triggerDigest: digestOf("next-10") });
    expect(acquired.revision).toBe(10);
    expect(acquired.body.publishedRevision).toBe(7);
  });

  it("release before sign reuses the revision; release after sign advances the next acquire", async () => {
    const h = await createHarness({ allowedProtocols: "v011" });
    const first = await acquireOk(h, { triggerDigest: digestOf("unsigned") });
    await h.post("/v1/locks/release", { leaseId: first.leaseId });
    const second = await acquireOk(h, { triggerDigest: digestOf("sign-me") });
    expect(second.revision).toBe(7);

    // Sign under the second lease via the real /v1/sign endpoint.
    const signItem = {
      bucket: "asxz-r2",
      protocol: "v011",
      nscl: Buffer.from(
        JSON.stringify({
          filetype: "nscl/v0.11",
          namespace: "minecraft",
          generatedBy: "test-provider",
          generateDate: iso(T0),
          revision: 7,
        }),
      ).toString("base64"),
    };
    const sign = await h.post("/v1/sign", { leaseId: second.leaseId, revision: 7, items: [signItem] });
    expect(sign.status).toBe(200);
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 7 });

    const release = await h.post("/v1/locks/release", { leaseId: second.leaseId });
    expect(release.json).toEqual({ released: true });
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 7 });

    const third = await acquireOk(h, { triggerDigest: digestOf("after-sign-release") });
    expect(third.revision).toBe(8); // MAX(published, highest_signed)+1
    expect(third.body.publishedRevision).toBe(6);
  });

  it("keeps takeover race-free when two machines acquire after expiry", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    await acquireOk(h, { triggerDigest: digestOf("seed") });
    advance(TTL_MS);
    // Simulate the expired row being replaced by a competitor right before our upsert.
    let injected = false;
    h.d1.hooks.beforeStatement = (info) => {
      if (!injected && info.sql.includes("INSERT INTO leases")) {
        injected = true;
        h.raw("DELETE FROM leases WHERE namespace = ?", h.namespace);
        h.raw(
          `INSERT INTO leases (namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at)
           VALUES (?, 'rival-lease', ?, 7, ?, 0, ?, ?, ?)`,
          h.namespace,
          other.id,
          digestOf("rival"),
          nowMs(),
          nowMs(),
          nowMs() + TTL_MS,
        );
      }
    };
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("mine") }));
    const error = expectError(res, 409, "lock_held");
    expect(error.details.holder).toBe("provider-b");
    expect(h.leaseRows()).toHaveLength(1);
    expect(h.leaseRow("rival-lease")).not.toBeNull();
  });

  it("re-reads state and returns stale_revision if published advanced during acquire", async () => {
    const h = await createHarness();
    let injected = false;
    h.d1.hooks.beforeStatement = (info) => {
      if (!injected && info.sql.includes("INSERT INTO leases")) {
        injected = true;
        h.raw("UPDATE revisions SET published_revision = 7, highest_signed_revision = 7 WHERE namespace = ?", h.namespace);
      }
    };
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("race-publish") }));
    const error = expectError(res, 409, "stale_revision");
    expect(error.details).toEqual({ publishedRevision: 7, highestSignedRevision: 7 });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("re-reads state and returns publish_in_progress if a claim appeared during acquire", async () => {
    const h = await createHarness();
    let injected = false;
    h.d1.hooks.beforeStatement = (info) => {
      if (!injected && info.sql.includes("INSERT INTO leases")) {
        injected = true;
        h.raw(
          "UPDATE revisions SET publish_claim_lease_id = 'claim-lease', publish_claim_revision = 7, publish_claim_at = ? WHERE namespace = ?",
          nowMs(),
          h.namespace,
        );
      }
    };
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("race-claim") }));
    const error = expectError(res, 409, "publish_in_progress");
    expect(error.details).toEqual({ leaseId: "claim-lease", revision: 7, claimedAt: iso(nowMs()) });
    expect(h.leaseRows()).toHaveLength(0);
  });

  it("handles two concurrent acquires with a single winner and no extra lease", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const [a, b] = await Promise.all([
      h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("concurrent-a") })),
      h.call("POST", "/v1/locks/acquire", {
        token: other.token,
        body: acquireBody(h, { triggerDigest: digestOf("concurrent-b") }),
      }),
    ]);
    const statuses = [a.status, b.status].sort();
    expect(statuses).toEqual([200, 409]);
    const loser = a.status === 409 ? a : b;
    expectError(loser, 409, "lock_held");
    expect(h.leaseRows()).toHaveLength(1);
    const winner = a.status === 200 ? a : b;
    expect(winner.json.revision).toBe(7);
    expect(h.revisionRow()).toMatchObject({ published_revision: 6, highest_signed_revision: 6 });
  });

  it("returns the same lease for concurrent identical retries", async () => {
    const h = await createHarness();
    const body = acquireBody(h, { triggerDigest: digestOf("same-retry") });
    const [a, b] = await Promise.all([h.post("/v1/locks/acquire", body), h.post("/v1/locks/acquire", body)]);
    expect(a.status).toBe(200);
    expect(b.status).toBe(200);
    expect(a.json.leaseId).toBe(b.json.leaseId);
    expect(a.json.revision).toBe(7);
    expect(b.json.revision).toBe(7);
    expect(h.leaseRows()).toHaveLength(1);
  });
});

describe("publish claim blocks lock operations", () => {
  async function harnessWithClaim() {
    const h = await createHarness();
    const acquired = await acquireOk(h, { triggerDigest: digestOf("claimed") });
    const claimedAt = T0 + 500;
    advance(500);
    h.raw(
      "UPDATE revisions SET publish_claim_lease_id = ?, publish_claim_revision = ?, publish_claim_at = ? WHERE namespace = ?",
      acquired.leaseId,
      7,
      claimedAt,
      h.namespace,
    );
    return { h, acquired, claimedAt };
  }

  it("refuses acquire with 409 publish_in_progress (including for the claimant)", async () => {
    const { h, acquired, claimedAt } = await harnessWithClaim();
    const expected = { leaseId: acquired.leaseId, revision: 7, claimedAt: iso(claimedAt) };
    const asClaimant = await h.post("/v1/locks/acquire", acquireBody(h, { triggerDigest: digestOf("claimed") }));
    expect(expectError(asClaimant, 409, "publish_in_progress").details).toEqual(expected);

    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const asOther = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digestOf("other") }),
    });
    expect(expectError(asOther, 409, "publish_in_progress").details).toEqual(expected);
    expect(h.leaseRows()).toHaveLength(1);
  });

  it("keeps stale_revision semantics ahead of the claim check", async () => {
    const { h } = await harnessWithClaim();
    const res = await h.post("/v1/locks/acquire", acquireBody(h, { baseRevision: 5 }));
    const error = expectError(res, 409, "stale_revision");
    expect(error.details).toEqual({ publishedRevision: 6, highestSignedRevision: 6 });
  });

  it("refuses release with 409 publish_in_progress for the claimed lease", async () => {
    const { h, acquired, claimedAt } = await harnessWithClaim();
    const res = await h.post("/v1/locks/release", { leaseId: acquired.leaseId });
    expect(expectError(res, 409, "publish_in_progress").details).toEqual({
      leaseId: acquired.leaseId,
      revision: 7,
      claimedAt: iso(claimedAt),
    });
    expect(h.leaseRow(acquired.leaseId)).not.toBeNull();

    // Another machine cannot delete the claimed lease either.
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const resOther = await h.call("POST", "/v1/locks/release", {
      token: other.token,
      body: { leaseId: acquired.leaseId },
    });
    expect(resOther.status).toBe(409);
    expect(resOther.json.error.code).toBe("publish_in_progress");
    expect(h.leaseRow(acquired.leaseId)).not.toBeNull();
  });

  it("allows heartbeat to extend the claimed lease", async () => {
    const { h, acquired } = await harnessWithClaim();
    advance(300_000);
    const res = await h.post("/v1/locks/heartbeat", { leaseId: acquired.leaseId });
    expect(res.status).toBe(200);
    expect(res.json.expiresAt).toBe(iso(nowMs() + TTL_MS));
    expect(h.leaseRow(acquired.leaseId)!.expires_at).toBe(nowMs() + TTL_MS);
  });

  it("keeps released:false for unknown lease ids while a claim exists", async () => {
    const { h } = await harnessWithClaim();
    const res = await h.post("/v1/locks/release", { leaseId: "does-not-exist" });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({ released: false });
  });
});

describe("POST /v1/locks/heartbeat", () => {
  it("requires leaseId", async () => {
    const h = await createHarness();
    const error = expectError(await h.post("/v1/locks/heartbeat", {}), 400, "invalid_request");
    expect(error.details).toEqual({ field: "leaseId" });
    expectError(await h.post("/v1/locks/heartbeat", { leaseId: 123 }), 400, "invalid_request");
  });

  it("slides expiry forward for an owned unexpired lease", async () => {
    const h = await createHarness();
    const acquired = await acquireOk(h);
    advance(100_000);
    const res = await h.post("/v1/locks/heartbeat", { leaseId: acquired.leaseId });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({
      leaseId: acquired.leaseId,
      expiresAt: iso(nowMs() + TTL_MS),
      heartbeatIntervalSeconds: 180,
      leaseTtlSeconds: 900,
    });
    const lease = h.leaseRow(acquired.leaseId)!;
    expect(lease.heartbeat_at).toBe(nowMs());
    expect(lease.expires_at).toBe(nowMs() + TTL_MS);
    expect(lease.acquired_at).toBe(T0);

    // Renewal prevents an otherwise-valid takeover.
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    advance(TTL_MS - 10_000); // now 90s past the original expiry, still before the renewed one
    const held = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: acquireBody(h, { triggerDigest: digestOf("late") }),
    });
    expectError(held, 409, "lock_held");
    expect(held.json.error.details.expiresAt).toBe(iso(T0 + 100_000 + TTL_MS));
  });

  it("returns 409 lease_lost for expired leases without extending them", async () => {
    const h = await createHarness();
    const acquired = await acquireOk(h);
    advance(TTL_MS);
    const res = await h.post("/v1/locks/heartbeat", { leaseId: acquired.leaseId });
    expectError(res, 409, "lease_lost");
    const lease = h.leaseRow(acquired.leaseId)!;
    expect(lease.expires_at).toBe(T0 + TTL_MS);
    expect(lease.heartbeat_at).toBe(T0);
  });

  it("returns 409 lease_lost for another machine's or unknown lease", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const acquired = await acquireOk(h);
    const foreign = await h.call("POST", "/v1/locks/heartbeat", {
      token: other.token,
      body: { leaseId: acquired.leaseId },
    });
    expectError(foreign, 409, "lease_lost");
    expectError(await h.post("/v1/locks/heartbeat", { leaseId: "nope" }), 409, "lease_lost");
    expect(h.leaseRow(acquired.leaseId)!.heartbeat_at).toBe(T0);
  });
});

describe("POST /v1/locks/release", () => {
  it("requires leaseId", async () => {
    const h = await createHarness();
    const error = expectError(await h.post("/v1/locks/release", {}), 400, "invalid_request");
    expect(error.details).toEqual({ field: "leaseId" });
  });

  it("releases an owned lease and is idempotent afterwards", async () => {
    const h = await createHarness();
    const acquired = await acquireOk(h);
    const first = await h.post("/v1/locks/release", { leaseId: acquired.leaseId });
    expect(first.status).toBe(200);
    expect(first.json).toEqual({ released: true });
    expect(h.leaseRow(acquired.leaseId)).toBeNull();
    const second = await h.post("/v1/locks/release", { leaseId: acquired.leaseId });
    expect(second.status).toBe(200);
    expect(second.json).toEqual({ released: false });
  });

  it("never deletes another machine's lease", async () => {
    const h = await createHarness();
    const other = insertMachine(h, { name: "machine-b", generatedBy: "provider-b", token: "mf_token_b" });
    const acquired = await acquireOk(h);
    const res = await h.call("POST", "/v1/locks/release", {
      token: other.token,
      body: { leaseId: acquired.leaseId },
    });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({ released: false });
    expect(h.leaseRow(acquired.leaseId)).not.toBeNull();
  });

  it("returns released:false for unknown lease ids", async () => {
    const h = await createHarness();
    const res = await h.post("/v1/locks/release", { leaseId: "missing-lease-id" });
    expect(res.status).toBe(200);
    expect(res.json).toEqual({ released: false });
  });
});

describe("namespace isolation", () => {
  it("keeps leases and revisions separate per namespace", async () => {
    const h = await createHarness();
    seedRevision(h, { published: 3, highestSigned: 3 }, "other-ns");
    const other = insertMachine(h, {
      name: "other-machine",
      generatedBy: "other-provider",
      token: "mf_other_token",
      namespace: "other-ns",
      buckets: ["other-bucket"],
    });
    const mine = await acquireOk(h, { triggerDigest: digestOf("mine") });
    const theirs = await h.call("POST", "/v1/locks/acquire", {
      token: other.token,
      body: { namespace: "other-ns", baseRevision: 3, triggerDigest: digestOf("theirs") },
    });
    expect(theirs.status).toBe(200);
    expect(theirs.json.revision).toBe(4);
    expect(theirs.json.namespace).toBe("other-ns");
    expect(h.leaseRows()).toHaveLength(2);

    // The other namespace's machine cannot heartbeat or release minecraft's lease.
    expectError(
      await h.call("POST", "/v1/locks/heartbeat", { token: other.token, body: { leaseId: mine.leaseId } }),
      409,
      "lease_lost",
    );
    const release = await h.call("POST", "/v1/locks/release", {
      token: other.token,
      body: { leaseId: mine.leaseId },
    });
    expect(release.json).toEqual({ released: false });
    expect(h.leaseRow(mine.leaseId)).not.toBeNull();
    expect(h.leaseRow(theirs.json.leaseId)).not.toBeNull();

    const mineStatus = await h.get("/v1/status");
    const otherStatus = await h.get("/v1/status", { token: other.token });
    expect(mineStatus.json).toMatchObject({
      namespace: DEFAULT_NAMESPACE,
      publishedRevision: 6,
      activeLease: { revision: 7, holder: "test-provider" },
    });
    expect(otherStatus.json).toMatchObject({
      namespace: "other-ns",
      publishedRevision: 3,
      highestSignedRevision: 3,
      activeLease: { revision: 4, holder: "other-provider" },
    });
  });
});
