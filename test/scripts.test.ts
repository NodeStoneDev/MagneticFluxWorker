import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  DATABASE_NAME_RE,
  DEFAULT_DATABASE,
  UsageError,
  extractD1Changes,
  extractD1Groups,
  extractD1Rows,
  parseFlags,
  parseWranglerJson,
  resolveDatabase,
  resolveMode,
  sqlString,
  stripAnsi,
} from "../scripts/d1.mjs";
import {
  IDENT_RE,
  buildCreateSql,
  buildFindMachineSql,
  buildListSql,
  buildReleaseResetLeaseSql,
  buildResetClaimSql,
  buildRevisionStateSql,
  buildRevokeSql,
  buildSetForceSql,
  generateToken,
  hashToken,
  parseBucketsValue,
  runCli as runMachineCli,
  validateIdent,
} from "../scripts/machine.mjs";
import {
  DEFAULT_BASE_URL,
  DEFAULT_NAMESPACE,
  LIVE_PROTOCOLS,
  buildBootstrapSql,
  fetchLatestRevision,
  manifestUrl,
  parseRevisionOverride,
  runCli as runBootstrapCli,
} from "../scripts/bootstrap.mjs";
import { createTestDatabase, executeSqlScript, type SqliteD1 } from "./helpers/d1";

type RunCall = { sql: string; opts: Record<string, unknown> };
type RunResult = { ok: boolean; status?: number; stdout?: string; stderr?: string; parsed?: unknown; error?: string };

function ok(parsed: unknown = []): RunResult {
  return { ok: true, status: 0, stdout: "", stderr: "", parsed, error: "" };
}

function fail(error = "boom", status = 1): RunResult {
  return { ok: false, status, stdout: "", stderr: "", parsed: null, error };
}

function rowsResult(rows: Record<string, unknown>[]): unknown {
  return [{ success: true, results: rows, meta: { changes: 0 } }];
}

function changesResult(changes: number | null): unknown {
  const group: Record<string, unknown> = { success: true, results: [] };
  if (changes !== null) group.meta = { changes };
  return [group];
}

function captureIo(results: RunResult[] | RunResult) {
  const out: string[] = [];
  const err: string[] = [];
  const calls: RunCall[] = [];
  const sequence = Array.isArray(results) ? results : [results];
  let index = 0;
  const run = (sql: string, opts: Record<string, unknown>): RunResult => {
    calls.push({ sql, opts });
    const result = sequence[Math.min(index, sequence.length - 1)];
    index += 1;
    return result!;
  };
  return {
    out,
    err,
    calls,
    io: {
      stdout: (text: string) => out.push(text),
      stderr: (text: string) => err.push(text),
      run,
      now: () => new Date("2026-12-22T10:00:00.000Z"),
      uuid: () => "11111111-2222-3333-4444-555555555555",
      cwd: "/repo",
    },
  };
}

function machineDb(): SqliteD1 {
  return createTestDatabase();
}

function all(db: SqliteD1, sql: string, ...params: unknown[]): Record<string, any>[] {
  return db.raw.prepare(sql).all(...(params as any[])) as Record<string, any>[];
}

function get(db: SqliteD1, sql: string, ...params: unknown[]): Record<string, any> | undefined {
  return db.raw.prepare(sql).get(...(params as any[])) as Record<string, any> | undefined;
}

describe("scripts/d1.mjs helpers", () => {
  it("strips ANSI codes", () => {
    expect(stripAnsi("\u001b[32mok\u001b[0m plain")).toBe("ok plain");
    expect(stripAnsi(undefined)).toBe("");
  });

  it("quotes SQL strings and rejects control characters", () => {
    expect(sqlString("minecraft")).toBe("'minecraft'");
    expect(sqlString("it's")).toBe("'it''s'");
    expect(sqlString("a''b")).toBe("'a''''b'");
    expect(() => sqlString("line\nbreak")).toThrow(UsageError);
    expect(() => sqlString("nul\u0000")).toThrow(UsageError);
    expect(() => sqlString("del\u007f")).toThrow(UsageError);
  });

  it("parses wrangler --json output leniently", () => {
    expect(parseWranglerJson("")).toBeNull();
    expect(parseWranglerJson("   ")).toBeNull();
    expect(parseWranglerJson('[{"results":[],"success":true}]')).toEqual([{ results: [], success: true }]);
    const withBanner =
      "\u001b[36m⛅\u001b[0m some banner\n[{\"results\":[{\"name\":\"a\"}],\"success\":true,\"meta\":{\"changes\":0}}]\nDone.\n";
    expect(parseWranglerJson(withBanner)).toEqual([
      { results: [{ name: "a" }], success: true, meta: { changes: 0 } },
    ]);
    const withTrailing = 'noise before {"result":[{"results":[],"success":true}]} trailing noise';
    expect(parseWranglerJson(withTrailing)).toEqual({ result: [{ results: [], success: true }] });
    expect(parseWranglerJson("not json at all")).toBeNull();
    expect(parseWranglerJson("[broken")).toBeNull();
  });

  it("normalizes result groups, rows and change counts", () => {
    const groups = [
      { results: [], success: true, meta: { changes: 2 } },
      { results: [{ a: 1 }], success: true, meta: { changes: 1 } },
    ];
    expect(extractD1Groups(groups)).toEqual(groups);
    expect(extractD1Groups({ result: groups })).toEqual(groups);
    expect(extractD1Groups({ results: [{ a: 1 }] })).toEqual([{ results: [{ a: 1 }] }]);
    expect(extractD1Groups(null)).toEqual([]);
    expect(extractD1Groups("x")).toEqual([]);
    expect(extractD1Rows(groups)).toEqual([{ a: 1 }]);
    expect(extractD1Rows([{ success: true, meta: {} }])).toBeNull();
    expect(extractD1Changes(groups)).toBe(3);
    expect(extractD1Changes([{ success: true, meta: {} }, { success: true, meta: { changes: 2 } }])).toBe(2);
    expect(extractD1Changes([{ success: true }])).toBeNull();
    expect(extractD1Changes(null)).toBeNull();
  });

  it("parses flags, modes and database names", () => {
    expect(parseFlags(["create", "--name", "a", "--force", "--local"], { valueFlags: ["name"] })).toEqual({
      flags: { local: true, force: true, name: "a" },
      positionals: ["create"],
    });
    expect(parseFlags(["--name=a b", "-h"], { valueFlags: ["name"] })).toEqual({
      flags: { help: true, name: "a b" },
      positionals: [],
    });
    expect(parseFlags(["--database", "db"], { valueFlags: [] }).flags).toEqual({ database: "db" });
    expect(() => parseFlags(["--bogus"], {})).toThrow(/unknown flag --bogus/);
    expect(() => parseFlags(["--name"], { valueFlags: ["name"] })).toThrow(/--name requires a value/);
    expect(() => parseFlags(["--force=1"], {})).toThrow(/--force does not take a value/);
    expect(() => parseFlags(["--local", "--remote"], {})).toThrow(/mutually exclusive/);
    expect(resolveMode({})).toBe("remote");
    expect(resolveMode({ local: true })).toBe("local");
    expect(resolveDatabase({})).toBe(DEFAULT_DATABASE);
    expect(resolveDatabase({ local: true, database: "my-db_1.2" })).toBe("my-db_1.2");
    expect(() => resolveDatabase({ database: "bad db" })).toThrow(/invalid database name/);
    expect(() => resolveDatabase({ database: "-bad" })).toThrow(/invalid database name/);
    expect(DATABASE_NAME_RE.test("a-b_c.d")).toBe(true);
  });
});

describe("scripts/machine.mjs helpers and SQL", () => {
  it("validates identifiers and buckets", () => {
    expect(validateIdent("name", "minecraft")).toBe("minecraft");
    expect(validateIdent("name", "a.b-c_d")).toBe("a.b-c_d");
    expect(validateIdent("name", "a".repeat(64))).toBe("a".repeat(64));
    for (const bad of ["", " a", "a b", "-a", ".a", "a/b", "a\nb", "a".repeat(65), "má"]) {
      expect(() => validateIdent("name", bad)).toThrow(UsageError);
      expect(() => validateIdent("name", bad)).toThrow(/--name must match/);
    }
    expect(parseBucketsValue("asxz-r2")).toEqual(["asxz-r2"]);
    expect(parseBucketsValue(" asxz-r2 , backup-r2 ")).toEqual(["asxz-r2", "backup-r2"]);
    for (const bad of ["", "  ", "a,,b", "a,", ",a", "a,a", "Bad Name", "a b,c"]) {
      expect(() => parseBucketsValue(bad)).toThrow(UsageError);
    }
    expect(() => parseBucketsValue("a,a")).toThrow(/duplicate bucket name "a"/);
    expect(() => parseBucketsValue("a,,b")).toThrow(/empty entry/);
    expect(() => parseBucketsValue("Bad Name")).toThrow(/invalid bucket name "Bad Name"/);
    expect(IDENT_RE.test("a")).toBe(true);
    expect(IDENT_RE.test("_a")).toBe(false);
  });

  it("generates mf_ tokens and stores only their SHA-256", () => {
    const token = generateToken();
    expect(token).toMatch(/^mf_[A-Za-z0-9_-]{43}$/);
    expect(token).not.toBe(generateToken());
    expect(hashToken(token)).toBe(createHash("sha256").update(token, "utf8").digest("hex"));
    expect(hashToken(token)).toHaveLength(64);
  });

  it("builds exact SQL for create/list/revoke/set-force", () => {
    const machine = {
      id: "11111111-2222-3333-4444-555555555555",
      name: "o'connor",
      tokenHash: "a".repeat(64),
      generatedBy: "provider-1",
      namespace: "minecraft",
      buckets: ["asxz-r2", "backup-r2"],
      canForce: true,
      createdAt: "2026-12-22T10:00:00.000Z",
    };
    const createSql = buildCreateSql(machine);
    expect(createSql).toBe(
      "INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at)\n" +
        `VALUES ('11111111-2222-3333-4444-555555555555', 'o''connor', '${"a".repeat(64)}', 'provider-1', 'minecraft', '["asxz-r2","backup-r2"]', 1, 1, '2026-12-22T10:00:00.000Z');\n`,
    );
    expect(buildCreateSql({ ...machine, canForce: false })).toContain(", 0, 1, '");
    expect(buildListSql()).toBe(
      "SELECT id, name, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at\nFROM machines ORDER BY created_at, name;\n",
    );
    expect(buildListSql()).not.toContain("token_hash");
    expect(buildRevokeSql("m1", "2026-12-22T10:00:00.000Z")).toBe(
      "UPDATE machines SET revoked_at = '2026-12-22T10:00:00.000Z', enabled = 0 WHERE name = 'm1' AND revoked_at IS NULL;\n",
    );
    expect(buildSetForceSql("m1", true)).toBe("UPDATE machines SET can_force = 1 WHERE name = 'm1';\n");
    expect(buildSetForceSql("m1", false)).toBe("UPDATE machines SET can_force = 0 WHERE name = 'm1';\n");
    expect(buildFindMachineSql("m1")).toBe(
      "SELECT name, revoked_at, enabled, can_force FROM machines WHERE name = 'm1';\n",
    );
  });

  it("builds exact SQL for reset-claim / revision state / release-lease", () => {
    expect(buildResetClaimSql("minecraft", "lease-1")).toBe(
      "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL WHERE namespace = 'minecraft' AND publish_claim_lease_id = 'lease-1';\n",
    );
    expect(buildRevisionStateSql("minecraft")).toBe(
      "SELECT namespace, published_revision, highest_signed_revision, last_trigger_digest, last_published_at, last_published_by, publish_claim_lease_id, publish_claim_revision, publish_claim_at FROM revisions WHERE namespace = 'minecraft';\n",
    );
    expect(buildReleaseResetLeaseSql("minecraft", "lease-1")).toBe(
      "DELETE FROM leases WHERE lease_id = 'lease-1' AND namespace = 'minecraft' AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.namespace = 'minecraft' AND r.publish_claim_lease_id IS NOT NULL);\n",
    );
  });

  it("executes the generated SQL against the real migration", () => {
    const db = machineDb();
    const machine = {
      id: "11111111-2222-3333-4444-555555555555",
      name: "provider-a",
      tokenHash: hashToken("mf_secret"),
      generatedBy: "provider-a-gen",
      namespace: "minecraft",
      buckets: ["asxz-r2", "backup-r2"],
      canForce: false,
      createdAt: "2026-12-22T10:00:00.000Z",
    };
    executeSqlScript(db, buildCreateSql(machine));
    executeSqlScript(
      db,
      buildCreateSql({
        ...machine,
        id: "22222222-2222-3333-4444-555555555555",
        name: "alpha",
        tokenHash: hashToken("mf_secret2"),
        generatedBy: "provider-b-gen",
        createdAt: "2026-12-21T09:00:00.000Z",
      }),
    );
    // Duplicate name fails the UNIQUE constraint.
    expect(() =>
      executeSqlScript(db, buildCreateSql({ ...machine, id: "33333333-2222-3333-4444-555555555555", tokenHash: "b".repeat(64) })),
    ).toThrow(/UNIQUE/);

    const rows = executeSqlScript(db, buildListSql())[0]!.results!;
    expect(rows.map((row) => row.name)).toEqual(["alpha", "provider-a"]);
    expect(rows[0]).toMatchObject({ buckets: '["asxz-r2","backup-r2"]', can_force: 0, enabled: 1, revoked_at: null });
    expect(rows[1]).toHaveProperty("generated_by", "provider-a-gen");

    // Revoke once, then again (no further change).
    expect(executeSqlScript(db, buildRevokeSql("provider-a", "2026-12-22T10:00:00.000Z"))[0]!.meta!.changes).toBe(1);
    expect(executeSqlScript(db, buildRevokeSql("provider-a", "2026-12-22T11:00:00.000Z"))[0]!.meta!.changes).toBe(0);
    expect(get(db, "SELECT enabled, revoked_at FROM machines WHERE name = ?", "provider-a")).toMatchObject({
      enabled: 0,
      revoked_at: "2026-12-22T10:00:00.000Z",
    });
    expect(executeSqlScript(db, buildRevokeSql("nobody", "2026-12-22T10:00:00.000Z"))[0]!.meta!.changes).toBe(0);

    // set-force toggles.
    expect(executeSqlScript(db, buildSetForceSql("alpha", true))[0]!.meta!.changes).toBe(1);
    expect(get(db, "SELECT can_force FROM machines WHERE name = ?", "alpha")?.can_force).toBe(1);
    expect(executeSqlScript(db, buildSetForceSql("alpha", false))[0]!.meta!.changes).toBe(1);
    expect(get(db, "SELECT can_force FROM machines WHERE name = ?", "alpha")?.can_force).toBe(0);

    // reset-claim only clears the matching claim, keeping the watermarks.
    executeSqlScript(db, buildBootstrapSql({ namespace: "minecraft", revision: 7 }));
    db.raw
      .prepare(
        "UPDATE revisions SET highest_signed_revision = 8, last_trigger_digest = 'sha256:abc', publish_claim_lease_id = 'lease-1', publish_claim_revision = 7, publish_claim_at = 1000 WHERE namespace = ?",
      )
      .run("minecraft");
    db.raw
      .prepare(
        "INSERT INTO leases (namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .run("minecraft", "lease-1", machine.id, 7, "sha256:abc", 0, 900, 900, 1900);

    // Wrong lease id changes nothing.
    expect(executeSqlScript(db, buildResetClaimSql("minecraft", "lease-2"))[0]!.meta!.changes).toBe(0);
    // Wrong namespace changes nothing.
    expect(executeSqlScript(db, buildResetClaimSql("other", "lease-1"))[0]!.meta!.changes).toBe(0);
    // Matching claim is cleared.
    expect(executeSqlScript(db, buildResetClaimSql("minecraft", "lease-1"))[0]!.meta!.changes).toBe(1);
    const state = executeSqlScript(db, buildRevisionStateSql("minecraft"))[0]!.results![0]!;
    expect(state).toMatchObject({
      namespace: "minecraft",
      published_revision: 7,
      highest_signed_revision: 8,
      last_trigger_digest: "sha256:abc",
      publish_claim_lease_id: null,
      publish_claim_revision: null,
      publish_claim_at: null,
    });

    // release-lease deletes the matching lease only.
    expect(executeSqlScript(db, buildReleaseResetLeaseSql("minecraft", "other-lease"))[0]!.meta!.changes).toBe(0);
    expect(executeSqlScript(db, buildReleaseResetLeaseSql("minecraft", "lease-1"))[0]!.meta!.changes).toBe(1);
    expect(get(db, "SELECT COUNT(*) AS n FROM leases")).toMatchObject({ n: 0 });

    // A lease delete is refused while any publish claim is active for the namespace.
    db.raw
      .prepare(
        "INSERT INTO leases (namespace, lease_id, machine_id, revision, trigger_digest, force, acquired_at, heartbeat_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
      )
      .run("minecraft", "lease-3", machine.id, 9, "sha256:def", 0, 900, 900, 1900);
    db.raw
      .prepare(
        "UPDATE revisions SET publish_claim_lease_id = 'lease-other', publish_claim_revision = 9, publish_claim_at = 2000 WHERE namespace = ?",
      )
      .run("minecraft");
    expect(executeSqlScript(db, buildReleaseResetLeaseSql("minecraft", "lease-3"))[0]!.meta!.changes).toBe(0);
    expect(executeSqlScript(db, buildResetClaimSql("minecraft", "lease-other"))[0]!.meta!.changes).toBe(1);
    expect(executeSqlScript(db, buildReleaseResetLeaseSql("minecraft", "lease-3"))[0]!.meta!.changes).toBe(1);
  });
});

describe("machine.mjs CLI", () => {
  it("prints usage and validates the command line", async () => {
    const help = captureIo(ok());
    expect(await runMachineCli(["--help"], help.io)).toBe(0);
    expect(help.out.join("\n")).toContain("Usage: node scripts/machine.mjs <command>");
    expect(help.out.join("\n")).toContain("reset-claim");

    const none = captureIo(ok());
    expect(await runMachineCli([], none.io)).toBe(2);
    expect(none.out.join("\n")).toContain("Usage: node scripts/machine.mjs");

    const unknown = captureIo(ok());
    expect(await runMachineCli(["frobnicate"], unknown.io)).toBe(2);
    expect(unknown.err.join("\n")).toContain('error: unknown command "frobnicate"');

    const extra = captureIo(ok());
    expect(await runMachineCli(["list", "extra"], extra.io)).toBe(2);
    expect(extra.err.join("\n")).toContain('error: unexpected argument "extra"');

    const badFlag = captureIo(ok());
    expect(await runMachineCli(["list", "--bogus"], badFlag.io)).toBe(2);
    expect(badFlag.err.join("\n")).toContain("error: unknown flag --bogus");
    expect(badFlag.calls).toHaveLength(0);
  });

  it("creates a machine, printing the token once and storing its hash", async () => {
    const cap = captureIo(ok(changesResult(1)));
    const code = await runMachineCli(
      [
        "create",
        "--name",
        "provider-a",
        "--generated-by",
        "provider-a-gen",
        "--namespace",
        "minecraft",
        "--buckets",
        "asxz-r2, backup-r2",
        "--force",
        "--local",
        "--database",
        "test-db",
      ],
      cap.io,
    );
    expect(code).toBe(0);
    expect(cap.calls).toHaveLength(1);
    const call = cap.calls[0]!;
    expect(call.opts).toEqual({ mode: "local", database: "test-db", cwd: "/repo" });
    const output = cap.out.join("\n");
    const token = /token:\s+(mf_[A-Za-z0-9_-]+)/.exec(output)?.[1];
    expect(token).toBeDefined();
    expect(token).toMatch(/^mf_[A-Za-z0-9_-]{43}$/);
    expect(output).toContain('Created machine "provider-a" (local database test-db)');
    expect(output).toContain("generatedBy: provider-a-gen");
    expect(output).toContain("buckets:     asxz-r2, backup-r2");
    expect(output).toContain("canForce:    yes");
    expect(output).toContain("Store this token now");
    expect(call.sql).toContain(hashToken(token!));
    expect(call.sql).not.toContain(token!);
    expect(call.sql).toContain("'[\"asxz-r2\",\"backup-r2\"]'");
    expect(call.sql).toContain("'11111111-2222-3333-4444-555555555555'");
    expect(call.sql).toContain("', 1, 1, '2026-12-22T10:00:00.000Z');");
    // And it actually inserts into the real schema.
    const db = machineDb();
    executeSqlScript(db, call.sql);
    const row = get(db, "SELECT * FROM machines WHERE name = ?", "provider-a");
    expect(row).toMatchObject({
      id: "11111111-2222-3333-4444-555555555555",
      token_hash: hashToken(token!),
      generated_by: "provider-a-gen",
      namespace: "minecraft",
      can_force: 1,
      enabled: 1,
      revoked_at: null,
    });
  });

  it("defaults to remote and reports create errors", async () => {
    const cap = captureIo(ok(changesResult(1)));
    const code = await runMachineCli(
      ["create", "--name", "m1", "--generated-by", "g1", "--namespace", "ns", "--buckets", "b1"],
      cap.io,
    );
    expect(code).toBe(0);
    expect(cap.calls[0]!.opts).toEqual({ mode: "remote", database: DEFAULT_DATABASE, cwd: "/repo" });
    expect(cap.out.join("\n")).toContain("(remote database magneticflux-control)");
    expect(cap.out.join("\n")).not.toContain("canForce:    yes");

    for (const missing of ["--name", "--generated-by", "--namespace", "--buckets"]) {
      const base = ["create", "--name", "m1", "--generated-by", "g1", "--namespace", "ns", "--buckets", "b1"];
      const argv = base.filter((part, index) => part !== missing && !(index > 0 && base[index - 1] === missing));
      const failCap = captureIo(ok());
      expect(await runMachineCli(argv, failCap.io)).toBe(2);
      expect(failCap.err.join("\n")).toContain(`create requires ${missing}`);
    }

    const badName = captureIo(ok());
    expect(
      await runMachineCli(
        ["create", "--name", "bad name", "--generated-by", "g1", "--namespace", "ns", "--buckets", "b1"],
        badName.io,
      ),
    ).toBe(2);
    expect(badName.err.join("\n")).toContain("error: --name must match");

    const sqlFail = captureIo(fail("UNIQUE constraint failed", 1));
    expect(
      await runMachineCli(
        ["create", "--name", "m1", "--generated-by", "g1", "--namespace", "ns", "--buckets", "b1"],
        sqlFail.io,
      ),
    ).toBe(1);
    expect(sqlFail.err.join("\n")).toContain('error: could not create machine "m1": UNIQUE constraint failed');
  });

  it("lists machines as a table with the expected columns", async () => {
    const rows = [
      {
        id: "id-1",
        name: "alpha",
        generated_by: "gen-alpha",
        namespace: "minecraft",
        buckets: '["asxz-r2"]',
        can_force: 0,
        enabled: 1,
        created_at: "2026-12-21T09:00:00.000Z",
        revoked_at: null,
      },
      {
        id: "id-2",
        name: "beta",
        generated_by: "gen-beta",
        namespace: "minecraft",
        buckets: "not-json",
        can_force: 1,
        enabled: 0,
        created_at: "2026-12-22T09:00:00.000Z",
        revoked_at: "2026-12-22T10:00:00.000Z",
      },
    ];
    const cap = captureIo(ok(rowsResult(rows)));
    expect(await runMachineCli(["list"], cap.io)).toBe(0);
    const output = cap.out.join("\n");
    expect(output).toContain("NAME");
    expect(output).toContain("GENERATED_BY");
    expect(output).toContain("REVOKED_AT");
    expect(output).toContain("ID");
    expect(output).not.toContain("TOKEN");
    const lines = output.split("\n");
    expect(lines[0]).toContain("NAME");
    expect(lines[1]).toContain("alpha");
    expect(lines[1]).toContain("asxz-r2");
    expect(lines[1]).toMatch(/no\s+yes\s+2026-12-21T09:00:00\.000Z\s+-\s+id-1/);
    expect(lines[2]).toContain("beta");
    expect(lines[2]).toContain("not-json");
    expect(lines[2]).toMatch(/yes\s+no\s+2026-12-22T09:00:00\.000Z\s+2026-12-22T10:00:00\.000Z\s+id-2/);

    const empty = captureIo(ok(rowsResult([])));
    expect(await runMachineCli(["list"], empty.io)).toBe(0);
    expect(empty.out.join("\n")).toBe("No machines in remote database magneticflux-control.");

    const unparsable = captureIo(ok(null));
    expect(await runMachineCli(["list"], unparsable.io)).toBe(1);
    expect(unparsable.err.join("\n")).toContain("could not parse JSON output from wrangler d1 execute");

    const failure = captureIo(fail("network down"));
    expect(await runMachineCli(["list"], failure.io)).toBe(1);
    expect(failure.err.join("\n")).toContain("error: could not list machines: network down");
  });

  it("revokes machines, distinguishes already-revoked and missing", async () => {
    expect(await runMachineCli(["revoke"], captureIo(ok()).io)).toBe(2);

    const fresh = captureIo(ok(changesResult(1)));
    expect(await runMachineCli(["revoke", "--name", "alpha"], fresh.io)).toBe(0);
    expect(fresh.out.join("\n")).toBe(
      'Revoked machine "alpha" (revoked_at=2026-12-22T10:00:00.000Z, enabled=0). Its token no longer authenticates.',
    );
    expect(fresh.calls[0]!.sql).toContain("revoked_at = '2026-12-22T10:00:00.000Z'");

    const already = captureIo(
      ok([
        ...(changesResult(0) as unknown[]),
        ...(rowsResult([{ name: "alpha", revoked_at: "2026-12-20T00:00:00.000Z", enabled: 0, can_force: 0 }]) as unknown[]),
      ]),
    );
    expect(await runMachineCli(["revoke", "--name", "alpha"], already.io)).toBe(0);
    expect(already.out.join("\n")).toBe(
      'Machine "alpha" is already revoked (revoked_at=2026-12-20T00:00:00.000Z).',
    );
    expect(already.calls).toHaveLength(2);

    const missing = captureIo(ok([...(changesResult(0) as unknown[]), ...(rowsResult([]) as unknown[])]));
    expect(await runMachineCli(["revoke", "--name", "ghost"], missing.io)).toBe(1);
    expect(missing.err.join("\n")).toContain('error: machine "ghost" was not found in remote database magneticflux-control');

    const failure = captureIo(fail("db busy"));
    expect(await runMachineCli(["revoke", "--name", "alpha"], failure.io)).toBe(1);
    expect(failure.err.join("\n")).toContain('error: could not revoke machine "alpha": db busy');
  });

  it("updates can_force and validates --allow", async () => {
    const missingName = captureIo(ok());
    expect(await runMachineCli(["set-force", "--allow", "1"], missingName.io)).toBe(2);
    expect(missingName.err.join("\n")).toContain("set-force requires --name");

    const missingAllow = captureIo(ok());
    expect(await runMachineCli(["set-force", "--name", "alpha"], missingAllow.io)).toBe(2);
    expect(missingAllow.err.join("\n")).toContain("set-force requires --allow 0|1");

    const badAllow = captureIo(ok());
    expect(await runMachineCli(["set-force", "--name", "alpha", "--allow", "2"], badAllow.io)).toBe(2);
    expect(badAllow.err.join("\n")).toContain("error: --allow must be 0 or 1");
    expect(badAllow.calls).toHaveLength(0);

    const updated = captureIo(ok(changesResult(1)));
    expect(await runMachineCli(["set-force", "--name", "alpha", "--allow", "1", "--local"], updated.io)).toBe(0);
    expect(updated.out.join("\n")).toBe('Updated machine "alpha": can_force=1 (local database magneticflux-control).');
    expect(updated.calls[0]!.sql).toBe("UPDATE machines SET can_force = 1 WHERE name = 'alpha';\n");
    expect(updated.calls[0]!.opts).toEqual({ mode: "local", database: DEFAULT_DATABASE, cwd: "/repo" });

    const already = captureIo(
      ok([...(changesResult(0) as unknown[]), ...(rowsResult([{ name: "alpha" }]) as unknown[])]),
    );
    expect(await runMachineCli(["set-force", "--name", "alpha", "--allow", "0"], already.io)).toBe(0);
    expect(already.out.join("\n")).toBe('Updated machine "alpha": can_force=0 (remote database magneticflux-control).');
    expect(already.calls).toHaveLength(2);

    const missing = captureIo(ok([...(changesResult(0) as unknown[]), ...(rowsResult([]) as unknown[])]));
    expect(await runMachineCli(["set-force", "--name", "ghost", "--allow", "1"], missing.io)).toBe(1);
    expect(missing.err.join("\n")).toContain('error: machine "ghost" was not found in remote database magneticflux-control');

    const failure = captureIo(fail("db busy"));
    expect(await runMachineCli(["set-force", "--name", "alpha", "--allow", "1"], failure.io)).toBe(1);
    expect(failure.err.join("\n")).toContain('error: could not update machine "alpha": db busy');
  });
});

describe("reset-claim CLI", () => {
  const stateRow = (overrides: Record<string, unknown> = {}) => ({
    namespace: "minecraft",
    published_revision: 6,
    highest_signed_revision: 8,
    last_trigger_digest: "sha256:abc",
    last_published_at: "2026-12-20T07:25:05Z",
    last_published_by: "ncs-magneticflux-worker",
    publish_claim_lease_id: null,
    publish_claim_revision: null,
    publish_claim_at: null,
    ...overrides,
  });

  it("requires namespace, a valid lease id and --confirm-stopped", async () => {
    const noNs = captureIo(ok());
    expect(await runMachineCli(["reset-claim", "--lease-id", "lease-1"], noNs.io)).toBe(2);
    expect(noNs.err.join("\n")).toContain("reset-claim requires --namespace");

    const noLease = captureIo(ok());
    expect(await runMachineCli(["reset-claim", "--namespace", "minecraft"], noLease.io)).toBe(2);
    expect(noLease.err.join("\n")).toContain("reset-claim requires --lease-id");

    for (const badLease of ["bad lease", "a/b", "", "x".repeat(65)]) {
      const cap = captureIo(ok());
      expect(
        await runMachineCli(["reset-claim", "--namespace", "minecraft", "--lease-id", badLease, "--confirm-stopped"], cap.io),
      ).toBe(2);
      expect(cap.err.join("\n")).toContain("error: --lease-id is not a valid lease id");
      expect(cap.calls).toHaveLength(0);
    }

    const unconfirmed = captureIo(ok());
    expect(await runMachineCli(["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1"], unconfirmed.io)).toBe(2);
    expect(unconfirmed.err.join("\n")).toContain("refusing to reset a publish claim without --confirm-stopped");
    expect(unconfirmed.out).toHaveLength(0);
    expect(unconfirmed.calls).toHaveLength(0);
  });

  it("clears the matching claim, prints state, and optionally deletes the lease", async () => {
    const claimed = stateRow({
      publish_claim_lease_id: null,
      publish_claim_revision: null,
      publish_claim_at: null,
    });
    const cap = captureIo([
      ok(changesResult(1)),
      ok(rowsResult([claimed])),
      ok(changesResult(1)),
    ]);
    const code = await runMachineCli(
      [
        "reset-claim",
        "--namespace",
        "minecraft",
        "--lease-id",
        "lease-1",
        "--confirm-stopped",
        "--release-lease",
        "--local",
      ],
      cap.io,
    );
    expect(code).toBe(0);
    expect(cap.calls).toHaveLength(3);
    expect(cap.calls[0]!.sql).toBe(buildResetClaimSql("minecraft", "lease-1"));
    expect(cap.calls[1]!.sql).toBe(buildRevisionStateSql("minecraft"));
    expect(cap.calls[2]!.sql).toBe(buildReleaseResetLeaseSql("minecraft", "lease-1"));
    expect(cap.calls[0]!.opts).toEqual({ mode: "local", database: DEFAULT_DATABASE, cwd: "/repo" });
    const output = cap.out.join("\n");
    expect(output).toContain("WARNING: reset-claim is only safe after the old provider process holding the lease has been stopped.");
    expect(output).toContain("highest_signed_revision is retained");
    expect(output).toContain('Cleared publish claim for namespace "minecraft" (was lease lease-1).');
    expect(output).toContain(
      "State: namespace=minecraft publishedRevision=6 highestSignedRevision=8 publishClaim=none lastTriggerDigest=sha256:abc lastPublishedAt=2026-12-20T07:25:05Z lastPublishedBy=ncs-magneticflux-worker",
    );
    expect(output).toContain("Deleted lease lease-1 (--release-lease).");
    expect(output).toContain("Restart the provider to continue");

    // Without --release-lease, only the claim reset + state query run.
    const noRelease = captureIo([ok(changesResult(1)), ok(rowsResult([claimed]))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped"],
        noRelease.io,
      ),
    ).toBe(0);
    expect(noRelease.calls).toHaveLength(2);
    expect(noRelease.out.join("\n")).not.toContain("Deleted lease");
  });

  it("reports claim mismatches and no-op states without deleting anything", async () => {
    const otherClaim = stateRow({
      publish_claim_lease_id: "lease-2",
      publish_claim_revision: 8,
      publish_claim_at: Date.parse("2026-12-22T10:00:00.000Z"),
    });
    const mismatch = captureIo([ok(changesResult(0)), ok(rowsResult([otherClaim]))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped", "--release-lease"],
        mismatch.io,
      ),
    ).toBe(1);
    expect(mismatch.err.join("\n")).toContain(
      'error: publish claim for namespace "minecraft" belongs to lease lease-2 (revision 8), not lease-1; nothing changed.',
    );
    const mismatchOut = mismatch.out.join("\n");
    expect(mismatchOut).toContain(
      "publishClaim=lease lease-2 revision 8 claimedAt 2026-12-22T10:00:00.000Z",
    );
    expect(mismatchOut).not.toContain("Restart the provider");
    expect(mismatch.calls).toHaveLength(2);

    const noClaim = captureIo([ok(changesResult(0)), ok(rowsResult([stateRow()]))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped"],
        noClaim.io,
      ),
    ).toBe(0);
    expect(noClaim.out.join("\n")).toContain('No publish claim is set for namespace "minecraft"; nothing to reset.');
    expect(noClaim.out.join("\n")).toContain(
      "State: namespace=minecraft publishedRevision=6 highestSignedRevision=8 publishClaim=none lastTriggerDigest=sha256:abc lastPublishedAt=2026-12-20T07:25:05Z lastPublishedBy=ncs-magneticflux-worker",
    );

    // The UPDATE reported no change count, but the state row proves the claim is no longer ours.
    const inferredCleared = captureIo([ok(changesResult(null)), ok(rowsResult([stateRow()]))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped"],
        inferredCleared.io,
      ),
    ).toBe(0);
    expect(inferredCleared.out.join("\n")).toContain('Cleared publish claim for namespace "minecraft" (was lease lease-1).');
  });

  it("handles changed=1 with no state row, unconfirmable state, and SQL failures", async () => {
    const noRow = captureIo([ok(changesResult(1)), ok(rowsResult([]))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped"],
        noRow.io,
      ),
    ).toBe(0);
    expect(noRow.out.join("\n")).toContain('Cleared publish claim for namespace "minecraft" (was lease lease-1).');
    expect(noRow.out.join("\n")).not.toContain("State:");

    const unconfirmed = captureIo([ok(changesResult(0)), ok(rowsResult([]))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped"],
        unconfirmed.io,
      ),
    ).toBe(1);
    expect(unconfirmed.err.join("\n")).toContain(
      'error: could not confirm the publish claim reset for namespace "minecraft" (no state row returned).',
    );

    const resetFail = captureIo(fail("update failed"));
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped"],
        resetFail.io,
      ),
    ).toBe(1);
    expect(resetFail.err.join("\n")).toContain("error: could not reset publish claim: update failed");
    expect(resetFail.calls).toHaveLength(1);

    // The claim reset succeeded, but deleting the lease failed: exit 1 with a clear message.
    const deleteFail = captureIo([ok(changesResult(1)), ok(rowsResult([stateRow()])), fail("delete failed")]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped", "--release-lease"],
        deleteFail.io,
      ),
    ).toBe(1);
    expect(deleteFail.err.join("\n")).toContain(
      "error: publish claim was cleared, but deleting the lease failed: delete failed",
    );
    expect(deleteFail.out.join("\n")).toContain("Cleared publish claim");

    // The lease was already gone / a claim reappeared: still a success, with an explanation.
    const deletedZero = captureIo([ok(changesResult(1)), ok(rowsResult([stateRow()])), ok(changesResult(0))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped", "--release-lease"],
        deletedZero.io,
      ),
    ).toBe(0);
    expect(deletedZero.out.join("\n")).toContain(
      "Lease lease-1 was not deleted (not present, or a publish claim is active again).",
    );

    const deletedUnknown = captureIo([ok(changesResult(1)), ok(rowsResult([stateRow()])), ok(changesResult(null))]);
    expect(
      await runMachineCli(
        ["reset-claim", "--namespace", "minecraft", "--lease-id", "lease-1", "--confirm-stopped", "--release-lease"],
        deletedUnknown.io,
      ),
    ).toBe(0);
    expect(deletedUnknown.out.join("\n")).toContain(
      "Lease delete for lease-1 was issued; wrangler did not report a change count.",
    );
  });
});

describe("bootstrap.mjs helpers and SQL", () => {
  it("builds manifest URLs and parses revision overrides", () => {
    expect(DEFAULT_BASE_URL).toBe("https://compass.nodest.one");
    expect(DEFAULT_NAMESPACE).toBe("minecraft");
    expect(LIVE_PROTOCOLS).toEqual(["v010", "v011"]);
    expect(manifestUrl("https://compass.nodest.one", "v011", "minecraft")).toBe(
      "https://compass.nodest.one/v011/minecraft/latest.json",
    );
    expect(manifestUrl("https://example.test/compass/", "v010", "ns-1")).toBe(
      "https://example.test/compass/v010/ns-1/latest.json",
    );
    expect(parseRevisionOverride("0")).toBe(0);
    expect(parseRevisionOverride("6")).toBe(6);
    expect(parseRevisionOverride("9007199254740991")).toBe(9007199254740991);
    for (const bad of ["", "-1", "1.5", " 7", "7 ", "abc", "9007199254740992", "+7", "07a"]) {
      expect(() => parseRevisionOverride(bad)).toThrow(UsageError);
    }
    expect(() => parseRevisionOverride("9007199254740992")).toThrow(/too large/);
    expect(() => parseRevisionOverride("abc")).toThrow(/non-negative integer/);
  });

  it("fetches live revisions and validates responses", async () => {
    const calls: Array<{ url: string; init: any }> = [];
    const fetchImpl = async (url: string, init: any) => {
      calls.push({ url, init });
      return {
        ok: true,
        status: 200,
        json: async () => ({
          revision: 6,
          namespace: "minecraft",
          generatedBy: "ncs-magneticflux-worker-cn-s2",
          generateDate: "2026-12-20T07:25:05Z",
          filetype: "nscl/v0.11",
        }),
      };
    };
    const live = await fetchLatestRevision({
      baseUrl: "https://compass.nodest.one/",
      protocol: "v011",
      namespace: "minecraft",
      fetchImpl: fetchImpl as unknown as typeof fetch,
    });
    expect(live).toEqual({
      protocol: "v011",
      url: "https://compass.nodest.one/v011/minecraft/latest.json",
      revision: 6,
      generatedBy: "ncs-magneticflux-worker-cn-s2",
      generateDate: "2026-12-20T07:25:05Z",
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]!.init.headers).toEqual({ accept: "application/json" });
    expect(calls[0]!.init.signal).toBeDefined();

    // Optional fields are normalized; missing namespace is accepted.
    const minimal = await fetchLatestRevision({
      baseUrl: "https://x.test",
      protocol: "v010",
      namespace: "minecraft",
      fetchImpl: (async () => ({
        ok: true,
        status: 200,
        json: async () => ({ revision: 0, generatedBy: 5 }),
      })) as unknown as typeof fetch,
    });
    expect(minimal).toMatchObject({ revision: 0, generatedBy: null, generateDate: null });

    const expectFailure = async (fetchImpl: (url: string, init: any) => Promise<any>, pattern: RegExp) => {
      await expect(
        fetchLatestRevision({
          baseUrl: "https://x.test",
          protocol: "v011",
          namespace: "minecraft",
          fetchImpl: fetchImpl as unknown as typeof fetch,
        }),
      ).rejects.toThrow(pattern);
    };
    await expectFailure(async () => {
      throw new Error("socket hang up");
    }, /GET https:\/\/x\.test\/v011\/minecraft\/latest\.json failed: socket hang up/);
    await expectFailure(async () => ({ ok: false, status: 503, json: async () => ({}) }), /returned HTTP 503/);
    await expectFailure(
      async () => ({
        ok: true,
        status: 200,
        json: async () => {
          throw new SyntaxError("bad json");
        },
      }),
      /did not return valid JSON/,
    );
    await expectFailure(async () => ({ ok: true, status: 200, json: async () => [] }), /did not return a JSON object/);
    await expectFailure(async () => ({ ok: true, status: 200, json: async () => null }), /did not return a JSON object/);
    for (const revision of [undefined, "6", -1, 1.5, null]) {
      await expectFailure(
        async () => ({ ok: true, status: 200, json: async () => ({ revision, namespace: "minecraft" }) }),
        /has no non-negative integer revision/,
      );
    }
    await expectFailure(
      async () => ({ ok: true, status: 200, json: async () => ({ revision: 6, namespace: "other" }) }),
      /namespace "other" does not match "minecraft"/,
    );
  });

  it("builds and applies an upsert that only raises revision watermarks", () => {
    const sql = buildBootstrapSql({ namespace: "minecraft", revision: 6 });
    expect(sql).toBe(
      "INSERT INTO revisions (namespace, published_revision, highest_signed_revision)\n" +
        "VALUES ('minecraft', 6, 6)\n" +
        "ON CONFLICT(namespace) DO UPDATE SET\n" +
        "  published_revision = MAX(revisions.published_revision, excluded.published_revision),\n" +
        "  highest_signed_revision = MAX(revisions.highest_signed_revision, excluded.highest_signed_revision);\n" +
        "SELECT namespace, published_revision, highest_signed_revision, last_trigger_digest, last_published_at, last_published_by FROM revisions WHERE namespace = 'minecraft';\n",
    );
    const db = machineDb();
    // First run inserts.
    let results = executeSqlScript(db, buildBootstrapSql({ namespace: "minecraft", revision: 6 }));
    expect(results).toHaveLength(2);
    expect(results[1]!.results).toEqual([
      {
        namespace: "minecraft",
        published_revision: 6,
        highest_signed_revision: 6,
        last_trigger_digest: null,
        last_published_at: null,
        last_published_by: null,
      },
    ]);
    // Set the publication metadata; a lower seed must not lower or touch it.
    db.raw
      .prepare(
        "UPDATE revisions SET last_trigger_digest = 'sha256:abc', last_published_at = '2026-12-20T07:25:05Z', last_published_by = 'worker' WHERE namespace = ?",
      )
      .run("minecraft");
    results = executeSqlScript(db, buildBootstrapSql({ namespace: "minecraft", revision: 4 }));
    expect(results[1]!.results).toEqual([
      {
        namespace: "minecraft",
        published_revision: 6,
        highest_signed_revision: 6,
        last_trigger_digest: "sha256:abc",
        last_published_at: "2026-12-20T07:25:05Z",
        last_published_by: "worker",
      },
    ]);
    // A higher seed raises both watermarks but keeps last_* untouched.
    results = executeSqlScript(db, buildBootstrapSql({ namespace: "minecraft", revision: 9 }));
    expect(results[1]!.results![0]).toMatchObject({
      published_revision: 9,
      highest_signed_revision: 9,
      last_trigger_digest: "sha256:abc",
      last_published_by: "worker",
    });
    // Separate namespaces are independent.
    executeSqlScript(db, buildBootstrapSql({ namespace: "other", revision: 2 }));
    expect(all(db, "SELECT namespace, published_revision, highest_signed_revision FROM revisions ORDER BY namespace")).toEqual([
      { namespace: "minecraft", published_revision: 9, highest_signed_revision: 9 },
      { namespace: "other", published_revision: 2, highest_signed_revision: 2 },
    ]);
  });
});

describe("bootstrap.mjs CLI", () => {
  function bootstrapIo(
    results: RunResult[] | RunResult,
    fetchImpl?: (url: string, init: any) => Promise<any>,
  ) {
    const cap = captureIo(results);
    const urls: string[] = [];
    const fetch = async (url: string, init: any) => {
      urls.push(url);
      if (!fetchImpl) throw new Error("unexpected fetch");
      return fetchImpl(url, init);
    };
    return { ...cap, urls, io: { ...cap.io, fetch } };
  }
  const liveResponse = (revision: number, extra: Record<string, unknown> = {}) => async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      revision,
      namespace: "minecraft",
      generatedBy: "ncs-magneticflux-worker-cn-s2",
      generateDate: "2026-12-20T07:25:05Z",
      ...extra,
    }),
  });
  const stateRows = (row: Record<string, unknown>) => rowsResult([row]);
  const defaultState = {
    namespace: "minecraft",
    published_revision: 7,
    highest_signed_revision: 7,
    last_trigger_digest: null,
    last_published_at: null,
    last_published_by: null,
  };

  it("prints help, rejects positionals, and validates inputs", async () => {
    const help = bootstrapIo(ok());
    expect(await runBootstrapCli(["--help"], help.io)).toBe(0);
    expect(help.out.join("\n")).toContain("Usage: node scripts/bootstrap.mjs");
    expect(help.calls).toHaveLength(0);

    const positional = bootstrapIo(ok());
    expect(await runBootstrapCli(["extra"], positional.io)).toBe(2);
    expect(positional.err.join("\n")).toContain('error: unexpected argument "extra"');

    const badFlag = bootstrapIo(ok());
    expect(await runBootstrapCli(["--bogus"], badFlag.io)).toBe(2);
    expect(badFlag.err.join("\n")).toContain("error: unknown flag --bogus");

    const badRevision = bootstrapIo(ok());
    expect(await runBootstrapCli(["--revision", "-1"], badRevision.io)).toBe(2);
    expect(badRevision.err.join("\n")).toContain("--revision must be a non-negative integer");

    const badNamespace = bootstrapIo(ok());
    expect(await runBootstrapCli(["--revision", "7", "--namespace", "bad ns"], badNamespace.io)).toBe(2);
    expect(badNamespace.err.join("\n")).toContain("invalid --namespace");

    const badUrl = bootstrapIo(ok());
    expect(await runBootstrapCli(["--revision", "7", "--base-url", "ftp://x"], badUrl.io)).toBe(2);
    expect(badUrl.err.join("\n")).toContain("--base-url must be an http(s) URL");
  });

  it("seeds from --revision without fetching", async () => {
    const cap = bootstrapIo(ok([...((changesResult(1) as unknown[])), ...(stateRows(defaultState) as unknown[])]));
    expect(await runBootstrapCli(["--revision", "7", "--local"], cap.io)).toBe(0);
    expect(cap.urls).toEqual([]);
    expect(cap.calls).toHaveLength(1);
    expect(cap.calls[0]!.sql).toBe(buildBootstrapSql({ namespace: "minecraft", revision: 7 }));
    expect(cap.calls[0]!.opts).toEqual({ mode: "local", database: DEFAULT_DATABASE, cwd: "/repo" });
    const output = cap.out.join("\n");
    expect(output).toContain("Using revision override 7 (live manifests not queried).");
    expect(output).toContain(
      'Bootstrapped namespace "minecraft" in local database magneticflux-control with seed revision 7 from --revision override.',
    );
    expect(output).toContain(
      "Current state: publishedRevision=7 highestSignedRevision=7 lastTriggerDigest=null lastPublishedAt=null lastPublishedBy=null",
    );
  });

  it("reads v010 and v011 live manifests and seeds with the maximum", async () => {
    let index = 0;
    const revisions = [6, 7];
    const cap = bootstrapIo(
      ok([...(changesResult(1) as unknown[]), ...(stateRows({ ...defaultState, published_revision: 7, highest_signed_revision: 7 }) as unknown[])]),
      async () => liveResponse(revisions[index++]!)(),
    );
    expect(await runBootstrapCli([], cap.io)).toBe(0);
    expect(cap.urls).toEqual([
      "https://compass.nodest.one/v010/minecraft/latest.json",
      "https://compass.nodest.one/v011/minecraft/latest.json",
    ]);
    expect(cap.calls[0]!.opts).toEqual({ mode: "remote", database: DEFAULT_DATABASE, cwd: "/repo" });
    expect(cap.calls[0]!.sql).toBe(buildBootstrapSql({ namespace: "minecraft", revision: 7 }));
    const output = cap.out.join("\n");
    expect(output).toContain("Live v010: revision 6 (generatedBy ncs-magneticflux-worker-cn-s2, generateDate 2026-12-20T07:25:05Z)");
    expect(output).toContain("Live v011: revision 7 (generatedBy ncs-magneticflux-worker-cn-s2, generateDate 2026-12-20T07:25:05Z)");
    expect(output).toContain(
      'Bootstrapped namespace "minecraft" in remote database magneticflux-control with seed revision 7 from live manifests (v010=6, v011=7).',
    );
    expect(cap.err).toEqual([]);

    // v010 higher than v011: the maximum wins.
    const cap2 = bootstrapIo(
      ok([...(changesResult(1) as unknown[]), ...(stateRows({ ...defaultState, published_revision: 9, highest_signed_revision: 9 }) as unknown[])]),
      async (url) => liveResponse(url.includes("/v010/") ? 9 : 7, { namespace: "test-ns" })(),
    );
    expect(await runBootstrapCli(["--namespace", "test-ns", "--base-url", "https://example.test/"], cap2.io)).toBe(0);
    expect(cap2.urls).toEqual([
      "https://example.test/v010/test-ns/latest.json",
      "https://example.test/v011/test-ns/latest.json",
    ]);
    expect(cap2.calls[0]!.sql).toBe(buildBootstrapSql({ namespace: "test-ns", revision: 9 }));
    expect(cap2.out.join("\n")).toContain("from live manifests (v010=9, v011=7)");
  });

  it("warns on a partial live failure but still bootstraps with what it read", async () => {
    const cap = bootstrapIo(
      ok([...(changesResult(1) as unknown[]), ...(stateRows(defaultState) as unknown[])]),
      async (url) => {
        if (url.includes("/v010/")) throw new Error("boom");
        return liveResponse(7)();
      },
    );
    expect(await runBootstrapCli([], cap.io)).toBe(0);
    expect(cap.err.join("\n")).toContain(
      "warning: could not read live v010 manifest: GET https://compass.nodest.one/v010/minecraft/latest.json failed: boom",
    );
    expect(cap.out.join("\n")).toContain("Live v011: revision 7");
    expect(cap.out.join("\n")).toContain("from live manifests (v011=7)");
    expect(cap.calls[0]!.sql).toBe(buildBootstrapSql({ namespace: "minecraft", revision: 7 }));
  });

  it("fails without touching D1 when no live manifest can be read", async () => {
    const cap = bootstrapIo(ok(), async () => {
      throw new Error("offline");
    });
    expect(await runBootstrapCli([], cap.io)).toBe(1);
    expect(cap.calls).toHaveLength(0);
    const errText = cap.err.join("\n");
    expect(errText).toContain("warning: could not read live v010 manifest");
    expect(errText).toContain("warning: could not read live v011 manifest");
    expect(errText).toContain("error: no live manifest could be read; revisions row was not changed.");
    expect(errText).toContain("Re-run with --revision <N> to seed explicitly");
  });

  it("reports D1 failures, missing rows, and higher existing revisions", async () => {
    const failCap = bootstrapIo(fail("d1 exploded"));
    expect(await runBootstrapCli(["--revision", "7"], failCap.io)).toBe(1);
    expect(failCap.err.join("\n")).toContain("error: could not upsert revisions row: d1 exploded");

    const noRows = bootstrapIo(ok(changesResult(1)));
    expect(await runBootstrapCli(["--revision", "7"], noRows.io)).toBe(0);
    expect(noRows.out.join("\n")).toContain(
      "SQL applied, but wrangler did not return the resulting row; verify with a SELECT if needed.",
    );

    const higher = bootstrapIo(
      ok([...(changesResult(1) as unknown[]), ...(stateRows({ ...defaultState, published_revision: 10, highest_signed_revision: 10 }) as unknown[])]),
    );
    expect(await runBootstrapCli(["--revision", "7"], higher.io)).toBe(0);
    expect(higher.out.join("\n")).toContain(
      "Existing revision is higher than the seed; it was left unchanged (revisions never decrease).",
    );
  });
});
