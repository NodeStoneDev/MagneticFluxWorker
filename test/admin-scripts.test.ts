import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_DATABASE, UsageError } from "../scripts/d1.mjs";
import {
  MAX_CONFIG_BYTES,
  buildSetConfigSql,
  buildShowConfigSql,
  parseConfigText,
  runCli as runConfigCli,
  validateMachineName,
} from "../scripts/config.mjs";
import {
  DEFAULT_ACCESS_KEY_ENV,
  DEFAULT_REGION,
  DEFAULT_SECRET_KEY_ENV,
  buildCredentialDeleteSql,
  buildCredentialListSql,
  buildCredentialUpsertSql,
  credentialAad,
  decryptCredential,
  encryptCredential,
  normalizeEndpoint,
  parseEncryptionKey,
  parseForcePathStyle,
  runCli as runCredentialsCli,
  validateBucketAlias,
  validateEnvName,
  validatePrefix,
  validateRegion,
  validateS3Bucket,
} from "../scripts/credentials.mjs";
import {
  decryptCredential as workerDecryptCredential,
  encryptCredential as workerEncryptCredential,
  parseCredentialEncryptionKey,
} from "../src/credentials";
import { createTestDatabase, executeSqlScript, type SqliteD1 } from "./helpers/d1";
import { TEST_CREDENTIAL_ENCRYPTION_KEY } from "./helpers/env";

type RunCall = { sql: string; opts: Record<string, unknown> };
type RunResult = {
  ok: boolean;
  status?: number;
  stdout?: string;
  stderr?: string;
  parsed?: unknown;
  error?: string;
};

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

interface AdminIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  run: (sql: string, opts: Record<string, unknown>) => RunResult;
  cwd: string;
  env?: Record<string, string | undefined>;
  now?: () => Date;
}

function captureIo(
  results: RunResult[] | RunResult,
  extra: Partial<AdminIo> = {},
): { out: string[]; err: string[]; calls: RunCall[]; io: AdminIo } {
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
      cwd: "/repo",
      ...extra,
    },
  };
}

/** Runner that executes the generated SQL against the real node:sqlite database. */
function dbRunner(
  db: SqliteD1,
  calls: RunCall[],
): (sql: string, opts: Record<string, unknown>) => RunResult {
  return (sql, opts) => {
    calls.push({ sql, opts });
    try {
      const parsed = executeSqlScript(db, sql);
      return { ok: true, status: 0, stdout: JSON.stringify(parsed), stderr: "", parsed, error: "" };
    } catch (error) {
      return {
        ok: false,
        status: 1,
        stdout: "",
        stderr: "",
        parsed: null,
        error: error instanceof Error ? error.message : String(error),
      };
    }
  };
}

function all(db: SqliteD1, sql: string, ...params: unknown[]): Record<string, any>[] {
  return db.raw.prepare(sql).all(...(params as any[])) as Record<string, any>[];
}

function get(db: SqliteD1, sql: string, ...params: unknown[]): Record<string, any> | undefined {
  const row = db.raw.prepare(sql).get(...(params as any[]));
  return row === undefined ? undefined : ({ ...row } as Record<string, any>);
}

function insertMachineRow(db: SqliteD1, name: string): void {
  db.raw
    .prepare(
      "INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, 0, 1, ?)",
    )
    .run(
      `id-${name}`,
      name,
      "a".repeat(64),
      `gen-${name}`,
      "minecraft",
      JSON.stringify(["asxz-r2"]),
      "2026-01-01T00:00:00.000Z",
    );
}

let tmpDir: string | undefined;

function freshTmpDir(): string {
  tmpDir = mkdtempSync(join(tmpdir(), "mf-admin-scripts-"));
  return tmpDir;
}

afterEach(() => {
  if (tmpDir) {
    rmSync(tmpDir, { recursive: true, force: true });
    tmpDir = undefined;
  }
});

// ---------------------------------------------------------------------------
// scripts/config.mjs
// ---------------------------------------------------------------------------

describe("scripts/config.mjs helpers", () => {
  it("parseConfigText accepts only JSON objects and canonicalizes", () => {
    expect(parseConfigText('{ "b": 1, "a": 2 }')).toBe('{"b":1,"a":2}');
    const tricky = { s: "semi;colon -- dash 'quote'" };
    expect(parseConfigText(JSON.stringify(tricky))).toBe(JSON.stringify(tricky));
    for (const bad of ["", "  \n", "not json", "[1,2]", "null", "42", '"text"']) {
      expect(() => parseConfigText(bad)).toThrow(UsageError);
    }
  });

  it("validates machine names", () => {
    expect(validateMachineName("provider-a_1.test")).toBe("provider-a_1.test");
    for (const bad of ["", "-bad", "has space", "a/b", "x".repeat(65)]) {
      expect(() => validateMachineName(bad)).toThrow(UsageError);
    }
  });

  it("SQL builders escape tricky strings and increment config_version", () => {
    const db = createTestDatabase();
    insertMachineRow(db, "alpha");
    const configJson = JSON.stringify({ note: "it's a ; test -- dash" });
    const first = executeSqlScript(db, buildSetConfigSql("alpha", configJson));
    expect(first[0]!.results).toEqual([{ config_version: 1 }]);
    let row = get(db, "SELECT config_json, config_version FROM machines WHERE name = ?", "alpha");
    expect(row!.config_json).toBe(configJson);
    expect(row!.config_version).toBe(1);

    const second = executeSqlScript(db, buildSetConfigSql("alpha", configJson));
    expect(second[0]!.results).toEqual([{ config_version: 2 }]);
    row = get(db, "SELECT config_json, config_version FROM machines WHERE name = ?", "alpha");
    expect(row!.config_version).toBe(2);

    // Missing machine: RETURNING yields no rows.
    expect(executeSqlScript(db, buildSetConfigSql("missing", configJson))[0]!.results).toEqual([]);
    const shown = executeSqlScript(db, buildShowConfigSql("alpha"));
    expect(shown[0]!.results).toEqual([
      { name: "alpha", config_json: configJson, config_version: 2 },
    ]);
  });

  it("upsert SQL uses ON CONFLICT and escapes values", () => {
    const sql = buildCredentialUpsertSql({
      bucketName: "asxz-r2",
      endpoint: "https://s3.example.test",
      region: "auto",
      s3Bucket: "ncs",
      prefix: "it's/;--",
      forcePathStyle: false,
      accessKeyEnc: "QUJD",
      secretKeyEnc: "REVG",
      updatedAt: "2026-12-22T12:00:00.000Z",
    });
    expect(sql).toContain("ON CONFLICT(bucket_name) DO UPDATE SET");
    expect(sql).toContain("'it''s/;--'");
    expect(sql).toContain(", 0, 'QUJD', 'REVG', '2026-12-22T12:00:00.000Z'");
  });
});

describe("scripts/config.mjs runCli", () => {
  it("set stores the file, increments config_version and show prints it (real DB)", async () => {
    const db = createTestDatabase();
    insertMachineRow(db, "alpha");
    const dir = freshTmpDir();
    const config = {
      server: { worker_id: "legacy" },
      buckets: [{ name: "asxz-r2", type: "s3", enabled: true }],
      note: "semi;colon -- dashed ' quote",
    };
    writeFileSync(join(dir, "config.json"), JSON.stringify(config));
    const calls: RunCall[] = [];
    const out: string[] = [];
    const err: string[] = [];
    const io = {
      stdout: (text: string) => out.push(text),
      stderr: (text: string) => err.push(text),
      run: dbRunner(db, calls),
      cwd: dir,
    };

    const code = await runConfigCli(
      ["set", "--name", "alpha", "--file", "config.json", "--local", "--database", "test-db"],
      io,
    );
    expect(code).toBe(0);
    expect(err).toEqual([]);
    const text = out.join("\n");
    expect(text).toContain('Updated config for machine "alpha" (local database test-db)');
    expect(text).toContain("configVersion: 1");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.opts).toEqual({ mode: "local", database: "test-db", cwd: dir });

    let row = get(db, "SELECT config_json, config_version FROM machines WHERE name = ?", "alpha");
    expect(row!.config_version).toBe(1);
    expect(JSON.parse(row!.config_json)).toEqual(config);

    // Second set increments again.
    const updated = { ...config, note: "second" };
    writeFileSync(join(dir, "config.json"), JSON.stringify(updated));
    const out2: string[] = [];
    const err2: string[] = [];
    const code2 = await runConfigCli(
      ["set", "--name", "alpha", "--file", join(dir, "config.json")],
      { stdout: (t: string) => out2.push(t), stderr: (t: string) => err2.push(t), run: dbRunner(db, calls), cwd: dir },
    );
    expect(code2).toBe(0);
    expect(err2).toEqual([]);
    expect(out2.join("\n")).toContain("configVersion: 2");
    row = get(db, "SELECT config_json, config_version FROM machines WHERE name = ?", "alpha");
    expect(row!.config_version).toBe(2);

    // show prints version and pretty JSON.
    const showOut: string[] = [];
    const showErr: string[] = [];
    const showCode = await runConfigCli(
      ["show", "--name", "alpha"],
      { stdout: (t: string) => showOut.push(t), stderr: (t: string) => showErr.push(t), run: dbRunner(db, calls), cwd: dir },
    );
    expect(showCode).toBe(0);
    expect(showErr).toEqual([]);
    const showText = showOut.join("\n");
    expect(showText).toContain('Machine "alpha" (remote database magneticflux-control)');
    expect(showText).toContain("configVersion: 2");
    expect(showText).toContain('"note": "second"');
    expect(showText).toContain("  config:");
  });

  it("set accepts a file at exactly MAX_CONFIG_BYTES and rejects one byte more", async () => {
    const dir = freshTmpDir();
    const filler = "x".repeat(MAX_CONFIG_BYTES - 11);
    const exact = JSON.stringify({ note: filler });
    expect(Buffer.byteLength(exact, "utf8")).toBe(MAX_CONFIG_BYTES);
    writeFileSync(join(dir, "exact.json"), exact);
    const exactCapture = captureIo(ok(rowsResult([{ config_version: 1 }])), { cwd: dir });
    const exactCode = await runConfigCli(
      ["set", "--name", "alpha", "--file", "exact.json"],
      exactCapture.io,
    );
    expect(exactCode).toBe(0);
    expect(exactCapture.calls).toHaveLength(1);

    const tooBig = JSON.stringify({ note: `${filler}x` });
    expect(Buffer.byteLength(tooBig, "utf8")).toBe(MAX_CONFIG_BYTES + 1);
    writeFileSync(join(dir, "big.json"), tooBig);
    const bigCapture = captureIo(ok(rowsResult([{ config_version: 1 }])), { cwd: dir });
    const bigCode = await runConfigCli(["set", "--name", "alpha", "--file", "big.json"], bigCapture.io);
    expect(bigCode).toBe(2);
    expect(bigCapture.err.join("\n")).toContain("too large");
    expect(bigCapture.err.join("\n")).toContain(String(MAX_CONFIG_BYTES + 1));
    expect(bigCapture.calls).toHaveLength(0);
  });

  it("set rejects missing/invalid files and required flags", async () => {
    const dir = freshTmpDir();
    writeFileSync(join(dir, "bad.json"), "{not json");
    writeFileSync(join(dir, "array.json"), "[1,2]");

    const missingFile = captureIo(ok(), { cwd: dir });
    expect(await runConfigCli(["set", "--name", "alpha", "--file", "nope.json"], missingFile.io)).toBe(2);
    expect(missingFile.err.join("\n")).toContain("could not read config file");
    expect(missingFile.err.join("\n")).toContain("ENOENT");
    expect(missingFile.calls).toHaveLength(0);

    const badJson = captureIo(ok(), { cwd: dir });
    expect(await runConfigCli(["set", "--name", "alpha", "--file", "bad.json"], badJson.io)).toBe(2);
    expect(badJson.err.join("\n")).toContain("not valid JSON");
    expect(badJson.calls).toHaveLength(0);

    const arrayJson = captureIo(ok(), { cwd: dir });
    expect(await runConfigCli(["set", "--name", "alpha", "--file", "array.json"], arrayJson.io)).toBe(2);
    expect(arrayJson.err.join("\n")).toContain("JSON object");
    expect(arrayJson.calls).toHaveLength(0);

    for (const argv of [
      ["set"],
      ["set", "--name", "alpha"],
      ["set", "--file", "x.json"],
      ["set", "--name", "bad name", "--file", "x.json"],
      ["show"],
    ]) {
      const capture = captureIo(ok());
      expect(await runConfigCli(argv, capture.io), argv.join(" ")).toBe(2);
      expect(capture.err.join("\n")).toContain("error:");
      expect(capture.calls).toHaveLength(0);
    }
  });

  it("set reports D1 failures, missing machines and unparsable output", async () => {
    const dir = freshTmpDir();
    writeFileSync(join(dir, "config.json"), "{}");
    const args = ["set", "--name", "alpha", "--file", "config.json"];

    const failed = captureIo(fail("d1 down"), { cwd: dir });
    expect(await runConfigCli(args, failed.io)).toBe(1);
    expect(failed.err.join("\n")).toContain('could not store config for machine "alpha": d1 down');

    const missing = captureIo(ok(rowsResult([])), { cwd: dir });
    expect(await runConfigCli(args, missing.io)).toBe(1);
    expect(missing.err.join("\n")).toContain('machine "alpha" was not found');

    const unparsable = captureIo(ok(null), { cwd: dir });
    expect(await runConfigCli(args, unparsable.io)).toBe(1);
    expect(unparsable.err.join("\n")).toContain("could not parse JSON output");

    const noVersion = captureIo(ok(rowsResult([{ name: "alpha" }])), { cwd: dir });
    expect(await runConfigCli(args, noVersion.io)).toBe(1);
    expect(noVersion.err.join("\n")).toContain("could not read config_version");
  });

  it("show handles unset/invalid config, missing machines and failures", async () => {
    const args = ["show", "--name", "alpha"];

    const unset = captureIo(ok(rowsResult([{ name: "alpha", config_json: null, config_version: 0 }])));
    expect(await runConfigCli(args, unset.io)).toBe(0);
    expect(unset.out.join("\n")).toContain("configVersion: 0");
    expect(unset.out.join("\n")).toContain("config: not set");

    const pretty = captureIo(
      ok(rowsResult([{ name: "alpha", config_json: '{"b":2,"a":1}', config_version: 4 }])),
    );
    expect(await runConfigCli(args, pretty.io)).toBe(0);
    expect(pretty.out.join("\n")).toContain('{\n  "b": 2,\n  "a": 1\n}');

    const missing = captureIo(ok(rowsResult([])));
    expect(await runConfigCli(args, missing.io)).toBe(1);
    expect(missing.err.join("\n")).toContain('machine "alpha" was not found');

    const corrupt = captureIo(
      ok(rowsResult([{ name: "alpha", config_json: "{", config_version: 1 }])),
    );
    expect(await runConfigCli(args, corrupt.io)).toBe(1);
    expect(corrupt.err.join("\n")).toContain("stored config_json is not valid JSON");

    const failed = captureIo(fail("d1 down"));
    expect(await runConfigCli(args, failed.io)).toBe(1);
    expect(failed.err.join("\n")).toContain('could not read config for machine "alpha": d1 down');

    const unparsable = captureIo(ok(null));
    expect(await runConfigCli(args, unparsable.io)).toBe(1);
    expect(unparsable.err.join("\n")).toContain("could not parse JSON output");
  });

  it("shows usage, rejects unknown commands and extra arguments", async () => {
    const help = captureIo(ok());
    expect(await runConfigCli(["--help"], help.io)).toBe(0);
    expect(help.out.join("\n")).toContain("Usage: node scripts/config.mjs");
    expect(help.calls).toHaveLength(0);

    const none = captureIo(ok());
    expect(await runConfigCli([], none.io)).toBe(2);
    expect(none.out.join("\n")).toContain("Usage: node scripts/config.mjs");

    const unknown = captureIo(ok());
    expect(await runConfigCli(["bogus"], unknown.io)).toBe(2);
    expect(unknown.err.join("\n")).toContain('unknown command "bogus"');

    const extra = captureIo(ok());
    expect(await runConfigCli(["show", "--name", "alpha", "extra"], extra.io)).toBe(2);
    expect(extra.err.join("\n")).toContain("unexpected argument");

    const unknownFlag = captureIo(ok());
    expect(await runConfigCli(["show", "--name", "alpha", "--nope"], unknownFlag.io)).toBe(2);
    expect(unknownFlag.err.join("\n")).toContain("unknown flag --nope");
  });
});

// ---------------------------------------------------------------------------
// scripts/credentials.mjs
// ---------------------------------------------------------------------------

describe("scripts/credentials.mjs crypto and validation", () => {
  const key = parseEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);

  it("encrypts in the Worker format (nonce || ciphertext || tag) and round-trips", () => {
    const plaintext = "AK-secret/值";
    const payload = encryptCredential(plaintext, key, "asxz-r2", "access_key");
    const raw = Buffer.from(payload, "base64");
    expect(raw.length).toBe(12 + Buffer.byteLength(plaintext, "utf8") + 16);
    expect(decryptCredential(payload, key, "asxz-r2", "access_key")).toBe(plaintext);
    // Fresh nonce every encryption.
    expect(encryptCredential("same", key, "asxz-r2", "access_key")).not.toBe(
      encryptCredential("same", key, "asxz-r2", "access_key"),
    );
  });

  it("rejects tampering, wrong bucket/field AAD, wrong key and malformed payloads", () => {
    const payload = encryptCredential("AK-1", key, "asxz-r2", "access_key");
    const tampered = Buffer.from(payload, "base64");
    tampered[0] = tampered[0]! ^ 0x01;
    expect(() =>
      decryptCredential(tampered.toString("base64"), key, "asxz-r2", "access_key"),
    ).toThrow(/could not be decrypted/);
    expect(() => decryptCredential(payload, key, "other-bucket", "access_key")).toThrow(
      /could not be decrypted/,
    );
    expect(() => decryptCredential(payload, key, "asxz-r2", "secret_key")).toThrow(
      /could not be decrypted/,
    );
    const wrongKey = parseEncryptionKey(Buffer.alloc(32, 3).toString("base64"));
    expect(() => decryptCredential(payload, wrongKey, "asxz-r2", "access_key")).toThrow(
      /could not be decrypted/,
    );
    for (const bad of ["", "not base64", "AAAA"]) {
      expect(() => decryptCredential(bad, key, "asxz-r2", "access_key")).toThrow(/malformed/);
    }
    expect(() => encryptCredential("", key, "asxz-r2", "access_key")).toThrow(UsageError);
    expect(() => encryptCredential("x", Buffer.alloc(31), "asxz-r2", "access_key")).toThrow(UsageError);
    expect(() => decryptCredential(payload, Buffer.alloc(31), "asxz-r2", "access_key")).toThrow(
      UsageError,
    );
  });

  it("is compatible with the Worker WebCrypto implementation in both directions", async () => {
    const webKey = parseCredentialEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);
    const scriptEncrypted = encryptCredential("AK-cross-runtime", key, "asxz-r2", "access_key");
    expect(
      await workerDecryptCredential(scriptEncrypted, webKey, "asxz-r2", "access_key"),
    ).toBe("AK-cross-runtime");
    const workerEncrypted = await workerEncryptCredential(
      "SK-cross-runtime",
      webKey,
      "asxz-r2",
      "secret_key",
    );
    expect(decryptCredential(workerEncrypted, key, "asxz-r2", "secret_key")).toBe("SK-cross-runtime");
    await expect(
      workerDecryptCredential(scriptEncrypted, webKey, "asxz-r2", "secret_key"),
    ).rejects.toThrow();
  });

  it("credentialAad matches the Worker AAD and rejects unknown fields", () => {
    expect(credentialAad("asxz-r2", "access_key")).toBe("magneticflux:s3:asxz-r2:access_key");
    expect(credentialAad("bucket-b", "secret_key")).toBe("magneticflux:s3:bucket-b:secret_key");
    expect(() => credentialAad("bucket-b", "other")).toThrow();
  });

  it("parseEncryptionKey accepts only base64 of exactly 32 bytes", () => {
    for (const bad of [
      undefined,
      "",
      "   ",
      "not base64",
      Buffer.alloc(31, 1).toString("base64"),
      Buffer.alloc(33, 1).toString("base64"),
    ]) {
      expect(() => parseEncryptionKey(bad)).toThrow(UsageError);
    }
    expect(parseEncryptionKey(` ${TEST_CREDENTIAL_ENCRYPTION_KEY} `)).toHaveLength(32);
  });

  it("validates endpoints, prefixes, regions, buckets, env names and booleans", () => {
    expect(normalizeEndpoint(" https://s3.example.test ")).toBe("https://s3.example.test");
    expect(normalizeEndpoint("http://127.0.0.1:9000/path")).toBe("http://127.0.0.1:9000/path");
    for (const bad of [
      "",
      "not a url",
      "ftp://s3.example.test",
      "https://user:pass@s3.example.test",
      "https://s3.example.test/a b",
      "https://s3.example.test/a\nb",
      "https://s3.example.test/a\tb",
    ]) {
      expect(() => normalizeEndpoint(bad), JSON.stringify(bad)).toThrow(UsageError);
    }

    expect(validatePrefix(undefined)).toBe("");
    expect(validatePrefix("")).toBe("");
    expect(validatePrefix("flux/2026")).toBe("flux/2026");
    expect(() => validatePrefix("a\nb")).toThrow(UsageError);
    expect(() => validatePrefix("x".repeat(1025))).toThrow(UsageError);

    expect(parseForcePathStyle(undefined)).toBe(true);
    expect(parseForcePathStyle("true")).toBe(true);
    expect(parseForcePathStyle("TRUE")).toBe(true);
    expect(parseForcePathStyle("1")).toBe(true);
    expect(parseForcePathStyle("false")).toBe(false);
    expect(parseForcePathStyle("0")).toBe(false);
    expect(() => parseForcePathStyle("yes")).toThrow(UsageError);

    expect(DEFAULT_REGION).toBe("auto");
    expect(DEFAULT_ACCESS_KEY_ENV).toBe("S3_ACCESS_KEY");
    expect(DEFAULT_SECRET_KEY_ENV).toBe("S3_SECRET_KEY");
    expect(validateRegion("auto")).toBe("auto");
    expect(validateRegion("us-east-1")).toBe("us-east-1");
    for (const bad of ["", "-bad", "a b", "x".repeat(65)]) {
      expect(() => validateRegion(bad)).toThrow(UsageError);
    }
    expect(validateS3Bucket("ncs")).toBe("ncs");
    expect(validateS3Bucket("my-bucket.1")).toBe("my-bucket.1");
    for (const bad of ["", "-bad", "a/b", "a b", "x".repeat(256)]) {
      expect(() => validateS3Bucket(bad)).toThrow(UsageError);
    }
    expect(validateBucketAlias("asxz-r2")).toBe("asxz-r2");
    for (const bad of ["", "-bad", "a b", "a/b"]) {
      expect(() => validateBucketAlias(bad)).toThrow(UsageError);
    }
    expect(validateEnvName("access-key-env", "S3_ACCESS_KEY")).toBe("S3_ACCESS_KEY");
    for (const bad of ["", "1ABC", "A-B", "A B"]) {
      expect(() => validateEnvName("access-key-env", bad)).toThrow(UsageError);
    }
  });

  it("delete SQL escapes quotes", () => {
    expect(buildCredentialDeleteSql("a'b")).toBe("DELETE FROM bucket_credentials WHERE bucket_name = 'a''b';\n");
    expect(buildCredentialListSql()).not.toContain("_enc");
  });
});

describe("scripts/credentials.mjs runCli set", () => {
  const baseEnv = {
    CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
    S3_ACCESS_KEY: "AK-ENV-ACCESS-777",
    S3_SECRET_KEY: "SK-ENV-SECRET/888",
  };

  it("encrypts secrets from env, stores metadata and never prints plaintext", async () => {
    const db = createTestDatabase();
    const calls: RunCall[] = [];
    const out: string[] = [];
    const err: string[] = [];
    const code = await runCredentialsCli(
      [
        "set",
        "--name",
        "asxz-r2",
        "--endpoint",
        "https://s3.example.test",
        "--bucket",
        "ncs",
        "--region",
        "us-east-1",
        "--prefix",
        "flux/prefix",
        "--force-path-style",
        "false",
        "--local",
        "--database",
        "test-db",
      ],
      {
        stdout: (text: string) => out.push(text),
        stderr: (text: string) => err.push(text),
        run: dbRunner(db, calls),
        cwd: "/repo",
        env: baseEnv,
        now: () => new Date("2026-12-22T12:00:00.000Z"),
      },
    );
    expect(code).toBe(0);
    expect(err).toEqual([]);
    const text = out.join("\n");
    expect(text).toContain('Stored credentials for bucket "asxz-r2" (local database test-db)');
    expect(text).toMatch(/endpoint:\s+https:\/\/s3\.example\.test/);
    expect(text).toMatch(/region:\s+us-east-1/);
    expect(text).toMatch(/s3Bucket:\s+ncs/);
    expect(text).toMatch(/prefix:\s+"flux\/prefix"/);
    expect(text).toMatch(/forcePathStyle:\s+false/);
    expect(text).toMatch(/updatedAt:\s+2026-12-22T12:00:00\.000Z/);
    expect(text).not.toContain("AK-ENV-ACCESS-777");
    expect(text).not.toContain("SK-ENV-SECRET/888");
    expect(calls).toHaveLength(1);
    expect(calls[0]!.sql).not.toContain("AK-ENV-ACCESS-777");
    expect(calls[0]!.sql).not.toContain("SK-ENV-SECRET/888");
    expect(calls[0]!.sql).toContain("ON CONFLICT(bucket_name) DO UPDATE");
    expect(calls[0]!.sql).toContain("'asxz-r2'");
    expect(calls[0]!.sql).toContain("'https://s3.example.test'");
    expect(calls[0]!.sql).toContain("'us-east-1'");
    expect(calls[0]!.sql).toContain("'ncs'");
    expect(calls[0]!.sql).toContain("'flux/prefix'");
    expect(calls[0]!.opts).toEqual({ mode: "local", database: "test-db", cwd: "/repo" });

    const row = get(db, "SELECT * FROM bucket_credentials WHERE bucket_name = ?", "asxz-r2");
    expect(row).toBeDefined();
    expect(row!.endpoint).toBe("https://s3.example.test");
    expect(row!.region).toBe("us-east-1");
    expect(row!.s3_bucket).toBe("ncs");
    expect(row!.prefix).toBe("flux/prefix");
    expect(row!.force_path_style).toBe(0);
    expect(row!.updated_at).toBe("2026-12-22T12:00:00.000Z");
    expect(JSON.stringify(row)).not.toContain("AK-ENV-ACCESS-777");
    expect(JSON.stringify(row)).not.toContain("SK-ENV-SECRET/888");

    // The Worker decrypts what the script stored.
    const webKey = parseCredentialEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);
    expect(await workerDecryptCredential(row!.access_key_enc, webKey, "asxz-r2", "access_key")).toBe(
      "AK-ENV-ACCESS-777",
    );
    expect(await workerDecryptCredential(row!.secret_key_enc, webKey, "asxz-r2", "secret_key")).toBe(
      "SK-ENV-SECRET/888",
    );
  });

  it("supports custom env var names and defaults, and upserts on conflict", async () => {
    const db = createTestDatabase();
    const calls: RunCall[] = [];
    const env = {
      CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
      MY_ACCESS: "AK-MY-ACCESS",
      MY_SECRET: "SK-MY-SECRET",
    };
    const first = await runCredentialsCli(
      [
        "set",
        "--name",
        "asxz-r2",
        "--endpoint",
        "https://first.example.test",
        "--bucket",
        "first-bucket",
        "--access-key-env",
        "MY_ACCESS",
        "--secret-key-env",
        "MY_SECRET",
      ],
      {
        stdout: () => {},
        stderr: () => {},
        run: dbRunner(db, calls),
        cwd: "/repo",
        env,
        now: () => new Date("2026-12-22T12:00:00.000Z"),
      },
    );
    expect(first).toBe(0);
    const row1 = get(db, "SELECT * FROM bucket_credentials WHERE bucket_name = ?", "asxz-r2")!;
    expect(row1.region).toBe("auto");
    expect(row1.prefix).toBe("");
    expect(row1.force_path_style).toBe(1);

    const second = await runCredentialsCli(
      ["set", "--name", "asxz-r2", "--endpoint", "https://second.example.test", "--bucket", "second-bucket"],
      {
        stdout: () => {},
        stderr: () => {},
        run: dbRunner(db, calls),
        cwd: "/repo",
        env: { ...env, S3_ACCESS_KEY: "AK-SECOND", S3_SECRET_KEY: "SK-SECOND" },
        now: () => new Date("2026-12-23T12:00:00.000Z"),
      },
    );
    expect(second).toBe(0);
    const rows = all(db, "SELECT * FROM bucket_credentials");
    expect(rows).toHaveLength(1);
    const row2 = rows[0]!;
    expect(row2.endpoint).toBe("https://second.example.test");
    expect(row2.s3_bucket).toBe("second-bucket");
    expect(row2.updated_at).toBe("2026-12-23T12:00:00.000Z");
    expect(row2.access_key_enc).not.toBe(row1.access_key_enc);
    const webKey = parseCredentialEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);
    expect(await workerDecryptCredential(row2.access_key_enc, webKey, "asxz-r2", "access_key")).toBe(
      "AK-SECOND",
    );
    expect(await workerDecryptCredential(row2.secret_key_enc, webKey, "asxz-r2", "secret_key")).toBe(
      "SK-SECOND",
    );
  });

  it("rejects missing/empty secrets and encryption key problems without echoing values", async () => {
    const cases: Array<{
      label: string;
      env: Record<string, string | undefined>;
      flags?: string[];
      pattern: RegExp;
    }> = [
      {
        label: "missing access key",
        env: { CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY, S3_SECRET_KEY: "SK-SHOULD-NOT-LEAK" },
        pattern: /environment variable S3_ACCESS_KEY \(from --access-key-env\) is not set or is empty/,
      },
      {
        label: "whitespace access key",
        env: {
          CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
          S3_ACCESS_KEY: "   ",
          S3_SECRET_KEY: "SK-SHOULD-NOT-LEAK",
        },
        pattern: /environment variable S3_ACCESS_KEY/,
      },
      {
        label: "missing secret key",
        env: { CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY, S3_ACCESS_KEY: "AK-SHOULD-NOT-LEAK" },
        pattern: /environment variable S3_SECRET_KEY/,
      },
      {
        label: "custom env missing",
        env: { CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY },
        flags: ["--access-key-env", "CUSTOM_ACCESS"],
        pattern: /environment variable CUSTOM_ACCESS/,
      },
      {
        label: "missing encryption key",
        env: { S3_ACCESS_KEY: "AK-SHOULD-NOT-LEAK", S3_SECRET_KEY: "SK-SHOULD-NOT-LEAK" },
        pattern: /CREDENTIAL_ENCRYPTION_KEY is not set/,
      },
      {
        label: "invalid encryption key",
        env: {
          CREDENTIAL_ENCRYPTION_KEY: Buffer.alloc(31, 4).toString("base64"),
          S3_ACCESS_KEY: "AK-SHOULD-NOT-LEAK",
          S3_SECRET_KEY: "SK-SHOULD-NOT-LEAK",
        },
        pattern: /CREDENTIAL_ENCRYPTION_KEY must be base64 of exactly 32 bytes/,
      },
    ];
    for (const testCase of cases) {
      const capture = captureIo(ok(), {
        env: testCase.env,
      });
      const argv = [
        "set",
        "--name",
        "asxz-r2",
        "--endpoint",
        "https://s3.example.test",
        "--bucket",
        "ncs",
        ...(testCase.flags ?? []),
      ];
      const code = await runCredentialsCli(argv, capture.io);
      expect(code, testCase.label).toBe(2);
      const stderr = capture.err.join("\n");
      expect(stderr, testCase.label).toMatch(testCase.pattern);
      expect(stderr, testCase.label).not.toContain("SHOULD-NOT-LEAK");
      expect(capture.out.join("\n"), testCase.label).not.toContain("SHOULD-NOT-LEAK");
      expect(capture.calls, testCase.label).toHaveLength(0);
    }
  });

  it("rejects missing/invalid flags and reports D1 failures", async () => {
    const base = ["set", "--endpoint", "https://s3.example.test", "--bucket", "ncs"];
    const invalidInvocations: Array<[string[], RegExp]> = [
      [["set", "--endpoint", "https://s3.example.test", "--bucket", "ncs"], /set requires --name/],
      [["set", "--name", "asxz-r2", "--bucket", "ncs"], /set requires --endpoint/],
      [["set", "--name", "asxz-r2", "--endpoint", "https://s3.example.test"], /set requires --bucket/],
      [[...base, "--name", "asxz-r2", "--endpoint", "ftp://x"], /--endpoint/],
      [[...base, "--name", "asxz-r2", "--bucket", "a/b"], /--bucket/],
      [[...base, "--name", "asxz-r2", "--region", "a b"], /--region/],
      [[...base, "--name", "asxz-r2", "--force-path-style", "yes"], /--force-path-style/],
      [[...base, "--name", "bad name"], /--name/],
      [[...base, "--name", "asxz-r2", "--access-key-env", "1BAD"], /--access-key-env/],
      [[...base, "--name", "asxz-r2", "--secret-key-env", "A-B"], /--secret-key-env/],
      [[...base, "--name", "asxz-r2", "--prefix", "a\nb"], /--prefix/],
    ];
    for (const [argv, pattern] of invalidInvocations) {
      const capture = captureIo(ok(), { env: baseEnv });
      const code = await runCredentialsCli(argv, capture.io);
      expect(code, argv.join(" ")).toBe(2);
      expect(capture.err.join("\n"), argv.join(" ")).toMatch(pattern);
      expect(capture.calls, argv.join(" ")).toHaveLength(0);
    }

    const failed = captureIo(fail("d1 down"), { env: baseEnv });
    const code = await runCredentialsCli(
      ["set", "--name", "asxz-r2", "--endpoint", "https://s3.example.test", "--bucket", "ncs"],
      failed.io,
    );
    expect(code).toBe(1);
    expect(failed.err.join("\n")).toContain('could not store credentials for bucket "asxz-r2": d1 down');
    expect(failed.err.join("\n")).not.toContain("AK-ENV-ACCESS-777");
    expect(failed.err.join("\n")).not.toContain("SK-ENV-SECRET/888");
  });

  it("canonical example with operator-provided secrets in the environment", async () => {
    // Mirrors the README example invocation.
    const db = createTestDatabase();
    const calls: RunCall[] = [];
    const env = {
      CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
      S3_ACCESS_KEY: "EXAMPLE-ACCESS-KEY",
      S3_SECRET_KEY: "EXAMPLE-SECRET-KEY",
    };
    const code = await runCredentialsCli(
      [
        "set",
        "--name",
        "asxz-r2",
        "--endpoint",
        "https://accountid.r2.cloudflarestorage.com",
        "--bucket",
        "ncs",
        "--region",
        "auto",
        "--prefix",
        "",
        "--force-path-style",
        "true",
      ],
      {
        stdout: () => {},
        stderr: () => {},
        run: dbRunner(db, calls),
        cwd: "/repo",
        env,
        now: () => new Date("2026-12-22T12:00:00.000Z"),
      },
    );
    expect(code).toBe(0);
    const row = get(db, "SELECT * FROM bucket_credentials WHERE bucket_name = ?", "asxz-r2")!;
    const webKey = parseCredentialEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);
    expect(await workerDecryptCredential(row.access_key_enc, webKey, "asxz-r2", "access_key")).toBe(
      "EXAMPLE-ACCESS-KEY",
    );
    expect(await workerDecryptCredential(row.secret_key_enc, webKey, "asxz-r2", "secret_key")).toBe(
      "EXAMPLE-SECRET-KEY",
    );
  });
});

describe("scripts/credentials.mjs runCli list and delete", () => {
  it("list prints metadata only and selects no ciphertext columns", async () => {
    const db = createTestDatabase();
    await runCredentialsCli(
      ["set", "--name", "bucket-b", "--endpoint", "https://b.example.test", "--bucket", "b-s3", "--prefix", "b/", "--force-path-style", "false"],
      {
        stdout: () => {},
        stderr: () => {},
        run: dbRunner(db, []),
        cwd: "/repo",
        env: {
          CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
          S3_ACCESS_KEY: "AK-LIST-SECRET",
          S3_SECRET_KEY: "SK-LIST-SECRET",
        },
        now: () => new Date("2026-12-22T12:00:00.000Z"),
      },
    );
    await runCredentialsCli(
      ["set", "--name", "bucket-a", "--endpoint", "https://a.example.test", "--bucket", "a-s3"],
      {
        stdout: () => {},
        stderr: () => {},
        run: dbRunner(db, []),
        cwd: "/repo",
        env: {
          CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
          S3_ACCESS_KEY: "AK-LIST-SECRET",
          S3_SECRET_KEY: "SK-LIST-SECRET",
        },
        now: () => new Date("2026-12-22T13:00:00.000Z"),
      },
    );
    const encrypted = all(db, "SELECT access_key_enc, secret_key_enc FROM bucket_credentials");
    const ciphertexts = encrypted.flatMap((row) => [row.access_key_enc, row.secret_key_enc]) as string[];

    const calls: RunCall[] = [];
    const out: string[] = [];
    const err: string[] = [];
    const code = await runCredentialsCli(
      ["list", "--local"],
      {
      stdout: (text: string) => out.push(text),
      stderr: (text: string) => err.push(text),
        run: dbRunner(db, calls),
        cwd: "/repo",
      },
    );
    expect(code).toBe(0);
    expect(err).toEqual([]);
    const text = out.join("\n");
    expect(text).toContain("BUCKET");
    expect(text).toContain("ENDPOINT");
    expect(text).toContain("S3_BUCKET");
    expect(text).toContain("PREFIX");
    expect(text).toContain("FORCE_PATH_STYLE");
    expect(text).toContain("UPDATED_AT");
    expect(text).toMatch(/bucket-a\s+https:\/\/a\.example\.test\s+auto\s+a-s3\s+-\s+true\s+2026-12-22T13:00:00\.000Z/);
    expect(text).toMatch(/bucket-b\s+https:\/\/b\.example\.test\s+auto\s+b-s3\s+b\/\s+false\s+2026-12-22T12:00:00\.000Z/);
    expect(text).not.toContain("AK-LIST-SECRET");
    expect(text).not.toContain("SK-LIST-SECRET");
    for (const ciphertext of ciphertexts) expect(text).not.toContain(ciphertext);
    expect(calls[0]!.sql).not.toContain("_enc");
    expect(calls[0]!.sql).toBe(buildCredentialListSql());
    expect(calls[0]!.opts).toEqual({
      mode: "local",
      database: DEFAULT_DATABASE,
      cwd: "/repo",
      command: true,
    });
  });

  it("list handles empty results, D1 failures and unparsable output", async () => {
    const empty = captureIo(ok(rowsResult([])));
    expect(await runCredentialsCli(["list"], empty.io)).toBe(0);
    expect(empty.out.join("\n")).toContain("No bucket credentials in remote database magneticflux-control.");

    const failed = captureIo(fail("d1 down"));
    expect(await runCredentialsCli(["list"], failed.io)).toBe(1);
    expect(failed.err.join("\n")).toContain("could not list bucket credentials: d1 down");

    const unparsable = captureIo(ok(null));
    expect(await runCredentialsCli(["list"], unparsable.io)).toBe(1);
    expect(unparsable.err.join("\n")).toContain("could not parse JSON output");
  });

  it("delete removes the row and reports missing/failed deletes", async () => {
    const db = createTestDatabase();
    await runCredentialsCli(
      ["set", "--name", "asxz-r2", "--endpoint", "https://s3.example.test", "--bucket", "ncs"],
      {
        stdout: () => {},
        stderr: () => {},
        run: dbRunner(db, []),
        cwd: "/repo",
        env: {
          CREDENTIAL_ENCRYPTION_KEY: TEST_CREDENTIAL_ENCRYPTION_KEY,
          S3_ACCESS_KEY: "AK-DELETE",
          S3_SECRET_KEY: "SK-DELETE",
        },
      },
    );
    const calls: RunCall[] = [];
    const out: string[] = [];
    const err: string[] = [];
    const io = {
      stdout: (text: string) => out.push(text),
      stderr: (text: string) => err.push(text),
      run: dbRunner(db, calls),
      cwd: "/repo",
    };
    const code = await runCredentialsCli(["delete", "--name", "asxz-r2"], io);
    expect(code).toBe(0);
    expect(err).toEqual([]);
    expect(out.join("\n")).toContain('Deleted credentials for bucket "asxz-r2" (remote database magneticflux-control).');
    expect(calls[0]!.sql).toBe(buildCredentialDeleteSql("asxz-r2"));
    expect(all(db, "SELECT * FROM bucket_credentials")).toHaveLength(0);

    const again = await runCredentialsCli(["delete", "--name", "asxz-r2"], io);
    expect(again).toBe(1);
    expect(err.join("\n")).toContain('no credentials found for bucket "asxz-r2"');
    expect(calls).toHaveLength(2);

    const noName = captureIo(ok());
    expect(await runCredentialsCli(["delete"], noName.io)).toBe(2);
    expect(noName.err.join("\n")).toContain("delete requires --name");

    const noChange = captureIo(ok(changesResult(null)));
    expect(await runCredentialsCli(["delete", "--name", "asxz-r2"], noChange.io)).toBe(0);
    expect(noChange.out.join("\n")).toContain("wrangler did not report a change count");

    const failed = captureIo(fail("d1 down"));
    expect(await runCredentialsCli(["delete", "--name", "asxz-r2"], failed.io)).toBe(1);
    expect(failed.err.join("\n")).toContain('could not delete credentials for bucket "asxz-r2": d1 down');
  });

  it("shows usage, rejects unknown commands/extra arguments and bad global flags", async () => {
    const help = captureIo(ok());
    expect(await runCredentialsCli(["--help"], help.io)).toBe(0);
    expect(help.out.join("\n")).toContain("Usage: node scripts/credentials.mjs");

    const none = captureIo(ok());
    expect(await runCredentialsCli([], none.io)).toBe(2);

    const unknown = captureIo(ok());
    expect(await runCredentialsCli(["bogus"], unknown.io)).toBe(2);
    expect(unknown.err.join("\n")).toContain('unknown command "bogus"');

    const extra = captureIo(ok());
    expect(await runCredentialsCli(["list", "extra"], extra.io)).toBe(2);
    expect(extra.err.join("\n")).toContain("unexpected argument");

    const unknownFlag = captureIo(ok());
    expect(await runCredentialsCli(["list", "--nope"], unknownFlag.io)).toBe(2);
    expect(unknownFlag.err.join("\n")).toContain("unknown flag --nope");

    const badDb = captureIo(ok());
    expect(await runCredentialsCli(["list", "--database", "bad db"], badDb.io)).toBe(2);
    expect(badDb.err.join("\n")).toContain("invalid database name");
  });
});
