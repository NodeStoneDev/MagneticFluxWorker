#!/usr/bin/env node
// Operator CLI for encrypted S3-compatible bucket credentials
// (bucket_credentials): set, list, delete.
//
// Secrets are read from environment variables only (never from command-line
// flags) and never printed. Values are encrypted with AES-256-GCM in exactly
// the format the Worker decrypts (src/credentials.ts):
//   payload = base64(nonce[12] || ciphertext || tag[16])
//   AAD     = UTF-8("magneticflux:s3:<bucket_name>:<field>")
//   field   = "access_key" | "secret_key"
//   key     = CREDENTIAL_ENCRYPTION_KEY (base64 of exactly 32 bytes)
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  DEFAULT_DATABASE,
  UsageError,
  extractD1Changes,
  extractD1Rows,
  isMain,
  parseFlags,
  resolveCwd,
  resolveDatabase,
  resolveMode,
  runD1Sql,
  sqlString,
} from "./d1.mjs";

export const DEFAULT_REGION = "auto";
export const DEFAULT_ACCESS_KEY_ENV = "S3_ACCESS_KEY";
export const DEFAULT_SECRET_KEY_ENV = "S3_SECRET_KEY";
export const CREDENTIAL_FIELDS = Object.freeze(["access_key", "secret_key"]);
export const BUCKET_ALIAS_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const S3_BUCKET_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$/;
export const REGION_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

const USAGE = `Usage: node scripts/credentials.mjs <command> [flags]

Commands:
  set         Encrypt and store S3-compatible credentials for one bucket alias
                --name <bucket-alias>        bucket alias used in machines.buckets (required)
                --endpoint <url>             S3 API endpoint (required, http/https)
                --bucket <s3-bucket>         S3 bucket name (required)
                --region <region>            region (default: auto)
                --prefix <prefix>            object key prefix (default: empty)
                --force-path-style <bool>    true|false (default: true)
                --access-key-env <ENV>       env var holding the access key (default: ${DEFAULT_ACCESS_KEY_ENV})
                --secret-key-env <ENV>       env var holding the secret key (default: ${DEFAULT_SECRET_KEY_ENV})
              Requires CREDENTIAL_ENCRYPTION_KEY (base64 of exactly 32 bytes) in the
              environment. Secret values are read from the env vars only, never from
              flags, and are never printed or stored in plaintext.
  list        List stored credential metadata (never ciphertexts or secrets)
  delete      Delete stored credentials for a bucket alias
                --name <bucket-alias>        bucket alias (required)

Common flags:
  --remote | --local   Target D1 database (default: --remote)
  --database <name>    D1 database name (default: ${DEFAULT_DATABASE})
  -h, --help           Show this help
`;

export function credentialAad(bucketName, field) {
  if (field !== "access_key" && field !== "secret_key") {
    throw new Error(`invalid credential field: ${String(field)}`);
  }
  return `magneticflux:s3:${bucketName}:${field}`;
}

function decodeStrictBase64(text) {
  if (typeof text !== "string" || text.length === 0 || text.length % 4 !== 0 || !STRICT_BASE64_RE.test(text)) {
    return null;
  }
  const bytes = Buffer.from(text, "base64");
  if (bytes.toString("base64") !== text) return null;
  return bytes;
}

/** Parse CREDENTIAL_ENCRYPTION_KEY: base64 of exactly 32 bytes. Throws UsageError. */
export function parseEncryptionKey(raw) {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new UsageError("CREDENTIAL_ENCRYPTION_KEY is not set");
  }
  const key = decodeStrictBase64(raw.trim());
  if (key === null || key.length !== KEY_BYTES) {
    throw new UsageError("CREDENTIAL_ENCRYPTION_KEY must be base64 of exactly 32 bytes");
  }
  return key;
}

/** AES-256-GCM encrypt; returns base64(nonce || ciphertext || tag) matching the Worker. */
export function encryptCredential(plaintext, key, bucketName, field) {
  if (typeof plaintext !== "string" || plaintext === "") {
    throw new UsageError("credential value must not be empty");
  }
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new UsageError("credential encryption key must be exactly 32 bytes");
  }
  const nonce = randomBytes(NONCE_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(Buffer.from(credentialAad(bucketName, field), "utf8"));
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, ciphertext, tag]).toString("base64");
}

/** Decrypt base64(nonce || ciphertext || tag); throws when tampered or AAD differs. */
export function decryptCredential(payload, key, bucketName, field) {
  if (!Buffer.isBuffer(key) || key.length !== KEY_BYTES) {
    throw new UsageError("credential encryption key must be exactly 32 bytes");
  }
  const bytes = decodeStrictBase64(payload);
  if (bytes === null || bytes.length < NONCE_BYTES + TAG_BYTES) {
    throw new Error("stored credential ciphertext is malformed");
  }
  const nonce = bytes.subarray(0, NONCE_BYTES);
  const tag = bytes.subarray(bytes.length - TAG_BYTES);
  const ciphertext = bytes.subarray(NONCE_BYTES, bytes.length - TAG_BYTES);
  try {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(Buffer.from(credentialAad(bucketName, field), "utf8"));
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("stored credential could not be decrypted");
  }
}

export function validateBucketAlias(value) {
  if (typeof value !== "string" || !BUCKET_ALIAS_RE.test(value)) {
    throw new UsageError(`--name must match ${BUCKET_ALIAS_RE} (got ${JSON.stringify(value)})`);
  }
  return value;
}

export function validateS3Bucket(value) {
  if (typeof value !== "string" || !S3_BUCKET_RE.test(value)) {
    throw new UsageError(`--bucket must match ${S3_BUCKET_RE} (got ${JSON.stringify(value)})`);
  }
  return value;
}

export function validateRegion(value) {
  if (typeof value !== "string" || !REGION_RE.test(value)) {
    throw new UsageError(`--region must match ${REGION_RE} (got ${JSON.stringify(value)})`);
  }
  return value;
}

export function validatePrefix(value) {
  if (value === undefined) return "";
  if (typeof value !== "string") throw new UsageError("--prefix must be a string");
  if (value.length > 1024) throw new UsageError("--prefix must be at most 1024 characters");
  if (/[\u0000-\u001f\u007f]/.test(value)) {
    throw new UsageError("--prefix must not contain control characters");
  }
  return value;
}

export function normalizeEndpoint(raw) {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new UsageError("--endpoint must be a non-empty URL");
  }
  const value = raw.trim();
  if (/[\s\u0000-\u001f\u007f]/.test(value)) {
    throw new UsageError("--endpoint must not contain whitespace or control characters");
  }
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new UsageError(`--endpoint is not a valid URL: ${JSON.stringify(value)}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new UsageError("--endpoint must use http:// or https://");
  }
  if (url.username !== "" || url.password !== "") {
    throw new UsageError("--endpoint must not contain embedded credentials");
  }
  return value;
}

export function parseForcePathStyle(raw) {
  if (raw === undefined) return true;
  if (typeof raw !== "string") throw new UsageError("--force-path-style must be true or false");
  const value = raw.trim().toLowerCase();
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw new UsageError("--force-path-style must be true or false");
}

export function validateEnvName(flagName, value) {
  if (typeof value !== "string" || !ENV_NAME_RE.test(value)) {
    throw new UsageError(`--${flagName} must be an environment variable name (got ${JSON.stringify(value)})`);
  }
  return value;
}

export function buildCredentialUpsertSql(record) {
  const values = [
    sqlString(record.bucketName),
    sqlString(record.endpoint),
    sqlString(record.region),
    sqlString(record.s3Bucket),
    sqlString(record.prefix),
    record.forcePathStyle ? 1 : 0,
    sqlString(record.accessKeyEnc),
    sqlString(record.secretKeyEnc),
    sqlString(record.updatedAt),
  ].join(", ");
  return [
    "INSERT INTO bucket_credentials (bucket_name, endpoint, region, s3_bucket, prefix, force_path_style, access_key_enc, secret_key_enc, updated_at)",
    `VALUES (${values})`,
    "ON CONFLICT(bucket_name) DO UPDATE SET",
    "  endpoint = excluded.endpoint,",
    "  region = excluded.region,",
    "  s3_bucket = excluded.s3_bucket,",
    "  prefix = excluded.prefix,",
    "  force_path_style = excluded.force_path_style,",
    "  access_key_enc = excluded.access_key_enc,",
    "  secret_key_enc = excluded.secret_key_enc,",
    "  updated_at = excluded.updated_at;",
    "",
  ].join("\n");
}

export function buildCredentialListSql() {
  return (
    "SELECT bucket_name, endpoint, region, s3_bucket, prefix, force_path_style, updated_at " +
    "FROM bucket_credentials ORDER BY bucket_name;\n"
  );
}

export function buildCredentialDeleteSql(bucketName) {
  return `DELETE FROM bucket_credentials WHERE bucket_name = ${sqlString(bucketName)};\n`;
}

function formatTable(rows) {
  const headers = ["BUCKET", "ENDPOINT", "REGION", "S3_BUCKET", "PREFIX", "FORCE_PATH_STYLE", "UPDATED_AT"];
  const body = rows.map((row) => {
    const prefix =
      row.prefix === null || row.prefix === undefined || row.prefix === "" ? "-" : String(row.prefix);
    return [
      String(row.bucket_name ?? ""),
      String(row.endpoint ?? ""),
      String(row.region ?? ""),
      String(row.s3_bucket ?? ""),
      prefix,
      Number(row.force_path_style) !== 0 ? "true" : "false",
      String(row.updated_at ?? ""),
    ];
  });
  const widths = headers.map((header, i) => Math.max(header.length, ...body.map((cells) => cells[i].length)));
  const line = (cells) => cells.map((cell, i) => cell.padEnd(widths[i])).join("  ").trimEnd();
  return [line(headers), ...body.map(line)].join("\n");
}

function detailOf(result) {
  return (result.error || result.stderr || "unknown error").trim();
}

function readSecretFromEnv(env, envName, flagName) {
  const value = env ? env[envName] : undefined;
  if (typeof value !== "string" || value.trim() === "") {
    throw new UsageError(`environment variable ${envName} (from --${flagName}) is not set or is empty`);
  }
  return value;
}

/**
 * Execute a command and return a process exit code. All I/O is injectable so
 * the CLI logic can be tested without invoking wrangler or touching real env.
 */
export async function runCli(argv, io = {}) {
  const out = io.stdout ?? ((text) => console.log(text));
  const err = io.stderr ?? ((text) => console.error(text));
  const run = io.run ?? runD1Sql;
  const now = io.now ?? (() => new Date());
  const root = io.cwd ?? resolveCwd();
  const env = io.env ?? process.env;

  let parsed;
  try {
    parsed = parseFlags(argv, {
      valueFlags: [
        "name",
        "endpoint",
        "bucket",
        "region",
        "prefix",
        "force-path-style",
        "access-key-env",
        "secret-key-env",
      ],
    });
  } catch (error) {
    if (error instanceof UsageError) {
      err(`error: ${error.message}`);
      return 2;
    }
    throw error;
  }
  const { flags } = parsed;
  const [command, ...rest] = parsed.positionals;
  if (flags.help || !command) {
    out(USAGE.trimEnd());
    return flags.help || command ? 0 : 2;
  }
  if (rest.length > 0) {
    err(`error: unexpected argument ${JSON.stringify(rest[0])}`);
    return 2;
  }

  try {
    const mode = resolveMode(flags);
    const database = resolveDatabase(flags);
    const runOpts = { mode, database, cwd: root };

    if (command === "set") {
      if (!flags.name) throw new UsageError("set requires --name");
      if (!flags.endpoint) throw new UsageError("set requires --endpoint");
      if (!flags.bucket) throw new UsageError("set requires --bucket");
      const name = validateBucketAlias(flags.name);
      const endpoint = normalizeEndpoint(flags.endpoint);
      const s3Bucket = validateS3Bucket(flags.bucket);
      const region = validateRegion(flags.region ?? DEFAULT_REGION);
      const prefix = validatePrefix(flags.prefix ?? "");
      const forcePathStyle = parseForcePathStyle(flags["force-path-style"]);
      const accessKeyEnv = validateEnvName(
        "access-key-env",
        flags["access-key-env"] ?? DEFAULT_ACCESS_KEY_ENV,
      );
      const secretKeyEnv = validateEnvName(
        "secret-key-env",
        flags["secret-key-env"] ?? DEFAULT_SECRET_KEY_ENV,
      );
      const accessKey = readSecretFromEnv(env, accessKeyEnv, "access-key-env");
      const secretKey = readSecretFromEnv(env, secretKeyEnv, "secret-key-env");
      const key = parseEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY);
      const accessKeyEnc = encryptCredential(accessKey, key, name, "access_key");
      const secretKeyEnc = encryptCredential(secretKey, key, name, "secret_key");
      const updatedAt = now().toISOString();
      const result = run(
        buildCredentialUpsertSql({
          bucketName: name,
          endpoint,
          region,
          s3Bucket,
          prefix,
          forcePathStyle,
          accessKeyEnc,
          secretKeyEnc,
          updatedAt,
        }),
        runOpts,
      );
      if (!result.ok) {
        err(`error: could not store credentials for bucket "${name}": ${detailOf(result)}`);
        return 1;
      }
      out(`Stored credentials for bucket "${name}" (${mode} database ${database})`);
      out(`  endpoint:       ${endpoint}`);
      out(`  region:         ${region}`);
      out(`  s3Bucket:       ${s3Bucket}`);
      out(`  prefix:         ${JSON.stringify(prefix)}`);
      out(`  forcePathStyle: ${forcePathStyle ? "true" : "false"}`);
      out(`  updatedAt:      ${updatedAt}`);
      out("Secret values are encrypted in D1 and are not displayed.");
      return 0;
    }

    if (command === "list") {
      const result = run(buildCredentialListSql(), { ...runOpts, command: true });
      if (!result.ok) {
        err(`error: could not list bucket credentials: ${detailOf(result)}`);
        return 1;
      }
      const rows = extractD1Rows(result.parsed);
      if (rows === null) {
        err("error: could not parse JSON output from wrangler d1 execute");
        return 1;
      }
      if (rows.length === 0) {
        out(`No bucket credentials in ${mode} database ${database}.`);
        return 0;
      }
      out(formatTable(rows));
      return 0;
    }

    if (command === "delete") {
      if (!flags.name) throw new UsageError("delete requires --name");
      const name = validateBucketAlias(flags.name);
      const result = run(buildCredentialDeleteSql(name), runOpts);
      if (!result.ok) {
        err(`error: could not delete credentials for bucket "${name}": ${detailOf(result)}`);
        return 1;
      }
      const changes = extractD1Changes(result.parsed);
      if (changes === 0) {
        err(`error: no credentials found for bucket "${name}" in ${mode} database ${database}`);
        return 1;
      }
      if (changes === 1) {
        out(`Deleted credentials for bucket "${name}" (${mode} database ${database}).`);
        return 0;
      }
      if (changes === null) {
        out(`Delete for bucket "${name}" was issued; wrangler did not report a change count.`);
        return 0;
      }
      out(`Deleted ${changes} credential rows for bucket "${name}" (${mode} database ${database}).`);
      return 0;
    }

    err(`error: unknown command ${JSON.stringify(command)}`);
    err(USAGE.trimEnd());
    return 2;
  } catch (error) {
    if (error instanceof UsageError) {
      err(`error: ${error.message}`);
      return 2;
    }
    err(`error: ${error && error.message ? error.message : String(error)}`);
    return 1;
  }
}

if (isMain(import.meta.url)) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((error) => {
      console.error(error);
      process.exitCode = 1;
    });
}
