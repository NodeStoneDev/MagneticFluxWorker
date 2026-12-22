#!/usr/bin/env node
// Bootstrap the revisions row from the live compass manifests. The row's
// published/highest_signed revisions are only ever raised (MAX), and the
// last_trigger_digest / last_published_* fields are never touched.
import {
  DEFAULT_DATABASE,
  PROJECT_ROOT,
  UsageError,
  extractD1Rows,
  isMain,
  parseFlags,
  resolveDatabase,
  resolveMode,
  runD1Sql,
  sqlString,
} from "./d1.mjs";

export const DEFAULT_BASE_URL = "https://compass.nodest.one";
export const DEFAULT_NAMESPACE = "minecraft";
export const LIVE_PROTOCOLS = ["v010", "v011"];
const NAMESPACE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const USAGE = `Usage: node scripts/bootstrap.mjs [flags]

Reads the live ${LIVE_PROTOCOLS.join(" and ")} manifests from compass, takes the
maximum revision, and upserts the revisions row so published_revision and
highest_signed_revision never decrease. last_* fields are left untouched.

Flags:
  --revision <N>      Use this revision instead of reading the live manifests
  --namespace <ns>    Namespace to bootstrap (default: ${DEFAULT_NAMESPACE})
  --base-url <url>    Compass base URL (default: ${DEFAULT_BASE_URL})
  --remote | --local  Target D1 database (default: --remote)
  --database <name>   D1 database name (default: ${DEFAULT_DATABASE})
  -h, --help          Show this help
`;

export function manifestUrl(baseUrl, protocol, namespace) {
  return `${String(baseUrl).replace(/\/+$/, "")}/${protocol}/${namespace}/latest.json`;
}

/** Fetch one live manifest and return only the fields bootstrap needs. */
export async function fetchLatestRevision({ baseUrl, protocol, namespace, fetchImpl = fetch, timeoutMs = 15000 }) {
  const url = manifestUrl(baseUrl, protocol, namespace);
  let response;
  try {
    response = await fetchImpl(url, {
      headers: { accept: "application/json" },
      signal: typeof AbortSignal !== "undefined" && AbortSignal.timeout ? AbortSignal.timeout(timeoutMs) : undefined,
    });
  } catch (error) {
    throw new Error(`GET ${url} failed: ${error && error.message ? error.message : String(error)}`);
  }
  if (!response.ok) throw new Error(`GET ${url} returned HTTP ${response.status}`);
  let doc;
  try {
    doc = await response.json();
  } catch {
    throw new Error(`GET ${url} did not return valid JSON`);
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    throw new Error(`GET ${url} did not return a JSON object`);
  }
  if (typeof doc.revision !== "number" || !Number.isInteger(doc.revision) || doc.revision < 0) {
    throw new Error(`GET ${url} has no non-negative integer revision`);
  }
  if (doc.namespace !== undefined && doc.namespace !== namespace) {
    throw new Error(`GET ${url} namespace ${JSON.stringify(doc.namespace)} does not match ${JSON.stringify(namespace)}`);
  }
  return {
    protocol,
    url,
    revision: doc.revision,
    generatedBy: typeof doc.generatedBy === "string" ? doc.generatedBy : null,
    generateDate: typeof doc.generateDate === "string" ? doc.generateDate : null,
  };
}

export function parseRevisionOverride(value) {
  if (typeof value !== "string" || !/^\d+$/.test(value)) {
    throw new UsageError(`--revision must be a non-negative integer (got ${JSON.stringify(value)})`);
  }
  const revision = Number(value);
  if (!Number.isSafeInteger(revision)) throw new UsageError("--revision is too large");
  return revision;
}

/** Upsert that only raises the revision watermarks; last_* columns are not in the SET list. */
export function buildBootstrapSql({ namespace, revision }) {
  return [
    "INSERT INTO revisions (namespace, published_revision, highest_signed_revision)",
    `VALUES (${sqlString(namespace)}, ${revision}, ${revision})`,
    "ON CONFLICT(namespace) DO UPDATE SET",
    "  published_revision = MAX(revisions.published_revision, excluded.published_revision),",
    "  highest_signed_revision = MAX(revisions.highest_signed_revision, excluded.highest_signed_revision);",
    `SELECT namespace, published_revision, highest_signed_revision, last_trigger_digest, last_published_at, last_published_by FROM revisions WHERE namespace = ${sqlString(namespace)};`,
    "",
  ].join("\n");
}

export async function runCli(argv, io = {}) {
  const out = io.stdout ?? ((text) => console.log(text));
  const err = io.stderr ?? ((text) => console.error(text));
  const run = io.run ?? runD1Sql;
  const fetchImpl = io.fetch ?? globalThis.fetch;
  const root = io.cwd ?? PROJECT_ROOT;

  let parsed;
  try {
    parsed = parseFlags(argv, { valueFlags: ["revision", "namespace", "base-url"] });
  } catch (error) {
    if (error instanceof UsageError) {
      err(`error: ${error.message}`);
      return 2;
    }
    throw error;
  }
  const { flags } = parsed;
  if (flags.help) {
    out(USAGE.trimEnd());
    return 0;
  }
  if (parsed.positionals.length > 0) {
    err(`error: unexpected argument ${JSON.stringify(parsed.positionals[0])}`);
    return 2;
  }

  try {
    const mode = resolveMode(flags);
    const database = resolveDatabase(flags);
    const namespace = flags.namespace ?? DEFAULT_NAMESPACE;
    if (!NAMESPACE_RE.test(namespace)) throw new UsageError(`invalid --namespace: ${JSON.stringify(namespace)}`);
    const baseUrl = flags["base-url"] ?? DEFAULT_BASE_URL;
    if (!/^https?:\/\//i.test(baseUrl)) throw new UsageError(`--base-url must be an http(s) URL (got ${JSON.stringify(baseUrl)})`);

    let seedRevision;
    let source;
    if (flags.revision !== undefined) {
      seedRevision = parseRevisionOverride(flags.revision);
      source = "--revision override";
      out(`Using revision override ${seedRevision} (live manifests not queried).`);
    } else {
      const live = [];
      const failures = [];
      for (const protocol of LIVE_PROTOCOLS) {
        try {
          const result = await fetchLatestRevision({ baseUrl, protocol, namespace, fetchImpl });
          live.push(result);
          out(
            `Live ${protocol}: revision ${result.revision}` +
              (result.generatedBy ? ` (generatedBy ${result.generatedBy}` : "(generatedBy unknown") +
              (result.generateDate ? `, generateDate ${result.generateDate})` : ")"),
          );
        } catch (error) {
          failures.push({ protocol, message: error && error.message ? error.message : String(error) });
          err(`warning: could not read live ${protocol} manifest: ${error && error.message ? error.message : String(error)}`);
        }
      }
      if (live.length === 0) {
        err("error: no live manifest could be read; revisions row was not changed.");
        err("       Re-run with --revision <N> to seed explicitly, or pass --base-url.");
        return 1;
      }
      seedRevision = Math.max(...live.map((entry) => entry.revision));
      source = `live manifests (${live.map((entry) => `${entry.protocol}=${entry.revision}`).join(", ")})`;
    }

    const result = run(buildBootstrapSql({ namespace, revision: seedRevision }), { mode, database, cwd: root });
    if (!result.ok) {
      err(`error: could not upsert revisions row: ${(result.error || result.stderr || "unknown error").trim()}`);
      return 1;
    }

    const rows = extractD1Rows(result.parsed);
    const row = rows && rows[0];
    out(
      `Bootstrapped namespace "${namespace}" in ${mode} database ${database} with seed revision ${seedRevision} from ${source}.`,
    );
    if (row) {
      out(
        `Current state: publishedRevision=${row.published_revision} highestSignedRevision=${row.highest_signed_revision} ` +
          `lastTriggerDigest=${row.last_trigger_digest ?? "null"} lastPublishedAt=${row.last_published_at ?? "null"} ` +
          `lastPublishedBy=${row.last_published_by ?? "null"}`,
      );
      if (Number(row.published_revision) > seedRevision) {
        out("Existing revision is higher than the seed; it was left unchanged (revisions never decrease).");
      }
    } else {
      out("SQL applied, but wrangler did not return the resulting row; verify with a SELECT if needed.");
    }
    return 0;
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
