#!/usr/bin/env node
// Operator CLI for machine records: create, list, revoke, set-force.
// Runs SQL against D1 through `wrangler d1 execute` (remote by default, --local
// for the local D1 state). Tokens are printed exactly once on create; only
// their SHA-256 hex digest is stored.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  DEFAULT_DATABASE,
  PROJECT_ROOT,
  UsageError,
  extractD1Changes,
  extractD1Rows,
  isMain,
  parseFlags,
  requireOk,
  resolveDatabase,
  resolveMode,
  runD1Sql,
  sqlString,
} from "./d1.mjs";

export const IDENT_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const MACHINE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const USAGE = `Usage: node scripts/machine.mjs <command> [flags]

Commands:
  create      Register a machine and print its bearer token (shown once)
                --name <name>              unique machine name (required)
                --generated-by <id>        unique NSCL generatedBy id (required)
                --namespace <namespace>    content namespace, e.g. minecraft (required)
                --buckets <a,b,...>        comma-separated allowed buckets (required)
                --force                    allow this machine to use force=true
  list        List machines (never prints token hashes)
  revoke      Revoke a machine (disables auth and keeps the record)
                --name <name>
  set-force   Enable or disable force for a machine
                --name <name> --allow 0|1
  reset-claim Clear a stuck publish claim left by a failed /v1/locks/complete
                --namespace <ns> --lease-id <leaseId> --confirm-stopped
                [--release-lease]
              DANGER: only run after the old provider process holding the lease
              has been stopped. The claim is cleared only when it exactly
              matches --namespace + --lease-id. --release-lease additionally
              deletes that lease row (only if no publish claim is active).

Common flags:
  --remote | --local   Target D1 database (default: --remote)
  --database <name>    D1 database name (default: ${DEFAULT_DATABASE})
  -h, --help           Show this help
`;

export function validateIdent(flag, value) {
  if (typeof value !== "string" || !IDENT_RE.test(value)) {
    throw new UsageError(`--${flag} must match ${IDENT_RE} (got ${JSON.stringify(value)})`);
  }
  return value;
}

export function parseBucketsValue(value) {
  if (typeof value !== "string" || value.trim() === "") {
    throw new UsageError("--buckets must be a comma-separated list of bucket names");
  }
  const buckets = [];
  for (const part of value.split(",")) {
    const bucket = part.trim();
    if (bucket === "") throw new UsageError("--buckets contains an empty entry");
    if (!IDENT_RE.test(bucket)) {
      throw new UsageError(`invalid bucket name ${JSON.stringify(bucket)}: must match ${IDENT_RE}`);
    }
    if (buckets.includes(bucket)) throw new UsageError(`duplicate bucket name ${JSON.stringify(bucket)}`);
    buckets.push(bucket);
  }
  return buckets;
}

export function generateToken() {
  return `mf_${randomBytes(32).toString("base64url")}`;
}

export function hashToken(token) {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

export function buildCreateSql(machine) {
  const bucketsJson = JSON.stringify(machine.buckets);
  return [
    "INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at)",
    `VALUES (${sqlString(machine.id)}, ${sqlString(machine.name)}, ${sqlString(machine.tokenHash)}, ${sqlString(machine.generatedBy)}, ${sqlString(machine.namespace)}, ${sqlString(bucketsJson)}, ${machine.canForce ? 1 : 0}, 1, ${sqlString(machine.createdAt)});`,
    "",
  ].join("\n");
}

export function buildListSql() {
  return [
    "SELECT id, name, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at",
    "FROM machines ORDER BY created_at, name;",
    "",
  ].join("\n");
}

export function buildRevokeSql(name, nowIso) {
  return `UPDATE machines SET revoked_at = ${sqlString(nowIso)}, enabled = 0 WHERE name = ${sqlString(name)} AND revoked_at IS NULL;\n`;
}

export function buildSetForceSql(name, allow) {
  return `UPDATE machines SET can_force = ${allow ? 1 : 0} WHERE name = ${sqlString(name)};\n`;
}

export function buildFindMachineSql(name) {
  return `SELECT name, revoked_at, enabled, can_force FROM machines WHERE name = ${sqlString(name)};\n`;
}

export function buildResetClaimSql(namespace, leaseId) {
  return (
    "UPDATE revisions SET publish_claim_lease_id = NULL, publish_claim_revision = NULL, publish_claim_at = NULL " +
    `WHERE namespace = ${sqlString(namespace)} AND publish_claim_lease_id = ${sqlString(leaseId)};\n`
  );
}

export function buildRevisionStateSql(namespace) {
  return (
    "SELECT namespace, published_revision, highest_signed_revision, last_trigger_digest, last_published_at, last_published_by, " +
    "publish_claim_lease_id, publish_claim_revision, publish_claim_at " +
    `FROM revisions WHERE namespace = ${sqlString(namespace)};\n`
  );
}

export function buildReleaseResetLeaseSql(namespace, leaseId) {
  return (
    `DELETE FROM leases WHERE lease_id = ${sqlString(leaseId)} AND namespace = ${sqlString(namespace)} ` +
    `AND NOT EXISTS (SELECT 1 FROM revisions r WHERE r.namespace = ${sqlString(namespace)} AND r.publish_claim_lease_id IS NOT NULL);\n`
  );
}

function formatRevisionState(row) {
  const claim = row.publish_claim_lease_id
    ? `lease ${row.publish_claim_lease_id} revision ${row.publish_claim_revision} claimedAt ${Number.isFinite(Number(row.publish_claim_at)) ? new Date(Number(row.publish_claim_at)).toISOString() : row.publish_claim_at}`
    : "none";
  return (
    `State: namespace=${row.namespace} publishedRevision=${row.published_revision} highestSignedRevision=${row.highest_signed_revision} ` +
    `publishClaim=${claim} lastTriggerDigest=${row.last_trigger_digest ?? "null"} ` +
    `lastPublishedAt=${row.last_published_at ?? "null"} lastPublishedBy=${row.last_published_by ?? "null"}`
  );
}

function parseBucketsForDisplay(value) {
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed)) return parsed;
  } catch {
    // Fall through to the raw value.
  }
  return String(value);
}

function formatTable(rows) {
  const headers = ["NAME", "GENERATED_BY", "NAMESPACE", "BUCKETS", "FORCE", "ENABLED", "CREATED_AT", "REVOKED_AT", "ID"];
  const body = rows.map((row) => {
    const buckets = parseBucketsForDisplay(row.buckets);
    return [
      String(row.name ?? ""),
      String(row.generated_by ?? ""),
      String(row.namespace ?? ""),
      Array.isArray(buckets) ? buckets.join(",") : String(buckets),
      row.can_force ? "yes" : "no",
      row.enabled ? "yes" : "no",
      String(row.created_at ?? ""),
      row.revoked_at ? String(row.revoked_at) : "-",
      String(row.id ?? ""),
    ];
  });
  const widths = headers.map((header, i) => Math.max(header.length, ...body.map((cells) => cells[i].length)));
  const line = (cells) => cells.map((cell, i) => cell.padEnd(widths[i])).join("  ").trimEnd();
  return [line(headers), ...body.map(line)].join("\n");
}

function detailOf(result) {
  return (result.error || result.stderr || "unknown error").trim();
}

/**
 * Execute a command and return a process exit code. All I/O is injectable so
 * the CLI logic can be tested without invoking wrangler.
 */
export async function runCli(argv, io = {}) {
  const out = io.stdout ?? ((text) => console.log(text));
  const err = io.stderr ?? ((text) => console.error(text));
  const run = io.run ?? runD1Sql;
  const now = io.now ?? (() => new Date());
  const uuid = io.uuid ?? randomUUID;
  const root = io.cwd ?? PROJECT_ROOT;

  let parsed;
  try {
    parsed = parseFlags(argv, {
      valueFlags: ["name", "generated-by", "namespace", "buckets", "allow", "lease-id"],
      boolFlags: ["confirm-stopped", "release-lease"],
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

    if (command === "create") {
      if (!flags.name) throw new UsageError("create requires --name");
      if (!flags["generated-by"]) throw new UsageError("create requires --generated-by");
      if (!flags.namespace) throw new UsageError("create requires --namespace");
      if (!flags.buckets) throw new UsageError("create requires --buckets");
      const name = validateIdent("name", flags.name);
      const generatedBy = validateIdent("generated-by", flags["generated-by"]);
      const namespace = validateIdent("namespace", flags.namespace);
      const buckets = parseBucketsValue(flags.buckets);
      const canForce = Boolean(flags.force);
      const token = generateToken();
      const machine = {
        id: uuid(),
        name,
        tokenHash: hashToken(token),
        generatedBy,
        namespace,
        buckets,
        canForce,
        createdAt: now().toISOString(),
      };
      if (!MACHINE_ID_RE.test(machine.id)) throw new Error(`generated machine id is invalid: ${machine.id}`);
      const result = run(buildCreateSql(machine), runOpts);
      if (!result.ok) {
        err(`error: could not create machine "${name}": ${detailOf(result)}`);
        return 1;
      }
      out(`Created machine "${name}" (${mode} database ${database})`);
      out(`  id:          ${machine.id}`);
      out(`  generatedBy: ${generatedBy}`);
      out(`  namespace:   ${namespace}`);
      out(`  buckets:     ${buckets.join(", ")}`);
      out(`  canForce:    ${canForce ? "yes" : "no"}`);
      out(`  token:       ${token}`);
      out("Store this token now: only its SHA-256 is stored and it cannot be shown again.");
      return 0;
    }

    if (command === "list") {
      const result = run(buildListSql(), { ...runOpts, command: true });
      if (!result.ok) {
        err(`error: could not list machines: ${detailOf(result)}`);
        return 1;
      }
      const rows = extractD1Rows(result.parsed);
      if (rows === null) {
        err("error: could not parse JSON output from wrangler d1 execute");
        return 1;
      }
      if (rows.length === 0) {
        out(`No machines in ${mode} database ${database}.`);
        return 0;
      }
      out(formatTable(rows));
      return 0;
    }

    if (command === "revoke") {
      if (!flags.name) throw new UsageError("revoke requires --name");
      const name = validateIdent("name", flags.name);
      const nowIso = now().toISOString();
      const result = run(buildRevokeSql(name, nowIso), runOpts);
      if (!result.ok) {
        err(`error: could not revoke machine "${name}": ${detailOf(result)}`);
        return 1;
      }
      const changes = extractD1Changes(result.parsed);
      if (changes !== 0) {
        out(`Revoked machine "${name}" (revoked_at=${nowIso}, enabled=0). Its token no longer authenticates.`);
        return 0;
      }
      const check = run(buildFindMachineSql(name), { ...runOpts, command: true });
      const rows = check.ok ? extractD1Rows(check.parsed) : null;
      const row = rows && rows[0];
      if (row) {
        out(`Machine "${name}" is already revoked (revoked_at=${row.revoked_at ?? "unknown"}).`);
        return 0;
      }
      err(`error: machine "${name}" was not found in ${mode} database ${database}`);
      return 1;
    }

    if (command === "set-force") {
      if (!flags.name) throw new UsageError("set-force requires --name");
      if (flags.allow === undefined) throw new UsageError("set-force requires --allow 0|1");
      if (flags.allow !== "0" && flags.allow !== "1") throw new UsageError("--allow must be 0 or 1");
      const name = validateIdent("name", flags.name);
      const allow = flags.allow === "1";
      const result = run(buildSetForceSql(name, allow), runOpts);
      if (!result.ok) {
        err(`error: could not update machine "${name}": ${detailOf(result)}`);
        return 1;
      }
      const changes = extractD1Changes(result.parsed);
      if (changes === 0) {
        const check = run(buildFindMachineSql(name), { ...runOpts, command: true });
        const rows = check.ok ? extractD1Rows(check.parsed) : null;
        if (!(rows && rows[0])) {
          err(`error: machine "${name}" was not found in ${mode} database ${database}`);
          return 1;
        }
      }
      out(`Updated machine "${name}": can_force=${allow ? 1 : 0} (${mode} database ${database}).`);
      return 0;
    }

    if (command === "reset-claim") {
      if (!flags.namespace) throw new UsageError("reset-claim requires --namespace");
      if (flags["lease-id"] === undefined) throw new UsageError("reset-claim requires --lease-id");
      const namespace = validateIdent("namespace", flags.namespace);
      const leaseId = flags["lease-id"];
      if (typeof leaseId !== "string" || !/^[A-Za-z0-9_-]{1,64}$/.test(leaseId)) {
        throw new UsageError("--lease-id is not a valid lease id");
      }
      if (!flags["confirm-stopped"]) {
        err("error: refusing to reset a publish claim without --confirm-stopped.");
        err("       Stop the old provider process that owns the lease first, then re-run with --confirm-stopped.");
        return 2;
      }
      out("WARNING: reset-claim is only safe after the old provider process holding the lease has been stopped.");
      out(
        `         The claim is cleared only if it matches namespace "${namespace}" + lease ${leaseId}; ` +
          "highest_signed_revision is retained, so the next acquire/sign revision may be higher.",
      );
      const result = run(buildResetClaimSql(namespace, leaseId), runOpts);
      if (!result.ok) {
        err(`error: could not reset publish claim: ${detailOf(result)}`);
        return 1;
      }
      const changes = extractD1Changes(result.parsed);
      const stateResult = run(buildRevisionStateSql(namespace), { ...runOpts, command: true });
      const stateRows = stateResult.ok ? extractD1Rows(stateResult.parsed) : null;
      const row = stateRows ? stateRows[0] : null;
      const cleared =
        changes === 1 || (changes === null && row !== null && row.publish_claim_lease_id !== leaseId);
      if (!cleared) {
        if (!row) {
          err(`error: could not confirm the publish claim reset for namespace "${namespace}" (no state row returned).`);
          return 1;
        }
        if (row.publish_claim_lease_id) {
          err(
            `error: publish claim for namespace "${namespace}" belongs to lease ${row.publish_claim_lease_id} ` +
              `(revision ${row.publish_claim_revision}), not ${leaseId}; nothing changed.`,
          );
        } else {
          out(`No publish claim is set for namespace "${namespace}"; nothing to reset.`);
        }
        out(formatRevisionState(row));
        return row.publish_claim_lease_id ? 1 : 0;
      }
      out(`Cleared publish claim for namespace "${namespace}" (was lease ${leaseId}).`);
      if (row) out(formatRevisionState(row));
      if (flags["release-lease"]) {
        const deleteResult = run(buildReleaseResetLeaseSql(namespace, leaseId), runOpts);
        if (!deleteResult.ok) {
          err(`error: publish claim was cleared, but deleting the lease failed: ${detailOf(deleteResult)}`);
          return 1;
        }
        const deleted = extractD1Changes(deleteResult.parsed);
        if (deleted === 1) {
          out(`Deleted lease ${leaseId} (--release-lease).`);
        } else if (deleted === 0) {
          out(`Lease ${leaseId} was not deleted (not present, or a publish claim is active again).`);
        } else {
          out(`Lease delete for ${leaseId} was issued; wrangler did not report a change count.`);
        }
      }
      out("Restart the provider to continue; it should acquire a fresh lease and sign the revision it receives.");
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
