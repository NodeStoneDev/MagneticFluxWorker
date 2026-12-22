#!/usr/bin/env node
// Operator CLI for the stored provider config (machines.config_json):
//   set --name <machine> --file <path>   store JSON, increment config_version
//   show --name <machine>                print config_version and config JSON
// Config JSON carries no credentials: S3 keys live encrypted in
// bucket_credentials and are managed by scripts/credentials.mjs. A file is
// rejected when it is larger than 262144 bytes or is not a JSON object.
import fs from "node:fs";
import path from "node:path";
import {
  DEFAULT_DATABASE,
  UsageError,
  extractD1Rows,
  isMain,
  parseFlags,
  resolveCwd,
  resolveDatabase,
  resolveMode,
  runD1Sql,
  sqlString,
} from "./d1.mjs";

export const MAX_CONFIG_BYTES = 262144;
export const MACHINE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const USAGE = `Usage: node scripts/config.mjs <command> [flags]

Commands:
  set         Store the provider config JSON for a machine and increment config_version
                --name <machine>   machine name (required)
                --file <path>      JSON file with the full provider config (required;
                                   relative paths resolve from the repository root)
              The file must be a JSON object of at most 262144 bytes. It is stored
              in machines.config_json with JSON.stringify canonicalization. Do not put
              credentials in the config file: S3 keys belong in scripts/credentials.mjs
              (encrypted in bucket_credentials) and are merged by the provider.
  show        Print a machine's config_version and stored config JSON
                --name <machine>   machine name (required)

Common flags:
  --remote | --local   Target D1 database (default: --remote)
  --database <name>    D1 database name (default: ${DEFAULT_DATABASE})
  -h, --help           Show this help
`;

export function validateMachineName(value) {
  if (typeof value !== "string" || !MACHINE_NAME_RE.test(value)) {
    throw new UsageError(`--name must match ${MACHINE_NAME_RE} (got ${JSON.stringify(value)})`);
  }
  return value;
}

/** Parse config file text; returns canonical JSON text or throws UsageError. */
export function parseConfigText(text) {
  if (typeof text !== "string" || text.trim() === "") {
    throw new UsageError("config file is empty");
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new UsageError("config file is not valid JSON");
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new UsageError("config file must contain a JSON object");
  }
  return JSON.stringify(parsed);
}

export function buildSetConfigSql(name, configJson) {
  return (
    `UPDATE machines SET config_json = ${sqlString(configJson)}, config_version = config_version + 1 ` +
    `WHERE name = ${sqlString(name)} RETURNING config_version;\n`
  );
}

export function buildShowConfigSql(name) {
  return `SELECT name, config_json, config_version FROM machines WHERE name = ${sqlString(name)};\n`;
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
  const root = io.cwd ?? resolveCwd();

  let parsed;
  try {
    parsed = parseFlags(argv, { valueFlags: ["name", "file"] });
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
      if (!flags.file) throw new UsageError("set requires --file");
      const name = validateMachineName(flags.name);
      const filePath = path.isAbsolute(flags.file) ? flags.file : path.join(root, flags.file);
      let raw;
      try {
        raw = fs.readFileSync(filePath);
      } catch (error) {
        const reason = error && error.code ? error.code : "read error";
        throw new UsageError(`could not read config file ${JSON.stringify(flags.file)}: ${reason}`);
      }
      if (raw.length > MAX_CONFIG_BYTES) {
        throw new UsageError(`config file is too large (${raw.length} bytes; maximum ${MAX_CONFIG_BYTES})`);
      }
      const configJson = parseConfigText(raw.toString("utf8"));
      const result = run(buildSetConfigSql(name, configJson), runOpts);
      if (!result.ok) {
        err(`error: could not store config for machine "${name}": ${detailOf(result)}`);
        return 1;
      }
      const rows = extractD1Rows(result.parsed);
      if (rows === null) {
        err("error: could not parse JSON output from wrangler d1 execute");
        return 1;
      }
      const row = rows[0];
      if (!row) {
        err(`error: machine "${name}" was not found in ${mode} database ${database}`);
        return 1;
      }
      let version = Number(row.config_version);
      if (!Number.isFinite(version)) {
        // wrangler's --file import mode (used for large configs) reports only a summary
        // instead of RETURNING rows. The UPDATE itself has already succeeded, so re-read
        // the version with a small --command SELECT.
        const check = run(buildShowConfigSql(name), { ...runOpts, command: true });
        if (!check.ok) {
          err(`error: could not read config_version from the D1 response: ${detailOf(check)}`);
          return 1;
        }
        const checkRows = extractD1Rows(check.parsed);
        if (checkRows === null) {
          err("error: could not parse JSON output from wrangler d1 execute");
          return 1;
        }
        const checkRow = checkRows[0];
        if (!checkRow) {
          err(`error: machine "${name}" was not found in ${mode} database ${database}`);
          return 1;
        }
        version = Number(checkRow.config_version);
        if (!Number.isFinite(version)) {
          err("error: could not read config_version from the D1 response");
          return 1;
        }
      }
      out(`Updated config for machine "${name}" (${mode} database ${database})`);
      out(`  configVersion: ${version}`);
      out(`  bytes:         ${Buffer.byteLength(configJson, "utf8")}`);
      return 0;
    }

    if (command === "show") {
      if (!flags.name) throw new UsageError("show requires --name");
      const name = validateMachineName(flags.name);
      const result = run(buildShowConfigSql(name), { ...runOpts, command: true });
      if (!result.ok) {
        err(`error: could not read config for machine "${name}": ${detailOf(result)}`);
        return 1;
      }
      const rows = extractD1Rows(result.parsed);
      if (rows === null) {
        err("error: could not parse JSON output from wrangler d1 execute");
        return 1;
      }
      const row = rows[0];
      if (!row) {
        err(`error: machine "${name}" was not found in ${mode} database ${database}`);
        return 1;
      }
      const version = Number(row.config_version ?? 0);
      out(`Machine "${name}" (${mode} database ${database})`);
      out(`  configVersion: ${version}`);
      if (row.config_json === null || row.config_json === undefined) {
        out("  config: not set");
        return 0;
      }
      let pretty;
      try {
        pretty = JSON.stringify(JSON.parse(String(row.config_json)), null, 2);
      } catch {
        err("error: stored config_json is not valid JSON");
        return 1;
      }
      out("  config:");
      out(pretty);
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
