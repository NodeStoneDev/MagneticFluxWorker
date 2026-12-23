// Shared helpers for the operator scripts: run SQL through `wrangler d1 execute`
// with a temp SQL file, and parse wrangler's --json output defensively.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_DATABASE = "magneticflux-control";
export const PROJECT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const DATABASE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/** True when the module is executed directly (not imported by tests). */
export function isMain(metaUrl) {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    const a = fs.realpathSync(entry);
    const b = fs.realpathSync(fileURLToPath(metaUrl));
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    return false;
  }
}

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
  }
}

export function stripAnsi(text) {
  return String(text ?? "").replace(/\u001b\[[0-9;]*[A-Za-z]/g, "");
}

/** Single-quote a value for SQLite, rejecting control characters outright. */
export function sqlString(value) {
  const text = String(value);
  if (/[\u0000-\u001f\u007f]/.test(text)) {
    throw new UsageError("values must not contain control characters");
  }
  return `'${text.replaceAll("'", "''")}'`;
}

/**
 * Locate npm's npx-cli.js next to the running node binary. Spawning
 * `node npx-cli.js ...` avoids cmd.exe quoting problems on Windows entirely.
 */
export function findNpxCli() {
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, "node_modules", "npm", "bin", "npx-cli.js"),
    path.join(nodeDir, "..", "lib", "node_modules", "npm", "bin", "npx-cli.js"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

/** Parse wrangler --json output, tolerating banners or trailing log lines. */
export function parseWranglerJson(stdout) {
  const text = stripAnsi(stdout).trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    // Fall through to scanning.
  }
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch !== "[" && ch !== "{") continue;
    const candidate = text.slice(i);
    try {
      return JSON.parse(candidate);
    } catch {
      // Try trimming trailing non-JSON output.
    }
    const lastClose = Math.max(candidate.lastIndexOf("]"), candidate.lastIndexOf("}"));
    if (lastClose > 0) {
      try {
        return JSON.parse(candidate.slice(0, lastClose + 1));
      } catch {
        // Keep scanning.
      }
    }
  }
  return null;
}

/** Normalize wrangler --json output into its result groups. */
export function extractD1Groups(parsed) {
  if (Array.isArray(parsed)) {
    return parsed.filter((group) => group && typeof group === "object");
  }
  if (parsed && typeof parsed === "object") {
    // Some wrappers nest the groups under `result` or `results`.
    if (Array.isArray(parsed.result)) return extractD1Groups(parsed.result);
    return [parsed];
  }
  return [];
}

/** Rows from the last result group that carries a results array. */
export function extractD1Rows(parsed) {
  const groups = extractD1Groups(parsed);
  for (let i = groups.length - 1; i >= 0; i--) {
    const group = groups[i];
    if (Array.isArray(group.results)) return group.results;
  }
  return null;
}

/** Total meta.changes across result groups, or null when wrangler did not report it. */
export function extractD1Changes(parsed) {
  let total = 0;
  let found = false;
  for (const group of extractD1Groups(parsed)) {
    const changes = group.meta && typeof group.meta.changes === "number" ? group.meta.changes : null;
    if (changes !== null) {
      total += changes;
      found = true;
    }
  }
  return found ? total : null;
}

function quoteWindowsArg(arg) {
  return /[\s"&|<>^()%!]/.test(arg) ? `"${arg.replaceAll('"', '\\"')}"` : arg;
}

/** Wrangler's SQL-file import does not return result rows; small row-returning statements must
 * be sent with --command. Larger writes stay on --file so a 256 KiB config never hits an OS
 * command-line length limit (scripts/config.mjs reads the version back separately when needed). */
export const MAX_COMMAND_SQL_BYTES = 16 * 1024;

export function shouldUseCommand(sql) {
  if (typeof sql !== "string" || Buffer.byteLength(sql, "utf8") > MAX_COMMAND_SQL_BYTES) return false;
  return /^\s*(SELECT|WITH|PRAGMA|EXPLAIN)\b/i.test(sql) || /\bRETURNING\b/i.test(sql);
}

/**
 * Execute one SQL script through `npx --yes wrangler d1 execute <db>`. Row-returning
 * statements use --command; other writes use a temp file that is always cleaned up.
 * Returns { ok, status, stdout, stderr, parsed }.
 */
export function runD1Sql(sql, options = {}) {
  const mode = options.mode === "local" ? "local" : "remote";
  const database = options.database ?? DEFAULT_DATABASE;
  if (!DATABASE_NAME_RE.test(database)) throw new UsageError(`invalid database name: ${database}`);
  const cwd = options.cwd ?? PROJECT_ROOT;

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-d1-"));
  const file = path.join(dir, "statement.sql");
  const useCommand = options.command === true || shouldUseCommand(sql);
  try {
    let args;
    if (useCommand) {
      // wrangler 4.176 on Windows crashes workerd (stack overflow) when the --command
      // argument ends with a newline, even for a remote D1 query. Trim the terminator.
      args = [
        "--yes",
        "wrangler",
        "d1",
        "execute",
        database,
        "--command",
        sql.trimEnd(),
        mode === "local" ? "--local" : "--remote",
        "--json",
        "--yes",
        "--cwd",
        cwd,
      ];
    } else {
      fs.writeFileSync(file, sql.endsWith("\n") ? sql : `${sql}\n`, "utf8");
      args = [
        "--yes",
        "wrangler",
        "d1",
        "execute",
        database,
        "--file",
        file,
        mode === "local" ? "--local" : "--remote",
        "--json",
        "--yes",
        "--cwd",
        cwd,
      ];
    }
    const env = {
      ...process.env,
      WRANGLER_SEND_METRICS: process.env.WRANGLER_SEND_METRICS ?? "false",
    };
    const spawnOptions = {
      cwd,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 64 * 1024 * 1024,
    };
    let stdout = "";
    let status = 0;
    try {
      const npxCli = findNpxCli();
      if (npxCli) {
        stdout = execFileSync(process.execPath, [npxCli, ...args], spawnOptions);
      } else if (process.platform === "win32") {
        const comspec = process.env.ComSpec || "cmd.exe";
        const commandLine = ["npx", ...args].map(quoteWindowsArg).join(" ");
        stdout = execFileSync(comspec, ["/d", "/s", "/c", commandLine], spawnOptions);
      } else {
        stdout = execFileSync("npx", args, spawnOptions);
      }
    } catch (error) {
      stdout = error && error.stdout ? String(error.stdout) : "";
      const stderr = error && error.stderr ? String(error.stderr) : "";
      status = typeof error?.status === "number" ? error.status : 1;
      const detail = stripAnsi(stderr || stdout || String(error)).trim();
      return {
        ok: false,
        status,
        stdout,
        stderr,
        parsed: parseWranglerJson(stdout),
        error: detail,
      };
    }
    return { ok: true, status, stdout, stderr: "", parsed: parseWranglerJson(stdout), error: "" };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

export function requireOk(result, context) {
  if (result.ok) return result;
  const detail = result.error || "unknown error";
  throw new Error(`${context} failed (exit ${result.status}):\n${detail}`);
}

/**
 * Shared flag parser for the operator scripts.
 * @param {string[]} argv
 * @param {{ valueFlags?: string[], boolFlags?: string[] }} [options]
 */
export function parseFlags(argv, options = {}) {
  const valueFlags = options.valueFlags ?? [];
  const boolFlags = options.boolFlags ?? [];
  const values = new Set(["database", ...valueFlags]);
  const booleans = new Set(["remote", "local", "help", "force", ...boolFlags]);
  const flags = {};
  const positionals = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h") {
      flags.help = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf("=");
    const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
    let value = eq >= 0 ? arg.slice(eq + 1) : undefined;
    if (booleans.has(name)) {
      if (value !== undefined) throw new UsageError(`--${name} does not take a value`);
      flags[name] = true;
    } else if (values.has(name)) {
      if (value === undefined) {
        value = argv[++i];
        if (value === undefined) throw new UsageError(`--${name} requires a value`);
      }
      flags[name] = value;
    } else {
      throw new UsageError(`unknown flag --${name}`);
    }
  }
  if (flags.local && flags.remote) throw new UsageError("--local and --remote are mutually exclusive");
  return { flags, positionals };
}

export function resolveMode(flags) {
  return flags.local ? "local" : "remote";
}

export function resolveDatabase(flags) {
  const database = flags.database ?? DEFAULT_DATABASE;
  if (!DATABASE_NAME_RE.test(database)) throw new UsageError(`invalid database name: ${database}`);
  return database;
}

export function resolveCwd() {
  return PROJECT_ROOT;
}
