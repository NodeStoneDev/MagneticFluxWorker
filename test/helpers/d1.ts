/**
 * D1 shim backed by node:sqlite (DatabaseSync).
 *
 * The Worker only uses prepare/bind/first/all/run/batch, so this small adapter
 * is enough to drive handleRequest() directly from Vitest. `batch` runs inside
 * a real SQLite transaction so a failing statement rolls back earlier ones.
 *
 * Hooks allow tests to mutate the database at precise points (for example
 * between a read and its guarded conditional UPDATE) to exercise race handling
 * deterministically.
 */
import { DatabaseSync } from "node:sqlite";
import type { SQLInputValue } from "node:sqlite";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  D1DatabaseLike,
  D1PreparedStatement,
  D1Result,
  D1RunMeta,
} from "../../src/types";

export interface StatementInfo {
  sql: string;
  params: unknown[];
  inBatch: boolean;
}

export interface D1Hooks {
  /** Runs before a statement executes. May throw to simulate a D1 failure. */
  beforeStatement?: (info: StatementInfo) => void | Promise<void>;
  /** Runs after a statement executes (including inside batch). */
  afterStatement?: (info: StatementInfo, result: D1Result) => void | Promise<void>;
}

type StatementOutcome =
  | { kind: "rows"; rows: Record<string, unknown>[] }
  | { kind: "run"; meta: D1RunMeta };

function plainRow<T>(row: unknown): T {
  return { ...(row as Record<string, unknown>) } as T;
}

function normalizeParams(values: unknown[]): SQLInputValue[] {
  return values.map((value) => {
    if (value === undefined || value === null) return null;
    if (typeof value === "boolean") return value ? 1 : 0;
    if (
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "bigint" ||
      value instanceof Uint8Array
    ) {
      return value;
    }
    throw new TypeError(`unsupported D1 bind value of type ${typeof value}`);
  });
}

export class SqliteD1 implements D1DatabaseLike {
  readonly raw: DatabaseSync;
  readonly hooks: D1Hooks;
  /** Every statement executed (including bound params), in order. */
  readonly queries: StatementInfo[] = [];
  /** Set when a batch fails, to inspect rollback behavior in tests. */
  batchError: unknown = null;

  constructor(raw: DatabaseSync, hooks: D1Hooks = {}) {
    this.raw = raw;
    this.hooks = hooks;
  }

  prepare(query: string): D1PreparedStatement {
    return new SqliteStatement(this, query, []);
  }

  async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
    const compiled = statements.map((statement) => {
      if (!(statement instanceof SqliteStatement)) {
        throw new TypeError("batch() statements must come from this D1 shim");
      }
      return statement;
    });
    // BEGIN IMMEDIATE matches D1's serialized write transaction semantics and
    // makes any conditional UPDATE inside the batch atomic with the rest.
    this.raw.exec("BEGIN IMMEDIATE");
    const results: D1Result<T>[] = [];
    try {
      for (const statement of compiled) {
        const outcome = await this.executeStatement(statement.sql, statement.params, true);
        results.push(toD1Result<T>(outcome));
      }
      this.raw.exec("COMMIT");
      return results;
    } catch (error) {
      this.batchError = error;
      try {
        this.raw.exec("ROLLBACK");
      } catch {
        // The transaction may already be aborted; the original error matters more.
      }
      throw error;
    }
  }

  /** @internal shared by the bound statement methods and batch(). */
  async executeStatement(sql: string, params: unknown[], inBatch: boolean): Promise<StatementOutcome> {
    const info: StatementInfo = { sql, params: [...params], inBatch };
    this.queries.push(info);
    await this.hooks.beforeStatement?.(info);

    const compiled = this.raw.prepare(sql);
    const args = normalizeParams(params);
    let outcome: StatementOutcome;
    if (compiled.columns().length > 0) {
      const rows = compiled.all(...args) as Record<string, unknown>[];
      outcome = { kind: "rows", rows: rows.map((row) => plainRow<Record<string, unknown>>(row)) };
    } else {
      const result = compiled.run(...args);
      outcome = {
        kind: "run",
        meta: { changes: Number(result.changes), last_row_id: Number(result.lastInsertRowid) },
      };
    }

    await this.hooks.afterStatement?.(info, toD1Result(outcome));
    return outcome;
  }
}

function toD1Result<T = unknown>(outcome: StatementOutcome): D1Result<T> {
  if (outcome.kind === "rows") {
    return { success: true, results: outcome.rows as T[], meta: { changes: 0 } };
  }
  return { success: true, results: [], meta: outcome.meta };
}

class SqliteStatement implements D1PreparedStatement {
  constructor(
    private readonly db: SqliteD1,
    readonly sql: string,
    readonly params: unknown[],
  ) {}

  bind(...values: unknown[]): D1PreparedStatement {
    return new SqliteStatement(this.db, this.sql, values);
  }

  async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
    const outcome = await this.db.executeStatement(this.sql, this.params, false);
    if (outcome.kind !== "rows" || outcome.rows.length === 0) return null;
    const row = outcome.rows[0]!;
    if (colName !== undefined) return (row[colName] ?? null) as T | null;
    return row as T;
  }

  async all<T = Record<string, unknown>>(): Promise<{ results: T[]; success: boolean; meta?: D1RunMeta }> {
    const outcome = await this.db.executeStatement(this.sql, this.params, false);
    if (outcome.kind !== "rows") {
      return { results: [], success: true, meta: outcome.meta };
    }
    return { results: outcome.rows as T[], success: true, meta: { changes: 0 } };
  }

  async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
    const outcome = await this.db.executeStatement(this.sql, this.params, false);
    return toD1Result<T>(outcome);
  }
}

export const MIGRATIONS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "../../migrations");

/** Sorted migration files (0001_init.sql, 0002_provider_bootstrap.sql, ...). */
export function listMigrationFiles(): string[] {
  return readdirSync(MIGRATIONS_DIR)
    .filter((name) => name.endsWith(".sql"))
    .sort();
}

/** Apply every migration in filename order to a raw node:sqlite database. */
export function applyMigrations(db: DatabaseSync): void {
  for (const file of listMigrationFiles()) {
    db.exec(readFileSync(resolve(MIGRATIONS_DIR, file), "utf8"));
  }
}

/** Fresh in-memory database with all real migrations applied. */
export function createTestDatabase(hooks: D1Hooks = {}): SqliteD1 {
  const raw = new DatabaseSync(":memory:");
  applyMigrations(raw);
  return new SqliteD1(raw, hooks);
}

/**
 * Split a SQL script produced by our scripts' builders into single statements.
 * Semicolons inside single-quoted string literals, doubled quotes ('') and
 * `--` line comments are handled so config JSON or secrets containing `;` or
 * `--` survive intact.
 */
export function splitSqlStatements(sqlText: string): string[] {
  const statements: string[] = [];
  let current = "";
  let inSingleQuote = false;
  let i = 0;
  while (i < sqlText.length) {
    const ch = sqlText[i]!;
    const next = sqlText[i + 1];
    if (inSingleQuote) {
      current += ch;
      if (ch === "'") {
        if (next === "'") {
          current += next;
          i += 2;
          continue;
        }
        inSingleQuote = false;
      }
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingleQuote = true;
      current += ch;
      i += 1;
      continue;
    }
    if (ch === "-" && next === "-") {
      while (i < sqlText.length && sqlText[i] !== "\n" && sqlText[i] !== "\r") i += 1;
      continue;
    }
    if (ch === ";") {
      const statement = current.trim();
      if (statement.length > 0) statements.push(statement);
      current = "";
      i += 1;
      continue;
    }
    current += ch;
    i += 1;
  }
  const trailing = current.trim();
  if (trailing.length > 0) statements.push(trailing);
  return statements;
}

/**
 * Execute a multi-statement SQL script the way `wrangler d1 execute --file`
 * would and return wrangler-like result objects (one per statement).
 */
export function executeSqlScript(db: SqliteD1, sqlText: string): D1Result[] {
  const results: D1Result[] = [];
  for (const sql of splitSqlStatements(sqlText)) {
    const prepared = db.raw.prepare(sql);
    if (prepared.columns().length > 0) {
      const rows = (prepared.all() as Record<string, unknown>[]).map((row) => ({ ...row }));
      results.push({ success: true, results: rows, meta: { changes: 0 } });
    } else {
      const run = prepared.run();
      results.push({
        success: true,
        results: [],
        meta: { changes: Number(run.changes), last_row_id: Number(run.lastInsertRowid) },
      });
    }
  }
  return results;
}
