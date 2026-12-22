import { ApiError } from "./errors";
import { bytesToHex, utf8Encode } from "./hex";
import type { Config } from "./config";
import type { D1DatabaseLike, Env, MachineRow, RevisionRow } from "./types";

export interface Machine {
  id: string;
  name: string;
  generatedBy: string;
  namespace: string;
  buckets: string[];
  canForce: boolean;
}

/** Per-request context after authentication and config parsing. */
export interface RequestContext {
  env: Env;
  config: Config;
  machine: Machine;
  /** Request-start wall clock, epoch ms. Every check in one request uses this value. */
  nowMs: number;
}

const BEARER_RE = /^Bearer +(\S+)$/i;

/** Identical error for every auth failure: never reveal whether a token ever existed. */
export function unauthorized(): ApiError {
  return new ApiError(401, "unauthorized", "missing or invalid bearer token");
}

export function parseBearerToken(header: string | null): string | null {
  if (header === null) return null;
  const match = BEARER_RE.exec(header.trim());
  if (!match) return null;
  return match[1] ?? null;
}

/** SHA-256 hex using built-in Web Crypto. */
export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? utf8Encode(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as BufferSource);
  return bytesToHex(new Uint8Array(digest));
}

export function parseMachineBuckets(raw: string): string[] | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(parsed)) return null;
  const buckets: string[] = [];
  for (const entry of parsed) {
    if (typeof entry !== "string" || entry.length === 0) return null;
    buckets.push(entry);
  }
  return buckets;
}

const MACHINE_COLUMNS =
  "id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at";

export const REVISION_COLUMNS =
  "namespace, published_revision, highest_signed_revision, last_trigger_digest, last_published_at, last_published_by, publish_claim_lease_id, publish_claim_revision, publish_claim_at";

export async function authenticate(request: Request, env: Env): Promise<Machine> {
  const token = parseBearerToken(request.headers.get("authorization"));
  if (token === null) throw unauthorized();
  const tokenHash = await sha256Hex(token);
  const row = await env.DB.prepare(`SELECT ${MACHINE_COLUMNS} FROM machines WHERE token_hash = ?`)
    .bind(tokenHash)
    .first<MachineRow>();
  if (!row || row.revoked_at !== null || Number(row.enabled) !== 1) throw unauthorized();
  const buckets = parseMachineBuckets(row.buckets);
  if (buckets === null) {
    // A corrupted bucket list is an operator error, not a client error.
    throw new Error(`machine ${row.id} has an invalid buckets column`);
  }
  return {
    id: row.id,
    name: row.name,
    generatedBy: row.generated_by,
    namespace: row.namespace,
    buckets,
    canForce: Number(row.can_force) === 1,
  };
}

export async function getRevisions(db: D1DatabaseLike, namespace: string): Promise<RevisionRow | null> {
  return db
    .prepare(`SELECT ${REVISION_COLUMNS} FROM revisions WHERE namespace = ?`)
    .bind(namespace)
    .first<RevisionRow>();
}
