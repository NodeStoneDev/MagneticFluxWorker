import type { Env } from "./types";

/** Thrown when a var in the Worker environment is present but malformed. */
export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConfigError";
  }
}

/**
 * NSCL `filetype` expected for each protocol code. Explicit on purpose: adding a
 * protocol to ALLOWED_PROTOCOLS must also add its filetype mapping here.
 */
export const PROTOCOL_FILETYPES: Readonly<Record<string, string>> = {
  v010: "nscl/v0.10",
  v011: "nscl/v0.11",
  v012: "nscl/v0.12",
};

/** Protocol whose signature object uses the revisioned `latest.json.<rev>.minisig` name. */
export const REVISIONED_SIGNATURE_PROTOCOL = "v012";

/** Where a bucket's final pointer objects are written: an R2 binding name plus an optional key prefix. */
export interface R2BindingConfig {
  binding: string;
  prefix: string;
}

export type AssetGcMode = "dry-run" | "delete";

export interface Config {
  leaseTtlSeconds: number;
  heartbeatIntervalSeconds: number;
  maxClockSkewSeconds: number;
  allowedProtocols: string[];
  maxItems: number;
  maxNsclBytes: number;
  minisignPublicKey: string;
  /** Advertised to providers by GET /v1/provider/bootstrap. */
  bootstrapRefreshSeconds: number;
  /** Parsed R2_BINDINGS: bucket name -> { binding, prefix } (prefix has no leading/trailing slash). */
  r2Bindings: Readonly<Record<string, R2BindingConfig>>;
  /** Physical deletion stays off until operators opt in. */
  assetGcMode: AssetGcMode;
}

export const CONFIG_DEFAULTS = {
  leaseTtlSeconds: 900,
  heartbeatIntervalSeconds: 180,
  maxClockSkewSeconds: 900,
  allowedProtocols: "v012",
  maxItems: 16,
  maxNsclBytes: 8 * 1024 * 1024,
  bootstrapRefreshSeconds: 86400,
  assetGcMode: "dry-run",
} as const;

const BUCKET_NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const BINDING_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function readPositiveInt(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const trimmed = raw.trim();
  if (trimmed === "") return fallback;
  if (!/^[0-9]+$/.test(trimmed)) {
    throw new ConfigError(`${name} must be a positive integer`);
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value <= 0) {
    throw new ConfigError(`${name} must be a positive integer`);
  }
  return value;
}

/** Trim whitespace and slashes so keys never get a leading, trailing, or doubled slash. */
export function normalizeR2Prefix(raw: string): string {
  return raw.trim().replace(/^\/+|\/+$/g, "");
}

function parsePrefix(bucket: string, raw: unknown): string {
  if (raw === undefined || raw === null) return "";
  if (typeof raw !== "string") {
    throw new ConfigError(`R2_BINDINGS[${JSON.stringify(bucket)}].prefix must be a string`);
  }
  if (/[\u0000-\u001f\u007f]/.test(raw)) {
    throw new ConfigError(`R2_BINDINGS[${JSON.stringify(bucket)}].prefix must not contain control characters`);
  }
  const prefix = normalizeR2Prefix(raw);
  if (prefix !== "" && prefix.split("/").some((segment) => segment === "" || segment === "." || segment === "..")) {
    throw new ConfigError(`R2_BINDINGS[${JSON.stringify(bucket)}].prefix contains an empty or relative path segment`);
  }
  return prefix;
}

/**
 * Parse R2_BINDINGS. Expected shape:
 *   {"asxz-r2":{"binding":"MANIFESTS","prefix":""}}
 * Each key is a bucket name from machines.buckets; `binding` names the Worker
 * R2 binding (resolved from env at request time), `prefix` is an optional
 * object-key prefix (slashes at either end are trimmed).
 */
export function parseR2Bindings(raw: string | undefined): Record<string, R2BindingConfig> {
  const result: Record<string, R2BindingConfig> = Object.create(null);
  if (raw === undefined || raw.trim() === "") return result;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new ConfigError("R2_BINDINGS must be a valid JSON object");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new ConfigError("R2_BINDINGS must be a JSON object mapping bucket names to {binding, prefix}");
  }
  for (const [bucket, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!BUCKET_NAME_RE.test(bucket)) {
      throw new ConfigError(`R2_BINDINGS has an invalid bucket name: ${JSON.stringify(bucket)}`);
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new ConfigError(`R2_BINDINGS[${JSON.stringify(bucket)}] must be an object with "binding" and optional "prefix"`);
    }
    const entry = value as Record<string, unknown>;
    for (const key of Object.keys(entry)) {
      if (key !== "binding" && key !== "prefix") {
        throw new ConfigError(`R2_BINDINGS[${JSON.stringify(bucket)}] has unknown field ${JSON.stringify(key)}`);
      }
    }
    if (typeof entry.binding !== "string" || !BINDING_NAME_RE.test(entry.binding)) {
      throw new ConfigError(`R2_BINDINGS[${JSON.stringify(bucket)}].binding must be a Worker binding name`);
    }
    result[bucket] = { binding: entry.binding, prefix: parsePrefix(bucket, entry.prefix) };
  }
  return result;
}

export function readConfig(env: Env): Config {
  const allowedProtocols = (env.ALLOWED_PROTOCOLS ?? CONFIG_DEFAULTS.allowedProtocols)
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (allowedProtocols.length === 0) {
    throw new ConfigError("ALLOWED_PROTOCOLS must list at least one protocol");
  }
  return {
    leaseTtlSeconds: readPositiveInt("LEASE_TTL_SECONDS", env.LEASE_TTL_SECONDS, CONFIG_DEFAULTS.leaseTtlSeconds),
    heartbeatIntervalSeconds: readPositiveInt(
      "HEARTBEAT_INTERVAL_SECONDS",
      env.HEARTBEAT_INTERVAL_SECONDS,
      CONFIG_DEFAULTS.heartbeatIntervalSeconds,
    ),
    maxClockSkewSeconds: readPositiveInt(
      "MAX_CLOCK_SKEW_SECONDS",
      env.MAX_CLOCK_SKEW_SECONDS,
      CONFIG_DEFAULTS.maxClockSkewSeconds,
    ),
    allowedProtocols,
    maxItems: readPositiveInt("MAX_ITEMS", env.MAX_ITEMS, CONFIG_DEFAULTS.maxItems),
    maxNsclBytes: readPositiveInt("MAX_NSCL_BYTES", env.MAX_NSCL_BYTES, CONFIG_DEFAULTS.maxNsclBytes),
    minisignPublicKey: (env.MINISIGN_PUBLIC_KEY ?? "").trim(),
    bootstrapRefreshSeconds: readPositiveInt(
      "BOOTSTRAP_REFRESH_SECONDS",
      env.BOOTSTRAP_REFRESH_SECONDS,
      CONFIG_DEFAULTS.bootstrapRefreshSeconds,
    ),
    r2Bindings: parseR2Bindings(env.R2_BINDINGS),
    assetGcMode: readAssetGcMode(env.ASSET_GC_MODE),
  };
}

function readAssetGcMode(raw: string | undefined): AssetGcMode {
  if (raw === undefined || raw.trim() === "") return CONFIG_DEFAULTS.assetGcMode;
  const value = raw.trim();
  if (value !== "dry-run" && value !== "delete") {
    throw new ConfigError('ASSET_GC_MODE must be "dry-run" or "delete"');
  }
  return value;
}
