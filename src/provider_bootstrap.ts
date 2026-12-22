/**
 * Pure logic for GET /v1/provider/bootstrap: validate the stored provider
 * config, apply control-plane derived overrides and compute stateVersion.
 *
 * Stored config rules (invalid stored config -> StoredConfigError):
 *   * top level must be a JSON object; `buckets` must be an array;
 *   * config.buckets entries must have a non-empty string `name`, no duplicate
 *     names, and (when present) a boolean `enabled`;
 *   * every machine bucket must have exactly one entry which is enabled and
 *     has `type: "s3"` (an absent/empty type is normalized to "s3");
 *   * the set of enabled bucket names must equal the machine's bucket list;
 *     extra disabled buckets are allowed;
 *   * `server` / `protocols` / `control_plane`, when present, must be objects.
 *
 * Derived overrides:
 *   * server.worker_id = machine.generatedBy
 *   * server.namespace = machine.namespace
 *   * protocols.enabled = ALLOWED_PROTOCOLS (request order preserved)
 *   * control_plane = { enabled: true, url: request origin,
 *       token_env: "MAGNETICFLUX_TOKEN", public_key: MINISIGN_PUBLIC_KEY,
 *       request_timeout: stored control_plane.request_timeout ?? "2m" }
 *
 * Credentials are NOT injected into config; they are returned separately.
 */
import { sha256Hex } from "./auth";
import { isPlainObject } from "./http";
import type { BucketCredentialRow } from "./types";

export const BOOTSTRAP_TOKEN_ENV = "MAGNETICFLUX_TOKEN";
export const DEFAULT_REQUEST_TIMEOUT = "2m";

export class StoredConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StoredConfigError";
  }
}

export interface ProviderMachine {
  generatedBy: string;
  namespace: string;
  buckets: readonly string[];
}

export interface ProviderConfigOverrides {
  /** Origin of the current bootstrap request, used as control_plane.url. */
  origin: string;
  /** ALLOWED_PROTOCOLS from the Worker environment, in order. */
  allowedProtocols: readonly string[];
  /** MINISIGN_PUBLIC_KEY from the Worker environment. */
  minisignPublicKey: string;
}

export interface BuiltProviderConfig {
  /** Effective provider config: stored config with derived overrides applied. */
  config: Record<string, unknown>;
  /** request_timeout that ended up in control_plane (included in stateVersion). */
  requestTimeout: string;
}

export function buildProviderConfig(
  rawConfig: unknown,
  machine: ProviderMachine,
  overrides: ProviderConfigOverrides,
): BuiltProviderConfig {
  if (!isPlainObject(rawConfig)) {
    throw new StoredConfigError("stored provider config must be a JSON object");
  }
  // Work on a deep copy: derived overrides must not mutate the parsed input.
  const config = JSON.parse(JSON.stringify(rawConfig)) as Record<string, unknown>;

  // --- buckets -----------------------------------------------------------
  const rawBuckets = config.buckets;
  if (!Array.isArray(rawBuckets)) {
    throw new StoredConfigError("config.buckets must be an array");
  }
  const byName = new Map<string, Record<string, unknown>>();
  const enabledNames: string[] = [];
  for (let i = 0; i < rawBuckets.length; i++) {
    const entry: unknown = rawBuckets[i];
    if (!isPlainObject(entry)) {
      throw new StoredConfigError(`config.buckets[${i}] must be an object`);
    }
    const name = entry.name;
    if (typeof name !== "string" || name.length === 0) {
      throw new StoredConfigError(`config.buckets[${i}].name must be a non-empty string`);
    }
    if (byName.has(name)) {
      throw new StoredConfigError(`config.buckets contains duplicate bucket ${JSON.stringify(name)}`);
    }
    if (entry.enabled !== undefined && typeof entry.enabled !== "boolean") {
      throw new StoredConfigError(`config.buckets[${i}].enabled must be a boolean`);
    }
    byName.set(name, entry);
    if (entry.enabled !== false) enabledNames.push(name);
  }

  const machineBuckets = Array.from(new Set(machine.buckets));
  const machineBucketSet = new Set(machineBuckets);
  for (const bucket of machineBuckets) {
    const entry = byName.get(bucket);
    if (!entry) {
      throw new StoredConfigError(`config.buckets is missing machine bucket ${JSON.stringify(bucket)}`);
    }
    if (entry.enabled === false) {
      throw new StoredConfigError(`config.buckets entry for machine bucket ${JSON.stringify(bucket)} must be enabled`);
    }
    const type = entry.type;
    if (type === undefined || type === "") {
      entry.type = "s3";
    } else if (type !== "s3") {
      throw new StoredConfigError(
        `config.buckets entry for machine bucket ${JSON.stringify(bucket)} must have type "s3"`,
      );
    }
  }
  for (const name of enabledNames) {
    if (!machineBucketSet.has(name)) {
      throw new StoredConfigError(
        `config.buckets entry ${JSON.stringify(name)} is enabled but is not a machine bucket`,
      );
    }
  }

  // --- server ------------------------------------------------------------
  if (config.server !== undefined && !isPlainObject(config.server)) {
    throw new StoredConfigError("config.server must be an object");
  }
  const server: Record<string, unknown> = config.server ? { ...config.server } : {};
  server.worker_id = machine.generatedBy;
  server.namespace = machine.namespace;
  config.server = server;

  // --- protocols ---------------------------------------------------------
  if (config.protocols !== undefined && !isPlainObject(config.protocols)) {
    throw new StoredConfigError("config.protocols must be an object");
  }
  const protocols: Record<string, unknown> = config.protocols ? { ...config.protocols } : {};
  protocols.enabled = [...overrides.allowedProtocols];
  config.protocols = protocols;

  // --- control_plane -----------------------------------------------------
  if (config.control_plane !== undefined && !isPlainObject(config.control_plane)) {
    throw new StoredConfigError("config.control_plane must be an object");
  }
  let requestTimeout = DEFAULT_REQUEST_TIMEOUT;
  if (config.control_plane && config.control_plane.request_timeout !== undefined) {
    const existing = config.control_plane.request_timeout;
    if (typeof existing !== "string" || existing.trim() === "") {
      throw new StoredConfigError("config.control_plane.request_timeout must be a non-empty string");
    }
    requestTimeout = existing;
  }
  config.control_plane = {
    enabled: true,
    url: overrides.origin,
    token_env: BOOTSTRAP_TOKEN_ENV,
    public_key: overrides.minisignPublicKey,
    request_timeout: requestTimeout,
  };

  return { config, requestTimeout };
}

export interface StateVersionInput {
  configVersion: number;
  /** Exact config_json TEXT stored on the machine row. */
  configJson: string;
  machine: ProviderMachine;
  /** Effective config (derived overrides applied). */
  config: Record<string, unknown>;
  /** Credential rows for this machine's buckets, in machine.buckets order. */
  credentials: readonly BucketCredentialRow[];
}

/**
 * Stable SHA-256 hex over config_version, raw config_json, machine identity,
 * effective config (derived overrides) and every machine bucket credential row
 * (metadata + ciphertexts, never plaintext). Deterministic for identical state.
 */
export async function computeStateVersion(input: StateVersionInput): Promise<string> {
  const payload = {
    version: 1,
    configVersion: input.configVersion,
    configJson: input.configJson,
    machine: {
      generatedBy: input.machine.generatedBy,
      namespace: input.machine.namespace,
      buckets: [...input.machine.buckets],
    },
    config: input.config,
    credentials: input.credentials.map((row) => ({
      bucket_name: row.bucket_name,
      endpoint: row.endpoint,
      region: row.region,
      s3_bucket: row.s3_bucket,
      prefix: row.prefix,
      force_path_style: Number(row.force_path_style),
      access_key_enc: row.access_key_enc,
      secret_key_enc: row.secret_key_enc,
      updated_at: row.updated_at,
    })),
  };
  return sha256Hex(JSON.stringify(payload));
}
