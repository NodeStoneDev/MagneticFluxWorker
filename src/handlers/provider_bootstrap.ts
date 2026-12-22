import type { RequestContext } from "../auth";
import { ApiError } from "../errors";
import { CredentialError, decryptCredential, parseCredentialEncryptionKey } from "../credentials";
import { jsonResponse } from "../http";
import {
  buildProviderConfig,
  computeStateVersion,
  StoredConfigError,
} from "../provider_bootstrap";
import type { BucketCredentialRow } from "../types";

interface MachineConfigRow {
  config_json: string | null;
  config_version: number;
}

const CREDENTIAL_SELECT =
  "SELECT bucket_name, endpoint, region, s3_bucket, prefix, force_path_style, access_key_enc, secret_key_enc, updated_at FROM bucket_credentials";

export interface ProviderCredentialResponse {
  endpoint: string;
  region: string;
  bucket: string;
  prefix: string;
  force_path_style: boolean;
  access_key: string;
  secret_key: string;
}

/**
 * GET /v1/provider/bootstrap
 *
 * Returns the effective provider config plus decrypted S3 credentials so a
 * provider only needs its machine bearer token. The response is marked
 * cache-control: no-store by jsonResponse. Error order: config_not_set ->
 * invalid_stored_config -> credentials_missing -> credentials_unavailable.
 * No secret values are ever logged or included in error responses.
 */
export async function handleProviderBootstrap(
  request: Request,
  ctx: RequestContext,
): Promise<Response> {
  const { env, config, machine } = ctx;

  const machineRow = await env.DB.prepare("SELECT config_json, config_version FROM machines WHERE id = ?")
    .bind(machine.id)
    .first<MachineConfigRow>();
  if (!machineRow) {
    // The row was authenticated at the start of this request; disappearing now
    // is an internal inconsistency.
    throw new Error(`machine ${machine.id} disappeared after authentication`);
  }
  if (machineRow.config_json === null) {
    throw new ApiError(409, "config_not_set", "no provider config is stored for this machine");
  }

  let rawConfig: unknown;
  try {
    rawConfig = JSON.parse(machineRow.config_json);
  } catch {
    throw new ApiError(500, "invalid_stored_config", "stored provider config is not valid JSON");
  }

  let built;
  try {
    built = buildProviderConfig(rawConfig, machine, {
      origin: new URL(request.url).origin,
      allowedProtocols: config.allowedProtocols,
      minisignPublicKey: config.minisignPublicKey,
    });
  } catch (error) {
    if (error instanceof StoredConfigError) {
      throw new ApiError(500, "invalid_stored_config", error.message);
    }
    throw error;
  }

  const credentialResult = await env.DB.prepare(CREDENTIAL_SELECT).all<BucketCredentialRow>();
  const credentialsByName = new Map<string, BucketCredentialRow>();
  for (const row of credentialResult.results ?? []) {
    credentialsByName.set(row.bucket_name, row);
  }
  const missingBuckets = Array.from(new Set(machine.buckets.filter((bucket) => !credentialsByName.has(bucket))));
  if (missingBuckets.length > 0) {
    throw new ApiError(
      409,
      "credentials_missing",
      `no stored credentials for bucket(s): ${missingBuckets.join(", ")}`,
      { buckets: missingBuckets },
    );
  }

  let key: Uint8Array;
  try {
    key = parseCredentialEncryptionKey(env.CREDENTIAL_ENCRYPTION_KEY);
  } catch (error) {
    if (!(error instanceof CredentialError)) throw error;
    console.error("provider bootstrap: CREDENTIAL_ENCRYPTION_KEY is missing or invalid");
    throw new ApiError(500, "credentials_unavailable", "credential encryption is not configured or the key is invalid");
  }

  const credentialRows: BucketCredentialRow[] = [];
  const credentials: Record<string, ProviderCredentialResponse> = {};
  for (const bucket of machine.buckets) {
    const row = credentialsByName.get(bucket) as BucketCredentialRow;
    let accessKey: string;
    let secretKey: string;
    try {
      accessKey = await decryptCredential(row.access_key_enc, key, bucket, "access_key");
      secretKey = await decryptCredential(row.secret_key_enc, key, bucket, "secret_key");
    } catch (error) {
      if (!(error instanceof CredentialError)) throw error;
      // Log the bucket alias only: never ciphertext, plaintext or the key.
      console.error(
        `provider bootstrap: failed to decrypt stored credentials for bucket ${JSON.stringify(bucket)}`,
      );
      throw new ApiError(500, "credentials_unavailable", "stored credentials could not be decrypted");
    }
    credentialRows.push(row);
    credentials[bucket] = {
      endpoint: row.endpoint,
      region: row.region,
      bucket: row.s3_bucket,
      prefix: row.prefix,
      force_path_style: Number(row.force_path_style) !== 0,
      access_key: accessKey,
      secret_key: secretKey,
    };
  }

  const stateVersion = await computeStateVersion({
    configVersion: Number(machineRow.config_version),
    configJson: machineRow.config_json,
    machine,
    config: built.config,
    credentials: credentialRows,
  });

  return jsonResponse({
    name: machine.name,
    generatedBy: machine.generatedBy,
    namespace: machine.namespace,
    buckets: machine.buckets,
    configVersion: Number(machineRow.config_version),
    stateVersion,
    refreshAfterSeconds: config.bootstrapRefreshSeconds,
    config: built.config,
    credentials,
  });
}
