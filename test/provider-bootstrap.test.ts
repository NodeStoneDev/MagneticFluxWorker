import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  CredentialError,
  credentialAad,
  decryptCredential,
  encryptCredential,
  parseCredentialEncryptionKey,
} from "../src/credentials";
import { handleRequest } from "../src/index";
import type { BucketCredentialRow } from "../src/types";
import { TEST_CREDENTIAL_ENCRYPTION_KEY, TEST_KEY } from "./helpers/env";
import { expectError } from "./helpers/expect";
import {
  DEFAULT_ACCESS_KEY,
  DEFAULT_SECRET_KEY,
  createHarness,
  installClock,
  makeProviderConfig,
  seedBucketCredential,
  setMachineConfig,
  uninstallClock,
  type Harness,
} from "./helpers/worker";

beforeEach(() => {
  installClock();
});

afterEach(() => {
  vi.restoreAllMocks();
  uninstallClock();
});

const VALID_BUCKET = { name: "asxz-r2", type: "s3", enabled: true };

async function setupReadyHarness(options: Parameters<typeof createHarness>[0] = {}): Promise<Harness> {
  const h = await createHarness(options);
  setMachineConfig(h, makeProviderConfig());
  await seedBucketCredential(h);
  return h;
}

function tamperBase64(payload: string, byteIndex: number): string {
  const bytes = Buffer.from(payload, "base64");
  bytes[byteIndex] = bytes[byteIndex]! ^ 0x01;
  return bytes.toString("base64");
}

function credentialRow(h: Harness, bucketName = "asxz-r2"): BucketCredentialRow {
  return h.select<BucketCredentialRow>(
    "SELECT * FROM bucket_credentials WHERE bucket_name = ?",
    bucketName,
  )[0]!;
}

function capturedLog(spy: ReturnType<typeof vi.spyOn>): string {
  return spy.mock.calls
    .flat()
    .map((part: unknown) => String(part))
    .join("\n");
}

describe("GET /v1/provider/bootstrap success", () => {
  it("returns effective config, separate plaintext credentials and metadata", async () => {
    const h = await createHarness();
    const accessKey = "AKIA-BOOTSTRAP-ACCESS-123";
    const secretKey = "SECRET/BOOTSTRAP+KEY=VALUE-456";
    setMachineConfig(
      h,
      makeProviderConfig({
        server: {
          worker_id: "legacy-worker",
          namespace: "legacy-ns",
          listen: "0.0.0.0:9000",
          log_level: "debug",
        },
        protocols: { enabled: ["v011"], legacy_flag: true },
        controlPlane: {
          enabled: false,
          url: "https://legacy-control.example",
          token_env: "LEGACY_TOKEN",
          public_key: "legacy-key",
          request_timeout: "5m",
          stale_field: "dropped",
        },
        buckets: [{ name: "asxz-r2", type: "s3", enabled: true, region: "us-east-1" }],
      }),
      { version: 3 },
    );
    await seedBucketCredential(h, {
      endpoint: "https://s3.example.test",
      region: "auto",
      s3Bucket: "ncs",
      prefix: "flux/",
      forcePathStyle: false,
      accessKey,
      secretKey,
      updatedAt: "2026-12-22T09:00:00.000Z",
    });

    const response = await h.get("/v1/provider/bootstrap");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("location")).toBeNull();

    const body = response.json;
    expect(body.name).toBe("test-machine");
    expect(body.generatedBy).toBe("test-provider");
    expect(body.namespace).toBe("minecraft");
    expect(body.buckets).toEqual(["asxz-r2"]);
    expect(body.configVersion).toBe(3);
    expect(body.refreshAfterSeconds).toBe(86400);
    expect(body.stateVersion).toMatch(/^[0-9a-f]{64}$/);
    expect(body.config).toEqual({
      server: {
        worker_id: "test-provider",
        namespace: "minecraft",
        listen: "0.0.0.0:9000",
        log_level: "debug",
      },
      protocols: { enabled: ["v010", "v011"], legacy_flag: true },
      control_plane: {
        enabled: true,
        url: "https://flux.nodest.one",
        token_env: "MAGNETICFLUX_TOKEN",
        public_key: TEST_KEY.publicKeyString,
        request_timeout: "5m",
      },
      buckets: [{ name: "asxz-r2", type: "s3", enabled: true, region: "us-east-1" }],
    });
    expect(body.credentials).toEqual({
      "asxz-r2": {
        endpoint: "https://s3.example.test",
        region: "auto",
        bucket: "ncs",
        prefix: "flux/",
        force_path_style: false,
        access_key: accessKey,
        secret_key: secretKey,
      },
    });
    expect(Object.keys(body.credentials)).toEqual(["asxz-r2"]);

    // Credentials are never injected into config.
    const configText = JSON.stringify(body.config);
    expect(configText).not.toContain(accessKey);
    expect(configText).not.toContain(secretKey);
    expect(configText).not.toContain("access_key");
    expect(configText).not.toContain("secret_key");

    // Derived overrides must not be written back to the stored config.
    const stored = JSON.parse(h.machineRow().config_json!) as Record<string, any>;
    expect(stored.server.worker_id).toBe("legacy-worker");
    expect(stored.server.namespace).toBe("legacy-ns");
    expect(stored.control_plane.enabled).toBe(false);
    expect(stored.protocols.enabled).toEqual(["v011"]);
  });

  it("applies defaults for missing server/protocols/control_plane and request_timeout", async () => {
    const h = await createHarness();
    setMachineConfig(h, { buckets: [{ name: "asxz-r2", enabled: true }] }, { version: 1 });
    await seedBucketCredential(h);

    const response = await h.get("/v1/provider/bootstrap");
    expect(response.status).toBe(200);
    expect(response.json.configVersion).toBe(1);
    expect(response.json.config).toEqual({
      server: { worker_id: "test-provider", namespace: "minecraft" },
      protocols: { enabled: ["v010", "v011"] },
      control_plane: {
        enabled: true,
        url: "https://flux.nodest.one",
        token_env: "MAGNETICFLUX_TOKEN",
        public_key: TEST_KEY.publicKeyString,
        request_timeout: "2m",
      },
      buckets: [{ name: "asxz-r2", type: "s3", enabled: true }],
    });
  });

  it("uses '2m' when stored control_plane has no request_timeout", async () => {
    const h = await createHarness();
    setMachineConfig(h, makeProviderConfig({ controlPlane: { enabled: false, url: "https://old.test" } }));
    await seedBucketCredential(h);

    const response = await h.get("/v1/provider/bootstrap");
    expect(response.status).toBe(200);
    expect(response.json.config.control_plane.request_timeout).toBe("2m");
    expect(response.json.config.control_plane.url).toBe("https://flux.nodest.one");
  });

  it("uses the request origin and preserves ALLOWED_PROTOCOLS order", async () => {
    const h = await createHarness({ allowedProtocols: "v011, v010" });
    setMachineConfig(h, makeProviderConfig());
    await seedBucketCredential(h);

    const request = new Request("https://bootstrap.example.test:8443/v1/provider/bootstrap", {
      method: "GET",
      headers: { authorization: `Bearer ${h.token}` },
    });
    const response = await handleRequest(request, h.env);
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, any>;
    expect(body.config.control_plane.url).toBe("https://bootstrap.example.test:8443");
    expect(body.config.protocols.enabled).toEqual(["v011", "v010"]);
  });

  it("reads refreshAfterSeconds from BOOTSTRAP_REFRESH_SECONDS", async () => {
    const h = await setupReadyHarness({ bootstrapRefreshSeconds: "3600" });
    const response = await h.get("/v1/provider/bootstrap");
    expect(response.status).toBe(200);
    expect(response.json.refreshAfterSeconds).toBe(3600);
  });

  it("supports multiple buckets, disabled extra buckets and normalizes missing/empty type to s3", async () => {
    const h = await createHarness({ buckets: ["bucket-a", "bucket-b"] });
    setMachineConfig(
      h,
      makeProviderConfig({
        buckets: [
          { name: "bucket-b", enabled: true, type: "", endpoint: "ignored" },
          { name: "bucket-a" },
          { name: "extra-disabled", enabled: false, type: "r2" },
        ],
      }),
    );
    await seedBucketCredential(h, {
      bucketName: "bucket-a",
      accessKey: "AK-A",
      secretKey: "SK-A",
      endpoint: "https://a.example.test",
      s3Bucket: "a-s3",
      prefix: "",
    });
    await seedBucketCredential(h, {
      bucketName: "bucket-b",
      accessKey: "AK-B",
      secretKey: "SK-B",
      endpoint: "https://b.example.test",
      s3Bucket: "b-s3",
      prefix: "b/",
      forcePathStyle: true,
    });

    const response = await h.get("/v1/provider/bootstrap");
    expect(response.status).toBe(200);
    expect(response.json.buckets).toEqual(["bucket-a", "bucket-b"]);
    expect(response.json.config.buckets).toEqual([
      { name: "bucket-b", enabled: true, type: "s3", endpoint: "ignored" },
      { name: "bucket-a", type: "s3" },
      { name: "extra-disabled", enabled: false, type: "r2" },
    ]);
    expect(response.json.credentials["bucket-a"]).toEqual({
      endpoint: "https://a.example.test",
      region: "auto",
      bucket: "a-s3",
      prefix: "",
      force_path_style: true,
      access_key: "AK-A",
      secret_key: "SK-A",
    });
    expect(response.json.credentials["bucket-b"]).toEqual({
      endpoint: "https://b.example.test",
      region: "auto",
      bucket: "b-s3",
      prefix: "b/",
      force_path_style: true,
      access_key: "AK-B",
      secret_key: "SK-B",
    });
  });
});

describe("stateVersion", () => {
  it("is stable for identical state and changes with configVersion, config, credential rotation and metadata", async () => {
    const h = await createHarness();
    setMachineConfig(h, makeProviderConfig(), { version: 1 });
    const first = await seedBucketCredential(h, {
      accessKey: "AK-1",
      secretKey: "SK-1",
      updatedAt: "2026-12-22T09:00:00.000Z",
    });

    const v1 = (await h.get("/v1/provider/bootstrap")).json.stateVersion as string;
    const v1Again = (await h.get("/v1/provider/bootstrap")).json.stateVersion as string;
    expect(v1Again).toBe(v1);

    // A config_version increment alone changes stateVersion.
    setMachineConfig(h, makeProviderConfig(), { version: 2 });
    const v2 = (await h.get("/v1/provider/bootstrap")).json.stateVersion as string;
    expect(v2).not.toBe(v1);

    // A config_json change changes stateVersion.
    setMachineConfig(
      h,
      makeProviderConfig({
        server: { worker_id: "legacy", namespace: "legacy", listen: "127.0.0.1:9999" },
      }),
      { version: 2 },
    );
    const v3 = (await h.get("/v1/provider/bootstrap")).json.stateVersion as string;
    expect(v3).not.toBe(v2);

    // Credential rotation changes ciphertexts, plaintext and stateVersion.
    const rotated = await seedBucketCredential(h, {
      accessKey: "AK-2",
      secretKey: "SK-2",
      updatedAt: "2026-12-23T09:00:00.000Z",
    });
    expect(rotated.access_key_enc).not.toBe(first.access_key_enc);
    expect(rotated.secret_key_enc).not.toBe(first.secret_key_enc);
    const rotatedResponse = await h.get("/v1/provider/bootstrap");
    expect(rotatedResponse.json.credentials["asxz-r2"].access_key).toBe("AK-2");
    expect(rotatedResponse.json.credentials["asxz-r2"].secret_key).toBe("SK-2");
    const v4 = rotatedResponse.json.stateVersion as string;
    expect(v4).not.toBe(v3);

    // Metadata-only change (endpoint) changes stateVersion.
    await seedBucketCredential(h, {
      accessKey: "AK-2",
      secretKey: "SK-2",
      endpoint: "https://other.example.test",
      updatedAt: "2026-12-23T09:00:00.000Z",
    });
    const v5 = (await h.get("/v1/provider/bootstrap")).json.stateVersion as string;
    expect(v5).not.toBe(v4);

    // Unrelated bucket credentials do not affect this machine's stateVersion.
    await seedBucketCredential(h, {
      bucketName: "unrelated-bucket",
      accessKey: "AK-X",
      secretKey: "SK-X",
    });
    const v6 = (await h.get("/v1/provider/bootstrap")).json.stateVersion as string;
    expect(v6).toBe(v5);
    expect(v6).not.toContain("AK-2");
    expect(v6).not.toContain("SK-2");
  });
});

describe("bootstrap error handling", () => {
  it("returns 409 config_not_set when config_json is SQL NULL", async () => {
    const h = await createHarness();
    await seedBucketCredential(h);
    const response = await h.get("/v1/provider/bootstrap");
    const error = expectError(response, 409, "config_not_set");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(error.message).not.toContain(DEFAULT_SECRET_KEY);
  });

  it("returns 409 credentials_missing listing only missing bucket aliases", async () => {
    const h = await createHarness({ buckets: ["bucket-a", "bucket-b"] });
    setMachineConfig(
      h,
      makeProviderConfig({
        buckets: [
          { name: "bucket-a", type: "s3", enabled: true },
          { name: "bucket-b", type: "s3", enabled: true },
        ],
      }),
    );
    await seedBucketCredential(h, {
      bucketName: "bucket-a",
      accessKey: "AK-ONLY-A",
      secretKey: "SK-ONLY-A",
    });

    const response = await h.get("/v1/provider/bootstrap");
    const error = expectError(response, 409, "credentials_missing");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(error.details).toEqual({ buckets: ["bucket-b"] });
    expect(error.message).toContain("bucket-b");
    expect(error.message).not.toContain("bucket-a");
    expect(response.text).not.toContain("AK-ONLY-A");
    expect(response.text).not.toContain("SK-ONLY-A");
  });

  it("reports all missing machine buckets once", async () => {
    const h = await createHarness({ buckets: ["bucket-a", "bucket-b"] });
    setMachineConfig(
      h,
      makeProviderConfig({
        buckets: [
          { name: "bucket-a", type: "s3", enabled: true },
          { name: "bucket-b", type: "s3", enabled: true },
        ],
      }),
    );
    const response = await h.get("/v1/provider/bootstrap");
    const error = expectError(response, 409, "credentials_missing");
    expect(error.details).toEqual({ buckets: ["bucket-a", "bucket-b"] });
  });

  it("validates stored config before reporting missing credentials", async () => {
    const h = await createHarness();
    setMachineConfig(h, { buckets: [] });
    const response = await h.get("/v1/provider/bootstrap");
    expectError(response, 500, "invalid_stored_config");
  });

  const invalidStoredConfigs: Array<[string, string, RegExp]> = [
    ["invalid JSON", "{", /not valid JSON/],
    ["JSON null", "null", /must be a JSON object/],
    ["JSON array", "[]", /must be a JSON object/],
    ["JSON number", "42", /must be a JSON object/],
    ["missing buckets", JSON.stringify({ server: {} }), /buckets must be an array/],
    ["non-array buckets", JSON.stringify({ buckets: {} }), /buckets must be an array/],
    ["non-object bucket", JSON.stringify({ buckets: ["asxz-r2"] }), /buckets\[0\] must be an object/],
    ["bucket without name", JSON.stringify({ buckets: [{ type: "s3" }] }), /name must be a non-empty string/],
    ["bucket empty name", JSON.stringify({ buckets: [{ name: "", type: "s3" }] }), /name must be a non-empty string/],
    [
      "duplicate bucket names",
      JSON.stringify({ buckets: [VALID_BUCKET, { name: "asxz-r2", type: "s3", enabled: false }] }),
      /duplicate bucket/,
    ],
    [
      "non-boolean enabled",
      JSON.stringify({ buckets: [{ ...VALID_BUCKET, enabled: "yes" }] }),
      /enabled must be a boolean/,
    ],
    [
      "missing machine bucket",
      JSON.stringify({ buckets: [{ name: "other", type: "s3", enabled: true }] }),
      /missing machine bucket "asxz-r2"/,
    ],
    [
      "machine bucket disabled",
      JSON.stringify({ buckets: [{ ...VALID_BUCKET, enabled: false }] }),
      /must be enabled/,
    ],
    [
      "machine bucket wrong type",
      JSON.stringify({ buckets: [{ ...VALID_BUCKET, type: "r2" }] }),
      /must have type "s3"/,
    ],
    [
      "machine bucket numeric type",
      JSON.stringify({ buckets: [{ ...VALID_BUCKET, type: 5 }] }),
      /must have type "s3"/,
    ],
    [
      "extra enabled bucket",
      JSON.stringify({
        buckets: [VALID_BUCKET, { name: "extra", type: "s3", enabled: true }],
      }),
      /is enabled but is not a machine bucket/,
    ],
    ["non-object server", JSON.stringify({ buckets: [VALID_BUCKET], server: "x" }), /server must be an object/],
    [
      "non-object protocols",
      JSON.stringify({ buckets: [VALID_BUCKET], protocols: [] }),
      /protocols must be an object/,
    ],
    [
      "non-object control_plane",
      JSON.stringify({ buckets: [VALID_BUCKET], control_plane: true }),
      /control_plane must be an object/,
    ],
    [
      "empty request_timeout",
      JSON.stringify({ buckets: [VALID_BUCKET], control_plane: { request_timeout: "  " } }),
      /request_timeout must be a non-empty string/,
    ],
    [
      "numeric request_timeout",
      JSON.stringify({ buckets: [VALID_BUCKET], control_plane: { request_timeout: 30 } }),
      /request_timeout must be a non-empty string/,
    ],
  ];

  it.each(invalidStoredConfigs)(
    "rejects %s with 500 invalid_stored_config",
    async (_label, raw, pattern) => {
      const h = await createHarness();
      setMachineConfig(h, raw);
      await seedBucketCredential(h, { accessKey: "AK-CONFIG-TEST", secretKey: "SK-CONFIG-TEST" });
      const response = await h.get("/v1/provider/bootstrap");
      const error = expectError(response, 500, "invalid_stored_config");
      expect(error.message).toMatch(pattern);
      expect(response.headers.get("cache-control")).toBe("no-store");
      expect(response.text).not.toContain("AK-CONFIG-TEST");
      expect(response.text).not.toContain("SK-CONFIG-TEST");
    },
  );
});

describe("bootstrap auth and routing", () => {
  it("rejects a revoked machine with 401 without leaking config or credentials", async () => {
    const h = await createHarness({ revoked: true });
    setMachineConfig(h, makeProviderConfig());
    await seedBucketCredential(h, { accessKey: "AK-REVOKED", secretKey: "SK-REVOKED" });
    const response = await h.get("/v1/provider/bootstrap");
    const error = expectError(response, 401, "unauthorized");
    expect(error.message).toBe("missing or invalid bearer token");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.text).not.toContain("AK-REVOKED");
    expect(response.text).not.toContain("SK-REVOKED");
  });

  it("rejects a disabled machine with 401", async () => {
    const h = await setupReadyHarness();
    h.raw("UPDATE machines SET enabled = 0 WHERE id = ?", h.machineId);
    expectError(await h.get("/v1/provider/bootstrap"), 401, "unauthorized");
  });

  it("rejects missing, malformed and unknown tokens with the generic 401", async () => {
    const h = await setupReadyHarness();
    for (const token of [null, "", "not-a-token", "mf_unknown-token"]) {
      const response = await h.get("/v1/provider/bootstrap", { token });
      const error = expectError(response, 401, "unauthorized");
      expect(error.message).toBe("missing or invalid bearer token");
      expect(response.text).not.toContain(DEFAULT_ACCESS_KEY);
      expect(response.text).not.toContain(DEFAULT_SECRET_KEY);
    }
    const wrongScheme = await h.get("/v1/provider/bootstrap", {
      token: null,
      headers: { authorization: `Basic ${h.token}` },
    });
    expectError(wrongScheme, 401, "unauthorized");
  });

  it("returns 405 with Allow: GET for non-GET methods before auth", async () => {
    const h = await setupReadyHarness();
    for (const method of ["POST", "PUT", "DELETE"]) {
      const response = await h.call(method, "/v1/provider/bootstrap", { token: null });
      expectError(response, 405, "method_not_allowed");
      expect(response.headers.get("allow")).toBe("GET");
    }
  });
});

describe("credential key and decryption failures", () => {
  it("returns 500 credentials_unavailable when the key is missing or invalid", async () => {
    const cases: Array<[string, string | undefined]> = [
      ["missing", undefined],
      ["empty", ""],
      ["whitespace", "   "],
      ["not base64", "not-base64!!"],
      ["too short", Buffer.alloc(31, 7).toString("base64")],
      ["too long", Buffer.alloc(33, 7).toString("base64")],
    ];
    for (const [label, value] of cases) {
      const h = await createHarness();
      setMachineConfig(h, makeProviderConfig());
      await seedBucketCredential(h, { accessKey: "AK-LEAK-CHECK", secretKey: "SK-LEAK-CHECK" });
      if (value === undefined) {
        delete h.env.CREDENTIAL_ENCRYPTION_KEY;
      } else {
        h.env.CREDENTIAL_ENCRYPTION_KEY = value;
      }
      const spy = vi.spyOn(console, "error").mockImplementation(() => {});
      const response = await h.get("/v1/provider/bootstrap");
      const error = expectError(response, 500, "credentials_unavailable");
      expect(error.message, label).toBe("credential encryption is not configured or the key is invalid");
      expect(response.text, label).not.toContain("AK-LEAK-CHECK");
      expect(response.text, label).not.toContain("SK-LEAK-CHECK");
      const logText = capturedLog(spy);
      expect(logText, label).toContain("CREDENTIAL_ENCRYPTION_KEY");
      expect(logText, label).not.toContain("AK-LEAK-CHECK");
      expect(logText, label).not.toContain("SK-LEAK-CHECK");
      if (value) expect(logText, label).not.toContain(value);
      spy.mockRestore();
    }
  });

  it("returns 500 credentials_unavailable when ciphertext was made with another key", async () => {
    const h = await setupReadyHarness();
    h.env.CREDENTIAL_ENCRYPTION_KEY = Buffer.alloc(32, 9).toString("base64");
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await h.get("/v1/provider/bootstrap");
    const error = expectError(response, 500, "credentials_unavailable");
    expect(error.message).toBe("stored credentials could not be decrypted");
    const logText = capturedLog(spy);
    expect(logText).toContain("asxz-r2");
    expect(logText).not.toContain(DEFAULT_ACCESS_KEY);
    expect(logText).not.toContain(DEFAULT_SECRET_KEY);
    expect(response.text).not.toContain(DEFAULT_ACCESS_KEY);
    expect(response.text).not.toContain(DEFAULT_SECRET_KEY);
  });

  it.each(["nonce", "ciphertext", "tag"] as const)(
    "returns 500 credentials_unavailable for a tampered %s",
    async (part) => {
      const h = await createHarness();
      setMachineConfig(h, makeProviderConfig());
      const row = await seedBucketCredential(h, {
        accessKey: "AK-TAMPER",
        secretKey: "SK-TAMPER",
      });
      const raw = Buffer.from(row.access_key_enc, "base64");
      const index =
        part === "nonce" ? 0 : part === "ciphertext" ? 12 : raw.length - 1;
      const tampered = tamperBase64(row.access_key_enc, index);
      h.raw(
        "UPDATE bucket_credentials SET access_key_enc = ? WHERE bucket_name = ?",
        tampered,
        "asxz-r2",
      );
      const spy = vi.spyOn(console, "error").mockImplementation(() => {});
      const response = await h.get("/v1/provider/bootstrap");
      const error = expectError(response, 500, "credentials_unavailable");
      expect(error.message).toBe("stored credentials could not be decrypted");
      const logText = capturedLog(spy);
      expect(logText).toContain("asxz-r2");
      expect(logText).not.toContain("AK-TAMPER");
      expect(logText).not.toContain("SK-TAMPER");
      expect(response.text).not.toContain("AK-TAMPER");
      expect(response.text).not.toContain("SK-TAMPER");
    },
  );

  it.each(["", "AAAA", "not-base64!!"])(
    "returns 500 credentials_unavailable for malformed ciphertext %j",
    async (malformed) => {
      const h = await createHarness();
      setMachineConfig(h, makeProviderConfig());
      await seedBucketCredential(h);
      h.raw(
        "UPDATE bucket_credentials SET access_key_enc = ? WHERE bucket_name = ?",
        malformed,
        "asxz-r2",
      );
      const spy = vi.spyOn(console, "error").mockImplementation(() => {});
      const response = await h.get("/v1/provider/bootstrap");
      expectError(response, 500, "credentials_unavailable");
      expect(capturedLog(spy)).toContain("asxz-r2");
    },
  );

  it("rejects ciphertext bound to another bucket alias (AAD)", async () => {
    const h = await createHarness();
    setMachineConfig(h, makeProviderConfig());
    const other = await seedBucketCredential(h, {
      bucketName: "other-bucket",
      accessKey: "AK-OTHER",
      secretKey: "SK-OTHER",
    });
    const own = await seedBucketCredential(h, { accessKey: "AK-OWN", secretKey: "SK-OWN" });
    // Put credentials encrypted with AAD bucket "other-bucket" into the asxz-r2 row.
    h.raw(
      "UPDATE bucket_credentials SET access_key_enc = ?, secret_key_enc = ?, updated_at = ? WHERE bucket_name = ?",
      other.access_key_enc,
      other.secret_key_enc,
      own.updated_at,
      "asxz-r2",
    );
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await h.get("/v1/provider/bootstrap");
    const error = expectError(response, 500, "credentials_unavailable");
    expect(error.message).toBe("stored credentials could not be decrypted");
    const logText = capturedLog(spy);
    expect(logText).toContain("asxz-r2");
    expect(logText).not.toContain("AK-OWN");
    expect(logText).not.toContain("SK-OWN");
    expect(logText).not.toContain("AK-OTHER");
    expect(logText).not.toContain("SK-OTHER");
  });

  it("rejects access/secret ciphertexts swapped between fields (AAD)", async () => {
    const h = await createHarness();
    setMachineConfig(h, makeProviderConfig());
    await seedBucketCredential(h);
    const key = parseCredentialEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);
    const swappedAccess = await encryptCredential("AK-SWAP", key, "asxz-r2", "secret_key");
    const swappedSecret = await encryptCredential("SK-SWAP", key, "asxz-r2", "access_key");
    h.raw(
      "UPDATE bucket_credentials SET access_key_enc = ?, secret_key_enc = ? WHERE bucket_name = ?",
      swappedAccess,
      swappedSecret,
      "asxz-r2",
    );
    vi.spyOn(console, "error").mockImplementation(() => {});
    const response = await h.get("/v1/provider/bootstrap");
    expectError(response, 500, "credentials_unavailable");
    expect(response.text).not.toContain("AK-SWAP");
    expect(response.text).not.toContain("SK-SWAP");
  });
});

describe("credential encryption (WebCrypto)", () => {
  const key = parseCredentialEncryptionKey(TEST_CREDENTIAL_ENCRYPTION_KEY);

  it("credentialAad is exact", () => {
    expect(Buffer.from(credentialAad("asxz-r2", "access_key")).toString("utf8")).toBe(
      "magneticflux:s3:asxz-r2:access_key",
    );
    expect(Buffer.from(credentialAad("bucket-b", "secret_key")).toString("utf8")).toBe(
      "magneticflux:s3:bucket-b:secret_key",
    );
  });

  it("parses only base64 of exactly 32 bytes", () => {
    for (const bad of [
      undefined,
      "",
      "   ",
      "not base64",
      Buffer.alloc(31, 1).toString("base64"),
      Buffer.alloc(33, 1).toString("base64"),
    ]) {
      expect(() => parseCredentialEncryptionKey(bad)).toThrow(CredentialError);
    }
    expect(parseCredentialEncryptionKey(` ${TEST_CREDENTIAL_ENCRYPTION_KEY} `)).toHaveLength(32);
  });

  it("round-trips, uses a fresh nonce and rejects tampering, wrong key and wrong AAD", async () => {
    const plaintext = "hello/世界-ключ";
    const first = await encryptCredential(plaintext, key, "asxz-r2", "access_key");
    const second = await encryptCredential(plaintext, key, "asxz-r2", "access_key");
    expect(first).not.toBe(second);
    expect(await decryptCredential(first, key, "asxz-r2", "access_key")).toBe(plaintext);
    expect(await decryptCredential(second, key, "asxz-r2", "access_key")).toBe(plaintext);

    // Layout: nonce[12] || ciphertext || tag[16].
    const raw = Buffer.from(first, "base64");
    expect(raw.length).toBe(12 + Buffer.byteLength(plaintext, "utf8") + 16);
    for (const index of [0, 12, raw.length - 1]) {
      const tampered = Buffer.from(raw);
      tampered[index] = tampered[index]! ^ 0x01;
      await expect(
        decryptCredential(tampered.toString("base64"), key, "asxz-r2", "access_key"),
      ).rejects.toBeInstanceOf(CredentialError);
    }
    await expect(
      decryptCredential(first, key, "other-bucket", "access_key"),
    ).rejects.toBeInstanceOf(CredentialError);
    await expect(
      decryptCredential(first, key, "asxz-r2", "secret_key"),
    ).rejects.toBeInstanceOf(CredentialError);
    const wrongKey = parseCredentialEncryptionKey(Buffer.alloc(32, 5).toString("base64"));
    await expect(
      decryptCredential(first, wrongKey, "asxz-r2", "access_key"),
    ).rejects.toBeInstanceOf(CredentialError);
    for (const bad of ["", "not base64", "AAAA"]) {
      await expect(
        decryptCredential(bad, key, "asxz-r2", "access_key"),
      ).rejects.toBeInstanceOf(CredentialError);
    }
    await expect(encryptCredential("x", new Uint8Array(31), "asxz-r2", "access_key")).rejects.toBeInstanceOf(
      CredentialError,
    );
    await expect(encryptCredential("x", key, "asxz-r2", "access_key")).resolves.toBeTypeOf("string");
  });
});
