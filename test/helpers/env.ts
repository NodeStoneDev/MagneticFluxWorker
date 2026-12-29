/**
 * Test fixtures: deterministic minisign key pair, fake R2 binding, env factory.
 *
 * The test key is generated from a fixed seed and never used anywhere real.
 */
import nacl from "tweetnacl";
import { blake2b } from "blakejs";
import type { Env, R2BucketLike } from "../../src/types";
import type { SqliteD1 } from "./d1";

export const TEST_KEYNUM = Uint8Array.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
export const TEST_SEED = Uint8Array.from([
  0x6d, 0x61, 0x67, 0x6e, 0x65, 0x74, 0x69, 0x63, 0x66, 0x6c, 0x75, 0x78, 0x2d, 0x74, 0x65, 0x73,
  0x74, 0x2d, 0x6b, 0x65, 0x79, 0x2d, 0x73, 0x65, 0x65, 0x64, 0x2d, 0x30, 0x30, 0x30, 0x30, 0x30,
]);

export interface TestKey {
  keynum: Uint8Array;
  keyPair: nacl.SignKeyPair;
  /** base64 of the 158-byte minisign secret key (unencrypted, kdf NUL). */
  privateKeyB64: string;
  /** base64("Ed" || keynum || pubkey). */
  publicKeyString: string;
  raw: Uint8Array;
}

function buildTestKey(seed: Uint8Array, keynum: Uint8Array): TestKey {
  const keyPair = nacl.sign.keyPair.fromSeed(seed);
  const raw = new Uint8Array(158);
  raw[0] = 0x45; // "E"
  raw[1] = 0x64; // "d"
  raw[2] = 0x00; // kdf_alg = (none)
  raw[3] = 0x00;
  raw[4] = 0x42; // "B"
  raw[5] = 0x32; // "2"
  // kdf_salt(32) / opslimit(8) / memlimit(8) stay zero for unencrypted keys.
  raw.set(keynum, 54);
  raw.set(keyPair.secretKey, 62); // seed || public key
  // Minisign checksum: BLAKE2b-256 over "Ed" || keynum || secret key (64 bytes).
  const checksumInput = new Uint8Array(2 + 8 + 64);
  checksumInput.set([0x45, 0x64], 0);
  checksumInput.set(keynum, 2);
  checksumInput.set(keyPair.secretKey, 10);
  raw.set(blake2b(checksumInput, undefined, 32), 126);
  const publicKeyBytes = new Uint8Array(42);
  publicKeyBytes.set([0x45, 0x64], 0);
  publicKeyBytes.set(keynum, 2);
  publicKeyBytes.set(keyPair.publicKey, 10);
  return {
    keynum,
    keyPair,
    raw,
    privateKeyB64: Buffer.from(raw).toString("base64"),
    publicKeyString: Buffer.from(publicKeyBytes).toString("base64"),
  };
}

export const TEST_KEY: TestKey = buildTestKey(TEST_SEED, TEST_KEYNUM);

/** A second, unrelated test key for wrong-key / keyid-mismatch tests. */
export const TEST_KEY_2: TestKey = buildTestKey(
  Uint8Array.from(TEST_SEED, (value, index) => value ^ ((index * 31 + 7) & 0xff)),
  Uint8Array.from([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02]),
);

export interface RecordedPut {
  bucket: string;
  key: string;
  bytes: Uint8Array;
  contentType: string | undefined;
}

/** In-memory R2 bucket stand-in that records every put in order. */
export class FakeR2 implements R2BucketLike {
  readonly puts: RecordedPut[] = [];
  readonly deletes: string[] = [];
  readonly store = new Map<string, RecordedPut>();
  /** Return true to make put() reject with `error` for the given key. */
  failOn: ((key: string) => boolean) | null = null;
  error: Error = new Error("simulated R2 failure");
  /** Return true to make delete() reject with `deleteError` for the given key. */
  failDeleteOn: ((key: string) => boolean) | null = null;
  deleteError: Error = new Error("simulated R2 delete failure");
  /** Runs at the start of every put(), before failure injection and recording. */
  onPut: ((key: string) => void | Promise<void>) | null = null;

  constructor(readonly name = "MANIFESTS") {}

  async put(
    key: string,
    value: Uint8Array,
    options?: { httpMetadata?: { contentType?: string } },
  ): Promise<unknown> {
    if (this.onPut) await this.onPut(key);
    if (this.failOn && this.failOn(key)) throw this.error;
    const recorded = {
      bucket: this.name,
      key,
      bytes: new Uint8Array(value),
      contentType: options?.httpMetadata?.contentType,
    };
    this.puts.push(recorded);
    this.store.set(key, recorded);
    return { key };
  }

  async head(key: string): Promise<{ key: string; size: number } | null> {
    const entry = this.store.get(key);
    return entry ? { key, size: entry.bytes.byteLength } : null;
  }

  async delete(key: string): Promise<void> {
    if (this.failDeleteOn && this.failDeleteOn(key)) throw this.deleteError;
    this.deletes.push(key);
    this.store.delete(key);
  }

  async list(options: { cursor?: string; limit?: number } = {}): Promise<{
    objects: Array<{ key: string }>;
    truncated: boolean;
    cursor?: string;
  }> {
    const keys = [...this.store.keys()].sort();
    const start = options.cursor === undefined ? 0 : keys.findIndex((key) => key > options.cursor!);
    const from = options.cursor === undefined ? 0 : start === -1 ? keys.length : start;
    const limit = Math.max(1, options.limit ?? 1000);
    const page = keys.slice(from, from + limit);
    const truncated = from + page.length < keys.length;
    return {
      objects: page.map((key) => ({ key })),
      truncated,
      ...(truncated ? { cursor: page[page.length - 1] } : {}),
    };
  }

  keys(): string[] {
    return this.puts.map((entry) => entry.key);
  }

  get(key: string): RecordedPut | undefined {
    return this.puts.find((entry) => entry.key === key);
  }
}

export const DEFAULT_R2_BINDINGS = JSON.stringify({ "asxz-r2": { binding: "MANIFESTS", prefix: "" } });

/** Fixed 32-byte test key (0x01..0x20), base64; never used outside tests. */
export const TEST_CREDENTIAL_ENCRYPTION_KEY_BYTES = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
export const TEST_CREDENTIAL_ENCRYPTION_KEY = Buffer.from(TEST_CREDENTIAL_ENCRYPTION_KEY_BYTES).toString("base64");

export interface MakeEnvOptions {
  r2Bindings?: string;
  allowedProtocols?: string;
  maxItems?: string;
  maxNsclBytes?: string;
  leaseTtlSeconds?: string;
  heartbeatIntervalSeconds?: string;
  maxClockSkewSeconds?: string;
  /** undefined => TEST_CREDENTIAL_ENCRYPTION_KEY; "" passes an empty secret through. */
  credentialEncryptionKey?: string;
  bootstrapRefreshSeconds?: string;
  /** undefined => TEST_KEY.privateKeyB64; "" passes an empty secret through. */
  privateKey?: string;
  publicKey?: string;
  /** false => do not attach the MANIFESTS R2 binding at all. */
  attachR2?: boolean;
  /** Additional named bindings, e.g. a second fake bucket. */
  extraBindings?: Record<string, unknown>;
}

export interface TestEnv {
  env: Env;
  r2: FakeR2;
}

export function makeEnv(db: SqliteD1, options: MakeEnvOptions = {}): TestEnv {
  const r2 = new FakeR2("MANIFESTS");
  const env: Env = {
    DB: db,
    R2_BINDINGS: options.r2Bindings ?? DEFAULT_R2_BINDINGS,
    MINISIGN_PUBLIC_KEY: options.publicKey ?? TEST_KEY.publicKeyString,
    MINISIGN_PRIVATE_KEY:
      options.privateKey === undefined ? TEST_KEY.privateKeyB64 : options.privateKey,
    LEASE_TTL_SECONDS: options.leaseTtlSeconds ?? "900",
    HEARTBEAT_INTERVAL_SECONDS: options.heartbeatIntervalSeconds ?? "180",
    MAX_CLOCK_SKEW_SECONDS: options.maxClockSkewSeconds ?? "900",
    ALLOWED_PROTOCOLS: options.allowedProtocols ?? "v012",
    MAX_ITEMS: options.maxItems ?? "16",
    MAX_NSCL_BYTES: options.maxNsclBytes ?? "8388608",
    BOOTSTRAP_REFRESH_SECONDS: options.bootstrapRefreshSeconds ?? "86400",
    CREDENTIAL_ENCRYPTION_KEY:
      options.credentialEncryptionKey === undefined
        ? TEST_CREDENTIAL_ENCRYPTION_KEY
        : options.credentialEncryptionKey,
  };
  if (options.attachR2 !== false) env.MANIFESTS = r2;
  if (options.extraBindings) Object.assign(env, options.extraBindings);
  return { env, r2 };
}
