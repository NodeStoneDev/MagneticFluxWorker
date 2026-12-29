/**
 * Worker harness: direct handleRequest() calls against the node:sqlite D1
 * shim, with controllable time and realistic sign/complete helpers.
 */
import { createHash } from "node:crypto";
import { vi } from "vitest";
import { blake2b } from "blakejs";
import nacl from "tweetnacl";
import { handleRequest } from "../../src/index";
import { encryptCredential, parseCredentialEncryptionKey } from "../../src/credentials";
import { buildTrustedComment, buildUntrustedComment } from "../../src/minisign";
import { parseRfc3339 } from "../../src/time";
import type {
  BucketCredentialRow,
  Env,
  LeaseRow,
  MachineRow,
  RevisionRow,
  SignatureLogRow,
} from "../../src/types";
import { clearSigningKeyCache } from "../../src/minisign";
import {
  createTestDatabase,
  type D1Hooks,
  type SqliteD1,
} from "./d1";
import {
  FakeR2,
  makeEnv,
  TEST_CREDENTIAL_ENCRYPTION_KEY,
  TEST_KEY,
  type MakeEnvOptions,
  type TestKey,
} from "./env";

// ---------------------------------------------------------------------------
// Controllable clock (only Date is faked so promises/await keep working)
// ---------------------------------------------------------------------------

export const T0 = Date.parse("2026-12-22T10:00:00.000Z");

let currentNow = T0;

export function setNow(ms: number): void {
  currentNow = ms;
  vi.setSystemTime(ms);
}

export function advance(ms: number): void {
  setNow(currentNow + ms);
}

export function nowMs(): number {
  return currentNow;
}

/** Call from beforeEach: fake only Date and pin it to T0. */
export function installClock(startMs: number = T0): void {
  vi.useFakeTimers({ toFake: ["Date"] });
  setNow(startMs);
  clearSigningKeyCache();
}

export function uninstallClock(): void {
  vi.useRealTimers();
}

// ---------------------------------------------------------------------------
// Constants / hashing helpers
// ---------------------------------------------------------------------------

export const DEFAULT_TOKEN = "mf_test_token_default";
export const DEFAULT_GENERATED_BY = "test-provider";
export const DEFAULT_NAMESPACE = "minecraft";
export const DEFAULT_BUCKETS = ["asxz-r2"];
export const CREATED_AT = "2026-01-01T00:00:00.000Z";

export const FILE_TYPES: Record<string, string> = {
  v010: "nscl/v0.10",
  v011: "nscl/v0.11",
  v012: "nscl/v0.12",
};

/** Fixed direct_file key used by default for the v012 nsci pointer in test documents. */
export const V012_NSCI_HASH = "0".repeat(64);

export function sha256HexNode(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function digestOf(label = "trigger"): string {
  return `sha256:${sha256HexNode(label)}`;
}

export function base64(text: string | Uint8Array): string {
  return Buffer.from(text).toString("base64");
}

export function fromBase64(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "base64"));
}

// ---------------------------------------------------------------------------
// Database seeding helpers
// ---------------------------------------------------------------------------

export interface MachineSeedOptions {
  token?: string;
  name?: string;
  generatedBy?: string;
  namespace?: string;
  buckets?: string[];
  canForce?: boolean;
  revoked?: boolean;
  enabled?: boolean;
  id?: string;
}

export function insertMachine(h: Harness, options: MachineSeedOptions = {}): {
  token: string;
  id: string;
  name: string;
  generatedBy: string;
  namespace: string;
  buckets: string[];
} {
  const name = options.name ?? `machine-${h.select("SELECT COUNT(*) AS n FROM machines")[0]!.n}`;
  const id = options.id ?? `machine-id-${name}`;
  const token = options.token ?? `mf_test_token_${name}`;
  const generatedBy = options.generatedBy ?? `${name}-generated-by`;
  const namespace = options.namespace ?? h.namespace;
  const buckets = options.buckets ?? h.buckets;
  const revokedAt = options.revoked ? "2026-06-01T00:00:00.000Z" : null;
  const enabled = options.enabled ?? (options.revoked ? false : true);
  h.raw(
    `INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id,
    name,
    sha256HexNode(token),
    generatedBy,
    namespace,
    JSON.stringify(buckets),
    options.canForce ? 1 : 0,
    enabled ? 1 : 0,
    CREATED_AT,
    revokedAt,
  );
  return { token, id, name, generatedBy, namespace, buckets };
}

export interface RevisionSeed {
  published?: number;
  highestSigned?: number;
  lastTriggerDigest?: string | null;
  lastPublishedAt?: string | null;
  lastPublishedBy?: string | null;
  publishClaimLeaseId?: string | null;
  publishClaimRevision?: number | null;
  publishClaimAt?: number | null;
}

export function seedRevision(h: Harness, seed: RevisionSeed = {}, namespace?: string): void {
  h.raw(
    `INSERT INTO revisions (namespace, published_revision, highest_signed_revision, last_trigger_digest, last_published_at, last_published_by,
                            publish_claim_lease_id, publish_claim_revision, publish_claim_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    namespace ?? h.namespace,
    seed.published ?? 6,
    seed.highestSigned ?? seed.published ?? 6,
    seed.lastTriggerDigest ?? null,
    seed.lastPublishedAt ?? null,
    seed.lastPublishedBy ?? null,
    seed.publishClaimLeaseId ?? null,
    seed.publishClaimRevision ?? null,
    seed.publishClaimAt ?? null,
  );
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

export interface HarnessOptions extends MakeEnvOptions {
  hooks?: D1Hooks;
  token?: string;
  machineName?: string;
  generatedBy?: string;
  namespace?: string;
  buckets?: string[];
  canForce?: boolean;
  /** false => no revisions row is seeded (not bootstrapped). */
  revision?: false | RevisionSeed;
  /** true => machine row is created with revoked_at set. */
  revoked?: boolean;
}

export interface CallOptions {
  /** undefined => harness token; null => no Authorization header. */
  token?: string | null;
  body?: unknown;
  rawBody?: string;
  headers?: Record<string, string>;
}

export interface ApiResponse {
  status: number;
  headers: Headers;
  text: string;
  json: any;
}

export class Harness {
  readonly d1: SqliteD1;
  readonly env: Env;
  readonly r2: FakeR2;
  readonly token: string;
  readonly machineId: string;
  readonly machineName: string;
  readonly generatedBy: string;
  readonly namespace: string;
  readonly buckets: string[];

  constructor(
    private readonly options: HarnessOptions,
    d1: SqliteD1,
    env: Env,
    r2: FakeR2,
    machine: { id: string; name: string; generatedBy: string; namespace: string; buckets: string[]; token: string },
  ) {
    this.d1 = d1;
    this.env = env;
    this.r2 = r2;
    this.machineId = machine.id;
    this.machineName = machine.name;
    this.generatedBy = machine.generatedBy;
    this.namespace = machine.namespace;
    this.buckets = machine.buckets;
    this.token = machine.token;
  }

  /** Raw statement against the sqlite database (for assertions/race setup). */
  raw(sql: string, ...params: unknown[]): void {
    this.d1.raw.prepare(sql).run(...(params as never[]));
  }

  select<T = Record<string, unknown>>(sql: string, ...params: unknown[]): T[] {
    return (this.d1.raw.prepare(sql).all(...(params as never[])) as Record<string, unknown>[]).map(
      (row) => ({ ...row }) as T,
    );
  }

  async call(method: string, path: string, options: CallOptions = {}): Promise<ApiResponse> {
    const headers: Record<string, string> = { ...(options.headers ?? {}) };
    const token = options.token === undefined ? this.token : options.token;
    if (token !== null) headers["authorization"] = `Bearer ${token}`;
    let body: string | undefined;
    if (options.rawBody !== undefined) {
      body = options.rawBody;
      if (!Object.keys(headers).some((key) => key.toLowerCase() === "content-type")) {
        headers["content-type"] = "application/json";
      }
    } else if (options.body !== undefined) {
      body = JSON.stringify(options.body);
      headers["content-type"] = "application/json";
    }
    const request = new Request(`https://flux.nodest.one${path}`, { method, headers, body });
    const response = await handleRequest(request, this.env);
    const text = await response.text();
    let json: unknown = null;
    if (text.length > 0) {
      try {
        json = JSON.parse(text);
      } catch {
        json = null;
      }
    }
    return { status: response.status, headers: response.headers, text, json };
  }

  get(path: string, options: CallOptions = {}): Promise<ApiResponse> {
    return this.call("GET", path, options);
  }

  post(path: string, body?: unknown, options: CallOptions = {}): Promise<ApiResponse> {
    return this.call("POST", path, { ...options, body });
  }

  revisionRow(): RevisionRow {
    const row = this.select<RevisionRow>("SELECT * FROM revisions WHERE namespace = ?", this.namespace)[0];
    if (!row) throw new Error(`no revisions row for namespace ${this.namespace}`);
    return row;
  }

  leaseRow(leaseId: string): LeaseRow | null {
    return this.select<LeaseRow>("SELECT * FROM leases WHERE lease_id = ?", leaseId)[0] ?? null;
  }

  leaseRows(): LeaseRow[] {
    return this.select<LeaseRow>("SELECT * FROM leases ORDER BY namespace");
  }

  signatureRows(): SignatureLogRow[] {
    return this.select<SignatureLogRow>("SELECT * FROM signature_log ORDER BY id");
  }

  machineRow(): MachineRow {
    return this.select<MachineRow>("SELECT * FROM machines WHERE id = ?", this.machineId)[0]!;
  }
}

export async function createHarness(options: HarnessOptions = {}): Promise<Harness> {
  const d1 = createTestDatabase(options.hooks ?? {});
  const { env, r2 } = makeEnv(d1, options);
  const namespace = options.namespace ?? DEFAULT_NAMESPACE;
  const buckets = options.buckets ?? DEFAULT_BUCKETS;
  const token = options.token ?? DEFAULT_TOKEN;
  const machineName = options.machineName ?? "test-machine";
  const generatedBy = options.generatedBy ?? DEFAULT_GENERATED_BY;
  const machineId = "machine-id-1";
  d1.raw
    .prepare(
      `INSERT INTO machines (id, name, token_hash, generated_by, namespace, buckets, can_force, enabled, created_at, revoked_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      machineId,
      machineName,
      sha256HexNode(token),
      generatedBy,
      namespace,
      JSON.stringify(buckets),
      options.canForce ? 1 : 0,
      1,
      CREATED_AT,
      options.revoked ? "2026-06-01T00:00:00.000Z" : null,
    );
  const harness = new Harness(options, d1, env, r2, {
    id: machineId,
    name: machineName,
    generatedBy,
    namespace,
    buckets,
    token,
  });
  if (options.revision !== false) {
    seedRevision(harness, options.revision ?? { published: 6, highestSigned: 6 });
  }
  return harness;
}

// ---------------------------------------------------------------------------
// NSCL / manifest builders
// ---------------------------------------------------------------------------

export interface NsclOptions {
  /** Omitted or `undefined` lets the key disappear from the serialized document (useful for malformed cases). */
  revision?: number | unknown;
  protocol?: string;
  namespace?: string;
  generatedBy?: string;
  generateDate?: string;
  filetype?: string | null;
  extra?: Record<string, unknown>;
}

export function makeNsclObject(options: NsclOptions): Record<string, unknown> {
  const protocol = options.protocol ?? "v011";
  const object: Record<string, unknown> = {
    filetype: options.filetype === null ? undefined : (options.filetype ?? FILE_TYPES[protocol] ?? "nscl/v0.11"),
    namespace: options.namespace ?? DEFAULT_NAMESPACE,
    generatedBy: options.generatedBy ?? DEFAULT_GENERATED_BY,
    generateDate: options.generateDate ?? new Date(Date.now()).toISOString(),
    revision: options.revision,
  };
  if (protocol === "v012") {
    // Minimal protocol-valid v0.12 document; tests override or delete these via `extra`.
    const nsciHash = V012_NSCI_HASH;
    object.nsci = `sha256:${nsciHash}`;
    object.assets = {
      torrents: {},
      direct_file: {
        [nsciHash]: {
          delivery: {
            integrated: {
              payload: base64(JSON.stringify({ raw_kv: {} })),
            },
          },
        },
      },
    };
  }
  if (options.filetype === null) delete object.filetype;
  if (options.extra) {
    for (const [key, value] of Object.entries(options.extra)) {
      if (value === undefined) delete object[key];
      else object[key] = value;
    }
  }
  return object;
}

export function makeNsclText(options: NsclOptions): string {
  return JSON.stringify(makeNsclObject(options));
}

export interface SignItem {
  bucket: string;
  protocol: string;
  nscl: string;
}

export interface SignItemOptions extends NsclOptions {
  bucket?: string;
}

export function makeSignItem(options: SignItemOptions): SignItem {
  const bucket = options.bucket ?? "asxz-r2";
  const protocol = options.protocol ?? "v011";
  const nsclText = makeNsclText(options);
  return { bucket, protocol, nscl: base64(nsclText) };
}

/**
 * Craft a syntactically and cryptographically valid 4-line minisig with
 * arbitrary comments. Used to prove that comment matching (not just signature
 * validity) is enforced at /complete.
 */
export function craftMinisigText(
  message: Uint8Array,
  untrustedComment: string,
  trustedComment: string,
  key: TestKey = TEST_KEY,
): string {
  const fileSignature = buildFileSignature(message, key);
  const signatureBinary = new Uint8Array(74);
  signatureBinary.set([0x45, 0x44], 0);
  signatureBinary.set(key.keynum, 2);
  signatureBinary.set(fileSignature, 10);
  const globalInput = new Uint8Array(fileSignature.length + Buffer.byteLength(trustedComment, "utf8"));
  globalInput.set(fileSignature, 0);
  globalInput.set(Buffer.from(trustedComment, "utf8"), fileSignature.length);
  const globalSignature = signDetached(globalInput, key);
  return (
    `untrusted comment: ${untrustedComment}\n` +
    `${Buffer.from(signatureBinary).toString("base64")}\n` +
    `trusted comment: ${trustedComment}\n` +
    `${Buffer.from(globalSignature).toString("base64")}\n`
  );
}

function buildFileSignature(message: Uint8Array, key: TestKey): Uint8Array {
  // Prehashed minisign scheme: Ed25519 over BLAKE2b-512(message).
  return signDetached(blake2b(message, undefined, 64), key);
}

function signDetached(data: Uint8Array, key: TestKey): Uint8Array {
  // tweetnacl's Ed25519 is deterministic, so signatures are stable across runs.
  return naclSignDetached(data, key.keyPair.secretKey);
}

function naclSignDetached(data: Uint8Array, secretKey: Uint8Array): Uint8Array {
  return nacl.sign.detached(data, secretKey);
}

export interface ManifestOptions {
  bucket?: string;
  protocol: string;
  revision: number;
  /** Explicit NSCL text; otherwise generated from revision+protocol+nscl. */
  nsclText?: string;
  nscl?: Partial<NsclOptions>;
  key?: TestKey;
  /** Override the comment bodies (after the "untrusted comment: "/"trusted comment: " prefix). */
  untrustedComment?: string;
  trustedComment?: string;
  /** Override trusted-comment UTC date. */
  utcDate?: string;
}

export interface CompleteManifest {
  bucket: string;
  protocol: string;
  nscl: string;
  minisig: string;
}

export interface BuiltManifest extends CompleteManifest {
  nsclText: string;
  nsclBytes: Uint8Array;
  minisigText: string;
  utcDate: string;
  untrustedComment: string;
  trustedComment: string;
}

export function buildManifest(options: ManifestOptions): BuiltManifest {
  const bucket = options.bucket ?? "asxz-r2";
  const protocol = options.protocol;
  const nsclText =
    options.nsclText ??
    makeNsclText({ revision: options.revision, protocol, ...(options.nscl ?? {}) });
  const nsclBytes = new TextEncoder().encode(nsclText);
  let doc: Record<string, unknown> = {};
  try {
    const parsed: unknown = JSON.parse(nsclText);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) doc = parsed as Record<string, unknown>;
  } catch {
    // Leave doc empty; trusted date must then be supplied by the caller.
  }
  const filetype = typeof doc.filetype === "string" ? doc.filetype : (FILE_TYPES[protocol] ?? "nscl/v0.11");
  const generatedBy = typeof doc.generatedBy === "string" ? doc.generatedBy : DEFAULT_GENERATED_BY;
  const namespace = typeof doc.namespace === "string" ? doc.namespace : DEFAULT_NAMESPACE;
  const revision = typeof doc.revision === "number" && Number.isInteger(doc.revision) ? doc.revision : options.revision;
  const parsedDate = typeof doc.generateDate === "string" ? parseRfc3339(doc.generateDate) : null;
  const utcDate = options.utcDate ?? parsedDate?.utcDate;
  if (utcDate === undefined) {
    throw new Error("buildManifest: cannot derive trusted comment date; pass utcDate");
  }
  const untrustedComment = options.untrustedComment ?? buildUntrustedComment(generatedBy, bucket, filetype);
  const trustedComment =
    options.trustedComment ?? buildTrustedComment(namespace, revision, utcDate, protocol, bucket);
  const minisigText = craftMinisigText(nsclBytes, untrustedComment, trustedComment, options.key ?? TEST_KEY);
  return {
    bucket,
    protocol,
    nscl: base64(nsclBytes),
    minisig: base64(minisigText),
    nsclText,
    nsclBytes,
    minisigText,
    utcDate,
    untrustedComment,
    trustedComment,
  };
}

// ---------------------------------------------------------------------------
// High-level API flows
// ---------------------------------------------------------------------------

export interface AcquireOptions {
  baseRevision?: number;
  triggerDigest?: string;
  force?: boolean;
  namespace?: string;
  token?: string | null;
}

export interface AcquiredLease {
  leaseId: string;
  revision: number;
  expiresAt: string;
  response: ApiResponse;
  body: any;
}

export async function acquireOk(h: Harness, options: AcquireOptions = {}): Promise<AcquiredLease> {
  const baseRevision = options.baseRevision ?? h.revisionRow().published_revision;
  const response = await h.post(
    "/v1/locks/acquire",
    {
      namespace: options.namespace ?? h.namespace,
      baseRevision,
      triggerDigest: options.triggerDigest ?? digestOf(),
      ...(options.force !== undefined ? { force: options.force } : {}),
    },
    options.token === undefined ? {} : { token: options.token },
  );
  if (response.status !== 200 || response.json?.state !== "acquired") {
    throw new Error(`acquire failed: ${response.status} ${response.text}`);
  }
  return {
    leaseId: response.json.leaseId as string,
    revision: response.json.revision as number,
    expiresAt: response.json.expiresAt as string,
    response,
    body: response.json,
  };
}

export function signViaApi(
  h: Harness,
  leaseId: string,
  revision: number,
  items: SignItem[],
  options: CallOptions = {},
): Promise<ApiResponse> {
  return h.post("/v1/sign", { leaseId, revision, items }, options);
}

export function completeViaApi(
  h: Harness,
  leaseId: string,
  revision: number,
  manifests: CompleteManifest[],
  options: CallOptions = {},
): Promise<ApiResponse> {
  return h.post("/v1/locks/complete", { leaseId, revision, manifests }, options);
}

/** Convert /v1/sign output into the manifest entries expected by /v1/locks/complete. */
export function manifestsFromSign(
  signResponse: ApiResponse,
  items: SignItem[],
): CompleteManifest[] {
  if (signResponse.status !== 200) {
    throw new Error(`sign failed: ${signResponse.status} ${signResponse.text}`);
  }
  return items.map((item, index) => ({
    bucket: item.bucket,
    protocol: item.protocol,
    nscl: item.nscl,
    minisig: base64(signResponse.json.signatures[index].minisig as string),
  }));
}

export interface PublishFlowOptions extends AcquireOptions {
  protocols?: string[];
  buckets?: string[];
  generateDate?: string;
  /** Override the revision embedded in generated NSCLs (defaults to lease revision). */
  documentRevision?: number;
  generatedBy?: string;
  docNamespace?: string;
  /** Do not call /v1/sign; build manifests directly with the test key. */
  skipSign?: boolean;
  /** Generate/manipulate the exact NSCL bytes per item. */
  nsclFor?: (spec: { bucket: string; protocol: string; revision: number }) => string;
}

export interface PublishFlowResult {
  leaseId: string;
  revision: number;
  acquire: AcquiredLease;
  items: SignItem[];
  nsclTexts: string[];
  manifests: CompleteManifest[];
  builtManifests: BuiltManifest[];
  signResponse?: ApiResponse;
}

/**
 * acquire -> build items -> sign (optionally) -> manifests ready for complete.
 */
export async function publishFlow(
  h: Harness,
  options: PublishFlowOptions = {},
): Promise<PublishFlowResult> {
  const acquire = await acquireOk(h, options);
  const protocols =
    options.protocols ?? (h.env.ALLOWED_PROTOCOLS ?? "v012").split(",").map((part) => part.trim()).filter(Boolean);
  const buckets = options.buckets ?? h.buckets;
  const generateDate = options.generateDate ?? new Date(Date.now()).toISOString();
  const items: SignItem[] = [];
  const nsclTexts: string[] = [];
  const specs: Array<{ bucket: string; protocol: string }> = [];
  for (const bucket of buckets) {
    for (const protocol of protocols) {
      specs.push({ bucket, protocol });
      const nsclText = options.nsclFor
        ? options.nsclFor({ bucket, protocol, revision: acquire.revision })
        : makeNsclText({
            revision: options.documentRevision ?? acquire.revision,
            protocol,
            generateDate,
            generatedBy: options.generatedBy ?? h.generatedBy,
            namespace: options.docNamespace ?? h.namespace,
          });
      nsclTexts.push(nsclText);
      items.push({ bucket, protocol, nscl: base64(nsclText) });
    }
  }
  let builtManifests: BuiltManifest[];
  let signResponse: ApiResponse | undefined;
  if (options.skipSign) {
    builtManifests = specs.map((spec, index) =>
      buildManifest({
        bucket: spec.bucket,
        protocol: spec.protocol,
        revision: acquire.revision,
        nsclText: nsclTexts[index]!,
      }),
    );
  } else {
    signResponse = await signViaApi(
      h,
      acquire.leaseId,
      acquire.revision,
      items,
      options.token === undefined ? {} : { token: options.token },
    );
    if (signResponse.status !== 200) {
      throw new Error(`publishFlow: sign failed: ${signResponse.status} ${signResponse.text}`);
    }
    builtManifests = specs.map((spec, index) => ({
      ...buildManifest({
        bucket: spec.bucket,
        protocol: spec.protocol,
        revision: acquire.revision,
        nsclText: nsclTexts[index]!,
      }),
      // Use the Worker-produced minisig verbatim when present.
      minisig: base64(signResponse!.json.signatures[index].minisig as string),
    }));
  }
  const manifests: CompleteManifest[] = builtManifests.map(({ bucket, protocol, nscl, minisig }) => ({
    bucket,
    protocol,
    nscl,
    minisig,
  }));
  return {
    leaseId: acquire.leaseId,
    revision: acquire.revision,
    acquire,
    items,
    nsclTexts,
    manifests,
    builtManifests,
    signResponse,
  };
}

// ---------------------------------------------------------------------------
// Provider config / bucket credential seeding (migration 0002)
// ---------------------------------------------------------------------------

export interface SetMachineConfigOptions {
  /** config_version to store; defaults to 1. */
  version?: number;
}

/**
 * Store a raw or object provider config directly on the harness machine,
 * bypassing config_version increments (used to set up specific states).
 */
export function setMachineConfig(
  h: Harness,
  config: Record<string, unknown> | string,
  options: SetMachineConfigOptions = {},
): void {
  const json = typeof config === "string" ? config : JSON.stringify(config);
  const result = h.d1.raw
    .prepare("UPDATE machines SET config_json = ?, config_version = ? WHERE id = ?")
    .run(json, options.version ?? 1, h.machineId);
  if (Number(result.changes) !== 1) throw new Error("setMachineConfig: machine row not found");
}

export interface ProviderConfigOptions {
  buckets?: unknown;
  server?: unknown;
  protocols?: unknown;
  /** undefined => default legacy control_plane object; null => omit control_plane. */
  controlPlane?: Record<string, unknown> | null;
  extra?: Record<string, unknown>;
}

/**
 * A valid stored provider config object with legacy values that the Worker
 * must override (worker_id, namespace, protocols.enabled, control_plane) and
 * the enabled bucket entry a default harness machine needs.
 */
export function makeProviderConfig(options: ProviderConfigOptions = {}): Record<string, unknown> {
  const config: Record<string, unknown> = {
    server:
      options.server === undefined
        ? { worker_id: "legacy-worker", namespace: "legacy-namespace", listen: "127.0.0.1:8080" }
        : options.server,
    protocols:
      options.protocols === undefined
        ? { enabled: ["v010"], legacy_flag: true }
        : options.protocols,
    buckets:
      options.buckets === undefined
        ? [{ name: "asxz-r2", type: "s3", enabled: true, region: "us-east-1" }]
        : options.buckets,
    ...(options.extra ?? {}),
  };
  if (options.controlPlane !== null) {
    config.control_plane =
      options.controlPlane === undefined
        ? {
            enabled: false,
            url: "https://legacy-control.example",
            token_env: "LEGACY_TOKEN",
            public_key: "legacy-key",
            request_timeout: "5m",
            stale_field: "dropped",
          }
        : options.controlPlane;
  }
  return config;
}

export interface BucketCredentialOptions {
  bucketName?: string;
  endpoint?: string;
  region?: string;
  s3Bucket?: string;
  prefix?: string;
  forcePathStyle?: boolean;
  accessKey?: string;
  secretKey?: string;
  updatedAt?: string;
  /** base64 32-byte key; defaults to TEST_CREDENTIAL_ENCRYPTION_KEY. */
  encryptionKey?: string;
}

export const DEFAULT_ACCESS_KEY = "AKIA-TEST-ACCESS-KEY";
export const DEFAULT_SECRET_KEY = "test/secret+key=value-for-bootstrap";
export const DEFAULT_CREDENTIAL_UPDATED_AT = "2026-12-22T00:00:00.000Z";

/** Insert (or replace) a bucket_credentials row encrypted with the Worker's own helper. */
export async function seedBucketCredential(
  h: Harness,
  options: BucketCredentialOptions = {},
): Promise<BucketCredentialRow> {
  const bucketName = options.bucketName ?? h.buckets[0] ?? "asxz-r2";
  const endpoint = options.endpoint ?? "https://s3.example.test";
  const region = options.region ?? "auto";
  const s3Bucket = options.s3Bucket ?? "ncs";
  const prefix = options.prefix ?? "";
  const forcePathStyle = options.forcePathStyle ?? true;
  const updatedAt = options.updatedAt ?? DEFAULT_CREDENTIAL_UPDATED_AT;
  const accessKey = options.accessKey ?? DEFAULT_ACCESS_KEY;
  const secretKey = options.secretKey ?? DEFAULT_SECRET_KEY;
  const key = parseCredentialEncryptionKey(options.encryptionKey ?? TEST_CREDENTIAL_ENCRYPTION_KEY);
  const accessKeyEnc = await encryptCredential(accessKey, key, bucketName, "access_key");
  const secretKeyEnc = await encryptCredential(secretKey, key, bucketName, "secret_key");
  h.d1.raw
    .prepare(
      "INSERT INTO bucket_credentials (bucket_name, endpoint, region, s3_bucket, prefix, force_path_style, access_key_enc, secret_key_enc, updated_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) " +
        "ON CONFLICT(bucket_name) DO UPDATE SET endpoint = excluded.endpoint, region = excluded.region, " +
        "s3_bucket = excluded.s3_bucket, prefix = excluded.prefix, force_path_style = excluded.force_path_style, " +
        "access_key_enc = excluded.access_key_enc, secret_key_enc = excluded.secret_key_enc, updated_at = excluded.updated_at",
    )
    .run(
      bucketName,
      endpoint,
      region,
      s3Bucket,
      prefix,
      forcePathStyle ? 1 : 0,
      accessKeyEnc,
      secretKeyEnc,
      updatedAt,
    );
  return h.select<BucketCredentialRow>(
    "SELECT * FROM bucket_credentials WHERE bucket_name = ?",
    bucketName,
  )[0]!;
}

export function credentialRows(h: Harness): BucketCredentialRow[] {
  return h.select<BucketCredentialRow>("SELECT * FROM bucket_credentials ORDER BY bucket_name");
}
