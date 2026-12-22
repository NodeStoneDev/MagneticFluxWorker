import { blake2bFinal, blake2bInit, blake2bUpdate } from "blakejs";
import nacl from "tweetnacl";
import { decodeBase64Strict, encodeBase64 } from "./base64";
import { concatBytes, isSingleLine, timingSafeEqualBytes, utf8Encode } from "./hex";

/**
 * Minisign Ed25519 implementation compatible with the MagneticFlux Go signer
 * (internal/signer/minisign.go) and the official minisign CLI.
 *
 * Binary layouts (see upstream src/minisign.h):
 * - Public key (42 bytes): "Ed" || keynum(8) || Ed25519 public key(32)
 * - Secret key (158 bytes): "Ed" || kdf_alg(2) || chk_alg(2) || kdf_salt(32) ||
 *   kdf_opslimit(8) || kdf_memlimit(8) || keynum(8) || secret key(64) || chk(32)
 * - Signature (74 bytes): "ED" (prehashed) || keynum(8) || Ed25519 signature(64)
 *
 * The prehashed scheme signs BLAKE2b-512(message) and is what MagneticFlux emits.
 */

export const MINISIGN_SECRET_KEY_BYTES = 158;
export const MINISIGN_PUBLIC_KEY_BYTES = 42;
export const MINISIGN_SIGNATURE_BYTES = 74;

const SECRET_KEY_CHECKSUM_OFFSET = 126;
const SECRET_KEY_KEYNUM_OFFSET = 54;
const SECRET_KEY_OFFSET = 62;
const SECRET_KEY_END = 126;

const SIG_ALG_LEGACY = "Ed";
const SIG_ALG_HASHED = "ED";

export class MinisignKeyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MinisignKeyError";
  }
}

export class MinisignVerifyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MinisignVerifyError";
  }
}

/** True when `publicKeyString` is a minisign Ed25519 public key ("Ed" + 40 bytes). */
export function isValidMinisignPublicKey(publicKeyString: string): boolean {
  const raw = decodeBase64Strict(publicKeyString.trim());
  return raw !== null && raw.length === MINISIGN_PUBLIC_KEY_BYTES && raw[0] === 0x45 && raw[1] === 0x64;
}

export function blake2bHash(outlen: number, data: Uint8Array): Uint8Array {
  const ctx = blake2bInit(outlen);
  blake2bUpdate(ctx, data);
  return blake2bFinal(ctx);
}

export function blake2b512(data: Uint8Array): Uint8Array {
  return blake2bHash(64, data);
}

export function blake2b256(data: Uint8Array): Uint8Array {
  return blake2bHash(32, data);
}

export interface SigningKey {
  /** 8-byte key id (the raw bytes, not hex). */
  keyId: Uint8Array;
  /** 32-byte Ed25519 public key. */
  publicKey: Uint8Array;
  /** 64-byte Ed25519 secret key (seed || public key), as used by tweetnacl. */
  secretKey: Uint8Array;
  /** Standard minisign public key string ("RW..."). */
  publicKeyString: string;
}

function extractSecretMaterial(material: string): string {
  // Accept either the bare base64 payload or a full unencrypted minisign.key file
  // (a single "untrusted comment:" line followed by the base64 payload line).
  return material
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line !== "" && !line.startsWith("untrusted comment:"))
    .join("\n");
}

/**
 * Parse the secret key material and validate it against the pinned public key.
 *
 * Throws MinisignKeyError with an operator-readable message (never containing key
 * bytes) when the key is malformed, encrypted, corrupted, inconsistent, or does
 * not match `expectedPublicKey`.
 */
export function parseMinisignSecretKey(material: string, expectedPublicKey: string): SigningKey {
  const payload = extractSecretMaterial(material);
  if (payload === "" || payload.includes("\n")) {
    throw new MinisignKeyError("secret key must contain exactly one base64 payload");
  }
  const raw = decodeBase64Strict(payload);
  if (!raw) {
    throw new MinisignKeyError("secret key is not valid standard base64");
  }
  if (raw.length !== MINISIGN_SECRET_KEY_BYTES) {
    throw new MinisignKeyError(
      `secret key must decode to ${MINISIGN_SECRET_KEY_BYTES} bytes, got ${raw.length}`,
    );
  }
  if (raw[0] !== 0x45 || raw[1] !== 0x64) {
    throw new MinisignKeyError("secret key algorithm is not Ed");
  }
  if (raw[2] !== 0 || raw[3] !== 0) {
    throw new MinisignKeyError(
      "secret key is passphrase-encrypted or uses an unsupported KDF; only unencrypted keys are supported",
    );
  }
  if (raw[4] !== 0x42 || raw[5] !== 0x32) {
    throw new MinisignKeyError("secret key checksum algorithm is not B2");
  }

  const keynum = raw.slice(SECRET_KEY_KEYNUM_OFFSET, SECRET_KEY_KEYNUM_OFFSET + 8);
  const secretKey = raw.slice(SECRET_KEY_OFFSET, SECRET_KEY_END);
  const checksum = raw.slice(SECRET_KEY_CHECKSUM_OFFSET, MINISIGN_SECRET_KEY_BYTES);
  const expectedChecksum = blake2b256(concatBytes(raw.slice(0, 2), keynum, secretKey));
  if (!timingSafeEqualBytes(expectedChecksum, checksum)) {
    throw new MinisignKeyError("secret key checksum mismatch: the key is corrupted");
  }

  const seed = secretKey.slice(0, 32);
  const embeddedPublicKey = secretKey.slice(32, 64);
  let derived: nacl.SignKeyPair;
  try {
    derived = nacl.sign.keyPair.fromSeed(seed);
  } catch {
    throw new MinisignKeyError("secret key seed is not a valid Ed25519 seed");
  }
  if (
    !timingSafeEqualBytes(derived.publicKey, embeddedPublicKey) ||
    !timingSafeEqualBytes(derived.publicKey, raw.slice(94, 126))
  ) {
    throw new MinisignKeyError("secret key embedded public key does not match its seed");
  }

  const publicKeyString = encodeBase64(concatBytes(new Uint8Array([0x45, 0x64]), keynum, derived.publicKey));
  const expected = expectedPublicKey.trim();
  if (expected === "") {
    throw new MinisignKeyError("MINISIGN_PUBLIC_KEY is not configured");
  }
  if (!timingSafeEqualBytes(utf8Encode(publicKeyString), utf8Encode(expected))) {
    throw new MinisignKeyError("secret key does not match the pinned MINISIGN_PUBLIC_KEY");
  }

  return {
    keyId: keynum,
    publicKey: derived.publicKey,
    secretKey: derived.secretKey,
    publicKeyString,
  };
}

export interface CacheResult {
  ok: boolean;
  key?: SigningKey;
  error?: string;
}

const signingKeyCache = new Map<string, CacheResult>();
const SIGNING_KEY_CACHE_LIMIT = 8;

/**
 * Parse and cache the signing key per isolate. The cache is keyed by the secret
 * and public key material so an env change (or a test's mismatched key) can never
 * reuse a stale result. Failures are cached too, so a wrong secret does not cause
 * repeated BLAKE2b work or repeated log noise.
 */
export function getSigningKey(publicKey: string | undefined, privateKey: string | undefined): CacheResult {
  const pub = (publicKey ?? "").trim();
  const priv = privateKey ?? "";
  if (pub === "") return { ok: false, error: "MINISIGN_PUBLIC_KEY is not configured" };
  if (priv.trim() === "") return { ok: false, error: "MINISIGN_PRIVATE_KEY is not configured" };
  const cacheKey = `${pub}\n${priv}`;
  const cached = signingKeyCache.get(cacheKey);
  if (cached) return cached;
  let result: CacheResult;
  try {
    result = { ok: true, key: parseMinisignSecretKey(priv, pub) };
  } catch (error) {
    result = { ok: false, error: error instanceof Error ? error.message : "invalid signing key" };
  }
  if (signingKeyCache.size >= SIGNING_KEY_CACHE_LIMIT) signingKeyCache.clear();
  signingKeyCache.set(cacheKey, result);
  return result;
}

/** Test hook: drop cached signing keys. */
export function clearSigningKeyCache(): void {
  signingKeyCache.clear();
}

export function buildUntrustedComment(generatedBy: string, bucket: string, filetype: string): string {
  return `signature from ${generatedBy} for bucket ${bucket} (${filetype})`;
}

export function buildTrustedComment(
  namespace: string,
  revision: number,
  utcDate: string,
  protocol: string,
  bucket: string,
): string {
  return `namespace:${namespace} revision:${revision} date:${utcDate} protocol:${protocol} bucket:${bucket}`;
}

export interface SignParams {
  generatedBy: string;
  namespace: string;
  bucket: string;
  protocol: string;
  filetype: string;
  revision: number;
  /** UTC date formatted exactly YYYY-MM-DDTHH:MM:SSZ. */
  utcDate: string;
}

/**
 * Produce the complete 4-line .minisig content (each line terminated by "\n")
 * for the exact raw NSCL bytes.
 */
export function signMinisig(key: SigningKey, message: Uint8Array, params: SignParams): string {
  const { generatedBy, namespace, bucket, protocol, filetype, revision, utcDate } = params;
  for (const [label, value] of [
    ["generatedBy", generatedBy],
    ["namespace", namespace],
    ["bucket", bucket],
    ["protocol", protocol],
    ["filetype", filetype],
    ["date", utcDate],
  ] as const) {
    if (!isSingleLine(value)) {
      throw new MinisignKeyError(`${label} must be a single line`);
    }
  }

  const untrustedComment = buildUntrustedComment(generatedBy, bucket, filetype);
  const trustedComment = buildTrustedComment(namespace, revision, utcDate, protocol, bucket);

  // Prehashed signature: Ed25519 over BLAKE2b-512(raw NSCL bytes).
  const fileSignature = nacl.sign.detached(blake2b512(message), key.secretKey);
  const signatureBinary = concatBytes(new Uint8Array([0x45, 0x44]), key.keyId, fileSignature);

  // Global signature over the raw 64-byte file signature followed by the trusted comment.
  const globalSignature = nacl.sign.detached(concatBytes(fileSignature, utf8Encode(trustedComment)), key.secretKey);

  return (
    `untrusted comment: ${untrustedComment}\n` +
    `${encodeBase64(signatureBinary)}\n` +
    `trusted comment: ${trustedComment}\n` +
    `${encodeBase64(globalSignature)}\n`
  );
}

export interface VerifiedMinisig {
  untrustedComment: string;
  trustedComment: string;
  keyIdHex: string;
  algorithm: "Ed" | "ED";
}

const UNTRUSTED_PREFIX = "untrusted comment: ";
const TRUSTED_PREFIX = "trusted comment: ";
const TRUSTED_SUFFIX = "\n";

/**
 * Verify a 4-line .minisig against raw message bytes and a minisign public key
 * string. Mirrors the Go signer's Verify (accepts legacy "Ed" and prehashed "ED").
 * Returns the parsed comments on success, throws MinisignVerifyError otherwise.
 */
export function verifyMinisig(publicKeyString: string, message: Uint8Array, minisig: string): VerifiedMinisig {
  const pubRaw = decodeBase64Strict(publicKeyString.trim());
  if (!pubRaw || pubRaw.length !== MINISIGN_PUBLIC_KEY_BYTES || pubRaw[0] !== 0x45 || pubRaw[1] !== 0x64) {
    throw new MinisignVerifyError("invalid minisign public key");
  }
  const keyId = pubRaw.slice(2, 10);
  const publicKey = pubRaw.slice(10, 42);

  const text = minisig.replace(/\r\n/g, "\n").replace(/\n+$/, "");
  const lines = text.split("\n");
  if (lines.length !== 4) {
    throw new MinisignVerifyError(`invalid minisig format: expected 4 lines, got ${lines.length}`);
  }
  const [line0, line1, line2, line3] = lines as [string, string, string, string];
  if (!line0.startsWith(UNTRUSTED_PREFIX)) {
    throw new MinisignVerifyError("missing untrusted comment header");
  }
  const untrustedComment = line0.slice(UNTRUSTED_PREFIX.length);
  const sigBin = decodeBase64Strict(line1.trim());
  if (!sigBin) throw new MinisignVerifyError("signature line is not valid base64");
  if (sigBin.length !== MINISIGN_SIGNATURE_BYTES) {
    throw new MinisignVerifyError("invalid signature length");
  }
  const algorithm = String.fromCharCode(sigBin[0]!, sigBin[1]!);
  if (algorithm !== SIG_ALG_LEGACY && algorithm !== SIG_ALG_HASHED) {
    throw new MinisignVerifyError("invalid signature algorithm");
  }
  if (!timingSafeEqualBytes(sigBin.slice(2, 10), keyId)) {
    throw new MinisignVerifyError("key ID mismatch");
  }
  const fileSignature = sigBin.slice(10, 74);
  const signedContent = algorithm === SIG_ALG_HASHED ? blake2b512(message) : message;
  let fileOk = false;
  try {
    fileOk = nacl.sign.detached.verify(signedContent, fileSignature, publicKey);
  } catch {
    fileOk = false;
  }
  if (!fileOk) throw new MinisignVerifyError("file signature verification failed");

  if (!line2.startsWith(TRUSTED_PREFIX)) {
    throw new MinisignVerifyError("missing trusted comment line");
  }
  const trustedComment = line2.slice(TRUSTED_PREFIX.length);
  const globalSig = decodeBase64Strict(line3.trim());
  if (!globalSig || globalSig.length !== 64) {
    throw new MinisignVerifyError("invalid global signature line");
  }
  let globalOk = false;
  try {
    globalOk = nacl.sign.detached.verify(
      concatBytes(fileSignature, utf8Encode(trustedComment)),
      globalSig,
      publicKey,
    );
  } catch {
    globalOk = false;
  }
  if (!globalOk) throw new MinisignVerifyError("trusted comment global signature verification failed");

  return {
    untrustedComment,
    trustedComment,
    keyIdHex: Array.from(keyId, (b) => b.toString(16).padStart(2, "0")).join(""),
    algorithm,
  };
}

export { TRUSTED_SUFFIX as MINISIG_LINE_TERMINATOR };
