/**
 * AES-256-GCM envelope for stored S3-compatible bucket credentials.
 *
 * Format (matching scripts/credentials.mjs, which uses node:crypto):
 *   payload = base64(nonce[12] || ciphertext || tag[16])
 *   AAD     = UTF-8("magneticflux:s3:<bucket_name>:<field>")
 *   field   = "access_key" | "secret_key"
 *   key     = base64(CREDENTIAL_ENCRYPTION_KEY), exactly 32 random bytes
 *
 * The AAD binds every ciphertext to one bucket alias and one field, so copying
 * a ciphertext to another bucket or swapping access/secret keys fails auth.
 * Error messages never contain key material, plaintext or ciphertext.
 */
import { decodeBase64Strict, encodeBase64 } from "./base64";
import { concatBytes, utf8Decode, utf8Encode } from "./hex";

export const CREDENTIAL_ENCRYPTION_KEY_BYTES = 32;
export const CREDENTIAL_NONCE_BYTES = 12;
export const CREDENTIAL_TAG_BYTES = 16;
export const CREDENTIAL_FIELDS = ["access_key", "secret_key"] as const;
export type CredentialField = (typeof CREDENTIAL_FIELDS)[number];

/** Thrown for key parsing and encrypt/decrypt failures. Messages stay generic. */
export class CredentialError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CredentialError";
  }
}

export function credentialAad(bucketName: string, field: CredentialField): Uint8Array {
  return utf8Encode(`magneticflux:s3:${bucketName}:${field}`);
}

/** Parse CREDENTIAL_ENCRYPTION_KEY: strict base64 of exactly 32 random bytes. */
export function parseCredentialEncryptionKey(raw: string | undefined): Uint8Array {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new CredentialError("credential encryption key is missing");
  }
  const bytes = decodeBase64Strict(raw.trim());
  if (bytes === null || bytes.length !== CREDENTIAL_ENCRYPTION_KEY_BYTES) {
    throw new CredentialError("credential encryption key must be base64 of exactly 32 bytes");
  }
  return bytes;
}

async function importAesKey(key: Uint8Array, usage: "encrypt" | "decrypt"): Promise<CryptoKey> {
  if (!(key instanceof Uint8Array) || key.length !== CREDENTIAL_ENCRYPTION_KEY_BYTES) {
    throw new CredentialError("credential encryption key must be exactly 32 bytes");
  }
  try {
    return await crypto.subtle.importKey(
      "raw",
      key as unknown as BufferSource,
      { name: "AES-GCM" },
      false,
      [usage],
    );
  } catch {
    throw new CredentialError("credential encryption key is invalid");
  }
}

/** Encrypt one credential field; a fresh random 12-byte nonce is used every time. */
export async function encryptCredential(
  plaintext: string,
  key: Uint8Array,
  bucketName: string,
  field: CredentialField,
): Promise<string> {
  const cryptoKey = await importAesKey(key, "encrypt");
  const nonce = crypto.getRandomValues(new Uint8Array(CREDENTIAL_NONCE_BYTES));
  let ciphertext: ArrayBuffer;
  try {
    ciphertext = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce as unknown as BufferSource,
        additionalData: credentialAad(bucketName, field) as unknown as BufferSource,
        tagLength: 128,
      },
      cryptoKey,
      utf8Encode(plaintext) as unknown as BufferSource,
    );
  } catch {
    throw new CredentialError("credential encryption failed");
  }
  return encodeBase64(concatBytes(nonce, new Uint8Array(ciphertext)));
}

/** Decrypt base64(nonce || ciphertext || tag); rejects tampering and wrong AAD. */
export async function decryptCredential(
  payload: string,
  key: Uint8Array,
  bucketName: string,
  field: CredentialField,
): Promise<string> {
  const cryptoKey = await importAesKey(key, "decrypt");
  const bytes = decodeBase64Strict(payload);
  if (bytes === null || bytes.length < CREDENTIAL_NONCE_BYTES + CREDENTIAL_TAG_BYTES) {
    throw new CredentialError("stored credential ciphertext is malformed");
  }
  const nonce = bytes.subarray(0, CREDENTIAL_NONCE_BYTES);
  const ciphertext = bytes.subarray(CREDENTIAL_NONCE_BYTES);
  let plaintext: ArrayBuffer;
  try {
    plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce as unknown as BufferSource,
        additionalData: credentialAad(bucketName, field) as unknown as BufferSource,
        tagLength: 128,
      },
      cryptoKey,
      ciphertext as unknown as BufferSource,
    );
  } catch {
    throw new CredentialError("stored credential could not be decrypted");
  }
  return utf8Decode(new Uint8Array(plaintext));
}
