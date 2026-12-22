/** Standard base64 (RFC 4648 section 4) with strict validation and no whitespace tolerance. */
const BASE64_STANDARD_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Decode strict standard base64. Returns null for anything malformed (including base64url). */
export function decodeBase64Strict(input: string): Uint8Array | null {
  if (input.length % 4 !== 0 || !BASE64_STANDARD_RE.test(input)) return null;
  if (input.length === 0) return new Uint8Array(0);
  let binary: string;
  try {
    binary = atob(input);
  } catch {
    return null;
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}
