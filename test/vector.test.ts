import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import nacl from "tweetnacl";
import { blake2b } from "blakejs";
import {
  MinisignVerifyError,
  parseMinisignSecretKey,
  signMinisig,
  verifyMinisig,
} from "../src/minisign";
import { bytesToHex } from "../src/hex";

const PROD_PUBLIC_KEY = "RWSDsxUzF3dwx5sVM6sxlIE1S2HzTJtaOtEOSKQiX6ArWc7u3hcDcaTk";
const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), "fixtures");
const utf8 = (text: string) => new TextEncoder().encode(text);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");

describe("live MagneticFlux fixture (compass v011 revision 6)", () => {
  const manifestBytes = readFileSync(resolve(FIXTURES, "compass-v011-rev6.json"));
  const minisig = readFileSync(resolve(FIXTURES, "compass-v011-rev6.json.minisig"), "utf8");

  it("verifies the production signature with the production public key", () => {
    expect(createHash("sha256").update(manifestBytes).digest("hex")).toBe(
      "88c804ea49a261752156a579eca911d81758f26c3fdb3b2e2a69b755ae47abba",
    );
    const verified = verifyMinisig(PROD_PUBLIC_KEY, new Uint8Array(manifestBytes), minisig);
    expect(verified).toEqual({
      untrustedComment: "signature from ncs-magneticflux-worker-cn-s2 for bucket asxz-r2 (nscl/v0.11)",
      trustedComment: "namespace:minecraft revision:6 date:2026-12-20T07:25:05Z protocol:v011 bucket:asxz-r2",
      keyIdHex: "83b31533177770c7",
      algorithm: "ED",
    });
    // The key id embedded in the signature equals the one in the public key.
    const pubRaw = Buffer.from(PROD_PUBLIC_KEY, "base64");
    expect(pubRaw.length).toBe(42);
    expect(pubRaw.subarray(0, 2).toString("latin1")).toBe("Ed");
    expect(pubRaw.subarray(2, 10).toString("hex")).toBe("83b31533177770c7");

    const lines = minisig.split("\n");
    expect(lines).toHaveLength(5);
    expect(lines[4]).toBe("");
    const signatureBinary = Buffer.from(lines[1]!, "base64");
    expect(signatureBinary.length).toBe(74);
    expect(signatureBinary.subarray(0, 2).toString("latin1")).toBe("ED");
    expect(signatureBinary.subarray(2, 10).toString("hex")).toBe("83b31533177770c7");
    expect(signatureBinary.subarray(10, 74)).toHaveLength(64);
  });

  it("matches the document metadata the trusted comment commits to", () => {
    const doc = JSON.parse(manifestBytes.toString("utf8"));
    expect(doc).toMatchObject({
      filetype: "nscl/v0.11",
      namespace: "minecraft",
      revision: 6,
      generatedBy: "ncs-magneticflux-worker-cn-s2",
      generateDate: "2026-12-20T07:25:05Z",
    });
    const verified = verifyMinisig(PROD_PUBLIC_KEY, new Uint8Array(manifestBytes), minisig);
    expect(verified.trustedComment).toBe(
      `namespace:${doc.namespace} revision:${doc.revision} date:${doc.generateDate} protocol:v011 bucket:asxz-r2`,
    );
  });

  it("rejects a modified manifest or a different public key", () => {
    const modified = new Uint8Array([...manifestBytes, 0x20]);
    expect(() => verifyMinisig(PROD_PUBLIC_KEY, modified, minisig)).toThrow(MinisignVerifyError);
    expect(() => verifyMinisig(PROD_PUBLIC_KEY, modified, minisig)).toThrow(/file signature verification failed/);
    const otherKey = "RWQBAgMEBQYHCHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk";
    expect(() => verifyMinisig(otherKey, new Uint8Array(manifestBytes), minisig)).toThrow(/key ID mismatch/);
  });
});

/**
 * Fixed signing vector generated independently (at test-authoring time) with
 * tweetnacl + blakejs following the minisign format specification, NOT with
 * src/minisign.ts. Cross-checking this vector against the MagneticFlux Go
 * signer is still pending on the lead's side.
 */
const VECTOR = {
  seedB64: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=",
  keynum: [1, 2, 3, 4, 5, 6, 7, 8],
  publicKeyString: "RWQBAgMEBQYHCHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk",
  privateKeyB64:
    "RWQAAEIyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQIDBAUGBwgBAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fIHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk3bAzVPc+q3M9L7X/F8NBIAnwoP6mYdVGqLxL2TJe0sQ=",
  message:
    '{"filetype":"nscl/v0.11","namespace":"minecraft","revision":7,"generatedBy":"vector-provider","generateDate":"2026-12-22T10:00:00Z"}',
  messageSha256: "897ae625843dc95f6f9282fb004515316ed180e5619f009648c7ce4f96b9a3a0",
  prehashB64: "Hw6/Jm/8iKeLK2593/e9y97I32pI6KgkJFD86DsolrMWiG0ocprYGW6CEM1ZCYJOroSWNkN4y1TaAH6aNVkDkw==",
  fileSigB64: "qn+HOi/TeAVyqLQSK1yK1hYLIO9bGhTHx1Co8cUjG1VYe8Ezm/FlooMszr/VeVhujJrvGpk6h9S6VCvHsquNDQ==",
  sigBinB64: "RUQBAgMEBQYHCKp/hzov03gFcqi0EitcitYWCyDvWxoUx8dQqPHFIxtVWHvBM5vxZaKDLM6/1XlYboya7xqZOofUulQrx7KrjQ0=",
  globalSigB64: "bxjridIwS3Z1elogGhCYQ6ExEzbsVG7BFm7exwounfeKD1miJDmNAbM2/Nzwn4Tbu4wDK7W+Jdrkw5xOZjRICQ==",
  untrustedComment: "signature from vector-provider for bucket asxz-r2 (nscl/v0.11)",
  trustedComment: "namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2",
  minisig:
    "untrusted comment: signature from vector-provider for bucket asxz-r2 (nscl/v0.11)\n" +
    "RUQBAgMEBQYHCKp/hzov03gFcqi0EitcitYWCyDvWxoUx8dQqPHFIxtVWHvBM5vxZaKDLM6/1XlYboya7xqZOofUulQrx7KrjQ0=\n" +
    "trusted comment: namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2\n" +
    "bxjridIwS3Z1elogGhCYQ6ExEzbsVG7BFm7exwounfeKD1miJDmNAbM2/Nzwn4Tbu4wDK7W+Jdrkw5xOZjRICQ==\n",
} as const;

describe("fixed signing vector (independent implementation)", () => {
  it("derives the same secret-key layout, checksum and public key", () => {
    const raw = Buffer.from(VECTOR.privateKeyB64, "base64");
    expect(raw.length).toBe(158);
    expect(raw.subarray(0, 2).toString("latin1")).toBe("Ed");
    expect([...raw.subarray(2, 4)]).toEqual([0, 0]);
    expect(raw.subarray(4, 6).toString("latin1")).toBe("B2");
    expect([...raw.subarray(6, 54)]).toEqual(new Array(48).fill(0));
    expect([...raw.subarray(54, 62)]).toEqual([...VECTOR.keynum]);
    const seed = Buffer.from(VECTOR.seedB64, "base64");
    const keyPair = nacl.sign.keyPair.fromSeed(new Uint8Array(seed));
    expect(raw.subarray(62, 94)).toEqual(seed);
    expect(raw.subarray(94, 126)).toEqual(Buffer.from(keyPair.publicKey));
    const publicKeyString = b64(
      Buffer.concat([Buffer.from("Ed", "latin1"), Buffer.from(VECTOR.keynum), Buffer.from(keyPair.publicKey)]),
    );
    expect(publicKeyString).toBe(VECTOR.publicKeyString);
    const checksum = blake2b(
      new Uint8Array([...raw.subarray(0, 2), ...raw.subarray(54, 126)]),
      undefined,
      32,
    );
    expect(Buffer.from(raw.subarray(126, 158)).toString("hex")).toBe(Buffer.from(checksum).toString("hex"));

    // The independent Ed25519 + BLAKE2b-512 computation matches the recorded values.
    const message = utf8(VECTOR.message);
    expect(message.length).toBe(Buffer.byteLength(VECTOR.message));
    const prehash = blake2b(message, undefined, 64);
    expect(b64(prehash)).toBe(VECTOR.prehashB64);
    const fileSig = nacl.sign.detached(prehash, keyPair.secretKey);
    expect(b64(fileSig)).toBe(VECTOR.fileSigB64);
    const globalSig = nacl.sign.detached(
      Buffer.concat([Buffer.from(fileSig), Buffer.from(VECTOR.trustedComment, "utf8")]),
      keyPair.secretKey,
    );
    expect(b64(globalSig)).toBe(VECTOR.globalSigB64);
  });

  it("signMinisig reproduces the fixed vector byte for byte", () => {
    const key = parseMinisignSecretKey(VECTOR.privateKeyB64, VECTOR.publicKeyString);
    expect(key.publicKeyString).toBe(VECTOR.publicKeyString);
    expect(bytesToHex(key.keyId)).toBe("0102030405060708");
    const produced = signMinisig(key, utf8(VECTOR.message), {
      generatedBy: "vector-provider",
      namespace: "minecraft",
      bucket: "asxz-r2",
      protocol: "v011",
      filetype: "nscl/v0.11",
      revision: 7,
      utcDate: "2026-12-22T10:00:00Z",
    });
    expect(produced).toBe(VECTOR.minisig);
    const lines = produced.split("\n");
    expect(lines[1]).toBe(VECTOR.sigBinB64);
    expect(lines[3]).toBe(VECTOR.globalSigB64);
    expect(b64(blake2b(utf8(VECTOR.message), undefined, 64))).toBe(VECTOR.prehashB64);
  });

  it("verifyMinisig accepts the fixed vector and reports its metadata", () => {
    const verified = verifyMinisig(VECTOR.publicKeyString, utf8(VECTOR.message), VECTOR.minisig);
    expect(verified).toEqual({
      untrustedComment: VECTOR.untrustedComment,
      trustedComment: VECTOR.trustedComment,
      keyIdHex: "0102030405060708",
      algorithm: "ED",
    });
  });
});
