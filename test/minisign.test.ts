import { beforeEach, describe, expect, it } from "vitest";
import nacl from "tweetnacl";
import { blake2b } from "blakejs";
import {
  MinisignKeyError,
  MinisignVerifyError,
  buildTrustedComment,
  buildUntrustedComment,
  clearSigningKeyCache,
  getSigningKey,
  isValidMinisignPublicKey,
  parseMinisignSecretKey,
  signMinisig,
  verifyMinisig,
  type SignParams,
  type SigningKey,
} from "../src/minisign";
import {
  ConfigError,
  normalizeR2Prefix,
  parseR2Bindings,
  readConfig,
} from "../src/config";
import { pointerKeys, publishClaimOf, publishInProgressError } from "../src/publish";
import { decodeBase64Strict, encodeBase64 } from "../src/base64";
import { bytesToHex, concatBytes, hexToBytes, isSingleLine, timingSafeEqualBytes, utf8Decode, utf8Encode } from "../src/hex";
import { isoFromMs, parseRfc3339 } from "../src/time";
import type { Env } from "../src/types";
import { TEST_KEY, TEST_KEY_2 } from "./helpers/env";

const utf8 = (text: string) => new TextEncoder().encode(text);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64");
const envOf = (vars: Record<string, string> = {}): Env => vars as unknown as Env;

function rawCopy(mutate?: (raw: Uint8Array) => void): Uint8Array {
  const raw = Uint8Array.from(TEST_KEY.raw);
  mutate?.(raw);
  return raw;
}

/** Recompute the minisign secret-key checksum after tampering with the payload. */
function withChecksum(raw: Uint8Array): Uint8Array {
  const copy = Uint8Array.from(raw);
  copy.set(blake2b(Uint8Array.from([...copy.subarray(0, 2), ...copy.subarray(54, 126)]), undefined, 32), 126);
  return copy;
}

describe("parseMinisignSecretKey", () => {
  it("parses bare base64 and full unencrypted key files (LF, CRLF, trailing newline)", () => {
    const bare = parseMinisignSecretKey(TEST_KEY.privateKeyB64, TEST_KEY.publicKeyString);
    const file = `untrusted comment: minisign encrypted secret key\n${TEST_KEY.privateKeyB64}\n`;
    const crlf = `untrusted comment: minisign encrypted secret key\r\n${TEST_KEY.privateKeyB64}\r\n\r\n`;
    const trimmed = `  ${TEST_KEY.privateKeyB64}  `;
    for (const material of [file, crlf, trimmed]) {
      const parsed = parseMinisignSecretKey(material, `  ${TEST_KEY.publicKeyString}  `);
      expect(parsed.publicKeyString).toBe(bare.publicKeyString);
      expect(bytesToHex(parsed.keyId)).toBe(bytesToHex(bare.keyId));
      expect(bytesToHex(parsed.secretKey)).toBe(bytesToHex(bare.secretKey));
    }
    expect(bare.publicKeyString).toBe(TEST_KEY.publicKeyString);
    expect(bytesToHex(bare.keyId)).toBe("1122334455667788");
    expect(bytesToHex(bare.secretKey)).toBe(bytesToHex(TEST_KEY.keyPair.secretKey));
    expect(bytesToHex(bare.publicKey)).toBe(bytesToHex(TEST_KEY.keyPair.publicKey));
  });

  it.each([
    ["", /exactly one base64 payload/],
    ["untrusted comment: only a comment\n", /exactly one base64 payload/],
    [`${TEST_KEY.privateKeyB64}\n${TEST_KEY.privateKeyB64}\n`, /exactly one base64 payload/],
    ["@@not-base64@@", /not valid standard base64/],
    [b64(TEST_KEY.raw.subarray(0, 157)), /must decode to 158 bytes, got 157/],
    [b64(rawCopy((raw) => (raw[1] = 0x65))), /algorithm is not Ed/],
    [b64(rawCopy((raw) => (raw[2] = 0x53))), /passphrase-encrypted/],
    [b64(rawCopy((raw) => (raw[3] = 0x01))), /passphrase-encrypted/],
    [b64(rawCopy((raw) => (raw[5] = 0x33))), /checksum algorithm is not B2/],
    [b64(rawCopy((raw) => (raw[126] ^= 1))), /checksum mismatch/],
    [b64(withChecksum(rawCopy((raw) => (raw[94] ^= 1)))), /embedded public key does not match its seed/],
    [b64(withChecksum(rawCopy((raw) => (raw[62] ^= 1)))), /embedded public key does not match its seed/],
  ])("rejects malformed secret key material (%#)", (material, pattern) => {
    expect(() => parseMinisignSecretKey(material, TEST_KEY.publicKeyString)).toThrow(MinisignKeyError);
    expect(() => parseMinisignSecretKey(material, TEST_KEY.publicKeyString)).toThrow(pattern);
  });

  it("rejects a missing pinned key and a key that does not match the pinned one", () => {
    expect(() => parseMinisignSecretKey(TEST_KEY.privateKeyB64, "")).toThrow(/MINISIGN_PUBLIC_KEY is not configured/);
    expect(() => parseMinisignSecretKey(TEST_KEY.privateKeyB64, TEST_KEY_2.publicKeyString)).toThrow(
      /does not match the pinned MINISIGN_PUBLIC_KEY/,
    );
    // Without a pin, the embedded public key is trusted (and must still match its seed).
    expect(parseMinisignSecretKey(TEST_KEY.privateKeyB64, TEST_KEY.publicKeyString).publicKeyString).toBe(
      TEST_KEY.publicKeyString,
    );
  });
});

describe("getSigningKey", () => {
  beforeEach(() => {
    clearSigningKeyCache();
  });

  it("reports missing configuration", () => {
    expect(getSigningKey("", TEST_KEY.privateKeyB64)).toEqual({
      ok: false,
      error: "MINISIGN_PUBLIC_KEY is not configured",
    });
    expect(getSigningKey(TEST_KEY.publicKeyString, "")).toEqual({
      ok: false,
      error: "MINISIGN_PRIVATE_KEY is not configured",
    });
    expect(getSigningKey(TEST_KEY.publicKeyString, "   ")).toEqual({
      ok: false,
      error: "MINISIGN_PRIVATE_KEY is not configured",
    });
  });

  it("parses and caches successful keys", () => {
    const first = getSigningKey(TEST_KEY.publicKeyString, TEST_KEY.privateKeyB64);
    expect(first.ok).toBe(true);
    expect(first.key?.publicKeyString).toBe(TEST_KEY.publicKeyString);
    expect(getSigningKey(TEST_KEY.publicKeyString, TEST_KEY.privateKeyB64)).toBe(first);
    const second = getSigningKey(TEST_KEY_2.publicKeyString, TEST_KEY_2.privateKeyB64);
    expect(second.ok).toBe(true);
    expect(bytesToHex(second.key!.keyId)).toBe("aabbccddeeff0102");
    expect(second).not.toBe(first);
    expect(getSigningKey(TEST_KEY.publicKeyString, TEST_KEY.privateKeyB64)).toBe(first);
    clearSigningKeyCache();
    const again = getSigningKey(TEST_KEY.publicKeyString, TEST_KEY.privateKeyB64);
    expect(again.ok).toBe(true);
    expect(again).not.toBe(first);
  });

  it("caches failures and never leaks key material in the error", () => {
    const bad = getSigningKey(TEST_KEY.publicKeyString, TEST_KEY_2.privateKeyB64);
    expect(bad.ok).toBe(false);
    expect(bad.error).toMatch(/does not match the pinned MINISIGN_PUBLIC_KEY/);
    expect(getSigningKey(TEST_KEY.publicKeyString, TEST_KEY_2.privateKeyB64)).toBe(bad);
    expect(bad.error).not.toContain(TEST_KEY_2.privateKeyB64);
    expect(bad.error).not.toContain(TEST_KEY_2.privateKeyB64.slice(0, 24));
    expect(bad.error).not.toContain(TEST_KEY_2.publicKeyString.slice(0, 24));
  });
});

describe("comments and signMinisig", () => {
  const params: SignParams = {
    generatedBy: "test-provider",
    namespace: "minecraft",
    bucket: "asxz-r2",
    protocol: "v011",
    filetype: "nscl/v0.11",
    revision: 7,
    utcDate: "2026-12-22T10:00:00Z",
  };
  let key: SigningKey;

  beforeEach(() => {
    clearSigningKeyCache();
    const result = getSigningKey(TEST_KEY.publicKeyString, TEST_KEY.privateKeyB64);
    if (!result.ok || !result.key) throw new Error("test key failed to load");
    key = result.key;
  });

  it("builds the exact comment strings", () => {
    expect(buildUntrustedComment("test-provider", "asxz-r2", "nscl/v0.11")).toBe(
      "signature from test-provider for bucket asxz-r2 (nscl/v0.11)",
    );
    expect(buildTrustedComment("minecraft", 7, "2026-12-22T10:00:00Z", "v011", "asxz-r2")).toBe(
      "namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2",
    );
  });

  it("produces deterministic 4-line signatures over exact bytes", () => {
    const message = utf8('{"a":1}');
    const first = signMinisig(key, message, params);
    expect(signMinisig(key, message, params)).toBe(first);
    const lines = first.split("\n");
    expect(lines).toHaveLength(5);
    expect(lines[4]).toBe("");
    expect(lines[0]).toBe("untrusted comment: signature from test-provider for bucket asxz-r2 (nscl/v0.11)");
    expect(lines[2]).toBe(
      "trusted comment: namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2",
    );
    const sigBin = Buffer.from(lines[1]!, "base64");
    expect(sigBin.length).toBe(74);
    expect(sigBin.subarray(0, 2).toString("latin1")).toBe("ED");
    expect(sigBin.subarray(2, 10).toString("hex")).toBe("1122334455667788");
    // Independent verification against the BLAKE2b-512 prehash.
    expect(nacl.sign.detached.verify(blake2b(message, undefined, 64), sigBin.subarray(10), key.publicKey)).toBe(true);
    expect(verifyMinisig(TEST_KEY.publicKeyString, message, first).trustedComment).toBe(
      "namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2",
    );
    const different = signMinisig(key, utf8('{"a":1} '), params);
    expect(different).not.toBe(first);
    // Whitespace/pretty-printing changes bytes and therefore the signature.
    expect(signMinisig(key, utf8('{"a": 1}'), params)).not.toBe(first);
  });

  it.each([
    ["generatedBy", "generatedBy", "a\nb"],
    ["generatedBy", "generatedBy", "a\rb"],
    ["namespace", "namespace", "a\nb"],
    ["bucket", "bucket", "a\rb"],
    ["protocol", "protocol", "a\nb"],
    ["filetype", "filetype", "a\nb"],
    ["utcDate", "date", "2026-12-22T10:00:00Z\n"],
  ] as const)("rejects multi-line %s", (prop, label, value) => {
    const broken = { ...params, [prop]: value };
    expect(() => signMinisig(key, utf8("x"), broken as SignParams)).toThrow(MinisignKeyError);
    expect(() => signMinisig(key, utf8("x"), broken as SignParams)).toThrow(`${label} must be a single line`);
  });
});

describe("verifyMinisig", () => {
  let key: SigningKey;

  beforeEach(() => {
    clearSigningKeyCache();
    const result = getSigningKey(TEST_KEY.publicKeyString, TEST_KEY.privateKeyB64);
    if (!result.ok || !result.key) throw new Error("test key failed to load");
    key = result.key;
  });

  function signed(message: Uint8Array = utf8("hello")): string {
    return signMinisig(key, message, {
      generatedBy: "test-provider",
      namespace: "minecraft",
      bucket: "asxz-r2",
      protocol: "v011",
      filetype: "nscl/v0.11",
      revision: 7,
      utcDate: "2026-12-22T10:00:00Z",
    });
  }

  it("tolerates CRLF and trailing newlines and reports metadata", () => {
    const message = utf8("hello");
    const canonical = signed(message);
    const variants = [
      canonical.replace(/\n/g, "\r\n"),
      canonical.replace(/\n$/, ""),
      `${canonical}\n\n`,
      canonical.replace(/\n/g, "\r\n").replace(/\r\n$/, ""),
    ];
    for (const variant of variants) {
      const verified = verifyMinisig(TEST_KEY.publicKeyString, message, variant);
      expect(verified).toEqual({
        untrustedComment: "signature from test-provider for bucket asxz-r2 (nscl/v0.11)",
        trustedComment: "namespace:minecraft revision:7 date:2026-12-22T10:00:00Z protocol:v011 bucket:asxz-r2",
        keyIdHex: "1122334455667788",
        algorithm: "ED",
      });
    }
  });

  it("accepts legacy Ed signatures over the raw message", () => {
    const message = utf8("legacy message");
    const fileSig = nacl.sign.detached(message, key.secretKey);
    const trusted = "legacy trusted comment";
    const sigBin = concatBytes(Uint8Array.from([0x45, 0x64]), key.keyId, fileSig);
    const globalSig = nacl.sign.detached(concatBytes(fileSig, utf8Encode(trusted)), key.secretKey);
    const minisig = `untrusted comment: legacy untrusted\n${b64(sigBin)}\ntrusted comment: ${trusted}\n${b64(globalSig)}\n`;
    const verified = verifyMinisig(TEST_KEY.publicKeyString, message, minisig);
    expect(verified.algorithm).toBe("Ed");
    expect(verified.untrustedComment).toBe("legacy untrusted");
    expect(verified.trustedComment).toBe(trusted);
  });

  describe("rejections", () => {
    const message = utf8("hello");
    const canonical = () => signed(message);
    const linesOf = (minisig: string) => minisig.replace(/\n$/, "").split("\n");
    function format(lines: string[]): string {
      return `${lines.join("\n")}\n`;
    }
    function withSignBinary(mutate: (bin: Buffer) => void): string {
      const lines = linesOf(canonical());
      const bin = Buffer.from(lines[1]!, "base64");
      mutate(bin);
      lines[1] = bin.toString("base64");
      return format(lines);
    }

    it.each([
      ["", "invalid minisign public key"],
      ["not base64", "invalid minisign public key"],
      [b64(Uint8Array.from({ length: 42 })), "invalid minisign public key"],
      [b64(Uint8Array.from([0x58, 0x58, ...TEST_KEY.raw.subarray(54, 94)])), "invalid minisign public key"],
    ])("rejects invalid public key %#", (publicKey, pattern) => {
      expect(() => verifyMinisig(publicKey, message, canonical())).toThrow(MinisignVerifyError);
      expect(() => verifyMinisig(publicKey, message, canonical())).toThrow(pattern);
    });

    it("rejects structural problems", () => {
      const lines = linesOf(canonical());
      const cases: Array<[string, RegExp]> = [
        [format(lines.slice(0, 3)), /expected 4 lines, got 3/],
        [format([`${lines[0]}`, lines[1]!, lines[2]!, lines[3]!, "extra"]), /expected 4 lines, got 5/],
        [format([`signature from test-provider`, lines[1]!, lines[2]!, lines[3]!]), /missing untrusted comment header/],
        [format([lines[0]!, "@@@", lines[2]!, lines[3]!]), /signature line is not valid base64/],
        [withSignBinary((bin) => bin[0] = 0x58), /invalid signature algorithm/],
        [withSignBinary((bin) => bin[1] = 0x63), /invalid signature algorithm/],
        [format([lines[0]!, lines[1]!, "not a trusted comment", lines[3]!]), /missing trusted comment line/],
        [format([lines[0]!, lines[1]!, lines[2]!, "AAAA"]), /invalid global signature line/],
        [format([lines[0]!, lines[1]!, lines[2]!, "@@@"]), /invalid global signature line/],
      ];
      for (const [minisig, pattern] of cases) {
        expect(() => verifyMinisig(TEST_KEY.publicKeyString, message, minisig)).toThrow(MinisignVerifyError);
        expect(() => verifyMinisig(TEST_KEY.publicKeyString, message, minisig)).toThrow(pattern);
      }
    });

    it("rejects bad key ids, tampered messages and tampered comments", () => {
      expect(() => verifyMinisig(TEST_KEY_2.publicKeyString, message, canonical())).toThrow(/key ID mismatch/);
      expect(() => verifyMinisig(TEST_KEY.publicKeyString, utf8("hello!"), canonical())).toThrow(
        /file signature verification failed/,
      );
      const lines = linesOf(canonical());
      const tamperedTrusted = format([lines[0]!, lines[1]!, `${lines[2]} x`, lines[3]!]);
      expect(() => verifyMinisig(TEST_KEY.publicKeyString, message, tamperedTrusted)).toThrow(
        /trusted comment global signature verification failed/,
      );
      const tamperedGlobalBytes = Buffer.from(lines[3]!, "base64");
      tamperedGlobalBytes[0] = tamperedGlobalBytes[0]! ^ 1;
      const tamperedGlobalSig = format([lines[0]!, lines[1]!, lines[2]!, tamperedGlobalBytes.toString("base64")]);
      expect(() => verifyMinisig(TEST_KEY.publicKeyString, message, tamperedGlobalSig)).toThrow(
        /trusted comment global signature verification failed/,
      );
      // Changing the untrusted comment does not affect verification (it is not signed), and is still returned.
      const changedUntrusted = format(["untrusted comment: whatever", lines[1]!, lines[2]!, lines[3]!]);
      expect(verifyMinisig(TEST_KEY.publicKeyString, message, changedUntrusted).untrustedComment).toBe("whatever");
    });
  });
});

describe("parseRfc3339 / isoFromMs", () => {
  it.each([
    ["2026-12-22T10:00:00Z", Date.parse("2026-12-22T10:00:00Z"), "2026-12-22T10:00:00Z"],
    ["2026-12-22t10:00:00z", Date.parse("2026-12-22T10:00:00Z"), "2026-12-22T10:00:00Z"],
    ["2026-12-22T18:00:00+08:00", Date.parse("2026-12-22T10:00:00Z"), "2026-12-22T10:00:00Z"],
    ["2026-12-22T05:00:00-05:00", Date.parse("2026-12-22T10:00:00Z"), "2026-12-22T10:00:00Z"],
    ["2026-12-22T10:00:00.5Z", Date.parse("2026-12-22T10:00:00.500Z"), "2026-12-22T10:00:00Z"],
    ["2026-12-22T10:00:00.123456Z", Date.parse("2026-12-22T10:00:00.123Z"), "2026-12-22T10:00:00Z"],
    ["2026-12-22T10:00:00.999999999Z", Date.parse("2026-12-22T10:00:00.999Z"), "2026-12-22T10:00:00Z"],
    // Offset is applied before truncation, so the date can roll over.
    ["2026-12-22T23:59:59.999-01:00", Date.parse("2026-12-23T00:59:59.999Z"), "2026-12-23T00:59:59Z"],
    ["2024-02-29T00:00:00Z", Date.parse("2024-02-29T00:00:00Z"), "2024-02-29T00:00:00Z"],
    ["2000-02-29T12:30:00+00:00", Date.parse("2000-02-29T12:30:00Z"), "2000-02-29T12:30:00Z"],
    ["1970-01-01T00:00:00Z", 0, "1970-01-01T00:00:00Z"],
  ])("parses %s", (input, epochMs, utcDate) => {
    expect(parseRfc3339(input)).toEqual({ epochMs, utcDate });
  });

  it.each([
    "",
    "not a date",
    "2026-12-22T10:00:00",
    "2026-12-22 10:00:00Z",
    "2026-12-22T10:00:00Z ",
    " 2026-12-22T10:00:00Z",
    "2026-12-22T24:00:00Z",
    "2026-12-22T10:60:00Z",
    "2026-12-22T10:00:60Z",
    "2026-13-22T10:00:00Z",
    "2026-00-22T10:00:00Z",
    "2026-12-00T10:00:00Z",
    "2026-12-32T10:00:00Z",
    "2026-02-29T00:00:00Z",
    "1900-02-29T00:00:00Z",
    "2026-04-31T10:00:00Z",
    "2026-12-22T10:00:00+24:00",
    "2026-12-22T10:00:00+00:60",
    "2026-12-22T10:00:00+0800",
    "2026-12-22T10:00:00+08:0",
    "2026-12-22T10:00:00.Z",
    "2026-12-22T10:00:00.12.3Z",
    "2026-12-22T10:00:00ZZ",
    "+2026-12-22T10:00:00Z",
  ])("rejects %j", (input) => {
    expect(parseRfc3339(input)).toBeNull();
  });

  it("formats ISO timestamps", () => {
    expect(isoFromMs(0)).toBe("1970-01-01T00:00:00.000Z");
    expect(isoFromMs(Date.parse("2026-12-22T10:00:00.123Z"))).toBe("2026-12-22T10:00:00.123Z");
  });
});

describe("config parsing", () => {
  it("normalizes prefixes", () => {
    expect(normalizeR2Prefix("")).toBe("");
    expect(normalizeR2Prefix("/")).toBe("");
    expect(normalizeR2Prefix("  /flux/  ")).toBe("flux");
    expect(normalizeR2Prefix("flux")).toBe("flux");
    expect(normalizeR2Prefix("/a/b/c/")).toBe("a/b/c");
  });

  it("parses R2_BINDINGS and defaults to an empty map", () => {
    expect({ ...parseR2Bindings(undefined) }).toEqual({});
    expect({ ...parseR2Bindings("") }).toEqual({});
    expect({ ...parseR2Bindings("   ") }).toEqual({});
    expect({ ...parseR2Bindings('{"asxz-r2":{"binding":"MANIFESTS"}}') }).toEqual({
      "asxz-r2": { binding: "MANIFESTS", prefix: "" },
    });
    expect({
      ...parseR2Bindings(
        '{"asxz-r2":{"binding":"MANIFESTS","prefix":"/flux/"},"backup-r2":{"binding":"MANIFESTS_BACKUP","prefix":"/"},"s3":{"binding":"_b2","prefix":"a/b"}}',
      ),
    }).toEqual({
      "asxz-r2": { binding: "MANIFESTS", prefix: "flux" },
      "backup-r2": { binding: "MANIFESTS_BACKUP", prefix: "" },
      s3: { binding: "_b2", prefix: "a/b" },
    });
  });

  it.each([
    ["not json", /must be a valid JSON object/],
    ["[]", /must be a JSON object mapping bucket names/],
    ["null", /must be a JSON object mapping bucket names/],
    ["42", /must be a JSON object mapping bucket names/],
    ['{"Bad_Name":{"binding":"M"}}', /invalid bucket name: "Bad_Name"/],
    ['{"-bad":{"binding":"M"}}', /invalid bucket name: "-bad"/],
    ['{"a.b":{"binding":"M"}}', /invalid bucket name: "a.b"/],
    ['{"ok":null}', /must be an object with "binding"/],
    ['{"ok":[]}', /must be an object with "binding"/],
    ['{"ok":"M"}', /must be an object with "binding"/],
    ['{"ok":{"binding":"M","extra":1}}', /unknown field "extra"/],
    ['{"ok":{}}', /binding must be a Worker binding name/],
    ['{"ok":{"binding":"1M"}}', /binding must be a Worker binding name/],
    ['{"ok":{"binding":"M-X"}}', /binding must be a Worker binding name/],
    ['{"ok":{"binding":"M X"}}', /binding must be a Worker binding name/],
    ['{"ok":{"binding":"M","prefix":5}}', /prefix must be a string/],
    ['{"ok":{"binding":"M","prefix":"a\\u0001b"}}', /must not contain control characters/],
    ['{"ok":{"binding":"M","prefix":"a/./b"}}', /empty or relative path segment/],
    ['{"ok":{"binding":"M","prefix":"a/../b"}}', /empty or relative path segment/],
    ['{"ok":{"binding":"M","prefix":"a//b"}}', /empty or relative path segment/],
  ])("rejects malformed R2_BINDINGS %#", (raw, pattern) => {
    expect(() => parseR2Bindings(raw)).toThrow(ConfigError);
    expect(() => parseR2Bindings(raw)).toThrow(pattern);
  });

  it("derives defaults when env vars are absent", () => {
    const config = readConfig(envOf());
    expect(config).toEqual({
      leaseTtlSeconds: 900,
      heartbeatIntervalSeconds: 180,
      maxClockSkewSeconds: 900,
      allowedProtocols: ["v012"],
      maxItems: 16,
      maxNsclBytes: 8 * 1024 * 1024,
      minisignPublicKey: "",
      bootstrapRefreshSeconds: 86400,
      r2Bindings: {},
      assetGcMode: "dry-run",
    });
  });

  it("reads explicit env values", () => {
    const config = readConfig(envOf({
      LEASE_TTL_SECONDS: " 60 ",
      HEARTBEAT_INTERVAL_SECONDS: "30",
      MAX_CLOCK_SKEW_SECONDS: "120",
      ALLOWED_PROTOCOLS: " v010 , v012 , ",
      MAX_ITEMS: "4",
      MAX_NSCL_BYTES: "1024",
      MINISIGN_PUBLIC_KEY: `  ${TEST_KEY.publicKeyString}  `,
      BOOTSTRAP_REFRESH_SECONDS: " 120 ",
      R2_BINDINGS: '{"asxz-r2":{"binding":"MANIFESTS","prefix":"flux"}}',
    }));
    expect(config).toEqual({
      leaseTtlSeconds: 60,
      heartbeatIntervalSeconds: 30,
      maxClockSkewSeconds: 120,
      allowedProtocols: ["v010", "v012"],
      maxItems: 4,
      maxNsclBytes: 1024,
      minisignPublicKey: TEST_KEY.publicKeyString,
      bootstrapRefreshSeconds: 120,
      r2Bindings: { "asxz-r2": { binding: "MANIFESTS", prefix: "flux" } },
      assetGcMode: "dry-run",
    });
  });

  it.each([
    [{ ALLOWED_PROTOCOLS: "" }, /at least one protocol/],
    [{ ALLOWED_PROTOCOLS: " , " }, /at least one protocol/],
    [{ LEASE_TTL_SECONDS: "0" }, /LEASE_TTL_SECONDS must be a positive integer/],
    [{ LEASE_TTL_SECONDS: "-5" }, /LEASE_TTL_SECONDS must be a positive integer/],
    [{ LEASE_TTL_SECONDS: "1.5" }, /LEASE_TTL_SECONDS must be a positive integer/],
    [{ LEASE_TTL_SECONDS: "abc" }, /LEASE_TTL_SECONDS must be a positive integer/],
    [{ HEARTBEAT_INTERVAL_SECONDS: "1e3" }, /HEARTBEAT_INTERVAL_SECONDS must be a positive integer/],
    [{ MAX_CLOCK_SKEW_SECONDS: "9007199254740993" }, /MAX_CLOCK_SKEW_SECONDS must be a positive integer/],
    [{ MAX_ITEMS: "0" }, /MAX_ITEMS must be a positive integer/],
    [{ BOOTSTRAP_REFRESH_SECONDS: "0" }, /BOOTSTRAP_REFRESH_SECONDS must be a positive integer/],
    [{ BOOTSTRAP_REFRESH_SECONDS: "-1" }, /BOOTSTRAP_REFRESH_SECONDS must be a positive integer/],
    [{ BOOTSTRAP_REFRESH_SECONDS: "1.5" }, /BOOTSTRAP_REFRESH_SECONDS must be a positive integer/],
    [{ BOOTSTRAP_REFRESH_SECONDS: "abc" }, /BOOTSTRAP_REFRESH_SECONDS must be a positive integer/],
    [{ R2_BINDINGS: "{" }, /R2_BINDINGS must be a valid JSON object/],
  ])("rejects invalid env %#", (env, pattern) => {
    expect(() => readConfig(envOf(env as Record<string, string>))).toThrow(ConfigError);
    expect(() => readConfig(envOf(env as Record<string, string>))).toThrow(pattern);
  });

  it("treats empty positive-int strings as unset", () => {
    expect(readConfig(envOf({ LEASE_TTL_SECONDS: "  " })).leaseTtlSeconds).toBe(900);
  });
});

describe("pointerKeys and publish claims", () => {
  const binding = { binding: "MANIFESTS", prefix: "" };

  it("computes legacy and revisioned pointer keys", () => {
    expect(pointerKeys(binding, "v011", "minecraft", 7)).toEqual({
      manifestKey: "v011/minecraft/latest.json",
      signatureKey: "v011/minecraft/latest.json.minisig",
    });
    expect(pointerKeys({ binding: "MANIFESTS", prefix: "flux" }, "v010", "minecraft", 3)).toEqual({
      manifestKey: "flux/v010/minecraft/latest.json",
      signatureKey: "flux/v010/minecraft/latest.json.minisig",
    });
    expect(pointerKeys(binding, "v012", "minecraft", 12)).toEqual({
      manifestKey: "v012/minecraft/latest.json",
      signatureKey: "v012/minecraft/latest.json.12.minisig",
    });
  });

  it("normalizes publication claims", () => {
    expect(
      publishClaimOf({ publish_claim_lease_id: null, publish_claim_revision: null, publish_claim_at: null }),
    ).toBeNull();
    expect(
      publishClaimOf({
        publish_claim_lease_id: "lease-1",
        publish_claim_revision: 7,
        publish_claim_at: Date.parse("2026-12-22T10:00:00.000Z"),
      }),
    ).toEqual({ leaseId: "lease-1", revision: 7, claimedAt: "2026-12-22T10:00:00.000Z" });
    const error = publishInProgressError({ leaseId: "lease-1", revision: 7, claimedAt: "2026-12-22T10:00:00.000Z" });
    expect(error.status).toBe(409);
    expect(error.code).toBe("publish_in_progress");
    expect(error.details).toEqual({ leaseId: "lease-1", revision: 7, claimedAt: "2026-12-22T10:00:00.000Z" });
  });
});

describe("base64 and hex helpers", () => {
  it("strictly validates standard base64", () => {
    expect(decodeBase64Strict("")).toEqual(new Uint8Array(0));
    expect(decodeBase64Strict("aGVsbG8=")).toEqual(utf8("hello"));
    expect(decodeBase64Strict("aGVsbG8")).toBeNull(); // missing padding
    expect(decodeBase64Strict("aGVsbG8==")).toBeNull(); // over-padded
    expect(decodeBase64Strict("aGVs bG8=")).toBeNull(); // whitespace
    expect(decodeBase64Strict("aGVsbG8-")).toBeNull(); // base64url
    expect(decodeBase64Strict("A")).toBeNull();
    expect(encodeBase64(utf8("hello"))).toBe("aGVsbG8=");
    expect(encodeBase64(new Uint8Array(0))).toBe("");
  });

  it("handles hex, concat, comparisons and UTF-8", () => {
    expect(bytesToHex(Uint8Array.from([0, 1, 0xab, 0xff]))).toBe("0001abff");
    expect(hexToBytes("0001ABff")).toEqual(Uint8Array.from([0, 1, 0xab, 0xff]));
    expect(hexToBytes("0")).toBeNull();
    expect(hexToBytes("zz")).toBeNull();
    expect(hexToBytes("")).toEqual(new Uint8Array(0));
    expect(timingSafeEqualBytes(Uint8Array.from([1, 2]), Uint8Array.from([1, 2]))).toBe(true);
    expect(timingSafeEqualBytes(Uint8Array.from([1, 2]), Uint8Array.from([1, 3]))).toBe(false);
    expect(timingSafeEqualBytes(Uint8Array.from([1, 2]), Uint8Array.from([1, 2, 3]))).toBe(false);
    expect(concatBytes(Uint8Array.from([1]), new Uint8Array(0), Uint8Array.from([2, 3]))).toEqual(
      Uint8Array.from([1, 2, 3]),
    );
    // Lenient decoding replaces invalid bytes instead of throwing (mirrors Go's encoding/json).
    expect(utf8Decode(Uint8Array.from([0x61, 0xff, 0x62]))).toBe("a\uFFFDb");
    expect(utf8Decode(utf8Encode("磁通"))).toBe("磁通");
    expect(isSingleLine("abc")).toBe(true);
    expect(isSingleLine("")).toBe(true);
    expect(isSingleLine("a\nb")).toBe(false);
    expect(isSingleLine("a\rb")).toBe(false);
  });

  it("validates public keys", () => {
    expect(isValidMinisignPublicKey(TEST_KEY.publicKeyString)).toBe(true);
    expect(isValidMinisignPublicKey(` ${TEST_KEY.publicKeyString} `)).toBe(true);
    expect(isValidMinisignPublicKey("")).toBe(false);
    expect(isValidMinisignPublicKey("abc")).toBe(false);
    expect(isValidMinisignPublicKey(b64(new Uint8Array(41)))).toBe(false);
    expect(isValidMinisignPublicKey(b64(new Uint8Array(42)))).toBe(false); // must start with "Ed"
  });
});
