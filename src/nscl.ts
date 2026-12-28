import { decodeBase64Strict } from "./base64";
import { PROTOCOL_FILETYPES, usesRevisionedSignatures, type Config } from "./config";
import { ApiError } from "./errors";
import { isPlainObject } from "./http";
import { utf8Decode } from "./hex";
import { validateV012Manifest, validateV012Revision } from "./nscl_v012";
import { parseRfc3339 } from "./time";

/**
 * Shared NSCL validation for /v1/sign and /v1/locks/complete. The exact decoded
 * bytes are parsed only to validate them; signatures and R2 writes always use
 * the original bytes, never a re-serialization.
 */
export interface NsclValidationContext {
  config: Config;
  machine: { namespace: string; generatedBy: string };
  /** Expected revision (the lease revision). */
  revision: number;
  nowMs: number;
  /** Sign enforces MAX_CLOCK_SKEW_SECONDS; complete does not (uploads may take time). */
  enforceClockSkew: boolean;
}

export interface DecodedNscl {
  filetype: string;
  bytes: Uint8Array;
  /** UTC date formatted YYYY-MM-DDTHH:MM:SSZ (fractional seconds truncated). */
  utcDate: string;
}

export interface NsclItemBase {
  index: number;
  bucket: string;
  protocol: string;
}

export function expectedFiletype(protocol: string): string | undefined {
  return PROTOCOL_FILETYPES[protocol];
}

function invalidNscl(base: NsclItemBase, field: string, reason: string): ApiError {
  return new ApiError(400, "invalid_nscl", `NSCL ${field} is invalid: ${reason}`, {
    index: base.index,
    bucket: base.bucket,
    protocol: base.protocol,
    field,
    reason,
  });
}

function requireNscStringField(doc: Record<string, unknown>, field: string, base: NsclItemBase): string {
  const value = doc[field];
  if (typeof value !== "string") throw invalidNscl(base, field, "must be a string");
  return value;
}

function requireNscIntegerField(doc: Record<string, unknown>, field: string, base: NsclItemBase): number {
  const value = doc[field];
  if (typeof value !== "number" || !Number.isInteger(value) || !Number.isSafeInteger(value)) {
    throw invalidNscl(base, field, "must be an integer");
  }
  return value;
}

/**
 * Decode and validate one NSCL payload. The caller has already checked the
 * bucket against machine.buckets, the protocol against ALLOWED_PROTOCOLS and
 * cross-item duplicates.
 */
export function decodeAndValidateNscl(
  raw: { bucket: string; protocol: string; nscl: string },
  index: number,
  ctx: NsclValidationContext,
): DecodedNscl {
  const { config, machine, revision, nowMs } = ctx;
  const base: NsclItemBase = { index, bucket: raw.bucket, protocol: raw.protocol };
  const filetype = expectedFiletype(raw.protocol);
  if (filetype === undefined) {
    // Callers reject unknown protocols before reaching here; keep the invariant explicit.
    throw new ApiError(400, "protocol_not_allowed", "protocol has no known NSCL filetype", {
      index,
      protocol: raw.protocol,
    });
  }

  const bytes = decodeBase64Strict(raw.nscl);
  if (bytes === null) {
    throw new ApiError(400, "invalid_base64", "nscl must be standard base64", {
      index,
      bucket: raw.bucket,
      protocol: raw.protocol,
    });
  }
  if (bytes.length > config.maxNsclBytes) {
    throw new ApiError(413, "nscl_too_large", `decoded NSCL exceeds ${config.maxNsclBytes} bytes`, {
      index,
      bucket: raw.bucket,
      protocol: raw.protocol,
      size: bytes.length,
      maxBytes: config.maxNsclBytes,
    });
  }

  const text = utf8Decode(bytes);
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    throw invalidNscl(base, "document", "decoded bytes are not valid JSON");
  }
  if (!isPlainObject(doc)) throw invalidNscl(base, "document", "NSCL document must be a JSON object");

  const docFiletype = requireNscStringField(doc, "filetype", base);
  const docNamespace = requireNscStringField(doc, "namespace", base);
  const docGeneratedBy = requireNscStringField(doc, "generatedBy", base);
  const docGenerateDate = requireNscStringField(doc, "generateDate", base);
  if (usesRevisionedSignatures(raw.protocol)) {
    const revisionIssue = validateV012Revision(doc, text);
    if (revisionIssue !== null) {
      throw invalidNscl(base, revisionIssue.field, revisionIssue.reason);
    }
  }
  const docRevision = requireNscIntegerField(doc, "revision", base);

  if (docFiletype !== filetype) {
    throw invalidNscl(base, "filetype", `must equal ${filetype} for protocol ${raw.protocol}`);
  }
  if (docNamespace !== machine.namespace) {
    throw invalidNscl(base, "namespace", `must equal ${machine.namespace}`);
  }
  if (docGeneratedBy !== machine.generatedBy) {
    throw invalidNscl(base, "generatedBy", `must equal ${machine.generatedBy}`);
  }
  if (docRevision !== revision) {
    throw invalidNscl(base, "revision", `must equal lease revision ${revision}`);
  }
  const parsedDate = parseRfc3339(docGenerateDate);
  if (parsedDate === null) {
    throw invalidNscl(base, "generateDate", "must be an RFC3339 timestamp with a timezone");
  }
  if (ctx.enforceClockSkew) {
    if (Math.abs(nowMs - parsedDate.epochMs) > config.maxClockSkewSeconds * 1000) {
      throw invalidNscl(
        base,
        "generateDate",
        `outside allowed clock skew of ${config.maxClockSkewSeconds} seconds`,
      );
    }
  }
  if (usesRevisionedSignatures(raw.protocol)) {
    const manifestIssue = validateV012Manifest(doc, text, {
      namespace: docNamespace,
      revision: docRevision,
      protocol: raw.protocol,
    });
    if (manifestIssue !== null) {
      throw invalidNscl(base, manifestIssue.field, manifestIssue.reason);
    }
  }

  return { filetype, bytes, utcDate: parsedDate.utcDate };
}
