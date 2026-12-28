import { decodeBase64Strict } from "./base64";
import { isPlainObject } from "./http";

/**
 * Strict validation for NSCL v0.12 documents (protocol v012).
 *
 * The shared top-level checks (filetype, namespace, generatedBy, generateDate,
 * revision equality) remain in nscl.ts. This module enforces the v0.12-only
 * rules from PROTOCOL_SPECIFICATION.md:
 *   - revision is a JSON integer token in shortest decimal form (§5);
 *   - nsci is a `sha256:<64 lowercase hex>` pointer present in
 *     assets.direct_file (§2);
 *   - assets.torrents / assets.direct_file shapes and delivery objects (§2);
 *   - web_seed_mirrors mount lists and base URL rules (§3.5);
 *   - delivery.url and to base expansion rules (§2.1).
 */
export interface V012Issue {
  field: string;
  reason: string;
}

export interface V012Context {
  namespace: string;
  revision: number;
  /** Protocol code (v012 or v1); chooses the manifest base URL used for variable expansion. */
  protocol?: string;
}

const HASH_RE = /^[0-9a-f]{64}$/;
const NSCI_RE = /^sha256:([0-9a-f]{64})$/;
const INTEGER_LITERAL_RE = /^(?:0|[1-9][0-9]*)$/;
const URL_VARIABLE_RE = /^\$\{([A-Z][A-Z0-9_]*)\}/;

function issue(field: string, reason: string): V012Issue {
  return { field, reason };
}

// ---------------------------------------------------------------------------
// Raw JSON member scanner (only used for the revision lexical check)
// ---------------------------------------------------------------------------

function skipWhitespace(text: string, index: number): number {
  let i = index;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) i++;
    else break;
  }
  return i;
}

/** text[start] must be a double quote; returns the index just past the closing quote. */
function scanString(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === '"') return i + 1;
    i++;
  }
  throw new Error("unterminated JSON string");
}

/** Returns the index just past the JSON value starting at `start` (already validated by JSON.parse). */
function scanValue(text: string, start: number): number {
  const first = text[start];
  if (first === '"') return scanString(text, start);
  if (first === "{" || first === "[") {
    let depth = 0;
    let i = start;
    while (i < text.length) {
      const ch = text[i]!;
      if (ch === '"') {
        i = scanString(text, i);
        continue;
      }
      if (ch === "{" || ch === "[") {
        depth++;
      } else if (ch === "}" || ch === "]") {
        depth--;
        i++;
        if (depth === 0) return i;
        continue;
      }
      i++;
    }
    throw new Error("unterminated JSON container");
  }
  let i = start;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === "," || ch === "}" || ch === "]" || ch === " " || ch === "\t" || ch === "\r" || ch === "\n") {
      break;
    }
    i++;
  }
  if (i === start) throw new Error("missing JSON value");
  return i;
}

/**
 * Find every top-level member named `wanted` in an already-validated JSON
 * object and return the raw source text of the value(s). Duplicate members are
 * counted so callers can reject ambiguous manifests.
 */
export function readTopLevelRawMembers(text: string, wanted: string): { count: number; raw: string | null } {
  let i = skipWhitespace(text, 0);
  if (text[i] !== "{") throw new Error("document is not a JSON object");
  i = skipWhitespace(text, i + 1);
  let count = 0;
  let raw: string | null = null;
  if (text[i] === "}") return { count, raw };
  while (i < text.length) {
    i = skipWhitespace(text, i);
    if (text[i] !== '"') throw new Error("expected object key");
    const keyEnd = scanString(text, i);
    let key: string;
    try {
      key = JSON.parse(text.slice(i, keyEnd)) as string;
    } catch {
      key = "";
    }
    i = skipWhitespace(text, keyEnd);
    if (text[i] !== ":") throw new Error("expected colon");
    i = skipWhitespace(text, i + 1);
    const valueStart = i;
    const valueEnd = scanValue(text, i);
    if (key === wanted) {
      count++;
      raw = text.slice(valueStart, valueEnd);
    }
    i = skipWhitespace(text, valueEnd);
    if (text[i] === ",") {
      i++;
      continue;
    }
    if (text[i] === "}") break;
    throw new Error("expected comma or closing brace");
  }
  return { count, raw };
}

/**
 * v0.12 requires `revision` to be a JSON integer literal in shortest decimal
 * form: no sign, fraction, exponent, quotes, or leading zeros. JSON.parse has
 * already accepted the document; this catches raw forms such as 1e2 and 1.0
 * that collapse to an integer value in JavaScript.
 */
export function validateV012Revision(doc: Record<string, unknown>, text: string): V012Issue | null {
  if (!Object.prototype.hasOwnProperty.call(doc, "revision")) {
    return issue("revision", "is required");
  }
  let members: { count: number; raw: string | null };
  try {
    members = readTopLevelRawMembers(text, "revision");
  } catch {
    return issue("revision", "must be a JSON integer literal in shortest decimal form");
  }
  if (members.count === 0) {
    return issue("revision", "is required");
  }
  if (members.count > 1) {
    return issue("revision", "must appear exactly once at the top level");
  }
  if (members.raw === null || !INTEGER_LITERAL_RE.test(members.raw)) {
    return issue(
      "revision",
      "must be a non-negative JSON integer literal in shortest decimal form (no sign, fraction, or exponent)",
    );
  }
  const value = doc.revision;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    return issue("revision", "must be a non-negative safe integer");
  }
  return null;
}

// ---------------------------------------------------------------------------
// URL template expansion and validation (§2.1)
// ---------------------------------------------------------------------------

type UrlRole = "delivery" | "mirror_base";

function sampleContext(ctx: V012Context): Record<string, string> {
  const providerUrl = "https://provider.invalid";
  const protocolDir = ctx.protocol === "v1" ? "v1" : "v012";
  return {
    PROVIDER_URL: providerUrl,
    MANIFEST_URL: `${providerUrl}/${protocolDir}/${ctx.namespace}`,
    NAMESPACE: ctx.namespace,
    REVISION: String(ctx.revision),
  };
}

/**
 * Expand `${VAR}` and `$$` the same way as CLIENT_RECOMMENDED_IMPLEMENTATION §6:
 * single pass, built-in variables only, any leftover `${` invalidates the URL.
 */
function expandUrlTemplate(
  raw: string,
  values: Record<string, string>,
): { ok: true; value: string } | { ok: false; reason: string } {
  let out = "";
  let i = 0;
  while (i < raw.length) {
    const ch = raw[i]!;
    if (ch === "$" && raw[i + 1] === "$") {
      out += "$";
      i += 2;
      continue;
    }
    if (ch === "$" && raw[i + 1] === "{") {
      const match = URL_VARIABLE_RE.exec(raw.slice(i));
      if (!match) {
        return { ok: false, reason: "contains a malformed ${...} variable reference" };
      }
      const name = match[1]!;
      if (!Object.prototype.hasOwnProperty.call(values, name)) {
        return { ok: false, reason: `references unknown URL variable ${name}` };
      }
      out += values[name]!;
      i += match[0].length;
      continue;
    }
    out += ch;
    i++;
  }
  if (out.includes("${")) {
    return { ok: false, reason: "expands to a URL that still contains an unresolved ${...}" };
  }
  return { ok: true, value: out };
}

function validateAbsoluteHttpUrl(
  value: string,
  role: UrlRole,
): { ok: true; url: URL } | { ok: false; reason: string } {
  if (/[\u0000-\u0020\u007f]/.test(value)) {
    return { ok: false, reason: "must not contain whitespace or control characters" };
  }
  if (!/^https?:\/\//i.test(value)) {
    return { ok: false, reason: "must be an absolute http(s) URL" };
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return { ok: false, reason: "must be an absolute http(s) URL" };
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    return { ok: false, reason: "must be an absolute http(s) URL" };
  }
  if (url.hostname === "") {
    return { ok: false, reason: "must be an absolute http(s) URL with a host" };
  }
  const authority = value.slice(value.indexOf("://") + 3).split(/[/?#]/, 1)[0] ?? "";
  if (url.username !== "" || url.password !== "" || authority.includes("@")) {
    return { ok: false, reason: "must not contain userinfo" };
  }
  if (role === "mirror_base") {
    if (url.search !== "" || value.includes("?")) {
      return { ok: false, reason: "must not contain a query string" };
    }
    if (url.hash !== "" || value.includes("#")) {
      return { ok: false, reason: "must not contain a fragment" };
    }
    if (value.endsWith("/")) {
      return { ok: false, reason: "must not end with a slash" };
    }
  }
  return { ok: true, url };
}

function validateUrlTemplate(raw: string, ctx: V012Context, role: UrlRole): string | null {
  const expanded = expandUrlTemplate(raw, sampleContext(ctx));
  if (!expanded.ok) return expanded.reason;
  const parsed = validateAbsoluteHttpUrl(expanded.value, role);
  if (!parsed.ok) return parsed.reason;
  return null;
}

// ---------------------------------------------------------------------------
// web_seed_mirrors (§3.5)
// ---------------------------------------------------------------------------

function validateWebSeedMirrors(doc: Record<string, unknown>, ctx: V012Context): V012Issue | null {
  if (!Object.prototype.hasOwnProperty.call(doc, "web_seed_mirrors")) return null;
  const mirrors = doc.web_seed_mirrors;
  if (!isPlainObject(mirrors)) {
    return issue("web_seed_mirrors", "must be an object mapping host names to mount lists");
  }
  for (const [host, mounts] of Object.entries(mirrors)) {
    const hostField = `web_seed_mirrors.${host}`;
    if (!Array.isArray(mounts)) {
      return issue(hostField, "must be an array of mount objects");
    }
    const seenFrom = new Set<string>();
    for (let i = 0; i < mounts.length; i++) {
      const entry: unknown = mounts[i];
      const mountField = `${hostField}[${i}]`;
      if (!isPlainObject(entry)) {
        return issue(mountField, "must be a mount object");
      }
      let from = "";
      if (Object.prototype.hasOwnProperty.call(entry, "from")) {
        if (typeof entry.from !== "string") {
          return issue(`${mountField}.from`, "must be a string");
        }
        from = entry.from;
      }
      if (!Object.prototype.hasOwnProperty.call(entry, "to")) {
        return issue(`${mountField}.to`, "is required");
      }
      const to = entry.to;
      if (!Array.isArray(to)) {
        return issue(`${mountField}.to`, "must be an array of URL strings");
      }
      for (let j = 0; j < to.length; j++) {
        const raw: unknown = to[j];
        if (typeof raw !== "string") {
          return issue(`${mountField}.to[${j}]`, "must be a string");
        }
        const reason = validateUrlTemplate(raw, ctx, "mirror_base");
        if (reason !== null) return issue(`${mountField}.to[${j}]`, reason);
      }
      if (Object.prototype.hasOwnProperty.call(entry, "note") && typeof entry.note !== "string") {
        return issue(`${mountField}.note`, "must be a string");
      }
      // Unrecognized fields inside a mount object must be ignored.
      // Invalid `from` syntax (leading "/", empty segment, "." / ".." segments)
      // is not a manifest error per §3.5: the mount simply never matches.
      if (seenFrom.has(from)) {
        return issue(`${mountField}.from`, "must be unique within the same host mount list");
      }
      seenFrom.add(from);
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// nsci and assets (§2)
// ---------------------------------------------------------------------------

function validateMagnet(value: string, infohash: string): string | null {
  if (!value.startsWith("magnet:?")) return "must be a magnet link";
  const query = value.slice("magnet:?".length);
  if (query.length === 0) return "must be a magnet link";
  let hasExpectedXt = false;
  let hasTracker = false;
  for (const parameter of query.split("&")) {
    const separator = parameter.indexOf("=");
    if (separator <= 0) continue;
    const key = parameter.slice(0, separator);
    const val = parameter.slice(separator + 1);
    if (key === "xt" && val === `urn:btmh:1220${infohash}`) hasExpectedXt = true;
    if (key === "tr" && val.length > 0) hasTracker = true;
  }
  if (!hasExpectedXt) {
    return `must contain xt=urn:btmh:1220${infohash} for this torrent`;
  }
  if (!hasTracker) return "must contain at least one &tr= tracker parameter";
  return null;
}

function validateDelivery(
  delivery: Record<string, unknown>,
  field: string,
  ctx: V012Context,
  options: { allowMagnetic: boolean; infohash: string },
): V012Issue | null {
  let methods = 0;

  if (Object.prototype.hasOwnProperty.call(delivery, "integrated")) {
    methods++;
    const integratedField = `${field}.integrated`;
    const integrated = delivery.integrated;
    if (!isPlainObject(integrated)) {
      return issue(integratedField, "must be an object");
    }
    for (const key of Object.keys(integrated)) {
      if (key !== "payload") {
        return issue(`${integratedField}.${key}`, "is not allowed in integrated; integrated only contains payload");
      }
    }
    if (!Object.prototype.hasOwnProperty.call(integrated, "payload")) {
      return issue(`${integratedField}.payload`, "is required");
    }
    if (typeof integrated.payload !== "string") {
      return issue(`${integratedField}.payload`, "must be a base64 string");
    }
    if (decodeBase64Strict(integrated.payload) === null) {
      return issue(`${integratedField}.payload`, "must be valid standard base64");
    }
  }

  if (Object.prototype.hasOwnProperty.call(delivery, "url")) {
    const urlField = `${field}.url`;
    const urls = delivery.url;
    if (!Array.isArray(urls)) {
      return issue(urlField, "must be an array of URL strings");
    }
    if (urls.length > 0) methods++;
    for (let i = 0; i < urls.length; i++) {
      const raw: unknown = urls[i];
      if (typeof raw !== "string") {
        return issue(`${urlField}[${i}]`, "must be a string");
      }
      const reason = validateUrlTemplate(raw, ctx, "delivery");
      if (reason !== null) return issue(`${urlField}[${i}]`, reason);
    }
  }

  if (Object.prototype.hasOwnProperty.call(delivery, "magnetic")) {
    methods++;
    const magneticField = `${field}.magnetic`;
    if (!options.allowMagnetic) {
      return issue(magneticField, "is not allowed in assets.direct_file");
    }
    const magnetic = delivery.magnetic;
    if (typeof magnetic !== "string") {
      return issue(magneticField, "must be a string");
    }
    const reason = validateMagnet(magnetic, options.infohash);
    if (reason !== null) return issue(magneticField, reason);
  }

  if (methods === 0) {
    return issue(field, "must provide at least one of integrated, url, or magnetic");
  }
  return null;
}

function validateTorrentEntry(entry: unknown, field: string, infohash: string, ctx: V012Context): V012Issue | null {
  if (!isPlainObject(entry)) return issue(field, "must be an object");
  if (!Object.prototype.hasOwnProperty.call(entry, "delivery")) {
    return issue(`${field}.delivery`, "is required");
  }
  const delivery = entry.delivery;
  if (!isPlainObject(delivery)) return issue(`${field}.delivery`, "must be an object");
  return validateDelivery(delivery, `${field}.delivery`, ctx, { allowMagnetic: true, infohash });
}

function validateDirectEntry(entry: unknown, field: string, ctx: V012Context): V012Issue | null {
  if (!isPlainObject(entry)) return issue(field, "must be an object");
  if (Object.prototype.hasOwnProperty.call(entry, "size")) {
    const size = entry.size;
    if (typeof size !== "number" || !Number.isInteger(size) || !Number.isSafeInteger(size) || size < 0) {
      return issue(`${field}.size`, "must be a non-negative integer");
    }
  }
  if (!Object.prototype.hasOwnProperty.call(entry, "delivery")) {
    return issue(`${field}.delivery`, "is required");
  }
  const delivery = entry.delivery;
  if (!isPlainObject(delivery)) return issue(`${field}.delivery`, "must be an object");
  return validateDelivery(delivery, `${field}.delivery`, ctx, { allowMagnetic: false, infohash: "" });
}

function validateAssets(doc: Record<string, unknown>, ctx: V012Context): V012Issue | null {
  if (!Object.prototype.hasOwnProperty.call(doc, "nsci")) {
    return issue("nsci", "is required");
  }
  const nsci = doc.nsci;
  if (typeof nsci !== "string") return issue("nsci", "must be a string");
  const pointer = NSCI_RE.exec(nsci);
  if (!pointer) {
    return issue("nsci", "must be sha256:<64 lowercase hex characters>");
  }
  if (!Object.prototype.hasOwnProperty.call(doc, "assets")) {
    return issue("assets", "is required");
  }
  const assets = doc.assets;
  if (!isPlainObject(assets)) return issue("assets", "must be an object");
  if (!Object.prototype.hasOwnProperty.call(assets, "torrents")) {
    return issue("assets.torrents", "is required");
  }
  if (!Object.prototype.hasOwnProperty.call(assets, "direct_file")) {
    return issue("assets.direct_file", "is required");
  }
  const torrents = assets.torrents;
  const directFile = assets.direct_file;
  if (!isPlainObject(torrents)) return issue("assets.torrents", "must be an object");
  if (!isPlainObject(directFile)) return issue("assets.direct_file", "must be an object");

  for (const [hash, entry] of Object.entries(torrents)) {
    const field = `assets.torrents.${hash}`;
    if (!HASH_RE.test(hash)) {
      return issue(field, "key must be a 64-character lowercase hex InfoHash");
    }
    const problem = validateTorrentEntry(entry, field, hash, ctx);
    if (problem !== null) return problem;
  }

  for (const [hash, entry] of Object.entries(directFile)) {
    const field = `assets.direct_file.${hash}`;
    if (!HASH_RE.test(hash)) {
      return issue(field, "key must be a 64-character lowercase hex SHA-256");
    }
    if (Object.prototype.hasOwnProperty.call(torrents, hash)) {
      return issue(field, "hash must not appear in both assets.torrents and assets.direct_file");
    }
    const problem = validateDirectEntry(entry, field, ctx);
    if (problem !== null) return problem;
  }

  if (!Object.prototype.hasOwnProperty.call(directFile, pointer[1]!)) {
    return issue("nsci", "must reference an entry in assets.direct_file");
  }
  return null;
}

/**
 * Validate the v0.12-only parts of an NSCL document. Returns the first issue in
 * document order (revision, web_seed_mirrors, nsci, assets) or null when valid.
 */
export function validateV012Manifest(doc: Record<string, unknown>, text: string, ctx: V012Context): V012Issue | null {
  const revisionIssue = validateV012Revision(doc, text);
  if (revisionIssue !== null) return revisionIssue;
  const mirrorsIssue = validateWebSeedMirrors(doc, ctx);
  if (mirrorsIssue !== null) return mirrorsIssue;
  return validateAssets(doc, ctx);
}
