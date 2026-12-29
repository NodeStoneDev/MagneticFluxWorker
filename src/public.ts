import { ApiError, invalidRequest } from "./errors";
import { apiErrorResponse, jsonResponse } from "./http";
import type { Env } from "./types";

export const PUBLIC_SIGNATURES_DEFAULT_LIMIT = 30;
export const PUBLIC_SIGNATURES_MAX_LIMIT = 100;
const PUBLIC_CACHE_CONTROL = "public, max-age=30";
const INVALID_LIMIT_MESSAGE = "query must contain only an optional limit between 1 and 100";

const PUBLIC_HEADERS: Readonly<Record<string, string>> = {
  "access-control-allow-origin": "*",
  "x-content-type-options": "nosniff",
};

export interface PublicSignature {
  id: number;
  signedAt: string | null;
  namespace: string | null;
  revision: number | null;
  protocol: string | null;
  generatedBy: string | null;
  generateDate: string | null;
  nsclSha256: string | null;
  success: boolean;
}

interface PublicSignatureRow {
  id: number;
  signed_at: string | null;
  namespace: string | null;
  revision: number | null;
  protocol: string | null;
  generated_by: string | null;
  generate_date: string | null;
  nscl_sha256: string | null;
  success: number;
}

interface NamespaceRow {
  namespace: string;
}

function normalizePublicPath(pathname: string): string {
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/" : trimmed;
}

function publicSuccess(body: unknown): Response {
  return jsonResponse(body, 200, {
    ...PUBLIC_HEADERS,
    "cache-control": PUBLIC_CACHE_CONTROL,
  });
}

function publicError(error: ApiError, extraHeaders?: Record<string, string>): Response {
  return apiErrorResponse(error, { ...PUBLIC_HEADERS, ...extraHeaders });
}

/**
 * Parse the raw query string for GET /public/v1/signatures.
 *
 * Only an absent query or exactly "?limit=<canonical integer>" is accepted.
 * Parsing the raw string (instead of URLSearchParams) rejects duplicates,
 * unknown keys, empty values and non-canonical numeric spellings before any
 * database access.
 */
export function parsePublicSignaturesLimit(search: string): number {
  if (search === "") return PUBLIC_SIGNATURES_DEFAULT_LIMIT;
  const match = /^\?limit=([1-9][0-9]{0,2})$/.exec(search);
  if (!match) {
    throw invalidRequest(INVALID_LIMIT_MESSAGE, { field: "limit" });
  }
  const limit = Number(match[1]);
  if (limit > PUBLIC_SIGNATURES_MAX_LIMIT) {
    throw invalidRequest(INVALID_LIMIT_MESSAGE, { field: "limit" });
  }
  return limit;
}

function toPublicSignature(row: PublicSignatureRow): PublicSignature {
  return {
    id: Number(row.id),
    signedAt: row.signed_at ?? null,
    namespace: row.namespace ?? null,
    revision: row.revision === null || row.revision === undefined ? null : Number(row.revision),
    protocol: row.protocol ?? null,
    generatedBy: row.generated_by ?? null,
    generateDate: row.generate_date ?? null,
    nsclSha256: row.nscl_sha256 ?? null,
    success: Number(row.success) === 1,
  };
}

async function handlePublicSignatures(request: Request, env: Env): Promise<Response> {
  const limit = parsePublicSignaturesLimit(new URL(request.url).search);
  const result = await env.DB.prepare(
    `SELECT id, signed_at, namespace, revision, protocol, generated_by, generate_date, nscl_sha256, success
       FROM signature_log
      WHERE success = 1
      ORDER BY signed_at DESC, id DESC
      LIMIT ?`,
  )
    .bind(limit)
    .all<PublicSignatureRow>();
  const items = (result.results ?? []).map((row) => toPublicSignature(row));
  return publicSuccess({ items });
}

async function handlePublicNamespaces(env: Env): Promise<Response> {
  const result = await env.DB.prepare(
    "SELECT namespace FROM revisions WHERE published_revision > 0 ORDER BY namespace ASC",
  ).all<NamespaceRow>();
  const namespaces = (result.results ?? []).map((row) => row.namespace);
  return publicSuccess({ namespaces });
}

type PublicHandler = (request: Request, env: Env) => Promise<Response>;

/**
 * Explicit versioned route table. Lookup is exact after trailing-slash
 * normalization: legacy unversioned paths, unknown versions and unknown paths
 * are never dispatched to a handler (404 before any method or DB check).
 */
const PUBLIC_ROUTES: Readonly<Record<string, PublicHandler>> = {
  "/public/v1/signatures": handlePublicSignatures,
  "/public/v1/namespaces": (_request, env) => handlePublicNamespaces(env),
};

/**
 * Handle every /public/* request. Only exact paths in PUBLIC_ROUTES are
 * dispatched; legacy unversioned paths and unknown versions are 404.
 * Authentication, configuration parsing and machine state are intentionally
 * out of scope: only public read-only data is returned, with CORS/nosniff
 * headers on both success and error responses.
 */
export async function handlePublicRequest(request: Request, env: Env): Promise<Response> {
  try {
    const url = new URL(request.url);
    const path = normalizePublicPath(url.pathname);
    const method = request.method.toUpperCase();

    const handler = PUBLIC_ROUTES[path];
    if (!handler) {
      return publicError(new ApiError(404, "not_found", "unknown endpoint"));
    }
    if (method !== "GET") {
      return publicError(
        new ApiError(405, "method_not_allowed", `method ${method} is not allowed for ${path}`),
        { allow: "GET" },
      );
    }
    return await handler(request, env);
  } catch (error) {
    if (error instanceof ApiError) return publicError(error);
    console.error("unhandled public error", error);
    return publicError(new ApiError(500, "internal_error", "internal server error"));
  }
}
