import { ApiError, errorBody, invalidJson, invalidRequest } from "./errors";

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function jsonResponse(body: unknown, status = 200, headers?: Record<string, string>): Response {
  const out = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  });
  if (headers) {
    for (const [name, value] of Object.entries(headers)) out.set(name, value);
  }
  return new Response(JSON.stringify(body), { status, headers: out });
}

export function apiErrorResponse(error: ApiError, extraHeaders?: Record<string, string>): Response {
  return jsonResponse(errorBody(error.code, error.message, error.details), error.status, extraHeaders);
}

/** Read and parse a JSON object body. Malformed or non-object bodies yield 400 invalid_json. */
export async function readJsonObject(request: Request): Promise<Record<string, unknown>> {
  let text: string;
  try {
    text = await request.text();
  } catch {
    throw invalidJson("request body could not be read");
  }
  if (text.trim() === "") throw invalidJson("request body must be a JSON object");
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw invalidJson("request body is not valid JSON");
  }
  if (!isPlainObject(parsed)) throw invalidJson("request body must be a JSON object");
  return parsed;
}

export function requireStringField(body: Record<string, unknown>, field: string): string {
  const value = body[field];
  if (typeof value !== "string" || value.length === 0) {
    throw invalidRequest(`${field} must be a non-empty string`, { field });
  }
  return value;
}

export function requireBooleanFieldIfPresent(body: Record<string, unknown>, field: string): boolean {
  const value = body[field];
  if (value === undefined) return false;
  if (typeof value !== "boolean") {
    throw invalidRequest(`${field} must be a boolean`, { field });
  }
  return value;
}

export function requireIntegerField(
  body: Record<string, unknown>,
  field: string,
  min: number | null,
): number {
  const value = body[field];
  if (typeof value !== "number" || !Number.isInteger(value) || !Number.isSafeInteger(value)) {
    const description = min === null ? "an integer" : min === 0 ? "a non-negative integer" : "a positive integer";
    throw invalidRequest(`${field} must be ${description}`, { field });
  }
  if (min !== null && value < min) {
    const description = min === 0 ? "a non-negative integer" : "a positive integer";
    throw invalidRequest(`${field} must be ${description}`, { field });
  }
  return value;
}
