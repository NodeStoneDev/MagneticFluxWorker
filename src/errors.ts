/**
 * Error envelope shared by every endpoint:
 *   {"error":{"code":"...","message":"...","details":{...}}}
 * `details` is omitted when undefined.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function errorBody(
  code: string,
  message: string,
  details?: Record<string, unknown>,
): { error: { code: string; message: string; details?: Record<string, unknown> } } {
  const error: { code: string; message: string; details?: Record<string, unknown> } = { code, message };
  if (details !== undefined) error.details = details;
  return { error };
}

export function invalidRequest(message: string, details?: Record<string, unknown>): ApiError {
  return new ApiError(400, "invalid_request", message, details);
}

export function invalidJson(message = "request body must be a JSON object"): ApiError {
  return new ApiError(400, "invalid_json", message);
}
