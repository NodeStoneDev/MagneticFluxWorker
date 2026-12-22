import { expect } from "vitest";
import type { ApiResponse } from "./worker";

/** Assert the standard JSON error envelope and return the `error` object. */
export function expectError(response: ApiResponse, status: number, code: string): any {
  expect(response.status, `expected ${status} ${code}, got ${response.status} ${response.text}`).toBe(status);
  expect(response.headers.get("content-type")).toBe("application/json; charset=utf-8");
  expect(response.json).toBeTypeOf("object");
  expect(response.json.error).toBeTypeOf("object");
  expect(response.json.error.code).toBe(code);
  expect(typeof response.json.error.message).toBe("string");
  expect(response.json.error.message.length).toBeGreaterThan(0);
  return response.json.error;
}

export function expectObjectCloseTo(actual: unknown, expected: object): void {
  expect(actual).toMatchObject(expected);
}
