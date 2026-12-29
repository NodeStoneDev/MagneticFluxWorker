import { authenticate, type RequestContext } from "./auth";
import { ConfigError, readConfig } from "./config";
import { ApiError, errorBody } from "./errors";
import { handleComplete } from "./handlers/complete";
import { handleReserveAssets } from "./handlers/assets";
import { handleAcquire, handleHeartbeat, handleRelease } from "./handlers/locks";
import { handleProviderBootstrap } from "./handlers/provider_bootstrap";
import { handleSign } from "./handlers/sign";
import { handleStatus } from "./handlers/status";
import { apiErrorResponse, jsonResponse } from "./http";
import { handlePublicRequest } from "./public";
import { runScheduledMaintenance } from "./maintenance";
import type { Env } from "./types";

export type Handler = (request: Request, ctx: RequestContext) => Promise<Response>;

type Method = "GET" | "POST";

const ROUTES: Readonly<Record<string, Partial<Record<Method, Handler>>>> = {
  "/v1/status": { GET: handleStatus },
  "/v1/locks/acquire": { POST: handleAcquire },
  "/v1/locks/heartbeat": { POST: handleHeartbeat },
  "/v1/locks/release": { POST: handleRelease },
  "/v1/locks/complete": { POST: handleComplete },
  "/v1/assets/reserve": { POST: handleReserveAssets },
  "/v1/sign": { POST: handleSign },
  "/v1/provider/bootstrap": { GET: handleProviderBootstrap },
};

function normalizePath(pathname: string): string {
  const trimmed = pathname.replace(/\/+$/, "");
  return trimmed === "" ? "/" : trimmed;
}

function toErrorResponse(error: unknown): Response {
  if (error instanceof ApiError) return apiErrorResponse(error);
  if (error instanceof ConfigError) {
    console.error(`invalid worker configuration: ${error.message}`);
    return jsonResponse(errorBody("invalid_configuration", error.message), 500);
  }
  console.error("unhandled error", error);
  return jsonResponse(errorBody("internal_error", "internal server error"), 500);
}

/**
 * Route → method → auth → handler. Public /public/* routes are dispatched to
 * the unauthenticated read-only handler before any authentication or config
 * parsing. Unknown paths are 404 and unsupported methods are 405 before any
 * authentication is attempted; every allowed /v1 route requires a valid
 * bearer token.
 */
export async function handleRequest(request: Request, env: Env): Promise<Response> {
  try {
    const url = new URL(request.url);
    const path = normalizePath(url.pathname);
    const method = request.method.toUpperCase();

    if (path === "/healthz") {
      if (method !== "GET") {
        return jsonResponse(errorBody("method_not_allowed", `method ${method} is not allowed for /healthz`), 405, {
          allow: "GET",
        });
      }
      return jsonResponse({ status: "ok" });
    }

    if (path === "/public" || path.startsWith("/public/")) {
      return await handlePublicRequest(request, env);
    }

    const route = ROUTES[path];
    if (!route) {
      return jsonResponse(errorBody("not_found", "unknown endpoint"), 404);
    }
    const handler = route[method as Method];
    if (!handler) {
      const allowed = Object.keys(route).join(", ");
      return jsonResponse(errorBody("method_not_allowed", `method ${method} is not allowed for ${path}`), 405, {
        allow: allowed,
      });
    }

    const machine = await authenticate(request, env);
    const config = readConfig(env);
    const ctx: RequestContext = { env, config, machine, nowMs: Date.now() };
    return await handler(request, ctx);
  } catch (error) {
    return toErrorResponse(error);
  }
}

export default {
  fetch: handleRequest,
  scheduled: async (_controller: unknown, env: Env): Promise<void> => {
    await runScheduledMaintenance(env);
  },
};
