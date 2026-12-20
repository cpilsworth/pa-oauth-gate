import { loadConfig } from "./config";
import { OidcClient } from "./oidc";
import {
  clearSessionCookie,
  hasSessionCookie,
  readSession,
  type ActiveSession,
} from "./session";
import { classify, isAuthorized, matchesAny } from "./policy";
import { forwardToOrigin, fetchErrorPage } from "./origin";
import {
  loadRuntimePolicy,
  PolicyUnavailableError,
  type RuntimePolicy,
} from "./policy-snapshot";
import { normalizePath } from "./path";
import {
  errorResponse,
  errorPageResponse,
  requestId,
  securityHeaders,
} from "./http";
import type { GateConfig, GateEnv } from "./types";
import { errorMessage } from "./util";

export type PageCheck = (
  session: ActiveSession,
) => Promise<"allow" | "deny" | "unavailable" | Response>;

export default {
  async fetch(
    request: Request,
    env: GateEnv,
    check?: PageCheck,
  ): Promise<Response> {
    try {
      const result = await handleRequest(request, env, check);
      if (result.headers.has("set-cookie"))
        result.headers.set("cache-control", "private, no-store");
      return result;
    } catch (err) {
      // Last-resort guard: any unhandled throw (bad config, KV outage, origin
      // fetch error) must still return the gate's generic JSON error rather than
      // the platform's raw 1101 page, which would leak a stack trace and bypass
      // the no-store/nosniff discipline every other response goes through.
      console.error("unhandled gate error", {
        reason: err ? errorMessage(err) : err,
        path: safePath(request),
      });
      return errorResponse(500, "internal_error", {
        requestId: requestId(request),
      });
    }
  },
};

async function handleRequest(
  request: Request,
  env: GateEnv,
  check?: PageCheck,
): Promise<Response> {
  const url = new URL(request.url);
  const config = loadConfig(env);
  const oidc = new OidcClient(config);

  // Gate-owned routes first (exact match on the raw path).
  if (url.pathname === "/.auth/session") {
    if (request.method !== "GET")
      return errorResponse(405, "method_not_allowed");
    const session = await readSession(request, config);
    const suffix = session?.sub.match(/[a-zA-Z0-9]{6}$/)?.[0];
    const identity = session
      ? `Signed in${suffix ? " as …" + suffix : ""} since ${new Date(session.iat * 1000).toISOString()}`
      : "Signed out";
    const response = new Response(
      `<!doctype html><html lang="en"><meta charset="utf-8">
      <meta name="viewport" content="width=device-width,initial-scale=1">
      <title>Current sign-in</title><main><h1>Current sign-in</h1>
      <p>${identity}</p>
      <form method="post" action="/.auth/switch"><button>${session ? "Switch account" : "Sign in"}</button></form>
      ${session ? '<p><a href="/orders">View orders</a></p><form method="post" action="/.auth/logout"><button>Sign out</button></form>' : ""}
      </main></html>`,
      {
        headers: securityHeaders({
          "content-type": "text/html; charset=utf-8",
          "content-security-policy":
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
          "referrer-policy": "same-origin",
          "cross-origin-resource-policy": "same-origin",
        }),
      },
    );
    if (!session && hasSessionCookie(request))
      response.headers.append("set-cookie", clearSessionCookie());
    return response;
  }
  if (url.pathname === "/.auth/switch") return oidc.switchAccount(request, url);
  if (url.pathname === config.routes.callback)
    return oidc.handleCallback(request, url);
  if (url.pathname === "/.auth/step-up") return oidc.stepUp(request, url);
  if (url.pathname === config.routes.logout)
    return oidc.handleLogout(request, url);

  // Canonicalize before classifying so encoded/relative/duplicate-separator
  // variants cannot be matched differently from what the origin serves (H1).
  const normalized = normalizePath(url.pathname);
  if (!normalized.ok) {
    console.info("authorization denied", {
      status: 400,
      reason: "bad_path",
      detail: normalized.reason,
      path: url.pathname,
    });
    return errorResponse(400, "bad_request", { requestId: requestId(request) });
  }
  const pathname = normalized.path;

  let runtimePolicy: RuntimePolicy;
  try {
    runtimePolicy = await policyForPath(pathname, config);
  } catch (err) {
    if (err instanceof PolicyUnavailableError)
      return policyUnavailable(request, pathname, err);
    throw err;
  }
  const { tier: configured, audience } = classify(
    pathname,
    runtimePolicy.policy,
  );
  // A page bound to a resource must never take the public cache path.
  const tier = check && configured === "public" ? "protected" : configured;

  // public: forward before touching the cookie.
  if (tier === "public")
    return forwardToOrigin(request, null, "public", config, pathname);

  // protected / secured: validate the local session.
  const session = await readSession(request, config);
  if (!session) {
    console.info("authorization denied", {
      status: tier === "secured" ? 401 : 302,
      reason: "missing_session",
      path: pathname,
      tier,
      policy_version: runtimePolicy.version,
      policy_source: runtimePolicy.source,
    });
    const denied =
      tier === "secured"
        ? await unauthorized(request, config)
        : await oidc.startLogin(request, url);
    // A02: a cookie that reads as no session is stale (expired, revoked, forged); clear it.
    if (hasSessionCookie(request))
      denied.headers.append("set-cookie", clearSessionCookie());
    return denied;
  }
  if (!isAuthorized(session, audience)) {
    console.info("authorization denied", {
      status: 403,
      reason: "audience_mismatch",
      path: pathname,
      tier,
      policy_version: runtimePolicy.version,
      policy_source: runtimePolicy.source,
    });
    return await forbidden(request, config);
  }

  if (check) {
    const decision = await check(session).catch(() => "unavailable" as const);
    if (decision instanceof Response) return decision;
    if (decision === "unavailable")
      return errorResponse(503, "unavailable", {
        requestId: requestId(request),
      });
    if (decision !== "allow")
      return errorResponse(403, "forbidden", { requestId: requestId(request) });
  }
  return forwardToOrigin(request, session, tier, config, pathname);
}

/** Best-effort path for error logs without throwing on a malformed URL. */
function safePath(request: Request): string | null {
  try {
    return new URL(request.url).pathname;
  } catch {
    return null;
  }
}

async function policyForPath(
  pathname: string,
  config: GateConfig,
): Promise<RuntimePolicy> {
  if (isWorkerManagedPath(pathname, config)) {
    return {
      policy: config.policy,
      source: "worker-managed",
      version: "static",
    };
  }
  return loadRuntimePolicy(config);
}

function isWorkerManagedPath(pathname: string, config: GateConfig): boolean {
  return matchesAny(config.workerManagedPaths, pathname);
}

// Denials fetch a static origin page (/error/{code}); if that page is missing
// or the fetch fails, we fall back to the generic JSON body (H7) so a denial is
// always returned with the correct status either way.
async function unauthorized(
  request: Request,
  config: GateConfig,
): Promise<Response> {
  const id = requestId(request);
  const wwwAuthenticate = 'Bearer error="invalid_token"';
  const page = await fetchErrorPage(config, 401);
  if (page)
    return errorPageResponse(401, page, { wwwAuthenticate, requestId: id });
  return errorResponse(401, "unauthorized", { requestId: id, wwwAuthenticate });
}

async function forbidden(
  request: Request,
  config: GateConfig,
): Promise<Response> {
  const id = requestId(request);
  const page = await fetchErrorPage(config, 403);
  if (page) return errorPageResponse(403, page, { requestId: id });
  return errorResponse(403, "forbidden", { requestId: id });
}

function policyUnavailable(
  request: Request,
  path: string,
  err: PolicyUnavailableError,
): Response {
  console.warn("authorization unavailable", {
    status: 503,
    path,
    reason: err.message,
  });
  return errorResponse(503, "policy_unavailable", {
    requestId: requestId(request),
  });
}
