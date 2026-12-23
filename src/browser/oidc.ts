import { getDiscovery, verifyIdToken, type Discovery } from "./jwt";
import { createPkcePair, randomNonce, randomState } from "./pkce";
import {
  clearSessionCookie,
  clearStateCookie,
  mintSessionCookie,
  mintStateCookie,
  readSession,
  readStateCookie,
  requireMarker,
  revokeSession,
  takeSessionIdToken,
} from "./session";
import { timingSafeEqual } from "./encoding";
import { errorResponse, requestId } from "./http";
import type { IdTokenClaims, OidcConfig } from "./types";
import { errorMessage, isRecord } from "./util";

// Cap the outbound IdP token exchange so a hung provider can't pin the request
// open until the platform's wall-clock limit.
const TOKEN_EXCHANGE_TIMEOUT_MS = 5000;

export class OidcClient {
  readonly config: OidcConfig;

  constructor(config: OidcConfig) {
    this.config = config;
  }

  async stepUp(req: Request, url: URL): Promise<Response> {
    const error = (status: number, code: string) =>
      errorResponse(status, code, { requestId: requestId(req) });
    if (req.method !== "POST") return error(405, "method_not_allowed");
    if (
      req.headers.get("origin") !== url.origin ||
      !isSameOriginRequest(req, url)
    )
      return error(403, "forbidden");
    const session = await readSession(req, this.config);
    if (!session) return error(401, "login_required");
    const path = url.searchParams.get("returnTo") ?? "/account/security";
    if (
      !/^\/(?:checkout|account(?:\/security)?|orders(?:\/[a-zA-Z0-9_-]+(?:\/cancel)?)?)$/.test(
        path,
      )
    )
      return error(400, "bad_request");
    return this.startLogin(req, new URL(path, url), session.jti);
  }

  async switchAccount(req: Request, url: URL): Promise<Response> {
    if (req.method !== "POST") return errorResponse(405, "method_not_allowed");
    if (
      req.headers.get("origin") !== url.origin ||
      !isSameOriginRequest(req, url)
    )
      return errorResponse(403, "forbidden");
    // A cancelled or failed switch must not silently retain the previous login.
    const session = await readSession(req, this.config);
    if (session) await revokeSession(session, this.config);
    const response = await this.startLogin(
      req,
      new URL(
        url.searchParams.get("returnTo") === "/checkout"
          ? "/checkout"
          : "/.auth/session",
        url,
      ),
      undefined,
      true,
    );
    response.headers.append("set-cookie", clearSessionCookie());
    return response;
  }

  async startLogin(
    _req: Request,
    url: URL,
    elevate?: string,
    switchAccount = false,
  ): Promise<Response> {
    const discovery = await getDiscovery(this.config);
    const state = randomState();
    const nonce = randomNonce();
    const pkce = await createPkcePair();
    const authorize = new URL(discovery.authorization_endpoint);
    authorize.searchParams.set("response_type", "code");
    authorize.searchParams.set("client_id", this.config.clientId);
    authorize.searchParams.set("redirect_uri", this.config.redirectUri);
    authorize.searchParams.set("scope", this.config.scopes);
    authorize.searchParams.set("state", state);
    authorize.searchParams.set("nonce", nonce);
    authorize.searchParams.set("code_challenge", pkce.challenge);
    authorize.searchParams.set("code_challenge_method", pkce.method);
    if (switchAccount || elevate) authorize.searchParams.set("prompt", "login");
    if (elevate) {
      authorize.searchParams.set("max_age", "0");
      authorize.searchParams.set(
        "acr_values",
        "http://schemas.openid.net/pape/policies/2007/06/multi-factor",
      );
    }
    const stateCookie = await mintStateCookie(
      {
        state,
        nonce,
        verifier: pkce.verifier,
        ...(elevate
          ? {
              stepUp: {
                session: elevate,
                started: Math.floor(Date.now() / 1000),
              },
            }
          : {}),
        returnTo: url.pathname + url.search,
      },
      this.config,
    );
    return new Response(null, {
      status: 302,
      headers: { location: authorize.toString(), "set-cookie": stateCookie },
    });
  }

  async handleCallback(req: Request, url: URL): Promise<Response> {
    const saved = await readStateCookie(req, this.config);
    if (!saved)
      return fail(req, 400, "invalid_login", "missing_or_expired_state");

    const returnedState = url.searchParams.get("state") || "";
    if (!timingSafeEqual(returnedState, saved.state)) {
      // H03: an invalid callback burns the attempt server-side too, so a client
      // that kept the state cookie cannot complete the correct callback later.
      // Not swallowed: a state-store outage fails closed like the consume below.
      await requireMarker(this.config)("consume", saved.state, saved.exp);
      return fail(req, 400, "invalid_login", "state_mismatch");
    }

    if (!(await requireMarker(this.config)("consume", saved.state, saved.exp)))
      return fail(req, 400, "invalid_login", "state_replayed");

    const idpError = url.searchParams.get("error");
    if (idpError)
      return fail(req, 401, "login_failed", `idp_error:${idpError}`);

    const code = url.searchParams.get("code");
    if (!code) return fail(req, 400, "invalid_login", "missing_code");

    const discovery = await getDiscovery(this.config);
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.config.redirectUri,
      client_id: this.config.clientId,
      client_secret: this.config.clientSecret,
      code_verifier: saved.verifier,
    });
    let tokenRes: Response;
    try {
      tokenRes = await fetch(discovery.token_endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: body.toString(),
        signal: AbortSignal.timeout(TOKEN_EXCHANGE_TIMEOUT_MS),
      });
    } catch (e) {
      const name = e instanceof Error ? e.name : "unknown";
      return fail(req, 401, "login_failed", `token_exchange_error:${name}`);
    }
    if (!tokenRes.ok)
      return fail(
        req,
        401,
        "login_failed",
        `token_exchange_${tokenRes.status}`,
      );

    const tokens: unknown = await tokenRes.json();
    const idToken = isRecord(tokens) ? tokens.id_token : undefined;
    if (!idToken) return fail(req, 401, "login_failed", "no_id_token");
    if (typeof idToken !== "string")
      return fail(req, 400, "invalid_token", "malformed JWT");
    const accessToken = isRecord(tokens) ? tokens.access_token : undefined;

    let claims: IdTokenClaims;
    try {
      claims = await verifyIdToken(idToken, this.config, saved.nonce, {
        code,
        // Truthy non-strings were coerced to text before hashing; keep that.
        accessToken: accessToken ? String(accessToken) : undefined,
      });
    } catch (e) {
      return fail(req, 400, "invalid_token", errorMessage(e));
    }

    // H04: rotate. Revoke any session the browser already holds before minting the
    // new one. If the state store is down this throws and no new session is minted.
    const previous = await readSession(req, this.config);
    if (saved.stepUp) {
      const now = Math.floor(Date.now() / 1000);
      const at = claims.auth_time;
      if (
        !previous ||
        previous.jti !== saved.stepUp.session ||
        previous.sub !== claims.sub ||
        !Array.isArray(claims.amr) ||
        !claims.amr.includes("mfa") ||
        typeof at !== "number" ||
        !Number.isSafeInteger(at) ||
        at < saved.stepUp.started ||
        at > now ||
        now - at >= 300
      )
        return fail(req, 403, "mfa_required", "step_up_failed");
      // Only one concurrent challenge may rotate this login.
      if (
        !(await requireMarker(this.config)(
          "logout",
          previous.jti,
          previous.exp,
        ))
      )
        return fail(req, 403, "mfa_required", "session_ended");
      await takeSessionIdToken(previous, this.config);
    } else if (previous) await revokeSession(previous, this.config);

    const sessionCookie = await mintSessionCookie(claims, this.config, idToken);
    const headers = new Headers({
      location: safeReturnTo(saved.returnTo, url.origin),
    });
    headers.append("set-cookie", sessionCookie);
    headers.append("set-cookie", clearStateCookie());
    return new Response(null, { status: 302, headers });
  }

  async handleLogout(req: Request, url: URL): Promise<Response> {
    // RP-initiated logout is state-changing; require POST so a cross-site GET
    // cannot force a logout (CSRF — H9).
    if (req.method !== "POST") {
      return errorResponse(405, "method_not_allowed", {
        requestId: requestId(req),
      });
    }
    // POST alone isn't enough: a cross-site auto-submitting form still POSTs and
    // the browser applies our Set-Cookie clears on the resulting navigation. Also
    // require same-origin intent (H9). A cross-site browser POST always carries an
    // Origin (and Sec-Fetch-Site) header, so rejecting positive cross-origin
    // evidence blocks the CSRF vector without breaking non-browser clients.
    if (!isSameOriginRequest(req, url)) {
      return errorResponse(403, "forbidden", { requestId: requestId(req) });
    }

    const session = await readSession(req, this.config);
    // Revoke, and resolve (and clean up) the server-side id_token kept for
    // id_token_hint (M-3).
    const idTokenHint = session
      ? await revokeSession(session, this.config)
      : null;
    const discovery: Partial<Discovery> = await getDiscovery(this.config).catch(
      () => ({}),
    );
    const headers = new Headers();
    headers.append("set-cookie", clearSessionCookie());
    headers.append("set-cookie", clearStateCookie());
    if (discovery.end_session_endpoint) {
      const logout = new URL(discovery.end_session_endpoint);
      logout.searchParams.set("client_id", this.config.clientId);
      logout.searchParams.set("post_logout_redirect_uri", `${url.origin}/`);
      if (idTokenHint) logout.searchParams.set("id_token_hint", idTokenHint);
      headers.set("location", logout.toString());
      return new Response(null, { status: 302, headers });
    }
    headers.set("location", "/");
    return new Response(null, { status: 302, headers });
  }
}

function safeReturnTo(returnTo: unknown, origin: string): string {
  if (typeof returnTo !== "string" || !returnTo.startsWith("/")) return "/";
  try {
    const resolved = new URL(returnTo, origin);
    if (resolved.origin !== origin) return "/"; // catches //evil.com and /\evil.com
    return resolved.pathname + resolved.search;
  } catch {
    return "/";
  }
}

/**
 * Same-origin check for state-changing gate routes (logout). Trusts
 * `Sec-Fetch-Site` when present; otherwise falls back to comparing `Origin`
 * against the gate origin. Absent both (non-browser client), allow.
 */
function isSameOriginRequest(req: Request, url: URL): boolean {
  const fetchSite = req.headers.get("sec-fetch-site");
  if (fetchSite) return fetchSite === "same-origin";
  const origin = req.headers.get("origin");
  if (origin) return origin === url.origin;
  return true;
}

/** Log the real reason server-side, return a generic body to the caller (H7). */
function fail(
  req: Request,
  status: number,
  code: string,
  detail: string,
): Response {
  console.warn("callback rejected", { status, code, detail });
  const res = errorResponse(status, code, {
    requestId: requestId(req),
    wwwAuthenticate:
      status === 401 ? 'Bearer error="invalid_token"' : undefined,
  });
  // Burn the login-state cookie on every callback failure so a retry starts a
  // clean login instead of re-presenting an already-consumed state.
  res.headers.append("set-cookie", clearStateCookie());
  return res;
}
