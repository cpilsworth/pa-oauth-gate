import {
  parseCookies,
  serializeCookie,
  sign,
  unsign,
  deriveCookieKey,
} from "./cookies";
import { kvGetFresh, kvPutWithTtl } from "./kv";
import type {
  AudienceMap,
  CookieKeyConfig,
  IdTokenClaims,
  LoginState,
  Marker,
  Session,
  SessionConfig,
} from "./types";
import { isRecord } from "./util";

// `__Host-` prefix (H3): the browser only accepts these when Secure, Path=/ and
// Domain-less, which blocks a sibling/non-secure subdomain from overwriting them.
// serializeCookie already emits Secure + Path=/ and never sets Domain.
export const SESSION_COOKIE = "__Host-gate_session";
export const STATE_COOKIE = "__Host-gate_login";

/** Cookie names the gate owns — stripped from any origin Set-Cookie response. */
export const GATE_COOKIE_NAMES = new Set([SESSION_COOKIE, STATE_COOKIE]);

// HKDF labels giving each cookie its own derived signing key (M-4). Bump the
// version suffix to force a key rotation (invalidates outstanding cookies).
export const SESSION_KEY_LABEL = "pa-session-v2";
export const STATE_KEY_LABEL = "pa-login-state-v2";

const sessionSigningKey = (config: CookieKeyConfig) =>
  deriveCookieKey(
    config.sessionKey,
    JSON.stringify([
      SESSION_KEY_LABEL,
      config.issuer,
      config.clientId,
      config.redirectUri,
      config.profileName,
    ]),
  );
const stateSigningKey = (config: CookieKeyConfig) =>
  deriveCookieKey(
    config.sessionKey,
    JSON.stringify([
      STATE_KEY_LABEL,
      config.issuer,
      config.clientId,
      config.redirectUri,
      config.profileName,
    ]),
  );

/** KV key under which the id_token for a session is stored (M-3). */
export const idTokenKey = (jti: string) => `idtoken:${jti}`;

function isSafeInteger(value: unknown): value is number {
  return Number.isSafeInteger(value);
}

function isValidSession(session: unknown): session is Session {
  if (!isRecord(session)) return false;
  if (typeof session.sub !== "string" || !session.sub) return false;
  if (typeof session.iat !== "number" || !Number.isFinite(session.iat))
    return false;
  if (typeof session.exp !== "number" || !Number.isFinite(session.exp))
    return false;
  if (session.exp * 1000 <= Date.now()) return false;
  if (!Array.isArray(session.groups)) return false;
  // M-3: the cookie carries only an opaque session id; the id_token lives in KV.
  if (session.jti !== undefined && typeof session.jti !== "string")
    return false;
  return true;
}

function isValidLoginState(state: unknown): state is LoginState {
  if (
    !isRecord(state) ||
    !isSafeInteger(state.exp) ||
    state.exp * 1000 <= Date.now()
  )
    return false;
  if (typeof state.state !== "string" || !state.state) return false;
  if (typeof state.nonce !== "string" || !state.nonce) return false;
  if (typeof state.verifier !== "string" || !state.verifier) return false;
  if (typeof state.returnTo !== "string" || !state.returnTo) return false;
  return true;
}

/**
 * Shared reader for the gate's signed cookies (S1): parse → HMAC-verify →
 * JSON-parse → validate. Any failure (missing, tampered, malformed, invalid
 * shape) resolves to null so callers can treat the request as unauthenticated.
 */
async function readSignedCookie<T>(
  req: Request,
  name: string,
  key: CryptoKey,
  isValid: (value: unknown) => value is T,
): Promise<T | null> {
  try {
    const token = parseCookies(req.headers.get("cookie"))[name];
    if (!token) return null;
    const payload = await unsign(token, key);
    if (!payload) return null;
    const value: unknown = JSON.parse(payload);
    return isValid(value) ? value : null;
  } catch {
    return null;
  }
}

/** A valid, unrevoked session always carries a jti. */
export type ActiveSession = Session & { jti: string };

/**
 * The GateState marker. Without one there is no single-use or revocation
 * record, so fail closed by throwing (the Worker turns that into a 500).
 */
export function requireMarker(config: { marker?: Marker | undefined }): Marker {
  if (!config.marker) throw new Error("state store unavailable");
  return config.marker;
}

export async function readSession(
  req: Request,
  config: CookieKeyConfig & { marker?: Marker | undefined },
): Promise<ActiveSession | null> {
  const value = await readSignedCookie(
    req,
    SESSION_COOKIE,
    await sessionSigningKey(config),
    isValidSession,
  );
  if (!value?.jti) return null;
  if (await requireMarker(config)("revoked", value.jti, value.exp)) return null;
  return { ...value, jti: value.jti };
}

export async function mintSessionCookie(
  claims: Pick<IdTokenClaims, "sub"> & Record<string, unknown>,
  config: SessionConfig,
  idToken?: string | null,
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const session: ActiveSession = {
    jti: crypto.randomUUID(),
    sub: claims.sub,
    // Never infer step-up from the cookie issue time or group membership.
    mfaAt:
      Array.isArray(claims.amr) &&
      claims.amr.includes("mfa") &&
      isSafeInteger(claims.auth_time) &&
      claims.auth_time > 0 &&
      claims.auth_time <= now
        ? claims.auth_time
        : null,
    groups: normalizeAudiences(
      extractClaimGroups(claims, config.groupsClaim),
      config.audienceMap,
    ),
    iat: now,
    exp: now + config.sessionTtlSeconds,
  };
  await config
    .onLogin?.(session, claims)
    .catch(() => console.warn("Commerce session unavailable"));
  // Keep the id_token server-side in KV keyed by an opaque session id (M-3): only
  // the jti — not PII or a 1–2 KB token — lives in the browser cookie. handleLogout
  // resolves the jti back to the id_token for `id_token_hint` (H9). The id_token is
  // never forwarded to origin (see origin.ts, which only emits sub/groups).
  if (typeof idToken === "string" && idToken && config.kv) {
    await kvPutWithTtl(
      config.kv,
      idTokenKey(session.jti),
      idToken,
      config.sessionTtlSeconds,
    );
  }
  const token = await sign(
    JSON.stringify(session),
    await sessionSigningKey(config),
  );
  return serializeCookie(SESSION_COOKIE, token, {
    maxAge: config.sessionTtlSeconds,
  });
}

export function clearSessionCookie(): string {
  return serializeCookie(SESSION_COOKIE, "", { maxAge: 0 });
}

/**
 * Whether the request carries a (non-empty) session cookie at all, valid or not.
 * Combined with a null readSession() it identifies a stale cookie to clear (A02).
 */
export function hasSessionCookie(req: Request): boolean {
  return !!parseCookies(req.headers.get("cookie"))[SESSION_COOKIE];
}

/**
 * Revoke a session server-side: write the `logout:<jti>` marker until its exp and
 * drop its KV id_token entry. Returns the id_token (for logout's id_token_hint),
 * or null. Shared by logout and by login rotation (H04). The marker write is
 * fail-closed: a state-store outage throws.
 */
export async function revokeSession(
  session: ActiveSession,
  config: Pick<SessionConfig, "kv"> & { marker?: Marker | undefined },
): Promise<string | null> {
  await requireMarker(config)("logout", session.jti, session.exp);
  return takeSessionIdToken(session, config);
}

/** Resolve (and delete) the id_token kept in KV for a session's logout hint (M-3). */
export async function takeSessionIdToken(
  session: Pick<Session, "jti"> | null,
  config: Pick<SessionConfig, "kv">,
): Promise<string | null> {
  if (!session?.jti || !config.kv) return null;
  const idToken = await kvGetFresh(config.kv, idTokenKey(session.jti));
  await config.kv.delete(idTokenKey(session.jti)).catch(() => {});
  return typeof idToken === "string" ? idToken : null;
}

export async function mintStateCookie(
  state: Omit<LoginState, "exp">,
  config: CookieKeyConfig,
): Promise<string> {
  const token = await sign(
    JSON.stringify({ ...state, exp: Math.floor(Date.now() / 1000) + 600 }),
    await stateSigningKey(config),
  );
  return serializeCookie(STATE_COOKIE, token, { maxAge: 600, sameSite: "Lax" });
}

export async function readStateCookie(
  req: Request,
  config: CookieKeyConfig,
): Promise<LoginState | null> {
  return readSignedCookie(
    req,
    STATE_COOKIE,
    await stateSigningKey(config),
    isValidLoginState,
  );
}

export function clearStateCookie(): string {
  return serializeCookie(STATE_COOKIE, "", { maxAge: 0 });
}

/**
 * Read membership from exactly one configured claim (H4). A non-array value
 * (e.g. a string) yields no groups rather than a malformed session — which also
 * avoids the string-claim login loop.
 */
function extractClaimGroups(
  claims: Record<string, unknown>,
  groupsClaim: string | undefined,
): string[] {
  const values = claims[groupsClaim || "groups"];
  return Array.isArray(values)
    ? values.filter((v): v is string => typeof v === "string" && !!v)
    : [];
}

function normalizeAudiences(
  values: string[],
  audienceMap: AudienceMap | undefined = {},
): string[] {
  const entries = Object.entries(audienceMap || {});
  const out = new Set<string>();
  const reverse = new Map<string, string>();
  for (const [audience, rawValues] of entries) {
    if (!Array.isArray(rawValues)) continue;
    for (const raw of rawValues) {
      if (typeof raw === "string" && raw) reverse.set(raw, audience);
    }
  }

  for (const value of values) {
    const audience = reverse.get(value);
    if (audience) out.add(audience);
    else console.info("audience mapping miss", { value });
  }
  return [...out];
}
