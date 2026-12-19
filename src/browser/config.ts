import { DEFAULT_WORKER_MANAGED_PATHS } from "./policy-defaults";
import type {
  AccessPolicy,
  AudienceMap,
  GateConfig,
  GateEnv,
  GateRoutes,
  KvStore,
  PolicySource,
} from "./types";

const MIN_HMAC_KEY_BYTES = 32;
const encoder = new TextEncoder();

// Stable parsed-JSON references (S4). Parsing `ACCESS_POLICY` / `WORKER_MANAGED_PATHS`
// to a fresh object each request would defeat policy.ts's compile-once cache, so we
// memoize by the raw string: a warm isolate reuses the same object reference, and
// the matcher is compiled exactly once for it.
const parsedJsonCache = new Map<string, unknown>();

/**
 * Build the worker Config from Cloudflare bindings. Unlike the Fastly sibling's
 * async ConfigStore/SecretStore, CF exposes everything synchronously on `env`.
 */
export function loadConfig(env: GateEnv): GateConfig {
  const sessionKey = requiredKey(env, "SESSION_HMAC_KEY");
  const clientSecret = required(env, "OIDC_CLIENT_SECRET");
  const policySource = env.POLICY_SOURCE || "auto";
  if (!isPolicySource(policySource))
    throw new Error(`Invalid POLICY_SOURCE: ${policySource}`);
  const policyHmacKey = optionalKey(env, "POLICY_HMAC_KEY");
  return {
    issuer: trimSlash(required(env, "OIDC_ISSUER")),
    clientId: required(env, "CLIENT_ID"),
    clientSecret,
    marker: env.marker,
    profileName: env.PROFILE_NAME,
    redirectUri: required(env, "REDIRECT_URI"),
    scopes: env.SCOPES || "openid profile email",
    // Single, explicit source for group/role membership (H4). No silent
    // `groups || roles` fallback — only this claim is read, so an unexpected
    // claim can't grant access. Auth0 deployments set the namespaced claim.
    groupsClaim: env.GROUPS_CLAIM || "groups",
    sessionTtlSeconds: positiveInt(env.SESSION_TTL, "SESSION_TTL", "3600"),
    sessionKey,
    originHostname: required(env, "ORIGIN_HOSTNAME"),
    forwardedHost: required(env, "FORWARDED_HOST"),
    pushInvalidation: env.PUSH_INVALIDATION === "enabled",
    routes: parseJsonMemo<GateRoutes>(
      env.ROUTES || '{"callback":"/.auth/callback","logout":"/.auth/logout"}',
    ),
    policy: parseJsonMemo<AccessPolicy>(
      env.ACCESS_POLICY || '{"rules":[],"default_tier":"protected"}',
    ),
    policySource,
    policySiteId: env.POLICY_SITE_ID || "",
    policyHmacKey,
    policyRefreshTtlSeconds: positiveInt(
      env.POLICY_REFRESH_TTL_SECONDS,
      "POLICY_REFRESH_TTL_SECONDS",
      "60",
    ),
    policyStaleTtlSeconds: positiveInt(
      env.POLICY_STALE_TTL_SECONDS,
      "POLICY_STALE_TTL_SECONDS",
      "900",
    ),
    audienceMap: parseJsonMemo<AudienceMap>(env.AUDIENCE_MAP || "{}"),
    workerManagedPaths: parseJsonMemo<string[]>(
      env.WORKER_MANAGED_PATHS || JSON.stringify(DEFAULT_WORKER_MANAGED_PATHS),
    ),
    // Untyped binding: a Cloudflare KV namespace when configured.
    kv: (env.OIDC_CACHE as KvStore | undefined) || null,
  };
}

type StringBinding = {
  [K in keyof GateEnv]-?: NonNullable<GateEnv[K]> extends string ? K : never;
}[keyof GateEnv];

function isPolicySource(value: string): value is PolicySource {
  return value === "auto" || value === "worker" || value === "required";
}

function required(env: GateEnv, key: StringBinding): string {
  const v = env[key];
  if (!v) throw new Error(`Missing required binding: ${key}`);
  return v;
}

/** A required secret that must also be long enough to be a sound HMAC key (H6). */
function requiredKey(env: GateEnv, key: StringBinding): string {
  const v = required(env, key);
  assertKeyLength(key, v);
  return v;
}

/** An optional secret; when present it must still meet the key-length floor (H6). */
function optionalKey(env: GateEnv, key: StringBinding): string {
  const v = env[key] || "";
  if (v) assertKeyLength(key, v);
  return v;
}

function assertKeyLength(key: string, value: string): void {
  if (encoder.encode(value).length < MIN_HMAC_KEY_BYTES) {
    throw new Error(`${key} must be at least ${MIN_HMAC_KEY_BYTES} bytes`);
  }
}

/** Parse a positive-integer config value; reject NaN/≤0 so a bad TTL can't
 *  produce `exp: NaN` and a silent login loop (H6). */
function positiveInt(
  raw: string | undefined,
  name: string,
  fallback: string,
): number {
  const text = raw == null || raw === "" ? fallback : raw;
  const n = parseInt(text, 10);
  if (!Number.isInteger(n) || n <= 0)
    throw new Error(`${name} must be a positive integer, got: ${raw}`);
  return n;
}

/** Parse a JSON binding. The shape is trusted operator config, not validated. */
function parseJsonMemo<T>(text: string): T {
  let obj = parsedJsonCache.get(text);
  if (obj === undefined) {
    obj = JSON.parse(text);
    parsedJsonCache.set(text, obj);
  }
  return obj as T;
}

function trimSlash(s: string | undefined): string {
  return (s || "").replace(/\/$/, "");
}
