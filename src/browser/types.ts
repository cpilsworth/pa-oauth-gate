// Shared types for the browser gate. Every module accepts only the config fields
// it reads, so callers (and tests) can pass a narrower object than GateConfig.

export type Tier = "public" | "protected" | "secured";
export type PolicySource = "auto" | "worker" | "required";

export interface PolicyRule {
  path: string;
  tier: Tier;
  audience?: string[];
}

export interface AccessPolicy {
  rules: PolicyRule[];
  default_tier: Tier;
}

/** Audience name -> raw IdP group values that grant it. */
export type AudienceMap = Record<string, unknown>;

export interface GateRoutes {
  callback: string;
  logout: string;
}

/**
 * Single-use and revocation markers kept in the GateState Durable Object
 * (src/state.ts): "consume" records a login state once, "logout" revokes a
 * session id, "revoked" reports whether it was revoked.
 */
export type Marker = (
  kind: "consume" | "logout" | "revoked",
  id: string,
  until: number,
) => Promise<boolean>;

/** The subset of a Cloudflare KV namespace the gate uses. */
export interface KvStore {
  get(key: string): Promise<string | null>;
  get(key: string, type: "json"): Promise<unknown>;
  put(
    key: string,
    value: string,
    options?: { expirationTtl?: number },
  ): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Worker bindings read by loadConfig. Values arrive as untyped bindings. */
export interface GateEnv {
  OIDC_ISSUER?: string | undefined;
  CLIENT_ID?: string | undefined;
  OIDC_CLIENT_SECRET?: string | undefined;
  REDIRECT_URI?: string | undefined;
  SCOPES?: string | undefined;
  GROUPS_CLAIM?: string | undefined;
  SESSION_TTL?: string | undefined;
  SESSION_HMAC_KEY?: string | undefined;
  ORIGIN_HOSTNAME?: string | undefined;
  FORWARDED_HOST?: string | undefined;
  PUSH_INVALIDATION?: string | undefined;
  ROUTES?: string | undefined;
  ACCESS_POLICY?: string | undefined;
  POLICY_SOURCE?: string | undefined;
  POLICY_SITE_ID?: string | undefined;
  POLICY_HMAC_KEY?: string | undefined;
  POLICY_REFRESH_TTL_SECONDS?: string | undefined;
  POLICY_STALE_TTL_SECONDS?: string | undefined;
  AUDIENCE_MAP?: string | undefined;
  WORKER_MANAGED_PATHS?: string | undefined;
  PROFILE_NAME?: string | undefined;
  OIDC_CACHE?: unknown;
  marker?: Marker | undefined;
  onLogin?:
    | ((
        session: Session & { jti: string },
        claims: Record<string, unknown>,
      ) => Promise<void>)
    | undefined;
}

/** Inputs bound into the derived cookie signing keys. */
export interface CookieKeyConfig {
  sessionKey: string;
  issuer?: string | undefined;
  clientId?: string | undefined;
  redirectUri?: string | undefined;
  profileName?: string | undefined;
}

export interface SessionConfig extends CookieKeyConfig {
  marker?: Marker | undefined;
  onLogin?:
    | ((
        session: Session & { jti: string },
        claims: Record<string, unknown>,
      ) => Promise<void>)
    | undefined;
  kv?: KvStore | null | undefined;
  groupsClaim?: string | undefined;
  audienceMap?: AudienceMap | undefined;
  sessionTtlSeconds: number;
}

export interface JwtConfig {
  issuer: string;
  clientId: string;
  kv?: KvStore | null | undefined;
}

export interface OidcConfig extends SessionConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scopes: string;
}

export interface OriginConfig {
  originHostname: string;
  forwardedHost: string;
  pushInvalidation?: boolean | undefined;
}

export interface PolicyConfig {
  policy: AccessPolicy;
  policySource: PolicySource;
  policySiteId: string;
  policyHmacKey: string;
  policyRefreshTtlSeconds: number;
  policyStaleTtlSeconds: number;
  kv?: KvStore | null | undefined;
}

export interface GateConfig extends OidcConfig, OriginConfig, PolicyConfig {
  marker: Marker | undefined;
  profileName: string | undefined;
  groupsClaim: string;
  audienceMap: AudienceMap;
  kv: KvStore | null;
  routes: GateRoutes;
  workerManagedPaths: string[];
}

/** The signed session cookie body. */
export interface Session {
  jti?: string;
  sub: string;
  mfaAt?: number | null;
  groups: string[];
  iat: number;
  exp: number;
}

/** The signed login-state cookie body. */
export interface LoginState {
  state: string;
  nonce: string;
  verifier: string;
  returnTo: string;
  stepUp?: { session: string; started: number };
  exp: number;
}

/** Verified ID token claims; other claims stay untyped. */
export interface IdTokenClaims {
  [claim: string]: unknown;
  sub: string;
  iss: string;
  iat: number;
  exp: number;
}
