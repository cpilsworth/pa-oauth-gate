import type { Negotiation } from "./protocol/negotiation";
import site from "./browser";
import {
  clearSessionCookie,
  hasSessionCookie,
  readSession,
} from "./browser/session";
import { loadConfig } from "./browser/config";
import { gateway, type Config } from "./protocol/resource";
import type { UserId } from "./domain";
import type { Publication } from "./publishing/profile";
import { route } from "./byo-cdn";
import { stateClient, type Namespace } from "./state";

export type Authorities = Pick<
  Config,
  "client" | "agentKeys" | "issuerKeys" | "account" | "resolve" | "active"
>;
export interface BrowserEnv {
  AGENT_LOGS?: string;
  GATE_STATE: Namespace;
  CLIENT_ID: string;
  OIDC_CLIENT_SECRET: string;
  SESSION_HMAC_KEY: string;
  ORIGIN_HOSTNAME: string;
  OIDC_CACHE?: unknown;
  ACCESS_POLICY?: string;
  POLICY_SOURCE?: string;
  POLICY_SITE_ID?: string;
  POLICY_HMAC_KEY?: string;
  GROUPS_CLAIM?: string;
  AUDIENCE_MAP?: string;
  SESSION_TTL?: string;
  SCOPES?: string;
  PUSH_INVALIDATION?: string;
}
export function unified(
  publication: Publication,
  env: BrowserEnv,
  authority: Authorities,
) {
  const { site: origin, issuer, name, contentRoot } = publication.profile;
  const state = stateClient(env.GATE_STATE, JSON.stringify([origin, issuer]));
  const browserEnv = {
    ...env,
    marker: state.marker,
    PROFILE_NAME: name,
    OIDC_ISSUER: issuer,
    FORWARDED_HOST: new URL(origin).host,
    REDIRECT_URI: origin + "/.auth/callback",
    ROUTES: JSON.stringify({
      callback: "/.auth/callback",
      logout: "/.auth/logout",
    }),
  };
  const config = loadConfig(browserEnv);
  // Requests whose session cookie was present but invalid (A02): the API answers
  // them as a guest, and the response must also clear the stale cookie.
  const stale = new WeakSet<Request>();
  const poppy = gateway({
    ...authority,
    publication,
    origin,
    issuer,
    name,
    accept: state.accept,
    async browser(req) {
      const session = await readSession(req, config);
      if (!session) {
        if (hasSessionCookie(req)) stale.add(req);
        return null;
      }
      // Sessions without a step-up record (mfaAt null) are never fresh.
      const account = authority.account
        ? await authority.account({
            channel: "browser",
            issuer,
            client: env.CLIENT_ID,
            subject: session.sub,
          })
        : (session.sub as UserId);
      if (!account) return "unlinked";
      const mfaAt = session.mfaAt;
      const age =
        typeof mfaAt === "number"
          ? Math.floor(Date.now() / 1000) - mfaAt
          : Number.NaN;
      return {
        kind: "direct",
        account,
        session: session.jti,
        fresh: Number.isSafeInteger(mfaAt) && age >= 0 && age < 300,
      };
    },
  });
  const api = async (req: Request, trace?: Negotiation) => {
    const res = await poppy(req, trace);
    if (stale.has(req)) res.headers.append("set-cookie", clearSessionCookie());
    return res;
  };
  return (request: Request, trace?: Negotiation) =>
    route(request, {
      SITE_ORIGIN: origin,
      CONTENT_ROOT: contentRoot,
      pages: { fetch: async (req) => site.fetch(req, browserEnv) },
      api: { fetch: (req) => api(req, trace) },
    });
}
