import { identity } from "./commerce/exchange";
import { commerceAdapter } from "./commerce/adapter";
import { commerceConfig, type CommerceEnv } from "./commerce/config";
import { commercePage } from "./commerce/pages";
import type { Negotiation } from "./protocol/negotiation";
import { parseAction } from "./services/orders-api";
import type { DemoConfig } from "./services/retail-demo";
import site, { type PageCheck } from "./browser";
import {
  clearSessionCookie,
  hasSessionCookie,
  readSession,
  type ActiveSession,
} from "./browser/session";
import { loadConfig } from "./browser/config";
import { gateway, type Config } from "./protocol/resource";
import {
  orderHistory,
  orderRead,
  type OrderSource,
} from "./services/order-history";
import type { Actor, UserId } from "./domain";
import type { Publication } from "./publishing/profile";
import { route } from "./byo-cdn";
import { stateClient, type Namespace } from "./state";

export type Authorities = Pick<
  Config,
  "client" | "agentKeys" | "issuerKeys" | "account" | "active"
> &
  OrderSource & { demo?: DemoConfig };
export interface BrowserEnv extends CommerceEnv {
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
  let commerce: ReturnType<typeof commerceConfig>;
  try {
    commerce = commerceConfig(env);
  } catch {
    if (env.COMMERCE_ORDERS !== undefined && env.COMMERCE_ORDERS !== "false")
      throw Error("Invalid Commerce configuration");
  }
  const live = commerce?.orders === true;
  if (
    live &&
    (!authority.account ||
      authority.demo ||
      !publication.profile.services.includes("retail"))
  )
    throw Error("Invalid Commerce orders configuration");
  const lookup = (subject: string) =>
    authority.account?.({
      channel: "browser",
      issuer,
      client: env.CLIENT_ID,
      subject,
    });
  const browserEnv = {
    ...(commerce
      ? {
          async onLogin(
            session: ActiveSession,
            claims: Record<string, unknown>,
          ) {
            const data = identity(claims);
            if (!data) return;
            const account = await lookup(session.sub);
            if (account)
              await state.commerce({
                kind: "remember",
                p: { jti: session.jti, account, expires: session.exp },
                identity: data,
              });
          },
        }
      : {}),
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
  const evidence = new WeakMap<
    Exclude<Actor, { kind: "guest" }>,
    { sessionExpiry: number; mfaAt?: number }
  >();
  const policy = JSON.stringify([
    publication.profile.name,
    publication.profile.issuer,
    publication.registry.services,
  ]);
  const adapter = commerceAdapter({
    send: state.commerce,
    policy,
    origin,
    live,
    enabled: !!commerce,
    lookup,
    session: (req) => readSession(req, config),
    direct,
    timing: (actor) => evidence.get(actor),
  });
  const demo = authority.demo;
  const cancel = publication.registry.match("POST", "/api/orders/O42/cancel");
  if (
    demo &&
    (!authority.account ||
      !cancel ||
      cancel.service !== "retail" ||
      publication.profile.services.length !== 1)
  )
    throw Error("Retail demo configuration invalid");
  const retail: Config["retail"] = async (req, match, actor) => {
    if (!demo || !cancel) throw Error("Demo unavailable");
    if (match.operation.id !== "security" && match.params.orderId !== "O42")
      return Response.json({ error: "not_found" }, { status: 404 });
    const action = await parseAction(
      req,
      match.operation.id,
      actor.kind === "agent",
    );
    if (!action)
      return Response.json({ error: "bad_request" }, { status: 400 });
    return state.retail({
      ...demo,
      actor,
      cancel,
      action,
      ...evidence.get(actor),
    });
  };
  async function direct(
    session: ActiveSession,
  ): Promise<Extract<Actor, { kind: "direct" }> | "unlinked"> {
    const account = authority.account
      ? await lookup(session.sub)
      : (session.sub as UserId);
    if (!account) return "unlinked";
    const mfaAt = session.mfaAt;
    const timing = {
      sessionExpiry: session.exp,
      ...(typeof mfaAt === "number" ? { mfaAt } : {}),
    };
    const age =
      typeof mfaAt === "number"
        ? Math.floor(Date.now() / 1000) - mfaAt
        : Number.NaN;
    const actor: Extract<Actor, { kind: "direct" }> = {
      kind: "direct",
      account,
      session: session.jti,
      fresh: Number.isSafeInteger(mfaAt) && age >= 0 && age < 300,
    };
    evidence.set(actor, timing);
    return actor;
  }
  // History is personalised on the Worker. Only the O42 detail and
  // cancellation templates are authored in the single-order retail example.
  function pageCheck(req: Request): PageCheck | undefined {
    if (!publication.profile.services.includes("retail")) return;
    const path = new URL(req.url).pathname.toLowerCase();
    const relative = path.startsWith(contentRoot)
      ? path.slice(contentRoot.length - 1)
      : path;
    if (
      live &&
      /^\/account\/security(?:\.plain)?(?:\.html)?\/?$/.test(relative)
    )
      return async () =>
        ["GET", "HEAD"].includes(req.method)
          ? commercePage(req, "agent-access")
          : "deny";
    if (!/^\/(?:account\/)?orders(?:[./]|$)/.test(relative)) return;
    const page = relative
      .replace(/^\/account\//, "/")
      .replace(/\/$/, "")
      .replace(/(?:\.plain)?\.html$/, "");
    return async (session) => {
      if (!["GET", "HEAD"].includes(req.method)) return "deny";
      const actor = await direct(session);
      if (live) {
        if (page === "/orders" || page === "/orders/index")
          return commercePage(req, "order-history");
        const m = page.match(/^\/orders\/([a-z0-9_-]{1,32})(\/cancel)?$/);
        if (!m || actor === "unlinked") return "deny";
        const decision = await orderRead(
          publication.registry,
          adapter,
          actor,
          m[1]!.toUpperCase(),
        );
        return decision === "allow"
          ? commercePage(req, m[2] ? "order-cancellation" : "order-detail")
          : decision;
      }
      if (page === "/orders" || page === "/orders/index")
        return orderHistory(req, publication.registry, authority, actor);
      if (
        actor === "unlinked" ||
        (page !== "/orders/o42" && page !== "/orders/o42/cancel")
      )
        return "deny";
      return orderRead(publication.registry, authority, actor, "O42");
    };
  }
  const resource = gateway({
    ...authority,
    ...(demo ? { retail } : {}),
    ...(live
      ? {
          resolve: adapter.resolve,
          retail: adapter.retail,
          commerceOrders: true,
        }
      : {}),
    async active(token) {
      if (live) return adapter.active(token);
      const scopes = await authority.active(token);
      if (!demo || !scopes) return scopes;
      const g = demo.grants.find(
        (g) =>
          g.id === token.grant &&
          g.account === token.account &&
          g.client === token.client &&
          g.version === token.version,
      );
      return g && !(await state.disconnected(g)) ? scopes : null;
    },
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
      return direct(session);
    },
  });
  const api = async (req: Request, trace?: Negotiation) => {
    const handled = await adapter.browserApi(req);
    if (handled) return handled;
    const res = await resource(req, trace);
    if (stale.has(req)) res.headers.append("set-cookie", clearSessionCookie());
    return res;
  };
  return (request: Request, trace?: Negotiation) =>
    route(request, {
      SITE_ORIGIN: origin,
      CONTENT_ROOT: contentRoot,
      pages: {
        fetch: async (req) => site.fetch(req, browserEnv, pageCheck(req)),
      },
      api: { fetch: (req) => api(req, trace) },
    });
}
