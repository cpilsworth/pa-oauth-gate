import { commerceConfig, type CommerceEnv } from "./commerce/config";
import { identity } from "./commerce/exchange";
import { parseRequest, output, fail } from "./commerce/proxy";
import { refPattern, type Caller } from "./commerce/orders";
import { commercePage } from "./commerce/pages";
import { agentHeaders } from "./channel";
import type { Scope } from "./domain";
import type { Negotiation } from "./protocol/negotiation";
import { z } from "zod";
import type { DemoConfig, Action } from "./services/retail-demo";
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
const management = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("revoke"),
    id: z.string().min(1).max(128),
    version: z.int(),
  }),
  z.strictObject({ kind: z.enum(["approve", "deny"]), id: z.uuid() }),
]);
const proposal = z.strictObject({
  reason: z.string().trim().max(160).default(""),
});
async function parseAction(
  req: Request,
  op: string,
  agent: boolean,
): Promise<Action | null> {
  if (op === "read" && req.method === "GET") return { kind: "read" };
  if (op === "security" && req.method === "GET") return { kind: "list" };
  if (req.method !== "POST") return null;
  if (op === "cancel" && !req.body) return { kind: "propose", reason: "" };
  // Only the path is signed. No agent-supplied fields determine this command.
  if (
    agent ||
    req.headers.get("content-type")?.split(";")[0]?.trim() !==
      "application/json"
  )
    return null;
  if (!req.body) return null;
  const reader = req.body.getReader();
  const decoder = new TextDecoder();
  let size = 0,
    text = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 2048) {
      await reader.cancel();
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
  let body: unknown;
  try {
    body = JSON.parse(text + decoder.decode());
  } catch {
    return null;
  }
  if (op === "security") return management.safeParse(body).data ?? null;
  const data = proposal.safeParse(body).data;
  return op === "cancel" && data
    ? { kind: "propose", reason: data.reason }
    : null;
}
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
  const sessions = new WeakMap<
    Request,
    { sessionExpiry: number; mfaAt?: number }
  >();
  const evidence = new WeakMap<
    Caller,
    { sessionExpiry: number; mfaAt?: number }
  >();
  const policy = JSON.stringify([
    publication.profile.name,
    publication.profile.issuer,
    publication.registry.services,
  ]);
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
    if (live) {
      const action = await parseAction(
        req,
        match.operation.id,
        actor.kind === "agent",
      );
      if (!action) return output(fail(400, "bad_request"));
      const ref = match.params.orderId;
      return output(
        await state.commerce({
          kind: "orders",
          actor,
          action,
          policy,
          match,
          ...(ref ? { ref } : {}),
          ...evidence.get(actor),
        }),
      );
    }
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
      ...sessions.get(req),
    });
  };
  async function direct(
    req: Request,
    session: ActiveSession,
  ): Promise<Extract<Actor, { kind: "direct" }> | "unlinked"> {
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
    sessions.set(req, {
      sessionExpiry: session.exp,
      ...(typeof mfaAt === "number" ? { mfaAt } : {}),
    });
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
    evidence.set(actor, sessions.get(req)!);
    return actor;
  }
  const liveSource: OrderSource = {
    async resolve(match, account, actor) {
      if (!actor) return null;
      if (match.operation.id === "security")
        return actor.kind === "direct" ? { owner: account } : null;
      const ref = match.params.orderId;
      if (!ref || !refPattern.test(ref)) return null;
      const r = await state.commerce({
        kind: "orders",
        action: { kind: "lookup" },
        actor,
        policy,
        match,
        ref,
        ...evidence.get(actor),
      });
      if (r.status === 404 || r.status === 403) return null;
      if (r.status !== 200) throw Error("Order authority unavailable");
      return {
        owner: account,
        facts: (r.body as { facts: { status: string; cancellable: boolean } })
          .facts,
      };
    },
  };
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
      const actor = await direct(req, session);
      if (live) {
        if (page === "/orders" || page === "/orders/index")
          return commercePage(req, "order-history");
        const m = page.match(/^\/orders\/([a-z0-9_-]{1,32})(\/cancel)?$/);
        if (!m || actor === "unlinked") return "deny";
        const decision = await orderRead(
          publication.registry,
          liveSource,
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
  const poppy = gateway({
    ...authority,
    ...(demo || live ? { retail } : {}),
    ...(live ? { ...liveSource, commerceOrders: true } : {}),
    async active(token) {
      if (live) {
        const r = await state.commerce({
          kind: "active",
          account: token.account,
          id: token.grant,
          version: token.version,
          client: token.client,
        });
        if (r.status !== 200) throw Error("Grant authority unavailable");
        return r.body as Scope[] | null;
      }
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
      return direct(req, session);
    },
  });
  const api = async (req: Request, trace?: Negotiation) => {
    const path = new URL(req.url).pathname;
    const signal = path === "/api/commerce/session";
    const history = live && path === "/api/orders";
    if (history || signal || path === "/api/commerce/graphql") {
      if (!commerce) return output(fail(404, "not_found"));
      if (agentHeaders(req.headers)) return output(fail(400, "bad_request"));
      if ((signal || history) && req.method !== "GET")
        return output(fail(405, "method_not_allowed"));
      const doc =
        signal || history ? undefined : await parseRequest(req, origin);
      if (doc instanceof Response) return doc;
      try {
        const session = await readSession(req, config);
        const account = session ? await lookup(session.sub) : null;
        let res: Response;
        if (history) {
          if (!session) res = output(fail(401, "login_required"));
          else if (!account)
            res = output({
              status: 200,
              body: { decision: "allow", orders: [] },
            });
          else {
            const actor = await direct(req, session);
            if (actor === "unlinked") return output(fail(403, "forbidden"));
            res = output(
              await state.commerce({
                kind: "orders",
                actor,
                action: { kind: "history" },
                policy,
                ...evidence.get(actor),
              }),
            );
          }
        } else {
          res = output(
            await state.commerce({
              kind: "proxy",
              session: signal,
              get: req.method === "GET",
              ip: req.headers.get("cf-connecting-ip") ?? "",
              ...(doc ? { doc } : {}),
              ...(session ? { bucket: session.jti } : {}),
              ...(session && account
                ? {
                    p: { account, expires: session.exp, jti: session.jti },
                    ...(session.mfaAt ? { mfaAt: session.mfaAt } : {}),
                  }
                : {}),
            }),
          );
        }
        if (!session && hasSessionCookie(req))
          res.headers.append("set-cookie", clearSessionCookie());
        return res;
      } catch {
        return output(fail(503, "commerce_unavailable"));
      }
    }
    const res = await poppy(req, trace);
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
