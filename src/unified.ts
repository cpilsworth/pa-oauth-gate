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
import { decide } from "./policy";
import type { Actor, UserId } from "./domain";
import type { Publication } from "./publishing/profile";
import { route } from "./byo-cdn";
import { stateClient, type Namespace } from "./state";

export type Authorities = Pick<
  Config,
  "client" | "agentKeys" | "issuerKeys" | "account" | "resolve" | "active"
> & { demo?: DemoConfig };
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
  const sessions = new WeakMap<
    Request,
    { sessionExpiry: number; mfaAt?: number }
  >();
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
    return {
      kind: "direct",
      account,
      session: session.jti,
      fresh: Number.isSafeInteger(mfaAt) && age >= 0 && age < 300,
    };
  }

  // The retail example authors one order in EDS, including its history row.
  // Gate the HTML and its representations before fetching any of that markup.
  const order = publication.registry.match("GET", "/api/orders/O42");
  function pageCheck(req: Request): PageCheck | undefined {
    if (!publication.profile.services.includes("retail")) return;
    const path = new URL(req.url).pathname.toLowerCase();
    const relative = path.startsWith(contentRoot)
      ? path.slice(contentRoot.length - 1)
      : path;
    if (!/^\/(?:account\/)?orders(?:[./]|$)/.test(relative)) return;
    return async (session) => {
      if (
        !/^\/(?:account\/)?orders(?:\/(?:index|o42(?:\/cancel)?))?(?:\.plain\.html|\.html|\.json)?\/?$/.test(
          relative,
        )
      )
        return "deny";
      if (
        !order ||
        order.service !== "retail" ||
        order.operation.id !== "read" ||
        order.operation.ownership !== "required" ||
        !authority.resolve
      )
        return "unavailable";
      const actor = await direct(req, session);
      if (actor === "unlinked") return "deny";
      const record = await authority.resolve(order, actor.account);
      if (!record) return "deny";
      const rule = decide(order.operation, actor, {
        ...record,
        scopes: [],
        validToken: true,
      });
      if (rule === "D01") return "unavailable";
      return rule === "D11" ? "allow" : "deny";
    };
  }
  const poppy = gateway({
    ...authority,
    ...(demo ? { retail } : {}),
    async active(token) {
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
