import type { Negotiation } from "./negotiation";
import type { AccountResolver } from "../accounts";
import {
  publicationResponse,
  endpoint,
  type Publication,
} from "../publishing/profile";
import type { JSONWebKeySet } from "jose";
import { poppyVerifier } from "./poppy";
import { accessVerifier } from "../oauth/access";
import type { AcceptSession } from "./evidence";
import type { Actor, Token, Scope } from "../domain";
import { compile, type Registry } from "../services/registry";
import { dispatch, type ServiceAccess } from "../services/dispatch";
import { channel } from "../channel";
import { retail } from "../services/examples";
export interface Config extends ServiceAccess {
  origin: string;
  issuer: string;
  name: string;
  client: string;
  registry?: Registry;
  account?: AccountResolver;
  browser?: (
    req: Request,
  ) => Promise<Extract<Actor, { kind: "direct" }> | "unlinked" | null>;
  publication?: Publication;
  agentKeys: JSONWebKeySet;
  issuerKeys: JSONWebKeySet;
  // Atomic session continuity and replay check. Called only with verified evidence.
  accept: AcceptSession;
  active: (token: Token) => Promise<readonly Scope[] | null>;
}
const respond = (data: unknown, status = 200, challenge?: string) =>
  Response.json(data, {
    status,
    headers: {
      "cache-control": "no-store",
      ...(challenge ? { "www-authenticate": challenge } : {}),
    },
  });
export function gateway(c: Config) {
  if (
    new URL(c.origin).origin !== c.origin ||
    !c.origin.startsWith("https://") ||
    new URL(c.client).protocol !== "https:" ||
    new URL(c.issuer).protocol !== "https:"
  )
    throw Error("Invalid origins");
  const pub = c.publication;
  if (
    pub &&
    (c.registry ||
      c.origin !== pub.profile.site ||
      c.name !== pub.profile.name ||
      c.issuer !== pub.profile.issuer)
  )
    throw Error("Publication and gateway configuration differ");
  const registry = pub?.registry ?? c.registry ?? compile([retail]);
  const { scopes } = registry;
  const docs = registry.documents(c.origin, c.issuer, c.name);
  const verify = poppyVerifier(c);
  const access = accessVerifier(c, scopes);
  return async function handle(req: Request, trace?: Negotiation) {
    function json(...args: Parameters<typeof respond>) {
      trace?.result(args[0]);
      return respond(...args);
    }
    const url = new URL(req.url);
    if (pub) {
      const result = publicationResponse(pub, req);
      if (result) return result;
    }
    if (url.origin !== c.origin) return json({ error: "invalid_origin" }, 400);
    if (!pub && req.method === "GET" && Object.hasOwn(docs, url.pathname))
      return json(docs[url.pathname as keyof typeof docs]);
    if (pub && url.pathname === endpoint) {
      if (req.method !== "GET")
        return json({ error: "method_not_allowed" }, 405);
      if (req.headers.has("authorization") || req.headers.has("cookie"))
        return json({ error: "invalid_request" }, 400);
      if (!/^1\.(0|[1-9]\d*)$/.test(req.headers.get("Poppy-Version") ?? ""))
        return json({ error: "version_unsupported" }, 400);
      const session = await verify(req, null).catch(() => null);
      trace?.verified(session?.proof);
      if (!session) return json({ error: "invalid_session" }, 400);
      try {
        const status = await c.accept(session);
        trace?.accepted(status);
        return status === "ok" ? json(pub.tasks) : json({ error: status }, 400);
      } catch {
        return json({ error: "unavailable" }, 503);
      }
    }
    // Unknown and channel-prohibited operations are decided (D02) only after
    // the caller has been verified, like every other decision.
    // The opt-in account command has the same owner, MFA and channel
    // requirements as the account security view. It is never published to agents.
    const management =
      c.retail &&
      req.method === "POST" &&
      url.pathname === "/api/account/security";
    const match = registry.match(management ? "GET" : req.method, url.pathname);
    trace?.matched(match);
    const op = match?.operation;
    const resolveDecision = (
      actor: Actor,
      scopes: readonly string[],
      validToken: boolean | "unknown",
    ) =>
      dispatch(c, req, match, actor, scopes, validToken, json, (rule) =>
        trace?.result({ rule }),
      );
    const mode = channel(req, c.origin);
    if (mode === "reject") return json({ error: "mixed_credentials" }, 400);
    if (mode === "csrf") return json({ error: "invalid_origin" }, 403);
    if (mode === "browser" && c.browser) {
      let actor: Actor;
      try {
        const session = await c.browser(req);
        if (session === "unlinked" && op?.human !== "public")
          return json({ rule: "D07", error: "forbidden" }, 403);
        actor = session && session !== "unlinked" ? session : { kind: "guest" };
      } catch {
        return json({ error: "unavailable" }, 503);
      }
      return resolveDecision(actor, [], true);
    }
    if (req.headers.has("cookie")) return json({ error: "bad_request" }, 400);
    if (!/^1\.(0|[1-9]\d*)$/.test(req.headers.get("Poppy-Version") ?? ""))
      return json({ error: "version_unsupported" }, 400);
    const authorization = req.headers.get("authorization");
    const raw = authorization?.match(/^Bearer ([^\s,]+)$/i)?.[1] ?? null;
    if (authorization !== null && !raw)
      return json(
        { error: "invalid_token" },
        401,
        'Bearer error="invalid_token"',
      );
    const evidence = await verify(req, raw).catch(() => null);
    trace?.verified(evidence?.proof);
    if (!evidence) return json({ error: "invalid_session" }, 400);
    let token = raw ? await access(raw).catch(() => null) : null;
    if (raw) trace?.checkedToken(!!token);
    if (raw && !token)
      return json(
        { error: "invalid_token" },
        401,
        'Bearer error="invalid_token"',
      );
    if (token && token.client !== c.client)
      return json({ error: "invalid_session" }, 400);
    if (token && c.account) {
      try {
        const account = await c.account({
          channel: "agent",
          issuer: c.issuer,
          client: token.client,
          subject: token.account,
        });
        if (!account) return json({ rule: "D07", error: "forbidden" }, 403);
        token = { ...token, account };
      } catch {
        return json({ rule: "D01", error: "unavailable" }, 503);
      }
    }
    // An unreachable grant authority leaves token validity unknown. The
    // session check (A05/A06) still runs; the decision then gives D01 if it
    // needs the token.
    let allowed: readonly string[] | null | "unknown" = [];
    if (token) allowed = await c.active(token).catch(() => "unknown" as const);
    if (token) trace?.authority(token, allowed);
    let accepted: Awaited<ReturnType<Config["accept"]>>;
    try {
      accepted = await c.accept({
        ...evidence,
        ...(token && Array.isArray(allowed) ? { account: token.account } : {}),
      });
    } catch {
      return json({ error: "unavailable" }, 503);
    }
    trace?.accepted(accepted);
    if (accepted !== "ok") return json({ error: accepted }, 400);
    const actor: Actor = { kind: "agent", proof: evidence.proof, token };
    return resolveDecision(
      actor,
      Array.isArray(allowed) ? allowed : [],
      allowed === "unknown" ? "unknown" : allowed !== null,
    );
  };
}
