import type { Negotiation } from "./negotiation";
import type { AccountResolver } from "../accounts";
import {
  publicationResponse,
  endpoint,
  type Publication,
} from "../publishing/profile";
import {
  base64url,
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeProtectedHeader,
  importJWK,
  jwtVerify,
  type JWK,
  type JSONWebKeySet,
} from "jose";
import type { Actor, Token, Proof, UserId, Scope } from "../domain";
import {
  compile,
  prohibited,
  required,
  type Match,
  type Registry,
  type Facts,
} from "../services/registry";
import { decide } from "../policy";
import { channel } from "../channel";
import { retail } from "../services/examples";
export interface Config {
  commerceOrders?: boolean;
  retail?: (
    req: Request,
    match: Match,
    actor: Exclude<Actor, { kind: "guest" }>,
  ) => Promise<Response>;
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
  resolve?: (
    match: Match,
    account: UserId,
    actor?: Exclude<Actor, { kind: "guest" }>,
  ) => Promise<{ owner?: UserId; facts?: Facts } | null>;
  agentKeys: JSONWebKeySet;
  issuerKeys: JSONWebKeySet;
  // Atomic session continuity and replay check. Called only with verified evidence.
  accept: (input: {
    proof: Proof;
    jti: string;
    until: number;
    account?: UserId;
    agent?: string;
  }) => Promise<"ok" | "invalid_session" | "session_ended">;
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
function requireText(x: unknown): asserts x is string {
  if (typeof x !== "string" || !x.trim()) throw Error("Missing value");
}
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
  const agentKeys = createLocalJWKSet(c.agentKeys),
    issuerKeys = createLocalJWKSet(c.issuerKeys);
  async function verify(req: Request, raw: string | null) {
    const jwt = req.headers.get("Poppy-Session");
    requireText(jwt);
    const h = decodeProtectedHeader(jwt);
    requireText(h.poppy_dlg);
    const { payload: d, protectedHeader: dh } = await jwtVerify(
      h.poppy_dlg,
      agentKeys,
      {
        algorithms: ["ES256", "PS384"],
        typ: "poppy-delegation+jwt",
        issuer: c.client,
        requiredClaims: ["iat", "exp", "jti"],
      },
    );
    requireText(dh.kid);
    requireText(d.jti);
    const now = Math.floor(Date.now() / 1000);
    const key = (d.cnf as { jwk?: JWK } | undefined)?.jwk;
    if (
      !key ||
      key.kty !== "EC" ||
      key.crv !== "P-256" ||
      "d" in key ||
      d.iat! > now ||
      d.exp! <= d.iat! ||
      d.exp! - d.iat! > 86400 ||
      h.kid !== (await calculateJwkThumbprint(key))
    )
      throw Error("Invalid delegation");
    const { payload: p } = await jwtVerify(jwt, await importJWK(key, "ES256"), {
      algorithms: ["ES256"],
      typ: "poppy-session+jwt",
      issuer: c.client,
      audience: c.issuer,
      maxTokenAge: 60,
    });
    requireText(p.sub);
    requireText(p.sid);
    requireText(p.jti);
    if (p.agent_id !== undefined) requireText(p.agent_id);
    const url = new URL(req.url);
    const hash = raw
      ? base64url.encode(
          new Uint8Array(
            await crypto.subtle.digest(
              "SHA-256",
              new TextEncoder().encode(raw),
            ),
          ),
        )
      : undefined;
    if (
      p.aud !== c.issuer ||
      p.htm !== req.method ||
      p.htu !== url.origin + url.pathname ||
      p.ath !== hash
    )
      throw Error("Binding failed");
    return {
      proof: { client: c.client, pairwise: p.sub, session: p.sid } as Proof,
      jti: p.jti,
      until: p.iat! + 61,
      ...(p.agent_id ? { agent: p.agent_id } : {}),
    };
  }
  async function access(raw: string) {
    const { payload: t } = await jwtVerify(raw, issuerKeys, {
      issuer: c.issuer,
      audience: c.origin,
      typ: "at+jwt",
      algorithms: ["RS256", "ES256"],
      requiredClaims: [
        "exp",
        "iat",
        "sub",
        "client_id",
        "grant_id",
        "grant_version",
        "scope",
        "jti",
      ],
    });
    requireText(t.sub);
    requireText(t.grant_id);
    requireText(t.scope);
    requireText(t.client_id);
    requireText(t.jti);
    if (
      t.cnf !== undefined ||
      t.iat! > Date.now() / 1000 ||
      !Number.isSafeInteger(t.grant_version)
    )
      throw Error("Unsupported token");
    return {
      account: t.sub,
      client: t.client_id,
      grant: t.grant_id,
      version: t.grant_version,
      expires: t.exp,
      scopes: t.scope.split(" ").filter((x) => Object.hasOwn(scopes, x)),
    } as unknown as Token;
  }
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
    const op = match?.operation,
      challenge = op ? required(op).join(" ") : "";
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
    async function resolveDecision(
      actor: Actor,
      scopes: readonly string[],
      validToken: boolean | "unknown",
    ) {
      if (!match || !op || prohibited(op, actor))
        return json({ rule: "D02", error: "forbidden" }, 403);
      const account =
        actor.kind === "direct"
          ? actor.account
          : actor.kind === "agent" && validToken === true
            ? actor.token?.account
            : undefined;
      if (
        c.commerceOrders &&
        actor.kind === "agent" &&
        account &&
        match.service === "retail"
      ) {
        const preliminary = decide(op, actor, {
          owner: account,
          validToken,
          scopes,
        });
        if (preliminary === "D08")
          return json(
            { rule: "D08", error: "insufficient_scope" },
            403,
            'Bearer error="insufficient_scope", scope="' + challenge + '"',
          );
      }
      let details: { owner?: UserId; facts?: Facts } = {};
      if (
        account &&
        (op.ownership === "required" ||
          (actor.kind === "agent" && op.agent.access === "conditional"))
      ) {
        if (!c.resolve) return json({ rule: "D01", error: "unavailable" }, 503);
        let found: Awaited<ReturnType<typeof c.resolve>>;
        try {
          found = await c.resolve(
            match,
            account,
            actor.kind === "guest" ? undefined : actor,
          );
        } catch {
          return json({ rule: "D01", error: "unavailable" }, 503);
        }
        if (!found) return json({ error: "not_found" }, 404);
        details = found;
      }
      const rule = decide(op, actor, {
        ...details,
        validToken,
        scopes,
      });
      if (
        c.retail &&
        match.service === "retail" &&
        actor.kind !== "guest" &&
        (rule === "D11" || rule === "D10")
      ) {
        const response = await c.retail(req, match, actor);
        if (response.ok) trace?.result({ rule });
        return response;
      }
      switch (rule) {
        case "D01":
          return json({ rule, error: "unavailable" }, 503);
        case "D04":
        case "D11":
          return json({ rule, decision: "allow" });
        case "D03":
          return json(
            { rule, error: "invalid_token" },
            401,
            'Bearer error="invalid_token"',
          );
        case "D05":
          return json({ rule, error: "login_required" }, 401);
        case "D09":
          return json({ rule, error: "mfa_required" }, 403);
        case "D06":
          return json({ rule }, 401, 'Bearer scope="' + challenge + '"');
        case "D08":
          return json(
            { rule, error: "insufficient_scope" },
            403,
            'Bearer error="insufficient_scope", scope="' + challenge + '"',
          );
        case "D10":
          return json({ rule, decision: "approval_required" }, 202);
        default:
          return json({ rule, error: "forbidden" }, 403);
      }
    }
  };
}
