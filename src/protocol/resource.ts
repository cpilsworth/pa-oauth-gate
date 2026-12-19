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
import type { Actor, Token, Proof, UserId, Scope, Operation } from "../domain";
import { evaluate, policy } from "../policy";
export interface Config {
  origin: string;
  issuer: string;
  name: string;
  client: string;
  owner: UserId;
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
const scopes = {
  "orders:read": "Read your order",
  "orders:cancel": "Request cancellation subject to confirmation",
};
const routes = {
  "GET /products": "products",
  "GET /orders/O42": "read",
  "POST /orders/O42/cancel": "cancel",
} as const;
const json = (data: unknown, status = 200, challenge?: string) =>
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
  return async function handle(req: Request) {
    const url = new URL(req.url);
    if (url.origin !== c.origin) return json({ error: "invalid_origin" }, 400);
    if (req.method === "GET") {
      if (url.pathname === "/.well-known/poppy.json")
        return json({
          protocol_version: "1.0",
          organization: { name: c.name, domain: url.host },
          auth: { issuer: c.issuer, scopes },
          apis: [
            {
              type: "openapi",
              url: c.origin + "/openapi.json",
              description: "Order access and cancellation approval requests",
            },
          ],
        });
      if (url.pathname === "/.well-known/oauth-protected-resource")
        return json({
          resource: c.origin,
          authorization_servers: [c.issuer],
          scopes_supported: Object.keys(scopes),
        });
      if (url.pathname === "/openapi.json")
        return json({
          openapi: "3.1.0",
          info: { title: c.name, version: "1.0" },
          servers: [{ url: c.origin }],
          components: {
            securitySchemes: {
              oauth: {
                type: "openIdConnect",
                openIdConnectUrl:
                  c.issuer + "/.well-known/openid-configuration",
              },
            },
          },
          paths: Object.fromEntries(
            Object.entries(routes).map(([path, op]) => {
              const [method, target] = path.split(" ");
              return [
                target,
                {
                  [method!.toLowerCase()]: {
                    operationId: op,
                    security: policy[op] ? [{ oauth: [policy[op]] }] : [],
                    responses: {
                      [op === "cancel" ? 202 : 200]: {
                        description: "Policy decision",
                      },
                    },
                  },
                },
              ];
            }),
          ),
        });
    }
    const key = req.method + " " + url.pathname;
    if (!Object.hasOwn(routes, key)) return json({ error: "not_found" }, 404);
    const op: Operation = routes[key as keyof typeof routes];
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
    if (!evidence) return json({ error: "invalid_session" }, 400);
    const token = raw ? await access(raw).catch(() => null) : null;
    if (raw && !token)
      return json(
        { error: "invalid_token" },
        401,
        'Bearer error="invalid_token"',
      );
    if (token && token.client !== c.client)
      return json({ error: "invalid_session" }, 400);
    try {
      const allowed = token ? await c.active(token) : [];
      const accepted = await c.accept({
        ...evidence,
        ...(token && allowed ? { account: token.account } : {}),
      });
      if (accepted !== "ok") return json({ error: accepted }, 400);
      const actor: Actor = { kind: "agent", proof: evidence.proof, token };
      const rule = evaluate(actor, op, {
        owner: c.owner,
        approved: false,
        validToken: allowed !== null,
        scopes: allowed ?? [],
      });
      switch (rule) {
        case "D04":
        case "D11":
          return json({ rule, decision: "allow" });
        case "D03":
          return json(
            { rule, error: "invalid_token" },
            401,
            'Bearer error="invalid_token"',
          );
        case "D06":
          return json({ rule }, 401, 'Bearer scope="' + policy[op] + '"');
        case "D08":
          return json(
            { rule, error: "insufficient_scope" },
            403,
            'Bearer error="insufficient_scope", scope="' + policy[op] + '"',
          );
        case "D10":
          return json({ rule, decision: "approval_required" }, 202);
        default:
          return json({ rule, error: "forbidden" }, 403);
      }
    } catch {
      return json({ error: "unavailable" }, 503);
    }
  };
}
