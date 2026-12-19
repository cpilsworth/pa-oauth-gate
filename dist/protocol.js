// src/protocol/client.ts
import * as oauth from "oauth4webapi";
function signIn(as, id, redirect, p, transport = fetch) {
  const agent = p.kind === "agent";
  const client = { client_id: id };
  const auth = agent ? oauth.PrivateKeyJwt(p.key) : oauth.ClientSecretBasic(p.secret);
  const options = {
    [oauth.customFetch]: (url, init) => transport(url, init)
  };
  const dest = new URL(redirect);
  if (dest.protocol !== "https:" || dest.search || dest.hash || dest.username || dest.password || !as.authorization_endpoint || !as.token_endpoint || as.require_pushed_authorization_requests)
    throw Error("Unsupported client configuration");
  if (agent && (!p.scopes.length || new URL(id).origin !== dest.origin || new URL(p.resource).protocol !== "https:"))
    throw Error("Invalid agent configuration");
  for (const u of [
    as.issuer,
    as.authorization_endpoint,
    as.token_endpoint,
    as.jwks_uri,
    as.revocation_endpoint
  ])
    if (u && new URL(u).protocol !== "https:") throw Error("HTTPS required");
  async function start() {
    const verifier = oauth.generateRandomCodeVerifier(), nonce = oauth.generateRandomNonce(), state = oauth.generateRandomState();
    const url = new URL(as.authorization_endpoint);
    const params = {
      client_id: id,
      redirect_uri: redirect,
      response_type: "code",
      state,
      code_challenge: await oauth.calculatePKCECodeChallenge(verifier),
      code_challenge_method: "S256",
      ...agent ? { scope: p.scopes.join(" "), prompt: "consent", resource: p.resource } : { scope: "openid", nonce }
    };
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    let used = false;
    const deadline = Date.now() + 3e5;
    return {
      url,
      async finish(callback) {
        if (used || Date.now() >= deadline) throw Error("Expired sign-in");
        used = true;
        if (callback.origin + callback.pathname !== redirect || callback.hash || callback.username || callback.password || (agent || callback.searchParams.has("iss")) && callback.searchParams.get("iss") !== as.issuer)
          throw Error("Invalid callback");
        const q = oauth.validateAuthResponse(as, client, callback, state);
        const response = await oauth.authorizationCodeGrantRequest(
          as,
          client,
          auth,
          q,
          redirect,
          verifier,
          {
            ...options,
            additionalParameters: agent ? { resource: p.resource } : {}
          }
        );
        const tokens = await oauth.processAuthorizationCodeResponse(
          as,
          client,
          response,
          agent ? {} : { expectedNonce: nonce, requireIdToken: true }
        );
        if (agent) {
          if (!tokens.refresh_token) throw Error("Missing refresh token");
          return check(tokens, p.scopes);
        }
        await oauth.validateApplicationLevelSignature(as, response, options);
        const claims = oauth.getValidatedIdTokenClaims(tokens);
        if (!claims?.sub) throw Error("Missing account");
        return {
          kind: "direct",
          account: claims.sub,
          fresh: false
        };
      }
    };
  }
  function check(t, allowed) {
    const scopes2 = t.scope === void 0 ? [...allowed] : t.scope.split(" ");
    if (!agent || t.token_type !== "bearer" || !scopes2.length || scopes2.some((x) => !allowed.some((y) => x === y)))
      throw Error("Unexpected token grant");
    return {
      kind: "grant",
      access: t.access_token,
      refresh: t.refresh_token,
      scopes: scopes2
    };
  }
  async function refresh(token, previous) {
    if (!agent || !previous.length || previous.some((x) => !p.scopes.includes(x)))
      throw Error("Invalid refresh");
    const res = await oauth.refreshTokenGrantRequest(as, client, auth, token, {
      ...options,
      additionalParameters: { resource: p.resource, scope: previous.join(" ") }
    });
    const result = check(
      await oauth.processRefreshTokenResponse(as, client, res),
      previous
    );
    return { ...result, refresh: result.refresh ?? token };
  }
  async function revoke(token) {
    const res = await oauth.revocationRequest(as, client, auth, token, {
      ...options,
      additionalParameters: { token_type_hint: "refresh_token" }
    });
    await oauth.processRevocationResponse(res);
  }
  return { start, refresh, revoke };
}

// src/protocol/discovery.ts
import * as oauth2 from "oauth4webapi";
async function discover(origin, issuer, transport = fetch) {
  const expected = new URL(issuer);
  if (new URL(origin).origin !== origin || !origin.startsWith("https://") || expected.protocol !== "https:" || expected.username || expected.password || expected.search || expected.hash)
    throw Error("Invalid discovery configuration");
  async function read(path) {
    const r = await transport(origin + "/.well-known/" + path, {
      redirect: "error",
      credentials: "omit"
    });
    if (!r.ok) throw Error("Discovery unavailable");
    return r.json();
  }
  const doc = await read("poppy.json"), resource = await read("oauth-protected-resource");
  if (doc?.organization?.domain !== new URL(origin).host || doc.protocol_version !== "1.0" || doc.auth?.disabled === true || resource?.resource !== origin || !Array.isArray(resource.authorization_servers) || !resource.authorization_servers.includes(issuer) || doc.auth?.issuer !== issuer && (resource.authorization_servers.length !== 1 || doc.auth?.issuer !== void 0))
    throw Error("Unexpected company metadata");
  const response = await oauth2.discoveryRequest(expected, {
    algorithm: "oauth2",
    [oauth2.customFetch]: (url, options) => transport(url, {
      method: "GET",
      headers: options.headers,
      redirect: "error",
      credentials: "omit"
    })
  });
  const as = await oauth2.processDiscoveryResponse(expected, response);
  if (as.issuer !== issuer || !Array.isArray(as.protected_resources) || !as.protected_resources.includes(origin) || !as.grant_types_supported?.includes("refresh_token") || !as.grant_types_supported.includes("authorization_code"))
    throw Error("Issuer does not cover resource");
  for (const endpoint of [
    as.authorization_endpoint,
    as.token_endpoint,
    as.revocation_endpoint
  ]) {
    if (!endpoint || new URL(endpoint).origin !== expected.origin)
      throw Error("Unsupported endpoint");
  }
  return as;
}

// src/protocol/resource.ts
import {
  base64url,
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeProtectedHeader,
  importJWK,
  jwtVerify
} from "jose";

// src/policy.ts
var policy = {
  read: "orders:read",
  cancel: "orders:cancel",
  security: null,
  products: null,
  unknown: null
};
function evaluate(a, op, ctx, available = true) {
  if (!available) return "D01";
  if (!Object.hasOwn(policy, op) || op === "unknown" || a.kind === "agent" && op === "security")
    return "D02";
  if (a.kind === "agent" && a.token && (!ctx.validToken || a.token.client !== a.proof.client))
    return "D03";
  if (op === "products") return "D04";
  if (a.kind === "guest") return "D05";
  if (a.kind === "agent") {
    if (!a.token) return "D06";
    if (a.token.account !== ctx.owner) return "D07";
    const need = policy[op];
    if (!need || !a.token.scopes.includes(need) || !ctx.scopes.includes(need))
      return "D08";
  } else {
    if (a.account !== ctx.owner) return "D07";
    if (op !== "read" && !a.fresh) return "D09";
  }
  if (op === "cancel" && !ctx.approved) return "D10";
  return "D11";
}

// src/protocol/resource.ts
var scopes = {
  "orders:read": "Read your order",
  "orders:cancel": "Request cancellation subject to confirmation"
};
var routes = {
  "GET /products": "products",
  "GET /orders/O42": "read",
  "POST /orders/O42/cancel": "cancel"
};
var json = (data, status = 200, challenge) => Response.json(data, {
  status,
  headers: {
    "cache-control": "no-store",
    ...challenge ? { "www-authenticate": challenge } : {}
  }
});
function requireText(x) {
  if (typeof x !== "string" || !x.trim()) throw Error("Missing value");
}
function gateway(c) {
  if (new URL(c.origin).origin !== c.origin || !c.origin.startsWith("https://") || new URL(c.client).protocol !== "https:" || new URL(c.issuer).protocol !== "https:")
    throw Error("Invalid origins");
  const agentKeys = createLocalJWKSet(c.agentKeys), issuerKeys = createLocalJWKSet(c.issuerKeys);
  async function verify(req, raw) {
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
        requiredClaims: ["iat", "exp", "jti"]
      }
    );
    requireText(dh.kid);
    requireText(d.jti);
    const now = Math.floor(Date.now() / 1e3);
    const key = d.cnf?.jwk;
    if (!key || key.kty !== "EC" || key.crv !== "P-256" || "d" in key || d.iat > now || d.exp <= d.iat || d.exp - d.iat > 86400 || h.kid !== await calculateJwkThumbprint(key))
      throw Error("Invalid delegation");
    const { payload: p } = await jwtVerify(jwt, await importJWK(key, "ES256"), {
      algorithms: ["ES256"],
      typ: "poppy-session+jwt",
      issuer: c.client,
      audience: c.issuer,
      maxTokenAge: 60
    });
    requireText(p.sub);
    requireText(p.sid);
    requireText(p.jti);
    if (p.agent_id !== void 0) requireText(p.agent_id);
    const url = new URL(req.url);
    const hash = raw ? base64url.encode(
      new Uint8Array(
        await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(raw)
        )
      )
    ) : void 0;
    if (p.aud !== c.issuer || p.htm !== req.method || p.htu !== url.origin + url.pathname || p.ath !== hash)
      throw Error("Binding failed");
    return {
      proof: { client: c.client, pairwise: p.sub, session: p.sid },
      jti: p.jti,
      until: p.iat + 61,
      ...p.agent_id ? { agent: p.agent_id } : {}
    };
  }
  async function access(raw) {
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
        "jti"
      ]
    });
    requireText(t.sub);
    requireText(t.grant_id);
    requireText(t.scope);
    requireText(t.client_id);
    requireText(t.jti);
    if (t.cnf !== void 0 || t.iat > Date.now() / 1e3 || !Number.isSafeInteger(t.grant_version))
      throw Error("Unsupported token");
    return {
      account: t.sub,
      client: t.client_id,
      grant: t.grant_id,
      version: t.grant_version,
      expires: t.exp,
      scopes: t.scope.split(" ").filter((x) => Object.hasOwn(scopes, x))
    };
  }
  return async function handle(req) {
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
              description: "Order access and cancellation approval requests"
            }
          ]
        });
      if (url.pathname === "/.well-known/oauth-protected-resource")
        return json({
          resource: c.origin,
          authorization_servers: [c.issuer],
          scopes_supported: Object.keys(scopes)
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
                openIdConnectUrl: c.issuer + "/.well-known/openid-configuration"
              }
            }
          },
          paths: Object.fromEntries(
            Object.entries(routes).map(([path, op2]) => {
              const [method, target] = path.split(" ");
              return [
                target,
                {
                  [method.toLowerCase()]: {
                    operationId: op2,
                    security: policy[op2] ? [{ oauth: [policy[op2]] }] : [],
                    responses: {
                      [op2 === "cancel" ? 202 : 200]: {
                        description: "Policy decision"
                      }
                    }
                  }
                }
              ];
            })
          )
        });
    }
    const key = req.method + " " + url.pathname;
    if (!Object.hasOwn(routes, key)) return json({ error: "not_found" }, 404);
    const op = routes[key];
    if (req.headers.has("cookie")) return json({ error: "bad_request" }, 400);
    if (!/^1\.(0|[1-9]\d*)$/.test(req.headers.get("Poppy-Version") ?? ""))
      return json({ error: "version_unsupported" }, 400);
    const authorization = req.headers.get("authorization");
    const raw = authorization?.match(/^Bearer ([^\s,]+)$/i)?.[1] ?? null;
    if (authorization !== null && !raw)
      return json(
        { error: "invalid_token" },
        401,
        'Bearer error="invalid_token"'
      );
    const evidence = await verify(req, raw).catch(() => null);
    if (!evidence) return json({ error: "invalid_session" }, 400);
    const token = raw ? await access(raw).catch(() => null) : null;
    if (raw && !token)
      return json(
        { error: "invalid_token" },
        401,
        'Bearer error="invalid_token"'
      );
    if (token && token.client !== c.client)
      return json({ error: "invalid_session" }, 400);
    try {
      const allowed = token ? await c.active(token) : [];
      const accepted = await c.accept({
        ...evidence,
        ...token && allowed ? { account: token.account } : {}
      });
      if (accepted !== "ok") return json({ error: accepted }, 400);
      const actor = { kind: "agent", proof: evidence.proof, token };
      const rule = evaluate(actor, op, {
        owner: c.owner,
        approved: false,
        validToken: allowed !== null,
        scopes: allowed ?? []
      });
      switch (rule) {
        case "D04":
        case "D11":
          return json({ rule, decision: "allow" });
        case "D03":
          return json(
            { rule, error: "invalid_token" },
            401,
            'Bearer error="invalid_token"'
          );
        case "D06":
          return json({ rule }, 401, 'Bearer scope="' + policy[op] + '"');
        case "D08":
          return json(
            { rule, error: "insufficient_scope" },
            403,
            'Bearer error="insufficient_scope", scope="' + policy[op] + '"'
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

// src/protocol/sessions.ts
function memorySessions() {
  const sessions = /* @__PURE__ */ new Map();
  const proofs = /* @__PURE__ */ new Map();
  const key = (client, sid, pairwise) => JSON.stringify([client, sid, pairwise]);
  const accept = async ({
    proof,
    jti,
    until,
    account,
    agent
  }) => {
    const now = Math.floor(Date.now() / 1e3);
    for (const [id2, t] of proofs) if (t <= now) proofs.delete(id2);
    const replay = JSON.stringify([proof.client, jti]);
    if (until <= now || proofs.has(replay)) return "invalid_session";
    proofs.set(replay, until);
    const id = key(proof.client, proof.session, proof.pairwise);
    const record = sessions.get(id) ?? { agent, ended: false };
    if (record.ended || record.agent !== agent || account && record.account && record.account !== account) {
      record.ended = true;
      return "session_ended";
    }
    if (account) record.account = account;
    sessions.set(id, record);
    return "ok";
  };
  return {
    accept,
    end(client, sid, pairwise) {
      const session = sessions.get(key(client, sid, pairwise));
      if (session) session.ended = true;
    }
  };
}
export {
  discover,
  evaluate,
  gateway,
  memorySessions,
  signIn
};
