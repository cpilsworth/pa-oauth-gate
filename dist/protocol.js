// src/protocol/client.ts
import * as oauth from "oauth4webapi";
function signIn(as, id, redirect, p, transport = fetch) {
  const agent2 = p.kind === "agent";
  const client = { client_id: id };
  const auth = agent2 ? oauth.PrivateKeyJwt(p.key) : oauth.ClientSecretBasic(p.secret);
  const options = {
    [oauth.customFetch]: (url, init) => transport(url, init)
  };
  const dest = new URL(redirect);
  if (dest.protocol !== "https:" || dest.search || dest.hash || dest.username || dest.password || !as.authorization_endpoint || !as.token_endpoint || as.require_pushed_authorization_requests)
    throw Error("Unsupported client configuration");
  if (agent2 && (!p.scopes.length || new URL(id).origin !== dest.origin || new URL(p.resource).protocol !== "https:"))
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
      ...agent2 ? { scope: p.scopes.join(" "), prompt: "consent", resource: p.resource } : { scope: "openid", nonce }
    };
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    let used = false;
    const deadline = Date.now() + 3e5;
    return {
      url,
      async finish(callback) {
        if (used || Date.now() >= deadline) throw Error("Expired sign-in");
        used = true;
        if (callback.origin + callback.pathname !== redirect || callback.hash || callback.username || callback.password || (agent2 || callback.searchParams.has("iss")) && callback.searchParams.get("iss") !== as.issuer)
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
            additionalParameters: agent2 ? { resource: p.resource } : {}
          }
        );
        const tokens = await oauth.processAuthorizationCodeResponse(
          as,
          client,
          response,
          agent2 ? {} : { expectedNonce: nonce, requireIdToken: true }
        );
        if (agent2) {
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
    const scopes = t.scope === void 0 ? [...allowed] : t.scope.split(" ");
    if (!agent2 || t.token_type !== "bearer" || !scopes.length || scopes.some((x) => !allowed.some((y) => x === y)))
      throw Error("Unexpected token grant");
    return {
      kind: "grant",
      access: t.access_token,
      refresh: t.refresh_token,
      scopes
    };
  }
  async function refresh(token, previous) {
    if (!agent2 || !previous.length || previous.some((x) => !p.scopes.includes(x)))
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
async function discover(origin2, issuer, transport = fetch) {
  const expected = new URL(issuer);
  if (new URL(origin2).origin !== origin2 || !origin2.startsWith("https://") || expected.protocol !== "https:" || expected.username || expected.password || expected.search || expected.hash)
    throw Error("Invalid discovery configuration");
  async function read(path) {
    const r = await transport(origin2 + "/.well-known/" + path, {
      redirect: "error",
      credentials: "omit"
    });
    if (!r.ok) throw Error("Discovery unavailable");
    return r.json();
  }
  const doc = await read("poppy.json"), resource = await read("oauth-protected-resource");
  if (doc?.organization?.domain !== new URL(origin2).host || doc.protocol_version !== "1.0" || doc.auth?.disabled === true || resource?.resource !== origin2 || !Array.isArray(resource.authorization_servers) || !resource.authorization_servers.includes(issuer) || doc.auth?.issuer !== issuer && (resource.authorization_servers.length !== 1 || doc.auth?.issuer !== void 0))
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
  if (as.issuer !== issuer || !Array.isArray(as.protected_resources) || !as.protected_resources.includes(origin2) || !as.grant_types_supported?.includes("refresh_token") || !as.grant_types_supported.includes("authorization_code"))
    throw Error("Issuer does not cover resource");
  for (const endpoint2 of [
    as.authorization_endpoint,
    as.token_endpoint,
    as.revocation_endpoint
  ]) {
    if (!endpoint2 || new URL(endpoint2).origin !== expected.origin)
      throw Error("Unsupported endpoint");
  }
  return as;
}

// src/publishing/profile.ts
import { z as z2 } from "zod";

// src/services/contract.ts
import { z } from "zod";
var name = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/);
var scope = z.string().regex(/^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$/);
var approval = z.strictObject({
  assurance: z.literal("mfa"),
  expiresIn: z.int().min(1).max(900),
  singleUse: z.literal(true)
});
var fact = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.]{0,79}$/);
var condition = z.union([
  z.strictObject({
    fact,
    operator: z.literal("equals"),
    value: z.union([z.boolean(), z.string(), z.int()])
  }),
  z.strictObject({
    fact,
    operator: z.enum(["lte", "gte"]),
    value: z.int().nonnegative()
  }),
  z.strictObject({ fact, operator: z.enum(["lte", "gte"]), valueFrom: fact })
]);
var scoped = { scopes: z.array(scope).min(1) };
var conditional = {
  access: z.literal("conditional"),
  ...scoped,
  conditions: z.array(condition).min(1)
};
var agent = z.union([
  z.strictObject({ access: z.literal("public") }),
  z.strictObject({ access: z.literal("prohibited") }),
  z.strictObject({ access: z.literal("allowed"), ...scoped }),
  z.strictObject({ access: z.literal("approval"), ...scoped, approval }),
  z.strictObject({ ...conditional, onFailure: z.literal("deny") }),
  z.strictObject({
    ...conditional,
    onFailure: z.literal("approval"),
    approval
  })
]);
var operation = z.strictObject({
  id: name,
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().regex(
    /^\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\})(?:\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\}))*$/
  ),
  summary: z.string().trim().min(1).max(200),
  human: z.enum(["public", "authenticated", "mfa", "approval", "prohibited"]),
  ownership: z.enum(["required", "none"]),
  agent
});
var schema = z.strictObject({
  id: name,
  version: z.string().regex(/^\d+\.\d+\.\d+$/),
  scopes: z.record(scope, z.string().trim().min(1).max(240)),
  operations: z.array(operation).min(1)
});
function defineService(input) {
  return schema.parse(input);
}

// src/services/registry.ts
function required(op) {
  return "scopes" in op.agent ? op.agent.scopes : [];
}
function prohibited(op, a) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  return op.human === "prohibited" || mode === "prohibited";
}
function authorise(op, a, c) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  if (prohibited(op, a)) return "D02";
  if (a.kind === "agent" && a.token) {
    if (a.proof.client !== a.token.client) return "D03";
    if (c.validToken === "unknown") return "D01";
    if (!c.validToken) return "D03";
  }
  if (mode === "public") return "D04";
  if (a.kind === "guest") return "D05";
  if (a.kind === "agent" && !a.token) return "D06";
  const user = a.kind === "direct" ? a.account : a.token?.account;
  if (!user) return "D07";
  if (op.ownership === "required" && !c.owner) return "D01";
  if (op.ownership === "required" && user !== c.owner) return "D07";
  if (a.kind === "direct") {
    if ((op.human === "mfa" || op.human === "approval") && !a.fresh)
      return "D09";
    return op.human === "approval" ? "D10" : "D11";
  }
  const p = op.agent;
  if (!("scopes" in p) || !p.scopes.every(
    (x) => a.token?.scopes.some((y) => y === x) && c.scopes.includes(x)
  ))
    return "D08";
  if (p.access === "approval") return "D10";
  if (p.access === "allowed") return "D11";
  const read = (key) => c.facts && Object.hasOwn(c.facts, key) ? c.facts[key] : void 0;
  let pass = true;
  for (const test of p.conditions) {
    const x = read(test.fact), y = "valueFrom" in test ? read(test.valueFrom) : test.value;
    if (x === void 0 || y === void 0 || typeof x !== typeof y)
      return "D01";
    if (test.operator === "equals") {
      if (x !== y) pass = false;
    } else {
      if (typeof x !== "number" || typeof y !== "number" || ![x, y].every((n) => Number.isSafeInteger(n) && n >= 0))
        return "D01";
      if (test.operator === "lte" ? x > y : x < y) pass = false;
    }
  }
  return pass ? "D11" : p.onFailure === "deny" ? "D02" : "D10";
}
var segments = (s) => s.slice(1).split("/");
var variable = (x) => x.startsWith("{");
function freeze(value) {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}
function compile(inputs) {
  if (!inputs.length) throw Error("Empty service set");
  const services = freeze(inputs.map((x) => schema.parse(x)));
  const names = /* @__PURE__ */ new Set(), ids = /* @__PURE__ */ new Set(), scopes = {};
  const routes = [];
  for (const service of services) {
    if (names.has(service.id)) throw Error("Duplicate service");
    names.add(service.id);
    for (const op of service.operations) {
      if (ids.has(op.id)) throw Error("Duplicate operation");
      ids.add(op.id);
      const parts = segments(op.path), params = parts.filter(variable);
      if (new Set(params).size !== params.length || parts[0] === "openapi" || op.path === "/openapi.json")
        throw Error("Reserved path or duplicate parameter");
      if (routes.some(
        (r) => r.op.method === op.method && parts.length === r.parts.length && parts.every(
          (x, i) => variable(x) || variable(r.parts[i]) || x === r.parts[i]
        )
      ))
        throw Error("Ambiguous route");
      if ([op.agent.access, op.human].includes("public") && (op.method !== "GET" || op.ownership !== "none"))
        throw Error("Public operations must be unowned reads");
      if (op.human === "prohibited" && op.agent.access !== "prohibited" || op.agent.access === "public" && op.human !== "public" || op.human === "approval" && op.agent.access !== "approval")
        throw Error("Delegation exceeds human access");
      const needs = required(op);
      if (new Set(needs).size !== needs.length) throw Error("Duplicate scope");
      for (const key of needs) {
        const desc = service.scopes[key];
        if (!desc || scopes[key] && scopes[key] !== desc)
          throw Error("Unknown or conflicting scope " + key);
        scopes[key] = desc;
      }
      routes.push({ parts, service, op });
    }
  }
  function match(method, path) {
    if (!/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(path)) return;
    const values = segments(path);
    for (const { parts, service, op } of routes) {
      if (method === op.method && parts.length === values.length && parts.every((x, i) => variable(x) || x === values[i])) {
        const params = Object.fromEntries(
          parts.flatMap(
            (x, i) => variable(x) ? [[x.slice(1, -1), values[i]]] : []
          )
        );
        return {
          service: service.id,
          version: service.version,
          operation: op,
          params: Object.freeze(params)
        };
      }
    }
    return void 0;
  }
  function documents(origin2, issuer, name2) {
    const paths = {};
    for (const { op, parts } of routes) {
      if (op.agent.access === "prohibited") continue;
      const needs = required(op);
      const responses = {
        200: { description: "Policy decision" },
        400: { description: "Invalid session" },
        401: { description: "Account authorisation required" },
        403: { description: "Access denied" },
        503: { description: "Policy unavailable" }
      };
      if ("approval" in op.agent)
        responses[202] = { description: "Customer approval required" };
      (paths[op.path] ??= {})[op.method.toLowerCase()] = {
        operationId: op.id,
        summary: op.summary,
        parameters: parts.filter(variable).map((x) => ({
          name: x.slice(1, -1),
          in: "path",
          required: true,
          schema: { type: "string", pattern: "^[a-zA-Z0-9_-]+$" }
        })),
        security: needs.length ? [{ oauth: needs }] : [],
        responses
      };
    }
    return {
      "/.well-known/poppy.json": {
        protocol_version: "1.0",
        organization: { name: name2, domain: new URL(origin2).host },
        auth: { issuer, scopes },
        apis: Object.keys(paths).length ? [
          {
            type: "openapi",
            url: origin2 + "/openapi.json",
            description: name2 + " operations"
          }
        ] : []
      },
      "/.well-known/oauth-protected-resource": {
        resource: origin2,
        authorization_servers: [issuer],
        scopes_supported: Object.keys(scopes)
      },
      "/openapi.json": {
        openapi: "3.1.0",
        info: { title: name2, version: "1.0" },
        servers: [{ url: origin2 }],
        components: {
          securitySchemes: {
            oauth: {
              type: "openIdConnect",
              openIdConnectUrl: issuer.replace(/\/$/, "") + "/.well-known/openid-configuration"
            }
          }
        },
        paths
      }
    };
  }
  return { services, scopes: Object.freeze(scopes), match, documents };
}

// src/publishing/profile.ts
var text = z2.string().trim().min(1).max(500).regex(/^[^<>\x00-\x1f\x7f\u2028\u2029]+$/);
var slug = z2.string().max(64).regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
var origin = z2.string().regex(/^https:\/\/[a-z0-9.-]+(?::\d+)?$/);
var ref = z2.string().regex(/^[a-zA-Z][a-zA-Z0-9_-]*\.[a-zA-Z][a-zA-Z0-9_-]*$/);
var profileSchema = z2.strictObject({
  name: text,
  site: origin,
  contentRoot: z2.string().regex(/^\/(?:[a-z0-9_-]+\/)*$/).default("/"),
  issuer: z2.string().url(),
  locale: z2.string().regex(/^[a-z]{2}(?:-[A-Z]{2})?$/),
  services: z2.array(z2.string().min(1)).min(1),
  journeys: z2.array(
    z2.discriminatedUnion("kind", [
      z2.strictObject({
        kind: z2.literal("skill"),
        id: slug,
        steps: z2.array(ref).min(1)
      }),
      z2.strictObject({
        kind: z2.literal("excluded"),
        id: slug,
        alternativeOperation: ref.optional()
      })
    ])
  ).min(1)
});
var row = z2.strictObject({
  id: slug,
  title: text.max(120),
  description: text,
  helpPath: z2.string().regex(/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/)
});
var sheetSchema = z2.object({
  ":type": z2.literal("sheet"),
  total: z2.int().nonnegative(),
  offset: z2.literal(0),
  data: z2.array(row)
});
var schemas = () => ({
  profile: z2.toJSONSchema(profileSchema),
  sheet: z2.toJSONSchema(sheetSchema)
});
var endpoint = "/poppy/tasks";
var prefix = "/poppy/skills/";
var indexSchema = "https://schemas.agentskills.io/discovery/0.2.0/schema.json";
function freeze2(x) {
  if (x && typeof x === "object" && !Object.isFrozen(x)) {
    Object.values(x).forEach(freeze2);
    Object.freeze(x);
  }
  return x;
}
async function publish(input, content, catalogue) {
  const p = profileSchema.parse(input), sheet = sheetSchema.parse(content);
  const issuer = new URL(p.issuer);
  if (issuer.protocol !== "https:" || issuer.username || issuer.password || issuer.search || issuer.hash || new URL(p.site).origin !== p.site || /^\/(api|poppy)\//.test(p.contentRoot))
    throw Error("Invalid origin or issuer");
  const selected = catalogue.services.filter((s) => p.services.includes(s.id));
  if (selected.length !== p.services.length)
    throw Error("Missing or repeated service");
  const registry = compile(
    selected.map((service) => ({
      ...service,
      operations: service.operations.map((op) => ({
        ...op,
        path: "/api" + op.path
      }))
    }))
  );
  const rows = new Map(sheet.data.map((r) => [r.id, r]));
  if (sheet.total !== sheet.data.length || rows.size !== sheet.total || rows.size !== p.journeys.length || new Set(p.journeys.map((j) => j.id)).size !== p.journeys.length)
    throw Error("Incomplete sheet or duplicate ID");
  const docs = registry.documents(p.site, p.issuer, p.name);
  const apiUrl = p.site + "/openapi.json";
  const resolve = (key) => {
    const [service, id] = key.split(".");
    const op = registry.services.find((x) => x.id === service)?.operations.find((x) => x.id === id);
    if (!op || op.agent.access === "prohibited")
      throw Error("Unpublished operation " + key);
    return op;
  };
  const skills = [], excluded_tasks = [], files = {};
  const mapping = [];
  for (const journey of p.journeys) {
    const copy = rows.get(journey.id);
    if (!copy) throw Error("Missing content for " + journey.id);
    const help = p.site + p.contentRoot.slice(0, -1) + copy.helpPath;
    if (journey.kind === "excluded") {
      const references = [{ type: "web", url: help }];
      if (journey.alternativeOperation)
        references.push({
          type: "openapi",
          url: apiUrl,
          operation_id: resolve(journey.alternativeOperation).id
        });
      excluded_tasks.push({
        task: copy.title,
        alternative: { instructions: copy.description, references }
      });
      mapping.push({ id: copy.id, kind: journey.kind, help });
      continue;
    }
    const operations2 = journey.steps.map(resolve);
    const steps = operations2.map((op, i) => {
      const scopes = required(op);
      return i + 1 + ". Use `" + op.id + "` (" + op.method + " " + op.path + "). " + (scopes.length ? "Request " + scopes.map((x) => "`" + x + "`").join(" and ") + " only when needed." : "No account scope is needed.") + ("approval" in op.agent ? " If the company requests customer confirmation, pause and let the customer confirm directly." : "");
    });
    const body = [
      "---",
      "name: " + JSON.stringify(copy.id),
      "description: " + JSON.stringify(copy.description),
      "---",
      "",
      "# " + copy.title,
      "",
      "Use only for the customer\u2019s requested task. Confirm the target resource before requesting a change. Use the operation definitions in " + apiUrl + ".",
      "",
      ...steps,
      "",
      "A 202 response means the request is pending. Never report it as completed. Respect a refusal and stop if authority is unavailable. Direct the customer to " + help + " for help.",
      ""
    ].join("\n");
    const hash = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))
      ),
      (x) => x.toString(16).padStart(2, "0")
    ).join("");
    const path = prefix + hash + "/" + copy.id + "/SKILL.md";
    files[path] = body;
    skills.push({
      name: copy.id,
      description: copy.description,
      type: "skill-md",
      url: p.site + path,
      digest: "sha256:" + hash
    });
    mapping.push({
      id: copy.id,
      kind: journey.kind,
      help,
      operations: journey.steps,
      scopes: [...new Set(operations2.flatMap(required))]
    });
  }
  const poppy = {
    ...docs["/.well-known/poppy.json"],
    organization: { name: p.name, domain: new URL(p.site).host },
    tasks: { endpoint: p.site + endpoint }
  };
  const siteDocs = { ...docs, "/.well-known/poppy.json": poppy };
  const tasks = {
    excluded_tasks,
    ...skills.length ? { skill_index: { $schema: indexSchema, skills } } : {}
  };
  return freeze2({
    profile: p,
    registry,
    siteDocs,
    tasks,
    files,
    mapping
  });
}
function publicationResponse(pub, request) {
  const { origin: origin2, pathname } = new URL(request.url);
  let body, markdown = false;
  if (origin2 === pub.profile.site && Object.hasOwn(pub.siteDocs, pathname))
    body = JSON.stringify(pub.siteDocs[pathname]);
  else if (origin2 === pub.profile.site && pathname.startsWith(prefix)) {
    body = pub.files[pathname];
    markdown = true;
    if (!body) return new Response(null, { status: 404 });
  } else return null;
  if (!["GET", "HEAD"].includes(request.method))
    return new Response(null, { status: 405, headers: { allow: "GET, HEAD" } });
  return new Response(request.method === "HEAD" ? null : body, {
    headers: {
      "content-type": markdown ? "text/markdown; charset=utf-8" : "application/json",
      "cache-control": markdown ? "public, max-age=86400, immutable, no-transform" : "public, max-age=60",
      "x-content-type-options": "nosniff"
    }
  });
}

// src/protocol/poppy.ts
import {
  base64url,
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeProtectedHeader,
  importJWK,
  jwtVerify
} from "jose";

// src/claims.ts
function requireText(x) {
  if (typeof x !== "string" || !x.trim()) throw Error("Missing value");
}

// src/protocol/poppy.ts
function poppyVerifier(c) {
  const agentKeys = createLocalJWKSet(c.agentKeys);
  return async function verify(req, raw) {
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
  };
}

// src/oauth/access.ts
import { createLocalJWKSet as createLocalJWKSet2, jwtVerify as jwtVerify2 } from "jose";
function accessVerifier(c, scopes) {
  const issuerKeys = createLocalJWKSet2(c.issuerKeys);
  return async function access(raw) {
    const { payload: t } = await jwtVerify2(raw, issuerKeys, {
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
  };
}

// src/policy.ts
function decide(entry, a, ctx, approved = false) {
  const decision = authorise(entry, a, ctx);
  return decision === "D10" && approved ? "D11" : decision;
}

// src/services/dispatch.ts
async function dispatch(c, req, match, actor, scopes, validToken, json, onDecision) {
  const op = match?.operation;
  const challenge = op ? required(op).join(" ") : "";
  if (!match || !op || prohibited(op, actor))
    return json({ rule: "D02", error: "forbidden" }, 403);
  const account = actor.kind === "direct" ? actor.account : actor.kind === "agent" && validToken === true ? actor.token?.account : void 0;
  if (c.commerceOrders && actor.kind === "agent" && account && match.service === "retail") {
    const preliminary = decide(op, actor, {
      owner: account,
      validToken,
      scopes
    });
    if (preliminary === "D08")
      return json(
        { rule: "D08", error: "insufficient_scope" },
        403,
        'Bearer error="insufficient_scope", scope="' + challenge + '"'
      );
  }
  let details = {};
  if (account && (op.ownership === "required" || actor.kind === "agent" && op.agent.access === "conditional")) {
    if (!c.resolve) return json({ rule: "D01", error: "unavailable" }, 503);
    let found;
    try {
      found = await c.resolve(
        match,
        account,
        actor.kind === "guest" ? void 0 : actor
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
    scopes
  });
  if (c.retail && match.service === "retail" && actor.kind !== "guest" && (rule === "D11" || rule === "D10")) {
    const response = await c.retail(req, match, actor);
    if (response.ok) onDecision(rule);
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
        'Bearer error="invalid_token"'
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
        'Bearer error="insufficient_scope", scope="' + challenge + '"'
      );
    case "D10":
      return json({ rule, decision: "approval_required" }, 202);
    default:
      return json({ rule, error: "forbidden" }, 403);
  }
}

// src/channel.ts
var agentHeaders = (headers) => [...headers.keys()].some(
  (k) => /^(authorization$|dpop$|poppy-|signature$|signature-input$|signature-agent$)/i.test(
    k
  )
);
function channel(req, origin2) {
  if (agentHeaders(req.headers))
    return req.headers.has("cookie") ? "reject" : "agent";
  if (!["GET", "HEAD"].includes(req.method) && req.headers.get("origin") !== origin2)
    return "csrf";
  return "browser";
}

// src/services/examples.ts
var approval2 = { assurance: "mfa", expiresIn: 300, singleUse: true };
var retail = defineService({
  id: "retail",
  version: "1.0.0",
  scopes: {
    "orders:read": "Read your order",
    "orders:cancel": "Request cancellation with customer confirmation"
  },
  operations: [
    {
      id: "products",
      method: "GET",
      path: "/products",
      summary: "Browse products",
      human: "public",
      ownership: "none",
      agent: { access: "public" }
    },
    {
      id: "read",
      method: "GET",
      path: "/orders/{orderId}",
      summary: "Read an order",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["orders:read"] }
    },
    {
      id: "cancel",
      method: "POST",
      path: "/orders/{orderId}/cancel",
      summary: "Request cancellation",
      human: "approval",
      ownership: "required",
      agent: { access: "approval", scopes: ["orders:cancel"], approval: approval2 }
    },
    {
      id: "security",
      method: "GET",
      path: "/account/security",
      summary: "Review security settings",
      human: "mfa",
      ownership: "required",
      agent: { access: "prohibited" }
    }
  ]
});
var banking = defineService({
  id: "banking",
  version: "1.0.0",
  scopes: {
    "accounts:read": "Read account balance",
    "payments:create": "Request payment to an existing payee"
  },
  operations: [
    {
      id: "balance",
      method: "GET",
      path: "/accounts/{accountId}/balance",
      summary: "Read balance",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["accounts:read"] }
    },
    {
      id: "payment",
      method: "POST",
      path: "/accounts/{accountId}/payments",
      summary: "Request payment",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["payments:create"],
        conditions: [
          { fact: "knownPayee", operator: "equals", value: true },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" }
        ],
        onFailure: "deny"
      }
    }
  ]
});
var travel = defineService({
  id: "travel",
  version: "1.0.0",
  scopes: { "bookings:change": "Request a booking change" },
  operations: [
    {
      id: "rebook",
      method: "POST",
      path: "/bookings/{bookingId}/change",
      summary: "Change booking",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["bookings:change"],
        conditions: [
          { fact: "currency", operator: "equals", value: "GBP" },
          { fact: "amountMinor", operator: "lte", value: 1e4 },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" }
        ],
        onFailure: "approval",
        approval: approval2
      }
    }
  ]
});

// src/protocol/resource.ts
var respond = (data, status = 200, challenge) => Response.json(data, {
  status,
  headers: {
    "cache-control": "no-store",
    ...challenge ? { "www-authenticate": challenge } : {}
  }
});
function gateway(c) {
  if (new URL(c.origin).origin !== c.origin || !c.origin.startsWith("https://") || new URL(c.client).protocol !== "https:" || new URL(c.issuer).protocol !== "https:")
    throw Error("Invalid origins");
  const pub = c.publication;
  if (pub && (c.registry || c.origin !== pub.profile.site || c.name !== pub.profile.name || c.issuer !== pub.profile.issuer))
    throw Error("Publication and gateway configuration differ");
  const registry = pub?.registry ?? c.registry ?? compile([retail]);
  const { scopes } = registry;
  const docs = registry.documents(c.origin, c.issuer, c.name);
  const verify = poppyVerifier(c);
  const access = accessVerifier(c, scopes);
  return async function handle(req, trace) {
    function json(...args) {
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
      return json(docs[url.pathname]);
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
    const management = c.retail && req.method === "POST" && url.pathname === "/api/account/security";
    const match = registry.match(management ? "GET" : req.method, url.pathname);
    trace?.matched(match);
    const op = match?.operation;
    const resolveDecision = (actor2, scopes2, validToken) => dispatch(
      c,
      req,
      match,
      actor2,
      scopes2,
      validToken,
      json,
      (rule) => trace?.result({ rule })
    );
    const mode = channel(req, c.origin);
    if (mode === "reject") return json({ error: "mixed_credentials" }, 400);
    if (mode === "csrf") return json({ error: "invalid_origin" }, 403);
    if (mode === "browser" && c.browser) {
      let actor2;
      try {
        const session = await c.browser(req);
        if (session === "unlinked" && op?.human !== "public")
          return json({ rule: "D07", error: "forbidden" }, 403);
        actor2 = session && session !== "unlinked" ? session : { kind: "guest" };
      } catch {
        return json({ error: "unavailable" }, 503);
      }
      return resolveDecision(actor2, [], true);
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
        'Bearer error="invalid_token"'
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
        'Bearer error="invalid_token"'
      );
    if (token && token.client !== c.client)
      return json({ error: "invalid_session" }, 400);
    if (token && c.account) {
      try {
        const account = await c.account({
          channel: "agent",
          issuer: c.issuer,
          client: token.client,
          subject: token.account
        });
        if (!account) return json({ rule: "D07", error: "forbidden" }, 403);
        token = { ...token, account };
      } catch {
        return json({ rule: "D01", error: "unavailable" }, 503);
      }
    }
    let allowed = [];
    if (token) allowed = await c.active(token).catch(() => "unknown");
    if (token) trace?.authority(token, allowed);
    let accepted;
    try {
      accepted = await c.accept({
        ...evidence,
        ...token && Array.isArray(allowed) ? { account: token.account } : {}
      });
    } catch {
      return json({ error: "unavailable" }, 503);
    }
    trace?.accepted(accepted);
    if (accepted !== "ok") return json({ error: accepted }, 400);
    const actor = { kind: "agent", proof: evidence.proof, token };
    return resolveDecision(
      actor,
      Array.isArray(allowed) ? allowed : [],
      allowed === "unknown" ? "unknown" : allowed !== null
    );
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
    agent: agent2
  }) => {
    const now = Math.floor(Date.now() / 1e3);
    for (const [id2, t] of proofs) if (t <= now) proofs.delete(id2);
    const replay = JSON.stringify([proof.client, jti]);
    if (until <= now || proofs.has(replay)) return "invalid_session";
    proofs.set(replay, until);
    const id = key(proof.client, proof.session, proof.pairwise);
    const record = sessions.get(id) ?? { agent: agent2, ended: false };
    if (record.ended || record.agent !== agent2 || account && record.account && record.account !== account) {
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

// src/retail-policy.ts
var operations = new Map(retail.operations.map((op) => [op.id, op]));
var policy = Object.freeze(
  Object.fromEntries([
    ...retail.operations.map((op) => [op.id, required(op)[0] ?? null]),
    ["unknown", null]
  ])
);
function evaluate(a, op, ctx, available = true) {
  const entry = operations.get(op);
  if (!entry) return "D02";
  const context = available ? ctx : { scopes: ctx.scopes, validToken: "unknown" };
  return decide(entry, a, context, ctx.approved);
}
export {
  discover,
  endpoint,
  evaluate,
  gateway,
  memorySessions,
  prefix,
  profileSchema,
  publicationResponse,
  publish,
  schemas,
  sheetSchema,
  signIn
};
