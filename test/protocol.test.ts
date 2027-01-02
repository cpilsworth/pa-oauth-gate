import { route } from "../src/byo-cdn";
import { test, expect } from "vitest";
import {
  base64url,
  calculateJwkThumbprint,
  generateKeyPair,
  exportJWK,
  SignJWT,
  jwtVerify,
} from "jose";
import { signIn } from "../src/protocol/client";
import { gateway, type Config } from "../src/protocol/resource";
import { evaluate } from "../src/retail-policy";
import { model } from "../src/catalogue";
import {
  owner as fixtureOwner,
  other,
  proof as fixtureProof,
  issue as fixtureToken,
} from "../src/fixtures";
import type { Actor, Scope, Token, UserId } from "../src/domain";
const origin = "https://shop.example",
  issuer = "https://issuer.example",
  client = "https://agent.example/client.json",
  owner = "C1" as UserId;
const as = {
  issuer,
  authorization_endpoint: issuer + "/authorize",
  token_endpoint: issuer + "/token",
  jwks_uri: issuer + "/keys",
  revocation_endpoint: issuer + "/revoke",
  authorization_response_iss_parameter_supported: true,
};
const root = await generateKeyPair("ES256"),
  leaf = await generateKeyPair("ES256"),
  server = await generateKeyPair("RS256");
const agentKeys = {
    keys: [{ ...(await exportJWK(root.publicKey)), kid: "root" }],
  },
  issuerKeys = {
    keys: [{ ...(await exportJWK(server.publicKey)), kid: "issuer" }],
  };
const jwk = await exportJWK(leaf.publicKey),
  kid = await calculateJwkThumbprint(jwk);
const now = () => Math.floor(Date.now() / 1000);
const digest = async (s: string) =>
  base64url.encode(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)),
    ),
  );
function delegation(lifetime = 600) {
  return new SignJWT({ cnf: { jwk } })
    .setProtectedHeader({
      alg: "ES256",
      typ: "poppy-delegation+jwt",
      kid: "root",
    })
    .setIssuer(client)
    .setJti(crypto.randomUUID())
    .setIssuedAt()
    .setExpirationTime(now() + lifetime)
    .sign(root.privateKey);
}
const dlg = await delegation();
async function request(
  path: string,
  token?: string,
  extra = {},
  delegated = dlg,
) {
  const method =
    path.endsWith("cancel") || path.endsWith("change") ? "POST" : "GET";
  const session = await new SignJWT({
    sid: "session001",
    htm: method,
    htu: origin + path,
    ...(token ? { ath: await digest(token) } : {}),
    ...extra,
  })
    .setProtectedHeader({
      alg: "ES256",
      typ: "poppy-session+jwt",
      kid,
      poppy_dlg: delegated,
    })
    .setIssuer(client)
    .setAudience(issuer)
    .setSubject("pairwise-user")
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .sign(leaf.privateKey);
  return new Request(origin + path, {
    method,
    headers: {
      "Poppy-Version": "1.0",
      "Poppy-Session": session,
      ...(token ? { authorization: "Bearer " + token } : {}),
    },
  });
}
const issue = (overrides = {}) =>
  new SignJWT({
    client_id: client,
    scope: "orders:read",
    grant_id: "G1",
    grant_version: 1,
    ...overrides,
  })
    .setProtectedHeader({ alg: "RS256", kid: "issuer", typ: "at+jwt" })
    .setIssuer(issuer)
    .setAudience(origin)
    .setSubject((overrides as { sub?: string }).sub ?? owner)
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .setExpirationTime("5m")
    .sign(server.privateKey);
const order = "/orders/O42",
  cancel = order + "/cancel";
function sandbox(browser = false) {
  let revoked = false,
    nonce = "",
    challenge = "",
    exchanged = false;
  const seen = new Set<string>();
  const config: Config = {
    origin,
    issuer,
    client,
    resolve: async (match) =>
      match.params.orderId === "O42" ? { owner } : null,
    name: "Sandbox",
    agentKeys,
    issuerKeys,
    accept: async (x) => {
      if (seen.has(x.jti)) return "invalid_session";
      seen.add(x.jti);
      return "ok";
    },
    active: async (t) =>
      !revoked && t.grant === "G1" && t.version === 1
        ? ["orders:read", "orders:cancel"]
        : null,
  };
  const transport: typeof fetch = async (input, init) => {
    const req = new Request(input, init);
    if (req.url === as.jwks_uri) return Response.json(issuerKeys);
    const form = new URLSearchParams(await req.text());
    if (!browser) {
      const { payload } = await jwtVerify(
        form.get("client_assertion")!,
        root.publicKey,
        {
          issuer: client,
          audience: issuer,
          subject: client,
          requiredClaims: ["jti", "iat", "exp"],
        },
      );
      expect(payload.aud).toBe(issuer);
    } else expect(req.headers.get("authorization")).toMatch(/^Basic /);
    if (req.url === as.revocation_endpoint) {
      expect(form.get("token")).toBe("R1");
      revoked = true;
      return new Response(null, { status: 200 });
    }
    expect(req.url).toBe(as.token_endpoint);
    if (form.get("grant_type") === "authorization_code") {
      expect(exchanged).toBe(false);
      exchanged = true;
      expect(form.get("code")).toBe("example-code");
      expect(await digest(form.get("code_verifier")!)).toBe(challenge);
    } else {
      expect(form.get("refresh_token")).toBe("R1");
      if (revoked)
        return Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    const id_token = browser
      ? await new SignJWT({ nonce })
          .setProtectedHeader({ alg: "RS256", kid: "issuer" })
          .setIssuer(issuer)
          .setSubject(owner)
          .setAudience("site")
          .setIssuedAt()
          .setExpirationTime("5m")
          .sign(server.privateKey)
      : undefined;
    return Response.json({
      access_token: await issue(),
      token_type: "Bearer",
      scope: browser ? "openid" : "orders:read",
      refresh_token: "R1",
      id_token,
    });
  };
  const flow = signIn(
    as,
    browser ? "site" : client,
    browser ? origin + "/callback" : "https://agent.example/callback",
    browser
      ? { kind: "browser", secret: "synthetic" }
      : {
          kind: "agent",
          resource: origin,
          key: { key: root.privateKey, kid: "root" },
          scopes: ["orders:read"],
        },
    transport,
  );
  async function begin() {
    const { url, finish } = await flow.start(),
      params = url.searchParams;
    nonce = params.get("nonce") ?? "";
    challenge = params.get("code_challenge")!;
    expect(params.get("code_challenge_method")).toBe("S256");
    if (!browser) expect(params.get("prompt")).toBe("consent");
    const cb = new URL(params.get("redirect_uri")!);
    cb.search = new URLSearchParams({
      iss: issuer,
      state: params.get("state")!,
      code: "example-code",
    }).toString();
    return { finish, cb };
  }
  return { begin, flow, config, handle: gateway(config) };
}
test("OIDC code, ID token signature, account policy and one-use callback", async () => {
  const { begin } = sandbox(true),
    { finish, cb } = await begin();
  const user = await finish(cb);
  if (user.kind !== "direct") throw Error();
  expect(
    evaluate(user, "read", {
      owner,
      validToken: false,
      scopes: [],
      approved: false,
    }),
  ).toBe("D11");
  await expect(finish(cb)).rejects.toThrow();
});
test.each(["state", "iss"])("reject changed %s", async (key) => {
  const { begin } = sandbox(),
    { finish, cb } = await begin();
  cb.searchParams.set(key, "changed");
  await expect(finish(cb)).rejects.toThrow();
});
test("signed-out discovery, grant, refresh, scope challenge, disconnect", async () => {
  const { begin, flow, handle } = sandbox();
  for (const path of [
    "/.well-known/poppy.json",
    "/.well-known/oauth-protected-resource",
    "/openapi.json",
  ])
    expect((await handle(new Request(origin + path))).status).toBe(200);
  expect((await handle(await request("/products"))).status).toBe(200);
  expect((await handle(await request(order))).status).toBe(401);
  const { finish, cb } = await begin(),
    g = await finish(cb);
  if (g.kind !== "grant") throw Error();
  expect((await handle(await request(order, g.access))).status).toBe(200);
  expect((await handle(await request(cancel, g.access))).status).toBe(403);
  const t = await flow.refresh(g.refresh!, g.scopes);
  expect((await handle(await request(order, t.access))).status).toBe(200);
  await flow.revoke(t.refresh);
  expect((await handle(await request(order, t.access))).status).toBe(401);
  await expect(flow.refresh(t.refresh, t.scopes)).rejects.toThrow();
});
test("expanded scope still requires approval", async () => {
  const { handle } = sandbox();
  expect(
    (
      await handle(
        await request(cancel, await issue({ scope: "orders:cancel" })),
      )
    ).status,
  ).toBe(202);
});
test("proof replay, binding, delegation lifetime and token client", async () => {
  const { handle } = sandbox(),
    token = await issue(),
    r = await request(order, token);
  expect((await handle(r)).status).toBe(200);
  for (const x of [
    r,
    await request(order, token, { ath: "bad" }),
    await request(order, token, { htm: "POST" }),
    await request(order, token, { htu: origin }),
    await request(order, token, {}, await delegation(86401)),
    await request(order, await issue({ client_id: "other" })),
  ])
    expect(await (await handle(x)).json()).toEqual({
      error: "invalid_session",
    });
});
test("grant outage and session termination fail closed", async () => {
  const { config } = sandbox();
  expect(
    (
      await gateway({
        ...config,
        active: async () => {
          throw Error();
        },
      })(await request(order, await issue()))
    ).status,
  ).toBe(503);
  expect(
    await (
      await gateway({ ...config, accept: async () => "session_ended" })(
        await request(order),
      )
    ).json(),
  ).toEqual({ error: "session_ended" });
});

import { discover, memorySessions } from "../src/protocol/index";
test("company discovery validates reciprocal resource registration", async () => {
  const { handle } = sandbox();
  let registered = true;
  const transport: typeof fetch = async (url, init) => {
    const req = new Request(url, init);
    if (req.url.startsWith(origin + "/")) return handle(req);
    expect(req.url).toEqual(issuer + "/.well-known/oauth-authorization-server");
    return Response.json({
      ...as,
      grant_types_supported: ["authorization_code", "refresh_token"],
      protected_resources: registered ? [origin] : [],
    });
  };
  expect((await discover(origin, issuer, transport)).issuer).toBe(issuer);
  registered = false;
  await expect(discover(origin, issuer, transport)).rejects.toThrow();
});
test("an account cannot leak across a PAP session", async () => {
  const sessions = memorySessions(),
    { config } = sandbox();
  const handle = gateway({ ...config, accept: sessions.accept });
  expect((await handle(await request(order, await issue()))).status).toBe(200);
  expect((await handle(await request(order))).status).toBe(401);
  sessions.end(client, "session001", "pairwise-user");
  expect(await (await handle(await request(order))).json()).toEqual({
    error: "session_ended",
  });
});
test("session switches and duplicates are rejected", async () => {
  const { config } = sandbox(),
    handle = gateway({ ...config, accept: memorySessions().accept });
  const r = await request(order, await issue());
  expect((await handle(r)).status).toBe(200);
  expect((await handle(r)).status).toBe(400);
  expect(
    await (
      await handle(await request(order, await issue({ sub: "C2" })))
    ).json(),
  ).toEqual({ error: "session_ended" });
});
import { compile, examples } from "../src/services";
test("signed parameterised retail requests resolve authoritative ownership", async () => {
  const { config } = sandbox();
  const handle = gateway({
    ...config,
    registry: compile(examples),
    resolve: async (m) => ({
      owner: m.params.orderId === "123" ? owner : ("C2" as UserId),
    }),
  });
  const token = await issue();
  expect((await handle(await request("/orders/123", token))).status).toBe(200);
  expect((await handle(await request("/orders/456", token))).status).toBe(403);
  expect((await handle(await request("/account/security", token))).status).toBe(
    403,
  );
  const { resolve, ...base } = config;
  const unresolved = gateway({ ...base, registry: compile(examples) });
  expect((await unresolved(await request(order, token))).status).toBe(503);
});
test("agent receives 503 for missing facts and 202 above the service limit", async () => {
  const { config } = sandbox();
  const token = await issue({ scope: "bookings:change" });
  const path = "/bookings/B7/change";
  for (const [amount, status] of [
    [undefined, 503],
    [10000, 200],
    [10001, 202],
  ] as const) {
    const handle = gateway({
      ...config,
      registry: compile(examples),
      active: async () => ["bookings:change"],
      resolve: async () => ({
        owner,
        facts: {
          currency: "GBP",
          allowanceMinor: 20000,
          ...(amount ? { amountMinor: amount } : {}),
        },
      }),
    });
    expect((await handle(await request(path, token))).status).toBe(status);
  }
});

import { publish } from "../src/publishing/profile";
import { readFileSync } from "node:fs";
test("signed task discovery is tokenless, uncached, replay protected and isolated by host", async () => {
  const { config } = sandbox();
  const read = (x: string) =>
    JSON.parse(readFileSync("examples/eds/" + x + ".json", "utf8"));
  const profile = {
    ...read("business-profile"),
    site: origin,
    name: config.name,
  };
  const publication = await publish(
    profile,
    read("agent-content"),
    compile(examples),
  );
  const handle = gateway({
    ...config,
    publication,
    accept: memorySessions().accept,
  });
  const doc = await (
    await handle(new Request(profile.site + "/.well-known/poppy.json"))
  ).json();
  expect(doc.tasks.endpoint).toBe(origin + "/poppy/tasks");
  const r = await request("/poppy/tasks");
  const result = await handle(r);
  expect(result.status).toBe(200);
  expect(result.headers.get("cache-control")).toContain("no-store");
  const body = await result.json();
  expect(body.skill_index.skills.length).toBe(2);
  expect(
    (await handle(new Request(body.skill_index.skills[0].url))).status,
  ).toBe(200);
  expect((await handle(r)).status).toBe(400);
  expect((await handle(new Request(doc.tasks.endpoint))).status).toBe(400);
  expect(
    (await handle(await request("/poppy/tasks", await issue()))).status,
  ).toBe(400);
  expect(
    (await handle(new Request("https://other.example/poppy/tasks"))).status,
  ).toBe(400);
  expect((await handle(await request("/accounts/1/balance"))).status).toBe(403);
  expect(
    (
      await route(await request("/api/orders/O42", await issue()), {
        SITE_ORIGIN: origin,
        CONTENT_ROOT: "/",
        api: { fetch: handle },
        pages: { fetch: async () => new Response(null, { status: 404 }) },
      })
    ).status,
  ).toBe(200);
});

import { vi } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { GateState, type Namespace } from "../src/state";
import { unified } from "../src/unified";
import { mintSessionCookie } from "../src/browser/session";
import { loadConfig } from "../src/browser/config";
import { channel } from "../src/channel";
import type { CommerceEnv } from "../src/commerce/config";
function fixtureState(
  env: CommerceEnv = {},
  db = new DatabaseSync(":memory:"),
): Namespace {
  const state = new GateState(
    {
      storage: {
        sql: { exec: (q, ...args) => db.prepare(q).all(...args) },
        transactionSync: (fn) => fn(),
      },
    },
    env,
  );
  return {
    idFromName: (name) => name,
    get: () => ({ fetch: (url, init) => state.fetch(new Request(url, init)) }),
  };
}
// outage(): when true, the grant authority and the resource resolver throw.
async function setupUnified(outage = () => false) {
  const { config } = sandbox();
  const read = (name: string) =>
    JSON.parse(readFileSync("examples/eds/" + name + ".json", "utf8"));
  const profile = { ...read("business-profile"), site: origin };
  const publication = await publish(
    profile,
    read("agent-content"),
    compile(examples),
  );
  const env = {
    CLIENT_ID: "web",
    SESSION_HMAC_KEY: "s".repeat(48),
    OIDC_CLIENT_SECRET: "test",
    ORIGIN_HOSTNAME: "eds.example",
    GATE_STATE: fixtureState(),
  };
  const handle = unified(publication, env, {
    ...config,
    active: async (t) => {
      if (outage()) throw Error("grant authority unavailable");
      return config.active(t);
    },
    resolve: async () => {
      if (outage()) throw Error("resolver unavailable");
      return { owner };
    },
  });
  const cookie = async (sub = String(owner), age?: number) => {
    const cfg = loadConfig({
      ...env,
      OIDC_ISSUER: issuer,
      PROFILE_NAME: profile.name,
      REDIRECT_URI: origin + "/.auth/callback",
      FORWARDED_HOST: new URL(origin).host,
    });
    return (
      await mintSessionCookie(
        {
          sub,
          ...(age === undefined
            ? {}
            : { amr: ["mfa"], auth_time: now() - age }),
        },
        cfg,
        null,
      )
    ).split(";")[0]!;
  };
  return { handle, cookie, env, publication };
}
test("all credential combinations select one verifier or fail closed", () => {
  const names = [
    "cookie",
    "authorization",
    "Poppy-Session",
    "Poppy-Version",
    "DPoP",
    "Signature",
  ];
  for (let i = 0; i < 64; i++) {
    const headers = Object.fromEntries(
      names.flatMap((k, j) => (i & (1 << j) ? [[k, "value"]] : [])),
    );
    expect(channel(new Request(origin, { headers }), origin)).toBe(
      i < 2 ? "browser" : i % 2 ? "reject" : "agent",
    );
  }
});
test("the same HTTP operation follows the order decision FSM for guests, owners, other users and agents", async () => {
  const { handle, cookie } = await setupUnified();
  const read = "/api" + order,
    write = "/api" + cancel;
  const browser = (path: string, cookie?: string, site = origin) =>
    new Request(origin + path, {
      method: path === write ? "POST" : "GET",
      headers: { origin: site, ...(cookie ? { cookie } : {}) },
    });
  const direct = await cookie(),
    fresh = await cookie(owner, 0);
  for (const [req, rule, status] of [
    [browser(read), "D05", 401],
    [browser(read, direct), "D11", 200],
    [browser(read, await cookie("C2")), "D07", 403],
    [browser(read, direct + "x"), "D05", 401],
    [browser(write, direct), "D09", 403],
    [browser(write, await cookie(owner, 301)), "D09", 403],
    [browser(write, fresh), "D10", 202],
    [browser("/api/account/security", fresh), "D11", 200],
    [await request(read), "D06", 401],
    [await request(read, await issue()), "D11", 200],
    [await request(write, await issue()), "D08", 403],
    [await request(write, await issue({ scope: "orders:cancel" })), "D10", 202],
    [await request(read, await issue({ grant_version: 7 })), "D03", 401],
    [
      await request(read, await issue({ sub: "C2" }), { sid: "other" }),
      "D07",
      403,
    ],
    [browser("/api/products"), "D04", 200],
    [await request("/api/account/security", await issue()), "D02", 403],
    [await request("/api/orders/O42/refund", await issue()), "D02", 403],
    [browser("/api/orders/O42/refund"), "D02", 403],
  ] as const) {
    const res = await handle(req);
    expect([res.status, (await res.json()).rule]).toEqual([status, rule]);
    expect(res.headers.get("cache-control")).toContain("no-store");
  }
  expect(
    (await handle(browser(write, fresh, "https://other.example"))).status,
  ).toBe(403);
  expect(
    (
      await handle(
        new Request(origin + write, {
          method: "POST",
          headers: { cookie: fresh },
        }),
      )
    ).status,
  ).toBe(403);
  expect(
    (
      await handle(
        new Request(origin + read, {
          headers: { cookie: direct, "poppy-session": "bad" },
        }),
      )
    ).status,
  ).toBe(400);
  expect((await handle(new Request(origin + "/%61pi/orders/O42"))).status).toBe(
    400,
  );
});
test("gateway answers match the spec's decision rules for every caller, operation and outage, and witness each gateway-owned A and D rule", async () => {
  let down = false;
  const { handle, cookie } = await setupUnified(() => down);
  const paths = {
    products: "/api/products",
    read: "/api" + order,
    cancel: "/api" + cancel,
    security: "/api/account/security",
    unknown: "/api/orders/O42/refund",
  } as const;
  const browser = (path: string, cookie?: string) =>
    new Request(origin + path, {
      method: path.endsWith("cancel") ? "POST" : "GET",
      headers: { origin, ...(cookie ? { cookie } : {}) },
    });
  const plain = await cookie(),
    s = initial(),
    proof = fixtureProof(s),
    token = (scopes: Scope[], account = fixtureOwner): Token => ({
      ...fixtureToken(s, account),
      scopes,
    });
  const agent =
    (name: string, jwt?: () => Promise<string>) => async (p: string) =>
      request(p, jwt && (await jwt()), { sid: "grid-" + name });
  const callers: {
    name: string;
    http: (path: string) => Promise<Request>;
    actor: Actor;
    valid?: boolean;
  }[] = [
    { name: "guest", http: async (p) => browser(p), actor: { kind: "guest" } },
    {
      name: "direct",
      http: async (p) => browser(p, plain),
      actor: { kind: "direct", account: fixtureOwner, fresh: false },
    },
    {
      name: "fresh",
      http: async (p) => browser(p, await cookie(owner, 0)),
      actor: { kind: "direct", account: fixtureOwner, fresh: true },
    },
    {
      name: "other",
      http: async (p) => browser(p, await cookie("C2")),
      actor: { kind: "direct", account: other, fresh: false },
    },
    {
      name: "tokenless",
      http: agent("tokenless"),
      actor: { kind: "agent", proof, token: null },
    },
    {
      name: "reader",
      http: agent("reader", () => issue()),
      actor: { kind: "agent", proof, token: token(["orders:read"]) },
      valid: true,
    },
    {
      name: "wide",
      http: agent("wide", () => issue({ scope: "orders:read orders:cancel" })),
      actor: {
        kind: "agent",
        proof,
        token: token(["orders:read", "orders:cancel"]),
      },
      valid: true,
    },
    {
      name: "stranger",
      http: agent("stranger", () => issue({ sub: "C2" })),
      actor: { kind: "agent", proof, token: token(["orders:read"], other) },
      valid: true,
    },
    {
      name: "superseded",
      http: agent("superseded", () => issue({ grant_version: 7 })),
      actor: { kind: "agent", proof, token: token(["orders:read"]) },
      valid: false,
    },
  ];
  const status = {
    D01: 503,
    D02: 403,
    D03: 401,
    D04: 200,
    D05: 401,
    D06: 401,
    D07: 403,
    D08: 403,
    D09: 403,
    D10: 202,
    D11: 200,
  } as const;
  const seen = new Set<string>();
  for (const outage of [false, true]) {
    down = outage;
    for (const c of callers)
      for (const op of Object.keys(paths) as (keyof typeof paths)[]) {
        const rule = evaluate(
          c.actor,
          op,
          {
            owner: fixtureOwner,
            validToken: c.valid ?? false,
            scopes: c.valid ? ["orders:read", "orders:cancel"] : [],
            approved: false,
          },
          !outage,
        );
        const res = await handle(await c.http(paths[op]));
        expect(
          [res.status, (await res.json()).rule],
          [c.name, op, outage ? "outage" : "up"].join(" "),
        ).toEqual([status[rule], rule]);
        seen.add(rule);
        if (c.actor.kind === "direct") seen.add("A01");
        else if (c.actor.kind === "guest") seen.add("A02");
        else seen.add("A04").add("A07");
      }
  }
  down = false;
  const rejected = async (rule: string, req: Request, error: string) => {
    const res = await handle(req);
    expect([res.status, (await res.json()).error], rule).toEqual([400, error]);
    seen.add(rule);
  };
  await rejected(
    "A03",
    new Request(origin + paths.read, { headers: { "Poppy-Session": "x" } }),
    "version_unsupported",
  );
  await rejected(
    "A05",
    new Request(origin + paths.read, {
      headers: { "Poppy-Version": "1.0", "Poppy-Session": "bad" },
    }),
    "invalid_session",
  );
  await rejected(
    "A08",
    new Request(origin + paths.read, {
      headers: { cookie: plain, "Poppy-Session": "bad" },
    }),
    "mixed_credentials",
  );
  const pinned = (jwt: string) => request(paths.read, jwt, { sid: "grid-pin" });
  expect((await handle(await pinned(await issue()))).status).toBe(200);
  await rejected(
    "A06",
    await pinned(await issue({ sub: "C2" })),
    "session_ended",
  );
  // An ended session is reported before an authority outage (A06 before D01).
  down = true;
  await rejected("A06", await pinned(await issue()), "session_ended");
  const gateway = model.machines
    .flatMap((m): readonly { id: string; owner: string }[] => m.transitions)
    .filter((t) => t.owner === "gateway" && /^[AD]/.test(t.id))
    .map((t) => t.id);
  expect(gateway.filter((id) => !seen.has(id))).toEqual([]);
});
test("replay and account pinning survive a fresh handler and a state failure cannot grant access", async () => {
  const { env, publication, handle, cookie } = await setupUnified();
  const req = await request("/api" + order, await issue());
  const other = unified(publication, env, sandbox().config);
  expect(
    (await Promise.all([handle(req.clone()), other(req)]))
      .map((r) => r.status)
      .sort(),
  ).toEqual([200, 400]);
  const switched = await request("/api" + order, await issue({ sub: "C2" }));
  expect((await other(switched)).status).toBe(400);
  expect(
    (await handle(await request("/api" + order, await issue()))).status,
  ).toBe(400);
  env.GATE_STATE.get = () => {
    throw Error("outage");
  };
  expect(
    (
      await handle(
        new Request(origin + "/api" + order, {
          headers: { cookie: await cookie() },
        }),
      )
    ).status,
  ).toBe(503);
});
test("OIDC login, EDS forwarding, shared API session, replay protection and logout", async () => {
  const { handle } = await setupUnified();
  let nonce = "",
    challenge = "";
  vi.stubGlobal(
    "fetch",
    async (input: Request | string, init: RequestInit = {}) => {
      if (input instanceof Request)
        return Response.json({
          url: input.url,
          who: input.headers.get("x-auth-subject"),
          cookie: input.headers.get("cookie"),
        });
      if (input === issuer + "/.well-known/openid-configuration")
        return Response.json(as);
      if (input === as.jwks_uri) return Response.json(issuerKeys);
      if (input === as.token_endpoint) {
        const body = new URLSearchParams(String(init.body));
        expect(await digest(body.get("code_verifier")!)).toBe(challenge);
        const id_token = await new SignJWT({
          nonce,
          amr: ["mfa"],
          auth_time: now(),
        })
          .setProtectedHeader({ alg: "RS256", kid: "issuer" })
          .setSubject(owner)
          .setIssuedAt()
          .setExpirationTime("5m")
          .setIssuer(issuer)
          .setAudience("web")
          .sign(server.privateKey);
        return Response.json({ id_token });
      }
      throw Error("Unexpected fetch");
    },
  );
  try {
    const login = await handle(new Request(origin + "/members"));
    expect(login.status).toBe(302);
    const auth = new URL(login.headers.get("location")!).searchParams;
    nonce = auth.get("nonce")!;
    challenge = auth.get("code_challenge")!;
    const callback = new Request(
      origin + "/.auth/callback?code=once&state=" + auth.get("state"),
      { headers: { cookie: login.headers.get("set-cookie")!.split(";")[0]! } },
    );
    const signed = await handle(callback);
    expect(signed.status).toBe(302);
    expect((await handle(callback)).status).toBe(400);
    const cookie = signed.headers.get("set-cookie")!.split(";")[0]!;
    const api = new Request(origin + "/api" + order, { headers: { cookie } });
    expect((await handle(api)).status).toBe(200);
    const page = await handle(
      new Request(origin + "/members", {
        headers: { cookie, "x-auth-subject": "spoof" },
      }),
    );
    expect(await page.json()).toEqual({
      url: "https://eds.example/members",
      who: owner,
      cookie: null,
    });
    expect(
      (
        await handle(
          new Request(origin + "/.auth/logout", {
            method: "POST",
            headers: { origin, cookie },
          }),
        )
      ).status,
    ).toBe(302);
    expect((await handle(api)).status).toBe(401);
    expect(
      (await handle(await request("/api" + order, await issue()))).status,
    ).toBe(200);
  } finally {
    vi.unstubAllGlobals();
  }
});

import { advance, initial, replay } from "../src/engine";
import { actions } from "../src/events";
test("HTTP traces agree with the executable FSM before confirmation", async () => {
  const { handle, cookie } = await setupUnified();
  let state = initial(),
    session = "",
    token: string | undefined;
  const trace: string[] = [];
  for (const event of actions(
    "guest login guest secure step mfa secure direct out guest read connect grant read cancel expand allow cancel",
  )) {
    state = advance(state, event);
    if (event === "login") session = await cookie();
    if (event === "mfa") session = await cookie(owner, 0);
    if (event === "out") session = "";
    if (event === "grant") token = await issue();
    if (event === "allow")
      token = await issue({ scope: "orders:read orders:cancel" });
    const expected = state.ids.find((id) => id.startsWith("D"));
    if (!expected) continue;
    const req =
      event === "read" || event === "cancel"
        ? await request("/api" + (event === "read" ? order : cancel), token)
        : new Request(
            origin +
              "/api" +
              (event === "secure"
                ? "/account/security"
                : event === "direct"
                  ? cancel
                  : order),
            {
              method: event === "direct" ? "POST" : "GET",
              headers: { origin, ...(session ? { cookie: session } : {}) },
            },
          );
    const res = await handle(req);
    expect((await res.json()).rule, event).toBe(expected);
    trace.push(expected);
  }
  expect(trace).toEqual([
    "D05",
    "D11",
    "D09",
    "D11",
    "D10",
    "D05",
    "D06",
    "D11",
    "D08",
    "D10",
  ]);
});

import { buildSignedPolicyEnvelope } from "../src/browser/policy-publisher";
test("signed DA page access cannot make business operations public", async () => {
  const { env, publication } = await setupUnified();
  const key = "p".repeat(40);
  const { envelope } = await buildSignedPolicyEnvelope(
    [
      { path: "/members", tier: "public" },
      { path: "/api/**", tier: "public" },
    ],
    { siteId: "org/site", policyHmacKey: key },
  );
  const settings = {
    ...env,
    POLICY_SOURCE: "required",
    POLICY_HMAC_KEY: key,
    POLICY_SITE_ID: "org/site",
    OIDC_CACHE: { get: async () => JSON.stringify(envelope) },
  };
  const handle = unified(publication, settings, sandbox().config);
  vi.stubGlobal("fetch", async () => new Response("eds"));
  try {
    expect(await (await handle(new Request(origin + "/members"))).text()).toBe(
      "eds",
    );
    expect((await handle(new Request(origin + "/api" + order))).status).toBe(
      401,
    );
    const bad = unified(
      publication,
      { ...settings, POLICY_SITE_ID: "other/site" },
      sandbox().config,
    );
    expect((await bad(new Request(origin + "/members"))).status).toBe(503);
  } finally {
    vi.unstubAllGlobals();
  }
});

import { accountDirectory } from "../src/accounts";
test("different verified subjects resolve to one customer before owner, grant and session checks", async () => {
  const { publication, env, cookie } = await setupUnified();
  const browser = {
    channel: "browser",
    issuer,
    client: env.CLIENT_ID,
    subject: "provider|abc",
    account: owner,
  };
  const agent = {
    channel: "agent",
    issuer,
    client,
    subject: "agent-subject",
    account: owner,
  };
  const account = accountDirectory([browser, agent]);
  expect(() => accountDirectory([browser, browser])).toThrow(/Duplicate/);
  const handle = unified(publication, env, {
    ...sandbox().config,
    account,
    active: async (t) => (t.account === owner ? ["orders:read"] : null),
  });
  const path = "/api" + order;
  const direct = async (sub: string) =>
    handle(
      new Request(origin + path, { headers: { cookie: await cookie(sub) } }),
    );
  expect((await direct(browser.subject)).status).toBe(200);
  expect(
    (await handle(await request(path, await issue({ sub: agent.subject }))))
      .status,
  ).toBe(200);
  expect((await direct(owner)).status).toBe(403);
  expect((await direct(agent.subject)).status).toBe(403);
  expect((await handle(await request(path, await issue()))).status).toBe(403);
  expect(
    await account({ ...agent, channel: "agent", issuer: issuer + "/" }),
  ).toBeNull();
  expect(
    await account({ ...agent, channel: "agent", client: "other" }),
  ).toBeNull();
  const down = unified(publication, env, {
    ...sandbox().config,
    account: async () => {
      throw Error("offline");
    },
  });
  expect((await down(await request(path, await issue()))).status).toBe(503);
});

import worker from "../examples/cloudflare/worker";
const accountPath = "/api/account/security";
async function retailFixture() {
  const { env, cookie } = await setupUnified();
  const grant = {
    account: owner,
    client,
    id: "G1",
    version: 1,
    scopes: ["orders:read", "orders:cancel"],
    expires: now() + 900,
  };
  const records = {
    grants: [grant],
    resources: ["read", "cancel", "security"].map((operation) => ({
      service: "retail",
      operation,
      owner,
      params: operation === "security" ? {} : { orderId: "O42" },
      facts: { revision: 1 },
    })),
  };
  const vars = {
    ...env,
    SITE_ORIGIN: origin,
    OIDC_ISSUER: issuer,
    RETAIL_DEMO: "true",
    AGENT_CLIENT: client,
    AGENT_JWKS: JSON.stringify(agentKeys),
    ISSUER_JWKS: JSON.stringify(issuerKeys),
    ACCOUNT_LINKS: JSON.stringify([
      {
        channel: "browser",
        issuer,
        client: "web",
        subject: "alice",
        account: owner,
      },
      {
        channel: "agent",
        issuer,
        client,
        subject: "delegated",
        account: owner,
      },
      {
        channel: "browser",
        issuer,
        client: "web",
        subject: "bob",
        account: "C2",
      },
    ]),
    DEMO_RECORDS: JSON.stringify(records),
  };
  const handle = (req: Request) => worker.fetch(req, vars);
  const login = await cookie("alice", 0);
  const web = (path: string, body?: object, held = login, site = origin) =>
    handle(
      new Request(origin + path, {
        method: body ? "POST" : "GET",
        headers: {
          origin: site,
          cookie: held,
          "content-type": "application/json",
        },
        ...(body ? { body: JSON.stringify(body) } : {}),
      }),
    );
  const token = await issue({
    sub: "delegated",
    scope: "orders:read orders:cancel",
  });
  const agent = async (path: string) => handle(await request(path, token));
  const manage = (body?: object, held = login) => web(accountPath, body, held);
  return { handle, agent, web, login, manage, cookie, vars, records, grant };
}
test("retail: ambiguous browser links deny both subjects without changing agent grants", async () => {
  const { vars, cookie, web, agent } = await retailFixture();
  const links = JSON.parse(vars.ACCOUNT_LINKS);
  links.push({ ...links[0], subject: "second" });
  vars.ACCOUNT_LINKS = JSON.stringify(links);
  for (const sub of ["alice", "second"]) {
    const held = await cookie(sub);
    const result = await web("/api/orders/O42", undefined, held);
    expect(result.status).toBe(403);
    expect(await result.json()).toMatchObject({ rule: "D07" });
    expect((await web("/orders/o42", undefined, held)).status).toBe(403);
  }
  expect((await agent("/api/orders/O42")).status).toBe(200);
});

test("session check masks identity and a same-origin switch revokes the previous login before leaving", async () => {
  const { handle, cookie } = await setupUnified();
  const held = await cookie("auth0|private123456");
  const request = (path: string, method = "GET", from = origin, value = held) =>
    handle(
      new Request(origin + path, {
        method,
        headers: { origin: from, cookie: value },
      }),
    );
  const page = "/.auth/session",
    change = "/.auth/switch";
  const fetcher = vi.fn(async (input: Request | string) => {
    if (input === issuer + "/.well-known/openid-configuration")
      return Response.json(as);
    throw Error("Unexpected fetch");
  });
  vi.stubGlobal("fetch", fetcher);
  try {
    expect((await request(change)).status).toBe(405);
    expect(
      (await request(change, "POST", "https://elsewhere.example")).status,
    ).toBe(403);
    const session = await request(page);
    const html = await session.text();
    expect(html).toContain("…123456");
    expect(html).not.toContain("private");
    expect(html).not.toContain(held);
    expect(session.headers.get("cache-control")).toBe("private, no-store");
    expect(fetcher).not.toHaveBeenCalled();
    const old = await cookie();
    expect((await request("/api/orders/O42", "GET", origin, old)).status).toBe(
      200,
    );
    const result = await request(change, "POST", origin, old);
    expect(result.status).toBe(302);
    const location = new URL(result.headers.get("location")!);
    expect(location.origin).toBe(issuer);
    expect(location.searchParams.get("prompt")).toBe("login");
    expect(location.searchParams.get("code_challenge_method")).toBe("S256");
    expect(
      result.headers
        .getSetCookie()
        .some((c) => c.startsWith("__Host-gate_session=;")),
    ).toBe(true);
    expect((await request("/api/orders/O42", "GET", origin, old)).status).toBe(
      401,
    );
    expect(await (await request(page, "GET", origin, old)).text()).toContain(
      "Signed out",
    );
    expect(await (await request(page)).text()).toContain("…123456");
  } finally {
    vi.unstubAllGlobals();
  }
});

test("retail: order HTML and API require the same owner before EDS receives a request", async () => {
  const { vars, cookie, login } = await retailFixture();
  const other = await cookie("bob"),
    unknown = await cookie("unknown");
  const eds = vi.fn(async () => new Response("O42 sample markup"));
  vi.stubGlobal("fetch", async (input: Request | string) =>
    input === issuer + "/.well-known/openid-configuration"
      ? Response.json(as)
      : eds(),
  );
  try {
    for (const flag of ["false", "true"]) {
      const settings = {
        ...vars,
        RETAIL_DEMO: flag,
        ACCESS_POLICY: JSON.stringify({ default_tier: "public", rules: [] }),
      };
      const get = (path: string, held: string, method = "GET") =>
        worker.fetch(
          new Request(origin + path, { method, headers: { cookie: held } }),
          settings,
        );
      const histories = [
        "/orders",
        "/orders/",
        "/orders.plain.html",
        "/orders/index.html",
        "/account/orders",
      ];
      const paths = [
        "/orders/o42",
        "/orders/O42/",
        "/orders/o42.plain.html",
        "/orders/o42/cancel?from=account",
      ];
      eds.mockClear();
      const anonymous = await get("/orders", "");
      expect(anonymous.status).toBe(302);
      expect(new URL(anonymous.headers.get("location")!).origin).toBe(issuer);
      expect((await get("/orders/o99", login)).status).toBe(403);
      for (const held of [other, unknown]) {
        const api = await get("/api/orders/O42", held);
        expect(api.status).toBe(403);
        expect(await api.json()).toMatchObject({ rule: "D07" });
        for (const path of histories) {
          const res = await get(path + "?account=C1", held);
          expect(res.status).toBe(200);
          expect(res.headers.get("cache-control")).toBe("private, no-store");
          const html = await res.text();
          expect(html).toContain("No orders are linked");
          expect(html.toLowerCase()).not.toContain("o42");
        }
        for (const path of paths) {
          const res = await get(path, held);
          expect(res.status).toBe(403);
          expect(res.headers.get("cache-control")).toBe("private, no-store");
          expect(await res.text()).not.toContain("O42");
        }
        expect((await get("/orders/o42", held, "HEAD")).status).toBe(403);
      }
      expect(eds).not.toHaveBeenCalled();
      expect((await get("/api/orders/O42", login)).status).toBe(200);
      for (const path of paths) {
        const res = await get(path, login);
        expect(res.status).toBe(200);
        expect(res.headers.get("cache-control")).toBe("private, no-store");
        expect(await res.text()).toContain("O42");
      }
      expect(eds).toHaveBeenCalledTimes(paths.length);
      for (const path of histories) {
        const res = await get(path, login);
        expect(res.headers.get("cache-control")).toBe("private, no-store");
        expect(await res.text()).toContain('href="/orders/o42">Order O42</a>');
      }
      expect(await (await get("/orders", login, "HEAD")).text()).toBe("");
      expect(await (await get("/orders", other)).text()).not.toContain("O42");
      expect(eds).toHaveBeenCalledTimes(paths.length);
      expect((await get("/help/orders", other)).status).toBe(200);
    }
  } finally {
    vi.unstubAllGlobals();
  }
});
test("retail history includes only the viewer's readable orders, including after a user switch", async () => {
  const { vars, cookie, records, web } = await retailFixture();
  vars.RETAIL_DEMO = "false";
  const record = (orderId: string, owner: string) => ({
    service: "retail",
    operation: "read",
    params: { orderId },
    owner,
  });
  vars.DEMO_RECORDS = JSON.stringify({
    ...records,
    resources: [
      ...records.resources,
      record("O43", "C2"),
      record("O44", "C1"),
      record("O44", "C1"),
      record("O45", "C3"),
      record("O45", "C1"),
    ],
  });
  const other = await cookie("bob");
  const a = await (await web("/orders?customer=C2")).text();
  expect(a).toContain("O42");
  expect(a.match(/Order O44/g)).toHaveLength(1);
  expect(a).not.toMatch(/O43|O45/);
  const b = await (await web("/orders?customer=C1", undefined, other)).text();
  expect(b).toContain("O43");
  expect(b).not.toMatch(/O42|O44|O45/);
  expect((await web("/orders/o42", undefined, other)).status).toBe(403);
  expect(await (await web("/orders")).text()).toBe(a);
  expect((await web("/orders.json")).status).toBe(403);
});
test("retail: unavailable order authority does not forward a page", async () => {
  const { handle, cookie } = await setupUnified(() => true);
  const eds = vi.fn(async () => new Response("O42"));
  vi.stubGlobal("fetch", eds);
  try {
    const res = await handle(
      new Request(origin + "/orders/o42", {
        headers: { cookie: await cookie() },
      }),
    );
    expect(res.status).toBe(503);
    expect(eds).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});
test("retail: signed agent proposes, customer confirms once and both channels see the same order", async () => {
  const { agent, manage, web } = await retailFixture();
  const propose = () => agent("/api" + cancel);
  const first = await propose();
  expect(first.status).toBe(202);
  const { approval } = await first.json();
  expect(approval).toMatchObject({
    requestedBy: "agent",
    client,
    order: { id: "O42", status: "Packed" },
  });
  expect((await (await propose()).json()).approval).toEqual(approval);
  expect((await (await manage()).json()).approvals).toEqual([approval]);
  expect((await agent(accountPath)).status).toBe(403);
  expect((await (await web("/api" + order)).json()).order.status).toBe(
    "Packed",
  );
  const confirm = () => manage({ kind: "approve", id: approval.id });
  const results = await Promise.all([confirm(), confirm()]);
  expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
  expect((await (await agent("/api" + order)).json()).order.status).toBe(
    "Cancelled",
  );
  expect((await (await web("/api" + order)).json()).order.status).toBe(
    "Cancelled",
  );
  expect((await propose()).status).toBe(409);
  expect((await (await manage()).json()).approvals).toEqual([]);
});
test("retail: direct approval is bound to the same MFA login, with strict origin and JSON input", async () => {
  const { web, manage, cookie } = await retailFixture();
  const path = "/api" + cancel;
  const stale = await cookie("alice", 301);
  expect((await web(path, {}, stale)).status).toBe(403);
  expect((await web(path, { account: "C1" })).status).toBe(400);
  const { approval } = await (await web(path, { reason: "Wrong size" })).json();
  expect(approval.reason).toBe("Wrong size");
  const accept = { kind: "approve", id: approval.id };
  expect((await manage(accept, await cookie("bob", 0))).status).toBe(403);
  expect((await manage(accept, await cookie("alice", 0))).status).toBe(404);
  expect((await manage(accept, stale)).status).toBe(403);
  expect((await manage({ ...accept, assurance: "mfa" })).status).toBe(400);
  expect(
    (await web(accountPath, accept, undefined, "https://wrong.example")).status,
  ).toBe(403);
  expect((await manage(accept)).status).toBe(200);
});
test("retail: denial and revocation invalidate pending requests and stop further delegated reads", async () => {
  const { agent, manage, web } = await retailFixture();
  const propose = async () =>
    (await (await agent("/api" + cancel)).json()).approval.id;
  const id = await propose();
  expect((await manage({ kind: "deny", id })).status).toBe(200);
  expect((await manage({ kind: "approve", id })).status).toBe(404);
  const another = await propose();
  expect(another).not.toBe(id);
  expect((await manage({ kind: "revoke", id: "G1", version: 2 })).status).toBe(
    404,
  );
  expect((await manage({ kind: "revoke", id: "G1", version: 1 })).status).toBe(
    200,
  );
  expect((await manage({ kind: "approve", id: another })).status).toBe(404);
  expect((await agent("/api" + order)).status).toBe(401);
  expect((await agent("/api" + cancel)).status).toBe(401);
  expect(await (await manage()).json()).toMatchObject({
    grants: [],
    approvals: [],
  });
  expect((await (await web("/api" + order)).json()).order.status).toBe(
    "Packed",
  );
});
test("retail: changed order facts or scoped authority retire a proposal permanently", async () => {
  const { agent, manage, vars, records, grant } = await retailFixture();
  const before = vars.DEMO_RECORDS;
  for (const change of [
    () => {
      records.resources[1]!.facts.revision++;
    },
    () => {
      grant.scopes.pop();
    },
    () => {
      grant.expires = now() - 1;
    },
  ]) {
    const { approval } = await (await agent("/api" + cancel)).json();
    change();
    vars.DEMO_RECORDS = JSON.stringify(records);
    const confirm = () => manage({ kind: "approve", id: approval.id });
    expect((await confirm()).status).toBe(409);
    vars.DEMO_RECORDS = before;
    expect((await confirm()).status).toBe(404);
  }
});
test("retail: expired requests, unlinked identities and missing configuration cannot commit", async () => {
  const { agent, manage, web, cookie, vars } = await retailFixture();
  expect((await manage(undefined, await cookie(owner, 0))).status).toBe(403);
  const { approval } = await (await agent("/api" + cancel)).json();
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    vi.setSystemTime((approval.expires + 1) * 1000);
    expect(
      (
        await manage(
          { kind: "approve", id: approval.id },
          await cookie("alice", 0),
        )
      ).status,
    ).toBe(404);
  } finally {
    vi.useRealTimers();
  }
  expect((await (await web("/api" + order)).json()).order.status).toBe(
    "Packed",
  );
  vars.ACCOUNT_LINKS = "";
  expect((await web("/api" + order)).status).toBe(503);
});

async function loggingFixture() {
  const { env, cookie } = await setupUnified();
  const vars = {
    ...env,
    SITE_ORIGIN: origin,
    OIDC_ISSUER: issuer,
    AGENT_CLIENT: client,
    AGENT_JWKS: JSON.stringify(agentKeys),
    ISSUER_JWKS: JSON.stringify(issuerKeys),
    DEMO_RECORDS: JSON.stringify({
      grants: [
        {
          account: owner,
          client,
          id: "G1",
          version: 1,
          scopes: ["orders:read", "orders:cancel"],
          expires: now() + 900,
        },
      ],
      resources: ["read", "cancel"].map((operation) => ({
        service: "retail",
        operation,
        owner,
        params: { orderId: "O42" },
      })),
    }),
  };
  return { handle: (req: Request) => worker.fetch(req, vars), vars, cookie };
}

test("negotiation logs link signed task discovery, scope challenges, retries and approval without exposing credentials", async () => {
  const { handle, cookie, vars } = await loggingFixture();
  const log = vi.spyOn(console, "info").mockImplementation(() => {});
  try {
    const read = "/api" + order,
      write = "/api" + cancel;
    const token = await issue({ scope: "orders:read private:secret" });
    const discovery = await handle(
      new Request(origin + "/.well-known/poppy.json?secret=never-log"),
    );
    expect(discovery.status).toBe(200);
    const tasks = await request("/poppy/tasks");
    const index = await (await handle(tasks)).json();
    await handle(new Request(index.skill_index.skills[0].url));
    await handle(new Request(origin + "/openapi.json"));
    await handle(new Request(origin + "/.well-known/oauth-protected-resource"));
    const first = await handle(await request(read));
    expect(first.headers.get("www-authenticate")).toContain("orders:read");
    await handle(await request(read, token));
    await handle(await request(write, token));
    await handle(await request(write, await issue({ scope: "orders:cancel" })));
    await handle(tasks);
    await handle(await request(read, token, { sid: "next-session" }));
    const browserCookie = await cookie();
    await handle(
      new Request(origin + read, { headers: { cookie: browserCookie } }),
    );
    const events = log.mock.calls.map(([event]) => event);
    expect(events).toHaveLength(11);
    expect(events.map((e) => e.stage)).toEqual([
      "discovery",
      "tasks",
      "skill",
      "openapi",
      "oauth_metadata",
      "operation",
      "operation",
      "operation",
      "operation",
      "tasks",
      "operation",
    ]);
    for (const i of [0, 2, 3, 4]) {
      expect(events[i].caller).toBe("public");
      expect(events[i].conversationId).toBeUndefined();
    }
    const id = events[1].conversationId;
    expect(id).toMatch(/^[a-f0-9]{24}$/);
    expect(events[1].offeredSkills).toEqual(["check-order", "cancel-order"]);
    expect(events[2].skill).toBe("check-order");
    expect(events[5]).toMatchObject({
      operation: "retail.read",
      challenge: "bearer",
      status: 401,
      rule: "D06",
      outcome: "token_required",
      requiredScopes: ["orders:read"],
    });
    expect(events[6]).toMatchObject({
      rule: "D11",
      token: "verified",
      grant: "active",
      effectiveScopes: ["orders:read"],
      outcome: "allowed",
    });
    expect(events[7]).toMatchObject({
      challenge: "insufficient_scope",
      requiredScopes: ["orders:cancel"],
      effectiveScopes: [],
      rule: "D08",
    });
    expect(events[8]).toMatchObject({
      rule: "D10",
      status: 202,
      outcome: "approval_required",
    });
    expect(events[9]).toMatchObject({
      proof: "verified",
      sessionCheck: "invalid_session",
      outcome: "invalid_session",
    });
    for (const event of events.slice(5, 10))
      expect(event.conversationId).toBe(id);
    expect(events[10].conversationId).not.toBe(id);
    expect(new Set(events.map((e) => e.requestId)).size).toBe(events.length);
    const text = JSON.stringify(events);
    for (const secret of [
      browserCookie,
      vars.SESSION_HMAC_KEY,
      token,
      tasks.headers.get("Poppy-Session")!,
      "pairwise-user",
      "session001",
      "next-session",
      "private:secret",
      "never-log",
      "/orders/O42",
      "grant_id",
      '"C1"',
      '"G1"',
    ])
      expect(text).not.toContain(secret);
    if (process.env.SHOW_AGENT_LOGS === "1")
      for (const event of events) console.log(JSON.stringify(event));
  } finally {
    log.mockRestore();
  }
});

test("negotiation logging rejects untrusted labels, tolerates logger failure and can be disabled", async () => {
  const { handle, vars } = await loggingFixture();
  const log = vi.spyOn(console, "info").mockImplementation(() => {});
  try {
    const path = origin + "/api/orders/dont-log-this";
    const headers = {
      "Poppy-Session": "dont-log-this",
      "Poppy-Version": "1.0",
    };
    for (const set of [
      headers,
      { ...headers, "Poppy-Version": "dont-log-this" },
      { ...headers, cookie: "dont-log-this" },
    ]) {
      expect((await handle(new Request(path, { headers: set }))).status).toBe(
        400,
      );
    }
    const events = log.mock.calls.map(([event]) => event);
    expect(events.map((e) => e.outcome)).toEqual([
      "invalid_session",
      "version_unsupported",
      "mixed_credentials",
    ]);
    expect(
      events.every((e) => !e.conversationId && e.caller === "unverified"),
    ).toBe(true);
    expect(JSON.stringify(events)).not.toContain("dont-log-this");
    log.mockImplementation(() => {
      throw Error("logger unavailable");
    });
    expect(
      (await handle(await request("/api" + order, await issue()))).status,
    ).toBe(200);
    expect(log).toHaveBeenCalledTimes(4);
    const disabled = { ...vars, AGENT_LOGS: "off" };
    expect(
      (await worker.fetch(await request("/poppy/tasks"), disabled)).status,
    ).toBe(200);
    expect(log).toHaveBeenCalledTimes(4);
  } finally {
    log.mockRestore();
  }
});
test("ROBOTS_TAG marks pages, login redirects and errors without changing them", async () => {
  const { vars } = await loggingFixture();
  const get = (path: string, env: Parameters<typeof worker.fetch>[1]) =>
    worker.fetch(new Request(origin + path, { redirect: "manual" }), env);
  const tagged = { ...vars, ROBOTS_TAG: "noindex, nofollow" };
  vi.stubGlobal("fetch", async (url: string) => {
    if (url === issuer + "/.well-known/openid-configuration")
      return Response.json(as);
    throw Error("Unexpected outbound request");
  });
  try {
    for (const [path, env] of [
      ["/openapi.json", tagged],
      ["/members/", tagged],
      ["/openapi.json", { ...tagged, AGENT_JWKS: "invalid" }],
    ] as const) {
      const plain = await get(path, { ...env, ROBOTS_TAG: "" });
      const res = await get(path, env);
      expect(plain.headers.has("x-robots-tag")).toBe(false);
      expect(res.headers.get("x-robots-tag")).toBe("noindex, nofollow");
      if (path === "/members/") expect(res.status).toBe(302);
      expect(res.status).toBe(plain.status);
      expect(res.headers.getSetCookie()).toHaveLength(
        plain.headers.getSetCookie().length,
      );
    }
  } finally {
    vi.unstubAllGlobals();
  }
});
test("the previous origin redirects page visits only", async () => {
  const { vars } = await loggingFixture();
  const previous = "https://old.example";
  const env = {
    ...vars,
    SITE_ORIGIN: origin,
    PREVIOUS_ORIGIN: previous,
    ROBOTS_TAG: "noindex, nofollow",
  };
  const get = (url: string, init?: RequestInit) =>
    worker.fetch(new Request(url, init), env);
  for (const path of [
    "/",
    "/orders?page=2",
    "/account/security",
    "//evil.example/x",
  ]) {
    const res = await get(previous + path);
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe(origin + path);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-robots-tag")).toBe("noindex, nofollow");
  }
  for (const [path, init] of [
    ["/orders", { method: "POST" }],
    ["/api/orders", {}],
    ["/poppy/tasks", {}],
    ["/.auth/callback?code=secret&state=x", {}],
    ["/.well-known/oauth-protected-resource", {}],
    ["/openapi.json", {}],
  ] as const) {
    const res = await get(previous + path, init);
    expect([path, res.status]).toEqual([path, 421]);
    expect(res.headers.has("location")).toBe(false);
  }
  expect((await get("https://other.example/")).status).toBe(421);
  expect((await get(origin + "/openapi.json")).status).toBe(200);
});
test("robots.txt passes through from EDS without sign-in or ROBOTS_TAG", async () => {
  const { vars } = await loggingFixture();
  const txt = "User-Agent: *\nAllow: /\n";
  const eds = vi.fn(async (_: Request) => new Response(txt));
  vi.stubGlobal("fetch", eds);
  const res = await worker.fetch(new Request(origin + "/robots.txt"), {
    ...vars,
    ROBOTS_TAG: "noindex, nofollow",
    POLICY_SOURCE: "worker",
    ACCESS_POLICY: JSON.stringify({
      default_tier: "protected",
      rules: [{ path: "/robots.txt", tier: "public" }],
    }),
  });
  expect(res.status).toBe(200);
  expect(await res.text()).toBe(txt);
  expect(res.headers.has("x-robots-tag")).toBe(false);
  expect(eds.mock.calls[0]![0].headers.get("x-forwarded-host")).toBe(
    new URL(origin).host,
  );
});
async function commerceFixture(readOnly = false) {
  const f = await retailFixture();
  const env = {
    COMMERCE_GRAPHQL: "https://na1-sandbox.api.commerce.adobe.com/test/graphql",
    COMMERCE_STORE: "default",
    COMMERCE_IMS_CLIENT_ID: "test",
    COMMERCE_IMS_CLIENT_SECRET: "mock",
    COMMERCE_IMS_SCOPES: "openid",
    COMMERCE_TOKEN_KEY: "k".repeat(44),
    COMMERCE_ORDERS: "true",
    COMMERCE_GRANTS: JSON.stringify([
      readOnly ? { ...f.grant, scopes: ["orders:read"] } : f.grant,
    ]),
    RETAIL_DEMO: "false",
  };
  const db = new DatabaseSync(":memory:");
  Object.assign(f.vars, env, { GATE_STATE: fixtureState(env, db) });
  const counters = {
    exchanges: 0,
    revoked: 0,
    cancels: 0,
    reject: 0,
    cartCalls: 0,
  };
  let nonce = "",
    sub = "",
    age = 0;
  const orders = [
    {
      number: "10045",
      id: "uid45",
      status: "Processing",
      order_date: "2026-12-22",
      total: { grand_total: { value: 12.34, currency: "GBP" } },
      items: [{ product_name: "Book", product_sku: "B", quantity_ordered: 2 }],
    },
  ];
  const email = "alice@example.com";
  const calls: { query: string; headers: Headers }[] = [];
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    if (url === issuer + "/.well-known/openid-configuration")
      return Response.json(as);
    if (url === as.jwks_uri) return Response.json(issuerKeys);
    if (url === as.token_endpoint) {
      const id_token = await new SignJWT({
        nonce,
        amr: ["mfa"],
        auth_time: now() - age,
        email,
        email_verified: true,
        name: "Alice Example",
      })
        .setProtectedHeader({ alg: "RS256", kid: "issuer" })
        .setIssuer(issuer)
        .setSubject(sub)
        .setAudience("web")
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(server.privateKey);
      return Response.json({ id_token });
    }
    if (url === "https://ims-na1.adobelogin.com/ims/token/v3")
      return Response.json({ access_token: "service-only", expires_in: 3600 });
    if (
      url.startsWith(env.COMMERCE_GRAPHQL.replace("/graphql", "/V1/customers/"))
    ) {
      if (
        new Headers(init.headers).get("authorization") !== "Bearer service-only"
      )
        throw Error();
      if (url.includes("/search?"))
        return Response.json({ items: [{ id: 1, email }] });
      if (!url.endsWith("/1/token")) throw Error();
      counters.exchanges++;
      const token = await new SignJWT({})
        .setJti(crypto.randomUUID())
        .setExpirationTime("1h")
        .setProtectedHeader({ alg: "HS256" })
        .sign(new Uint8Array(32));
      return Response.json(token);
    }
    if (url !== env.COMMERCE_GRAPHQL) throw Error("Unexpected destination");
    const { query, variables } = JSON.parse(String(init.body));
    const headers = new Headers(init.headers);
    calls.push({ query, headers });
    const reply = (data: unknown) =>
      Response.json({ data }, { headers: { "set-cookie": "upstream=bad" } });
    if (query.includes("query Identity"))
      return reply({ customer: { id: "1", email } });
    if (query.includes("mutation Revoke")) {
      counters.revoked++;
      return reply({ revokeCustomerToken: { result: true } });
    }
    if (query.includes("query History") || query.includes("query Detail"))
      return reply({
        customer: {
          orders: {
            items: orders.filter(
              (o) => !variables || o.number === variables.id,
            ),
          },
        },
      });
    if (query.includes("mutation Confirm")) {
      if (variables.id !== "uid45" || !variables.reason) throw Error();
      counters.cancels++;
      return reply({ cancelOrder: { order: { status: "Canceled" } } });
    }
    if (query.includes("createGuestCart"))
      return reply({ createGuestCart: { cart: { id: "guest" } } });
    if (query.includes("mergeCarts"))
      return reply({ mergeCarts: { id: "saved", total_quantity: 2 } });
    counters.cartCalls++;
    if (counters.reject-- > 0)
      return Response.json({
        errors: [{ extensions: { category: "graphql-authorization" } }],
      });
    return reply({ customerCart: { id: "saved" } });
  });
  const signIn = async (subject = "alice", mfaAge = 0) => {
    sub = subject;
    age = mfaAge;
    const start = await f.handle(new Request(origin + "/members"));
    const params = new URL(start.headers.get("location")!).searchParams;
    nonce = params.get("nonce")!;
    const res = await f.handle(
      new Request(
        origin + "/.auth/callback?code=once&state=" + params.get("state"),
        {
          headers: { cookie: start.headers.get("set-cookie")!.split(";")[0]! },
        },
      ),
    );
    expect(res.status).toBe(302);
    return res.headers.get("set-cookie")!.split(";")[0]!;
  };
  const signal = (cookie: string) =>
    f.web("/api/commerce/session", undefined, cookie);
  const gql = (cookie: string, query: string) =>
    f.web("/api/commerce/graphql", { query }, cookie);
  return { ...f, signIn, counters, calls, signal, gql, orders, db };
}
test("Commerce: guest basket, lazy OIDC exchange, one token per session and logout", async () => {
  try {
    const { gql, signIn, signal, counters, calls, web, agent } =
      await commerceFixture();
    expect((await gql("", "{customerCart{id}}")).status).toBe(401);
    const guest = await gql("", "mutation {createGuestCart{cart{id}}}");
    expect(guest.status).toBe(200);
    expect(calls[0]!.headers.has("authorization")).toBe(false);
    const cookie = await signIn();
    expect(counters.exchanges).toBe(0);
    const [a, b] = await Promise.all([signal(cookie), signal(cookie)]);
    for (const r of [a, b])
      expect(await r.json()).toEqual({ signedIn: true, firstname: "Alice" });
    expect(counters.exchanges).toBe(1);
    const result = await gql(
      cookie,
      'mutation {mergeCarts(source_cart_id:"guest",destination_cart_id:"saved"){id total_quantity}}',
    );
    expect(await result.json()).toEqual({
      data: { mergeCarts: { id: "saved", total_quantity: 2 } },
    });
    expect(result.headers.has("set-cookie")).toBe(false);
    expect(result.headers.get("cache-control")).toContain("no-store");
    expect(calls.at(-1)!.headers.get("authorization")).toMatch(/^Bearer ey/);
    expect([...calls.at(-1)!.headers.keys()]).toEqual([
      "authorization",
      "content-type",
      "store",
    ]);
    expect((await agent("/api/commerce/graphql")).status).toBe(400);
    await expect((await signal(await signIn("bob"))).json()).resolves.toEqual({
      signedIn: false,
    });
    expect(counters.exchanges).toBe(1);
    expect((await web("/.auth/logout", {}, cookie)).status).toBe(302);
    expect(counters.revoked).toBe(1);
    expect(await (await signal(cookie)).json()).toEqual({ signedIn: false });
  } finally {
    vi.unstubAllGlobals();
  }
});
test("Commerce: a denied exchange returns 503 and logs only a safe reason", async () => {
  const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
  try {
    const { signIn, signal } = await commerceFixture();
    const upstream = globalThis.fetch;
    vi.stubGlobal("fetch", async (url: string, init?: RequestInit) =>
      url.includes("/V1/customers/search")
        ? Response.json({ message: "alice@example.com" }, { status: 403 })
        : upstream(url, init),
    );
    const res = await signal(await signIn());
    expect(res.status).toBe(503);
    expect(await res.json()).toEqual({ error: "commerce_unavailable" });
    expect(warn.mock.calls).toEqual([
      [
        {
          event: "commerce.exchange_failed",
          reason: "IMS succeeded, REST search HTTP 403, reason=refused",
        },
      ],
    ]);
  } finally {
    warn.mockRestore();
    vi.unstubAllGlobals();
  }
});
test("Commerce: stale MFA, one refresh then unavailable without guest fallback", async () => {
  try {
    const { signIn, gql, counters } = await commerceFixture();
    const cookie = await signIn("alice", 301);
    const denied = await gql(
      cookie,
      "mutation {cancelOrder(input:{order_id:1}){order{status}}}",
    );
    expect(denied.status).toBe(403);
    expect(await denied.json()).toEqual({ error: "mfa_required" });
    counters.reject = 1;
    expect((await gql(cookie, "{customerCart{id}}")).status).toBe(200);
    expect(counters.exchanges).toBe(2);
    counters.reject = 2;
    expect((await gql(cookie, "{customerCart{id}}")).status).toBe(503);
    expect(counters.exchanges).toBe(3);
    expect(counters.cartCalls).toBe(4);
  } finally {
    vi.unstubAllGlobals();
  }
});
test("Commerce: customer orders, scoped agent, one cancellation and grant revocation", async () => {
  try {
    const { web, manage, agent, signIn, counters, gql, signal, calls } =
      await commerceFixture();
    const cookie = await signIn();
    const list = await web("/api/orders", undefined, cookie);
    expect(await list.json()).toMatchObject({
      orders: [
        {
          id: "10045",
          totalMinor: 1234,
          items: [{ name: "Book", quantity: 2 }],
        },
      ],
    });
    expect((await web("/orders/10045", undefined, cookie)).status).toBe(200);
    expect(
      (await web("/api/orders/10045", undefined, await signIn("bob"))).status,
    ).toBe(404);
    expect((await agent("/api/orders/O42")).status).toBe(404);
    expect((await agent("/api/orders/10045")).status).toBe(200);
    expect(counters.exchanges).toBe(2);
    expect(
      calls
        .find((c) => c.query.includes("History"))!
        .headers.get("authorization"),
    ).not.toBe(calls.at(-1)!.headers.get("authorization"));
    expect(
      (
        await gql(
          cookie,
          "mutation {cancelOrder(input:{order_id:1}){order{status}}}",
        )
      ).status,
    ).toBe(403);
    const proposed = await agent("/api/orders/10045/cancel");
    expect(proposed.status).toBe(202);
    const { approval } = await proposed.json();
    const confirm = () => manage({ kind: "approve", id: approval.id }, cookie);
    const first = await confirm();
    expect(first.status).toBe(200);
    expect(await (await confirm()).json()).toEqual(await first.json());
    expect(counters.cancels).toBe(1);
    expect(
      (await manage({ kind: "revoke", id: "G1", version: 1 }, cookie)).status,
    ).toBe(200);
    expect(counters.revoked).toBe(1);
    expect((await agent("/api/orders/10045")).ok).toBe(false);
    expect(await (await signal(cookie)).json()).toEqual({
      signedIn: true,
      firstname: "Alice",
    });
  } finally {
    vi.unstubAllGlobals();
  }
});

test("Commerce: a customer confirms their own cancellation of the order they were shown", async () => {
  try {
    const { web, manage, signIn, counters } = await commerceFixture();
    const cookie = await signIn();
    const shown = await (
      await web("/api/orders/10045", undefined, cookie)
    ).json();
    const proposed = await web("/api/orders/10045/cancel", {}, cookie);
    expect(proposed.status).toBe(202);
    const { approval } = await proposed.json();
    expect(approval.requestedBy).toBe("direct");
    // The storefront compares these before it confirms on the customer's behalf.
    expect(JSON.stringify(approval.order)).toBe(JSON.stringify(shown.order));
    expect(counters.cancels).toBe(0);
    const accept = { kind: "approve", id: approval.id };
    expect((await manage(accept, await signIn())).status).toBe(404);
    expect((await manage(accept, cookie)).status).toBe(200);
    expect(counters.cancels).toBe(1);
  } finally {
    vi.unstubAllGlobals();
  }
});
test("Commerce: a read-only grant cannot propose, reach GraphQL or see another order", async () => {
  try {
    const { agent, signal, signIn, counters, calls } =
      await commerceFixture(true);
    await signal(await signIn());
    expect((await agent("/api/orders/10045")).status).toBe(200);
    expect((await agent("/api/orders/99999")).status).toBe(404);
    const before = calls.length;
    expect((await agent("/api/orders/10045/cancel")).status).toBe(403);
    expect((await agent("/api/commerce/session")).status).toBe(400);
    expect(calls).toHaveLength(before);
    expect(counters.cancels).toBe(0);
  } finally {
    vi.unstubAllGlobals();
  }
});
test("Commerce: account switch revokes the old token and keeps a safe checkout return path", async () => {
  try {
    const { web, signal, signIn, counters } = await commerceFixture();
    const cookie = await signIn();
    await signal(cookie);
    const swap = await web("/.auth/switch?returnTo=/checkout", {}, cookie);
    expect(swap.status).toBe(302);
    expect(counters.revoked).toBe(1);
    expect(await (await signal(cookie)).json()).toEqual({ signedIn: false });
  } finally {
    vi.unstubAllGlobals();
  }
});

test("Commerce: changing an order permanently invalidates outstanding approval", async () => {
  try {
    const { agent, web, manage, signIn, counters, orders } =
      await commerceFixture();
    const cookie = await signIn();
    expect((await web("/api/orders", undefined, cookie)).status).toBe(200);
    const { approval } = await (await agent("/api/orders/10045/cancel")).json();
    const confirm = () => manage({ kind: "approve", id: approval.id }, cookie);
    const total = orders[0]!.total.grand_total;
    const price = total.value;
    total.value = price + 1;
    expect((await confirm()).status).toBe(409);
    total.value = price;
    expect((await confirm()).status).toBe(409);
    expect((await (await manage(undefined, cookie)).json()).approvals).toEqual(
      [],
    );
    expect(counters.cancels).toBe(0);
  } finally {
    vi.unstubAllGlobals();
  }
});

// In Commerce the customer's approval and the conditional claim happen in the
// same request. Compare durable evidence with the reference transaction, including
// the interval in which the remote order may have changed but no reply arrived.
test.each([
  ["done", "Done", "finished", 200],
  ["lost", "Reconciling", "uncertain", 503],
  ["failure", "Failed", "finished", 409],
] as const)(
  "Commerce and model agree through %s and retry",
  async (event, target, stored, status) => {
    try {
      const { agent, manage, signIn, signal, db, counters } =
        await commerceFixture();
      const cookie = await signIn();
      await signal(cookie);
      const proposal = await agent("/api/orders/10045/cancel");
      expect(proposal.status).toBe(202);
      const { approval } = await proposal.json();
      const record = () =>
        db
          .prepare("SELECT state FROM commerce_approvals WHERE id=?")
          .get(approval.id)?.state;
      const waiting = replay("connect grant expand allow cancel");
      expect(waiting.T).toBe("Waiting");
      expect(record()).toBe("pending");
      const committed = actions("login step mfa approve commit").reduce(
        advance,
        waiting,
      );
      expect(committed.T).toBe("Committed");
      const upstream = globalThis.fetch;
      const claims: unknown[] = [];
      vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
        if (!String(init?.body).includes("mutation Confirm"))
          return upstream(url, init);
        claims.push(record());
        if (event === "failure")
          return Response.json({
            data: { cancelOrder: { errorV2: { code: "NOT_CANCELLABLE" } } },
          });
        const reply = await upstream(url, init);
        if (event === "lost") throw Error("Lost response after cancellation");
        return reply;
      });
      const confirm = () =>
        manage({ kind: "approve", id: approval.id }, cookie);
      const first = await confirm();
      const modelState = advance(committed, event);
      expect(modelState.T).toBe(target);
      expect(first.status).toBe(status);
      expect(record()).toBe(stored);
      const retry = await confirm();
      expect(retry.status).toBe(first.status);
      expect(await retry.json()).toEqual(await first.json());
      expect(claims).toEqual(["attempting"]);
      expect(claims.length).toBe(advance(modelState, "commit").commits);
      expect(counters.cancels).toBe(event === "failure" ? 0 : 1);
    } finally {
      vi.unstubAllGlobals();
    }
  },
);

test("Commerce and model both discard an approval revoked before the claim", async () => {
  try {
    const { agent, manage, signal, signIn, counters } = await commerceFixture();
    const cookie = await signIn();
    await signal(cookie);
    const { approval } = await (await agent("/api/orders/10045/cancel")).json();
    const revoked = await manage(
      { kind: "revoke", id: "G1", version: 1 },
      cookie,
    );
    expect(revoked.status).toBe(200);
    const result = await manage({ kind: "approve", id: approval.id }, cookie);
    expect(result.status).toBe(404);
    const state = replay(
      "connect grant expand allow cancel login step mfa disconnect approve commit",
    );
    expect(state.T).toBe("Cancelled");
    expect(state.commits).toBe(0);
    expect(counters.cancels).toBe(state.commits);
  } finally {
    vi.unstubAllGlobals();
  }
});
