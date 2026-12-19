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
import { evaluate } from "../src/policy";
import type { UserId } from "../src/domain";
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
    404,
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
  expect((await handle(await request("/accounts/1/balance"))).status).toBe(404);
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
import { mintSessionCookie } from "../src/browser/session.js";
import { loadConfig } from "../src/browser/config.js";
import { channel } from "../src/channel";
function fixtureState(): Namespace {
  const db = new DatabaseSync(":memory:");
  const state = new GateState({
    storage: {
      sql: { exec: (q, ...args) => db.prepare(q).all(...args) },
      transactionSync: (fn) => fn(),
    },
  });
  return {
    idFromName: (name) => name,
    get: () => ({ fetch: (url, init) => state.fetch(new Request(url, init)) }),
  };
}
async function setupUnified() {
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
    resolve: async () => ({ owner }),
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
    (await handle(await request("/api/account/security", await issue())))
      .status,
  ).toBe(404);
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

import { advance, initial } from "../src/engine";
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

import { buildSignedPolicyEnvelope } from "../src/browser/policy-publisher.js";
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
