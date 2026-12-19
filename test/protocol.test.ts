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
        PAP_GATE: { fetch: handle },
        SITE_GATE: { fetch: async () => new Response(null, { status: 404 }) },
      })
    ).status,
  ).toBe(200);
});
