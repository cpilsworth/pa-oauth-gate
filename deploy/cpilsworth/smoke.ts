// Live smoke test for the deployed gate. Signs PAP requests with the throwaway
// keys in ~/.config/pa-oauth-gate/smoke-keys.json and compares each API answer
// with the catalogue's decision function, as test/protocol.test.ts does locally.
// Usage: node smoke.ts [origin]   (exit code 1 on any mismatch)
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import {
  SignJWT,
  base64url,
  calculateJwkThumbprint,
  exportJWK,
  generateKeyPair,
  importJWK,
  type JWK,
} from "jose";
import { evaluate } from "../../dist/protocol.js";
import type { Actor, Proof, Scope, Token, UserId } from "../../src/domain";

const origin =
    process.argv[2] ?? "https://pa-oauth-gate.cpilsworth.workers.dev",
  issuer = "https://dev-37naouno.us.auth0.com/",
  client = "https://smoke.invalid/client.json";
const stored = JSON.parse(
  readFileSync(homedir() + "/.config/pa-oauth-gate/smoke-keys.json", "utf8"),
) as { root: JWK; issuer: JWK };
const root = await importJWK(stored.root, "ES256"),
  server = await importJWK(stored.issuer, "RS256"),
  leaf = await generateKeyPair("ES256"),
  jwk = await exportJWK(leaf.publicKey),
  kid = await calculateJwkThumbprint(jwk);
const now = () => Math.floor(Date.now() / 1000);
const digest = async (s: string) =>
  base64url.encode(
    new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)),
    ),
  );
const delegation = await new SignJWT({ cnf: { jwk } })
  .setProtectedHeader({
    alg: "ES256",
    typ: "poppy-delegation+jwt",
    kid: "root",
  })
  .setIssuer(client)
  .setJti(crypto.randomUUID())
  .setIssuedAt()
  .setExpirationTime(now() + 600)
  .sign(root);
const run = crypto.randomUUID().slice(0, 8);

function issue(account = "C1", claims: Record<string, unknown> = {}) {
  return new SignJWT({
    client_id: client,
    scope: "orders:read",
    grant_id: account === "C1" ? "G1" : "G2",
    grant_version: 1,
    ...claims,
  })
    .setProtectedHeader({ alg: "RS256", kid: "issuer", typ: "at+jwt" })
    .setIssuer(issuer)
    .setAudience(origin)
    .setSubject(account)
    .setIssuedAt()
    .setJti(crypto.randomUUID())
    .setExpirationTime("5m")
    .sign(server);
}
async function agent(path: string, token?: string, sid = "smoke-" + run) {
  const method = path.endsWith("/cancel") ? "POST" : "GET";
  const session = await new SignJWT({
    sid,
    htm: method,
    htu: origin + path,
    ...(token ? { ath: await digest(token) } : {}),
  })
    .setProtectedHeader({
      alg: "ES256",
      typ: "poppy-session+jwt",
      kid,
      poppy_dlg: delegation,
    })
    .setIssuer(client)
    .setAudience(issuer)
    .setSubject("pairwise-smoke")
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
const browser = (path: string, cookie?: string) =>
  new Request(origin + path, {
    method: path.endsWith("/cancel") ? "POST" : "GET",
    redirect: "manual",
    headers: { origin, ...(cookie ? { cookie } : {}) },
  });

let failures = 0;
function check(name: string, actual: unknown, expected: unknown) {
  const ok = JSON.stringify(actual) === JSON.stringify(expected);
  if (!ok) failures++;
  console.log(
    (ok ? "PASS " : "FAIL ") +
      name +
      (ok ? "" : "  expected " + JSON.stringify(expected)) +
      "  got " +
      JSON.stringify(actual),
  );
}
const body = async (res: Response) =>
  (await res.text().then((t) => {
    try {
      return JSON.parse(t) as Record<string, unknown>;
    } catch {
      return {};
    }
  })) ?? {};

// Discovery documents come from the gate, with the deployed origin.
for (const path of [
  "/.well-known/poppy.json",
  "/.well-known/oauth-protected-resource",
  "/openapi.json",
]) {
  const res = await fetch(origin + path);
  const text = await res.text();
  check("discovery " + path, [res.status, text.includes(origin)], [200, true]);
}

// Pages: public paths are forwarded to EDS; protected paths start OIDC login.
const home = await fetch(browser("/"));
check(
  "page / is forwarded (not a gate error)",
  home.headers.get("content-type")?.includes("application/json") ?? false,
  false,
);
const login = await fetch(browser("/members/"));
check(
  "public and protected pages are not indexed",
  [home, login].map((res) => res.headers.get("x-robots-tag")),
  ["noindex, nofollow", "noindex, nofollow"],
);
const robots = await fetch(browser("/robots.txt"));
check(
  "robots.txt comes from EDS unchanged",
  [
    robots.status,
    robots.headers.get("x-cache-tag")?.includes("/robots.txt") ?? false,
    robots.headers.has("x-robots-tag"),
  ],
  [200, true, false],
);
const location = new URL(login.headers.get("location") ?? origin);
check(
  "protected page redirects to Auth0 with PKCE",
  [
    login.status,
    location.origin,
    location.searchParams.get("redirect_uri"),
    location.searchParams.get("code_challenge_method"),
    !!location.searchParams.get("state"),
    !!location.searchParams.get("nonce"),
  ],
  [302, new URL(issuer).origin, origin + "/.auth/callback", "S256", true, true],
);
const stale = await fetch(browser("/members/", "__Host-gate_session=stale"));
check(
  "A02 stale session cookie is cleared on the login redirect",
  [
    stale.status,
    stale.headers
      .getSetCookie()
      .some((c) => /^__Host-gate_session=;/.test(c) && /Max-Age=0/.test(c)),
  ],
  [302, true],
);

// API decisions: every caller x operation, against the catalogue. The live demo
// has no Commerce grants, so every agent token must be refused.
const paths = {
  products: "/api/products",
  read: "/api/orders/O42",
  cancel: "/api/orders/O42/cancel",
  security: "/api/account/security",
  unknown: "/api/orders/O42/refund",
} as const;
const status: Record<string, number> = {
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
};
const proof = { client, pairwise: "pairwise-smoke", session: "S" } as Proof;
const token = (scopes: Scope[], account = "C1"): Token =>
  ({
    account,
    client,
    grant: "G1",
    version: 1,
    expires: now() + 300,
    scopes,
  }) as unknown as Token;
const callers: {
  name: string;
  http: (path: string) => Promise<Request>;
  actor: Actor;
}[] = [
  { name: "guest", http: async (p) => browser(p), actor: { kind: "guest" } },
  {
    name: "tokenless",
    http: (p) => agent(p, undefined, "tokenless-" + run),
    actor: { kind: "agent", proof, token: null },
  },
  {
    name: "reader",
    http: async (p) => agent(p, await issue(), "reader-" + run),
    actor: { kind: "agent", proof, token: token(["orders:read"]) },
  },
  {
    name: "wide",
    http: async (p) =>
      agent(
        p,
        await issue("C1", { scope: "orders:read orders:cancel" }),
        "wide-" + run,
      ),
    actor: {
      kind: "agent",
      proof,
      token: token(["orders:read", "orders:cancel"]),
    },
  },
  {
    name: "stranger",
    http: async (p) => agent(p, await issue("C2"), "stranger-" + run),
    actor: { kind: "agent", proof, token: token(["orders:read"], "C2") },
  },
  {
    name: "superseded",
    http: async (p) =>
      agent(p, await issue("C1", { grant_version: 7 }), "superseded-" + run),
    actor: { kind: "agent", proof, token: token(["orders:read"]) },
  },
];
for (const c of callers)
  for (const op of Object.keys(paths) as (keyof typeof paths)[]) {
    const rule = evaluate(c.actor, op, {
      owner: "C1" as UserId,
      validToken: false,
      scopes: [],
      approved: false,
    });
    const res = await fetch(await c.http(paths[op]));
    const answer = await body(res);
    check(
      `api ${c.name} ${op}`,
      [res.status, answer.rule],
      [status[rule], rule],
    );
  }

// Actor checks (A machine) and replay protection.
const rejected = async (name: string, req: Request, error: string) => {
  const res = await fetch(req);
  check(name, [res.status, (await body(res)).error], [400, error]);
};
await rejected(
  "A03 missing Poppy-Version",
  new Request(origin + paths.read, { headers: { "Poppy-Session": "x" } }),
  "version_unsupported",
);
await rejected(
  "A05 invalid session proof",
  new Request(origin + paths.read, {
    headers: { "Poppy-Version": "1.0", "Poppy-Session": "bad" },
  }),
  "invalid_session",
);
await rejected(
  "A08 cookie with agent credentials",
  new Request(origin + paths.read, {
    headers: { cookie: "__Host-gate_session=x", "Poppy-Session": "bad" },
  }),
  "mixed_credentials",
);
const first = await agent(paths.read, await issue(), "replay-" + run);
const replay = first.clone();
check("ungranted agent cannot read orders", (await fetch(first)).status, 401);
await rejected("A05 replayed proof", replay, "invalid_session");

console.log(failures ? `${failures} check(s) failed` : "all checks passed");
process.exit(failures ? 1 : 0);
