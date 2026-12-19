// A02: the API path (gateway() via unified()) answers an invalid session cookie
// as a guest AND clears the stale cookie, like the page gate does.
import { test, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { generateKeyPair, exportJWK } from "jose";
import { GateState, type Namespace } from "../src/state";
import { unified } from "../src/unified";
import { mintSessionCookie } from "../src/browser/session";
import { loadConfig } from "../src/browser/config";
import { publish } from "../src/publishing/profile";
import { compile, examples } from "../src/services";
import type { UserId } from "../src/domain";

const origin = "https://shop.example",
  issuer = "https://issuer.example",
  client = "https://agent.example/client.json",
  owner = "C1" as UserId,
  order = "/api/orders/O42";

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

async function setup() {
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
  const keys = {
    keys: [
      {
        ...(await exportJWK((await generateKeyPair("ES256")).publicKey)),
        kid: "k",
      },
    ],
  };
  const handle = unified(publication, env, {
    client,
    agentKeys: keys,
    issuerKeys: keys,
    resolve: async () => ({ owner }),
    active: async () => null,
  });
  const cfg = loadConfig({
    ...env,
    OIDC_ISSUER: issuer,
    PROFILE_NAME: profile.name,
    REDIRECT_URI: origin + "/.auth/callback",
    FORWARDED_HOST: new URL(origin).host,
  });
  const cookie = async (ttl?: number) =>
    (
      await mintSessionCookie(
        { sub: String(owner) },
        ttl === undefined ? cfg : { ...cfg, sessionTtlSeconds: ttl },
        null,
      )
    ).split(";")[0]!;
  const get = (cookie?: string) =>
    handle(new Request(origin + order, cookie ? { headers: { cookie } } : {}));
  return { handle, cookie, get };
}

const clears = (res: Response) =>
  res.headers
    .getSetCookie()
    .filter((c) => /^__Host-gate_session=;/.test(c) && /Max-Age=0/i.test(c))
    .length;

test("API clears a stale session cookie (expired or revoked) but never a valid or absent one", async () => {
  const { handle, cookie, get } = await setup();
  vi.stubGlobal("fetch", async (input: Request | string) => {
    if (input === issuer + "/.well-known/openid-configuration")
      return Response.json({
        issuer,
        authorization_endpoint: issuer + "/authorize",
        token_endpoint: issuer + "/token",
        jwks_uri: issuer + "/keys",
      });
    throw Error("Unexpected fetch");
  });
  try {
    // Valid session: answered as the owner, cookie left alone.
    const valid = await cookie();
    const ok = await get(valid);
    expect(ok.status).toBe(200);
    expect(clears(ok)).toBe(0);

    // No cookie: guest, nothing to clear.
    const anon = await get();
    expect(anon.status).toBe(401);
    expect(clears(anon)).toBe(0);

    // Expired cookie: guest answer plus exactly one clearing Set-Cookie.
    const expired = await get(await cookie(-60));
    expect(expired.status).toBe(401);
    expect(clears(expired)).toBe(1);

    // Garbage cookie value is stale too.
    const garbage = await get("__Host-gate_session=garbage");
    expect(garbage.status).toBe(401);
    expect(clears(garbage)).toBe(1);

    // Revoked cookie (logout), replayed.
    const logout = await handle(
      new Request(origin + "/.auth/logout", {
        method: "POST",
        headers: { origin, cookie: valid },
      }),
    );
    expect(logout.status).toBe(302);
    const revoked = await get(valid);
    expect(revoked.status).toBe(401);
    expect(clears(revoked)).toBe(1);
  } finally {
    vi.unstubAllGlobals();
  }
});
