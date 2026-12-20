import { describe, it, expect, beforeEach } from "vitest";
import { env } from "cloudflare:test";
import { marker } from "./marker";
import gate from "../../src/browser/index";
import { loadConfig } from "../../src/browser/config";
import { OidcClient } from "../../src/browser/oidc";
import {
  readStateCookie,
  readSession,
  mintSessionCookie,
  idTokenKey,
  SESSION_COOKIE,
} from "../../src/browser/session";
import { kvGetFresh } from "../../src/browser/kv";
import type { OidcConfig } from "../../src/browser/types";
import { createMockOp, type BrokenMode, type MockOp } from "./mock-op";
import { seedDiscovery, reqFor, getSetCookie, present } from "./helpers";

let op: MockOp;
let config: OidcConfig;
let oidc: OidcClient;

beforeEach(async () => {
  op = await createMockOp();
  config = {
    issuer: op.discovery.issuer,
    clientId: "test-client",
    clientSecret: "test-client-secret",
    redirectUri: "https://www.example.com/.auth/callback",
    scopes: "openid profile email groups",
    sessionTtlSeconds: 3600,
    sessionKey: "test-hmac-key-at-least-32-bytes-long!!",
    kv: env.OIDC_CACHE,
    marker,
  };
  await seedDiscovery(config.issuer, op.discovery, op.jwks);
  globalThis.fetch = (input, init) => op.handle(new Request(input, init));
  oidc = new OidcClient(config);
});

/** Run startLogin from `startPath`, then drive a callback with whatever we choose. */
async function startThenCallback({
  startPath = "/members/x",
  tamperState = false,
  brokenToken,
  errorParam,
  dropCode = false,
  wrongPkce = false,
  heldSession,
}: {
  startPath?: string;
  tamperState?: boolean;
  brokenToken?: BrokenMode;
  errorParam?: string;
  dropCode?: boolean;
  wrongPkce?: boolean;
  /** A `name=value` session cookie the browser already holds when it calls back. */
  heldSession?: string;
} = {}) {
  const start = await oidc.startLogin(
    reqFor(startPath),
    new URL(`https://www.example.com${startPath}`),
  );
  const loginCookie = getSetCookie(start, "__Host-gate_login");
  const saved = present(
    await readStateCookie(
      reqFor("/.auth/callback", { cookie: `__Host-gate_login=${loginCookie}` }),
      config,
    ),
    "login state",
  );
  const authUrl = new URL(present(start.headers.get("location"), "location"));
  const code = "code-1";
  // Register the code at the OP. With wrongPkce, register a challenge the real verifier
  // can't satisfy, so the OP's /token returns invalid_grant (N10).
  op.issueCode(code, {
    claims: { nonce: saved.nonce },
    accessToken: "atk",
    codeChallenge: wrongPkce
      ? "a-challenge-the-verifier-cannot-match"
      : authUrl.searchParams.get("code_challenge"),
  });
  if (brokenToken) op.setBrokenForCode(code, brokenToken);
  const cbUrl = new URL("https://www.example.com/.auth/callback");
  cbUrl.searchParams.set("state", tamperState ? "WRONG" : saved.state);
  if (errorParam) cbUrl.searchParams.set("error", errorParam);
  else if (!dropCode) cbUrl.searchParams.set("code", code);
  const cbReq = reqFor(cbUrl.pathname + cbUrl.search, {
    cookie: [`__Host-gate_login=${loginCookie}`, heldSession]
      .filter(Boolean)
      .join("; "),
  });
  return {
    start,
    saved,
    loginCookie,
    res: await oidc.handleCallback(cbReq, cbUrl),
  };
}

describe("startLogin (P1 building block)", () => {
  it("302s to authorize with state+nonce+PKCE and sets the login cookie", async () => {
    const res = await oidc.startLogin(
      reqFor("/members/x"),
      new URL("https://www.example.com/members/x"),
    );
    expect(res.status).toBe(302);
    const loc = new URL(present(res.headers.get("location"), "location"));
    expect(loc.searchParams.get("response_type")).toBe("code");
    expect(loc.searchParams.get("state")).toBeTruthy();
    expect(loc.searchParams.get("nonce")).toBeTruthy();
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expect(getSetCookie(res, "__Host-gate_login")).toBeTruthy();
  });
});

describe("handleCallback", () => {
  it("P2 valid callback mints a session and 302s back to returnTo", async () => {
    const { res } = await startThenCallback();
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/members/x");
    expect(getSetCookie(res, SESSION_COOKIE)).toBeTruthy();
  });
  it("N8 state mismatch → 400, no session", async () => {
    const { res } = await startThenCallback({ tamperState: true });
    expect(res.status).toBe(400);
    expect(getSetCookie(res, SESSION_COOKIE)).toBeNull();
  });
  it("H03 a state mismatch burns the attempt server-side: the correct callback with the retained state cookie then fails", async () => {
    const { start, saved, loginCookie, res } = await startThenCallback({
      tamperState: true,
    });
    expect(res.status).toBe(400);
    // The client ignores the clearing Set-Cookie and keeps the original state cookie.
    const authUrl = new URL(present(start.headers.get("location"), "location"));
    op.issueCode("code-retry", {
      claims: { nonce: saved.nonce },
      accessToken: "atk",
      codeChallenge: authUrl.searchParams.get("code_challenge"),
    });
    const cbUrl = new URL("https://www.example.com/.auth/callback");
    cbUrl.searchParams.set("state", saved.state);
    cbUrl.searchParams.set("code", "code-retry");
    const retry = await oidc.handleCallback(
      reqFor(cbUrl.pathname + cbUrl.search, {
        cookie: `__Host-gate_login=${loginCookie}`,
      }),
      cbUrl,
    );
    expect(retry.status).toBe(400);
    expect(getSetCookie(retry, SESSION_COOKIE)).toBeNull();
  });
  it("H03 a callback with no state cookie has nothing to burn and still fails", async () => {
    const cbUrl = new URL(
      "https://www.example.com/.auth/callback?state=x&code=y",
    );
    const res = await oidc.handleCallback(
      reqFor(cbUrl.pathname + cbUrl.search),
      cbUrl,
    );
    expect(res.status).toBe(400);
  });
  it("H04 login while holding a valid session revokes the old session and issues a working new one", async () => {
    const oldSetCookie = await mintSessionCookie(
      { sub: "user-123", groups: [] },
      config,
      "old-id-token",
    );
    const oldCookie = `${SESSION_COOKIE}=${present(oldSetCookie.match(new RegExp(`${SESSION_COOKIE}=([^;]*)`))?.[1], "cookie value")}`;
    const oldReq = () => reqFor("/members/x", { cookie: oldCookie });
    const old = present(await readSession(oldReq(), config), "old session");
    expect(await kvGetFresh(env.OIDC_CACHE, idTokenKey(old.jti))).toBe(
      "old-id-token",
    );

    const { res } = await startThenCallback({ heldSession: oldCookie });
    expect(res.status).toBe(302);
    const newValue = present(getSetCookie(res, SESSION_COOKIE), "new session");

    // The old session is rejected (and its stored id_token gone); the new one works.
    expect(await readSession(oldReq(), config)).toBeNull();
    expect(await kvGetFresh(env.OIDC_CACHE, idTokenKey(old.jti))).toBeNull();
    const fresh = present(
      await readSession(
        reqFor("/members/x", { cookie: `${SESSION_COOKIE}=${newValue}` }),
        config,
      ),
      "new session",
    );
    expect(fresh.jti).not.toBe(old.jti);
  });
  it("H04 login with a stale session cookie still succeeds (nothing to revoke)", async () => {
    const { res } = await startThenCallback({
      heldSession: `${SESSION_COOKIE}=garbage`,
    });
    expect(res.status).toBe(302);
    expect(getSetCookie(res, SESSION_COOKIE)).toBeTruthy();
  });
  it("N12 OP error callback → handled, no session, no 500", async () => {
    const { res } = await startThenCallback({ errorParam: "access_denied" });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.status).toBeLessThan(500);
    expect(getSetCookie(res, SESSION_COOKIE)).toBeNull();
  });
  it("missing code → 400", async () => {
    const { res } = await startThenCallback({ dropCode: true });
    expect(res.status).toBe(400);
  });
  it("a failed callback burns the login-state cookie so a retry starts clean", async () => {
    const { res } = await startThenCallback({ tamperState: true });
    expect(res.status).toBe(400);
    expect(getSetCookie(res, "__Host-gate_login")).toBe("");
  });
  it("N10 wrong PKCE verifier → OP rejects, RP surfaces 401, no session", async () => {
    const { res } = await startThenCallback({ wrongPkce: true });
    expect(res.status).toBe(401);
    expect(getSetCookie(res, SESSION_COOKIE)).toBeNull();
  });
  it("N13 protocol-relative returnTo is sanitized to '/' (no open redirect)", async () => {
    // Login from a path that yields a protocol-relative returnTo ("//evil.com").
    const { res } = await startThenCallback({ startPath: "//evil.com" });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/"); // NOT //evil.com
  });
  it("N9 replayed callback (consumed state) → 400, no second session", async () => {
    // Build one callback, submit it twice with the same login cookie + state + code.
    const start = await oidc.startLogin(
      reqFor("/members/x"),
      new URL("https://www.example.com/members/x"),
    );
    const loginCookie = getSetCookie(start, "__Host-gate_login");
    const saved = present(
      await readStateCookie(
        reqFor("/.auth/callback", {
          cookie: `__Host-gate_login=${loginCookie}`,
        }),
        config,
      ),
      "login state",
    );
    const authUrl = new URL(present(start.headers.get("location"), "location"));
    op.issueCode("code-1", {
      claims: { nonce: saved.nonce },
      accessToken: "atk",
      codeChallenge: authUrl.searchParams.get("code_challenge"),
    });
    const cbUrl = new URL("https://www.example.com/.auth/callback");
    cbUrl.searchParams.set("state", saved.state);
    cbUrl.searchParams.set("code", "code-1");
    const mk = () =>
      reqFor(cbUrl.pathname + cbUrl.search, {
        cookie: `__Host-gate_login=${loginCookie}`,
      });
    const first = await oidc.handleCallback(mk(), cbUrl);
    expect(first.status).toBe(302);
    expect(getSetCookie(first, SESSION_COOKIE)).toBeTruthy();
    const second = await oidc.handleCallback(mk(), cbUrl);
    expect(second.status).toBe(400);
    expect(getSetCookie(second, SESSION_COOKIE)).toBeNull();
  });

  it("N9 concurrent duplicate callbacks mint at most one session", async () => {
    const start = await oidc.startLogin(
      reqFor("/members/x"),
      new URL("https://www.example.com/members/x"),
    );
    const loginCookie = getSetCookie(start, "__Host-gate_login");
    const saved = present(
      await readStateCookie(
        reqFor("/.auth/callback", {
          cookie: `__Host-gate_login=${loginCookie}`,
        }),
        config,
      ),
      "login state",
    );
    const authUrl = new URL(present(start.headers.get("location"), "location"));
    op.issueCode("code-1", {
      claims: { nonce: saved.nonce },
      accessToken: "atk",
      codeChallenge: authUrl.searchParams.get("code_challenge"),
    });
    const cbUrl = new URL("https://www.example.com/.auth/callback");
    cbUrl.searchParams.set("state", saved.state);
    cbUrl.searchParams.set("code", "code-1");
    const mk = () =>
      reqFor(cbUrl.pathname + cbUrl.search, {
        cookie: `__Host-gate_login=${loginCookie}`,
      });

    const results = await Promise.all([
      oidc.handleCallback(mk(), cbUrl),
      oidc.handleCallback(mk(), cbUrl),
    ]);

    const sessionCount = results.filter((res) =>
      getSetCookie(res, SESSION_COOKIE),
    ).length;
    expect(sessionCount).toBeLessThanOrEqual(1);
  });

  // H5, adapted. oidc-worker-gate recorded single-use state in KV and returned 503
  // without it. pa-oauth-gate records it in the GateState Durable Object instead, so
  // the guarantees under test are: no KV is still single-use, and a state-store
  // outage still fails closed.
  it("H5 state stays single-use without KV (GateState, not KV, records consumption)", async () => {
    const noKvConfig = { ...config, kv: null };
    const noKvClient = new OidcClient(noKvConfig);
    const start = await noKvClient.startLogin(
      reqFor("/members/x"),
      new URL("https://www.example.com/members/x"),
    );
    const loginCookie = getSetCookie(start, "__Host-gate_login");
    const saved = present(
      await readStateCookie(
        reqFor("/.auth/callback", {
          cookie: `__Host-gate_login=${loginCookie}`,
        }),
        noKvConfig,
      ),
      "login state",
    );
    const authUrl = new URL(present(start.headers.get("location"), "location"));
    op.issueCode("code-1", {
      claims: { nonce: saved.nonce },
      accessToken: "atk",
      codeChallenge: authUrl.searchParams.get("code_challenge"),
    });
    const cbUrl = new URL("https://www.example.com/.auth/callback");
    cbUrl.searchParams.set("state", saved.state);
    cbUrl.searchParams.set("code", "code-1");
    const mk = () =>
      reqFor(cbUrl.pathname + cbUrl.search, {
        cookie: `__Host-gate_login=${loginCookie}`,
      });
    const first = await noKvClient.handleCallback(mk(), cbUrl);
    expect(first.status).toBe(302);
    expect(getSetCookie(first, SESSION_COOKIE)).toBeTruthy();
    const replay = await noKvClient.handleCallback(mk(), cbUrl);
    expect(replay.status).toBe(400);
    expect(getSetCookie(replay, SESSION_COOKIE)).toBeNull();
  });

  it("H5 fails closed (500, no session) through the Worker when the state store is unavailable", async () => {
    const issuerOp = await createMockOp({ issuer: env.OIDC_ISSUER });
    await seedDiscovery(env.OIDC_ISSUER, issuerOp.discovery, issuerOp.jwks);
    const outage = {
      ...env,
      marker: async () => {
        throw new Error("State unavailable");
      },
    };

    const start = await gate.fetch(
      new Request("https://www.example.com/members/x"),
      outage,
    );
    expect(start.status).toBe(302);
    const loginCookie = getSetCookie(start, "__Host-gate_login");
    const saved = present(
      await readStateCookie(
        reqFor("/.auth/callback", {
          cookie: `__Host-gate_login=${loginCookie}`,
        }),
        loadConfig(outage),
      ),
      "login state",
    );
    const cb = new URL(env.REDIRECT_URI);
    cb.searchParams.set("state", saved.state);
    cb.searchParams.set("code", "code-1");
    const res = await gate.fetch(
      new Request(`https://www.example.com${cb.pathname}${cb.search}`, {
        headers: { cookie: `__Host-gate_login=${loginCookie}` },
      }),
      outage,
    );
    expect(res.status).toBe(500);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(getSetCookie(res, SESSION_COOKIE)).toBeNull();
  });
});

describe("handleLogout (P6)", () => {
  const logoutUrl = new URL("https://www.example.com/.auth/logout");

  it("clears the session and redirects to end_session_endpoint", async () => {
    const res = await oidc.handleLogout(
      reqFor("/.auth/logout", { method: "POST" }),
      logoutUrl,
    );
    expect(res.status).toBe(302);
    expect(getSetCookie(res, SESSION_COOKIE)).toBe("");
    expect(res.headers.get("location")).toContain(
      op.discovery.end_session_endpoint,
    );
  });

  it("H9 rejects a cross-site GET logout (CSRF) with 405", async () => {
    const res = await oidc.handleLogout(reqFor("/.auth/logout"), logoutUrl);
    expect(res.status).toBe(405);
    expect(getSetCookie(res, SESSION_COOKIE)).toBeNull();
  });

  it("H9 rejects a cross-site POST logout (Sec-Fetch-Site) with 403 and no cookie clear", async () => {
    const res = await oidc.handleLogout(
      reqFor("/.auth/logout", {
        method: "POST",
        headers: { "sec-fetch-site": "cross-site" },
      }),
      logoutUrl,
    );
    expect(res.status).toBe(403);
    expect(getSetCookie(res, SESSION_COOKIE)).toBeNull();
  });

  it("H9 rejects a cross-origin POST logout (Origin mismatch) with 403", async () => {
    const res = await oidc.handleLogout(
      reqFor("/.auth/logout", {
        method: "POST",
        headers: { origin: "https://evil.example" },
      }),
      logoutUrl,
    );
    expect(res.status).toBe(403);
  });

  it("H9 allows a same-origin POST logout", async () => {
    const res = await oidc.handleLogout(
      reqFor("/.auth/logout", {
        method: "POST",
        headers: { origin: "https://www.example.com" },
      }),
      logoutUrl,
    );
    expect(res.status).toBe(302);
    expect(getSetCookie(res, SESSION_COOKIE)).toBe("");
  });

  it("H9 includes id_token_hint sourced from KV when the session carries a jti (M-3)", async () => {
    const setCookie = await mintSessionCookie(
      { sub: "user-123", groups: [] },
      config,
      "the-id-token",
    );
    const cookie = `${SESSION_COOKIE}=${present(setCookie.match(new RegExp(`${SESSION_COOKIE}=([^;]*)`))?.[1], "cookie value")}`;
    const res = await oidc.handleLogout(
      reqFor("/.auth/logout", { method: "POST", cookie }),
      logoutUrl,
    );
    const loc = new URL(present(res.headers.get("location"), "location"));
    expect(loc.searchParams.get("id_token_hint")).toBe("the-id-token");
  });

  it("M-3 logout still succeeds (no id_token_hint) when no session/KV entry is present", async () => {
    const res = await oidc.handleLogout(
      reqFor("/.auth/logout", { method: "POST" }),
      logoutUrl,
    );
    expect(res.status).toBe(302);
    const loc = new URL(present(res.headers.get("location"), "location"));
    expect(loc.searchParams.get("id_token_hint")).toBeNull();
    expect(loc.searchParams.get("client_id")).toBe("test-client"); // logout still identifies the RP
  });
});

describe("H06–H08 customer step-up", () => {
  const origin = "https://www.example.com";
  const path = "/.auth/step-up?returnTo=/orders/o42/cancel";
  const session = async () =>
    (await mintSessionCookie({ sub: "user-123" }, config, null)).split(";")[0]!;
  async function start(cookie: string, claims: Record<string, unknown> = {}) {
    const url = new URL(path, origin);
    const response = await oidc.stepUp(
      new Request(url, { method: "POST", headers: { cookie, origin } }),
      url,
    );
    expect(response.status).toBe(302);
    const auth = new URL(response.headers.get("location")!).searchParams;
    expect(auth.get("prompt")).toBe("login");
    expect(auth.get("max_age")).toBe("0");
    expect(auth.get("acr_values")).toContain("multi-factor");
    const code = crypto.randomUUID();
    op.issueCode(code, {
      claims: {
        nonce: auth.get("nonce"),
        amr: ["mfa"],
        auth_time: Math.floor(Date.now() / 1000),
        ...claims,
      },
      codeChallenge: auth.get("code_challenge"),
    });
    const cb = new URL(config.redirectUri);
    cb.searchParams.set("state", auth.get("state")!);
    cb.searchParams.set("code", code);
    const login = getSetCookie(response, "__Host-gate_login");
    return (held = cookie) =>
      oidc.handleCallback(
        new Request(cb, {
          headers: { cookie: held + "; __Host-gate_login=" + login },
        }),
        cb,
      );
  }
  it("rotates exactly once after fresh, verified MFA", async () => {
    const cookie = await session();
    const callback = await start(cookie);
    const other = await start(cookie);
    const result = await callback();
    expect(result.status).toBe(302);
    expect(result.headers.get("location")).toBe("/orders/o42/cancel");
    const next = SESSION_COOKIE + "=" + getSetCookie(result, SESSION_COOKIE);
    expect(
      (await readSession(reqFor("/", { cookie: next }), config))?.mfaAt,
    ).toBeGreaterThan(0);
    expect(await readSession(reqFor("/", { cookie }), config)).toBeNull();
    expect((await callback()).status).toBe(400);
    expect((await other()).status).toBe(403);
  });
  it("retains the original session on missing MFA, stale evidence, account or session change", async () => {
    const cookie = await session();
    for (const claims of [
      { amr: ["pwd"] },
      { auth_time: 1 },
      { sub: "elsewhere" },
      { auth_time: Math.floor(Date.now() / 1000) + 600 },
    ]) {
      const callback = await start(cookie, claims);
      expect((await callback()).status).toBe(403);
    }
    expect((await (await start(cookie))(await session())).status).toBe(403);
    expect(
      (await readSession(reqFor("/", { cookie }), config))?.mfaAt,
    ).toBeNull();
  });
  it("requires an authenticated same-origin POST and restricts return paths", async () => {
    const cookie = await session();
    for (const [method, headers, target, status] of [
      ["GET", { cookie }, path, 405],
      ["POST", { cookie }, path, 403],
      ["POST", { origin }, path, 401],
      ["POST", { origin, cookie }, "/.auth/step-up?returnTo=//elsewhere", 400],
    ] as const) {
      const url = new URL(target, origin);
      expect(
        (await oidc.stepUp(new Request(url, { method, headers }), url)).status,
      ).toBe(status);
    }
  });
});
