import { describe, it, expect } from "vitest";
import {
  SESSION_COOKIE,
  mintSessionCookie,
  readSession,
  clearSessionCookie,
  mintStateCookie,
  readStateCookie,
  clearStateCookie,
  SESSION_KEY_LABEL,
  STATE_KEY_LABEL,
  idTokenKey,
} from "../../src/browser/session";
import { sign, deriveCookieKey } from "../../src/browser/cookies";
import { reqFor, getSetCookie, present } from "./helpers";
import { marker } from "./marker";
import type { KvStore, SessionConfig } from "../../src/browser/types";

const config: SessionConfig = {
  sessionKey: "test-hmac-key-at-least-32-bytes-long!!",
  sessionTtlSeconds: 3600,
  audienceMap: { "site-readers": ["site-readers"], admins: ["raw-admin"] },
  marker,
};

// pa-oauth-gate binds the cookie keys to the issuer, client, redirect URI and profile.
const bound = (label: string) =>
  JSON.stringify([
    label,
    config.issuer,
    config.clientId,
    config.redirectUri,
    config.profileName,
  ]);

// Sign test fixtures with the SAME per-purpose derived key the production code uses
// (M-4), so "missing required field" assertions exercise field validation rather
// than failing at the signature check.
// pa-oauth-gate also requires a session jti and a login-state exp. The helpers add
// them to object fixtures so each case still fails only on the field it removes.
const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === "object" && !Array.isArray(v);
const withJti = (body: unknown) =>
  isPlainObject(body) ? { jti: "fixture-jti", ...body } : body;
const withExp = (body: unknown) =>
  isPlainObject(body)
    ? { exp: Math.floor(Date.now() / 1000) + 600, ...body }
    : body;

async function signedSessionCookie(body: unknown) {
  const token = await sign(
    JSON.stringify(withJti(body)),
    await deriveCookieKey(config.sessionKey, bound(SESSION_KEY_LABEL)),
  );
  return `__Host-gate_session=${encodeURIComponent(token)}`;
}

async function signedLoginCookie(body: unknown) {
  const token = await sign(
    JSON.stringify(withExp(body)),
    await deriveCookieKey(config.sessionKey, bound(STATE_KEY_LABEL)),
  );
  return `__Host-gate_login=${encodeURIComponent(token)}`;
}

/** Minimal in-memory KV matching the kvGetFresh/kvPutWithTtl wire shape. */
function makeStubKv(): KvStore {
  const store = new Map<string, string>();
  function get(key: string): Promise<string | null>;
  function get(key: string, type: "json"): Promise<unknown>;
  async function get(key: string, type?: "json"): Promise<unknown> {
    const v = store.get(key);
    if (v == null) return null;
    return type === "json" ? JSON.parse(v) : v;
  }
  return {
    get,
    async put(key, val) {
      store.set(key, val);
    },
    async delete(key) {
      store.delete(key);
    },
  };
}

describe("session", () => {
  it("uses the project cookie name", () => {
    expect(SESSION_COOKIE).toBe("__Host-gate_session");
  });

  it("mints then reads a valid session", async () => {
    const setCookie = await mintSessionCookie(
      {
        sub: "user-123",
        email: "u@example.com",
        name: "User",
        groups: ["site-readers"],
      },
      config,
    );
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const req = reqFor("/members/x", {
      cookie: `__Host-gate_session=${value}`,
    });
    const s = present(await readSession(req, config), "session");
    expect(s.sub).toBe("user-123");
    expect(s.groups).toEqual(["site-readers"]);
    expect(s).not.toHaveProperty("email");
    expect(s).not.toHaveProperty("name");
  });

  it("stores normalized audiences and drops unmapped raw values", async () => {
    const setCookie = await mintSessionCookie(
      { sub: "user-123", groups: ["raw-admin", "unmapped"] },
      config,
    );
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const s = present(
      await readSession(
        reqFor("/members/x", { cookie: `__Host-gate_session=${value}` }),
        config,
      ),
      "session",
    );
    expect(s.groups).toEqual(["admins"]);
  });

  it("H4 reads only the configured claim — no silent roles/namespaced fallback", async () => {
    // `roles` must NOT be consulted when the configured claim (default `groups`) is absent.
    const setCookie = await mintSessionCookie(
      { sub: "user-123", roles: ["raw-admin"] },
      config,
    );
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const s = present(
      await readSession(
        reqFor("/m", { cookie: `__Host-gate_session=${value}` }),
        config,
      ),
      "session",
    );
    expect(s.groups).toEqual([]);
  });

  it("H4 honors a configured GROUPS_CLAIM and ignores the default `groups`", async () => {
    const c = { ...config, groupsClaim: "https://oidc.workers.dev/groups" };
    const setCookie = await mintSessionCookie(
      {
        sub: "user-123",
        "https://oidc.workers.dev/groups": ["raw-admin"],
        groups: ["site-readers"],
      },
      c,
    );
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const s = present(
      await readSession(
        reqFor("/m", { cookie: `__Host-gate_session=${value}` }),
        c,
      ),
      "session",
    );
    expect(s.groups).toEqual(["admins"]); // namespaced claim → raw-admin→admins; plain `groups` ignored
  });

  it("returns null for an expired session", async () => {
    const expired = { ...config, sessionTtlSeconds: -10 };
    const setCookie = await mintSessionCookie({ sub: "x" }, expired);
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const s = await readSession(
      reqFor("/m", { cookie: `__Host-gate_session=${value}` }),
      config,
    );
    expect(s).toBeNull();
  });

  it("returns null for a tampered session", async () => {
    const setCookie = await mintSessionCookie({ sub: "x" }, config);
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const tampered = value.slice(0, -2) + (value.endsWith("aa") ? "bb" : "aa");
    expect(
      await readSession(
        reqFor("/m", { cookie: `__Host-gate_session=${tampered}` }),
        config,
      ),
    ).toBeNull();
  });

  it("returns null instead of throwing for malformed percent-encoded cookie values", async () => {
    await expect(
      readSession(reqFor("/m", { cookie: "__Host-gate_session=%" }), config),
    ).resolves.toBeNull();
  });

  it("returns null instead of throwing for invalid base64 session tokens", async () => {
    await expect(
      readSession(
        reqFor("/m", { cookie: "__Host-gate_session=not-valid!!!" }),
        config,
      ),
    ).resolves.toBeNull();
  });

  it("returns null instead of throwing for malformed login-state cookies", async () => {
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", { cookie: "__Host-gate_login=%" }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", { cookie: "__Host-gate_login=garbage!!!" }),
        config,
      ),
    ).resolves.toBeNull();
  });

  it("rejects signed session cookies with valid JSON but missing required fields", async () => {
    const now = Math.floor(Date.now() / 1000);
    const base = {
      sub: "user-123",
      iat: now,
      exp: now + 3600,
      groups: ["site-readers"],
    };
    // Control: the complete fixture is accepted, so each rejection below is field-specific.
    await expect(
      readSession(
        reqFor("/m", { cookie: await signedSessionCookie(base) }),
        config,
      ),
    ).resolves.toMatchObject({ sub: "user-123" });

    await expect(
      readSession(
        reqFor("/m", {
          cookie: await signedSessionCookie({ ...base, sub: "" }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readSession(
        reqFor("/m", {
          cookie: await signedSessionCookie({
            iat: now,
            exp: now + 3600,
            groups: [],
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readSession(
        reqFor("/m", {
          cookie: await signedSessionCookie({
            sub: "x",
            exp: now + 3600,
            groups: [],
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readSession(
        reqFor("/m", {
          cookie: await signedSessionCookie({ sub: "x", iat: now, groups: [] }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readSession(
        reqFor("/m", {
          cookie: await signedSessionCookie({
            sub: "x",
            iat: now,
            exp: now + 3600,
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readSession(
        reqFor("/m", {
          cookie: await signedSessionCookie({
            sub: "x",
            iat: now,
            exp: now + 3600,
            groups: "admins",
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readSession(
        reqFor("/m", { cookie: await signedSessionCookie("not-an-object") }),
        config,
      ),
    ).resolves.toBeNull();
  });

  it("rejects signed login-state cookies with valid JSON but missing required fields", async () => {
    const base = {
      state: "s",
      nonce: "n",
      verifier: "v",
      returnTo: "/members/x",
    };
    // Control: the complete fixture is accepted, so each rejection below is field-specific.
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", { cookie: await signedLoginCookie(base) }),
        config,
      ),
    ).resolves.toMatchObject({ state: "s" });

    await expect(
      readStateCookie(
        reqFor("/.auth/callback", {
          cookie: await signedLoginCookie({ ...base, state: "" }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", {
          cookie: await signedLoginCookie({
            state: "s",
            verifier: "v",
            returnTo: "/",
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", {
          cookie: await signedLoginCookie({
            state: "s",
            nonce: "n",
            returnTo: "/",
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", {
          cookie: await signedLoginCookie({
            state: "s",
            nonce: "n",
            verifier: "v",
          }),
        }),
        config,
      ),
    ).resolves.toBeNull();
    await expect(
      readStateCookie(
        reqFor("/.auth/callback", { cookie: await signedLoginCookie([]) }),
        config,
      ),
    ).resolves.toBeNull();
  });

  it("M-3 keeps the id_token in KV (only an opaque jti in the cookie, no PII)", async () => {
    const kv = makeStubKv();
    const cfg = { ...config, kv };
    const setCookie = await mintSessionCookie(
      { sub: "user-123", groups: ["site-readers"] },
      cfg,
      "header.payload.signature",
    );
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const s = present(
      await readSession(
        reqFor("/members/x", { cookie: `__Host-gate_session=${value}` }),
        cfg,
      ),
      "session",
    );
    expect(typeof s.jti).toBe("string");
    expect(s).not.toHaveProperty("id_token"); // the raw token never enters the cookie
    const stored = await kv.get(idTokenKey(s.jti), "json");
    expect(stored).toMatchObject({ value: "header.payload.signature" }); // it lives server-side in KV instead
  });

  // M-3, adapted. oidc-worker-gate only gave a session a jti when KV could hold the
  // id_token. pa-oauth-gate always mints one because revocation is keyed on it; the
  // privacy half of M-3 (no id_token in the cookie) is unchanged.
  it("M-3 always mints a jti, even with no KV, and never puts the id_token in the cookie", async () => {
    const setCookie = await mintSessionCookie(
      { sub: "user-123", groups: [] },
      config,
      "an-id-token",
    );
    const value = present(
      setCookie.match(/__Host-gate_session=([^;]*)/)?.[1],
      "cookie value",
    );
    const s = present(
      await readSession(
        reqFor("/m", { cookie: `__Host-gate_session=${value}` }),
        config,
      ),
      "session",
    );
    expect(s.jti).toMatch(/^[0-9a-f-]{36}$/);
    expect(s).not.toHaveProperty("id_token");
    expect(decodeURIComponent(value)).not.toContain("an-id-token");
  });

  it("M-3 a session revoked in GateState (logout marker) is no longer accepted", async () => {
    const setCookie = await mintSessionCookie(
      { sub: "user-123", groups: [] },
      config,
    );
    const cookie = `__Host-gate_session=${present(setCookie.match(/__Host-gate_session=([^;]*)/)?.[1], "cookie value")}`;
    const s = present(
      await readSession(reqFor("/m", { cookie }), config),
      "session",
    );
    expect(s).toMatchObject({ sub: "user-123" });
    expect(await marker("logout", s.jti, s.exp)).toBe(true);
    expect(await readSession(reqFor("/m", { cookie }), config)).toBeNull();
  });

  it("M-4 session and login-state cookies use independent keys (no cross-purpose validation)", async () => {
    // A blob with a valid login-state shape, but signed with the SESSION key, must
    // NOT validate when read as a login-state cookie — domain separation in action.
    // pa-oauth-gate login-state cookies carry their own expiry.
    const stateShape = {
      state: "s",
      nonce: "n",
      verifier: "v",
      returnTo: "/",
      exp: Math.floor(Date.now() / 1000) + 600,
    };
    const crossSigned = await sign(
      JSON.stringify(stateShape),
      await deriveCookieKey(config.sessionKey, bound(SESSION_KEY_LABEL)),
    );
    const cookie = `__Host-gate_login=${encodeURIComponent(crossSigned)}`;
    expect(
      await readStateCookie(reqFor("/.auth/callback", { cookie }), config),
    ).toBeNull();

    // And the genuine login-state key round-trips, proving the rejection is key-based.
    const ok = `__Host-gate_login=${encodeURIComponent(await sign(JSON.stringify(stateShape), await deriveCookieKey(config.sessionKey, bound(STATE_KEY_LABEL))))}`;
    expect(
      await readStateCookie(reqFor("/.auth/callback", { cookie: ok }), config),
    ).toMatchObject({ state: "s" });
  });

  it("state cookie round-trips and clears", async () => {
    const setCookie = await mintStateCookie(
      { state: "s", nonce: "n", verifier: "v", returnTo: "/members/x" },
      config,
    );
    expect(setCookie).toContain("__Host-gate_login=");
    const value = present(
      setCookie.match(/__Host-gate_login=([^;]*)/)?.[1],
      "cookie value",
    );
    const saved = present(
      await readStateCookie(
        reqFor("/.auth/callback", { cookie: `__Host-gate_login=${value}` }),
        config,
      ),
      "login state",
    );
    expect(saved.returnTo).toBe("/members/x");
    expect(clearStateCookie()).toContain("Max-Age=0");
    expect(clearSessionCookie()).toContain("Max-Age=0");
  });
});
