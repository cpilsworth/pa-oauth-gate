import { describe, it, expect, beforeEach } from "vitest";
import { env, SELF } from "cloudflare:test";
import { marker } from "./marker";
import { createMockOp } from "./mock-op";
import { mintSessionCookie } from "../../src/browser/session";
import { seedDiscovery, present } from "./helpers";

const clearsSession = (res: Response) =>
  res.headers
    .getSetCookie()
    .some((c) => /^__Host-gate_session=;/.test(c) && /Max-Age=0/i.test(c));

const config = {
  // Same key-binding inputs and marker as the Worker under test (see entry.ts).
  issuer: env.OIDC_ISSUER,
  clientId: env.CLIENT_ID,
  redirectUri: env.REDIRECT_URI,
  marker,
  sessionKey: "test-hmac-key-at-least-32-bytes-long!!",
  sessionTtlSeconds: 3600,
  audienceMap: {
    secure: ["secure"],
    medical: ["medical"],
    "market-access": ["market-access"],
    "other-group": ["other-group"],
  },
};

async function sessionCookie(groups: string[]) {
  const sc = await mintSessionCookie({ sub: "user-123", groups }, config);
  return present(sc.match(/__Host-gate_session=([^;]*)/)?.[1], "cookie value");
}

beforeEach(async () => {
  // Seed discovery/JWKS using the worker's configured issuer so the KV cache hit
  // avoids a live outbound fetch (which the outboundService stub would 502).
  const op = await createMockOp({ issuer: env.OIDC_ISSUER });
  await seedDiscovery(env.OIDC_ISSUER, op.discovery, op.jwks);
});

describe("gate end-to-end", () => {
  it("P4 public path forwards without auth", async () => {
    const res = await SELF.fetch("https://www.example.com/blog/post");
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("origin-body");
  });
  it("/error/** is public by default — a direct request forwards without auth", async () => {
    // Worker-managed + public so a client navigating straight to an error page
    // sees the page, not a login redirect; the gate's own denial fetch is separate.
    const res = await SELF.fetch("https://www.example.com/error/401");
    expect(res.status).toBe(200); // forwarded, not 302/401
    expect(res.headers.get("location")).toBeNull();
    expect(await res.text()).toContain("Please sign in");
  });
  it("P1 protected path with no session → 302 to IdP", async () => {
    const res = await SELF.fetch("https://www.example.com/members/x", {
      redirect: "manual",
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toContain("/authorize");
  });
  it("N14 secured path with no session → 401 serving the origin /error/401 page, no redirect", async () => {
    const res = await SELF.fetch("https://www.example.com/api/orders");
    expect(res.status).toBe(401); // origin page is 200; gate forces 401
    expect(res.headers.get("location")).toBeNull(); // secured never redirects
    expect(res.headers.get("content-type")).toContain("text/html");
    expect(await res.text()).toContain("Please sign in");
    // Hardening still applies to the page response.
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("www-authenticate")).toContain("Bearer");
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(res.headers.get("x-request-id")).toBeTruthy(); // correlation survives even without a body
  });
  it("P5/P7 secured path with authorized session → forward", async () => {
    const cookie = `__Host-gate_session=${await sessionCookie(["secure"])}`;
    const res = await SELF.fetch("https://www.example.com/api/orders", {
      headers: { cookie },
    });
    expect(res.status).toBe(200);
  });
  it("N15 authenticated but wrong audience → 403", async () => {
    const cookie = `__Host-gate_session=${await sessionCookie(["other-group"])}`;
    const res = await SELF.fetch("https://www.example.com/members/x", {
      headers: { cookie },
    });
    expect(res.status).toBe(403);
  });

  it("H7 when the origin has no /error/{code} page, falls back to generic JSON with hardening headers", async () => {
    // /error/403 is absent on the origin stub, so the 403 denial degrades to the
    // generic JSON body rather than serving a page.
    const cookie = `__Host-gate_session=${await sessionCookie(["other-group"])}`;
    const res = await SELF.fetch("https://www.example.com/members/x", {
      headers: { cookie },
    });
    expect(res.status).toBe(403);
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    const body = await res.json<{ error?: unknown; request_id?: unknown }>();
    expect(body.error).toBe("forbidden"); // generic code, no internal detail
    expect(typeof body.request_id).toBe("string"); // correlation id for log lookup
  });

  it("malformed session cookies fail closed without 500", async () => {
    const protectedRes = await SELF.fetch("https://www.example.com/members/x", {
      redirect: "manual",
      headers: { cookie: "__Host-gate_session=%" },
    });
    expect(protectedRes.status).toBe(302);
    expect(protectedRes.status).toBeLessThan(500);

    const securedRes = await SELF.fetch("https://www.example.com/api/orders", {
      headers: { cookie: "__Host-gate_session=not-valid!!!" },
    });
    expect(securedRes.status).toBe(401);
    expect(securedRes.status).toBeLessThan(500);
  });

  it("A02 protected page with an expired session cookie → 302 to the IdP and clears the stale cookie", async () => {
    const expired = await mintSessionCookie(
      { sub: "user-123", groups: ["secure"] },
      { ...config, sessionTtlSeconds: -60 },
    );
    const res = await SELF.fetch("https://www.example.com/members/x", {
      redirect: "manual",
      headers: { cookie: expired.split(";")[0] ?? "" },
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toContain("/authorize");
    expect(clearsSession(res)).toBe(true);
    // The login attempt cookie is still set alongside the clearing cookie.
    expect(res.headers.getSetCookie().length).toBe(2);
  });

  it("A02 protected and secured pages with a revoked session cookie clear it (302 / 401)", async () => {
    const cookie = `__Host-gate_session=${await sessionCookie(["secure"])}`;
    const ok = await SELF.fetch("https://www.example.com/api/orders", {
      headers: { cookie },
    });
    expect(ok.status).toBe(200);
    expect(clearsSession(ok)).toBe(false); // a valid session is never cleared
    const logout = await SELF.fetch("https://www.example.com/.auth/logout", {
      method: "POST",
      redirect: "manual",
      headers: { cookie },
    });
    expect(logout.status).toBe(302);

    const page = await SELF.fetch("https://www.example.com/members/x", {
      redirect: "manual",
      headers: { cookie },
    });
    expect(page.status).toBe(302);
    expect(page.headers.get("location")).toContain("/authorize");
    expect(clearsSession(page)).toBe(true);

    const secured = await SELF.fetch("https://www.example.com/api/orders", {
      headers: { cookie },
    });
    expect(secured.status).toBe(401);
    expect(secured.headers.get("location")).toBeNull();
    expect(clearsSession(secured)).toBe(true);
  });

  it("A02 requests without a session cookie, and public-tier requests, get no clearing cookie", async () => {
    const anon = await SELF.fetch("https://www.example.com/members/x", {
      redirect: "manual",
    });
    expect(clearsSession(anon)).toBe(false);
    const secured = await SELF.fetch("https://www.example.com/api/orders");
    expect(secured.status).toBe(401);
    expect(clearsSession(secured)).toBe(false);
    const pub = await SELF.fetch("https://www.example.com/blog/post", {
      headers: { cookie: "__Host-gate_session=stale" },
    });
    expect(pub.status).toBe(200);
    expect(clearsSession(pub)).toBe(false);
  });
});
