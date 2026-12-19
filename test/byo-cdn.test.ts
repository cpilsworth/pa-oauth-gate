import { test, expect, vi } from "vitest";
import { route } from "../src/byo-cdn";
const web = "https://www.shop.example";
function setup() {
  const fetch = vi.fn(async (request: Request) => new Response(request.url));
  const pap = vi.fn(async (request: Request) => new Response(request.url));
  return {
    SITE_GATE: { fetch },
    PAP_GATE: { fetch: pap },
    SITE_ORIGIN: web,
    CONTENT_ROOT: "/",
  };
}
test("public discovery drops credentials and never consults the website gate", async () => {
  const env = setup();
  for (const path of [
    "/.well-known/poppy.json",
    "/.well-known/oauth-protected-resource",
  ]) {
    const res = await route(
      new Request(web + path + "?test=1", {
        headers: { cookie: "example=1", authorization: "Bearer sample" },
      }),
      env,
    );
    expect(await res.text()).toBe(web + path);
    expect([...env.PAP_GATE.fetch.mock.calls.at(-1)![0].headers]).toEqual([]);
  }
  expect(env.SITE_GATE.fetch).not.toHaveBeenCalled();
});
test("OIDC callback and content keep the browser cookie and query but strip spoofable headers", async () => {
  const env = setup();
  for (const path of [
    "/members?a=1",
    "/.auth/callback?state=xyz&code=synthetic",
  ]) {
    const res = await route(
      new Request(web + path, {
        headers: {
          cookie: "sid=sandbox",
          "x-auth-user": "untrusted",
          "x-forwarded-host": "elsewhere",
        },
      }),
      env,
    );
    expect(await res.text()).toBe(web + path);
    expect([...env.SITE_GATE.fetch.mock.calls.at(-1)![0].headers]).toEqual([
      ["cookie", "sid=sandbox"],
    ]);
  }
  expect(env.PAP_GATE.fetch).not.toHaveBeenCalled();
});
test("signed requests keep their external target and never fall back on failure", async () => {
  const env = setup();
  const req = new Request(web + "/api/orders/42/cancel?lang=en", {
    method: "POST",
    body: "{}",
    headers: { "Poppy-Session": "proof", authorization: "Bearer example" },
  });
  const res = await route(req, env);
  expect(res.headers.get("cache-control")).toContain("no-store");
  const seen = env.PAP_GATE.fetch.mock.calls[0]![0];
  expect(seen.url).toBe(req.url);
  expect(seen.method).toBe("POST");
  expect(await seen.text()).toBe("{}");
  expect(seen.headers.get("poppy-session")).toBe("proof");
  expect(seen.headers.get("authorization")).toBe("Bearer example");
  env.PAP_GATE.fetch.mockRejectedValueOnce(Error());
  expect((await route(new Request(web + "/poppy/tasks"), env)).status).toBe(
    503,
  );
  expect(env.SITE_GATE.fetch).not.toHaveBeenCalled();
});
test("mixed channels and unknown hosts never reach either service", async () => {
  const env = setup();
  for (const r of [
    new Request(web + "/poppy/tasks", { headers: { cookie: "sid=1" } }),
    new Request(web, { headers: { authorization: "Bearer sample" } }),
    new Request(web + "/api/orders/42", { headers: { cookie: "sid=1" } }),
    new Request("https://unknown.example"),
  ])
    expect((await route(r, env)).status).toBeGreaterThanOrEqual(400);
  expect(env.SITE_GATE.fetch).not.toHaveBeenCalled();
  expect(env.PAP_GATE.fetch).not.toHaveBeenCalled();
});
test("the configured landing page leaves callbacks, assets and API targets intact", async () => {
  const env = { ...setup(), CONTENT_ROOT: "/travel/" };
  const landing = await route(new Request(web + "/?profile=retail"), env);
  expect(landing.status).toBe(302);
  expect(landing.headers.get("location")).toBe(web + "/travel/?profile=retail");
  for (const path of [
    "/products",
    "/.auth/callback?code=test",
    "/styles.css",
    "/travel/help/bookings",
  ]) {
    await route(new Request(web + path), env);
    expect(env.SITE_GATE.fetch.mock.calls.at(-1)![0].url).toBe(web + path);
  }
  await route(new Request(web + "/api/products"), env);
  expect(env.PAP_GATE.fetch.mock.calls[0]![0].url).toBe(web + "/api/products");
  env.CONTENT_ROOT = "//evil.example/";
  expect((await route(new Request(web), env)).status).toBe(503);
});
