// oidc-worker-gate's conformance suite (P1–P7, N1–N17; docs/conformance-testing.md
// in that repo) run against pa-oauth-gate's browser gate inside workerd.
// Run with `npm run test:conformance`; the default `npm test` excludes it.
import { defineConfig } from "vitest/config";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { fileURLToPath } from "node:url";

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export default defineConfig({
  test: {
    root: here("."),
    include: ["*.test.ts"],
  },
  plugins: [
    cloudflareTest({
      config: here("./cloudflare.config.ts"),
      miniflare: {
        bindings: {
          OIDC_CLIENT_SECRET: "test-client-secret",
          SESSION_HMAC_KEY: "test-hmac-key-at-least-32-bytes-long!!",
          COMMERCE_GRAPHQL:
            "https://test-sandbox.api.commerce.adobe.com/test/graphql",
          COMMERCE_STORE: "default",
          COMMERCE_IMS_CLIENT_ID: "mock-client",
          COMMERCE_IMS_CLIENT_SECRET: "mock-secret",
          COMMERCE_IMS_SCOPES: "mock",
          COMMERCE_TOKEN_KEY: "mock-token-key-at-least-32-bytes-long",
        },
        async outboundService(request) {
          const url = new URL(request.url);
          if (url.hostname === "ims-na1.adobelogin.com")
            return Response.json({ access_token: "service", expires_in: 3600 });
          if (url.hostname === "test-sandbox.api.commerce.adobe.com") {
            const token =
              "e30." +
              Buffer.from(
                JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 3600 }),
              ).toString("base64url") +
              ".test";
            const auth = request.headers.get("authorization");
            if (
              auth === "Bearer service" &&
              url.pathname.endsWith("/customers/search")
            )
              return Response.json({
                items: [{ id: 1, email: "test@example.org" }],
              });
            if (
              auth === "Bearer service" &&
              url.pathname.endsWith("/customers/1/token")
            )
              return Response.json(token);
            const { query } = (await request.json()) as { query: string };
            if (!auth?.startsWith("Bearer e30."))
              return new Response("Unauthorised", { status: 401 });
            if (query.includes("query Identity"))
              return Response.json({
                data: { customer: { id: "1", email: "test@example.org" } },
              });
            if (query.includes("mutation Revoke"))
              return Response.json({
                data: { revokeCustomerToken: { result: true } },
              });
            return Response.json({ data: { customerCart: { id: "basket" } } });
          }
          if (url.hostname.endsWith("aem.live")) {
            // The site defines /error/401 but not /error/403, so end-to-end
            // tests exercise both the page path (401) and the JSON fallback (403).
            if (url.pathname === "/error/401") {
              return new Response("<h1>Please sign in</h1>", {
                headers: { "content-type": "text/html; charset=utf-8" },
              });
            }
            if (url.pathname.startsWith("/error/")) {
              return new Response("not found", { status: 404 });
            }
            return new Response("origin-body", {
              headers: { "cache-control": "public, max-age=60" },
            });
          }
          return new Response(`unexpected outbound: ${request.url}`, {
            status: 502,
          });
        },
      },
    }),
  ],
});
