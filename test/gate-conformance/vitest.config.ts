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
        },
        outboundService(request) {
          const url = new URL(request.url);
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
