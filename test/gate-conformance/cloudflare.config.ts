// Test-only Worker config for the oidc-worker-gate conformance suite, generated
// from the upstream wrangler.toml with `cf migrate`. Vars and access policy match
// oidc-worker-gate so the suite runs unmodified; GATE_STATE adds pa-oauth-gate's
// Durable Object. Never deployed.
import { bindings, defineConfig, exports } from "cf/config";

export default defineConfig({
  worker: {
    name: "pa-gate-conformance",
    compatibilityDate: "2025-06-01",
    entrypoint: "./entry.js",
    env: {
      OIDC_ISSUER: bindings.text("https://dev-37naouno.us.auth0.com"),
      CLIENT_ID: bindings.text("IgIFZftc6r4IkUBxGhgfwCBgTQaaMpeO"),
      REDIRECT_URI: bindings.text(
        "https://oidc-worker-gate.cpilsworth.workers.dev/.auth/callback",
      ),
      SCOPES: bindings.text("openid profile email"),
      GROUPS_CLAIM: bindings.text("https://oidc.workers.dev/groups"),
      SESSION_TTL: bindings.text("3600"),
      ORIGIN_HOSTNAME: bindings.text("main--authz--cpilsworth.aem.live"),
      FORWARDED_HOST: bindings.text("oidc-worker-gate.cpilsworth.workers.dev"),
      PUSH_INVALIDATION: bindings.text("enabled"),
      ROUTES: bindings.text(
        JSON.stringify({
          callback: "/.auth/callback",
          logout: "/.auth/logout",
        }),
      ),
      POLICY_SOURCE: bindings.text("auto"),
      POLICY_SITE_ID: bindings.text("cpilsworth/authz"),
      AUDIENCE_MAP: bindings.text(
        JSON.stringify({
          medical: ["medical"],
          secure: ["secure"],
          "market-access": ["market-access"],
        }),
      ),
      ACCESS_POLICY: bindings.text(
        JSON.stringify({
          rules: [
            {
              path: "/*",
              tier: "public",
            },
            {
              path: "/error/**",
              tier: "public",
            },
            {
              path: "/blog/**",
              tier: "public",
            },
            {
              path: "/scripts/**",
              tier: "public",
            },
            {
              path: "/styles/**",
              tier: "public",
            },
            {
              path: "/blocks/**",
              tier: "public",
            },
            {
              path: "/icons/**",
              tier: "public",
            },
            {
              path: "/fonts/**",
              tier: "public",
            },
            {
              path: "/media_*",
              tier: "public",
            },
            {
              path: "/nav.plain.html",
              tier: "public",
            },
            {
              path: "/footer.plain.html",
              tier: "public",
            },
            {
              path: "/content/nav.plain.html",
              tier: "public",
            },
            {
              path: "/content/footer.plain.html",
              tier: "public",
            },
            {
              path: "/sitemap.xml",
              tier: "public",
            },
            {
              path: "/robots.txt",
              tier: "public",
            },
            {
              path: "/.well-known/**",
              tier: "public",
            },
            {
              path: "/members/**",
              tier: "protected",
              audience: ["medical"],
            },
            {
              path: "/account/**",
              tier: "protected",
              audience: ["medical"],
            },
            {
              path: "/api/*",
              tier: "secured",
              audience: ["secure"],
            },
            {
              path: "/secure-data/**",
              tier: "secured",
              audience: ["secure"],
            },
          ],
          default_tier: "protected",
        }),
      ),
      OIDC_CACHE: bindings.kv({ id: "gate-conformance-test-kv" }),
      // entry.js and marker.js reach GateState through this binding, as src/unified.ts does.
      GATE_STATE: bindings.durableObject({
        worker: "pa-gate-conformance",
        exportName: "GateState",
      }),
    },
    exports: {
      GateState: exports.durableObject({ storage: "sqlite" }),
    },
  },
});
