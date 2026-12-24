// Live demo deployment: https://pa-oauth-gate.cpilsworth.workers.dev
// Deploy from this directory: npx cf deploy --secrets-file <file outside the repo>
// with OIDC_CLIENT_SECRET (the Auth0 app's secret) and SESSION_HMAC_KEY (32+
// random bytes). Never commit secrets.
//
// AGENT_JWKS and ISSUER_JWKS hold throwaway smoke-test public keys (see
// smoke.ts), not a real agent or issuer. Their private keys live outside the
// repo, so DEMO_RECORDS grant reference decisions only.
import { bindings, defineConfig, exports } from "cf/config";

const site = "https://pa-oauth-gate.cpilsworth.workers.dev",
  agent = "https://smoke.invalid/client.json";
const publicPaths = [
  "/",
  "/products",
  "/products/**",
  "/cart",
  "/checkout",
  "/config.json",
  "/media/**",
  "/placeholders.json",
  "/query-index.json",
  "/travel/",
  "/help/**",
  "/travel/help/**",
  "/styles/**",
  "/scripts/**",
  "/blocks/**",
  "/icons/**",
  "/fonts/**",
  "/media_*",
  "/nav.plain.html",
  "/footer.plain.html",
  "/favicon.ico",
  "/robots.txt",
  "/sitemap.xml",
];

export default defineConfig({
  worker: {
    name: "pa-oauth-gate",
    compatibilityDate: "2026-12-19",
    entrypoint: "../../examples/cloudflare/worker.ts",
    workersDev: true,
    previewUrls: false,
    observability: {
      enabled: true,
      logs: { enabled: true, invocationLogs: false },
      // Fetch spans record full URLs. Commerce customer search URLs contain the
      // shopper's email address.
      traces: { enabled: false },
    },
    env: {
      SITE_ORIGIN: bindings.text(site),
      OIDC_ISSUER: bindings.text("https://dev-37naouno.us.auth0.com/"),
      CLIENT_ID: bindings.text("IgIFZftc6r4IkUBxGhgfwCBgTQaaMpeO"),
      ORIGIN_HOSTNAME: bindings.text("main--poppy--cpilsworth.aem.live"),
      AGENT_CLIENT: bindings.text(agent),
      AGENT_JWKS: bindings.text(
        JSON.stringify({
          keys: [
            {
              kty: "EC",
              x: "RdlMR9ljKe96JGKxGh61gyhmN7ulwlHT8Eg6wFMcjys",
              y: "S2N0DMWSU5YgJIH9FMROZXRywnmKBwVFlUUTTVS1HAM",
              crv: "P-256",
              kid: "root",
              alg: "ES256",
              use: "sig",
            },
          ],
        }),
      ),
      ISSUER_JWKS: bindings.text(
        JSON.stringify({
          keys: [
            {
              kty: "RSA",
              n: "6U-D7zf7ldz5_IKkKn0sgdYiZwxewNt3VNaigpk2sEWChNlv1iKrmXEwB7N64FCC02nYshGxkaNSvRoQ8cpheRJcPVHPCr6MtEWpRCMYsLhq2u9JdLKfg1YJA0i94pq_kYA5YrHNV1U4u0c6JFEFuadRdnUQ5ki6PZ9zBxHuOWtCsb425e2v691XBGV4LKivkdZzngwacYFEwB0Jy14wuHQY3iVyGTkYyi1VTeg1HYY2jHEVc48WN37duYFhuL6Hml0xql2eRXeFrWK-iUClyr5EbO0tIsN9KysFzWaqMyv-ouUFTAhhENB8cpCC7UzG7lFJbxBISj4wD8juLmnKxw",
              e: "AQAB",
              kid: "issuer",
              alg: "RS256",
              use: "sig",
            },
          ],
        }),
      ),
      DEMO_RECORDS: bindings.text(
        JSON.stringify({
          grants: [
            {
              client: agent,
              account: "C1",
              id: "G1",
              version: 1,
              scopes: ["orders:read", "orders:cancel"],
              expires: 2000000000,
            },
            {
              client: agent,
              account: "C2",
              id: "G2",
              version: 1,
              scopes: ["orders:read"],
              expires: 2000000000,
            },
          ],
          resources: [
            {
              service: "retail",
              operation: "read",
              params: { orderId: "O42" },
              owner: "C1",
            },
            {
              service: "retail",
              operation: "cancel",
              params: { orderId: "O42" },
              owner: "C1",
            },
            {
              service: "retail",
              operation: "security",
              params: {},
              owner: "C1",
            },
          ],
        }),
      ),
      POLICY_SOURCE: bindings.text("worker"),
      // Worker secrets: COMMERCE_IMS_ORG, COMMERCE_IMS_CLIENT_ID,
      // COMMERCE_IMS_CLIENT_SECRET, COMMERCE_TOKEN_KEY and ACCOUNT_LINKS.
      COMMERCE_GRAPHQL: bindings.text(
        "https://na1-sandbox.api.commerce.adobe.com/WRxH6QdfXZgiHr8XG8HUHQ/graphql",
      ),
      COMMERCE_STORE: bindings.text("default"),
      COMMERCE_WEBSITE_ID: bindings.text("1"),
      COMMERCE_IMS_SCOPES: bindings.text(
        "openid, AdobeID, additional_info.projectedProductContext, email, profile, commerce.aco.ingestion, commerce.aco.admin, org.read, commerce.accs, additional_info.roles",
      ),
      COMMERCE_ORDERS: bindings.text("false"),
      ACCESS_POLICY: bindings.text(
        JSON.stringify({
          default_tier: "protected",
          rules: publicPaths.map((path) => ({ path, tier: "public" })),
        }),
      ),
      // unified() reaches GateState through this binding.
      GATE_STATE: bindings.durableObject({
        worker: "pa-oauth-gate",
        exportName: "GateState",
      }),
    },
    exports: {
      GateState: exports.durableObject({ storage: "sqlite" }),
    },
  },
});
