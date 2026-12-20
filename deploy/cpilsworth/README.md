# Live demo deployment

`https://pa-oauth-gate.cpilsworth.workers.dev`. Pages come from `main--poppy--cpilsworth.aem.live`, and browser sign-in uses the `dev-37naouno` Auth0 tenant, as in oidc-worker-gate.

## Deploy

1. In the Auth0 application, allow `https://pa-oauth-gate.cpilsworth.workers.dev/.auth/callback` as a callback URL and `https://pa-oauth-gate.cpilsworth.workers.dev/` as a logout URL.
2. Keep a secrets file outside the repository, for example `~/.config/pa-oauth-gate/secrets.env`, with `OIDC_CLIENT_SECRET` (the Auth0 app's secret) and `SESSION_HMAC_KEY` (32+ random bytes). Never commit it.
3. Run `npm run build` in the repository root, then deploy from this directory:

```sh
npm ci
npx cf auth login
npx cf deploy --secrets-file ~/.config/pa-oauth-gate/secrets.env
```

`cf deploy` builds with Vite and the Cloudflare plugin. It reads [cloudflare.config.ts](cloudflare.config.ts) and needs both installed in this directory. The Worker entry is [examples/cloudflare/worker.ts](../../examples/cloudflare/worker.ts). `SITE_ORIGIN` and `OIDC_ISSUER` override the reviewed profile's placeholder origin and issuer.

## Link the browser customer

The Auth0 issuer must match discovery exactly, including the trailing slash. This deployment and its smoke client use that value. Re-authenticate when migrating from the slashless issuer.

To demonstrate access to order O42, add ACCOUNT_LINKS to the external secrets file. Supply JSON following the [directory example](../../docs/cloudflare-eds.md#account-and-issuer-configuration). Use the configured Auth0 issuer and browser client, the verified subject of your chosen demo user, and account C1. Include rows for the smoke client `https://smoke.invalid/client.json` with subjects C1 and C2 mapped to their respective accounts. No real user is linked by default. The setting applies to both channels.

## Agent negotiation logs

Workers Logs are enabled in this configuration. After deployment, follow the [agent log guide](../../docs/agent-logs.md) to inspect a signed exchange. Set the Worker text binding `AGENT_LOGS` to `off` to disable these events.

## Smoke test

`node smoke.ts` checks the live Worker: discovery documents, page forwarding, the OIDC redirect with PKCE, stale-cookie clearing, every caller × operation API decision against the catalogue's decision function, and the A-machine rejections, replay and session pinning. It exits with 1 on any mismatch.

It signs agent requests with throwaway keys from `~/.config/pa-oauth-gate/smoke-keys.json`. Their public halves are `AGENT_JWKS` and `ISSUER_JWKS` in the config, and `DEMO_RECORDS` holds the matching demo grants for accounts C1 and C2. These are reference decisions only: replace the keys and records with a real agent registry and grant store before production. Rotating the keys means regenerating the file and redeploying.

Browser sign-in and logout need a real Auth0 account and are checked by hand.
