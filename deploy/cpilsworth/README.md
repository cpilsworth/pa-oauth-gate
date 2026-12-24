# Live demo deployment

`https://pa-oauth-gate.cpilsworth.workers.dev`. Pages come from `main--poppy--cpilsworth.aem.live`, and browser sign-in uses the `dev-37naouno` Auth0 tenant, as in oidc-worker-gate.

## Adobe Commerce

The Commerce connection is configured with orders off. Set `COMMERCE_IMS_ORG`, `COMMERCE_IMS_CLIENT_ID`, `COMMERCE_IMS_CLIENT_SECRET` and `COMMERCE_TOKEN_KEY` as Worker secrets. Without a valid client ID, client secret and token key, Commerce stays off. Tracing is off because customer search URLs contain an email address. Start with the [sandbox credential proof](commerce-proof.md), then follow the [staged rollout](../../docs/commerce.md) and [order acceptance test](commerce-smoke.md).

## Automatic deployment

The [workflow](../../.github/workflows/verify.yml) deploys `pa-oauth-gate` after verification succeeds on a push to `main`, including a merged pull request. Pull requests and manual workflow runs only verify. Deployments run one at a time. A superseded commit skips the upload.

Configure [GitHub Actions secrets and variables](https://github.com/cpilsworth/pa-oauth-gate/settings/secrets/actions) for this repository.

| Name | Storage | Purpose |
| --- | --- | --- |
| `CLOUDFLARE_API_TOKEN` | Actions secret | Cloudflare API token scoped to the target account with Workers Scripts Edit permission |
| `CLOUDFLARE_ACCOUNT_ID` | Actions variable or secret | The account containing the existing Worker. A variable takes precedence. |

The deployment job checks out the verified commit, installs both lockfiles and builds the committed retail release with the Cloudflare CLI. Only the upload step receives Cloudflare credentials. It uses the validated build, disables resource provisioning and records the Git commit SHA on the Worker version. A separate step checks the public OAuth resource and exact issuer against the build, including any trailing slash. A failed metadata check after upload does not roll back the Worker.

Keep `OIDC_CLIENT_SECRET`, `SESSION_HMAC_KEY` and any `ACCOUNT_LINKS` on the Worker as **secrets**. The pipeline preserves existing Cloudflare secrets and never copies them into GitHub. For a new Worker, complete the initial setup below first. Keep non-secret binding changes in [cloudflare.config.ts](cloudflare.config.ts) because a deployment can replace dashboard-only variables. Deploying this Worker does not publish EDS pages or enable the opt-in retail service.

If a deployment fails because a credential is missing, add it and use **Re-run failed jobs** on the latest push to `main`. Check the deployment job and the Worker version message for the commit SHA.

If Cloudflare reports a configuration conflict, the credentials check has already passed. Compare the dashboard diff with [cloudflare.config.ts](cloudflare.config.ts). Keep any intended dashboard changes in the repository. For a reviewed one-time override, check that the Worker has no active traffic split and run `npx cf deploy --no-provision --force` from this directory on the verified commit with both lockfiles installed. Leave automatic deployments in strict mode.

## Manual setup and deployment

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

### Check which account is active

Open [Current sign-in](https://pa-oauth-gate.cpilsworth.workers.dev/.auth/session) in the browser that made the order request. The Worker checks its own session and shows only the sign-in time and a masked subject suffix. Use **Switch account** to revoke the current Worker session before requesting a new Auth0 login. Changing an identity in another application does not replace this session.

For this demo, configure only one browser subject per customer for the same issuer and client. If multiple distinct browser subjects map to C1, the Worker denies all of those browser links. Agent links use a separate channel. Check the private directory against the full verified subject when setting up the owner. Never use a displayed suffix for authorisation.

Check the following cases using two separate browser profiles.

| Signed-in browser | GET /api/orders/O42 | /orders | /orders/o42 |
| --- | --- | --- | --- |
| C1 owner | 200 D11 | O42 link | Order page |
| Other or unlinked customer | 403 D07 | No O42 entry | 403 before the EDS request |
| Signed out | 401 | Login redirect | Login redirect |

The Worker builds order history from the signed-in customer’s retail read records and checks each entry against the same read policy as the API. It ignores query-string customer IDs and authored sample rows. An unlinked customer sees an empty history. The O42 detail and cancellation templates are delivered by EDS only after the ownership check. Cancellation still requires separate authorisation. A decision-only response contains no order data. EDS sample rows are static and the Worker protects only traffic routed through it. Keep real customer data out of authored content, including page titles, fragments and indexes.

## Agent negotiation logs

Workers Logs are enabled in this configuration. After deployment, follow the [agent log guide](../../docs/agent-logs.md) to inspect a signed exchange. Set the Worker text binding `AGENT_LOGS` to `off` to disable these events.

## Smoke test

`node smoke.ts` checks the live Worker: discovery documents, page forwarding, the OIDC redirect with PKCE, stale-cookie clearing, every caller × operation API decision against the catalogue's decision function, and the A-machine rejections, replay and session pinning. It exits with 1 on any mismatch.

It signs agent requests with throwaway keys from `~/.config/pa-oauth-gate/smoke-keys.json`. Their public halves are `AGENT_JWKS` and `ISSUER_JWKS` in the config, and `DEMO_RECORDS` holds the matching demo grants for accounts C1 and C2. These are reference decisions only: replace the keys and records with a real agent registry and grant store before production. Rotating the keys means regenerating the file and redeploying.

Browser sign-in and logout need a real Auth0 account and are checked by hand.
