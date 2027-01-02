# Live demo deployment

`https://poppy.diffa.co.uk`. Pages come from `main--poppy--cpilsworth.aem.live`, and browser sign-in uses the `dev-37naouno` Auth0 tenant, as in oidc-worker-gate.

### Public address

`poppy.diffa.co.uk` is a custom domain attached to the Worker in the Cloudflare dashboard. It is deliberately not declared in [cloudflare.config.ts](cloudflare.config.ts): `cf deploy` would then update the domain on every deployment, and the GitHub token would need Workers Routes Write permission on the `diffa.co.uk` zone.

The gate accepts one origin, `SITE_ORIGIN`. Page visits to the former address, `PREVIOUS_ORIGIN` (`https://pa-oauth-gate.cpilsworth.workers.dev`), redirect to the same page there. Its APIs, sign-in routes, protocol metadata and form submissions return 421.

Before changing `SITE_ORIGIN`, attach the new domain and add its callback and logout URLs in Auth0. At the switch, update the EDS site configuration too: set the production host (`cdn.prod.host`) with [CDN setup](https://tools.aem.live/tools/cdn-setup/index.html), and update the sitemap address in `robots.txt` and `commerce-core-endpoint` in the public configuration. Sessions, pending approvals, customer bindings and agent revocations belong to an origin and do not carry over, so customers must sign in again. Do not reuse agent grants that were revoked on the former origin.

## Adobe Commerce

Commerce sign-in, basket and orders are on. `/orders` shows the signed-in customer's sandbox orders. The synthetic order O42 is not available here; use the [local retail demo](../../docs/retail-demo.md) for it. Set `COMMERCE_IMS_ORG`, `COMMERCE_IMS_CLIENT_ID`, `COMMERCE_IMS_CLIENT_SECRET` and `COMMERCE_TOKEN_KEY` as Worker secrets. While orders are on, a missing or invalid client ID, client secret or token key stops the whole Worker, not just Commerce. To turn orders off, set `COMMERCE_ORDERS` to `false` in [cloudflare.config.ts](cloudflare.config.ts). Tracing is off because customer search URLs contain an email address. Start with the [sandbox credential proof](commerce-proof.md), then follow the [staged rollout](../../docs/commerce.md) and [order acceptance test](commerce-smoke.md).

## Automatic deployment

The [workflow](../../.github/workflows/verify.yml) deploys `pa-oauth-gate` after verification succeeds on a push to `main`, including a merged pull request. Pull requests and manual workflow runs only verify. Deployments run one at a time. A superseded commit skips the upload.

Configure [GitHub Actions secrets and variables](https://github.com/cpilsworth/pa-oauth-gate/settings/secrets/actions) for this repository.

| Name                    | Storage                    | Purpose                                                                                |
| ----------------------- | -------------------------- | -------------------------------------------------------------------------------------- |
| `CLOUDFLARE_API_TOKEN`  | Actions secret             | Cloudflare API token scoped to the target account with Workers Scripts Edit permission |
| `CLOUDFLARE_ACCOUNT_ID` | Actions variable or secret | The account containing the existing Worker. A variable takes precedence.               |

The deployment job checks out the verified commit, installs both lockfiles and builds the committed retail release with the Cloudflare CLI. Only the upload step receives Cloudflare credentials. It uses the validated build, disables resource provisioning and records the Git commit SHA on the Worker version. A separate step checks the public OAuth resource and exact issuer against the build, including any trailing slash. A failed metadata check after upload does not roll back the Worker.

Keep `OIDC_CLIENT_SECRET`, `SESSION_HMAC_KEY` and any `ACCOUNT_LINKS` on the Worker as **secrets**. The pipeline preserves existing Cloudflare secrets and never copies them into GitHub. For a new Worker, complete the initial setup below first. Keep non-secret binding changes in [cloudflare.config.ts](cloudflare.config.ts) because a deployment can replace dashboard-only variables. Deploying this Worker does not publish EDS pages or enable the opt-in retail service.

If a deployment fails because a credential is missing, add it and use **Re-run failed jobs** on the latest push to `main`. Check the deployment job and the Worker version message for the commit SHA.

If Cloudflare reports a configuration conflict, the credentials check has already passed. Compare the dashboard diff with [cloudflare.config.ts](cloudflare.config.ts). Keep any intended dashboard changes in the repository. For a reviewed one-time override, check that the Worker has no active traffic split and run `npx cf deploy --no-provision --force` from this directory on the verified commit with both lockfiles installed. Leave automatic deployments in strict mode.

## Manual setup and deployment

1. In the Auth0 application, allow `https://poppy.diffa.co.uk/.auth/callback` as a callback URL and `https://poppy.diffa.co.uk/` as a logout URL.
2. Keep a secrets file outside the repository, for example `~/.config/pa-oauth-gate/secrets.env`, with `OIDC_CLIENT_SECRET` (the Auth0 app's secret) and `SESSION_HMAC_KEY` (32+ random bytes). Never commit it.
3. Run `npm run build` in the repository root, then deploy from this directory:

```sh
npm ci
npx cf auth login
npx cf deploy --secrets-file ~/.config/pa-oauth-gate/secrets.env
```

`cf deploy` builds with Vite and the Cloudflare plugin. It reads [cloudflare.config.ts](cloudflare.config.ts) and needs both installed in this directory. The Worker entry is [examples/cloudflare/worker.ts](../../examples/cloudflare/worker.ts). `SITE_ORIGIN` and `OIDC_ISSUER` override the reviewed profile's placeholder origin and issuer.

## Search engine indexing

`ROBOTS_TAG` is sent as the `X-Robots-Tag` header on every response except `/robots.txt`, including login redirects and errors. The demo uses `noindex, nofollow`. EDS sends its own `noindex` header only on `*.aem.live` and `*.aem.page`, not for the Worker's hostname.

EDS owns `/robots.txt`. Edit it with the [robots.txt editor](https://tools.aem.live/tools/robots-edit/index.html); the Worker passes it through unchanged and without sign-in. Keep it allowing crawlers: they must fetch a page to see the `noindex` header.

## Link the browser customer

The Auth0 issuer must match discovery exactly, including the trailing slash. This deployment and its smoke client use that value. Re-authenticate when migrating from the slashless issuer.

Set `ACCOUNT_LINKS` as a Worker secret, following the [directory example](../../docs/cloudflare-eds.md#account-and-issuer-configuration). Use the configured Auth0 issuer and browser client and the full verified subject of each customer. Give each customer their own account. Include rows for the smoke client `https://smoke.invalid/client.json` with subjects C1 and C2. No real user is linked by default. Commerce also needs a verified email address.

### Check which account is active

Open [Current sign-in](https://poppy.diffa.co.uk/.auth/session) in the browser that made the order request. The Worker checks its own session and shows only the sign-in time and a masked subject suffix. Use **Switch account** to revoke the current Worker session before requesting a new Auth0 login. Changing an identity in another application does not replace this session.

Configure only one browser subject per customer for the same issuer and client. If multiple distinct browser subjects map to one account, the Worker denies all of those browser links. Agent links use a separate channel. Check the private directory against the full verified subject when setting up the owner. Never use a displayed suffix for authorisation.

Check the following cases using two separate browser profiles.

| Signed-in browser | GET /api/orders                 | /orders        | Another customer's order |
| ----------------- | ------------------------------- | -------------- | ------------------------ |
| Linked customer   | 200 with their latest 20 orders | Their orders   | 404                      |
| Unlinked customer | 200 with no orders              | Empty history  | 403                      |
| Signed out        | 401                             | Login redirect | Login redirect           |

The Worker reads orders from Commerce with the customer's own token. It generates the order pages itself, so no customer data is authored in EDS. Cancellation requires recent MFA. When customers cancel their own order, the cancel page sends both the request and the confirmation, so they confirm once. An agent's request, or an order that changed since the page loaded, needs a separate confirmation at `/account/security`.

## Agent negotiation logs

Workers Logs are enabled in this configuration. After deployment, follow the [agent log guide](../../docs/agent-logs.md) to inspect a signed exchange. Set the Worker text binding `AGENT_LOGS` to `off` to disable these events.

## Smoke test

`node smoke.ts` checks the live Worker: discovery documents, page forwarding, the OIDC redirect with PKCE, stale-cookie clearing, every caller × operation API decision against the catalogue's decision function, and the A-machine rejections, and replay. It exits with 1 on any mismatch.

It signs agent requests with throwaway keys from `~/.config/pa-oauth-gate/smoke-keys.json`. Their public halves are `AGENT_JWKS` and `ISSUER_JWKS` in the config. No Commerce grant exists for them, so the test checks that every agent token is refused. Replace the keys before adding a real grant. Rotating the keys means regenerating the file and redeploying.

Browser sign-in and logout need a real Auth0 account and are checked by hand.
