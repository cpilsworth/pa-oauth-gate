# Auth0 and Adobe Commerce for Poppy

## Release decision

The Commerce integration is off by default. An ordinary Auth0 login continues to work without an Adobe exchange. Run the [sandbox proof](../deploy/cpilsworth/commerce-proof.md) first. The Worker implements the server side of [Adobe's storefront SSO flow](https://developer.adobe.com/commerce/extensibility/app-development/use-cases/social-login-sso). Only Admin REST calls use the IMS credential. Grant customer search and creation plus Customer > Manage > Actions > Retrieve tokens (`Magento_Customer::retrieve_tokens`). Keep the integration disabled until the sandbox proof passes. Treat the REST search URL as sensitive because its filter contains an email address. Exclude outbound URLs from logs and tracing.

1. Use a staging gate and a separate GateState namespace, OAuth callback and test directory. Point its EDS origin at the Poppy branch. Never send production sessions to a preview. Keep one Commerce tenant and website per gate partition (site and issuer). Migrating tenants requires a fresh partition or an audited state migration.
2. Configure the gate below. Deploy first with Commerce orders off. Verify the JSON session and basket through the gate. Update the separately authored EDS `public.default.commerce-core-endpoint` to the absolute same-origin gate URL ending in `/api/commerce/graphql`. Retain `headers.all.Store`. The client also pins the effective core endpoint when the published config is cached. Catalogue Service stays separate.
3. Only after the proof and staging checks, enable Commerce orders, disable `RETAIL_DEMO` and remove `DEMO_RECORDS` from that deployment. Use real verification keys before adding any real grant. The gate ignores O42 and all demo grants in Commerce order mode. Keep synthetic fixtures for the isolated demo and regression tests.
4. Run the [sandbox order smoke test](../deploy/cpilsworth/commerce-smoke.md). Publish Poppy only after the gate is ready. To roll back, switch the site back first, revoke active grants and sessions and disable Commerce on the gate. Reconcile pending cancellations before changing tenants, keys or data sources.

## Worker configuration

In the deployment's `cloudflare.config.ts`, add only non-secret settings to `worker.env` with `bindings.text(...)`. Keep these in the deployment source to avoid Cloudflare dashboard drift. Provision secrets separately as Worker secrets. Neither test credentials nor customer addresses belong in EDS, source control or issue logs.

| Setting | Value |
| --- | --- |
| COMMERCE_GRAPHQL | Exact HTTPS tenant GraphQL URL in the proof. Leave unset to disable. |
| COMMERCE_WEBSITE_ID | Numeric website for new customers, default 1. Check against the selected store before enabling. The default customer group is assigned by Commerce. |
| COMMERCE_STORE | Store code, e.g. `default` |
| COMMERCE_IMS_CLIENT_ID, COMMERCE_IMS_SCOPES | Client ID and exact scope list from Developer Console |
| COMMERCE_IMS_ORG | Optional Adobe organisation ID |
| COMMERCE_IMS_CLIENT_SECRET | Worker secret for the server-to-server credential |
| COMMERCE_TOKEN_KEY | Independent Worker secret. Generate at least 32 random bytes locally, e.g. `openssl rand -base64 32`. Never reuse SESSION_HMAC_KEY. |
| SCOPES | Include `openid profile email` (default) |
| ACCOUNT_LINKS | Existing private closed directory. Use the exact Auth0 issuer including the trailing slash, client and subject. |
| COMMERCE_OPS | Optional JSON. Set `{"placeOrder":{"mfa":true}}` for customer checkout step-up. Optional `queries` and `mutations` lists only narrow the built-in fields. Introspection is off by default. |
| COMMERCE_ORDERS | `false` during basket tests. `true` for live customer orders. |
| COMMERCE_GRANTS | Optional private JSON array of explicitly approved grants. Defaults to `[]`. |

Each Commerce grant has `id`, `version`, `account`, `client`, `expires` (Unix seconds) and `scopes` (a subset of `orders:read` and `orders:cancel`). Use a unique ID and version and issue a new version for any change. Match the verified agent token, the account directory and the configured agent client. The public keys in the demo deployment are for the smoke client only. Replace them with the intended agent and issuer public keys. Never reuse a smoke grant for Commerce.

## Identity and operations

- Only a linked browser account with verified email can start a binding. Login saves minimal encrypted claims. The Worker searches by exact email. An empty first search creates a customer using a one-use random password, which is discarded. Existing bindings require the same REST customer ID before minting. Agents never create customers. After token issuance the Worker checks the GraphQL customer email and any available GraphQL customer ID against the REST record. Ambiguous matches fail closed. A Commerce outage during exchange returns 503. The session endpoint only exposes sign-in and first name.
- Tokens and identity inputs are encrypted in GateState. The binding table retains the email to support delegated exchange. Restrict operator access. No token goes into a response, browser storage or an agent credential. Logout, switch, rotation and grant revocation invalidate local authority and attempt remote revocation. The hourly alarm removes expired cache entries.
- To repair an email change, independently verify the Auth0 subject, gate account, old and new email and the same immutable Commerce customer ID. Suspend the account links, revoke all affected sessions and grants and clear outstanding approvals. Use a controlled, reviewed migration inside the correct GateState partition. Update the email only if account, existing customer ID and old email all match and no other row owns the new email. Require exactly one changed row. Record the operator and ticket, restore links and require a fresh login. A different customer ID requires separate ownership review. There is no public rebinding endpoint.
- Order URLs use the upper-cased Commerce order number. Private UIDs stay server-side for cancellation. `/api/orders` returns the latest 20 orders for the browser's customer. Agents may read a specific authorised order or propose cancellation. They cannot use the browser GraphQL proxy.
- With Commerce orders on, cancellation goes through the gate approval flow even with fresh MFA. The approval is claimed in SQLite before the network call. A retry returns the saved result for 24 hours. An interrupted call may leave the approval in `attempting`. A lost or ambiguous reply is recorded as `uncertain` with the response returned to the caller. Neither state permits a second submission for that approval. Check the order in Commerce Admin before authorising a new request. The simulator's T10 recovery is manual here. SQLite and ACCS cannot share a transaction.
- The proxy accepts only the configured store and endpoint, checkmo payment selection and one allowlisted operation. Customer authorisation failures receive at most one refresh and retry. Partial mutations and ambiguous cancellation attempts are never replayed. Logs contain request metadata, a keyed account hash and, for a failed exchange, a `commerce.exchange_failed` event with a fixed reason matching the proof diagnostics. Avoid logging raw GraphQL URLs, bodies, cookies or credentials in any other layer.
