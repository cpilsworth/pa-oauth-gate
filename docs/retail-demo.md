# Synthetic retail approvals

Use the retail-approvals branches of [the gate](https://github.com/cpilsworth/pa-oauth-gate/tree/retail-approvals) and [Poppy](https://github.com/cpilsworth/poppy/tree/retail-approvals). No account, signing key or live deployment is needed to try this locally.

## Local verification

With Node 24, run `npm ci`, `npm run verify`, `npm run test:conformance` and `npm run demo:agent-logs` from the gate checkout. For a browser run, install Python Playwright and its Chromium browser, then run `POPPY_DIR=../poppy python3 scripts/retail-browser.py`. The browser harness supplies sample markup and a synthetic MFA session, loads the Poppy scripts and calls the bundled gate in a fresh local runtime. The signed protocol tests additionally exercise agent proposals and customer confirmation. The OIDC conformance tests cover MFA success, stale evidence, changed subjects, changed logins and replay.

## Enable only in an isolated demo

1. Use the retail profile and the [Worker setup](cloudflare-eds.md). Keep the current site origin, exact issuer and registered callback consistent across the deployment. Enable the text binding `RETAIL_DEMO=true`. Leave it unset for normal policy-only operation or other profiles.
2. Set private `ACCOUNT_LINKS` for the test browser subject and the corresponding agent token subject, both mapped to C1. The [deployment fixture](../deploy/cpilsworth/cloudflare.config.ts) shows the required DEMO_RECORDS structure. Supply one retail read and one cancel row for O42 plus security with empty parameters, all owned by C1. Configure a trusted test client and a matching G1 grant with orders:read and orders:cancel. Keep private keys and account links outside source control.
3. Configure the identity provider to honour the MFA request and supply verified amr containing mfa and auth_time for the event. The step-up form uses POST /.auth/step-up with a local account or order return path. The callback requires the same active login, same subject and fresh MFA since the challenge. A successful rotation replaces the login. Request a new direct cancellation if that login changes.
4. The Worker renders /orders from authorised order references using the site styles and scripts. Remove any previously authored order history rows from EDS. Author protected EDS pages at /orders/o42 (Order Detail), /orders/o42/cancel (Order Cancellation) and /account/security. Set the Order row to O42 in the detail and cancellation blocks. The security page loads the Agent Access block automatically. Keep customer data out of EDS. Route these pages through the gate.

## Walkthrough

A successful GET /api/orders/O42 returns the synthetic order. An agent sends an empty POST /api/orders/O42/cancel with a fresh signed proof and a scoped bearer token. A browser sends its session and same-origin POST with an optional JSON reason. A 202 response identifies a pending proposal. Direct requests are bound to the original login. Agent proposals are bound to the customer's grant version and expire at the earliest applicable grant, token or five-minute deadline.

Open /account/security as the linked customer with recent MFA. GET /api/account/security lists visible proposals and active connections. POST to that endpoint using JSON with kind approve or deny and the proposal id. The Worker rechecks the proposal and authority, then commits one synthetic cancellation in SQLite. A second confirmation cannot write again. To disconnect, use kind revoke with the grant id and version. This removes its pending requests and prevents further delegated use at this gate. It has no effect on the upstream issuer.

The demo has one durable O42, one C1 owner and no reset HTTP endpoint. Restart the local browser harness for a fresh example. Use a separate namespace for a repeatable hosted demo. Disabling the flag returns to static policy fixtures, which do not apply the demo's revocation records. Do not use these fixtures for live grants, payments or fulfilment.
