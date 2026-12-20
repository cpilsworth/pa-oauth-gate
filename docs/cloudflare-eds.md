# Unified Cloudflare Worker for AEM Edge Delivery Services

One [Worker](../examples/cloudflare/worker.ts) serves the selected business profile. It imports [browser delivery](../src/browser/index.ts) and the [shared API handler](../src/protocol/resource.ts) in the same process. The old delivery Worker and both service bindings can stay out of this deployment. The identity provider remains external.

| Path | Handling |
|---|---|
| `/.auth/callback`, `/.auth/logout`, `/.auth/step-up` | OIDC code exchange with PKCE, logout and step-up |
| `/.well-known/poppy.json`, `/.well-known/oauth-protected-resource`, `/openapi.json`, `/poppy/skills/*` | Public GET and HEAD without forwarded credentials |
| `/poppy/tasks` | Signed agent session without a cookie or bearer token |
| `/api/*` | Direct browser, guest or delegated agent evaluated against one service registry |
| Other paths | Browser policy, then EDS with gate credentials stripped |

## Example decision

For `GET /api/orders/O42`, an unauthenticated browser receives 401. A signed-in owner can read the order. An agent also needs a verified session, a valid account token and an active grant covering `orders:read`. The browser can initiate login by navigating to a protected EDS page. API calls never redirect to the identity provider.

For `POST /api/orders/O42/cancel`, a browser must send the exact site Origin and have recent MFA. The sample accepts an issuer-verified `amr` containing `mfa` with `auth_time` less than 300 seconds old. Verify that the provider associates that timestamp with the MFA event. The agent needs `orders:cancel`. Both receive a pending decision until confirmation. A 202 response does not enqueue or execute an order change.

The [decision function](../src/policy.ts) is shared with the order FSM. The [transaction guard](../src/services/transaction.ts) rechecks ownership, policy, approval expiry and binding to the browser login or agent grant. A business service must load current authority and consume confirmation in the same transaction as a write. D09 returns 403 mfa_required. The browser can then initiate H06–H08 via a same-origin POST to `/.auth/step-up`. The [synthetic retail service](retail-demo.md) adds explicit approval and a local order write behind a deployment flag.

## Configure a demonstration

1. Use Node 24, run `npm ci`, then `npm run verify`. This prepares retail. Select travel with `npm run profile -- travel` or restore retail with `npm run profile`. The Worker imports the resulting `examples/eds/release/private/inputs.json`. Keep private inputs off the public site.
2. Publish the matching EDS pages separately. Travel uses `/travel/` and `/travel/help/bookings`. The optional content root redirects GET and HEAD for the homepage and prefixes help links. It leaves other URLs accessible under their usual policy.
3. Set site and issuer in the profile and match the public route in [wrangler.jsonc](../examples/cloudflare/wrangler.jsonc). Set ORIGIN_HOSTNAME to the EDS host and CLIENT_ID to the browser client. Register the site's `/.auth/callback` and logout return URL. Use a fresh OIDC_CLIENT_SECRET and a random SESSION_HMAC_KEY of at least 32 bytes as Worker secrets. Previous browser cookies require a new login.
4. Configure AGENT_CLIENT and the pinned public AGENT_JWKS and ISSUER_JWKS JSON strings. Empty example key sets reject signed requests. Ensure both clients map the same customer to the same internal account. Use the account directory below for client-specific subjects.
5. For synthetic data only, set DEMO_RECORDS to a JSON string with grants and resources. The default is empty. Set the resource owner to the demo OIDC subject. The example below allows an owner lookup and grants no delegated access.

```json
{
  "resources": [
    {"service":"retail","operation":"read","params":{"orderId":"O42"},"owner":"C1"}
  ],
  "grants": []
}
```

A demo grant requires client, account, id, version, scopes and expires in Unix seconds. Use the matching issuer values. Replace the [fixture lookups](../examples/cloudflare/worker.ts) with authoritative account entitlements, grants, resource ownership and transaction facts before connecting a business system. Configuration changes alone cannot provide immediate grant revocation.

## Account and issuer configuration

Preserve the exact issuer identifier from provider metadata, including any trailing slash. Only the discovery URL builder removes a trailing slash before appending the well-known path. Changing the configured issuer changes the session partition and may require a fresh login. The deployment example and its smoke client both use the Auth0 issuer with a trailing slash.

Set ACCOUNT_LINKS as a private JSON array of verified identity links for the demo. Each row binds channel, exact issuer, client and subject to a canonical account. The agent subject here is the access token subject. The pairwise Poppy session identifier remains separate. The two clients can use different subjects for the same customer.

```json
[
  {"channel":"browser","issuer":"https://issuer.example","client":"demo-browser","subject":"provider|example","account":"C1"},
  {"channel":"agent","issuer":"https://issuer.example","client":"https://agent.example/client.json","subject":"customer-42","account":"C1"}
]
```

With a directory, unlinked identities receive 403 on protected operations and duplicate keys invalidate configuration. Directory outages fail closed. Without ACCOUNT_LINKS the fixture continues to use the verified subject as the account. Only use this mode when the issuer already supplies canonical account IDs. In production inject an authoritative [account resolver](../src/accounts.ts) into `unified`. Resolve identities before checking grants, pinning the account or looking up ownership. Keep customer identifiers and bindings out of source control.

## State and delivery

- The [GateState Durable Object](../src/state.ts) is part of the same Worker deployment. Its SQLite transactions consume login state and proof IDs, track logout and pin agent sessions across isolates. The demo keeps one object per origin and issuer so client-wide replay checks stay atomic. Session pins expire after 24 hours of inactivity. For the following 24 hours a tombstone retains the composite session key and rejects reuse with session_ended. Rejected requests do not extend retention. The first access after migration gives legacy records a 24-hour deadline. Hourly alarms sweep idle objects, log aggregate counts only and stop when empty. Browser logout markers and proof IDs retain their own deadlines. For higher throughput partition by client while preserving client-wide replay checks and plan a state migration before switching keys.
- Static ACCESS_POLICY rules govern EDS pages. For signed Document Authoring rules, configure OIDC_CACHE as a KV namespace, POLICY_SOURCE as required, POLICY_SITE_ID and a separate POLICY_HMAC_KEY secret. Use the [policy compiler](../src/browser/policy-publisher.ts) in a trusted publishing job. The Worker verifies snapshots. Publishing is outside the request path. Page rules cannot grant API operations. A single star stays in a segment. A trailing double star after a slash includes the parent and descendants. The publisher rejects overlapping rules of equal specificity. The runtime rejects ambiguous matches from older snapshots. Revalidate existing rules before rollout, particularly nested paths such as `/catalog/*/members/**`.
- Keep direct origin and preview access to protected material restricted. Configure Adobe forwarding, caching and invalidation. Keep callback queries, tokens and cookies out of logs. Purge metadata after switching demos.
- The [browser modules](../src/browser) were adapted from [oidc-worker-gate at 32913e7](https://github.com/cpilsworth/oidc-worker-gate/tree/32913e75b280ca6bac1f572639d9cf1c29ffbfbe/src). They have since been converted to strict TypeScript, so upstream fixes are ported by hand. The [conformance suite](../test/gate-conformance) checks the result against the upstream RP test matrix. The protocol sandbox's client remains available for simulation.

## Verification

`npm run verify` type-checks the Worker, rebuilds the simulator and runs the suite. The [integration tests](../test/protocol.test.ts) use a local test issuer, signed credentials and SQLite. They compare direct and delegated HTTP decisions with the FSM over every caller, operation and outage, exercise login and logout, and check credential separation, replay, grant and ownership failures. The [model boundary](../README.md#model-boundary) lists the rules the Worker is held to. These are tests, not proofs. The FSM does not verify every line of the OIDC implementation.

- [Adobe BYO CDN setup](https://www.aem.live/docs/byo-cdn-setup)
- [Adobe Cloudflare Worker setup](https://www.aem.live/docs/byo-cdn-cloudflare-worker-setup)
- [Cloudflare SQLite storage](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)
