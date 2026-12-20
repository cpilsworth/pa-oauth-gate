# Follow one agent negotiation

The Worker emits one structured console event per discovery request or attempted agent call. It logs what the resource server saw. Consent screens, token issuance and the agent's internal reasoning happen outside this Worker.

## Try it locally

Use Node 24 with the retail profile. Run `npm ci` on a fresh checkout, then `npm run demo:agent-logs`. This generates throwaway signing keys, drives the Worker with real signed requests against local fixtures and prints the events after the privacy checks pass. It needs no account or deployed secrets.

## Watch a deployment

1. Deploy the Worker using the [deployment guide](../deploy/cpilsworth/README.md). The repository's verification workflow does not deploy.
2. In Cloudflare, open **Workers & Pages → pa-oauth-gate → Observability → Logs**. Filter for the structured field `event` equal to `agent.negotiation`. Alternatively run `npx cf observability tail --worker pa-oauth-gate` with an authenticated Cloudflare CLI.
3. Trigger an agent task. Select a signed `tasks` or `operation` event, filter on its `conversationId` and sort oldest first. Use `requestId` for a single attempt. The same proof session can span several operations and token changes.

| Example stage or operation | Status | What happened |
| --- | --- | --- |
| tasks | 200 | Session accepted. The response offered the listed skills. |
| retail.read | 401 D06 | The agent needs a bearer token with orders:read. |
| retail.read | 200 D11 | The token and active grant cover the read. |
| retail.cancel | 403 D08 | The current authority lacks orders:cancel. |
| retail.cancel | 202 D10 | The wider authority permits a request. The customer must still confirm. |

Check `proof` and `sessionCheck` separately. A verified signature can still fail the replay or continuity check. `token` reports access token verification, while `grant` reports the current grant lookup. Compare `requiredScopes` with `effectiveScopes`, the required permissions present in both the token and live grant. An omitted field indicates that a step was skipped or unavailable. An empty list indicates no matching scopes. `challenge` summarises the bearer challenge. `status` is the actual response status.

Public discovery, OAuth metadata, OpenAPI and skill fetches are labelled `public`. They lack authenticated session evidence and cannot reliably be attributed to a particular agent. A skill download does not establish execution. Invalid proofs and mixed credentials also lack a conversation ID. Browser-only sessions and normal page views do not emit negotiation events.

## Privacy and controls

These events use registry operation names, published skill slugs and verified client origins. They omit raw URLs, parameters, order references, user and grant IDs, request bodies, cookies, JWTs, raw session identifiers and exception messages. The conversation ID is a truncated HMAC over site, issuer, client, session and pairwise identity with a purpose-specific key derived from the session secret. Rotation breaks correlation. Treat this pseudonymous data as restricted operational telemetry. Limit access and retention.

Logging defaults to enabled. Set the text binding `AGENT_LOGS=off` to disable it. This does not change other Worker or platform logs. Keep invocation logs disabled as in the supplied configuration. Cloudflare sampling and log delivery can leave gaps. Use the business service for authoritative transaction records.

[Cloudflare Workers Logs](https://developers.cloudflare.com/workers/observability/logs/workers-logs/) · [Live tail](https://developers.cloudflare.com/workers/observability/logs/real-time-logs/)
