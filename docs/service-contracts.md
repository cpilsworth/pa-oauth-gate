# Registering a business service

A business team owns operations, scope descriptions, customer rules and the authoritative facts used for decisions. The gateway checks credentials, resolves a route and applies the compiled contract. The service remains responsible for accepting business commands.

## Try a booking change

Open the downloaded [simulator](../dist/Delegated-Access-TS.html) and select **Service contracts**. Travel starts with an £85 charge, £150 of customer allowance and a £100 service limit. Set `amountMinor` to 12000. The direct MFA session remains eligible, while the personal agent needs confirmation. Delete `allowanceMinor` and both limits can no longer be established for the agent. The agent decision becomes D01. Edit the contract and select **Compile & evaluate** to try another limit. The editor is local. Real gateway requests only use installed contracts and trusted evidence.

## Author and install

Use [retail](../examples/retail.json), [banking](../examples/banking.json) or [travel](../examples/travel.json) as a starting point. An API team can instead supply the [private OpenAPI profile](../examples/travel.openapi.json). The TypeScript authoring helper checks scope references. The [JSON Schema](service.schema.json) checks structure. Always run the compiler as well for cross-field checks. Validate untrusted definitions during a controlled build, never from an incoming agent request.

```ts
import { defineService, compile } from '../src/services'
import { gateway, type Config } from '../src/protocol'

const bookings = defineService({
  id: 'travel', version: '1.0.0',
  scopes: { 'bookings:read': 'Read your booking' },
  operations: [{
    id: 'getBooking', method: 'GET', path: '/bookings/{bookingId}',
    summary: 'Read a booking', human: 'authenticated', ownership: 'required',
    agent: { access: 'allowed', scopes: ['bookings:read'] }
  }]
})

export function install(config: Config, resolve: NonNullable<Config['resolve']>) {
  return gateway({ ...config, registry: compile([bookings]), resolve })
}
```

For a multi-service installation, call `compile([retail, banking, travel])`. The registry is a validated snapshot. Recompile and swap only after a successful build. The default registry contains retail alone. To migrate the previous fixed owner configuration, replace `owner` with `resolve(match, account)`. Resolve ownership by resource ID from trusted storage. Return null for unknown resources, throw on unavailability, or return an object such as `{owner, facts: {currency:'GBP', amountMinor:8500, allowanceMinor:15000}}`. Never echo an account ID or amount supplied by the agent into trusted facts. For proposed purchases, first prepare a server-side quote and use its identifier as a path parameter. The policy resolver receives the route and account, with no raw request body.

## Decision rules

| Declaration | Meaning |
|---|---|
| human | public, authenticated, mfa, approval or prohibited. approval adds a single-use customer confirmation to fresh MFA. It needs agent.access approval, whose settings apply to both channels |
| ownership | required compares trusted owner to the verified company account. none removes this check only |
| agent.access | public, prohibited, allowed, conditional or approval |
| scopes | All scopes must be present in both the verified token and active grant. Also register them with your issuer |
| conditions | All comparisons must pass. Use equals, lte or gte with a literal value, or lte and gte with valueFrom. Keys are literal, including dots |
| onFailure | deny stops the request. approval needs a single-use MFA confirmation. Missing or mistyped facts return D01 even when another comparison fails |
| approval | expiresIn is 1–900 seconds. Enforce expiry at the exact boundary. singleUse must be true |

Use nonnegative safe integers for money in minor units, with a separate currency check. Public access is restricted to unowned GET operations. The PAP resource still requires a valid session proof on those operations. Templates allow full ASCII segments with letters, digits, hyphens and underscores. Matching is case-sensitive on the canonical path. Reject overlapping method/path patterns and duplicate operation IDs across the installation. Conflicting descriptions for a shared agent scope are invalid.

For direct requests, map an issuer-qualified user to a company account and pass the verified actor and trusted context into `authorise`. The HTTP adapter is the PAP path. Retail cancellation declares human approval, so direct callers confirm it too. The service editor compares policy decisions independently of the order journey.

## Private OpenAPI profile

This project defines `x-authorisation` locally. Use OpenAPI 3.1 JSON, an `x-service-id`, a semantic numeric info.version, and one OAuth2 authorizationCode scheme named oauth. Each operation has an operationId, summary, explicit security and x-authorisation with human, ownership and agent. Declare scoped permissions once in `security: [{ "oauth": ["bookings:change"] }]`. Use an empty array for public or agent-prohibited entries in this private policy profile. Never deploy this authoring input as an API security definition. The importer reads the policy subset only. Dereference documents first. Alternative security schemes, inherited defaults, external references and YAML parsing are outside this importer.

Only generated public descriptions and approved scope wording belong in discovery. Private conditions, prohibited operations, unused scopes and confirmation settings stay internal. Review summaries and descriptions for confidential text. Generated OpenAPI documents describe decisions. Integrating payload schemas and actual business endpoints is a separate service responsibility.

## Prepare, approve and commit

The service owns the T machine in the [catalogue](../src/catalogue.ts). The gateway returns D10 with 202 and stores nothing. The service must propose under a unique ID (T01). It accepts a confirmation only from the same account with fresh MFA for the exact binding (T02). It treats decline, expiry, changed details and withdrawn authority as final (T03, T04). It reruns the decision on submit (T05, T06), commits at most once (T07) and reconciles uncertain results by ID (T08–T11).

1. A trusted service prepares a unique immutable command, resource and policy versions, a digest of all material details, and authoritative facts. Evaluate the operation. D10 requests a separate customer challenge. A 202 decision alone creates no durable approval.
2. Bind the prepared command and verified principal with `binding`. Persist the original binding server-side. It records the decision at preparation and the sorted trusted facts. A changed allowance or price cancels this preparation even if it would now be permitted automatically. Create a new proposal. Never regenerate the expected binding from the commit snapshot. Keep the binding private because it includes business facts. After a fresh customer MFA challenge, store the matching account, binding and confirmation timestamp in seconds. Never trust a confirmation object from the caller.
3. Call `service.commit(id, commitGuard(expected))` in trusted code. Under a lock, supply fresh principal, grant status, facts and server time. Only accept the exact command once. A changed amount, resource version, grant version or policy revision requires a new preparation. Atomically persist the decision, approval consumption and command. Reconcile uncertain execution by ID.
4. The guard returns commit, cancel or refuse. Record cancel durably, as the expiry, changed details or failed decision of T04 and T06. A cancelled approval never commits, even if its details change back. Refuse leaves the approval as it was: it is not confirmed yet or belongs to another principal.
5. The [memory example](../src/services/transaction.ts) illustrates single-process duplicate prevention and permanent cancellation only. Distributed persistence, transactional outbox delivery and authentication of the approval channel remain deployment work.

Existing pending bindings created before this change are incompatible. Cancel them and prepare again before rollout.

## Verification

Run `npm ci` and `npm run verify`. The build regenerates the examples, language-independent schema, discovery documents and simulator. The contract tests derive cases from every example operation. See the [signed resource tests](../test/protocol.test.ts) for parameterised routes, owner lookup and missing business facts. Examples are fictitious. The banking policy is a test fixture.

References include [PAP 1.0](https://personalagentprotocol.org/docs/1.0/spec) and [OpenAPI 3.1](https://spec.openapis.org/oas/v3.1.1.html).
