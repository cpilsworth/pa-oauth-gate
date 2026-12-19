# Protocol sandbox · Phase 4

Run `npm ci` then `npm run verify`. Use `npm run test:protocol` for the adapter tests. The sandbox runs in memory. Its fetch transport simulates an issuer, verifies the client assertion and PKCE challenge and issues signed test credentials. No listener, account, environment variable or external identity service is required. Do not log tokens or commit private keys.

## What runs

| Component | Implemented | Boundary |
|---|---|---|
| Browser relying party | Code flow, PKCE S256, state, nonce, exact callback, ID token validation and signature verification through issuer keys | Caller supplies trusted issuer metadata, client credentials and browser session storage |
| Personal agent client | Direct Sign-In with consent, URL client ID, issuer check, private_key_jwt, resource indicator, scope subset, refresh and revocation | Preconfigured agent key and registered redirect. No Device, Mediated, PAR or browser join flow |
| Company discovery | Poppy, protected resource and OpenAPI documents. Client checks the pinned issuer's reciprocal resource listing | One HTTPS company origin. Same-origin issuer endpoints only for discovery. External issuer publishes RFC 8414 metadata |
| Agent requests | Signed-out and signed-in calls, delegation verification with ES256 or PS384, ES256 session signatures, method and URL, freshness, token hash, client binding | Signed test journeys use ES256 delegations. Operator and issuer JWKS are pinned. No dynamic client enrolment or remote key rotation |
| Resource tokens | Signed at+jwt, ES256 or RS256, issuer, resource, expiry, client, subject, token and grant scopes | Local Bearer profile. No opaque tokens or DPoP. Tokens carrying cnf fail closed |
| Lifecycle | Single-process replay protection, account pinning, explicit session end, application callback for active grant status | The in-memory session map is for short runs. Durable atomic storage and retention rules remain open |
| Order policy | Public products, owner-only order read and scoped cancellation proposal | Returns decisions only. 202 requests confirmation. No approval record or business mutation is written |

## Integration contract

Import from `src/protocol/index.ts` or the generated ESM entry `dist/protocol.js` with dependencies installed. The [sandbox test](../test/protocol.test.ts) contains the complete calling sequence.

1. Configure the company origin and issuer independently. Call `discover(origin, issuer)` for the supported agent profile. Reject discovery failures. The issuer and any browser metadata, including JWKS locations, must come from trusted configuration.
2. Build a server-side client with `signIn`. Call `start()` per login. Keep its finish function in a short-lived transaction tied to the initiating browser session. Redirect to the returned URL. Pass the external callback URL once to `finish`. A direct result represents a single issuer's subject. Map that issuer and subject to the company account before applying the policy in a multi-issuer system. The example uses identical subject and account IDs. The direct result never claims fresh MFA.
3. Store agent tokens separately per issuer, client and account. Use the actual granted scopes for refresh. Retain a replacement refresh token and invalidate the replaced value. Revoke every outstanding refresh token for the account on disconnect. The issuer or registry must also invalidate the live authority used by the gateway.
4. Create `gateway(config)` on the API origin. Supply a trusted resource resolver as described in the [service contract guide](service-contracts.md). The configured client and public signing keys are fixed by the company. The verified token profile requires client_id, grant_id, numeric grant_version, scope, jti, sub, iss, aud, iat and exp. Token expiry uses epoch seconds. Simulator ticks are independent. The session subject never selects the company account.
5. Implement `active(token)` against authoritative grant data. Match grant ID, version, client, company account and expiry. Return current scopes, null for inactive or throw on outage. The issuer and grant store own the G machine in the [catalogue](../src/catalogue.ts). Increment the grant version whenever a grant is replaced, expanded or revoked, and never reuse a closed grant's ID and version, so an old token cannot revive (G06, G08, G09). Never issue or refresh a token wider than the grant (G03, G07). An outage leaves token validity unknown. The decision then returns 503 (D01) after the session check, and only where the token matters. Implement `accept` atomically across all workers. For tests, use `memorySessions().accept`. Check the resource response before taking any action. In particular, an approval challenge never authorises execution.

Both paths share [the decision function](../src/policy.ts). Authentication evidence is normalised at the protocol boundary. The simulator alone imports its synthetic fixture constructors. The protocol adapters deliberately stop before deployment. The sandbox does not establish full PAP conformance or interoperability with a live provider.

## References

- [PAP 1.0, sections 3–5 and 7](https://personalagentprotocol.org/docs/1.0/spec)
- [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
- [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html)
- [Protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728.html)
