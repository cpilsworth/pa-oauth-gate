# Publishing Poppy journeys alongside AEM Edge Delivery Services

**Cloudflare BYO CDN** · [Route website authentication, Poppy discovery and agent API requests through one public Worker](cloudflare-eds.md).

Use the website's trusted hostname for discovery. Keep session handling, signed API requests and business decisions on the API hostname. The site can retain its existing content source and page delivery path. This example uses fictional hosts and a single English (UK) retail profile. It is a local build and runtime adapter, with no provisioned infrastructure.

## Business profile and ownership

| Decision | Source of record | Responsibility |
|---|---|---|
| Brand, canonical host, issuer, locale and allowed service set | [Business profile](../examples/eds/business-profile.json) | Site and identity owners review each host and market |
| Customer intent, wording and help page | [EDS authoring rows](../examples/eds/agent-content.csv) | Content team maintains short descriptions and localised links |
| Journey ID, ordered operations and channel-wide exclusions | Profile in Git | Product owner and service team agree the intended customer outcome |
| Exposed operations, scopes, conditions and approval rules | [Service definitions](../src/services/examples.ts) | API owners and security approve the contract |
| Account, resource ownership, pricing, grant and approval state | Live identity and business systems | Gateway and service evaluate each request |

The profile selects whole services. An operation can remain reachable without an associated skill. Withdrawing a skill removes guidance only. To revoke access, enforce a policy change and update grants. An exclusion describes something unavailable through **all** agent channels. Check the website, APIs and support agent before listing it. An account-specific limit belongs in runtime policy.

| Journey | Execution | Published outcome |
|---|---|---|
| Check an order | retail.read | Skill with orders:read |
| Request cancellation | retail.read then retail.cancel | Two-step skill with incremental scopes. A 202 means pending approval |
| Close an account | Personal action only | Exclusion with a link to customer help |

The generic gateway currently returns authorisation decisions. Connect the order service and customer confirmation experience before advertising real transactions. Skills are optional guidance. A client can ignore them. They cannot grant consent, select a customer's account, change terms or approve a mutation.

## Authoring options

**EDS spreadsheet or Document Authoring sheet.** Import [agent-content.csv](../examples/eds/agent-content.csv) into a single sheet. Keep the four column names exactly as provided. Use one row per reviewed journey. Preview it at a project-specific path such as `/agent-content.json`. The [example payload](../examples/eds/agent-content.json) illustrates the expected single-sheet envelope. The publisher checks total, offset, unique IDs and exact correspondence with the profile. Retrieve all rows in one response. Do not concatenate preview and published versions. A published sheet may be accessible to anyone. Include only approved public copy.

**AEM Sites with Content Fragments.** Create a local model called Agent journey with four fields. Use single-line text for id, title and description. Store helpPath as a public site-relative path. If authors select a page reference, map its repository path to the canonical public route during export. Select one published locale and brand per build. An integration can project the results of an approved persisted query or export into the same input shape.

```js
// items is a complete, locale-filtered result after fetching all pages.
const data = items.map(({ id, title, description, helpPath }) =>
  ({ id, title, description, helpPath }))
const sheet = { ':type': 'sheet', total: data.length, offset: 0, data }
```

An AEM connector or GraphQL query is environment-specific and is not included. Locale identifies the release in this profile. It does not negotiate languages at runtime. A host has one root discovery document, so sites using locale paths need a deliberate default or a separate localisation layer. Never use the requested path to select a different issuer.

## Preview and promote

1. Run `npm ci` and `npm run verify`. The example release is regenerated from checked-in fixtures. The compiler rejects stale service references, hidden operations, missing rows and unsafe help paths.
2. In a trusted CI job, retrieve an approved snapshot from a fixed preview source, for example `https://main--site--org.aem.page/agent-content.json`. Store the response outside the repository. For restricted content, use the organisation's normal authenticated export. Never store authoring credentials in the profile. The publisher reads local files only.
3. With the package built, use a new output directory for each custom release.

```sh
npm run profile -- /work/profile.json /work/agent-content.json /work/releases/build-042
```

4. Compare the [journey mapping](../examples/eds/release/private/mapping.json), generated scopes, help links, ordered instructions and exclusions against the previous version. Have the content owner and API owner review the rendered output. Treat author text as untrusted editorial data. Review for misleading instructions and confidential content. A schema cannot prove semantic correctness.
5. Promote the same approved inputs and code revision to an isolated test site with its own pinned origins and issuer. For production, verify that the published source matches the reviewed content. Rebuild for the production hosts, review the host-specific diff and keep that exact release. A publish webhook can trigger CI, but it must not choose the fetch URL or bypass review.
6. Stage immutable skill files first. Activate the matching API registry and signed tasks handler together. Publish the two website documents last. Purge their cached copies. Keep old files available for active sessions, for example in object storage keyed by digest. The in-memory handler serves one current release. Old-version retention is a hosting responsibility.
7. If validation fails, leave the current deployment untouched. Roll back by restoring the previous API build and site documents, preserving any emergency revocations. Never roll back live grants, consumed approvals or customer data.

## Routing

| Host and path | Destination | Handling |
|---|---|---|
| www.shop.example/.well-known/poppy.json | release/site | Public JSON, 60-second cache |
| www.shop.example/.well-known/oauth-protected-resource | release/site | Public JSON declaring the website resource |
| www.shop.example/* otherwise | Existing EDS origin | Existing HTML, assets and help pages |
| api.shop.example/.well-known/oauth-protected-resource | API gateway | Advertises the API resource with the same issuer |
| api.shop.example/openapi.json | API gateway | Filtered public operations |
| api.shop.example/poppy/tasks | API gateway only | GET, Poppy-Version and verified Poppy-Session, no account token, no-store |
| api.shop.example/poppy/skills/{digest}/{name}/SKILL.md | Gateway or immutable storage | GET and HEAD, text/markdown, preserve raw UTF-8 bytes |
| api.shop.example business routes | Signed gateway then business service | Per-request verification and policy evaluation |

**Adobe-managed CDN.** Merge the [origin selector example](../examples/eds/cdn.yaml) through the site's applicable configuration pipeline. Route exactly the two website paths to a dedicated public static origin containing only `release/site`. Ensure dot directories are copied, configure application/json for the extensionless resource document and prevent login redirects or URL rewrites. The static origin receives its own Host header. Keep the public website hostname in the JSON. Do not expose the release root. Test on the staging domain before enabling production.

**Customer-managed CDN.** Put the same exact-path rules before the EDS catch-all. A Worker can call `publicationResponse(publication, request)` for those paths using the original public URL. Delegate unrelated site requests to the existing EDS configuration. The API hostname must bypass page caching. Use the external HTTPS method and URL for session verification and avoid trusting arbitrary forwarded host headers.

## Install a release

```ts
import { gateway, publish, type Config } from '../src/protocol'
import { compile, examples } from '../src/services'

export async function install(config: Omit<Config, 'registry' | 'publication'>,
  snapshot: {profile: unknown, sheet: unknown}) {
  const publication = await publish(snapshot.profile, snapshot.sheet, compile(examples))
  return gateway({ ...config, publication })
}
```

Use `private/inputs.json` from the selected build in trusted runtime configuration. Initialise once per release. Supply the API origin, issuer, name, trusted keys, active grant lookup, session store and resource resolver. The gateway refuses conflicting profile configuration. Replace the sample service catalogue in both build and runtime together. The CLI produces `private/tasks-preview.json` for review only. Never mount this directory on the CDN. The repository's private-labelled folder contains only fictitious examples. Real exports must stay outside this public repository.

Register both site and API resource identifiers on the issuer. Check reciprocal issuer metadata and the audience of tokens intended for the API. A deployment involves external configuration beyond this repository.

## Smoke checks

- Confirm both website documents return JSON on the canonical host without credentials. Confirm the homepage and help links still reach EDS.
- Confirm that the API's protected resource metadata identifies its own origin. Send a fresh signed task request without a bearer token. A replay should fail. Check session failures and cache bypass in CDN logs without recording JWTs.
- For each returned skill, GET and HEAD its URL. Compare the digest against the exact downloaded body. Verify a missing file returns 404. The [publishing tests](../test/publishing.test.ts) check these locally.
- Exercise a prohibited route and a revoked grant. No skill should alter either decision.

Feedback collection, optional standalone skills discovery, live AEM access, tenant deployment and durable storage are outside this example.

## References

- [PAP 1.0, sections 3, 5 and 9](https://personalagentprotocol.org/docs/1.0/spec)
- [Agent Skills discovery revision used by PAP](https://github.com/jonathanhefner/agentskills/blob/ab2ff8db3d5c9597985b06f94ea3caf1996ce82e/docs/well-known-uri.mdx)
- [Adobe EDS spreadsheets and JSON](https://www.aem.live/developer/spreadsheets)
- [Adobe CDN traffic configuration and origin selection](https://experienceleague.adobe.com/en/docs/experience-manager-cloud-service/content/implementing/content-delivery/cdn-configuring-traffic)
