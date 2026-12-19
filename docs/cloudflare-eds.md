# Cloudflare as the EDS production CDN

Use one public routing Worker for the website and API hosts, with two private Worker bindings. Cloudflare owns the public entry point. Adobe EDS remains the page origin. The application can also combine the two handlers into one Worker using the same routing boundaries.

```mermaid
flowchart TD
  Browser[Website visitor] --> Edge[Cloudflare router]
  Agent[Personal agent] --> Edge
  Edge -->|Website and OIDC callbacks| Site[SITE_GATE]
  Edge -->|Discovery and API host| PAP[PAP_GATE]
  Site -->|Policy permits| EDS[EDS origin]
  Site --> IdP[Identity provider]
  PAP --> Registry[Profile and service registry]
  PAP --> Grants[Session and grant stores]
  PAP --> Services[Business service resolvers]
```

## Request ownership

| Public request | Binding | Behaviour |
|---|---|---|
| www.shop.example/.well-known/poppy.json | PAP_GATE | Public profile on the primary website domain |
| www.shop.example/.well-known/oauth-protected-resource | PAP_GATE | Public website issuer metadata |
| www.shop.example/.auth/* | SITE_GATE | Existing callback, logout and login transaction handling |
| Other www pages, assets and content | SITE_GATE | Resolve path policy before accessing the EDS origin |
| api.shop.example/.well-known/oauth-protected-resource and /openapi.json | PAP_GATE | Resource metadata and public API description |
| api.shop.example/poppy/tasks | PAP_GATE | Verify the signed session without a bearer token. Never cache |
| api.shop.example/poppy/skills/* | PAP_GATE | Immutable skill content. Retain previous release files separately |
| Other api requests | PAP_GATE | Validate actor, token, grant, ownership and policy. Unknown routes fail closed |

The example reserves /poppy and /openapi.json on www to avoid accidental fallback. It has no local public-page bypass. Browser cookies go only to the site binding. Set website session cookies host-only, ideally with the __Host- prefix, so the browser never sends them to the API. Agent HTTP page fetches are treated as ordinary signed-out browsing with no PAP attribution. Browser join is outside this profile. If the website also needs non-PAP bearer APIs or cookie-authenticated APIs, explicitly model those routes before adopting these rules.

## Staging procedure

1. Check [the profile](../examples/eds/business-profile.json) and [publishing guide](poppy-eds.md). Build the release once. Pin the public website, API and issuer for staging. Use different OIDC redirect registrations, keys, stores and scopes from production. The issuer must recognise both resource origins.
2. Install [oidc-worker-gate](https://github.com/cpilsworth/oidc-worker-gate) as SITE_GATE with its browser policy and secrets. Set ORIGIN_HOSTNAME to the site's main--site--org.aem.live hostname, FORWARDED_HOST to the public website host and REDIRECT_URI to its public /.auth/callback. Check every protected resource is also protected against direct origin access, including alternate hosts and preview URLs. A gate in front of a public origin cannot make publicly retrievable files confidential.
3. Install the [publication-aware gateway](poppy-eds.md#install-a-release) as PAP_GATE. Initialise it using the same reviewed snapshot, the API origin and real grant, replay, session and resource adapters. Its fetch handler must receive the original request URL. Do not rewrite the website metadata requests to the API hostname. The gateway knows both origins. The repository supplies a factory, not a provisioned issuer, production account store or transaction processor.
4. Merge [the routing example](../examples/cloudflare/wrangler.jsonc) into the deployment project. Set both proxied DNS records and replace the example hostnames, zone names and service names. Do not register the inner Workers on the same routes. Disable public workers.dev access to both inner Workers. Confirm that the ingress can invoke both services in the target environment. The example contains no live bindings or secrets.
5. Run npm ci, npm run verify and a local dry run with `npx wrangler deploy --dry-run --config examples/cloudflare/wrangler.jsonc`. A dry run checks packaging only. Stage and verify the routes before switching real traffic. No Adobe origin-selector YAML is required for this topology.

## Caching and operations

- Preserve query strings and include them in the CDN cache key. Respect EDS origin cache directives, enable compression and handle Age as Adobe documents. Configure push invalidation at Adobe and Cloudflare before setting PUSH_INVALIDATION to enabled. Verify a page update on the public host.
- Never cache callbacks, challenges, account data, signed task responses or business operations. Never put an unconditional cache lookup before SITE_GATE. Keep Cache Rules from overriding private or no-store responses. Only public metadata and immutable skills should be cached on the API host.
- Keep signing inputs intact. Never log raw callback queries, cookies, authorisation headers or session proofs. Review Cloudflare traces, log exports, retention and query redaction before enabling production observability.
- If a binding fails, return 503. Do not retry against EDS, and do not automatically retry business writes. Verify a protected page, an anonymous public asset, login, logout, the two discovery URLs, a signed task request, token rejection and an issuer outage. Keep an old working route and matching release for rollback. Preserve revoked grants.
- The editorial flow stays in AEM. A new approved content release changes PAP_GATE and any backing artifact store. A route change changes the ingress configuration. A page access rule changes SITE_GATE. These changes can be released independently when their contracts remain compatible.

## References

- [Adobe BYO CDN setup](https://www.aem.live/docs/byo-cdn-setup)
- [Adobe Cloudflare Worker setup](https://www.aem.live/docs/byo-cdn-cloudflare-worker-setup)
- [Cloudflare HTTP service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/http/)
