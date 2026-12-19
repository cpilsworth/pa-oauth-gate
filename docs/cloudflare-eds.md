# One EDS site and one active business profile

The [ingress Worker](../examples/cloudflare/worker.ts) uses a single public route on `www.shop.example`. Two internal service bindings handle the browser and agent protocols. The profile is fixed when packaging the release. Visitors cannot choose it in a header, path or query.

| Path | Binding | Behaviour |
|---|---|---|
| `/.well-known/poppy.json`, `/.well-known/oauth-protected-resource`, `/openapi.json`, `/poppy/skills/*` | PAP_GATE | Public GET and HEAD without credentials |
| `/poppy/tasks` | PAP_GATE | Signed session request |
| `/api/*` | PAP_GATE | Signed business operations with the published paths and policy |
| All other pages, assets and `/.auth/callback` | SITE_GATE | Apply browser policy and serve EDS |

Reserve the entire `/poppy` and `/api` namespaces for the gateway. The router rejects cookies on signed operations. Agent clients should omit browser credentials. A binding failure returns 503.

## Switch demos

1. Run `npm ci` and `npm run verify` for retail. Run `npm run profile -- travel` to replace it with [travel](../examples/eds/travel/business-profile.json). Run `npm run profile` to restore retail.
2. Publish the matching EDS pages separately. For travel, create `/travel/` and `/travel/help/bookings`. The optional `contentRoot` is a public URL prefix for help links. For a non-default root the Worker redirects GET and HEAD requests for `/` there. It leaves other paths unchanged. This does not switch the EDS repository or restrict access to other pages.
3. Package the Worker with the generated `private/routing.json`. Initialise PAP_GATE from the same release's `private/inputs.json` using the [publication guide](poppy-eds.md). For a custom output directory update the Worker import accordingly. Keep private files off the public site.
4. Promote the pair together. Purge cached discovery and OpenAPI documents and start fresh demo sessions when changing business. Check that the old operations are unavailable.

## Connect the site

- Replace the sample domain in the profile and [route configuration](../examples/cloudflare/wrangler.jsonc). Configure the issuer and resource audience for the selected site. Keep both bindings private. The example requires a host application for the PAP gateway with trusted keys, session storage, grants and business handlers.
- Configure [oidc-worker-gate](https://github.com/cpilsworth/oidc-worker-gate) as SITE_GATE with ORIGIN_HOSTNAME set to `main--site--org.aem.live`, FORWARDED_HOST set to the public host and REDIRECT_URI set to the public `/.auth/callback`. Protect sensitive content against direct origin and preview access.
- Follow Adobe's BYO CDN instructions for forwarding, caching and invalidation. Apply browser policy before serving cached protected pages. Never cache callbacks or signed responses. Keep tokens, cookies and callback queries out of logs.

## References

- [Adobe BYO CDN setup](https://www.aem.live/docs/byo-cdn-setup)
- [Adobe Cloudflare Worker setup](https://www.aem.live/docs/byo-cdn-cloudflare-worker-setup)
- [Cloudflare HTTP service bindings](https://developers.cloudflare.com/workers/runtime-apis/bindings/service-bindings/http/)
