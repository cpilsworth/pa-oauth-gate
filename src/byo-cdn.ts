// Reference public ingress. Neither service binding is a public fallback origin.
interface Service {
  fetch(request: Request): Promise<Response>;
}
export interface Bindings {
  SITE_ORIGIN: string;
  CONTENT_ROOT: string;
  SITE_GATE: Service;
  PAP_GATE: Service;
}
const discovery = new Set([
  "/.well-known/poppy.json",
  "/.well-known/oauth-protected-resource",
]);
const reject = (status: number) =>
  new Response(null, {
    status,
    headers: { "Cache-Control": "private, no-store" },
  });
function stripUntrusted(headers: Headers) {
  for (const name of [...headers.keys()]) {
    if (
      /^(x-auth-|x-forwarded-|forwarded$|x-push-invalidation$|x-original-url$|x-rewrite-url$|proxy-authorization$)/i.test(
        name,
      )
    )
      headers.delete(name);
  }
}
export async function route(
  request: Request,
  env: Bindings,
): Promise<Response> {
  const url = new URL(request.url);
  if (url.protocol !== "https:" || url.origin !== env.SITE_ORIGIN)
    return reject(421);
  const root = env.CONTENT_ROOT;
  if (!/^\/(?:[a-z0-9_-]+\/)*$/.test(root) || /^\/(api|poppy)\//.test(root))
    return reject(503);
  const metadata =
    discovery.has(url.pathname) ||
    url.pathname === "/openapi.json" ||
    url.pathname.startsWith("/poppy/skills/");
  const site = !/^\/(?:poppy|api)(?:\/|$)/.test(url.pathname);
  const headers = new Headers(request.headers);
  stripUntrusted(headers);
  if (metadata) {
    if (!["GET", "HEAD"].includes(request.method)) return reject(405);
    // Public documentation is independent of browser credentials and query strings.
    url.search = "";
    try {
      return await env.PAP_GATE.fetch(
        new Request(url, { method: request.method, redirect: "manual" }),
      );
    } catch {
      return reject(503);
    }
  }
  if (site) {
    // Website access is governed by the OIDC gate. Do not copy bearer credentials
    // to EDS or interpret an agent request as a browser login.
    if (
      headers.has("authorization") ||
      headers.has("dpop") ||
      (headers.has("poppy-session") && headers.has("cookie"))
    )
      return reject(400);
    // A visible landing redirect keeps callbacks, canonical page URLs and policy paths intact.
    if (
      root !== "/" &&
      url.pathname === "/" &&
      ["GET", "HEAD"].includes(request.method)
    ) {
      url.pathname = root;
      return new Response(null, {
        status: 302,
        headers: { Location: url.href, "Cache-Control": "no-store" },
      });
    }
    for (const key of [...headers.keys()])
      if (/^(poppy-|signature$|signature-input$|signature-agent$)/i.test(key))
        headers.delete(key);
  } else if (headers.has("cookie")) return reject(400);
  const service = site ? env.SITE_GATE : env.PAP_GATE;
  try {
    // Keep the public target, verb and query intact, including on signed requests.
    const result = await service.fetch(
      new Request(request, { headers, redirect: "manual" }),
    );
    if (site) return result;
    const response = new Response(result.body, result);
    response.headers.set("Cache-Control", "private, no-store");
    return response;
  } catch {
    return reject(503);
  }
}
