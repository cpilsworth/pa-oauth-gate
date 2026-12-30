import { observeAgent } from "../../src/protocol/negotiation";
import { accountDirectory } from "../../src/accounts";
import { z } from "zod";
import { compile, examples } from "../../src/services";
import { publish, type Publication } from "../../src/publishing/profile";
import { unified, type BrowserEnv, type Authorities } from "../../src/unified";
import type { Scope, UserId } from "../../src/domain";
import snapshot from "../eds/release/private/inputs.json";
export { GateState } from "../../src/state";

// Synthetic inputs only. Replace both lookups for a live integration.
const records = z.object({
  grants: z.array(
    z.object({
      client: z.string(),
      account: z.string(),
      id: z.string(),
      version: z.int(),
      scopes: z.array(z.string()),
      expires: z.int(),
    }),
  ),
  resources: z.array(
    z.object({
      service: z.string(),
      operation: z.string(),
      params: z.record(z.string(), z.string()),
      owner: z.string(),
      facts: z
        .record(z.string(), z.union([z.string(), z.number(), z.boolean()]))
        .default({}),
    }),
  ),
});
interface Env extends BrowserEnv {
  // Deployment overrides for the reviewed profile's public origin and issuer.
  SITE_ORIGIN?: string;
  OIDC_ISSUER?: string;
  // Former public origin. Its page visits redirect to SITE_ORIGIN.
  PREVIOUS_ORIGIN?: string;
  AGENT_CLIENT: string;
  AGENT_JWKS: string;
  ISSUER_JWKS: string;
  DEMO_RECORDS?: string;
  RETAIL_DEMO?: string;
  ACCOUNT_LINKS?: string;
  // X-Robots-Tag for every response except /robots.txt, e.g. "noindex, nofollow".
  ROBOTS_TAG?: string;
}
async function authorities(env: Env): Promise<Authorities> {
  if (
    env.COMMERCE_ORDERS === "true" &&
    (!env.ACCOUNT_LINKS || env.RETAIL_DEMO === "true" || !env.COMMERCE_GRAPHQL)
  )
    throw Error(
      "Commerce orders require a customer directory and exclusive order source",
    );
  const data =
    env.COMMERCE_ORDERS === "true"
      ? { grants: [], resources: [] }
      : records.parse(
          JSON.parse(env.DEMO_RECORDS ?? '{"grants":[],"resources":[]}'),
        );
  let demo: Authorities["demo"];
  if (env.RETAIL_DEMO === "true") {
    const rows = data.resources.filter((r) => r.service === "retail");
    const get = (id: string) => rows.find((r) => r.operation === id);
    if (
      !env.ACCOUNT_LINKS ||
      rows.length !== 3 ||
      !["read", "cancel", "security"].every((id) => {
        const r = get(id);
        return (
          r?.owner === "C1" &&
          (id === "security"
            ? Object.keys(r.params).length === 0
            : r.params.orderId === "O42" && Object.keys(r.params).length === 1)
        );
      })
    )
      throw Error(
        "Demo requires a linked customer and a consistent O42 fixture",
      );
    const grants = data.grants.filter((g) => g.client === env.AGENT_CLIENT);
    if (
      new Set(grants.map((g) => JSON.stringify([g.account, g.id, g.version])))
        .size !== grants.length
    )
      throw Error("Ambiguous demo grant");
    const policy = JSON.stringify([
      env.ACCOUNT_LINKS,
      env.AGENT_CLIENT,
      env.CLIENT_ID,
      rows,
      examples.find((s) => s.id === "retail"),
    ]);
    const hash = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(policy),
    );
    demo = {
      grants,
      facts: get("cancel")!.facts,
      policyVersion: Array.from(new Uint8Array(hash), (b) =>
        b.toString(16).padStart(2, "0"),
      ).join(""),
    };
  }
  return {
    ...(demo ? { demo } : {}),
    ...(env.ACCOUNT_LINKS !== undefined
      ? {
          account: accountDirectory(JSON.parse(env.ACCOUNT_LINKS), {
            singleBrowserOwner: true,
          }),
        }
      : {}),
    client: env.AGENT_CLIENT,
    agentKeys: JSON.parse(env.AGENT_JWKS),
    issuerKeys: JSON.parse(env.ISSUER_JWKS),
    async active(t) {
      const grant = data.grants.find(
        (g) =>
          g.id === t.grant &&
          g.client === t.client &&
          g.account === t.account &&
          g.version === t.version &&
          g.expires > Math.floor(Date.now() / 1000),
      );
      return grant ? (grant.scopes as Scope[]) : null;
    },
    async orderIds(account) {
      return data.resources.flatMap((row) =>
        row.service === "retail" &&
        row.operation === "read" &&
        row.owner === account &&
        row.params.orderId &&
        Object.keys(row.params).length === 1
          ? [row.params.orderId]
          : [],
      );
    },
    async resolve(m) {
      const row = data.resources.find(
        (r) =>
          r.service === m.service &&
          r.operation === m.operation.id &&
          Object.keys(r.params).length === Object.keys(m.params).length &&
          Object.entries(m.params).every(
            ([k, v]) => Object.hasOwn(r.params, k) && r.params[k] === v,
          ),
      );
      return row ? { owner: row.owner as UserId, facts: row.facts } : null;
    },
  };
}
// Sign-in callbacks, APIs and protocol metadata are bound to one origin, so they
// never redirect. The redirect is temporary so that a rollback works.
function movedPage(request: Request, env: Env): Response | null {
  const url = new URL(request.url);
  if (
    !env.SITE_ORIGIN ||
    env.SITE_ORIGIN === env.PREVIOUS_ORIGIN ||
    url.origin !== env.PREVIOUS_ORIGIN ||
    !["GET", "HEAD"].includes(request.method) ||
    /^\/(?:(?:api|poppy|\.auth|\.well-known)(?:\/|$)|openapi\.json$)/.test(
      url.pathname,
    )
  )
    return null;
  return new Response(null, {
    status: 302,
    headers: {
      location: env.SITE_ORIGIN + url.pathname + url.search,
      "cache-control": "no-store",
    },
  });
}
let current: Publication | undefined;
export default {
  async fetch(request: Request, env: Env) {
    const response =
      movedPage(request, env) ??
      (await observeAgent(request, env, async (trace) => {
        try {
          current ??= await publish(
            {
              ...snapshot.profile,
              ...(env.SITE_ORIGIN ? { site: env.SITE_ORIGIN } : {}),
              ...(env.OIDC_ISSUER ? { issuer: env.OIDC_ISSUER } : {}),
            },
            snapshot.sheet,
            compile(examples),
          );
          trace?.published(current, request);
          return await unified(
            current,
            env,
            await authorities(env),
          )(request, trace);
        } catch {
          return Response.json(
            { error: "unavailable" },
            { status: 503, headers: { "cache-control": "no-store" } },
          );
        }
      }));
    // EDS owns /robots.txt, so it passes through unchanged.
    if (!env.ROBOTS_TAG || new URL(request.url).pathname === "/robots.txt")
      return response;
    const tagged = new Response(response.body, response);
    tagged.headers.set("x-robots-tag", env.ROBOTS_TAG);
    return tagged;
  },
};
