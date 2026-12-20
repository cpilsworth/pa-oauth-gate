import { observeAgent } from "../../src/protocol/negotiation";
import { accountDirectory } from "../../src/accounts";
import { z } from "zod";
import { compile, examples } from "../../src/services";
import { publish, type Publication } from "../../src/publishing/profile";
import { unified, type BrowserEnv, type Authorities } from "../../src/unified";
import type { Scope, UserId } from "../../src/domain";
import snapshot from "../eds/release/private/inputs.json";
export { GateState } from "../../src/state";

// Reference decisions only. Replace the two lookups with authoritative business data.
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
  AGENT_CLIENT: string;
  AGENT_JWKS: string;
  ISSUER_JWKS: string;
  DEMO_RECORDS?: string;
  ACCOUNT_LINKS?: string;
}
function authorities(env: Env): Authorities {
  const data = records.parse(
    JSON.parse(env.DEMO_RECORDS ?? '{"grants":[],"resources":[]}'),
  );
  return {
    ...(env.ACCOUNT_LINKS !== undefined
      ? { account: accountDirectory(JSON.parse(env.ACCOUNT_LINKS)) }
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
let current: Publication | undefined;
export default {
  async fetch(request: Request, env: Env) {
    return observeAgent(request, env, async (trace) => {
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
        return await unified(current, env, authorities(env))(request, trace);
      } catch {
        return Response.json(
          { error: "unavailable" },
          { status: 503, headers: { "cache-control": "no-store" } },
        );
      }
    });
  },
};
