import { z } from "zod";
import { compile, required } from "./registry";
import { schema, type Service, type Operation } from "./contract";
const names = ["get", "post", "put", "patch", "delete"];
const doc = z.object({
  openapi: z.string().regex(/^3\.1\./),
  info: z.object({ version: z.string() }),
  "x-service-id": z.string(),
  components: z.object({
    securitySchemes: z.object({
      oauth: z.object({
        type: z.literal("oauth2"),
        flows: z.strictObject({
          authorizationCode: z.object({
            scopes: z.record(z.string(), z.string()),
          }),
        }),
      }),
    }),
  }),
  paths: z.record(z.string(), z.record(z.string(), z.unknown())),
});
// Private service profile. A single OAuth security requirement means all listed scopes.
export function fromOpenAPI(input: unknown): Service {
  const d = doc.parse(input);
  const operations: Operation[] = [];
  for (const [path, entry] of Object.entries(d.paths)) {
    for (const [method, value] of Object.entries(entry)) {
      if (method === "parameters") continue;
      if (!names.includes(method))
        throw Error("Unsupported path item " + method);
      const item = z
        .object({
          operationId: z.string(),
          summary: z.string(),
          security: z.union([
            z.tuple([]),
            z.tuple([z.strictObject({ oauth: z.array(z.string()).min(1) })]),
          ]),
          "x-authorisation": z.strictObject({
            human: z.string(),
            ownership: z.string(),
            agent: z.record(z.string(), z.unknown()),
          }),
        })
        .parse(value);
      const ext = item["x-authorisation"];
      if ("scopes" in ext.agent)
        throw Error("Use operation security to declare scopes");
      const scopes = item.security[0]?.oauth;
      const op = schema.shape.operations.element.parse({
        method: method.toUpperCase(),
        path,
        id: item.operationId,
        summary: item.summary,
        human: ext.human,
        ownership: ext.ownership,
        agent: { ...ext.agent, ...(scopes ? { scopes } : {}) },
      });
      operations.push(op);
    }
  }
  const service = {
    id: d["x-service-id"],
    version: d.info.version,
    scopes: d.components.securitySchemes.oauth.flows.authorizationCode.scopes,
    operations,
  };
  return compile([service]).services[0]!;
}
export function privateDocument(s: Service, issuer: string) {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const op of s.operations) {
    const scopes = required(op);
    const agent = { ...op.agent };
    Reflect.deleteProperty(agent, "scopes");
    (paths[op.path] ??= {})[op.method.toLowerCase()] = {
      operationId: op.id,
      summary: op.summary,
      security: scopes.length ? [{ oauth: scopes }] : [],
      parameters: Array.from(op.path.matchAll(/\{(\w+)\}/g), (m) => ({
        name: m[1],
        in: "path",
        required: true,
        schema: { type: "string" },
      })),
      "x-authorisation": { human: op.human, ownership: op.ownership, agent },
      responses: { default: { description: "Service response" } },
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: s.id, version: s.version },
    "x-service-id": s.id,
    components: {
      securitySchemes: {
        oauth: {
          type: "oauth2",
          flows: {
            authorizationCode: {
              authorizationUrl: issuer + "/authorize",
              tokenUrl: issuer + "/token",
              scopes: s.scopes,
            },
          },
        },
      },
    },
    paths,
  };
}
