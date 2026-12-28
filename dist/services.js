// src/services/contract.ts
import { z } from "zod";
var name = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/);
var scope = z.string().regex(/^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$/);
var approval = z.strictObject({
  assurance: z.literal("mfa"),
  expiresIn: z.int().min(1).max(900),
  singleUse: z.literal(true)
});
var fact = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.]{0,79}$/);
var condition = z.union([
  z.strictObject({
    fact,
    operator: z.literal("equals"),
    value: z.union([z.boolean(), z.string(), z.int()])
  }),
  z.strictObject({
    fact,
    operator: z.enum(["lte", "gte"]),
    value: z.int().nonnegative()
  }),
  z.strictObject({ fact, operator: z.enum(["lte", "gte"]), valueFrom: fact })
]);
var scoped = { scopes: z.array(scope).min(1) };
var conditional = {
  access: z.literal("conditional"),
  ...scoped,
  conditions: z.array(condition).min(1)
};
var agent = z.union([
  z.strictObject({ access: z.literal("public") }),
  z.strictObject({ access: z.literal("prohibited") }),
  z.strictObject({ access: z.literal("allowed"), ...scoped }),
  z.strictObject({ access: z.literal("approval"), ...scoped, approval }),
  z.strictObject({ ...conditional, onFailure: z.literal("deny") }),
  z.strictObject({
    ...conditional,
    onFailure: z.literal("approval"),
    approval
  })
]);
var operation = z.strictObject({
  id: name,
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().regex(
    /^\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\})(?:\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\}))*$/
  ),
  summary: z.string().trim().min(1).max(200),
  human: z.enum(["public", "authenticated", "mfa", "approval", "prohibited"]),
  ownership: z.enum(["required", "none"]),
  agent
});
var schema = z.strictObject({
  id: name,
  version: z.string().regex(/^\d+\.\d+\.\d+$/),
  scopes: z.record(scope, z.string().trim().min(1).max(240)),
  operations: z.array(operation).min(1)
});
function defineService(input) {
  return schema.parse(input);
}
var jsonSchema = () => z.toJSONSchema(schema, { target: "draft-2020-12" });

// src/services/registry.ts
function required(op) {
  return "scopes" in op.agent ? op.agent.scopes : [];
}
function prohibited(op, a) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  return op.human === "prohibited" || mode === "prohibited";
}
function authorise(op, a, c) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  if (prohibited(op, a)) return "D02";
  if (a.kind === "agent" && a.token) {
    if (a.proof.client !== a.token.client) return "D03";
    if (c.validToken === "unknown") return "D01";
    if (!c.validToken) return "D03";
  }
  if (mode === "public") return "D04";
  if (a.kind === "guest") return "D05";
  if (a.kind === "agent" && !a.token) return "D06";
  const user = a.kind === "direct" ? a.account : a.token?.account;
  if (!user) return "D07";
  if (op.ownership === "required" && !c.owner) return "D01";
  if (op.ownership === "required" && user !== c.owner) return "D07";
  if (a.kind === "direct") {
    if ((op.human === "mfa" || op.human === "approval") && !a.fresh)
      return "D09";
    return op.human === "approval" ? "D10" : "D11";
  }
  const p = op.agent;
  if (!("scopes" in p) || !p.scopes.every(
    (x) => a.token?.scopes.some((y) => y === x) && c.scopes.includes(x)
  ))
    return "D08";
  if (p.access === "approval") return "D10";
  if (p.access === "allowed") return "D11";
  const read = (key) => c.facts && Object.hasOwn(c.facts, key) ? c.facts[key] : void 0;
  let pass = true;
  for (const test of p.conditions) {
    const x = read(test.fact), y = "valueFrom" in test ? read(test.valueFrom) : test.value;
    if (x === void 0 || y === void 0 || typeof x !== typeof y)
      return "D01";
    if (test.operator === "equals") {
      if (x !== y) pass = false;
    } else {
      if (typeof x !== "number" || typeof y !== "number" || ![x, y].every((n) => Number.isSafeInteger(n) && n >= 0))
        return "D01";
      if (test.operator === "lte" ? x > y : x < y) pass = false;
    }
  }
  return pass ? "D11" : p.onFailure === "deny" ? "D02" : "D10";
}
var segments = (s) => s.slice(1).split("/");
var variable = (x) => x.startsWith("{");
function freeze(value) {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}
function compile(inputs) {
  if (!inputs.length) throw Error("Empty service set");
  const services = freeze(inputs.map((x) => schema.parse(x)));
  const names2 = /* @__PURE__ */ new Set(), ids = /* @__PURE__ */ new Set(), scopes = {};
  const routes = [];
  for (const service of services) {
    if (names2.has(service.id)) throw Error("Duplicate service");
    names2.add(service.id);
    for (const op of service.operations) {
      if (ids.has(op.id)) throw Error("Duplicate operation");
      ids.add(op.id);
      const parts = segments(op.path), params = parts.filter(variable);
      if (new Set(params).size !== params.length || parts[0] === "openapi" || op.path === "/openapi.json")
        throw Error("Reserved path or duplicate parameter");
      if (routes.some(
        (r) => r.op.method === op.method && parts.length === r.parts.length && parts.every(
          (x, i) => variable(x) || variable(r.parts[i]) || x === r.parts[i]
        )
      ))
        throw Error("Ambiguous route");
      if ([op.agent.access, op.human].includes("public") && (op.method !== "GET" || op.ownership !== "none"))
        throw Error("Public operations must be unowned reads");
      if (op.human === "prohibited" && op.agent.access !== "prohibited" || op.agent.access === "public" && op.human !== "public" || op.human === "approval" && op.agent.access !== "approval")
        throw Error("Delegation exceeds human access");
      const needs = required(op);
      if (new Set(needs).size !== needs.length) throw Error("Duplicate scope");
      for (const key of needs) {
        const desc = service.scopes[key];
        if (!desc || scopes[key] && scopes[key] !== desc)
          throw Error("Unknown or conflicting scope " + key);
        scopes[key] = desc;
      }
      routes.push({ parts, service, op });
    }
  }
  function match(method, path) {
    if (!/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(path)) return;
    const values = segments(path);
    for (const { parts, service, op } of routes) {
      if (method === op.method && parts.length === values.length && parts.every((x, i) => variable(x) || x === values[i])) {
        const params = Object.fromEntries(
          parts.flatMap(
            (x, i) => variable(x) ? [[x.slice(1, -1), values[i]]] : []
          )
        );
        return {
          service: service.id,
          version: service.version,
          operation: op,
          params: Object.freeze(params)
        };
      }
    }
    return void 0;
  }
  function documents(origin, issuer, name2) {
    const paths = {};
    for (const { op, parts } of routes) {
      if (op.agent.access === "prohibited") continue;
      const needs = required(op);
      const responses = {
        200: { description: "Policy decision" },
        400: { description: "Invalid session" },
        401: { description: "Account authorisation required" },
        403: { description: "Access denied" },
        503: { description: "Policy unavailable" }
      };
      if ("approval" in op.agent)
        responses[202] = { description: "Customer approval required" };
      (paths[op.path] ??= {})[op.method.toLowerCase()] = {
        operationId: op.id,
        summary: op.summary,
        parameters: parts.filter(variable).map((x) => ({
          name: x.slice(1, -1),
          in: "path",
          required: true,
          schema: { type: "string", pattern: "^[a-zA-Z0-9_-]+$" }
        })),
        security: needs.length ? [{ oauth: needs }] : [],
        responses
      };
    }
    return {
      "/.well-known/poppy.json": {
        protocol_version: "1.0",
        organization: { name: name2, domain: new URL(origin).host },
        auth: { issuer, scopes },
        apis: Object.keys(paths).length ? [
          {
            type: "openapi",
            url: origin + "/openapi.json",
            description: name2 + " operations"
          }
        ] : []
      },
      "/.well-known/oauth-protected-resource": {
        resource: origin,
        authorization_servers: [issuer],
        scopes_supported: Object.keys(scopes)
      },
      "/openapi.json": {
        openapi: "3.1.0",
        info: { title: name2, version: "1.0" },
        servers: [{ url: origin }],
        components: {
          securitySchemes: {
            oauth: {
              type: "openIdConnect",
              openIdConnectUrl: issuer.replace(/\/$/, "") + "/.well-known/openid-configuration"
            }
          }
        },
        paths
      }
    };
  }
  return { services, scopes: Object.freeze(scopes), match, documents };
}

// src/services/examples.ts
var approval2 = { assurance: "mfa", expiresIn: 300, singleUse: true };
var retail = defineService({
  id: "retail",
  version: "1.0.0",
  scopes: {
    "orders:read": "Read your order",
    "orders:cancel": "Request cancellation with customer confirmation"
  },
  operations: [
    {
      id: "products",
      method: "GET",
      path: "/products",
      summary: "Browse products",
      human: "public",
      ownership: "none",
      agent: { access: "public" }
    },
    {
      id: "read",
      method: "GET",
      path: "/orders/{orderId}",
      summary: "Read an order",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["orders:read"] }
    },
    {
      id: "cancel",
      method: "POST",
      path: "/orders/{orderId}/cancel",
      summary: "Request cancellation",
      human: "approval",
      ownership: "required",
      agent: { access: "approval", scopes: ["orders:cancel"], approval: approval2 }
    },
    {
      id: "security",
      method: "GET",
      path: "/account/security",
      summary: "Review security settings",
      human: "mfa",
      ownership: "required",
      agent: { access: "prohibited" }
    }
  ]
});
var banking = defineService({
  id: "banking",
  version: "1.0.0",
  scopes: {
    "accounts:read": "Read account balance",
    "payments:create": "Request payment to an existing payee"
  },
  operations: [
    {
      id: "balance",
      method: "GET",
      path: "/accounts/{accountId}/balance",
      summary: "Read balance",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["accounts:read"] }
    },
    {
      id: "payment",
      method: "POST",
      path: "/accounts/{accountId}/payments",
      summary: "Request payment",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["payments:create"],
        conditions: [
          { fact: "knownPayee", operator: "equals", value: true },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" }
        ],
        onFailure: "deny"
      }
    }
  ]
});
var travel = defineService({
  id: "travel",
  version: "1.0.0",
  scopes: { "bookings:change": "Request a booking change" },
  operations: [
    {
      id: "rebook",
      method: "POST",
      path: "/bookings/{bookingId}/change",
      summary: "Change booking",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["bookings:change"],
        conditions: [
          { fact: "currency", operator: "equals", value: "GBP" },
          { fact: "amountMinor", operator: "lte", value: 1e4 },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" }
        ],
        onFailure: "approval",
        approval: approval2
      }
    }
  ]
});
var examples = [retail, banking, travel];

// src/policy.ts
function decide(entry, a, ctx, approved = false) {
  const decision = authorise(entry, a, ctx);
  return decision === "D10" && approved ? "D11" : decision;
}

// src/services/transaction.ts
function principal(a) {
  if (a.kind === "direct") return ["direct", a.account, a.session];
  if (!a.token) throw Error("Missing authority");
  return [
    "agent",
    a.token.account,
    a.proof.client,
    a.token.grant,
    a.token.version
  ];
}
function binding(p, a) {
  const { operation: operation2, params, service, version } = p.match;
  return JSON.stringify([
    service,
    version,
    operation2.id,
    Object.entries(params).sort(),
    p.id,
    p.resourceVersion,
    p.policyVersion,
    p.detailsDigest,
    // Bind the initial outcome as well as the trusted facts that produced it.
    // Either changing requires a fresh proposal, even if authority increased.
    decide(operation2, a, p.context),
    Object.entries(p.context.facts ?? {}).sort(
      ([x], [y]) => x < y ? -1 : x > y ? 1 : 0
    ),
    principal(a)
  ]);
}
function commitGuard(expected) {
  return (current, a, now, confirmation) => {
    if (!Number.isSafeInteger(now) || current.match.operation.method === "GET" || a.kind === "agent" && !a.token || a.kind === "direct" && !a.session)
      return "refuse";
    if (!expected.endsWith("," + JSON.stringify(principal(a)) + "]"))
      return "refuse";
    if (a.kind === "agent" && a.token.expires <= now || binding(current, a) !== expected)
      return "cancel";
    const op = current.match.operation;
    const decision = decide(op, a, current.context);
    if (decision === "D11") return "commit";
    if (decision !== "D10") return "cancel";
    if (!("approval" in op.agent) || confirmation?.binding !== expected || confirmation.account !== (a.kind === "direct" ? a.account : a.token.account) || confirmation.assurance !== "mfa" || !Number.isSafeInteger(confirmation.confirmedAt) || confirmation.confirmedAt > now)
      return "refuse";
    return now - confirmation.confirmedAt < op.agent.approval.expiresIn ? "commit" : "cancel";
  };
}
function reviewApproval(pending, current, now, account, mfaAt) {
  if (pending.id !== current.id || !Number.isSafeInteger(now)) return "refuse";
  if (!Number.isSafeInteger(pending.expires) || pending.expires <= now)
    return "cancel";
  return commitGuard(pending.expected)(current, pending.actor, now, {
    account,
    assurance: "mfa",
    confirmedAt: mfaAt,
    binding: pending.expected
  });
}
function memoryService(prepare, snapshot, command) {
  const accepted = /* @__PURE__ */ new Set(), cancelled = /* @__PURE__ */ new Set();
  return {
    prepare,
    async commit(id, guard) {
      const s = snapshot(id);
      if (s.current.id !== id || accepted.has(id) || cancelled.has(id))
        throw Error("Commit refused");
      const verdict = guard(s.current, s.actor, s.now, s.confirmation);
      if (verdict === "cancel") cancelled.add(id);
      if (verdict !== "commit") throw Error("Commit refused");
      accepted.add(id);
      return command(s.current);
    }
  };
}

// src/services/openapi.ts
import { z as z2 } from "zod";
var names = ["get", "post", "put", "patch", "delete"];
var doc = z2.object({
  openapi: z2.string().regex(/^3\.1\./),
  info: z2.object({ version: z2.string() }),
  "x-service-id": z2.string(),
  components: z2.object({
    securitySchemes: z2.object({
      oauth: z2.object({
        type: z2.literal("oauth2"),
        flows: z2.strictObject({
          authorizationCode: z2.object({
            scopes: z2.record(z2.string(), z2.string())
          })
        })
      })
    })
  }),
  paths: z2.record(z2.string(), z2.record(z2.string(), z2.unknown()))
});
function fromOpenAPI(input) {
  const d = doc.parse(input);
  const operations = [];
  for (const [path, entry] of Object.entries(d.paths)) {
    for (const [method, value] of Object.entries(entry)) {
      if (method === "parameters") continue;
      if (!names.includes(method))
        throw Error("Unsupported path item " + method);
      const item = z2.object({
        operationId: z2.string(),
        summary: z2.string(),
        security: z2.union([
          z2.tuple([]),
          z2.tuple([z2.strictObject({ oauth: z2.array(z2.string()).min(1) })])
        ]),
        "x-authorisation": z2.strictObject({
          human: z2.string(),
          ownership: z2.string(),
          agent: z2.record(z2.string(), z2.unknown())
        })
      }).parse(value);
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
        agent: { ...ext.agent, ...scopes ? { scopes } : {} }
      });
      operations.push(op);
    }
  }
  const service = {
    id: d["x-service-id"],
    version: d.info.version,
    scopes: d.components.securitySchemes.oauth.flows.authorizationCode.scopes,
    operations
  };
  return compile([service]).services[0];
}
function privateDocument(s, issuer) {
  const paths = {};
  for (const op of s.operations) {
    const scopes = required(op);
    const agent2 = { ...op.agent };
    Reflect.deleteProperty(agent2, "scopes");
    (paths[op.path] ??= {})[op.method.toLowerCase()] = {
      operationId: op.id,
      summary: op.summary,
      security: scopes.length ? [{ oauth: scopes }] : [],
      parameters: Array.from(op.path.matchAll(/\{(\w+)\}/g), (m) => ({
        name: m[1],
        in: "path",
        required: true,
        schema: { type: "string" }
      })),
      "x-authorisation": { human: op.human, ownership: op.ownership, agent: agent2 },
      responses: { default: { description: "Service response" } }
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
              scopes: s.scopes
            }
          }
        }
      }
    },
    paths
  };
}
export {
  authorise,
  banking,
  binding,
  commitGuard,
  compile,
  defineService,
  examples,
  fromOpenAPI,
  jsonSchema,
  memoryService,
  operation,
  privateDocument,
  prohibited,
  required,
  retail,
  reviewApproval,
  schema,
  travel
};
