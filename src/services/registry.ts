import { schema, type Operation, type Service } from "./contract";
import type { Actor, RuleFor, UserId } from "../domain";
export type Facts = Readonly<Record<string, string | number | boolean>>;
export interface Context {
  owner?: UserId;
  // "unknown": the grant authority could not be reached to check the token.
  validToken: boolean | "unknown";
  scopes: readonly string[];
  facts?: Facts;
}
export interface Match {
  service: string;
  version: string;
  operation: Operation;
  params: Readonly<Record<string, string>>;
}
export function required(op: Operation) {
  return "scopes" in op.agent ? op.agent.scopes : [];
}
// D02: the operation is closed to this caller's channel.
export function prohibited(op: Operation, a: Actor) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  return op.human === "prohibited" || mode === "prohibited";
}
// Rules are checked in catalogue order. D01 applies only where the decision
// needs a dependency that is unavailable: token validity or trusted facts.
export function authorise(op: Operation, a: Actor, c: Context): RuleFor<"D"> {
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
  if (
    !("scopes" in p) ||
    !p.scopes.every(
      (x) => a.token?.scopes.some((y) => y === x) && c.scopes.includes(x),
    )
  )
    return "D08";
  if (p.access === "approval") return "D10";
  if (p.access === "allowed") return "D11";
  const read = (key: string) =>
    c.facts && Object.hasOwn(c.facts, key) ? c.facts[key] : undefined;
  let pass = true;
  for (const test of p.conditions) {
    const x = read(test.fact),
      y = "valueFrom" in test ? read(test.valueFrom) : test.value;
    if (x === undefined || y === undefined || typeof x !== typeof y)
      return "D01";
    if (test.operator === "equals") {
      if (x !== y) pass = false;
    } else {
      if (
        typeof x !== "number" ||
        typeof y !== "number" ||
        ![x, y].every((n) => Number.isSafeInteger(n) && n >= 0)
      )
        return "D01";
      if (test.operator === "lte" ? x > y : x < y) pass = false;
    }
  }
  return pass ? "D11" : p.onFailure === "deny" ? "D02" : "D10";
}
const segments = (s: string) => s.slice(1).split("/");
const variable = (x: string) => x.startsWith("{");
function freeze<T>(value: T): T {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) freeze(v);
    Object.freeze(value);
  }
  return value;
}
export function compile(inputs: readonly unknown[]) {
  if (!inputs.length) throw Error("Empty service set");
  const services = freeze(inputs.map((x) => schema.parse(x)));
  const names = new Set<string>(),
    ids = new Set<string>(),
    scopes: Record<string, string> = {};
  const routes: { parts: string[]; op: Operation; service: Service }[] = [];
  for (const service of services) {
    if (names.has(service.id)) throw Error("Duplicate service");
    names.add(service.id);
    for (const op of service.operations) {
      if (ids.has(op.id)) throw Error("Duplicate operation");
      ids.add(op.id);
      const parts = segments(op.path),
        params = parts.filter(variable);
      if (
        new Set(params).size !== params.length ||
        parts[0] === "openapi" ||
        op.path === "/openapi.json"
      )
        throw Error("Reserved path or duplicate parameter");
      if (
        routes.some(
          (r) =>
            r.op.method === op.method &&
            parts.length === r.parts.length &&
            parts.every(
              (x, i) =>
                variable(x) || variable(r.parts[i]!) || x === r.parts[i],
            ),
        )
      )
        throw Error("Ambiguous route");
      if (
        [op.agent.access, op.human].includes("public") &&
        (op.method !== "GET" || op.ownership !== "none")
      )
        throw Error("Public operations must be unowned reads");
      if (
        (op.human === "prohibited" && op.agent.access !== "prohibited") ||
        (op.agent.access === "public" && op.human !== "public") ||
        (op.human === "approval" && op.agent.access !== "approval")
      )
        throw Error("Delegation exceeds human access");
      const needs = required(op);
      if (new Set(needs).size !== needs.length) throw Error("Duplicate scope");
      for (const key of needs) {
        const desc = service.scopes[key];
        if (!desc || (scopes[key] && scopes[key] !== desc))
          throw Error("Unknown or conflicting scope " + key);
        scopes[key] = desc;
      }
      routes.push({ parts, service, op });
    }
  }
  function match(method: string, path: string): Match | undefined {
    if (!/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(path)) return;
    const values = segments(path);
    for (const { parts, service, op } of routes) {
      if (
        method === op.method &&
        parts.length === values.length &&
        parts.every((x, i) => variable(x) || x === values[i])
      ) {
        const params = Object.fromEntries(
          parts.flatMap((x, i) =>
            variable(x) ? [[x.slice(1, -1), values[i]!]] : [],
          ),
        );
        return {
          service: service.id,
          version: service.version,
          operation: op,
          params: Object.freeze(params),
        };
      }
    }
    return undefined;
  }
  function documents(origin: string, issuer: string, name: string) {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const { op, parts } of routes) {
      if (op.agent.access === "prohibited") continue;
      const needs = required(op);
      const responses: Record<number, unknown> = {
        200: { description: "Policy decision" },
        400: { description: "Invalid session" },
        401: { description: "Account authorisation required" },
        403: { description: "Access denied" },
        503: { description: "Policy unavailable" },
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
          schema: { type: "string", pattern: "^[a-zA-Z0-9_-]+$" },
        })),
        security: needs.length ? [{ oauth: needs }] : [],
        responses,
      };
    }
    return {
      "/.well-known/poppy.json": {
        protocol_version: "1.0",
        organization: { name, domain: new URL(origin).host },
        auth: { issuer, scopes },
        apis: Object.keys(paths).length
          ? [
              {
                type: "openapi",
                url: origin + "/openapi.json",
                description: name + " operations",
              },
            ]
          : [],
      },
      "/.well-known/oauth-protected-resource": {
        resource: origin,
        authorization_servers: [issuer],
        scopes_supported: Object.keys(scopes),
      },
      "/openapi.json": {
        openapi: "3.1.0",
        info: { title: name, version: "1.0" },
        servers: [{ url: origin }],
        components: {
          securitySchemes: {
            oauth: {
              type: "openIdConnect",
              openIdConnectUrl:
                issuer.replace(/\/$/, "") + "/.well-known/openid-configuration",
            },
          },
        },
        paths,
      },
    };
  }
  return { services, scopes: Object.freeze(scopes), match, documents };
}
export type Registry = ReturnType<typeof compile>;
