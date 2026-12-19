import { z } from "zod";
const name = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/);
const scope = z.string().regex(/^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$/);
const approval = z.strictObject({
  assurance: z.literal("mfa"),
  expiresIn: z.int().min(1).max(900),
  singleUse: z.literal(true),
});
const fact = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.]{0,79}$/);
const condition = z.union([
  z.strictObject({
    fact,
    operator: z.literal("equals"),
    value: z.union([z.boolean(), z.string(), z.int()]),
  }),
  z.strictObject({
    fact,
    operator: z.enum(["lte", "gte"]),
    value: z.int().nonnegative(),
  }),
  z.strictObject({ fact, operator: z.enum(["lte", "gte"]), valueFrom: fact }),
]);
const scoped = { scopes: z.array(scope).min(1) };
const conditional = {
  access: z.literal("conditional"),
  ...scoped,
  conditions: z.array(condition).min(1),
};
const agent = z.union([
  z.strictObject({ access: z.literal("public") }),
  z.strictObject({ access: z.literal("prohibited") }),
  z.strictObject({ access: z.literal("allowed"), ...scoped }),
  z.strictObject({ access: z.literal("approval"), ...scoped, approval }),
  z.strictObject({ ...conditional, onFailure: z.literal("deny") }),
  z.strictObject({
    ...conditional,
    onFailure: z.literal("approval"),
    approval,
  }),
]);
export const operation = z.strictObject({
  id: name,
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z
    .string()
    .regex(
      /^\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\})(?:\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\}))*$/,
    ),
  summary: z.string().trim().min(1).max(200),
  human: z.enum(["public", "authenticated", "mfa", "approval", "prohibited"]),
  ownership: z.enum(["required", "none"]),
  agent,
});
export const schema = z.strictObject({
  id: name,
  version: z.string().regex(/^\d+\.\d+\.\d+$/),
  scopes: z.record(scope, z.string().trim().min(1).max(240)),
  operations: z.array(operation).min(1),
});
export type Service = z.infer<typeof schema>;
export type Operation = z.infer<typeof operation>;
type Agent = Operation["agent"];
type Restrict<A, S extends string> = A extends { scopes: string[] }
  ? Omit<A, "scopes"> & { scopes: [S, ...S[]] }
  : A & { scopes?: never };
export function defineService<S extends Record<string, string>>(input: {
  id: string;
  version: string;
  scopes: S;
  operations: (Omit<Operation, "agent"> & {
    agent: Restrict<Agent, NoInfer<keyof S & string>>;
  })[];
}): Service {
  return schema.parse(input);
}
export const jsonSchema = () =>
  z.toJSONSchema(schema, { target: "draft-2020-12" });
