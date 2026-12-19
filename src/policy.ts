import type { Actor, Operation, Scope, UserId, RuleFor } from "./domain";
import { retail } from "./services/examples";
import type { Operation as Contract } from "./services/contract";
import { authorise, required, type Context } from "./services/registry";
const operations = new Map(retail.operations.map((op) => [op.id, op]));
export const policy = Object.freeze(
  Object.fromEntries([
    ...retail.operations.map((op) => [op.id, required(op)[0] ?? null]),
    ["unknown", null],
  ]),
);
// available = false: the grant authority and resource facts cannot be read.
export function evaluate(
  a: Actor,
  op: Operation,
  ctx: {
    owner: UserId;
    validToken: boolean;
    scopes: readonly Scope[];
    approved: boolean;
  },
  available = true,
): RuleFor<"D"> {
  const entry = operations.get(op);
  if (!entry) return "D02";
  const context: Context = available
    ? ctx
    : { scopes: ctx.scopes, validToken: "unknown" };
  return decide(entry, a, context, ctx.approved);
}
// A matching, live approval satisfies the confirmation that D10 asks for.
export function decide(
  entry: Contract,
  a: Actor,
  ctx: Context,
  approved = false,
): RuleFor<"D"> {
  const decision = authorise(entry, a, ctx);
  return decision === "D10" && approved ? "D11" : decision;
}
