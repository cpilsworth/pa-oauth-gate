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
// The order FSM adds its own confirmation state for both channels.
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
  if (!available) return "D01";
  const entry = operations.get(op);
  if (!entry) return "D02";
  return decide("retail", entry, a, ctx, ctx.approved);
}
export function decide(
  service: string,
  entry: Contract,
  a: Actor,
  ctx: Context,
  approved = false,
): RuleFor<"D"> {
  const decision = authorise(entry, a, ctx);
  if (
    service === "retail" &&
    entry.id === "cancel" &&
    (decision === "D10" || decision === "D11")
  )
    return approved ? "D11" : "D10";
  return decision;
}
