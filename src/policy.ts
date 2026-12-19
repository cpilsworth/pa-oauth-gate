import type { Actor, Operation, Scope, UserId, RuleFor } from "./domain";
import { retail } from "./services/examples";
import { authorise, required } from "./services/registry";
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
  const decision = authorise(entry, a, ctx);
  if (op === "cancel" && (decision === "D10" || decision === "D11"))
    return ctx.approved ? "D11" : "D10";
  return decision;
}
