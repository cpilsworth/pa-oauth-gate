import type { Actor, RuleFor } from "./domain";
import type { Operation as Contract } from "./services/contract";
import { authorise, type Context } from "./services/registry";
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
