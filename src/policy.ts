import type { Actor, Operation, Scope, UserId, RuleFor } from "./domain";
export const policy = {
  read: "orders:read",
  cancel: "orders:cancel",
  security: null,
  products: null,
  unknown: null,
} as const satisfies Record<Operation, Scope | null>;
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
  if (
    !Object.hasOwn(policy, op) ||
    op === "unknown" ||
    (a.kind === "agent" && op === "security")
  )
    return "D02";
  if (
    a.kind === "agent" &&
    a.token &&
    (!ctx.validToken || a.token.client !== a.proof.client)
  )
    return "D03";
  if (op === "products") return "D04";
  if (a.kind === "guest") return "D05";
  if (a.kind === "agent") {
    if (!a.token) return "D06";
    if (a.token.account !== ctx.owner) return "D07";
    const need = policy[op];
    if (!need || !a.token.scopes.includes(need) || !ctx.scopes.includes(need))
      return "D08";
  } else {
    if (a.account !== ctx.owner) return "D07";
    if (op !== "read" && !a.fresh) return "D09";
  }
  if (op === "cancel" && !ctx.approved) return "D10";
  return "D11";
}
