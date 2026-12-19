import { target, advance, initial } from "../src/engine";
import type { AgentUserId, UserId, Token, Actor } from "../src/domain";
declare const pair: AgentUserId;
// @ts-expect-error Pairwise PAP subject cannot identify a company account.
const account: UserId = pair;
// @ts-expect-error Refresh requires Live or Extending.
target("G", "Closed", "G07");
// @ts-expect-error A login rule cannot approve a transaction.
target("T", "Waiting", "H02");
// @ts-expect-error Unverified text is not verified evidence.
const token: Token = "raw";
// @ts-expect-error An agent needs a proof.
const actor: Actor = { kind: "agent", token: null };
// @ts-expect-error Unknown events are excluded.
advance(initial(), "bypass");
target("G", "Live", "G07");
import { defineService } from "../src/services";
const service = {
  id: "sample",
  version: "1.0.0",
  scopes: { "orders:read": "Read orders" },
};
const item = {
  method: "GET",
  path: "/orders",
  summary: "List",
  id: "list",
  human: "authenticated",
  ownership: "required",
} as const;
defineService({
  ...service,
  operations: [
    // @ts-expect-error The operation requests an undeclared scope.
    { ...item, agent: { access: "allowed", scopes: ["orders:write"] } },
  ],
});
defineService({
  ...service,
  operations: [
    // @ts-expect-error A prohibited operation cannot grant scopes.
    { ...item, agent: { access: "prohibited", scopes: ["orders:read"] } },
  ],
});
defineService({
  ...service,
  operations: [
    // @ts-expect-error Approval requires an explicit confirmation policy.
    { ...item, agent: { access: "approval", scopes: ["orders:read"] } },
  ],
});
