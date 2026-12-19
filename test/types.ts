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
