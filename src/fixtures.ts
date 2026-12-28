// Synthetic evidence only. Never use this adapter to validate external credentials.
import type {
  UserId,
  ClientId,
  OperationId,
  Proof,
  Token,
  State,
  GrantId,
} from "./domain";
export const order = "O42";
export const owner = "C1" as UserId,
  other = "C2" as UserId,
  client = "P1" as ClientId,
  operation = "cancel-O42-1" as OperationId;
export const grant = (s: State) => ("grant-" + s.v) as GrantId;
export const proof = (s: State) =>
  ({ client, pairwise: "pair-C1", session: "S" + s.sid }) as Proof;
export const issue = (s: State, account = owner) =>
  ({
    account,
    client,
    grant: grant(s),
    version: s.v,
    expires: s.n + 15,
    scopes: s.wide ? ["orders:read", "orders:cancel"] : ["orders:read"],
  }) as unknown as Token;
