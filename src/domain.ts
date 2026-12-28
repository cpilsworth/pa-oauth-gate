import { model } from "./catalogue";
import type { Action } from "./events";
declare const brand: unique symbol;
type Id<K extends string> = string & { readonly [brand]: K };
export type UserId = Id<"account">;
export type AgentUserId = Id<"pairwise">;
export type ClientId = Id<"client">;
export type SessionId = Id<"session">;
export type GrantId = Id<"grant">;
export type OperationId = Id<"operation">;
export type Scope = `${string}:${string}`;
declare const verified: unique symbol;
export type Proof = Readonly<{
  [verified]: true;
  client: ClientId;
  pairwise: AgentUserId;
  session: SessionId;
}>;
export type Token = Readonly<{
  [verified]: true;
  account: UserId;
  client: ClientId;
  grant: GrantId;
  version: number;
  expires: number;
  scopes: readonly Scope[];
}>;
export type Actor =
  | { kind: "guest" }
  | { kind: "direct"; account: UserId; fresh: boolean; session?: string }
  | { kind: "agent"; proof: Proof; token: Token | null };
export type Operation = "products" | "read" | "cancel" | "security" | "unknown";
export type Binding = Readonly<
  {
    account: UserId;
    operation: OperationId;
    order: string;
    policy: number;
    details: number;
    expires: number;
  } & (
    | { kind: "direct"; login: number }
    | { kind: "agent"; client: ClientId; version: number; grant: GrantId }
  )
>;
export type Effect =
  | { kind: "commit"; operation: OperationId }
  | { kind: "reconcile"; operation: OperationId }
  | { kind: "decision"; rule: RuleFor<"D"> }
  | { kind: "transition"; rule: RuleId };
type Machine = (typeof model.machines)[number];
export type Key = Machine["id"];
type Row<K extends Key> = Extract<Machine, { id: K }>["transitions"][number];
export type RuleFor<K extends Key> = Row<K>["id"];
export type RuleId = RuleFor<Key>;
export type Control<K extends Key> =
  Exclude<Row<K>["target"], "="> | Row<K>["sources"][number];
export type AllowedRule<K extends Key, S extends Control<K>> =
  Row<K> extends infer R
    ? R extends { sources: readonly string[]; id: string }
      ? S extends R["sources"][number]
        ? R["id"]
        : never
      : never
    : never;
export type State = { [K in Key]: Control<K> } & {
  revision: number;
  attempt: number;
  login: number;
  n: number;
  mfa: number;
  sid: number;
  ended: boolean;
  pinned: UserId | null;
  v: number;
  wide: boolean;
  until: number;
  send: boolean;
  token: Token | null;
  binding: Binding | null;
  limit: number;
  details: number;
  policy: number;
  commits: number;
  a: string;
  b: string;
  subject: string;
  ids: RuleId[];
  moves: [RuleId, string, string][];
  effects: Effect[];
  note: string;
  event: Action | null;
};
export type Event = Readonly<{
  type: Action;
  expectedRevision: number;
  attempt: number;
}>;
