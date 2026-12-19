import type { Actor, UserId } from "../domain";
import { decide } from "../policy";
import { type Match, type Context } from "./registry";
export interface Prepared {
  readonly id: string;
  readonly resourceVersion: string;
  readonly policyVersion: string;
  readonly detailsDigest: string;
  readonly match: Match;
  readonly context: Context;
}
type Principal = Exclude<Actor, { kind: "guest" }>;
export function binding(p: Prepared, a: Principal) {
  const { operation, params, service, version } = p.match;
  if (a.kind === "agent" && !a.token) throw Error("Missing authority");
  return JSON.stringify([
    service,
    version,
    operation.id,
    Object.entries(params).sort(),
    p.id,
    p.resourceVersion,
    p.policyVersion,
    p.detailsDigest,
    a.kind === "direct"
      ? ["direct", a.account, a.session]
      : [
          "agent",
          a.token!.account,
          a.proof.client,
          a.token!.grant,
          a.token!.version,
        ],
  ]);
}
export interface Confirmation {
  binding: string;
  account: UserId;
  assurance: "mfa";
  confirmedAt: number;
}
export interface BusinessService<Input, Result> {
  prepare(input: Input, actor: Principal): Promise<Prepared>;
  // Service must lock current facts, grant and approval and conditionally consume the ID.
  commit(
    id: string,
    guard: (
      current: Prepared,
      actor: Principal,
      now: number,
      confirmation?: Confirmation,
    ) => boolean,
  ): Promise<Result>;
}
export function commitGuard(expected: string) {
  return (
    current: Prepared,
    a: Principal,
    now: number,
    confirmation?: Confirmation,
  ) => {
    if (
      !Number.isSafeInteger(now) ||
      current.match.operation.method === "GET" ||
      (a.kind === "agent" && (!a.token || a.token.expires <= now))
    )
      return false;
    if (binding(current, a) !== expected) return false;
    const op = current.match.operation;
    const decision = decide(current.match.service, op, a, current.context);
    if (decision === "D11") return true;
    return (
      decision === "D10" &&
      (a.kind === "direct" ? !!a.session && a.fresh : !!a.token) &&
      "approval" in op.agent &&
      confirmation?.binding === expected &&
      confirmation.account ===
        (a.kind === "direct" ? a.account : a.token!.account) &&
      confirmation.assurance === "mfa" &&
      Number.isSafeInteger(confirmation.confirmedAt) &&
      confirmation.confirmedAt <= now &&
      now - confirmation.confirmedAt < op.agent.approval.expiresIn
    );
  };
}

// Single-process example. The application supplies trusted state and a synchronous
// command constructor. A durable implementation needs a conditional write/outbox.
export function memoryService<Input, Command>(
  prepare: (input: Input, actor: Principal) => Promise<Prepared>,
  snapshot: (id: string) => {
    current: Prepared;
    actor: Principal;
    now: number;
    confirmation?: Confirmation;
  },
  command: (current: Prepared) => Command,
): BusinessService<Input, Command> {
  const accepted = new Set<string>();
  return {
    prepare,
    async commit(id, guard) {
      const s = snapshot(id);
      if (
        s.current.id !== id ||
        accepted.has(id) ||
        !guard(s.current, s.actor, s.now, s.confirmation)
      )
        throw Error("Commit refused");
      accepted.add(id);
      return command(s.current);
    },
  };
}
