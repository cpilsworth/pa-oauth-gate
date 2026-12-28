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
function principal(a: Principal) {
  if (a.kind === "direct") return ["direct", a.account, a.session];
  if (!a.token) throw Error("Missing authority");
  return [
    "agent",
    a.token.account,
    a.proof.client,
    a.token.grant,
    a.token.version,
  ];
}
export function binding(p: Prepared, a: Principal) {
  const { operation, params, service, version } = p.match;
  return JSON.stringify([
    service,
    version,
    operation.id,
    Object.entries(params).sort(),
    p.id,
    p.resourceVersion,
    p.policyVersion,
    p.detailsDigest,
    // Bind the initial outcome as well as the trusted facts that produced it.
    // Either changing requires a fresh proposal, even if authority increased.
    decide(operation, a, p.context),
    Object.entries(p.context.facts ?? {}).sort(([x], [y]) =>
      x < y ? -1 : x > y ? 1 : 0,
    ),
    principal(a),
  ]);
}
export interface Confirmation {
  binding: string;
  account: UserId;
  assurance: "mfa";
  confirmedAt: number;
}
// commit: every check passes. cancel: the approval expired, its details changed
// or the decision failed (T04/T06); it must never commit later. refuse: not this
// principal's approval, or not confirmed yet; nothing changes.
export type Verdict = "commit" | "cancel" | "refuse";
export type Guard = (
  current: Prepared,
  actor: Principal,
  now: number,
  confirmation?: Confirmation,
) => Verdict;
export interface BusinessService<Input, Result> {
  prepare(input: Input, actor: Principal): Promise<Prepared>;
  // Service must lock current facts, grant and approval, conditionally consume
  // the ID and record a cancel verdict durably so the approval cannot revive.
  commit(id: string, guard: Guard): Promise<Result>;
}
export function commitGuard(expected: string): Guard {
  return (current, a, now, confirmation) => {
    if (
      !Number.isSafeInteger(now) ||
      current.match.operation.method === "GET" ||
      (a.kind === "agent" && !a.token) ||
      (a.kind === "direct" && !a.session)
    )
      return "refuse";
    // Principals are unique per session and grant version, so a binding for
    // another principal can never match: refuse without touching the approval.
    if (!expected.endsWith("," + JSON.stringify(principal(a)) + "]"))
      return "refuse";
    if (
      (a.kind === "agent" && a.token!.expires <= now) ||
      binding(current, a) !== expected
    )
      return "cancel";
    const op = current.match.operation;
    const decision = decide(op, a, current.context);
    if (decision === "D11") return "commit";
    if (decision !== "D10") return "cancel";
    if (
      !("approval" in op.agent) ||
      confirmation?.binding !== expected ||
      confirmation.account !==
        (a.kind === "direct" ? a.account : a.token!.account) ||
      confirmation.assurance !== "mfa" ||
      !Number.isSafeInteger(confirmation.confirmedAt) ||
      confirmation.confirmedAt > now
    )
      return "refuse";
    return now - confirmation.confirmedAt < op.agent.approval.expiresIn
      ? "commit"
      : "cancel";
  };
}

// The host supplies the current snapshot while holding its transaction lock.
// A commit verdict still requires the store to conditionally claim this ID.
export interface Approval {
  id: string;
  expected: string;
  actor: Principal;
  expires: number;
}

export function reviewApproval(
  pending: Approval,
  current: Prepared,
  now: number,
  account: UserId,
  mfaAt: number,
): Verdict {
  if (pending.id !== current.id || !Number.isSafeInteger(now)) return "refuse";
  if (!Number.isSafeInteger(pending.expires) || pending.expires <= now)
    return "cancel";
  return commitGuard(pending.expected)(current, pending.actor, now, {
    account,
    assurance: "mfa",
    confirmedAt: mfaAt,
    binding: pending.expected,
  });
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
  const accepted = new Set<string>(),
    cancelled = new Set<string>();
  return {
    prepare,
    async commit(id, guard) {
      const s = snapshot(id);
      if (s.current.id !== id || accepted.has(id) || cancelled.has(id))
        throw Error("Commit refused");
      const verdict = guard(s.current, s.actor, s.now, s.confirmation);
      if (verdict === "cancel") cancelled.add(id);
      if (verdict !== "commit") throw Error("Commit refused");
      accepted.add(id);
      return command(s.current);
    },
  };
}
