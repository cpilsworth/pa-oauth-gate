import type { Actor, UserId } from "../domain";
import { decide } from "../policy";
import type { Storage } from "../state";
import type { Facts, Match } from "./registry";
import { binding, commitGuard, type Prepared } from "./transaction";

// Deliberately one synthetic order. Its owner and the configured grants are
// validated at the Worker boundary. No external fulfilment or refresh tokens.
export interface DemoGrant {
  client: string;
  account: string;
  id: string;
  version: number;
  scopes: string[];
  expires: number;
}
export interface DemoConfig {
  grants: DemoGrant[];
  facts: Facts;
  policyVersion: string;
}
type Principal = Exclude<Actor, { kind: "guest" }>;
export type Action =
  | { kind: "read" }
  | { kind: "list" }
  | { kind: "propose"; reason: string }
  | { kind: "approve" | "deny"; id: string }
  | { kind: "revoke"; id: string; version: number };
export interface RetailRequest extends DemoConfig {
  actor: Principal;
  cancel: Match;
  action: Action;
  sessionExpiry?: number;
  mfaAt?: number;
}
interface Pending {
  id: string;
  expires: number;
  actor: Principal;
  reason: string;
  expected: string;
}
type Sql = Storage["sql"];
export function retailSchema(sql: Sql) {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS demo_pending(id TEXT PRIMARY KEY, principal TEXT UNIQUE, expires INTEGER, record TEXT)",
  );
  sql.exec(
    "CREATE TABLE IF NOT EXISTS demo_cancelled(order_id TEXT PRIMARY KEY, receipt TEXT, cancelled_at INTEGER)",
  );
  sql.exec("CREATE TABLE IF NOT EXISTS demo_revoked(k TEXT PRIMARY KEY)");
}
const key = (g: DemoGrant) =>
  JSON.stringify([g.account, g.client, g.id, g.version]);
export function revoked(sql: Sql, g: DemoGrant) {
  return (
    [...sql.exec("SELECT k FROM demo_revoked WHERE k=?", key(g))].length > 0
  );
}
const failure = (status: number, error: string) => ({
  status,
  body: { error },
});
const success = (data: object) => ({
  status: 200,
  body: { rule: "D11", decision: "allow", ...data },
});

// GateState runs the entire function inside one synchronous SQLite transaction.
// No I/O between the grant check, confirmation consumption and order update.
export function retailTransaction(sql: Sql, req: RetailRequest, now: number) {
  const { actor, action, cancel } = req;
  const owner = "C1" as UserId;
  const account =
    actor.kind === "direct" ? actor.account : actor.token?.account;
  if (
    account !== owner ||
    cancel.service !== "retail" ||
    cancel.operation.id !== "cancel" ||
    cancel.params.orderId !== "O42" ||
    cancel.operation.agent.access !== "approval"
  )
    return failure(403, "forbidden");
  if (actor.kind === "direct") {
    if (
      !actor.session ||
      !req.sessionExpiry ||
      req.sessionExpiry <= now ||
      [
        ...sql.exec(
          "SELECT k FROM markers WHERE k=?",
          "logout:" + actor.session,
        ),
      ].length
    )
      return failure(401, "login_required");
    if (
      action.kind !== "read" &&
      (!actor.fresh || !req.mfaAt || req.mfaAt > now || now - req.mfaAt >= 300)
    )
      return failure(403, "mfa_required");
  } else if (action.kind !== "read" && action.kind !== "propose")
    return failure(403, "forbidden");
  const active = req.grants.filter(
    (g) => g.account === owner && g.expires > now && !revoked(sql, g),
  );
  const grant = (a: Principal) =>
    a.kind === "agent"
      ? active.find(
          (g) =>
            g.id === a.token?.grant &&
            g.version === a.token.version &&
            g.client === a.token.client &&
            g.account === a.token.account,
        )
      : undefined;
  if (
    actor.kind === "agent" &&
    (!actor.token || actor.token.expires <= now || !grant(actor))
  )
    return failure(401, "invalid_token");

  const [receipt] = sql.exec(
    "SELECT receipt,cancelled_at FROM demo_cancelled WHERE order_id='O42'",
  );
  const order = {
    id: "O42",
    status: receipt ? "Cancelled" : "Packed",
    item: "Cotton overshirt",
    currency: "GBP",
    totalMinor: 7900,
    placed: "2026-12-18",
  };
  if (action.kind === "read") return success({ order });

  function prepare(id: string, a: Principal, reason: string): Prepared {
    const current = grant(a);
    return {
      id,
      match: cancel,
      resourceVersion: receipt ? "2" : "1",
      policyVersion: req.policyVersion,
      detailsDigest: JSON.stringify([order, reason, current ?? null]),
      context: {
        owner,
        facts: req.facts,
        validToken:
          a.kind === "direct" ||
          (!!current && !!a.token && a.token.expires > now),
        scopes: current?.scopes ?? [],
      },
    };
  }
  const pending = [...sql.exec("SELECT record FROM demo_pending")].map(
    (r) => JSON.parse(String(r.record)) as Pending,
  );
  const remove = (id: string) =>
    sql.exec("DELETE FROM demo_pending WHERE id=?", id);
  const visible = (p: Pending) =>
    p.actor.kind === "agent" ||
    (actor.kind === "direct" && actor.session === p.actor.session);
  const view = (p: Pending) => ({
    id: p.id,
    expires: p.expires,
    requestedBy: p.actor.kind,
    ...(p.actor.kind === "agent"
      ? { client: p.actor.proof.client, grant: p.actor.token?.grant }
      : {}),
    order,
    reason: p.reason,
  });
  if (action.kind === "revoke") {
    const g = active.find(
      (g) => g.id === action.id && g.version === action.version,
    );
    if (!g) return failure(404, "not_found");
    sql.exec("INSERT INTO demo_revoked VALUES(?)", key(g));
    for (const p of pending) if (grant(p.actor) === g) remove(p.id);
    return success({ revoked: true });
  }
  if (action.kind === "list") {
    const approvals = [];
    for (const p of pending) {
      if (
        p.expires <= now ||
        binding(prepare(p.id, p.actor, p.reason), p.actor) !== p.expected
      )
        remove(p.id);
      else if (visible(p)) approvals.push(view(p));
    }
    return success({ approvals, grants: active.map(({ account, ...g }) => g) });
  }
  if (receipt) return failure(409, "already_cancelled");
  if (action.kind === "propose") {
    const g = grant(actor);
    const principal = g
      ? key(g)
      : JSON.stringify(["direct", actor.kind === "direct" && actor.session]);
    const [existing] = sql.exec(
      "SELECT record FROM demo_pending WHERE principal=?",
      principal,
    );
    const prior: Pending | undefined = existing
      ? JSON.parse(String(existing.record))
      : undefined;
    const id = prior?.id ?? crypto.randomUUID();
    const prepared = prepare(id, actor, action.reason);
    if (decide(cancel.operation, actor, prepared.context) !== "D10")
      return failure(403, "forbidden");
    const expected = binding(prepared, actor);
    if (prior && (prior.expected !== expected || prior.expires <= now)) {
      remove(id);
      return failure(409, "proposal_changed");
    }
    const expires = Math.min(
      now + cancel.operation.agent.approval.expiresIn,
      actor.kind === "agent"
        ? Math.min(actor.token!.expires, g!.expires)
        : req.sessionExpiry!,
    );
    const proposal = prior ?? {
      id,
      actor,
      expires,
      expected,
      reason: action.reason,
    };
    if (!prior)
      sql.exec(
        "INSERT INTO demo_pending VALUES(?,?,?,?)",
        id,
        principal,
        expires,
        JSON.stringify(proposal),
      );
    return {
      status: 202,
      body: {
        rule: "D10",
        decision: "approval_required",
        approval: view(proposal),
        reviewPath: "/account/security",
      },
    };
  }
  const p = pending.find((p) => p.id === action.id && visible(p));
  if (!p) return failure(404, "not_found");
  remove(p.id);
  if (action.kind === "deny") return success({ denied: true });
  if (action.kind !== "approve" || actor.kind !== "direct" || p.expires <= now)
    return failure(409, "approval_invalid");
  const current = prepare(p.id, p.actor, p.reason);
  const verdict = commitGuard(p.expected)(current, p.actor, now, {
    account: actor.account,
    assurance: "mfa",
    confirmedAt: now,
    binding: p.expected,
  });
  if (verdict !== "commit") return failure(409, "approval_invalid");
  sql.exec("INSERT INTO demo_cancelled VALUES('O42',?,?)", p.id, now);
  sql.exec("DELETE FROM demo_pending");
  return success({ order: { ...order, status: "Cancelled" }, receipt: p.id });
}
