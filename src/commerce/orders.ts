import { deliveryRule, type Delivery } from "../fsm/delivery";
import { z } from "zod";
import type { Actor, UserId } from "../domain";
import type { Match } from "../services/registry";
import {
  binding,
  reviewApproval,
  type Approval,
  type Prepared,
} from "../services/transaction";
import { decide } from "../policy";
import { now, Vault, grantKey, type Principal, unavailable } from "./tokens";
import type { Grant } from "./config";
import { fail, type Reply } from "./proxy";
import type { Action } from "../services/orders-api";
export type Caller = Exclude<Actor, { kind: "guest" }>;
export interface OrderCommand {
  kind: "orders";
  actor: Caller;
  sessionExpiry?: number;
  mfaAt?: number;
  action: Action | { kind: "history" } | { kind: "lookup" };
  ref?: string;
  match?: Match;
  policy: string;
}
const details =
  "id number status order_date total {grand_total {value currency}} items {product_name product_sku quantity_ordered}";
const list =
  "query History { customer { orders(pageSize:20,sort:{sort_field:CREATED_AT,sort_direction:DESC}){items{" +
  details +
  "}}}}";
const query =
  "query Detail($id:String!){customer{orders(filter:{number:{eq:$id}}){items{" +
  details +
  "}}}}";
const cancel =
  "mutation Confirm($id:ID!,$reason:String!){cancelOrder(input:{order_id:$id,reason:$reason}){order{status} errorV2{code}}}";
export const refPattern = /^[0-9A-Z_-]{1,32}$/;
const result = z.object({
  customer: z.object({
    orders: z.object({
      items: z.array(
        z.object({
          id: z.string().min(1),
          number: z.string().regex(refPattern),
          status: z.string(),
          order_date: z.string(),
          total: z.object({
            grand_total: z.object({ value: z.number(), currency: z.string() }),
          }),
          items: z.array(
            z.object({
              product_name: z.string(),
              product_sku: z.string(),
              quantity_ordered: z.number(),
            }),
          ),
        }),
      ),
    }),
  }),
});
export async function orders(v: Vault, p: Principal, ref?: string) {
  if (ref !== undefined && !refPattern.test(ref))
    throw Error("Invalid reference");
  const r = await v.send(
    p,
    ref ? { query, variables: { id: ref } } : { query: list },
  );
  if (r.status !== 200 || r.body.errors?.length)
    throw Error("Order lookup failed");
  const rows = result.parse(r.body.data).customer.orders.items;
  if (ref && rows.length > 1) throw Error("Ambiguous order");
  return rows
    .filter((x) => !ref || x.number === ref)
    .map((x) => ({
      uid: x.id,
      order: {
        id: x.number,
        status: x.status,
        placed: x.order_date,
        currency: x.total.grand_total.currency,
        totalMinor: Math.round(100 * x.total.grand_total.value),
        items: x.items.map((i) => ({
          name: i.product_name,
          sku: i.product_sku,
          quantity: i.quantity_ordered,
        })),
      },
      facts: {
        status: x.status,
        cancellable: ["processing", "pending"].includes(x.status.toLowerCase()),
      },
    }));
}
type Row = Awaited<ReturnType<typeof orders>>[number];
export function active(v: Vault, account: string) {
  return v.config.grants.filter(
    (g) =>
      g.account === account &&
      g.expires > now() &&
      ![...v.sql.exec("SELECT k FROM commerce_revoked WHERE k=?", grantKey(g))]
        .length,
  );
}
function grant(v: Vault, actor: Caller) {
  const t = actor.kind === "agent" && actor.token;
  return t
    ? active(v, t.account).find(
        (g) =>
          g.id === t.grant && g.version === t.version && g.client === t.client,
      )
    : undefined;
}
function principal(v: Vault, cmd: OrderCommand): Principal | undefined {
  const a = cmd.actor;
  if (a.kind === "direct")
    return a.session && cmd.sessionExpiry
      ? { account: a.account, jti: a.session, expires: cmd.sessionExpiry }
      : undefined;
  const g = grant(v, a),
    t = a.token;
  if (!g || !t || t.expires <= now() || t.client !== a.proof.client) return;
  const scope =
    cmd.action.kind === "propose" || cmd.match?.operation.id === "cancel"
      ? "orders:cancel"
      : "orders:read";
  if (!g.scopes.includes(scope) || !t.scopes.includes(scope)) return;
  return {
    account: g.account,
    jti: grantKey(g),
    expires: Math.min(g.expires, t.expires),
    grant: g,
  };
}
interface Pending extends Approval {
  reason: string;
  ref: string;
  match: Match;
  order: Row["order"];
}
const view = (a: Pending) => ({
  id: a.id,
  expires: a.expires,
  requestedBy: a.actor.kind,
  reason: a.reason,
  order: a.order,
  ...(a.actor.kind === "agent"
    ? { client: a.actor.proof.client, grant: a.actor.token?.grant }
    : {}),
});
function prepare(
  v: Vault,
  cmd: OrderCommand,
  p: Principal,
  a: Pending,
  row: Row,
): Prepared {
  const g = grant(v, a.actor);
  return {
    id: a.id,
    resourceVersion: row.uid,
    policyVersion: cmd.policy,
    detailsDigest: JSON.stringify([row.order, a.reason]),
    match: a.match,
    context: {
      owner: p.account as UserId,
      validToken: a.actor.kind === "direct" || !!g,
      scopes: g?.scopes ?? [],
      facts: row.facts,
    },
  };
}
function visible(v: Vault, p: Principal, id?: string) {
  const rows = v.sql.exec(
    "SELECT * FROM commerce_approvals WHERE account=? AND (session=? OR session IS NULL) AND (?='' OR id=?)",
    p.account,
    p.jti,
    id ?? "",
    id ?? "",
  );
  return Array.from(rows).map((r) => ({
    state: String(r.state),
    result: r.result,
    approval: JSON.parse(String(r.record)) as Pending,
  }));
}
const ok = (data: object): Reply => ({
  status: 200,
  body: { rule: "D11", decision: "allow", ...data },
});
const invalid = () => fail(409, "approval_invalid");
export async function handleOrders(
  v: Vault,
  cmd: OrderCommand,
): Promise<Reply> {
  const { action, actor, ref } = cmd;
  const p = principal(v, cmd);
  if (!p || !v.valid(p)) return fail(403, "forbidden");
  if (!(await v.identity(p))) return fail(403, "forbidden");
  if (action.kind === "history") {
    if (actor.kind !== "direct") return fail(403, "forbidden");
    const visibleOrders = await orders(v, p);
    return ok({ orders: visibleOrders.map((x) => x.order) });
  }
  if (
    action.kind === "read" ||
    action.kind === "lookup" ||
    action.kind === "propose"
  ) {
    if (!ref || !refPattern.test(ref)) return fail(404, "not_found");
    const [row] = await orders(v, p, ref);
    if (!row) return fail(404, "not_found");
    if (action.kind === "lookup") return ok({ facts: row.facts });
    if (action.kind === "read") return ok({ order: row.order });
    if (
      !row.facts.cancellable ||
      !cmd.match ||
      cmd.match.params.orderId !== ref
    )
      return fail(409, "not_cancellable");
    if (actor.kind === "direct" && !fresh(cmd))
      return fail(403, "mfa_required");
    const a: Pending = {
      id: crypto.randomUUID(),
      actor,
      reason: action.reason || "Customer request",
      match: cmd.match,
      ref,
      order: row.order,
      expected: "",
      expires: Math.min(now() + 300, p.expires),
    };
    const current = prepare(v, cmd, p, a, row);
    if (decide(a.match.operation, actor, current.context) !== "D10")
      return fail(403, "forbidden");
    a.expected = binding(current, actor);
    v.sql.exec(
      "INSERT INTO commerce_approvals VALUES(?,?,?,?,?,'pending',NULL,?)",
      a.id,
      p.account,
      p.grant ? null : p.jti,
      p.grant ? p.jti : null,
      JSON.stringify(a),
      a.expires,
    );
    return {
      status: 202,
      body: {
        rule: "D10",
        decision: "approval_required",
        approval: view(a),
        reviewPath: "/account/security",
      },
    };
  }
  if (actor.kind !== "direct" || !fresh(cmd)) return fail(403, "mfa_required");
  const grants = active(v, p.account);
  if (action.kind === "list")
    return ok({
      grants: grants.map(({ account, ...g }) => g),
      approvals: visible(v, p)
        .filter(
          (x) =>
            x.state === "pending" &&
            x.approval.expires > now() &&
            (x.approval.actor.kind === "direct" || grant(v, x.approval.actor)),
        )
        .map((x) => view(x.approval)),
    });
  if (action.kind === "revoke") {
    const g = grants.find(
      (g) => g.id === action.id && g.version === action.version,
    );
    if (!g) return fail(404, "not_found");
    v.sql.exec(
      "INSERT OR REPLACE INTO commerce_revoked VALUES(?,?)",
      grantKey(g),
      g.expires,
    );
    await v.forget(grantKey(g));
    return ok({ revoked: true });
  }
  const existing = visible(v, p, action.id)[0];
  if (!existing) return fail(404, "not_found");
  if (existing.state !== "pending")
    return existing.result && action.kind === "approve"
      ? (JSON.parse(String(existing.result)) as Reply)
      : invalid();
  const a = existing.approval;
  if (action.kind === "deny") {
    v.sql.exec(
      "DELETE FROM commerce_approvals WHERE id=? AND state='pending'",
      a.id,
    );
    return ok({ denied: true });
  }
  if (a.expires <= now()) return invalid();
  const [row] = await orders(v, p, a.ref);
  const invalidate = () => {
    v.sql.exec(
      "UPDATE commerce_approvals SET state='invalid' WHERE id=? AND state='pending'",
      a.id,
    );
  };
  if (!row || !row.facts.cancellable) {
    invalidate();
    return invalid();
  }
  // Consume and record the intent together. No network I/O in SQLite.
  const claimed = v.storage.transactionSync(() => {
    const at = now();
    if (!fresh(cmd, at) || !v.valid(p)) return false;
    const check = reviewApproval(
      a,
      prepare(v, cmd, p, a, row),
      at,
      p.account as UserId,
      cmd.mfaAt!,
    );
    // A changed order or grant permanently invalidates this intent, even if
    // the same details are restored before the five-minute deadline.
    if (check === "cancel") invalidate();
    if (check !== "commit") return false;
    return !![
      ...v.sql.exec(
        "UPDATE commerce_approvals SET state='attempting',expires=? WHERE id=? AND state='pending' RETURNING id",
        now() + 86400,
        a.id,
      ),
    ].length;
  });
  if (!claimed) return invalid();
  // The command has already been claimed. Only an authoritative response
  // resolves it. A transport failure leaves the outcome unknown (T09).
  let delivery: Delivery = "lost";
  let response: Reply = unavailable();
  try {
    const r = await v.send(
      p,
      { query: cancel, variables: { id: row.uid, reason: a.reason } },
      false,
    );
    const output = r.body.data?.cancelOrder as {
      order?: { status?: string };
      errorV2?: unknown;
    };
    if (
      r.status === 200 &&
      !r.body.errors?.length &&
      !output?.errorV2 &&
      output?.order?.status
    ) {
      delivery = "done";
      response = ok({
        order: { ...row.order, status: output.order.status },
        receipt: a.id,
      });
    } else {
      if (
        r.status === 200 &&
        !r.body.errors?.length &&
        output?.errorV2 &&
        !output.order
      )
        delivery = "failure";
      response = fail(409, "cancellation_failed");
    }
  } catch {
    /* uncertain outcome is never automatically resubmitted */
  }
  v.sql.exec(
    "UPDATE commerce_approvals SET state=?,result=? WHERE id=? AND state='attempting'",
    deliveryRule(delivery) === "T09" ? "uncertain" : "finished",
    JSON.stringify(response),
    a.id,
  );
  return response;
}
function fresh(cmd: OrderCommand, at = now()) {
  return !!cmd.mfaAt && cmd.mfaAt <= at && at - cmd.mfaAt < 300;
}
