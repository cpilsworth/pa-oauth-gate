import type { Actor, UserId } from "../domain";
import { decide } from "../policy";
import { prohibited, required, type Match, type Facts } from "./registry";

export interface ServiceAccess {
  commerceOrders?: boolean;
  retail?: (
    req: Request,
    match: Match,
    actor: Exclude<Actor, { kind: "guest" }>,
  ) => Promise<Response>;
  resolve?: (
    match: Match,
    account: UserId,
    actor?: Exclude<Actor, { kind: "guest" }>,
  ) => Promise<{ owner?: UserId; facts?: Facts } | null>;
}

export async function dispatch(
  c: ServiceAccess,
  req: Request,
  match: Match | undefined | null,
  actor: Actor,
  scopes: readonly string[],
  validToken: boolean | "unknown",
  json: (data: unknown, status?: number, challenge?: string) => Response,
  onDecision: (rule: "D10" | "D11") => void,
): Promise<Response> {
  const op = match?.operation;
  const challenge = op ? required(op).join(" ") : "";
  if (!match || !op || prohibited(op, actor))
    return json({ rule: "D02", error: "forbidden" }, 403);
  const account =
    actor.kind === "direct"
      ? actor.account
      : actor.kind === "agent" && validToken === true
        ? actor.token?.account
        : undefined;
  if (
    c.commerceOrders &&
    actor.kind === "agent" &&
    account &&
    match.service === "retail"
  ) {
    const preliminary = decide(op, actor, {
      owner: account,
      validToken,
      scopes,
    });
    if (preliminary === "D08")
      return json(
        { rule: "D08", error: "insufficient_scope" },
        403,
        'Bearer error="insufficient_scope", scope="' + challenge + '"',
      );
  }
  let details: { owner?: UserId; facts?: Facts } = {};
  if (
    account &&
    (op.ownership === "required" ||
      (actor.kind === "agent" && op.agent.access === "conditional"))
  ) {
    if (!c.resolve) return json({ rule: "D01", error: "unavailable" }, 503);
    let found: Awaited<ReturnType<typeof c.resolve>>;
    try {
      found = await c.resolve(
        match,
        account,
        actor.kind === "guest" ? undefined : actor,
      );
    } catch {
      return json({ rule: "D01", error: "unavailable" }, 503);
    }
    if (!found) return json({ error: "not_found" }, 404);
    details = found;
  }
  const rule = decide(op, actor, {
    ...details,
    validToken,
    scopes,
  });
  if (
    c.retail &&
    match.service === "retail" &&
    actor.kind !== "guest" &&
    (rule === "D11" || rule === "D10")
  ) {
    const response = await c.retail(req, match, actor);
    if (response.ok) onDecision(rule);
    return response;
  }
  switch (rule) {
    case "D01":
      return json({ rule, error: "unavailable" }, 503);
    case "D04":
    case "D11":
      return json({ rule, decision: "allow" });
    case "D03":
      return json(
        { rule, error: "invalid_token" },
        401,
        'Bearer error="invalid_token"',
      );
    case "D05":
      return json({ rule, error: "login_required" }, 401);
    case "D09":
      return json({ rule, error: "mfa_required" }, 403);
    case "D06":
      return json({ rule }, 401, 'Bearer scope="' + challenge + '"');
    case "D08":
      return json(
        { rule, error: "insufficient_scope" },
        403,
        'Bearer error="insufficient_scope", scope="' + challenge + '"',
      );
    case "D10":
      return json({ rule, decision: "approval_required" }, 202);
    default:
      return json({ rule, error: "forbidden" }, 403);
  }
}
