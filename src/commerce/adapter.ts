import type { Actor, Scope, Token, UserId } from "../domain";
import {
  clearSessionCookie,
  hasSessionCookie,
  type ActiveSession,
} from "../browser/session";
import { agentHeaders } from "../channel";
import type { ServiceAccess } from "../services/dispatch";
import { parseAction } from "../services/orders-api";
import { parseRequest, output, fail } from "./proxy";
import { refPattern, type Caller } from "./orders";
import type { CommercePort } from "./port";

interface Options {
  send: CommercePort;
  policy: string;
  origin: string;
  live: boolean;
  enabled: boolean;
  lookup: (subject: string) => Promise<UserId | null> | undefined;
  session: (req: Request) => Promise<ActiveSession | null>;
  direct: (
    session: ActiveSession,
  ) => Promise<Extract<Actor, { kind: "direct" }> | "unlinked">;
  timing: (
    actor: Caller,
  ) => { sessionExpiry: number; mfaAt?: number } | undefined;
}

// Only normalised actors and order commands cross the durable storage boundary.
export function commerceAdapter(options: Options) {
  const { send, policy, origin, live, enabled, lookup, direct, timing } =
    options;
  const retail: NonNullable<ServiceAccess["retail"]> = async (
    req,
    match,
    actor,
  ) => {
    const action = await parseAction(
      req,
      match.operation.id,
      actor.kind === "agent",
    );
    if (!action) return output(fail(400, "bad_request"));
    const ref = match.params.orderId;
    return output(
      await send({
        kind: "orders",
        actor,
        action,
        policy,
        match,
        ...(ref ? { ref } : {}),
        ...timing(actor),
      }),
    );
  };
  const source: Required<Pick<ServiceAccess, "resolve">> = {
    async resolve(match, account, actor) {
      if (!actor) return null;
      if (match.operation.id === "security")
        return actor.kind === "direct" ? { owner: account } : null;
      const ref = match.params.orderId;
      if (!ref || !refPattern.test(ref)) return null;
      const r = await send({
        kind: "orders",
        action: { kind: "lookup" },
        actor,
        policy,
        match,
        ref,
        ...timing(actor),
      });
      if (r.status === 404 || r.status === 403) return null;
      if (r.status !== 200) throw Error("Order authority unavailable");
      return {
        owner: account,
        facts: (r.body as { facts: { status: string; cancellable: boolean } })
          .facts,
      };
    },
  };
  async function active(token: Token) {
    const r = await send({
      kind: "active",
      account: token.account,
      id: token.grant,
      version: token.version,
      client: token.client,
    });
    if (r.status !== 200) throw Error("Grant authority unavailable");
    return r.body as Scope[] | null;
  }
  async function browserApi(req: Request) {
    const path = new URL(req.url).pathname;
    const signal = path === "/api/commerce/session";
    const history = live && path === "/api/orders";
    if (history || signal || path === "/api/commerce/graphql") {
      if (!enabled) return output(fail(404, "not_found"));
      if (agentHeaders(req.headers)) return output(fail(400, "bad_request"));
      if ((signal || history) && req.method !== "GET")
        return output(fail(405, "method_not_allowed"));
      const doc =
        signal || history ? undefined : await parseRequest(req, origin);
      if (doc instanceof Response) return doc;
      try {
        const session = await options.session(req);
        const account = session ? await lookup(session.sub) : null;
        let res: Response;
        if (history) {
          if (!session) res = output(fail(401, "login_required"));
          else if (!account)
            res = output({
              status: 200,
              body: { decision: "allow", orders: [] },
            });
          else {
            const actor = await direct(session);
            if (actor === "unlinked") return output(fail(403, "forbidden"));
            res = output(
              await send({
                kind: "orders",
                actor,
                action: { kind: "history" },
                policy,
                ...timing(actor),
              }),
            );
          }
        } else {
          res = output(
            await send({
              kind: "proxy",
              session: signal,
              get: req.method === "GET",
              ip: req.headers.get("cf-connecting-ip") ?? "",
              ...(doc ? { doc } : {}),
              ...(session ? { bucket: session.jti } : {}),
              ...(session && account
                ? {
                    p: { account, expires: session.exp, jti: session.jti },
                    ...(session.mfaAt ? { mfaAt: session.mfaAt } : {}),
                  }
                : {}),
            }),
          );
        }
        if (!session && hasSessionCookie(req))
          res.headers.append("set-cookie", clearSessionCookie());
        return res;
      } catch {
        return output(fail(503, "commerce_unavailable"));
      }
    }

    return undefined;
  }
  return { retail, ...source, active, browserApi };
}
