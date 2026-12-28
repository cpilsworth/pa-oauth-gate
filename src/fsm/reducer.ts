import { deliveryRule } from "./delivery";
import { model } from "../catalogue";
import { actions, isAction, type Action } from "../events";
import type {
  Actor,
  AllowedRule,
  Control,
  Event,
  Key,
  Operation,
  RuleFor,
  RuleId,
  State,
  ClientId,
  GrantId,
  UserId,
  OperationId,
  Proof,
  Scope,
  Token,
} from "../domain";
const rules = new Map(
  model.machines.flatMap((m) => m.transitions.map((r) => [r.id, r] as const)),
);
export function target<K extends Key, S extends Control<K>>(
  key: K,
  from: S,
  id: NoInfer<AllowedRule<K, S>>,
): Control<K> {
  const row = rules.get(id as RuleId);
  if (!row || row.id[0] !== key || !row.sources.some((x) => x === from))
    throw Error("Invalid transition");
  return (row.target === "=" ? from : row.target) as Control<K>;
}
export const initial = (): State => ({
  A: "New",
  D: "Evaluate",
  H: "Out",
  G: "Absent",
  T: "None",
  revision: 0,
  attempt: 0,
  login: 0,
  n: 0,
  mfa: 0,
  sid: 1,
  ended: false,
  pinned: null,
  v: 0,
  wide: false,
  until: 0,
  send: false,
  token: null,
  binding: null,
  limit: 0,
  details: 1,
  policy: 1,
  commits: 0,
  a: "Idle",
  b: "Idle",
  subject: "—",
  ids: [],
  moves: [],
  effects: [],
  event: null,
  note: "Step through the run or press Play. Both paths use the same order.",
});
export const stamp = (s: State, type: Action): Event => ({
  type,
  expectedRevision: s.revision,
  attempt: s.attempt,
});
// The host supplies deterministic model inputs. Only adapters validate real credentials.
export interface Scenario {
  owner: UserId;
  other: UserId;
  client: ClientId;
  operation: OperationId;
  order: string;
  grant(s: Readonly<State>): GrantId;
  proof(s: Readonly<State>): Proof;
  issue(s: Readonly<State>, account?: UserId): Token;
  evaluate(
    a: Actor,
    op: Operation,
    context: {
      owner: UserId;
      validToken: boolean;
      scopes: readonly Scope[];
      approved: boolean;
    },
    available: boolean,
  ): RuleFor<"D">;
}
export function createMachine({
  owner,
  other,
  client,
  operation,
  order,
  grant,
  proof,
  issue,
  evaluate,
}: Scenario) {
  // Helpers mutate only the private draft allocated for this transition.
  function run(s: State, id: RuleId) {
    const row = rules.get(id)!;
    const k = id[0] as Key,
      from = s[k];
    if (!row.sources.some((x) => x === from)) return false;
    const to = row.target === "=" ? from : row.target;
    Object.assign(s, { [k]: to });
    s.ids.push(id);
    s.moves.push([id, from, to]);
    s.note = row.effect;
    s.effects.push({ kind: "transition", rule: id });
    return true;
  }
  const live = (s: State) => s.G === "Live" || s.G === "Extending";
  function valid(s: State, t: Token) {
    return (
      live(s) &&
      t.client === client &&
      t.expires > s.n &&
      t.version === s.v &&
      t.grant === grant(s)
    );
  }
  const invalidate = (s: State) => {
    if (s.T === "Waiting" || s.T === "Approved") run(s, "T04");
  };
  function human(s: State, k: Action) {
    switch (k) {
      case "login":
        if (run(s, "H01")) {
          run(s, "H02");
          run(s, "H04");
          s.login++;
          s.mfa = 0;
        }
        break;
      case "out":
        if (run(s, "H09") && s.binding?.kind === "direct") invalidate(s);
        break;
      case "badlogin":
        if (run(s, "H01")) run(s, "H03");
        break;
      case "badcode":
        if (run(s, "H01")) {
          run(s, "H02");
          run(s, "H05");
        }
        break;
      case "step":
        run(s, "H06");
        break;
      case "mfa":
        if (run(s, "H07")) s.mfa = s.n + 5;
        break;
      case "fail":
        run(s, "H08");
        break;
    }
  }
  function delegation(s: State, k: Action) {
    const mint = () => {
      s.token = issue(s);
      s.send = true;
      s.until = s.token.expires;
    };
    switch (k) {
      case "connect":
        if (run(s, s.G === "Closed" ? "G09" : "G01")) s.attempt++;
        break;
      case "grant":
        if (run(s, "G03")) {
          s.v++;
          s.wide = false;
          mint();
        }
        break;
      case "expand":
        if (run(s, "G04")) s.attempt++;
        break;
      case "allow":
        if (run(s, "G06")) {
          s.v++;
          s.wide = true;
          mint();
          if (s.binding?.kind === "agent") invalidate(s);
        }
        break;
      case "decline":
        run(s, "G05");
        break;
      case "deny":
        run(s, "G02");
        break;
      case "refresh":
        if (run(s, "G07")) mint();
        break;
      case "disconnect":
        if (run(s, "G08")) {
          s.v++;
          s.wide = false;
          if (s.binding?.kind === "agent") invalidate(s);
          s.note = "Grant closed. Browser access is unchanged.";
        }
        break;
      case "drop":
        s.send = false;
        s.note = "Token omitted. The PAP session continues.";
        break;
      case "restore":
        if (s.token) {
          s.send = true;
          s.note = "Present the stored token.";
        }
        break;
      case "expire":
        if (s.token) {
          s.token = { ...s.token, expires: s.n };
          s.until = s.n;
          s.note = "Token expired. A live grant still permits refresh.";
        }
        break;
      case "end":
        s.ended = true;
        s.note = "Session ended. The grant is independent.";
        break;
      case "fresh":
        s.ended = false;
        s.sid++;
        s.pinned = null;
        s.note = "New PAP session. Existing grant unchanged.";
        break;
    }
  }
  function actor(s: State, k: Action, browser: boolean): Actor | null {
    if (browser) {
      if (s.H === "In") {
        run(s, "A01");
        return { kind: "direct", account: owner, fresh: s.mfa > s.n };
      }
      run(s, "A02");
      return { kind: "guest" };
    }
    if (k === "mix" || k === "version") {
      run(s, k === "mix" ? "A08" : "A03");
      return null;
    }
    run(s, "A04");
    const p = proof(s),
      token =
        k === "swap" || k === "other"
          ? issue(s, other)
          : s.send
            ? s.token
            : null;
    if (k === "invalid" || (token && token.client !== p.client)) {
      run(s, "A05");
      return null;
    }
    if (s.ended) {
      run(s, "A06");
      return null;
    }
    // During an authority outage token validity is unknown, so nothing is pinned.
    if (token && k !== "down" && valid(s, token)) {
      if (s.pinned && s.pinned !== token.account) {
        s.ended = true;
        run(s, "A06");
        return null;
      }
      s.pinned = token.account;
    }
    run(s, "A07");
    return { kind: "agent", proof: p, token };
  }
  function matches(s: State, a: Actor) {
    const b = s.binding;
    if (
      !b ||
      s.T !== "Approved" ||
      b.expires <= s.n ||
      b.operation !== operation ||
      b.order !== order ||
      b.account !== owner ||
      s.policy !== b.policy ||
      s.details !== b.details
    )
      return false;
    return b.kind === "direct"
      ? a.kind === "direct" && b.login === s.login
      : a.kind === "agent" &&
          a.proof.client === b.client &&
          b.version === s.v &&
          b.grant === grant(s);
  }
  function decide(
    s: State,
    a: Actor,
    op: Operation,
    available = true,
  ): RuleFor<"D"> {
    return evaluate(
      a,
      op,
      {
        owner,
        validToken: a.kind === "agent" && !!a.token && valid(s, a.token),
        scopes: s.wide ? ["orders:read", "orders:cancel"] : ["orders:read"],
        approved: matches(s, a),
      },
      available,
    );
  }
  const outcomes = {
    D01: "503 · Unavailable",
    D02: "403 · Denied",
    D03: "401 · Invalid token",
    D04: "200 · Public",
    D05: "302 · Sign in",
    D06: "401 · Token needed",
    D07: "403 · Wrong owner",
    D08: "403 · More scope",
    D09: "Step up",
    D10: "202 · Confirm",
    D11: "200 · Allowed",
  } satisfies Record<RuleFor<"D">, string>;
  function request(s: State, k: Action, op: Operation, browser = false) {
    s.A = "New";
    s.D = "Evaluate";
    s.subject = "—";
    const lane = browser ? "b" : "a",
      a = actor(s, k, browser);
    if (!a) {
      s[lane] = s.note;
      return;
    }
    const d = decide(s, a, op, k !== "down");
    if (a.kind === "direct") s.subject = a.account;
    if (a.kind === "agent" && a.token && valid(s, a.token))
      s.subject = a.token.account;
    const submit = k === "commit" || k === "send";
    const checking = submit && matches(s, a) && run(s, "T05");
    run(s, d);
    s.effects.push({ kind: "decision", rule: d });
    s[lane] = outcomes[d];
    if (op !== "cancel") return;
    if (checking) {
      if (d === "D11" && s.commits === 0 && run(s, "T07")) {
        s.commits++;
        s.effects.push({ kind: "commit", operation });
        s[lane] = "Accepted";
      } else run(s, "T06");
    } else if (d === "D10") {
      if (s.commits) {
        s.note = "Already accepted. No second command sent.";
        s[lane] = "Duplicate blocked";
        return;
      }
      if (submit || !["None", "Waiting"].includes(s.T)) {
        s.note = "No matching live approval. Order unchanged.";
        s[lane] = "No approval";
        return;
      }
      if (s.T === "None" && a.kind !== "guest" && run(s, "T01")) {
        s.limit = s.n + 5;
        const common = {
          account: owner,
          operation,
          order,
          policy: s.policy,
          details: s.details,
          expires: s.limit,
        };
        s.binding =
          a.kind === "agent"
            ? {
                ...common,
                kind: "agent",
                client: a.proof.client,
                grant: grant(s),
                version: s.v,
              }
            : { ...common, kind: "direct", login: s.login };
      }
    }
  }
  function transaction(s: State, k: Action) {
    switch (k) {
      case "approve":
        // The account holder confirms while signed in with fresh MFA.
        if (
          s.binding &&
          s.limit > s.n &&
          s.H === "In" &&
          s.mfa > s.n &&
          s.binding.account === owner &&
          run(s, "T02")
        ) {
          s.limit = s.n + 5;
          s.binding = { ...s.binding, expires: s.limit };
        }
        break;
      case "reject":
        run(s, "T03");
        break;
      case "change":
        s.details++;
        invalidate(s);
        break;
      case "done":
      case "lost":
      case "recover":
      case "failure":
        if (run(s, deliveryRule(k)) && k === "lost")
          s.effects.push({ kind: "reconcile", operation });
        break;
      case "tick":
      case "wait":
        s.n += k === "tick" ? 1 : 5;
        s.note = "Clock advanced. Tokens last 15 minutes and approvals last 5.";
        if (s.limit <= s.n) invalidate(s);
        break;
    }
  }
  function transition(previous: Readonly<State>, event: Event): State {
    const k = event.type;
    const s: State = {
      ...previous,
      ids: [],
      moves: [],
      effects: [],
      note: "",
      event: k,
    };
    if (
      !isAction(k) ||
      event.expectedRevision !== s.revision ||
      event.attempt !== s.attempt
    ) {
      s.note = "Stale or invalid event ignored.";
      return s;
    }
    s.revision++;
    switch (k) {
      case "guest":
        request(s, k, "read", true);
        break;
      case "secure":
        request(s, k, "security", true);
        break;
      case "send":
      case "direct":
        request(s, k, "cancel", true);
        break;
      case "public":
        request(s, k, "products");
        break;
      case "security":
        request(s, k, "security");
        break;
      case "unknown":
        request(s, k, "unknown");
        break;
      case "cancel":
      case "commit":
        request(s, k, "cancel");
        break;
      case "read":
      case "invalid":
      case "swap":
      case "other":
      case "down":
      case "mix":
      case "version":
        request(s, k, "read");
        break;
      case "login":
      case "badlogin":
      case "badcode":
      case "late":
      case "step":
      case "mfa":
      case "fail":
      case "out":
        human(s, k);
        break;
      case "grant":
      case "expand":
      case "allow":
      case "decline":
      case "deny":
      case "refresh":
      case "disconnect":
      case "connect":
      case "drop":
      case "restore":
      case "expire":
      case "end":
      case "fresh":
        delegation(s, k);
        break;
      case "approve":
      case "reject":
      case "change":
      case "done":
      case "lost":
      case "recover":
      case "failure":
      case "tick":
      case "wait":
        transaction(s, k);
        break;
      default:
        k satisfies never;
    }
    if (!s.note)
      s.note =
        "Ignored. This event has no valid transition in the current state.";
    return s;
  }
  const advance = (s: State, k: Action) => transition(s, stamp(s, k));
  const replay = (script: string) =>
    actions(script).reduce((s, k) => advance(s, k), initial());

  return { advance, replay, decide, transition };
}
