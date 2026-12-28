var __defProp = Object.defineProperty;
var __export = (target2, all) => {
  for (var name2 in all)
    __defProp(target2, name2, { get: all[name2], enumerable: true });
};

// src/fsm/delivery.ts
var rules = {
  done: "T08",
  lost: "T09",
  recover: "T10",
  failure: "T11"
};
function deliveryRule(event) {
  return rules[event];
}

// src/catalogue.ts
var model = {
  version: "0.3",
  semantics: "First applicable decision wins. = retains source. Typed guards live in src/engine.ts.",
  owners: {
    gateway: "Enforced by this repository's Worker. The runtime must match the rule's guard and effect.",
    issuer: "Owned by the OAuth issuer and grant store. The gateway relies on it as a stated obligation.",
    service: "Owned by the business service. The gateway relies on it as a stated obligation."
  },
  machines: [
    {
      id: "A",
      name: "Actor verification",
      transitions: [
        {
          id: "A01",
          sources: ["New"],
          event: "browser",
          guard: "valid company session",
          target: "Direct",
          effect: "Attach verified account",
          owner: "gateway"
        },
        {
          id: "A02",
          sources: ["New"],
          event: "browser",
          guard: "absent or expired session",
          target: "Guest",
          effect: "Clear stale cookie",
          owner: "gateway"
        },
        {
          id: "A03",
          sources: ["New"],
          event: "pap",
          guard: "unsupported or absent version",
          target: "Rejected",
          effect: "400 version_unsupported",
          owner: "gateway"
        },
        {
          id: "A04",
          sources: ["New"],
          event: "pap",
          guard: "compatible version",
          target: "Checking",
          effect: "Verify session proof",
          owner: "gateway"
        },
        {
          id: "A05",
          sources: ["Checking"],
          event: "invalid",
          guard: "missing or failed proof, binding or client check",
          target: "Rejected",
          effect: "400 invalid_session",
          owner: "gateway"
        },
        {
          id: "A06",
          sources: ["Checking"],
          event: "ended",
          guard: "verified but ended or valid token changes pinned account",
          target: "Rejected",
          effect: "400 session_ended",
          owner: "gateway"
        },
        {
          id: "A07",
          sources: ["Checking"],
          event: "verified",
          guard: "live or new session",
          target: "Agent",
          effect: "Record continuity and pass token evidence to D",
          owner: "gateway"
        },
        {
          id: "A08",
          sources: ["New"],
          event: "conflict",
          guard: "mixed credentials or channel mismatch",
          target: "Rejected",
          effect: "400 mixed_credentials, or bad_request for a cookie on an agent-only gateway",
          owner: "gateway"
        }
      ],
      initial: "New"
    },
    {
      id: "H",
      name: "Human authentication",
      transitions: [
        {
          id: "H01",
          sources: ["Out"],
          event: "start",
          guard: "fresh login attempt",
          target: "Pending",
          effect: "Begin code flow with PKCE",
          owner: "gateway"
        },
        {
          id: "H02",
          sources: ["Pending"],
          event: "callback",
          guard: "correlation and issuer match",
          target: "Checking",
          effect: "Redeem once and verify ID token",
          owner: "gateway"
        },
        {
          id: "H03",
          sources: ["Pending"],
          event: "invalid",
          guard: "mismatch, refusal or timeout",
          target: "Out",
          effect: "Clear attempt",
          owner: "gateway"
        },
        {
          id: "H04",
          sources: ["Checking"],
          event: "success",
          guard: "validated tokens and subject",
          target: "In",
          effect: "Rotate session and record assurance",
          owner: "gateway"
        },
        {
          id: "H05",
          sources: ["Checking"],
          event: "failure",
          guard: "exchange or validation fails",
          target: "Out",
          effect: "Clear attempt",
          owner: "gateway"
        },
        {
          id: "H06",
          sources: ["In"],
          event: "stepUp",
          guard: "operation requires stronger evidence",
          target: "Elevating",
          effect: "Issue bound challenge",
          owner: "gateway"
        },
        {
          id: "H07",
          sources: ["Elevating"],
          event: "success",
          guard: "same account and valid fresh proof",
          target: "In",
          effect: "Update assurance",
          owner: "gateway"
        },
        {
          id: "H08",
          sources: ["Elevating"],
          event: "failure",
          guard: "original session still valid",
          target: "In",
          effect: "Keep old assurance and refuse operation",
          owner: "gateway"
        },
        {
          id: "H09",
          sources: ["In", "Elevating"],
          event: "expire",
          guard: "timeout or logout",
          target: "Out",
          effect: "Invalidate browser session",
          owner: "gateway"
        }
      ],
      initial: "Out"
    },
    {
      id: "G",
      name: "OAuth delegation",
      transitions: [
        {
          id: "G01",
          sources: ["Absent"],
          event: "request",
          guard: "user initiates connection",
          target: "Pending",
          effect: "Request consent for specified scopes",
          owner: "issuer"
        },
        {
          id: "G02",
          sources: ["Pending"],
          event: "refuse",
          guard: "declined, expired or failed",
          target: "Absent",
          effect: "Issue nothing",
          owner: "issuer"
        },
        {
          id: "G03",
          sources: ["Pending"],
          event: "issue",
          guard: "user approved and issuer completed exchange",
          target: "Live",
          effect: "Record actual nonempty granted subset",
          owner: "issuer"
        },
        {
          id: "G04",
          sources: ["Live"],
          event: "expand",
          guard: "additional permission sought",
          target: "Extending",
          effect: "Keep prior grant effective",
          owner: "issuer"
        },
        {
          id: "G05",
          sources: ["Extending"],
          event: "decline",
          guard: "refusal or timeout",
          target: "Live",
          effect: "Keep existing scopes",
          owner: "issuer"
        },
        {
          id: "G06",
          sources: ["Extending"],
          event: "issue",
          guard: "successful authorised replacement",
          target: "Live",
          effect: "Store actual grant and increment version",
          owner: "issuer"
        },
        {
          id: "G07",
          sources: ["Live", "Extending"],
          event: "refresh",
          guard: "valid refresh for this grant",
          target: "=",
          effect: "Issue permitted subset without widening grant",
          owner: "issuer"
        },
        {
          id: "G08",
          sources: ["Live", "Extending"],
          event: "revoke",
          guard: "disconnect, grant expiry or confirmed revocation",
          target: "Closed",
          effect: "Increment version and block use",
          owner: "issuer"
        },
        {
          id: "G09",
          sources: ["Closed"],
          event: "reconnect",
          guard: "fresh user initiation",
          target: "Pending",
          effect: "Create separate attempt and preserve closed grant history",
          owner: "issuer"
        }
      ],
      initial: "Absent"
    },
    {
      id: "D",
      name: "Request decision",
      transitions: [
        {
          id: "D01",
          sources: ["Evaluate"],
          event: "check",
          guard: "a policy or authority dependency this decision needs is unavailable",
          target: "Unavailable",
          effect: "503",
          owner: "gateway"
        },
        {
          id: "D02",
          sources: ["Evaluate"],
          event: "check",
          guard: "unknown operation, prohibited channel or failed deny condition",
          target: "Denied",
          effect: "403 forbidden after actor verification",
          owner: "gateway"
        },
        {
          id: "D03",
          sources: ["Evaluate"],
          event: "check",
          guard: "agent supplied expired, revoked or otherwise invalid token",
          target: "InvalidToken",
          effect: "401 invalid_token",
          owner: "gateway"
        },
        {
          id: "D04",
          sources: ["Evaluate"],
          event: "check",
          guard: "public action",
          target: "Allowed",
          effect: "Serve public representation only",
          owner: "gateway"
        },
        {
          id: "D05",
          sources: ["Evaluate"],
          event: "check",
          guard: "guest on protected browser page",
          target: "Login",
          effect: "302 to OIDC for pages, 401 login_required for API calls",
          owner: "gateway"
        },
        {
          id: "D06",
          sources: ["Evaluate"],
          event: "check",
          guard: "agent missing account token",
          target: "Challenge",
          effect: "401 Bearer with required scope",
          owner: "gateway"
        },
        {
          id: "D07",
          sources: ["Evaluate"],
          event: "check",
          guard: "account lacks entitlement or ownership",
          target: "Denied",
          effect: "403",
          owner: "gateway"
        },
        {
          id: "D08",
          sources: ["Evaluate"],
          event: "check",
          guard: "agent lacks required effective scope",
          target: "MoreScope",
          effect: "403 insufficient_scope with required scope",
          owner: "gateway"
        },
        {
          id: "D09",
          sources: ["Evaluate"],
          event: "check",
          guard: "direct session lacks mandated assurance",
          target: "StepUp",
          effect: "403 mfa_required",
          owner: "gateway"
        },
        {
          id: "D10",
          sources: ["Evaluate"],
          event: "check",
          guard: "confirmation required and no matching approval",
          target: "Approval",
          effect: "202 approval_required. The service creates or reports pending T, no mutation",
          owner: "gateway"
        },
        {
          id: "D11",
          sources: ["Evaluate"],
          event: "check",
          guard: "all applicable checks pass",
          target: "Allowed",
          effect: "Read or submit conditional commit",
          owner: "gateway"
        }
      ],
      initial: "Evaluate"
    },
    {
      id: "T",
      name: "Transaction approval",
      transitions: [
        {
          id: "T01",
          sources: ["None"],
          event: "propose",
          guard: "eligible request, unique operation ID",
          target: "Waiting",
          effect: "Display immutable operation to account holder",
          owner: "service"
        },
        {
          id: "T02",
          sources: ["Waiting"],
          event: "confirm",
          guard: "same account, fresh required assurance and exact details",
          target: "Approved",
          effect: "Record one-use confirmation",
          owner: "service"
        },
        {
          id: "T03",
          sources: ["Waiting"],
          event: "decline",
          guard: "customer refuses",
          target: "Rejected",
          effect: "Close without mutation",
          owner: "service"
        },
        {
          id: "T04",
          sources: ["Waiting", "Approved"],
          event: "invalidate",
          guard: "expiry, changed details or authority withdrawn",
          target: "Cancelled",
          effect: "Discard approval",
          owner: "service"
        },
        {
          id: "T05",
          sources: ["Approved"],
          event: "submit",
          guard: "fresh request with matching operation",
          target: "Checking",
          effect: "Rerun A and D with current facts",
          owner: "service"
        },
        {
          id: "T06",
          sources: ["Checking"],
          event: "fail",
          guard: "decision other than Allowed or stale binding",
          target: "Cancelled",
          effect: "No mutation",
          owner: "service"
        },
        {
          id: "T07",
          sources: ["Checking"],
          event: "commit",
          guard: "Allowed and atomic preconditions hold",
          target: "Committed",
          effect: "Consume approval and persist command once",
          owner: "service"
        },
        {
          id: "T08",
          sources: ["Committed"],
          event: "complete",
          guard: "service confirms success",
          target: "Done",
          effect: "Store result",
          owner: "service"
        },
        {
          id: "T09",
          sources: ["Committed"],
          event: "unknown",
          guard: "uncertain delivery",
          target: "Reconciling",
          effect: "Query by idempotency key",
          owner: "service"
        },
        {
          id: "T10",
          sources: ["Reconciling"],
          event: "complete",
          guard: "confirmed applied",
          target: "Done",
          effect: "Store result",
          owner: "service"
        },
        {
          id: "T11",
          sources: ["Committed", "Reconciling"],
          event: "failed",
          guard: "confirmed no business effect",
          target: "Failed",
          effect: "Require new proposal for retry",
          owner: "service"
        }
      ],
      initial: "None"
    }
  ],
  scenarios: [
    {
      id: "I01",
      property: "Identity separation",
      stimulus: "Verified PAP session without token reads products then O42",
      expected: "Public response then 401 with orders:read, no account data"
    },
    {
      id: "I02",
      property: "Direct access",
      stimulus: "Guest requests O42, completes OIDC and retries",
      expected: "302 then Allowed for C1"
    },
    {
      id: "I03",
      property: "Login integrity",
      stimulus: "Callback state mismatch then late success",
      expected: "Out, no session created"
    },
    {
      id: "I04",
      property: "Proof binding",
      stimulus: "Wrong proof target or token client mismatch",
      expected: "400 invalid_session, no fallback"
    },
    {
      id: "I05",
      property: "Session continuity",
      stimulus: "End session then present old sid, then fresh sid with valid token",
      expected: "400 session_ended then Allowed"
    },
    {
      id: "I06",
      property: "Per-request authority",
      stimulus: "Read O42 with token then omit it on same sid",
      expected: "Allowed then 401"
    },
    {
      id: "I07",
      property: "Least privilege",
      stimulus: "C2 has orders:read and requests C1's O42",
      expected: "403, no resource or consent prompt"
    },
    {
      id: "I08",
      property: "Scope isolation",
      stimulus: "Read-only agent requests cancellation, user declines expansion",
      expected: "403 insufficient_scope, original read still Allowed"
    },
    {
      id: "I09",
      property: "Expiry independence",
      stimulus: "Token expires then agent refreshes within live grant",
      expected: "401 invalid_token then Allowed on fresh read"
    },
    {
      id: "I10",
      property: "Actor restriction",
      stimulus: "Agent presents broad token for security settings",
      expected: "403, no escalation"
    },
    {
      id: "I11",
      property: "Assurance",
      stimulus: "Direct customer requests security settings and fails step-up",
      expected: "No security data, original assurance unchanged"
    },
    {
      id: "I12",
      property: "Approval binding",
      stimulus: "C1 confirms cancellation, submitted parameters change",
      expected: "Original approval cancelled, zero commits"
    },
    {
      id: "I13",
      property: "Revocation precedence",
      stimulus: "Disconnect after confirmation before conditional commit",
      expected: "Zero commits, stale token rejected, direct read still Allowed"
    },
    {
      id: "I14",
      property: "At most once",
      stimulus: "Two simultaneous valid submissions for one confirmed ID",
      expected: "One durable command, no second mutation"
    },
    {
      id: "I15",
      property: "Fail closed",
      stimulus: "Mandatory policy lookup fails during read",
      expected: "503, no forwarding"
    },
    {
      id: "I16",
      property: "Account isolation",
      stimulus: "Same PAP session changes from C1 to valid C2 token",
      expected: "400 session_ended under local policy"
    },
    {
      id: "I17",
      property: "Independent logout",
      stimulus: "Browser logout then agent reads with live grant",
      expected: "Browser challenged, agent Allowed"
    },
    {
      id: "I18",
      property: "Uncertain effects",
      stimulus: "Commit then lose response, reconcile successful result",
      expected: "Reconciling then Done, one business effect"
    },
    {
      id: "I19",
      property: "Approval expiry",
      stimulus: "Submit at the exact confirmation expiry time",
      expected: "Cancelled, zero commits"
    },
    {
      id: "I20",
      property: "Happy path",
      stimulus: "Agent proposes cancellation, C1 confirms with MFA, fresh retry succeeds",
      expected: "Waiting then Approved then Checking then Committed then Done"
    },
    {
      id: "I21",
      property: "No downgrade",
      stimulus: "Agent supplies invalid proof alongside browser cookie on PAP API",
      expected: "400 mixed_credentials, no direct fallback"
    },
    {
      id: "I22",
      property: "Token independence",
      stimulus: "Close grant during expansion then deliver stale issue event",
      expected: "Closed, prior authority cannot resume"
    }
  ]
};

// src/events.ts
var labels = {
  guest: "Read in browser",
  login: "Sign in as C1",
  out: "Log out",
  badlogin: "Fail login",
  late: "Late callback",
  step: "Request step-up",
  fail: "Fail MFA",
  mfa: "Complete MFA",
  public: "Browse products",
  read: "Read as agent",
  connect: "Request access",
  grant: "Grant read",
  cancel: "Ask to cancel",
  expand: "Request scope",
  allow: "Grant cancellation",
  decline: "Decline consent",
  approve: "Confirm with MFA",
  reject: "Reject request",
  commit: "Submit cancellation",
  done: "Confirm result",
  lost: "Lose response",
  recover: "Reconcile result",
  drop: "Remove token",
  restore: "Attach token",
  refresh: "Refresh token",
  expire: "Expire token",
  end: "End PAP session",
  fresh: "New PAP session",
  disconnect: "Disconnect",
  change: "Change details",
  tick: "Advance 1 min",
  wait: "Advance 5 min",
  invalid: "Bad proof",
  swap: "Switch to C2",
  other: "Read as C2",
  security: "Agent security",
  secure: "Browser security",
  down: "Policy outage",
  mix: "Mixed credentials",
  direct: "Browser cancel",
  send: "Browser submit",
  deny: "Refuse connection",
  version: "Bad version",
  unknown: "Unknown action",
  failure: "Service failure",
  badcode: "Invalid ID token"
};
var base = "connect grant ";
var full = base + "expand allow ";
var proposal = full + "cancel ";
var ready = proposal + "login step mfa approve ";
var both = "guest login guest public read " + base + "read cancel expand allow cancel step mfa approve ";
var paths = [
  both + "commit done",
  both + "disconnect commit guest",
  "public read",
  "guest login guest",
  "badlogin late",
  "invalid",
  base + "read end read fresh read",
  base + "read drop read",
  base + "other",
  base + "cancel expand decline read",
  base + "expire read refresh read",
  full + "security",
  "login secure step fail",
  ready + "change commit",
  ready + "disconnect commit guest",
  ready + "commit commit done",
  base + "down",
  base + "read swap",
  "login " + base + "out read",
  ready + "commit lost recover",
  ready + "wait commit",
  ready + "commit done",
  "login " + base + "mix",
  base + "expand disconnect allow",
  ""
];
function isAction(a) {
  return typeof a === "string" && Object.hasOwn(labels, a);
}
function actions(script) {
  return script.split(" ").filter(Boolean).map((x) => {
    if (!isAction(x)) throw Error("Unknown event");
    return x;
  });
}

// src/fsm/reducer.ts
var rules2 = new Map(
  model.machines.flatMap((m) => m.transitions.map((r) => [r.id, r]))
);
function target(key, from, id) {
  const row = rules2.get(id);
  if (!row || row.id[0] !== key || !row.sources.some((x) => x === from))
    throw Error("Invalid transition");
  return row.target === "=" ? from : row.target;
}
var initial = () => ({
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
  subject: "\u2014",
  ids: [],
  moves: [],
  effects: [],
  event: null,
  note: "Step through the run or press Play. Both paths use the same order."
});
var stamp = (s, type) => ({
  type,
  expectedRevision: s.revision,
  attempt: s.attempt
});
function createMachine({
  owner: owner2,
  other: other2,
  client: client2,
  operation: operation3,
  order: order2,
  grant: grant2,
  proof: proof2,
  issue: issue2,
  evaluate: evaluate2
}) {
  function run(s, id) {
    const row = rules2.get(id);
    const k = id[0], from = s[k];
    if (!row.sources.some((x) => x === from)) return false;
    const to = row.target === "=" ? from : row.target;
    Object.assign(s, { [k]: to });
    s.ids.push(id);
    s.moves.push([id, from, to]);
    s.note = row.effect;
    s.effects.push({ kind: "transition", rule: id });
    return true;
  }
  const live = (s) => s.G === "Live" || s.G === "Extending";
  function valid(s, t) {
    return live(s) && t.client === client2 && t.expires > s.n && t.version === s.v && t.grant === grant2(s);
  }
  const invalidate = (s) => {
    if (s.T === "Waiting" || s.T === "Approved") run(s, "T04");
  };
  function human(s, k) {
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
  function delegation(s, k) {
    const mint = () => {
      s.token = issue2(s);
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
  function actor(s, k, browser) {
    if (browser) {
      if (s.H === "In") {
        run(s, "A01");
        return { kind: "direct", account: owner2, fresh: s.mfa > s.n };
      }
      run(s, "A02");
      return { kind: "guest" };
    }
    if (k === "mix" || k === "version") {
      run(s, k === "mix" ? "A08" : "A03");
      return null;
    }
    run(s, "A04");
    const p = proof2(s), token = k === "swap" || k === "other" ? issue2(s, other2) : s.send ? s.token : null;
    if (k === "invalid" || token && token.client !== p.client) {
      run(s, "A05");
      return null;
    }
    if (s.ended) {
      run(s, "A06");
      return null;
    }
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
  function matches(s, a) {
    const b = s.binding;
    if (!b || s.T !== "Approved" || b.expires <= s.n || b.operation !== operation3 || b.order !== order2 || b.account !== owner2 || s.policy !== b.policy || s.details !== b.details)
      return false;
    return b.kind === "direct" ? a.kind === "direct" && b.login === s.login : a.kind === "agent" && a.proof.client === b.client && b.version === s.v && b.grant === grant2(s);
  }
  function decide3(s, a, op, available = true) {
    return evaluate2(
      a,
      op,
      {
        owner: owner2,
        validToken: a.kind === "agent" && !!a.token && valid(s, a.token),
        scopes: s.wide ? ["orders:read", "orders:cancel"] : ["orders:read"],
        approved: matches(s, a)
      },
      available
    );
  }
  const outcomes = {
    D01: "503 \xB7 Unavailable",
    D02: "403 \xB7 Denied",
    D03: "401 \xB7 Invalid token",
    D04: "200 \xB7 Public",
    D05: "302 \xB7 Sign in",
    D06: "401 \xB7 Token needed",
    D07: "403 \xB7 Wrong owner",
    D08: "403 \xB7 More scope",
    D09: "Step up",
    D10: "202 \xB7 Confirm",
    D11: "200 \xB7 Allowed"
  };
  function request(s, k, op, browser = false) {
    s.A = "New";
    s.D = "Evaluate";
    s.subject = "\u2014";
    const lane = browser ? "b" : "a", a = actor(s, k, browser);
    if (!a) {
      s[lane] = s.note;
      return;
    }
    const d = decide3(s, a, op, k !== "down");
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
        s.effects.push({ kind: "commit", operation: operation3 });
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
          account: owner2,
          operation: operation3,
          order: order2,
          policy: s.policy,
          details: s.details,
          expires: s.limit
        };
        s.binding = a.kind === "agent" ? {
          ...common,
          kind: "agent",
          client: a.proof.client,
          grant: grant2(s),
          version: s.v
        } : { ...common, kind: "direct", login: s.login };
      }
    }
  }
  function transaction(s, k) {
    switch (k) {
      case "approve":
        if (s.binding && s.limit > s.n && s.H === "In" && s.mfa > s.n && s.binding.account === owner2 && run(s, "T02")) {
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
          s.effects.push({ kind: "reconcile", operation: operation3 });
        break;
      case "tick":
      case "wait":
        s.n += k === "tick" ? 1 : 5;
        s.note = "Clock advanced. Tokens last 15 minutes and approvals last 5.";
        if (s.limit <= s.n) invalidate(s);
        break;
    }
  }
  function transition2(previous, event) {
    const k = event.type;
    const s = {
      ...previous,
      ids: [],
      moves: [],
      effects: [],
      note: "",
      event: k
    };
    if (!isAction(k) || event.expectedRevision !== s.revision || event.attempt !== s.attempt) {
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
        k;
    }
    if (!s.note)
      s.note = "Ignored. This event has no valid transition in the current state.";
    return s;
  }
  const advance2 = (s, k) => transition2(s, stamp(s, k));
  const replay2 = (script) => actions(script).reduce((s, k) => advance2(s, k), initial());
  return { advance: advance2, replay: replay2, decide: decide3, transition: transition2 };
}

// src/fixtures.ts
var fixtures_exports = {};
__export(fixtures_exports, {
  client: () => client,
  grant: () => grant,
  issue: () => issue,
  operation: () => operation,
  order: () => order,
  other: () => other,
  owner: () => owner,
  proof: () => proof
});
var order = "O42";
var owner = "C1";
var other = "C2";
var client = "P1";
var operation = "cancel-O42-1";
var grant = (s) => "grant-" + s.v;
var proof = (s) => ({ client, pairwise: "pair-C1", session: "S" + s.sid });
var issue = (s, account = owner) => ({
  account,
  client,
  grant: grant(s),
  version: s.v,
  expires: s.n + 15,
  scopes: s.wide ? ["orders:read", "orders:cancel"] : ["orders:read"]
});

// src/services/contract.ts
import { z } from "zod";
var name = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/);
var scope = z.string().regex(/^[a-z][a-z0-9-]*:[a-z][a-z0-9-]*$/);
var approval = z.strictObject({
  assurance: z.literal("mfa"),
  expiresIn: z.int().min(1).max(900),
  singleUse: z.literal(true)
});
var fact = z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.]{0,79}$/);
var condition = z.union([
  z.strictObject({
    fact,
    operator: z.literal("equals"),
    value: z.union([z.boolean(), z.string(), z.int()])
  }),
  z.strictObject({
    fact,
    operator: z.enum(["lte", "gte"]),
    value: z.int().nonnegative()
  }),
  z.strictObject({ fact, operator: z.enum(["lte", "gte"]), valueFrom: fact })
]);
var scoped = { scopes: z.array(scope).min(1) };
var conditional = {
  access: z.literal("conditional"),
  ...scoped,
  conditions: z.array(condition).min(1)
};
var agent = z.union([
  z.strictObject({ access: z.literal("public") }),
  z.strictObject({ access: z.literal("prohibited") }),
  z.strictObject({ access: z.literal("allowed"), ...scoped }),
  z.strictObject({ access: z.literal("approval"), ...scoped, approval }),
  z.strictObject({ ...conditional, onFailure: z.literal("deny") }),
  z.strictObject({
    ...conditional,
    onFailure: z.literal("approval"),
    approval
  })
]);
var operation2 = z.strictObject({
  id: name,
  method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]),
  path: z.string().regex(
    /^\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\})(?:\/(?:[a-zA-Z0-9_-]+|\{[a-zA-Z][a-zA-Z0-9_]*\}))*$/
  ),
  summary: z.string().trim().min(1).max(200),
  human: z.enum(["public", "authenticated", "mfa", "approval", "prohibited"]),
  ownership: z.enum(["required", "none"]),
  agent
});
var schema = z.strictObject({
  id: name,
  version: z.string().regex(/^\d+\.\d+\.\d+$/),
  scopes: z.record(scope, z.string().trim().min(1).max(240)),
  operations: z.array(operation2).min(1)
});
function defineService(input) {
  return schema.parse(input);
}

// src/services/examples.ts
var approval2 = { assurance: "mfa", expiresIn: 300, singleUse: true };
var retail = defineService({
  id: "retail",
  version: "1.0.0",
  scopes: {
    "orders:read": "Read your order",
    "orders:cancel": "Request cancellation with customer confirmation"
  },
  operations: [
    {
      id: "products",
      method: "GET",
      path: "/products",
      summary: "Browse products",
      human: "public",
      ownership: "none",
      agent: { access: "public" }
    },
    {
      id: "read",
      method: "GET",
      path: "/orders/{orderId}",
      summary: "Read an order",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["orders:read"] }
    },
    {
      id: "cancel",
      method: "POST",
      path: "/orders/{orderId}/cancel",
      summary: "Request cancellation",
      human: "approval",
      ownership: "required",
      agent: { access: "approval", scopes: ["orders:cancel"], approval: approval2 }
    },
    {
      id: "security",
      method: "GET",
      path: "/account/security",
      summary: "Review security settings",
      human: "mfa",
      ownership: "required",
      agent: { access: "prohibited" }
    }
  ]
});
var banking = defineService({
  id: "banking",
  version: "1.0.0",
  scopes: {
    "accounts:read": "Read account balance",
    "payments:create": "Request payment to an existing payee"
  },
  operations: [
    {
      id: "balance",
      method: "GET",
      path: "/accounts/{accountId}/balance",
      summary: "Read balance",
      human: "authenticated",
      ownership: "required",
      agent: { access: "allowed", scopes: ["accounts:read"] }
    },
    {
      id: "payment",
      method: "POST",
      path: "/accounts/{accountId}/payments",
      summary: "Request payment",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["payments:create"],
        conditions: [
          { fact: "knownPayee", operator: "equals", value: true },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" }
        ],
        onFailure: "deny"
      }
    }
  ]
});
var travel = defineService({
  id: "travel",
  version: "1.0.0",
  scopes: { "bookings:change": "Request a booking change" },
  operations: [
    {
      id: "rebook",
      method: "POST",
      path: "/bookings/{bookingId}/change",
      summary: "Change booking",
      human: "mfa",
      ownership: "required",
      agent: {
        access: "conditional",
        scopes: ["bookings:change"],
        conditions: [
          { fact: "currency", operator: "equals", value: "GBP" },
          { fact: "amountMinor", operator: "lte", value: 1e4 },
          { fact: "amountMinor", operator: "lte", valueFrom: "allowanceMinor" }
        ],
        onFailure: "approval",
        approval: approval2
      }
    }
  ]
});

// src/services/registry.ts
function required(op) {
  return "scopes" in op.agent ? op.agent.scopes : [];
}
function prohibited(op, a) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  return op.human === "prohibited" || mode === "prohibited";
}
function authorise(op, a, c) {
  const mode = a.kind === "agent" ? op.agent.access : op.human;
  if (prohibited(op, a)) return "D02";
  if (a.kind === "agent" && a.token) {
    if (a.proof.client !== a.token.client) return "D03";
    if (c.validToken === "unknown") return "D01";
    if (!c.validToken) return "D03";
  }
  if (mode === "public") return "D04";
  if (a.kind === "guest") return "D05";
  if (a.kind === "agent" && !a.token) return "D06";
  const user = a.kind === "direct" ? a.account : a.token?.account;
  if (!user) return "D07";
  if (op.ownership === "required" && !c.owner) return "D01";
  if (op.ownership === "required" && user !== c.owner) return "D07";
  if (a.kind === "direct") {
    if ((op.human === "mfa" || op.human === "approval") && !a.fresh)
      return "D09";
    return op.human === "approval" ? "D10" : "D11";
  }
  const p = op.agent;
  if (!("scopes" in p) || !p.scopes.every(
    (x) => a.token?.scopes.some((y) => y === x) && c.scopes.includes(x)
  ))
    return "D08";
  if (p.access === "approval") return "D10";
  if (p.access === "allowed") return "D11";
  const read = (key) => c.facts && Object.hasOwn(c.facts, key) ? c.facts[key] : void 0;
  let pass = true;
  for (const test of p.conditions) {
    const x = read(test.fact), y = "valueFrom" in test ? read(test.valueFrom) : test.value;
    if (x === void 0 || y === void 0 || typeof x !== typeof y)
      return "D01";
    if (test.operator === "equals") {
      if (x !== y) pass = false;
    } else {
      if (typeof x !== "number" || typeof y !== "number" || ![x, y].every((n) => Number.isSafeInteger(n) && n >= 0))
        return "D01";
      if (test.operator === "lte" ? x > y : x < y) pass = false;
    }
  }
  return pass ? "D11" : p.onFailure === "deny" ? "D02" : "D10";
}

// src/policy.ts
function decide(entry, a, ctx, approved = false) {
  const decision = authorise(entry, a, ctx);
  return decision === "D10" && approved ? "D11" : decision;
}

// src/retail-policy.ts
var operations = new Map(retail.operations.map((op) => [op.id, op]));
var policy = Object.freeze(
  Object.fromEntries([
    ...retail.operations.map((op) => [op.id, required(op)[0] ?? null]),
    ["unknown", null]
  ])
);
function evaluate(a, op, ctx, available = true) {
  const entry = operations.get(op);
  if (!entry) return "D02";
  const context = available ? ctx : { scopes: ctx.scopes, validToken: "unknown" };
  return decide(entry, a, context, ctx.approved);
}

// src/engine.ts
var { advance, replay, decide: decide2, transition } = createMachine({
  ...fixtures_exports,
  evaluate
});
export {
  advance,
  decide2 as decide,
  initial,
  policy,
  replay,
  stamp,
  target,
  transition
};
