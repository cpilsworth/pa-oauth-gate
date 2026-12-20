export const labels = {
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
  badcode: "Invalid ID token",
};
const base = "connect grant ",
  full = base + "expand allow ",
  proposal = full + "cancel ",
  // Approval needs the account holder signed in with fresh MFA.
  ready = proposal + "login step mfa approve ",
  both =
    "guest login guest public read " +
    base +
    "read cancel expand allow cancel step mfa approve ";
export const paths = [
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
  "",
];

export type Action = keyof typeof labels;
export function isAction(a: unknown): a is Action {
  return typeof a === "string" && Object.hasOwn(labels, a);
}
export function actions(script: string): Action[] {
  return script
    .split(" ")
    .filter(Boolean)
    .map((x) => {
      if (!isAction(x)) throw Error("Unknown event");
      return x;
    });
}
