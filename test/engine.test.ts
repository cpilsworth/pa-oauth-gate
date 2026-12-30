import { createMachine } from "../src/fsm/reducer";
import * as fixtures from "../src/fixtures";
import { evaluate } from "../src/retail-policy";
import { test, expect } from "vitest";
import fc from "fast-check";
import { model } from "../src/catalogue";
import {
  advance,
  initial,
  replay,
  stamp,
  transition,
  decide,
} from "../src/engine";
import { actions, paths, labels, type Action } from "../src/events";
import { proof, issue, owner, other } from "../src/fixtures";
import type { State } from "../src/domain";
const read = "connect grant ",
  wide = read + "expand allow ",
  ready = wide + "cancel login step mfa approve ";
const ids = new Set<string>();
function trace(script: string) {
  let s = initial();
  return actions(script).map((k) => {
    s = advance(s, k);
    s.ids.forEach((id) => ids.add(id));
    return s;
  });
}
const expected: [string, Partial<State>][] = [
  ["D04 D06", { D: "Challenge" }],
  ["D05 H04 D11", { H: "In" }],
  ["H03", { H: "Out" }],
  ["A05", { A: "Rejected" }],
  ["D11 A06 D11", { G: "Live" }],
  ["D11 D06", { G: "Live" }],
  ["D07", { D: "Denied" }],
  ["D08 G05 D11", { wide: false }],
  ["D03 G07 D11", { G: "Live" }],
  ["D02", { D: "Denied" }],
  ["D09 H08", { mfa: 0, H: "In" }],
  ["T02 T04", { T: "Cancelled" }],
  ["T02 G08 D03 D11", { G: "Closed", H: "In" }],
  ["T07 T08", { T: "Done", a: "Duplicate blocked" }],
  ["D01", { D: "Unavailable" }],
  ["D11 A06", { A: "Rejected" }],
  ["H09 D11", { H: "Out" }],
  ["T09 T10", { T: "Done" }],
  ["T04", { n: 5, T: "Cancelled" }],
  ["T01 T02 T05 D11 T07 T08", { T: "Done" }],
  ["A08", { A: "Rejected" }],
  ["G04 G08", { G: "Closed" }],
];
model.scenarios.forEach((c, i) =>
  test(c.id + " " + c.property, () => {
    const states = trace(paths[i + 2]!),
      [seq, end] = expected[i]!;
    const seen = states.flatMap((s) => s.ids);
    let n = 0;
    for (const id of seen) if (id === seq.split(" ")[n]) n++;
    expect(n).toBe(seq.split(" ").length);
    expect(states.at(-1)).toMatchObject(end);
    expect(
      states.flatMap((s) => s.effects).filter((e) => e.kind === "commit"),
    ).toHaveLength([13, 17, 19].includes(i) ? 1 : 0);
  }),
);
test("all catalogue transitions have a witness", () => {
  for (const path of [
    ...paths,
    "version",
    "badcode",
    "login step mfa direct approve send done",
    "connect deny connect grant disconnect connect",
    "unknown",
    wide + "cancel reject",
    ready + "drop commit",
    ready + "commit failure",
  ])
    trace(path);
  expect(
    model.machines
      .flatMap((m) => m.transitions.map((t) => t.id))
      .filter((id) => !ids.has(id)),
  ).toEqual([]);
});
test("every rule names a declared owner, and every owner is used", () => {
  const owners = Object.keys(model.owners);
  const used = model.machines.flatMap((m) =>
    m.transitions.map((t): string => t.owner),
  );
  expect(used.filter((o) => !owners.includes(o))).toEqual([]);
  expect(owners.filter((o) => !used.includes(o))).toEqual([]);
});
test("two workers can propose, only one revision wins", () => {
  const s = replay(ready),
    a = stamp(s, "commit"),
    b = stamp(s, "commit");
  const first = transition(s, a),
    loser = transition(first, b);
  expect(first.commits).toBe(1);
  expect(loser.effects).toEqual([]);
  expect(transition(advance(s, "disconnect"), a).commits).toBe(0);
  expect(advance(first, "disconnect").commits).toBe(1);
});
test("late issuer completion cannot update a replacement grant", () => {
  const s = replay(read + "expand"),
    pending = stamp(s, "allow");
  const r = replay(read + "expand disconnect connect grant expand");
  expect(
    transition(r, { ...pending, expectedRevision: r.revision }).effects,
  ).toEqual([]);
});
test("stale operation or wrong channel cannot commit", () => {
  const s = replay(ready);
  for (const r of [
    { ...s, policy: 2 },
    { ...s, details: 2 },
    { ...s, v: 7 },
  ])
    expect(advance(r, "commit").commits).toBe(0);
  expect(advance(s, "send").commits).toBe(0);
  expect(replay("login step mfa direct approve send done").T).toBe("Done");
});
test("scope intersection and ownership", () => {
  const s = replay(wide),
    token = issue(s);
  expect(
    decide(
      s,
      {
        kind: "agent",
        proof: proof(s),
        token: { ...token, scopes: ["orders:read"] },
      },
      "cancel",
    ),
  ).toBe("D08");
  expect(
    decide(s, { kind: "direct", account: other, fresh: true }, "read"),
  ).toBe("D07");
  expect(
    decide(s, { kind: "direct", account: owner, fresh: true }, "read"),
  ).toBe("D11");
});
const choices = fc.constantFrom(...(Object.keys(labels) as Action[]));
const config = { seed: Number(process.env.SEED ?? 421019), numRuns: 1000 };
test("determinism, immutability, bounded effects and authority on generated journeys", () => {
  fc.assert(
    fc.property(
      fc.constantFrom("", read, wide, ready, "login step mfa direct approve"),
      fc.array(choices, { minLength: 10, maxLength: 60 }),
      (prefix, steps) => {
        let s = replay(prefix);
        for (const k of steps) {
          const before = JSON.stringify(s),
            next = advance(s, k);
          if (
            JSON.stringify(s) !== before ||
            JSON.stringify(next) !== JSON.stringify(advance(s, k))
          )
            throw Error("Impure");
          if (next.commits > 1 || next.commits < s.commits)
            throw Error("Commit count");
          if (next.ids.includes("T02") && (s.H !== "In" || s.mfa <= s.n))
            throw Error("Approval without fresh MFA");
          if (next.effects.some((e) => e.kind === "commit")) {
            if (
              s.T !== "Approved" ||
              s.limit <= s.n ||
              next.D !== "Allowed" ||
              !s.binding ||
              s.binding.details !== s.details ||
              s.binding.policy !== s.policy
            )
              throw Error("Approval");
            if (k === "commit") {
              if (
                s.binding.kind !== "agent" ||
                s.ended ||
                !s.send ||
                s.until <= s.n ||
                !s.wide ||
                s.v !== s.binding.version ||
                !["Live", "Extending"].includes(s.G)
              )
                throw Error("Delegation");
            } else if (
              k !== "send" ||
              s.H !== "In" ||
              s.mfa <= s.n ||
              s.binding.kind !== "direct"
            )
              throw Error("Direct");
          }
          if (
            next.A === "Rejected" &&
            next.effects.some((e) => e.kind === "commit")
          )
            throw Error("Rejected");
          s = next;
        }
      },
    ),
    config,
  );
});
test("arbitrary serialisations of revocation, expiry and concurrent submissions", () => {
  fc.assert(
    fc.property(
      fc.shuffledSubarray(
        ["commit", "commit", "disconnect", "wait", "change"] as const,
        { minLength: 5 },
      ),
      (events) => {
        const s = replay(ready + events.join(" "));
        expect(s.commits).toBe(events[0] === "commit" ? 1 : 0);
      },
    ),
    config,
  );
});
test("revocation remains final through retries, refreshes and later browser events", () => {
  const after = fc.constantFrom(
    "refresh",
    "restore",
    "read",
    "commit",
    "approve",
    "login",
    "mfa",
    "step",
    "tick",
    "fresh",
    "drop",
    "end",
    "allow",
    "expand",
  );
  fc.assert(
    fc.property(fc.array(after, { maxLength: 40 }), (events) => {
      let s = replay(ready + "disconnect");
      for (const k of [...events, "commit"] as Action[]) {
        s = advance(s, k);
        if (s.commits !== 0 || s.G !== "Closed" || s.T !== "Cancelled")
          throw Error("Revoked approval revived");
      }
    }),
    config,
  );
});

test("independent scenarios cannot confirm each other's order", () => {
  const alternate = createMachine({ ...fixtures, evaluate, order: "O99" });
  const pending = alternate.replay(ready);
  expect(pending.binding?.order).toBe("O99");
  expect(advance(pending, "commit").commits).toBe(0);
  expect(alternate.advance(pending, "commit").commits).toBe(1);
});
