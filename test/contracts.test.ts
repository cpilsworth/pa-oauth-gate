import { expect, test } from "vitest";
import {
  examples,
  retail,
  travel,
  banking,
  compile,
  fromOpenAPI,
  privateDocument,
  authorise,
  required,
  commitGuard,
  reviewApproval,
  binding,
  type Prepared,
  type Confirmation,
} from "../src/services";
import { proof, issue, other, owner } from "../src/fixtures";
import { initial } from "../src/engine";
import type { Scope } from "../src/domain";
const registry = compile(examples);
const facts = {
  knownPayee: true,
  currency: "GBP",
  amountMinor: 10000,
  allowanceMinor: 15000,
};
function agent(scopes: string[]) {
  return {
    kind: "agent" as const,
    proof: proof(initial()),
    token: { ...issue(initial()), scopes: scopes as Scope[], expires: 2000 },
  };
}
const guest = { kind: "guest" } as const;
const human = { kind: "direct", account: owner, fresh: true } as const;
for (const s of examples) {
  test(s.id + " private OpenAPI round trip", () =>
    expect(fromOpenAPI(privateDocument(s, "https://issuer.example"))).toEqual(
      s,
    ),
  );
  for (const o of s.operations) {
    const scopes = required(o),
      ctx = { owner, facts, scopes, validToken: true },
      a = agent(scopes);
    test(s.id + "/" + o.id + " direct and agent profiles", () => {
      expect(authorise(o, human, ctx)).toBe(
        { public: "D04", approval: "D10" }[o.human as string] ?? "D11",
      );
      expect(authorise(o, guest, ctx)).toBe(
        o.human === "public" ? "D04" : "D05",
      );
      if (o.human === "mfa" || o.human === "approval")
        expect(authorise(o, { ...human, fresh: false }, ctx)).toBe("D09");
      expect(authorise(o, a, ctx)).toBe(
        {
          prohibited: "D02",
          public: "D04",
          conditional: "D11",
          allowed: "D11",
          approval: "D10",
        }[o.agent.access],
      );
    });
    if (scopes.length)
      test(s.id + "/" + o.id + " requires grant, token and account", () => {
        expect(authorise(o, { ...a, token: null }, ctx)).toBe("D06");
        expect(authorise(o, a, { ...ctx, validToken: false })).toBe("D03");
        expect(authorise(o, a, { ...ctx, owner: other })).toBe("D07");
        for (const x of scopes) {
          const partial = scopes.filter((y) => x !== y);
          expect(authorise(o, a, { ...ctx, scopes: partial })).toBe("D08");
          expect(authorise(o, agent(partial), ctx)).toBe("D08");
        }
      });
  }
}
test("privacy and concrete matching", () => {
  const docs = JSON.stringify(
    registry.documents("https://example.com", "https://auth.example", "Shop"),
  );
  for (const x of [
    "knownPayee",
    "allowanceMinor",
    "10000",
    "/account/security",
    "x-authorisation",
  ])
    expect(docs).not.toContain(x);
  expect(registry.match("GET", "/orders/456")?.params.orderId).toBe("456");
  for (const path of [
    "/orders/",
    "/orders//x",
    "/orders/%2F",
    "/orders/..",
    "/orders/a/b",
  ])
    expect(registry.match("GET", path)).toBeUndefined();
});
test("ambiguous paths, duplicate scopes, undeclared scopes and invalid public access fail compilation", () => {
  const read = retail.operations[1]!;
  for (const operation of [
    { ...read, id: "alt", path: "/orders/static" },
    {
      ...read,
      id: "alt",
      path: "/other",
      agent: { access: "allowed", scopes: ["other:read"] },
    },
    {
      ...read,
      id: "alt",
      path: "/other",
      agent: { access: "allowed", scopes: ["orders:read", "orders:read"] },
    },
    { ...read, id: "alt", path: "/other", agent: { access: "public" } },
  ]) {
    expect(() =>
      compile([{ ...retail, operations: [read, operation] }]),
    ).toThrow();
  }
});
test("AND conditions, thresholds, missing evidence and hard denials", () => {
  const change = travel.operations[0]!,
    scopes = required(change),
    a = agent(scopes);
  const check = (f: Record<string, string | boolean | number>) =>
    authorise(change, a, { owner, scopes, validToken: true, facts: f });
  expect(check(facts)).toBe("D11");
  expect(check({ ...facts, amountMinor: 10001 })).toBe("D10");
  expect(check({ ...facts, allowanceMinor: 9999 })).toBe("D10");
  expect(check({ ...facts, amountMinor: -1 })).toBe("D01");
  expect(check({ currency: "USD" })).toBe("D01");
  const payment = banking.operations[1]!,
    permissions = required(payment);
  expect(
    authorise(payment, agent(permissions), {
      owner,
      scopes: permissions,
      validToken: true,
      facts: { ...facts, knownPayee: false },
    }),
  ).toBe("D02");
});
test("conditional commit rechecks binding, versions, authority and exact expiry", () => {
  const match = registry.match("POST", "/orders/123/cancel")!,
    scopes = required(match.operation),
    a = agent(scopes);
  const p: Prepared = {
    match,
    id: "request1",
    resourceVersion: "v1",
    policyVersion: "p1",
    detailsDigest: "digest",
    context: { owner, scopes, validToken: true },
  };
  const expected = binding(p, a),
    guard = commitGuard(expected);
  const confirmation = {
    account: owner,
    binding: expected,
    assurance: "mfa" as const,
    confirmedAt: 1000,
  };
  const pending = { id: p.id, actor: a, expected, expires: 1250 };
  expect(reviewApproval(pending, p, 1249, owner, 1000)).toBe("commit");
  expect(reviewApproval(pending, p, 1250, owner, 1000)).toBe("cancel");
  expect(reviewApproval(pending, p, 1249, other, 1000)).toBe("refuse");
  expect(
    reviewApproval(pending, { ...p, id: "another" }, 1249, owner, 1000),
  ).toBe("refuse");
  expect(guard(p, a, 1299, confirmation)).toBe("commit");
  expect(guard(p, a, 1300, confirmation)).toBe("cancel");
  expect(guard(p, a, 1200)).toBe("refuse");
  for (const x of [
    { ...p, detailsDigest: "changed" },
    { ...p, resourceVersion: "v2" },
    { ...p, policyVersion: "p2" },
    { ...p, context: { ...p.context, validToken: false } },
  ])
    expect(guard(x, a, 1200, confirmation)).toBe("cancel");
  // Another principal cannot consume or cancel this approval.
  const regranted = {
    ...a,
    token: { ...a.token, version: a.token.version + 1 },
  };
  expect(guard(p, regranted, 1200, confirmation)).toBe("refuse");
});

import { memoryService } from "../src/services";
test("single-process service accepts a prepared ID at most once", async () => {
  const match = registry.match("POST", "/orders/123/cancel")!,
    scopes = required(match.operation),
    actor = agent(scopes);
  const current: Prepared = {
    id: "one",
    match,
    resourceVersion: "a",
    policyVersion: "b",
    detailsDigest: "example",
    context: { owner, validToken: true, scopes },
  };
  const expected = binding(current, actor);
  const service = memoryService(
    async () => current,
    () => ({
      current,
      actor,
      now: 1200,
      confirmation: {
        binding: expected,
        account: owner,
        assurance: "mfa",
        confirmedAt: 1100,
      },
    }),
    (p) => p.id,
  );
  const p = await service.prepare({}, actor);
  const results = await Promise.allSettled([
    service.commit(p.id, commitGuard(expected)),
    service.commit(p.id, commitGuard(expected)),
  ]);
  expect(results.map((r) => r.status)).toEqual(["fulfilled", "rejected"]);
});

test("a cancelled approval never revives, and a premature commit cancels nothing", async () => {
  const match = registry.match("POST", "/orders/123/cancel")!,
    scopes = required(match.operation),
    actor = agent(scopes);
  const prepared: Prepared = {
    id: "two",
    match,
    resourceVersion: "a",
    policyVersion: "b",
    detailsDigest: "original",
    context: { owner, validToken: true, scopes },
  };
  const expected = binding(prepared, actor);
  let current = prepared,
    confirmation: Confirmation | undefined;
  const service = memoryService(
    async () => prepared,
    () => ({
      current,
      actor,
      now: 1200,
      ...(confirmation && { confirmation }),
    }),
    (p) => p.id,
  );
  // T stays Waiting: committing before confirmation is refused, not cancelled.
  await expect(service.commit("two", commitGuard(expected))).rejects.toThrow();
  confirmation = {
    binding: expected,
    account: owner,
    assurance: "mfa",
    confirmedAt: 1100,
  };
  // T04: the details change, so the approval is cancelled for good.
  current = { ...prepared, detailsDigest: "changed" };
  await expect(service.commit("two", commitGuard(expected))).rejects.toThrow();
  current = prepared;
  expect(commitGuard(expected)(current, actor, 1200, confirmation)).toBe(
    "commit",
  );
  await expect(service.commit("two", commitGuard(expected))).rejects.toThrow();
});
test("direct cancellation needs matching confirmation and the same live MFA session", () => {
  const match = registry.match("POST", "/orders/123/cancel")!;
  const p: Prepared = {
    id: "one",
    resourceVersion: "v1",
    policyVersion: "p1",
    detailsDigest: "a",
    match,
    context: { owner, validToken: false, scopes: [] },
  };
  const actor = { ...human, session: "session-1" };
  const expected = binding(p, actor);
  const guard = commitGuard(expected);
  const confirmation = {
    binding: expected,
    account: owner,
    assurance: "mfa" as const,
    confirmedAt: 1000,
  };
  expect(guard(p, actor, 1100)).toBe("refuse");
  expect(guard(p, actor, 1100, confirmation)).toBe("commit");
  expect(guard(p, { ...actor, session: "new-login" }, 1100, confirmation)).toBe(
    "refuse",
  );
  expect(guard(p, { ...actor, fresh: false }, 1100, confirmation)).toBe(
    "cancel",
  );
  expect(guard(p, actor, 1300, confirmation)).toBe("cancel");
});
test("contracts cannot grant public or prohibited human rights to an agent", () => {
  const service = examples.find((s) => s.id === "retail")!;
  for (const human of ["authenticated", "prohibited"]) {
    expect(() =>
      compile([
        { ...service, operations: [{ ...service.operations[0], human }] },
      ]),
    ).toThrow("Delegation exceeds human access");
  }
});
test("human approval needs an agent approval policy, which supplies its expiry", () => {
  const service = examples.find((s) => s.id === "retail")!,
    read = service.operations.find((o) => o.id === "read")!;
  expect(() =>
    compile([
      {
        ...service,
        operations: [{ ...read, method: "POST", human: "approval" }],
      },
    ]),
  ).toThrow("Delegation exceeds human access");
});
test("an unreachable grant authority gives D01 only where the token matters", () => {
  const retail = examples.find((s) => s.id === "retail")!,
    op = (id: string) => retail.operations.find((o) => o.id === id)!;
  for (const id of ["products", "read", "cancel"]) {
    const a = agent(required(op(id)));
    const ctx = {
      owner,
      scopes: required(op(id)),
      validToken: "unknown" as const,
    };
    expect(authorise(op(id), a, ctx)).toBe("D01");
    expect(authorise(op(id), { ...a, token: null }, ctx)).not.toBe("D01");
  }
  expect(
    authorise(op("security"), agent([]), {
      owner,
      scopes: [],
      validToken: "unknown",
    }),
  ).toBe("D02");
});

import fc from "fast-check";
test("an increase in delegated allowance cannot silently release a pending booking", async () => {
  const match = registry.match("POST", "/bookings/B1/change")!;
  const scopes = required(match.operation),
    actor = agent(scopes);
  const prepared = (amountMinor: number, allowanceMinor: number): Prepared => ({
    id: "booking",
    resourceVersion: "r1",
    policyVersion: "p1",
    detailsDigest: "same price and change",
    match,
    context: {
      owner,
      scopes,
      validToken: true,
      facts: { amountMinor, allowanceMinor, currency: "GBP" },
    },
  });
  const start = prepared(8500, 8000),
    expected = binding(start, actor);
  expect(authorise(match.operation, actor, start.context)).toBe("D10");
  let current = prepared(8500, 9000);
  const service = memoryService(
    async () => start,
    () => ({
      current,
      actor,
      now: 1000,
      confirmation: {
        binding: expected,
        account: owner,
        assurance: "mfa",
        confirmedAt: 999,
      },
    }),
    (p) => p.id,
  );
  await expect(
    service.commit("booking", commitGuard(expected)),
  ).rejects.toThrow();
  current = start;
  await expect(
    service.commit("booking", commitGuard(expected)),
  ).rejects.toThrow();
  fc.assert(
    fc.property(
      fc.integer({ min: 1, max: 10000 }),
      fc.nat(10000),
      (amount, extra) => {
        const pending = prepared(amount, amount - 1),
          raised = prepared(amount, amount + extra);
        const guard = commitGuard(binding(pending, actor));
        expect(guard(pending, actor, 1000)).toBe("refuse");
        expect(guard(raised, actor, 1000)).toBe("cancel");
        expect(commitGuard(binding(raised, actor))(raised, actor, 1000)).toBe(
          "commit",
        );
      },
    ),
    { seed: 421019, numRuns: 300 },
  );
});
test("each authorised delegated read is bounded by the owner, grant and token", () => {
  const op = registry.match("GET", "/orders/O42")!.operation;
  fc.assert(
    fc.property(
      fc.boolean(),
      fc.boolean(),
      fc.boolean(),
      fc.boolean(),
      fc.boolean(),
      (owns, live, inGrant, inToken, available) => {
        const actor = agent(inToken ? ["orders:read"] : []);
        const decision = authorise(op, actor, {
          owner: owns ? owner : other,
          validToken: available ? live : "unknown",
          scopes: inGrant ? ["orders:read"] : [],
        });
        expect(decision === "D11").toBe(
          owns && live && inGrant && inToken && available,
        );
      },
    ),
    { seed: 421019, numRuns: 300 },
  );
});
