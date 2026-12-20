import { test, expect } from "vitest";
import fc from "fast-check";
import { patternsOverlap, matchGlob, classify } from "../src/browser/policy";
import { compilePolicyRows } from "../src/browser/policy-publisher";

test("patterns sharing a concrete witness always overlap, in either order", () => {
  const atom = fc.constantFrom("x", "a", "b", "/", "-", ".");
  const pair = fc.tuple(
    atom,
    fc.integer({ min: 0, max: 2 }),
    fc.integer({ min: 0, max: 2 }),
  );
  fc.assert(
    fc.property(fc.array(pair, { minLength: 1, maxLength: 14 }), (parts) => {
      const render = (i: 1 | 2) =>
        "/" +
        parts
          .map((row) =>
            row[i] === 0 ? row[0] : row[i] === 1 && row[0] !== "/" ? "*" : "**",
          )
          .join("");
      const path = "/" + parts.map((r) => r[0]).join(""),
        a = render(1),
        b = render(2);
      expect(matchGlob(a, path) && matchGlob(b, path)).toBe(true);
      expect(patternsOverlap(a, b) && patternsOverlap(b, a)).toBe(true);
    }),
    { seed: 421019, numRuns: 500 },
  );
});
test("accepted policies classify independently of DA row order", () => {
  const rows = [
    { path: "/catalog/**", tier: "public" },
    { path: "/catalog/uk/**", tier: "protected" },
    { path: "/catalog/uk/account", tier: "secured" },
    { path: "/catalog/de/**", tier: "protected" },
  ];
  fc.assert(
    fc.property(
      fc.shuffledSubarray(rows, { minLength: rows.length }),
      (order) => {
        const result = compilePolicyRows(order, { siteId: "org/site" });
        expect(result.errors).toEqual([]);
        const policy = {
          default_tier: "protected" as const,
          rules: result.payload.rules,
        };
        expect(
          [
            "/catalog",
            "/catalog/uk",
            "/catalog/uk/account",
            "/catalog/de/home",
          ].map((p) => classify(p, policy).tier),
        ).toEqual(["public", "protected", "secured", "protected"]);
      },
    ),
    { seed: 421019 },
  );
});
test("ambiguous legacy snapshots fail closed in both orders", () => {
  const rules = [
    { path: "/catalog/*-sale", tier: "public" as const },
    { path: "/catalog/*-vip-*", tier: "protected" as const },
  ];
  for (const order of [rules, [...rules].reverse()]) {
    expect(() =>
      classify("/catalog/summer-vip-sale", {
        default_tier: "protected",
        rules: order,
      }),
    ).toThrow(/Ambiguous/);
  }
});
