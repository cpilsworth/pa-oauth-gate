import type { AccessPolicy, Tier } from "./types";

type PathMatcher = (path: unknown) => boolean;

interface CompiledRule {
  tier: Tier;
  audience: string[] | undefined;
  match: PathMatcher;
  _s: number;
}

export interface Classification {
  tier: Tier;
  audience: string[] | undefined;
}

// Compilation caches (S4). Building a RegExp per rule per request is wasteful on
// the hot path, so we compile each rule's matcher + specificity once and reuse
// it for every request that shares the same policy/pattern-array reference.
// config.ts and policy-snapshot.ts keep those references stable across requests
// in a warm isolate, so this memoizes across requests, not just within one.
const compiledPolicies = new WeakMap<AccessPolicy, CompiledRule[]>();
const compiledMatcherLists = new WeakMap<unknown[], PathMatcher[]>();

/**
 * Resolve a request path to its tier and (optional) required audience using the
 * most-specific matching rule. "Most specific" = the rule whose pattern has the
 * longest literal prefix before any `*`; an exact (wildcard-free) pattern always
 * wins over a glob. Unmatched paths fall to `policy.default_tier`.
 */
export function classify(
  pathname: string,
  policy: AccessPolicy,
): Classification {
  // Also reject ambiguous legacy snapshots and static configuration at runtime.
  let best: CompiledRule | undefined;
  for (const rule of compilePolicy(policy)) {
    if (best && rule._s < best._s) break;
    if (!rule.match(pathname)) continue;
    if (best) throw Error("Ambiguous access policy");
    best = rule;
  }
  if (best) return { tier: best.tier, audience: best.audience };
  return { tier: policy.default_tier, audience: undefined };
}

/** True if `path` matches any pattern in `patterns` (used for worker-managed paths). */
export function matchesAny(patterns: unknown, path: string): boolean {
  for (const match of compileMatcherList(patterns)) {
    if (match(path)) return true;
  }
  return false;
}

/** Authenticated-session authorization: empty/absent audience = any session OK. */
export function isAuthorized(
  session: { groups?: unknown },
  audience: string[] | undefined,
): boolean {
  if (!audience || audience.length === 0) return true;
  const groups: unknown[] = Array.isArray(session.groups) ? session.groups : [];
  return audience.some((a) => groups.includes(a));
}

export function specificity(pattern: string): number {
  const star = pattern.indexOf("*");
  if (star === -1) return Number.MAX_SAFE_INTEGER; // exact patterns rank above any glob
  return pattern.slice(0, star).length; // else longest literal prefix wins
}

export function matchGlob(pattern: unknown, path: unknown): boolean {
  if (typeof pattern !== "string" || typeof path !== "string") return false;
  if (!pattern.includes("*")) return pattern === path;
  return patternToRegExp(pattern).test(path);
}

function compilePolicy(policy: AccessPolicy): CompiledRule[] {
  let compiled = compiledPolicies.get(policy);
  if (!compiled) {
    compiled = (policy.rules || [])
      .map((r) => ({
        tier: r.tier,
        audience: r.audience,
        match: buildMatcher(r.path),
        _s: specificity(r.path),
      }))
      .sort((a, b) => b._s - a._s);
    compiledPolicies.set(policy, compiled);
  }
  return compiled;
}

function compileMatcherList(patterns: unknown): PathMatcher[] {
  if (!Array.isArray(patterns)) return [];
  let compiled = compiledMatcherLists.get(patterns);
  if (!compiled) {
    compiled = patterns.map(buildMatcher);
    compiledMatcherLists.set(patterns, compiled);
  }
  return compiled;
}

/** Precompile a single pattern into a `(path) => boolean` matcher. */
function buildMatcher(pattern: unknown): PathMatcher {
  if (typeof pattern !== "string") return () => false;
  if (!pattern.includes("*")) return (path) => path === pattern;
  const re = patternToRegExp(pattern);
  return (path) => typeof path === "string" && re.test(path);
}

// A trailing /** includes its parent. Keep earlier wildcards active in both forms.
function alternatives(pattern: string): string[][] {
  const tokenize = (part: string) => part.match(/\*\*|[\s\S]/g) ?? [];
  return pattern.endsWith("/**")
    ? [tokenize(pattern.slice(0, -3)), tokenize(pattern)]
    : [tokenize(pattern)];
}
const wildcard = (t: string) => t === "*" || t === "**";
function patternToRegExp(pattern: string) {
  const branches = alternatives(pattern).map((tokens) =>
    tokens
      .map((t) =>
        t === "**"
          ? ".*"
          : t === "*"
            ? "[^/]*"
            : t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
      )
      .join(""),
  );
  return new RegExp("^(?:" + branches.join("|") + ")$");
}

// Walk the product of the two glob automata. A star can advance without
// consuming input, or remain in place while consuming a compatible character.
// Each pair of token positions needs visiting at most once.
export function patternsOverlap(a: string, b: string): boolean {
  if (!a.includes("*")) return matchGlob(b, a);
  if (!b.includes("*")) return matchGlob(a, b);
  return alternatives(a).some((left) =>
    alternatives(b).some((right) => intersect(left, right)),
  );
}
function intersect(a: string[], b: string[]) {
  const pending: [number, number][] = [[0, 0]];
  const seen = new Set<number>();
  while (pending.length) {
    const [i, j] = pending.pop()!;
    const key = i * (b.length + 1) + j;
    if (seen.has(key)) continue;
    seen.add(key);
    const x = a[i],
      y = b[j];
    if (x === undefined && y === undefined) return true;
    const left = x !== undefined && wildcard(x),
      right = y !== undefined && wildcard(y);
    if (left) pending.push([i + 1, j]);
    if (right) pending.push([i, j + 1]);
    if (x === undefined || y === undefined || (left && right)) continue;
    if (
      left ? x === "**" || y !== "/" : right ? y === "**" || x !== "/" : x === y
    )
      pending.push([left ? i : i + 1, right ? j : j + 1]);
  }
  return false;
}
