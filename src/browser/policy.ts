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
  // Rules are pre-sorted by specificity (desc), so the first match is the best.
  for (const rule of compilePolicy(policy)) {
    if (rule.match(pathname))
      return { tier: rule.tier, audience: rule.audience };
  }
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
  if (star === -1) return 1000 + pattern.length; // exact patterns rank above any glob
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

function patternToRegExp(pattern: string): RegExp {
  if (pattern.endsWith("/**")) {
    const base = pattern.slice(0, -3);
    return new RegExp(`^${escapeRe(base)}(?:/.*)?/?$`);
  }

  let out = "^";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern.charAt(i);
    if (ch !== "*") {
      out += escapeRe(ch);
      continue;
    }

    if (pattern.charAt(i + 1) === "*") {
      out += ".*";
      i++;
    } else {
      out += "[^/]*";
    }
  }
  return new RegExp(out + "$");
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
