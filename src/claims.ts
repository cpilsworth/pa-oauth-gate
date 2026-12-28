export function requireText(x: unknown): asserts x is string {
  if (typeof x !== "string" || !x.trim()) throw Error("Missing value");
}
