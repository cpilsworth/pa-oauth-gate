/** True for a plain (non-null, non-array) object. Shared by the modules that
 *  validate untrusted JSON shapes (session, policy snapshot/publisher). */
export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** Message of a caught value, for logs. */
export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
