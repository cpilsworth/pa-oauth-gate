/**
 * Shared response helpers (S2). Every gate response routes through here so the
 * no-store cache policy and the baseline security headers (nosniff, and a
 * `WWW-Authenticate` challenge on 401s) live in exactly one place.
 *
 * Error bodies are deliberately generic (H7): we never echo an exception
 * message or a raw IdP `error` parameter back to the caller. Callers log the
 * real reason server-side and surface only a stable code plus a request id so
 * an operator can still correlate a report to a log line.
 */

const NO_STORE = "private, no-store";

/** Build a header bag with the gate's mandatory cache + hardening headers. */
export function securityHeaders(
  extra: Record<string, string> = {},
): Record<string, string> {
  return {
    "cache-control": NO_STORE,
    "x-content-type-options": "nosniff",
    ...extra,
  };
}

/** A correlation id for edge↔log↔report correlation; prefers Cloudflare's ray id. */
export function requestId(req: Request | null | undefined): string {
  const ray = req?.headers?.get("cf-ray");
  return ray || crypto.randomUUID();
}

export function jsonResponse(
  body: unknown,
  status: number,
  extra: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: securityHeaders({
      "content-type": "application/json; charset=utf-8",
      ...extra,
    }),
  });
}

/**
 * Generic error response. `code` is a stable, non-revealing token (e.g.
 * "unauthorized"); never pass user/IdP-derived text here.
 */
export interface ErrorOptions {
  requestId?: string | undefined;
  wwwAuthenticate?: string | undefined;
}

export function errorResponse(
  status: number,
  code: string,
  { requestId: id, wwwAuthenticate }: ErrorOptions = {},
): Response {
  const extra: Record<string, string> = {};
  if (wwwAuthenticate) extra["www-authenticate"] = wwwAuthenticate;
  const body: { error: string; request_id?: string } = { error: code };
  if (id) body.request_id = id;
  return jsonResponse(body, status, extra);
}

/**
 * Wrap a static origin error page (fetched via origin.ts `fetchErrorPage`) in a
 * denial response. The page is served by the origin as 200; we *force* the
 * gate's status (e.g. 401/403) so the denial can never be misread as success.
 *
 * Headers come from `securityHeaders()` (no-store + nosniff) so a browser can't
 * cache a 403 past a subsequent login. We copy only the page's `content-type`
 * and never blind-copy origin headers (which could drag through `set-cookie` or
 * a `cache-control: public`). A `WWW-Authenticate` challenge is added on 401s.
 *
 * The page has no body to carry a `request_id` (unlike the JSON fallback), so the
 * correlation id is surfaced as `x-request-id` — an operator handed a screenshot
 * of the page still has an id to grep against the decision log. It lives on the
 * client response only, never on the cached origin subrequest.
 */
export function errorPageResponse(
  status: number,
  page: Response,
  { wwwAuthenticate, requestId: id }: ErrorOptions = {},
): Response {
  const extra: Record<string, string> = {};
  const contentType = page.headers.get("content-type");
  if (contentType) extra["content-type"] = contentType;
  if (wwwAuthenticate) extra["www-authenticate"] = wwwAuthenticate;
  if (id) extra["x-request-id"] = id;
  return new Response(page.body, { status, headers: securityHeaders(extra) });
}

export { NO_STORE };
