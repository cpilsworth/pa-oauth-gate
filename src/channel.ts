// Choose exactly one verifier. An invalid agent proof can never become a browser request.
export const agentHeaders = (headers: Headers) =>
  [...headers.keys()].some((k) =>
    /^(authorization$|dpop$|poppy-|signature$|signature-input$|signature-agent$)/i.test(
      k,
    ),
  );
export function channel(req: Request, origin: string) {
  if (agentHeaders(req.headers))
    return req.headers.has("cookie") ? "reject" : "agent";
  if (
    !["GET", "HEAD"].includes(req.method) &&
    req.headers.get("origin") !== origin
  )
    return "csrf";
  return "browser";
}
