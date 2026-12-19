import * as oauth from "oauth4webapi";
// Explicitly pinned origins. No endpoint is fetched merely because a document names it.
export async function discover(
  origin: string,
  issuer: string,
  transport: typeof fetch = fetch,
) {
  const expected = new URL(issuer);
  if (
    new URL(origin).origin !== origin ||
    !origin.startsWith("https://") ||
    expected.protocol !== "https:" ||
    expected.username ||
    expected.password ||
    expected.search ||
    expected.hash
  )
    throw Error("Invalid discovery configuration");
  async function read(path: string) {
    const r = await transport(origin + "/.well-known/" + path, {
      redirect: "error",
      credentials: "omit",
    });
    if (!r.ok) throw Error("Discovery unavailable");
    return r.json();
  }
  const doc = await read("poppy.json"),
    resource = await read("oauth-protected-resource");
  if (
    doc?.organization?.domain !== new URL(origin).host ||
    doc.protocol_version !== "1.0" ||
    doc.auth?.disabled === true ||
    resource?.resource !== origin ||
    !Array.isArray(resource.authorization_servers) ||
    !resource.authorization_servers.includes(issuer) ||
    (doc.auth?.issuer !== issuer &&
      (resource.authorization_servers.length !== 1 ||
        doc.auth?.issuer !== undefined))
  )
    throw Error("Unexpected company metadata");
  const response = await oauth.discoveryRequest(expected, {
    algorithm: "oauth2",
    [oauth.customFetch]: (url, options) =>
      transport(url, {
        method: "GET",
        headers: options.headers,
        redirect: "error",
        credentials: "omit",
      }),
  });
  const as = await oauth.processDiscoveryResponse(expected, response);
  if (
    as.issuer !== issuer ||
    !Array.isArray(as.protected_resources) ||
    !as.protected_resources.includes(origin) ||
    !as.grant_types_supported?.includes("refresh_token") ||
    !as.grant_types_supported.includes("authorization_code")
  )
    throw Error("Issuer does not cover resource");
  for (const endpoint of [
    as.authorization_endpoint,
    as.token_endpoint,
    as.revocation_endpoint,
  ]) {
    if (!endpoint || new URL(endpoint).origin !== expected.origin)
      throw Error("Unsupported endpoint");
  }
  return as;
}
