import * as oauth from "oauth4webapi";
import type { Scope, UserId } from "../domain";
export type Profile =
  | { kind: "browser"; secret: string }
  | {
      kind: "agent";
      key: oauth.PrivateKey;
      scopes: readonly Scope[];
      resource: string;
    };
export function signIn(
  as: oauth.AuthorizationServer,
  id: string,
  redirect: string,
  p: Profile,
  transport: typeof fetch = fetch,
) {
  const agent = p.kind === "agent";
  const client: oauth.Client = { client_id: id };
  const auth = agent
    ? oauth.PrivateKeyJwt(p.key)
    : oauth.ClientSecretBasic(p.secret);
  const options = {
    [oauth.customFetch]: (url: string, init: unknown) =>
      transport(url, init as RequestInit),
  };
  const dest = new URL(redirect);
  if (
    dest.protocol !== "https:" ||
    dest.search ||
    dest.hash ||
    dest.username ||
    dest.password ||
    !as.authorization_endpoint ||
    !as.token_endpoint ||
    as.require_pushed_authorization_requests
  )
    throw Error("Unsupported client configuration");
  if (
    agent &&
    (!p.scopes.length ||
      new URL(id).origin !== dest.origin ||
      new URL(p.resource).protocol !== "https:")
  )
    throw Error("Invalid agent configuration");
  for (const u of [
    as.issuer,
    as.authorization_endpoint,
    as.token_endpoint,
    as.jwks_uri,
    as.revocation_endpoint,
  ])
    if (u && new URL(u).protocol !== "https:") throw Error("HTTPS required");
  // The caller keeps this closure in the initiating user's server-side session.
  async function start() {
    const verifier = oauth.generateRandomCodeVerifier(),
      nonce = oauth.generateRandomNonce(),
      state = oauth.generateRandomState();
    const url = new URL(as.authorization_endpoint!);
    const params = {
      client_id: id,
      redirect_uri: redirect,
      response_type: "code",
      state,
      code_challenge: await oauth.calculatePKCECodeChallenge(verifier),
      code_challenge_method: "S256",
      ...(agent
        ? { scope: p.scopes.join(" "), prompt: "consent", resource: p.resource }
        : { scope: "openid", nonce }),
    };
    for (const [k, v] of Object.entries(params)) url.searchParams.set(k, v);
    let used = false;
    const deadline = Date.now() + 300000;
    return {
      url,
      async finish(callback: URL) {
        if (used || Date.now() >= deadline) throw Error("Expired sign-in");
        used = true;
        if (
          callback.origin + callback.pathname !== redirect ||
          callback.hash ||
          callback.username ||
          callback.password ||
          ((agent || callback.searchParams.has("iss")) &&
            callback.searchParams.get("iss") !== as.issuer)
        )
          throw Error("Invalid callback");
        const q = oauth.validateAuthResponse(as, client, callback, state);
        const response = await oauth.authorizationCodeGrantRequest(
          as,
          client,
          auth,
          q,
          redirect,
          verifier,
          {
            ...options,
            additionalParameters: agent ? { resource: p.resource } : {},
          },
        );
        const tokens = await oauth.processAuthorizationCodeResponse(
          as,
          client,
          response,
          agent ? {} : { expectedNonce: nonce, requireIdToken: true },
        );
        if (agent) {
          if (!tokens.refresh_token) throw Error("Missing refresh token");
          return check(tokens, p.scopes);
        }
        await oauth.validateApplicationLevelSignature(as, response, options);
        const claims = oauth.getValidatedIdTokenClaims(tokens);
        if (!claims?.sub) throw Error("Missing account");
        return {
          kind: "direct" as const,
          account: claims.sub as UserId,
          fresh: false,
        };
      },
    };
  }
  function check(t: oauth.TokenEndpointResponse, allowed: readonly Scope[]) {
    const scopes = t.scope === undefined ? [...allowed] : t.scope.split(" ");
    if (
      !agent ||
      t.token_type !== "bearer" ||
      !scopes.length ||
      scopes.some((x) => !allowed.some((y) => x === y))
    )
      throw Error("Unexpected token grant");
    return {
      kind: "grant" as const,
      access: t.access_token,
      refresh: t.refresh_token,
      scopes: scopes as Scope[],
    };
  }
  async function refresh(token: string, previous: readonly Scope[]) {
    if (
      !agent ||
      !previous.length ||
      previous.some((x) => !p.scopes.includes(x))
    )
      throw Error("Invalid refresh");
    const res = await oauth.refreshTokenGrantRequest(as, client, auth, token, {
      ...options,
      additionalParameters: { resource: p.resource, scope: previous.join(" ") },
    });
    const result = check(
      await oauth.processRefreshTokenResponse(as, client, res),
      previous,
    );
    return { ...result, refresh: result.refresh ?? token };
  }
  async function revoke(token: string) {
    const res = await oauth.revocationRequest(as, client, auth, token, {
      ...options,
      additionalParameters: { token_type_hint: "refresh_token" },
    });
    await oauth.processRevocationResponse(res);
  }
  return { start, refresh, revoke };
}
