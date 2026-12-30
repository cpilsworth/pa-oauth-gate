import { createLocalJWKSet, jwtVerify, type JSONWebKeySet } from "jose";
import type { Token } from "../domain";
import { requireText } from "../claims";

export type VerifyAccess = (raw: string) => Promise<Token>;
export function accessVerifier(
  c: { issuer: string; origin: string; issuerKeys: JSONWebKeySet },
  scopes: Readonly<Record<string, string>>,
): VerifyAccess {
  const issuerKeys = createLocalJWKSet(c.issuerKeys);
  return async function access(raw: string) {
    const { payload: t } = await jwtVerify(raw, issuerKeys, {
      issuer: c.issuer,
      audience: c.origin,
      typ: "at+jwt",
      algorithms: ["RS256", "ES256"],
      requiredClaims: [
        "exp",
        "iat",
        "sub",
        "client_id",
        "grant_id",
        "grant_version",
        "scope",
        "jti",
      ],
    });
    requireText(t.sub);
    requireText(t.grant_id);
    requireText(t.scope);
    requireText(t.client_id);
    requireText(t.jti);
    if (
      t.cnf !== undefined ||
      t.iat! > Date.now() / 1000 ||
      !Number.isSafeInteger(t.grant_version)
    )
      throw Error("Unsupported token");
    return {
      account: t.sub,
      client: t.client_id,
      grant: t.grant_id,
      version: t.grant_version,
      expires: t.exp,
      scopes: t.scope.split(" ").filter((x) => Object.hasOwn(scopes, x)),
    } as unknown as Token;
  };
}
