import {
  base64url,
  calculateJwkThumbprint,
  createLocalJWKSet,
  decodeProtectedHeader,
  importJWK,
  jwtVerify,
  type JWK,
  type JSONWebKeySet,
} from "jose";
import { requireText } from "../claims";
import type { Proof } from "../domain";
import type { SessionEvidence } from "./evidence";

// Authenticate the request only. GateState consumes the replay ID once,
// together with the account pin, after OAuth and grant checks.
export type VerifySession = (
  req: Request,
  raw: string | null,
) => Promise<SessionEvidence>;
export function poppyVerifier(c: {
  client: string;
  issuer: string;
  agentKeys: JSONWebKeySet;
}): VerifySession {
  const agentKeys = createLocalJWKSet(c.agentKeys);
  return async function verify(req: Request, raw: string | null) {
    const jwt = req.headers.get("Poppy-Session");
    requireText(jwt);
    const h = decodeProtectedHeader(jwt);
    requireText(h.poppy_dlg);
    const { payload: d, protectedHeader: dh } = await jwtVerify(
      h.poppy_dlg,
      agentKeys,
      {
        algorithms: ["ES256", "PS384"],
        typ: "poppy-delegation+jwt",
        issuer: c.client,
        requiredClaims: ["iat", "exp", "jti"],
      },
    );
    requireText(dh.kid);
    requireText(d.jti);
    const now = Math.floor(Date.now() / 1000);
    const key = (d.cnf as { jwk?: JWK } | undefined)?.jwk;
    if (
      !key ||
      key.kty !== "EC" ||
      key.crv !== "P-256" ||
      "d" in key ||
      d.iat! > now ||
      d.exp! <= d.iat! ||
      d.exp! - d.iat! > 86400 ||
      h.kid !== (await calculateJwkThumbprint(key))
    )
      throw Error("Invalid delegation");
    const { payload: p } = await jwtVerify(jwt, await importJWK(key, "ES256"), {
      algorithms: ["ES256"],
      typ: "poppy-session+jwt",
      issuer: c.client,
      audience: c.issuer,
      maxTokenAge: 60,
    });
    requireText(p.sub);
    requireText(p.sid);
    requireText(p.jti);
    if (p.agent_id !== undefined) requireText(p.agent_id);
    const url = new URL(req.url);
    const hash = raw
      ? base64url.encode(
          new Uint8Array(
            await crypto.subtle.digest(
              "SHA-256",
              new TextEncoder().encode(raw),
            ),
          ),
        )
      : undefined;
    if (
      p.aud !== c.issuer ||
      p.htm !== req.method ||
      p.htu !== url.origin + url.pathname ||
      p.ath !== hash
    )
      throw Error("Binding failed");
    return {
      proof: { client: c.client, pairwise: p.sub, session: p.sid } as Proof,
      jti: p.jti,
      until: p.iat! + 61,
      ...(p.agent_id ? { agent: p.agent_id } : {}),
    };
  };
}
