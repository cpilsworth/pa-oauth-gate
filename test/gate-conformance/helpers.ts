// Test utilities shared by the mock OP and the worker tests.
// All crypto uses Web Crypto so it runs identically in workerd.

import { env } from "cloudflare:test";

const enc = new TextEncoder();

export function b64url(bytes: ArrayBuffer | Uint8Array): string {
  const arr = bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes;
  let bin = "";
  for (const byte of arr) bin += String.fromCharCode(byte);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlJson(obj: unknown): string {
  return b64url(enc.encode(JSON.stringify(obj)));
}

/** Generate an RSA-256 signing keypair and export the public half as a JWK with a kid. */
export interface RsaTestKey {
  privateKey: CryptoKey;
  // kid is optional so tests can publish kid-less keys.
  publicJwk: JsonWebKey & { kid?: string };
  kid: string;
}

export async function makeRsaKey(kid = "test-key-1"): Promise<RsaTestKey> {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const exported = (await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as JsonWebKey;
  const jwk = { ...exported, kid, alg: "RS256", use: "sig" };
  return { privateKey: pair.privateKey, publicJwk: jwk, kid };
}

/** Sign a JWT (RS256) from header+claims using a private key. */
export async function signJwt(
  header: Record<string, unknown>,
  claims: Record<string, unknown>,
  privateKey: CryptoKey,
): Promise<string> {
  const h = b64urlJson(header);
  const p = b64urlJson(claims);
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    privateKey,
    enc.encode(`${h}.${p}`),
  );
  return `${h}.${p}.${b64url(sig)}`;
}

/** at_hash / c_hash: base64url(left-128-bits(SHA-256(ascii(token)))). */
export async function tokenHash(token: string): Promise<string> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", enc.encode(token)),
  );
  return b64url(digest.slice(0, digest.length / 2));
}

/** Seed the discovery doc + JWKS into the worker's KV exactly as jwt.ts caches them. */
export async function seedDiscovery(
  issuer: string,
  discovery: { jwks_uri: string } & Record<string, unknown>,
  jwks: unknown,
): Promise<void> {
  const ttl = Date.now() + 3600_000;
  await env.OIDC_CACHE.put(
    `discovery:${issuer}`,
    JSON.stringify({ value: discovery, expires: ttl }),
  );
  await env.OIDC_CACHE.put(
    `jwks:${discovery.jwks_uri}`,
    JSON.stringify({ value: jwks, expires: ttl }),
  );
}

/** Build a Request with an optional cookie header. */
export function reqFor(
  path: string,
  {
    cookie,
    method = "GET",
    headers = {},
  }: {
    cookie?: string;
    method?: string;
    headers?: Record<string, string>;
  } = {},
): Request {
  const h = new Headers(headers);
  if (cookie) h.set("cookie", cookie);
  return new Request(`https://www.example.com${path}`, { method, headers: h });
}

/** Pull a named cookie value out of a Response's Set-Cookie header(s). */
export function getSetCookie(res: Response, name: string): string | null {
  const all =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie")];
  for (const line of all.filter((l): l is string => !!l)) {
    const m = line.match(new RegExp(`(?:^|;\\s*)${name}=([^;]*)`));
    if (m?.[1] !== undefined) return decodeURIComponent(m[1]);
  }
  return null;
}

/** Return a value the test expects to exist, failing clearly when it doesn't. */
export function present<T>(value: T | null | undefined, what = "value"): T {
  if (value === null || value === undefined)
    throw new Error(`expected ${what}`);
  return value;
}
