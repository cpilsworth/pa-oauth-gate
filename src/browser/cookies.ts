import {
  base64UrlEncode,
  base64UrlDecode,
  fromUtf8,
  timingSafeEqual,
  utf8,
} from "./encoding";

export function parseCookies(
  header: string | null | undefined,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const name = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (!name) continue;
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      // Malformed cookie values are attacker-controlled input; treat them as absent.
    }
  }
  return out;
}

// No `Domain` attribute is ever emitted: the gate's cookies use the `__Host-`
// prefix, which browsers only accept when Secure, Path=/ and Domain-less. Keeping
// Domain unsupported enforces that invariant by construction.
export interface CookieOptions {
  path?: string;
  maxAge?: number;
  sameSite?: "Lax" | "Strict" | "None";
  httpOnly?: boolean;
  secure?: boolean;
}

export function serializeCookie(
  name: string,
  value: string,
  opts: CookieOptions = {},
): string {
  const parts = [`${name}=${encodeURIComponent(value)}`];
  parts.push(`Path=${opts.path || "/"}`);
  if (opts.maxAge != null) parts.push(`Max-Age=${opts.maxAge}`);
  parts.push(`SameSite=${opts.sameSite || "Lax"}`);
  if (opts.httpOnly !== false) parts.push("HttpOnly");
  if (opts.secure !== false) parts.push("Secure");
  return parts.join("; ");
}

// Per-purpose key cache (M-4). HKDF derivation is deterministic for a given
// (master secret, label), so derive once per isolate and reuse the CryptoKey
// rather than re-deriving on every sign/unsign.
const derivedKeyCache = new Map<string, Promise<CryptoKey>>();

/**
 * Derive an independent HMAC-SHA-256 signing key from the master secret via
 * HKDF, scoped by `label` (M-4). This gives the session cookie and the
 * login-state cookie cryptographically separate keys — domain separation, so a
 * token minted for one purpose can never validate as the other — instead of
 * signing both with the same raw secret.
 */
export function deriveCookieKey(
  masterSecret: string,
  label: string,
): Promise<CryptoKey> {
  const cacheKey = `${masterSecret}\x00${label}`;
  let keyPromise = derivedKeyCache.get(cacheKey);
  if (!keyPromise) {
    keyPromise = (async () => {
      const ikm = await crypto.subtle.importKey(
        "raw",
        utf8(masterSecret),
        "HKDF",
        false,
        ["deriveKey"],
      );
      return crypto.subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt: new Uint8Array(0),
          info: utf8(label),
        },
        ikm,
        { name: "HMAC", hash: "SHA-256", length: 256 },
        false,
        ["sign", "verify"],
      );
    })();
    derivedKeyCache.set(cacheKey, keyPromise);
  }
  return keyPromise;
}

/** Sign `payload` with an already-derived HMAC `CryptoKey` (see deriveCookieKey). */
export async function sign(payload: string, key: CryptoKey): Promise<string> {
  const sig = await crypto.subtle.sign("HMAC", key, utf8(payload));
  return `${base64UrlEncode(utf8(payload))}.${base64UrlEncode(sig)}`;
}

/** Verify + return the payload of a token signed with `key`, or null on any failure. */
export async function unsign(
  token: unknown,
  key: CryptoKey,
): Promise<string | null> {
  if (typeof token !== "string" || !token) return null;
  const dot = token.lastIndexOf(".");
  if (dot <= 0 || dot === token.length - 1) return null;
  try {
    const payloadB64 = token.slice(0, dot);
    const sigB64 = token.slice(dot + 1);
    const payload = fromUtf8(base64UrlDecode(payloadB64));
    const expected = base64UrlEncode(
      await crypto.subtle.sign("HMAC", key, utf8(payload)),
    );
    return timingSafeEqual(expected, sigB64) ? payload : null;
  } catch {
    return null;
  }
}
