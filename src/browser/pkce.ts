import { base64UrlEncode, utf8 } from "./encoding";

function randomString(bytes = 32): string {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return base64UrlEncode(buf);
}

export function randomState(): string {
  return randomString(16);
}
export function randomNonce(): string {
  return randomString(16);
}

export async function createPkcePair(): Promise<{
  verifier: string;
  challenge: string;
  method: "S256";
}> {
  const verifier = randomString(32);
  const digest = await crypto.subtle.digest("SHA-256", utf8(verifier));
  return { verifier, challenge: base64UrlEncode(digest), method: "S256" };
}
