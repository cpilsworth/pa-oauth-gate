import type { Connection } from "./config";
let cached: { key: string; until: number; value: Promise<string> } | undefined;
export function serviceToken(c: Connection) {
  const key = JSON.stringify([c.client, c.secret, c.scopes, c.org]);
  if (cached?.key === key && cached.until > Date.now()) return cached.value;
  const value = (async () => {
    const response = await fetch(
      "https://ims-na1.adobelogin.com/ims/token/v3",
      {
        method: "POST",
        redirect: "manual",
        signal: AbortSignal.timeout(10000),
        body: new URLSearchParams({
          grant_type: "client_credentials",
          client_id: c.client,
          client_secret: c.secret,
          scope: c.scopes,
        }),
      },
    );
    if (!response.ok) throw Error("IMS rejected the credential");
    const { access_token, expires_in } = (await response.json()) as {
      access_token: string;
      expires_in: number;
    };
    if (!access_token || !(Number(expires_in) > 0))
      throw Error("Invalid IMS response");
    if (cached?.key === key)
      cached.until = Date.now() + Math.max(0, Number(expires_in) - 300) * 1000;
    return access_token;
  })();
  cached = { key, until: Infinity, value };
  value.catch(() => {
    if (cached?.value === value) cached = undefined;
  });
  return value;
}
