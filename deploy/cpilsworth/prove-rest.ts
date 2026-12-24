import type { Connection } from "../../src/commerce/config";
import { serviceToken } from "../../src/commerce/service-token";

// This is a control for IMS tenant access only. No customer or basket calls.
export async function checkRest(c: Connection) {
  const scopes = new Set(c.scopes.split(/[,\s]+/));
  const missing = [
    "openid",
    "AdobeID",
    "email",
    "profile",
    "additional_info.roles",
    "additional_info.projectedProductContext",
    "commerce.accs",
  ].filter((s) => !scopes.has(s));
  if (missing.length)
    console.warn("Missing documented REST scopes", missing.join(","));
  if (!c.org?.trim())
    return {
      ok: false,
      message: "Set COMMERCE_IMS_ORG to the Developer Console organisation ID",
    };
  const url = new URL(c.url);
  if (!url.hostname.endsWith("-sandbox.api.commerce.adobe.com"))
    throw Error("Select a sandbox and authorised test customer first");
  url.pathname = url.pathname.replace(/\/graphql$/, "/V1/products");
  url.searchParams.set("searchCriteria[pageSize]", "1");
  url.searchParams.set("fields", "total_count");
  const response = await fetch(url, {
    method: "GET",
    redirect: "manual",
    signal: AbortSignal.timeout(15000),
    headers: {
      Authorization: "Bearer " + (await serviceToken(c)),
      "x-api-key": c.client,
      "x-gw-ims-org-id": c.org,
      Store: c.store,
      "Content-Type": "application/json",
      Accept: "application/json",
    },
  });
  const label = "IMS succeeded, REST products HTTP " + response.status;
  if (response.status !== 200) {
    await response.body?.cancel();
    return { ok: false, message: label };
  }
  const data = (await response.json().catch(() => null)) as {
    total_count?: unknown;
  } | null;
  const ok = typeof data?.total_count === "number";
  return {
    ok,
    message: label + (ok ? ", valid response" : ", unexpected response"),
  };
}
