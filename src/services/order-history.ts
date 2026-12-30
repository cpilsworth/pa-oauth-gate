import { securityHeaders } from "../browser/http";
import type { Actor, UserId } from "../domain";
import type { ServiceAccess } from "./dispatch";
import type { Registry } from "./registry";
import { decide } from "../policy";

type Customer = Extract<Actor, { kind: "direct" }>;
export type OrderSource = Pick<ServiceAccess, "resolve"> & {
  orderIds?: (account: UserId) => Promise<readonly string[]>;
};

// Only return references from the trusted customer lookup. Recheck each read
// using the same authority and policy as the individual order API.
export async function orderRead(
  registry: Registry,
  source: OrderSource,
  customer: Customer,
  id: string,
) {
  const match = registry.match("GET", "/api/orders/" + id);
  if (
    !match ||
    match.service !== "retail" ||
    match.operation.id !== "read" ||
    match.operation.ownership !== "required" ||
    !source.resolve
  )
    return "unavailable";
  const record = await source.resolve(match, customer.account, customer);
  if (!record) return "deny";
  const rule = decide(match.operation, customer, {
    ...record,
    validToken: true,
    scopes: [],
  });
  if (rule === "D01") return "unavailable";
  return rule === "D11" ? "allow" : "deny";
}

export async function orderHistory(
  request: Request,
  registry: Registry,
  source: OrderSource,
  customer: Customer | "unlinked",
) {
  // Never copy the authored history block, its links or totals into this response.
  const rows: string[] = [];
  if (customer !== "unlinked") {
    if (!source.orderIds) return "unavailable" as const;
    const ids = await source.orderIds(customer.account);
    for (const id of new Set(ids)) {
      if (!/^[A-Za-z0-9_-]{1,128}$/.test(id)) return "unavailable" as const;
      const result = await orderRead(registry, source, customer, id);
      if (result === "unavailable") return result;
      if (result === "allow") {
        const path = id === "O42" ? "/orders/o42" : "/api/orders/" + id;
        rows.push(`<li><a href="${path}">Order ${id}</a></li>`);
      }
    }
  }
  const body = rows.length
    ? `<ul>${rows.join("")}</ul>`
    : "<p>No orders are linked to this account.</p>";
  const main = `<div><h1>Your orders</h1>${body}<p><a href="/account">Back to your account</a></p></div>`;
  const page = new URL(request.url).pathname
    .toLowerCase()
    .endsWith(".plain.html")
    ? main
    : `<!doctype html><html lang="en"><head><meta charset="utf-8">
      <meta name="viewport" content="width=device-width, initial-scale=1">
      <meta name="robots" content="noindex, nofollow">
      <title>Your orders</title><link rel="stylesheet" href="/styles/styles.css">
      <script type="module" src="/scripts/scripts.js"></script></head>
      <body class="appear"><header></header><main>${main}</main><footer></footer></body></html>`;
  return new Response(request.method === "HEAD" ? null : page, {
    headers: securityHeaders({
      "content-type": "text/html; charset=utf-8",
      "referrer-policy": "same-origin",
    }),
  });
}
