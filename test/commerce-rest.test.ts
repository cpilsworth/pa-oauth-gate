import { test, expect, vi } from "vitest";
import { checkRest } from "../deploy/cpilsworth/prove-rest";
const config = {
  website: 1,
  url: "https://test-sandbox.api.commerce.adobe.com/tenant/graphql",
  org: "example",
  client: "test",
  secret: "dummy",
  store: "default",
  scopes:
    "openid,AdobeID,email,profile,additional_info.roles,additional_info.projectedProductContext,commerce.accs",
};
test("REST control refuses missing org and non-sandbox before network access", async () => {
  const mock = vi.fn();
  vi.stubGlobal("fetch", mock);
  try {
    expect((await checkRest({ ...config, org: undefined })).ok).toBe(false);
    await expect(
      checkRest({ ...config, url: config.url.replace("-sandbox", "") }),
    ).rejects.toThrow();
    expect(mock).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});
test.each([200, 401, 403, 302])(
  "REST check limits output and sends only a tenant GET after IMS (%i)",
  async (status) => {
    const mock = vi.fn(async (url: string | URL, init: RequestInit) => {
      if (String(url).startsWith("https://ims-na1.adobelogin.com/"))
        return Response.json({ access_token: "private", expires_in: 3600 });
      const target = new URL(url);
      expect(target.pathname).toBe("/tenant/V1/products");
      expect(target.searchParams.get("fields")).toBe("total_count");
      expect(init.method).toBe("GET");
      expect(init.redirect).toBe("manual");
      expect(new Headers(init.headers).get("x-gw-ims-org-id")).toBe(config.org);
      return Response.json({ total_count: 42, message: "private" }, { status });
    });
    vi.stubGlobal("fetch", mock);
    try {
      const result = await checkRest({ ...config, client: "test-" + status });
      expect(result.ok).toBe(status === 200);
      expect(result.message).toContain("HTTP " + status);
      expect(result.message).not.toContain("private");
      expect(mock).toHaveBeenCalledTimes(2);
    } finally {
      vi.unstubAllGlobals();
    }
  },
);

import { customerToken, ExchangeFailure } from "../src/commerce/customer-rest";
import { Conflict } from "../src/commerce/binding";
const buyer = {
  email: "buyer+demo@example.org",
  firstname: "Sam",
  lastname: "Smith",
};
const customer = { email: buyer.email, id: 17, website_id: 1 };
function simulate(items: unknown[], deny = "") {
  const calls: { url: URL; init: RequestInit }[] = [];
  vi.stubGlobal("fetch", async (raw: string, init: RequestInit) => {
    if (raw.startsWith("https://ims-na1.adobelogin.com/"))
      return Response.json({ access_token: "privileged", expires_in: 3600 });
    const url = new URL(raw);
    calls.push({ url, init });
    if (deny && url.pathname.endsWith(deny))
      return Response.json(
        { message: "private " + buyer.email },
        { status: 403 },
      );
    if (url.pathname.endsWith("/search")) return Response.json({ items });
    if (url.pathname.endsWith("/customers")) return Response.json(customer);
    return Response.json("customer-token");
  });
  return calls;
}
test("REST creates only on first use and requests a token for the returned ID", async () => {
  const calls = simulate([]);
  try {
    expect(await customerToken(config, buyer)).toEqual({
      customerId: "17",
      token: "customer-token",
    });
    expect(calls.map((c) => [c.init.method, c.url.pathname])).toEqual([
      ["GET", "/tenant/V1/customers/search"],
      ["POST", "/tenant/V1/customers"],
      ["POST", "/tenant/V1/customers/17/token"],
    ]);
    expect(
      calls[0]!.url.searchParams.get(
        "searchCriteria[filterGroups][0][filters][0][value]",
      ),
    ).toBe(buyer.email);
    const data = JSON.parse(String(calls[1]!.init.body));
    expect(data.customer).toEqual({ ...buyer, website_id: 1 });
    expect(data.password.length).toBeGreaterThan(32);
    expect(calls[2]!.init.body).toBeUndefined();
    for (const { init } of calls)
      expect(new Headers(init.headers).get("authorization")).toBe(
        "Bearer privileged",
      );
  } finally {
    vi.unstubAllGlobals();
  }
});
test.each([
  { items: [] },
  { items: [{ ...customer, id: 18 }] },
  { items: [customer, customer] },
  { items: [{ ...customer, email: "other@example.org" }] },
  { items: [{ ...customer, website_id: 2 }] },
])(
  "never creates or mints for a missing, ambiguous or changed binding %#",
  async ({ items }) => {
    const calls = simulate(items);
    try {
      await expect(customerToken(config, buyer, "17")).rejects.toBeInstanceOf(
        Conflict,
      );
      expect(calls).toHaveLength(1);
    } finally {
      vi.unstubAllGlobals();
    }
  },
);
test.each([
  ["search", "/search"],
  ["create", "/customers"],
  ["token", "/token"],
] as const)("safe diagnostic for denied %s", async (stage, path) => {
  simulate(stage === "create" ? [] : [customer], path);
  try {
    const error = await customerToken(config, buyer).catch((e) => e);
    expect(error).toBeInstanceOf(ExchangeFailure);
    expect(error.diagnostic).toBe(
      "IMS succeeded, REST " + stage + " HTTP 403, reason=refused",
    );
  } finally {
    vi.unstubAllGlobals();
  }
});
