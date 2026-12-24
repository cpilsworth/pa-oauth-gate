import { test, expect, vi } from "vitest";
import { checkRest } from "../deploy/cpilsworth/prove-rest";
const config = {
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
