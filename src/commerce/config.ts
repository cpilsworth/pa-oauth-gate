import { z } from "zod";
export interface CommerceEnv {
  COMMERCE_GRAPHQL?: string;
  COMMERCE_STORE?: string;
  COMMERCE_WEBSITE_ID?: string;
  COMMERCE_IMS_CLIENT_ID?: string;
  COMMERCE_IMS_CLIENT_SECRET?: string;
  COMMERCE_IMS_SCOPES?: string;
  COMMERCE_IMS_ORG?: string;
  COMMERCE_TOKEN_KEY?: string;
  COMMERCE_OPS?: string;
  COMMERCE_ORDERS?: string;
  COMMERCE_GRANTS?: string;
  RETAIL_DEMO?: string;
  SESSION_HMAC_KEY?: string;
  SCOPES?: string;
}
const ops = z.strictObject({
  queries: z.array(z.string()).optional(),
  mutations: z.array(z.string()).optional(),
  introspection: z.boolean().default(false),
  placeOrder: z.strictObject({ mfa: z.boolean() }).optional(),
});
const grants = z.array(
  z.strictObject({
    id: z.string().min(1),
    account: z.string().min(1),
    client: z.string().url(),
    version: z.int().nonnegative(),
    expires: z.int().positive(),
    scopes: z.array(z.enum(["orders:read", "orders:cancel"])),
  }),
);
export type Grant = z.infer<typeof grants>[number];
export function connection(e: CommerceEnv) {
  const url = e.COMMERCE_GRAPHQL,
    store = e.COMMERCE_STORE,
    client = e.COMMERCE_IMS_CLIENT_ID,
    secret = e.COMMERCE_IMS_CLIENT_SECRET,
    scopes = e.COMMERCE_IMS_SCOPES;
  if (
    !url ||
    !/^https:\/\/[a-z0-9-]+\.api\.commerce\.adobe\.com\/[\w-]+\/graphql$/.test(
      url,
    ) ||
    !store ||
    !/^\w+$/.test(store) ||
    !client?.trim() ||
    !secret?.trim() ||
    !scopes?.trim()
  )
    throw Error("Missing or invalid Commerce connection");
  const website = z.coerce
    .number()
    .int()
    .positive()
    .parse(e.COMMERCE_WEBSITE_ID ?? "1");
  return {
    url,
    store,
    client,
    secret,
    scopes,
    website,
    org: e.COMMERCE_IMS_ORG,
  };
}
export type Connection = ReturnType<typeof connection>;
export function commerceConfig(e: CommerceEnv) {
  if (
    e.COMMERCE_ORDERS !== undefined &&
    !["true", "false"].includes(e.COMMERCE_ORDERS)
  )
    throw Error("Invalid Commerce order mode");
  if (!e.COMMERCE_GRAPHQL) {
    if (e.COMMERCE_ORDERS === "true")
      throw Error("Missing Commerce connection");
    return;
  }
  const key = e.COMMERCE_TOKEN_KEY,
    scope = (e.SCOPES || "openid profile email").split(/\s+/);
  if (
    !key ||
    new TextEncoder().encode(key).length < 32 ||
    key === e.SESSION_HMAC_KEY ||
    !["openid", "email", "profile"].every((s) => scope.includes(s))
  )
    throw Error("Invalid Commerce configuration");
  const orders = e.COMMERCE_ORDERS === "true";
  if (orders && e.RETAIL_DEMO === "true")
    throw Error("Conflicting order sources");
  const active = orders
    ? grants.parse(JSON.parse(e.COMMERCE_GRANTS || "[]"))
    : [];
  if (
    new Set(active.map((g) => JSON.stringify([g.id, g.version]))).size !==
    active.length
  )
    throw Error("Duplicate Commerce grant");
  return {
    ...connection(e),
    key,
    orders,
    grants: active,
    ops: ops.parse(JSON.parse(e.COMMERCE_OPS || "{}")),
  };
}
export type CommerceConfig = NonNullable<ReturnType<typeof commerceConfig>>;
