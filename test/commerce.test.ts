import { expect, test } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { inspect, parseRequest } from "../src/commerce/proxy";
import { commerceConfig } from "../src/commerce/config";
import { ExchangeFailure, identity } from "../src/commerce/exchange";
import {
  keyFor,
  seal,
  open,
  commerceSchema,
  cleanCommerce,
} from "../src/commerce/tokens";
import { bind, Conflict, type Sql } from "../src/commerce/binding";

const ops = { introspection: false };
test("Commerce only uses verified email and whitelisted identity fields", () => {
  const email = "buyer@example.com";
  expect(identity({ email, email_verified: "true" })).toBeUndefined();
  expect(
    identity({
      email,
      email_verified: true,
      name: "Ann Smith",
      password: "never",
      custom_attributes: [],
    }),
  ).toEqual({ email, firstname: "Ann", lastname: "Smith" });
  expect(identity({ email, email_verified: true })).toEqual({
    email,
    firstname: "Poppy",
    lastname: "Customer",
  });
  expect(commerceConfig({})).toBeUndefined();
  expect(() =>
    commerceConfig({ COMMERCE_GRAPHQL: "https://example.com" }),
  ).toThrow();
});
test.each([
  "query One {cart{id}} query Two {storeConfig{code}}",
  "subscription {products{total_count}}",
  "{hidden:__schema{types{name}}}",
  "mutation {login:generateCustomerToken{token}}",
  "mutation { ...F } fragment F on Mutation { ...on Mutation { m:exchangeExternalCustomerToken{token} } }",
  "mutation { ...F } fragment F on Mutation { ...F }",
  'mutation {updateCustomerV2(input:{email:"a@example.com"}){customer{id}}}',
  'mutation { setPaymentMethodOnCart(input:{payment_method:{code:"card"}}){cart{id}} }',
])("Commerce rejects disallowed documents %s", (query) => {
  expect(() => inspect({ query }, false, ops)).toThrow();
});
test("Commerce inspects real field names, inputs and transport", () => {
  const query =
    "mutation M($input:CustomerUpdateInput!) { ...F } fragment F on Mutation { x:updateCustomerV2(input:$input){customer{id}} y:deleteCustomerAddressV2(id:1) }";
  const doc = { query, variables: { input: { firstname: "Sam" } } };
  expect(inspect(doc, false, ops)).toMatchObject({
    name: "M",
    customer: true,
    mfa: true,
    fields: ["updateCustomerV2", "deleteCustomerAddressV2"],
  });
  expect(() => inspect(doc, true, ops)).toThrow();
  expect(() =>
    inspect(
      { ...doc, variables: { input: { is_subscribed: true, email: "x" } } },
      false,
      ops,
    ),
  ).toThrow();
  expect(() =>
    inspect({ ...doc, operationName: "Other" }, false, ops),
  ).toThrow();
  expect(
    inspect({ query: '{__type(name:"Cart"){name}}' }, true, {
      introspection: true,
    }).fields,
  ).toEqual(["__type"]);
  expect(
    inspect(
      { query: 'mutation { placeOrder(input:{cart_id:"x"}){order{number}}}' },
      false,
      { ...ops, placeOrder: { mfa: true } },
    ).mfa,
  ).toBe(true);
});
test("Commerce enforces origin, method, media type and streaming byte limit", async () => {
  const origin = "https://shop.example";
  const check = async (
    method: string,
    headers: Record<string, string>,
    body?: string,
  ) => {
    const result = await parseRequest(
      new Request(origin, { method, headers, ...(body ? { body } : {}) }),
      origin,
    );
    return result instanceof Response ? result.status : 200;
  };
  expect(await check("DELETE", {})).toBe(405);
  expect(
    await check(
      "POST",
      { "content-type": "application/json", origin: "https://other.example" },
      "{}",
    ),
  ).toBe(403);
  expect(await check("POST", { origin }, "{}")).toBe(415);
  expect(
    await check(
      "POST",
      { origin, "content-type": "application/json" },
      "x".repeat(65537),
    ),
  ).toBe(413);
});
test("AES-GCM requires the original session and account, even with the same key", async () => {
  const key = await keyFor("a".repeat(48));
  const row = await seal(key, "session|shopper", "customer-token");
  expect(await open(key, "session|shopper", row)).toBe("customer-token");
  await expect(open(key, "other|shopper", row)).rejects.toThrow();
  await expect(open(key, "session|other", row)).rejects.toThrow();
});
test("the binding is unique across accounts and survives the hourly cleanup", () => {
  const db = new DatabaseSync(":memory:");
  const sql: Sql = { exec: (query, ...args) => db.prepare(query).all(...args) };
  commerceSchema(sql);
  bind(sql, "A", "1", "a@example.com", 0);
  bind(sql, "A", "1", "a@example.com", 1);
  sql.exec(
    "INSERT INTO commerce_tokens(jti,expires) VALUES('expired',2),('active',4)",
  );
  cleanCommerce(sql, 3);
  expect([...sql.exec("SELECT jti FROM commerce_tokens")]).toEqual([
    { jti: "active" },
  ]);
  expect(() => bind(sql, "A", "1", "b@example.com", 4)).toThrow(Conflict);
  expect(() => bind(sql, "A", "2", "a@example.com", 4)).toThrow(Conflict);
  expect(() => bind(sql, "B", "1", "b@example.com", 4)).toThrow(Conflict);
  expect(() => bind(sql, "B", "2", "a@example.com", 4)).toThrow(Conflict);
  db.close();
});

test.each([
  [200, "graphql-authorization", "You do not have permission", "permission"],
  [200, "", "Cannot query field token", "schema"],
  [200, "graphql-input", "Bad address", "input"],
  [401, "", "invalid access token", "authentication"],
  [403, "", "", "permission"],
  [429, "", "", "rate_limited"],
  [503, "", "", "upstream_error"],
  [200, "private", "unknown", "unclassified"],
] as const)(
  "exchange diagnostic restricts upstream details (%s %s %s)",
  (status, category, message, reason) => {
    const error = new ExchangeFailure({
      status,
      body: {
        errors: [
          {
            message: message + " buyer@example.com secret",
            extensions: { category, code: "sensitive" },
          },
        ],
      },
    });
    expect(error.diagnostic).toBe(
      "IMS succeeded, exchange HTTP " + status + ", reason=" + reason,
    );
    expect(error.message).toBe("Commerce exchange refused");
  },
);
test("exchange distinguishes missing token from a permission error", () => {
  expect(
    new ExchangeFailure({ status: 200, body: { data: {} } }).diagnostic,
  ).toContain("reason=missing_token");
});
