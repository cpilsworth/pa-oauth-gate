import { z } from "zod";
import { Conflict } from "./binding";
import type { Connection } from "./config";
import type { Identity } from "./exchange";
import { serviceToken } from "./service-token";

type Stage = "search" | "create" | "token";
export class ExchangeFailure extends Error {
  readonly diagnostic: string;
  constructor(
    stage: Stage,
    status: number,
    reason: "transport" | "refused" | "unexpected_response",
  ) {
    super("Commerce exchange refused");
    this.diagnostic =
      "IMS succeeded, REST " +
      stage +
      (status ? " HTTP " + status : "") +
      ", reason=" +
      reason;
  }
}
const record = z.object({
  id: z.int().positive(),
  email: z.string(),
  website_id: z.int().positive().optional(),
});
const results = z.union([
  z.object({
    items: z.array(record),
    total_count: z.int().nonnegative().optional(),
  }),
  // The fields filter turns an empty items array into null. Require an explicit
  // zero count so an ambiguous response never leads to customer creation.
  z
    .object({ items: z.null(), total_count: z.literal(0) })
    .transform(() => ({ items: [], total_count: 0 })),
]);

export async function customerToken(
  c: Connection,
  input: Identity,
  expectedId?: string,
) {
  const bearer = await serviceToken(c);
  async function request<T>(stage: Stage, schema: z.ZodType<T>, id?: number) {
    const url = new URL(c.url);
    const suffix =
      stage === "search"
        ? "/search"
        : stage === "create"
          ? ""
          : "/" + id + "/token";
    url.pathname = url.pathname.replace(/\/graphql$/, "/V1/customers" + suffix);
    if (stage === "search") {
      const key = "searchCriteria[filterGroups][0][filters][0]";
      url.searchParams.set(key + "[field]", "email");
      url.searchParams.set(key + "[value]", input.email);
      url.searchParams.set(key + "[conditionType]", "eq");
      url.searchParams.set("searchCriteria[pageSize]", "2");
      url.searchParams.set("fields", "items[id,email,website_id],total_count");
    }
    const headers = new Headers({
      "Content-Type": "application/json",
      Accept: "application/json",
      Store: c.store,
      Authorization: "Bearer " + bearer,
      "x-api-key": c.client,
    });
    if (c.org) headers.set("x-gw-ims-org-id", c.org);
    const init: RequestInit = {
      method: stage === "search" ? "GET" : "POST",
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(15000),
    };
    if (stage === "create") {
      // One-use random password required by Commerce. Never persist or return it.
      init.body = JSON.stringify({
        customer: {
          email: input.email,
          firstname: input.firstname,
          lastname: input.lastname,
          website_id: c.website,
        },
        password: "Aa9!" + crypto.randomUUID() + crypto.randomUUID(),
      });
    }
    const r = await fetch(url.href, init).catch(() => {
      throw new ExchangeFailure(stage, 0, "transport");
    });
    if (!r.ok) {
      await r.body?.cancel().catch(() => {});
      throw new ExchangeFailure(stage, r.status, "refused");
    }
    const parsed = schema.safeParse(await r.json().catch(() => null));
    if (!parsed.success)
      throw new ExchangeFailure(stage, r.status, "unexpected_response");
    return parsed.data;
  }
  const found = await request("search", results);
  if (
    found.items.length > 1 ||
    (found.total_count !== undefined &&
      found.total_count !== found.items.length)
  )
    throw new Conflict();
  if (!found.items.length && expectedId !== undefined) throw new Conflict();
  const customer = found.items[0] ?? (await request("create", record));
  const customerId = String(customer.id);
  if (
    customer.email.toLowerCase() !== input.email ||
    (customer.website_id !== undefined && customer.website_id !== c.website) ||
    (expectedId !== undefined && expectedId !== customerId)
  )
    throw new Conflict();
  const token = await request(
    "token",
    z
      .string()
      .min(1)
      .refine((t) => t !== bearer),
    customer.id,
  );
  return { customerId, token };
}
