import type { Connection } from "./config";
import { serviceToken } from "./service-token";
import { decodeJwt } from "jose";
import { z } from "zod";
export type Identity = { email: string; firstname: string; lastname: string };
export function identity(
  claims: Record<string, unknown>,
): Identity | undefined {
  if (
    claims.email_verified !== true ||
    !z.email().safeParse(claims.email).success
  )
    return;
  const name = (v: unknown) =>
    typeof v === "string" ? v.trim().slice(0, 120) : "";
  const [first, ...rest] = name(claims.name).split(/\s+/);
  return {
    email: String(claims.email).toLowerCase(),
    firstname: name(claims.given_name) || first || "Poppy",
    lastname: name(claims.family_name) || rest.join(" ") || "Customer",
  };
}
export type Document = {
  query: string;
  variables?: Record<string, unknown>;
  operationName?: string;
};
export interface Result {
  status: number;
  body: {
    data?: Record<string, unknown> | null;
    errors?: {
      message?: string;
      extensions?: { category?: string; code?: string };
    }[];
  };
}
// Only fixed labels and the HTTP status may leave the local proof.
// Upstream messages can contain credentials, customer data or the query.
export class ExchangeFailure extends Error {
  readonly diagnostic: string;
  constructor(result: Result) {
    super("Commerce exchange refused");
    const { status, body } = result;
    const errors = Array.isArray(body.errors) ? body.errors : [];
    const matches = (pattern: RegExp) =>
      errors.some((e) =>
        [e?.extensions?.category, e?.extensions?.code, e?.message].some(
          (x) => typeof x === "string" && pattern.test(x),
        ),
      );
    let reason = "unclassified";
    if (status === 429) reason = "rate_limited";
    else if (status >= 500) reason = "upstream_error";
    else if (
      matches(
        /cannot query field|unknown (argument|type|field)|graphql_validation_failed|syntax error|is not defined by type|variable .* of type .* used in position/i,
      )
    )
      reason = "schema";
    else if (
      status === 401 ||
      matches(
        /graphql-authentication|unauthenticated|invalid (access )?token|token (is )?expired/i,
      )
    )
      reason = "authentication";
    else if (
      status === 403 ||
      matches(
        /graphql-authorization|forbidden|not authori[sz]ed|permission|access denied/i,
      )
    )
      reason = "permission";
    else if (
      matches(/graphql-input|bad_user_input|invalid value|required field/i)
    )
      reason = "input";
    else if (status === 200 && !errors.length) reason = "missing_token";
    this.diagnostic =
      "IMS succeeded, exchange HTTP " + status + ", reason=" + reason;
  }
}
export async function graphql(
  c: Connection,
  doc: Document,
  token?: string,
  service = false,
  timeout = 15000,
): Promise<Result> {
  const headers = new Headers({
    "Content-Type": "application/json",
    Store: c.store,
  });
  if (token) headers.set("Authorization", "Bearer " + token);
  if (service) {
    headers.set("x-api-key", c.client);
    if (c.org) headers.set("x-gw-ims-org-id", c.org);
  }
  const r = await fetch(c.url, {
    method: "POST",
    headers,
    body: JSON.stringify(doc),
    redirect: "manual",
    signal: AbortSignal.timeout(timeout),
  });
  if (r.status >= 300 && r.status < 400) throw Error("Redirect refused");
  const body = (await r.json()) as Result["body"];
  if (
    !body ||
    typeof body !== "object" ||
    Array.isArray(body) ||
    !("data" in body || "errors" in body)
  )
    throw Error("Invalid Commerce reply");
  if (token && JSON.stringify(body).includes(token))
    throw Error("Reflected credential");
  return { status: r.status, body };
}
export async function revoke(c: Connection, token: string) {
  try {
    await graphql(
      c,
      { query: "mutation Revoke { revokeCustomerToken { result } }" },
      token,
      false,
      2000,
    );
  } catch {
    /* expiry remains bounded */
  }
}
export async function exchange(c: Connection, input: Identity) {
  const result = await graphql(
    c,
    {
      query:
        "mutation Exchange($customer:CustomerCreateInput!){ exchangeExternalCustomerToken(input:{customer:$customer}){token} }",
      variables: {
        customer: {
          email: input.email,
          firstname: input.firstname,
          lastname: input.lastname,
        },
      },
    },
    await serviceToken(c),
    true,
  );
  const token = (
    result.body.data?.exchangeExternalCustomerToken as { token?: string }
  )?.token;
  if (
    typeof token !== "string" ||
    !token ||
    result.body.errors?.length ||
    result.status !== 200
  ) {
    if (typeof token === "string" && token) await revoke(c, token);
    throw new ExchangeFailure(result);
  }
  try {
    const exp = decodeJwt(token).exp;
    if (!exp || !Number.isSafeInteger(exp) || exp - 60 <= Date.now() / 1000)
      throw Error("Unexpected Commerce token lifetime");
    const res = await graphql(
      c,
      { query: "query Identity { customer { id email } }" },
      token,
    );
    const user = res.body.data?.customer as {
      id?: string | number;
      email?: string;
    };
    if (
      res.status !== 200 ||
      res.body.errors?.length ||
      !user?.id ||
      user.email?.toLowerCase() !== input.email
    )
      throw Error("Commerce customer identity mismatch");
    return { token, customerId: String(user.id), expires: exp - 60 };
  } catch (error) {
    await revoke(c, token);
    throw error;
  }
}
