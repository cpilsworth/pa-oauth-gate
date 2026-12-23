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
    errors?: { extensions?: { category?: string } }[];
  };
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
  if (!token || result.body.errors?.length || result.status !== 200)
    throw Error("Commerce exchange refused");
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
