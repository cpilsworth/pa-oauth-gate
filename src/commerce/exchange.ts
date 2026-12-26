import type { Connection } from "./config";
import { Conflict } from "./binding";
import { customerToken, ExchangeFailure } from "./customer-rest";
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
  // Auth0 uses the email address as the name of email and password sign-ups.
  const name = (v: unknown) =>
    typeof v === "string" && !v.includes("@") ? v.trim().slice(0, 120) : "";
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
export async function graphql(
  c: Connection,
  doc: Document,
  token?: string,
  timeout = 15000,
): Promise<Result> {
  const headers = new Headers({
    "Content-Type": "application/json",
    Store: c.store,
  });
  if (token) headers.set("Authorization", "Bearer " + token);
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
      2000,
    );
  } catch {
    /* expiry remains bounded */
  }
}
const safeMessages = [
  "IMS rejected the credential",
  "Unexpected Commerce token lifetime",
  "Commerce customer identity mismatch",
];
// Fixed text only. Other errors may contain URLs with an email address.
export function diagnostic(e: unknown) {
  if (e instanceof Conflict) return "Conflicting customer identity or website";
  if (e instanceof ExchangeFailure) return e.diagnostic;
  return e instanceof Error && safeMessages.includes(e.message)
    ? e.message
    : "Transport or unexpected response";
}
export async function exchange(
  c: Connection,
  input: Identity,
  expectedId?: string,
) {
  const { token, customerId } = await customerToken(c, input, expectedId);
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
    // REST returns the numeric ID. ACCS GraphQL returns the same ID in base64.
    const ids = [customerId, btoa(customerId)];
    if (
      res.status !== 200 ||
      res.body.errors?.length ||
      !user ||
      (user.id != null && !ids.includes(String(user.id))) ||
      user.email?.toLowerCase() !== input.email
    )
      throw Error("Commerce customer identity mismatch");
    return { token, customerId, expires: exp - 60 };
  } catch (error) {
    await revoke(c, token);
    throw error;
  }
}
