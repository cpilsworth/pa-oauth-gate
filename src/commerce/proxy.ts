import {
  parse,
  visit,
  Kind,
  type SelectionSetNode,
  type FragmentDefinitionNode,
} from "graphql";
import { valueFromASTUntyped } from "graphql/utilities/valueFromASTUntyped";
import { z } from "zod";
import type { CommerceConfig } from "./config";
import { graphql, type Document } from "./exchange";
import { Conflict } from "./binding";
import { Vault, now, unavailable, type Principal } from "./tokens";
import { agentHeaders } from "../channel";
const queries =
  "cart customerCart customer storeConfig countries country availableStores products isEmailAvailable guestOrder guestOrderByToken attributesForm customAttributeMetadataV2".split(
    " ",
  );
const mutations =
  "createGuestCart createEmptyCart addProductsToCart updateCartItems removeItemFromCart applyCouponToCart removeCouponFromCart setGuestEmailOnCart setShippingAddressesOnCart setBillingAddressOnCart setShippingMethodsOnCart setPaymentMethodOnCart estimateShippingMethods estimateTotals placeOrder".split(
    " ",
  );
const privateWrites =
  "mergeCarts assignCustomerToGuestCart createCustomerAddress updateCustomerAddressV2 deleteCustomerAddressV2 updateCustomerV2 cancelOrder".split(
    " ",
  );
const input = z.strictObject({
  query: z.string().min(1),
  variables: z.record(z.string(), z.unknown()).nullish(),
  operationName: z.string().nullish(),
});
export type Reply = { status: number; body: unknown };
export const fail = (status: number, error: string): Reply => ({
  status,
  body: { error },
});
export function output(r: Reply) {
  const init = {
    status: r.status,
    headers: {
      "cache-control": "private, no-store",
      vary: "Cookie",
      "x-content-type-options": "nosniff",
    },
  };
  return Response.json(r.body, init);
}
export function inspect(
  doc: Document,
  get: boolean,
  ops: CommerceConfig["ops"],
) {
  const ast = parse(doc.query, { maxTokens: 10000, noLocation: true });
  const operations = ast.definitions.filter(
    (d) => d.kind === Kind.OPERATION_DEFINITION,
  );
  const op = operations[0];
  if (
    !op ||
    operations.length !== 1 ||
    op.operation === "subscription" ||
    (get && op.operation !== "query") ||
    (doc.operationName && doc.operationName !== op.name?.value)
  )
    throw Error("operation");
  const fragments = new Map<string, FragmentDefinitionNode>();
  for (const d of ast.definitions) {
    if (d.kind === Kind.OPERATION_DEFINITION) continue;
    if (d.kind !== Kind.FRAGMENT_DEFINITION || fragments.has(d.name.value))
      throw Error("fragment");
    fragments.set(d.name.value, d);
  }
  visit(ast, {
    Field(f) {
      if (!ops.introspection && ["__type", "__schema"].includes(f.name.value))
        throw Error("introspection");
    },
  });
  const fields = new Set<string>();
  let budget = 3000;
  function roots(set: SelectionSetNode, depth = 0) {
    if (depth > 30) throw Error("depth");
    for (const f of set.selections) {
      if (--budget < 0) throw Error("complexity");
      if (f.kind === Kind.INLINE_FRAGMENT) {
        roots(f.selectionSet, depth + 1);
        continue;
      }
      if (f.kind === Kind.FRAGMENT_SPREAD) {
        const ref = fragments.get(f.name.value);
        if (!ref) throw Error("fragment");
        roots(ref.selectionSet, depth + 1);
        continue;
      }
      const name = f.name.value;
      if (name === "__typename") continue;
      if (op!.operation === "query") {
        if (
          !(ops.introspection && ["__type", "__schema"].includes(name)) &&
          (!queries.includes(name) ||
            (ops.queries && !ops.queries.includes(name)))
        )
          throw Error("query");
      } else {
        if (
          ![...mutations, ...privateWrites].includes(name) ||
          (ops.mutations && !ops.mutations.includes(name))
        )
          throw Error("mutation");
        if (name === "updateCustomerV2" || name === "setPaymentMethodOnCart") {
          if (
            f.arguments?.length !== 1 ||
            f.arguments[0]?.name.value !== "input"
          )
            throw Error("input");
          const value = f.arguments[0].value;
          // Never accept a default input object hidden in a variable definition.
          const v = valueFromASTUntyped(value, doc.variables);
          if (name === "updateCustomerV2") {
            if (
              !v ||
              typeof v !== "object" ||
              Array.isArray(v) ||
              !Object.keys(v).length ||
              Object.keys(v).some(
                (k) => !["firstname", "lastname", "is_subscribed"].includes(k),
              )
            )
              throw Error("profile");
          } else if (
            (v as { payment_method?: { code: string } })?.payment_method
              ?.code !== "checkmo"
          )
            throw Error("payment");
        }
      }
      fields.add(name);
    }
  }
  roots(op.selectionSet);
  if (!fields.size) throw Error("empty");
  const names = [...fields];
  return {
    name: op.name?.value ?? "anonymous",
    fields: names,
    customer: names.some((f) =>
      ["customer", "customerCart", ...privateWrites].includes(f),
    ),
    mfa: names.some(
      (f) =>
        f === "deleteCustomerAddressV2" ||
        f === "cancelOrder" ||
        (f === "placeOrder" && ops.placeOrder?.mfa),
    ),
  };
}
export async function parseRequest(
  req: Request,
  origin: string,
): Promise<Document | Response> {
  if (agentHeaders(req.headers)) return output(fail(400, "bad_request"));
  const url = new URL(req.url);
  if (!["GET", "POST"].includes(req.method))
    return output(fail(405, "method_not_allowed"));
  const h = req.headers,
    from = h.get("origin"),
    site = h.get("sec-fetch-site");
  const tooBig = () => output(fail(413, "request_too_large"));
  let data: unknown;
  try {
    if (req.method === "GET") {
      if (new TextEncoder().encode(url.search).length > 65536) return tooBig();
      const params = url.searchParams;
      if ([...params.keys()].some((k) => params.getAll(k).length !== 1))
        throw Error("duplicate");
      data = {
        query: params.get("query"),
        operationName: params.get("operationName"),
        variables: JSON.parse(params.get("variables") ?? "null"),
      };
    } else {
      if (
        (from !== null && from !== origin) ||
        (site !== null && site !== "same-origin") ||
        (!from && !site)
      )
        return output(fail(403, "invalid_origin"));
      if (!/^application\/json(?:\s*;|$)/i.test(h.get("content-type") ?? ""))
        return output(fail(415, "invalid_content_type"));
      if (Number(h.get("content-length")) > 65536) return tooBig();
      const reader = req.body?.getReader();
      if (!reader) throw Error();
      const decoder = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: false,
      });
      let text = "",
        n = 0;
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        n += chunk.value.byteLength;
        if (n > 65536) {
          void reader.cancel();
          return tooBig();
        }
        text += decoder.decode(chunk.value, { stream: true });
      }
      data = JSON.parse(text + decoder.decode());
    }
    const obj = input.parse(data);
    return {
      query: obj.query,
      ...(obj.variables ? { variables: obj.variables } : {}),
      ...(obj.operationName ? { operationName: obj.operationName } : {}),
    };
  } catch {
    return output(fail(400, "bad_request"));
  }
}
export type ProxyCommand = {
  kind: "proxy";
  session: boolean;
  get: boolean;
  doc?: Document;
  ip: string;
  p?: Principal;
  mfaAt?: number;
  bucket?: string;
};
export async function proxy(v: Vault, cmd: ProxyCommand): Promise<Reply> {
  const { p, doc } = cmd,
    at = now(),
    start = Date.now();
  const hash = async (s: string) =>
    Array.from(
      new Uint8Array(
        await crypto.subtle.sign(
          "HMAC",
          await crypto.subtle.importKey(
            "raw",
            new TextEncoder().encode(v.config.key),
            { name: "HMAC", hash: "SHA-256" },
            false,
            ["sign"],
          ),
          new TextEncoder().encode("log:" + s),
        ),
      ),
    )
      .slice(0, 12)
      .map((x) => x.toString(16).padStart(2, "0"))
      .join("");
  const accountHash = p ? await hash(p.account) : undefined;
  const bucket =
    (await hash(cmd.bucket || cmd.ip || "unknown")) + ":" + Math.floor(at / 60);
  const [row] = v.sql.exec(
    "INSERT INTO commerce_rate VALUES(?,1,?) ON CONFLICT(bucket) DO UPDATE SET n=n+1 RETURNING n",
    bucket,
    at + 65,
  );
  if (Number(row?.n) > 120) return fail(429, "rate_limited");
  let meta: ReturnType<typeof inspect> | undefined;
  try {
    meta = doc ? inspect(doc, cmd.get, v.config.ops) : undefined;
  } catch {
    return fail(400, "bad_request");
  }
  let result = unavailable() as Reply;
  async function run(): Promise<Reply> {
    let who;
    try {
      who = p ? await v.identity(p) : undefined;
    } catch (e) {
      if (!(e instanceof Conflict)) throw e;
      console.warn("commerce_binding_conflict");
    }
    if (meta?.customer && !who) return fail(401, "sign_in_required");
    if (
      meta?.mfa &&
      who &&
      (!cmd.mfaAt || at < cmd.mfaAt || at - cmd.mfaAt >= 300)
    )
      return fail(403, "mfa_required");
    // No direct GraphQL shortcut around transaction approval for managed orders.
    if (v.config.orders && meta?.fields.includes("cancelOrder"))
      return fail(403, "approval_required");
    if (p && who) {
      try {
        await v.token(p);
      } catch (e) {
        if (!(e instanceof Conflict)) throw e;
        console.warn("commerce_binding_conflict");
        who = undefined;
        if (meta?.customer) return fail(401, "sign_in_required");
      }
    }
    if (cmd.session)
      return {
        status: 200,
        body: who
          ? { signedIn: true, firstname: who.firstname }
          : { signedIn: false },
      };
    if (!doc) throw Error();
    return who && p ? v.send(p, doc) : graphql(v.config, doc);
  }
  try {
    result = await run();
  } catch {
    result = unavailable();
  }
  console.info({
    event: "commerce.request",
    operation: meta?.name ?? "session",
    fields: meta?.fields ?? [],
    status: result.status,
    latencyMs: Date.now() - start,
    accountHash,
  });
  return result;
}
