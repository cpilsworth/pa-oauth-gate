// Run locally from the repository root after npm ci. Never print remote response bodies.
import { connection, type CommerceEnv } from "../../src/commerce/config";
import {
  exchange,
  ExchangeFailure,
  graphql,
  identity,
  revoke,
} from "../../src/commerce/exchange";
import { checkRest } from "./prove-rest";
async function main() {
  const c = connection(process.env as CommerceEnv);
  if (process.env.COMMERCE_PROOF === "rest-only") {
    const result = await checkRest(c);
    console.log(result.ok ? "PASS" : "CHECK", result.message);
    if (!result.ok) process.exitCode = 1;
    return;
  }
  const input = identity({
    email_verified: true,
    email: process.env.COMMERCE_TEST_EMAIL,
  });
  if (
    !input ||
    !c.url.includes("-sandbox.") ||
    process.env.COMMERCE_PROOF !== "sandbox"
  )
    throw Error("Select a sandbox and authorised test customer first");
  const { token } = await exchange(c, input);
  try {
    const r = await graphql(
      c,
      { query: "query Proof { customerCart { id } }" },
      token,
    );
    if (
      r.status !== 200 ||
      r.body.errors?.length ||
      !(r.body.data?.customerCart as { id?: string })?.id
    )
      throw Error("Customer cart unavailable");
    console.log("PASS  IMS, exchange, matching customer and customer cart");
  } finally {
    await revoke(c, token);
  }
}
main().catch((e) => {
  console.error(
    "Commerce proof failed",
    e instanceof ExchangeFailure
      ? e.diagnostic
      : [
            "IMS rejected the credential",
            "Unexpected Commerce token lifetime",
            "Commerce customer identity mismatch",
            "Customer cart unavailable",
            "Select a sandbox and authorised test customer first",
            "Missing or invalid Commerce connection",
          ].includes(e?.message)
        ? e.message
        : "Transport or unexpected response",
  );
  process.exitCode = 1;
});
