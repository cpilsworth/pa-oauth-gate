// Local Playwright bridge over stdin/stdout. No listening socket or real issuer.
import { build } from "esbuild";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { createInterface } from "node:readline";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";

const bundle = async (entry) =>
  (
    await build({
      entryPoints: [entry],
      bundle: true,
      format: "esm",
      write: false,
    })
  ).outputFiles[0].text;
const { mintSessionCookie } = await import(
  "data:text/javascript;base64," +
    Buffer.from(await bundle("src/browser/session.ts")).toString("base64")
);
const { profile } = JSON.parse(
  readFileSync("examples/eds/release/private/inputs.json", "utf8"),
);
if (profile.services.join() !== "retail")
  throw Error("Run npm run profile first");
const { site, issuer } = profile;
const { vars } = JSON.parse(
  readFileSync("examples/cloudflare/wrangler.jsonc", "utf8"),
);
const key = randomBytes(48).toString("hex");
const account = "C1";
const now = Math.floor(Date.now() / 1000);
const records = {
  grants: [
    {
      account,
      id: "G1",
      client: vars.AGENT_CLIENT,
      version: 1,
      scopes: ["orders:read", "orders:cancel"],
      expires: now + 900,
    },
  ],
  resources: ["read", "cancel", "security"].map((operation) => ({
    operation,
    service: "retail",
    owner: account,
    params: operation === "security" ? {} : { orderId: "O42" },
  })),
};
const bindings = {
  ...vars,
  RETAIL_DEMO: "true",
  OIDC_CLIENT_SECRET: "local",
  SESSION_HMAC_KEY: key,
  ACCOUNT_LINKS: JSON.stringify([
    {
      channel: "browser",
      issuer,
      client: vars.CLIENT_ID,
      subject: "browser-fixture",
      account,
    },
  ]),
  DEMO_RECORDS: JSON.stringify(records),
};
const runtime = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  script: await bundle("examples/cloudflare/worker.ts"),
  compatibilityDate: "2026-06-01",
  bindings,
  durableObjects: { GATE_STATE: { className: "GateState", useSQLite: true } },
  outboundService: () => new Response("No network", { status: 503 }),
}));
const send = (data) => process.stdout.write(JSON.stringify(data) + "\n");
try {
  const cookie = await mintSessionCookie(
    { sub: "browser-fixture", amr: ["mfa"], auth_time: now },
    {
      sessionKey: key,
      clientId: vars.CLIENT_ID,
      issuer,
      redirectUri: site + "/.auth/callback",
      sessionTtlSeconds: 600,
      profileName: profile.name,
    },
    null,
  );
  send({ site, cookie: cookie.split(";")[0] });
  for await (const input of createInterface({ input: process.stdin })) {
    const { path, method, headers, body } = JSON.parse(input);
    if (!path.startsWith("/api/")) throw Error("Unexpected path");
    const res = await runtime.dispatchFetch(site + path, {
      method,
      headers,
      body,
      redirect: "manual",
    });
    send({ status: res.status, body: await res.text() });
  }
} finally {
  await runtime.dispose();
}
