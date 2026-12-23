import {
  env,
  runInDurableObject,
  runDurableObjectAlarm,
} from "cloudflare:test";
import { expect, it } from "vitest";
import { stateClient } from "../../src/state";

it("stores encrypted identity and tokens in real SQLite and removes them on logout and expiry", async () => {
  const name = "commerce-sql";
  const state = stateClient(env.GATE_STATE, name);
  const stub = env.GATE_STATE.get(env.GATE_STATE.idFromName(name));
  const p = {
    account: "C1",
    jti: "session",
    expires: Math.floor(Date.now() / 1000) + 600,
  };
  const identity = {
    email: "test@example.org",
    firstname: "Anne",
    lastname: "Smith",
  };
  const command = {
    kind: "proxy" as const,
    session: false,
    get: false,
    ip: "127.0.0.1",
    p,
    doc: { query: "{customerCart{id}}" },
  };
  expect((await state.commerce({ kind: "remember", p, identity })).status).toBe(
    200,
  );
  expect(await state.commerce(command)).toEqual({
    status: 200,
    body: { data: { customerCart: { id: "basket" } } },
  });
  await runInDurableObject(stub, (_, ctx) => {
    for (const t of ["commerce_identity", "commerce_tokens"]) {
      const r = ctx.storage.sql
        .exec("SELECT typeof(ciphertext) AS type, length(iv) AS n FROM " + t)
        .one();
      expect(r).toMatchObject({ type: "blob", n: 12 });
    }
    ctx.storage.sql.exec("UPDATE commerce_tokens SET expires=1");
  });
  expect(await runDurableObjectAlarm(stub)).toBe(true);
  expect((await state.commerce(command)).status).toBe(200);
  await state.marker("logout", p.jti, p.expires);
  expect((await state.commerce(command)).status).toBe(401);
  await runInDurableObject(stub, (_, ctx) => {
    for (const t of ["commerce_identity", "commerce_tokens"])
      expect(
        ctx.storage.sql.exec("SELECT count(*) AS n FROM " + t).one().n,
      ).toBe(0);
  });
});
