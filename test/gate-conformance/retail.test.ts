import {
  env,
  runInDurableObject,
  runDurableObjectAlarm,
} from "cloudflare:test";
import { expect, it } from "vitest";
import { stateClient } from "../../src/state";
import { compile } from "../../src/services/registry";
import { retail } from "../../src/services/examples";
import type { RetailRequest } from "../../src/services/retail-demo";
import type { UserId } from "../../src/domain";

it("SQLite commits one cancellation across concurrent confirmations, and purges expired proposals", async () => {
  const partition = "retail-test";
  const state = stateClient(env.GATE_STATE, partition);
  const stub = env.GATE_STATE.get(env.GATE_STATE.idFromName(partition));
  const now = Math.floor(Date.now() / 1000);
  const input: Omit<RetailRequest, "action"> = {
    cancel: compile([retail]).match("POST", "/orders/O42/cancel")!,
    actor: {
      kind: "direct",
      account: "C1" as UserId,
      session: "login",
      fresh: true,
    },
    mfaAt: now,
    sessionExpiry: now + 300,
    grants: [],
    facts: {},
    policyVersion: "v1",
  };
  const propose = async () => {
    const res = await state.retail({
      ...input,
      action: { kind: "propose", reason: "duplicate" },
    });
    expect(res.status).toBe(202);
    return (await res.json<{ approval: { id: string } }>()).approval.id;
  };
  const confirm = (id: string) =>
    state.retail({ ...input, action: { kind: "approve", id } });
  const expired = await propose();
  await runInDurableObject(stub, (_, ctx) => {
    ctx.storage.sql.exec("UPDATE demo_pending SET expires=?", now - 1);
  });
  expect(await runDurableObjectAlarm(stub)).toBe(true);
  expect((await confirm(expired)).status).toBe(404);
  const id = await propose();
  const results = await Promise.all([confirm(id), confirm(id)]);
  expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
  await runInDurableObject(stub, (_, ctx) => {
    expect(
      ctx.storage.sql.exec("SELECT receipt FROM demo_cancelled").one().receipt,
    ).toBe(id);
    expect(
      ctx.storage.sql.exec("SELECT count(*) AS n FROM demo_pending").one().n,
    ).toBe(0);
  });
});
