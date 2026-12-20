import {
  env,
  runInDurableObject,
  runDurableObjectAlarm,
} from "cloudflare:test";
import { expect, it } from "vitest";

it("the real SQLite alarm retires stale pins without dropping live replay markers", async () => {
  const stub = env.GATE_STATE.get(env.GATE_STATE.idFromName("alarm-test"));
  const now = Math.floor(Date.now() / 1000);
  const submit = async (jti: string) =>
    (
      await stub.fetch("https://state.internal/", {
        method: "POST",
        body: JSON.stringify({
          kind: "agent",
          input: {
            proof: { client: "app", session: "s", pairwise: "user" },
            jti,
            until: now + 60,
            account: "C1",
          },
        }),
      })
    ).json();
  expect(await submit("a")).toBe("ok");
  await runInDurableObject(stub, (_instance, ctx) => {
    ctx.storage.sql.exec("UPDATE sessions SET deadline=?", now - 1);
  });
  expect(await runDurableObjectAlarm(stub)).toBe(true);
  expect(await submit("a")).toBe("invalid_session");
  expect(await submit("b")).toBe("session_ended");
  await runInDurableObject(stub, (_instance, ctx) => {
    ctx.storage.sql.exec("UPDATE sessions SET deadline=?", now - 1);
    ctx.storage.sql.exec("UPDATE markers SET expiry=?", now - 1);
  });
  expect(await runDurableObjectAlarm(stub)).toBe(true);
  expect(await runDurableObjectAlarm(stub)).toBe(false);
});
