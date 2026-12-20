import { test, expect, vi, afterEach } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { GateState, idleSeconds, retentionSeconds } from "../src/state";
afterEach(() => vi.useRealTimers());
function fixture(legacy = false) {
  vi.useFakeTimers();
  let now = 1700000000;
  vi.setSystemTime(now * 1000);
  const db = new DatabaseSync(":memory:");
  if (legacy) {
    db.exec(
      "CREATE TABLE sessions(k TEXT PRIMARY KEY,agent TEXT,account TEXT,ended INTEGER)",
    );
    db.prepare("INSERT INTO sessions VALUES(?,?,?,0)").run(
      JSON.stringify(["client", "session", "user"]),
      "",
      "owner",
    );
  }
  let next: number | null = null;
  const storage = {
    sql: {
      exec: (q: string, ...args: (string | number)[]) =>
        db.prepare(q).all(...args),
    },
    transactionSync: <T>(fn: () => T) => fn(),
    getAlarm: async () => next,
    setAlarm: async (at: number) => {
      next = at;
    },
  };
  const state = new GateState({ storage });
  const submit = async (
    account = "owner",
    jti = crypto.randomUUID() as string,
  ) => {
    const input = {
      proof: { client: "client", session: "session", pairwise: "user" },
      account,
      jti,
      until: now + 61,
    };
    return (
      await state.fetch(
        new Request("https://test.invalid/", {
          method: "POST",
          body: JSON.stringify({ kind: "agent", input }),
        }),
      )
    ).json();
  };
  return {
    submit,
    advance: (n: number) => {
      now += n;
      vi.setSystemTime(now * 1000);
    },
    alarm: async () => {
      next = null;
      await state.alarm();
    },
    next: () => next,
    rows: () => db.prepare("SELECT * FROM sessions").all(),
  };
}
test("activity renews pins, idle expiry clears identity, rejected traffic never renews a tombstone", async () => {
  const f = fixture();
  expect(await f.submit("owner", "a")).toBe("ok");
  expect(await f.submit("owner", "a")).toBe("invalid_session");
  f.advance(idleSeconds - 1);
  expect(await f.submit()).toBe("ok");
  f.advance(idleSeconds);
  expect(await f.submit()).toBe("session_ended");
  expect(f.rows()[0]).toMatchObject({ agent: "", account: "", ended: 1 });
  f.advance(retentionSeconds - 1);
  expect(await f.submit("other")).toBe("session_ended");
  f.advance(1);
  expect(await f.submit("other")).toBe("ok");
});
test("upgrading existing storage preserves account pinning", async () => {
  const f = fixture(true);
  expect(await f.submit("other")).toBe("session_ended");
  expect(await f.submit()).toBe("session_ended");
});
test("alarms clean up quiet objects and stop scheduling after retention", async () => {
  const f = fixture();
  await f.submit();
  expect(f.next()).toBeGreaterThan(Date.now());
  f.advance(idleSeconds);
  await f.alarm();
  expect(f.rows()[0]?.ended).toBe(1);
  expect(f.next()).toBeGreaterThan(Date.now());
  f.advance(retentionSeconds);
  await f.alarm();
  expect(f.rows()).toEqual([]);
  expect(f.next()).toBeNull();
});
