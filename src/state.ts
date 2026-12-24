import { commerceConfig, type CommerceEnv } from "./commerce/config";
import {
  Vault,
  commerceSchema,
  cleanCommerce,
  unavailable,
  type Principal,
} from "./commerce/tokens";
import { proxy, type ProxyCommand, type Reply } from "./commerce/proxy";
import { handleOrders, type OrderCommand, active } from "./commerce/orders";
import type { Identity } from "./commerce/exchange";
import { Conflict } from "./commerce/binding";
type CommerceCommand =
  | ProxyCommand
  | OrderCommand
  | { kind: "remember"; p: Principal; identity: Identity }
  | {
      kind: "active";
      account: string;
      client: string;
      id: string;
      version: number;
    };
import {
  retailSchema,
  retailTransaction,
  revoked,
  type RetailRequest,
  type DemoGrant,
} from "./services/retail-demo";
import type { Config } from "./protocol/resource";
// Idle pins become tombstones, then expire without extending on rejected requests.
export const idleSeconds = 24 * 60 * 60,
  retentionSeconds = 24 * 60 * 60;
const sweepMs = 60 * 60 * 1000;
type Evidence = Parameters<Config["accept"]>[0];
type Command =
  | { kind: "retail"; input: RetailRequest }
  | { kind: "disconnected"; grant: DemoGrant }
  | { kind: "agent"; input: Evidence }
  | { kind: "consume" | "logout" | "revoked"; id: string; until: number };
export interface Storage {
  sql: {
    exec(
      query: string,
      ...args: (string | number | Uint8Array | null)[]
    ): Iterable<Record<string, unknown>>;
  };
  getAlarm?(): Promise<number | null>;
  setAlarm?(time: number): Promise<void>;
  transactionSync<T>(fn: () => T): T;
}
export interface Namespace {
  idFromName(name: string): unknown;
  get(id: unknown): {
    fetch(url: string, init: RequestInit): Promise<Response>;
  };
}
// Private object, partitioned by site and issuer. Only verified proofs enter here.
export class GateState {
  private storage: Storage;
  private vault?: Vault;
  constructor(ctx: { storage: Storage }, env: CommerceEnv = {}) {
    try {
      const config = commerceConfig(env);
      if (config) {
        commerceSchema(ctx.storage.sql);
        this.vault = new Vault(ctx.storage, config);
      }
    } catch {
      console.warn("Commerce configuration unavailable");
    }
    this.storage = ctx.storage;
    retailSchema(this.storage.sql);
    this.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS markers(k TEXT PRIMARY KEY, expiry INTEGER)",
    );
    this.storage.sql.exec(
      "CREATE INDEX IF NOT EXISTS marker_expiry ON markers(expiry)",
    );
    const { sql } = this.storage;
    sql.exec(
      "CREATE TABLE IF NOT EXISTS sessions(k TEXT PRIMARY KEY, agent TEXT, account TEXT, ended INTEGER, deadline INTEGER NOT NULL)",
    );
    // Preserve pins from the original table. A deployment must never silently
    // forget the customer previously associated with an active session.
    this.storage.transactionSync(() => {
      if (
        ![...sql.exec("PRAGMA table_info(sessions)")].some(
          (row) => row.name === "deadline",
        )
      ) {
        sql.exec(
          "ALTER TABLE sessions ADD COLUMN deadline INTEGER NOT NULL DEFAULT 0",
        );
        sql.exec(
          "UPDATE sessions SET deadline=?",
          Math.floor(Date.now() / 1000) + idleSeconds,
        );
      }
      sql.exec(
        "CREATE INDEX IF NOT EXISTS session_deadline ON sessions(deadline)",
      );
    });
  }
  private sweep(now: number) {
    const { sql } = this.storage;
    sql.exec("DELETE FROM demo_pending WHERE expires<=?", now);
    sql.exec("DELETE FROM markers WHERE expiry <= ?", now);
    // Remove the account and agent ID as soon as an active pin expires.
    sql.exec(
      "UPDATE sessions SET agent='', account='', ended=1, deadline=deadline+? WHERE ended=0 AND deadline<=?",
      retentionSeconds,
      now,
    );
    sql.exec("DELETE FROM sessions WHERE ended=1 AND deadline<=?", now);
  }
  async alarm() {
    const { sql } = this.storage;
    const counts = this.storage.transactionSync(() => {
      const at = Math.floor(Date.now() / 1000);
      this.sweep(at);
      if (this.vault) cleanCommerce(sql, at);
      const [row] = sql.exec(
        "SELECT COUNT(*) AS total, COALESCE(SUM(ended),0) AS ended FROM sessions",
      );
      const [markers] = sql.exec("SELECT count(*) AS count FROM markers");
      return {
        active: Number(row?.total) - Number(row?.ended),
        ended: Number(row?.ended),
        markers: Number(markers?.count),
      };
    });
    console.info("Gate state counts", counts);
    if (
      counts.active + counts.ended + counts.markers > 0 ||
      (this.vault &&
        [
          ...sql.exec(
            "SELECT 1 FROM commerce_tokens UNION ALL SELECT 1 FROM commerce_rate UNION ALL SELECT 1 FROM commerce_identity UNION ALL SELECT 1 FROM commerce_approvals UNION ALL SELECT 1 FROM commerce_revoked LIMIT 1",
          ),
        ].length)
    )
      await this.storage.setAlarm?.(Date.now() + sweepMs);
  }
  async fetch(req: Request) {
    const cmd = (await req.json()) as
      Command | { kind: "commerce"; input: CommerceCommand };
    if (this.storage.getAlarm && (await this.storage.getAlarm()) === null)
      await this.storage.setAlarm?.(Date.now() + sweepMs);
    if (cmd.kind === "commerce") {
      const c = cmd.input,
        v = this.vault;
      if (!v) return Response.json(unavailable());
      try {
        if (c.kind === "remember") {
          await v.remember(c.p, c.identity);
          return Response.json({ status: 200, body: {} });
        }
        if (c.kind === "proxy") return Response.json(await proxy(v, c));
        if (!v.config.orders) return Response.json(unavailable());
        if (c.kind === "active")
          return Response.json({
            status: 200,
            body:
              active(v, c.account).find(
                (g) =>
                  g.id === c.id &&
                  g.client === c.client &&
                  g.version === c.version,
              )?.scopes ?? null,
          });
        return Response.json(await handleOrders(v, c));
      } catch (e) {
        if (e instanceof Conflict) {
          console.warn("commerce_binding_conflict");
          return Response.json({ status: 403, body: { error: "forbidden" } });
        }
        return Response.json(unavailable());
      }
    }
    const value = this.storage.transactionSync(() => this.apply(cmd));
    if (cmd.kind === "logout" && this.vault) await this.vault.forget(cmd.id);
    return Response.json(value);
  }
  private apply(cmd: Command) {
    const now = Math.floor(Date.now() / 1000);
    const sql = this.storage.sql;
    this.sweep(now);
    const seen = (key: string) =>
      [...sql.exec("SELECT k FROM markers WHERE k=?", key)].length > 0;
    if (cmd.kind === "retail") return retailTransaction(sql, cmd.input, now);
    if (cmd.kind === "disconnected") return revoked(sql, cmd.grant);
    if (cmd.kind !== "agent") {
      const key = (cmd.kind === "consume" ? "login:" : "logout:") + cmd.id;
      if (cmd.kind === "revoked") return seen(key);
      if (cmd.until <= now || seen(key)) return false;
      sql.exec("INSERT INTO markers VALUES(?,?)", key, cmd.until);
      return true;
    }
    const { proof, jti, until, agent, account } = cmd.input;
    const key = JSON.stringify([proof.client, jti]);
    if (until <= now || seen(key)) return "invalid_session";
    sql.exec("INSERT INTO markers VALUES(?,?)", key, until);
    const id = JSON.stringify([proof.client, proof.session, proof.pairwise]);
    const [prior] = sql.exec("SELECT * FROM sessions WHERE k=?", id);
    if (prior?.ended) return "session_ended";
    if (
      prior &&
      (prior.agent !== (agent ?? "") ||
        (account && prior.account && prior.account !== account))
    ) {
      sql.exec(
        "UPDATE sessions SET ended=1,agent='',account='',deadline=? WHERE k=?",
        now + retentionSeconds,
        id,
      );
      return "session_ended";
    }
    sql.exec(
      "INSERT OR REPLACE INTO sessions(k,agent,account,ended,deadline) VALUES(?,?,?,0,?)",
      id,
      agent ?? "",
      account ?? String(prior?.account ?? ""),
      now + idleSeconds,
    );
    return "ok";
  }
}
export function stateClient(ns: Namespace, partition: string) {
  const run = async (
    cmd: Command | { kind: "commerce"; input: CommerceCommand },
  ) => {
    const result = await ns
      .get(ns.idFromName(partition))
      .fetch("https://state.internal/", {
        method: "POST",
        body: JSON.stringify(cmd),
      });
    if (!result.ok) throw Error("State unavailable");
    return (await result.json()) as unknown;
  };
  const accept: Config["accept"] = async (input) => {
    const result = await run({ kind: "agent", input });
    if (
      result === "ok" ||
      result === "invalid_session" ||
      result === "session_ended"
    )
      return result;
    throw Error("Bad state response");
  };
  return {
    accept,
    async commerce(input: CommerceCommand) {
      return (await run({ kind: "commerce", input })) as Reply;
    },
    async disconnected(grant: DemoGrant) {
      const result = await run({ kind: "disconnected", grant });
      if (typeof result !== "boolean") throw Error("Bad grant response");
      return result;
    },
    async retail(input: RetailRequest) {
      const value = await run({ kind: "retail", input });
      if (
        !value ||
        typeof value !== "object" ||
        !("status" in value) ||
        typeof value.status !== "number" ||
        !("body" in value)
      )
        throw Error("Bad retail response");
      return Response.json(value.body, {
        status: value.status,
        headers: {
          "cache-control": "private, no-store",
          ...(value.status === 401 && input.actor.kind === "agent"
            ? { "www-authenticate": 'Bearer error="invalid_token"' }
            : {}),
        },
      });
    },
    async marker(
      kind: "consume" | "logout" | "revoked",
      id: string,
      until: number,
    ) {
      const value = await run({ kind, id, until });
      if (typeof value !== "boolean") throw Error("Bad marker response");
      return value;
    },
  };
}
