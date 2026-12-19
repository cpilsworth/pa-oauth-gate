import type { Config } from "./protocol/resource";
type Evidence = Parameters<Config["accept"]>[0];
type Command =
  | { kind: "agent"; input: Evidence }
  | { kind: "consume" | "logout" | "revoked"; id: string; until: number };
interface Storage {
  sql: {
    exec(
      query: string,
      ...args: (string | number)[]
    ): Iterable<Record<string, unknown>>;
  };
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
  constructor(ctx: { storage: Storage }) {
    this.storage = ctx.storage;
    this.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS markers(k TEXT PRIMARY KEY, expiry INTEGER)",
    );
    this.storage.sql.exec(
      "CREATE INDEX IF NOT EXISTS marker_expiry ON markers(expiry)",
    );
    this.storage.sql.exec(
      "CREATE TABLE IF NOT EXISTS sessions(k TEXT PRIMARY KEY, agent TEXT, account TEXT, ended INTEGER)",
    );
  }
  async fetch(req: Request) {
    const cmd = (await req.json()) as Command;
    return Response.json(this.storage.transactionSync(() => this.apply(cmd)));
  }
  private apply(cmd: Command) {
    const now = Math.floor(Date.now() / 1000);
    const sql = this.storage.sql;
    sql.exec("DELETE FROM markers WHERE expiry <= ?", now);
    const seen = (key: string) =>
      [...sql.exec("SELECT k FROM markers WHERE k=?", key)].length > 0;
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
    if (
      prior &&
      (prior.ended ||
        prior.agent !== (agent ?? "") ||
        (account && prior.account && prior.account !== account))
    ) {
      sql.exec("UPDATE sessions SET ended=1 WHERE k=?", id);
      return "session_ended";
    }
    sql.exec(
      "INSERT OR REPLACE INTO sessions VALUES(?,?,?,0)",
      id,
      agent ?? "",
      account ?? String(prior?.account ?? ""),
    );
    return "ok";
  }
}
export function stateClient(ns: Namespace, partition: string) {
  const run = async (cmd: Command) => {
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
