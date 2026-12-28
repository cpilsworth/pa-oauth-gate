import type { Storage } from "../storage";
import type { CommerceConfig, Grant } from "./config";
import { binding, bind, Conflict, type Sql } from "./binding";
import {
  diagnostic,
  exchange,
  graphql,
  revoke,
  type Identity,
  type Document,
  type Result,
} from "./exchange";
export type Principal = {
  account: string;
  jti: string;
  expires: number;
  grant?: Grant;
};
export const now = () => Math.floor(Date.now() / 1000);
const encoder = new TextEncoder();
export async function keyFor(secret: string) {
  return crypto.subtle.importKey(
    "raw",
    await crypto.subtle.digest("SHA-256", encoder.encode(secret)),
    "AES-GCM",
    false,
    ["encrypt", "decrypt"],
  );
}
export async function seal(key: CryptoKey, label: string, value: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: encoder.encode(label) },
    key,
    encoder.encode(value),
  );
  return { ciphertext: new Uint8Array(ciphertext), iv };
}
export async function open(
  key: CryptoKey,
  label: string,
  row: Record<string, unknown>,
) {
  const bytes = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: row.iv as ArrayBuffer,
      additionalData: encoder.encode(label),
    },
    key,
    row.ciphertext as ArrayBuffer,
  );
  return new TextDecoder().decode(bytes);
}
export function commerceSchema(sql: Sql) {
  sql.exec(
    "CREATE TABLE IF NOT EXISTS commerce_bindings(account TEXT PRIMARY KEY,customer_id TEXT NOT NULL UNIQUE,email TEXT NOT NULL UNIQUE,created INTEGER,updated INTEGER)",
  );
  for (const name of ["commerce_tokens", "commerce_identity"])
    sql.exec(
      "CREATE TABLE IF NOT EXISTS " +
        name +
        "(jti TEXT PRIMARY KEY, account TEXT, ciphertext BLOB, iv BLOB, expires INTEGER)",
    );
  sql.exec(
    "CREATE TABLE IF NOT EXISTS commerce_rate(bucket TEXT PRIMARY KEY,n INTEGER,expires INTEGER)",
  );
  sql.exec(
    "CREATE TABLE IF NOT EXISTS commerce_approvals(id TEXT PRIMARY KEY, account TEXT, session TEXT, grant_key TEXT, record TEXT, state TEXT, result TEXT, expires INTEGER)",
  );
  sql.exec(
    "CREATE TABLE IF NOT EXISTS commerce_revoked(k TEXT PRIMARY KEY,expires INTEGER)",
  );
}
export function cleanCommerce(sql: Sql, at: number) {
  for (const table of [
    "commerce_tokens",
    "commerce_identity",
    "commerce_rate",
    "commerce_approvals",
    "commerce_revoked",
  ])
    sql.exec("DELETE FROM " + table + " WHERE expires <= ?", at);
}
export function grantKey(g: Grant) {
  return "agent:" + JSON.stringify([g.account, g.client, g.id, g.version]);
}
export const unavailable = () => ({
  status: 503,
  body: { error: "commerce_unavailable" },
});
export class Vault {
  readonly key: Promise<CryptoKey>;
  readonly sql: Sql;
  private readonly flights = new Map<string, Promise<string>>();
  constructor(
    readonly storage: Pick<Storage, "sql" | "transactionSync">,
    readonly config: CommerceConfig,
  ) {
    this.key = keyFor(config.key);
    this.sql = storage.sql;
  }
  valid(p: Principal) {
    if (p.expires <= now()) return false;
    const [hit] = p.grant
      ? this.sql.exec("SELECT k FROM commerce_revoked WHERE k=?", p.jti)
      : this.sql.exec("SELECT k FROM markers WHERE k=?", "logout:" + p.jti);
    return !hit;
  }
  async remember(p: Principal, i: Identity) {
    const { ciphertext, iv } = await seal(
      await this.key,
      "commerce_identity:" + p.jti + "|" + p.account,
      JSON.stringify(i),
    );
    if (this.valid(p))
      this.sql.exec(
        "INSERT OR REPLACE INTO commerce_identity VALUES(?,?,?,?,?)",
        p.jti,
        p.account,
        ciphertext,
        iv,
        p.expires,
      );
  }
  async identity(p: Principal): Promise<Identity | undefined> {
    if (!this.valid(p)) return;
    const bound = binding(this.sql, p.account);
    if (p.grant)
      return bound
        ? { email: bound.email, firstname: "Poppy", lastname: "Customer" }
        : undefined;
    const [r] = this.sql.exec(
      "SELECT * FROM commerce_identity WHERE jti=? AND account=? AND expires>?",
      p.jti,
      p.account,
      now(),
    );
    if (!r) return;
    const i = JSON.parse(
      await open(
        await this.key,
        "commerce_identity:" + p.jti + "|" + p.account,
        r,
      ),
    ) as Identity;
    const [other] = this.sql.exec(
      "SELECT account FROM commerce_bindings WHERE email=? AND account<>?",
      i.email,
      p.account,
    );
    if (other || (bound && i.email !== bound.email)) throw new Conflict();
    return i;
  }
  async forget(jti: string) {
    const [r] = this.sql.exec("SELECT * FROM commerce_tokens WHERE jti=?", jti);
    this.storage.transactionSync(() => {
      this.sql.exec("DELETE FROM commerce_tokens WHERE jti=?", jti);
      this.sql.exec("DELETE FROM commerce_identity WHERE jti=?", jti);
      this.sql.exec(
        "DELETE FROM commerce_approvals WHERE (session=? OR grant_key=?) AND state='pending'",
        jti,
        jti,
      );
    });
    if (r)
      try {
        await revoke(
          this.config,
          await open(await this.key, jti + "|" + r.account, r),
        );
      } catch {
        /* a rotated key cannot decrypt stale tokens */
      }
  }
  private async acquire(p: Principal, failed?: string) {
    if (!this.valid(p)) throw Error("Inactive principal");
    const label = p.jti + "|" + p.account;
    const [row] = this.sql.exec(
      "SELECT * FROM commerce_tokens WHERE jti=? AND account=? AND expires>?",
      p.jti,
      p.account,
      now(),
    );
    if (row) {
      const token = await open(await this.key, label, row);
      if (token !== failed) return token;
    }
    const identity = await this.identity(p);
    if (!identity) throw new Conflict();
    const expected = binding(this.sql, p.account)?.customer_id;
    if (p.grant && !expected) throw new Conflict();
    const fresh = await exchange(this.config, identity, expected).catch(
      (e) => {
        console.warn({
          event: "commerce.exchange_failed",
          reason: diagnostic(e),
        });
        throw e;
      },
    );
    try {
      const { ciphertext, iv } = await seal(await this.key, label, fresh.token);
      this.storage.transactionSync(() => {
        if (!this.valid(p)) throw Error("Session ended");
        bind(this.sql, p.account, fresh.customerId, identity.email, now());
        this.sql.exec(
          "INSERT OR REPLACE INTO commerce_tokens VALUES(?,?,?,?,?)",
          p.jti,
          p.account,
          ciphertext,
          iv,
          Math.min(p.expires, fresh.expires, p.grant ? now() + 900 : Infinity),
        );
      });
      return fresh.token;
    } catch (e) {
      await revoke(this.config, fresh.token);
      throw e;
    }
  }
  async token(p: Principal, failed?: string) {
    const k = JSON.stringify([p.jti, p.account]);
    let task = this.flights.get(k);
    if (!task) {
      task = this.acquire(p, failed).finally(() => this.flights.delete(k));
      this.flights.set(k, task);
    }
    const value = await task;
    if (!this.valid(p)) throw Error("Inactive principal");
    if (failed && value === failed) throw Error("Token refresh failed");
    return value;
  }
  async send(p: Principal, doc: Document, retry = true): Promise<Result> {
    const token = await this.token(p);
    const result = await graphql(this.config, doc, token);
    if (!this.valid(p)) throw Error("Inactive principal");
    if (
      result.body.errors?.some(
        (e) => e.extensions?.category === "graphql-authorization",
      )
    ) {
      if (
        !retry ||
        (result.body.data &&
          Object.values(result.body.data).some((x) => x != null))
      )
        throw Error("Commerce authorisation failed");
      const next = await graphql(this.config, doc, await this.token(p, token));
      if (
        !this.valid(p) ||
        next.body.errors?.some(
          (e) => e.extensions?.category === "graphql-authorization",
        )
      )
        throw Error("Commerce authorisation failed");
      return next;
    }
    return result;
  }
}
