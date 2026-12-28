import type { Storage } from "../storage";
export type Sql = Storage["sql"];
export class Conflict extends Error {}
export function binding(sql: Sql, account: string) {
  const [row] = sql.exec(
    "SELECT customer_id,email FROM commerce_bindings WHERE account=?",
    account,
  );
  return row as { customer_id: string; email: string } | undefined;
}
// Called inside transactionSync after a verified customer lookup.
export function bind(
  sql: Sql,
  account: string,
  id: string,
  email: string,
  now: number,
) {
  const prior = binding(sql, account);
  if (prior && (prior.customer_id !== id || prior.email !== email))
    throw new Conflict();
  const [other] = sql.exec(
    "SELECT account FROM commerce_bindings WHERE (customer_id=? OR email=?) AND account<>?",
    id,
    email,
    account,
  );
  if (other) throw new Conflict();
  sql.exec(
    "INSERT INTO commerce_bindings VALUES(?,?,?,?,?) ON CONFLICT(account) DO UPDATE SET updated=excluded.updated",
    account,
    id,
    email,
    now,
    now,
  );
}
