import { z } from "zod";
import type { UserId } from "./domain";

const text = z
  .string()
  .min(1)
  .refine((s) => s === s.trim());
const link = z.strictObject({
  channel: z.enum(["browser", "agent"]),
  issuer: text,
  client: text,
  subject: text,
  account: text,
});
export type Identity = Omit<z.infer<typeof link>, "account">;
export type AccountResolver = (identity: Identity) => Promise<UserId | null>;
const key = (i: Identity) =>
  JSON.stringify([i.channel, i.issuer, i.client, i.subject]);
// An explicitly configured directory is closed. Unknown subjects never inherit
// a business account just because the identifiers happen to coincide.
export function accountDirectory(
  input: unknown,
  options?: { singleBrowserOwner: boolean },
): AccountResolver {
  const ambiguous = new Set<string>();
  const owners = new Set<string>();
  const browserKey = (i: Identity, account: string) =>
    JSON.stringify([i.issuer, i.client, account]);
  const entries = new Map<string, UserId>();
  for (const row of z.array(link).parse(input)) {
    const id = key(row);
    if (entries.has(id)) throw Error("Duplicate customer identity");
    entries.set(id, row.account as UserId);
    if (options?.singleBrowserOwner && row.channel === "browser") {
      const owner = browserKey(row, row.account);
      if (owners.has(owner)) ambiguous.add(owner);
      owners.add(owner);
    }
  }
  return async (identity) => {
    const account = entries.get(key(identity));
    if (
      !account ||
      (identity.channel === "browser" &&
        ambiguous.has(browserKey(identity, account)))
    )
      return null;
    return account;
  };
}
