import { z } from "zod";
export type Action =
  | { kind: "read" }
  | { kind: "list" }
  | { kind: "propose"; reason: string }
  | { kind: "approve" | "deny"; id: string }
  | { kind: "revoke"; id: string; version: number };
const management = z.discriminatedUnion("kind", [
  z.strictObject({
    kind: z.literal("revoke"),
    id: z.string().min(1).max(128),
    version: z.int(),
  }),
  z.strictObject({ kind: z.enum(["approve", "deny"]), id: z.uuid() }),
]);
const proposal = z.strictObject({
  reason: z.string().trim().max(160).default(""),
});
export async function parseAction(
  req: Request,
  op: string,
  agent: boolean,
): Promise<Action | null> {
  if (op === "read" && req.method === "GET") return { kind: "read" };
  if (op === "security" && req.method === "GET") return { kind: "list" };
  if (req.method !== "POST") return null;
  if (op === "cancel" && !req.body) return { kind: "propose", reason: "" };
  // Only the path is signed. No agent-supplied fields determine this command.
  if (
    agent ||
    req.headers.get("content-type")?.split(";")[0]?.trim() !==
      "application/json"
  )
    return null;
  if (!req.body) return null;
  const reader = req.body.getReader();
  const decoder = new TextDecoder();
  let size = 0,
    text = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 2048) {
      await reader.cancel();
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
  let body: unknown;
  try {
    body = JSON.parse(text + decoder.decode());
  } catch {
    return null;
  }
  if (op === "security") return management.safeParse(body).data ?? null;
  const data = proposal.safeParse(body).data;
  return op === "cancel" && data
    ? { kind: "propose", reason: data.reason }
    : null;
}
