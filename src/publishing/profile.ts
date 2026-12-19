import { z } from "zod";
import { compile, required, type Registry } from "../services/registry";
const text = z
  .string()
  .trim()
  .min(1)
  .max(500)
  .regex(/^[^<>\x00-\x1f\x7f\u2028\u2029]+$/);
const slug = z
  .string()
  .max(64)
  .regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
const origin = z.string().regex(/^https:\/\/[a-z0-9.-]+(?::\d+)?$/);
const ref = z
  .string()
  .regex(/^[a-zA-Z][a-zA-Z0-9_-]*\.[a-zA-Z][a-zA-Z0-9_-]*$/);
export const profileSchema = z.strictObject({
  name: text,
  site: origin,
  api: origin,
  issuer: z.string().url(),
  locale: z.string().regex(/^[a-z]{2}(?:-[A-Z]{2})?$/),
  services: z.array(z.string().min(1)).min(1),
  journeys: z
    .array(
      z.discriminatedUnion("kind", [
        z.strictObject({
          kind: z.literal("skill"),
          id: slug,
          steps: z.array(ref).min(1),
        }),
        z.strictObject({
          kind: z.literal("excluded"),
          id: slug,
          alternativeOperation: ref.optional(),
        }),
      ]),
    )
    .min(1),
});
// Single EDS spreadsheet, one row per reviewed journey. Reject partial pages.
const row = z.strictObject({
  id: slug,
  title: text.max(120),
  description: text,
  helpPath: z.string().regex(/^\/[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/),
});
export const sheetSchema = z.object({
  ":type": z.literal("sheet"),
  total: z.int().nonnegative(),
  offset: z.literal(0),
  data: z.array(row),
});
export type BusinessProfile = z.infer<typeof profileSchema>;
export const schemas = () => ({
  profile: z.toJSONSchema(profileSchema),
  sheet: z.toJSONSchema(sheetSchema),
});
export const endpoint = "/poppy/tasks";
export const prefix = "/poppy/skills/";
const indexSchema =
  "https://schemas.agentskills.io/discovery/0.2.0/schema.json";
type Skill = {
  name: string;
  description: string;
  type: "skill-md";
  url: string;
  digest: string;
};
type Reference =
  | { type: "web"; url: string }
  | { type: "openapi"; url: string; operation_id: string };
type Exclusion = {
  task: string;
  alternative: { instructions: string; references: Reference[] };
};
function freeze<T>(x: T): T {
  if (x && typeof x === "object" && !Object.isFrozen(x)) {
    Object.values(x).forEach(freeze);
    Object.freeze(x);
  }
  return x;
}
export async function publish(
  input: unknown,
  content: unknown,
  catalogue: Registry,
) {
  const p = profileSchema.parse(input),
    sheet = sheetSchema.parse(content);
  const issuer = new URL(p.issuer);
  if (
    issuer.protocol !== "https:" ||
    issuer.username ||
    issuer.password ||
    issuer.search ||
    issuer.hash ||
    [p.site, p.api].some((x) => new URL(x).origin !== x)
  )
    throw Error("Invalid origin or issuer");
  const selected = catalogue.services.filter((s) => p.services.includes(s.id));
  if (selected.length !== p.services.length)
    throw Error("Missing or repeated service");
  const registry = compile(selected);
  for (const s of selected)
    for (const op of s.operations) {
      const first = op.path.split("/")[1]!;
      if (first === "poppy" || first.startsWith("{"))
        throw Error("Reserved publishing route");
    }
  const rows = new Map(sheet.data.map((r) => [r.id, r]));
  if (
    sheet.total !== sheet.data.length ||
    rows.size !== sheet.total ||
    rows.size !== p.journeys.length ||
    new Set(p.journeys.map((j) => j.id)).size !== p.journeys.length
  )
    throw Error("Incomplete sheet or duplicate ID");
  const docs = registry.documents(p.api, p.issuer, p.name);
  const apiUrl = p.api + "/openapi.json";
  const resolve = (key: string) => {
    const [service, id] = key.split(".");
    const op = selected
      .find((x) => x.id === service)
      ?.operations.find((x) => x.id === id);
    if (!op || op.agent.access === "prohibited")
      throw Error("Unpublished operation " + key);
    return op;
  };
  const skills: Skill[] = [],
    excluded_tasks: Exclusion[] = [],
    files: Record<string, string> = {};
  const mapping = [];
  for (const journey of p.journeys) {
    const copy = rows.get(journey.id);
    if (!copy) throw Error("Missing content for " + journey.id);
    const help = p.site + copy.helpPath;
    if (journey.kind === "excluded") {
      const references: Reference[] = [{ type: "web", url: help }];
      if (journey.alternativeOperation)
        references.push({
          type: "openapi",
          url: apiUrl,
          operation_id: resolve(journey.alternativeOperation).id,
        });
      excluded_tasks.push({
        task: copy.title,
        alternative: { instructions: copy.description, references },
      });
      mapping.push({ id: copy.id, kind: journey.kind, help });
      continue;
    }
    const operations = journey.steps.map(resolve);
    const steps = operations.map((op, i) => {
      const scopes = required(op);
      return (
        i +
        1 +
        ". Use `" +
        op.id +
        "` (" +
        op.method +
        " " +
        op.path +
        "). " +
        (scopes.length
          ? "Request " +
            scopes.map((x) => "`" + x + "`").join(" and ") +
            " only when needed."
          : "No account scope is needed.") +
        ("approval" in op.agent
          ? " If the company requests customer confirmation, pause and let the customer confirm directly."
          : "")
      );
    });
    const body = [
      "---",
      "name: " + JSON.stringify(copy.id),
      "description: " + JSON.stringify(copy.description),
      "---",
      "",
      "# " + copy.title,
      "",
      "Use only for the customer’s requested task. Confirm the target resource before requesting a change. Use the operation definitions in " +
        apiUrl +
        ".",
      "",
      ...steps,
      "",
      "A 202 response means the request is pending. Never report it as completed. Respect a refusal and stop if authority is unavailable. Direct the customer to " +
        help +
        " for help.",
      "",
    ].join("\n");
    const hash = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body)),
      ),
      (x) => x.toString(16).padStart(2, "0"),
    ).join("");
    const path = prefix + hash + "/" + copy.id + "/SKILL.md";
    files[path] = body;
    skills.push({
      name: copy.id,
      description: copy.description,
      type: "skill-md",
      url: p.api + path,
      digest: "sha256:" + hash,
    });
    mapping.push({
      id: copy.id,
      kind: journey.kind,
      help,
      operations: journey.steps,
      scopes: [...new Set(operations.flatMap(required))],
    });
  }
  const poppy = {
    ...docs["/.well-known/poppy.json"],
    organization: { name: p.name, domain: new URL(p.site).host },
    tasks: { endpoint: p.api + endpoint },
  };
  const siteDocs = {
    "/.well-known/poppy.json": poppy,
    "/.well-known/oauth-protected-resource": {
      ...docs["/.well-known/oauth-protected-resource"],
      resource: p.site,
    },
  };
  const tasks = {
    excluded_tasks,
    ...(skills.length ? { skill_index: { $schema: indexSchema, skills } } : {}),
  };
  return freeze({
    profile: p,
    registry,
    siteDocs,
    tasks,
    files,
    mapping,
    apiDocs: {
      "/openapi.json": docs["/openapi.json"],
      "/.well-known/oauth-protected-resource":
        docs["/.well-known/oauth-protected-resource"],
    },
  });
}
export type Publication = Awaited<ReturnType<typeof publish>>;
// Null means the host application still owns the route. Never proxy this into an API.
export function publicationResponse(
  pub: Publication,
  request: Request,
): Response | null {
  const { origin, pathname } = new URL(request.url);
  let body: string | undefined,
    markdown = false;
  if (origin === pub.profile.site && Object.hasOwn(pub.siteDocs, pathname))
    body = JSON.stringify(pub.siteDocs[pathname as keyof typeof pub.siteDocs]);
  else if (origin === pub.profile.api && pathname.startsWith(prefix)) {
    body = pub.files[pathname];
    markdown = true;
    if (!body) return new Response(null, { status: 404 });
  } else if (origin === pub.profile.api && Object.hasOwn(pub.apiDocs, pathname))
    body = JSON.stringify(pub.apiDocs[pathname as keyof typeof pub.apiDocs]);
  else return null;
  if (!["GET", "HEAD"].includes(request.method))
    return new Response(null, { status: 405, headers: { allow: "GET, HEAD" } });
  return new Response(request.method === "HEAD" ? null : body, {
    headers: {
      "content-type": markdown
        ? "text/markdown; charset=utf-8"
        : "application/json",
      "cache-control": markdown
        ? "public, max-age=86400, immutable, no-transform"
        : "public, max-age=60",
      "x-content-type-options": "nosniff",
    },
  });
}
