import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { expect, test } from "vitest";
import { compile, examples } from "../src/services";
import { publish, publicationResponse } from "../src/publishing/profile";
const file = (name: string) =>
  JSON.parse(readFileSync("examples/eds/" + name + ".json", "utf8"));
const profile = file("business-profile"),
  sheet = file("agent-content");
const registry = compile(examples);
const release = await publish(profile, sheet, registry);
test("company profile publishes only selected services and advertises the actual tasks endpoint", () => {
  const doc = release.siteDocs["/.well-known/poppy.json"];
  expect(doc.organization.domain).toBe("www.shop.example");
  expect(doc.tasks.endpoint).toBe(profile.site + "/poppy/tasks");
  expect(doc.apis[0]?.url).toBe(profile.site + "/openapi.json");
  expect(
    release.siteDocs["/.well-known/oauth-protected-resource"].resource,
  ).toBe(profile.site);
  expect(Object.keys(doc.auth.scopes)).toEqual([
    "orders:read",
    "orders:cancel",
  ]);
  expect(release.registry.match("GET", "/accounts/17/balance")).toBeUndefined();
  expect(release.tasks.excluded_tasks[0]?.alternative.references[0]?.url).toBe(
    profile.site + "/help/account-closure",
  );
  expect(release.mapping[1]?.scopes).toEqual(["orders:read", "orders:cancel"]);
});
test("each indexed artifact has the advertised bytes, name, description and HTTP behaviour", async () => {
  const idx = release.tasks.skill_index!;
  expect(idx.$schema).toBe(
    "https://schemas.agentskills.io/discovery/0.2.0/schema.json",
  );
  expect(idx.skills).toHaveLength(2);
  for (const skill of idx.skills) {
    const fetch = (method: string) =>
      publicationResponse(release, new Request(skill.url, { method }))!;
    const get = fetch("GET"),
      head = fetch("HEAD");
    expect(head.status).toBe(200);
    expect(await head.text()).toBe("");
    expect(get.headers.get("content-type")).toContain("text/markdown");
    const raw = await get.text();
    expect("sha256:" + createHash("sha256").update(raw).digest("hex")).toBe(
      skill.digest,
    );
    expect(raw).toContain(JSON.stringify(skill.name));
    expect(raw).toContain(JSON.stringify(skill.description));
    expect(fetch("POST").status).toBe(405);
  }
  expect(
    publicationResponse(
      release,
      new Request(profile.site + "/poppy/skills/missing"),
    )?.status,
  ).toBe(404);
  expect(
    publicationResponse(release, new Request(profile.site + "/help/orders")),
  ).toBeNull();
});
test("partial, duplicate and invalid sheet rows and origin injection fail closed", async () => {
  for (const content of [
    { ...sheet, offset: 1 },
    { ...sheet, total: 4 },
    { ...sheet, data: sheet.data.map(() => sheet.data[0]) },
    ...["//example.com", "/../orders", "/help?auth=x"].map((helpPath) => ({
      ...sheet,
      data: [{ ...sheet.data[0], helpPath }, ...sheet.data.slice(1)],
    })),
  ]) {
    await expect(publish(profile, content, registry)).rejects.toThrow();
  }
});
test("unregistered, hidden and cross-profile operations cannot be promoted through a skill", async () => {
  for (const ref of [
    "retail.security",
    "retail.nonexistent",
    "travel.rebook",
  ]) {
    const copy = structuredClone(profile);
    copy.journeys[0].steps = [ref];
    await expect(publish(copy, sheet, registry)).rejects.toThrow();
  }
});
test("an editorial update changes only its own artifact and grants no extra scopes", async () => {
  const next = structuredClone(sheet);
  next.data[0].description = "Check your order status.";
  const revised = await publish(profile, next, registry);
  expect(revised.tasks.skill_index!.skills[0]?.digest).not.toBe(
    release.tasks.skill_index!.skills[0]?.digest,
  );
  expect(revised.tasks.skill_index!.skills[1]).toEqual(
    release.tasks.skill_index!.skills[1],
  );
  expect(revised.siteDocs).toEqual(release.siteDocs);
});
test("travel replaces retail on the same domain", async () => {
  const travel = await publish(
    file("travel/business-profile"),
    file("travel/agent-content"),
    registry,
  );
  expect(travel.profile.site).toBe(profile.site);
  expect(travel.mapping[0]?.help).toBe(profile.site + "/travel/help/bookings");
  expect(Object.keys(travel.siteDocs["/openapi.json"].paths)).toEqual([
    "/api/bookings/{bookingId}/change",
  ]);
  expect(travel.registry.match("GET", "/api/orders/O42")).toBeUndefined();
  expect(travel.tasks.skill_index?.skills).toHaveLength(1);
});
