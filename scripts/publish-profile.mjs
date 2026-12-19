// Build a local release from reviewed input. This command never changes a live site.
import {
  readFile,
  writeFile,
  mkdir,
  rename,
  mkdtemp,
  rm,
} from "node:fs/promises";
import { resolve, dirname, join } from "node:path";
import { publish, schemas } from "../dist/protocol.js";
import { compile, examples } from "../dist/services.js";
const args = process.argv.slice(2);
const travel = args.length === 1 && args[0] === "travel";
const [
  profileFile = "examples/eds/business-profile.json",
  sheetFile = "examples/eds/agent-content.json",
  output = "examples/eds/release",
] = travel
  ? [
      "examples/eds/travel/business-profile.json",
      "examples/eds/travel/agent-content.json",
    ]
  : args;
const read = async (path) => JSON.parse(await readFile(path, "utf8"));
const profile = await read(profileFile),
  sheet = await read(sheetFile);
const result = await publish(profile, sheet, compile(examples));
const dir = resolve(output);
if (
  !travel &&
  dir === resolve("examples/eds/release") &&
  (profileFile !== "examples/eds/business-profile.json" ||
    sheetFile !== "examples/eds/agent-content.json")
)
  throw Error("Use a new non-repository output path for custom releases");
await mkdir(dirname(dir), { recursive: true });
const tmp = await mkdtemp(join(dirname(dir), ".poppy-"));
async function write(path, data) {
  const dest = join(tmp, path);
  await mkdir(dirname(dest), { recursive: true });
  await writeFile(
    dest,
    typeof data === "string" ? data : JSON.stringify(data, null, 2) + "\n",
  );
}
try {
  for (const [path, data] of Object.entries(result.siteDocs))
    await write("site" + path, data);
  for (const [path, data] of Object.entries(result.files))
    await write("site" + path, data);
  await write("private/routing.json", {
    SITE_ORIGIN: result.profile.site,
    CONTENT_ROOT: result.profile.contentRoot,
  });
  await write("private/tasks-preview.json", result.tasks);
  await write("private/mapping.json", result.mapping);
  await write("private/inputs.json", { profile, sheet });
  for (const [name, value] of Object.entries(schemas()))
    await write("private/" + name + ".schema.json", value);
  // Only replace the dedicated, generated example release. Custom targets must be new.
  if (dir === resolve("examples/eds/release"))
    await rm(dir, { recursive: true, force: true });
  await rename(tmp, dir);
  console.log("Prepared " + result.mapping.length + " journeys in " + dir);
} finally {
  await rm(tmp, { recursive: true, force: true });
}
