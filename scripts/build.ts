import "./build-fsm.ts";
import { build } from "esbuild";
import { mkdirSync, writeFileSync } from "node:fs";
await build({
  entryPoints: ["src/protocol/index.ts"],
  outfile: "dist/protocol.js",
  bundle: true,
  packages: "external",
  format: "esm",
});
await build({
  entryPoints: ["src/services/index.ts"],
  outfile: "dist/services.js",
  bundle: true,
  packages: "external",
  format: "esm",
});
const services = await import("../dist/services.js");
const write = (path: string, data: unknown) =>
  writeFileSync(path, JSON.stringify(data, null, 2) + "\n");
mkdirSync("examples", { recursive: true });
write("docs/service.schema.json", services.jsonSchema());
for (const s of services.examples) write("examples/" + s.id + ".json", s);
write(
  "examples/travel.openapi.json",
  services.privateDocument(services.travel, "https://issuer.example"),
);
const docs = services
  .compile(services.examples)
  .documents("https://shop.example", "https://issuer.example", "Demo");
for (const [path, doc] of Object.entries(docs))
  write(
    "examples/" +
      path.split("/").pop() +
      (path.endsWith(".json") ? "" : ".json"),
    doc,
  );
