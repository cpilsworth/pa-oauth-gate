import { build } from "esbuild";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
mkdirSync("dist", { recursive: true });
await build({
  entryPoints: ["src/catalogue.ts", "src/engine.ts", "src/events.ts"],
  outdir: "dist",
  packages: "external",
  bundle: true,
  format: "esm",
});
await build({
  entryPoints: ["src/protocol/index.ts"],
  outfile: "dist/protocol.js",
  bundle: true,
  packages: "external",
  format: "esm",
});
const { model } = await import("../dist/catalogue.js");
writeFileSync("dist/model.json", JSON.stringify(model, null, 2));
writeFileSync(
  "docs/diagrams.md",
  "# Generated state diagrams\n\n" +
    model.machines
      .map(
        (m) =>
          "## " +
          m.name +
          "\n\n```mermaid\nstateDiagram-v2\n    [*] --> " +
          m.initial +
          "\n" +
          m.transitions
            .flatMap((t) =>
              t.sources.map(
                (s) =>
                  "    " +
                  s +
                  " --> " +
                  (t.target === "=" ? s : t.target) +
                  " : " +
                  t.id +
                  " " +
                  t.event,
              ),
            )
            .join("\n") +
          "\n```\n",
      )
      .join("\n"),
);
const result = await build({
  entryPoints: ["ui/index.ts"],
  bundle: true,
  write: false,
  minify: true,
  format: "iife",
  target: "es2022",
});
writeFileSync(
  "dist/Delegated-Access-TS.html",
  readFileSync("ui/template.html", "utf8").replace("/*BUNDLE*/", () => {
    const bundle = result.outputFiles[0];
    if (!bundle) throw Error("esbuild produced no bundle");
    return bundle.text;
  }),
);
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
