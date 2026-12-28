import { build } from "esbuild";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
mkdirSync("docs", { recursive: true });
mkdirSync("dist", { recursive: true });
await build({
  entryPoints: ["src/catalogue.ts", "src/engine.ts", "src/events.ts"],
  outdir: "dist",
  packages: "external",
  bundle: true,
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
