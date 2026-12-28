import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path/posix";
import ts from "typescript";
import { test, expect } from "vitest";

// Walk source imports (including type-only imports) before bundling can erase
// an unwanted dependency. Only follow the selected graph, so a clean copy
// without deployment files can still run this test.
function checkGraph(entries: string[], allowed: RegExp, packages: string[]) {
  const seen = new Set<string>();
  function visit(file: string) {
    if (seen.has(file)) return;
    seen.add(file);
    const source = readFileSync(file, "utf8");
    for (const { fileName: name } of ts.preProcessFile(source, true, true)
      .importedFiles) {
      if (!name.startsWith(".")) {
        expect(packages, file + " imports " + name).toContain(name);
        continue;
      }
      const base = join(dirname(file), name).replace(/\.(ts|js)$/, "");
      const path = existsSync(base + ".ts")
        ? base + ".ts"
        : join(base, "index.ts");
      expect(path, file + " imports " + name).toMatch(allowed);
      visit(path);
    }
  }
  entries.forEach(visit);
}
test("reducer is independent of fixtures, retail, SDKs and platform adapters", () => {
  checkGraph(
    ["src/fsm/reducer.ts"],
    /^src\/(fsm\/[^/]+|domain|catalogue|events)\.ts$/,
    [],
  );
});
test("shared policy and transaction guards do not import the retail example", () => {
  checkGraph(
    ["src/policy.ts", "src/services/transaction.ts"],
    /^src\/(domain|catalogue|events|policy|services\/(contract|transaction|registry)|fsm\/delivery)\.ts$/,
    ["zod"],
  );
});
test("simulator and offline tests require no deployment adapters", () => {
  checkGraph(
    ["ui/index.ts", "test/engine.test.ts", "test/contracts.test.ts"],
    /^(ui\/[^/]+|src\/(catalogue|domain|events|fixtures|engine|retail-policy|policy|fsm\/[^/]+|services\/(index|registry|contract|examples|openapi|transaction)))\.ts$/,
    ["zod", "fast-check", "vitest"],
  );
});
