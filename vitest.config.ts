import { configDefaults, defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The workerd-based gate conformance suite has its own config:
    // npm run test:conformance
    exclude: [...configDefaults.exclude, "test/gate-conformance/**"],
  },
});
