import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    // node:sqlite is synchronous; each test file builds its own in-memory D1 shim.
    pool: "forks",
    testTimeout: 20000,
  },
});
