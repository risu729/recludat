import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    // The real SDK's key derivation and corruption sweeps take seconds each, and on a loaded
    // CI runner they have run past Vitest's 5 s default.
    testTimeout: 30_000,
  },
});
