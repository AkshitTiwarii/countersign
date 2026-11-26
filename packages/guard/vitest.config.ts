import { defineConfig } from "vitest/config";
import { fileURLToPath } from "node:url";

export default defineConfig({
  resolve: {
    alias: { "openclaw/plugin-sdk/plugin-entry": fileURLToPath(new URL("./test/fixtures/openclaw-stub.mjs", import.meta.url)) },
  },
});
