#!/usr/bin/env node
// Runs the TypeScript sources directly via tsx (v0.1). A compiled single binary comes later.
process.removeAllListeners("warning");
process.on("warning", (w) => {
  if (w.name !== "ExperimentalWarning") console.warn(w);
});
const { register } = await import("tsx/esm/api");
register();
await import("../src/cli.ts");
