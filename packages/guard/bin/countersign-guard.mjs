#!/usr/bin/env node
// Development entry: runs the TypeScript sources via tsx. Hooks use the single-file bundle in dist/.
const { register } = await import("tsx/esm/api");
register();
await import("../src/cli.ts");
