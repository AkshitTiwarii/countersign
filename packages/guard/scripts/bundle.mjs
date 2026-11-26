// Builds the guard into self-contained files that each integration ships, so nothing needs installing:
//   dist/countersign-guard.mjs      the CLI and hook runner (Claude Code, Gemini CLI, Antigravity CLI)
//   dist/countersign-guard-lib.mjs  the library, for in-process plugins (OpenClaw)
import { build } from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const integrations = join(root, "..", "..", "integrations");
const common = {
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  legalComments: "none",
  minify: true,
  banner: { js: "// Countersign guard, bundled. Source: packages/guard. License: Apache-2.0.\nimport { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
};

const cli = join(root, "dist", "countersign-guard.mjs");
const lib = join(root, "dist", "countersign-guard-lib.mjs");
await build({ ...common, entryPoints: [join(root, "src", "cli.ts")], outfile: cli, banner: { js: `#!/usr/bin/env node\n${common.banner.js}` } });
await build({ ...common, entryPoints: [join(root, "src", "index.ts")], outfile: lib });

const copies = [
  [cli, join(integrations, "claude-code", "scripts", "countersign-guard.mjs")],
  [cli, join(integrations, "gemini-cli", "scripts", "countersign-guard.mjs")],
  [lib, join(integrations, "openclaw", "lib", "countersign-guard-lib.mjs")],
  [cli, join(integrations, "openclaw", "lib", "countersign-guard.mjs")],
];
for (const [from, to] of copies) {
  mkdirSync(dirname(to), { recursive: true });
  copyFileSync(from, to);
}
console.log(`built ${cli}\nbuilt ${lib}\ncopied into ${copies.length} integrations`);
