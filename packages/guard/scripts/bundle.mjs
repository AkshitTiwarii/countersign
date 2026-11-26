// Builds one self-contained file that Claude Code hooks (and the plugin) run with plain `node`.
import { build } from "esbuild";
import { copyFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist", "countersign-guard.mjs");
await build({
  entryPoints: [join(root, "src", "cli.ts")],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  outfile: out,
  banner: { js: "#!/usr/bin/env node\n// Countersign guard, bundled. Source: packages/guard. License: Apache-2.0.\nimport { createRequire as __cr } from 'node:module'; const require = __cr(import.meta.url);" },
  legalComments: "none",
  minify: true,
});
const plugin = join(root, "..", "..", "integrations", "claude-code", "scripts", "countersign-guard.mjs");
mkdirSync(dirname(plugin), { recursive: true });
copyFileSync(out, plugin);
console.log(`built ${out}\ncopied to ${plugin}`);
