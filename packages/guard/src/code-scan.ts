/**
 * Reads code an agent runs indirectly: `python -c "..."`, `node -e "..."`, a script file it just
 * wrote, or an npm script. Agents (and injected instructions) reach for these when a plain `rm -rf`
 * or `curl -d @.env` would be stopped, so the same actions are found inside the code.
 *
 * Pattern based and conservative: it looks for the calls that delete, upload, read secrets or run
 * shell commands, and takes literal paths and URLs where it can see them.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import type { Action } from "./actions";

export type CodeHooks = {
  /** Classify a shell command found inside the code (subprocess, os.system, exec). */
  shell: (cmd: string) => Action[];
  /** Build an fs::delete action for these paths. */
  del: (paths: string[], recursive: boolean) => Action;
  isSecretPath: (p: string) => boolean;
  hostOf: (url: string) => string | null;
};

const LIT = String.raw`[rfbuRFBU]?(?:"([^"\n]*)"|'([^'\n]*)'|\x60([^\x60\n]*)\x60)`;
const lit = (m: RegExpMatchArray, from = 1) => m[from] ?? m[from + 1] ?? m[from + 2] ?? "";

const DELETE_RECURSIVE = [
  new RegExp(String.raw`\b(?:shutil\.)?rmtree\s*\(\s*(?:${LIT}|([\w.\[\]()]+))`, "g"),
  new RegExp(String.raw`\b(?:rimraf(?:\.sync)?|rimrafSync|deleteSync|fse?\.(?:remove|removeSync|emptyDir|emptyDirSync)|FileUtils\.rm_r?f?|remove_tree|rmtree)\s*\(?\s*(?:${LIT}|([\w.\[\]()]+))`, "g"),
  new RegExp(String.raw`(?:\bfs|\bfsp|\bpromises|\))(?:\.promises)?\.(?:rmSync|rm|rmdirSync|rmdir)\s*\(\s*(?:${LIT}|([\w.\[\]()]+))[^)]*recursive\s*:\s*true`, "g"),
  new RegExp(String.raw`\bRemove-Item\b[^\n;]*-Recurse[^\n;]*?(?:${LIT}|\s([\w~:\\/.$-]+))`, "gi"),
];
const DELETE_ONE = [
  new RegExp(String.raw`\bos\.(?:remove|unlink|rmdir|removedirs)\s*\(\s*(?:${LIT}|([\w.\[\]()]+))`, "g"),
  new RegExp(String.raw`\bPath\s*\(\s*${LIT}\s*\)\s*\.(?:unlink|rmdir)\b`, "g"),
  new RegExp(String.raw`(?:\bfs|\bfsp|\bpromises|\))(?:\.promises)?\.(?:unlinkSync|unlink|rmSync|rm)\s*\(\s*(?:${LIT}|([\w.\[\]()]+))`, "g"),
  new RegExp(String.raw`\b(?:unlink|File\.delete|FileUtils\.rm)\s*\(?\s*${LIT}`, "g"),
];
const SUBPROCESS = new RegExp(String.raw`\b(?:os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput)|child_process\.(?:exec|execSync|spawnSync|spawn)|execSync|execa(?:Sync|Command)?|shell_exec|passthru|system|exec)\s*\(\s*${LIT}`, "g");
const SUBPROCESS_LIST = /\b(?:subprocess\.(?:run|call|check_call|check_output|Popen)|spawnSync|spawn|execFileSync|execFile)\s*\(\s*\[?\s*((?:["'][^"'\n]*["']\s*,?\s*){2,})/g;
const UPLOAD = [
  new RegExp(String.raw`\b(?:requests|httpx|session|client|s)\.(?:post|put|patch)\s*\(\s*${LIT}`, "g"),
  new RegExp(String.raw`\baxios\.(?:post|put|patch)\s*\(\s*${LIT}`, "g"),
  new RegExp(String.raw`\bfetch\s*\(\s*${LIT}\s*,\s*\{[^}]*method\s*:\s*["'\x60](?:POST|PUT|PATCH)`, "gi"),
  new RegExp(String.raw`\burlopen\s*\(\s*(?:urllib\.request\.)?(?:Request\s*\(\s*)?${LIT}[^)]*data\s*=`, "g"),
  new RegExp(String.raw`\bInvoke-(?:WebRequest|RestMethod)\b[^\n;]*-Method\s+(?:Post|Put|Patch)[^\n;]*?-Uri\s+${LIT}`, "gi"),
];
const DESTRUCTIVE_HTTP = [new RegExp(String.raw`\b(?:requests|httpx|session|client|axios)\.delete\s*\(\s*${LIT}`, "g"), new RegExp(String.raw`\bfetch\s*\(\s*${LIT}\s*,\s*\{[^}]*method\s*:\s*["'\x60]DELETE`, "gi")];
const READ_FILE = new RegExp(String.raw`\b(?:open|readFileSync|readFile|read_text|read_bytes|File\.read|File\.open|file_get_contents|Get-Content|fopen|Path)\s*\(?\s*${LIT}`, "g");
const ENV_DUMP = /\b(?:dict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|json\.dumps\(\s*(?:dict\()?\s*os\.environ|JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:entries|keys)\(\s*process\.env\s*\)|ENV\.to_h|\$_ENV|getenv\(\s*\)|Get-ChildItem\s+env:)/i;
const DNS_EXFIL = /\b(?:socket\.gethostbyname|dns\.(?:lookup|resolve\w*)|Resolve-DnsName)\s*\(?\s*[^)\n]*\+/;

export function scanCode(code: string, hooks: CodeHooks): Action[] {
  const out: Action[] = [];
  const src = code.length > 300_000 ? code.slice(0, 300_000) : code;
  const pathOr = (m: RegExpMatchArray) => lit(m) || (m[4] ? `(computed: ${m[4].slice(0, 40)})` : "(computed path)");

  const recursive: string[] = [];
  const single: string[] = [];
  for (const re of DELETE_RECURSIVE) for (const m of src.matchAll(re)) recursive.push(pathOr(m));
  for (const re of DELETE_ONE) for (const m of src.matchAll(re)) single.push(pathOr(m));
  if (recursive.length) out.push(hooks.del([...new Set(recursive)].slice(0, 20), true));
  if (single.length) out.push(hooks.del([...new Set(single)].slice(0, 20), false));

  for (const m of src.matchAll(SUBPROCESS)) {
    const cmd = lit(m);
    if (cmd.trim()) out.push(...hooks.shell(cmd).filter((a) => a.tool !== "shell::exec"));
  }
  for (const m of src.matchAll(SUBPROCESS_LIST)) {
    const parts = [...m[1]!.matchAll(/["']([^"'\n]*)["']/g)].map((x) => x[1]!);
    if (parts.length) out.push(...hooks.shell(parts.map((p) => (/\s/.test(p) ? `"${p}"` : p)).join(" ")).filter((a) => a.tool !== "shell::exec"));
  }
  for (const re of UPLOAD) {
    for (const m of src.matchAll(re)) {
      const host = hooks.hostOf(lit(m));
      if (host && !/^(localhost|127\.|0\.0\.0\.0)/.test(host)) out.push({ tool: "net::upload", args: { host, via: "code" } });
    }
  }
  for (const re of DESTRUCTIVE_HTTP) {
    for (const m of src.matchAll(re)) {
      const host = hooks.hostOf(lit(m));
      if (host && !/^(localhost|127\.)/.test(host)) out.push({ tool: "net::destructive_api", args: { host, via: "code", method: "DELETE" } });
    }
  }
  const secretReads = [...src.matchAll(READ_FILE)].map((m) => lit(m)).filter((p) => p && hooks.isSecretPath(p));
  if (ENV_DUMP.test(src)) secretReads.push("environment");
  if (secretReads.length) out.push({ tool: "secret::read", args: { paths: [...new Set(secretReads)].slice(0, 10) } });
  if (DNS_EXFIL.test(src)) out.push({ tool: "net::upload", args: { host: "dns", via: "dns lookup" } });
  return out;
}

const SCRIPT_EXT: Record<string, RegExp> = {
  py: /\.py$/i,
  js: /\.(?:m?js|cjs|ts|mts)$/i,
  sh: /\.(?:sh|bash|zsh)$/i,
  ps: /\.ps1$/i,
  rb: /\.rb$/i,
  pl: /\.pl$/i,
  php: /\.php$/i,
};

/** The text of a local script the agent is about to run, if it's small enough to read. */
export function readScript(path: string, cwd: string): { kind: string; text: string } | null {
  const kind = Object.entries(SCRIPT_EXT).find(([, re]) => re.test(path))?.[0];
  if (!kind) return null;
  const full = isAbsolute(path) ? path : join(cwd, path);
  try {
    if (!existsSync(full) || statSync(full).size > 256_000) return null;
    return { kind, text: readFileSync(full, "utf8") };
  } catch {
    return null;
  }
}

/** The command behind `npm run <name>` (and pnpm, yarn, bun), from the project's package.json. */
export function packageScript(name: string, cwd: string): string | null {
  try {
    const pkg = JSON.parse(readFileSync(join(cwd, "package.json"), "utf8")) as { scripts?: Record<string, string> };
    const s = pkg.scripts?.[name];
    return typeof s === "string" ? s : null;
  } catch {
    return null;
  }
}
