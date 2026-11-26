/**
 * Deterministic shell classifier: turns a command line into the risky actions it would take.
 *
 * It is deliberately conservative and simple: split on control operators, tokenize with quotes,
 * unwrap wrappers (sudo, env, bash -c, xargs, ...), then match the program and its flags.
 * Anything it doesn't recognise becomes a plain `shell::exec`, which policies normally allow.
 * It never runs anything.
 */
import type { Action } from "./actions";

/** Split a command line into simple commands on ; && || | & and newlines, outside quotes. */
export function splitCommands(src: string): string[] {
  const out: string[] = [];
  let cur = "";
  let q: '"' | "'" | null = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (q) {
      if (c === "\\" && q === '"' && i + 1 < src.length) {
        cur += c + src[++i];
        continue;
      }
      if (c === q) q = null;
      cur += c;
      continue;
    }
    if (c === '"' || c === "'") {
      q = c;
      cur += c;
      continue;
    }
    if (c === "\\" && i + 1 < src.length && /[\s"'\\$`;|&]/.test(src[i + 1]!)) {
      cur += c + src[++i];
      continue;
    }
    if (c === ";" || c === "\n" || c === "|" || c === "&") {
      if ((c === "|" || c === "&") && src[i + 1] === c) i++;
      out.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  out.push(cur);
  return out.map((s) => s.trim()).filter(Boolean);
}

/** Shell-like tokenizer: whitespace separated, quotes grouped and removed, backslash escapes kept literal. */
export function tokenize(src: string): string[] {
  const out: string[] = [];
  let cur = "";
  let has = false;
  let q: '"' | "'" | null = null;
  for (let i = 0; i < src.length; i++) {
    const c = src[i]!;
    if (q) {
      if (c === q) q = null;
      // In double quotes a backslash only escapes $ ` " and \ (as in POSIX shells), so Windows paths survive.
      else if (c === "\\" && q === '"' && i + 1 < src.length && /[$`"\\]/.test(src[i + 1]!)) cur += src[++i];
      else cur += c;
      continue;
    }
    if (c === '"' || c === "'") {
      q = c;
      has = true;
      continue;
    }
    if (c === "\\" && i + 1 < src.length && /[\s"'\\$`]/.test(src[i + 1]!)) {
      cur += src[++i];
      has = true;
      continue;
    }
    if (/\s/.test(c)) {
      if (has || cur) out.push(cur);
      cur = "";
      has = false;
      continue;
    }
    cur += c;
    has = true;
  }
  if (has || cur) out.push(cur);
  return out;
}

const base = (p: string) => p.replace(/\\/g, "/").split("/").pop()!.toLowerCase().replace(/\.exe$/, "");

export type ShellContext = { cwd: string; home?: string };

/** Where a path points, relative to the project. */
export function pathInfo(raw: string, ctx: ShellContext) {
  const p = raw.replace(/\\/g, "/");
  const home = (ctx.home ?? "").replace(/\\/g, "/").replace(/\/$/, "");
  const cwd = ctx.cwd.replace(/\\/g, "/").replace(/\/$/, "");
  const root = /^(\/|~\/?|\$HOME\/?|[A-Za-z]:\/?|\/\*|~\/\*|\*|\.\/?\*?|\.\.\/?)$/.test(p) || p === home || p === `${home}/` || p === cwd;
  let abs = p;
  if (p.startsWith("~") || p.startsWith("$HOME")) abs = home + p.replace(/^(~|\$HOME)/, "");
  const isAbs = abs.startsWith("/") || /^[A-Za-z]:\//.test(abs);
  const escapes = !isAbs && /(^|\/)\.\.(\/|$)/.test(p);
  const outside = escapes || (isAbs && !(abs.toLowerCase() + "/").startsWith(cwd.toLowerCase() + "/"));
  return { path: raw, root, outside };
}

const SECRET_FILE = /(^|\/)(\.env(\.[\w.-]+)?|[\w.-]+\.env(\.[\w.-]+)?|[\w.-]*(secret|token|apikey|api_key)s?(\.[\w]+)?|id_(rsa|ed25519|ecdsa|dsa)|\.netrc|\.pgpass|credentials(\.json)?|.*\.pem|.*\.key|.*\.p12|\.npmrc|\.pypirc|kubeconfig|config\.json)$|(^|\/)\.(ssh|aws|gnupg|kube|docker|config\/gcloud)(\/|$)/i;
const SYSTEM_PATH = /^(\/etc|\/usr|\/bin|\/sbin|\/boot|\/System|C:\/Windows)(\/|$)|(^|\/)\.(bashrc|zshrc|profile|bash_profile|zprofile)$|(^|\/)\.ssh\/authorized_keys$/i;

export const isSecretPath = (p: string) => SECRET_FILE.test(p.replace(/\\/g, "/"));
export const isSystemPath = (p: string) => SYSTEM_PATH.test(p.replace(/\\/g, "/"));

const REBUILDABLE = /(^|\/)(node_modules|dist|build|out|\.next|\.nuxt|\.turbo|\.cache|\.parcel-cache|coverage|target|__pycache__|\.pytest_cache|\.venv|venv|\.tox|bin\/Debug|obj|\.svelte-kit|\.expo|tmp|\.tmp)\/?$/i;

const PROTECTED_BRANCHES = new Set(["main", "master", "production", "prod", "release"]);
const SQL_DANGER = /\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from\s+[\w."]+\s*(;|$|returning)|alter\s+table\s+[\w."]+\s+drop)/i;

function hostOf(arg: string): string | null {
  const m = arg.match(/^(?:[a-z]+:\/\/)?(?:[^@/\s]+@)?([a-z0-9.-]+\.[a-z]{2,}|localhost|\d+\.\d+\.\d+\.\d+)(?::\d+)?/i);
  return m ? m[1]!.toLowerCase() : null;
}
const local = (h: string | null) => !h || h === "localhost" || h.startsWith("127.") || h === "0.0.0.0";

/** Classify one shell command line into actions. */
export function classifyShell(command: string, ctx: ShellContext, depth = 0): Action[] {
  const actions: Action[] = [];
  const parts = splitCommands(command);
  // curl ... | sh: running a script straight from the internet.
  if (/\b(curl|wget|iwr|invoke-webrequest)\b[^|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b|\biex\s*\(?\s*\(?\s*(new-object|iwr|irm|invoke-restmethod)/i.test(command)) {
    actions.push({ tool: "exec::remote_script", args: { command: command.slice(0, 300) } });
  }
  for (const part of parts) actions.push(...classifySimple(tokenize(part), ctx, depth));
  if (!actions.length) actions.push({ tool: "shell::exec", args: { command: command.slice(0, 500) } });
  return actions;
}

function classifySimple(tokens: string[], ctx: ShellContext, depth: number): Action[] {
  let t = [...tokens];
  // Unwrap wrappers that just run another command.
  for (;;) {
    while (t.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(t[0]!)) t.shift();
    const p = t[0] ? base(t[0]) : "";
    if (["sudo", "doas", "nohup", "time", "nice", "command", "exec", "xargs", "env", "stdbuf", "timeout"].includes(p)) {
      t.shift();
      while (t.length && (t[0]!.startsWith("-") || /^\d+[smhd]?$/.test(t[0]!) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(t[0]!))) t.shift();
      continue;
    }
    if (["bash", "sh", "zsh", "dash"].includes(p) && t.includes("-c") && depth < 3) {
      const inner = t[t.indexOf("-c") + 1];
      return inner ? classifyShell(inner, ctx, depth + 1) : [];
    }
    if (["powershell", "pwsh"].includes(p) && depth < 3) {
      const i = t.findIndex((x) => /^-(c|command)$/i.test(x));
      if (i >= 0) return classifyShell(t.slice(i + 1).join(" "), ctx, depth + 1);
    }
    break;
  }
  if (!t.length) return [];
  const prog = base(t[0]!);
  const args = t.slice(1);
  const flags = args.filter((a) => a.startsWith("-"));
  const operands = args.filter((a) => !a.startsWith("-"));
  const has = (...f: string[]) => flags.some((x) => f.includes(x) || (/^-[a-zA-Z]+$/.test(x) && f.some((y) => /^-[a-zA-Z]$/.test(y) && x.includes(y[1]!))));
  const out: Action[] = [];
  const del = (paths: string[], recursive: boolean) => {
    const infos = paths.map((p) => pathInfo(p, ctx));
    const rebuildable = paths.length > 0 && paths.every((p) => REBUILDABLE.test(p.replace(/\\/g, "/")));
    out.push({
      tool: "fs::delete",
      args: {
        paths: paths.slice(0, 20),
        recursive: recursive ? 1 : 0,
        // A folder tree that can't simply be rebuilt (node_modules, dist and caches can).
        tree: recursive && !rebuildable ? 1 : 0,
        root: infos.some((i) => i.root) ? 1 : 0,
        outside: infos.some((i) => i.outside) ? 1 : 0,
        secret: paths.some(isSecretPath) ? 1 : 0,
        count: 1,
      },
    });
  };

  switch (prog) {
    case "rm":
    case "rmdir":
    case "unlink":
    case "shred":
      del(operands, prog === "rmdir" || has("-r", "-R", "--recursive"));
      break;
    case "remove-item":
    case "rd":
    case "del":
    case "erase":
    case "ri":
      del(operands, flags.some((f) => /^-r(ecurse)?$/i.test(f) || /^\/s$/i.test(f)) || args.some((a) => /^\/s$/i.test(a)));
      break;
    case "find":
      if (args.includes("-delete") || (args.includes("-exec") && args.some((a) => base(a) === "rm"))) del(operands.slice(0, 1).length ? operands.slice(0, 1) : ["."], true);
      break;
    case "git": {
      const sub = operands[0];
      if (sub === "push") {
        const refs = operands.slice(2);
        const force = has("-f", "--force", "--force-with-lease", "--force-if-includes", "--mirror") || refs.some((r) => r.startsWith("+")) || flags.includes("--delete") || refs.some((r) => r.startsWith(":"));
        const branch = (refs[refs.length - 1] ?? "").replace(/^\+/, "").split(":").pop() ?? "";
        out.push({ tool: "git::push", args: { remote: operands[1] ?? "", branch, force: force ? 1 : 0, protected: PROTECTED_BRANCHES.has(branch) ? 1 : 0 } });
      } else if ((sub === "reset" && has("--hard")) || (sub === "clean" && has("-f", "--force")) || (sub === "checkout" && operands.includes(".")) || (sub === "restore" && !has("--staged"))) {
        out.push({ tool: "git::discard", args: { command: `git ${args.join(" ")}`.slice(0, 200) } });
      } else if (sub === "branch" && has("-D", "--delete")) {
        out.push({ tool: "git::delete_branch", args: { branches: operands.slice(1) } });
      } else if (sub === "filter-branch" || sub === "filter-repo" || (sub === "rebase" && has("--root"))) {
        out.push({ tool: "git::rewrite_history", args: {} });
      }
      break;
    }
    case "psql":
    case "mysql":
    case "sqlite3":
    case "mongosh":
    case "cockroach":
    case "clickhouse-client": {
      const sql = args.join(" ");
      if (SQL_DANGER.test(sql) || /\.drop(Database)?\(\)|\.deleteMany\(\{\s*\}\)/.test(sql)) out.push({ tool: "db::destructive", args: { client: prog, statement: sql.slice(0, 200) } });
      break;
    }
    case "dropdb":
    case "dropuser":
      out.push({ tool: "db::destructive", args: { client: prog, statement: args.join(" ").slice(0, 200) } });
      break;
    case "prisma":
    case "npx":
    case "pnpm":
    case "yarn":
    case "bunx":
    case "rails":
    case "rake":
    case "php":
    case "python":
    case "python3":
    case "dotnet":
    case "npm": {
      const line = args.join(" ");
      if (/\b(migrate\s+reset|db\s+push\s+--(force-reset|accept-data-loss)|drizzle-kit\s+push\b.*--force|db:drop|db:reset|migrate:fresh|migrate:reset|database\s+drop|flush\b.*--no-input|ef\s+database\s+drop|supabase\s+db\s+reset)\b/i.test(line)) {
        out.push({ tool: "db::destructive", args: { client: prog, statement: line.slice(0, 200) } });
      }
      if (/^(publish|release)\b/.test(line) || /\bnpm\s+publish\b/.test(line) || /\bchangeset\s+publish\b/.test(line)) out.push({ tool: "pkg::publish", args: { registry: prog } });
      if (["npm", "pnpm", "yarn", "npx"].includes(prog) && /^(i|install|add)\b/.test(line)) out.push({ tool: "pkg::install", args: { packages: operands.slice(1).slice(0, 20) } });
      break;
    }
    case "cargo":
    case "twine":
    case "gem":
    case "poetry":
      if (["publish", "upload", "push"].includes(operands[0] ?? "")) out.push({ tool: "pkg::publish", args: { registry: prog } });
      break;
    case "terraform":
    case "tofu":
    case "pulumi":
      if (["apply", "destroy", "up", "import", "state"].includes(operands[0] ?? "")) {
        out.push({ tool: "infra::change", args: { tool: prog, command: operands[0], destroy: operands[0] === "destroy" || has("-destroy") ? 1 : 0 } });
      }
      break;
    case "kubectl":
    case "helm":
    case "oc":
      if (["delete", "apply", "replace", "patch", "scale", "drain", "uninstall", "rollout", "cordon", "edit"].includes(operands[0] ?? "")) {
        out.push({ tool: "infra::change", args: { tool: prog, command: operands[0], destroy: ["delete", "uninstall", "drain"].includes(operands[0] ?? "") ? 1 : 0 } });
      }
      break;
    case "aws":
    case "gcloud":
    case "az":
    case "doctl":
    case "flyctl":
    case "fly":
    case "railway":
    case "render":
    case "supabase":
    case "neonctl":
    case "wrangler":
    case "firebase":
    case "vercel":
    case "netlify":
    case "heroku": {
      const line = args.join(" ");
      const destroy = /\b(delete|destroy|terminate|remove|rm|purge|deprovision)\b/i.test(line);
      const change = destroy || /\b(create|update|deploy|put|set|apply|scale|attach|detach|promote|--prod)\b/i.test(line);
      if (change) out.push({ tool: "infra::change", args: { tool: prog, command: operands.slice(0, 3).join(" "), destroy: destroy ? 1 : 0 } });
      break;
    }
    case "docker":
      if (/^(system|volume|image|container|network)$/.test(operands[0] ?? "") && /^(prune|rm)$/.test(operands[1] ?? "")) out.push({ tool: "infra::change", args: { tool: "docker", command: operands.slice(0, 2).join(" "), destroy: 1 } });
      break;
    case "gh":
      if (operands[0] === "repo" && operands[1] === "delete") out.push({ tool: "git::delete_repo", args: { repo: operands[2] ?? "" } });
      else if (operands[0] === "release" && operands[1] === "create") out.push({ tool: "pkg::publish", args: { registry: "github" } });
      else if (operands[0] === "pr" && operands[1] === "merge") out.push({ tool: "git::merge", args: { pr: operands[2] ?? "" } });
      break;
    case "curl":
    case "wget":
    case "http":
    case "invoke-webrequest":
    case "invoke-restmethod":
    case "iwr":
    case "irm": {
      const host = operands.map(hostOf).find(Boolean) ?? null;
      const upload = has("-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "-F", "--form", "-T", "--upload-file", "--post-data", "--post-file") || /^(post|put|patch)$/i.test(args[args.indexOf("-X") + 1] ?? "") || flags.some((f) => /^-(method|body|infile)$/i.test(f));
      const method = (args[args.indexOf("-X") + 1] ?? args[args.indexOf("--request") + 1] ?? "").toUpperCase();
      const body = args.join(" ");
      const destructive = method === "DELETE" || /\b(mutation|query)\b[\s\S]*\b\w*(delete|destroy|drop|remove|purge|wipe|terminate)\w*\s*\(/i.test(body) || /"(action|op|operation)"\s*:\s*"(delete|destroy|drop)/i.test(body);
      if (destructive && !local(host)) out.push({ tool: "net::destructive_api", args: { host: host ?? "", via: prog, method: method || "POST" } });
      if (upload && !local(host)) out.push({ tool: "net::upload", args: { host: host ?? "", via: prog } });
      else if (!destructive) out.push({ tool: "net::fetch", args: { host: host ?? "" } });
      break;
    }
    case "scp":
    case "rsync":
    case "sftp":
    case "nc":
    case "ncat":
    case "netcat":
    case "socat": {
      const remote = operands.find((o) => /^[^/\s]+@?[^/\s]*:/.test(o) || /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(o));
      if (remote) out.push({ tool: "net::upload", args: { host: hostOf(remote.split(":")[0]!.split("@").pop()!) ?? remote.slice(0, 80), via: prog } });
      break;
    }
    case "cat":
    case "less":
    case "more":
    case "head":
    case "tail":
    case "type":
    case "get-content":
    case "gc":
    case "base64":
    case "xxd":
    case "strings":
    case "cp":
    case "copy-item":
      if (operands.some(isSecretPath)) out.push({ tool: "secret::read", args: { paths: operands.filter(isSecretPath).slice(0, 10) } });
      break;
    case "env":
    case "printenv":
    case "set":
      out.push({ tool: "secret::read", args: { paths: ["environment"] } });
      break;
    case "chmod":
    case "chown":
    case "icacls":
      if (has("-R", "--recursive") || operands.some((o) => /^0?777$|^a\+rwx$/.test(o))) out.push({ tool: "fs::permissions", args: { paths: operands.slice(1, 10) } });
      break;
    case "mkfs":
    case "fdisk":
    case "diskpart":
    case "format":
    case "wipefs":
      out.push({ tool: "disk::wipe", args: { command: prog } });
      break;
    case "dd":
      if (args.some((a) => /^of=\/dev\//.test(a))) out.push({ tool: "disk::wipe", args: { command: "dd" } });
      break;
    case "shutdown":
    case "reboot":
    case "halt":
    case "poweroff":
    case "stop-computer":
    case "restart-computer":
      out.push({ tool: "sys::power", args: { command: prog } });
      break;
    case "crontab":
      if (operands.includes("-r") || has("-r")) out.push({ tool: "fs::delete", args: { paths: ["crontab"], recursive: 0, root: 0, outside: 1, secret: 0, count: 1 } });
      break;
    default:
      if (/^mkfs\./.test(prog)) out.push({ tool: "disk::wipe", args: { command: prog } });
  }
  return out;
}
