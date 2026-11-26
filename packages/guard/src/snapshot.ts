/**
 * Undo for agents. Before a delete or a "throw away my changes" git command runs, the guard keeps a
 * copy, so a mistake (the agent's, an injected instruction's, or a hurried approval) can be taken back:
 *
 *   countersign-guard undo            list what can be restored
 *   countersign-guard undo <id>       put it back
 *
 * Files and folders are copied into ~/.countersign/snapshots. Git changes are kept as a stash commit
 * under refs/countersign/, which git won't garbage-collect. Rebuildable folders (node_modules, dist,
 * caches) are skipped, large trees are skipped rather than slowing the agent down, and old snapshots
 * are pruned (7 days, 1 GB in total).
 */
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { cpSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import type { Action } from "./actions";
import { guardHome } from "./guard";

export type SnapshotItem = { orig: string; stored: string; kind: "file" | "dir"; bytes: number };
export type Snapshot = {
  id: string;
  ts: number;
  agent: string;
  session: string;
  cwd: string;
  what: string;
  items: SnapshotItem[];
  git?: { repo: string; ref?: string; sha?: string; untracked: SnapshotItem[] };
  bytes: number;
  skipped: string[];
};

const MAX_BYTES = 200 * 1024 * 1024;
const MAX_FILES = 20_000;
const KEEP_MS = 7 * 24 * 3600_000;
const MAX_TOTAL = 1024 * 1024 * 1024;
const SKIP_DIR = /^(node_modules|\.next|\.nuxt|\.turbo|\.cache|\.parcel-cache|dist|build|out|coverage|target|__pycache__|\.pytest_cache|\.venv|venv|\.tox|\.svelte-kit)$/;

const root = () => join(guardHome(), "snapshots");

function expand(p: string, cwd: string): string {
  const s = p.replace(/^~(?=$|[\\/])/, homedir()).replace(/^\$HOME(?=$|[\\/])/, homedir());
  return isAbsolute(s) ? s : resolve(cwd, s);
}

/** Size and file count of a tree, or null once it passes the limits. */
function measure(path: string, budget = { bytes: MAX_BYTES, files: MAX_FILES }): { bytes: number; files: number } | null {
  let bytes = 0;
  let files = 0;
  const stack = [path];
  while (stack.length) {
    const p = stack.pop()!;
    let st;
    try {
      st = lstatSync(p);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      for (const name of readdirSync(p)) if (!SKIP_DIR.test(name)) stack.push(join(p, name));
      continue;
    }
    bytes += st.size;
    files++;
    if (bytes > budget.bytes || files > budget.files) return null;
  }
  return { bytes, files };
}

function copyIn(src: string, dest: string, kind: "file" | "dir") {
  cpSync(src, dest, {
    recursive: kind === "dir",
    errorOnExist: false,
    force: true,
    verbatimSymlinks: true,
    filter: (s) => kind === "file" || !SKIP_DIR.test(s.split(/[\\/]/).pop() ?? ""),
  });
}

const git = (cwd: string, args: string[]) => execFileSync("git", args, { cwd, encoding: "utf8", timeout: 5000, stdio: ["ignore", "pipe", "ignore"] }).trim();

function newId() {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}-${randomBytes(2).toString("hex")}`;
}

/** Whether these actions are worth a snapshot. */
export function wantsSnapshot(actions: Action[]): boolean {
  return actions.some((a) => (a.tool === "fs::delete" && Array.isArray(a.args.paths) && (a.args.paths as string[]).some((p) => !p.startsWith("("))) || a.tool === "git::discard");
}

/** Copy what these actions would destroy. Returns null when there was nothing to keep. Never throws. */
export function takeSnapshot(actions: Action[], meta: { cwd: string; agent: string; session: string; what: string }): Snapshot | null {
  try {
    const id = newId();
    const dir = join(root(), id);
    const snap: Snapshot = { id, ts: Date.now(), agent: meta.agent, session: meta.session, cwd: meta.cwd, what: meta.what.slice(0, 200), items: [], bytes: 0, skipped: [] };
    let left = { bytes: MAX_BYTES, files: MAX_FILES };

    const keep = (orig: string, into: SnapshotItem[]) => {
      if (!existsSync(orig)) return;
      const st = lstatSync(orig);
      if (st.isSymbolicLink()) return;
      const kind = st.isDirectory() ? "dir" : "file";
      const size = kind === "dir" ? measure(orig, left) : { bytes: st.size, files: 1 };
      if (!size || size.bytes > left.bytes) return void snap.skipped.push(orig);
      const stored = join(dir, "data", String(snap.items.length + (snap.git?.untracked.length ?? 0)));
      mkdirSync(join(dir, "data"), { recursive: true });
      copyIn(orig, stored, kind);
      into.push({ orig, stored, kind, bytes: size.bytes });
      snap.bytes += size.bytes;
      left = { bytes: left.bytes - size.bytes, files: left.files - size.files };
    };

    for (const a of actions) {
      if (a.tool === "fs::delete") {
        for (const p of (a.args.paths as string[] | undefined) ?? []) {
          if (p.startsWith("(") || /[*?[]/.test(p)) {
            if (!p.startsWith("(")) snap.skipped.push(p);
            continue;
          }
          const full = expand(p, meta.cwd);
          if (SKIP_DIR.test(full.split(/[\\/]/).pop() ?? "")) continue;
          keep(full, snap.items);
        }
      }
      if (a.tool === "git::discard" && !snap.git) {
        try {
          const repo = git(meta.cwd, ["rev-parse", "--show-toplevel"]);
          snap.git = { repo, untracked: [] };
          const sha = git(repo, ["stash", "create", `countersign snapshot ${id}`]);
          if (sha) {
            const ref = `refs/countersign/${id}`;
            git(repo, ["update-ref", ref, sha]);
            snap.git.ref = ref;
            snap.git.sha = sha;
          }
          if (/\bclean\b/.test(String(a.args.command ?? ""))) {
            const files = git(repo, ["ls-files", "--others", "--exclude-standard", "-z"]).split("\0").filter(Boolean).slice(0, MAX_FILES);
            for (const f of files) keep(join(repo, f), snap.git.untracked);
          }
        } catch {
          /* not a repository, or git isn't installed */
        }
      }
    }
    if (!snap.items.length && !snap.git?.sha && !snap.git?.untracked.length) {
      rmSync(dir, { recursive: true, force: true });
      return null;
    }
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "manifest.json"), JSON.stringify(snap, null, 2));
    prune();
    return snap;
  } catch {
    return null;
  }
}

export function listSnapshots(): Snapshot[] {
  if (!existsSync(root())) return [];
  return readdirSync(root())
    .map((id) => {
      try {
        return JSON.parse(readFileSync(join(root(), id, "manifest.json"), "utf8")) as Snapshot;
      } catch {
        return null;
      }
    })
    .filter((s): s is Snapshot => s !== null)
    .sort((a, b) => b.ts - a.ts);
}

/** Put a snapshot back. Existing files at the same paths are overwritten with the saved copies. */
export function restoreSnapshot(id: string): { restored: string[]; notes: string[] } {
  const snap = listSnapshots().find((s) => s.id === id || s.id.startsWith(id));
  if (!snap) throw new Error(`No snapshot ${id}. Run "countersign-guard undo" to list them.`);
  const restored: string[] = [];
  const notes: string[] = [];
  for (const it of [...snap.items, ...(snap.git?.untracked ?? [])]) {
    if (!existsSync(it.stored)) {
      notes.push(`missing from the snapshot: ${it.orig}`);
      continue;
    }
    cpSync(it.stored, it.orig, { recursive: it.kind === "dir", force: true, errorOnExist: false, verbatimSymlinks: true });
    restored.push(it.orig);
  }
  if (snap.git?.sha) {
    try {
      git(snap.git.repo, ["stash", "apply", snap.git.sha]);
      restored.push(`${snap.git.repo} (uncommitted changes)`);
    } catch {
      notes.push(`Git couldn't re-apply the saved changes cleanly. They are safe in ${snap.git.ref}: run "git stash apply ${snap.git.sha}" in ${snap.git.repo} after committing or stashing what's there now.`);
    }
  }
  return { restored, notes };
}

/** Drop snapshots older than a week, then the oldest ones until the total is under 1 GB. */
export function prune(now = Date.now()) {
  let total = 0;
  for (const s of listSnapshots()) {
    const old = now - s.ts > KEEP_MS;
    total += s.bytes;
    if (old || total > MAX_TOTAL) {
      rmSync(join(root(), s.id), { recursive: true, force: true });
      if (s.git?.ref) {
        try {
          git(s.git.repo, ["update-ref", "-d", s.git.ref]);
        } catch {
          /* repository gone */
        }
      }
    }
  }
}

export const describeSnapshot = (s: Snapshot) => {
  const n = s.items.length + (s.git?.untracked.length ?? 0);
  const parts = [n ? `${n} ${n === 1 ? "item" : "items"}` : "", s.git?.sha ? "uncommitted git changes" : ""].filter(Boolean);
  const mb = s.bytes / 1024 / 1024;
  return `${parts.join(" + ")}${s.bytes ? `, ${mb < 0.1 ? "<0.1" : mb.toFixed(1)} MB` : ""}`;
};

export const relativeTo = (p: string, cwd: string) => {
  const r = relative(cwd, p);
  return r && !r.startsWith("..") && !isAbsolute(r) ? r : p;
};
