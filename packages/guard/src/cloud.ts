/**
 * Optional: send decisions to your Countersign dashboard (needs an API key from Settings).
 *
 * Only metadata leaves the machine: which action, the verdict, the reasons and hashes. Never the
 * command line, file paths, file contents or arguments. Sent in the background of each hook call with
 * a short timeout; anything not delivered is sent next time, so the agent is never slowed down for long.
 */
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { hostname } from "node:os";
import { join } from "node:path";
import { ENGINE_VERSION } from "@countersign/core";
import { guardHome, readAudit, type AuditEntry } from "./guard";
import { effectiveConfig } from "./config";

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const STATUS: Record<string, string> = { allow: "allowed", approve: "asked", block: "blocked" };
const cursorFile = () => join(guardHome(), "cloud-cursor.json");

export const serverName = () => `${hostname().replace(/[^A-Za-z0-9._-]/g, "-").slice(0, 50) || "machine"}.guard`;

export function toEvent(e: AuditEntry) {
  return {
    seq: e.seq,
    ts: e.ts,
    // Prompt injections found in what an agent read are threats, not decisions: nothing was stopped yet.
    kind: e.kind === "threat" ? "threat" : "decision",
    decision_id: `guard-${e.hash.slice(0, 24)}`,
    // The plain action (for example db::destructive), not the agent's tool name, so the dashboard groups by risk.
    tool: (e.actions?.find((a) => !/^(shell::exec|fs::read|net::fetch|agent::)/.test(a)) ?? e.tool).slice(0, 200),
    verdict: e.verdict,
    status: e.kind === "threat" ? "flagged" : (STATUS[e.verdict] ?? "allowed"),
    enforced: true,
    principal: e.agent,
    session_hash: sha(`countersign:${e.session}`).slice(0, 16),
    // Detail-free reasons only. Entries from before this field existed send none rather than risk details.
    reasons: (e.brief ?? []).slice(0, 5).map((r) => r.slice(0, 300)),
    payload_hash: sha(e.summary),
  };
}

export async function syncToCloud(opts: { timeoutMs?: number; fetchImpl?: typeof fetch; announce?: boolean } = {}): Promise<{ sent: number; error?: string }> {
  const cfg = effectiveConfig().cloud;
  if (!cfg) return { sent: 0 };
  let cursor = 0;
  try {
    cursor = (JSON.parse(readFileSync(cursorFile(), "utf8")) as { seq: number }).seq;
  } catch {
    /* first sync */
  }
  const batch = readAudit().filter((e) => e.seq > cursor).slice(0, 200);
  // Undo snapshots stay on this machine; only their absence from the batch moves the cursor.
  const events = batch.filter((e) => e.kind !== "snapshot").map(toEvent);
  // `announce` posts even with nothing new, so `login` proves the key and URL work and the machine shows up.
  if (!events.length && !opts.announce) {
    if (batch.length) writeFileSync(cursorFile(), JSON.stringify({ seq: batch.at(-1)!.seq }));
    return { sent: 0 };
  }
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 2500);
  try {
    const res = await (opts.fetchImpl ?? fetch)(`${cfg.url.replace(/\/$/, "")}/api/v1/ingest`, {
      method: "POST",
      headers: { authorization: `Bearer ${cfg.key}`, "content-type": "application/json" },
      body: JSON.stringify({ server_name: serverName(), engine_version: ENGINE_VERSION, events }),
      signal: ctrl.signal,
    });
    if (!res.ok) return { sent: 0, error: `dashboard responded ${res.status}` };
    if (batch.length) writeFileSync(cursorFile(), JSON.stringify({ seq: batch.at(-1)!.seq }));
    return { sent: events.length };
  } catch (e) {
    return { sent: 0, error: e instanceof Error ? e.message : String(e) };
  } finally {
    clearTimeout(t);
  }
}

/**
 * Trades a one-time setup code (from "Set up with your agent" on the dashboard) for an API key. The
 * key goes straight into the guard's config and is never printed, so an agent running the setup
 * never sees it.
 */
export async function redeemSetupCode(url: string, code: string, opts: { fetchImpl?: typeof fetch; timeoutMs?: number } = {}): Promise<string> {
  if (!/^css_[A-Za-z0-9_-]{20,100}$/.test(code)) throw new Error("that isn't a setup code (css_...). Copy a fresh prompt from Get started on the dashboard.");
  if (!/^https:\/\//.test(url) && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/.test(url)) throw new Error("the dashboard URL must start with https://");
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 10_000);
  try {
    const res = await (opts.fetchImpl ?? fetch)(`${url.replace(/\/$/, "")}/api/v1/setup/redeem`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code, machine: serverName().replace(/\.guard$/, "") }),
      signal: ctrl.signal,
    });
    const body = (await res.json().catch(() => ({}))) as { key?: unknown; error?: unknown };
    if (!res.ok || typeof body.key !== "string" || !/^csk_[A-Za-z0-9_-]{20,100}$/.test(body.key)) {
      throw new Error(typeof body.error === "string" ? body.error : `the dashboard answered ${res.status}`);
    }
    return body.key;
  } finally {
    clearTimeout(t);
  }
}
