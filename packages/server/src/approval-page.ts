import type { DecisionRow } from "./store";

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Show every non-ASCII character as a visible code point, so look-alike letters cannot fool the approver. */
const visible = (s: string) =>
  esc(s).replace(/[^\x20-\x7E\n]/gu, (ch) => `<mark title="U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0")}">${esc(ch)}&#x2009;U+${ch.codePointAt(0)!.toString(16).toUpperCase()}</mark>`);

function renderValue(v: unknown, depth = 0): string {
  if (v === null || v === undefined) return `<span class="muted">null</span>`;
  if (typeof v === "string") return `<span class="str">${visible(v)}</span> <span class="muted">(${v.length} chars)</span>`;
  if (typeof v === "number" || typeof v === "boolean") return `<span class="num">${esc(String(v))}</span>`;
  if (Array.isArray(v)) return `<ol>${v.map((x) => `<li>${renderValue(x, depth + 1)}</li>`).join("")}</ol>`;
  if (typeof v === "object")
    return `<dl>${Object.entries(v)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, x]) => `<dt>${visible(k)}</dt><dd>${renderValue(x, depth + 1)}</dd>`)
      .join("")}</dl>`;
  return esc(String(v));
}

const money = (minor: unknown) =>
  typeof minor === "number" ? (minor / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }) : String(minor);

export function approvalPage(row: DecisionRow, opts: { key: string; error?: string; done?: string }): string {
  const args = JSON.parse(row.args_json) as Record<string, unknown>;
  const req = JSON.parse(row.request_json) as Record<string, unknown>;
  const reasons = JSON.parse(row.reasons_json) as string[];
  const approval = row.approval_json ? (JSON.parse(row.approval_json) as { approvers: number; confirmField?: string; confirmValue?: unknown; confirmIsMoney?: boolean }) : null;
  const headline =
    approval?.confirmField && approval.confirmValue !== undefined
      ? `<div style="font-size:30px;font-weight:650;letter-spacing:-.02em;margin:2px 0 14px">${approval.confirmIsMoney ? esc(money(approval.confirmValue)) : esc(String(approval.confirmValue))} <span class="muted" style="font-size:14px;font-weight:400">${esc(approval.confirmField)}${approval.confirmIsMoney ? ` · ${esc(String(approval.confirmValue))} minor units` : ""}</span></div>`
      : "";
  const approvals = JSON.parse(row.approvals_json) as { approver: string }[];
  const changed = Object.keys({ ...args, ...req }).filter((k) => JSON.stringify(args[k]) !== JSON.stringify(req[k]));

  const body =
    row.status === "pending_approval"
      ? `
      <form method="post" action="/approve/${esc(row.id)}?k=${esc(opts.key)}">
        ${approval?.confirmField ? `<label>Type the exact <b>${esc(approval.confirmField)}</b>${approval.confirmIsMoney ? " (for example 120.00)" : ""} to approve<input name="typed" autocomplete="off" inputmode="decimal" required></label>` : ""}
        <label>Your name or email<input name="approver" autocomplete="username" required></label>
        <div class="row">
          <button name="action" value="deny" class="ghost">Reject</button>
          <button name="action" value="approve">Approve these exact values</button>
        </div>
        ${approval && approval.approvers > 1 ? `<p class="muted">Needs ${approval.approvers} different approvers. Approved so far: ${approvals.length}.</p>` : ""}
      </form>`
      : `<p class="status">This request is <b>${esc(row.status.replace("_", " "))}</b>.</p>`;

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Approve ${esc(row.tool)} · Countersign</title>
<meta name="referrer" content="no-referrer">
<style>
:root{--b:#1f6fff;--ink:#0a0a0a;--mut:#5b6475;--bd:#e6e9f0;--bad:#e5484d;--ok:#0f9f5a;--warn:#d97706}
*{box-sizing:border-box}body{margin:0;background:#f5f7fb;color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:640px;margin:40px auto;padding:0 16px}
.card{background:#fff;border:1px solid var(--bd);border-radius:16px;padding:24px;margin-top:16px}
h1{font-size:22px;letter-spacing:-.02em;margin:6px 0 2px}.muted{color:var(--mut)}.tag{display:inline-block;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;border:1px solid var(--bd);border-radius:999px;padding:3px 9px;color:var(--mut)}
dl{margin:0;display:grid;grid-template-columns:max-content 1fr;gap:6px 14px}dt{color:var(--mut);font:13px ui-monospace,monospace}dd{margin:0;font:14px ui-monospace,monospace;word-break:break-all}
ol{margin:0;padding-left:18px}.num{font-weight:600}.str{white-space:pre-wrap}mark{background:#fff1c2;border-radius:3px;padding:0 2px}
.changed{background:#eef4ff;border:1px solid #cfe0ff;border-radius:10px;padding:10px 12px;font-size:13px;margin-top:12px}
.claim{background:#f5f7fb;border:1px dashed var(--bd);border-radius:10px;padding:10px 12px;font-size:13px;color:var(--mut);margin-top:12px}
label{display:block;font-size:13px;color:var(--mut);margin-top:14px}input{display:block;width:100%;margin-top:6px;height:42px;border:1px solid var(--bd);border-radius:999px;padding:0 16px;font:15px inherit}
.row{display:flex;gap:8px;margin-top:18px}button{flex:1;height:42px;border-radius:999px;border:0;background:var(--ink);color:#fff;font-weight:600;font-size:14px;cursor:pointer}button.ghost{background:#fff;color:var(--ink);border:1px solid var(--bd)}
.err{color:var(--bad);font-size:14px;margin-top:12px}.done{color:var(--ok);font-size:14px;margin-top:12px}.status{font-size:15px}
ul.r{margin:8px 0 0;padding-left:18px;color:var(--mut);font-size:13px}
</style></head><body><main>
<span class="tag">Countersign · approval needed</span>
<h1>${esc(row.tool)}</h1>
<p class="muted">Requested by <b>${esc(row.principal)}</b> in session ${esc(row.session.slice(0, 24))}</p>
<div class="card">
  <div class="muted" style="font-size:12px;margin-bottom:10px">Exactly what will run if you approve</div>
  ${headline}
  ${renderValue(args)}
  ${changed.length ? `<div class="changed">Countersign corrected <b>${changed.map(esc).join(", ")}</b> from what the agent sent (${changed.map((k) => `${esc(JSON.stringify(req[k]))} → ${esc(JSON.stringify(args[k]))}`).join("; ")}).</div>` : ""}
  ${row.rationale ? `<div class="claim"><b>The agent says (unverified):</b> ${visible(row.rationale)}</div>` : ""}
  <ul class="r">${reasons.map((r) => `<li>${esc(r)}</li>`).join("")}</ul>
  <p class="muted" style="font:11px ui-monospace,monospace;margin-top:12px">payload ${esc(row.payload_hash.slice(0, 16))}… · policy ${esc(row.policy_hash.slice(0, 12))}…</p>
</div>
<div class="card">${body}${opts.error ? `<p class="err">${esc(opts.error)}</p>` : ""}${opts.done ? `<p class="done">${esc(opts.done)}</p>` : ""}</div>
</main></body></html>`;
}
