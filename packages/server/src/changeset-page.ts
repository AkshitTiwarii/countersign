import type { ChangeSetOpView, ChangeSetView } from "./service";

const esc = (s: string) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

/** Show every non-ASCII character as a visible code point, so look-alike letters cannot fool the reviewer. */
const visible = (s: string) => esc(s).replace(/[^\x20-\x7E\n]/gu, (ch) => `<mark>${esc(ch)}&#x2009;U+${ch.codePointAt(0)!.toString(16).toUpperCase()}</mark>`);

export type PageContext = {
  key: string;
  /** Rule names from the template, in order, so passing rules can be listed too. */
  invariants: string[];
  /** Money fields per tool (minor units), from the policy. */
  moneyFields: (tool: string) => string[];
  error?: string;
  done?: string;
};

function moneyFmt(currency?: string) {
  const f = new Intl.NumberFormat(currency === "INR" ? "en-IN" : "en-US", { style: "currency", currency: currency ?? "USD", minimumFractionDigits: 2 });
  return (minor: unknown) => (typeof minor === "number" ? f.format(minor / 100) : String(minor));
}

const STATUS_COPY: Record<ChangeSetView["status"], string> = {
  open: "The agent is still staging operations.",
  invalid: "This change set breaks a rule and cannot be approved. The agent has been told what to fix.",
  awaiting_review: "Waiting for your review. Nothing below has run yet.",
  committing: "Approved. Running the operations in order now.",
  committed: "Committed. Every operation ran.",
  compensating: "An operation failed. Reversing the ones that already ran.",
  compensated: "An operation failed, so everything that had run was reversed.",
  partially_committed: "An operation failed. Some steps that had already run cannot be reversed. Check them below.",
  needs_reconciliation: "An outcome is unknown or a reversal failed. A person must reconcile this.",
  failed: "The first operation could not run, so nothing changed.",
  rejected: "Rejected. Nothing ran.",
  expired: "Expired before anyone approved it. Nothing ran.",
};

const OP_STATUS: Partial<Record<ChangeSetOpView["status"], string>> = {
  staged: "staged",
  ready: "approved",
  executed: "done",
  compensated: "reversed",
  skipped: "not run",
  released: "failed",
  execution_unknown: "unknown",
  denied: "rejected",
  expired: "expired",
};

function argsLine(op: ChangeSetOpView, money: string[], fmt: (v: unknown) => string) {
  return Object.entries(op.args)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => {
      const ref = typeof v === "string" ? v.match(/^\$ref:(\d+)(?:\.(.+))?$/) : null;
      const shown = ref
        ? `<span class="ref">${esc(ref[2] ?? "result")} from #${esc(ref[1]!)}</span>`
        : money.includes(k) && typeof v === "number"
          ? fmt(v)
          : typeof v === "string"
            ? visible(v)
            : esc(JSON.stringify(v));
      return `<span class="k">${esc(k)}</span> ${money.includes(k) ? `<b>${shown}</b>` : shown}`;
    })
    .join('<span class="sep"> · </span>');
}

export function changeSetPage(v: ChangeSetView, ctx: PageContext): string {
  const fmt = moneyFmt(v.currency);
  const reviewing = v.status === "awaiting_review";
  const before = ["open", "invalid", "awaiting_review"].includes(v.status);
  const metric = (m: { label: string; value: unknown; money: boolean }) =>
    `<div class="metric"><div class="ml">${esc(m.label)}</div><div class="mv">${m.money ? esc(fmt(m.value)) : esc(String(m.value))}</div></div>`;

  const failing = new Set(v.violations.map((x) => x.name));
  const rules = [
    ...ctx.invariants.map((name) => ({ name, ok: !failing.has(name), msg: v.violations.find((x) => x.name === name)?.message })),
    ...v.violations.filter((x) => !ctx.invariants.includes(x.name)).map((x) => ({ name: x.name, ok: false, msg: x.message })),
  ];

  const byTool = new Map<string, ChangeSetOpView[]>();
  const pos = new Map(v.order.map((n, i) => [n, i]));
  for (const op of [...v.ops].sort((a, b) => (pos.get(a.n) ?? a.n) - (pos.get(b.n) ?? b.n))) {
    if (!byTool.has(op.tool)) byTool.set(op.tool, []);
    byTool.get(op.tool)!.push(op);
  }

  const groups = [...byTool.entries()]
    .map(
      ([tool, ops], gi) => `
    <div class="group"><div class="gh"><span class="step">Step ${gi + 1}</span> ${esc(tool)} <span class="muted">· ${ops.length}</span></div>
    ${ops
      .map(
        (op) => `<div class="op"><span class="n">#${op.n}</span><span class="args">${argsLine(op, ctx.moneyFields(op.tool), fmt)}</span>${
          before ? "" : `<span class="pill s-${esc(op.status)}">${esc(OP_STATUS[op.status] ?? op.status)}</span>`
        }${op.compensation?.status === "not_reversible" ? `<span class="pill s-warn">cannot be reversed</span>` : ""}${op.compensation?.status === "failed" ? `<span class="pill s-released">reversal failed</span>` : ""}</div>`,
      )
      .join("")}</div>`,
    )
    .join("");

  const exceptions = v.exceptions.length
    ? `<div class="card"><h2>Exceptions <span class="muted">· ${v.exceptions.length}</span></h2><p class="muted small">The agent tried these. Countersign refused them, so they are not part of this change set.</p>
      ${v.exceptions
        .map((op) => `<div class="exc"><div><b>${esc(op.tool)}</b> <span class="muted">#${op.n}</span></div><div class="args small">${argsLine(op, ctx.moneyFields(op.tool), fmt)}</div><div class="why">${esc(op.reasons[0] ?? "blocked")}</div></div>`)
        .join("")}</div>`
    : "";

  const form = reviewing
    ? `<form method="post" action="/changesets/${esc(v.id)}?k=${esc(ctx.key)}">
        ${v.confirm ? `<label>Type the ${esc(v.confirm.label.toLowerCase())} to approve${v.confirm.money ? ` (for example ${v.currency === "INR" ? "16,80,000.00" : "1,680,000.00"})` : ""}<input name="typed" autocomplete="off" inputmode="decimal" required></label>` : ""}
        <label>Your name or email<input name="approver" autocomplete="username" required></label>
        <div class="row"><button name="action" value="reject" class="ghost">Reject all</button><button name="action" value="approve">Approve and commit</button></div>
        ${v.approvers_needed > 1 ? `<p class="muted small">Needs ${v.approvers_needed} different approvers. Approved so far: ${v.approvals.length}.</p>` : ""}
      </form>`
    : "";

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Review change set · Countersign</title><meta name="referrer" content="no-referrer">
<style>
:root{--b:#1f6fff;--ink:#0a0a0a;--mut:#5b6475;--bd:#e6e9f0;--bad:#e5484d;--ok:#0f9f5a;--warn:#b45309;--bg:#f5f7fb}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
main{max-width:760px;margin:40px auto;padding:0 16px}
.card{background:#fff;border:1px solid var(--bd);border-radius:16px;padding:22px;margin-top:16px}
h1{font-size:24px;letter-spacing:-.02em;margin:8px 0 2px}h2{font-size:15px;margin:0 0 6px}.muted{color:var(--mut)}.small{font-size:13px}
.tag{display:inline-block;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;border:1px solid var(--bd);border-radius:999px;padding:3px 9px;color:var(--mut);background:#fff}
.banner{margin-top:14px;font-size:14px}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:16px}
.metric{background:#fff;border:1px solid var(--bd);border-radius:14px;padding:14px 16px}.ml{font-size:12px;color:var(--mut)}.mv{font-size:clamp(18px,5vw,26px);font-weight:650;letter-spacing:-.02em;margin-top:2px;overflow-wrap:anywhere}
.nowrites{display:flex;align-items:center;gap:8px;font-size:13px;color:var(--mut);margin-top:12px}.dot{width:8px;height:8px;border-radius:50%;background:var(--b)}
.rule{display:flex;gap:10px;font-size:14px;padding:6px 0;border-top:1px solid var(--bd)}.rule:first-of-type{border-top:0}.ok{color:var(--ok);font-weight:600}.no{color:var(--bad);font-weight:600}
.group{margin-top:14px}.gh{font-weight:600;font-size:14px;margin-bottom:6px}.step{font-size:11px;font-weight:600;color:var(--b);border:1px solid #cfe0ff;background:#eef4ff;border-radius:999px;padding:2px 8px;margin-right:4px}
.op{display:flex;align-items:baseline;gap:10px;padding:8px 0;border-top:1px solid var(--bd);font:13px ui-monospace,monospace}.n{color:var(--mut);min-width:28px}.args{flex:1;word-break:break-word}.k{color:var(--mut)}.sep{color:var(--bd)}
.pill{font:600 11px -apple-system,sans-serif;border-radius:999px;padding:2px 8px;border:1px solid var(--bd);white-space:nowrap}.s-executed{color:var(--ok);border-color:#bfe8d2}.s-compensated{color:var(--warn);border-color:#f3d9b1}.s-skipped,.s-ready{color:var(--mut)}.s-released,.s-execution_unknown{color:var(--bad);border-color:#f5c2c3}.s-warn{color:var(--warn);border-color:#f3d9b1}
.exc{border-top:1px solid var(--bd);padding:10px 0}.exc:first-of-type{border-top:0}.why{color:var(--bad);font-size:13px;margin-top:2px}
mark{background:#fff1c2;border-radius:3px;padding:0 2px}.ref{color:var(--b);background:#eef4ff;border-radius:4px;padding:0 4px}
label{display:block;font-size:13px;color:var(--mut);margin-top:14px}input{display:block;width:100%;margin-top:6px;height:42px;border:1px solid var(--bd);border-radius:999px;padding:0 16px;font:15px inherit}
.row{display:flex;gap:8px;margin-top:18px}button{flex:1;height:42px;border-radius:999px;border:0;background:var(--ink);color:#fff;font-weight:600;font-size:14px;cursor:pointer}button.ghost{background:#fff;color:var(--ink);border:1px solid var(--bd)}
.err{color:var(--bad);font-size:14px;margin-top:12px}.done{color:var(--ok);font-size:14px;margin-top:12px}a{color:var(--b)}
</style></head><body><main>
<span class="tag">Countersign · change set review</span>
<h1>${esc(v.purpose ?? v.template.replace(/_/g, " "))}</h1>
<p class="muted small">Prepared by <b>${esc(v.principal)}</b> · ${v.ops.length} operations · mandate ${Object.entries(v.mandate)
    .map(([k, x]) => `${esc(k.replace(/_/g, " "))} ${esc(k.includes("count") ? String(x) : fmt(x))}`)
    .join(", ")}</p>
<p class="banner">${esc(STATUS_COPY[v.status])}</p>
<div class="metrics">${v.summary.map(metric).join("")}</div>
${before ? `<div class="nowrites"><span class="dot"></span>No production writes yet. Every operation below is staged.</div>` : `<div class="nowrites"><span class="dot"></span>${v.production_writes} production write${v.production_writes === 1 ? "" : "s"} so far.</div>`}
${rules.length ? `<div class="card"><h2>Rules over the whole change set</h2>${rules.map((r) => `<div class="rule"><span class="${r.ok ? "ok" : "no"}">${r.ok ? "Pass" : "Fails"}</span><span>${esc(r.name)}${!r.ok && r.msg && r.msg !== r.name ? ` <span class="muted">· ${esc(r.msg)}</span>` : ""}</span></div>`).join("")}</div>` : ""}
${exceptions}
<div class="card"><h2>${before ? "What will run, in this order" : "What ran, in order"}</h2><p class="muted small">Later steps only run if earlier ones succeed. Emails and other steps that cannot be undone go last.</p>${groups || '<p class="muted">Nothing staged.</p>'}</div>
<div class="card">${form || `<p>${esc(STATUS_COPY[v.status])}</p>`}${v.error ? `<p class="err">${esc(v.error)}</p>` : ""}${ctx.error ? `<p class="err">${esc(ctx.error)}</p>` : ""}${ctx.done ? `<p class="done">${esc(ctx.done)}</p>` : ""}
${v.receipt_available ? `<p class="small"><a href="/changesets/${esc(v.id)}/receipt?k=${esc(ctx.key)}">Download the signed receipt</a></p>` : ""}</div>
</main></body></html>`;
}
