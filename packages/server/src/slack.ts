import { createHmac, timingSafeEqual } from "node:crypto";
import type { ServerConfig } from "./config";
import type { Countersign, ServiceEvent } from "./service";
import type { DecisionRow } from "./store";

/**
 * Slack approvals.
 *
 *  - Bot token + signing secret: an interactive message with the real payload. "Review and approve"
 *    opens a dialog where the approver types the exact amount; "Reject" denies. Slack requests are
 *    verified with the signing secret. The approver's identity is their Slack email (users:read.email),
 *    so maker-checker and audit work as on the web page.
 *  - Webhook only: a message with a button that opens Countersign's own approval page.
 *
 * Slack app scopes: chat:write, users:read, users:read.email. Interactivity request URL: {public_url}/slack/interactions
 */
type SlackCfg = NonNullable<ServerConfig["slack"]>;

const mrk = (s: string) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" })[c]!);
/** Show hidden/non-ASCII characters as visible code points, as the approval page does. */
const visible = (s: string) => mrk(s).replace(/[^\x20-\x7E]/gu, (ch) => `[U+${ch.codePointAt(0)!.toString(16).toUpperCase()}]`);

function fields(row: DecisionRow): { type: "mrkdwn"; text: string }[] {
  const args = JSON.parse(row.args_json) as Record<string, unknown>;
  const approval = row.approval_json ? (JSON.parse(row.approval_json) as { confirmField?: string; confirmIsMoney?: boolean }) : {};
  return Object.keys(args)
    .sort()
    .slice(0, 10)
    .map((k) => {
      const v = args[k];
      let shown = typeof v === "string" ? visible(v) : mrk(JSON.stringify(v));
      if (approval.confirmIsMoney && k === approval.confirmField && typeof v === "number") shown = `*${(v / 100).toFixed(2)}* (${v} minor units)`;
      return { type: "mrkdwn" as const, text: `*${mrk(k)}*\n${shown.slice(0, 280)}` };
    });
}

export class SlackApprovals {
  private readonly f: typeof fetch;
  constructor(
    private readonly cs: Countersign,
    private readonly cfg: SlackCfg,
    fetchImpl?: typeof fetch,
    private readonly now: () => number = Date.now,
  ) {
    this.f = fetchImpl ?? fetch;
  }

  get interactive() {
    return Boolean(this.cfg.bot_token && this.cfg.signing_secret && this.cfg.channel);
  }

  attach() {
    this.cs.events.on("event", (e: ServiceEvent) => {
      if (e.type === "approval_requested") void this.post(e.row, e.url).catch((err) => console.error("[slack]", err instanceof Error ? err.message : err));
    });
  }

  private async api(method: string, body: Record<string, unknown>) {
    const res = await this.f(`https://slack.com/api/${method}`, {
      method: "POST",
      headers: { authorization: `Bearer ${this.cfg.bot_token}`, "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify(body),
    });
    const data = (await res.json()) as { ok: boolean; error?: string } & Record<string, unknown>;
    if (!data.ok) throw new Error(`slack ${method}: ${data.error}`);
    return data;
  }

  /** Post the approval request. */
  async post(row: DecisionRow, approvalUrl: string) {
    const reasons = (JSON.parse(row.reasons_json) as string[]).join(" · ");
    const blocks: Record<string, unknown>[] = [
      { type: "header", text: { type: "plain_text", text: `Approval needed: ${row.tool}`.slice(0, 150) } },
      { type: "section", text: { type: "mrkdwn", text: `Requested by *${mrk(row.principal)}*. These are the exact values that will run.` } },
      { type: "section", fields: fields(row) },
      { type: "context", elements: [{ type: "mrkdwn", text: mrk(reasons).slice(0, 2000) || "Policy requires approval." }] },
    ];
    if (row.rationale) blocks.push({ type: "context", elements: [{ type: "mrkdwn", text: `_The agent says (unverified):_ ${visible(row.rationale).slice(0, 500)}` }] });

    if (this.interactive) {
      blocks.push({
        type: "actions",
        block_id: "cs_actions",
        elements: [
          { type: "button", style: "primary", text: { type: "plain_text", text: "Review and approve" }, action_id: "cs_review", value: row.id },
          { type: "button", style: "danger", text: { type: "plain_text", text: "Reject" }, action_id: "cs_reject", value: row.id },
          { type: "button", text: { type: "plain_text", text: "Open full details" }, action_id: "cs_open", url: approvalUrl },
        ],
      });
      await this.api("chat.postMessage", { channel: this.cfg.channel, text: `Approval needed: ${row.tool}`, blocks });
      return;
    }
    if (this.cfg.webhook_url) {
      blocks.push({ type: "actions", elements: [{ type: "button", style: "primary", text: { type: "plain_text", text: "Open approval page" }, url: approvalUrl }] });
      const res = await this.f(this.cfg.webhook_url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ text: `Approval needed: ${row.tool}`, blocks }) });
      if (!res.ok) throw new Error(`slack webhook ${res.status}`);
    }
  }

  /** Verify Slack's request signature (v0, 5-minute replay window). */
  verify(rawBody: string, ts: string | undefined, sig: string | undefined) {
    if (!this.cfg.signing_secret || !ts || !sig) return false;
    if (Math.abs(this.now() / 1000 - Number(ts)) > 300) return false;
    const mine = `v0=${createHmac("sha256", this.cfg.signing_secret).update(`v0:${ts}:${rawBody}`).digest("hex")}`;
    const a = Buffer.from(mine);
    const b = Buffer.from(sig);
    return a.length === b.length && timingSafeEqual(a, b);
  }

  private async identity(userId: string): Promise<string> {
    try {
      const r = (await this.api("users.info", { user: userId })) as { user?: { profile?: { email?: string } } };
      return r.user?.profile?.email ?? `slack:${userId}`;
    } catch {
      return `slack:${userId}`;
    }
  }

  /** Handle POST /slack/interactions. Returns the JSON body Slack expects (or null for an empty 200). */
  async handle(rawBody: string, headers: Record<string, string | string[] | undefined>): Promise<{ status: number; body: unknown }> {
    if (!this.verify(rawBody, headers["x-slack-request-timestamp"] as string, headers["x-slack-signature"] as string)) return { status: 401, body: { error: "bad signature" } };
    const payload = JSON.parse(new URLSearchParams(rawBody).get("payload") ?? "{}") as {
      type: string;
      trigger_id?: string;
      user: { id: string };
      actions?: { action_id: string; value?: string }[];
      container?: { channel_id?: string; message_ts?: string };
      channel?: { id: string };
      message?: { ts: string };
      view?: { callback_id: string; private_metadata: string; state: { values: Record<string, Record<string, { value?: string }>> } };
    };

    if (payload.type === "block_actions") {
      const action = payload.actions?.[0];
      if (!action?.value || action.action_id === "cs_open") return { status: 200, body: null };
      const row = await this.cs.row(action.value);
      if (!row) return { status: 200, body: null };
      const msg = { channel: payload.container?.channel_id ?? payload.channel?.id, ts: payload.container?.message_ts ?? payload.message?.ts };
      if (action.action_id === "cs_reject") {
        const who = await this.identity(payload.user.id);
        await this.cs.deny(row.id, who, "rejected in Slack").catch(() => {});
        await this.done(msg, `Rejected by ${who}`);
        return { status: 200, body: null };
      }
      if (action.action_id === "cs_review") {
        const approval = row.approval_json ? (JSON.parse(row.approval_json) as { confirmField?: string; confirmIsMoney?: boolean; confirmValue?: number }) : {};
        const label = approval.confirmField
          ? `Type the exact ${approval.confirmField}${approval.confirmIsMoney ? ` (for example ${((approval.confirmValue ?? 0) / 100).toFixed(2)})` : ""}`
          : "Type APPROVE";
        await this.api("views.open", {
          trigger_id: payload.trigger_id,
          view: {
            type: "modal",
            callback_id: "cs_approve",
            private_metadata: JSON.stringify({ id: row.id, ...msg }),
            title: { type: "plain_text", text: "Approve action" },
            submit: { type: "plain_text", text: "Approve" },
            close: { type: "plain_text", text: "Cancel" },
            blocks: [
              { type: "section", text: { type: "mrkdwn", text: `*${mrk(row.tool)}* requested by *${mrk(row.principal)}*` } },
              { type: "section", fields: fields(row) },
              { type: "input", block_id: "confirm", label: { type: "plain_text", text: label }, element: { type: "plain_text_input", action_id: "typed" } },
            ],
          },
        });
        return { status: 200, body: null };
      }
    }

    if (payload.type === "view_submission" && payload.view?.callback_id === "cs_approve") {
      const meta = JSON.parse(payload.view.private_metadata) as { id: string; channel?: string; ts?: string };
      const typed = payload.view.state.values.confirm?.typed?.value ?? "";
      const who = await this.identity(payload.user.id);
      try {
        const r = await this.cs.approve(meta.id, who, typed === "APPROVE" ? undefined : typed);
        await this.done(meta, r.status === "ready" ? `Approved by ${who}. It runs once, with exactly these values.` : `Approved by ${who}. Waiting for another approver.`);
        return { status: 200, body: { response_action: "clear" } };
      } catch (e) {
        return { status: 200, body: { response_action: "errors", errors: { confirm: e instanceof Error ? e.message : "could not approve" } } };
      }
    }
    return { status: 200, body: null };
  }

  private async done(msg: { channel?: string; ts?: string }, text: string) {
    if (!msg.channel || !msg.ts) return;
    await this.api("chat.update", { channel: msg.channel, ts: msg.ts, text, blocks: [{ type: "section", text: { type: "mrkdwn", text: mrk(text) } }] }).catch(() => {});
  }
}
