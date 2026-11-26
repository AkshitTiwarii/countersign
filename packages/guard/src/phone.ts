/**
 * Approvals on your phone, through ntfy (https://ntfy.sh, open source, no account, self-hostable).
 *
 * When an action needs a person, the guard sends a notification with Approve and Deny buttons to a
 * private topic, then waits for the answer on a second private topic. Both topic names are random
 * 128-bit strings, so only someone who has them can see or answer. No answer in time means we fall
 * back to the agent's own approval prompt: a missed notification never approves anything.
 *
 * By default the notification carries only the plain-language reason (for example "Force-pushes to
 * main"), not the full command. Set send_details to include it.
 */
import { randomBytes } from "node:crypto";

export type PhoneConfig = { server: string; topic: string; reply: string; wait_seconds: number; token?: string; send_details?: boolean };
export type PhoneAnswer = "approve" | "deny" | "timeout" | "error";

export const newTopic = () => `cs-${randomBytes(16).toString("hex")}`;

const auth = (p: PhoneConfig): Record<string, string> => (p.token ? { Authorization: `Bearer ${p.token}` } : {});
const ascii = (s: string) => s.replace(/[^\x20-\x7E]/g, "?");

export async function sendNotification(p: PhoneConfig, n: { id: string; title: string; message: string; actions?: boolean }, f: typeof fetch = fetch) {
  const base = p.server.replace(/\/$/, "");
  const headers: Record<string, string> = { Title: ascii(n.title).slice(0, 200), Priority: "high", Tags: "shield", ...auth(p) };
  if (n.actions !== false) {
    const reply = `${base}/${p.reply}`;
    headers.Actions = [
      `http, Approve, ${reply}, method=POST, body=approve:${n.id}, clear=true`,
      `http, Deny, ${reply}, method=POST, body=deny:${n.id}, clear=true`,
    ].join("; ");
  }
  const res = await f(`${base}/${p.topic}`, { method: "POST", headers, body: n.message.slice(0, 3000) });
  if (!res.ok) throw new Error(`ntfy responded ${res.status}`);
}

/** Send the request and wait for Approve or Deny. Never resolves to approve on an error or timeout. */
export async function askOnPhone(
  p: PhoneConfig,
  req: { id: string; title: string; message: string },
  opts: { fetchImpl?: typeof fetch; pollMs?: number; now?: () => number } = {},
): Promise<PhoneAnswer> {
  const f = opts.fetchImpl ?? fetch;
  const now = opts.now ?? Date.now;
  const since = Math.floor(now() / 1000) - 1;
  try {
    await sendNotification(p, req, f);
  } catch {
    return "error";
  }
  const deadline = now() + p.wait_seconds * 1000;
  const base = p.server.replace(/\/$/, "");
  while (now() < deadline) {
    await new Promise((r) => setTimeout(r, opts.pollMs ?? 1500));
    try {
      const res = await f(`${base}/${p.reply}/json?poll=1&since=${since}`, { headers: auth(p) });
      if (!res.ok) continue;
      for (const line of (await res.text()).split("\n")) {
        if (!line.trim()) continue;
        const m = JSON.parse(line) as { event?: string; message?: string };
        if (m.event !== "message" || typeof m.message !== "string") continue;
        if (m.message === `approve:${req.id}`) return "approve";
        if (m.message === `deny:${req.id}`) return "deny";
      }
    } catch {
      /* keep waiting */
    }
  }
  return "timeout";
}
