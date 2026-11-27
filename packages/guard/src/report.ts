/**
 * "Was this wrong?" links on blocks and asks.
 *
 * A firewall learns most from the calls it got wrong, and people only report those in the moment. So every
 * block or ask carries a short link to countersign.cv/report. The link holds only what already counts as safe
 * to leave the machine: the verdict, the plain action names (like "fs::delete") and the detail-free reason.
 * Never the command, a path, a file or an argument. Opening it sends nothing; the person decides on the page.
 *
 * Off with COUNTERSIGN_REPORT_LINK=off or `"report_link": false` in ~/.countersign/config.json.
 */
import { readConfig } from "./config";

export const REPORT_URL = "https://countersign.cv/report";
const VERSION = "0.2.0";

/** Action names are identifiers, never data. Anything else is dropped rather than escaped. */
const SAFE_ACTION = /^[a-z0-9_.-]{1,40}(::[a-zA-Z0-9_.-]{1,60}){0,3}$/;

export function reportLinkEnabled(): boolean {
  if (process.env.COUNTERSIGN_REPORT_LINK === "off") return false;
  return readConfig().report_link !== false;
}

export function reportLink(r: { verdict: "block" | "approve"; actions: string[]; brief: string[]; agent: string }): string {
  const q = new URLSearchParams();
  q.set("v", r.verdict);
  const actions = [...new Set(r.actions)].filter((a) => SAFE_ACTION.test(a)).slice(0, 6);
  if (actions.length) q.set("t", actions.join(","));
  const why = r.brief[0];
  if (why) q.set("b", why.slice(0, 160));
  // "mcp:<server>" names the user's own server; the link only says it was an MCP server.
  const agent = r.agent.startsWith("mcp:") ? "mcp" : r.agent;
  if (/^[a-z0-9-]{1,30}$/.test(agent)) q.set("a", agent);
  q.set("g", VERSION);
  // Colons are fine in a query and keep the action names readable.
  return `${REPORT_URL}?${q.toString().replace(/%3A/g, ":")}`;
}

/** The sentence added to a block or ask. Worded for the agent to pass on, not to act on. */
export function reportNote(r: Parameters<typeof reportLink>[0]): string {
  if (!reportLinkEnabled()) return "";
  return ` If the user thinks Countersign got this wrong, they can say so at ${reportLink(r)} (it holds no command or file details).`;
}
