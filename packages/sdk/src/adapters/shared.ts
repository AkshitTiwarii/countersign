import type { Guarded } from "../index";

export type NotOk = Exclude<Guarded<unknown>, { status: "ok" }>;

/**
 * A short JSON string the model can read when a call did not run. Never thrown: frameworks
 * hand tool results back to the model, so the agent can tell the user or change course.
 */
export function describeForModel(g: NotOk): string {
  switch (g.status) {
    case "pending_approval":
      return JSON.stringify({ status: g.status, message: g.message, approval_url: g.approval_url, decision_id: g.decision_id });
    case "blocked":
      return JSON.stringify({ status: g.status, message: g.reason, remedy: g.remedy, decision_id: g.decision_id });
    default:
      return JSON.stringify({ status: g.status, message: g.message, decision_id: g.decision_id });
  }
}

/** Countersign ids like "payments::refund.create" are not valid function names for most model APIs. */
export const modelToolName = (name: string) => name.replace(/[^a-zA-Z0-9_-]/g, "_");

/** Stable JSON (sorted keys) so the same arguments always produce the same idempotency key. */
export function stableStringify(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${stableStringify((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v) ?? "null";
}

/** cyrb53: small, dependency-free, non-cryptographic. Only used to derive idempotency keys. */
export function hash53(s: string): string {
  let h1 = 0xdeadbeef ^ 0;
  let h2 = 0x41c6ce57 ^ 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 2654435761);
    h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}
