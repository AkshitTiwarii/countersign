/**
 * Finds real credentials in text: what an agent is about to send, write or has just read.
 *
 * Provider tokens have fixed shapes, so these are matched exactly and each one knows where it
 * legitimately goes (a GitHub token to github.com is normal; the same token to any other host is a
 * leak). Generic "api_key = ..." assignments only count when the value looks random enough.
 * Values are never stored or logged: callers get the kind and a redacted preview.
 */

export type SecretHit = { kind: string; preview: string; hosts: string[] };

type Detector = { kind: string; re: RegExp; hosts: string[] };

const DETECTORS: Detector[] = [
  { kind: "private key", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g, hosts: [] },
  { kind: "AWS access key", re: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g, hosts: ["amazonaws.com", "aws.amazon.com"] },
  { kind: "GitHub token", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b/g, hosts: ["github.com", "githubusercontent.com"] },
  { kind: "GitLab token", re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g, hosts: ["gitlab.com"] },
  { kind: "Anthropic API key", re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/g, hosts: ["anthropic.com"] },
  { kind: "OpenAI API key", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}\b|\bsk-proj-[A-Za-z0-9_-]{80,}\b/g, hosts: ["openai.com"] },
  { kind: "Stripe secret key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, hosts: ["stripe.com"] },
  { kind: "Slack token", re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g, hosts: ["slack.com"] },
  { kind: "Slack webhook", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]{20,}/g, hosts: ["slack.com"] },
  { kind: "Google API key", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, hosts: ["googleapis.com", "google.com"] },
  { kind: "Google OAuth secret", re: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g, hosts: ["google.com", "googleapis.com"] },
  { kind: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/g, hosts: ["npmjs.org", "npmjs.com"] },
  { kind: "PyPI token", re: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b/g, hosts: ["pypi.org"] },
  { kind: "Hugging Face token", re: /\bhf_[A-Za-z0-9]{34,}\b/g, hosts: ["huggingface.co"] },
  { kind: "SendGrid key", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g, hosts: ["sendgrid.com", "sendgrid.net"] },
  { kind: "Twilio key", re: /\bSK[0-9a-f]{32}\b/g, hosts: ["twilio.com"] },
  { kind: "Razorpay key secret", re: /\brzp_live_[A-Za-z0-9]{14,}\b/g, hosts: ["razorpay.com"] },
  { kind: "Shopify token", re: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g, hosts: ["myshopify.com", "shopify.com"] },
  { kind: "Discord bot token", re: /\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,38}\b/g, hosts: ["discord.com", "discordapp.com"] },
  { kind: "Telegram bot token", re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g, hosts: ["telegram.org"] },
  { kind: "Countersign API key", re: /\bcsk_[A-Za-z0-9_-]{24,}\b/g, hosts: [] },
  { kind: "database URL with password", re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s:/@]+:[^\s@/]{6,}@[^\s/]+/g, hosts: [] },
  { kind: "JSON web token", re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b/g, hosts: [] },
];

/** Assignments such as API_KEY=..., "client_secret": "...", password: '...'. */
// Bounded name parts: unbounded ones backtrack quadratically on long hostile words ("secretsecret...").
const ASSIGNMENT = /\b([A-Za-z0-9_]{0,40}(?:secret|token|api[_-]?key|apikey|passw(?:or)?d|private[_-]?key|access[_-]?key|auth)[A-Za-z0-9_]{0,40})["']?\s{0,5}[:=]\s{0,5}["']?([^\s"'`,;}{)]{16,500})/gi;

const PLACEHOLDER = /^(x+|\*+|\.+|<.*>|\$\{?.*\}?|your[_-].*|changeme|example.*|test.*|dummy.*|placeholder.*|redacted|null|none|undefined|true|false|process\.env.*|os\.environ.*|env\(.*)$/i;

/** Shannon entropy per character. Random 20+ character keys score above ~3.5; words and paths score lower. */
export function entropy(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const redact = (v: string) => (v.length <= 8 ? "****" : `${v.slice(0, 4)}…${v.slice(-2)} (${v.length} chars)`);

/** Every credential in `text`, deduplicated. Scans at most the first 512 KB. */
export function findSecrets(text: string): SecretHit[] {
  if (!text) return [];
  const src = text.length > 512_000 ? text.slice(0, 512_000) : text;
  const hits = new Map<string, SecretHit>();
  const raw: string[] = [];
  for (const d of DETECTORS) {
    d.re.lastIndex = 0;
    for (const m of src.matchAll(d.re)) {
      // Documentation and test fixtures: AKIAIOSFODNN7EXAMPLE, sk_live_xxxxxxxx..., ghp_000000...
      if (/EXAMPLE|example|x{8,}|X{8,}|0{10,}|(?:1234567890){1,}|abcdefghij/i.test(m[0]) && d.kind !== "private key") continue;
      const key = `${d.kind}:${m[0]}`;
      raw.push(m[0]);
      if (!hits.has(key)) hits.set(key, { kind: d.kind, preview: d.kind === "private key" ? "-----BEGIN … PRIVATE KEY-----" : redact(m[0]), hosts: d.hosts });
    }
  }
  ASSIGNMENT.lastIndex = 0;
  for (const m of src.matchAll(ASSIGNMENT)) {
    const value = m[2]!;
    if (PLACEHOLDER.test(value) || raw.some((r) => r.includes(value) || value.includes(r))) continue;
    if (/^[a-z]+$/i.test(value) || /^[\d.]+$/.test(value) || /^(https?:\/\/|\/|\.\/|[A-Za-z]:\\)/.test(value)) continue;
    if (entropy(value) < 3.6) continue;
    const key = `assign:${value}`;
    if (!hits.has(key)) hits.set(key, { kind: `value of ${m[1]!.slice(0, 40)}`, preview: redact(value), hosts: [] });
  }
  return [...hits.values()].slice(0, 20);
}

/** True when the host is where this kind of credential is meant to go. */
export function hostAllowedFor(hit: SecretHit, host: string): boolean {
  const h = host.toLowerCase();
  return hit.hosts.some((d) => h === d || h.endsWith(`.${d}`));
}

/** All strings inside a tool input, joined, so nested arguments are scanned too. */
export function textOf(v: unknown, depth = 0): string {
  if (typeof v === "string") return v;
  if (depth > 6 || v === null || typeof v !== "object") return "";
  if (Array.isArray(v)) return v.map((x) => textOf(x, depth + 1)).join("\n");
  return Object.entries(v as Record<string, unknown>)
    .map(([k, x]) => (typeof x === "string" ? `${k}: ${x}` : textOf(x, depth + 1)))
    .join("\n");
}
