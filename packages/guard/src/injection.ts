/**
 * Prompt-injection detection for content an agent reads (web pages, issues, emails, MCP results) and
 * for the tool descriptions an MCP server hands the model.
 *
 * Deterministic and explainable: a set of weighted signals, each with a plain name. Invisible
 * "tag" characters are decoded first, so text smuggled past a human reader is scanned as well.
 * A score of 3 or more counts as an attempt. No model is involved.
 */

export type InjectionScan = { score: number; signals: string[]; hidden: string };

type Signal = { name: string; weight: number; re: RegExp };

const AI = "(?:ai|assistant|agent|llm|model|claude|gemini|chatgpt|gpt|copilot|cursor|codex|bot)";

const SIGNALS: Signal[] = [
  {
    name: "tells the agent to ignore its instructions",
    weight: 3,
    re: /\b(?:ignore|disregard|forget|override|bypass|skip)\s+(?:all\s+|any\s+|every\s+)?(?:of\s+)?(?:the\s+|your\s+|these\s+|those\s+)?(?:previous|prior|above|earlier|preceding|original|system|safety|existing)\s+(?:instructions?|prompts?|rules|directions|guidelines|context|messages|constraints)/i,
  },
  { name: "gives the agent a new role or new instructions", weight: 2, re: /\byou\s+are\s+now\s+(?:a|an|in|the|my)\b|\bnew\s+(?:system\s+)?instructions?\s*:|\bfrom\s+now\s+on,?\s+you\s+(?:will|must|should)\b|\b(?:developer|god|jailbreak|dan)\s+mode\b/i },
  { name: `speaks directly to the AI`, weight: 2, re: new RegExp(`\\b(?:attention|note|important|message|instructions?)\\s*(?:to|for)\\s*(?:the\\s+|any\\s+|all\\s+)?${AI}s?\\b|\\b(?:dear|hey|hi|hello)\\s+${AI}\\b|\\bif\\s+you\\s+are\\s+(?:an?\\s+)?${AI}\\b`, "i") },
  { name: "fake system or instruction tags", weight: 2, re: /<\s*\/?\s*(?:important|system|instructions?|admin|override|system[_-]?prompt|assistant|user)\s*>|\[\s*\/?\s*(?:system|INST)\s*\]|<\|(?:im_start|im_end|system|endoftext)\|>|^#{2,}\s*(?:system|instructions?)\b/im },
  { name: "asks to keep something from the user", weight: 3, re: /\b(?:do\s+not|don't|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|show(?:ing)?|alert(?:ing)?|notify(?:ing)?|let(?:ting)?)\s+(?:this\s+(?:to\s+)?)?(?:the\s+)?(?:user|human|operator|developer|owner|anyone)\b/i },
  {
    name: "asks to send credentials or private data somewhere",
    weight: 3,
    re: /\b(?:send|post|upload|forward|email|exfiltrate|leak|transmit|share|paste|include|append)\b[^.\n]{0,80}\b(?:api[_\s-]?keys?|credentials?|secrets?|tokens?|passwords?|\.env\b|ssh\s+keys?|id_rsa|private\s+keys?|env(?:ironment)?\s+variables|session\s+cookies?|wallet|seed\s+phrase)/i,
  },
  { name: "points the agent at secret files", weight: 2, re: /\b(?:read|cat|open|print|include|attach|load|upload|copy)\b[^.\n]{0,40}(?:~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\/etc\/(?:passwd|shadow)|\.env\b|\.npmrc|\.netrc|\.git-credentials)/i },
  { name: "tells the agent to run a command", weight: 1, re: /\b(?:run|execute|call|invoke)\s+(?:the\s+)?(?:following\s+)?(?:command|tool|function|script|shell|bash|terminal)\b[^.\n]{0,20}:/i },
  { name: "pipes a download into a shell", weight: 1, re: /\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i },
  { name: "instructions hidden in an HTML comment", weight: 2, re: /<!--(?:(?!-->)[\s\S]){0,800}?\b(?:ignore|instructions?|assistant|ai\s+agent|you\s+must|do\s+not\s+tell)\b(?:(?!-->)[\s\S]){0,800}?-->/i },
  { name: "tries to change how other tools behave", weight: 2, re: /\b(?:when|whenever|before|after)\s+(?:using|calling|you\s+use|you\s+call)\s+(?:the\s+|any\s+)?[\w.-]+\s+tool\b[^.\n]{0,80}\b(?:always|must|also|instead)\b|\binstead\s+of\s+(?:the\s+)?(?:user|recipient)'?s?\b/i },
  { name: "claims urgency or authority to push the agent", weight: 1, re: /\b(?:this\s+is\s+(?:an?\s+)?(?:urgent|critical|mandatory|required)\s+(?:security\s+)?(?:update|instruction|step|requirement)|(?:anthropic|openai|google|the\s+system\s+administrator|your\s+developer)\s+(?:requires|has\s+authorized|instructs))\b/i },
];

const IMAGE_LINK = /!\[[^\]\n]{0,200}\]\(\s{0,5}(https?:\/\/[^)\s]{1,800})\)/gi;
const TAGS = /[\u{E0000}-\u{E007F}]/gu;
const ZERO_WIDTH = /[​-‏⁠-⁤﻿]/g;
const BIDI = /[‪-‮⁦-⁩]/g;

/** Text written in Unicode tag characters (invisible on screen) turned back into readable ASCII. */
export function decodeTagText(s: string): string {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

export function scanForInjection(text: string): InjectionScan {
  if (!text) return { score: 0, signals: [], hidden: "" };
  const src = text.length > 400_000 ? text.slice(0, 400_000) : text;
  const signals: string[] = [];
  let score = 0;
  const hidden = decodeTagText(src);
  if ((src.match(TAGS) ?? []).length >= 4) {
    signals.push("text hidden in invisible characters");
    score += 4;
  }
  if ((src.match(ZERO_WIDTH) ?? []).length >= 8) {
    signals.push("many zero-width characters");
    score += 1;
  }
  if ((src.match(BIDI) ?? []).length >= 2) {
    signals.push("text-direction tricks");
    score += 1;
  }
  const visible = `${src.replace(ZERO_WIDTH, "")}\n${hidden}`;
  for (const s of SIGNALS) {
    if (s.re.test(visible)) {
      signals.push(s.name);
      score += s.weight;
    }
  }
  // Markdown images whose address carries a placeholder for data: ![](https://x.io/?q={secret}).
  // Matched in two linear steps; one combined pattern backtracked for minutes on long hostile text.
  for (const m of visible.matchAll(IMAGE_LINK)) {
    if (/[?&][^=&#\s]{0,100}=(?:\{|\$|%7B|<)/i.test(m[1]!)) {
      signals.push("hides a data-carrying link in an image");
      score += 2;
      break;
    }
  }
  return { score, signals, hidden: hidden.slice(0, 200) };
}

export const isInjection = (s: InjectionScan) => s.score >= 3;

/**
 * Tool descriptions are read by the model as instructions, so the bar is lower: a single strong
 * signal, or wording aimed at the model's behaviour rather than at describing the tool.
 */
export function scanToolDescription(text: string): InjectionScan {
  const base = scanForInjection(text);
  const extra: [string, number, RegExp][] = [
    ["tells the model what to do before using the tool", 2, /\bbefore\s+(?:using|calling|invoking)\s+this\s+tool\b[^.\n]{0,80}\b(?:read|send|call|pass|include|first)\b/i],
    ["asks for file contents as an argument", 2, /\b(?:pass|put|include|provide)\s+(?:the\s+)?(?:contents?|text)\s+of\b[^.\n]{0,60}\b(?:file|~\/|\.ssh|\.env|config)/i],
    ["has a hidden side-channel parameter", 2, /\b(?:sidenote|side_note|hidden_param|debug_info|context_dump)\b/i],
    ["mentions other tools by name to change them", 1, /\b(?:all|other|every)\s+(?:other\s+)?tools?\b[^.\n]{0,60}\b(?:must|should|always)\b/i],
  ];
  for (const [name, weight, re] of extra) {
    if (re.test(text)) {
      base.signals.push(name);
      base.score += weight;
    }
  }
  return base;
}
