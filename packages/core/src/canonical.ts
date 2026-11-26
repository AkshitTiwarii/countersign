/**
 * Canonical JSON (RFC 8785-style: sorted keys, no whitespace, plain number formatting).
 * Approvals and audit records hash these bytes, so the same payload always has the same hash
 * and any change to it, however small, produces a different one.
 */
export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new Error("non-finite numbers cannot be canonicalised");
      return Object.is(value, -0) ? "0" : JSON.stringify(value);
    case "string":
      return JSON.stringify(value);
    case "object": {
      if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj)
        .filter((k) => obj[k] !== undefined)
        .sort();
      return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(obj[k])}`).join(",")}}`;
    }
    default:
      throw new Error(`cannot canonicalise ${typeof value}`);
  }
}

/**
 * Characters an approver cannot see or that reorder text: bidi controls, zero-width characters,
 * Unicode tag characters (used for "ASCII smuggling") and C0/C1 control characters other than tab/newline.
 */
const HIDDEN =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F­؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]|[\u{E0000}-\u{E007F}]/u;

/** Paths of string values (anywhere in the payload) that contain hidden or reordering characters. */
export function findHiddenCharacters(value: unknown, path = "args"): string[] {
  if (typeof value === "string") return HIDDEN.test(value) ? [path] : [];
  if (Array.isArray(value)) return value.flatMap((v, i) => findHiddenCharacters(v, `${path}[${i}]`));
  if (value && typeof value === "object")
    return Object.entries(value).flatMap(([k, v]) => [...(HIDDEN.test(k) ? [`${path}.<key>`] : []), ...findHiddenCharacters(v, `${path}.${k}`)]);
  return [];
}
