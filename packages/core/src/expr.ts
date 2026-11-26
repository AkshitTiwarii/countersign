/**
 * A tiny, safe expression language for guards and recompute rules.
 *
 *   args.amount <= facts.order.paid - facts.order.refunded
 *   sum(args.items, price * qty) * 105 / 100
 *   args.to in ["ops@acme.com", "finance@acme.com"] && args.amount > 0
 *   count(payouts) == distinct(payouts, args.invoice_id)
 *   all(payouts, args.invoice_id in values(invoice_updates, args.invoice_id))
 *
 * List functions take a list and an expression evaluated once per item, with the item's fields in scope
 * (and the item itself as `it`): sum, count (with a condition), where, distinct, any, all, values.
 *
 * No assignment, no loops, no function definitions, no property calls, no regex.
 * Evaluation is bounded by expression size, so it cannot hang or run code.
 * Only plain data reachable from the provided scope can be read.
 */

type Tok =
  | { t: "num"; v: number }
  | { t: "str"; v: string }
  | { t: "id"; v: string }
  | { t: "op"; v: string }
  | { t: "eof" };

const OPS = ["<=", ">=", "==", "!=", "&&", "||", "<", ">", "+", "-", "*", "/", "%", "!", "(", ")", "[", "]", ",", "."];

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (/[0-9]/.test(c)) {
      let j = i;
      while (j < src.length && /[0-9_.]/.test(src[j]!)) j++;
      const n = Number(src.slice(i, j).replaceAll("_", ""));
      if (!Number.isFinite(n)) throw new ExprError(`bad number at ${i}`);
      out.push({ t: "num", v: n });
      i = j;
      continue;
    }
    if (c === '"' || c === "'") {
      let j = i + 1;
      let s = "";
      while (j < src.length && src[j] !== c) {
        if (src[j] === "\\" && j + 1 < src.length) {
          s += src[j + 1];
          j += 2;
        } else s += src[j++];
      }
      if (j >= src.length) throw new ExprError("unterminated string");
      out.push({ t: "str", v: s });
      i = j + 1;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      let j = i;
      while (j < src.length && /[A-Za-z0-9_]/.test(src[j]!)) j++;
      out.push({ t: "id", v: src.slice(i, j) });
      i = j;
      continue;
    }
    const op = OPS.find((o) => src.startsWith(o, i));
    if (!op) throw new ExprError(`unexpected "${c}" at ${i}`);
    out.push({ t: "op", v: op });
    i += op.length;
  }
  out.push({ t: "eof" });
  return out;
}

export class ExprError extends Error {}

type Node =
  | { k: "lit"; v: unknown }
  | { k: "path"; root: string; keys: (string | Node)[] }
  | { k: "un"; op: string; a: Node }
  | { k: "bin"; op: string; a: Node; b: Node }
  | { k: "list"; items: Node[] }
  | { k: "call"; fn: string; args: Node[] };

const PREC: Record<string, number> = {
  "||": 1,
  "&&": 2,
  "==": 3,
  "!=": 3,
  in: 3,
  "<": 4,
  "<=": 4,
  ">": 4,
  ">=": 4,
  "+": 5,
  "-": 5,
  "*": 6,
  "/": 6,
  "%": 6,
};

const FUNCS = new Set(["sum", "count", "min", "max", "abs", "round", "len", "lower", "where", "distinct", "any", "all", "values"]);
const MAX_NODES = 400;
const LIST_FNS = new Set(["sum", "count", "where", "distinct", "any", "all", "values"]);

export type Compiled = { src: string; node: Node };

export function compile(src: string): Compiled {
  const toks = tokenize(src);
  let p = 0;
  let nodes = 0;
  const peek = () => toks[p]!;
  const next = () => toks[p++]!;
  const expectOp = (v: string) => {
    const t = next();
    if (t.t !== "op" || t.v !== v) throw new ExprError(`expected "${v}"`);
  };
  const mk = <T extends Node>(n: T): T => {
    if (++nodes > MAX_NODES) throw new ExprError("expression too large");
    return n;
  };

  const primary = (): Node => {
    const t = next();
    if (t.t === "num" || t.t === "str") return mk({ k: "lit", v: t.v });
    if (t.t === "op" && t.v === "(") {
      const e = expr(0);
      expectOp(")");
      return e;
    }
    if (t.t === "op" && t.v === "[") {
      const items: Node[] = [];
      if (!(peek().t === "op" && (peek() as { v: string }).v === "]")) {
        do items.push(expr(0));
        while (peek().t === "op" && (peek() as { v: string }).v === "," && next());
      }
      expectOp("]");
      return mk({ k: "list", items });
    }
    if (t.t === "op" && (t.v === "!" || t.v === "-")) return mk({ k: "un", op: t.v, a: primary() });
    if (t.t === "id") {
      if (t.v === "true" || t.v === "false") return mk({ k: "lit", v: t.v === "true" });
      if (t.v === "null") return mk({ k: "lit", v: null });
      if (peek().t === "op" && (peek() as { v: string }).v === "(") {
        if (!FUNCS.has(t.v)) throw new ExprError(`unknown function ${t.v}`);
        next();
        const args: Node[] = [];
        if (!(peek().t === "op" && (peek() as { v: string }).v === ")")) {
          do args.push(expr(0));
          while (peek().t === "op" && (peek() as { v: string }).v === "," && next());
        }
        expectOp(")");
        return mk({ k: "call", fn: t.v, args });
      }
      const keys: (string | Node)[] = [];
      for (;;) {
        const n = peek();
        if (n.t === "op" && n.v === ".") {
          next();
          const id = next();
          if (id.t !== "id") throw new ExprError("expected property name");
          keys.push(id.v);
        } else if (n.t === "op" && n.v === "[") {
          next();
          keys.push(expr(0));
          expectOp("]");
        } else break;
      }
      return mk({ k: "path", root: t.v, keys });
    }
    throw new ExprError("unexpected token");
  };

  const expr = (minPrec: number): Node => {
    let left = primary();
    for (;;) {
      const t = peek();
      const op = t.t === "op" ? t.v : t.t === "id" && t.v === "in" ? "in" : null;
      if (!op || PREC[op] === undefined || PREC[op]! <= minPrec - 1 || PREC[op]! < minPrec) break;
      next();
      const right = expr(PREC[op]! + 1);
      left = mk({ k: "bin", op, a: left, b: right });
    }
    return left;
  };

  const node = expr(0);
  if (peek().t !== "eof") throw new ExprError("unexpected trailing input");
  return { src, node };
}

const FORBIDDEN_KEYS = new Set(["__proto__", "prototype", "constructor"]);

function get(obj: unknown, key: unknown): unknown {
  if (obj === null || obj === undefined) return undefined;
  if (typeof key !== "string" && typeof key !== "number") return undefined;
  if (FORBIDDEN_KEYS.has(String(key))) return undefined;
  if (typeof obj !== "object") return undefined;
  return Object.prototype.hasOwnProperty.call(obj, key) ? (obj as Record<string, unknown>)[key as string] : undefined;
}

const num = (v: unknown): number => {
  if (typeof v !== "number" || !Number.isFinite(v)) throw new ExprError(`expected a number, got ${JSON.stringify(v)}`);
  return v;
};

export function evaluate(c: Compiled, scope: Record<string, unknown>): unknown {
  const ev = (n: Node, local?: Record<string, unknown>): unknown => {
    switch (n.k) {
      case "lit":
        return n.v;
      case "list":
        return n.items.map((x) => ev(x, local));
      case "path": {
        let v: unknown = local && n.root in local ? local[n.root] : get(scope, n.root);
        for (const k of n.keys) v = get(v, typeof k === "string" ? k : ev(k, local));
        return v;
      }
      case "un":
        return n.op === "!" ? !ev(n.a, local) : -num(ev(n.a, local));
      case "bin": {
        if (n.op === "&&") return Boolean(ev(n.a, local)) && Boolean(ev(n.b, local));
        if (n.op === "||") return Boolean(ev(n.a, local)) || Boolean(ev(n.b, local));
        const a = ev(n.a, local);
        const b = ev(n.b, local);
        switch (n.op) {
          case "==":
            return a === b;
          case "!=":
            return a !== b;
          case "in":
            return Array.isArray(b) && b.includes(a);
          case "<":
            return num(a) < num(b);
          case "<=":
            return num(a) <= num(b);
          case ">":
            return num(a) > num(b);
          case ">=":
            return num(a) >= num(b);
          case "+":
            return typeof a === "string" && typeof b === "string" ? a + b : num(a) + num(b);
          case "-":
            return num(a) - num(b);
          case "*":
            return num(a) * num(b);
          case "/":
            if (num(b) === 0) throw new ExprError("division by zero");
            return num(a) / num(b);
          case "%":
            return num(a) % num(b);
        }
        throw new ExprError(`bad operator ${n.op}`);
      }
      case "call": {
        const [first, second] = n.args;
        if (LIST_FNS.has(n.fn)) {
          const list = ev(first!, local);
          if (!Array.isArray(list)) throw new ExprError(`${n.fn}() needs a list`);
          if (list.length > 10_000) throw new ExprError("list too long");
          const each = (item: unknown) => ev(second!, item && typeof item === "object" && !Array.isArray(item) ? { ...(item as Record<string, unknown>), it: item } : { it: item });
          switch (n.fn) {
            case "count":
              return second ? list.filter((x) => Boolean(each(x))).length : list.length;
            case "sum":
              return list.reduce<number>((acc, item) => acc + num(second ? each(item) : item), 0);
            case "where":
              if (!second) throw new ExprError("where() needs a condition");
              return list.filter((x) => Boolean(each(x)));
            case "any":
              if (!second) throw new ExprError("any() needs a condition");
              return list.some((x) => Boolean(each(x)));
            case "all":
              if (!second) throw new ExprError("all() needs a condition");
              return list.every((x) => Boolean(each(x)));
            case "values":
              return second ? list.map(each) : list;
            case "distinct":
              return new Set(list.map((x) => JSON.stringify(second ? each(x) : x) ?? "undefined")).size;
          }
        }
        const vals = n.args.map((a) => ev(a, local));
        switch (n.fn) {
          case "min":
            return Math.min(...vals.map(num));
          case "max":
            return Math.max(...vals.map(num));
          case "abs":
            return Math.abs(num(vals[0]));
          case "round":
            return Math.round(num(vals[0]));
          case "len":
            return typeof vals[0] === "string" || Array.isArray(vals[0]) ? vals[0].length : 0;
          case "lower":
            return typeof vals[0] === "string" ? vals[0].toLowerCase() : vals[0];
        }
        throw new ExprError(`unknown function ${n.fn}`);
      }
    }
  };
  return ev(c.node);
}
