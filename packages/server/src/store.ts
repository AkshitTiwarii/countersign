import { DatabaseSync } from "node:sqlite";
import { canonicalize } from "@countersign/core";
import { sha256 } from "./config";

/**
 * Storage for decisions, budgets, sessions, settings and the audit chain.
 *
 * One implementation, two dialects:
 *  - SQLite (single server, development). Transactions are serialised with an in-process mutex.
 *  - Postgres (many servers). Budget and session rows are locked with SELECT … FOR UPDATE, and audit
 *    appends are serialised with a transaction-scoped advisory lock, so replicas can never overspend
 *    a budget or fork the hash chain.
 */
export type DecisionStatus =
  | "ready"
  | "pending_approval"
  | "executed"
  | "released"
  | "blocked"
  | "denied"
  | "expired"
  | "execution_unknown"
  /* change set operations */
  | "staged"
  | "removed"
  | "skipped"
  | "compensated";

export type ChangeSetStatus =
  | "open"
  | "invalid"
  | "awaiting_review"
  | "committing"
  | "committed"
  | "compensating"
  | "compensated"
  | "partially_committed"
  | "needs_reconciliation"
  | "failed"
  | "rejected"
  | "expired";

export type ChangeSetRow = {
  id: string;
  created_at: number;
  template: string;
  session: string;
  principal: string;
  purpose: string | null;
  mandate_json: string;
  status: ChangeSetStatus;
  summary_json: string;
  violations_json: string;
  approvals_json: string;
  expires_at: number;
  submitted_at: number | null;
  finished_at: number | null;
  policy_hash: string;
  receipt_json: string | null;
  error: string | null;
};

export type ChangeSetOpRow = {
  changeset_id: string;
  n: number;
  decision_id: string;
  result_json: string | null;
  executed_args_hash: string | null;
  comp_status: string | null;
  comp_result_json: string | null;
  comp_error: string | null;
};

export type DecisionRow = {
  id: string;
  created_at: number;
  session: string;
  principal: string;
  tool: string;
  request_json: string;
  args_json: string;
  facts_json: string;
  payload_hash: string;
  verdict: string;
  enforced: number;
  reasons_json: string;
  remedy_json: string | null;
  reservations_json: string;
  labels_json: string;
  status: DecisionStatus;
  policy_hash: string;
  model: string | null;
  rationale: string | null;
  approval_json: string | null;
  approvals_json: string;
  expires_at: number | null;
  idem_key: string | null;
  engine_version: string;
};

export type AuditRow = { seq: number; ts: number; kind: string; decision_id: string | null; data_json: string; prev_hash: string; hash: string };
export type Checkpoint = { seq: number; head: string; ts: number; signature: string; public_key: string };
export type VerifyResult = { ok: boolean; count: number; head: string | null; brokenAt?: number; reason?: string; checkpoints?: number };

type Row = Record<string, unknown>;
/** Minimal query interface both drivers implement. SQL is written with "?" placeholders. */
interface Exec {
  all(sql: string, params?: unknown[]): Promise<Row[]>;
  run(sql: string, params?: unknown[]): Promise<void>;
}

const GENESIS = "0".repeat(64);
const DECISION_COLS = [
  "id", "created_at", "session", "principal", "tool", "request_json", "args_json", "facts_json", "payload_hash", "verdict", "enforced",
  "reasons_json", "remedy_json", "reservations_json", "labels_json", "status", "policy_hash", "model", "rationale", "approval_json",
  "approvals_json", "expires_at", "idem_key", "engine_version",
] as const;

const CS_COLS = [
  "id", "created_at", "template", "session", "principal", "purpose", "mandate_json", "status", "summary_json", "violations_json",
  "approvals_json", "expires_at", "submitted_at", "finished_at", "policy_hash", "receipt_json", "error",
] as const;
const OP_PATCHABLE = new Set(["result_json", "executed_args_hash", "comp_status", "comp_result_json", "comp_error"]);

function normCs(r: Row | undefined): ChangeSetRow | undefined {
  if (!r) return undefined;
  return {
    ...(r as ChangeSetRow),
    created_at: Number(r.created_at),
    expires_at: Number(r.expires_at),
    submitted_at: num(r.submitted_at) as number | null,
    finished_at: num(r.finished_at) as number | null,
  };
}

export function auditHash(prev: string, ts: number, kind: string, decisionId: string | null, dataJson: string) {
  return sha256(`${prev}\n${ts}\n${kind}\n${decisionId ?? ""}\n${dataJson}`);
}

const num = (v: unknown) => (v === null || v === undefined ? v : Number(v));
function normDecision(r: Row | undefined): DecisionRow | undefined {
  if (!r) return undefined;
  return { ...(r as DecisionRow), created_at: Number(r.created_at), enforced: Number(r.enforced), expires_at: num(r.expires_at) as number | null };
}
function normAudit(r: Row): AuditRow {
  return { ...(r as AuditRow), seq: Number(r.seq), ts: Number(r.ts) };
}

/** Operations available inside a transaction. */
export class Tx {
  constructor(
    protected x: Exec,
    protected pg: boolean,
  ) {}
  private get lock() {
    return this.pg ? " FOR UPDATE" : "";
  }

  /* sessions */
  async session(id: string): Promise<{ labels: string[]; approvalsRequested: number }> {
    await this.x.run("INSERT INTO sessions (id, created_at) VALUES (?, ?) ON CONFLICT (id) DO NOTHING", [id, Date.now()]);
    const [row] = await this.x.all(`SELECT labels_json, approvals_requested FROM sessions WHERE id = ?${this.lock}`, [id]);
    return { labels: JSON.parse(String(row!.labels_json)), approvalsRequested: Number(row!.approvals_requested) };
  }
  async addLabels(id: string, labels: string[]) {
    const cur = (await this.session(id)).labels;
    const next = [...new Set([...cur, ...labels])].sort();
    await this.x.run("UPDATE sessions SET labels_json = ? WHERE id = ?", [JSON.stringify(next), id]);
  }
  async bumpApprovals(id: string) {
    await this.x.run("UPDATE sessions SET approvals_requested = approvals_requested + 1 WHERE id = ?", [id]);
  }

  /* budgets: lock the rows (sorted, to avoid deadlocks) and return what's used so far */
  async lockBudgets(keys: string[]): Promise<Map<string, number>> {
    const sorted = [...new Set(keys)].sort();
    const out = new Map<string, number>();
    for (const k of sorted) {
      await this.x.run("INSERT INTO budgets (key, used) VALUES (?, 0) ON CONFLICT (key) DO NOTHING", [k]);
      const [row] = await this.x.all(`SELECT used FROM budgets WHERE key = ?${this.lock}`, [k]);
      out.set(k, Number(row?.used ?? 0));
    }
    return out;
  }
  async adjust(key: string, delta: number) {
    await this.x.run("INSERT INTO budgets (key, used) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET used = budgets.used + excluded.used", [key, delta]);
  }

  /* decisions */
  async insertDecision(d: DecisionRow) {
    await this.x.run(`INSERT INTO decisions (${DECISION_COLS.join(",")}) VALUES (${DECISION_COLS.map(() => "?").join(",")})`, DECISION_COLS.map((c) => d[c]));
  }
  async decision(id: string, forUpdate = false): Promise<DecisionRow | undefined> {
    const [r] = await this.x.all(`SELECT * FROM decisions WHERE id = ?${forUpdate ? this.lock : ""}`, [id]);
    return normDecision(r);
  }
  async setStatus(id: string, status: DecisionStatus, approvalsJson?: string) {
    if (approvalsJson !== undefined) await this.x.run("UPDATE decisions SET status = ?, approvals_json = ? WHERE id = ?", [status, approvalsJson, id]);
    else await this.x.run("UPDATE decisions SET status = ? WHERE id = ?", [status, id]);
  }
  async byIdempotencyKey(session: string, tool: string, key: string) {
    const [r] = await this.x.all("SELECT * FROM decisions WHERE session = ? AND tool = ? AND idem_key = ?", [session, tool, key]);
    return normDecision(r);
  }

  /* change sets */
  async insertChangeSet(c: ChangeSetRow) {
    await this.x.run(`INSERT INTO changesets (${CS_COLS.join(",")}) VALUES (${CS_COLS.map(() => "?").join(",")})`, CS_COLS.map((k) => c[k]));
  }
  async changeSet(id: string, forUpdate = false): Promise<ChangeSetRow | undefined> {
    const [r] = await this.x.all(`SELECT * FROM changesets WHERE id = ?${forUpdate ? this.lock : ""}`, [id]);
    return normCs(r);
  }
  async updateChangeSet(id: string, patch: Partial<Omit<ChangeSetRow, "id">>) {
    const keys = Object.keys(patch).filter((k) => (CS_COLS as readonly string[]).includes(k) && k !== "id");
    if (!keys.length) return;
    await this.x.run(`UPDATE changesets SET ${keys.map((k) => `${k} = ?`).join(", ")} WHERE id = ?`, [...keys.map((k) => (patch as Record<string, unknown>)[k]), id]);
  }
  async insertOp(changesetId: string, n: number, decisionId: string) {
    await this.x.run("INSERT INTO changeset_ops (changeset_id, n, decision_id) VALUES (?, ?, ?)", [changesetId, n, decisionId]);
  }
  async ops(changesetId: string): Promise<ChangeSetOpRow[]> {
    return (await this.x.all("SELECT * FROM changeset_ops WHERE changeset_id = ? ORDER BY n", [changesetId])).map((r) => ({ ...(r as ChangeSetOpRow), n: Number(r.n) }));
  }
  async opDecisions(changesetId: string): Promise<DecisionRow[]> {
    return (await this.x.all("SELECT * FROM decisions WHERE id IN (SELECT decision_id FROM changeset_ops WHERE changeset_id = ?)", [changesetId])).map((r) => normDecision(r)!);
  }
  async opByDecision(decisionId: string): Promise<ChangeSetOpRow | undefined> {
    const [r] = await this.x.all("SELECT * FROM changeset_ops WHERE decision_id = ?", [decisionId]);
    return r ? { ...(r as ChangeSetOpRow), n: Number(r.n) } : undefined;
  }
  async updateOp(changesetId: string, n: number, patch: Partial<ChangeSetOpRow>) {
    const keys = Object.keys(patch).filter((k) => OP_PATCHABLE.has(k));
    if (!keys.length) return;
    await this.x.run(`UPDATE changeset_ops SET ${keys.map((k) => `${k} = ?`).join(", ")} WHERE changeset_id = ? AND n = ?`, [...keys.map((k) => (patch as Record<string, unknown>)[k]), changesetId, n]);
  }

  /* settings */
  async setting<T>(key: string, fallback: T): Promise<T> {
    const [r] = await this.x.all("SELECT value FROM settings WHERE key = ?", [key]);
    return r ? (JSON.parse(String(r.value)) as T) : fallback;
  }
  async setSetting(key: string, value: unknown) {
    await this.x.run("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value", [key, JSON.stringify(value)]);
  }

  /* audit: append one link to the hash chain */
  async append(kind: string, decisionId: string | null, data: Record<string, unknown>): Promise<{ seq: number; hash: string }> {
    if (this.pg) await this.x.run("SELECT pg_advisory_xact_lock(7343001)"); // one writer at a time, across all replicas
    const [last] = await this.x.all("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1");
    const prev = last ? String(last.hash) : GENESIS;
    const seq = last ? Number(last.seq) + 1 : 1;
    const ts = Date.now();
    const dataJson = canonicalize(data);
    const hash = auditHash(prev, ts, kind, decisionId, dataJson);
    await this.x.run("INSERT INTO audit (seq, ts, kind, decision_id, data_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?, ?)", [seq, ts, kind, decisionId, dataJson, prev, hash]);
    return { seq, hash };
  }
}

/** Shared read/maintenance API and transaction runner. */
export abstract class Store extends Tx {
  abstract tx<T>(fn: (t: Tx) => Promise<T>): Promise<T>;
  abstract close(): Promise<void>;
  /** Raw SQL access for tests and admin tooling. */
  abstract query(sql: string, params?: unknown[]): Promise<Row[]>;
  readonly dialect: "sqlite" | "postgres";

  constructor(x: Exec, pg: boolean) {
    super(x, pg);
    this.dialect = pg ? "postgres" : "sqlite";
  }

  async decisionsSince(ms: number): Promise<DecisionRow[]> {
    return (await this.x.all("SELECT * FROM decisions WHERE created_at >= ? ORDER BY created_at, id", [ms])).map((r) => normDecision(r)!);
  }
  async pendingApprovals(): Promise<DecisionRow[]> {
    return (await this.x.all("SELECT * FROM decisions WHERE status = 'pending_approval' ORDER BY created_at")).map((r) => normDecision(r)!);
  }
  async auditRows(afterSeq = 0, limit = 1_000_000): Promise<AuditRow[]> {
    return (await this.x.all("SELECT * FROM audit WHERE seq > ? ORDER BY seq LIMIT ?", [afterSeq, limit])).map(normAudit);
  }
  async head(): Promise<{ seq: number; hash: string } | null> {
    const [r] = await this.x.all("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1");
    return r ? { seq: Number(r.seq), hash: String(r.hash) } : null;
  }
  async totalUsed(): Promise<number> {
    const [r] = await this.x.all("SELECT COALESCE(SUM(used), 0) AS u FROM budgets");
    return Number(r!.u);
  }

  /* checkpoints */
  async saveCheckpoint(c: Checkpoint) {
    await this.x.run("INSERT INTO checkpoints (seq, head, ts, signature, public_key) VALUES (?, ?, ?, ?, ?) ON CONFLICT (seq) DO NOTHING", [c.seq, c.head, c.ts, c.signature, c.public_key]);
  }
  async checkpoints(): Promise<Checkpoint[]> {
    return (await this.x.all("SELECT * FROM checkpoints ORDER BY seq")).map((r) => ({ ...(r as Checkpoint), seq: Number(r.seq), ts: Number(r.ts) }));
  }

  /**
   * Recompute every link. Any edited, inserted, reordered or deleted record breaks the chain.
   * If `checkHead` is given, the chain must also contain each checkpointed head at its sequence
   * number, which detects a full rewrite of the chain after a checkpoint was taken (and anchored elsewhere).
   */
  async verify(checkHead?: (seq: number, head: string) => boolean | Promise<boolean>): Promise<VerifyResult> {
    const rows = await this.auditRows();
    let prev = GENESIS;
    let expect = 1;
    const heads = new Map<number, string>();
    for (const r of rows) {
      if (r.seq !== expect) return { ok: false, count: rows.length, head: prev, brokenAt: r.seq, reason: `gap before record ${r.seq}` };
      if (r.prev_hash !== prev) return { ok: false, count: rows.length, head: prev, brokenAt: r.seq, reason: "previous-hash mismatch" };
      if (auditHash(prev, r.ts, r.kind, r.decision_id, r.data_json) !== r.hash) return { ok: false, count: rows.length, head: prev, brokenAt: r.seq, reason: "record was modified" };
      prev = r.hash;
      heads.set(r.seq, r.hash);
      expect++;
    }
    const cps = await this.checkpoints();
    for (const c of cps) {
      const actual = heads.get(c.seq);
      if (actual === undefined) return { ok: false, count: rows.length, head: prev, brokenAt: c.seq, reason: `checkpoint ${c.seq} points past the end of the log (records were deleted)` };
      if (actual !== c.head) return { ok: false, count: rows.length, head: prev, brokenAt: c.seq, reason: `chain does not match signed checkpoint ${c.seq}` };
      if (checkHead && !(await checkHead(c.seq, c.head))) return { ok: false, count: rows.length, head: prev, brokenAt: c.seq, reason: `checkpoint ${c.seq} does not match the externally anchored copy` };
    }
    return { ok: true, count: rows.length, head: rows.length ? prev : null, checkpoints: cps.length };
  }
}

/* ---------------- SQLite ---------------- */

const SQLITE_DDL = `
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, labels_json TEXT NOT NULL DEFAULT '[]', approvals_requested INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS budgets (key TEXT PRIMARY KEY, used REAL NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS decisions (
    id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, session TEXT NOT NULL, principal TEXT NOT NULL, tool TEXT NOT NULL,
    request_json TEXT NOT NULL, args_json TEXT NOT NULL, facts_json TEXT NOT NULL, payload_hash TEXT NOT NULL, verdict TEXT NOT NULL,
    enforced INTEGER NOT NULL, reasons_json TEXT NOT NULL, remedy_json TEXT, reservations_json TEXT NOT NULL, labels_json TEXT NOT NULL,
    status TEXT NOT NULL, policy_hash TEXT NOT NULL, model TEXT, rationale TEXT, approval_json TEXT, approvals_json TEXT NOT NULL DEFAULT '[]',
    expires_at INTEGER, idem_key TEXT, engine_version TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS decisions_created ON decisions(created_at);
  CREATE UNIQUE INDEX IF NOT EXISTS decisions_idem ON decisions(session, tool, idem_key) WHERE idem_key IS NOT NULL;
  CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, decision_id TEXT, data_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS checkpoints (seq INTEGER PRIMARY KEY, head TEXT NOT NULL, ts INTEGER NOT NULL, signature TEXT NOT NULL, public_key TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS changesets (
    id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, template TEXT NOT NULL, session TEXT NOT NULL, principal TEXT NOT NULL, purpose TEXT,
    mandate_json TEXT NOT NULL, status TEXT NOT NULL, summary_json TEXT NOT NULL DEFAULT '[]', violations_json TEXT NOT NULL DEFAULT '[]',
    approvals_json TEXT NOT NULL DEFAULT '[]', expires_at INTEGER NOT NULL, submitted_at INTEGER, finished_at INTEGER, policy_hash TEXT NOT NULL,
    receipt_json TEXT, error TEXT
  );
  CREATE TABLE IF NOT EXISTS changeset_ops (
    changeset_id TEXT NOT NULL, n INTEGER NOT NULL, decision_id TEXT NOT NULL UNIQUE, result_json TEXT, executed_args_hash TEXT,
    comp_status TEXT, comp_result_json TEXT, comp_error TEXT, PRIMARY KEY (changeset_id, n)
  );
`;

export class SqliteStore extends Store {
  private readonly db: DatabaseSync;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(path: string) {
    const db = new DatabaseSync(path);
    db.exec(SQLITE_DDL);
    const exec: Exec = {
      all: async (sql, params = []) => db.prepare(sql).all(...(params as (string | number | null)[])) as Row[],
      run: async (sql, params = []) => {
        db.prepare(sql).run(...(params as (string | number | null)[]));
      },
    };
    super(exec, false);
    this.db = db;
  }

  /** SQLite has one connection, so transactions are serialised with a promise queue. */
  tx<T>(fn: (t: Tx) => Promise<T>): Promise<T> {
    const run = async () => {
      this.db.exec("BEGIN IMMEDIATE");
      try {
        const out = await fn(this);
        this.db.exec("COMMIT");
        return out;
      } catch (e) {
        this.db.exec("ROLLBACK");
        throw e;
      }
    };
    const p = this.queue.then(run, run);
    this.queue = p.catch(() => undefined);
    return p;
  }
  async query(sql: string, params: unknown[] = []) {
    return this.x.all(sql, params);
  }
  async close() {
    this.db.close();
  }
}

/* ---------------- Postgres ---------------- */

const PG_TABLES = ["sessions", "budgets", "decisions", "audit", "checkpoints", "settings", "changesets", "changeset_ops"];

const PG_DDL = (s: string) => `
  CREATE SCHEMA IF NOT EXISTS ${s};
  CREATE TABLE IF NOT EXISTS ${s}.sessions (id TEXT PRIMARY KEY, labels_json TEXT NOT NULL DEFAULT '[]', approvals_requested INTEGER NOT NULL DEFAULT 0, created_at BIGINT NOT NULL);
  CREATE TABLE IF NOT EXISTS ${s}.budgets (key TEXT PRIMARY KEY, used DOUBLE PRECISION NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS ${s}.decisions (
    id TEXT PRIMARY KEY, created_at BIGINT NOT NULL, session TEXT NOT NULL, principal TEXT NOT NULL, tool TEXT NOT NULL,
    request_json TEXT NOT NULL, args_json TEXT NOT NULL, facts_json TEXT NOT NULL, payload_hash TEXT NOT NULL, verdict TEXT NOT NULL,
    enforced INTEGER NOT NULL, reasons_json TEXT NOT NULL, remedy_json TEXT, reservations_json TEXT NOT NULL, labels_json TEXT NOT NULL,
    status TEXT NOT NULL, policy_hash TEXT NOT NULL, model TEXT, rationale TEXT, approval_json TEXT, approvals_json TEXT NOT NULL DEFAULT '[]',
    expires_at BIGINT, idem_key TEXT, engine_version TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS decisions_created ON ${s}.decisions(created_at);
  CREATE UNIQUE INDEX IF NOT EXISTS decisions_idem ON ${s}.decisions(session, tool, idem_key) WHERE idem_key IS NOT NULL;
  CREATE TABLE IF NOT EXISTS ${s}.audit (seq BIGINT PRIMARY KEY, ts BIGINT NOT NULL, kind TEXT NOT NULL, decision_id TEXT, data_json TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS ${s}.checkpoints (seq BIGINT PRIMARY KEY, head TEXT NOT NULL, ts BIGINT NOT NULL, signature TEXT NOT NULL, public_key TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS ${s}.settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS ${s}.changesets (
    id TEXT PRIMARY KEY, created_at BIGINT NOT NULL, template TEXT NOT NULL, session TEXT NOT NULL, principal TEXT NOT NULL, purpose TEXT,
    mandate_json TEXT NOT NULL, status TEXT NOT NULL, summary_json TEXT NOT NULL DEFAULT '[]', violations_json TEXT NOT NULL DEFAULT '[]',
    approvals_json TEXT NOT NULL DEFAULT '[]', expires_at BIGINT NOT NULL, submitted_at BIGINT, finished_at BIGINT, policy_hash TEXT NOT NULL,
    receipt_json TEXT, error TEXT
  );
  CREATE TABLE IF NOT EXISTS ${s}.changeset_ops (
    changeset_id TEXT NOT NULL, n INTEGER NOT NULL, decision_id TEXT NOT NULL UNIQUE, result_json TEXT, executed_args_hash TEXT,
    comp_status TEXT, comp_result_json TEXT, comp_error TEXT, PRIMARY KEY (changeset_id, n)
  );
`;

const TABLE_RE = new RegExp(`\\b(FROM|INTO|UPDATE|JOIN)\\s+(${PG_TABLES.join("|")})\\b`, "g");

/** "?" -> "$n", and table names -> schema-qualified names (no reliance on search_path, which connection poolers don't preserve). */
const toPg = (sql: string, schema: string) => {
  let i = 0;
  return sql.replace(/\?/g, () => `$${++i}`).replace(TABLE_RE, `$1 ${schema}.$2`);
};

type PgPool = import("pg").Pool;
type PgClient = import("pg").PoolClient;

export class PostgresStore extends Store {
  private constructor(
    private readonly pool: PgPool,
    private readonly schema: string,
  ) {
    super(PostgresStore.execFor(pool, schema), true);
  }

  private static execFor(q: PgPool | PgClient, schema: string): Exec {
    return {
      all: async (sql, params = []) => (await q.query(toPg(sql, schema), params)).rows,
      run: async (sql, params = []) => {
        await q.query(toPg(sql, schema), params);
      },
    };
  }

  static async connect(url: string, schema = "countersign"): Promise<PostgresStore> {
    if (!/^[a-z_][a-z0-9_]{0,62}$/.test(schema)) throw new Error("invalid schema name");
    const pg = await import("pg");
    pg.default.types.setTypeParser(20, (v: string) => Number(v)); // BIGINT -> number (ms timestamps, seq)
    const pool = new pg.default.Pool({ connectionString: url, max: 10 });
    await pool.query(PG_DDL(schema));
    return new PostgresStore(pool, schema);
  }

  async tx<T>(fn: (t: Tx) => Promise<T>): Promise<T> {
    const c = await this.pool.connect();
    try {
      await c.query("BEGIN");
      const out = await fn(new Tx(PostgresStore.execFor(c, this.schema), true));
      await c.query("COMMIT");
      return out;
    } catch (e) {
      await c.query("ROLLBACK").catch(() => {});
      throw e;
    } finally {
      c.release();
    }
  }

  async query(sql: string, params: unknown[] = []) {
    return this.x.all(sql, params);
  }

  async close() {
    await this.pool.end();
  }

  /** Test helper: remove this store's schema and everything in it. */
  async dropSchema() {
    await this.pool.query(`DROP SCHEMA IF EXISTS ${this.schema} CASCADE`);
  }
}

export async function openStore(db: string): Promise<Store> {
  if (/^postgres(ql)?:\/\//.test(db)) {
    const u = new URL(db);
    const schema = u.searchParams.get("schema") ?? "countersign";
    u.searchParams.delete("schema");
    return PostgresStore.connect(u.toString(), schema);
  }
  return new SqliteStore(db);
}
