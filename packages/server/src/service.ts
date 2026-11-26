import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  ENGINE_VERSION,
  budgetKeysFor,
  canonicalize,
  checkOperation,
  compensationFor,
  decide,
  evaluate,
  evaluateChangeSet,
  newSession,
  resolveMandate,
  resolveRefs,
  type CompiledPolicy,
  type CompiledTemplate,
  type Decision,
  type Metric,
  type Remedy,
  type StagedOp,
  type Violation,
} from "@countersign/core";
import { renderCall, type HttpCall, type ServerConfig } from "./config";
import { sha256 } from "./config";
import { openStore, type ChangeSetOpRow, type ChangeSetRow, type ChangeSetStatus, type DecisionRow, type Store, type Tx } from "./store";
import { signReceipt, type Receipt, type ReceiptBody } from "./receipt";
import { checkpointMessage, Signer, verifySignature } from "./signer";

export type DecideRequest = {
  session: string;
  principal: string;
  tool: string;
  args: Record<string, unknown>;
  /** Optional: which model proposed the call (recorded for auditors). */
  model?: string;
  /** Optional: the agent's own explanation. Shown to approvers as UNVERIFIED, never used to decide. */
  rationale?: string;
  /** Optional: makes retries safe. The same key in the same session and tool returns the original decision. */
  idempotency_key?: string;
};

export type DecideResponse = {
  decision_id: string;
  verdict: Decision["verdict"];
  enforced: boolean;
  status: DecisionRow["status"];
  reasons: string[];
  remedy?: Remedy;
  args: Record<string, unknown>;
  payload_hash: string;
  /** Present when the call may execute now. Bound to this decision and payload. */
  token?: string;
  executor: "server" | "client";
  approval?: { url: string; approvers: number; confirm_field?: string; expires_at: number };
};

export type Approval = { approver: string; at: number; typed?: string };

/** Hooks that turn a decision into a staged change set operation, inside the same transaction. */
type StageHook = {
  changesetId: string;
  expiresAt: number;
  begin(t: Tx): Promise<void>;
  membership(tool: string): { message: string; remedy?: string } | null;
  rules(args: Record<string, unknown>, facts: Record<string, unknown>): { message: string; remedy?: string } | null;
  after(t: Tx, row: DecisionRow): Promise<void>;
};

export type OpenChangeSetRequest = { template: string; session: string; principal: string; purpose?: string; limits?: Record<string, number> };
export type StageRequest = { tool: string; args: Record<string, unknown>; model?: string; rationale?: string; idempotency_key?: string };

export type ChangeSetOpView = {
  n: number;
  tool: string;
  status: DecisionRow["status"];
  args: Record<string, unknown>;
  reasons: string[];
  remedy?: Remedy;
  payload_hash: string;
  result?: unknown;
  compensation?: { status: string; error?: string | null };
};

export type ChangeSetView = {
  id: string;
  template: string;
  status: ChangeSetStatus;
  purpose: string | null;
  principal: string;
  mandate: Record<string, number>;
  expires_at: number;
  /** Live preview while open; frozen at submission. */
  summary: Metric[];
  violations: Violation[];
  /** Operations that were rejected when staged (forbidden, over a limit, failed a rule). */
  exceptions: ChangeSetOpView[];
  ops: ChangeSetOpView[];
  order: number[];
  approvals: { approver: string; at: number }[];
  approvers_needed: number;
  confirm?: { label: string; money: boolean };
  currency?: string;
  review_url?: string;
  receipt_available: boolean;
  error: string | null;
  /** Always true until commit starts: nothing in a change set touches production before approval. */
  production_writes: number;
};

export type StageResponse = {
  changeset: string;
  op: number;
  ref: string;
  status: "staged" | "blocked";
  decision_id: string;
  reasons: string[];
  remedy?: Remedy;
  args: Record<string, unknown>;
  note: string;
  preview: { summary: Metric[]; violations: Violation[] };
};

const OPEN_STATES: ChangeSetStatus[] = ["open", "invalid"];
const LIVE_STATES: ChangeSetStatus[] = ["open", "invalid", "awaiting_review"];
type CsSummary = { metrics: Metric[]; set_hash: string | null; order: number[] };

/** Emitted after commits, for Slack, the control-plane sync and any other listeners. */
export type ServiceEvent =
  | { type: "approval_requested"; row: DecisionRow; url: string }
  | { type: "decided"; row: DecisionRow }
  | { type: "changeset_review"; id: string; url: string }
  | { type: "changeset_finished"; id: string; status: ChangeSetStatus }
  | { type: "audit"; seq: number };

/** A change set operation's preconditions no longer hold just before it would run. Nothing was sent. */
class PreconditionError extends Error {}

export class CountersignError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export type ServiceOptions = {
  config: ServerConfig;
  policy: CompiledPolicy;
  policyHash: string;
  hmacKey: string;
  store: Store;
  signer?: Signer;
  serverName?: string;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
  now?: () => number;
};

const clean = (s: unknown, max = 200) => (typeof s === "string" ? s.slice(0, max) : undefined);

export class Countersign {
  readonly store: Store;
  readonly events = new EventEmitter();
  readonly serverName: string;
  private policy: CompiledPolicy;
  private policyHash: string;
  private readonly fetch: typeof fetch;
  private readonly now: () => number;
  private readonly commits = new Map<string, Promise<void>>();

  private constructor(private opts: ServiceOptions) {
    this.store = opts.store;
    this.policy = opts.policy;
    this.policyHash = opts.policyHash;
    this.fetch = opts.fetchImpl ?? fetch;
    this.now = opts.now ?? Date.now;
    this.serverName = opts.serverName ?? "default";
  }

  /** Create the service. `config.server.db` may be a file path, ":memory:", or a postgres:// URL. */
  static async create(opts: Omit<ServiceOptions, "store"> & { store?: Store }): Promise<Countersign> {
    const store = opts.store ?? (await openStore(opts.config.server.db));
    const cs = new Countersign({ ...opts, store });
    await cs.audit("server_start", null, { policy_hash: cs.policyHash, engine_version: ENGINE_VERSION });
    return cs;
  }

  private async audit(kind: string, decisionId: string | null, data: Record<string, unknown>, t?: Tx) {
    const r = t ? await t.append(kind, decisionId, data) : await this.store.tx((x) => x.append(kind, decisionId, data));
    this.events.emit("event", { type: "audit", seq: r.seq } satisfies ServiceEvent);
    return r;
  }

  /* ---------- tokens ---------- */
  private mac(s: string) {
    return createHmac("sha256", this.opts.hmacKey).update(s).digest("base64url");
  }
  private checkMac(s: string, given: string) {
    const a = Buffer.from(this.mac(s));
    const b = Buffer.from(given);
    return a.length === b.length && timingSafeEqual(a, b);
  }
  execToken(row: Pick<DecisionRow, "id" | "payload_hash">) {
    return this.mac(`exec.${row.id}.${row.payload_hash}`);
  }
  approvalKey(id: string) {
    return this.mac(`approve.${id}`);
  }
  checkApprovalKey(id: string, k: string) {
    return this.checkMac(`approve.${id}`, k);
  }
  approvalUrl(id: string) {
    const base = this.opts.config.server.public_url ?? `http://${this.opts.config.server.host}:${this.opts.config.server.port}`;
    return `${base.replace(/\/$/, "")}/approve/${id}?k=${this.approvalKey(id)}`;
  }
  /** Short, salted session hash for metadata sent off-box. */
  sessionHash(session: string) {
    return sha256(`${this.opts.hmacKey}:${session}`).slice(0, 16);
  }

  /* ---------- admin ---------- */
  async mode(): Promise<"enforce" | "shadow"> {
    return this.store.setting("mode", this.opts.config.server.mode);
  }
  async setMode(mode: "enforce" | "shadow", actor: string) {
    await this.store.tx(async (t) => {
      await t.setSetting("mode", mode);
      await this.audit("mode_changed", null, { mode, actor }, t);
    });
  }
  async killSwitch(): Promise<{ all: boolean; tools: string[] }> {
    return this.store.setting("kill", { all: false, tools: [] as string[] });
  }
  async setKillSwitch(k: { all: boolean; tools: string[] }, actor: string) {
    await this.store.tx(async (t) => {
      await t.setSetting("kill", k);
      await this.audit("kill_switch", null, { ...k, actor }, t);
    });
  }
  async reloadPolicy(policy: CompiledPolicy, hash: string, actor: string) {
    this.policy = policy;
    this.policyHash = hash;
    await this.audit("policy_loaded", null, { policy_hash: hash, actor, engine_version: ENGINE_VERSION });
  }

  /* ---------- signed checkpoints ---------- */
  /** Sign the current chain head. Called on a timer by `serve`, and on demand. */
  async checkpoint() {
    const signer = this.opts.signer;
    if (!signer) return null;
    const head = await this.store.head();
    if (!head) return null;
    const last = (await this.store.checkpoints()).at(-1);
    if (last && last.seq === head.seq) return last;
    const ts = this.now();
    const cp = { seq: head.seq, head: head.hash, ts, public_key: signer.publicKeyRaw, signature: signer.sign(checkpointMessage(this.serverName, head.seq, head.hash, ts)) };
    await this.store.tx(async () => this.store.saveCheckpoint(cp));
    return cp;
  }

  /** Verify the chain, every checkpoint's signature, and optionally an external anchor. */
  async verify(anchor?: (seq: number, head: string) => Promise<boolean>) {
    const cps = await this.store.checkpoints();
    for (const c of cps) {
      if (!verifySignature(c.public_key, checkpointMessage(this.serverName, c.seq, c.head, c.ts), c.signature)) {
        return { ok: false, count: 0, head: null, brokenAt: c.seq, reason: `checkpoint ${c.seq} has an invalid signature` };
      }
      if (this.opts.signer && c.public_key !== this.opts.signer.publicKeyRaw) {
        return { ok: false, count: 0, head: null, brokenAt: c.seq, reason: `checkpoint ${c.seq} was signed by an unknown key` };
      }
    }
    return this.store.verify(anchor);
  }

  /* ---------- facts: trusted lookups declared by the policy ---------- */
  private async resolveFacts(req: DecideRequest): Promise<Record<string, unknown>> {
    const decls = this.policy._facts.get(req.tool);
    const rule = this.policy.tools[req.tool];
    if (!decls || !rule?.facts) return {};
    const facts: Record<string, unknown> = {};
    for (const [name, withExprs] of decls) {
      const decl = rule.facts[name]!;
      const resolver = this.opts.config.resolvers[decl.resolver];
      if (!resolver) throw new CountersignError(500, `resolver ${decl.resolver} is not configured`);
      const params: Record<string, unknown> = {};
      for (const [k, c] of withExprs) params[k] = evaluate(c, { args: req.args, principal: req.principal, session: req.session });
      facts[name] = await this.http(resolver, params, undefined);
    }
    return facts;
  }

  private async http(call: HttpCall, params: Record<string, unknown>, body: unknown): Promise<unknown> {
    const r = renderCall(call, params, this.opts.env);
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), r.timeout);
    try {
      const res = await this.fetch(r.url, {
        method: r.method,
        headers: { "content-type": "application/json", ...r.headers },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: ctrl.signal,
        redirect: "error",
      });
      const text = await res.text();
      let data: unknown = text;
      try {
        data = JSON.parse(text);
      } catch {
        /* keep text */
      }
      if (!res.ok) throw new CountersignError(502, `upstream ${res.status}: ${text.slice(0, 200)}`);
      return data;
    } finally {
      clearTimeout(t);
    }
  }

  /* ---------- decide ---------- */
  async decide(req: DecideRequest): Promise<DecideResponse> {
    const row = await this.decideInternal(req);
    return this.view(row, row.status === "ready");
  }

  private async decideInternal(req: DecideRequest, stage?: StageHook): Promise<DecisionRow> {
    if (req.idempotency_key) {
      const prior = await this.store.byIdempotencyKey(req.session, req.tool, req.idempotency_key);
      if (prior) {
        if (prior.request_json !== canonicalize(req.args)) throw new CountersignError(409, "idempotency key was already used with different arguments");
        return prior;
      }
    }
    const rule = this.policy.tools[req.tool];
    let facts: Record<string, unknown> = {};
    let factsError: string | null = null;
    try {
      facts = await this.resolveFacts(req);
    } catch (e) {
      factsError = e instanceof Error ? e.message : String(e);
    }
    const kill = await this.killSwitch();
    // Shadow mode never applies to change sets: staging is already non-destructive.
    const shadow = !stage && (await this.mode()) === "shadow";

    // Read state, decide, reserve and record inside one transaction (row-locked on Postgres).
    const row = await this.store.tx(async (t) => {
      const nowMs = this.now();
      if (stage) await stage.begin(t);
      const ctx = { principal: req.principal, session: req.session, facts, now: () => new Date(nowMs), killSwitch: kill, inChangeSet: Boolean(stage) };
      const sess = await t.session(req.session);
      const spent = await t.lockBudgets(budgetKeysFor(this.policy, req, ctx));

      const blockWith = (reason: string, remedy: Remedy): Decision => ({
        verdict: "block",
        reasons: [reason],
        args: req.args,
        overrides: {},
        reservations: [],
        labels: sess.labels,
        sink: rule?.sink ?? "third_party",
        remedy,
      });
      const membership = stage?.membership(req.tool);
      let d: Decision = membership
        ? blockWith(membership.message, { action: "stop", message: membership.remedy ?? membership.message })
        : factsError
        ? {
            verdict: "block",
            reasons: [`could not load facts: ${factsError}`],
            args: req.args,
            overrides: {},
            reservations: [],
            labels: sess.labels,
            sink: rule?.sink ?? "third_party",
            remedy: { action: "retry_later", message: "The data needed to check this action is unavailable. Try again later." },
          }
        : decide(this.policy, req, { labels: new Set(sess.labels), spent, approvalsRequested: sess.approvalsRequested }, ctx);
      if (stage && d.verdict !== "block") {
        const c = stage.rules(d.args, facts);
        if (c) d = blockWith(c.message, { action: c.remedy ? "reduce" : "stop", message: c.remedy ?? c.message });
      }

      const effective = shadow && d.verdict !== "allow" && d.verdict !== "override" ? "allow" : d.verdict;
      const id = randomUUID();
      const payloadHash = sha256(canonicalize({ tool: req.tool, args: d.args, session: req.session, principal: req.principal, policy: this.policyHash }));
      const status: DecisionRow["status"] = effective === "block" ? "blocked" : stage ? "staged" : effective === "approve" ? "pending_approval" : "ready";

      // Reserve budgets now, so parallel calls (on any replica) can't each see the same remaining budget.
      if (status !== "blocked") for (const r of d.reservations) await t.adjust(r.key, r.amount);
      if (status === "pending_approval") await t.bumpApprovals(req.session);

      const row: DecisionRow = {
        id,
        created_at: nowMs,
        session: req.session,
        principal: req.principal,
        tool: req.tool,
        request_json: canonicalize(req.args),
        args_json: canonicalize(d.args),
        facts_json: canonicalize(facts),
        payload_hash: payloadHash,
        verdict: d.verdict,
        enforced: shadow ? 0 : 1,
        reasons_json: JSON.stringify(d.reasons),
        remedy_json: d.remedy ? JSON.stringify(d.remedy) : null,
        reservations_json: JSON.stringify(status === "blocked" ? [] : d.reservations),
        labels_json: JSON.stringify(d.labels),
        status,
        policy_hash: this.policyHash,
        model: clean(req.model) ?? null,
        rationale: clean(req.rationale, 1000) ?? null,
        approval_json: d.approval ? JSON.stringify(d.approval) : null,
        approvals_json: "[]",
        expires_at: status === "pending_approval" ? nowMs + this.opts.config.server.approval_ttl_minutes * 60_000 : status === "staged" ? stage!.expiresAt : null,
        idem_key: clean(req.idempotency_key) ?? null,
        engine_version: ENGINE_VERSION,
      };
      await t.insertDecision(row);
      await this.audit(
        "decision",
        id,
        {
          tool: req.tool,
          session: req.session,
          principal: req.principal,
          verdict: d.verdict,
          status,
          enforced: !shadow,
          reasons: d.reasons,
          payload_hash: payloadHash,
          policy_hash: this.policyHash,
          engine_version: ENGINE_VERSION,
          model: row.model,
          ...(stage ? { changeset: stage.changesetId } : {}),
        },
        t,
      );
      if (stage) await stage.after(t, row);
      return row;
    });

    this.events.emit("event", { type: "decided", row } satisfies ServiceEvent);
    if (row.status === "pending_approval") this.events.emit("event", { type: "approval_requested", row, url: this.approvalUrl(row.id) } satisfies ServiceEvent);
    return row;
  }

  private executor(tool: string): "server" | "client" {
    return this.opts.config.execute[tool] ? "server" : "client";
  }

  view(row: DecisionRow, withToken: boolean): DecideResponse {
    const approval = row.approval_json ? (JSON.parse(row.approval_json) as { approvers: number; confirmField?: string }) : undefined;
    return {
      decision_id: row.id,
      verdict: row.verdict as Decision["verdict"],
      enforced: row.enforced === 1,
      status: row.status,
      reasons: JSON.parse(row.reasons_json),
      remedy: row.remedy_json ? JSON.parse(row.remedy_json) : undefined,
      args: JSON.parse(row.args_json),
      payload_hash: row.payload_hash,
      token: withToken && row.status === "ready" ? this.execToken(row) : undefined,
      executor: this.executor(row.tool),
      approval:
        approval && row.status === "pending_approval"
          ? { url: this.approvalUrl(row.id), approvers: approval.approvers, confirm_field: approval.confirmField, expires_at: row.expires_at! }
          : undefined,
    };
  }

  /** Current state of a decision (agents poll this while waiting for approval). */
  async get(id: string): Promise<DecideResponse> {
    await this.expireIfNeeded(id);
    return this.view(await this.mustGet(this.store, id), true);
  }

  async row(id: string) {
    return this.store.decision(id);
  }

  private async mustGet(t: Tx, id: string, forUpdate = false): Promise<DecisionRow> {
    const row = await t.decision(id, forUpdate);
    if (!row) throw new CountersignError(404, "unknown decision");
    return row;
  }

  private async expireIfNeeded(id: string) {
    const row = await this.mustGet(this.store, id);
    if (row.status !== "pending_approval" || !row.expires_at || this.now() <= row.expires_at) return;
    await this.store.tx(async (t) => {
      const cur = await this.mustGet(t, id, true);
      if (cur.status !== "pending_approval") return;
      await this.release(t, cur);
      await t.setStatus(id, "expired");
      await this.audit("approval_expired", id, { payload_hash: cur.payload_hash }, t);
    });
  }

  private async release(t: Tx, row: DecisionRow) {
    for (const r of JSON.parse(row.reservations_json) as { key: string; amount: number }[]) await t.adjust(r.key, -r.amount);
  }

  private checkToken(row: DecisionRow, token: string) {
    if (!token || !this.checkMac(`exec.${row.id}.${row.payload_hash}`, token)) throw new CountersignError(403, "invalid execution token");
    if (row.status !== "ready") throw new CountersignError(409, `decision is ${row.status}, not ready`);
  }

  /* ---------- approvals ---------- */
  async approve(id: string, approver: string, typed: string | undefined): Promise<DecideResponse> {
    await this.expireIfNeeded(id);
    const row = await this.store.tx(async (t) => {
      const cur = await this.mustGet(t, id, true);
      if (cur.status !== "pending_approval") throw new CountersignError(409, `decision is ${cur.status}`);
      const who = approver.trim().toLowerCase();
      if (!who) throw new CountersignError(400, "approver is required");
      // Maker-checker: whoever asked can never approve their own request.
      if (who === cur.principal.trim().toLowerCase()) throw new CountersignError(403, "the requester cannot approve their own action");
      const approvals = JSON.parse(cur.approvals_json) as Approval[];
      if (approvals.some((a) => a.approver === who)) throw new CountersignError(409, "this person has already approved");
      const req = JSON.parse(cur.approval_json!) as { approvers: number; confirmField?: string; confirmValue?: unknown; confirmIsMoney?: boolean };
      if (req.confirmField !== undefined) {
        const want = String(req.confirmValue);
        const got = String(typed ?? "").replace(/[\s,$₹€£]/g, "");
        const n = Number(got);
        const eq = req.confirmIsMoney
          ? // Money is stored in minor units; approvers type the normal amount ("120.00"), which must match to the cent.
            /^\d+(\.\d{1,2})?$/.test(got) && Math.round(n * 100) === Number(want)
          : got === want || (got !== "" && Number.isFinite(n) && n === Number(want));
        if (!eq) throw new CountersignError(400, `type the exact ${req.confirmField} to approve`);
      }
      approvals.push({ approver: who, at: this.now(), typed });
      const done = approvals.length >= req.approvers;
      await t.setStatus(id, done ? "ready" : "pending_approval", JSON.stringify(approvals));
      await this.audit("approval", id, { approver: who, payload_hash: cur.payload_hash, complete: done }, t);
      return (await t.decision(id))!;
    });
    this.events.emit("event", { type: "decided", row } satisfies ServiceEvent);
    return this.view(row, false);
  }

  async deny(id: string, approver: string, reason?: string): Promise<DecideResponse> {
    const row = await this.store.tx(async (t) => {
      const cur = await this.mustGet(t, id, true);
      if (cur.status !== "pending_approval") throw new CountersignError(409, `decision is ${cur.status}`);
      await this.release(t, cur);
      await t.setStatus(id, "denied");
      await this.audit("denial", id, { approver: approver.trim().toLowerCase(), reason: clean(reason) ?? null, payload_hash: cur.payload_hash }, t);
      return (await t.decision(id))!;
    });
    this.events.emit("event", { type: "decided", row } satisfies ServiceEvent);
    return this.view(row, false);
  }

  /* ---------- execution ---------- */
  /** For tools the agent runs itself: report the outcome so budgets and labels are finalised. */
  async commit(id: string, token: string, ok: boolean): Promise<DecideResponse> {
    const row = await this.store.tx(async (t) => {
      const cur = await this.mustGet(t, id, true);
      this.checkToken(cur, token);
      if (ok) {
        await t.addLabels(cur.session, JSON.parse(cur.labels_json));
        await t.setStatus(id, "executed");
      } else {
        await this.release(t, cur);
        await t.setStatus(id, "released");
      }
      await this.audit(ok ? "executed" : "released", id, { payload_hash: cur.payload_hash, executor: "client" }, t);
      return (await t.decision(id))!;
    });
    return this.view(row, false);
  }

  /**
   * Credential broker: the server performs the call itself with the exact approved bytes and
   * secrets the agent never holds. The agent cannot change the payload after approval.
   */
  async execute(id: string, token: string): Promise<{ decision: DecideResponse; result: unknown }> {
    const pre = await this.mustGet(this.store, id);
    if (!this.opts.config.execute[pre.tool]) throw new CountersignError(400, "this tool is executed by the client; use commit");
    if (await this.store.opByDecision(id)) throw new CountersignError(409, "this decision belongs to a change set and runs when the set is committed");
    const row = await this.claim(id, (cur) => this.checkToken(cur, token));
    const result = await this.perform(row, JSON.parse(row.args_json) as Record<string, unknown>);
    return { decision: this.view((await this.store.decision(id))!, false), result };
  }

  /** Claim a ready decision atomically so it can only run once, and write the audit record BEFORE anything leaves. */
  private async claim(id: string, check: (row: DecisionRow) => void): Promise<DecisionRow> {
    return this.store.tx(async (t) => {
      const cur = await this.mustGet(t, id, true);
      check(cur);
      if (cur.status !== "ready") throw new CountersignError(409, `decision is ${cur.status}, not ready`);
      await t.setStatus(id, "executed");
      await this.audit("execution_started", id, { payload_hash: cur.payload_hash, executor: "server" }, t);
      return cur;
    });
  }

  /**
   * Run a claimed decision through the credential broker. The decision id is sent as the
   * Idempotency-Key, so an upstream that supports it never applies the same call twice.
   */
  private async perform(row: DecisionRow, args: Record<string, unknown>, extra: Record<string, unknown> = {}): Promise<unknown> {
    const call = this.opts.config.execute[row.tool]!;
    const id = row.id;
    try {
      const result = await this.http({ ...call, headers: { "Idempotency-Key": id, ...call.headers } }, args, call.method === "GET" ? undefined : args);
      await this.store.tx(async (t) => {
        await t.addLabels(row.session, JSON.parse(row.labels_json));
        await this.audit("executed", id, { payload_hash: row.payload_hash, executor: "server", ...extra }, t);
      });
      return result;
    } catch (e) {
      // A timeout means we don't know whether the upstream acted. Never release or retry blindly:
      // keep the reservation and mark the outcome unknown until someone reconciles it.
      const unknown = e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError");
      await this.store.tx(async (t) => {
        if (unknown) {
          await t.setStatus(id, "execution_unknown");
          await this.audit("execution_unknown", id, { payload_hash: row.payload_hash }, t);
        } else {
          await this.release(t, row);
          await t.setStatus(id, "released");
          await this.audit("execution_failed", id, { payload_hash: row.payload_hash, error: e instanceof Error ? e.message.slice(0, 200) : "error" }, t);
        }
      });
      if (unknown) throw new CountersignError(504, "upstream timed out; outcome unknown and held for reconciliation");
      throw e instanceof CountersignError ? e : new CountersignError(502, "upstream call failed");
    }
  }

  /* =====================================================================================
   * Change sets: stage writes, check the whole set, one review, ordered commit with
   * compensation, and a signed receipt of what actually happened.
   * ===================================================================================== */

  private template(name: string): CompiledTemplate {
    const t = this.policy._changesets.get(name);
    if (!t) throw new CountersignError(404, `unknown change set template ${name}`);
    return t;
  }

  changeSetKey(id: string) {
    return this.mac(`changeset.${id}`);
  }
  checkChangeSetKey(id: string, k: string) {
    return this.checkMac(`changeset.${id}`, k);
  }
  changeSetUrl(id: string) {
    const base = this.opts.config.server.public_url ?? `http://${this.opts.config.server.host}:${this.opts.config.server.port}`;
    return `${base.replace(/\/$/, "")}/changesets/${id}?k=${this.changeSetKey(id)}`;
  }

  private async mustCs(t: Tx, id: string, forUpdate = false): Promise<ChangeSetRow> {
    const cs = await t.changeSet(id, forUpdate);
    if (!cs) throw new CountersignError(404, "unknown change set");
    return cs;
  }

  async openChangeSet(req: OpenChangeSetRequest): Promise<ChangeSetView> {
    const t = this.template(req.template);
    // Countersign runs every write itself (credential broker), so the agent never holds write credentials.
    const missing = [...t.operations, ...Object.values(t.compensate).map((c) => c.tool)].filter((tool) => !this.opts.config.execute[tool]);
    if (missing.length) throw new CountersignError(400, `change sets need Countersign to run every write; add execute: config for ${missing.join(", ")}`);
    let mandate: Record<string, number>;
    try {
      mandate = resolveMandate(t, req.limits ?? {});
    } catch (e) {
      throw new CountersignError(400, e instanceof Error ? e.message : "invalid limits");
    }
    const now = this.now();
    const row: ChangeSetRow = {
      id: randomUUID(),
      created_at: now,
      template: t.name,
      session: req.session,
      principal: req.principal,
      purpose: clean(req.purpose, 500) ?? null,
      mandate_json: canonicalize(mandate),
      status: "open",
      summary_json: JSON.stringify({ metrics: [], set_hash: null, order: [] } satisfies CsSummary),
      violations_json: "[]",
      approvals_json: "[]",
      expires_at: now + t.ttl_minutes * 60_000,
      submitted_at: null,
      finished_at: null,
      policy_hash: this.policyHash,
      receipt_json: null,
      error: null,
    };
    await this.store.tx(async (x) => {
      await x.insertChangeSet(row);
      await this.audit("changeset_opened", null, { changeset: row.id, template: t.name, principal: row.principal, session: row.session, mandate, policy_hash: this.policyHash }, x);
    });
    return this.changeSetView(row.id);
  }

  /** Staged operations as the evaluator sees them. */
  private stagedOps(decisions: DecisionRow[], ops: ChangeSetOpRow[]): StagedOp[] {
    const byId = new Map(decisions.map((d) => [d.id, d]));
    return ops
      .map((o) => ({ o, d: byId.get(o.decision_id)! }))
      .filter(({ d }) => d && d.status === "staged")
      .map(({ o, d }) => ({ n: o.n, tool: d.tool, args: JSON.parse(d.args_json), facts: JSON.parse(d.facts_json) }));
  }

  async stage(id: string, req: StageRequest): Promise<StageResponse> {
    await this.expireChangeSetIfNeeded(id);
    const cs = await this.mustCs(this.store, id);
    const t = this.template(cs.template);
    const mandate = JSON.parse(cs.mandate_json) as Record<string, number>;
    let assigned = 0;
    const hook: StageHook = {
      changesetId: id,
      expiresAt: cs.expires_at,
      begin: async (x) => {
        const cur = await this.mustCs(x, id, true);
        if (!OPEN_STATES.includes(cur.status)) throw new CountersignError(409, `change set is ${cur.status}; nothing more can be staged`);
        const ops = await x.ops(id);
        if (ops.length >= t.max_ops) throw new CountersignError(409, `change set already has ${t.max_ops} operations`);
        assigned = ops.length + 1;
        if (cur.status === "invalid") await x.updateChangeSet(id, { status: "open", violations_json: "[]" });
      },
      membership: (tool) => (t.forbidden.includes(tool) || !t.operations.includes(tool) ? checkOperation(t, { tool, args: {}, facts: {} }, mandate) : null),
      rules: (args, facts) => checkOperation(t, { tool: req.tool, args, facts }, mandate),
      after: async (x, row) => {
        await x.insertOp(id, assigned, row.id);
      },
    };
    const row = await this.decideInternal(
      { session: cs.session, principal: cs.principal, tool: req.tool, args: req.args, model: req.model, rationale: req.rationale, idempotency_key: req.idempotency_key },
      hook,
    );
    const op = await this.store.opByDecision(row.id);
    if (!op) throw new CountersignError(409, "that idempotency key belongs to a call outside this change set");
    const preview = await this.preview(id);
    return {
      changeset: id,
      op: op.n,
      ref: `$ref:${op.n}`,
      status: row.status === "blocked" ? "blocked" : "staged",
      decision_id: row.id,
      reasons: JSON.parse(row.reasons_json),
      remedy: row.remedy_json ? JSON.parse(row.remedy_json) : undefined,
      args: JSON.parse(row.args_json),
      note:
        row.status === "blocked"
          ? "Not staged. It is listed as an exception for the reviewer."
          : `Staged, not executed. It runs only if a person approves the whole change set. Use "$ref:${op.n}.<field>" to pass its result to a later operation.`,
      preview,
    };
  }

  private async preview(id: string): Promise<{ summary: Metric[]; violations: Violation[] }> {
    const cs = await this.mustCs(this.store, id);
    const t = this.template(cs.template);
    const r = evaluateChangeSet(t, JSON.parse(cs.mandate_json), this.stagedOps(await this.store.opDecisions(id), await this.store.ops(id)));
    return { summary: r.summary, violations: r.violations };
  }

  async removeOp(id: string, n: number, actor: string): Promise<ChangeSetView> {
    await this.expireChangeSetIfNeeded(id);
    await this.store.tx(async (x) => {
      const cs = await this.mustCs(x, id, true);
      if (!OPEN_STATES.includes(cs.status)) throw new CountersignError(409, `change set is ${cs.status}`);
      const op = (await x.ops(id)).find((o) => o.n === n);
      if (!op) throw new CountersignError(404, `no operation ${n}`);
      const d = await this.mustGet(x, op.decision_id, true);
      if (d.status !== "staged") throw new CountersignError(409, `operation ${n} is ${d.status}`);
      await this.release(x, d);
      await x.setStatus(d.id, "removed");
      await x.updateChangeSet(id, { status: "open", violations_json: "[]" });
      await this.audit("changeset_op_removed", d.id, { changeset: id, n, actor: clean(actor) ?? "agent" }, x);
    });
    return this.changeSetView(id);
  }

  /** Freeze the set and check it as a whole. Valid sets go to a person; invalid ones go back to the agent. */
  async submit(id: string): Promise<ChangeSetView> {
    await this.expireChangeSetIfNeeded(id);
    let review = false;
    await this.store.tx(async (x) => {
      const cs = await this.mustCs(x, id, true);
      if (!OPEN_STATES.includes(cs.status)) throw new CountersignError(409, `change set is ${cs.status}`);
      const t = this.template(cs.template);
      const ops = await x.ops(id);
      const decisions = await x.opDecisions(id);
      const staged = this.stagedOps(decisions, ops);
      if (!staged.length) throw new CountersignError(400, "nothing is staged");
      const r = evaluateChangeSet(t, JSON.parse(cs.mandate_json), staged);
      const byN = new Map(ops.map((o) => [o.n, decisions.find((d) => d.id === o.decision_id)!]));
      const setHash = sha256(canonicalize(r.order.map((n) => ({ n, tool: byN.get(n)!.tool, payload_hash: byN.get(n)!.payload_hash }))));
      const status: ChangeSetStatus = r.violations.length ? "invalid" : "awaiting_review";
      await x.updateChangeSet(id, {
        status,
        submitted_at: this.now(),
        summary_json: JSON.stringify({ metrics: r.summary, set_hash: setHash, order: r.order } satisfies CsSummary),
        violations_json: JSON.stringify(r.violations),
      });
      await this.audit("changeset_submitted", null, { changeset: id, status, set_hash: setHash, operations: staged.length, violations: r.violations.map((v) => v.name) }, x);
      review = status === "awaiting_review";
    });
    if (review) this.events.emit("event", { type: "changeset_review", id, url: this.changeSetUrl(id) } satisfies ServiceEvent);
    return this.changeSetView(id);
  }

  /** One person (two with two_person) approves the whole set by typing the headline figure. Then it commits. */
  async approveChangeSet(id: string, approver: string, typed: string | undefined): Promise<ChangeSetView> {
    await this.expireChangeSetIfNeeded(id);
    let start = false;
    await this.store.tx(async (x) => {
      const cs = await this.mustCs(x, id, true);
      if (cs.status !== "awaiting_review") throw new CountersignError(409, `change set is ${cs.status}`);
      const t = this.template(cs.template);
      const who = approver.trim().toLowerCase();
      if (!who) throw new CountersignError(400, "approver is required");
      if (who === cs.principal.trim().toLowerCase()) throw new CountersignError(403, "the requester cannot approve their own change set");
      const approvals = JSON.parse(cs.approvals_json) as Approval[];
      if (approvals.some((a) => a.approver === who)) throw new CountersignError(409, "this person has already approved");
      if (t.confirm) {
        const metric = (JSON.parse(cs.summary_json) as CsSummary).metrics.find((m) => m.label === t.confirm);
        const want = metric?.value;
        const got = String(typed ?? "").replace(/[\s,$₹€£]/g, "");
        const n = Number(got);
        const ok = metric?.money
          ? /^\d+(\.\d{1,2})?$/.test(got) && Math.round(n * 100) === Number(want)
          : got === String(want) || (got !== "" && Number.isFinite(n) && n === Number(want));
        if (!ok) throw new CountersignError(400, `type the exact ${t.confirm.toLowerCase()} to approve`);
      }
      approvals.push({ approver: who, at: this.now(), typed });
      const done = approvals.length >= (t.two_person ? 2 : 1);
      await x.updateChangeSet(id, { approvals_json: JSON.stringify(approvals), ...(done ? { status: "committing" as const } : {}) });
      if (done) {
        const ops = await x.ops(id);
        for (const d of await x.opDecisions(id)) if (d.status === "staged" && ops.some((o) => o.decision_id === d.id)) await x.setStatus(d.id, "ready");
      }
      await this.audit("changeset_approval", null, { changeset: id, approver: who, complete: done, set_hash: (JSON.parse(cs.summary_json) as CsSummary).set_hash }, x);
      start = done;
    });
    if (start) {
      const p = this.runCommit(id);
      this.commits.set(id, p);
      void p.finally(() => this.commits.delete(id));
    }
    return this.changeSetView(id);
  }

  /** Resolves when a change set's commit (if any is running) has finished. */
  async settled(id: string): Promise<ChangeSetView> {
    await this.commits.get(id);
    return this.changeSetView(id);
  }

  async rejectChangeSet(id: string, approver: string, reason?: string): Promise<ChangeSetView> {
    await this.expireChangeSetIfNeeded(id);
    await this.store.tx(async (x) => {
      const cs = await this.mustCs(x, id, true);
      if (!LIVE_STATES.includes(cs.status)) throw new CountersignError(409, `change set is ${cs.status}`);
      await this.closeStaged(x, id, "denied");
      await x.updateChangeSet(id, { status: "rejected", finished_at: this.now(), error: clean(reason) ?? null });
      await this.audit("changeset_rejected", null, { changeset: id, approver: approver.trim().toLowerCase(), reason: clean(reason) ?? null }, x);
    });
    await this.finish(id);
    return this.changeSetView(id);
  }

  private async closeStaged(x: Tx, id: string, status: "denied" | "expired") {
    for (const d of await x.opDecisions(id)) {
      if (d.status !== "staged") continue;
      await this.release(x, d);
      await x.setStatus(d.id, status);
    }
  }

  private async expireChangeSetIfNeeded(id: string) {
    const cs = await this.mustCs(this.store, id);
    if (!LIVE_STATES.includes(cs.status) || this.now() <= cs.expires_at) return;
    let expired = false;
    await this.store.tx(async (x) => {
      const cur = await this.mustCs(x, id, true);
      if (!LIVE_STATES.includes(cur.status)) return;
      await this.closeStaged(x, id, "expired");
      await x.updateChangeSet(id, { status: "expired", finished_at: this.now() });
      await this.audit("changeset_expired", null, { changeset: id }, x);
      expired = true;
    });
    if (expired) await this.finish(id);
  }

  /* ---------- the commit coordinator ---------- */

  private async runCommit(id: string): Promise<void> {
    try {
      await this.commitInner(id);
    } catch (e) {
      // Something unexpected: never guess. Hold everything for a person to reconcile.
      await this.store.tx(async (x) => {
        await x.updateChangeSet(id, { status: "needs_reconciliation", finished_at: this.now(), error: e instanceof Error ? e.message.slice(0, 300) : "internal error" });
        await this.audit("changeset_finished", null, { changeset: id, status: "needs_reconciliation" }, x);
      });
      await this.finish(id);
    }
  }

  private async commitInner(id: string): Promise<void> {
    const cs = await this.mustCs(this.store, id);
    const t = this.template(cs.template);
    const mandate = JSON.parse(cs.mandate_json) as Record<string, number>;
    const { order } = JSON.parse(cs.summary_json) as CsSummary;
    const ops = await this.store.ops(id);
    const byN = new Map(ops.map((o) => [o.n, o]));
    await this.audit("changeset_committing", null, { changeset: id, order });

    const results = new Map<number, unknown>();
    const executed: { n: number; row: DecisionRow; args: Record<string, unknown>; result: unknown }[] = [];
    let failure: string | null = null;
    let unknown = false;

    for (const n of order) {
      const op = byN.get(n)!;
      const row = (await this.store.decision(op.decision_id))!;
      if (failure) {
        // Never run anything after a failure. Give back what it reserved.
        await this.store.tx(async (x) => {
          await this.release(x, row);
          await x.setStatus(row.id, "skipped");
        });
        continue;
      }
      try {
        const args = resolveRefs(JSON.parse(row.args_json), results) as Record<string, unknown>;
        // Preconditions: check again against fresh data just before this write, so nothing runs on stale facts.
        let facts: Record<string, unknown>;
        try {
          facts = await this.resolveFacts({ session: row.session, principal: row.principal, tool: row.tool, args });
        } catch (e) {
          throw new PreconditionError(`could not reload facts: ${e instanceof Error ? e.message : String(e)}`);
        }
        const nowMs = this.now();
        const fresh = decide(this.policy, { tool: row.tool, args }, newSession(), {
          principal: row.principal,
          session: row.session,
          facts,
          now: () => new Date(nowMs),
          killSwitch: await this.killSwitch(),
          inChangeSet: true,
        });
        if (fresh.verdict === "block") throw new PreconditionError(fresh.reasons[0] ?? "blocked");
        if (Object.keys(fresh.overrides).length) throw new PreconditionError(`values changed since approval: ${Object.keys(fresh.overrides).join(", ")}`);
        const c = checkOperation(t, { tool: row.tool, args, facts }, mandate, { staged: JSON.parse(row.facts_json), preconditions: true });
        if (c) throw new PreconditionError(c.message);

        const claimed = await this.claim(row.id, () => {});
        const argsHash = sha256(canonicalize(args));
        const result = await this.perform(claimed, args, { changeset: id, n, executed_args_hash: argsHash });
        results.set(n, result);
        executed.push({ n, row: claimed, args, result });
        await this.store.updateOp(id, n, { result_json: JSON.stringify(result ?? null), executed_args_hash: argsHash });
      } catch (e) {
        if (e instanceof PreconditionError || (e instanceof Error && !(e instanceof CountersignError))) {
          // Nothing was sent for this operation.
          const msg = e instanceof Error ? e.message : String(e);
          await this.store.tx(async (x) => {
            const cur = (await x.decision(row.id, true))!;
            if (cur.status === "ready") {
              await this.release(x, cur);
              await x.setStatus(row.id, "skipped");
            }
            await this.audit("precondition_failed", row.id, { changeset: id, n, reason: msg.slice(0, 300) }, x);
          });
          failure = `operation ${n} (${row.tool}): ${msg}`;
        } else {
          unknown ||= e instanceof CountersignError && e.status === 504;
          failure = `operation ${n} (${row.tool}): ${e instanceof Error ? e.message : String(e)}`;
        }
      }
    }

    let status: ChangeSetStatus;
    if (!failure) status = "committed";
    else if (!executed.length) status = unknown ? "needs_reconciliation" : "failed";
    else if (t.on_failure === "stop") status = unknown ? "needs_reconciliation" : "partially_committed";
    else {
      await this.store.tx(async (x) => x.updateChangeSet(id, { status: "compensating", error: failure }));
      let irreversible = false;
      let compFailed = false;
      for (const e of [...executed].reverse()) {
        let comp: { tool: string; args: Record<string, unknown> } | null;
        try {
          comp = compensationFor(t, e.row.tool, e.args, e.result);
        } catch (err) {
          compFailed = true;
          await this.store.updateOp(id, e.n, { comp_status: "failed", comp_error: `could not build compensation: ${err instanceof Error ? err.message : String(err)}` });
          continue;
        }
        if (!comp) {
          irreversible = true;
          await this.store.updateOp(id, e.n, { comp_status: "not_reversible" });
          continue;
        }
        const call = this.opts.config.execute[comp.tool]!;
        try {
          const res = await this.http({ ...call, headers: { "Idempotency-Key": `${e.row.id}:compensate`, ...call.headers } }, comp.args, call.method === "GET" ? undefined : comp.args);
          await this.store.tx(async (x) => {
            await this.release(x, e.row); // the money or quota was given back
            await x.setStatus(e.row.id, "compensated");
            await x.updateOp(id, e.n, { comp_status: "done", comp_result_json: JSON.stringify(res ?? null) });
            await this.audit("compensation", e.row.id, { changeset: id, n: e.n, tool: comp!.tool, ok: true, args_hash: sha256(canonicalize(comp!.args)) }, x);
          });
        } catch (err) {
          compFailed = true;
          const msg = err instanceof Error ? err.message.slice(0, 300) : "error";
          await this.store.tx(async (x) => {
            await x.updateOp(id, e.n, { comp_status: "failed", comp_error: msg });
            await this.audit("compensation", e.row.id, { changeset: id, n: e.n, tool: comp!.tool, ok: false, error: msg }, x);
          });
        }
      }
      status = unknown || compFailed ? "needs_reconciliation" : irreversible ? "partially_committed" : "compensated";
    }

    await this.store.tx(async (x) => {
      await x.updateChangeSet(id, { status, finished_at: this.now(), error: failure });
      await this.audit("changeset_finished", null, { changeset: id, status, error: failure }, x);
    });
    await this.finish(id);
  }

  /** Build and store the signed receipt once a change set reaches a final state. */
  private async finish(id: string) {
    const receipt = await this.buildReceipt(id);
    await this.store.tx(async (x) => x.updateChangeSet(id, { receipt_json: JSON.stringify(receipt) }));
    const cs = await this.mustCs(this.store, id);
    this.events.emit("event", { type: "changeset_finished", id, status: cs.status } satisfies ServiceEvent);
  }

  private async buildReceipt(id: string): Promise<Receipt> {
    const cs = await this.mustCs(this.store, id);
    const summary = JSON.parse(cs.summary_json) as CsSummary;
    const ops = await this.store.ops(id);
    const decisions = new Map((await this.store.opDecisions(id)).map((d) => [d.id, d]));
    const t = this.policy._changesets.get(cs.template);
    const body: ReceiptBody = {
      type: "countersign-receipt/v1",
      server: this.serverName,
      changeset: cs.id,
      template: cs.template,
      purpose: cs.purpose,
      policy_hash: cs.policy_hash,
      engine_version: ENGINE_VERSION,
      mandate: JSON.parse(cs.mandate_json),
      principal: cs.principal,
      session_hash: this.sessionHash(cs.session),
      created_at: cs.created_at,
      submitted_at: cs.submitted_at,
      finished_at: cs.finished_at,
      approvals: (JSON.parse(cs.approvals_json) as Approval[]).map((a) => ({ approver: a.approver, at: a.at })),
      status: cs.status,
      summary: summary.metrics,
      set_hash: summary.set_hash,
      ops: ops.map((o) => {
        const d = decisions.get(o.decision_id)!;
        return {
          n: o.n,
          tool: d.tool,
          status: d.status,
          ...(d.status === "blocked" ? { reasons: JSON.parse(d.reasons_json) as string[] } : {}),
          payload_hash: d.payload_hash,
          executed_args_hash: o.executed_args_hash,
          result_hash: o.result_json === null ? null : sha256(o.result_json),
          compensation: o.comp_status
            ? { status: o.comp_status, tool: t?.compensate[d.tool]?.tool, result_hash: o.comp_result_json === null ? null : sha256(o.comp_result_json) }
            : null,
        };
      }),
      error: cs.error,
      audit_head: await this.store.head(),
    };
    return signReceipt(body, this.opts.signer);
  }

  async receipt(id: string): Promise<Receipt> {
    const cs = await this.mustCs(this.store, id);
    if (!cs.receipt_json) throw new CountersignError(409, `change set is ${cs.status}; the receipt is issued when it finishes`);
    return JSON.parse(cs.receipt_json) as Receipt;
  }

  /** What the review page needs from the policy: rule names and money fields. */
  async changeSetPageContext(id: string, key: string) {
    const cs = await this.mustCs(this.store, id);
    const t = this.policy._changesets.get(cs.template);
    return { key, invariants: t?.invariants.map((i) => i.name) ?? [], moneyFields: (tool: string) => this.policy.tools[tool]?.money ?? [] };
  }

  async changeSetView(id: string): Promise<ChangeSetView> {
    await this.expireChangeSetIfNeeded(id);
    const cs = await this.mustCs(this.store, id);
    const t = this.policy._changesets.get(cs.template);
    const ops = await this.store.ops(id);
    const decisions = new Map((await this.store.opDecisions(id)).map((d) => [d.id, d]));
    const views: ChangeSetOpView[] = ops.map((o) => {
      const d = decisions.get(o.decision_id)!;
      return {
        n: o.n,
        tool: d.tool,
        status: d.status,
        args: JSON.parse(d.args_json),
        reasons: JSON.parse(d.reasons_json),
        remedy: d.remedy_json ? JSON.parse(d.remedy_json) : undefined,
        payload_hash: d.payload_hash,
        ...(o.result_json !== null ? { result: JSON.parse(o.result_json) } : {}),
        ...(o.comp_status ? { compensation: { status: o.comp_status, error: o.comp_error } } : {}),
      };
    });
    const frozen = JSON.parse(cs.summary_json) as CsSummary;
    const live = OPEN_STATES.includes(cs.status) ? await this.preview(id) : null;
    const confirmMetric = t?.confirm ? (live?.summary ?? frozen.metrics).find((m) => m.label === t.confirm) : undefined;
    return {
      id: cs.id,
      template: cs.template,
      status: cs.status,
      purpose: cs.purpose,
      principal: cs.principal,
      mandate: JSON.parse(cs.mandate_json),
      expires_at: cs.expires_at,
      summary: live?.summary ?? frozen.metrics,
      violations: cs.status === "invalid" ? JSON.parse(cs.violations_json) : (live?.violations ?? JSON.parse(cs.violations_json)),
      exceptions: views.filter((v) => v.status === "blocked"),
      ops: views.filter((v) => v.status !== "blocked" && v.status !== "removed"),
      order: frozen.order,
      approvals: (JSON.parse(cs.approvals_json) as Approval[]).map((a) => ({ approver: a.approver, at: a.at })),
      approvers_needed: t?.two_person ? 2 : 1,
      confirm: confirmMetric ? { label: confirmMetric.label, money: confirmMetric.money } : undefined,
      currency: t?.currency,
      review_url: cs.status === "awaiting_review" ? this.changeSetUrl(cs.id) : undefined,
      receipt_available: Boolean(cs.receipt_json),
      error: cs.error,
      production_writes: views.filter((v) => ["executed", "compensated", "execution_unknown"].includes(v.status)).length,
    };
  }

  async pending(): Promise<DecisionRow[]> {
    return this.store.pendingApprovals();
  }
}
