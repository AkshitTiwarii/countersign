/**
 * @countersign/sdk: wrap any agent tool so every call is checked before it runs.
 *
 *   const cs = new Countersign({ url, token, principal: "support-agent" });
 *   const session = cs.session();                       // one per agent run
 *   const refund = session.guard("payments::refund.create", issueRefund);
 *   await refund({ order_id: "A-1042", amount: 38000 });
 *
 * Results are never thrown at the model. A blocked or pending call resolves to a structured
 * object the agent can read and act on ({ status: "blocked", remedy: ... }), which works with
 * every framework's tool-result handling. Errors talking to Countersign fail closed.
 */

export type Remedy = { action: "wait_for_approval" | "reduce" | "stop" | "ask_user" | "retry_later"; message: string };

export type Decision = {
  decision_id: string;
  verdict: "allow" | "approve" | "block" | "override";
  enforced: boolean;
  status:
    | "ready"
    | "pending_approval"
    | "executed"
    | "released"
    | "blocked"
    | "denied"
    | "expired"
    | "execution_unknown"
    | "staged"
    | "removed"
    | "skipped"
    | "compensated";
  reasons: string[];
  remedy?: Remedy;
  args: Record<string, unknown>;
  payload_hash: string;
  token?: string;
  executor: "server" | "client";
  approval?: { url: string; approvers: number; confirm_field?: string; expires_at: number };
};

export type Guarded<R> =
  | { status: "ok"; result: R; decision_id: string; corrected?: string[] }
  | { status: "blocked"; reason: string; remedy?: Remedy; decision_id?: string }
  | { status: "pending_approval"; approval_url: string; decision_id: string; message: string }
  | { status: "denied" | "expired"; decision_id: string; message: string };

export type CountersignOptions = {
  url: string;
  token: string;
  /** Who the agent acts for. Budgets and maker-checker use this. */
  principal: string;
  model?: string;
  fetch?: typeof fetch;
  /** Abort a decision request after this long (fail closed). */
  timeoutMs?: number;
};

export type GuardOptions = {
  /**
   * wait: hold the call until a person approves (good for scripts and durable workflows).
   * return: hand back { status: "pending_approval" } immediately so the agent can tell the user (default).
   */
  onApproval?: "return" | "wait";
  waitTimeoutMs?: number;
  pollMs?: number;
  /** The agent's own explanation, shown to approvers as unverified. */
  rationale?: (args: Record<string, unknown>) => string | undefined;
  /** Makes retries safe: the same key returns the original decision instead of a new one. */
  idempotencyKey?: (args: Record<string, unknown>) => string | undefined;
};

export class CountersignError extends Error {}

export class Countersign {
  private readonly f: typeof fetch;
  constructor(private readonly o: CountersignOptions) {
    this.f = o.fetch ?? fetch;
  }

  async request<T>(path: string, body?: unknown, method?: "GET" | "POST" | "DELETE"): Promise<T> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.o.timeoutMs ?? 10_000);
    try {
      const res = await this.f(`${this.o.url.replace(/\/$/, "")}${path}`, {
        method: method ?? (body === undefined ? "GET" : "POST"),
        headers: { authorization: `Bearer ${this.o.token}`, "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: ctrl.signal,
      });
      const data = (await res.json().catch(() => ({}))) as T & { error?: string };
      if (!res.ok) throw new CountersignError(data.error ?? `Countersign responded ${res.status}`);
      return data;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Look up any change set by id (for example from a reviewer tool or a webhook). */
  changeSet(id: string) {
    return this.request<ChangeSetView>(`/v1/changesets/${id}`);
  }

  /** One session per agent run. Taint and session budgets are tracked per session. */
  session(id: string = globalThis.crypto.randomUUID()) {
    return new Session(this, this.o, id);
  }
}

export class Session {
  constructor(
    private readonly cs: Countersign,
    private readonly o: CountersignOptions,
    readonly id: string,
  ) {}

  decide(tool: string, args: Record<string, unknown>, rationale?: string, idempotencyKey?: string) {
    return this.cs.request<Decision>("/v1/decide", { session: this.id, principal: this.o.principal, tool, args, model: this.o.model, rationale, idempotency_key: idempotencyKey });
  }

  get(decisionId: string) {
    return this.cs.request<Decision>(`/v1/decisions/${decisionId}`);
  }

  /**
   * Open a change set: the agent stages its writes, Countersign checks the whole set, one person
   * reviews the outcome, and only then does anything run. `limits` can only tighten the template's.
   */
  async changeset(template: string, opts: { limits?: Record<string, number>; purpose?: string } = {}): Promise<ChangeSet> {
    const v = await this.cs.request<ChangeSetView>("/v1/changesets", { template, session: this.id, principal: this.o.principal, purpose: opts.purpose, limits: opts.limits });
    return new ChangeSet(this.cs, v.id, this.o.model);
  }

  /**
   * Wrap a tool you run yourself. Your function receives the canonical arguments Countersign
   * approved, which may include corrected fields (e.g. a recomputed total), never the raw model output.
   */
  guard<A extends Record<string, unknown>, R>(tool: string, fn: (args: A) => Promise<R> | R, opts: GuardOptions = {}) {
    return async (args: A): Promise<Guarded<R>> => {
      let d: Decision;
      try {
        d = await this.decide(tool, args, opts.rationale?.(args), opts.idempotencyKey?.(args));
      } catch (e) {
        return { status: "blocked", reason: `Countersign unavailable: ${(e as Error).message}`, remedy: { action: "retry_later", message: "The safety check is unavailable, so this action did not run. Try again later." } };
      }
      d = await this.settle(d, opts);
      if (d.status !== "ready") return this.notReady(d);
      if (d.executor === "server") return this.runOnServer<R>(d);

      const corrected = Object.keys(d.args).filter((k) => JSON.stringify(d.args[k]) !== JSON.stringify(args[k]));
      let result: R;
      try {
        result = await fn(d.args as A);
      } catch (e) {
        await this.cs.request(`/v1/decisions/${d.decision_id}/commit`, { token: d.token, ok: false }).catch(() => {});
        throw e;
      }
      await this.cs.request(`/v1/decisions/${d.decision_id}/commit`, { token: d.token, ok: true });
      return { status: "ok", result, decision_id: d.decision_id, corrected: corrected.length ? corrected : undefined };
    };
  }

  /** A tool executed by the Countersign server itself (credential broker). The agent never holds the API key. */
  remote<A extends Record<string, unknown>, R = unknown>(tool: string, opts: GuardOptions = {}) {
    return this.guard<A, R>(tool, () => {
      throw new CountersignError(`${tool} must be configured under "execute:" on the server`);
    }, opts);
  }

  private async runOnServer<R>(d: Decision): Promise<Guarded<R>> {
    const r = await this.cs.request<{ result: R }>(`/v1/decisions/${d.decision_id}/execute`, { token: d.token });
    return { status: "ok", result: r.result, decision_id: d.decision_id };
  }

  private async settle(d: Decision, opts: GuardOptions): Promise<Decision> {
    if (d.status !== "pending_approval" || opts.onApproval !== "wait") return d;
    const deadline = Date.now() + (opts.waitTimeoutMs ?? 15 * 60_000);
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, opts.pollMs ?? 1_500));
      d = await this.get(d.decision_id);
      if (d.status !== "pending_approval") return d;
    }
    return d;
  }

  private notReady(d: Decision): Guarded<never> {
    switch (d.status) {
      case "pending_approval":
        return {
          status: "pending_approval",
          decision_id: d.decision_id,
          approval_url: d.approval!.url,
          message: d.remedy?.message ?? "A person must approve this exact request before it runs.",
        };
      case "denied":
        return { status: "denied", decision_id: d.decision_id, message: "A person rejected this request. Do not retry it; tell the user." };
      case "expired":
        return { status: "expired", decision_id: d.decision_id, message: "Nobody approved this request in time. Ask the user before trying again." };
      default:
        return { status: "blocked", decision_id: d.decision_id, reason: d.reasons.at(-1) ?? "blocked", remedy: d.remedy };
    }
  }
}

/* ---------------------------------------------------------------- change sets */

export type Metric = { label: string; value: unknown; money: boolean };
export type Violation = { name: string; message: string };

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

export type ChangeSetOp = {
  n: number;
  tool: string;
  status: Decision["status"];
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
  summary: Metric[];
  violations: Violation[];
  exceptions: ChangeSetOp[];
  ops: ChangeSetOp[];
  order: number[];
  approvals: { approver: string; at: number }[];
  approvers_needed: number;
  review_url?: string;
  receipt_available: boolean;
  error: string | null;
  production_writes: number;
};

export type Staged = {
  changeset: string;
  op: number;
  /** Pass `${ref}.<field>` as an argument to use this operation's result in a later one. */
  ref: string;
  status: "staged" | "blocked";
  decision_id: string;
  reasons: string[];
  remedy?: Remedy;
  args: Record<string, unknown>;
  /** Tells the model plainly that nothing ran yet. */
  note: string;
  preview: { summary: Metric[]; violations: Violation[] };
};

const FINAL: ChangeSetStatus[] = ["committed", "compensated", "partially_committed", "needs_reconciliation", "failed", "rejected", "expired"];

export class ChangeSet {
  constructor(
    private readonly cs: Countersign,
    readonly id: string,
    private readonly model?: string,
  ) {}

  /** Stage a write. Nothing runs until a person approves the whole set. Blocked operations come back with a remedy. */
  stage(tool: string, args: Record<string, unknown>, opts: { rationale?: string; idempotencyKey?: string } = {}) {
    return this.cs.request<Staged>(`/v1/changesets/${this.id}/ops`, { tool, args, model: this.model, rationale: opts.rationale, idempotency_key: opts.idempotencyKey });
  }

  remove(n: number) {
    return this.cs.request<ChangeSetView>(`/v1/changesets/${this.id}/ops/${n}`, undefined, "DELETE");
  }

  /** Check the whole set. Returns status "invalid" with violations the agent can fix, or "awaiting_review" with a review URL. */
  submit() {
    return this.cs.request<ChangeSetView>(`/v1/changesets/${this.id}/submit`, {});
  }

  get() {
    return this.cs.request<ChangeSetView>(`/v1/changesets/${this.id}`);
  }

  receipt() {
    return this.cs.request<unknown>(`/v1/changesets/${this.id}/receipt`);
  }

  /** Wait until the set is finished (committed, reversed, rejected...). */
  async wait(opts: { timeoutMs?: number; pollMs?: number } = {}): Promise<ChangeSetView> {
    const deadline = Date.now() + (opts.timeoutMs ?? 30 * 60_000);
    let v = await this.get();
    while (!FINAL.includes(v.status) && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, opts.pollMs ?? 1_500));
      v = await this.get();
    }
    return v;
  }
}
