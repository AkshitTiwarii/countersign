import type { ServerConfig } from "./config";
import type { Countersign, ServiceEvent } from "./service";
import { ENGINE_VERSION } from "@countersign/core";

/**
 * Sends decision metadata (never payloads) and signed checkpoints to the hosted dashboard.
 * Protocol: docs/control-plane-protocol.md. Batches every couple of seconds, immediately when
 * an approval is requested, and resumes from the last acknowledged audit sequence after restarts.
 */
type Cfg = NonNullable<ServerConfig["control_plane"]>;

export class ControlPlaneSync {
  private timer: NodeJS.Timeout | null = null;
  private inflight: Promise<number> | null = null;
  private failures = 0;

  constructor(
    private readonly cs: Countersign,
    private readonly cfg: Cfg,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {}

  start() {
    this.cs.events.on("event", (e: ServiceEvent) => {
      if (e.type === "approval_requested") void this.flush();
    });
    const tick = async () => {
      await this.flush();
      const backoff = Math.min(60_000, this.cfg.interval_ms * 2 ** Math.min(this.failures, 5));
      this.timer = setTimeout(tick, this.failures ? backoff : this.cfg.interval_ms);
      this.timer.unref();
    };
    void tick();
  }

  stop() {
    if (this.timer) clearTimeout(this.timer);
  }

  /**
   * Build and send one batch. Returns the number of events sent. If a send is already in flight
   * (the timer's), wait for it and then send whatever is left, so an explicit flush is never a no-op.
   */
  async flush(): Promise<number> {
    while (this.inflight) await this.inflight.catch(() => 0);
    this.inflight = this.send();
    try {
      return await this.inflight;
    } finally {
      this.inflight = null;
    }
  }

  private async send(): Promise<number> {
    try {
      const last = await this.cs.store.setting("cp_last_seq", 0);
      const rows = await this.cs.store.auditRows(last, 500);
      const checkpoint = (await this.cs.store.checkpoints()).at(-1);
      const sentCp = await this.cs.store.setting("cp_last_checkpoint", 0);
      if (!rows.length && (!checkpoint || checkpoint.seq === sentCp)) return 0;

      const events = [];
      for (const r of rows) {
        const data = JSON.parse(r.data_json) as Record<string, unknown>;
        const row = r.decision_id ? await this.cs.row(r.decision_id) : undefined;
        events.push({
          seq: r.seq,
          ts: r.ts,
          kind: r.kind,
          decision_id: r.decision_id,
          tool: row?.tool ?? null,
          verdict: (data.verdict as string) ?? row?.verdict ?? null,
          status: (data.status as string) ?? (r.kind === "decision" ? row?.status : null) ?? null,
          enforced: row ? row.enforced === 1 : null,
          principal: row?.principal ?? null,
          session_hash: row ? this.cs.sessionHash(row.session) : null,
          reasons: (data.reasons as string[]) ?? [],
          payload_hash: (data.payload_hash as string) ?? row?.payload_hash ?? null,
          policy_hash: (data.policy_hash as string) ?? row?.policy_hash ?? null,
          approval_url: r.kind === "decision" && data.status === "pending_approval" && row ? this.cs.approvalUrl(row.id) : null,
          approver: (data.approver as string) ?? null,
        });
      }
      const body = {
        server_name: this.cs.serverName,
        engine_version: ENGINE_VERSION,
        events,
        checkpoint: checkpoint && checkpoint.seq !== sentCp ? checkpoint : undefined,
      };
      const res = await this.fetchImpl(`${this.cfg.url.replace(/\/$/, "")}/api/v1/ingest`, {
        method: "POST",
        headers: { authorization: `Bearer ${this.cfg.key}`, "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(`control plane responded ${res.status}`);
      await this.cs.store.tx(async (t) => {
        if (rows.length) await t.setSetting("cp_last_seq", rows.at(-1)!.seq);
        if (body.checkpoint) await t.setSetting("cp_last_checkpoint", body.checkpoint.seq);
      });
      this.failures = 0;
      return events.length;
    } catch (e) {
      this.failures++;
      if (this.failures === 1 || this.failures % 10 === 0) console.error("[countersign] control-plane sync failed:", e instanceof Error ? e.message : e);
      return 0;
    }
  }

  /** For `countersign verify --anchor`: does the control plane hold the same head for this checkpoint? */
  async anchorMatches(seq: number, head: string): Promise<boolean> {
    const res = await this.fetchImpl(`${this.cfg.url.replace(/\/$/, "")}/api/v1/anchor?server=${encodeURIComponent(this.cs.serverName)}&seq=${seq}`, {
      headers: { authorization: `Bearer ${this.cfg.key}` },
    });
    if (res.status === 404) return true; // not yet anchored
    if (!res.ok) throw new Error(`anchor lookup failed: ${res.status}`);
    const data = (await res.json()) as { head?: string };
    return data.head === head;
  }
}
