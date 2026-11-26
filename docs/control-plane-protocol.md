# Control-plane protocol (v1)

How a self-hosted Countersign decision server reports to the hosted dashboard (the website at `apps/web`, under `/app`).

**Privacy rule:** the control plane receives decision *metadata* only. Raw tool arguments, facts and agent rationale never leave the customer's network. Sessions are sent as a salted hash.

## Configuration on the decision server (`countersign.yaml`)

```yaml
control_plane:
  url: https://countersign.dev        # the website origin
  key: ${COUNTERSIGN_CLOUD_KEY}       # a workspace ingest key, created in the dashboard (starts with "csk_")
  server_name: prod-eu-1              # shown in the dashboard
```

## Ingest: `POST {url}/api/v1/ingest`

Headers: `Authorization: Bearer csk_...`, `Content-Type: application/json`.

The server sends a batch every ~2 seconds (or immediately when an approval is requested). Batches are retried with backoff and are idempotent on `(server_name, seq)`.

```jsonc
{
  "server_name": "prod-eu-1",
  "engine_version": "0.1.0",
  "events": [
    {
      "seq": 1042,                       // audit sequence number on the server (monotonic, unique per server)
      "ts": 1795640000000,               // ms since epoch
      "kind": "decision",                // decision | approval | denial | executed | released | execution_unknown |
                                         // approval_expired | kill_switch | mode_changed | policy_loaded | server_start
      "decision_id": "uuid-or-null",
      "tool": "payments::refund.create", // null for non-decision events
      "verdict": "approve",              // allow | approve | block | override | null
      "status": "pending_approval",      // decision status after this event, or null
      "enforced": true,
      "principal": "support-agent",
      "session_hash": "sha256-hex-16",   // first 16 hex chars of sha256(secret + session)
      "reasons": ["amount 12,000 > 10,000 → human"],
      "payload_hash": "sha256-hex",
      "policy_hash": "sha256-hex",
      "approval_url": "https://...",     // only on decision events that need approval; points to the self-hosted approval page
      "approver": "priya@acme.com"       // on approval/denial events
    }
  ],
  "checkpoint": {                        // optional; latest signed audit checkpoint
    "seq": 1042,
    "head": "sha256-hex",                // audit chain head hash at seq
    "ts": 1795640000000,
    "public_key": "base64 (raw 32-byte Ed25519 public key)",
    "signature": "base64 Ed25519 signature over the UTF-8 string `countersign-checkpoint/v1\n{server_name}\n{seq}\n{head}\n{ts}`"
  }
}
```

Response: `200 {"accepted": <number of new events>}`. `401` for a bad key, `400` for an invalid body, `413` above 500 events or 1 MB.

The control plane stores every checkpoint it receives. This is **external anchoring**: if someone later rewrites the server's audit chain, its head no longer matches the checkpoints already held by the control plane, and `countersign verify --anchor` reports it.

## Notifications (control plane → people)

When an ingested event is a `decision` with `status: "pending_approval"`, the control plane emails the workspace's approvers (and posts to the workspace Slack webhook, if set) with the tool, the reason and the `approval_url`. It also alerts on `kill_switch`, `execution_unknown`, and checkpoints that conflict with earlier ones for the same `seq`.
