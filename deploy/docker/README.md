# Countersign in Docker: the agent's only way out

This recipe runs Countersign so that it is the **only** thing an agent can talk to. The agent sits on a
network with no route to the internet; Countersign sits on that network and on a normal one, holds the
upstream API keys, and makes the real calls itself after policy says yes.

```
            agent-net (internal: true)                 egress-net
 ┌───────┐  ─────────────────────────────  ┌─────────────┐  ─────────────  ┌──────────────────┐
 │ agent │ ──── http://countersign:7070 ──▶│ countersign │ ──────────────▶ │ payments, shop … │
 └───────┘   (no other destination)        └─────────────┘   holds keys    └──────────────────┘
                                                 │ db-net (internal, optional)
                                                 ▼
                                             postgres
```

## Files

| File | Purpose |
| --- | --- |
| `Dockerfile` | Multi-stage `node:22-slim` image. pnpm via corepack, `pnpm install --frozen-lockfile --prod --filter @countersign/server...`, runs as `node` (non-root), `HEALTHCHECK` on `/healthz`, SQLite on the `/data` volume. |
| `Dockerfile.dockerignore` | Build-context filter used only by this Dockerfile (keeps `node_modules`, `.git`, `.env*` out). |
| `docker-entrypoint.sh` | Exports files in `/run/secrets` as env vars (`payments_api_key` → `PAYMENTS_API_KEY`), then runs `countersign`. |
| `docker-compose.yml` | The boundary: `agent-net`, `egress-net`, `db-net`, the `countersign` and `agent` services, and an optional `postgres` profile. |
| `countersign.yaml` | Container config: `host: 0.0.0.0`, `db: /data/countersign.db`, policy from `examples/refund-demo/policy.yaml`. |
| `agent/agent.mjs` | Example agent that checks the boundary from the inside. |
| `.env.example` | The secrets to set. Copy to `deploy/docker/.env`. |

## What each network does

- **`agent-net`** (`internal: true`). Docker creates it with no gateway to the outside, so containers on
  it can reach only other containers on it. The agent is attached to this network alone, so its only
  reachable peer is `countersign:7070`.
- **`egress-net`**. An ordinary bridge network with outbound internet. Only `countersign` joins it, so
  only Countersign can reach upstream APIs (the resolvers and `execute` targets in `countersign.yaml`).
- **`db-net`** (`internal: true`). Joins Countersign to the optional Postgres container. The agent is not
  on it, so it cannot reach the database that holds the audit log.

The Countersign port is also published on the host's loopback (`127.0.0.1:7070`) for approvers and
the admin CLI. In production, put a TLS reverse proxy in front of it and set `server.public_url` to match.

## Threat model

What this setup covers:

- **Leaked or prompt-injected credentials.** The agent never holds an upstream key. `PAYMENTS_API_KEY`
  and `SHOP_API_KEY` exist only in the `countersign` container's environment, and Countersign injects
  them into outbound requests through `${NAME}` headers. A compromised agent cannot leak or misuse a
  key it does not have. Its only credential is `COUNTERSIGN_AGENT_TOKEN`, which can only ask
  Countersign for decisions. You can revoke or rotate that token without touching any upstream key.
- **Direct exfiltration.** The agent has no route out. It cannot `curl` a paste site, send data to an
  attacker's server, or call the payments API with a key it found somewhere. Every side effect goes
  through Countersign's policy, budgets, approvals and audit log.
- **Bypassing policy.** The agent cannot skip the SDK and call the upstream API directly, because at
  the network level only Countersign can reach it.

What it does not cover on its own:

- **DNS.** Docker's embedded DNS still answers on internal networks, so the agent can resolve
  service names like `countersign`. Depending on the Docker version, it may also resolve or forward
  external names. Resolution alone gives no route out. But if your platform's resolver forwards
  queries upstream, DNS itself can carry a low-bandwidth exfiltration channel. Use a resolver that
  answers only internal names for the agent (Kubernetes: an egress policy that permits DNS only to
  an internal resolver that does not recurse to the internet, or none at all).
- **Other egress paths.** Check that nothing else gives the agent a way out: no `network_mode: host`,
  no second network, no HTTP proxy env vars, no mounted Docker socket, no shared volume that another
  internet-connected process reads from. Also block cloud metadata endpoints (169.254.169.254) at the
  host or VPC level.
- **Container hardening.** Both services run with `read_only: true`, `no-new-privileges`, `cap_drop: [ALL]`,
  a non-root user, and a `tmpfs` for `/tmp`. Keep these settings for any real agent image. With a
  read-only root filesystem, a compromised agent cannot persist tooling, and with no capabilities it
  cannot open raw sockets or change network configuration.
- **Countersign itself** is now the trust anchor: protect `COUNTERSIGN_ADMIN_TOKEN` and `COUNTERSIGN_SECRET`,
  restrict who can reach the approval pages, and back up `/data` (or Postgres).

## Run it

From the repo root:

```sh
cp deploy/docker/.env.example deploy/docker/.env      # fill in real values (16+ chars for Countersign tokens)

docker compose -f deploy/docker/docker-compose.yml build
docker compose -f deploy/docker/docker-compose.yml up -d countersign
docker compose -f deploy/docker/docker-compose.yml ps          # wait for "healthy"
docker compose -f deploy/docker/docker-compose.yml run --rm agent
```

If `.env` is missing, Compose falls back to obvious `dev-…-change-me` placeholder values so the demo
starts. Never use those placeholders for a real deployment.

Expected agent output (abridged):

```
PASS  countersign reachable: GET /healthz -> 200 {"ok":true,"mode":"enforce"}
PASS  decide support::tickets.read -> 200 verdict=allow reasons=["allowlisted","+ untrusted_input"]
PASS  decide shell::exec -> 200 verdict=block reasons=["no rule for shell::exec · default deny"]
PASS  direct egress blocked: fetch https://api.stripe.com failed: ...
PASS  direct egress blocked: TCP connect to 1.1.1.1:443 ...
PASS  no payments key in agent environment (...)
BOUNDARY OK
```

Useful operations (they run inside the countersign container, which has the admin token):

```sh
docker compose -f deploy/docker/docker-compose.yml exec countersign countersign-entrypoint verify --config /config/countersign.yaml
docker compose -f deploy/docker/docker-compose.yml exec countersign countersign-entrypoint kill --on --url http://127.0.0.1:7070
```

Secrets as files instead of env vars: uncomment the `secrets:` blocks in the compose file. Every file
mounted under `/run/secrets/` is exported by the entrypoint as an upper-cased env var.

Postgres store (optional; the default is SQLite on `/data`):

```sh
docker compose -f deploy/docker/docker-compose.yml --profile postgres up -d
# then set COUNTERSIGN_DB_URL on the countersign service (commented in the compose file)
```

## Kubernetes equivalent

Use the same layout: the agent pod gets only `COUNTERSIGN_URL` and `COUNTERSIGN_AGENT_TOKEN`, and
upstream keys are mounted only into the Countersign pod as a Secret. `NetworkPolicy` takes the place of
the internal network. It is enforced only if your CNI supports it (Calico, Cilium, and most managed
offerings with network policy turned on).

```yaml
# Agent pods may talk ONLY to Countersign on 7070. Everything else, internet included, is denied.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: agent-egress-countersign-only
  namespace: agents
spec:
  podSelector:
    matchLabels: { app: agent }
  policyTypes: [Egress, Ingress]
  ingress: []                         # nothing calls into the agent
  egress:
    - to:
        - podSelector:
            matchLabels: { app: countersign }
      ports:
        - { protocol: TCP, port: 7070 }
    # Service-name resolution. Remove this rule and use the pod IP or a fixed hostAlias to stop DNS
    # entirely, or point it at an internal resolver that does not recurse to the internet.
    - to:
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: kube-system }
          podSelector:
            matchLabels: { k8s-app: kube-dns }
      ports:
        - { protocol: UDP, port: 53 }
        - { protocol: TCP, port: 53 }
---
# Countersign accepts agent traffic only from agent pods (plus your ingress controller for approvers).
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: countersign-ingress
  namespace: agents
spec:
  podSelector:
    matchLabels: { app: countersign }
  policyTypes: [Ingress]
  ingress:
    - from:
        - podSelector:
            matchLabels: { app: agent }
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: ingress-nginx }
      ports:
        - { protocol: TCP, port: 7070 }
```

For Countersign's own egress, allow only the upstream hosts it needs. Use an FQDN-aware policy
(Cilium `toFQDNs`, Calico `domains`) or an egress gateway. In the agent pod spec, set
`securityContext: { runAsNonRoot: true, readOnlyRootFilesystem: true, allowPrivilegeEscalation: false,
capabilities: { drop: [ALL] } }` and `automountServiceAccountToken: false`.
