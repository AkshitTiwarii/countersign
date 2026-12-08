# Countersign docs

| Page | What it covers |
| --- | --- |
| [Main README](../README.md) | What Countersign is, the quickstart, the default rules and configuration. |
| [Try it yourself](try-it-yourself.md) | Every demo, step by step: the refund agent, change sets, the dashboard link and a real MCP server. |
| [Incidents](incidents.md) | Four real agent incidents replayed through the default rules. |
| [Control-plane protocol](control-plane-protocol.md) | What the server sends to a hosted dashboard (metadata and signed checkpoints, never payloads). |
| [Claude Code plugin](../integrations/claude-code/README.md) | Install, rules, tuning and the bundled skill. |
| [Gemini CLI extension](../integrations/gemini-cli/README.md) | Install and approval rules for Gemini CLI. |
| [OpenClaw plugin](../integrations/openclaw/README.md) | Install and OpenClaw's own approval prompt. |
| [Python client](../packages/python/README.md) | The Python API and its adapters. |

## Concepts in one minute

- **Action.** The guard turns a raw tool call into a plain action such as `fs::delete`, `git::push` or `infra::change`, with the facts that matter (`recursive`, `force`, `destroy`).
- **Pack.** A set of rules for one area (`code`, `data`, `infra`, `email`, `files`, `messages`, `money`). Packs ask before anything irreversible and block only what is never reasonable.
- **Decision.** `allow`, `ask` (a person approves this exact call) or `block` (with a remedy the agent can act on). Same input, same decision.
- **Session state.** What a session has read (secrets, untrusted text) changes what it may send later.
- **Log.** Every decision is appended to a hash chain. `verify` finds any edit or deletion.
