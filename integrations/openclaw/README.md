# Countersign for OpenClaw

Your personal agent reads your email, runs commands and messages people. Countersign checks every one of
those actions before it runs, inside OpenClaw, using OpenClaw's own approval prompt.

| OpenClaw tries to | What happens |
| --- | --- |
| Delete more than 20 emails in an hour, through any email MCP server | **Blocked** after the 20th |
| Send an email, move money, or share a file through an MCP server | **You're asked first** |
| `rm -rf ~`, or delete folders outside its workspace | **Blocked** |
| `git push --force`, `terraform destroy`, `DROP TABLE` | **You're asked first** |
| Read your secrets, then send anything out | **Blocked** |

The limits are rules you can read and change in `~/.countersign/policy.yaml`. A summarised or forgotten
instruction can't remove them, because they're checked outside the model.

## Install

```bash
git clone https://github.com/AkshitTiwarii/countersign
openclaw plugins install ./countersign/integrations/openclaw
openclaw plugins enable countersign
```

Optional: approve from your phone, even when you're away from the machine OpenClaw runs on:

```bash
node ~/.openclaw/plugins/countersign/lib/countersign-guard.mjs phone
```

## How it works

The plugin registers OpenClaw's `before_tool_call` hook with a high priority. Blocked calls return
`block: true` with the reason. Calls that need you return `requireApproval`, so OpenClaw shows its normal
approval prompt. If the hook errors or times out, OpenClaw blocks the call, so it fails safe.

Messages sent through a channel (`message` tool) are treated as sends on that channel, and MCP tools
(`server__tool`) are matched by their server and tool names, so packs apply to servers we've never seen.
