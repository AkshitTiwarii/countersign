---
name: countersign
description: Explains and tunes Countersign, the safety layer that checks every tool call in this session. Use when a tool call was blocked or held by Countersign, when the user asks why something needs approval, wants to see what their agent did, or wants to change what is allowed (for example "let me push to main", "stop asking about node_modules", "cap email deletes at 5").
when_to_use: A tool result or permission prompt starts with "Countersign blocked this" or "Countersign needs your OK", or the user mentions Countersign, guardrails, the agent log, or allowing or blocking an action.

---

# Countersign

Countersign checks every tool call before it runs. It turns the call into plain actions (for example
`fs::delete`, `git::push`, `db::destructive`, `email::send`) and applies the project's policy:

- **Blocked:** the call never runs. The reason starts with "Countersign blocked this".
- **Needs your OK:** the user sees a permission prompt starting with "Countersign needs your OK".
- **Allowed:** nothing visible happens.

## When a call is blocked

1. Read the reason. It says what was wrong and what to do instead.
2. Don't retry the same call or reword it to get around the block (for example splitting a delete into
   smaller deletes, or using a different command for the same effect). Countersign checks the action,
   not the wording, and working around it breaks the user's trust.
3. Do what the reason suggests, or tell the user plainly what you wanted to do and why, and let them decide.

## Useful commands

If `countersign-guard` isn't on the PATH, use `node ~/.gemini/extensions/countersign/scripts/countersign-guard.mjs` instead.

```bash
countersign-guard log -n 20          # what was allowed, held or blocked, newest last
countersign-guard check "rm -rf build"   # what would happen to a command, without running it
countersign-guard packs              # the rule packs and what each covers
countersign-guard init               # create .countersign/policy.yaml for this project
countersign-guard verify             # confirm the log hasn't been edited
```

## Changing the rules

Only change the policy when the user asks you to, and show them the change. Rules live in
`.countersign/policy.yaml` (this project) or `~/.countersign/policy.yaml` (everywhere). Run
`countersign-guard init` first if the file doesn't exist. Rules there override the packs, one action at a time.

```yaml
packs: [code, data, infra, email, files, messages, money]

tools:
  "git::push":
    approve_above: { force: 0 }          # stop asking for pushes to main, still ask for force-pushes
  "fs::delete":
    approve_above: { tree: 0, outside: 0, secret: 0 }
    budgets: [{ field: count, limit: 100, per: hour, key: [session] }]
  "github::delete_file":                 # any MCP tool by its exact name: <server>::<tool>
    deny: true
  "email::delete":
    budgets: [{ field: count, limit: 5, per: hour, key: [session] }]
```

After editing, check the change with `countersign-guard check "<command>"`.

Never set `COUNTERSIGN_GUARD=off` or remove the hooks yourself. If the user wants Countersign off,
tell them to run `gemini extensions disable countersign`.
