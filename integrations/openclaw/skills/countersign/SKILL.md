---
name: countersign
description: Explains Countersign blocks and approval requests, and helps the user tune what their OpenClaw agent may do (for example "cap email deletes at 5 an hour" or "never let it run terraform").
version: 0.1.0
metadata:
  openclaw:
    requires:
      bins: [node]
---

# Countersign

Countersign checks every tool call before it runs.

- **Blocked:** the call never ran. Read the reason, don't retry it or reword it to get around the block,
  and tell the user what you wanted to do.
- **Needs approval:** OpenClaw asks the user. If they deny it, stop and ask what they want instead.

The user's rules live in `~/.countersign/policy.yaml`. Only change them when the user asks, and show the
change. Useful commands (if `countersign-guard` isn't on the PATH, run
`node <this plugin's folder>/lib/countersign-guard.mjs` instead): `countersign-guard log`, `countersign-guard check "<command>"`,
`countersign-guard packs`, `countersign-guard phone` (approve from your phone).

```yaml
packs: [code, data, infra, email, files, messages, money]
tools:
  "email::delete":
    budgets: [{ field: count, limit: 5, per: hour, key: [session] }]
  "infra::change":
    deny: true
```
