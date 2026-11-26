# Security

Countersign is a safety layer, so a way around one of its rules is a security bug. Please report it
privately: use **Report a vulnerability** on this repository's Security tab (GitHub private
vulnerability reporting). Don't open a public issue for it.

Useful to include:

- The agent and integration (Claude Code plugin, server, MCP proxy, SDK).
- The tool call or command, and what Countersign decided.
- What you expected it to decide.

We aim to reply within three working days and to fix confirmed bypasses before anything else.

## What counts

- A destructive or outbound action that a built-in pack should block or ask about, but allows.
- Getting a call through by rewording it (quoting, wrappers, encodings, splitting it up).
- Editing the audit log without `verify` noticing.
- Approving an action as someone other than the person who should approve it.

## What doesn't

- Actions no rule covers. Those are feature requests, and welcome as issues.
- Turning Countersign off yourself (`COUNTERSIGN_GUARD=off`, removing the hooks or the plugin).
