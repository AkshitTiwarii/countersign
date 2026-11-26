# Countersign for Gemini CLI and Antigravity CLI

Checks every tool call before it runs, on your own machine. No account, nothing sent anywhere.

## Gemini CLI

Gemini CLI installs extensions from a repository's root, so install from a local copy:

```bash
git clone https://github.com/AkshitTiwarii/countersign
gemini extensions install ./countersign/integrations/gemini-cli
```

What you get:

- **A hook on every tool call.** It blocks deletes outside the project, `rm -rf ~`, changes to shell startup files, secrets leaving the machine after they were read, and anything your policy forbids. Gemini sees the reason and can change course.
- **Gemini's own approval prompt** before `git push`, history rewrites, publishing, `terraform`/`kubectl` changes and destructive database commands (`policies/countersign.toml`).
- **Everything else that needs a person** (for example sending email through an MCP server) is refused with an explanation, because Gemini CLI hooks can't show a prompt. Turn on phone approvals to approve those from your phone instead:

  ```bash
  node ~/.gemini/extensions/countersign/scripts/countersign-guard.mjs phone
  ```

Hooks must be enabled in Gemini CLI (`hooksConfig.enabled`). If you'd rather not use an extension:
`node packages/guard/bin/countersign-guard.mjs protect gemini-cli` adds the hooks to `~/.gemini/settings.json`.

## Antigravity CLI

Antigravity CLI replaced Gemini CLI for most users. Its hooks can ask you, so it behaves like Claude Code:

```bash
node packages/guard/bin/countersign-guard.mjs protect antigravity     # writes ~/.gemini/config/hooks.json
```

Or convert the Gemini extension with `agy plugin import gemini`. Antigravity's hook format is new;
if a call isn't checked as you expect, `countersign-guard log` shows what the guard saw.
