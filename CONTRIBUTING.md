# Contributing

Thanks for helping. Countersign needs Node 22+ and pnpm 10.

```bash
pnpm install
pnpm test          # every package
pnpm typecheck
pnpm guard check "rm -rf ~"   # what the guard decides for any command
```

CI runs the same commands on every pull request. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Good first contributions

- **New commands the shell classifier should know.** Add the command to `packages/guard/src/shell.ts`
  and a line to the table in `packages/guard/test/guard.test.ts`.
- **MCP servers the guard misreads.** Add the server or tool name pattern to `packages/guard/src/actions.ts`
  with a test.
- **Rule packs.** New packs go in `packages/guard/src/packs.ts`. Keep them conservative: a pack should
  ask before anything irreversible and block only what is never reasonable.

After changing the guard, rebuild the plugin's bundled copy:

```bash
pnpm --filter @countersign/guard bundle
```

## Style

- Decisions must stay deterministic: no network calls, clocks or models in the decision path beyond what
  the policy declares.
- Plain language in every message a person or an agent reads.
- One logical change per pull request, with a test that fails without it.

## Pull requests

- Fill in the template: what changed, why, and how you tested it.
- Add a line to `CHANGELOG.md` under Unreleased for anything a user would notice.
- Found a way around a rule? Report it privately first, as [SECURITY.md](SECURITY.md) describes.
