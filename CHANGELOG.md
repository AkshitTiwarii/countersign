# Changelog

Notable changes to the open-source packages. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added
- README banner, demo recording and `scripts/readme-assets.mjs` to regenerate them from the real guard.
- CI (typecheck, tests, lint and build), Dependabot and CodeQL.
- Code of Conduct, issue forms and a pull request template.

### Fixed
- The guard now asks before `aws s3 rb`, `gsutil rb`, `rclone purge`, `rclone rmdirs`, `rclone deletefile` and `rclone sync`.

## [0.2.0] guard, 2026-11-26

### Added
- `@countersign/guard`: the local guard behind the Claude Code plugin, the Gemini CLI extension, the
  OpenClaw plugin and the Antigravity hooks.
- The shield: data-flow checks after secrets are read, token scoping, prompt-injection warnings,
  MCP tool pinning, typo-squat checks on installs and persistence checks.
- `undo`, `scan`, `phone` approvals through ntfy, and the hash-chained log with `verify`.

## [0.1.0] server, SDK and Python client, 2026-11-26

### Added
- `@countersign/server`: decision server, approval pages, Slack approvals, credential broker, change
  sets with signed receipts, audit checkpoints, MCP proxies and Postgres support.
- `@countersign/sdk` and the `countersign` Python client, with OpenAI Agents SDK and LangGraph adapters.
