# Try it yourself

Five ways to see Countersign work, from a one-minute demo to protecting your own agent. You need Node 22+ and pnpm 10.

```bash
pnpm install
```

## 1. Watch it stop a hijacked agent (1 minute)

```bash
pnpm demo
```

A scripted support agent reads a ticket with a prompt injection in it and tries to email the customer list out, refund more than was paid, approve its own refund, retry a payment and get the maths wrong. Each step prints what Countersign did and why. Nothing needs a real API or an LLM.

## 2. Approve a whole batch at once (1 minute)

```bash
pnpm demo:changesets
```

A finance agent stages a run of supplier invoice payments in rupees. Countersign rejects the duplicate, the unverified vendor and the bank-detail change, checks the totals across the whole batch, and asks one person to approve the set by typing the total. It then pays in order, and on a second run it undoes the payouts when an invoice changes after staging. The run ends with a signed receipt.

## 3. Protect Claude Code

In Claude Code, run `/plugin marketplace add AkshitTiwarii/countersign` and then `/plugin install countersign@countersign`. Ask Claude to `rm -rf` a folder outside the project, force-push to main, or read `.env` and then `curl` something out, and watch what happens. See every decision with:

```bash
node packages/guard/bin/countersign-guard.mjs log
node packages/guard/bin/countersign-guard.mjs check "git push --force origin main"
```

## 4. Put a real MCP server behind it

```bash
cd examples/refund-demo
pnpm exec countersign mcp --server-id support -- node fake-mcp.mjs
```

Point Claude Code, Cursor or any MCP client at that command instead of the server itself. Tools are pinned on first use, so if a server quietly changes a tool's description later, that tool is quarantined until a person reviews it. `npx tsx smoke-mcp.ts` runs the same thing end to end.

## 5. Run the test suites

```bash
pnpm test                 # engine, server (SQLite), SDK and adapters
pnpm typecheck
```

Every server guarantee also runs against Postgres when you give it a database:

```bash
COUNTERSIGN_TEST_PG_URL=postgres://... pnpm --filter @countersign/server test
```

Each test uses its own schema and drops it afterwards.
