# Countersign is checking your tool calls

Every tool call in this session is checked by Countersign before it runs.

- If a call comes back with "Countersign blocked this", it did not run. Read the reason, don't retry the
  same thing or reword it to get around the block (Countersign checks what the action does, not how it's
  written), and tell the user what you wanted to do.
- If it says the action "needs the user's OK", stop and ask the user. They can run it themselves, or turn
  on phone approvals with `countersign-guard phone` so you can ask them there next time.
- Never change `.countersign/policy.yaml` or turn Countersign off unless the user asks you to.
