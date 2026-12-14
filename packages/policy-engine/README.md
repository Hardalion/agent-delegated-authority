# adap-policy

Reference implementation of the [ADAP](https://github.com/hardalion/agent-delegated-authority) policy evaluator.

Apache 2.0. Reference implementation maintained by Hardalion. The package name is not part of the protocol.

## CLI

From a clone of this repository, run `pnpm build` first.

```bash
node packages/policy-engine/dist/cli.js --help
node packages/policy-engine/dist/cli.js --tool apply --agent agt_reader --args "{\"amount\":800}" --json
node packages/policy-engine/dist/cli.js --policy-file ./policy.yaml --tool read --agent agt_reader
```

Exit code `1` = `BLOCK`. Exit code `0` = allowed or requires human review.

### Check how BLOCK rules handle missing arguments

```bash
node packages/policy-engine/dist/cli.js lint ./policy.yaml
```

`adap-policy lint <policy-file>` reads YAML or JSON without running a tool call.
It warns once per rule and argument path when a `BLOCK` rule uses `args.*` or
`tool.args.*` on either side of `!=`. A missing operand makes that comparison
false. Other rules can still match.

For example, `args.currency != 'EUR'` does not block an omitted currency.
To require EUR for payments, use `defaultAction: BLOCK` and restrict the
payment `ALLOW` rule to `tool.name == 'pay' && args.currency == 'EUR'`.
Check that no other rule allows the same payment without this condition.

Lint exits with `0` for no warnings, `1` for warnings on stderr, or `2` for
usage, file, schema or tokenization errors. It checks this specific pattern
only. It does not validate the full condition grammar or change decisions.

## Programmatic

```typescript
import { evaluateToolCall } from 'adap-policy'

const decision = evaluateToolCall({
  policy: 'basic-agent-authority',
  toolName: 'apply',
  toolArgs: { amount: 800 },
  agentRole: 'agt_reader',
})
```

## Bundled example

`basic-agent-authority` demonstrates protocol semantics. Pin: `basic-agent-authority@1.0.0`.

Specification: [github.com/hardalion/agent-delegated-authority](https://github.com/hardalion/agent-delegated-authority)
