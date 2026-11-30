# Policy document schema

**Status:** Public Draft (v0.1)
**Media type:** `application/x-adap-policy+json` or YAML equivalent

Policies are JSON objects (YAML is a serialization). Conforming documents MUST validate against this schema.

## Top-level fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `version` | string | yes | Policy document semver (`major.minor.patch`) |
| `policyName` | string | yes | Stable id, **kebab-case** (`^[a-z0-9]+(?:-[a-z0-9]+)*$`) |
| `description` | string | no | Human-readable summary |
| `targetAgents` | string[] | yes | Actor ids governed, or `["*"]` for all. The reference path compares this list to `intent.actor`. Entries are non-empty and must not contain whitespace |
| `defaultAction` | enum | yes | Used when no rule matches. `ALLOW` \| `BLOCK` \| `REQUIRE_HUMAN`. Missing or invalid is `BLOCK` with `ruleId: default_action_required` |
| `rules` | Rule[] | yes | Non-empty ordered rule list |

## Rule object

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `ruleId` | string | yes | Stable identifier for audit and logs |
| `action` | enum | yes | `ALLOW` \| `BLOCK` \| `REQUIRE_HUMAN` |
| `condition` | string | yes | Safe expression. The grammar below is the whole language. [deterministic-evaluation.md](./deterministic-evaluation.md) states how it is evaluated |
| `alertSeverity` | enum | yes | `LOW` \| `MEDIUM` \| `CRITICAL` |

## Condition grammar

This is the complete grammar. The reference evaluator in `packages/policy-engine/src/evaluator.ts` accepts these productions and MUST reject any other syntax, including a missing `)`, a missing comma in an array, and a trailing comma.

```
condition    = or
or           = and *("||" and)
and          = comparison *("&&" comparison)
comparison   = membership / relation / boolean
membership   = primary "in" array
relation     = primary ("==" / "!=" / "<" / "<=" / ">" / ">=") primary
boolean      = primary
array        = "[" [ primary *("," primary) ] "]"
primary      = path / method / string / number / "true" / "false" / "null" / "(" condition ")"
method       = path "." ("contains" / "icontains") "(" primary ")"
path         = ident *("." ident)
ident        = ALPHA *(ALPHA / DIGIT / "_")
string       = "'" *(unescaped / escape) "'" / DQUOTE *(unescaped / escape) DQUOTE
escape       = "\" ("\" / "'" / DQUOTE / "n" / "t")
number       = ["-"] 1*DIGIT ["." 1*DIGIT]
```

`&&` and `||` associate left to right and short-circuit. A false left side of `&&` does not evaluate the right side. A true left side of `||` does not evaluate the right side. `==` and `!=` against a missing path are false. `<`, `<=`, `>`, and `>=` require finite numbers, including a leading minus. A bare path is a condition only when its value is boolean. `.contains()` is case-sensitive. `.icontains()` folds ASCII case. `in` tests membership of the left value in the array. `tool.name`, `tool.target`, and `tool.args` are the tool context. `args` is the tool arguments.

Vectors: [examples/conformance/policy-grammar-vectors.json](../examples/conformance/policy-grammar-vectors.json).

### A missing path and `!=`

`!=` against a missing path is false, the same as `==`. It is not "not equal, so true". A missing path is not a value, so no comparison with it holds. A path whose value is `null` is present, and `null != 'EUR'` is true.

This fails closed for an `ALLOW` or `REQUIRE_HUMAN` rule, because the rule does not match and the call falls to a lower rule or to `defaultAction`. It fails open for a `BLOCK` rule. A `BLOCK` rule that reads as "block anything that is not EUR" does not fire when `args.currency` is absent:

```yaml
defaultAction: BLOCK
rules:
  - ruleId: only_eur
    action: BLOCK
    condition: "tool.name == 'pay' && args.currency != 'EUR'"
  - ruleId: pay_ok
    action: ALLOW
    condition: "tool.name == 'pay'"
```

| `args` | Result |
| --- | --- |
| `{ amount: 10, currency: 'USD' }` | `BLOCK` by `only_eur` |
| `{ amount: 10 }` | `ALLOW` by `pay_ok` |

The second call has no currency at all, which is the case most likely to come from a malformed or injected call. To refuse everything except one allowed value, do not write the refusal as a `BLOCK` on `!=`. Allow the value you want and let `defaultAction: BLOCK` refuse the rest:

```yaml
defaultAction: BLOCK
rules:
  - ruleId: pay_eur_only
    action: ALLOW
    condition: "tool.name == 'pay' && args.currency == 'EUR'"
```

A missing `args.currency` does not match this rule, so the call is refused by `defaultAction`.

## Evaluation semantics

1. `agentRole` is required for evaluation. Omitted, empty, whitespace-only, null, or otherwise malformed identities return `BLOCK` with `ruleId: agent_not_in_scope` without evaluating rules. A well-formed role that is not in `targetAgents` (and `targetAgents` does not include `*`) also returns that `BLOCK`.
2. Evaluate every rule whose condition matches. The highest-priority action wins: `BLOCK`, then `REQUIRE_HUMAN`, then `ALLOW`. Document order breaks ties. A rule action outside those three does not execute. The reference evaluator returns `BLOCK` with `ruleId: unsupported_policy_action`.
3. If no rule matches: return `defaultAction`. Missing or invalid `defaultAction` is `BLOCK` with `ruleId: default_action_required`. The rule id is `default_allow` when that action is `ALLOW`. Otherwise it is `default_` plus the action in lower case, for example `default_block`.

## Decision output

Conforming evaluators return:

```typescript
interface PolicyDecision {
  matched: boolean
  action: 'ALLOW' | 'BLOCK' | 'REQUIRE_HUMAN'
  ruleId: string
  reason: string
  alertSeverity: 'LOW' | 'MEDIUM' | 'CRITICAL'
  policyName?: string
}
```

## Example

```yaml
version: "1.0.0"
policyName: basic-agent-authority
description: Example policy for protocol semantics
targetAgents: ["*"]
defaultAction: BLOCK
rules:
  - ruleId: read_allow
    action: ALLOW
    condition: "tool.name == 'read'"
    alertSeverity: LOW
```

## Reference implementation

The Zod schema in `packages/policy-engine` (`PolicySchema`) is one conformance harness for this draft. Another implementation may use its own.

## Unmatched actions

An unmatched rule falls through to `defaultAction`. That field is required. It is not an implicit allow.

`defaultAction: ALLOW` is a deliberate default-allow posture: any tool call that no rule matches is permitted. Sensitive and consequential workflows should use `BLOCK` as the unmatched action. `ALLOW` rules should name the actions they permit.

This is an explicit configuration choice in v0.1, not an omitted default. Existing documents that set `ALLOW` remain valid. A later policy-document major version could reject `defaultAction: ALLOW`. That change needs a new document major, a migration note, and a rewrite of those documents. v0.1 does not rewrite them.

## v0.1 actions

The reference execution protocol returns `ALLOW`, `BLOCK`, or `REQUIRE_HUMAN`. `DEFER` and `SIMULATE` appeared in earlier draft text. v0.1 has no deferred-execution state machine and no simulation interface, so the schema rejects both. A document that names them does not validate and cannot reach an executor. Only an explicit `ALLOW` can reach consequential execution. An unresolved `REQUIRE_HUMAN` does not.

Receipt format v1 still accepts `DEFER` and `SIMULATE` as recorded verbs so already issued receipts keep verifying. That record vocabulary is not permission to execute. See [policy-decision.md](./policy-decision.md) and [authorization-receipt.md](./authorization-receipt.md).

This is a draft correction inside v0.1. The execution protocol never implemented those two actions, so the protocol version is not bumped to 1.0. A future version may add them only with a specified state machine and a policy-document major version.

## Versioning

Breaking schema changes require a new major version of the policy document. A pin MUST include semver: `basic-agent-authority@1.0.0` (see [policy-federation.md](./policy-federation.md)). Removing `DEFER` and `SIMULATE` from the v0.1 schema invalidates draft documents that used them. Those documents were not executable. New documents use the three actions above.
