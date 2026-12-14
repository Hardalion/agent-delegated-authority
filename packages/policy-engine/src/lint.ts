import { tokenize } from './evaluator.js'
import type { Policy } from './schema.js'

// Only direct path operands of != are in scope. A method such as
// args.tags.contains('x') already produces a boolean.
function inequalityPaths(condition: string): Set<string> {
  const tokens = tokenize(condition.trim())
  const paths = new Set<string>()
  for (let i = 0; i < tokens.length; i++) {
    const root = tokens[i]!
    if (root.type !== 'ident') continue
    const before = tokens[i - 1]
    const parts = [root.value]
    while (tokens[i + 1]?.type === 'dot') {
      const member = tokens[i + 2]
      if (member?.type !== 'ident' && member?.type !== 'op') break
      parts.push(member.value)
      i += 2
    }
    const after = tokens[i + 1]
    if (after?.type === 'lparen') continue
    if (
      (before?.type === 'op' && before.value === '!=') ||
      (after?.type === 'op' && after.value === '!=')
    ) {
      const path = parts.join('.')
      if (path.startsWith('args.') || path.startsWith('tool.args.')) paths.add(path)
    }
  }
  return paths
}

/** Warn about the comparison only. Other clauses or rules can still block. */
export function lintPolicy(policy: Policy): string[] {
  const warnings: string[] = []
  for (const rule of policy.rules) {
    if (rule.action !== 'BLOCK') continue
    for (const path of inequalityPaths(rule.condition)) {
      warnings.push(
        `BLOCK rule ${JSON.stringify(rule.ruleId)} compares ${path} with !=. ` +
        'The comparison is false when the field is missing. ' +
        'If required, check the expected value in an ALLOW rule with defaultAction: BLOCK.',
      )
    }
  }
  return warnings
}
