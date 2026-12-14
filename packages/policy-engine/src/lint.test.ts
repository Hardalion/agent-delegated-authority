import { describe, expect, it } from 'vitest'
import { evaluateToolCall, parsePolicyDocument } from './engine.js'
import { lintPolicy } from './lint.js'
import type { PolicyRule } from './schema.js'

function policyWith(condition: string, action: PolicyRule['action'] = 'BLOCK') {
  return parsePolicyDocument(`version: "1.0.0"
policyName: payment-policy
targetAgents: ["*"]
defaultAction: BLOCK
rules:
  - ruleId: check_payment
    action: ${action}
    condition: ${JSON.stringify(condition)}
    alertSeverity: CRITICAL
`)
}

describe('policy lint for missing arguments (#64)', () => {
  it('identifies the rule and path without exposing the compared value', () => {
    const policy = policyWith("tool.name == 'pay' && args.currency != 'EUR'")
    const warnings = lintPolicy(policy)
    expect(warnings).toHaveLength(1)
    expect(warnings[0]).toContain('check_payment')
    expect(warnings[0]).toContain('args.currency')
    expect(warnings[0]).toContain('false')
    expect(warnings[0]).not.toContain('EUR')
  })

  it('checks either operand, nested paths and tool.args, once per path per rule', () => {
    const policy = policyWith(
      "('EUR' != tool . args . payment.currency) || args.region != tool.args.payment.currency",
    )
    const warnings = lintPolicy(policy)
    expect(warnings).toHaveLength(2)
    expect(warnings[0]).toContain('tool.args.payment.currency')
    expect(warnings[1]).toContain('args.region')
  })

  it('keeps warnings for separate rules and leaves their decisions unchanged', () => {
    const policy = policyWith("args.currency != 'EUR'")
    policy.rules.push({ ...policy.rules[0]!, ruleId: 'second_check' })
    const call = { policy, toolName: 'pay', agentRole: 'agt_pay' }
    const before = evaluateToolCall(call)
    const warnings = lintPolicy(policy)
    expect(warnings).toHaveLength(2)
    expect(warnings[1]).toContain('second_check')
    expect(evaluateToolCall(call)).toEqual(before)
    expect(before.ruleId).toBe('default_block')
  })

  it.each([
    "args.currency == 'EUR'",
    "tool.name != 'pay'",
    "context.args.currency != 'EUR'",
    "args.note.contains('args.currency != x') != true",
    "false != args.tags.contains('a')",
    'args.note == "args.currency != x"',
  ])('ignores unrelated comparisons and quoted text in %s', (condition) => {
    expect(lintPolicy(policyWith(condition))).toEqual([])
  })

  it.each(['ALLOW', 'REQUIRE_HUMAN'] as const)('skips %s rules', (action) => {
    expect(lintPolicy(policyWith("args.currency != 'EUR'", action))).toEqual([])
  })

  it('accepts a positive allow condition with a blocking default', () => {
    const policy = policyWith("tool.name == 'pay' && args.currency == 'EUR'", 'ALLOW')
    expect(lintPolicy(policy)).toEqual([])
    const call = { policy, toolName: 'pay', agentRole: 'agt_pay' }
    expect(evaluateToolCall(call).action).toBe('BLOCK')
    expect(evaluateToolCall({ ...call, toolArgs: { currency: 'EUR' } }).action).toBe('ALLOW')
  })
})
