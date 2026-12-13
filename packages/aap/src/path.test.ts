import { describe, expect, it } from 'vitest'
import { FixedClock } from './clock.js'
import { sha256 } from './crypto.js'
import { BASIC_AGENT_AUTHORITY, BASIC_AGENT_AUTHORITY_URI } from './example-policy.js'
import { NonceLedger } from './nonce.js'
import { PendingAuthorizationStore } from './pending.js'
import { ImmutablePolicyResolver } from './policy-resolver.js'
import { PolicySchema, evaluateToolCall, type Policy } from 'adap-policy'
import { runAuthorityPath, type ExecutionContext } from './path.js'
import {
  createIdentity,
  signApproval,
  signDelegation,
  signIntent,
  unsignedDelegation,
  type SignedIntent,
} from './protocol.js'

const NOW = new Date('2026-10-06T18:00:00.000Z')
const ISSUED = NOW.toISOString()
const EXPIRES = new Date(NOW.getTime() + 15 * 60 * 1000).toISOString()

function harness(maxAmount: number) {
  const principal = createIdentity('prn_example')
  const personal = createIdentity('agt_personal')
  const signer = createIdentity('reference-runtime')
  const directory = new Map([
    [principal.id, principal.publicKey],
    [personal.id, personal.publicKey],
  ])
  const root = signDelegation(
    {
      delegation_id: 'del_root',
      issuer: principal.id,
      subject: personal.id,
      capabilities: [{ action: 'apply', target: 'resource/*', delegable: false }],
      constraints: { max_amount: maxAmount },
      issued_at: ISSUED,
      expires_at: EXPIRES,
    },
    principal
  )
  let executions = 0
  const contexts: ExecutionContext[] = []
  const pendingStore = new PendingAuthorizationStore()
  const policyResolver = new ImmutablePolicyResolver()
  policyResolver.register(BASIC_AGENT_AUTHORITY, BASIC_AGENT_AUTHORITY_URI)

  async function apply(amount: number, nonce: string, approval = false) {
    const intent: SignedIntent = signIntent(
      {
        intent_id: `int_${nonce}`,
        actor: personal.id,
        delegation_chain: [root.delegation_id],
        action: 'apply',
        target: 'resource/example',
        parameters: { amount, note: 'example' },
        nonce,
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      personal
    )
    const ledger = new NonceLedger()
    const pending = await runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
      chain: [root],
      intent,
      directory,
      policy: BASIC_AGENT_AUTHORITY,
      policyUri: BASIC_AGENT_AUTHORITY_URI,
      clock: new FixedClock(NOW),
      ledger,
      pendingStore,
      policyResolver,
      signer,
      execute: (ctx) => {
        executions += 1
        contexts.push(ctx)
        return { ok: true }
      },
    })
    if (!approval || pending.decision !== 'REQUIRE_HUMAN') return pending
    return runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
      chain: [root],
      intent,
      directory,
      policy: BASIC_AGENT_AUTHORITY,
      policyUri: BASIC_AGENT_AUTHORITY_URI,
      clock: new FixedClock(NOW),
      ledger,
      pendingStore,
      policyResolver,
      signer,
      approval: signApproval(
        {
          intent_hash: pending.intentHash,
          approver_id: principal.id,
          approved_at: ISSUED,
          decision: 'APPROVE',
          agent_id: personal.id,
          delegation_chain_hash: sha256([unsignedDelegation(root)]),
          policy_content_hash: pending.policyHash,
          matched_rule_id: pending.ruleId,
        },
        principal
      ),
      execute: (ctx) => {
        executions += 1
        contexts.push(ctx)
        return { ok: true }
      },
    })
  }

  return { apply, executions: () => executions, contexts }
}

describe('authority then policy', () => {
  it('blocks an amount the delegation allows when the policy caps it, and approval cannot override the block', async () => {
    const gate = harness(800)
    const blocked = await gate.apply(610, 'nonce-block', true)
    expect(blocked.decision).toBe('BLOCK')
    expect(blocked.ruleId).toBe('block_over_cap')
    expect(blocked.executed).toBe(false)
    expect(gate.executions()).toBe(0)
    expect(blocked.receipt.execution?.executed).toBe(false)
  })
})

describe('exclusive nonce claim before execution', () => {
  it('lets only one concurrent ALLOW with the same signed intent reach the executor', async () => {
    const principal = createIdentity('prn_example')
    const agent = createIdentity('agt_reader')
    const signer = createIdentity('reference-runtime')
    const directory = new Map([
      [principal.id, principal.publicKey],
      [agent.id, agent.publicKey],
    ])
    const root = signDelegation(
      {
        delegation_id: 'del_root',
        issuer: principal.id,
        subject: agent.id,
        capabilities: [{ action: 'read', target: 'resource/*' }],
        constraints: { max_amount: 500 },
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      principal
    )
    const intent = signIntent(
      {
        intent_id: 'int_concurrent',
        actor: agent.id,
        delegation_chain: [root.delegation_id],
        action: 'read',
        target: 'resource/example',
        parameters: {},
        nonce: 'nonce-concurrent',
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      agent
    )
    const ledger = new NonceLedger()
    const pendingStore = new PendingAuthorizationStore()
    const policyResolver = new ImmutablePolicyResolver()
    policyResolver.register(BASIC_AGENT_AUTHORITY, BASIC_AGENT_AUTHORITY_URI)
    let releaseFirst!: () => void
    const hold = new Promise<void>((resolve) => {
      releaseFirst = resolve
    })
    let signalClaimed!: () => void
    const claimed = new Promise<void>((resolve) => {
      signalClaimed = resolve
    })
    let executions = 0

    const run = () =>
      runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
        chain: [root],
        intent,
        directory,
        policy: BASIC_AGENT_AUTHORITY,
        policyUri: BASIC_AGENT_AUTHORITY_URI,
        clock: new FixedClock(NOW),
        ledger,
        pendingStore,
        policyResolver,
        signer,
        execute: async () => {
          executions += 1
          signalClaimed()
          await hold
          return { ok: true }
        },
      })

    const firstPromise = run()
    await claimed
    const second = await run()
    releaseFirst()
    const first = await firstPromise

    expect(first.decision).toBe('ALLOW')
    expect(first.executed).toBe(true)
    expect(second.decision).toBe('BLOCK')
    expect(second.reason).toBe('nonce_in_flight_or_used')
    expect(second.executed).toBe(false)
    expect(executions).toBe(1)
  })
})

describe('unsupported policy actions', () => {
  it('rejects DEFER and SIMULATE before any executor and executes only ALLOW', async () => {
    expect(() =>
      PolicySchema.parse({
        version: '1.0.0',
        policyName: 'defer-doc',
        targetAgents: ['*'],
        defaultAction: 'BLOCK',
        rules: [
          { ruleId: 'd', action: 'DEFER', condition: "tool.name == 'read'", alertSeverity: 'LOW' },
        ],
      }),
    ).toThrow()

    const bypass = {
      version: '1.0.0',
      policyName: 'defer-doc',
      targetAgents: ['*'],
      defaultAction: 'BLOCK',
      rules: [
        { ruleId: 'd', action: 'DEFER', condition: "tool.name == 'read'", alertSeverity: 'LOW' },
      ],
    } as unknown as Policy
    expect(evaluateToolCall({ policy: bypass, toolName: 'read', agentRole: 'agt_reader' }).action).toBe(
      'BLOCK',
    )
    expect(() => new ImmutablePolicyResolver().register(bypass, 'defer-doc@1')).toThrow()

    const principal = createIdentity('prn_example')
    const agent = createIdentity('agt_reader')
    const signer = createIdentity('reference-runtime')
    const directory = new Map([
      [principal.id, principal.publicKey],
      [agent.id, agent.publicKey],
    ])
    const root = signDelegation(
      {
        delegation_id: 'del_root',
        issuer: principal.id,
        subject: agent.id,
        capabilities: [{ action: 'read', target: 'resource/*' }],
        constraints: { max_amount: 500 },
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      principal,
    )
    const intent = signIntent(
      {
        intent_id: 'int_actions',
        actor: agent.id,
        delegation_chain: [root.delegation_id],
        action: 'read',
        target: 'resource/example',
        parameters: {},
        nonce: 'nonce-actions',
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      agent,
    )
    let executions = 0
    const blocked = await runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
      chain: [root],
      intent,
      directory,
      policy: bypass,
      policyUri: 'defer-doc@1',
      clock: new FixedClock(NOW),
      ledger: new NonceLedger(),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver: new ImmutablePolicyResolver(),
      signer,
      execute: () => {
        executions += 1
        return { ok: true }
      },
    })
    expect(blocked.decision).toBe('BLOCK')
    expect(blocked.executed).toBe(false)
    expect(executions).toBe(0)

    const allowPolicy: Policy = {
      version: '1.0.0',
      policyName: 'allow-read-only',
      targetAgents: ['*'],
      defaultAction: 'BLOCK',
      rules: [
        { ruleId: 'allow_read', action: 'ALLOW', condition: "tool.name == 'read'", alertSeverity: 'LOW' },
      ],
    }
    const resolver = new ImmutablePolicyResolver()
    resolver.register(allowPolicy, 'allow-read-only@1')
    const allowed = await runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
      chain: [root],
      intent: signIntent(
        {
          intent_id: 'int_allow',
          actor: agent.id,
          delegation_chain: [root.delegation_id],
          action: 'read',
          target: 'resource/example',
          parameters: {},
          nonce: 'nonce-allow-only',
          issued_at: ISSUED,
          expires_at: EXPIRES,
        },
        agent,
      ),
      directory,
      policy: allowPolicy,
      policyUri: 'allow-read-only@1',
      clock: new FixedClock(NOW),
      ledger: new NonceLedger(),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver: resolver,
      signer,
      execute: () => {
        executions += 1
        return { ok: true }
      },
    })
    expect(allowed.decision).toBe('ALLOW')
    expect(allowed.executed).toBe(true)
    expect(executions).toBe(1)
  })

  it('fails closed when rootAuthority or revocationCheck rejects', async () => {
    const principal = createIdentity('prn_example')
    const agent = createIdentity('agt_example')
    const signer = createIdentity('reference-runtime')
    const directory = new Map([
      [principal.id, principal.publicKey],
      [agent.id, agent.publicKey],
      [signer.id, signer.publicKey],
    ])
    const root = signDelegation(
      {
        delegation_id: 'del_root',
        issuer: principal.id,
        subject: agent.id,
        capabilities: [{ action: 'read', target: 'resource/*', delegable: true }],
        constraints: { max_amount: 500 },
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      principal,
    )
    const policyResolver = new ImmutablePolicyResolver()
    policyResolver.register(BASIC_AGENT_AUTHORITY, BASIC_AGENT_AUTHORITY_URI)

    const rootDenied = await runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
      chain: [root],
      intent: signIntent(
        {
          intent_id: 'int_hooks',
          actor: agent.id,
          delegation_chain: [root.delegation_id],
          action: 'read',
          target: 'resource/example',
          parameters: {},
          nonce: 'nonce-hooks-root',
          issued_at: ISSUED,
          expires_at: EXPIRES,
        },
        agent,
      ),
      directory,
      policy: BASIC_AGENT_AUTHORITY,
      policyUri: BASIC_AGENT_AUTHORITY_URI,
      clock: new FixedClock(NOW),
      ledger: new NonceLedger(),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver,
      signer,
      rootAuthority: { mayIssueRoot: () => false },
      execute: () => ({ ok: true }),
    })
    expect(rootDenied.decision).toBe('BLOCK')
    expect(rootDenied.ruleId).toBe('root_not_authorized')
    expect(rootDenied.executed).toBe(false)

    const revoked = await runAuthorityPath({
      unsafeDevAllowUnconfiguredChecks: true,
      chain: [root],
      intent: signIntent(
        {
          intent_id: 'int_hooks_rev',
          actor: agent.id,
          delegation_chain: [root.delegation_id],
          action: 'read',
          target: 'resource/example',
          parameters: {},
          nonce: 'nonce-hooks-rev',
          issued_at: ISSUED,
          expires_at: EXPIRES,
        },
        agent,
      ),
      directory,
      policy: BASIC_AGENT_AUTHORITY,
      policyUri: BASIC_AGENT_AUTHORITY_URI,
      clock: new FixedClock(NOW),
      ledger: new NonceLedger(),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver,
      signer,
      revocationCheck: () => 'revoked',
      execute: () => ({ ok: true }),
    })
    expect(revoked.decision).toBe('BLOCK')
    expect(revoked.ruleId).toBe('revoked')
    expect(revoked.executed).toBe(false)
  })

  it('blocks a child chain when the parent delegation id is revoked', async () => {
    const principal = createIdentity('prn_example')
    const agentA = createIdentity('agt_a')
    const agentB = createIdentity('agt_b')
    const signer = createIdentity('reference-runtime')
    const directory = new Map([
      [principal.id, principal.publicKey],
      [agentA.id, agentA.publicKey],
      [agentB.id, agentB.publicKey],
    ])
    const parent = signDelegation(
      {
        delegation_id: 'del_parent',
        issuer: principal.id,
        subject: agentA.id,
        capabilities: [{ action: 'read', target: 'resource/*', delegable: true }],
        constraints: { max_amount: 500 },
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      principal,
    )
    const child = signDelegation(
      {
        delegation_id: 'del_child',
        issuer: agentA.id,
        subject: agentB.id,
        parent_delegation_id: parent.delegation_id,
        capabilities: [{ action: 'read', target: 'resource/example', delegable: false }],
        constraints: { max_amount: 500 },
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      agentA,
    )
    const intent = signIntent(
      {
        intent_id: 'int_child',
        actor: agentB.id,
        delegation_chain: [parent.delegation_id, child.delegation_id],
        action: 'read',
        target: 'resource/example',
        parameters: {},
        nonce: 'nonce-child-revoke',
        issued_at: ISSUED,
        expires_at: EXPIRES,
      },
      agentB,
    )
    const shared = {
      unsafeDevAllowUnconfiguredChecks: true as const,
      chain: [parent, child],
      intent,
      directory,
      policy: BASIC_AGENT_AUTHORITY,
      policyUri: BASIC_AGENT_AUTHORITY_URI,
      clock: new FixedClock(NOW),
      pendingStore: new PendingAuthorizationStore(),
      policyResolver: new ImmutablePolicyResolver(),
      signer,
    }
    shared.policyResolver.register(BASIC_AGENT_AUTHORITY, BASIC_AGENT_AUTHORITY_URI)

    let calls = 0
    const allowed = await runAuthorityPath({
      ...shared,
      ledger: new NonceLedger(),
      revocationCheck: () => 'active',
      execute: () => {
        calls += 1
        return { ok: true }
      },
    })
    expect(allowed.decision).toBe('ALLOW')
    expect(calls).toBe(1)

    const blocked = await runAuthorityPath({
      ...shared,
      intent: signIntent(
        {
          intent_id: 'int_child_revoked',
          actor: agentB.id,
          delegation_chain: [parent.delegation_id, child.delegation_id],
          action: 'read',
          target: 'resource/example',
          parameters: {},
          nonce: 'nonce-child-revoked',
          issued_at: ISSUED,
          expires_at: EXPIRES,
        },
        agentB,
      ),
      ledger: new NonceLedger(),
      revocationCheck: (delegationId) => (delegationId === parent.delegation_id ? 'revoked' : 'active'),
      execute: () => {
        calls += 1
        return { ok: true }
      },
    })
    expect(blocked.decision).toBe('BLOCK')
    expect(blocked.ruleId).toBe('revoked')
    expect(blocked.executed).toBe(false)
    expect(calls).toBe(1)
  })
})
