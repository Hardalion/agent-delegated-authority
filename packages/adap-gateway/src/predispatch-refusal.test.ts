import { describe, expect, it, vi } from 'vitest'
import { verifyAuthorizationReceipt, type AuthorizationReceiptV1 } from 'adap-receipt'
import {
  createIdentity,
  FixedClock,
  hashMcpToolDefinition,
  ImmutablePolicyResolver,
  MemoryAuthorityDirectory,
  NonceLedger,
  PendingAuthorizationStore,
  signDelegation,
  signIntent,
} from 'adap-core'
import type { Policy } from 'adap-policy'
import type { CredentialBroker } from './credentials.js'
import { MemorySecurityEventSink } from './events.js'
import { executeAuthorized, type GatewayExecuteInput, type GatewayExecuteResult } from './executor.js'
import { createGatewayServer } from './server.js'

const NOW = new Date('2026-10-06T18:00:00.000Z')
const ISSUED = NOW.toISOString()
const EXPIRES = new Date(NOW.getTime() + 15 * 60 * 1000).toISOString()
const AUDIENCE = 'https://gw.example'

const TOOL = {
  server_id: 'crm',
  tool_name: 'getCustomer',
  description: 'Read one customer record',
  input_schema: { type: 'object', properties: { customer_id: { type: 'string' } } },
}

function fixture(
  action: string,
  grantTarget: string,
  constraints: Record<string, string | number | boolean> = {},
) {
  const principal = createIdentity('prn_example')
  const agent = createIdentity('agt_example')
  const signer = createIdentity('reference-runtime')
  const directory = new MemoryAuthorityDirectory([
    {
      identityId: principal.id,
      kid: principal.kid,
      alg: 'Ed25519',
      publicKey: principal.publicKey,
      status: 'active',
      kind: 'human',
    },
    {
      identityId: agent.id,
      kid: agent.kid,
      alg: 'Ed25519',
      publicKey: agent.publicKey,
      status: 'active',
      kind: 'agent',
    },
  ])
  const root = signDelegation(
    {
      delegation_id: 'del_root',
      issuer: principal.id,
      subject: agent.id,
      capabilities: [{ action, target: grantTarget, delegable: false }],
      constraints,
      issued_at: ISSUED,
      expires_at: EXPIRES,
      aud: AUDIENCE,
    },
    principal,
  )
  const policy: Policy = {
    version: '1.0.0',
    policyName: 'allow-call',
    targetAgents: ['*'],
    defaultAction: 'BLOCK',
    rules: [{ ruleId: 'allow_call', action: 'ALLOW', condition: `tool.name == '${action}'`, alertSeverity: 'LOW' }],
  }
  const resolver = new ImmutablePolicyResolver()
  resolver.register(policy, 'allow-call@1')
  const gateway = createGatewayServer({
    audience: AUDIENCE,
    directory,
    rootAuthority: { mayIssueRoot: () => true },
    approvalPolicy: { isHuman: (id) => directory.lookup(id)?.kind === 'human' },
    revocationCheck: () => 'active',
  })
  return { principal, agent, signer, root, policy, resolver, gateway, action }
}

function countingBroker(overrides: Partial<CredentialBroker> = {}) {
  let resolves = 0
  let executes = 0
  const broker: CredentialBroker = {
    async resolveHandle(action, target) {
      resolves += 1
      if (overrides.resolveHandle) return overrides.resolveHandle(action, target)
      return 'hdl_test'
    },
    async execute(handle, request) {
      executes += 1
      if (overrides.execute) return overrides.execute(handle, request)
      return { status: 'completed', correlationId: request.correlationId, body: { ok: true } }
    },
  }
  return { broker, calls: () => ({ resolves, executes }) }
}

async function run(
  env: ReturnType<typeof fixture>,
  nonce: string,
  target: string,
  extra: Partial<GatewayExecuteInput> & Pick<GatewayExecuteInput, 'broker'>,
): Promise<GatewayExecuteResult> {
  const intent = signIntent(
    {
      intent_id: `int_${nonce}`,
      actor: env.agent.id,
      delegation_chain: [env.root.delegation_id],
      action: env.action,
      target,
      parameters: { customer_id: 'c_1' },
      nonce,
      issued_at: ISSUED,
      expires_at: EXPIRES,
      aud: AUDIENCE,
    },
    env.agent,
  )
  return executeAuthorized({
    ...env.gateway,
    chain: [env.root],
    intent,
    policy: env.policy,
    policyUri: 'allow-call@1',
    ledger: new NonceLedger(),
    pendingStore: new PendingAuthorizationStore(),
    policyResolver: env.resolver,
    signer: env.signer,
    clock: new FixedClock(NOW),
    ...extra,
  })
}

function signedReceipt(result: GatewayExecuteResult): AuthorizationReceiptV1 {
  if (!result.receipt) throw new Error('expected a signed receipt')
  return result.receipt
}

describe('gateway refusal before the downstream call (#65)', () => {
  it('records a camelCase MCP tool name as BLOCK, not_dispatched, and does not run a folded action', async () => {
    const pin = hashMcpToolDefinition(TOOL)
    const env = fixture('crm.getCustomer', 'mcp/crm/getCustomer', { tool_definition_hash: pin })
    const ledger = new NonceLedger()
    const counted = countingBroker()
    const result = await run(env, 'nonce-camel', 'mcp/crm/getCustomer', {
      ledger,
      broker: counted.broker,
      mcpToolDefinitionHash: pin,
    })
    expect(result.decision).toBe('BLOCK')
    expect(result.ruleId).toBe('execution')
    expect(result.reason).toBe('canonicalization mismatch')
    expect(result.executed).toBe(false)
    expect(result.executionState).toBe('not_started')
    expect(counted.calls()).toEqual({ resolves: 0, executes: 0 })

    const receipt = signedReceipt(result)
    expect(receipt.decision.action).toBe('BLOCK')
    expect(receipt.decision.failureMode).toBe('RULE_VIOLATION')
    expect(receipt.execution?.outcome).toBe('not_dispatched')
    expect(receipt.execution?.executed).toBe(false)
    expect(receipt.execution?.toolDefinitionHash).toBe(pin)
    const offline = verifyAuthorizationReceipt(receipt, { publicKeySpki: env.signer.publicKey })
    expect(offline.valid).toBe(true)
    expect(offline.status).toBe('verified')

    // The nonce is consumed. Presenting the same intent again is a replay, not a retry.
    const again = await run(env, 'nonce-camel', 'mcp/crm/getCustomer', {
      ledger,
      broker: counted.broker,
      mcpToolDefinitionHash: pin,
    })
    expect(again.decision).toBe('BLOCK')
    expect(again.ruleId).toBe('replay')
    expect(counted.calls()).toEqual({ resolves: 0, executes: 0 })
  })

  it('records a broker route rejection as BLOCK, not_dispatched, without the broker error text', async () => {
    const env = fixture('apply', 'resource/*')
    const events = new MemorySecurityEventSink()
    const counted = countingBroker({
      resolveHandle: async () => {
        throw new Error('no credential handle for authorized route at vault://internal/path')
      },
    })
    const onExecutionState = vi.fn(async () => 'confirmed' as const)
    const result = await run(env, 'nonce-route', 'resource/example', {
      broker: counted.broker,
      events,
      onExecutionState,
    })
    expect(result.decision).toBe('BLOCK')
    expect(result.ruleId).toBe('execution')
    expect(result.reason).toBe('credential broker rejected the route')
    expect(result.executed).toBe(false)
    expect(result.executionState).toBe('not_started')
    expect(result.executionStatePersistence).toBe('not_attempted')
    expect(onExecutionState).not.toHaveBeenCalled()
    expect(counted.calls()).toEqual({ resolves: 1, executes: 0 })
    expect(events.events.some((event) => event.type === 'credential.broker_failure')).toBe(true)
    expect(events.events.some((event) => event.type === 'execution.started')).toBe(false)

    const receipt = signedReceipt(result)
    expect(receipt.decision.failureMode).toBe('SYSTEM_ERROR')
    expect(receipt.execution?.outcome).toBe('not_dispatched')
    expect(receipt.execution?.executed).toBe(false)
    expect(JSON.stringify(receipt)).not.toContain('vault://')
    expect(verifyAuthorizationReceipt(receipt, { publicKeySpki: env.signer.publicKey }).status).toBe('verified')
  })

  it('resolves the route and awaits the started write before executing', async () => {
    const env = fixture('apply', 'resource/*')
    const order: string[] = []
    const { broker } = countingBroker({
      async resolveHandle() {
        order.push('resolve')
        return 'hdl_test'
      },
      async execute(_handle, request) {
        order.push('execute')
        return { status: 'completed', correlationId: request.correlationId, body: {} }
      },
    })
    const result = await run(env, 'nonce-order', 'resource/example', {
      broker,
      onExecutionState: async (state) => {
        await new Promise<void>((resolve) => setImmediate(resolve))
        order.push(state)
        return 'confirmed'
      },
    })
    expect(result.executed).toBe(true)
    expect(order).toEqual(['resolve', 'started', 'execute', 'completed'])
  })

  it('records a failed execution-state write before the call as BLOCK, not_dispatched', async () => {
    const env = fixture('apply', 'resource/*')
    const counted = countingBroker()
    const result = await run(env, 'nonce-state', 'resource/example', {
      broker: counted.broker,
      onExecutionState: async () => {
        throw new Error('disk full')
      },
    })
    expect(result.decision).toBe('BLOCK')
    expect(result.ruleId).toBe('execution')
    expect(result.reason).toBe('execution state persistence failed before the downstream call')
    expect(result.executionState).toBe('not_started')
    expect(result.executionStatePersistence).toBe('failed')
    expect(counted.calls()).toEqual({ resolves: 1, executes: 0 })

    const receipt = signedReceipt(result)
    expect(receipt.decision.failureMode).toBe('SYSTEM_ERROR')
    expect(receipt.execution?.outcome).toBe('not_dispatched')
    expect(verifyAuthorizationReceipt(receipt, { publicKeySpki: env.signer.publicKey }).status).toBe('verified')
  })

  it('still records a throw after the downstream call began as ALLOW with outcome unknown', async () => {
    const env = fixture('apply', 'resource/*')
    const counted = countingBroker({
      execute: async () => {
        throw new Error('socket hang up')
      },
    })
    const result = await run(env, 'nonce-after', 'resource/example', { broker: counted.broker })
    expect(result.decision).toBe('ALLOW')
    expect(result.executed).toBe(false)
    expect(counted.calls()).toEqual({ resolves: 1, executes: 1 })

    const receipt = signedReceipt(result)
    expect(receipt.decision.failureMode).toBe('SYSTEM_ERROR')
    expect(receipt.execution?.outcome).toBe('unknown')
    expect(verifyAuthorizationReceipt(receipt, { publicKeySpki: env.signer.publicKey }).status).toBe('verified')
  })
})
