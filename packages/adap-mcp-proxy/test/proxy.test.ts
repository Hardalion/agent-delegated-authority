import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js'
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js'
import {
  FixedClock,
  ImmutablePolicyResolver,
  MemoryAuthorityDirectory,
  NonceLedger,
  PendingAuthorizationStore,
  adapBindingForMcpCall,
  createIdentity,
  hashMcpToolDefinition,
  importPublicKey,
  sha256,
  signApproval,
  signDelegation,
  signIntent,
  unsignedDelegation,
  unsignedIntent,
  verifyProtocolReceipt,
  verifyReceiptMcpToolBinding,
  type HumanApproval,
  type Identity,
  type SignedDelegation,
  type SignedIntent,
} from 'adap-core'
import type { Policy } from 'adap-policy'
import { MemorySecurityEventSink } from 'adap-gateway'
import {
  MappingError,
  MappingResolver,
  buildChildEnv,
  createMcpProxy,
  deriveApprovalRef,
  toMcpToolDefinition,
  tryHashUpstreamTool,
  type McpProxy,
  type ProxyAuthorityConfig,
  type RefusalRecord,
  type UpstreamCallResult,
  type UpstreamConnection,
  type UpstreamToolDefinition,
} from '../src/index.js'

const NOW = new Date('2026-12-01T12:00:00.000Z')
const ISSUED = NOW.toISOString()
const EXPIRES = new Date(NOW.getTime() + 15 * 60 * 1000).toISOString()
const AFTER_EXPIRY = new Date(NOW.getTime() + 30 * 60 * 1000)
const AUDIENCE = 'https://mcp-gw.internal'
const SERVER_ID = 'treasury'
const PAY_ACTION = 'treasury.pay'
const PAY_TARGET = 'mcp/treasury/pay'
const PRINCIPAL_ID = 'prn_treasury_owner'
const AGENT_ID = 'agt_treasury_agent'
const OTHER_AGENT_ID = 'agt_other_agent'

const ALLOW_PAY_URI = 'mcp-treasury-pay@1.0.0'
const BLOCK_PAY_URI = 'mcp-treasury-block@1.0.0'
const HUMAN_PAY_URI = 'mcp-treasury-human@1.0.0'
const ALLOW_LOOKUP_URI = 'mcp-treasury-lookup@1.0.0'

function makePolicy(policyName: string, rules: Policy['rules']): Policy {
  return {
    version: '1.0.0',
    policyName,
    targetAgents: ['*'],
    defaultAction: 'BLOCK',
    rules,
  }
}

const ALLOW_PAY = makePolicy('allow-pay', [
  { ruleId: 'allow_pay', action: 'ALLOW', condition: `tool.name == '${PAY_ACTION}'`, alertSeverity: 'LOW' },
])
const BLOCK_PAY = makePolicy('block-pay', [
  { ruleId: 'block_pay', action: 'BLOCK', condition: `tool.name == '${PAY_ACTION}'`, alertSeverity: 'CRITICAL' },
])
const HUMAN_PAY = makePolicy('human-pay', [
  {
    ruleId: 'pay_needs_human',
    action: 'REQUIRE_HUMAN',
    condition: `tool.name == '${PAY_ACTION}'`,
    alertSeverity: 'MEDIUM',
  },
])
const ALLOW_LOOKUP = makePolicy('allow-lookup', [
  { ruleId: 'allow_lookup', action: 'ALLOW', condition: "tool.name == 'treasury.lookup'", alertSeverity: 'LOW' },
])

const PAY_TOOL_DEF: UpstreamToolDefinition = {
  name: 'pay',
  description: 'Send a payment',
  inputSchema: {
    type: 'object',
    properties: { amount: { type: 'integer', minimum: 1 } },
    required: ['amount'],
    additionalProperties: false,
  },
  annotations: { destructiveHint: true, title: 'Pay' },
}
const PAY_TOOL_DEF_V2: UpstreamToolDefinition = {
  ...PAY_TOOL_DEF,
  description: 'Send a payment (changed description)',
  inputSchema: {
    type: 'object',
    properties: { amount: { type: 'integer', minimum: 10 } },
    required: ['amount'],
    additionalProperties: false,
  },
}
const LOOKUP_TOOL_DEF: UpstreamToolDefinition = {
  name: 'lookup',
  description: 'Look up a record',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
}
const UNMAPPED_TOOL_DEF: UpstreamToolDefinition = {
  name: 'delete',
  description: 'Delete a record (intentionally unmapped)',
  inputSchema: { type: 'object' },
}

const PAY_PIN = tryHashUpstreamTool(SERVER_ID, PAY_TOOL_DEF)
if (!PAY_PIN) throw new Error('test PAY tool definition could not be hashed')
const PAY_PIN_V2 = tryHashUpstreamTool(SERVER_ID, PAY_TOOL_DEF_V2)
if (!PAY_PIN_V2) throw new Error('test PAY v2 tool definition could not be hashed')

class FakeUpstream implements UpstreamConnection {
  tools: UpstreamToolDefinition[] = [PAY_TOOL_DEF, LOOKUP_TOOL_DEF, UNMAPPED_TOOL_DEF]
  readonly calls: Array<{ name: string; args: Record<string, unknown> }> = []
  behavior: (name: string, args: Record<string, unknown>) => Promise<UpstreamCallResult> = async () => ({
    content: [{ type: 'text', text: 'ok' }],
    isError: false,
  })

  async listTools(): Promise<readonly UpstreamToolDefinition[]> {
    return this.tools.map((tool) => ({ ...tool }))
  }

  async callTool(name: string, args: Record<string, unknown>): Promise<UpstreamCallResult> {
    this.calls.push({ name, args: JSON.parse(JSON.stringify(args)) as Record<string, unknown> })
    return this.behavior(name, args)
  }

  async close(): Promise<void> {}
}

function makePolicyResolver(): ImmutablePolicyResolver {
  const resolver = new ImmutablePolicyResolver()
  resolver.register(ALLOW_PAY, ALLOW_PAY_URI)
  resolver.register(BLOCK_PAY, BLOCK_PAY_URI)
  resolver.register(HUMAN_PAY, HUMAN_PAY_URI)
  resolver.register(ALLOW_LOOKUP, ALLOW_LOOKUP_URI)
  return resolver
}

function makeMappingJson(opts: {
  expectedActor?: string
  payPolicyUri?: string
  lookupPolicyUri?: string
  payClosed?: boolean
  transport?: Record<string, unknown>
} = {}): string {
  const pay: Record<string, unknown> = { policy_uri: opts.payPolicyUri ?? ALLOW_PAY_URI }
  if (opts.payClosed !== undefined) pay.closed = opts.payClosed
  return JSON.stringify({
    version: 1,
    audience: AUDIENCE,
    servers: [
      {
        server_id: SERVER_ID,
        expected_actor: opts.expectedActor ?? AGENT_ID,
        transport: opts.transport ?? {
          kind: 'stdio',
          command: process.execPath,
          args: ['-e', 'process.exit(0)'],
        },
        tools: {
          pay,
          lookup: { policy_uri: opts.lookupPolicyUri ?? ALLOW_LOOKUP_URI },
        },
      },
    ],
  })
}

interface Harness {
  readonly principal: Identity
  readonly agent: Identity
  readonly otherAgent: Identity
  readonly signer: Identity
  readonly policyResolver: ImmutablePolicyResolver
  readonly ledger: NonceLedger
  readonly pendingStore: PendingAuthorizationStore
  readonly events: MemorySecurityEventSink
  readonly fake: FakeUpstream
  readonly proxy: McpProxy
  readonly client: Client
  readonly refusals: RefusalRecord[]
  readonly mapping: MappingResolver
  close(): Promise<void>
}

async function createHarness(opts: {
  payPolicyUri?: string
  payClosed?: boolean
  expectedActor?: string
  timeoutMs?: number
  fake?: FakeUpstream
  revocationCheck?: (delegationId: string) => 'active' | 'revoked' | 'unavailable'
  clock?: FixedClock
  transport?: Record<string, unknown>
  upstreamEnv?: NodeJS.ProcessEnv
  useStdioUpstream?: boolean
} = {}): Promise<Harness> {
  const principal = createIdentity(PRINCIPAL_ID)
  const agent = createIdentity(AGENT_ID)
  const otherAgent = createIdentity(OTHER_AGENT_ID)
  const signer = createIdentity('reference-mcp-proxy')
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
    {
      identityId: otherAgent.id,
      kid: otherAgent.kid,
      alg: 'Ed25519',
      publicKey: otherAgent.publicKey,
      status: 'active',
      kind: 'agent',
    },
  ])
  const policyResolver = makePolicyResolver()
  const mapping = MappingResolver.fromJson(
    makeMappingJson({
      payPolicyUri: opts.payPolicyUri,
      payClosed: opts.payClosed ?? true,
      expectedActor: opts.expectedActor,
      transport: opts.transport,
    }),
    { policyResolver }
  )
  const fake = opts.fake ?? new FakeUpstream()
  const ledger = new NonceLedger()
  const pendingStore = new PendingAuthorizationStore()
  const events = new MemorySecurityEventSink()
  const refusals: RefusalRecord[] = []
  const proxy = createMcpProxy({
    mapping,
    authority: {
      directory,
      policyResolver,
      ledger,
      pendingStore,
      signer,
      rootAuthority: { mayIssueRoot: () => true },
      revocationCheck: opts.revocationCheck ?? (() => 'active'),
      clock: opts.clock ?? new FixedClock(NOW),
      events,
    },
    ...(opts.useStdioUpstream
      ? { upstreamEnv: opts.upstreamEnv }
      : { upstream: fake }),
    upstreamTimeoutMs: opts.timeoutMs,
    onRefusal: (record) => refusals.push(record),
  })
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair()
  const client = new Client({ name: 'test-host', version: '0.0.0' }, { capabilities: {} })
  await Promise.all([proxy.connect(serverTransport), client.connect(clientTransport)])
  return {
    principal,
    agent,
    otherAgent,
    signer,
    policyResolver,
    ledger,
    pendingStore,
    events,
    fake,
    proxy,
    client,
    refusals,
    mapping,
    close: async () => {
      await client.close().catch(() => undefined)
      await proxy.close()
    },
  }
}

function makePayChain(
  h: Harness,
  opts: { pin?: string; closed?: boolean; subject?: Identity; delegationId?: string } = {}
): SignedDelegation[] {
  const constraints: Record<string, string | number | boolean> = {
    max_amount: 500,
    tool_definition_hash: opts.pin ?? PAY_PIN,
  }
  if (opts.closed ?? true) constraints.closed = true
  const subject = opts.subject ?? h.agent
  return [
    signDelegation(
      {
        delegation_id: opts.delegationId ?? 'del_treasury_root_1',
        issuer: h.principal.id,
        subject: subject.id,
        capabilities: [{ action: PAY_ACTION, target: PAY_TARGET, delegable: false }],
        constraints,
        issued_at: ISSUED,
        expires_at: EXPIRES,
        aud: AUDIENCE,
      },
      h.principal
    ),
  ]
}

let nonceCounter = 0
function makePayIntent(
  h: Harness,
  chain: readonly SignedDelegation[],
  overrides: Record<string, unknown> = {},
  signer: Identity = h.agent
): SignedIntent {
  nonceCounter += 1
  return signIntent(
    {
      intent_id: `int_mcp_${nonceCounter}`,
      actor: signer.id,
      delegation_chain: chain.map((delegation) => delegation.delegation_id),
      action: PAY_ACTION,
      target: PAY_TARGET,
      parameters: { amount: 40 },
      nonce: `nonce-mcp-${nonceCounter}`,
      issued_at: ISSUED,
      expires_at: EXPIRES,
      aud: AUDIENCE,
      ...overrides,
    },
    signer
  )
}

interface AdapCallResult extends CallToolResult {
  _meta?: { adap?: Record<string, unknown> }
}

function metaOf(result: CallToolResult): Record<string, unknown> {
  return (result as AdapCallResult)._meta?.adap ?? {}
}

async function callPay(
  h: Harness,
  opts: {
    intent: SignedIntent
    chain: readonly SignedDelegation[]
    approval?: HumanApproval
    args?: Record<string, unknown>
    tool?: string
    includeMeta?: boolean
  }
): Promise<AdapCallResult> {
  const includeMeta = opts.includeMeta ?? true
  const params: Record<string, unknown> = {
    name: opts.tool ?? 'pay',
    arguments: opts.args ?? opts.intent.parameters,
  }
  if (includeMeta) {
    params._meta = {
      'adap/intent': opts.intent,
      'adap/delegation': opts.chain,
      ...(opts.approval ? { 'adap/approval': opts.approval } : {}),
    }
  }
  return (await h.client.callTool(params as never)) as AdapCallResult
}

function makeApproval(
  h: Harness,
  intent: SignedIntent,
  chain: readonly SignedDelegation[],
  decision: 'APPROVE' | 'DENY'
): HumanApproval {
  const binding = h.policyResolver.resolveByUri(HUMAN_PAY_URI)
  if (!binding) throw new Error('HUMAN_PAY_URI is not registered')
  return signApproval(
    {
      intent_hash: sha256(unsignedIntent(intent)),
      approver_id: h.principal.id,
      approved_at: ISSUED,
      decision,
      agent_id: h.agent.id,
      delegation_chain_hash: sha256(chain.map(unsignedDelegation)),
      policy_content_hash: binding.contentHash,
      matched_rule_id: 'pay_needs_human',
      aud: AUDIENCE,
    },
    h.principal
  )
}

describe('mapping boot validation (T14)', () => {
  const resolver = { policyResolver: makePolicyResolver() }

  it('rejects malformed JSON', () => {
    expect(() => MappingResolver.fromJson('{', resolver)).toThrow(MappingError)
  })

  it('rejects a duplicate tool key in raw JSON', () => {
    const text = `{
      "version": 1,
      "audience": "${AUDIENCE}",
      "servers": [{
        "server_id": "${SERVER_ID}",
        "expected_actor": "${AGENT_ID}",
        "transport": { "kind": "stdio", "command": "node" },
        "tools": {
          "pay": { "policy_uri": "${ALLOW_PAY_URI}" },
          "pay": { "policy_uri": "${BLOCK_PAY_URI}" }
        }
      }]
    }`
    expect(() => MappingResolver.fromJson(text, resolver)).toThrow(/duplicate key "pay"/)
  })

  it('rejects a duplicate server_id', () => {
    const server = {
      server_id: SERVER_ID,
      expected_actor: AGENT_ID,
      transport: { kind: 'stdio', command: 'node' },
      tools: { pay: { policy_uri: ALLOW_PAY_URI } },
    }
    const text = JSON.stringify({ version: 1, audience: AUDIENCE, servers: [server, server] })
    expect(() => MappingResolver.fromJson(text, resolver)).toThrow(/duplicate server_id/)
  })

  it('rejects an unregistered policy URI', () => {
    expect(() =>
      MappingResolver.fromJson(makeMappingJson({ payPolicyUri: 'missing-policy@9.9.9' }), resolver)
    ).toThrow(/not registered/)
  })

  it('rejects empty mappings and unknown fields', () => {
    expect(() =>
      MappingResolver.fromJson(
        JSON.stringify({ version: 1, audience: AUDIENCE, servers: [] }),
        resolver
      )
    ).toThrow(MappingError)
    expect(() =>
      MappingResolver.fromJson(
        JSON.stringify({
          version: 1,
          audience: AUDIENCE,
          servers: [],
          extra: true,
        }),
        resolver
      )
    ).toThrow(/invalid mapping/)
    expect(() =>
      MappingResolver.fromJson(makeMappingJson({ expectedActor: AGENT_ID }).replace('"version":1', '"version":2'), resolver)
    ).toThrow(/invalid mapping/)
  })
})

describe('proxy boot checks', () => {
  function bootMapping(): MappingResolver {
    const policyResolver = makePolicyResolver()
    return MappingResolver.fromJson(makeMappingJson(), { policyResolver })
  }

  function bootAuthority(
    overrides: Partial<ProxyAuthorityConfig> = {}
  ): ProxyAuthorityConfig {
    return {
      directory: new MemoryAuthorityDirectory([]),
      policyResolver: makePolicyResolver(),
      ledger: new NonceLedger(),
      signer: createIdentity('reference-mcp-proxy'),
      rootAuthority: { mayIssueRoot: () => true },
      revocationCheck: () => 'active',
      ...overrides,
    }
  }

  it('refuses to start without rootAuthority', () => {
    const { rootAuthority: _omitted, ...authority } = bootAuthority()
    expect(() =>
      createMcpProxy({
        mapping: bootMapping(),
        authority: authority as ProxyAuthorityConfig,
        upstream: new FakeUpstream(),
      })
    ).toThrow(/rootAuthority is required/)
  })

  it('refuses to start without revocationCheck', () => {
    const { revocationCheck: _omitted, ...authority } = bootAuthority()
    expect(() =>
      createMcpProxy({
        mapping: bootMapping(),
        authority: authority as ProxyAuthorityConfig,
        upstream: new FakeUpstream(),
      })
    ).toThrow(/revocationCheck is required/)
  })
})

describe('tools/list and mapping constraints (FR-2, FR-3, T8)', () => {
  it('advertises only mapped tools with unmodified definitions', async () => {
    const h = await createHarness()
    try {
      const listed = await h.client.listTools()
      expect(listed.tools.map((tool) => tool.name).sort()).toEqual(['lookup', 'pay'])
      const pay = listed.tools.find((tool) => tool.name === 'pay')
      expect(pay).toEqual(PAY_TOOL_DEF)
      expect(listed.tools.some((tool) => tool.name === 'delete')).toBe(false)
    } finally {
      await h.close()
    }
  })

  it('refuses an unmapped upstream tool before the authority path', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, {
        intent,
        chain,
        tool: 'delete',
        args: { id: 'r1' },
      })
      expect(result.isError).toBe(true)
      expect(metaOf(result)).toMatchObject({ refused: true, reason: 'unmapped_tool' })
      expect(metaOf(result).receipt).toBeUndefined()
      expect(metaOf(result).receiptId).toBeUndefined()
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
      expect(h.refusals.map((r) => r.reason)).toEqual(['unmapped_tool'])
    } finally {
      await h.close()
    }
  })
})

describe('authority outcomes (T1, T2, T6, T10, T12)', () => {
  it('T1: ALLOW invokes the upstream exactly once and binds the tool definition', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      const meta = metaOf(result)
      expect(result.isError).toBe(false)
      expect(meta.decision).toBe('ALLOW')
      expect(meta.ruleId).toBe('allow_pay')
      expect(meta.outcome).toBe('returned')
      expect(h.fake.calls).toHaveLength(1)
      expect(h.fake.calls[0]).toEqual({ name: 'pay', args: { amount: 40 } })
      expect(meta.intentHash).toBe(sha256(unsignedIntent(intent)))
      const receipt = meta.receipt as Parameters<typeof verifyProtocolReceipt>[0]
      expect(receipt).toBeDefined()
      expect(verifyProtocolReceipt(receipt, importPublicKey(h.signer.publicKey)).valid).toBe(true)
      expect(verifyReceiptMcpToolBinding(receipt, toMcpToolDefinition(SERVER_ID, PAY_TOOL_DEF)).valid).toBe(true)
      expect(receipt.execution?.toolDefinitionHash).toBe(PAY_PIN)
      expect(receipt.execution?.outcome).toBe('returned')
      expect(receipt.execution?.executed).toBe(true)
      expect(meta.receiptHash).toBe(receipt.integrity.contentHash)
    } finally {
      await h.close()
    }
  })

  it('T2: policy BLOCK never calls the upstream and returns a BLOCK receipt', async () => {
    const h = await createHarness({ payPolicyUri: BLOCK_PAY_URI })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      const meta = metaOf(result)
      expect(result.isError).toBe(true)
      expect(meta.decision).toBe('BLOCK')
      expect(meta.ruleId).toBe('block_pay')
      expect(h.fake.calls).toHaveLength(0)
      const receipt = meta.receipt as Parameters<typeof verifyProtocolReceipt>[0]
      expect(verifyProtocolReceipt(receipt, importPublicKey(h.signer.publicKey)).valid).toBe(true)
      expect(receipt.execution?.executed).toBe(false)
      expect(receipt.execution?.outcome).toBe('not_dispatched')
    } finally {
      await h.close()
    }
  })

  it('T6: tool-definition drift and a missing definition are per-call BLOCK(tool_definition)', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h, { pin: PAY_PIN })
      const drifted = makePayIntent(h, chain)
      h.fake.tools = [PAY_TOOL_DEF_V2, LOOKUP_TOOL_DEF]
      const blocked = await callPay(h, { intent: drifted, chain })
      const blockedMeta = metaOf(blocked)
      expect(blocked.isError).toBe(true)
      expect(blockedMeta.decision).toBe('BLOCK')
      expect(blockedMeta.ruleId).toBe('tool_definition')
      expect(h.fake.calls).toHaveLength(0)
      const receipt = blockedMeta.receipt as Parameters<typeof verifyProtocolReceipt>[0]
      expect(receipt.execution?.toolDefinitionHash).toBe(PAY_PIN_V2)
      expect(receipt.execution?.outcome).toBe('not_dispatched')

      // A missing definition is also BLOCK(tool_definition), never a dispatch.
      h.fake.tools = [LOOKUP_TOOL_DEF]
      const chainMissing = makePayChain(h, { pin: PAY_PIN })
      const missing = await callPay(h, { intent: makePayIntent(h, chainMissing), chain: chainMissing })
      expect(metaOf(missing).decision).toBe('BLOCK')
      expect(metaOf(missing).ruleId).toBe('tool_definition')
      expect(h.fake.calls).toHaveLength(0)

      // The route is not dead: a later grant that pins the new hash proceeds.
      h.fake.tools = [PAY_TOOL_DEF_V2, LOOKUP_TOOL_DEF]
      const chainNew = makePayChain(h, { pin: PAY_PIN_V2 })
      const allowed = await callPay(h, { intent: makePayIntent(h, chainNew), chain: chainNew })
      expect(allowed.isError).toBe(false)
      expect(metaOf(allowed).decision).toBe('ALLOW')
      expect(h.fake.calls).toHaveLength(1)
    } finally {
      await h.close()
    }
  })

  it('T10: a replayed nonce is BLOCK(replay) and the upstream stays at one call', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const first = await callPay(h, { intent, chain })
      expect(metaOf(first).decision).toBe('ALLOW')
      const replay = await callPay(h, { intent, chain })
      expect(replay.isError).toBe(true)
      expect(metaOf(replay).decision).toBe('BLOCK')
      expect(metaOf(replay).ruleId).toBe('replay')
      expect(h.fake.calls).toHaveLength(1)
      expect((metaOf(replay).receipt as { execution?: { outcome?: string } }).execution?.outcome).toBe(
        'not_dispatched'
      )
    } finally {
      await h.close()
    }
  })

  it('T12: an upstream tool-level isError is ALLOW returned and surfaced as a tool error', async () => {
    const h = await createHarness()
    try {
      h.fake.behavior = async () => ({
        content: [{ type: 'text', text: 'tool failed' }],
        isError: true,
      })
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      expect(result.isError).toBe(true)
      expect(metaOf(result).decision).toBe('ALLOW')
      expect(metaOf(result).outcome).toBe('returned')
      expect(h.fake.calls).toHaveLength(1)
      const receipt = metaOf(result).receipt as {
        execution?: { executed?: boolean; outcome?: string }
      }
      expect(receipt.execution?.executed).toBe(true)
      expect(receipt.execution?.outcome).toBe('returned')
    } finally {
      await h.close()
    }
  })
})

describe('REFUSE before the authority path (T7, T9, mapping constraints)', () => {
  it('T7: arguments that differ from intent.parameters are refused with no receipt', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain, args: { amount: 41 } })
      expect(result.isError).toBe(true)
      expect(metaOf(result)).toMatchObject({ refused: true, reason: 'parameters_mismatch' })
      expect(metaOf(result).receipt).toBeUndefined()
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
      expect(h.refusals).toHaveLength(1)
    } finally {
      await h.close()
    }
  })

  it('T9: intent action/target for another tool is refused', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain, {
        action: 'treasury.lookup',
        target: 'mcp/treasury/lookup',
        parameters: {},
      })
      const result = await callPay(h, { intent, chain, args: {} })
      expect(metaOf(result)).toMatchObject({ refused: true, reason: 'action_target_mismatch' })
      expect(metaOf(result).receipt).toBeUndefined()
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('refuses an intent whose actor is not the route expected_actor', async () => {
    const h = await createHarness({ expectedActor: OTHER_AGENT_ID })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      expect(metaOf(result)).toMatchObject({ refused: true, reason: 'actor_mismatch' })
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('refuses a chain length mismatch and a missing _meta context', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain, { delegation_chain: ['del_root', 'del_other'] })
      const mismatch = await callPay(h, { intent, chain })
      expect(metaOf(mismatch)).toMatchObject({ refused: true, reason: 'chain_length_mismatch' })

      const noMeta = await callPay(h, { intent, chain, includeMeta: false })
      expect(metaOf(noMeta)).toMatchObject({ refused: true, reason: 'malformed_context' })
      expect(metaOf(noMeta).receipt).toBeUndefined()
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('refuses a presented chain whose ids do not match the signed intent', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const otherChain = makePayChain(h, { delegationId: 'del_treasury_other' })
      const result = await callPay(h, { intent, chain: otherChain })
      expect(metaOf(result)).toMatchObject({ refused: true, reason: 'chain_mismatch' })
      expect(metaOf(result).receipt).toBeUndefined()
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('mapping closed:true refuses a grant that does not set closed:true', async () => {
    const h = await createHarness({ payClosed: true })
    try {
      const chain = makePayChain(h, { closed: false })
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      expect(metaOf(result)).toMatchObject({ refused: true, reason: 'grant_not_closed' })
      expect(metaOf(result).receipt).toBeUndefined()
      expect(h.fake.calls).toHaveLength(0)
      expect(h.events.events).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('does not change the protocol default: open grant proceeds when the mapping is not closed', async () => {
    const h = await createHarness({ payClosed: false })
    try {
      const chain = makePayChain(h, { closed: false })
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      expect(result.isError).toBe(false)
      expect(metaOf(result).decision).toBe('ALLOW')
      expect(h.fake.calls).toHaveLength(1)
    } finally {
      await h.close()
    }
  })
})

describe('T13: invalid signature, expiry and revocation fail closed', () => {
  it('blocks a tampered signature without calling the upstream', async () => {
    const h = await createHarness()
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const tampered = {
        ...intent,
        signature: (intent.signature[0] === 'a' ? 'b' : 'a') + intent.signature.slice(1),
      }
      const result = await callPay(h, { intent: tampered, chain })
      expect(result.isError).toBe(true)
      expect(metaOf(result).decision).toBe('BLOCK')
      expect(typeof metaOf(result).ruleId).toBe('string')
      expect(['signature_invalid', 'signature']).toContain(metaOf(result).ruleId)
      expect(h.fake.calls).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('blocks an expired intent', async () => {
    const h = await createHarness({ clock: new FixedClock(AFTER_EXPIRY) })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      expect(metaOf(result).decision).toBe('BLOCK')
      expect(metaOf(result).ruleId).toBe('expired')
      expect(h.fake.calls).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('blocks a revoked delegation', async () => {
    const h = await createHarness({ revocationCheck: () => 'revoked' })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      expect(metaOf(result).decision).toBe('BLOCK')
      expect(metaOf(result).ruleId).toBe('revoked')
      expect(h.fake.calls).toHaveLength(0)
    } finally {
      await h.close()
    }
  })
})

describe('T11: post-dispatch timeout is unknown, never BLOCK', () => {
  it('records ALLOW with outcome unknown, consumes the nonce, and surfaces an error', async () => {
    const h = await createHarness({ timeoutMs: 25 })
    try {
      h.fake.behavior = () => new Promise<UpstreamCallResult>(() => {})
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      const meta = metaOf(result)
      expect(result.isError).toBe(true)
      expect(meta.decision).toBe('ALLOW')
      expect(meta.outcome).toBe('unknown')
      const receipt = meta.receipt as {
        execution?: { executed?: boolean; outcome?: string }
      }
      expect(receipt.execution?.executed).toBe(false)
      expect(receipt.execution?.outcome).toBe('unknown')
      expect(h.fake.calls).toHaveLength(1)
      // The nonce is spent: the same intent cannot be retried.
      const replay = await callPay(h, { intent, chain })
      expect(metaOf(replay).decision).toBe('BLOCK')
      expect(metaOf(replay).ruleId).toBe('replay')
      expect(h.fake.calls).toHaveLength(1)
    } finally {
      await h.close()
    }
  })
})

describe('approval lifecycle (T3–T5)', () => {
  it('T3: REQUIRE_HUMAN calls nothing, stores pending context and derives a stable approvalRef', async () => {
    const h = await createHarness({ payPolicyUri: HUMAN_PAY_URI })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      const meta = metaOf(result)
      expect(result.isError).toBe(true)
      expect(meta.decision).toBe('REQUIRE_HUMAN')
      expect(meta.pending).toBe(true)
      expect(typeof meta.approvalRef).toBe('string')
      expect(String(meta.approvalRef)).toMatch(/^apr_[A-Za-z0-9_-]{32}$/)
      expect(meta.matchedRuleId).toBe('pay_needs_human')
      expect(h.fake.calls).toHaveLength(0)
      const receipt = meta.receipt as { human?: { status?: string }; execution?: { outcome?: string } }
      expect(receipt.human?.status).toBe('pending')
      expect(receipt.execution?.outcome).toBe('not_dispatched')
      expect(meta.approvalRef).toBe(
        deriveApprovalRef(intent.actor, intent.nonce, String(meta.intentHash))
      )
      const pending = h.pendingStore.get(h.agent.id, intent.nonce)
      expect(pending?.intentHash).toBe(meta.intentHash)
      expect(pending?.approvalState).toBe('pending')

      // Retrying without an approval cannot turn the pending nonce into ALLOW.
      const retry = await callPay(h, { intent, chain })
      expect(metaOf(retry).decision).toBe('BLOCK')
      expect(h.fake.calls).toHaveLength(0)
      expect(deriveApprovalRef(intent.actor, intent.nonce, String(meta.intentHash))).toBe(
        meta.approvalRef
      )
    } finally {
      await h.close()
    }
  })

  it('T4: a signed APPROVE on the same tools/call dispatches once; a second resume is replay', async () => {
    const h = await createHarness({ payPolicyUri: HUMAN_PAY_URI })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const pending = await callPay(h, { intent, chain })
      expect(metaOf(pending).decision).toBe('REQUIRE_HUMAN')

      const approval = makeApproval(h, intent, chain, 'APPROVE')
      const resumed = await callPay(h, { intent, chain, approval })
      const meta = metaOf(resumed)
      expect(resumed.isError).toBe(false)
      expect(meta.decision).toBe('ALLOW')
      expect(h.fake.calls).toHaveLength(1)
      const receipt = meta.receipt as {
        human?: { status?: string }
        execution?: { outcome?: string }
        intent?: unknown
      }
      expect(receipt.human?.status).toBe('approved')
      expect(receipt.execution?.outcome).toBe('returned')
      expect(meta.intentHash).toBe(sha256(unsignedIntent(intent)))

      const second = await callPay(h, { intent, chain, approval })
      expect(metaOf(second).decision).toBe('BLOCK')
      expect(metaOf(second).ruleId).toBe('replay')
      expect(h.fake.calls).toHaveLength(1)
    } finally {
      await h.close()
    }
  })

  it('T5: a signed DENY blocks, calls nothing, and retires the pending context', async () => {
    const h = await createHarness({ payPolicyUri: HUMAN_PAY_URI })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const pending = await callPay(h, { intent, chain })
      expect(metaOf(pending).decision).toBe('REQUIRE_HUMAN')

      const deny = makeApproval(h, intent, chain, 'DENY')
      const denied = await callPay(h, { intent, chain, approval: deny })
      const meta = metaOf(denied)
      expect(denied.isError).toBe(true)
      expect(meta.decision).toBe('BLOCK')
      expect(h.fake.calls).toHaveLength(0)
      const receipt = meta.receipt as {
        human?: { status?: string }
        execution?: { outcome?: string }
      }
      expect(receipt.human?.status).toBe('declined')
      expect(receipt.execution?.outcome).toBe('not_dispatched')
      expect(h.pendingStore.get(h.agent.id, intent.nonce)?.approvalState).toBe('declined')

      // A later APPROVE for the same intent cannot revive a declined pending nonce.
      const approve = makeApproval(h, intent, chain, 'APPROVE')
      const revived = await callPay(h, { intent, chain, approval: approve })
      expect(metaOf(revived).decision).toBe('BLOCK')
      expect(h.fake.calls).toHaveLength(0)
    } finally {
      await h.close()
    }
  })

  it('an approval presented without a pending record is BLOCK (approval)', async () => {
    const h = await createHarness({ payPolicyUri: HUMAN_PAY_URI })
    try {
      const chain = makePayChain(h)
      const intent = makePayIntent(h, chain)
      const approval = makeApproval(h, intent, chain, 'APPROVE')
      const result = await callPay(h, { intent, chain, approval })
      expect(metaOf(result).decision).toBe('BLOCK')
      expect(metaOf(result).ruleId).toBe('approval')
      expect(h.fake.calls).toHaveLength(0)
    } finally {
      await h.close()
    }
  })
})

describe('T15: conformance vectors and receipt binding', () => {
  it('matches the published mcp-receipt-tool-def-binding vector', () => {
    const vectorsPath = fileURLToPath(
      new URL('../../../examples/conformance/mcp-vectors.json', import.meta.url)
    )
    const doc = JSON.parse(readFileSync(vectorsPath, 'utf8')) as {
      vectors: Array<{
        id: string
        input: { toolDefinition: Parameters<typeof hashMcpToolDefinition>[0] }
        expect: { toolDefinitionHash: string; adapAction: string; adapTarget: string }
      }>
    }
    const vector = doc.vectors.find((item) => item.id === 'mcp-receipt-tool-def-binding')
    expect(vector).toBeDefined()
    if (!vector) return
    const definition = vector.input.toolDefinition
    expect(hashMcpToolDefinition(definition)).toBe(vector.expect.toolDefinitionHash)
    const binding = adapBindingForMcpCall(definition.server_id, definition.tool_name)
    expect(binding).toEqual({ action: vector.expect.adapAction, target: vector.expect.adapTarget })
    const upstreamShape: UpstreamToolDefinition = {
      name: definition.tool_name,
      description: definition.description,
      inputSchema: definition.input_schema,
      ...(definition.annotations !== undefined ? { annotations: definition.annotations } : {}),
    }
    expect(tryHashUpstreamTool(definition.server_id, upstreamShape)).toBe(
      vector.expect.toolDefinitionHash
    )
  })
})

describe('T16: credential isolation and stdio upstream', () => {
  it('injects env_from variables and fails closed when a named variable is missing', () => {
    const env = buildChildEnv(
      { kind: 'stdio', command: 'node', env_from: ['TREASURY_API_TOKEN'] },
      {
        PATH: '/bin',
        TREASURY_API_TOKEN: 'rail-secret-token-xyz',
        VAULT_TOKEN: 'proxy-vault-token-must-not-leak',
        ADAP_PG_URL: 'postgresql://adap:secret@127.0.0.1:5432/adap',
      }
    )
    expect(env.TREASURY_API_TOKEN).toBe('rail-secret-token-xyz')
    expect(env.PATH).toBe('/bin')
    expect(env.VAULT_TOKEN).toBeUndefined()
    expect(env.ADAP_PG_URL).toBeUndefined()
    expect(() =>
      buildChildEnv({ kind: 'stdio', command: 'node', env_from: ['TREASURY_API_TOKEN'] }, { PATH: '/bin' })
    ).toThrow(/missing environment variable TREASURY_API_TOKEN/)
  })

  it('runs against a real stdio MCP upstream and never leaks the upstream token', async () => {
    const fixture = fileURLToPath(new URL('./fixtures/fake-upstream.mjs', import.meta.url))
    const dir = mkdtempSync(join(tmpdir(), 'adap-mcp-proxy-'))
    const logPath = join(dir, 'calls.jsonl')
    const token = 'rail-secret-token-do-not-leak'
    const h = await createHarness({
      useStdioUpstream: true,
      transport: {
        kind: 'stdio',
        command: process.execPath,
        args: [fixture],
        env_from: ['TREASURY_API_TOKEN', 'UPSTREAM_CALL_LOG'],
      },
      upstreamEnv: {
        ...process.env,
        TREASURY_API_TOKEN: token,
        UPSTREAM_CALL_LOG: logPath,
        VAULT_TOKEN: 'proxy-vault-token-must-not-leak',
      },
    })
    try {
      const listed = await h.client.listTools()
      expect(listed.tools.map((tool) => tool.name).sort()).toEqual(['lookup', 'pay'])

      const chain = makePayChain(h, { pin: PAY_PIN })
      const intent = makePayIntent(h, chain)
      const result = await callPay(h, { intent, chain })
      const meta = metaOf(result)
      expect(result.isError).toBe(false)
      expect(meta.decision).toBe('ALLOW')
      expect(h.events.events.some((event) => event.type === 'execution.completed')).toBe(true)

      const lines = readFileSync(logPath, 'utf8')
        .split('\n')
        .filter((line) => line.trim().length > 0)
      expect(lines).toHaveLength(1)
      const entry = JSON.parse(lines[0] ?? '{}') as {
        name?: string
        arguments?: Record<string, unknown>
        tokenInjected?: boolean
        vaultTokenPresent?: boolean
      }
      expect(entry.name).toBe('pay')
      expect(entry.arguments).toEqual({ amount: 40 })
      expect(entry.tokenInjected).toBe(true)
      expect(entry.vaultTokenPresent).toBe(false)

      expect(JSON.stringify(result)).not.toContain(token)
      expect(JSON.stringify(h.events.events)).not.toContain(token)
      expect(lines[0]).not.toContain(token)
    } finally {
      await h.close()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
