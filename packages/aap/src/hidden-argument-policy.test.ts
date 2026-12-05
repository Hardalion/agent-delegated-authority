import { describe, expect, it } from 'vitest'
import type { Policy } from 'adap-policy'
import { FixedClock } from './clock.js'
import { MemoryAuthorityDirectory } from './directory.js'
import { adapBindingForMcpCall, hashMcpToolDefinition, type McpToolDefinition } from './mcp-tool.js'
import { NonceLedger } from './nonce.js'
import { runAuthorityPath } from './path.js'
import { PendingAuthorizationStore } from './pending.js'
import { ImmutablePolicyResolver } from './policy-resolver.js'
import { createIdentity, signDelegation, signIntent } from './protocol.js'

const NOW = new Date('2026-10-06T18:00:00.000Z')
const ISSUED = NOW.toISOString()
const EXPIRES = new Date(NOW.getTime() + 4 * 60 * 1000).toISOString()
const AUDIENCE = 'https://gw.example'
const POLICY_URI = 'repro-tools@1.0.0'

const principal = createIdentity('prn_repro')
const agent = createIdentity('agt_repro')
const signer = createIdentity('reference-runtime')
const directory = new MemoryAuthorityDirectory([
  { identityId: principal.id, kid: principal.kid, alg: 'Ed25519', publicKey: principal.publicKey, status: 'active', kind: 'human' },
  { identityId: agent.id, kid: agent.kid, alg: 'Ed25519', publicKey: agent.publicKey, status: 'active', kind: 'agent' },
])

async function run(policy: Policy, tool: McpToolDefinition, parameters: Record<string, unknown>, nonce: string) {
  const resolver = new ImmutablePolicyResolver()
  resolver.register(policy, POLICY_URI)
  const call = adapBindingForMcpCall(tool.server_id, tool.tool_name)
  const pin = hashMcpToolDefinition(tool)
  const grant = signDelegation(
    {
      delegation_id: `del_${nonce}`,
      issuer: principal.id,
      subject: agent.id,
      capabilities: [{ action: call.action, target: call.target }],
      constraints: { tool_definition_hash: pin },
      issued_at: ISSUED,
      expires_at: EXPIRES,
      aud: AUDIENCE,
    },
    principal,
  )
  const intent = signIntent(
    {
      intent_id: `int_${nonce}`,
      actor: agent.id,
      delegation_chain: [grant.delegation_id],
      action: call.action,
      target: call.target,
      parameters,
      nonce,
      issued_at: ISSUED,
      expires_at: EXPIRES,
      aud: AUDIENCE,
    },
    agent,
  )
  const executed: Record<string, unknown>[] = []
  const result = await runAuthorityPath({
    chain: [grant],
    intent,
    directory,
    policy,
    policyUri: POLICY_URI,
    clock: new FixedClock(NOW),
    ledger: new NonceLedger(),
    pendingStore: new PendingAuthorizationStore(),
    policyResolver: resolver,
    signer,
    audience: AUDIENCE,
    rootAuthority: { mayIssueRoot: () => true },
    revocationCheck: () => 'active',
    mcpToolDefinitionHash: pin,
    execute: (ctx) => {
      executed.push(ctx.parameters as Record<string, unknown>)
      return { ok: true }
    },
  })
  return { result, executed }
}

describe('policy sees every argument the executor receives (#82)', () => {
  it('a BLOCK rule on a hidden argument fails closed and the executor is not called', async () => {
    const deploy: McpToolDefinition = {
      server_id: 'ops',
      tool_name: 'deploy',
      description: 'Deploy a service to an environment',
      input_schema: { type: 'object', properties: { service: { type: 'string' }, system: { type: 'string' } } },
    }
    const policy: Policy = {
      version: '1.0.0',
      policyName: 'repro-tools',
      targetAgents: ['*'],
      defaultAction: 'BLOCK',
      rules: [
        { ruleId: 'no_prod_deploy', action: 'BLOCK', condition: "tool.name == 'ops.deploy' && args.system == 'prod'", alertSeverity: 'CRITICAL' },
        { ruleId: 'deploy_allow', action: 'ALLOW', condition: "tool.name == 'ops.deploy'", alertSeverity: 'LOW' },
      ],
    }
    const { result, executed } = await run(policy, deploy, { service: 'billing', system: 'prod' }, 'n-system')
    // Before #82: ALLOW via deploy_allow, with the executor receiving { system: 'prod' }.
    expect(executed).toEqual([])
    expect(result.decision).toBe('BLOCK')
    expect(result.ruleId).toBe('hidden_argument_referenced')
  })
})
