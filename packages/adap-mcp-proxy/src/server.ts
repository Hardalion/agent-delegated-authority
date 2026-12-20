/**
 * MCP stdio server wiring.
 *
 * Every tools/call either fails closed before the authority path (REFUSE, no receipt)
 * or goes through executeAuthorized() from adap-gateway. The proxy owns routing and
 * transport only; it adds no policy evaluation, nonce handling, or receipt sealing.
 */
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js'
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolResult,
  type Tool,
} from '@modelcontextprotocol/sdk/types.js'
import {
  executeAuthorized,
  type CredentialBroker,
  type SecurityEventSink,
} from 'adap-gateway'
import type {
  Clock,
  DirectoryInput,
  Identity,
  NonceStore,
  PendingStore,
  PolicyResolver,
  RunAuthorityPathInput,
} from 'adap-core'
import { checkContext, type RefusalReason } from './context.js'
import type { MappingResolver } from './mapping.js'
import { tryHashUpstreamTool, type UpstreamToolDefinition } from './pin.js'
import { McpUpstreamBroker, createStdioUpstream, type UpstreamConnection } from './broker.js'
import { buildCallResult, refusalResult } from './result.js'

export interface ProxyAuthorityConfig {
  readonly directory: DirectoryInput
  readonly policyResolver: PolicyResolver
  readonly ledger: NonceStore
  readonly pendingStore?: PendingStore
  readonly signer: Identity
  readonly rootAuthority?: RunAuthorityPathInput['rootAuthority']
  readonly revocationCheck?: RunAuthorityPathInput['revocationCheck']
  readonly approvalPolicy?: RunAuthorityPathInput['approvalPolicy']
  readonly clock?: Clock
  readonly events?: SecurityEventSink
  readonly seenApprovals?: Set<string>
}

export interface RefusalRecord {
  readonly tool: string
  readonly reason: RefusalReason
  readonly detail: string
  readonly timestamp: string
}

export interface CreateMcpProxyOptions {
  readonly mapping: MappingResolver
  readonly authority: ProxyAuthorityConfig
  /** Injection point for tests. Defaults to a stdio MCP client for `mapping.transport`. */
  readonly upstream?: UpstreamConnection
  readonly upstreamEnv?: NodeJS.ProcessEnv
  readonly upstreamTimeoutMs?: number
  readonly broker?: CredentialBroker
  /** Unsigned local operational log line for REFUSE. Never a receipt. */
  readonly onRefusal?: (record: RefusalRecord) => void
}

export interface McpProxy {
  readonly server: Server
  readonly upstream: UpstreamConnection
  connect(transport: Transport): Promise<void>
  close(): Promise<void>
}

export function createMcpProxy(options: CreateMcpProxyOptions): McpProxy {
  const { mapping, authority } = options
  if (!authority.rootAuthority) {
    throw new Error('rootAuthority is required')
  }
  if (!authority.revocationCheck) {
    throw new Error('revocationCheck is required')
  }
  const upstream =
    options.upstream ?? createStdioUpstream(mapping.transport, { env: options.upstreamEnv })
  const broker =
    options.broker ??
    new McpUpstreamBroker(mapping.listRoutes(), upstream, {
      timeoutMs: options.upstreamTimeoutMs,
    })
  const server = new Server(
    { name: 'adap-mcp-proxy', version: '0.1.0' },
    { capabilities: { tools: {} } }
  )

  const refuse = (tool: string, reason: RefusalReason, detail: string): CallToolResult => {
    options.onRefusal?.({
      tool,
      reason,
      detail,
      timestamp: new Date().toISOString(),
    })
    return refusalResult(reason, detail)
  }

  server.setRequestHandler(ListToolsRequestSchema, async () => {
    let live: readonly UpstreamToolDefinition[]
    try {
      live = await upstream.listTools()
    } catch {
      return { tools: [] }
    }
    // Only mapped tools are advertised, and their definitions are passed through unmodified.
    const tools: Tool[] = []
    for (const tool of live) {
      if (!mapping.resolveTool(tool.name)) continue
      tools.push(tool as unknown as Tool)
    }
    return { tools }
  })

  server.setRequestHandler(CallToolRequestSchema, async (request): Promise<CallToolResult> => {
    const toolName = request.params.name
    const route = mapping.resolveTool(toolName)
    if (!route) return refuse(toolName, 'unmapped_tool', 'tool has no operator mapping')

    const meta = (request.params as { readonly _meta?: unknown })._meta
    const guard = checkContext({ route, args: request.params.arguments, meta })
    if (!guard.ok) return refuse(toolName, guard.refusal.reason, guard.refusal.detail)

    // Re-hash the live tool definition immediately before the call. A changed or missing
    // definition becomes BLOCK (tool_definition) inside the authority path; a grant that
    // pins the new hash proceeds on a later call.
    let mcpToolDefinitionHash: string | undefined
    try {
      const live = await upstream.listTools()
      const definition = live.find((tool) => tool.name === toolName)
      if (definition) mcpToolDefinitionHash = tryHashUpstreamTool(route.serverId, definition)
    } catch {
      mcpToolDefinitionHash = undefined
    }

    const binding = authority.policyResolver.resolveByUri(route.policyUri)
    if (!binding) {
      return refuse(toolName, 'policy_unavailable', 'mapped policy URI is not registered')
    }

    const result = await executeAuthorized({
      chain: guard.context.chain,
      intent: guard.context.intent,
      ...(guard.context.approval ? { approval: guard.context.approval } : {}),
      directory: authority.directory,
      policy: binding.policy,
      policyUri: route.policyUri,
      policyResolver: authority.policyResolver,
      ledger: authority.ledger,
      ...(authority.pendingStore ? { pendingStore: authority.pendingStore } : {}),
      signer: authority.signer,
      audience: mapping.audience,
      ...(authority.rootAuthority ? { rootAuthority: authority.rootAuthority } : {}),
      ...(authority.revocationCheck ? { revocationCheck: authority.revocationCheck } : {}),
      ...(authority.approvalPolicy ? { approvalPolicy: authority.approvalPolicy } : {}),
      ...(authority.clock ? { clock: authority.clock } : {}),
      ...(authority.events ? { events: authority.events } : {}),
      ...(authority.seenApprovals ? { seenApprovals: authority.seenApprovals } : {}),
      ...(mcpToolDefinitionHash ? { mcpToolDefinitionHash } : {}),
      broker,
    })

    return buildCallResult({ result, context: guard.context })
  })

  return {
    server,
    upstream,
    connect: (transport) => server.connect(transport),
    close: async () => {
      await server.close().catch(() => undefined)
      await upstream.close().catch(() => undefined)
    },
  }
}

/** Connect a proxy to the process stdio transport. The entry point for stdio-only M1. */
export async function serveOverStdio(proxy: McpProxy): Promise<void> {
  const transport = new StdioServerTransport()
  await proxy.connect(transport)
}
