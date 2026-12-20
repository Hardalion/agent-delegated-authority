/**
 * CredentialBroker implementation for an MCP upstream.
 *
 * The upstream transport, its environment, and any credential live in this process only.
 * The broker returns only the upstream CallToolResult or an outcome marker; it never
 * includes a credential value or the child's command line in an error.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import type {
  CredentialBroker,
  DownstreamOutcome,
  DownstreamRequest,
  SecretHandle,
} from 'adap-gateway'
import type { McpStdioTransport, ToolRoute } from './mapping.js'
import type { UpstreamToolDefinition } from './pin.js'

export interface UpstreamCallResult {
  readonly content?: readonly unknown[]
  readonly isError?: boolean
  readonly structuredContent?: unknown
  readonly [key: string]: unknown
}

export interface UpstreamConnection {
  listTools(): Promise<readonly UpstreamToolDefinition[]>
  callTool(name: string, args: Record<string, unknown>): Promise<UpstreamCallResult>
  close(): Promise<void>
}

const HANDLE_PREFIX = 'hdl_mcp_'
const TIMEOUT = Symbol('upstream_timeout')
const DEFAULT_TIMEOUT_MS = 10_000

/**
 * Names the MCP SDK itself treats as safe to inherit when spawning a stdio child.
 * Windows also needs PATHEXT, COMSPEC and WINDIR so `command` can be resolved.
 * Proxy secrets stay out of this list and reach the child only through `env_from`.
 */
const CHILD_ENV_BASELINE =
  process.platform === 'win32'
    ? [
        'APPDATA',
        'COMSPEC',
        'HOMEDRIVE',
        'HOMEPATH',
        'LOCALAPPDATA',
        'PATH',
        'PATHEXT',
        'PROCESSOR_ARCHITECTURE',
        'PROGRAMFILES',
        'SYSTEMDRIVE',
        'SYSTEMROOT',
        'TEMP',
        'TMP',
        'USERNAME',
        'USERPROFILE',
        'WINDIR',
      ]
    : ['HOME', 'LANG', 'LOGNAME', 'PATH', 'SHELL', 'TERM', 'TMPDIR', 'USER']

function readEnv(source: NodeJS.ProcessEnv, name: string): string | undefined {
  const direct = source[name]
  if (typeof direct === 'string') return direct
  if (process.platform !== 'win32') return undefined
  const found = Object.keys(source).find((key) => key.toLowerCase() === name.toLowerCase())
  if (!found) return undefined
  const value = source[found]
  return typeof value === 'string' ? value : undefined
}

function copyIfSafe(env: Record<string, string>, name: string, value: string | undefined): void {
  if (typeof value !== 'string' || value.length === 0) return
  // Inherited function bodies are a known spawn risk; the MCP SDK skips them too.
  if (value.startsWith('()')) return
  env[name] = value
}

/**
 * Build the upstream child's environment.
 *
 * The child receives a spawn baseline (`PATH` and the other names required to start a
 * process) plus the variables named in `env_from`. Every other variable in the proxy
 * process, including vault tokens and database URLs, stays in the proxy. A missing
 * `env_from` value fails closed. Never log the returned values.
 */
export function buildChildEnv(
  transport: McpStdioTransport,
  source: NodeJS.ProcessEnv = process.env
): Record<string, string> {
  const env: Record<string, string> = {}
  for (const name of CHILD_ENV_BASELINE) {
    copyIfSafe(env, name, readEnv(source, name))
  }
  for (const name of transport.env_from ?? []) {
    const value = readEnv(source, name)
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error(`missing environment variable ${name} required by upstream transport`)
    }
    env[name] = value
  }
  return env
}

/** Real stdio upstream: connects lazily and keeps the SDK client alive for the process. */
export function createStdioUpstream(
  transport: McpStdioTransport,
  options?: { readonly env?: NodeJS.ProcessEnv }
): UpstreamConnection {
  const client = new Client(
    { name: 'adap-mcp-proxy-upstream', version: '0.1.0' },
    { capabilities: {} }
  )
  let connecting: Promise<void> | undefined
  let connected = false
  const connect = async (): Promise<void> => {
    if (connected) return
    connecting ??= (async () => {
      const childEnv = buildChildEnv(transport, options?.env ?? process.env)
      const child = new StdioClientTransport({
        command: transport.command,
        args: transport.args ?? [],
        env: childEnv,
        stderr: 'pipe',
      })
      await client.connect(child)
      connected = true
    })()
    try {
      await connecting
    } catch (error) {
      connecting = undefined
      throw error
    }
  }
  return {
    async listTools() {
      await connect()
      const result = await client.listTools()
      return result.tools as unknown as readonly UpstreamToolDefinition[]
    },
    async callTool(name, args) {
      await connect()
      const result = await client.callTool({ name, arguments: args })
      return result as unknown as UpstreamCallResult
    },
    async close() {
      connected = false
      connecting = undefined
      await client.close().catch(() => undefined)
    },
  }
}

export interface McpUpstreamBrokerOptions {
  readonly timeoutMs?: number
}

export class McpUpstreamBroker implements CredentialBroker {
  constructor(
    private readonly routes: readonly ToolRoute[],
    private readonly upstream: UpstreamConnection,
    private readonly options: McpUpstreamBrokerOptions = {}
  ) {}

  private routeFor(action: string, target: string): ToolRoute {
    const route = this.routes.find((item) => item.action === action && item.target === target)
    if (!route) throw new Error('no MCP route for authorized action and target')
    return route
  }

  private handleFor(route: ToolRoute): SecretHandle {
    return `${HANDLE_PREFIX}${route.serverId}/${route.toolName}`
  }

  async resolveHandle(action: string, target: string): Promise<SecretHandle> {
    return this.handleFor(this.routeFor(action, target))
  }

  async execute(handle: SecretHandle, request: DownstreamRequest): Promise<DownstreamOutcome> {
    const route = this.routeFor(request.action, request.target)
    if (handle !== this.handleFor(route)) {
      return { status: 'failed', correlationId: request.correlationId, error: 'unknown_handle' }
    }
    const timeoutMs = this.options.timeoutMs ?? DEFAULT_TIMEOUT_MS
    let timer: ReturnType<typeof setTimeout> | undefined
    const call = this.upstream.callTool(
      route.toolName,
      request.parameters as Record<string, unknown>
    )
    try {
      const timeout = new Promise<typeof TIMEOUT>((resolve) => {
        timer = setTimeout(() => resolve(TIMEOUT), timeoutMs)
        timer.unref?.()
      })
      const raced = await Promise.race([call, timeout])
      if (raced === TIMEOUT) {
        // The upstream call was sent. Its outcome is unknown, never a denial.
        call.catch(() => undefined)
        return {
          status: 'unknown',
          correlationId: request.correlationId,
          error: 'upstream_timeout',
        }
      }
      return { status: 'completed', correlationId: request.correlationId, body: raced }
    } catch {
      // A transport error after send cannot prove the tool did not run.
      return {
        status: 'unknown',
        correlationId: request.correlationId,
        error: 'upstream_transport_error',
      }
    } finally {
      if (timer !== undefined) clearTimeout(timer)
    }
  }
}
