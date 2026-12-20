/**
 * Operator-owned, read-only tool mapping.
 *
 * The mapping is the only place that turns an MCP tool into an ADAP action/target.
 * Model-supplied names never select a server, a policy URI, or an expected actor.
 * Any invalid, empty, duplicate or unregistered entry prevents startup (fail closed).
 */
import { z } from 'zod'
import { adapBindingForMcpCall, type PolicyResolver } from 'adap-core'

const SERVER_ID = /^[A-Za-z0-9_-]+$/
const TOOL_NAME = /^[^\s/]+$/
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/

export class MappingError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'MappingError'
  }
}

const stdioTransportSchema = z
  .object({
    kind: z.literal('stdio'),
    command: z.string().min(1),
    args: z.array(z.string()).optional(),
    env_from: z.array(z.string().regex(ENV_NAME, 'env_from entries are environment variable names')).optional(),
  })
  .strict()

const toolSchema = z
  .object({
    policy_uri: z.string().min(1),
    closed: z.boolean().optional(),
    notes: z.string().optional(),
  })
  .strict()

const serverSchema = z
  .object({
    server_id: z.string().regex(SERVER_ID, 'server_id must match [A-Za-z0-9_-]+'),
    expected_actor: z.string().min(1),
    transport: stdioTransportSchema,
    tools: z.record(z.string(), toolSchema),
  })
  .strict()
  .superRefine((value, ctx) => {
    for (const toolName of Object.keys(value.tools)) {
      if (!TOOL_NAME.test(toolName)) {
        ctx.addIssue({
          code: 'custom',
          path: ['tools', toolName],
          message: 'tool name must be non-empty and must not contain "/" or whitespace',
        })
      }
    }
  })

export const mappingSchema = z
  .object({
    version: z.literal(1),
    audience: z.string().min(1),
    servers: z.array(serverSchema).min(1),
  })
  .strict()

export type McpMapping = z.infer<typeof mappingSchema>
export type McpStdioTransport = z.infer<typeof stdioTransportSchema>
export type McpToolConfig = z.infer<typeof toolSchema>

export interface ToolRoute {
  readonly serverId: string
  readonly toolName: string
  readonly action: string
  readonly target: string
  readonly expectedActor: string
  readonly policyUri: string
  readonly closed: boolean
  readonly notes?: string
  readonly transport: McpStdioTransport
}

export interface MappingResolverOptions {
  readonly policyResolver: Pick<PolicyResolver, 'resolveByUri'>
}

/**
 * Strict JSON parser that rejects duplicate object keys. `JSON.parse` silently keeps the
 * last duplicate, which would hide a duplicate tool or server entry in the mapping file.
 */
export function parseMappingJson(text: string): unknown {
  let index = 0
  const fail = (message: string): never => {
    throw new MappingError(`${message} at offset ${index}`)
  }
  const skipWs = (): void => {
    while (index < text.length && ' \t\r\n'.includes(text[index] ?? '')) index += 1
  }
  const parseString = (): string => {
    const start = index
    if (text[index] !== '"') fail('expected a string')
    index += 1
    while (index < text.length) {
      const ch = text[index]
      if (ch === '\\') {
        if (index + 1 >= text.length) fail('unterminated string')
        index += 2
        continue
      }
      if (ch === '"') {
        index += 1
        try {
          return JSON.parse(text.slice(start, index)) as string
        } catch {
          return fail('invalid string')
        }
      }
      index += 1
    }
    return fail('unterminated string')
  }
  const parseNumber = (): number => {
    const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(index))
    if (!match) return fail('expected a number')
    index += match[0].length
    return Number(match[0])
  }
  const parseObject = (): Record<string, unknown> => {
    const object: Record<string, unknown> = {}
    index += 1
    skipWs()
    if (text[index] === '}') {
      index += 1
      return object
    }
    for (;;) {
      skipWs()
      const key = parseString()
      skipWs()
      if (text[index] !== ':') fail('expected ":"')
      index += 1
      const value = parseValue()
      if (Object.prototype.hasOwnProperty.call(object, key)) fail(`duplicate key "${key}"`)
      object[key] = value
      skipWs()
      if (text[index] === ',') {
        index += 1
        continue
      }
      if (text[index] === '}') {
        index += 1
        return object
      }
      return fail('expected "," or "}"')
    }
  }
  const parseArray = (): unknown[] => {
    const array: unknown[] = []
    index += 1
    skipWs()
    if (text[index] === ']') {
      index += 1
      return array
    }
    for (;;) {
      array.push(parseValue())
      skipWs()
      if (text[index] === ',') {
        index += 1
        continue
      }
      if (text[index] === ']') {
        index += 1
        return array
      }
      return fail('expected "," or "]"')
    }
  }
  const parseLiteral = (literal: string, value: unknown): unknown => {
    if (text.slice(index, index + literal.length) !== literal) fail('unexpected token')
    index += literal.length
    return value
  }
  const parseValue = (): unknown => {
    skipWs()
    const ch = text[index]
    if (ch === '{') return parseObject()
    if (ch === '[') return parseArray()
    if (ch === '"') return parseString()
    if (ch === 't') return parseLiteral('true', true)
    if (ch === 'f') return parseLiteral('false', false)
    if (ch === 'n') return parseLiteral('null', null)
    return parseNumber()
  }
  const value = parseValue()
  skipWs()
  if (index !== text.length) fail('unexpected trailing content')
  return value
}

export class MappingResolver {
  private readonly routes = new Map<string, ToolRoute>()
  private readonly serverIdValue: string
  private readonly audienceValue: string
  private readonly transportValue: McpStdioTransport
  private readonly expectedActorValue: string

  constructor(mapping: McpMapping, options: MappingResolverOptions) {
    const serverIds = mapping.servers.map((server) => server.server_id)
    if (new Set(serverIds).size !== serverIds.length) {
      throw new MappingError('duplicate server_id in mapping')
    }
    if (mapping.servers.length !== 1) {
      throw new MappingError('M1 supports exactly one upstream server per proxy')
    }
    const server = mapping.servers[0]
    if (!server) throw new MappingError('mapping has no upstream server')
    const toolNames = Object.keys(server.tools)
    if (toolNames.length === 0) {
      throw new MappingError('mapping server must name at least one tool')
    }
    for (const toolName of toolNames) {
      const config = server.tools[toolName]
      if (!config) throw new MappingError(`missing mapping for tool ${toolName}`)
      let binding: { readonly action: string; readonly target: string }
      try {
        binding = adapBindingForMcpCall(server.server_id, toolName)
      } catch (error) {
        throw new MappingError(
          `tool ${toolName} cannot be bound: ${error instanceof Error ? error.message : 'unknown error'}`
        )
      }
      if (!options.policyResolver.resolveByUri(config.policy_uri)) {
        throw new MappingError(`policy URI ${config.policy_uri} is not registered`)
      }
      this.routes.set(toolName, {
        serverId: server.server_id,
        toolName,
        action: binding.action,
        target: binding.target,
        expectedActor: server.expected_actor,
        policyUri: config.policy_uri,
        closed: config.closed === true,
        ...(config.notes !== undefined ? { notes: config.notes } : {}),
        transport: server.transport,
      })
    }
    this.serverIdValue = server.server_id
    this.audienceValue = mapping.audience
    this.transportValue = server.transport
    this.expectedActorValue = server.expected_actor
  }

  static fromJson(text: string, options: MappingResolverOptions): MappingResolver {
    const raw = parseMappingJson(text)
    const parsed = mappingSchema.safeParse(raw)
    if (!parsed.success) {
      const issues = parsed.error.issues
        .map((issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`)
        .join('; ')
      throw new MappingError(`invalid mapping: ${issues}`)
    }
    return new MappingResolver(parsed.data, options)
  }

  get audience(): string {
    return this.audienceValue
  }

  get serverId(): string {
    return this.serverIdValue
  }

  get transport(): McpStdioTransport {
    return this.transportValue
  }

  get expectedActor(): string {
    return this.expectedActorValue
  }

  listRoutes(): readonly ToolRoute[] {
    return [...this.routes.values()]
  }

  resolveTool(toolName: string): ToolRoute | undefined {
    return this.routes.get(toolName)
  }
}
