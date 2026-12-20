import { hashMcpToolDefinition, type McpToolDefinition } from 'adap-core'

/** The subset of an MCP `tools/list` entry the pin is computed over. */
export interface UpstreamToolDefinition {
  readonly name: string
  readonly title?: string
  readonly description?: string
  readonly inputSchema?: unknown
  readonly outputSchema?: unknown
  readonly annotations?: unknown
  readonly icons?: unknown
  readonly [key: string]: unknown
}

/** Convert an upstream MCP tool definition into the ADAP pinning shape. */
export function toMcpToolDefinition(serverId: string, tool: UpstreamToolDefinition): McpToolDefinition {
  return {
    server_id: serverId,
    tool_name: tool.name,
    description: tool.description ?? '',
    input_schema: tool.inputSchema ?? { type: 'object', properties: {} },
    ...(tool.title !== undefined ? { title: tool.title } : {}),
    ...(tool.icons !== undefined ? { icons: tool.icons } : {}),
    ...(tool.outputSchema !== undefined ? { output_schema: tool.outputSchema } : {}),
    ...(tool.annotations !== undefined ? { annotations: tool.annotations } : {}),
  }
}

/** Hash of a live upstream definition, or `undefined` when it is malformed. */
export function tryHashUpstreamTool(serverId: string, tool: UpstreamToolDefinition): string | undefined {
  try {
    return hashMcpToolDefinition(toMcpToolDefinition(serverId, tool))
  } catch {
    return undefined
  }
}
