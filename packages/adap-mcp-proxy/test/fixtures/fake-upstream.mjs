// Minimal stdio MCP upstream for the proxy's end-to-end test.
// It records each tools/call to UPSTREAM_CALL_LOG as JSONL. It never writes the token
// value, only whether the variable reached the child environment.
import { appendFileSync } from 'node:fs'
import { Server } from '@modelcontextprotocol/sdk/server/index.js'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js'

const tools = [
  {
    name: 'pay',
    description: 'Send a payment',
    inputSchema: {
      type: 'object',
      properties: { amount: { type: 'integer', minimum: 1 } },
      required: ['amount'],
      additionalProperties: false,
    },
    annotations: { destructiveHint: true, title: 'Pay' },
  },
  {
    name: 'lookup',
    description: 'Look up a record',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'delete',
    description: 'Delete a record (intentionally unmapped)',
    inputSchema: { type: 'object' },
  },
]

const server = new Server(
  { name: 'fake-upstream', version: '0.0.0' },
  { capabilities: { tools: {} } }
)

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }))

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const log = process.env.UPSTREAM_CALL_LOG
  if (log) {
    appendFileSync(
      log,
      JSON.stringify({
        name: request.params.name,
        arguments: request.params.arguments ?? {},
        tokenInjected:
          typeof process.env.TREASURY_API_TOKEN === 'string' &&
          process.env.TREASURY_API_TOKEN.length > 0,
        vaultTokenPresent:
          typeof process.env.VAULT_TOKEN === 'string' && process.env.VAULT_TOKEN.length > 0,
      }) + '\n'
    )
  }
  return {
    content: [{ type: 'text', text: `paid ${JSON.stringify(request.params.arguments ?? {})}` }],
    isError: false,
  }
})

await server.connect(new StdioServerTransport())
