/**
 * Decision -> MCP CallToolResult mapping.
 *
 * `_meta.adap` is a report about the decision, never authority input. REFUSE carries no
 * receipt. REQUIRE_HUMAN carries a derived approvalRef. ALLOW with an unknown downstream
 * outcome is an error to the caller but still an ALLOW receipt.
 */
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js'
import type { GatewayExecuteResult } from 'adap-gateway'
import { deriveApprovalRef } from './approvals.js'
import type { AdapCallContext } from './context.js'

export interface AdapReport {
  readonly decision?: string
  readonly ruleId?: string
  readonly reason?: string
  readonly intentHash?: string
  readonly receiptId?: string
  readonly receiptHash?: string
  readonly correlationId?: string
  readonly outcome?: string
  readonly refused?: true
  readonly pending?: true
  readonly approvalRef?: string
  readonly expiresAt?: string
  readonly matchedRuleId?: string
  readonly receipt?: unknown
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

export function refusalResult(reason: string, detail: string): CallToolResult {
  const report: AdapReport = { refused: true, reason }
  return {
    isError: true,
    content: [{ type: 'text', text: `ADAP refused: ${reason} (${detail})` }],
    _meta: { adap: report },
  }
}

export function buildCallResult(input: {
  readonly result: GatewayExecuteResult
  readonly context: AdapCallContext
}): CallToolResult {
  const { result, context } = input
  const receipt = result.receipt
  const base = {
    decision: result.decision,
    ruleId: result.ruleId,
    reason: result.reason,
    ...(result.intentHash ? { intentHash: result.intentHash } : {}),
    ...(receipt ? { receiptId: receipt.receiptId } : {}),
    ...(receipt ? { receiptHash: receipt.integrity.contentHash } : {}),
    correlationId: result.correlationId,
  }
  const outcome = receipt?.execution?.outcome

  if (result.decision === 'ALLOW') {
    if (!result.executed) {
      const report: AdapReport = {
        ...base,
        outcome: outcome ?? 'unknown',
        ...(receipt ? { receipt } : {}),
      }
      return {
        isError: true,
        content: [
          { type: 'text', text: 'downstream outcome unknown, do not retry with the same intent' },
        ],
        _meta: { adap: report },
      }
    }
    const body = result.downstream?.status === 'completed' ? result.downstream.body : undefined
    const upstream = isRecord(body) ? body : {}
    const content =
      Array.isArray(upstream.content) && upstream.content.length > 0
        ? (upstream.content as CallToolResult['content'])
        : [{ type: 'text' as const, text: body === undefined ? '' : JSON.stringify(body) }]
    const report: AdapReport = {
      ...base,
      outcome: outcome ?? 'returned',
      ...(receipt ? { receipt } : {}),
    }
    const toolResult: CallToolResult = {
      content,
      isError: upstream.isError === true,
      _meta: { adap: report },
    }
    if (upstream.structuredContent !== undefined) {
      toolResult.structuredContent = upstream.structuredContent as Record<string, unknown>
    }
    return toolResult
  }

  if (result.decision === 'REQUIRE_HUMAN') {
    const approvalRef = deriveApprovalRef(
      context.intent.actor,
      context.intent.nonce,
      result.intentHash
    )
    const report: AdapReport = {
      ...base,
      pending: true,
      approvalRef,
      expiresAt: context.intent.expires_at,
      matchedRuleId: result.ruleId,
      outcome: outcome ?? 'not_dispatched',
      ...(receipt ? { receipt } : {}),
    }
    return {
      isError: true,
      content: [{ type: 'text', text: 'human approval required' }],
      _meta: { adap: report },
    }
  }

  const report: AdapReport = {
    ...base,
    outcome: outcome ?? 'not_dispatched',
    ...(receipt ? { receipt } : {}),
  }
  return {
    isError: true,
    content: [{ type: 'text', text: `ADAP blocked: ${result.ruleId}: ${result.reason}` }],
    _meta: { adap: report },
  }
}
