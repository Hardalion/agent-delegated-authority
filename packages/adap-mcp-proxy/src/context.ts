/**
 * Host-signed context handoff.
 *
 * The trusted host sets `_meta["adap/intent"]`, `_meta["adap/delegation"]` and optionally
 * `_meta["adap/approval"]` on `tools/call`. Model arguments never carry these keys.
 * Everything checked here happens before the authority path, so a rejection is REFUSE
 * with no receipt.
 */
import {
  canonicalJson,
  type HumanApproval,
  type SignedDelegation,
  type SignedIntent,
} from 'adap-core'
import type { ToolRoute } from './mapping.js'

export const META_INTENT = 'adap/intent'
export const META_DELEGATION = 'adap/delegation'
export const META_APPROVAL = 'adap/approval'

export type RefusalReason =
  | 'malformed_context'
  | 'unmapped_tool'
  | 'action_target_mismatch'
  | 'actor_mismatch'
  | 'parameters_mismatch'
  | 'chain_length_mismatch'
  | 'chain_mismatch'
  | 'grant_not_closed'
  | 'policy_unavailable'

export interface AdapCallContext {
  readonly intent: SignedIntent
  readonly chain: readonly SignedDelegation[]
  readonly approval?: HumanApproval
}

export interface Refusal {
  readonly refused: true
  readonly reason: RefusalReason
  readonly detail: string
}

export type ContextCheck =
  | { readonly ok: true; readonly context: AdapCallContext }
  | { readonly ok: false; readonly refusal: Refusal }

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function refuse(reason: RefusalReason, detail: string): ContextCheck {
  return { ok: false, refusal: { refused: true, reason, detail } }
}

function looksLikeIntent(value: unknown): value is SignedIntent {
  if (!isRecord(value)) return false
  return (
    typeof value.intent_id === 'string' &&
    typeof value.actor === 'string' &&
    typeof value.action === 'string' &&
    typeof value.target === 'string' &&
    typeof value.nonce === 'string' &&
    typeof value.issued_at === 'string' &&
    typeof value.expires_at === 'string' &&
    typeof value.signature === 'string' &&
    typeof value.parameters === 'object' &&
    value.parameters !== null &&
    !Array.isArray(value.parameters) &&
    Array.isArray(value.delegation_chain) &&
    value.delegation_chain.every((item) => typeof item === 'string')
  )
}

function looksLikeDelegation(value: unknown): value is SignedDelegation {
  if (!isRecord(value)) return false
  return (
    typeof value.delegation_id === 'string' &&
    typeof value.issuer === 'string' &&
    typeof value.subject === 'string' &&
    typeof value.signature === 'string' &&
    Array.isArray(value.capabilities) &&
    isRecord(value.constraints)
  )
}

/** Parse the three `_meta` keys. Signature and chain checks belong to the authority path. */
export function readAdapContext(meta: unknown): ContextCheck {
  if (!isRecord(meta)) return refuse('malformed_context', 'request has no _meta object')
  const rawIntent = meta[META_INTENT]
  const rawChain = meta[META_DELEGATION]
  const rawApproval = meta[META_APPROVAL]
  if (!looksLikeIntent(rawIntent)) {
    return refuse('malformed_context', `${META_INTENT} must be a signed intent object`)
  }
  if (!Array.isArray(rawChain) || rawChain.length === 0 || !rawChain.every(looksLikeDelegation)) {
    return refuse('malformed_context', `${META_DELEGATION} must be a non-empty array of delegations`)
  }
  if (rawApproval !== undefined && !isRecord(rawApproval)) {
    return refuse('malformed_context', `${META_APPROVAL} must be a signed approval object`)
  }
  return {
    ok: true,
    context: {
      intent: rawIntent,
      chain: rawChain,
      ...(rawApproval !== undefined ? { approval: rawApproval as unknown as HumanApproval } : {}),
    },
  }
}

export function checkContext(input: {
  readonly route: ToolRoute
  readonly args: unknown
  readonly meta: unknown
}): ContextCheck {
  const parsed = readAdapContext(input.meta)
  if (!parsed.ok) return parsed
  const { intent, chain } = parsed.context
  const { route } = input

  if (intent.action !== route.action || intent.target !== route.target) {
    return refuse(
      'action_target_mismatch',
      `intent action/target does not match ${route.action} / ${route.target}`
    )
  }
  if (intent.actor !== route.expectedActor) {
    return refuse('actor_mismatch', 'intent actor does not match the route expected_actor')
  }
  const args = input.args === undefined ? {} : input.args
  if (!isRecord(args)) return refuse('parameters_mismatch', 'tool arguments must be an object')
  let intentBytes: string
  let argBytes: string
  try {
    intentBytes = canonicalJson(intent.parameters)
    argBytes = canonicalJson(args)
  } catch {
    return refuse('parameters_mismatch', 'arguments or intent parameters could not be canonicalized')
  }
  if (intentBytes !== argBytes) {
    return refuse('parameters_mismatch', 'canonical arguments do not equal intent.parameters')
  }
  if (intent.delegation_chain.length !== chain.length) {
    return refuse('chain_length_mismatch', 'intent delegation_chain length does not match the chain')
  }
  if (intent.delegation_chain.some((id, index) => id !== chain[index]?.delegation_id)) {
    return refuse('chain_mismatch', 'intent delegation_chain does not match the presented delegations')
  }
  if (route.closed) {
    const terminal = chain[chain.length - 1]
    if (!terminal || terminal.constraints.closed !== true) {
      return refuse('grant_not_closed', 'mapping requires a grant that sets closed: true')
    }
  }
  return parsed
}
