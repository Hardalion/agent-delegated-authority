/**
 * Authorization Receipt for ADAP v0.1. Portable record of what was authorized and what the runtime reported.
 * Normative: ../../spec/authorization-receipt.md
 */

import { createPublicKey, sign as signEd25519, verify as verifyEd25519, type KeyObject } from 'node:crypto'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { canonicalJson, CanonicalJsonError } from './canonical-json.js'

export const AUTHORIZATION_RECEIPT_FORMAT_VERSION = 1 as const
export const AUTHORIZATION_RECEIPT_KIND = 'adap.receipt' as const
export const RECEIPT_CHECKPOINT_KIND = 'adap.receipt.checkpoint' as const

export type AuthorizationReceiptAction =
  | 'ALLOW'
  | 'BLOCK'
  | 'REQUIRE_HUMAN'
  | 'DEFER'
  | 'SIMULATE'

export type AuthorizationReceiptOutcome =
  | 'allowed'
  | 'rejected'
  | 'deferred'
  | 'pending_human'

export type AuthorizationAlertSeverity = 'LOW' | 'MEDIUM' | 'CRITICAL'

export type AuthorizationFailureMode =
  | 'NONE'
  | 'RULE_VIOLATION'
  | 'MAPPING_FAILED'
  | 'SYSTEM_ERROR'

export type AuthorizationActorType = 'non_human_agent' | 'human' | 'system'

export type HumanAttestationStatus = 'pending' | 'approved' | 'declined' | 'escalated'

export interface ActionIntent {
  readonly toolName: string
  readonly argsHash: string
  readonly argsRedacted?: Record<string, unknown>
  readonly actionClass?: string
}

export interface AgentIdentity {
  readonly agentId: string
  readonly actorType: AuthorizationActorType
  readonly agentRole?: string
  readonly principalId?: string
  /** Subjects only, parent to child. When `authority` is present, each entry must equal `authority.chain[i].subject`. */
  readonly delegationChain?: readonly string[]
}

/** One presented delegation, bound by the hash of its unsigned body. */
export interface AuthorityLink {
  readonly delegationId: string
  readonly subject: string
  readonly hash: string
}

/**
 * The authority chain the runtime presented.
 * Each `hash` is the reference-profile hash of that unsigned delegation.
 * The receipt signature covers these hashes. It does not, by itself, prove an external system performed the action.
 */
export interface AuthorityBinding {
  readonly principalId: string
  readonly chain: readonly AuthorityLink[]
}

export interface PolicyRef {
  readonly policyUri: string
  readonly policyName: string
  readonly policyVersion: string
  readonly ruleId: string
  /** SHA-256 of the policy document in canonical JSON. Not a hash of one file's raw bytes. */
  readonly contentHash: string
}

export interface AuthorizationDecision {
  readonly action: AuthorizationReceiptAction
  readonly outcome: AuthorizationReceiptOutcome
  readonly reason: string
  readonly alertSeverity: AuthorizationAlertSeverity
  readonly matched: boolean
  readonly failureMode?: AuthorizationFailureMode
}

export interface ExecutionBinding {
  readonly targetSystem?: string
  readonly executed?: boolean
  readonly executedAt?: string
  readonly outcome?: 'not_dispatched' | 'returned' | 'unknown' | 'failed_after_dispatch'
  /** Hash of the unsigned intent presented at the execution boundary. */
  readonly intentHash: string
  /**
   * The runtime's tool-definition hash for this call (`sha256:` + 64 lowercase hex),
   * in the same form as a grant's `tool_definition_hash`. On `ALLOW` and
   * `REQUIRE_HUMAN` it equals the pin. See spec/mcp-binding.md.
   */
  readonly toolDefinitionHash?: string
}

export interface HumanAttestation {
  readonly required: boolean
  readonly status: HumanAttestationStatus
  readonly approverId?: string
  readonly decidedAt?: string
  readonly reason?: string
  readonly policyRef?: string
}

export interface ReceiptIntegrity {
  readonly contentHash: string
}

export interface AuthorizationReceiptV1 {
  readonly v: typeof AUTHORIZATION_RECEIPT_FORMAT_VERSION
  readonly kind: typeof AUTHORIZATION_RECEIPT_KIND
  readonly receiptId: string
  readonly issuer: string
  readonly issuerKeyId: string
  readonly decidedAt: string
  readonly intent: ActionIntent
  readonly identity: AgentIdentity
  readonly authority?: AuthorityBinding
  readonly policy: PolicyRef
  readonly decision: AuthorizationDecision
  readonly integrity: ReceiptIntegrity
  readonly signature: string
  readonly execution?: ExecutionBinding
  readonly human?: HumanAttestation
  /**
   * Optional hash-chain fields. When present, `prevReceiptHash` is the SHA-256
   * content hash of the prior receipt in the issuer's log (`null` for the first).
   * Covered by `integrity.contentHash` and `signature`.
   */
  readonly sequence?: number
  readonly prevReceiptHash?: string | null
  /** Implementation-specific metadata. Not interpreted by a conforming verifier. */
  readonly extensions?: Readonly<Record<string, unknown>>
}

export type UnsignedAuthorizationReceipt = Omit<AuthorizationReceiptV1, 'signature'>

export interface VerifyAuthorizationReceiptResult {
  /**
   * True only when structure and content hash match, the signature is not the
   * known demo placeholder, and — when `publicKeySpki` is supplied — Ed25519 verifies.
   */
  readonly valid: boolean
  readonly contentHashOk: boolean
  readonly structureOk: boolean
  /** True when a public key was supplied and Ed25519 was evaluated. */
  readonly signatureChecked: boolean
  /** Present when `signatureChecked` is true. */
  readonly signatureOk?: boolean
  /** True when the signature equals the known demo placeholder. */
  readonly demoSignature: boolean
  /**
   * `verified` only when Ed25519 was checked and matched.
   * `integrity_only` means structure and content hash matched and no key was supplied.
   * That state is never `valid`.
   */
  readonly status: 'verified' | 'verified_nonconforming' | 'integrity_only' | 'invalid'
  readonly failureReason?:
    | 'MISSING_PUBLIC_KEY'
    | 'SIGNATURE_NOT_VERIFIED'
    | 'STRUCTURE_INVALID'
    | 'DEV_UNCONFIGURED_CHECKS'
  readonly errors: readonly string[]
  readonly contentHash?: string
}

/** Known demo placeholder from emitAuthorizationReceipt({ demo: true }). */
const DEMO_SIGNATURE_HEX = 'ab'.repeat(64)

const HEX64 = /^[0-9a-f]{64}$/
/** Same form as a grant's `tool_definition_hash` and `hashMcpToolDefinition`. */
const TOOL_DEFINITION_HASH = /^sha256:[0-9a-f]{64}$/
const HEX_SIG = /^[0-9a-f]{128}$/i
const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/

const ACTIONS = new Set<AuthorizationReceiptAction>([
  'ALLOW',
  'BLOCK',
  'REQUIRE_HUMAN',
  'DEFER',
  'SIMULATE',
])
const OUTCOMES = new Set<AuthorizationReceiptOutcome>([
  'allowed',
  'rejected',
  'deferred',
  'pending_human',
])
const SEVERITIES = new Set<AuthorizationAlertSeverity>(['LOW', 'MEDIUM', 'CRITICAL'])
const ACTORS = new Set<AuthorizationActorType>(['non_human_agent', 'human', 'system'])
const HUMAN_STATUS = new Set<HumanAttestationStatus>([
  'pending',
  'approved',
  'declined',
  'escalated',
])

/**
 * Canonical JSON for receipt content hashes and signatures.
 * Delegates to the single reference-profile serializer.
 */
export function canonicalReceiptJson(value: unknown): string {
  return canonicalJson(value)
}

function sha256Hex(utf8: string): string {
  return bytesToHex(sha256(new TextEncoder().encode(utf8)))
}

/**
 * Content hash per spec §5: unsigned body with integrity.contentHash placeholder "".
 */
export function contentHashOfUnsignedReceipt(
  unsigned: Omit<UnsignedAuthorizationReceipt, 'integrity'> & {
    integrity: Omit<ReceiptIntegrity, 'contentHash'> & { contentHash?: string }
  }
): string {
  const withPlaceholder: UnsignedAuthorizationReceipt = {
    ...unsigned,
    integrity: {
      ...unsigned.integrity,
      contentHash: '',
    },
  }
  return sha256Hex(canonicalReceiptJson(withPlaceholder))
}

export function buildUnsignedAuthorizationReceipt(
  input: Omit<UnsignedAuthorizationReceipt, 'integrity'> & {
    integrity: Omit<ReceiptIntegrity, 'contentHash'> & { contentHash?: string }
  }
): UnsignedAuthorizationReceipt {
  const contentHash = contentHashOfUnsignedReceipt(input)
  return {
    ...input,
    integrity: {
      ...input.integrity,
      contentHash,
    },
  }
}

function requireString(
  errors: string[],
  path: string,
  value: unknown,
  max: number
): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > max) {
    errors.push(`${path} must be a non-empty string ≤${max}`)
    return false
  }
  return true
}

function validateStructure(receipt: unknown): string[] {
  const errors: string[] = []
  if (receipt == null || typeof receipt !== 'object') {
    return ['receipt must be an object']
  }
  const r = receipt as Record<string, unknown>

  if (r.v !== AUTHORIZATION_RECEIPT_FORMAT_VERSION) {
    errors.push(`v must be ${AUTHORIZATION_RECEIPT_FORMAT_VERSION}`)
  }
  if (r.kind !== AUTHORIZATION_RECEIPT_KIND) {
    errors.push(`kind must be ${AUTHORIZATION_RECEIPT_KIND}`)
  }
  requireString(errors, 'receiptId', r.receiptId, 128)
  requireString(errors, 'issuer', r.issuer, 256)
  requireString(errors, 'issuerKeyId', r.issuerKeyId, 256)
  if (!requireString(errors, 'decidedAt', r.decidedAt, 64) || !ISO_DATETIME.test(String(r.decidedAt))) {
    if (typeof r.decidedAt === 'string') errors.push('decidedAt must be ISO-8601 UTC')
  }
  if (!requireString(errors, 'signature', r.signature, 256) || !HEX_SIG.test(String(r.signature))) {
    if (typeof r.signature === 'string' && !HEX_SIG.test(r.signature)) {
      errors.push('signature must be 64-byte Ed25519 hex (128 hex chars)')
    }
  }

  const intent = r.intent as Record<string, unknown> | undefined
  if (!intent || typeof intent !== 'object') {
    errors.push('intent is required')
  } else {
    requireString(errors, 'intent.toolName', intent.toolName, 256)
    if (!requireString(errors, 'intent.argsHash', intent.argsHash, 64) || !HEX64.test(String(intent.argsHash))) {
      if (typeof intent.argsHash === 'string') errors.push('intent.argsHash must be 64 hex chars')
    }
  }

  const identity = r.identity as Record<string, unknown> | undefined
  if (!identity || typeof identity !== 'object') {
    errors.push('identity is required')
  } else {
    requireString(errors, 'identity.agentId', identity.agentId, 128)
    if (!ACTORS.has(identity.actorType as AuthorizationActorType)) {
      errors.push('identity.actorType invalid')
    }
  }

  if (r.authority != null) {
    const authority = r.authority as Record<string, unknown>
    if (authority == null || typeof authority !== 'object' || Array.isArray(authority)) {
      errors.push('authority must be an object')
    } else {
    requireString(errors, 'authority.principalId', authority.principalId, 128)
    const chain = authority.chain
    if (!Array.isArray(chain) || chain.length === 0) {
      errors.push('authority.chain must be a non-empty array')
    } else {
      chain.forEach((link, index) => {
        const item = link as Record<string, unknown>
        if (item == null || typeof item !== 'object') {
          errors.push(`authority.chain[${index}] must be an object`)
          return
        }
        requireString(errors, `authority.chain[${index}].delegationId`, item.delegationId, 128)
        requireString(errors, `authority.chain[${index}].subject`, item.subject, 128)
        if (!requireString(errors, `authority.chain[${index}].hash`, item.hash, 64) || !HEX64.test(String(item.hash))) {
          if (typeof item.hash === 'string') errors.push(`authority.chain[${index}].hash must be 64 hex chars`)
        }
      })
      const subjects = identity?.delegationChain
      if (Array.isArray(subjects)) {
        if (subjects.length !== chain.length) {
          errors.push('identity.delegationChain length must match authority.chain')
        } else {
          chain.forEach((link, index) => {
            const item = link as Record<string, unknown>
            if (item.subject !== subjects[index]) {
              errors.push(`identity.delegationChain[${index}] must equal authority.chain subject`)
            }
          })
        }
      }
      if (
        identity?.principalId != null &&
        authority.principalId != null &&
        identity.principalId !== authority.principalId
      ) {
        errors.push('identity.principalId must equal authority.principalId')
      }
    }
    }
  }

  const policy = r.policy as Record<string, unknown> | undefined
  if (!policy || typeof policy !== 'object') {
    errors.push('policy is required')
  } else {
    requireString(errors, 'policy.policyUri', policy.policyUri, 512)
    requireString(errors, 'policy.policyName', policy.policyName, 256)
    requireString(errors, 'policy.policyVersion', policy.policyVersion, 64)
    requireString(errors, 'policy.ruleId', policy.ruleId, 256)
    if (
      !requireString(errors, 'policy.contentHash', policy.contentHash, 64) ||
      !HEX64.test(String(policy.contentHash))
    ) {
      if (typeof policy.contentHash === 'string') {
        errors.push('policy.contentHash must be 64 hex chars')
      }
    }
  }

  const decision = r.decision as Record<string, unknown> | undefined
  if (!decision || typeof decision !== 'object') {
    errors.push('decision is required')
  } else {
    if (!ACTIONS.has(decision.action as AuthorizationReceiptAction)) {
      errors.push('decision.action invalid')
    }
    if (!OUTCOMES.has(decision.outcome as AuthorizationReceiptOutcome)) {
      errors.push('decision.outcome invalid')
    }
    requireString(errors, 'decision.reason', decision.reason, 2000)
    if (!SEVERITIES.has(decision.alertSeverity as AuthorizationAlertSeverity)) {
      errors.push('decision.alertSeverity invalid')
    }
    if (typeof decision.matched !== 'boolean') {
      errors.push('decision.matched must be boolean')
    }
  }

  const integrity = r.integrity as Record<string, unknown> | undefined
  if (!integrity || typeof integrity !== 'object') {
    errors.push('integrity is required')
  } else if (
    !requireString(errors, 'integrity.contentHash', integrity.contentHash, 64) ||
    !HEX64.test(String(integrity.contentHash))
  ) {
    if (typeof integrity.contentHash === 'string') {
      errors.push('integrity.contentHash must be 64 hex chars')
    }
  }

  if (r.execution != null) {
    const execution = r.execution as Record<string, unknown>
    if (
      !requireString(errors, 'execution.intentHash', execution.intentHash, 64) ||
      !HEX64.test(String(execution.intentHash))
    ) {
      if (typeof execution.intentHash === 'string') {
        errors.push('execution.intentHash must be 64 hex chars')
      }
    }
    // Absent means no tool definition was presented. Present (including null) must be well formed.
    if (
      execution.toolDefinitionHash !== undefined &&
      (typeof execution.toolDefinitionHash !== 'string' ||
        !TOOL_DEFINITION_HASH.test(execution.toolDefinitionHash))
    ) {
      errors.push('execution.toolDefinitionHash must be sha256: followed by 64 lowercase hex chars')
    }
  }

  if (r.human != null) {
    const human = r.human as Record<string, unknown>
    if (typeof human.required !== 'boolean') errors.push('human.required must be boolean')
    if (!HUMAN_STATUS.has(human.status as HumanAttestationStatus)) {
      errors.push('human.status invalid')
    }
  }

  if (r.sequence != null) {
    if (typeof r.sequence !== 'number' || !Number.isInteger(r.sequence) || r.sequence < 0) {
      errors.push('sequence must be a non-negative integer')
    }
  }
  if (r.prevReceiptHash != null) {
    if (typeof r.prevReceiptHash !== 'string' || !HEX64.test(r.prevReceiptHash)) {
      errors.push('prevReceiptHash must be 64 hex chars or null')
    }
  }

  errors.push(...validateSemanticInvariants(r))

  return errors
}

/**
 * Cross-field semantic invariants. A structurally well-formed receipt can still be
 * contradictory (e.g. BLOCK + outcome allowed + executed true).
 */
function validateSemanticInvariants(r: Record<string, unknown>): string[] {
  const errors: string[] = []
  const decision = r.decision as Record<string, unknown> | undefined
  const execution = r.execution as Record<string, unknown> | undefined
  const human = r.human as Record<string, unknown> | undefined
  if (!decision || typeof decision !== 'object') return errors

  const action = decision.action as AuthorizationReceiptAction
  const outcome = decision.outcome as AuthorizationReceiptOutcome
  const expectedOutcome = normalizeAuthorizationOutcomeSafe(action)
  if (expectedOutcome && outcome !== expectedOutcome) {
    errors.push(`decision.outcome '${outcome}' is inconsistent with action '${action}'`)
  }

  const executed = execution?.executed === true
  if (executed) {
    if (action !== 'ALLOW') {
      errors.push('execution.executed=true is only valid with decision.action=ALLOW')
    }
    if (outcome === 'rejected' || outcome === 'pending_human' || outcome === 'deferred') {
      errors.push('execution.executed=true is inconsistent with a non-allowed outcome')
    }
    if (action === 'REQUIRE_HUMAN' && human?.status !== 'approved') {
      errors.push('REQUIRE_HUMAN execution requires human.status=approved')
    }
  }

  if (action === 'BLOCK' && executed) {
    errors.push('BLOCK receipts must not claim execution')
  }
  if (action === 'REQUIRE_HUMAN') {
    if (executed) errors.push('unresolved REQUIRE_HUMAN must not claim execution')
    if (human != null && human.required !== true) {
      errors.push('REQUIRE_HUMAN receipts must set human.required=true')
    }
    if (human?.status === 'approved' && outcome === 'pending_human' && !executed) {
      // Approved-but-not-yet-executed pause receipts are unusual; allow pending_human only when not approved.
    }
    if (!human) {
      errors.push('REQUIRE_HUMAN receipts must include human attestation')
    }
  }
  if (
    action === 'ALLOW' &&
    (human?.status === 'pending' ||
      human?.status === 'declined' ||
      human?.status === 'escalated')
  ) {
    errors.push(`ALLOW receipts must not claim human.status=${String(human.status)}`)
  }
  if (action === 'DEFER' && executed) {
    errors.push('DEFER receipts must not claim execution')
  }
  if (action === 'SIMULATE' && executed) {
    errors.push('SIMULATE receipts must not claim live execution')
  }

  if (execution != null && typeof execution.executedAt === 'string' && execution.executed !== true) {
    errors.push('execution.executedAt requires execution.executed=true')
  }

  return errors
}

function normalizeAuthorizationOutcomeSafe(
  action: AuthorizationReceiptAction
): AuthorizationReceiptOutcome | undefined {
  switch (action) {
    case 'ALLOW':
      return 'allowed'
    case 'BLOCK':
      return 'rejected'
    case 'REQUIRE_HUMAN':
      return 'pending_human'
    case 'DEFER':
      return 'deferred'
    case 'SIMULATE':
      return 'allowed'
    default:
      return undefined
  }
}

/** Ed25519 check of `signature` over the unsigned receipt. The argument is the issuer SPKI public key, base64url. */
export function verifyReceiptSignature(receipt: AuthorizationReceiptV1, publicKeySpki: string): boolean {
  const { signature, ...unsigned } = receipt
  if (!/^[0-9a-f]{128}$/i.test(signature)) return false
  // Non-canonical receipt content cannot have been signed by this scheme, so it
  // does not verify. Fail closed rather than throwing on untrusted input. A bad
  // public key is a caller error and still throws.
  let preimage: string
  try {
    preimage = canonicalReceiptJson(unsigned)
  } catch (error) {
    if (error instanceof CanonicalJsonError) return false
    throw error
  }
  const key = createPublicKey({
    key: Buffer.from(publicKeySpki.trim(), 'base64url'),
    type: 'spki',
    format: 'der',
  })
  return verifyEd25519(null, Buffer.from(preimage), key, Buffer.from(signature, 'hex'))
}

export type VerifyAuthorizationReceiptOptions = {
  /** When set, Ed25519 is checked and `valid` requires a matching signature. */
  readonly publicKeySpki?: string
}

/**
 * Offline verification (no network).
 * Separates structure, content-hash, and optional Ed25519 signature checks.
 * Demo placeholder signatures never count as valid evidence.
 */
export function verifyAuthorizationReceipt(
  receipt: unknown,
  options?: VerifyAuthorizationReceiptOptions
): VerifyAuthorizationReceiptResult {
  const structureErrors = validateStructure(receipt)
  if (structureErrors.length > 0) {
    return {
      valid: false,
      contentHashOk: false,
      structureOk: false,
      signatureChecked: false,
      demoSignature: false,
      status: 'invalid',
      failureReason: 'STRUCTURE_INVALID',
      errors: structureErrors,
    }
  }

  const r = receipt as AuthorizationReceiptV1
  const { signature: _sig, ...unsigned } = r
  // A structurally valid receipt can still carry content that is not canonical
  // JSON (for example a lone UTF-16 surrogate in a free-text field). The hash
  // preimage rejects it, but this verifier must fail closed with a result, not
  // throw: it is called on untrusted receipts, including from verifyReceiptChain.
  let expected: string
  try {
    expected = contentHashOfUnsignedReceipt(unsigned)
  } catch (error) {
    if (error instanceof CanonicalJsonError) {
      return {
        valid: false,
        contentHashOk: false,
        structureOk: true,
        signatureChecked: false,
        demoSignature: false,
        status: 'invalid',
        failureReason: 'STRUCTURE_INVALID',
        errors: [`receipt content is not canonical JSON: ${error.message}`],
      }
    }
    throw error
  }
  const contentHashOk = expected === r.integrity.contentHash
  const demoSignature = r.signature.toLowerCase() === DEMO_SIGNATURE_HEX
  const errors: string[] = []
  if (!contentHashOk) {
    errors.push('integrity.contentHash mismatch')
  }
  if (demoSignature) {
    errors.push('signature is a demo placeholder; cryptographic verification was not performed')
  }

  let signatureChecked = false
  let signatureOk: boolean | undefined
  if (options?.publicKeySpki) {
    signatureChecked = true
    signatureOk = !demoSignature && verifyReceiptSignature(r, options.publicKeySpki)
    if (!signatureOk) {
      errors.push('ed25519 signature invalid')
    }
  }

  if (!signatureChecked && contentHashOk && !demoSignature) {
    errors.push('MISSING_PUBLIC_KEY')
  }
  const signatureVerified = signatureChecked && signatureOk === true && contentHashOk && !demoSignature
  if (signatureChecked && signatureOk !== true && !errors.some((item) => item.includes('signature'))) {
    errors.push('SIGNATURE_NOT_VERIFIED')
  }
  const devOptOut = unsafeDevUnconfigured(r)
  if (devOptOut) errors.push('unsafe_dev_unconfigured_checks')
  const conforming = signatureVerified && !devOptOut
  const status = conforming
    ? 'verified'
    : signatureVerified && devOptOut
      ? 'verified_nonconforming'
      : contentHashOk && !demoSignature
        ? 'integrity_only'
        : 'invalid'

  return {
    valid: conforming,
    contentHashOk,
    structureOk: true,
    signatureChecked,
    signatureOk,
    demoSignature,
    status,
    failureReason: conforming
      ? undefined
      : signatureVerified && devOptOut
        ? 'DEV_UNCONFIGURED_CHECKS'
        : !signatureChecked
          ? 'MISSING_PUBLIC_KEY'
          : 'SIGNATURE_NOT_VERIFIED',
    errors,
    contentHash: expected,
  }
}

function unsafeDevUnconfigured(receipt: AuthorizationReceiptV1): boolean {
  const extensions = receipt.extensions
  if (extensions == null || typeof extensions !== 'object') return false
  const checks = (extensions as { checks_applied?: { unsafe_dev_unconfigured_checks?: unknown } }).checks_applied
  return checks?.unsafe_dev_unconfigured_checks === true
}

export interface VerifyReceiptChainResult {
  readonly valid: boolean
  readonly errors: readonly string[]
}

/**
 * Signed head of an issuer log. A verifier that holds this object can see a
 * dropped tail. Publish it somewhere the issuer does not control.
 */
export interface ReceiptCheckpointV1 {
  readonly v: 1
  readonly kind: typeof RECEIPT_CHECKPOINT_KIND
  readonly issuer: string
  readonly issuerKeyId: string
  readonly sequence: number
  readonly contentHash: string
  readonly signedAt: string
  readonly signature: string
}

export type UnsignedReceiptCheckpoint = Omit<ReceiptCheckpointV1, 'signature'>

export function signReceiptCheckpoint(
  fields: UnsignedReceiptCheckpoint,
  privateKey: KeyObject
): ReceiptCheckpointV1 {
  const signature = signEd25519(null, Buffer.from(canonicalReceiptJson(fields)), privateKey).toString('hex')
  return { ...fields, signature }
}

export function verifyReceiptCheckpoint(
  checkpoint: ReceiptCheckpointV1,
  publicKeySpki?: string
): { readonly valid: boolean; readonly errors: readonly string[] } {
  const errors: string[] = []
  if (checkpoint.v !== 1) errors.push('checkpoint.v must be 1')
  if (checkpoint.kind !== RECEIPT_CHECKPOINT_KIND) errors.push('checkpoint.kind invalid')
  if (typeof checkpoint.issuer !== 'string' || checkpoint.issuer.length === 0) {
    errors.push('checkpoint.issuer invalid')
  }
  if (typeof checkpoint.issuerKeyId !== 'string' || checkpoint.issuerKeyId.length === 0) {
    errors.push('checkpoint.issuerKeyId invalid')
  }
  if (!Number.isInteger(checkpoint.sequence) || checkpoint.sequence < 0) {
    errors.push('checkpoint.sequence invalid')
  }
  if (!HEX64.test(checkpoint.contentHash)) errors.push('checkpoint.contentHash invalid')
  if (!ISO_DATETIME.test(checkpoint.signedAt)) errors.push('checkpoint.signedAt invalid')
  if (!HEX_SIG.test(checkpoint.signature)) errors.push('checkpoint.signature invalid')
  if (errors.length > 0) return { valid: false, errors }
  if (publicKeySpki == null) {
    return { valid: false, errors: ['MISSING_PUBLIC_KEY'] }
  }
  const { signature, ...unsigned } = checkpoint
  // Non-canonical checkpoint content cannot have been signed; fail closed.
  let preimage: string
  try {
    preimage = canonicalReceiptJson(unsigned)
  } catch (error) {
    if (error instanceof CanonicalJsonError) {
      return { valid: false, errors: ['checkpoint content is not canonical JSON'] }
    }
    throw error
  }
  const key = createPublicKey({
    key: Buffer.from(publicKeySpki.trim(), 'base64url'),
    type: 'spki',
    format: 'der',
  })
  const ok = verifyEd25519(null, Buffer.from(preimage), key, Buffer.from(signature, 'hex'))
  if (!ok) errors.push('checkpoint signature invalid')
  return { valid: errors.length === 0, errors }
}

/**
 * Walk an ordered receipt log. Each receipt must verify on its own, carry `sequence`
 * and `prevReceiptHash`, come from the same issuer, increase `sequence` by one, and
 * name the previous receipt's `integrity.contentHash`.
 *
 * Detects omission, insertion, and reordering inside the presented segment.
 * A genesis segment (`prevReceiptHash` null) must start at sequence 0.
 * A dropped tail is detected when `checkpoint` names a later head than the
 * supplied suffix. Signatures are checked only when `publicKeySpki` is supplied.
 */
export function verifyReceiptChain(
  receipts: readonly AuthorizationReceiptV1[],
  options?: {
    /** Content hash the first receipt must link to. Default `null` (start of log). */
    readonly prevReceiptHash?: string | null
    readonly publicKeySpki?: string
    /** Signed head. The last supplied receipt must be this head. */
    readonly checkpoint?: ReceiptCheckpointV1
  }
): VerifyReceiptChainResult {
  const errors: string[] = []
  if (receipts.length === 0) return { valid: false, errors: ['chain is empty'] }

  let expectedPrev: string | null = options?.prevReceiptHash ?? null
  let expectedSequence: number | undefined
  const issuerKeyId = receipts[0]?.issuerKeyId
  const issuer = receipts[0]?.issuer
  const seenReceiptIds = new Set<string>()

  receipts.forEach((receipt, index) => {
    const single = verifyAuthorizationReceipt(
      receipt,
      options?.publicKeySpki ? { publicKeySpki: options.publicKeySpki } : undefined,
    )
    if (!single.valid) errors.push(`receipt[${index}]: ${single.errors.join('; ')}`)
    if (receipt.issuerKeyId !== issuerKeyId) {
      errors.push(`receipt[${index}]: issuerKeyId differs from chain issuer`)
    }
    if (receipt.issuer !== issuer) {
      errors.push(`receipt[${index}]: issuer differs from chain issuer`)
    }
    if (seenReceiptIds.has(receipt.receiptId)) {
      errors.push(`receipt[${index}]: duplicate receiptId`)
    } else {
      seenReceiptIds.add(receipt.receiptId)
    }
    if (typeof receipt.sequence !== 'number') {
      errors.push(`receipt[${index}]: sequence missing`)
    } else {
      if (expectedSequence === undefined && expectedPrev === null && receipt.sequence !== 0) {
        errors.push(`receipt[${index}]: sequence must start at 0`)
      }
      if (expectedSequence !== undefined && receipt.sequence !== expectedSequence) {
        errors.push(`receipt[${index}]: sequence ${receipt.sequence}, expected ${expectedSequence}`)
      }
      expectedSequence = receipt.sequence + 1
    }
    if (receipt.prevReceiptHash === undefined) {
      errors.push(`receipt[${index}]: prevReceiptHash missing`)
    } else if (receipt.prevReceiptHash !== expectedPrev) {
      errors.push(`receipt[${index}]: prevReceiptHash does not link to the previous receipt`)
    }
    expectedPrev = receipt.integrity.contentHash
  })

  if (options?.checkpoint) {
    const checkpoint = verifyReceiptCheckpoint(options.checkpoint, options.publicKeySpki)
    for (const error of checkpoint.errors) errors.push(`checkpoint: ${error}`)
    const head = receipts[receipts.length - 1]
    if (head && options.checkpoint.sequence !== head.sequence) {
      errors.push('checkpoint sequence is not the supplied head')
    }
    if (head && options.checkpoint.contentHash !== head.integrity.contentHash) {
      errors.push('checkpoint content hash is not the supplied head')
    }
    if (
      head &&
      (options.checkpoint.issuer !== head.issuer || options.checkpoint.issuerKeyId !== head.issuerKeyId)
    ) {
      errors.push('checkpoint issuer does not match the supplied head')
    }
  }

  return { valid: errors.length === 0, errors }
}

/** Map a decision verb and enforcement flags to a receipt outcome. */
export function normalizeAuthorizationOutcome(
  action: AuthorizationReceiptAction
): AuthorizationReceiptOutcome {
  switch (action) {
    case 'ALLOW':
      return 'allowed'
    case 'BLOCK':
      return 'rejected'
    case 'REQUIRE_HUMAN':
      return 'pending_human'
    case 'DEFER':
      return 'deferred'
    case 'SIMULATE':
      return 'allowed'
    default: {
      const _exhaustive: never = action
      return _exhaustive
    }
  }
}
