import { createHash } from 'node:crypto'

/**
 * Derived, not stored: `apr_` + base64url(sha256(`actor \0 nonce \0 intentHash`)) truncated to 32.
 * Deterministic across retries of the same pending intent.
 */
export function deriveApprovalRef(actor: string, nonce: string, intentHash: string): string {
  const digest = createHash('sha256')
    .update(`${actor}\u0000${nonce}\u0000${intentHash}`)
    .digest('base64url')
  return `apr_${digest.slice(0, 32)}`
}
