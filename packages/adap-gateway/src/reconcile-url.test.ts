import { describe, expect, it } from 'vitest'
import { httpsDownstreamPrefixError, parseReconcileIntentHash } from './reconcile-url.js'

describe('reconcile path', () => {
  it('decodes a well-formed intent hash', () => {
    expect(parseReconcileIntentHash('/v1/reconcile/abc%2Fdef')).toBe('abc/def')
  })

  it('throws on a malformed percent-encoding instead of escaping the handler', () => {
    expect(() => parseReconcileIntentHash('/v1/reconcile/%E0%A4%A')).toThrow(URIError)
  })
})

describe('downstream allowlist', () => {
  it('accepts https and rejects http', () => {
    expect(httpsDownstreamPrefixError('https://downstream:8080/')).toBeNull()
    expect(httpsDownstreamPrefixError('http://downstream:8080/')).toBe('https_required')
    expect(httpsDownstreamPrefixError('not a url')).toBe('unparseable')
  })
})
