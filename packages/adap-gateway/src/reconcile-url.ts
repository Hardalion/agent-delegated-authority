/** `null` when the value is an HTTPS URL. Otherwise the boot refusal reason. */
export function httpsDownstreamPrefixError(value: string): 'unparseable' | 'https_required' | null {
  try {
    return new URL(value).protocol === 'https:' ? null : 'https_required'
  } catch {
    return 'unparseable'
  }
}

/** HTTPS origin + path scope. An http allowlist cannot boot, so /readyz cannot report ready for a broker that will reject every write. */
export function requireHttpsDownstreamPrefix(value: string): string {
  const reason = httpsDownstreamPrefixError(value)
  if (reason) {
    console.error(JSON.stringify({ channel: 'adap.security', type: 'boot.downstream_url', reason }))
    process.exit(1)
  }
  return value
}

/** Path segment after `/v1/reconcile/`. Throws URIError on a malformed percent-encoding. */
export function parseReconcileIntentHash(url: string): string {
  return decodeURIComponent(url.slice('/v1/reconcile/'.length))
}
