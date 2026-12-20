# adap-mcp-proxy

Out-of-process MCP proxy that enforces ADAP authority for tool calls. It is built on
`executeAuthorized` from `adap-gateway`; it is not a parallel policy path.

**Status:** Milestone 2 (skeleton and core path). The design is
[`docs/integrations/mcp-proxy.md`](../../docs/integrations/mcp-proxy.md).

## What it does

- Exposes `initialize`, `tools/list`, and `tools/call` over stdio.
- `tools/list` advertises only tools that the operator mapping names, with the upstream
  definitions unmodified.
- `tools/call` takes host-signed context from `_meta`: `adap/intent`, `adap/delegation`, and
  optionally `adap/approval`. Model `arguments` never carry these keys.
- A call that fails a pre-path check is `REFUSE` (no receipt, no upstream call). Every call
  that reaches the authority path returns its decision and receipt. `ALLOW` invokes the
  upstream tool once; `REQUIRE_HUMAN`, `BLOCK`, and any error invoke nothing.
- Upstream credentials stay in the proxy. The child process receives a spawn baseline
  (`PATH` and the other names required to start a process) plus the variables named in
  `env_from`. Other proxy secrets stay in the proxy. Values never appear in a result,
  receipt, or log.
- Startup requires `rootAuthority` and `revocationCheck`. A missing check fails closed.

## Usage

```ts
import { MappingResolver, createMcpProxy, serveOverStdio } from 'adap-mcp-proxy'

const mapping = MappingResolver.fromJson(readFileSync(process.env.ADAP_MCP_MAPPING_PATH!, 'utf8'), {
  policyResolver,
})
const proxy = createMcpProxy({
  mapping,
  authority: { directory, policyResolver, ledger, pendingStore, signer, rootAuthority, revocationCheck },
})
await serveOverStdio(proxy)
```

The mapping file is operator-owned and read-only. An invalid, empty, duplicate, or
unregistered entry prevents startup. M1 supports one upstream server per proxy over stdio.

## Development mode only: in-memory nonce ledger

`NonceLedger` and `PendingAuthorizationStore` are process-local. A single-process proxy can
use them, but multi-process deployments must use the shared `adap-store-postgres` store so
the single-use guarantee holds across workers. No new tables or migrations are added by this
package.

## Tests

`pnpm --filter adap-mcp-proxy test` runs the matrix from §11 of the design document against a
fake upstream and a real stdio upstream fixture.
