# adap-receipt

Offline verifier for Authorization Receipts. No server required.

Apache 2.0. Reference implementation maintained by Hardalion. The package name is not part of the protocol.

## CLI

The package publishes a `bin` named `adap-receipt` (`./dist/cli.js`). From npm:

```bash
npx adap-receipt ./receipt.json --public-key ./issuer-public-key.txt
npx adap-receipt ./receipt.json --verbose
```

A global install exposes the same command as `adap-receipt`. To run from a clone, build with `pnpm build` and use:

```bash
node packages/audit-verify/dist/cli.js examples/receipt.json --public-key examples/issuer-public-key.txt
node packages/audit-verify/dist/cli.js examples/receipt.json --verbose
```

With `--public-key`, exit code `0` means structure, content hash, and the Ed25519 signature match. The key file is the issuer SPKI public key, base64url, one line.

When structure and content hash match without `--public-key`, the result is `integrity_only` and the CLI exits with code `1`. Verbose output reports `signature_checked: false` and `MISSING_PUBLIC_KEY`.

## Programmatic

```typescript
import { verifyAuthorizationReceipt, verifyReceiptSignature } from 'adap-receipt'
```

`verifyAuthorizationReceipt` checks structure and content hash, and verifies the signature when supplied the issuer public key. Check its `status` for the verification result. `verifyReceiptSignature` checks the Ed25519 signature and needs the issuer public key.

Specification: [github.com/hardalion/agent-delegated-authority](https://github.com/hardalion/agent-delegated-authority)
