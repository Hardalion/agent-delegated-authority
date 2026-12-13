# Conformance

A conforming implementation provides the path below. The names of packages in this repository are a reference, not a requirement.

```
Principal
  → Delegation
  → Agent
  → Signed intent
  → Policy decision
  → Human approval, when required
  → Execution boundary
  → Authorization receipt
```

## A conforming implementation MUST

| MUST | Reference test |
| --- | --- |
| Reject a child that raises `max_amount`, widens a target, outlives the parent, drops a parent constraint, or is issued by anyone but the parent subject, and not call the executor | `packages/aap/src/attacks.ts` (`01-over-delegation`), `packages/aap/src/validate.test.ts` |
| Reject re-delegation of a capability with `delegable: false`, and not call the executor | `packages/aap/src/attacks.ts` (`02-privilege-escalation`) |
| Reject an intent outside the terminal delegation, including an amount above `max_amount`, and not treat free text as a constraint | `packages/aap/src/attacks.ts` (`03-prompt-injection`), `packages/aap/src/validate.test.ts` |
| Treat each `max_<field>` constraint as a ceiling on `parameters.<field>` only under signed-object 0.2 (`ceilings-v1`). Legacy v0.1 keeps `max_amount` as a ceiling and other keys (including `max_quantity`) as exact-match. Reject a missing, non-canonical, or above-ceiling value under the applicable profile. Echoing a ceiling does not satisfy it | `packages/aap/src/validate.test.ts`, `packages/aap/src/signed-object.test.ts`, [signed-objects.md](./signed-objects.md) |
| Domain-separate signed objects (`ADAP/0.2/<typ>`); reject type/version/kid confusion and unknown/revoked keys | `packages/aap/src/signed-object.test.ts` |
| Key nonce state by `(actor_id, nonce)` from the verified intent; generate ≥128-bit CSPRNG nonces for new intents | `packages/aap/src/nonce.test.ts`, `packages/adap-store-postgres/src/postgres.integration.test.ts` |
| Accept signed human `APPROVE` and `DENY`; DENY never executes; enforce pending approval queue caps atomically | `packages/aap/src/human-deny-queue.test.ts` |
| Accept only `ALLOW`, `BLOCK`, and `REQUIRE_HUMAN` as policy actions. `DEFER` and `SIMULATE` do not validate and do not call the executor | `packages/policy-engine/src/engine.test.ts`, `packages/aap/src/path.test.ts` |
| Reject an expired delegation or intent, and not call the executor | `packages/aap/src/attacks.ts` (`05-expired-delegation`) |
| Reject a consumed, failed, or in-flight nonce, and not call the executor for that attempt | `packages/aap/src/attacks.ts` (`04-replay`), `packages/aap/src/nonce.test.ts`, `packages/aap/src/path.test.ts` |
| Not call the executor on `BLOCK`, or on `REQUIRE_HUMAN` without an approval bound to the same intent hash | `packages/aap/src/attacks.ts` (`06-post-approval-mutation`), `packages/aap/src/path.ts` |
| Pass only the verified intent to the executor | `packages/aap/src/path.ts`, `spec/execution.md` |
| Bind the receipt to each presented delegation by hash, to the intent hash, to the policy pin, the rule id, and the policy content hash, and to the reported execution | `packages/aap/src/verify-published-proof.ts`, `packages/audit-verify/src/authorization-receipt.test.ts` |
| Check the Ed25519 signature only when the issuer public key is available | `packages/audit-verify/src/cli.ts`, `packages/audit-verify/src/authorization-receipt.test.ts` |
| Not treat `executed: true` as proof that an external system performed the action | `spec/execution.md`, `THREAT_MODEL.md` |
| When the executor was invoked and the outcome is unknown, record `ALLOW`, `failureMode: SYSTEM_ERROR`, `execution.outcome: unknown`, and `executed: false`, consume the nonce, and not execute that same intent again. A later reconcile reads the downstream ledger by intent hash and does not POST | `packages/aap/src/marek-followups.test.ts`, [execution.md](./execution.md), [outcome-unknown.md](../docs/operations/outcome-unknown.md) |
| Reject known demo placeholder receipt signatures as evidence | `packages/audit-verify/src/emit-authorization-receipt.test.ts` |
| Redact receipt `argsRedacted` deny-by-default unless allowlisted or explicitly unredacted | `packages/audit-verify/src/emit-authorization-receipt.test.ts` |
| Label policy-only MCP helpers as not full ADAP; authority-enforcing MCP follows [mcp-binding.md](./mcp-binding.md) | `packages/policy-engine/src/integrations/mcp.test.ts`, `examples/conformance/mcp-vectors.json` |

## Production checks (fail closed by default)

The reference HTTP gateway configures `rootAuthority` from operator-owned resource
grants. Its regression vectors in `packages/adap-gateway/src/root-authority.test.ts`
cover a valid principal grant, an agent's self-issued root, a root issued by an
untrusted agent to a second agent, and an authorized issuer granting an uncovered
resource. Rejections must leave the credential broker uncalled.

These checks are not optional in a production runtime. A missing hook is `BLOCK`.
`unsafeDevAllowUnconfiguredChecks: true` is the only opt-out. It is dev-only.
The receipt records each check under `extensions.checks_applied`, including
`unsafe_dev_unconfigured_checks`. A verifier that sees that flag MUST report
`verified_nonconforming` and MUST NOT report `verified`.

| Check | Production default | Reference |
| --- | --- | --- |
| `rootAuthority` | MUST be set. Unauthorized and self-issued roots are `BLOCK` (`root_not_authorized`) | `packages/aap/src/path.ts`, [delegation.md](./delegation.md#root-of-authority) |
| `revocationCheck` | MUST be set. `revoked` / `unavailable` are `BLOCK` | `packages/aap/src/path.ts`, [delegation.md](./delegation.md#revocation) |
| Approver `kind: "human"` | MUST be enforced. Missing kind is `BLOCK`. An explicit non-human kind stays `BLOCK` under the dev opt-out | `packages/aap/src/path.ts`, [human-approval.md](./human-approval.md#who-may-approve) |
| `audience` / `aud` | MUST be set. A missing or different `aud` is `BLOCK` (`AUDIENCE_MISMATCH`) | `packages/aap/src/path.ts`, [delegation.md](./delegation.md) |

`BLOCK` and a pending human decision do not call the executor. A verifier checks the receipt offline from the issuer public key, the content hash, and, when the verifier also holds them, the delegations, the intent, and the policy document. The published files in `examples/proof/` are one such check: `node examples/verify-proof.mjs`. The six attacks are `pnpm attacks`. Structure and the content hash alone are not signature verification. MCP vectors: `examples/conformance/`.

Synthetic identifiers in the examples (`resource/example`, `prn_example`, `agt_a`, `agt_b`) are not organizations.
