import { describe, expect, it } from 'vitest'
import { MemorySpendLedger, type SpendCharge } from './spend.js'

function charge(delegationId: string, intentHash: string, amount: number): SpendCharge {
  return { delegationId, intentHash, amount, ceiling: 10, field: 'amount', currency: 'EUR' }
}

describe('MemorySpendLedger', () => {
  it('counts an intent once within a batch and across batches', () => {
    const ledger = new MemorySpendLedger()
    const initial = charge('delegation', 'initial', 6)

    ledger.spend([initial, initial])
    ledger.spend([initial, charge('delegation', 'remaining', 4)])

    expect(ledger.spent('delegation')).toBe(10)
  })

  it('rejects a changed amount for an intent staged at zero and discards the batch', () => {
    const ledger = new MemorySpendLedger()
    const initial = charge('delegation', 'initial', 0)
    const updated = charge('delegation', 'initial', 1)

    expect(() => ledger.spend([initial, updated])).toThrow('cumulative spend for this intent changed')

    ledger.spend([updated])
    expect(ledger.spent('delegation')).toBe(1)
  })

  it('rolls back a rejected batch across existing and new pools', () => {
    const ledger = new MemorySpendLedger()
    ledger.spend([charge('existing', 'initial', 7)])
    const pending = charge('existing', 'pending', 2)
    const newPool = charge('new', 'initial', 3)
    const aboveLimit = charge('existing', 'above-limit', 2)

    expect(() => ledger.spend([pending, newPool, aboveLimit])).toThrow('cumulative spend exceeds cumulative_max_amount')
    expect(ledger.spent('existing')).toBe(7)
    expect(ledger.spent('new')).toBe(0)

    ledger.spend([pending, newPool])
    expect(ledger.spent('existing')).toBe(9)
    expect(ledger.spent('new')).toBe(3)
  })
})
