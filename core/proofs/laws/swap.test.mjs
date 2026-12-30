// Snapshot swap acceptance, read from Swap in src/policy.rs.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {proveSteps, same} from 'gdp-wired'
import {expectProven, extracted, fixture} from './extract.mjs'

function laws(r) {
  return {
    laws: [r.law('the active snapshot has the supported format and a good checksum',
      ({has_active, format, supported, checksum_ok}) => has_active.implies(format.eq(supported).and(checksum_ok)))],
    stepLaws: [
      r.stepLaw('the active generation never goes back',
        ({generation}, after) => after.generation.atLeast(generation), ({has_active}) => has_active),
      r.stepLaw('a candidate with a bad checksum changes nothing',
        ({generation, has_active}, after) => after.generation.eq(generation).and(same(after.has_active, has_active)),
        ({method, offer_checksum_ok}) => method.is('offer').and(offer_checksum_ok.not())),
    ],
  }
}

test('Swap: only newer valid snapshots are taken', () => {
  const x = extracted('Swap')
  const {laws: l, stepLaws} = laws(x.rule)
  expectProven(assert, proveSteps(x.rule, [...x.invariants, ...l], stepLaws), 'Swap')
})

test('Swap: taking an older snapshot is refuted', () => {
  // fixtures/rollback_swap: accepts any valid generation.
  const x = extracted('Swap', fixture('rollback_swap'))
  const {laws: l, stepLaws} = laws(x.rule)
  const v = proveSteps(x.rule, [...x.invariants, ...l], stepLaws)
  assert.equal(v.proven, false)
  assert.match(v.goal, /never goes back/)
})
