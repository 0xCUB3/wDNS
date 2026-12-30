// The Bloom verifier's reseed loop, read from Reseed in src/policy.rs
// (verify.rs drives it).
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {proveSteps, same} from 'gdp-wired'
import {expectProven, extracted} from './extract.mjs'

test('Reseed: succeeds only with zero hits and gives up only after max tries', () => {
  const x = extracted('Reseed')
  const r = x.rule
  const laws = [
    r.law('success means the last try had zero hits', ({success, done, last_hits}) => success.implies(done.and(last_hits.eq(0)))),
    r.law('tries never pass the maximum', ({tries, max_}) => tries.atMost(max_)),
    r.law('it gives up only after the maximum', ({done, success, tries, max_}) => done.and(success.not()).implies(tries.eq(max_))),
    r.law('while running, tries are below the maximum', ({done, tries, max_}) => done.not().implies(tries.lt(max_))),
    r.law('the maximum is at least 1', ({max_}) => max_.atLeast(1)),
  ]
  const stepLaws = [
    r.stepLaw('once done, nothing changes',
      ({tries, success, last_hits}, after) => after.done.and(after.tries.eq(tries)).and(same(after.success, success)).and(after.last_hits.eq(last_hits)),
      ({done}) => done),
  ]
  expectProven(assert, proveSteps(r, [...x.invariants, ...laws], stepLaws), 'Reseed')
})
