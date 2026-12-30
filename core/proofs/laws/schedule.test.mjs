// Weekly windows, read from window_covers() in src/policy.rs.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {all, any, not, proveSteps} from 'gdp-wired'
import {expectProven, extracted, fixture} from './extract.mjs'

test('window_covers: windows cover their minutes and cross midnight into the next day only', () => {
  const x = extracted('window_covers')
  const r = x.rule
  const law = (name, then, when) => r.stepLaw(name, (_, after) => then(after.window_covers_result), when)
  const day = (e) => e.minute.lt(1440)
  const crosses = (e) => e.end.lt(e.start)
  const stepLaws = [
    law('a window that ends the same day covers its minutes on its days', (v) => v,
      (e) => all(day(e), e.today, e.start.lt(e.end), e.start.atMost(e.minute), e.minute.lt(e.end))),
    law('a window that ends the same day covers nothing outside its minutes', (v) => not(v),
      (e) => all(e.start.lt(e.end), any(e.minute.lt(e.start), e.minute.atLeast(e.end)))),
    law('a window covers nothing on a day after none of its days', (v) => not(v),
      (e) => all(not(e.today), not(e.yesterday))),
    law('a window crossing midnight covers the late minutes of its days', (v) => v,
      (e) => all(crosses(e), e.today, e.minute.atLeast(e.start))),
    law('a window crossing midnight covers the early minutes of the day after', (v) => v,
      (e) => all(crosses(e), e.yesterday, e.minute.lt(e.end))),
    law('the morning after covers only up to the end', (v) => not(v),
      (e) => all(crosses(e), not(e.today), e.minute.atLeast(e.end))),
    law('a window on a day that isn’t one of its days is only the morning after one', (v) => not(v),
      (e) => all(not(e.today), not(all(crosses(e), e.yesterday, e.minute.lt(e.end))))),
    law('early minutes are covered only when the day before is one of its days', (v) => not(v),
      (e) => all(crosses(e), not(e.yesterday), e.minute.lt(e.end), e.minute.lt(e.start))),
    law('a window that starts and ends at the same minute covers all of its days', (v) => v,
      (e) => all(e.start.eq(e.end), e.today)),
  ]
  expectProven(assert, proveSteps(r, x.invariants, stepLaws), 'window_covers')
})

test('window_covers: a window that runs into its own morning is refuted', () => {
  // fixtures/wrong_morning: the early minutes also come from today.
  const x = extracted('window_covers', fixture('wrong_morning'))
  const r = x.rule
  const v = proveSteps(r, x.invariants, [r.stepLaw('early minutes are covered only when the day before is one of its days',
    (_, after) => not(after.window_covers_result),
    (e) => all(e.end.lt(e.start), not(e.yesterday), e.minute.lt(e.end), e.minute.lt(e.start)))])
  assert.equal(v.proven, false)
  assert.match(v.goal, /day before/)
})
