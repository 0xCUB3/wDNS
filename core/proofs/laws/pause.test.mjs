// Pause, read from src/policy.rs. Times are Unix seconds.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {proveSteps} from 'gdp-wired'
import {expectProven, extracted} from './extract.mjs'

test('Pause: a pause never runs past a day and resume ends it', () => {
  const x = extracted('Pause')
  const r = x.rule
  const stepLaws = [
    r.stepLaw('a pause ends at most a day after it starts',
      ({pause_now}, after) => after.until.atMost(pause_now.plus(86400)),
      ({method}) => method.is('pause')),
    r.stepLaw('a pause of a second or more is in effect when it starts',
      ({pause_now}, after) => after.until.gt(pause_now),
      ({method, pause_seconds, pause_now}) =>
        method.is('pause').and(pause_seconds.atLeast(1)).and(pause_now.plus(86400).atMost(9007199254740991))),
    r.stepLaw('resume ends the pause', (_, after) => after.until.eq(0), ({method}) => method.is('resume')),
  ]
  expectProven(assert, proveSteps(r, x.invariants, stepLaws), 'Pause')
})
