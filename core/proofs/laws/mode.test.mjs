// A mode turned on and off by hand or by a Focus, read from ModeState in
// src/policy.rs. Times are Unix seconds.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {not, proveSteps} from 'gdp-wired'
import {expectProven, extracted} from './extract.mjs'

const SAFE = 9007199254740991 - 10 * 365 * 86400

test('ModeState: turning a mode on and off does what it says', () => {
  const x = extracted('ModeState')
  const r = x.rule
  const stepLaws = [
    r.stepLaw('a mode turned on is on right away', ({turn_on_now}, after) => after.on_until.gt(turn_on_now),
      ({method, turn_on_now}) => method.is('turn_on').and(turn_on_now.atMost(SAFE))),
    r.stepLaw('a mode turned on for a while goes off when that ends',
      ({turn_on_now, turn_on_seconds}, after) => after.on_until.eq(turn_on_now.plus(turn_on_seconds)),
      ({method, turn_on_now, turn_on_seconds}) =>
        method.is('turn_on').and(turn_on_seconds.atLeast(1)).and(turn_on_now.plus(turn_on_seconds).atMost(9007199254740991))),
    r.stepLaw('turning a mode on ends an earlier turn off', (_, after) => after.off_until.eq(0),
      ({method}) => method.is('turn_on')),
    r.stepLaw('a mode turned off is no longer on by hand or by a Focus',
      ({turn_off_now}, after) => after.on_until.atMost(turn_off_now).and(not(after.focus)),
      ({method}) => method.is('turn_off')),
    r.stepLaw('a mode turned off during its scheduled window stays off until the window ends',
      ({turn_off_window_end}, after) => after.off_until.eq(turn_off_window_end),
      ({method, turn_off_now, turn_off_window_end}) => method.is('turn_off').and(turn_off_window_end.gt(turn_off_now))),
    r.stepLaw('a mode turned off outside a window leaves its schedule alone', (_, after) => after.off_until.eq(0),
      ({method, turn_off_now, turn_off_window_end}) => method.is('turn_off').and(turn_off_window_end.atMost(turn_off_now))),
    r.stepLaw('a Focus turning a mode on keeps the times', ({on_until, off_until}, after) =>
      after.on_until.eq(on_until).and(after.off_until.eq(off_until)), ({method}) => method.is('set_focus')),
  ]
  expectProven(assert, proveSteps(r, x.invariants, stepLaws), 'ModeState')
})
