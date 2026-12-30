// What happens before and after the lists, read from guard_decide() and
// after_answer() in src/policy.rs.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {all, any, not, proveSteps} from 'gdp-wired'
import {expectProven, extracted, fixture} from './extract.mjs'

test('guard_decide: bypasses, modes and allows for a while', () => {
  const x = extracted('guard_decide')
  const r = x.rule
  const law = (name, then, when) => r.stepLaw(name, (_, after) => then(after.guard_decide_result), when)
  const bypass = (v) => any(v.is('Firefox'), v.is('Relay'), v.is('EncryptedDns'))
  const anyBypass = (e) => any(e.g_bypass_firefox, e.g_bypass_relay.and(not(e.g_keep_relay)), e.g_bypass_doh)
  const stepLaws = [
    law('nothing happens before the lists while off or paused', (v) => v.is('Lists'), (e) => not(e.g_filtering)),
    law('a name the user allowed is never answered as a bypass', (v) => not(bypass(v)),
      (e) => any(e.g_user_allow, e.g_temp_allow)),
    law('the chosen resolver is never answered as a bypass', (v) => not(bypass(v)), (e) => e.g_resolver_host),
    law('bypass checks are answered only when the user wants them', (v) => not(bypass(v)), (e) => not(e.g_stop_bypasses)),
    law('Apple relay is never answered as a bypass while URL path filtering needs it', (v) => not(v.is('Relay')),
      (e) => e.g_keep_relay),
    law('no allow lifts a mode', (v) => not(any(v.is('Lists'), v.is('AllowedForNow'))),
      (e) => e.g_filtering.and(e.g_mode_block)),
    law('a mode blocks only names it lists', (v) => not(v.is('Mode')), (e) => not(e.g_mode_block)),
    law('an allow for a while lets a name through when no mode blocks it', (v) => v.is('AllowedForNow'),
      (e) => all(e.g_filtering, e.g_temp_allow, not(e.g_mode_block))),
    law('a bypass check is answered when on, wanted and not allowed', (v) => bypass(v),
      (e) => all(e.g_filtering, e.g_stop_bypasses, anyBypass(e), not(e.g_user_allow), not(e.g_temp_allow),
        not(e.g_resolver_host))),
  ]
  expectProven(assert, proveSteps(r, x.invariants, stepLaws), 'guard_decide')
})

test('after_answer: only a default pass is blocked after its answer', () => {
  const x = extracted('after_answer')
  const r = x.rule
  const law = (name, then, when) => r.stepLaw(name, (_, after) => then(after.after_answer_result), when)
  const stepLaws = [
    law('a pass due to an allow, a pause or protection being off is kept', (v) => v.is('Keep'),
      (e) => any(not(e.a_pass_default), e.a_temp_allow)),
    law('a CNAME is blocked only when uncloaking is on', (v) => not(v.is('Cname')), (e) => not(e.a_uncloak)),
    law('rebinding is blocked only when that is on', (v) => not(v.is('Rebinding')), (e) => not(e.a_block_rebinding)),
    law('the network’s own resolver is never blocked for rebinding', (v) => not(v.is('Rebinding')), (e) => e.a_split),
    law('a cloaked tracker is blocked', (v) => v.is('Cname'),
      (e) => all(e.a_pass_default, not(e.a_temp_allow), e.a_uncloak, e.a_cname_blocked)),
  ]
  expectProven(assert, proveSteps(r, x.invariants, stepLaws), 'after_answer')
})

test('guard_decide: an allow that lifts a mode is refuted', () => {
  // fixtures/allow_lifts_mode: checks allows for a while before modes.
  const x = extracted('guard_decide', fixture('allow_lifts_mode'))
  const r = x.rule
  const v = proveSteps(r, x.invariants, [r.stepLaw('no allow lifts a mode',
    (_, after) => not(any(after.guard_decide_result.is('Lists'), after.guard_decide_result.is('AllowedForNow'))),
    (e) => e.g_filtering.and(e.g_mode_block))])
  assert.equal(v.proven, false)
  assert.match(v.goal, /no allow lifts a mode/)
})
