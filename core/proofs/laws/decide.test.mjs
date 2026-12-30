// Rule precedence, read from decide() in src/policy.rs. Each call is a request;
// decide_result is its verdict.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {all, any, not, proveSteps} from 'gdp-wired'
import {expectProven, extracted} from './extract.mjs'

const blocks = (v) => any(v.is('BlockApp'), v.is('BlockUser'), v.is('BlockList'))
const active = (e) => e.s_enabled.and(not(e.s_paused))

test('decide: the precedence laws hold for the shipped code', () => {
  const x = extracted('decide')
  const r = x.rule
  const law = (name, then, when) => r.stepLaw(name, (_, after) => then(after.decide_result), when)
  const stepLaws = [
    law('nothing is blocked while off or paused', (v) => not(blocks(v)), (e) => not(active(e))),
    law('an app on Always allow is never blocked', (v) => not(blocks(v)), (e) => e.s_app_always_allow),
    law('a user allow is never blocked, except by a block rule for that app',
      (v) => not(blocks(v)), (e) => e.s_user_allow.and(not(e.s_app_block))),
    law('a list allow or compatibility exception never lifts a user block',
      (v) => blocks(v),
      (e) => all(active(e), e.s_user_block, not(e.s_user_allow), not(e.s_app_allow), not(e.s_app_always_allow))),
    law('a block comes only from an app, user or list block rule', (v) => not(blocks(v)),
      (e) => all(not(e.s_app_block), not(e.s_user_block), not(e.s_list_block))),
    // Such a pass gets a short TTL (verdict_short_ttl), so a cached answer
    // ends soon after the pause or allow does.
    law('a pass that a pause, the off switch or an allow hides a block behind is never the default pass',
      (v) => not(v.is('PassDefault')),
      (e) => any(not(active(e)), e.s_app_block, e.s_user_block, e.s_list_block)),
    law('lists apply when nothing overrides them', (v) => v.is('BlockList'),
      (e) => all(active(e), e.s_list_block, not(e.s_list_allow), not(e.s_exception), not(e.s_user_allow),
        not(e.s_user_block), not(e.s_app_allow), not(e.s_app_block), not(e.s_app_always_allow))),
  ]
  expectProven(assert, proveSteps(r, x.invariants, stepLaws), 'decide')
})
