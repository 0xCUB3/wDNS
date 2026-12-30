// Resolver and filter health (build plan §10.5), read from Health in src/policy.rs.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {any, proveSteps, same} from 'gdp-wired'
import {expectProven, extracted, fixture} from './extract.mjs'

// An event, whether sent by its method or through apply() from the C ABI.
const event = ({method, apply_event}, name, method_name) =>
  any(method.is(method_name), method.is('apply').and(apply_event.is(name)))

function laws(r) {
  const plaintextOnlyWhenChosen = r.law(
    'plaintext only for the system upstream, or while degraded under the fallback the user chose',
    ({route, upstream, fallback, degraded}) =>
      route.is('Plaintext').implies(upstream.is('System').or(fallback.is('System').and(degraded))))
  const refuseNeverPlaintext = r.law(
    'with an encrypted upstream and the refuse policy, queries never go plaintext',
    ({route, upstream, fallback}) => upstream.is('Encrypted').and(fallback.is('Refuse')).implies(route.is('Doh')))
  const failuresCapped = r.law('failures stay within the threshold', ({failures, threshold}) => failures.atMost(threshold))
  const degradedAtThreshold = r.law(
    'degraded exactly when failures reach the threshold',
    ({degraded, failures, threshold}) => degraded.implies(failures.eq(threshold)).and(failures.eq(threshold).implies(degraded)))
  const thresholdPositive = r.law('the threshold is at least 1', ({threshold}) => threshold.atLeast(1))
  return [plaintextOnlyWhenChosen, refuseNeverPlaintext, failuresCapped, degradedAtThreshold, thresholdPositive]
}

function stepLaws(r) {
  return [
    r.stepLaw('only the user changes the fallback policy',
      ({fallback}, after) => same(after.fallback, fallback),
      (env) => event(env, 'SetFallback', 'set_fallback').not()),
    r.stepLaw('filter events never change where queries go or the resolver state',
      ({route, failures, degraded}, after) =>
        same(after.route, route).and(after.failures.eq(failures)).and(same(after.degraded, degraded)),
      (env) => event(env, 'FilterLoaded', 'filter_loaded').or(event(env, 'FilterFailed', 'filter_failed'))),
    r.stepLaw('resolver events never change filter availability',
      ({filter_available}, after) => same(after.filter_available, filter_available),
      (env) => event(env, 'FilterLoaded', 'filter_loaded').not().and(event(env, 'FilterFailed', 'filter_failed').not())),
    r.stepLaw('a DoH success clears the degraded state',
      (_, after) => after.degraded.not().and(after.failures.eq(0)),
      (env) => event(env, 'DohOk', 'doh_ok')),
    r.stepLaw('plaintext fallback under an encrypted upstream always requests a recovery probe',
      (_, after) => after.route.is('Plaintext').and(after.upstream.is('Encrypted')).implies(after.needs_probe_result),
      (env) => env.method.is('needs_probe')),
    r.stepLaw('healthy encrypted route never requests a recovery probe',
      (_, after) => after.degraded.not().implies(after.needs_probe_result.not()),
      (env) => env.method.is('needs_probe')),
  ]
}

test('Health: the laws hold for the shipped code', () => {
  const x = extracted('Health')
  const r = x.rule
  expectProven(assert, proveSteps(r, [...x.invariants, ...laws(r)], stepLaws(r)), 'Health')
})

test('Health: a silent fallback to plaintext is refuted', () => {
  // fixtures/silent_fallback: plaintext once degraded, whatever the user chose.
  const x = extracted('Health', fixture('silent_fallback'))
  const r = x.rule
  const v = proveSteps(r, [...x.invariants, ...laws(r)], [])
  assert.equal(v.proven, false)
  assert.match(v.goal, /plaintext only|never go plaintext/)
})
