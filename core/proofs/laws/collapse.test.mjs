// Offline URL-path trie collapse safety gate, read from collapse_decide() in src/policy.rs.
import {test} from 'node:test'
import assert from 'node:assert/strict'
import {all, any, not, proveSteps} from 'gdp-wired'
import {expectProven, extracted, fixture} from './extract.mjs'

const emits = (v) => any(v.is('KeepTierA'), v.is('CollapseTierB'))

const collapseLaws = (r) => {
  const law = (name, then, when) => r.stepLaw(name, (_, after) => then(after.collapse_decide_result), when)
  return [
    law('never emits at invalid depth (never widens to bare host)', (v) => not(emits(v)), (e) => not(e.c_valid_depth)),
    law('never emits a tainted node', (v) => not(emits(v)), (e) => e.c_tainted),
    law('never emits a main document or HTML endpoint', (v) => not(emits(v)), (e) => e.c_main_doc_or_html),
    law('never emits a path observed allowed ignoring query', (v) => not(emits(v)), (e) => e.c_allowed_ignoring_query),
    law('inductive Tier B collapse never stops on a protected generic segment',
      (v) => not(v.is('CollapseTierB')),
      (e) => e.c_protected_segment),
    law('inductive Tier B collapse requires fan-out or dynamic ad children',
      (v) => not(v.is('CollapseTierB')),
      (e) => all(not(e.c_inductive_fanout), not(e.c_dynamic_ad_children))),
    law('Tier A emits when safe and static-anchored',
      (v) => v.is('KeepTierA'),
      (e) => all(e.c_valid_depth, not(e.c_tainted), not(e.c_main_doc_or_html), not(e.c_allowed_ignoring_query), e.c_static_anchored)),
  ]
}

test('collapse_decide: the URL-path trie collapse safety laws hold for the shipped code', () => {
  const x = extracted('collapse_decide')
  expectProven(assert, proveSteps(x.rule, x.invariants, collapseLaws(x.rule)), 'collapse_decide')
})

test('collapse_decide: omitting the protected-segment check is refuted', () => {
  const x = extracted('collapse_decide', fixture('collapse_protected'))
  const verdict = proveSteps(x.rule, x.invariants, collapseLaws(x.rule))
  assert.equal(verdict.proven, false, 'broken collapse_decide must be refuted')
})

test('url_overlap_decide: product-lattice overlap laws hold for the shipped code', () => {
  const x = extracted('url_overlap_decide')
  const r = x.rule
  const law = (name, then, when) => r.stepLaw(name, (_, after) => then(after.url_overlap_decide_result), when)
  const hostOverlap = (e) => any(e.s_host_allow_covers_block, e.s_host_block_covers_allow)
  const pathOverlap = (e) => any(e.s_path_allow_covers_block, e.s_path_block_covers_allow)
  expectProven(assert, proveSteps(r, x.invariants, [
    law('any overlap in both host and path is never Disjoint',
      (v) => not(v.is('Disjoint')),
      (e) => all(hostOverlap(e), pathOverlap(e))),
    law('disjoint hosts or disjoint paths always produce Disjoint (siblings never collide)',
      (v) => v.is('Disjoint'),
      (e) => any(not(hostOverlap(e)), not(pathOverlap(e)))),
    law('AllowedOut holds iff allow covers block in both host and path',
      (v) => v.is('AllowedOut'),
      (e) => all(e.s_host_allow_covers_block, e.s_path_allow_covers_block)),
    law('cross-overlap (subdomain allow vs deeper parent path block, or vice versa) reports Conflict',
      (v) => v.is('Conflict'),
      (e) => all(hostOverlap(e), pathOverlap(e), any(not(e.s_host_allow_covers_block), not(e.s_path_allow_covers_block)))),
  ]), 'url_overlap_decide')
})
