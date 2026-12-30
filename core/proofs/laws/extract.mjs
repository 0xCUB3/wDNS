// Reads a rule from the shipped Rust (src/policy.rs or a fixture crate) with
// gdp-wired's extractor. The extractor checks each rule by compiling the code
// and running it beside the rule; a rule that differs is refused, not returned.
import {extractRust} from 'gdp-wired/extract-rs'
import {fileURLToPath} from 'node:url'

const here = (p) => fileURLToPath(new URL(p, import.meta.url))
export const POLICY = here('../../src/policy.rs')
export const fixture = (name) => here(`../fixtures/${name}/src/lib.rs`)

export function extracted(entry, file = POLICY, opts = {}) {
  const x = extractRust(file, {entry, ...opts})
  if (!x.ok) throw new Error(`${entry}: ${JSON.stringify(x.refusals)}`)
  return {...x, invariants: x.invariants ?? []}
}

/** proven && checked, or a readable failure. */
export function expectProven(assert, verdict, what) {
  assert.ok(verdict.proven && verdict.checked, `${what}: ${JSON.stringify(verdict, null, 1).slice(0, 2000)}`)
}
