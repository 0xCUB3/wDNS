//! wdns-core: the shared domain-list core of wDNS.
//!
//! - `grammar`: the lossless domain-only list grammar, with reject reasons.
//! - `set`: merging lists with suffix dedupe.
//! - `snapshot`: the memory-mappable matcher snapshot the Mac extension reads.
//! - `multi`: one memory-mapped index of up to 64 lists, one bit per list.
//! - `build`: lists and user rules in, snapshot out.
//! - `dns`: reading questions and writing blocked and SERVFAIL answers.
//! - `bloom`: the Apple-format Bloom filter for the iOS URL filter.
//! - `verify`: the superset false-positive verifier (build plan §10.1).
//! - `guard`: CNAME, rebinding, bypass and schedule rules for the proxy.
//! - `settings`: the user's settings, in the JSON the apps write.
//! - `filter`: one DNS question start to finish, shared by every platform.
//! - `policy`: the decision and state rules proven with gdp-wired (`proofs/`).
//!
//! The C ABI for Swift is the `wdns-ffi` crate in `ffi/` (ffi/include/wdns.h).

pub mod bloom;
pub mod build;
pub mod dns;
pub mod domain;
pub mod filter;
pub mod grammar;
pub mod guard;
pub mod multi;
pub mod pir;
pub mod policy;
pub mod set;
pub mod settings;
pub mod snapshot;
pub mod tls;
pub mod url_compile;
pub mod verify;
