//! Internal mathematical primitives (big integers, elliptic curve arithmetic,
//! and Curve448 field arithmetic).
//!
//! Not part of the public stable API. Exposed under `feature = "unstable"`
//! solely for workspace C ABI bindings (`crown-cabi`), benchmarks, and fuzzers.

// Items inside `internal` are selectively consumed across optional features
// (`alloc`, `legacy`, `pki`, `unstable`, and tests/benches/fuzzers).
#![cfg_attr(not(feature = "unstable"), allow(dead_code))]

#[cfg(feature = "alloc")]
pub mod bn;
pub mod curve448;
pub mod ec;
