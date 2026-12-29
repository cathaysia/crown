pub mod xor;

use subtle::ConstantTimeEq;

/// Returns `true` if `x` and `y` have equal contents and `false` otherwise.
///
/// The time taken is a function of the slice lengths and is independent of
/// their contents, backed by `subtle::ConstantTimeEq`'s optimization barrier.
#[must_use]
pub fn constant_time_eq(x: &[u8], y: &[u8]) -> bool {
    bool::from(x.ct_eq(y))
}
