#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "legacy"), allow(dead_code))]
pub(crate) mod block;
pub(crate) mod consts;

pub(crate) mod cipher;
pub use cipher::*;

#[cfg(feature = "legacy")]
mod desx;
#[cfg(feature = "legacy")]
pub use desx::*;

#[cfg(test)]
mod tests;
