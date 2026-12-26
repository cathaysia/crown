#![forbid(unsafe_code)]
pub(crate) mod cipher;
pub(crate) mod consts;

pub use cipher::*;

#[cfg(test)]
mod tests;
