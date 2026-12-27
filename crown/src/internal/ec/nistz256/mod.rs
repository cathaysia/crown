//! P-256 nistz256 assembly port.
//!
//! [`driver`] routes `crate::ec`'s P-256 scalar multiplication through the
//! assembly when the `asm` feature is on. See `NOTES.md` for the source
//! path, config pins, symbol list and register/field layout.

#[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
pub mod asm;

#[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
pub(crate) mod driver;

#[cfg(test)]
mod tests;
