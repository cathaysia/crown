//! Core streaming primitives for cryptographic absorption and XOF squeezing.
//!
//! - [`Update`] — infallible streaming input shared by hashes, MACs, and XOFs.
//! - `IoWriter` *(feature `std`)* — zero-cost `std::io::Write` adapter for
//!   bridging any [`Update`] implementor with `std::io::copy`.
//! - [`ExtendableOutput`] and [`XofReader`] — two-phase sponge / XOF traits
//!   whose ownership transition (`finalize_xof(self) -> Self::Reader`) makes
//!   write-after-squeeze impossible at compile time.
//! - [`SharedSecret`] — zero-cost, stack-allocated key-agreement / KEM shared
//!   secret wrapper with redacted [`Debug`](core::fmt::Debug), constant-time
//!   equality, and automatic zeroization on [`Drop`].
//! - [`Zeroizing`] — re-export of `zeroize::Zeroizing`, returned by key-export
//!   APIs so callers can name the wrapper without depending on `zeroize`
//!   directly.

use crate::utils::subtle::constant_time_eq;
use zeroize::Zeroize;
pub use zeroize::Zeroizing;

/// Fixed-length shared secret produced by key agreement or key encapsulation.
///
/// Stored inline with zero heap allocation (`#[repr(transparent)]` over
/// `[u8; N]`), redacted [`Debug`](core::fmt::Debug), constant-time equality,
/// and automatic zeroization on [`Drop`].
#[repr(transparent)]
pub struct SharedSecret<const N: usize>([u8; N]);

impl<const N: usize> SharedSecret<N> {
    #[allow(dead_code)]
    pub(crate) const fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        self.0.zeroize();
    }

    /// Borrow the shared secret bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    /// Borrow the shared secret as a byte slice.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8]> for SharedSecret<N> {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> AsRef<[u8; N]> for SharedSecret<N> {
    fn as_ref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> PartialEq for SharedSecret<N> {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.0, &other.0)
    }
}

impl<const N: usize> Eq for SharedSecret<N> {}

impl<const N: usize> core::fmt::Debug for SharedSecret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SharedSecret")
            .field("len", &N)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> Drop for SharedSecret<N> {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl<const N: usize> zeroize::ZeroizeOnDrop for SharedSecret<N> {}

/// Infallible streaming input interface shared by hash functions, MACs, and
/// extendable-output functions (XOFs).
pub trait Update {
    /// Absorb `data` into the running cryptographic state.
    fn update(&mut self, data: &[u8]);

    /// Absorb `data` and return `self` for fluent chaining.
    #[must_use]
    fn chain(mut self, data: &[u8]) -> Self
    where
        Self: Sized,
    {
        self.update(data);
        self
    }

    /// Borrow `self` as a [`std::io::Write`] adapter (for example, to stream a
    /// file via `std::io::copy`).
    #[cfg(feature = "std")]
    #[cfg_attr(docsrs, doc(cfg(feature = "std")))]
    fn as_io_writer(&mut self) -> IoWriter<'_, Self>
    where
        Self: Sized,
    {
        IoWriter(self)
    }
}

impl<T: Update + ?Sized> Update for &mut T {
    fn update(&mut self, data: &[u8]) {
        (**self).update(data);
    }
}

/// Zero-cost [`std::io::Write`] adapter around any [`Update`] implementor.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub struct IoWriter<'a, T: Update + ?Sized>(pub &'a mut T);

#[cfg(feature = "std")]
impl<T: Update + ?Sized> core::fmt::Debug for IoWriter<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IoWriter").finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
impl<T: Update + ?Sized> std::io::Write for IoWriter<'_, T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Infinite, infallible squeezing reader produced by an [`ExtendableOutput`]
/// function (such as SHAKE128/256, cSHAKE, or KMAC-XOF).
pub trait XofReader {
    /// Fill `out` completely with squeezed output bytes.
    fn squeeze(&mut self, out: &mut [u8]);

    /// Squeeze a fixed-size `[u8; N]` array.
    #[must_use]
    fn squeeze_array<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut out = [0u8; N];
        self.squeeze(&mut out);
        out
    }
}

impl<T: XofReader + ?Sized> XofReader for &mut T {
    fn squeeze(&mut self, out: &mut [u8]) {
        (**self).squeeze(out);
    }
}

/// Extendable-output function (XOF) in its absorbing phase.
///
/// Consuming `self` via [`ExtendableOutput::finalize_xof`] transitions
/// permanently into the squeezing phase, preventing write-after-squeeze errors
/// at compile time.
pub trait ExtendableOutput: Update + Sized {
    /// Reader type representing the squeezing phase.
    type Reader: XofReader;

    /// Finalize absorption and transition to the squeezing reader.
    #[must_use]
    fn finalize_xof(self) -> Self::Reader;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256::{new256, sum256};
    use crate::hash::Hash;

    #[test]
    fn update_chain_matches_incremental_updates() {
        let chained = new256()
            .chain(b"")
            .chain(b"hello ")
            .chain(b"")
            .chain(b"world")
            .finalize();
        assert_eq!(chained, sum256(b"hello world"));
        assert_eq!(new256().chain(b"").finalize(), sum256(b""));
    }

    #[cfg(feature = "std")]
    #[test]
    fn io_writer_bridges_std_io_copy_multi_chunk_and_empty() {
        use std::io::{Cursor, Write};

        // > 8 KiB forces multiple `IoWriter::write` calls inside `std::io::copy`.
        let payload: std::vec::Vec<u8> = (0..20_000usize).map(|i| (i * 31) as u8).collect();
        let mut hasher = new256();
        let mut writer = hasher.as_io_writer();
        let copied = std::io::copy(&mut Cursor::new(&payload), &mut writer).unwrap();
        writer.flush().unwrap();
        assert_eq!(copied as usize, payload.len());
        assert_eq!(hasher.finalize(), sum256(&payload));

        // Empty write and unsized `dyn Update` target.
        let mut dyn_hasher = new256();
        let dyn_ref: &mut dyn Update = &mut dyn_hasher;
        let mut dyn_writer = IoWriter(dyn_ref);
        assert_eq!(dyn_writer.write(b"").unwrap(), 0);
        assert_eq!(
            std::io::copy(&mut Cursor::new(b"dyn update payload"), &mut dyn_writer).unwrap(),
            18
        );
        dyn_writer.flush().unwrap();
        assert_eq!(dyn_hasher.finalize(), sum256(b"dyn update payload"));
    }

    #[test]
    fn blanket_mut_ref_impls_for_update_and_xof_reader_and_zeroizing_reexport() {
        fn absorb_generic<U: Update>(mut sink: U, part: &[u8]) {
            sink.update(part);
        }

        fn squeeze_generic<R: XofReader>(mut reader: R) -> [u8; 16] {
            reader.squeeze_array::<16>()
        }

        let mut hasher = new256();
        absorb_generic(&mut hasher, b"hello ");
        let dyn_sink: &mut dyn Update = &mut hasher;
        absorb_generic(dyn_sink, b"world");
        assert_eq!(hasher.finalize(), sum256(b"hello world"));

        let mut xof = crate::hash::sha3::new_shake256();
        absorb_generic(&mut xof, b"hello ");
        let dyn_xof: &mut dyn Update = &mut xof;
        absorb_generic(dyn_xof, b"world");
        let mut reader = xof.finalize_xof();

        let part1 = squeeze_generic(&mut reader);
        let dyn_reader: &mut dyn XofReader = &mut reader;
        let part2 = squeeze_generic(dyn_reader);

        let mut expected = [0u8; 32];
        crate::hash::sha3::new_shake256()
            .chain(b"hello world")
            .finalize_xof()
            .squeeze(&mut expected);
        assert_eq!(&part1[..], &expected[..16]);
        assert_eq!(&part2[..], &expected[16..]);

        let secret = Zeroizing::new([0x5Au8; 4]);
        assert_eq!(&*secret, &[0x5Au8; 4]);
    }
}
