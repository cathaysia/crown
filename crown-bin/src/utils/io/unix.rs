use std::{
    fs::File,
    io::{Read, Write},
    marker::PhantomData,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    ptr::null_mut,
};

use anyhow::bail;
use libc::{c_void, MADV_DONTNEED, MADV_SEQUENTIAL, MAP_FAILED, MAP_SHARED, PROT_READ, PROT_WRITE};
use nix::errno::Errno;

pub(crate) struct MmapRead;
pub(crate) struct MmapWrite;

enum Backing {
    Mmap {
        file: File,
        ptr: *mut c_void,
        len: usize,
    },
    Heap(Vec<u8>),
    Empty,
}

pub struct MmapFile<T> {
    backing: Backing,
    marker: PhantomData<T>,
}

impl AsMut<[u8]> for MmapFile<MmapWrite> {
    fn as_mut(&mut self) -> &mut [u8] {
        match &mut self.backing {
            Backing::Mmap { ptr, len, .. } if *len > 0 => {
                // SAFETY: `ptr` is a live `PROT_READ|PROT_WRITE` mapping of `len` bytes.
                unsafe { std::slice::from_raw_parts_mut(ptr.cast::<u8>(), *len) }
            }
            Backing::Heap(buf) => buf.as_mut_slice(),
            Backing::Mmap { .. } | Backing::Empty => &mut [],
        }
    }
}

impl Write for MmapFile<MmapWrite> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match &mut self.backing {
            Backing::Mmap { file, .. } => file.write(buf),
            Backing::Heap(_) | Backing::Empty => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "mmap writer has no file backing",
            )),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match &mut self.backing {
            Backing::Mmap { file, .. } => file.flush(),
            Backing::Heap(_) | Backing::Empty => Ok(()),
        }
    }
}

impl AsRef<[u8]> for MmapFile<MmapRead> {
    fn as_ref(&self) -> &[u8] {
        match &self.backing {
            Backing::Mmap { ptr, len, .. } if *len > 0 => {
                // SAFETY: `ptr` is a live `PROT_READ` mapping of `len` bytes.
                unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), *len) }
            }
            Backing::Heap(buf) => buf.as_slice(),
            Backing::Mmap { .. } | Backing::Empty => &[],
        }
    }
}

impl<T> Drop for MmapFile<T> {
    fn drop(&mut self) {
        if let Backing::Mmap { ptr, len, .. } = &mut self.backing {
            if *len > 0 && !ptr.is_null() {
                // SAFETY: `ptr` was returned by `mmap` for exactly `len` bytes and is unmapped once.
                unsafe {
                    libc::munmap(*ptr, *len);
                }
                *ptr = null_mut();
                *len = 0;
            }
        }
    }
}

fn empty<T>() -> MmapFile<T> {
    MmapFile {
        backing: Backing::Empty,
        marker: PhantomData,
    }
}

fn heap<T>(buf: Vec<u8>) -> MmapFile<T> {
    MmapFile {
        backing: Backing::Heap(buf),
        marker: PhantomData,
    }
}

fn read_into_heap<T>(mut reader: impl Read) -> anyhow::Result<MmapFile<T>> {
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf)?;
    Ok(heap(buf))
}

pub fn mmap_writer(file_path: &str, size: usize) -> anyhow::Result<MmapFile<MmapWrite>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(true)
        .create(true)
        .mode(0o600)
        .open(file_path)?;
    let fd = file.as_raw_fd();
    let len = i64::try_from(size).map_err(|_| anyhow::anyhow!("mmap size exceeds off_t"))?;
    let truncated = unsafe { libc::ftruncate(fd, len) };
    if truncated != 0 {
        return Err(anyhow::anyhow!(format!(
            "preallocate file failed: {}",
            Errno::last()
        )));
    }
    if size == 0 {
        drop(file);
        return Ok(empty());
    }
    let ptr = unsafe { libc::mmap(null_mut(), size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) };
    if ptr == MAP_FAILED {
        bail!("failed mmap file: {}", Errno::last());
    }
    unsafe { libc::madvise(ptr, size, MADV_SEQUENTIAL | MADV_DONTNEED) };
    Ok(MmapFile {
        backing: Backing::Mmap {
            file,
            ptr,
            len: size,
        },
        marker: PhantomData,
    })
}

pub fn read_file_impl(file_path: &str) -> anyhow::Result<MmapFile<MmapRead>> {
    if file_path == "-" {
        return read_into_heap(std::io::stdin());
    }
    let file = File::open(file_path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return read_into_heap(file);
    }
    let file_size = metadata.len();
    if file_size == 0 {
        return Ok(empty());
    }
    if file_size > isize::MAX as u64 {
        bail!("file is too large to map");
    }
    let len = file_size as usize;
    let fd = file.as_raw_fd();
    let ptr = unsafe { libc::mmap(null_mut(), len, PROT_READ, MAP_SHARED, fd, 0) };
    if ptr == MAP_FAILED {
        return read_into_heap(file);
    }
    unsafe { libc::madvise(ptr, len, MADV_SEQUENTIAL) };
    Ok(MmapFile {
        backing: Backing::Mmap { file, ptr, len },
        marker: PhantomData,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        std::env::temp_dir().join(format!("crown-bin-{label}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn empty_regular_file_is_empty_backing() {
        let path = temp_path("empty");
        File::create(&path).unwrap();
        let mapped = read_file_impl(path.to_str().unwrap()).unwrap();
        assert!(mapped.as_ref().is_empty());
        assert!(matches!(mapped.backing, Backing::Empty));
        drop(mapped);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn regular_file_round_trip() {
        let path = temp_path("regular");
        std::fs::write(&path, b"crown-mmap").unwrap();
        let mapped = read_file_impl(path.to_str().unwrap()).unwrap();
        assert_eq!(mapped.as_ref(), b"crown-mmap");
        assert!(matches!(mapped.backing, Backing::Mmap { .. }));
        drop(mapped);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn mmap_writer_zero_size_skips_mmap() {
        let path = temp_path("zero");
        let mut writer = mmap_writer(path.to_str().unwrap(), 0).unwrap();
        assert!(writer.as_mut().is_empty());
        assert!(matches!(writer.backing, Backing::Empty));
        drop(writer);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn mmap_writer_is_readable_and_writable() {
        let path = temp_path("write");
        {
            let mut writer = mmap_writer(path.to_str().unwrap(), 4).unwrap();
            writer.as_mut().copy_from_slice(b"abcd");
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"abcd");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn heap_backing_drops_safely() {
        let mapped = MmapFile::<MmapRead> {
            backing: Backing::Heap(vec![9, 8, 7]),
            marker: PhantomData,
        };
        assert_eq!(mapped.as_ref(), &[9, 8, 7]);
        drop(mapped);
    }
}
