//! [`Allocator`](std::alloc::Allocator) type that allocates memory using
//! [Sodium](https://doc.libsodium.org/)'s secure memory utilities.
//!
//! This library implements [`SodiumAllocator`], an `Allocator` which uses the
//! [`sodium_malloc`](https://doc.libsodium.org/memory_management#guarded-heap-allocations) and
//! corresponding `sodium_free` functions to manage memory. When managing sensitive data in memory,
//! there are a number of steps we can take to help harden our software against revealing these
//! secrets.
//!
//! Sodium's `sodium_malloc` implementation introduces many of these hardening steps to the memory
//! management process: Allocated memory is placed at the end of a page boundary, immediately
//! followed by a guard page (a region of memory which is marked as inaccessible, any attempt to
//! access it will result in termination of the program). A canary is placed before the allocated
//! memory, any modifications to which are detected on free, again resulting in program
//! termination, and a guard page is placed before this.
//! [`sodium_mlock`](https://doc.libsodium.org/memory_management#locking-memory) is used to
//! instruct the operating system not to swap the memory to disk, or to include it in core dumps.
//! Note that a failed `mlock` is silently ignored above the memory-lock limit (see `ulimit -l`).
//!
//! When memory is freed with `SodiumAllocator`, the `sodium_free` function is called, which will
//! securely zero the memory before marking it as free. This means that for types allocated with
//! `SodiumAllocator`, there is no need to implement `Zeroize` or a similar `Drop` implementation
//! to zero the memory when no longer in use: It will automatically be zeroed when freed.
//!
//! This library is not suitable for use as a general-purpose allocator or global allocator: The
//! overhead of this API is *much* greater than Rust's standard allocator, and the implementation
//! is more likely to encounter errors. It is intended for use when allocating sensitive data types
//! only, for example, a key or password which needs to be stored in memory.
//!
//! ## Examples
//! Here we create a standard Rust vector, but use Sodium's memory management to allocate/grow/free
//! its memory:
//!
//! ```
//! use std::alloc::Allocator;
//! use sodium_alloc::SodiumAllocator;
//!
//! // Allocate a vector using Sodium's memory management functions
//! let mut my_vec = Vec::with_capacity_in(4, SodiumAllocator);
//! my_vec.push(0);
//! my_vec.push(1);
//! my_vec.extend_from_slice(&[3, 4]);
//! println!("{:?}", my_vec);
//! // Grow the vector, works just like normal :)
//! my_vec.reserve(10);
//! // Drop the vector, the SodiumAllocator will securely zero the memory when freed. Dropping like
//! // this isn't necessary, things going out of scope as normal works too, this is just for
//! // illustrative purposes.
//! std::mem::drop(my_vec);
//! ```
//!
//! ```
//! use std::alloc::Allocator;
//! use sodium_alloc::SodiumAllocator;
//!
//! // Store something on the heap, allocating memory with Sodium
//! let key = Box::new_in([0xca, 0xfe, 0xba, 0xbe], SodiumAllocator);
//! println!("{:x?}", key);
//! ```
#![doc(html_root_url = "https://docs.rs/sodium-alloc/0.1.1")]

use libsodium_sys as sodium;
use std::alloc::{AllocError, Allocator, Layout};
use std::ffi::c_void;
use std::ptr::NonNull;

/// An [`Allocator`](std::alloc::Allocator) which allocates and frees memory using Sodium's secure
/// memory utilities.
///
/// Allocation of memory using this struct is expensive - it shouldn't be used as a global
/// allocator, but rather confined to manage memory for data structures storing sensitive
/// information, such as keys, passwords, etc.
///
/// When this Allocator frees memory, it is securely zeroed, so there is no need to implement
/// Zeroize or similar constructions for types with memory managed via this struct.
///
/// If the canary Sodium places before the allocated memory is altered, or if an attempt to access
/// a guard page surrounding the allocated memory is made, the program will automatically
/// terminate. This behaviour should never occur in safe Rust.
#[derive(Copy, Clone, Debug)]
pub struct SodiumAllocator;

const PAGE_SIZE: usize = 4096;

unsafe impl Allocator for SodiumAllocator {
    fn allocate(&self, mut layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        if layout.size() == 0 {
            return Ok(NonNull::slice_from_raw_parts(layout.dangling_ptr(), 0));
        }

        // `sodium_malloc` places the block directly in front of a trailing guard page: it
        // returns `guard - size`, and `guard` is only guaranteed to be page-aligned. The start
        // is therefore aligned to `align` if `size` is a multiple of `align` (ensured below) and
        // `align` divides the page size. Alignments are powers of two, so that means
        // `align <= PAGE_SIZE`; larger alignments cannot be honoured. (4096 is a lower bound
        // for the page size, so this is conservative on systems with bigger pages.)
        if layout.align() > PAGE_SIZE {
            return Err(AllocError);
        }

        // Initialise libsodium. `sodium_init` is thread-safe and returns early once done, but
        // takes libsodium's global lock on every call; that is negligible next to the mmap,
        // mprotect and mlock calls `sodium_malloc` makes anyway. Only `allocate` needs it: all
        // other methods act on memory that `allocate` returned.
        init()?;

        // Round the size up to a multiple of the alignment; `Layout` guarantees this cannot
        // overflow. Layouts of Rust types are already padded, so their blocks still end
        // exactly at the guard page. Only hand-made layouts (size % align != 0) gain up to
        // `align - 1` bytes in front of it; those are part of the returned slice and are wiped
        // by `sodium_free` like the rest.
        layout = layout.pad_to_align();

        // SAFETY: This function returns a pointer to `layout.size()` of allocated memory, or NULL
        // if allocation failed. We immediately check for NULL in the next line, and return an
        // error if it occurs. If the result is not NULL, Sodium guarantees that the pointer will
        // reference at least `layout.size()` of allocated, mutable memory.
        let ptr = unsafe { sodium::sodium_malloc(layout.size()) as *mut u8 };
        // NonNull::new() will return Some if `ptr` was non-null, but will return None if `ptr` was
        // null. We convert the latter result into an error.
        let ptr = NonNull::new(ptr).ok_or(AllocError)?;

        Ok(NonNull::slice_from_raw_parts(ptr, layout.size()))
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        if layout.size() > 0 {
            unsafe { sodium::sodium_free(ptr.as_ptr() as *mut c_void) };
        }
    }

    // We just use the default implementations of the other methods: Sodium doesn't provide any API
    // to grow/shrink memory, so we would have to just allocate new memory then copy for any of
    // these types of operations, which is what the default operations already do.
}

/// Initialise libsodium.
///
/// Called automatically when an attempt to allocate is made.
fn init() -> Result<(), AllocError> {
    unsafe {
        if sodium::sodium_init() >= 0 {
            Ok(())
        } else {
            Err(AllocError)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error;

    /// Allocate `size`/`align`, check what `allocate` promises, write every byte of the
    /// returned block (including padding), free it.
    fn roundtrip(size: usize, align: usize) -> Result<(), Box<dyn Error>> {
        let layout = Layout::from_size_align(size, align)?;
        let ptr = SodiumAllocator.allocate(layout)?;
        assert_eq!(
            ptr.len(),
            layout.pad_to_align().size(),
            "{size}/{align}: length"
        );
        assert_eq!(ptr.as_ptr().addr() % align, 0, "{size}/{align}: alignment");
        unsafe {
            ptr.cast::<u8>().write_bytes(0x13, ptr.len());
            SodiumAllocator.deallocate(ptr.cast(), layout);
        }
        Ok(())
    }

    #[test]
    fn sizes() -> Result<(), Box<dyn Error>> {
        // Tries to allocate up to 0.5GiB
        for i in 0..=29 {
            roundtrip(1 << i, 1)?;
        }
        Ok(())
    }

    #[test]
    fn reject_overaligned() {
        assert!(
            SodiumAllocator
                .allocate(Layout::from_size_align(16, 2 * PAGE_SIZE).unwrap())
                .is_err()
        );
    }

    #[test]
    fn alignments() -> Result<(), Box<dyn Error>> {
        for align in [1, 2, 4, 8, 16, 64, 256, PAGE_SIZE] {
            // Already padded (2x), needing padding, and a single byte.
            for size in [align, 3 * align, align + 1, 1] {
                roundtrip(size, align)?;
            }
        }
        Ok(())
    }

    #[test]
    fn zero_size_alloc() -> Result<(), Box<dyn Error>> {
        for align in [1, 8, PAGE_SIZE, 2 * PAGE_SIZE] {
            let layout = Layout::from_size_align(0, align)?;
            let ptr = SodiumAllocator.allocate(layout)?;

            assert_eq!(ptr.len(), 0);

            assert_eq!(ptr.as_ptr().addr() % align, 0);

            unsafe { SodiumAllocator.deallocate(ptr.cast(), layout) };
        }

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn guard_page_follows_block() {
        use nix::sys::signal::Signal;
        use nix::sys::wait::{WaitStatus, waitpid};
        use nix::unistd::{ForkResult, fork};

        let layout = Layout::new::<[u64; 8]>();
        let ptr = SodiumAllocator.allocate(layout).unwrap();
        let end = ptr.cast::<u8>().as_ptr().wrapping_add(ptr.len());
        match unsafe { fork() }.unwrap() {
            ForkResult::Child => {
                // Only async-signal-safe operations after fork: the write must fault; if it
                // does not, abort (SIGABRT) so the parent sees a different signal.
                unsafe { end.write_volatile(0) };
                std::process::abort();
            }
            ForkResult::Parent { child } => match waitpid(child, None).unwrap() {
                // macOS reports access to a PROT_NONE page as SIGBUS.
                WaitStatus::Signaled(_, Signal::SIGSEGV | Signal::SIGBUS, _) => {}
                other => panic!("write past the block did not fault: {other:?}"),
            },
        }
        unsafe { SodiumAllocator.deallocate(ptr.cast(), layout) };
    }
}
