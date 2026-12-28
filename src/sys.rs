//! What the standard library has no safe call for. The program's only other unsafe code is the
//! machine code in fast.rs.
#![allow(unsafe_code)]

use crate::yescrypt::Piece;
use std::ffi::{c_int, c_short};
use std::io::{Error, Result};
use std::os::fd::{AsRawFd, BorrowedFd};

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: c_short,
    revents: c_short,
}

// These values are the same on Linux, macOS, and FreeBSD.
const RLIMIT_CORE: c_int = 4;
const POLLOUT: c_short = 0x04;
const POLLERR: c_short = 0x08;
const POLLHUP: c_short = 0x10;

// The count's type differs between systems.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
type Count = std::ffi::c_uint;
#[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
type Count = std::ffi::c_ulong;

extern "C" {
    fn poll(fds: *mut PollFd, count: Count, timeout: c_int) -> c_int;
    fn setrlimit(resource: c_int, limits: *const [u64; 2]) -> c_int;
    #[cfg(target_os = "linux")]
    fn prctl(option: c_int, ...) -> c_int;
    #[cfg(all(
        any(target_os = "linux", target_os = "freebsd"),
        target_pointer_width = "64"
    ))]
    fn mmap(
        start: *mut std::ffi::c_void,
        bytes: usize,
        protection: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut std::ffi::c_void;
    #[cfg(target_os = "linux")]
    fn madvise(start: *mut std::ffi::c_void, bytes: usize, advice: c_int) -> c_int;
}

/// Makes sure that this process never leaves a core dump.
pub fn forbid_core_dumps() -> Result<()> {
    // SAFETY: a struct rlimit is two integers of at most 64 bits each, so it fits in this array,
    // and zeros are zeros at any width. The call only reads it.
    if unsafe { setrlimit(RLIMIT_CORE, &[0, 0]) } != 0 {
        return Err(Error::last_os_error());
    }
    // Linux can hand a dump to a program, whatever the limit says, unless the process forbids it.
    #[cfg(target_os = "linux")]
    {
        const PR_SET_DUMPABLE: c_int = 4;
        // SAFETY: this option takes one integer and touches no memory of ours.
        if unsafe { prctl(PR_SET_DUMPABLE, 0 as std::ffi::c_ulong) } != 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

/// Whether nobody is left to read what is written to this pipe or socket. Does not wait.
pub fn reader_is_gone(output: BorrowedFd) -> bool {
    let mut poll_fd = PollFd {
        fd: output.as_raw_fd(),
        events: POLLOUT,
        revents: 0,
    };
    // SAFETY: the pointer is to one valid entry, as the count says, for the length of the call.
    let found = unsafe { poll(&mut poll_fd, 1, 0) };
    found > 0 && poll_fd.revents & (POLLERR | POLLHUP) != 0
}

/// Calls a function in a way that the compiler may not leave out, though nobody reads its result.
pub fn call_surely<T: ?Sized>(function: fn(&mut T), argument: &mut T) {
    // SAFETY: the pointer is to a local variable that holds a function. Because the read is
    // volatile, the compiler has to assume that it could be any function, and has to call it.
    let function = unsafe { std::ptr::read_volatile(&function) };
    function(argument);
}

/// So many zeros, or None if there is no memory for them. They come from the system itself, stay
/// until the program ends, and take no memory before somebody uses them. The system clears each
/// page before anybody else gets it, so nobody has to wipe them.
#[cfg(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_pointer_width = "64"
))]
mod table {
    use super::*;

    pub const NEEDS_WIPING: bool = false;

    const PROT_READ_WRITE: c_int = 1 | 2;
    const MAP_PRIVATE: c_int = 2;
    const MAP_ANONYMOUS: c_int = if cfg!(target_os = "freebsd") {
        0x1000
    } else if cfg!(any(target_arch = "mips64", target_arch = "mips64r6")) {
        0x800
    } else {
        0x20
    };

    pub fn zeros(numbers: usize) -> Option<&'static mut [u64]> {
        let bytes = numbers.checked_mul(size_of::<u64>())?;
        assert!(bytes > 0);
        let flags = MAP_PRIVATE | MAP_ANONYMOUS;
        // SAFETY: this asks for new memory, at a place that the system chooses, so it touches none
        // that is in use.
        let start = unsafe { mmap(std::ptr::null_mut(), bytes, PROT_READ_WRITE, flags, -1, 0) };
        // The system says no with the address -1.
        if start.addr() == usize::MAX {
            return None;
        }
        // SAFETY: this memory is new, all zeros, and large enough. It starts at a page, nobody else
        // has it, and nothing ever gives it back.
        Some(unsafe { std::slice::from_raw_parts_mut(start.cast(), numbers) })
    }
}

/// The same from the allocator, which may keep old bytes, so these have to be wiped after use.
#[cfg(not(all(
    any(target_os = "linux", target_os = "freebsd"),
    target_pointer_width = "64"
)))]
mod table {
    use std::alloc::{alloc_zeroed, Layout};

    pub const NEEDS_WIPING: bool = true;

    pub fn zeros(numbers: usize) -> Option<&'static mut [u64]> {
        let layout = Layout::array::<u64>(numbers).ok()?;
        assert!(layout.size() > 0);
        // SAFETY: the size is not zero.
        let start = unsafe { alloc_zeroed(layout) }.cast::<u64>();
        if start.is_null() {
            return None;
        }
        // SAFETY: the allocator gave this for exactly so many numbers, all zeros, and nothing ever
        // gives it back.
        Some(unsafe { std::slice::from_raw_parts_mut(start, numbers) })
    }
}

pub use table::{zeros, NEEDS_WIPING};

/// The whole pieces that are in these numbers.
pub fn pieces(numbers: &mut [u64]) -> &mut [Piece] {
    // SAFETY: a Piece is nothing but 8 of these numbers, and may start where a multiple of 64 is,
    // which is what this looks for.
    unsafe { numbers.align_to_mut().1 }
}

/// Asks for the memory of all these pieces at once. That takes less time than when the system has
/// to give it page by page, each time that the program comes to a new one. It changes nothing in
/// them. The system may refuse, and then the pages come one by one.
pub fn will_fill(pieces: &mut [Piece]) {
    #[cfg(target_os = "linux")]
    {
        const MADV_POPULATE_WRITE: c_int = 23;
        // The largest size that a page usually has.
        const PAGE: usize = 1 << 16;
        let start = pieces.as_mut_ptr().cast::<u8>();
        let skip = start.align_offset(PAGE);
        let whole = size_of_val(pieces).saturating_sub(skip) / PAGE * PAGE;
        if whole > 0 {
            // SAFETY: these bytes are inside of the slice, which is ours to change. The system does
            // what a write to each page would make it do, but leaves the bytes as they are.
            unsafe { madvise(start.add(skip).cast(), whole, MADV_POPULATE_WRITE) };
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = pieces;
}
