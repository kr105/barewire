//! Count allocations or refuse one on the thread running the test

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr;

#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

struct Allocator;

#[derive(Clone, Copy)]
struct Probe {
    calls: usize,
    fail_at: Option<usize>,
}

thread_local! {
    static ACTIVE: Cell<Option<Probe>> = const { Cell::new(None) };
}

/// Counts an allocation and returns `true` if it has to fail
fn count_call() -> bool {
    ACTIVE
        .try_with(|active| {
            let Some(mut probe) = active.get() else {
                return false;
            };
            probe.calls = probe.calls.saturating_add(1);
            active.set(Some(probe));
            probe.fail_at == Some(probe.calls)
        })
        .unwrap_or(false)
}

#[allow(unsafe_code)]
// SAFETY: every block comes from System and goes back to it unchanged
// The probe uses only a constant-initialized thread-local cell and cannot unwind
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if count_call() {
            return ptr::null_mut();
        }
        // SAFETY: the caller supplied a valid, nonzero layout
        unsafe { System.alloc(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if count_call() {
            return ptr::null_mut();
        }
        // SAFETY: the original System allocation, layout and new size come from the caller
        unsafe { System.realloc(ptr, layout, size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller returns a live System allocation with its original layout
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Disables the probe even if the operation panics
struct Reset;

impl Drop for Reset {
    fn drop(&mut self) {
        ACTIVE.set(None);
    }
}

fn measure<T>(fail_at: Option<usize>, operation: impl FnOnce() -> T) -> (usize, T) {
    assert!(ACTIVE.get().is_none());
    ACTIVE.set(Some(Probe { calls: 0, fail_at }));
    let _reset = Reset;
    let result = operation();
    (ACTIVE.get().unwrap().calls, result)
}

/// Counts allocations, including reallocations, while the operation runs
pub(super) fn count<T>(operation: impl FnOnce() -> T) -> (usize, T) {
    measure(None, operation)
}

/// Refuses just the nth allocation, starting at one
pub(super) fn fail_at<T>(n: usize, operation: impl FnOnce() -> T) -> T {
    let (calls, result) = measure(Some(n), operation);
    assert!(calls >= n, "allocation {n} was never reached");
    result
}
