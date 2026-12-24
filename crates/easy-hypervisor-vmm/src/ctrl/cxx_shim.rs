//! Minimal C++ runtime shims for statically linking OpenH264 on `musl` targets.
//!
//! OpenH264 is C++ and its upstream build normally links `libstdc++`. On musl we compile it with
//! `-fno-exceptions -fno-rtti` (no exception tables / RTTI needed for the encoder paths we use),
//! which leaves only three small runtime symbols: `operator new`, `operator delete` and the
//! function-local-static guard. On GNU targets `libstdc++` provides them, so this module is only
//! compiled for `target_env = "musl"`.

#![cfg(all(feature = "ctrl-h264", target_env = "musl"))]

use std::alloc::{alloc, dealloc, Layout};

/// `operator new(unsigned long)`
#[no_mangle]
pub unsafe extern "C" fn _Znwm(size: usize) -> *mut u8 {
    if size == 0 {
        return std::ptr::null_mut();
    }
    // SAFETY: `size` is non-zero; alignment 16 matches libstdc++'s max_align_t allocation.
    alloc(Layout::from_size_align_unchecked(size, 16))
}

/// `operator new[](unsigned long)`
#[no_mangle]
pub unsafe extern "C" fn _Znam(size: usize) -> *mut u8 {
    _Znwm(size)
}

/// `operator delete(void*, unsigned long)`
#[no_mangle]
pub unsafe extern "C" fn _ZdlPvm(ptr: *mut u8, size: usize) {
    if !ptr.is_null() && size != 0 {
        // SAFETY: allocated by `_Znwm` with the same layout.
        dealloc(ptr, Layout::from_size_align_unchecked(size, 16));
    }
}

/// `operator delete(void*)`
#[no_mangle]
pub unsafe extern "C" fn _ZdlPv(ptr: *mut u8) {
    // Size is not known on this entry point; OpenH264 uses the sized form with g++ >= 11.
    let _ = ptr;
}

/// `operator delete[](void*, unsigned long)`
#[no_mangle]
pub unsafe extern "C" fn _ZdaPvm(ptr: *mut u8, size: usize) {
    _ZdlPvm(ptr, size);
}

/// `__cxa_guard_acquire`: always 1 (first initializer) — OpenH264 has no concurrent statics.
#[no_mangle]
pub unsafe extern "C" fn __cxa_guard_acquire(_guard: *mut u8) -> i32 {
    1
}

/// `__cxa_guard_release`
#[no_mangle]
pub unsafe extern "C" fn __cxa_guard_release(_guard: *mut u8) {}

/// `__cxa_guard_abort`
#[no_mangle]
pub unsafe extern "C" fn __cxa_guard_abort(_guard: *mut u8) {}

/// `__cxa_pure_virtual`
#[no_mangle]
pub unsafe extern "C" fn __cxa_pure_virtual() {
    std::process::abort();
}
