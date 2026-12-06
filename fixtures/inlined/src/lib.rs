//! Fixture consumer for crypto-ct-gate's linked-artifact tests: `fixture_ct_select` is inlined and leaves no symbol.
//!
//! The boundary symbols are `#[inline(never)]` and unmangled so they keep a
//! symbol and a body of their own in the linked artifact. What they call in
//! `ct-prims` is inlined into them by fat LTO.
#![no_std]

use ct_prims::Limbs;

/// Select with no symbol of its own: `#[inline(always)]` and not exported,
/// so after LTO its code lives inside the caller.
#[inline(always)]
pub fn fixture_ct_select(out: &mut Limbs, a: &Limbs, b: &Limbs, choice: u8) {
    ct_prims::select(out, a, b, choice);
}

/// Boundary symbol: compare two 32-byte values without an early exit.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_ct_eq(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    ct_prims::eq(a, b)
}

/// Boundary symbol: reduce `x`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_reduce(x: u64, modulus: u64) -> u64 {
    let _ = modulus;
    ct_prims::reduce(x)
}

/// Boundary symbol: mix a private copy of `seed`, then wipe the copy.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_mix_and_wipe(seed: &Limbs) -> u64 {
    ct_prims::mix_and_wipe(seed)
}

/// Boundary symbol: zero a caller-owned page. The compiler turns this into
/// a call to `memset` with a zero fill.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_wipe_page(page: &mut [u8; 4096]) {
    *page = [0; 4096];
}

/// Boundary symbol: wipe four limbs through `ct_prims::wipe_limbs`, which
/// keeps a body and a symbol of its own.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn fixture_wipe_via_helper(key: &mut Limbs) {
    ct_prims::wipe_limbs(key);
}

#[cfg(feature = "freestanding")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
