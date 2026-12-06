//! A consumer of the `subtle` crate, built with fat LTO.
//!
//! Each `demo_*` function is a boundary symbol: not inlined and not mangled,
//! so it keeps a body of its own in the linked binary. `subtle`'s generic
//! code is inlined into these bodies at link time, which is exactly the code
//! a per-crate check of `subtle` would never see.
//!
//! ```sh
//! cargo build --release --manifest-path examples/subtle-demo/Cargo.toml
//! crypto-ct-gate linked --policy examples/subtle-demo/ct-gate.toml \
//!     examples/subtle-demo/target/release/subtle-demo
//! ```

use std::hint::black_box;

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

/// 1 when the two tags are equal, compared with `ConstantTimeEq`.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn demo_tags_equal(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    a.ct_eq(b).unwrap_u8()
}

/// `a` when the low bit of `choice` is 0, `b` when it is 1.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn demo_select(a: u64, b: u64, choice: u8) -> u64 {
    u64::conditional_select(&a, &b, Choice::from(choice & 1))
}

/// Swaps two four-limb values when the low bit of `choice` is 1.
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn demo_conditional_swap(a: &mut [u64; 4], b: &mut [u64; 4], choice: u8) {
    let choice = Choice::from(choice & 1);
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        u64::conditional_swap(x, y, choice);
    }
}

fn main() {
    let n = std::env::args().count() as u8;
    let mut a = black_box([u64::from(n), 2, 3, 4]);
    let mut b = black_box([5, 6, 7, u64::from(n)]);
    demo_conditional_swap(&mut a, &mut b, black_box(n));
    let tag = black_box([n; 32]);
    let other = black_box([1_u8; 32]);
    let equal = demo_tags_equal(&tag, &other);
    let picked = demo_select(a[0], b[0], black_box(n));
    println!("{equal} {picked} {} {}", a[3], b[3]);
}
