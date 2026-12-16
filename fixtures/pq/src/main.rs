//! Code generation probes only. These are not cryptographic implementations.
use std::hint::black_box;

mod floors;
mod sbox;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn array_equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a == b
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn array_xor(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0;
    for i in 0..32 {
        diff |= black_box(a[i] ^ b[i]);
    }
    diff == 0
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn ct_eq_clean(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0;
    for i in 0..a.len() {
        diff |= black_box(a[i] ^ b[i]);
    }
    diff == 0
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn ct_eq_early_exit(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        if black_box(a[i]) != b[i] {
            return false;
        }
    }
    true
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn pq_mlkem_div(x: u16, q: u32) -> u32 {
    ((u32::from(x) << 1) + q / 2) / q & 1
}

// Barrett quotient for 0 <= x < 3329. The reciprocal is ceil(2^32 / 3329).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn pq_mlkem_barrett(x: u16) -> u32 {
    let scaled = (u64::from(x) << 1) + 3329 / 2;
    ((scaled * (1u64 << 32).div_ceil(3329)) >> 32) as u32 & 1
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn pq_mldsa_branch(high: u32) -> u32 {
    if high >= 44 {
        black_box(0)
    } else {
        black_box(high)
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn pq_mldsa_mask(high: u32) -> u32 {
    high & black_box(0u32.wrapping_sub(u32::from(high < 44)))
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn float_div(a: f64, b: f64) -> f64 {
    a / b
}

// Standalone C-ABI implementation so even a short fill keeps its call site.
#[unsafe(no_mangle)]
#[inline(never)]
unsafe extern "C" fn memset_explicit(dst: *mut u8, value: i32, len: usize) -> *mut u8 {
    // SAFETY: the caller provides len writable bytes at dst.
    unsafe { dst.write_bytes(value as u8, len) };
    black_box(dst)
}

macro_rules! wipe {
    ($name:ident, $size:literal, $len:literal) => {
        #[unsafe(no_mangle)]
        #[inline(never)]
        pub fn $name(state: &mut [u8; $size]) {
            const { assert!($len <= $size) };
            // SAFETY: the destination is writable for at least len bytes.
            unsafe { memset_explicit(state.as_mut_ptr(), 0, $len) };
        }
    };
}

wipe!(pq_keccak_wipe, 200, 200);
wipe!(pq_keccak_short, 200, 100);
wipe!(hmac_full_wipe, 224, 224);
wipe!(hmac_partial_wipe, 224, 112);

#[unsafe(no_mangle)]
#[inline(never)]
pub fn hmac_full(state: &mut [u8; 224]) {
    hmac_full_wipe(state);
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn hmac_partial(state: &mut [u8; 224]) {
    hmac_partial_wipe(state);
}

fn main() {
    let a = black_box([1; 32]);
    let b = black_box([2; 32]);
    black_box(array_equal(&a, &b));
    black_box(array_xor(&a, &b));
    black_box(ct_eq_clean(black_box(&a), black_box(&b)));
    black_box(ct_eq_early_exit(black_box(&a), black_box(&b)));
    for x in 0..3329 {
        assert_eq!(pq_mlkem_div(x, black_box(3329)), pq_mlkem_barrett(x));
    }
    for high in 0..=44 {
        assert_eq!(pq_mldsa_branch(high), pq_mldsa_mask(high));
    }
    black_box(float_div(black_box(1.0), black_box(3.0)));
    let mut sponge = black_box([1; 200]);
    pq_keccak_wipe(&mut sponge);
    black_box(&sponge);
    pq_keccak_short(&mut sponge);
    black_box(&sponge);
    let mut state = black_box([1; 224]);
    hmac_full(&mut state);
    black_box(&state);
    hmac_partial(&mut state);
    black_box(&state);
    floors::run(true);
    sbox::run();
}
