//! Probes for `fixed_addresses = true` (secret-indexed S-box/table lookups vs
//! constant-offset/bitsliced implementations) and `required_zero_ranges`.
//!
//! Uses `core` only so `scripts/regen-sbox-captures.sh` can build them for both
//! `x86_64-unknown-linux-gnu` and `aarch64-unknown-none-softfloat`.

use core::hint::black_box;
use core::ptr::write_volatile;

/// Illustrative 256-byte substitution table in `.rodata`.
#[unsafe(no_mangle)]
pub static DEMO_SBOX: [u8; 256] = {
    let mut table = [0_u8; 256];
    let mut i = 0_usize;
    while i < 256 {
        let x = i as u8;
        table[i] = x.wrapping_mul(0x1b) ^ x.rotate_left(3) ^ 0x63;
        i += 1;
    }
    table
};

/// Secret-indexed lookup into a caller-supplied table (`arg1[arg0]`).
/// Has zero branches and zero divisions, but leaks via cache-line indexing.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn sbox_table_lookup(secret: u8, table: &[u8; 256]) -> u8 {
    table[usize::from(secret)]
}

/// Secret-indexed lookup into a static `.rodata` table (`DEMO_SBOX[arg0]`).
/// Has zero branches and zero divisions, but leaks via PC/RIP-relative + index.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn sbox_static_lookup(secret: u8) -> u8 {
    DEMO_SBOX[usize::from(secret)]
}

/// Pure bitwise/algebraic substitution with no memory table lookup.
/// Clean under `fixed_addresses`, `no_branches`, `forbid_division`, and
/// `timing_profile` (`intel-doit` / `arm-dit`).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn sbox_bitsliced(x: u8) -> u8 {
    let a = x ^ x.rotate_left(1) ^ x.rotate_left(2);
    let b = a.wrapping_mul(0x1b) ^ 0x63;
    b ^ b.rotate_right(3)
}

/// Fixed-offset constant-time read of a 4-byte state block using only constant
/// offsets from `arg1` (passes `fixed_addresses = true`).
#[unsafe(no_mangle)]
#[inline(never)]
pub fn sbox_fixed_offsets(secret: u8, table: &[u8; 4]) -> u8 {
    let m0 = 0_u8.wrapping_sub(black_box(u8::from(secret == 0)));
    let m1 = 0_u8.wrapping_sub(black_box(u8::from(secret == 1)));
    let m2 = 0_u8.wrapping_sub(black_box(u8::from(secret == 2)));
    let m3 = 0_u8.wrapping_sub(black_box(u8::from(secret == 3)));
    (table[0] & m0) | (table[1] & m1) | (table[2] & m2) | (table[3] & m3)
}

/// Zeroes two disjoint key slots `[0..32)` and `[64..96)` in a 96-byte struct.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn range_split_wipe(buf: &mut [u64; 12]) {
    let ptr = buf.as_mut_ptr();
    // SAFETY: indices 0..4 and 8..12 are within the 12-word array.
    unsafe {
        write_volatile(ptr, 0);
        write_volatile(ptr.add(1), 0);
        write_volatile(ptr.add(2), 0);
        write_volatile(ptr.add(3), 0);
        write_volatile(ptr.add(8), 0);
        write_volatile(ptr.add(9), 0);
        write_volatile(ptr.add(10), 0);
        write_volatile(ptr.add(11), 0);
    }
}

/// Zeroes `[0..32)` and `[64..88)`, leaving `[88..96)` unwiped.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn range_split_short(buf: &mut [u64; 12]) {
    let ptr = buf.as_mut_ptr();
    // SAFETY: indices 0..4 and 8..11 are within the 12-word array.
    unsafe {
        write_volatile(ptr, 0);
        write_volatile(ptr.add(1), 0);
        write_volatile(ptr.add(2), 0);
        write_volatile(ptr.add(3), 0);
        write_volatile(ptr.add(8), 0);
        write_volatile(ptr.add(9), 0);
        write_volatile(ptr.add(10), 0);
    }
}

/// Calls every S-box and range probe once so none is dropped from the binary.
pub fn run() {
    let s = black_box(0x2a_u8);
    let _ = black_box(sbox_table_lookup(s, black_box(&DEMO_SBOX)));
    let _ = black_box(sbox_static_lookup(s));
    let _ = black_box(sbox_bitsliced(s));
    let small = black_box([0x11_u8, 0x22, 0x33, 0x44]);
    let _ = black_box(sbox_fixed_offsets(black_box(2), &small));
    let mut buf = black_box([0x5a_u64; 12]);
    range_split_wipe(&mut buf);
    black_box(&buf);
    range_split_short(&mut buf);
    black_box(&buf);
}
