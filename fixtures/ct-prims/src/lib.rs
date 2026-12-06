//! Fixture library for crypto-ct-gate's tests. Not for real use.
//!
//! The functions at the top level are written to compile to straight-line
//! code. The ones in [`regressed`] have the same job and a classic mistake
//! each: a division by a run-time value, a branch on a secret bit, and a
//! wipe the optimizer is free to delete.
//!
//! Everything is `#[inline]`, so under fat LTO the bodies end up inside the
//! consumer's boundary symbols. That is the cross-crate inlining a per-crate
//! check cannot see.
#![no_std]

use core::sync::atomic::{Ordering, compiler_fence};

/// Four 64-bit limbs.
pub type Limbs = [u64; 4];

/// The modulus [`reduce`] works with (a prime below 2^23).
pub const MODULUS: u64 = 8_380_417;

/// All ones when the low bit of `choice` is set, zero otherwise.
#[inline]
#[must_use]
pub fn mask(choice: u8) -> u64 {
    0_u64.wrapping_sub(u64::from(choice & 1))
}

/// `a` when the low bit of `choice` is set, `b` otherwise, by masking.
#[inline]
pub fn select(out: &mut Limbs, a: &Limbs, b: &Limbs, choice: u8) {
    let m = mask(choice);
    for i in 0..4 {
        out[i] = b[i] ^ (m & (a[i] ^ b[i]));
    }
}

/// 1 when the two arrays are equal, 0 otherwise, without an early exit.
#[inline]
#[must_use]
pub fn eq(a: &[u8; 32], b: &[u8; 32]) -> u8 {
    let mut acc = 0_u8;
    for i in 0..32 {
        acc |= a[i] ^ b[i];
    }
    ((u16::from(acc).wrapping_sub(1) >> 8) & 1) as u8
}

/// `x` modulo the constant [`MODULUS`]. A compiler turns a division by a
/// constant into a multiplication, so no division instruction is emitted.
#[inline]
#[must_use]
pub fn reduce(x: u64) -> u64 {
    x % MODULUS
}

/// Mixes a private copy of `seed`, then wipes the copy with volatile writes
/// that the optimizer must keep.
#[inline]
#[must_use]
pub fn mix_and_wipe(seed: &Limbs) -> u64 {
    let mut scratch = *seed;
    let out = mix(&mut scratch);
    for limb in &mut scratch {
        // SAFETY: `limb` is a valid, aligned, exclusive reference to a `u64`.
        unsafe { core::ptr::write_volatile(limb, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    out
}

/// Zeroes four limbs with volatile writes. It is never inlined, so a caller
/// reaches it through a call the gate can name.
#[inline(never)]
pub fn wipe_limbs(limbs: &mut Limbs) {
    for limb in limbs.iter_mut() {
        // SAFETY: `limb` is a valid, aligned, exclusive reference to a `u64`.
        unsafe { core::ptr::write_volatile(limb, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

#[inline]
fn mix(scratch: &mut Limbs) -> u64 {
    let mut acc = 0_u64;
    for (i, limb) in scratch.iter_mut().enumerate() {
        *limb = limb.rotate_left(13) ^ (0x9e37_79b9_7f4a_7c15_u64 >> i);
        acc = acc.wrapping_add(*limb);
    }
    acc
}

/// The same jobs, each with one deliberate regression.
pub mod regressed {
    use super::{Limbs, mix};

    /// Like [`super::reduce`], but the modulus arrives at run time, so the
    /// compiler has to emit a division instruction.
    #[inline]
    #[must_use]
    pub fn reduce(x: u64, modulus: u64) -> u64 {
        x % modulus
    }

    /// Like [`super::select`], but it branches on the secret bit.
    #[inline]
    pub fn select(out: &mut Limbs, a: &Limbs, b: &Limbs, choice: u8) {
        if choice & 1 == 1 {
            for i in 0..4 {
                out[i] = a[i].rotate_left(1) ^ b[i];
            }
        }
    }

    /// Like [`super::mix_and_wipe`], but the wipe is an ordinary assignment
    /// to a value nothing reads again, which the optimizer removes.
    #[inline]
    #[must_use]
    pub fn mix_and_wipe(seed: &Limbs) -> u64 {
        let mut scratch = *seed;
        let out = mix(&mut scratch);
        scratch = [0; 4];
        let _ = scratch;
        out
    }
}
