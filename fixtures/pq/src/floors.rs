//! Probes for byte-counted wipe floors (`min_wipe_bytes`). They use `core`
//! only, so `scripts/regen-floor-captures.sh` can also build them for
//! targets without a standard library.
use core::hint::black_box;
use core::ptr::write_volatile;

/// 32 bytes, aligned for a stack pointer on both architectures.
#[repr(C, align(16))]
pub struct Block(pub [u64; 4]);

/// Zeroes all 32 bytes of the caller's block.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_arg_wipe(block: &mut Block) {
    for word in &mut block.0 {
        // SAFETY: `word` is a valid, aligned, exclusive reference.
        unsafe { write_volatile(word, 0) };
    }
}

/// Zeroes all 32 bytes of the second argument and none of the first.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_second_arg_wipe(first: &mut Block, second: &mut Block) {
    // SAFETY: `first` is a valid, aligned, exclusive reference.
    unsafe { write_volatile(&raw mut first.0[0], black_box(1)) };
    for word in &mut second.0 {
        // SAFETY: `word` is a valid, aligned, exclusive reference.
        unsafe { write_volatile(word, 0) };
    }
}

/// Wipes a 32-byte copy on its own stack and leaves the caller's block as
/// it was.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_stack_wipe(block: &mut Block) -> u64 {
    let mut copy = Block(block.0);
    let sum = copy.0.iter().fold(0_u64, |acc, w| acc.wrapping_add(*w));
    for word in &mut copy.0 {
        // SAFETY: `word` is a valid, aligned, exclusive reference.
        unsafe { write_volatile(word, 0) };
    }
    sum
}

/// Stores zero to the first 16 bytes twice: four stores, 16 distinct bytes.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_overlap_wipe(block: &mut Block) {
    let words = block.0.as_mut_ptr();
    // SAFETY: indices 0 and 1 are inside the four-word block.
    unsafe {
        write_volatile(words, 0);
        write_volatile(words.add(1), 0);
        write_volatile(words, 0);
        write_volatile(words.add(1), 0);
    }
}

/// Zeroes all 32 bytes, then writes a non-zero word back over the first 8.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_overwrite_wipe(block: &mut Block) {
    for word in &mut block.0 {
        // SAFETY: `word` is a valid, aligned, exclusive reference.
        unsafe { write_volatile(word, 0) };
    }
    // SAFETY: as above.
    unsafe { write_volatile(&raw mut block.0[0], 0x5a5a_5a5a_5a5a_5a5a) };
}

/// Zeroes a whole page through one `memset` call.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_page_wipe(page: &mut [u8; 4096]) {
    // SAFETY: the page is valid and writable for 4096 bytes.
    unsafe { page.as_mut_ptr().write_bytes(0, 4096) };
}

/// Zeroes half a page through one `memset` call.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_page_short(page: &mut [u8; 4096]) {
    // SAFETY: the page is valid and writable for 2048 bytes.
    unsafe { page.as_mut_ptr().write_bytes(0, 2048) };
}

/// Writes 32 zero bytes into the caller's block by pointing the stack
/// pointer at its end and pushing zeros, then restores the stack pointer.
/// A byte floor must not count these stores for the stack or the block.
#[unsafe(no_mangle)]
#[inline(never)]
pub fn floor_repointed_stack(block: &mut Block) {
    let end = block.0.as_mut_ptr().wrapping_add(4);
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the four pushes write the 32 bytes below `end`, which are the
    // block, and the stack pointer is restored before the block ends.
    unsafe {
        core::arch::asm!(
            "movq %rsp, {save}",
            "movq {end}, %rsp",
            "pushq $0",
            "pushq $0",
            "pushq $0",
            "pushq $0",
            "movq {save}, %rsp",
            end = in(reg) end,
            save = out(reg) _,
            options(att_syntax),
        );
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: as above, with two 16-byte pre-indexed pair stores. The block
    // is 16-byte aligned, as a stack pointer must be.
    unsafe {
        core::arch::asm!(
            "mov {save}, sp",
            "mov sp, {end}",
            "stp xzr, xzr, [sp, #-16]!",
            "stp xzr, xzr, [sp, #-16]!",
            "mov sp, {save}",
            end = in(reg) end,
            save = out(reg) _,
        );
    }
}

/// Calls every probe once, so none is dropped from the executable.
/// `repoint` decides whether the repointed-stack probe runs.
pub fn run(repoint: bool) {
    let mut a = black_box(Block([1; 4]));
    let mut b = black_box(Block([2; 4]));
    floor_arg_wipe(&mut a);
    floor_second_arg_wipe(&mut a, &mut b);
    black_box(floor_stack_wipe(&mut a));
    floor_overlap_wipe(&mut a);
    floor_overwrite_wipe(&mut a);
    let mut page = black_box([1_u8; 4096]);
    floor_page_wipe(&mut page);
    floor_page_short(&mut page);
    black_box(&page);
    if repoint {
        // Non-zero first, so the check below shows the pushes wrote the block.
        b = Block([0x5a5a_5a5a_5a5a_5a5a; 4]);
        floor_repointed_stack(black_box(&mut b));
        assert_eq!(b.0, [0; 4]);
    }
    black_box((&a, &b));
}
