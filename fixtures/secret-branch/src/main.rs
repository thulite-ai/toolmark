//! Calls every boundary symbol with values the compiler cannot know.

use std::hint::black_box;

use consumer_secret_branch::{
    fixture_ct_eq, fixture_ct_select, fixture_mix_and_wipe, fixture_reduce, fixture_wipe_page,
    fixture_wipe_via_helper,
};

fn main() {
    let n = std::env::args().count() as u64;
    let a = black_box([n, 2, 3, 4]);
    let b = black_box([5, 6, 7, n]);
    let mut out = [0_u64; 4];
    fixture_ct_select(&mut out, &a, &b, black_box(n as u8));
    let x = black_box([n as u8; 32]);
    let y = black_box([1_u8; 32]);
    let equal = fixture_ct_eq(&x, &y);
    let reduced = fixture_reduce(
        black_box(out[0] ^ 0xdead_beef),
        black_box(ct_prims::MODULUS),
    );
    let mixed = fixture_mix_and_wipe(&black_box(out));
    let mut page = black_box([n as u8; 4096]);
    fixture_wipe_page(&mut page);
    let mut key = black_box(out);
    fixture_wipe_via_helper(&mut key);
    println!(
        "{equal} {reduced} {mixed} {} {} {}",
        out[3],
        black_box(page)[4095],
        black_box(key)[3]
    );
}
