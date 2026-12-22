#![forbid(unsafe_code)]

//! Checks named functions for division instructions, conditional branches
//! and missing wipes, in compiler-emitted assembly and in the final linked
//! binary, from one declarative policy.
//!
//! There are two modes and they make different claims:
//!
//! - **`asm`** reads `.s` files a compiler wrote for single crates
//!   ([`inspect::inspect_asm`]). It is the per-symbol authority before
//!   link-time optimization: every function of the crate is there under its
//!   own name. It says nothing about what happens when the code is inlined
//!   into callers at link time.
//! - **`linked`** disassembles the final linked artifact with `llvm-objdump`
//!   ([`inspect::inspect_linked`]) and applies the same rules to every policy
//!   symbol that still exists in it. A symbol that was inlined away is
//!   reported as not checked, which is an inspection error unless the policy
//!   allows it.
//!
//! A run ends in one of three ways ([`report::Verdict`]): pass, rule
//! failure, or inspection error. Anything that keeps the gate from seeing
//! what it was asked to check is an inspection error and never a pass.
//!
//! The crate has no dependencies. SHA-256, the policy reader and Rust symbol
//! demangling are written out in [`sha256`], [`toml`] and [`demangle`].

pub mod asm;
pub mod binsym;
pub mod cli;
pub mod compare;
pub mod demangle;
pub mod demo;
mod html;
pub mod inspect;
pub mod json;
pub mod model;
pub mod objdump;
pub mod policy;
pub mod report;
pub mod rules;
pub mod sha256;
mod split;
pub mod toml;
