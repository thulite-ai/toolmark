	.file	"consumer_leaky_div.ff423ac672a662ce-cgu.0"
	.section	.text._RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind,"ax",@progbits
	.globl	_RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind
	.p2align	2
	.type	_RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind,@function
_RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind:
	.cfi_startproc
.LBB0_1:
	b	.LBB0_1
.Lfunc_end0:
	.size	_RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind, .Lfunc_end0-_RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind
	.cfi_endproc

	.section	.text.fixture_ct_eq,"ax",@progbits
	.globl	fixture_ct_eq
	.p2align	2
	.type	fixture_ct_eq,@function
fixture_ct_eq:
	.cfi_startproc
	ldrb	w8, [x0]
	ldrb	w9, [x1]
	ldrb	w10, [x0, #1]
	ldrb	w11, [x1, #1]
	ldrb	w12, [x0, #2]
	ldrb	w13, [x1, #2]
	eor	w8, w9, w8
	ldrb	w14, [x0, #3]
	ldrb	w15, [x1, #3]
	eor	w10, w11, w10
	eor	w11, w13, w12
	ldrb	w9, [x0, #4]
	ldrb	w16, [x1, #4]
	eor	w12, w15, w14
	orr	w8, w10, w8
	orr	w10, w11, w12
	ldrb	w11, [x0, #5]
	ldrb	w12, [x1, #5]
	eor	w9, w16, w9
	ldrb	w13, [x0, #6]
	ldrb	w14, [x1, #6]
	ldrb	w15, [x0, #7]
	ldrb	w16, [x1, #7]
	eor	w11, w12, w11
	ldrb	w12, [x0, #8]
	ldrb	w17, [x1, #8]
	orr	w9, w9, w11
	eor	w11, w14, w13
	eor	w13, w16, w15
	ldrb	w14, [x0, #9]
	ldrb	w15, [x1, #9]
	eor	w12, w17, w12
	orr	w8, w8, w10
	orr	w9, w9, w11
	orr	w10, w13, w12
	ldrb	w13, [x0, #11]
	eor	w11, w15, w14
	ldrb	w14, [x1, #11]
	ldrb	w15, [x0, #12]
	ldrb	w16, [x1, #12]
	ldrb	w12, [x0, #10]
	ldrb	w17, [x1, #10]
	ldrb	w18, [x0, #13]
	ldrb	w2, [x1, #13]
	orr	w10, w10, w11
	eor	w11, w14, w13
	eor	w13, w16, w15
	eor	w12, w17, w12
	orr	w11, w11, w13
	eor	w13, w2, w18
	orr	w8, w8, w9
	orr	w9, w10, w12
	orr	w10, w11, w13
	ldrb	w11, [x0, #14]
	ldrb	w12, [x1, #14]
	ldrb	w13, [x0, #15]
	ldrb	w14, [x1, #15]
	ldrb	w15, [x0, #16]
	ldrb	w16, [x1, #16]
	ldrb	w17, [x1, #17]
	eor	w11, w12, w11
	ldrb	w12, [x0, #17]
	orr	w8, w8, w9
	orr	w10, w10, w11
	eor	w11, w14, w13
	eor	w13, w16, w15
	eor	w12, w17, w12
	ldrb	w14, [x0, #18]
	ldrb	w15, [x1, #18]
	orr	w9, w10, w11
	orr	w10, w13, w12
	ldrb	w12, [x0, #19]
	ldrb	w13, [x1, #19]
	eor	w11, w15, w14
	orr	w8, w8, w9
	orr	w9, w10, w11
	ldrb	w11, [x0, #20]
	ldrb	w14, [x1, #23]
	eor	w10, w13, w12
	ldrb	w12, [x1, #20]
	ldrb	w13, [x1, #22]
	orr	w9, w9, w10
	ldrb	w10, [x0, #22]
	ldrb	w15, [x0, #21]
	eor	w11, w12, w11
	ldrb	w12, [x0, #23]
	ldrb	w16, [x1, #21]
	eor	w10, w13, w10
	ldrb	w13, [x0, #24]
	orr	w9, w9, w11
	eor	w12, w14, w12
	ldrb	w14, [x1, #24]
	eor	w11, w16, w15
	orr	w10, w10, w12
	ldrb	w15, [x1, #26]
	ldrb	w16, [x1, #27]
	eor	w12, w14, w13
	ldrb	w13, [x0, #25]
	ldrb	w14, [x1, #25]
	orr	w10, w10, w12
	ldrb	w12, [x0, #26]
	orr	w9, w9, w11
	eor	w13, w14, w13
	ldrb	w14, [x0, #27]
	orr	w8, w8, w9
	orr	w10, w10, w13
	eor	w11, w15, w12
	ldrb	w12, [x1, #28]
	orr	w9, w10, w11
	eor	w10, w16, w14
	ldrb	w11, [x0, #28]
	ldrb	w13, [x0, #29]
	ldrb	w14, [x1, #29]
	ldrb	w15, [x0, #30]
	ldrb	w16, [x1, #30]
	orr	w9, w9, w10
	ldrb	w10, [x0, #31]
	ldrb	w17, [x1, #31]
	eor	w11, w12, w11
	eor	w12, w14, w13
	eor	w13, w16, w15
	orr	w9, w9, w11
	orr	w11, w12, w13
	eor	w10, w17, w10
	orr	w8, w8, w9
	orr	w9, w11, w10
	orr	w8, w8, w9
	sub	w8, w8, #1
	ubfx	w0, w8, #8, #1
	ret
.Lfunc_end1:
	.size	fixture_ct_eq, .Lfunc_end1-fixture_ct_eq
	.cfi_endproc

	.section	.text.fixture_ct_select,"ax",@progbits
	.globl	fixture_ct_select
	.p2align	2
	.type	fixture_ct_select,@function
fixture_ct_select:
	.cfi_startproc
	ldp	x9, x12, [x2]
	and	x8, x3, #0x1
	ldp	x10, x13, [x1]
	neg	x11, x8
	sub	x8, x8, #1
	and	x9, x9, x8
	and	x12, x12, x8
	and	x10, x10, x11
	orr	x9, x10, x9
	and	x10, x13, x11
	orr	x10, x10, x12
	ldp	x12, x15, [x1, #16]
	ldp	x13, x14, [x2, #16]
	stp	x9, x10, [x0]
	and	x10, x12, x11
	and	x9, x13, x8
	and	x8, x14, x8
	orr	x9, x10, x9
	and	x10, x15, x11
	orr	x8, x10, x8
	stp	x9, x8, [x0, #16]
	ret
.Lfunc_end2:
	.size	fixture_ct_select, .Lfunc_end2-fixture_ct_select
	.cfi_endproc

	.section	.text.fixture_mix_and_wipe,"ax",@progbits
	.globl	fixture_mix_and_wipe
	.p2align	2
	.type	fixture_mix_and_wipe,@function
fixture_mix_and_wipe:
	.cfi_startproc
	sub	sp, sp, #32
	.cfi_def_cfa_offset 32
	mov	x8, #31765
	ldp	x10, x11, [x0]
	movk	x8, #32586, lsl #16
	mov	x9, #15882
	mov	x14, #40709
	movk	x8, #31161, lsl #32
	movk	x9, #49061, lsl #16
	movk	x14, #24530, lsl #16
	movk	x8, #40503, lsl #48
	ldp	x12, x13, [x0, #16]
	eor	x8, x8, x10, ror #51
	mov	x10, #20354
	movk	x9, #48348, lsl #32
	movk	x10, #12265, lsl #16
	movk	x14, #56942, lsl #32
	movk	x9, #20251, lsl #48
	movk	x10, #61239, lsl #32
	movk	x14, #10125, lsl #48
	eor	x9, x9, x11, ror #51
	movk	x10, #5062, lsl #48
	eor	x11, x14, x12, ror #51
	str	xzr, [sp, #24]
	eor	x10, x10, x13, ror #51
	add	x8, x9, x8
	str	xzr, [sp, #16]
	str	xzr, [sp, #8]
	add	x9, x11, x10
	add	x0, x8, x9
	str	xzr, [sp], #32
	//MEMBARRIER
	.cfi_def_cfa_offset 0
	ret
.Lfunc_end3:
	.size	fixture_mix_and_wipe, .Lfunc_end3-fixture_mix_and_wipe
	.cfi_endproc

	.section	.text.fixture_reduce,"ax",@progbits
	.globl	fixture_reduce
	.p2align	2
	.type	fixture_reduce,@function
fixture_reduce:
	.cfi_startproc
	cbz	x1, .LBB4_2
	udiv	x8, x0, x1
	msub	x0, x8, x1, x0
	ret
.LBB4_2:
	str	x30, [sp, #-16]!
	.cfi_def_cfa_offset 16
	.cfi_offset w30, -16
	adrp	x0, .Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.1
	add	x0, x0, :lo12:.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.1
	bl	_RNvNtNtCsfmnYhcBFRHw_4core9panicking11panic_const23panic_const_rem_by_zero
.Lfunc_end4:
	.size	fixture_reduce, .Lfunc_end4-fixture_reduce
	.cfi_endproc

	.section	.text.fixture_wipe_page,"ax",@progbits
	.globl	fixture_wipe_page
	.p2align	2
	.type	fixture_wipe_page,@function
fixture_wipe_page:
	.cfi_startproc
	mov	w1, wzr
	mov	w2, #4096
	b	memset
.Lfunc_end5:
	.size	fixture_wipe_page, .Lfunc_end5-fixture_wipe_page
	.cfi_endproc

	.section	.text.fixture_wipe_via_helper,"ax",@progbits
	.globl	fixture_wipe_via_helper
	.p2align	2
	.type	fixture_wipe_via_helper,@function
fixture_wipe_via_helper:
	.cfi_startproc
	b	_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs
.Lfunc_end6:
	.size	fixture_wipe_via_helper, .Lfunc_end6-fixture_wipe_via_helper
	.cfi_endproc

	.type	.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.0,@object
	.section	.rodata.str1.1,"aMS",@progbits,1
.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.0:
	.asciz	"ct-prims/src/lib.rs"
	.size	.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.0, 20

	.type	.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.1,@object
	.section	.rodata..Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.1,"a",@progbits
	.p2align	3, 0x0
.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.1:
	.xword	.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.0
	.asciz	"\023\000\000\000\000\000\000\000e\000\000\000\t\000\000"
	.size	.Lanon.3e90fc1a2b5bda2e49a108d74a5e17e0.1, 24

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
