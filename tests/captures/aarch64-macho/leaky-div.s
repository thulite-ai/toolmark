	.build_version macos, 11, 0
	.section	__TEXT,__text,regular,pure_instructions
	.globl	__RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind
	.p2align	2
__RNvCs6dWlJzLIJ2Z_7___rustc17rust_begin_unwind:
LBB0_1:
	b	LBB0_1

	.globl	_fixture_ct_eq
	.p2align	2
_fixture_ct_eq:
	ldrb	w8, [x0]
	ldrb	w9, [x1]
	eor	w8, w9, w8
	ldrb	w9, [x0, #1]
	ldrb	w10, [x1, #1]
	eor	w9, w10, w9
	orr	w8, w9, w8
	ldrb	w9, [x0, #2]
	ldrb	w10, [x1, #2]
	eor	w9, w10, w9
	ldrb	w10, [x0, #3]
	ldrb	w11, [x1, #3]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	ldrb	w9, [x0, #4]
	ldrb	w10, [x1, #4]
	eor	w9, w10, w9
	ldrb	w10, [x0, #5]
	ldrb	w11, [x1, #5]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #6]
	ldrb	w11, [x1, #6]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	ldrb	w9, [x0, #7]
	ldrb	w10, [x1, #7]
	eor	w9, w10, w9
	ldrb	w10, [x0, #8]
	ldrb	w11, [x1, #8]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #9]
	ldrb	w11, [x1, #9]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #10]
	ldrb	w11, [x1, #10]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	ldrb	w9, [x0, #11]
	ldrb	w10, [x1, #11]
	eor	w9, w10, w9
	ldrb	w10, [x0, #12]
	ldrb	w11, [x1, #12]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #13]
	ldrb	w11, [x1, #13]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #14]
	ldrb	w11, [x1, #14]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #15]
	ldrb	w11, [x1, #15]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	ldrb	w9, [x0, #16]
	ldrb	w10, [x1, #16]
	eor	w9, w10, w9
	ldrb	w10, [x0, #17]
	ldrb	w11, [x1, #17]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #18]
	ldrb	w11, [x1, #18]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #19]
	ldrb	w11, [x1, #19]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #20]
	ldrb	w11, [x1, #20]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #21]
	ldrb	w11, [x1, #21]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	ldrb	w9, [x0, #22]
	ldrb	w10, [x1, #22]
	eor	w9, w10, w9
	ldrb	w10, [x0, #23]
	ldrb	w11, [x1, #23]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #24]
	ldrb	w11, [x1, #24]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #25]
	ldrb	w11, [x1, #25]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #26]
	ldrb	w11, [x1, #26]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #27]
	ldrb	w11, [x1, #27]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #28]
	ldrb	w11, [x1, #28]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	ldrb	w9, [x0, #29]
	ldrb	w10, [x1, #29]
	eor	w9, w10, w9
	ldrb	w10, [x0, #30]
	ldrb	w11, [x1, #30]
	eor	w10, w11, w10
	orr	w9, w9, w10
	ldrb	w10, [x0, #31]
	ldrb	w11, [x1, #31]
	eor	w10, w11, w10
	orr	w9, w9, w10
	orr	w8, w8, w9
	sub	w8, w8, #1
	ubfx	w0, w8, #8, #1
	ret

	.globl	_fixture_ct_select
	.p2align	2
_fixture_ct_select:
	and	x8, x3, #0x1
	sub	x9, x8, #1
	ldp	x10, x11, [x2]
	and	x10, x10, x9
	ldp	x12, x13, [x1]
	neg	x8, x8
	and	x12, x12, x8
	orr	x10, x12, x10
	and	x11, x11, x9
	and	x12, x13, x8
	orr	x11, x12, x11
	stp	x10, x11, [x0]
	ldp	x10, x11, [x2, #16]
	and	x10, x10, x9
	ldp	x12, x13, [x1, #16]
	and	x12, x12, x8
	orr	x10, x12, x10
	and	x9, x11, x9
	and	x8, x13, x8
	orr	x8, x8, x9
	stp	x10, x8, [x0, #16]
	ret

	.globl	_fixture_mix_and_wipe
	.p2align	2
_fixture_mix_and_wipe:
	.cfi_startproc
	sub	sp, sp, #32
	.cfi_def_cfa_offset 32
	ldp	x8, x9, [x0]
	ldp	x10, x11, [x0, #16]
	mov	x12, #31765
	movk	x12, #32586, lsl #16
	movk	x12, #31161, lsl #32
	movk	x12, #40503, lsl #48
	eor	x8, x12, x8, ror #51
	mov	x12, #15882
	movk	x12, #49061, lsl #16
	movk	x12, #48348, lsl #32
	movk	x12, #20251, lsl #48
	eor	x9, x12, x9, ror #51
	mov	x12, #40709
	movk	x12, #24530, lsl #16
	movk	x12, #56942, lsl #32
	movk	x12, #10125, lsl #48
	eor	x10, x12, x10, ror #51
	mov	x12, #20354
	movk	x12, #12265, lsl #16
	movk	x12, #61239, lsl #32
	movk	x12, #5062, lsl #48
	eor	x11, x12, x11, ror #51
	str	xzr, [sp, #24]
	str	xzr, [sp, #16]
	str	xzr, [sp, #8]
	str	xzr, [sp], #32
	add	x8, x9, x8
	;MEMBARRIER
	add	x9, x10, x11
	add	x0, x8, x9
	ret
	.cfi_endproc

	.globl	_fixture_reduce
	.p2align	2
_fixture_reduce:
	cbz	x1, LBB4_2
	udiv	x8, x0, x1
	msub	x0, x8, x1, x0
	ret
LBB4_2:
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
Lloh0:
	adrp	x0, l_anon.3e90fc1a2b5bda2e49a108d74a5e17e0.1@PAGE
Lloh1:
	add	x0, x0, l_anon.3e90fc1a2b5bda2e49a108d74a5e17e0.1@PAGEOFF
	bl	__RNvNtNtCsaHfKWZq67oM_4core9panicking11panic_const23panic_const_rem_by_zero
	.loh AdrpAdd	Lloh0, Lloh1

	.globl	_fixture_wipe_page
	.p2align	2
_fixture_wipe_page:
	mov	w1, #4096
	b	_bzero

	.globl	_fixture_wipe_via_helper
	.p2align	2
_fixture_wipe_via_helper:
	b	__RNvCsbxPPl2oKwRZ_8ct_prims10wipe_limbs

	.section	__TEXT,__cstring,cstring_literals
l_anon.3e90fc1a2b5bda2e49a108d74a5e17e0.0:
	.asciz	"ct-prims/src/lib.rs"

	.section	__DATA,__const
	.p2align	3, 0x0
l_anon.3e90fc1a2b5bda2e49a108d74a5e17e0.1:
	.quad	l_anon.3e90fc1a2b5bda2e49a108d74a5e17e0.0
	.asciz	"\023\000\000\000\000\000\000\000e\000\000\000\t\000\000"

.subsections_via_symbols
