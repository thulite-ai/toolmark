	.file	"floor_probes.84b60b12e55a6e6f-cgu.0"
	.section	.text.unlikely._RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes,"ax",@progbits
	.globl	_RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes
	.p2align	2
	.type	_RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes,@function
_RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes:
	.cfi_startproc
	sub	sp, sp, #32
	stp	x1, x30, [sp, #8]
	.cfi_def_cfa_offset 32
	.cfi_offset w30, -16
	str	x2, [sp, #24]
	adrp	x2, .Lanon.e7b620783c514057e462a70c65c44a86.1
	add	x2, x2, :lo12:.Lanon.e7b620783c514057e462a70c65c44a86.1
	mov	x7, x5
	mov	x6, x4
	mov	x5, x3
	add	x1, sp, #8
	add	x3, sp, #24
	mov	x4, x2
	bl	_RNvNtCsfmnYhcBFRHw_4core9panicking19assert_failed_inner
.Lfunc_end0:
	.size	_RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes, .Lfunc_end0-_RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes
	.cfi_endproc

	.section	.text._RNvNtCsbopVci8uXUx_12floor_probes6floors3run,"ax",@progbits
	.globl	_RNvNtCsbopVci8uXUx_12floor_probes6floors3run
	.p2align	2
	.type	_RNvNtCsbopVci8uXUx_12floor_probes6floors3run,@function
_RNvNtCsbopVci8uXUx_12floor_probes6floors3run:
	.cfi_startproc
	stp	x29, x30, [sp, #-48]!
	.cfi_def_cfa_offset 48
	stp	x22, x21, [sp, #16]
	stp	x20, x19, [sp, #32]
	.cfi_offset w19, -8
	.cfi_offset w20, -16
	.cfi_offset w21, -24
	.cfi_offset w22, -32
	.cfi_offset w30, -40
	.cfi_offset w29, -48
	sub	sp, sp, #1, lsl #12
	.cfi_def_cfa_offset 4144
	ldr	xzr, [sp], #-80
	.cfi_def_cfa_offset 4224
	.cfi_remember_state
	mov	w8, #1
	mov	x20, sp
	add	x21, sp, #32
	stp	x8, x8, [sp]
	mov	w19, w0
	mov	x0, sp
	stp	x8, x8, [sp, #16]
	mov	w8, #2
	//APP
	//NO_APP
	stp	x8, x8, [sp, #32]
	stp	x8, x8, [sp, #48]
	//APP
	//NO_APP
	bl	floor_arg_wipe
	mov	x0, sp
	add	x1, sp, #32
	bl	floor_second_arg_wipe
	mov	x0, sp
	bl	floor_stack_wipe
	str	x0, [sp, #64]
	add	x22, sp, #64
	mov	x0, sp
	//APP
	//NO_APP
	bl	floor_overlap_wipe
	mov	x0, sp
	bl	floor_overwrite_wipe
	add	x0, sp, #64
	mov	w1, #1
	mov	w2, #4096
	bl	memset
	//APP
	//NO_APP
	add	x0, sp, #64
	bl	floor_page_wipe
	add	x0, sp, #64
	bl	floor_page_short
	str	x22, [sp, #4160]
	add	x8, sp, #1, lsl #12
	add	x8, x8, #64
	//APP
	//NO_APP
	tbz	w19, #0, .LBB1_2
	mov	x8, #2459565876494606882
	str	x21, [sp, #4160]
	eor	x8, x8, #0x7878787878787878
	stp	x8, x8, [sp, #48]
	stp	x8, x8, [sp, #32]
	add	x8, sp, #1, lsl #12
	add	x8, x8, #64
	//APP
	//NO_APP
	ldr	x0, [sp, #4160]
	bl	floor_repointed_stack
	adrp	x1, .Lanon.e7b620783c514057e462a70c65c44a86.2
	add	x1, x1, :lo12:.Lanon.e7b620783c514057e462a70c65c44a86.2
	add	x0, sp, #32
	mov	w2, #32
	bl	memcmp
	cbnz	w0, .LBB1_3
.LBB1_2:
	str	x20, [sp, #4160]
	add	x8, sp, #1, lsl #12
	str	x21, [sp, #4168]
	add	x8, x8, #64
	//APP
	//NO_APP
	add	sp, sp, #1, lsl #12
	.cfi_def_cfa_offset 128
	add	sp, sp, #80
	.cfi_def_cfa_offset 48
	ldp	x20, x19, [sp, #32]
	ldp	x22, x21, [sp, #16]
	ldp	x29, x30, [sp], #48
	.cfi_def_cfa_offset 0
	.cfi_restore w19
	.cfi_restore w20
	.cfi_restore w21
	.cfi_restore w22
	.cfi_restore w30
	.cfi_restore w29
	ret
.LBB1_3:
	.cfi_restore_state
	adrp	x2, .Lanon.e7b620783c514057e462a70c65c44a86.2
	add	x2, x2, :lo12:.Lanon.e7b620783c514057e462a70c65c44a86.2
	adrp	x5, .Lanon.e7b620783c514057e462a70c65c44a86.4
	add	x5, x5, :lo12:.Lanon.e7b620783c514057e462a70c65c44a86.4
	add	x1, sp, #32
	mov	w0, wzr
	mov	x3, xzr
	bl	_RINvNtCsfmnYhcBFRHw_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes
.Lfunc_end1:
	.size	_RNvNtCsbopVci8uXUx_12floor_probes6floors3run, .Lfunc_end1-_RNvNtCsbopVci8uXUx_12floor_probes6floors3run
	.cfi_endproc

	.section	.text._RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,"ax",@progbits
	.p2align	2
	.type	_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,@function
_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes:
	.cfi_startproc
	sub	sp, sp, #48
	.cfi_def_cfa_offset 48
	str	x30, [sp, #16]
	stp	x20, x19, [sp, #32]
	.cfi_offset w19, -8
	.cfi_offset w20, -16
	.cfi_offset w30, -32
	ldr	x20, [x0]
	mov	x0, x1
	mov	x8, sp
	bl	_RNvMsa_NtCsfmnYhcBFRHw_4core3fmtNtB5_9Formatter10debug_list
	adrp	x19, .Lanon.e7b620783c514057e462a70c65c44a86.0
	add	x19, x19, :lo12:.Lanon.e7b620783c514057e462a70c65c44a86.0
	mov	x0, sp
	add	x1, sp, #24
	mov	x2, x19
	str	x20, [sp, #24]
	bl	_RNvMs6_NtNtCsfmnYhcBFRHw_4core3fmt8buildersNtB5_9DebugList5entry
	add	x8, x20, #8
	mov	x0, sp
	add	x1, sp, #24
	mov	x2, x19
	str	x8, [sp, #24]
	bl	_RNvMs6_NtNtCsfmnYhcBFRHw_4core3fmt8buildersNtB5_9DebugList5entry
	add	x8, x20, #16
	mov	x0, sp
	add	x1, sp, #24
	mov	x2, x19
	str	x8, [sp, #24]
	bl	_RNvMs6_NtNtCsfmnYhcBFRHw_4core3fmt8buildersNtB5_9DebugList5entry
	add	x8, x20, #24
	mov	x0, sp
	add	x1, sp, #24
	mov	x2, x19
	str	x8, [sp, #24]
	bl	_RNvMs6_NtNtCsfmnYhcBFRHw_4core3fmt8buildersNtB5_9DebugList5entry
	mov	x0, sp
	bl	_RNvMs6_NtNtCsfmnYhcBFRHw_4core3fmt8buildersNtB5_9DebugList6finish
	ldp	x20, x19, [sp, #32]
	ldr	x30, [sp, #16]
	add	sp, sp, #48
	.cfi_def_cfa_offset 0
	.cfi_restore w19
	.cfi_restore w20
	.cfi_restore w30
	ret
.Lfunc_end2:
	.size	_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes, .Lfunc_end2-_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.cfi_endproc

	.section	.text._RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,"ax",@progbits
	.p2align	2
	.type	_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,@function
_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes:
	.cfi_startproc
	ldr	w8, [x1, #16]
	ldr	x0, [x0]
	tbnz	w8, #25, .LBB3_3
	tbnz	w8, #26, .LBB3_4
	b	_RNvXsd_NtNtNtCsfmnYhcBFRHw_4core3fmt3num3impyNtB9_7Display3fmt
.LBB3_3:
	b	_RNvXsC_NtNtCsfmnYhcBFRHw_4core3fmt3numyNtB7_8LowerHex3fmt
.LBB3_4:
	b	_RNvXsE_NtNtCsfmnYhcBFRHw_4core3fmt3numyNtB7_8UpperHex3fmt
.Lfunc_end3:
	.size	_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes, .Lfunc_end3-_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.cfi_endproc

	.section	.text.floor_arg_wipe,"ax",@progbits
	.globl	floor_arg_wipe
	.p2align	2
	.type	floor_arg_wipe,@function
floor_arg_wipe:
	.cfi_startproc
	str	xzr, [x0]
	str	xzr, [x0, #8]
	str	xzr, [x0, #16]
	str	xzr, [x0, #24]
	ret
.Lfunc_end4:
	.size	floor_arg_wipe, .Lfunc_end4-floor_arg_wipe
	.cfi_endproc

	.section	.text.floor_overlap_wipe,"ax",@progbits
	.globl	floor_overlap_wipe
	.p2align	2
	.type	floor_overlap_wipe,@function
floor_overlap_wipe:
	.cfi_startproc
	str	xzr, [x0]
	str	xzr, [x0, #8]
	str	xzr, [x0]
	str	xzr, [x0, #8]
	ret
.Lfunc_end5:
	.size	floor_overlap_wipe, .Lfunc_end5-floor_overlap_wipe
	.cfi_endproc

	.section	.text.floor_overwrite_wipe,"ax",@progbits
	.globl	floor_overwrite_wipe
	.p2align	2
	.type	floor_overwrite_wipe,@function
floor_overwrite_wipe:
	.cfi_startproc
	mov	x8, #2459565876494606882
	str	xzr, [x0]
	eor	x8, x8, #0x7878787878787878
	str	xzr, [x0, #8]
	str	xzr, [x0, #16]
	str	xzr, [x0, #24]
	str	x8, [x0]
	ret
.Lfunc_end6:
	.size	floor_overwrite_wipe, .Lfunc_end6-floor_overwrite_wipe
	.cfi_endproc

	.section	.text.floor_page_short,"ax",@progbits
	.globl	floor_page_short
	.p2align	2
	.type	floor_page_short,@function
floor_page_short:
	.cfi_startproc
	mov	w1, wzr
	mov	w2, #2048
	b	memset
.Lfunc_end7:
	.size	floor_page_short, .Lfunc_end7-floor_page_short
	.cfi_endproc

	.section	.text.floor_page_wipe,"ax",@progbits
	.globl	floor_page_wipe
	.p2align	2
	.type	floor_page_wipe,@function
floor_page_wipe:
	.cfi_startproc
	mov	w1, wzr
	mov	w2, #4096
	b	memset
.Lfunc_end8:
	.size	floor_page_wipe, .Lfunc_end8-floor_page_wipe
	.cfi_endproc

	.section	.text.floor_repointed_stack,"ax",@progbits
	.globl	floor_repointed_stack
	.p2align	2
	.type	floor_repointed_stack,@function
floor_repointed_stack:
	.cfi_startproc
	add	x8, x0, #32
	//APP
	mov	x9, sp
	mov	sp, x8
	stp	xzr, xzr, [sp, #-16]!
	stp	xzr, xzr, [sp, #-16]!
	mov	sp, x9
	//NO_APP
	ret
.Lfunc_end9:
	.size	floor_repointed_stack, .Lfunc_end9-floor_repointed_stack
	.cfi_endproc

	.section	.text.floor_second_arg_wipe,"ax",@progbits
	.globl	floor_second_arg_wipe
	.p2align	2
	.type	floor_second_arg_wipe,@function
floor_second_arg_wipe:
	.cfi_startproc
	sub	sp, sp, #16
	.cfi_def_cfa_offset 16
	mov	w8, #1
	add	x9, sp, #8
	str	x8, [sp, #8]
	//APP
	//NO_APP
	ldr	x8, [sp, #8]
	str	x8, [x0]
	str	xzr, [x1]
	str	xzr, [x1, #8]
	str	xzr, [x1, #16]
	str	xzr, [x1, #24]
	add	sp, sp, #16
	.cfi_def_cfa_offset 0
	ret
.Lfunc_end10:
	.size	floor_second_arg_wipe, .Lfunc_end10-floor_second_arg_wipe
	.cfi_endproc

	.section	.text.floor_stack_wipe,"ax",@progbits
	.globl	floor_stack_wipe
	.p2align	2
	.type	floor_stack_wipe,@function
floor_stack_wipe:
	.cfi_startproc
	sub	sp, sp, #48
	.cfi_def_cfa_offset 48
	ldp	x8, x9, [x0]
	ldp	x10, x11, [x0, #16]
	str	xzr, [sp, #32]
	str	xzr, [sp, #24]
	add	x8, x9, x8
	str	xzr, [sp, #16]
	add	x9, x11, x10
	str	xzr, [sp, #8]
	add	x0, x9, x8
	add	sp, sp, #48
	.cfi_def_cfa_offset 0
	ret
.Lfunc_end11:
	.size	floor_stack_wipe, .Lfunc_end11-floor_stack_wipe
	.cfi_endproc

	.type	.Lanon.e7b620783c514057e462a70c65c44a86.0,@object
	.section	.rodata..Lanon.e7b620783c514057e462a70c65c44a86.0,"a",@progbits
	.p2align	3, 0x0
.Lanon.e7b620783c514057e462a70c65c44a86.0:
	.asciz	"\000\000\000\000\000\000\000\000\b\000\000\000\000\000\000\000\b\000\000\000\000\000\000"
	.xword	_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.size	.Lanon.e7b620783c514057e462a70c65c44a86.0, 32

	.type	.Lanon.e7b620783c514057e462a70c65c44a86.1,@object
	.section	.rodata..Lanon.e7b620783c514057e462a70c65c44a86.1,"a",@progbits
	.p2align	3, 0x0
.Lanon.e7b620783c514057e462a70c65c44a86.1:
	.asciz	"\000\000\000\000\000\000\000\000\b\000\000\000\000\000\000\000\b\000\000\000\000\000\000"
	.xword	_RNvXs1g_NtCsfmnYhcBFRHw_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.size	.Lanon.e7b620783c514057e462a70c65c44a86.1, 32

	.type	.Lanon.e7b620783c514057e462a70c65c44a86.2,@object
	.section	.rodata.cst32,"aM",@progbits,32
	.p2align	3, 0x0
.Lanon.e7b620783c514057e462a70c65c44a86.2:
	.zero	32
	.size	.Lanon.e7b620783c514057e462a70c65c44a86.2, 32

	.type	.Lanon.e7b620783c514057e462a70c65c44a86.3,@object
	.section	.rodata.str1.1,"aMS",@progbits,1
.Lanon.e7b620783c514057e462a70c65c44a86.3:
	.asciz	"floors.rs"
	.size	.Lanon.e7b620783c514057e462a70c65c44a86.3, 10

	.type	.Lanon.e7b620783c514057e462a70c65c44a86.4,@object
	.section	.rodata..Lanon.e7b620783c514057e462a70c65c44a86.4,"a",@progbits
	.p2align	3, 0x0
.Lanon.e7b620783c514057e462a70c65c44a86.4:
	.xword	.Lanon.e7b620783c514057e462a70c65c44a86.3
	.asciz	"\t\000\000\000\000\000\000\000\223\000\000\000\t\000\000"
	.size	.Lanon.e7b620783c514057e462a70c65c44a86.4, 24

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
