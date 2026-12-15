	.att_syntax
	.file	"floor_probes.84b60b12e55a6e6f-cgu.0"
	.section	.text.unlikely._RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes,"ax",@progbits
	.globl	_RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes
	.type	_RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes,@function
_RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes:
	.cfi_startproc
	subq	$24, %rsp
	.cfi_def_cfa_offset 32
	movq	%r9, %rax
	movq	%r8, %r10
	movq	%rcx, %r9
	leaq	8(%rsp), %r8
	movq	%rsi, (%r8)
	leaq	16(%rsp), %rcx
	movq	%rdx, (%rcx)
	leaq	.Lanon.b0d7a8fc5131431c45a648941a38392d.1(%rip), %rdx
	movq	%r8, %rsi
	movq	%rdx, %r8
	pushq	%rax
	.cfi_adjust_cfa_offset 8
	pushq	%r10
	.cfi_adjust_cfa_offset 8
	callq	*_RNvNtCsiNekjdl96nZ_4core9panicking19assert_failed_inner@GOTPCREL(%rip)
.Lfunc_end0:
	.size	_RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes, .Lfunc_end0-_RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes
	.cfi_endproc

	.section	.rodata.cst16,"aM",@progbits,16
	.p2align	4, 0x0
.LCPI1_0:
	.quad	1
	.quad	1
.LCPI1_1:
	.quad	2
	.quad	2
.LCPI1_2:
	.zero	16,90
	.section	.text._RNvNtCsbopVci8uXUx_12floor_probes6floors3run,"ax",@progbits
	.globl	_RNvNtCsbopVci8uXUx_12floor_probes6floors3run
	.prefalign	4, .Lfunc_end1, nop
	.type	_RNvNtCsbopVci8uXUx_12floor_probes6floors3run,@function
_RNvNtCsbopVci8uXUx_12floor_probes6floors3run:
	.cfi_startproc
	pushq	%rbp
	.cfi_def_cfa_offset 16
	pushq	%r15
	.cfi_def_cfa_offset 24
	pushq	%r14
	.cfi_def_cfa_offset 32
	pushq	%rbx
	.cfi_def_cfa_offset 40
	subq	$4096, %rsp
	.cfi_adjust_cfa_offset 4096
	movq	$0, (%rsp)
	subq	$88, %rsp
	.cfi_def_cfa_offset 4224
	.cfi_offset %rbx, -40
	.cfi_offset %r14, -32
	.cfi_offset %r15, -24
	.cfi_offset %rbp, -16
	movl	%edi, %ebp
	movaps	.LCPI1_0(%rip), %xmm0
	movaps	%xmm0, 64(%rsp)
	movaps	%xmm0, 48(%rsp)
	leaq	48(%rsp), %rbx
	#APP
	#NO_APP
	movdqa	.LCPI1_1(%rip), %xmm0
	movdqa	%xmm0, 32(%rsp)
	movdqa	%xmm0, 16(%rsp)
	leaq	16(%rsp), %r14
	#APP
	#NO_APP
	movq	%rbx, %rdi
	callq	*floor_arg_wipe@GOTPCREL(%rip)
	movq	%rbx, %rdi
	movq	%r14, %rsi
	callq	*floor_second_arg_wipe@GOTPCREL(%rip)
	movq	%rbx, %rdi
	callq	*floor_stack_wipe@GOTPCREL(%rip)
	movq	%rax, 88(%rsp)
	leaq	88(%rsp), %r15
	#APP
	#NO_APP
	movq	%rbx, %rdi
	callq	*floor_overlap_wipe@GOTPCREL(%rip)
	movq	%rbx, %rdi
	callq	*floor_overwrite_wipe@GOTPCREL(%rip)
	movl	$4096, %edx
	movq	%r15, %rdi
	movl	$1, %esi
	callq	*memset@GOTPCREL(%rip)
	#APP
	#NO_APP
	movq	%r15, %rdi
	callq	*floor_page_wipe@GOTPCREL(%rip)
	movq	%r15, %rdi
	callq	*floor_page_short@GOTPCREL(%rip)
	movq	%r15, (%rsp)
	movq	%rsp, %rax
	#APP
	#NO_APP
	testl	%ebp, %ebp
	je	.LBB1_2
	movaps	.LCPI1_2(%rip), %xmm0
	movaps	%xmm0, 32(%rsp)
	movaps	%xmm0, 16(%rsp)
	movq	%r14, (%rsp)
	#APP
	#NO_APP
	movq	(%rsp), %rdi
	callq	*floor_repointed_stack@GOTPCREL(%rip)
	movdqa	16(%rsp), %xmm0
	por	32(%rsp), %xmm0
	pxor	%xmm1, %xmm1
	pcmpeqd	%xmm0, %xmm1
	movmskps	%xmm1, %eax
	xorl	$15, %eax
	jne	.LBB1_3
.LBB1_2:
	movq	%rbx, (%rsp)
	movq	%r14, 8(%rsp)
	movq	%rsp, %rax
	#APP
	#NO_APP
	addq	$4184, %rsp
	.cfi_def_cfa_offset 40
	popq	%rbx
	.cfi_def_cfa_offset 32
	popq	%r14
	.cfi_def_cfa_offset 24
	popq	%r15
	.cfi_def_cfa_offset 16
	popq	%rbp
	.cfi_def_cfa_offset 8
	retq
.LBB1_3:
	.cfi_def_cfa_offset 4224
	leaq	.Lanon.b0d7a8fc5131431c45a648941a38392d.2(%rip), %rdx
	leaq	.Lanon.b0d7a8fc5131431c45a648941a38392d.4(%rip), %r9
	leaq	16(%rsp), %rsi
	xorl	%edi, %edi
	xorl	%ecx, %ecx
	callq	*_RINvNtCsiNekjdl96nZ_4core9panicking13assert_failedAyj4_BM_ECsbopVci8uXUx_12floor_probes@GOTPCREL(%rip)
.Lfunc_end1:
	.size	_RNvNtCsbopVci8uXUx_12floor_probes6floors3run, .Lfunc_end1-_RNvNtCsbopVci8uXUx_12floor_probes6floors3run
	.cfi_endproc

	.section	.text._RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,"ax",@progbits
	.prefalign	4, .Lfunc_end2, nop
	.type	_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,@function
_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes:
	.cfi_startproc
	pushq	%r15
	.cfi_def_cfa_offset 16
	pushq	%r14
	.cfi_def_cfa_offset 24
	pushq	%r13
	.cfi_def_cfa_offset 32
	pushq	%r12
	.cfi_def_cfa_offset 40
	pushq	%rbx
	.cfi_def_cfa_offset 48
	subq	$32, %rsp
	.cfi_def_cfa_offset 80
	.cfi_offset %rbx, -48
	.cfi_offset %r12, -40
	.cfi_offset %r13, -32
	.cfi_offset %r14, -24
	.cfi_offset %r15, -16
	movq	(%rdi), %r12
	leaq	16(%rsp), %rbx
	movq	%rbx, %rdi
	callq	*_RNvMsa_NtCsiNekjdl96nZ_4core3fmtNtB5_9Formatter10debug_list@GOTPCREL(%rip)
	movq	%r12, 8(%rsp)
	leaq	.Lanon.b0d7a8fc5131431c45a648941a38392d.0(%rip), %r14
	movq	_RNvMs6_NtNtCsiNekjdl96nZ_4core3fmt8buildersNtB5_9DebugList5entry@GOTPCREL(%rip), %r13
	leaq	8(%rsp), %r15
	movq	%rbx, %rdi
	movq	%r15, %rsi
	movq	%r14, %rdx
	callq	*%r13
	leaq	8(%r12), %rax
	movq	%rax, 8(%rsp)
	movq	%rbx, %rdi
	movq	%r15, %rsi
	movq	%r14, %rdx
	callq	*%r13
	leaq	16(%r12), %rax
	movq	%rax, 8(%rsp)
	movq	%rbx, %rdi
	movq	%r15, %rsi
	movq	%r14, %rdx
	callq	*%r13
	addq	$24, %r12
	movq	%r12, 8(%rsp)
	movq	%rbx, %rdi
	movq	%r15, %rsi
	movq	%r14, %rdx
	callq	*%r13
	movq	%rbx, %rdi
	callq	*_RNvMs6_NtNtCsiNekjdl96nZ_4core3fmt8buildersNtB5_9DebugList6finish@GOTPCREL(%rip)
	addq	$32, %rsp
	.cfi_def_cfa_offset 48
	popq	%rbx
	.cfi_def_cfa_offset 40
	popq	%r12
	.cfi_def_cfa_offset 32
	popq	%r13
	.cfi_def_cfa_offset 24
	popq	%r14
	.cfi_def_cfa_offset 16
	popq	%r15
	.cfi_def_cfa_offset 8
	retq
.Lfunc_end2:
	.size	_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes, .Lfunc_end2-_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.cfi_endproc

	.section	.text._RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,"ax",@progbits
	.prefalign	4, .Lfunc_end3, nop
	.type	_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes,@function
_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes:
	.cfi_startproc
	movq	(%rdi), %rdi
	movl	16(%rsi), %eax
	testl	$33554432, %eax
	jne	.LBB3_3
	testl	$67108864, %eax
	jne	.LBB3_2
	jmpq	*_RNvXsd_NtNtNtCsiNekjdl96nZ_4core3fmt3num3impyNtB9_7Display3fmt@GOTPCREL(%rip)
.LBB3_3:
	jmpq	*_RNvXsC_NtNtCsiNekjdl96nZ_4core3fmt3numyNtB7_8LowerHex3fmt@GOTPCREL(%rip)
.LBB3_2:
	jmpq	*_RNvXsE_NtNtCsiNekjdl96nZ_4core3fmt3numyNtB7_8UpperHex3fmt@GOTPCREL(%rip)
.Lfunc_end3:
	.size	_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes, .Lfunc_end3-_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.cfi_endproc

	.section	.text.floor_arg_wipe,"ax",@progbits
	.globl	floor_arg_wipe
	.prefalign	4, .Lfunc_end4, nop
	.type	floor_arg_wipe,@function
floor_arg_wipe:
	.cfi_startproc
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	movq	$0, 16(%rdi)
	movq	$0, 24(%rdi)
	retq
.Lfunc_end4:
	.size	floor_arg_wipe, .Lfunc_end4-floor_arg_wipe
	.cfi_endproc

	.section	.text.floor_overlap_wipe,"ax",@progbits
	.globl	floor_overlap_wipe
	.prefalign	4, .Lfunc_end5, nop
	.type	floor_overlap_wipe,@function
floor_overlap_wipe:
	.cfi_startproc
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	retq
.Lfunc_end5:
	.size	floor_overlap_wipe, .Lfunc_end5-floor_overlap_wipe
	.cfi_endproc

	.section	.text.floor_overwrite_wipe,"ax",@progbits
	.globl	floor_overwrite_wipe
	.prefalign	4, .Lfunc_end6, nop
	.type	floor_overwrite_wipe,@function
floor_overwrite_wipe:
	.cfi_startproc
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	movq	$0, 16(%rdi)
	movq	$0, 24(%rdi)
	movabsq	$6510615555426900570, %rax
	movq	%rax, (%rdi)
	retq
.Lfunc_end6:
	.size	floor_overwrite_wipe, .Lfunc_end6-floor_overwrite_wipe
	.cfi_endproc

	.section	.text.floor_page_short,"ax",@progbits
	.globl	floor_page_short
	.prefalign	4, .Lfunc_end7, nop
	.type	floor_page_short,@function
floor_page_short:
	.cfi_startproc
	movl	$2048, %edx
	xorl	%esi, %esi
	jmpq	*memset@GOTPCREL(%rip)
.Lfunc_end7:
	.size	floor_page_short, .Lfunc_end7-floor_page_short
	.cfi_endproc

	.section	.text.floor_page_wipe,"ax",@progbits
	.globl	floor_page_wipe
	.prefalign	4, .Lfunc_end8, nop
	.type	floor_page_wipe,@function
floor_page_wipe:
	.cfi_startproc
	movl	$4096, %edx
	xorl	%esi, %esi
	jmpq	*memset@GOTPCREL(%rip)
.Lfunc_end8:
	.size	floor_page_wipe, .Lfunc_end8-floor_page_wipe
	.cfi_endproc

	.section	.text.floor_repointed_stack,"ax",@progbits
	.globl	floor_repointed_stack
	.prefalign	4, .Lfunc_end9, nop
	.type	floor_repointed_stack,@function
floor_repointed_stack:
	.cfi_startproc
	pushq	%rax
	.cfi_def_cfa_offset 16
	addq	$32, %rdi
	#APP
	movq	%rsp, %rax
	movq	%rdi, %rsp
	pushq	$0
	pushq	$0
	pushq	$0
	pushq	$0
	movq	%rax, %rsp
	#NO_APP
	popq	%rax
	.cfi_def_cfa_offset 8
	retq
.Lfunc_end9:
	.size	floor_repointed_stack, .Lfunc_end9-floor_repointed_stack
	.cfi_endproc

	.section	.text.floor_second_arg_wipe,"ax",@progbits
	.globl	floor_second_arg_wipe
	.prefalign	4, .Lfunc_end10, nop
	.type	floor_second_arg_wipe,@function
floor_second_arg_wipe:
	.cfi_startproc
	movq	$1, -8(%rsp)
	leaq	-8(%rsp), %rax
	#APP
	#NO_APP
	movq	-8(%rsp), %rax
	movq	%rax, (%rdi)
	movq	$0, (%rsi)
	movq	$0, 8(%rsi)
	movq	$0, 16(%rsi)
	movq	$0, 24(%rsi)
	retq
.Lfunc_end10:
	.size	floor_second_arg_wipe, .Lfunc_end10-floor_second_arg_wipe
	.cfi_endproc

	.section	.text.floor_stack_wipe,"ax",@progbits
	.globl	floor_stack_wipe
	.prefalign	4, .Lfunc_end11, nop
	.type	floor_stack_wipe,@function
floor_stack_wipe:
	.cfi_startproc
	movdqa	(%rdi), %xmm0
	paddq	16(%rdi), %xmm0
	movq	$0, -24(%rsp)
	movq	$0, -8(%rsp)
	movq	$0, -40(%rsp)
	movq	$0, -16(%rsp)
	pshufd	$238, %xmm0, %xmm1
	paddq	%xmm0, %xmm1
	movq	%xmm1, %rax
	retq
.Lfunc_end11:
	.size	floor_stack_wipe, .Lfunc_end11-floor_stack_wipe
	.cfi_endproc

	.type	.Lanon.b0d7a8fc5131431c45a648941a38392d.0,@object
	.section	.data.rel.ro..Lanon.b0d7a8fc5131431c45a648941a38392d.0,"aw",@progbits
	.p2align	3, 0x0
.Lanon.b0d7a8fc5131431c45a648941a38392d.0:
	.asciz	"\000\000\000\000\000\000\000\000\b\000\000\000\000\000\000\000\b\000\000\000\000\000\000"
	.quad	_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRyNtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.size	.Lanon.b0d7a8fc5131431c45a648941a38392d.0, 32

	.type	.Lanon.b0d7a8fc5131431c45a648941a38392d.1,@object
	.section	.data.rel.ro..Lanon.b0d7a8fc5131431c45a648941a38392d.1,"aw",@progbits
	.p2align	3, 0x0
.Lanon.b0d7a8fc5131431c45a648941a38392d.1:
	.asciz	"\000\000\000\000\000\000\000\000\b\000\000\000\000\000\000\000\b\000\000\000\000\000\000"
	.quad	_RNvXs1g_NtCsiNekjdl96nZ_4core3fmtRAyj4_NtB6_5Debug3fmtCsbopVci8uXUx_12floor_probes
	.size	.Lanon.b0d7a8fc5131431c45a648941a38392d.1, 32

	.type	.Lanon.b0d7a8fc5131431c45a648941a38392d.2,@object
	.section	.rodata.cst32,"aM",@progbits,32
	.p2align	3, 0x0
.Lanon.b0d7a8fc5131431c45a648941a38392d.2:
	.zero	32
	.size	.Lanon.b0d7a8fc5131431c45a648941a38392d.2, 32

	.type	.Lanon.b0d7a8fc5131431c45a648941a38392d.3,@object
	.section	.rodata.str1.1,"aMS",@progbits,1
.Lanon.b0d7a8fc5131431c45a648941a38392d.3:
	.asciz	"floors.rs"
	.size	.Lanon.b0d7a8fc5131431c45a648941a38392d.3, 10

	.type	.Lanon.b0d7a8fc5131431c45a648941a38392d.4,@object
	.section	.data.rel.ro..Lanon.b0d7a8fc5131431c45a648941a38392d.4,"aw",@progbits
	.p2align	3, 0x0
.Lanon.b0d7a8fc5131431c45a648941a38392d.4:
	.quad	.Lanon.b0d7a8fc5131431c45a648941a38392d.3
	.asciz	"\t\000\000\000\000\000\000\000\223\000\000\000\t\000\000"
	.size	.Lanon.b0d7a8fc5131431c45a648941a38392d.4, 24

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
