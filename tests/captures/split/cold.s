	.file	"cold.c"
	.text
	.section	.text.unlikely,"ax",@progbits
.LCOLDB0:
	.text
.LHOTB0:
	.p2align 4
	.globl	f
	.type	f, @function
f:
.LFB0:
	.cfi_startproc
	pushq	%rbp
	.cfi_def_cfa_offset 16
	.cfi_offset 6, -16
	movl	%edi, %ebp
	pushq	%rbx
	.cfi_def_cfa_offset 24
	.cfi_offset 3, -24
	movl	%esi, %ebx
	subq	$24, %rsp
	.cfi_def_cfa_offset 48
	call	g@PLT
	leal	(%rax,%rbx), %ecx
	cmpl	$1000, %ebx
	ja	.L3
.L2:
	addq	$24, %rsp
	.cfi_def_cfa_offset 24
	leal	(%rcx,%rcx,4), %eax
	popq	%rbx
	.cfi_def_cfa_offset 16
	popq	%rbp
	.cfi_def_cfa_offset 8
	ret
	.cfi_endproc
	.section	.text.unlikely
	.cfi_startproc
	.type	f.cold, @function
f.cold:
.LFSB0:
.L3:
	.cfi_def_cfa_offset 48
	.cfi_offset 3, -24
	.cfi_offset 6, -16
	movl	%ebp, %eax
	xorl	%edx, %edx
	movl	%ecx, 12(%rsp)
	divl	%ebx
	movl	%eax, %edi
	call	note@PLT
	movl	12(%rsp), %ecx
	addl	$3, %ecx
	movl	%ecx, %edi
	movl	%ecx, 12(%rsp)
	call	note@PLT
	movl	12(%rsp), %ecx
	jmp	.L2
	.cfi_endproc
.LFE0:
	.text
	.size	f, .-f
	.section	.text.unlikely
	.size	f.cold, .-f.cold
.LCOLDE0:
	.text
.LHOTE0:
	.ident	"GCC: (GNU) 16.2.1 20260810"
	.section	.note.GNU-stack,"",@progbits
