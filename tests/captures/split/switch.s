	.file	"switch.c"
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
	subq	$24, %rsp
	.cfi_def_cfa_offset 32
	cmpl	$5, %edi
	ja	.L10
	movl	%edi, %ecx
	leaq	.L4(%rip), %rdi
	movl	%edx, %r8d
	movslq	(%rdi,%rcx,4), %rax
	addq	%rdi, %rax
	jmp	*%rax
	.section	.rodata
	.align 4
	.align 4
.L4:
	.long	.L9-.L4
	.long	.L8-.L4
	.long	.L7-.L4
	.long	.L6-.L4
	.long	.L5-.L4
	.long	.L3-.L4
	.text
	.p2align 4,,10
	.p2align 3
.L5:
	movl	%esi, %edi
	call	l@PLT
	xorl	$9, %eax
.L1:
	addq	$24, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L3:
	.cfi_restore_state
	movl	%esi, %edi
	movl	%edx, 12(%rsp)
	call	m@PLT
	addl	12(%rsp), %eax
	addq	$24, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	ret
	.p2align 4,,10
	.p2align 3
.L9:
	.cfi_restore_state
	movl	%esi, %edi
	call	g@PLT
	addq	$24, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	addl	$1, %eax
	ret
	.p2align 4,,10
	.p2align 3
.L8:
	.cfi_restore_state
	movl	%esi, %eax
	xorl	%edx, %edx
	addq	$24, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	divl	%r8d
	ret
	.p2align 4,,10
	.p2align 3
.L7:
	.cfi_restore_state
	movl	%esi, %edi
	call	h@PLT
	addq	$24, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	leal	(%rax,%rax,2), %eax
	ret
	.p2align 4,,10
	.p2align 3
.L6:
	.cfi_restore_state
	movl	%esi, %edi
	call	k@PLT
	addq	$24, %rsp
	.cfi_def_cfa_offset 8
	subl	$7, %eax
	ret
	.cfi_endproc
	.section	.text.unlikely
	.cfi_startproc
	.type	f.cold, @function
f.cold:
.LFSB0:
.L10:
	.cfi_def_cfa_offset 32
	xorl	%eax, %eax
	jmp	.L1
	.cfi_endproc
.LFE0:
	.text
	.size	f, .-f
	.section	.text.unlikely
	.size	f.cold, .-f.cold
.LCOLDE0:
	.text
.LHOTE0:
	.p2align 4
	.globl	c
	.type	c, @function
c:
.LFB1:
	.cfi_startproc
	cmpl	$1000, %esi
	ja	.L18
	leal	(%rsi,%rdi), %eax
	ret
	.p2align 4,,10
	.p2align 3
.L18:
	movl	%edi, %eax
	xorl	%edx, %edx
	subq	$8, %rsp
	.cfi_def_cfa_offset 16
	divl	%esi
	movl	%eax, %edi
	call	g@PLT
	call	die@PLT
	.cfi_endproc
.LFE1:
	.size	c, .-c
	.ident	"GCC: (GNU) 16.2.1 20260810"
	.section	.note.GNU-stack,"",@progbits
