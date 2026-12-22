	.att_syntax
	.file	"blocks.ll"
	.section	.text.f,"ax",@progbits
	.globl	f                               # -- Begin function f
	.prefalign	4, .Lfunc_end0, nop
	.type	f,@function
f:                                      # @f
	.cfi_startproc
# %bb.0:                                # %entry
	pushq	%rbp
	.cfi_def_cfa_offset 16
	pushq	%rbx
	.cfi_def_cfa_offset 24
	pushq	%rax
	.cfi_def_cfa_offset 32
	.cfi_offset %rbx, -24
	.cfi_offset %rbp, -16
	movl	%esi, %ebx
	movl	%edi, %eax
	cmpl	$1001, %esi                     # imm = 0x3E9
	jb	f.__part.2
	jmp	f.__part.1
.LBB_END0_0:
	.cfi_endproc
	.section	.text.f,"ax",@progbits,unique,1
f.__part.1:                             # %cold
	.cfi_startproc
	.cfi_def_cfa %rsp, 32
	.cfi_offset %rbx, -24
	.cfi_offset %rbp, -16
	xorl	%edx, %edx
	divl	%ebx
	movl	%eax, %ebp
	movl	%eax, %edi
	callq	note@PLT
	movl	%ebp, %eax
	jmp	f.__part.2
.LBB_END0_1:
	.size	f.__part.1, .LBB_END0_1-f.__part.1
	.cfi_endproc
	.section	.text.f,"ax",@progbits,unique,2
f.__part.2:                             # %out
	.cfi_startproc
	.cfi_def_cfa %rsp, 32
	.cfi_offset %rbx, -24
	.cfi_offset %rbp, -16
	addl	%ebx, %eax
	addq	$8, %rsp
	.cfi_def_cfa_offset 24
	popq	%rbx
	.cfi_def_cfa_offset 16
	popq	%rbp
	.cfi_def_cfa_offset 8
	retq
.LBB_END0_2:
	.size	f.__part.2, .LBB_END0_2-f.__part.2
	.cfi_endproc
	.section	.text.f,"ax",@progbits
.Lfunc_end0:
	.size	f, .Lfunc_end0-f
                                        # -- End function
	.section	".note.GNU-stack","",@progbits
