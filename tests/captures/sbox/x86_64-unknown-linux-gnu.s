	.att_syntax
	.file	"sbox_probes.cda3d1ace73ea4f8-cgu.0"
	.section	.rodata.cst16,"aM",@progbits,16
	.p2align	4, 0x0
.LCPI0_0:
	.quad	90
	.quad	90
	.section	.text._RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run,"ax",@progbits
	.globl	_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run
	.prefalign	4, .Lfunc_end0, nop
	.type	_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run,@function
_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run:
	.cfi_startproc
	pushq	%rbx
	.cfi_def_cfa_offset 16
	subq	$128, %rsp
	.cfi_def_cfa_offset 144
	.cfi_offset %rbx, -16
	movb	$42, 15(%rsp)
	leaq	15(%rsp), %rax
	#APP
	#NO_APP
	movq	DEMO_SBOX@GOTPCREL(%rip), %rax
	movq	%rax, 32(%rsp)
	leaq	32(%rsp), %rax
	#APP
	#NO_APP
	movq	32(%rsp), %rsi
	movzbl	15(%rsp), %edi
	callq	*sbox_table_lookup@GOTPCREL(%rip)
	movb	%al, 16(%rsp)
	leaq	16(%rsp), %rax
	#APP
	#NO_APP
	movzbl	15(%rsp), %edi
	callq	*sbox_static_lookup@GOTPCREL(%rip)
	movb	%al, 32(%rsp)
	leaq	32(%rsp), %rax
	#APP
	#NO_APP
	movzbl	15(%rsp), %edi
	callq	*sbox_bitsliced@GOTPCREL(%rip)
	movb	%al, 32(%rsp)
	leaq	32(%rsp), %rax
	#APP
	#NO_APP
	movl	$1144201745, 28(%rsp)
	leaq	28(%rsp), %rsi
	#APP
	#NO_APP
	movb	$2, 32(%rsp)
	#APP
	#NO_APP
	movzbl	32(%rsp), %edi
	callq	*sbox_fixed_offsets@GOTPCREL(%rip)
	movb	%al, 32(%rsp)
	leaq	32(%rsp), %rbx
	#APP
	#NO_APP
	movaps	.LCPI0_0(%rip), %xmm0
	movups	%xmm0, 48(%rsp)
	movups	%xmm0, 32(%rsp)
	movups	%xmm0, 80(%rsp)
	movups	%xmm0, 64(%rsp)
	movups	%xmm0, 112(%rsp)
	movups	%xmm0, 96(%rsp)
	#APP
	#NO_APP
	movq	%rbx, %rdi
	callq	*range_split_wipe@GOTPCREL(%rip)
	movq	%rbx, 16(%rsp)
	leaq	16(%rsp), %rax
	#APP
	#NO_APP
	movq	%rbx, %rdi
	callq	*range_split_short@GOTPCREL(%rip)
	movq	%rbx, 16(%rsp)
	leaq	16(%rsp), %rax
	#APP
	#NO_APP
	addq	$128, %rsp
	.cfi_def_cfa_offset 16
	popq	%rbx
	.cfi_def_cfa_offset 8
	retq
.Lfunc_end0:
	.size	_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run, .Lfunc_end0-_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run
	.cfi_endproc

	.section	.text.range_split_short,"ax",@progbits
	.globl	range_split_short
	.prefalign	4, .Lfunc_end1, nop
	.type	range_split_short,@function
range_split_short:
	.cfi_startproc
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	movq	$0, 16(%rdi)
	movq	$0, 24(%rdi)
	movq	$0, 64(%rdi)
	movq	$0, 72(%rdi)
	movq	$0, 80(%rdi)
	retq
.Lfunc_end1:
	.size	range_split_short, .Lfunc_end1-range_split_short
	.cfi_endproc

	.section	.text.range_split_wipe,"ax",@progbits
	.globl	range_split_wipe
	.prefalign	4, .Lfunc_end2, nop
	.type	range_split_wipe,@function
range_split_wipe:
	.cfi_startproc
	movq	$0, (%rdi)
	movq	$0, 8(%rdi)
	movq	$0, 16(%rdi)
	movq	$0, 24(%rdi)
	movq	$0, 64(%rdi)
	movq	$0, 72(%rdi)
	movq	$0, 80(%rdi)
	movq	$0, 88(%rdi)
	retq
.Lfunc_end2:
	.size	range_split_wipe, .Lfunc_end2-range_split_wipe
	.cfi_endproc

	.section	.text.sbox_bitsliced,"ax",@progbits
	.globl	sbox_bitsliced
	.prefalign	4, .Lfunc_end3, nop
	.type	sbox_bitsliced,@function
sbox_bitsliced:
	.cfi_startproc
	movl	%edi, %eax
	rolb	%al
	movl	%edi, %ecx
	rolb	$2, %cl
	xorb	%al, %cl
	xorb	%dil, %cl
	movzbl	%cl, %eax
	leal	(%rax,%rax,8), %eax
	leal	(%rax,%rax,2), %ecx
	xorb	$99, %cl
	movl	%ecx, %eax
	rolb	$5, %al
	xorb	%cl, %al
	retq
.Lfunc_end3:
	.size	sbox_bitsliced, .Lfunc_end3-sbox_bitsliced
	.cfi_endproc

	.section	.text.sbox_fixed_offsets,"ax",@progbits
	.globl	sbox_fixed_offsets
	.prefalign	4, .Lfunc_end4, nop
	.type	sbox_fixed_offsets,@function
sbox_fixed_offsets:
	.cfi_startproc
	testb	%dil, %dil
	sete	-4(%rsp)
	leaq	-4(%rsp), %rax
	#APP
	#NO_APP
	xorl	%eax, %eax
	xorl	%ecx, %ecx
	subb	-4(%rsp), %cl
	cmpb	$1, %dil
	sete	-3(%rsp)
	leaq	-3(%rsp), %rdx
	#APP
	#NO_APP
	xorl	%edx, %edx
	subb	-3(%rsp), %dl
	cmpb	$2, %dil
	sete	-2(%rsp)
	leaq	-2(%rsp), %r8
	#APP
	#NO_APP
	xorl	%r8d, %r8d
	subb	-2(%rsp), %r8b
	cmpb	$3, %dil
	sete	-1(%rsp)
	leaq	-1(%rsp), %rdi
	#APP
	#NO_APP
	subb	-1(%rsp), %al
	andb	(%rsi), %cl
	andb	1(%rsi), %dl
	andb	2(%rsi), %r8b
	andb	3(%rsi), %al
	orb	%cl, %dl
	orb	%r8b, %al
	orb	%dl, %al
	retq
.Lfunc_end4:
	.size	sbox_fixed_offsets, .Lfunc_end4-sbox_fixed_offsets
	.cfi_endproc

	.section	.text.sbox_static_lookup,"ax",@progbits
	.globl	sbox_static_lookup
	.prefalign	4, .Lfunc_end5, nop
	.type	sbox_static_lookup,@function
sbox_static_lookup:
	.cfi_startproc
	movzbl	%dil, %eax
	movq	DEMO_SBOX@GOTPCREL(%rip), %rcx
	movzbl	(%rcx,%rax), %eax
	retq
.Lfunc_end5:
	.size	sbox_static_lookup, .Lfunc_end5-sbox_static_lookup
	.cfi_endproc

	.section	.text.sbox_table_lookup,"ax",@progbits
	.globl	sbox_table_lookup
	.prefalign	4, .Lfunc_end6, nop
	.type	sbox_table_lookup,@function
sbox_table_lookup:
	.cfi_startproc
	movzbl	%dil, %eax
	movzbl	(%rsi,%rax), %eax
	retq
.Lfunc_end6:
	.size	sbox_table_lookup, .Lfunc_end6-sbox_table_lookup
	.cfi_endproc

	.type	DEMO_SBOX,@object
	.section	.rodata.DEMO_SBOX,"a",@progbits
	.globl	DEMO_SBOX
DEMO_SBOX:
	.ascii	"cpE*/\314\361\346\373\330=\022GTi\216S \025\372\337\374\201\266+\b\rbw\204\271\336\002\021\344\313\216\255PG\032y\\\263\246\265\310\357\362\301\264\233\276]`\027J\251\254\203\326\345\030?\241\262\207hm\0163$\271\232\377\320\005\026+L\221bW8\035>\303\364\351\312\317 5F{\234@S&\t\314\357\222\205\330;\036qdw\212\2550\003\366\331\374\237\242U\bknA\224\247\332\375\347\364\301\256\253Hub\177\\\271\226\303\320\355\n\327\244\221~[x\0052\257\214\211\346\363\000=Z\206\225`O\n)\324\303\236\375\3307\"1LkvE0\037:\331\344\223\316-(\007Ra\234\273%6\003\354\351\212\267\240=\036{T\201\222\257\310\025\346\323\274\231\272GpmNK\244\261\302\377\030\304\327\242\215Hk\026\001\\\277\232\365\340\363\016)\264\207r]x\033&\321\214\357\352\305\020#^y"
	.size	DEMO_SBOX, 256

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
