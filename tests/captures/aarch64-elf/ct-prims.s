	.file	"ct_prims.d77308749e758fb0-cgu.0"
	.section	.text._RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs,"ax",@progbits
	.globl	_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs
	.p2align	2
	.type	_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs,@function
_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs:
	.cfi_startproc
	str	xzr, [x0]
	str	xzr, [x0, #8]
	str	xzr, [x0, #16]
	str	xzr, [x0, #24]
	//MEMBARRIER
	ret
.Lfunc_end0:
	.size	_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs, .Lfunc_end0-_RNvCsiuPzwDd4vRc_8ct_prims10wipe_limbs
	.cfi_endproc

	.ident	"rustc version 1.100.1 (20ddd0171 2026-11-25)"
	.section	".note.GNU-stack","",@progbits
