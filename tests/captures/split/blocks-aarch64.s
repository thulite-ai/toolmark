	.file	"blocks.ll"
	.section	.text.f,"ax",@progbits
	.globl	f                               // -- Begin function f
	.p2align	2
	.type	f,@function
f:                                      // @f
	.cfi_startproc
// %bb.0:                               // %entry
	str	x30, [sp, #-32]!                // 8-byte Folded Spill
	stp	x20, x19, [sp, #16]             // 16-byte Folded Spill
	.cfi_def_cfa_offset 32
	.cfi_offset w19, -8
	.cfi_offset w20, -16
	.cfi_offset w30, -32
	mov	w19, w1
	cmp	w1, #1001
	mov	w20, w0
	b.hs	.LBB0_3
// %bb.7:                               // %entry
	b	f.__part.2
.LBB0_3:                                // %entry
	b	f.__part.1
.LBB_END0_3:
	.cfi_endproc
	.section	.text.f,"ax",@progbits,unique,1
f.__part.1:                             // %cold
	.cfi_startproc
	.cfi_def_cfa_offset 32
	.cfi_offset w19, -8
	.cfi_offset w20, -16
	.cfi_offset w30, -32
	udiv	w20, w20, w19
	mov	w0, w20
	bl	note
// %bb.5:                               // %cold
	b	f.__part.2
.LBB_END0_5:
	.size	f.__part.1, .LBB_END0_5-f.__part.1
	.cfi_endproc
	.section	.text.f,"ax",@progbits,unique,2
f.__part.2:                             // %out
	.cfi_startproc
	.cfi_def_cfa_offset 32
	.cfi_offset w19, -8
	.cfi_offset w20, -16
	.cfi_offset w30, -32
	add	w0, w20, w19
	ldp	x20, x19, [sp, #16]             // 16-byte Folded Reload
	ldr	x30, [sp], #32                  // 8-byte Folded Reload
	ret
.LBB_END0_2:
	.size	f.__part.2, .LBB_END0_2-f.__part.2
	.cfi_endproc
	.section	.text.f,"ax",@progbits
.Lfunc_end0:
	.size	f, .Lfunc_end0-f
                                        // -- End function
	.section	".note.GNU-stack","",@progbits
