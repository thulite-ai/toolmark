	.file	"sbox_probes.cda3d1ace73ea4f8-cgu.0"
	.section	.text._RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run,"ax",@progbits
	.globl	_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run
	.p2align	2
	.type	_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run,@function
_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run:
	.cfi_startproc
	sub	sp, sp, #128
	.cfi_def_cfa_offset 128
	stp	x30, x19, [sp, #112]
	.cfi_offset w19, -8
	.cfi_offset w30, -16
	mov	w8, #42
	adrp	x9, DEMO_SBOX
	add	x9, x9, :lo12:DEMO_SBOX
	strb	w8, [sp]
	mov	x8, sp
	//APP
	//NO_APP
	str	x9, [sp, #8]
	add	x8, sp, #8
	//APP
	//NO_APP
	ldr	x1, [sp, #8]
	ldrb	w0, [sp]
	bl	sbox_table_lookup
	strb	w0, [sp, #104]
	add	x8, sp, #104
	//APP
	//NO_APP
	ldrb	w0, [sp]
	bl	sbox_static_lookup
	strb	w0, [sp, #8]
	add	x8, sp, #8
	//APP
	//NO_APP
	ldrb	w0, [sp]
	bl	sbox_bitsliced
	mov	w9, #8721
	strb	w0, [sp, #8]
	add	x8, sp, #8
	movk	w9, #17459, lsl #16
	//APP
	//NO_APP
	add	x8, sp, #4
	str	w9, [sp, #4]
	mov	w9, #2
	add	x1, sp, #4
	//APP
	//NO_APP
	strb	w9, [sp, #8]
	add	x8, sp, #8
	//APP
	//NO_APP
	ldrb	w0, [sp, #8]
	bl	sbox_fixed_offsets
	strb	w0, [sp, #8]
	mov	w8, #90
	add	x19, sp, #8
	//APP
	//NO_APP
	stp	x8, x8, [sp, #8]
	add	x0, sp, #8
	stp	x8, x8, [sp, #24]
	stp	x8, x8, [sp, #40]
	stp	x8, x8, [sp, #56]
	stp	x8, x8, [sp, #72]
	stp	x8, x8, [sp, #88]
	//APP
	//NO_APP
	bl	range_split_wipe
	str	x19, [sp, #104]
	add	x8, sp, #104
	add	x0, sp, #8
	//APP
	//NO_APP
	bl	range_split_short
	str	x19, [sp, #104]
	add	x8, sp, #104
	//APP
	//NO_APP
	ldp	x30, x19, [sp, #112]
	add	sp, sp, #128
	.cfi_def_cfa_offset 0
	.cfi_restore w19
	.cfi_restore w30
	ret
.Lfunc_end0:
	.size	_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run, .Lfunc_end0-_RNvNtCshECdFqiVLqm_11sbox_probes4sbox3run
	.cfi_endproc

	.section	.text.range_split_short,"ax",@progbits
	.globl	range_split_short
	.p2align	2
	.type	range_split_short,@function
range_split_short:
	.cfi_startproc
	str	xzr, [x0]
	str	xzr, [x0, #8]
	str	xzr, [x0, #16]
	str	xzr, [x0, #24]
	str	xzr, [x0, #64]
	str	xzr, [x0, #72]
	str	xzr, [x0, #80]
	ret
.Lfunc_end1:
	.size	range_split_short, .Lfunc_end1-range_split_short
	.cfi_endproc

	.section	.text.range_split_wipe,"ax",@progbits
	.globl	range_split_wipe
	.p2align	2
	.type	range_split_wipe,@function
range_split_wipe:
	.cfi_startproc
	str	xzr, [x0]
	str	xzr, [x0, #8]
	str	xzr, [x0, #16]
	str	xzr, [x0, #24]
	str	xzr, [x0, #64]
	str	xzr, [x0, #72]
	str	xzr, [x0, #80]
	str	xzr, [x0, #88]
	ret
.Lfunc_end2:
	.size	range_split_wipe, .Lfunc_end2-range_split_wipe
	.cfi_endproc

	.section	.text.sbox_bitsliced,"ax",@progbits
	.globl	sbox_bitsliced
	.p2align	2
	.type	sbox_bitsliced,@function
sbox_bitsliced:
	.cfi_startproc
	ubfx	w9, w0, #7, #1
	ubfx	w10, w0, #6, #2
	mov	w8, #27
	orr	w9, w9, w0, lsl #1
	orr	w10, w10, w0, lsl #2
	eor	w9, w10, w9
	eor	w9, w9, w0
	mul	w8, w9, w8
	mov	w9, #99
	eor	w8, w8, w9
	ubfx	w9, w8, #3, #5
	orr	w9, w9, w8, lsl #5
	eor	w0, w9, w8
	ret
.Lfunc_end3:
	.size	sbox_bitsliced, .Lfunc_end3-sbox_bitsliced
	.cfi_endproc

	.section	.text.sbox_fixed_offsets,"ax",@progbits
	.globl	sbox_fixed_offsets
	.p2align	2
	.type	sbox_fixed_offsets,@function
sbox_fixed_offsets:
	.cfi_startproc
	sub	sp, sp, #16
	.cfi_def_cfa_offset 16
	ands	w10, w0, #0xff
	mov	x8, sp
	add	x9, sp, #4
	cset	w12, eq
	cmp	w10, #1
	add	x11, sp, #8
	strb	w12, [sp]
	cset	w12, eq
	cmp	w10, #2
	//APP
	//NO_APP
	strb	w12, [sp, #4]
	cset	w8, eq
	cmp	w10, #3
	ldrb	w10, [sp]
	//APP
	//NO_APP
	strb	w8, [sp, #8]
	cset	w8, eq
	ldrb	w9, [sp, #4]
	//APP
	//NO_APP
	strb	w8, [sp, #12]
	add	x8, sp, #12
	ldrb	w11, [sp, #8]
	//APP
	//NO_APP
	neg	w10, w10
	ldrb	w8, [x1]
	ldrb	w12, [sp, #12]
	ldrb	w13, [x1, #1]
	ldrb	w14, [x1, #3]
	neg	w9, w9
	neg	w11, w11
	and	w8, w8, w10
	ldrb	w10, [x1, #2]
	neg	w12, w12
	and	w9, w13, w9
	and	w10, w10, w11
	and	w11, w14, w12
	orr	w8, w9, w8
	orr	w9, w10, w11
	orr	w0, w8, w9
	add	sp, sp, #16
	.cfi_def_cfa_offset 0
	ret
.Lfunc_end4:
	.size	sbox_fixed_offsets, .Lfunc_end4-sbox_fixed_offsets
	.cfi_endproc

	.section	.text.sbox_static_lookup,"ax",@progbits
	.globl	sbox_static_lookup
	.p2align	2
	.type	sbox_static_lookup,@function
sbox_static_lookup:
	.cfi_startproc
	and	x8, x0, #0xff
	adrp	x9, DEMO_SBOX
	add	x9, x9, :lo12:DEMO_SBOX
	ldrb	w0, [x9, x8]
	ret
.Lfunc_end5:
	.size	sbox_static_lookup, .Lfunc_end5-sbox_static_lookup
	.cfi_endproc

	.section	.text.sbox_table_lookup,"ax",@progbits
	.globl	sbox_table_lookup
	.p2align	2
	.type	sbox_table_lookup,@function
sbox_table_lookup:
	.cfi_startproc
	and	x8, x0, #0xff
	ldrb	w0, [x1, x8]
	ret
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
