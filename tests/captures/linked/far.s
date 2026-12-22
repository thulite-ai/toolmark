// A call to a function further away than one instruction reaches. LLD sends it
// through a few instructions of its own, `__AArch64ADRPThunk_g` in a shared
// library and `__AArch64AbsLongThunk_g` in a program with fixed addresses.
//
//   llc -filetype=obj -mtriple=aarch64-unknown-linux-gnu    (as module assembly)
//   ld.lld -T far.ld -shared far.o -o far-aarch64.so
//   ld.lld -T far.ld --defsym=memcmp=0x20020000 -e f far.o -o far-aarch64

	.section .text.near,"ax",@progbits
	.globl f
	.type f,@function
f:
	stp x29, x30, [sp, #-16]!
	bl g
	bl memcmp
	ldp x29, x30, [sp], #16
	ret
	.size f, .-f

	.section .text.far,"ax",@progbits
	.globl g
	.hidden g
	.type g,@function
g:
	udiv x0, x0, x1
	ret
	.size g, .-g
