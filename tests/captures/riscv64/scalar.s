	.text
	.option rvc
	.option norelax
	.globl mix
	.type mix,@function
mix:
	ld	a2, 0(a0)
	c.xor	a2, a1
	aes64esm	a3, a2, a1
	sha256sig0	a4, a3
	clmul	a5, a4, a2
	c.add	a5, a3
	sd	a5, 0(a0)
	ret
	.size mix, .-mix

	.globl reduce
	.type reduce,@function
reduce:
	c.beqz	a1, .Ldone
	divu	a2, a0, a1
	remuw	a0, a2, a1
.Ldone:
	ret
	.size reduce, .-reduce
