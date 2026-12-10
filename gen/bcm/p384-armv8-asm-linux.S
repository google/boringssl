// This file is generated from a similarly-named Perl script in the BoringSSL
// source tree. Do not edit by hand.

#include <openssl/asm_base.h>

#if !defined(OPENSSL_NO_ASM) && defined(OPENSSL_AARCH64) && defined(__ELF__)
.section	.rodata
.align	5
p384_constants:
.Lone_mont:
.quad	0xffffffff00000001,0x00000000ffffffff,0x0000000000000001
.quad	0,0,0
.text

// void	ecp_nistz384_mul_mont(BN_ULONG x0[6],const BN_ULONG x1[6],
//					     const BN_ULONG x2[6]);
.globl	ecp_nistz384_mul_mont
.hidden	ecp_nistz384_mul_mont
.type	ecp_nistz384_mul_mont,%function
.align	4
ecp_nistz384_mul_mont:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]
	sub	sp,sp,#48

	ldr	x3,[x2]		// bp[0]
	ldp	x4,x5,[x1]
	ldp	x6,x7,[x1,#16]
	ldp	x8,x9,[x1,#32]

	bl	__ecp_nistz384_mul_mont

	add	sp,x29,#0
	ldp	x19,x20,[x29,#16]
	ldp	x21,x22,[x29,#32]
	ldp	x23,x24,[x29,#48]
	ldp	x29,x30,[sp],#64
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_mul_mont,.-ecp_nistz384_mul_mont

// void	ecp_nistz384_sqr_mont(BN_ULONG x0[6],const BN_ULONG x1[6]);
.globl	ecp_nistz384_sqr_mont
.hidden	ecp_nistz384_sqr_mont
.type	ecp_nistz384_sqr_mont,%function
.align	4
ecp_nistz384_sqr_mont:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	x4,x5,[x1]
	ldp	x6,x7,[x1,#16]
	ldp	x8,x9,[x1,#32]

	bl	__ecp_nistz384_sqr_mont

	ldp	x19,x20,[sp,#16]
	ldp	x21,x22,[sp,#32]
	ldp	x23,x24,[sp,#48]
	ldp	x29,x30,[sp],#64
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_sqr_mont,.-ecp_nistz384_sqr_mont

// void	ecp_nistz384_div_by_2(BN_ULONG x0[6],const BN_ULONG x1[6]);
.globl	ecp_nistz384_div_by_2
.hidden	ecp_nistz384_div_by_2
.type	ecp_nistz384_div_by_2,%function
.align	4
ecp_nistz384_div_by_2:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	x16,x17,[x1]
	ldp	x19,x20,[x1,#16]
	ldp	x21,x22,[x1,#32]

	bl	__ecp_nistz384_div_by_2

	ldp	x19,x20,[sp,#16]
	ldp	x21,x22,[sp,#32]
	ldp	x23,x24,[sp,#48]
	ldp	x29,x30,[sp],#64
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_div_by_2,.-ecp_nistz384_div_by_2

// void	ecp_nistz384_mul_by_2(BN_ULONG x0[6],const BN_ULONG x1[6]);
.globl	ecp_nistz384_mul_by_2
.hidden	ecp_nistz384_mul_by_2
.type	ecp_nistz384_mul_by_2,%function
.align	4
ecp_nistz384_mul_by_2:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	x16,x17,[x1]
	ldp	x19,x20,[x1,#16]
	ldp	x21,x22,[x1,#32]
	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22

	bl	__ecp_nistz384_add_to	// ret = a+a	// 2*a

	ldp	x19,x20,[sp,#16]
	ldp	x21,x22,[sp,#32]
	ldp	x23,x24,[sp,#48]
	ldp	x29,x30,[sp],#64
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_mul_by_2,.-ecp_nistz384_mul_by_2

// void	ecp_nistz384_mul_by_3(BN_ULONG x0[6],const BN_ULONG x1[6]);
.globl	ecp_nistz384_mul_by_3
.hidden	ecp_nistz384_mul_by_3
.type	ecp_nistz384_mul_by_3,%function
.align	4
ecp_nistz384_mul_by_3:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	x16,x17,[x1]
	ldp	x19,x20,[x1,#16]
	ldp	x21,x22,[x1,#32]
	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	mov	x4,x16
	mov	x5,x17
	mov	x6,x19
	mov	x7,x20
	mov	x8,x21
	mov	x9,x22

	bl	__ecp_nistz384_add_to	// ret = a+a	// 2*a

	mov	x10,x4
	mov	x11,x5
	mov	x12,x6
	mov	x13,x7
	mov	x14,x8
	mov	x15,x9

	bl	__ecp_nistz384_add_to	// ret += a	// 2*a+a=3*a

	ldp	x19,x20,[sp,#16]
	ldp	x21,x22,[sp,#32]
	ldp	x23,x24,[sp,#48]
	ldp	x29,x30,[sp],#64
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_mul_by_3,.-ecp_nistz384_mul_by_3

// void	ecp_nistz384_sub(BN_ULONG x0[6],const BN_ULONG x1[6],
//				        const BN_ULONG x2[6]);
.globl	ecp_nistz384_sub
.hidden	ecp_nistz384_sub
.type	ecp_nistz384_sub,%function
.align	4
ecp_nistz384_sub:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	x16,x17,[x1]
	ldp	x19,x20,[x1,#16]
	ldp	x21,x22,[x1,#32]

	bl	__ecp_nistz384_sub_from

	ldp	x19,x20,[sp,#16]
	ldp	x21,x22,[sp,#32]
	ldp	x23,x24,[sp,#48]
	ldp	x29,x30,[sp],#64
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_sub,.-ecp_nistz384_sub

// void	ecp_nistz384_neg(BN_ULONG x0[6],const BN_ULONG x1[6]);
.globl	ecp_nistz384_neg
.hidden	ecp_nistz384_neg
.type	ecp_nistz384_neg,%function
.align	4
ecp_nistz384_neg:
	AARCH64_VALID_CALL_TARGET
	// The result is P-a, masked to zero for a = 0. Only caller-saved
	// registers are used, so no frame is needed.
	ldp	x4,x5,[x1]
	ldp	x6,x7,[x1,#16]
	ldp	x8,x9,[x1,#32]
	orr	x10,x4,x5
	orr	x11,x6,x7
	orr	x12,x8,x9
	orr	x10,x10,x11
	orr	x10,x10,x12
	cmp	x10,#0
	csetm	x10,ne			// -1 if a is non-zero, 0 otherwise

	mov	x11,#0xffffffff		// P[0]
	mov	x12,#0xffffffff00000000	// P[1]
	mov	x13,#-2			// P[2]
	mov	x14,#-1			// P[3..5]
	subs	x4,x11,x4
	sbcs	x5,x12,x5
	sbcs	x6,x13,x6
	sbcs	x7,x14,x7
	sbcs	x8,x14,x8
	sbc	x9,x14,x9

	and	x4,x4,x10
	and	x5,x5,x10
	and	x6,x6,x10
	and	x7,x7,x10
	and	x8,x8,x10
	and	x9,x9,x10
	stp	x4,x5,[x0]
	stp	x6,x7,[x0,#16]
	stp	x8,x9,[x0,#32]

	ret
.size	ecp_nistz384_neg,.-ecp_nistz384_neg

// note that __ecp_nistz384_mul_mont expects a[0-5] input pre-loaded
// to x4-x9 and b[0] - to x3, and uses 48 bytes at sp for the
// reduction digits
.type	__ecp_nistz384_mul_mont,%function
.align	4
__ecp_nistz384_mul_mont:
	mul	x16,x4,x3		// a[0]*b[0]
	umulh	x10,x4,x3

	mul	x17,x5,x3		// a[1]*b[0]
	umulh	x11,x5,x3

	mul	x19,x6,x3		// a[2]*b[0]
	umulh	x12,x6,x3

	mul	x20,x7,x3		// a[3]*b[0]
	umulh	x13,x7,x3

	mul	x21,x8,x3		// a[4]*b[0]
	umulh	x14,x8,x3

	mul	x22,x9,x3		// a[5]*b[0]
	umulh	x23,x9,x3
	ldr	x3,[x2,#8]		// b[1]

	adds	x17,x17,x10		// accumulate high parts of multiplication
	adcs	x19,x19,x11
	adcs	x20,x20,x12
	adcs	x21,x21,x13
	adcs	x22,x22,x14
	adc	x23,x23,xzr
	lsl	x10,x16,#32		// L
	adds	x16,x16,x10		// m, carry is c
	lsr	x11,x16,#32		// H
	cinc	x12,x11,cs		// H+c
	subs	x10,x10,x12		// L-H-c
	sbc	x11,x11,xzr		// can't borrow
	adds	x11,x11,x16		// m+H
	adc	x12,xzr,xzr		// carry and deferred borrow, at most 2
	subs	x17,x17,x10
	sbcs	x19,x19,x11
	sbcs	x20,x20,x12
	cset	x1,lo			// deferred borrow
	str	x16,[sp,#8*0]	// save the digit for the final addition

	mul	x10,x4,x3		// lo(a[0]*b[i])
	mul	x11,x5,x3		// lo(a[1]*b[i])
	mul	x12,x6,x3		// lo(a[2]*b[i])
	mul	x13,x7,x3		// lo(a[3]*b[i])
	mul	x14,x8,x3		// lo(a[4]*b[i])
	mul	x15,x9,x3		// lo(a[5]*b[i])

	adds	x17,x17,x10		// accumulate low parts of multiplication
	umulh	x10,x4,x3		// hi(a[0]*b[i])
	adcs	x19,x19,x11
	umulh	x11,x5,x3		// hi(a[1]*b[i])
	adcs	x20,x20,x12
	umulh	x12,x6,x3		// hi(a[2]*b[i])
	adcs	x21,x21,x13
	umulh	x13,x7,x3		// hi(a[3]*b[i])
	adcs	x22,x22,x14
	umulh	x14,x8,x3		// hi(a[4]*b[i])
	adcs	x23,x23,x15
	umulh	x15,x9,x3		// hi(a[5]*b[i])
	adc	x16,xzr,xzr
	ldr	x3,[x2,#8*(0+2)]	// b[0+2]
	adds	x19,x19,x10		// accumulate high parts of multiplication
	adcs	x20,x20,x11
	adcs	x21,x21,x12
	adcs	x22,x22,x13
	adcs	x23,x23,x14
	adc	x16,x16,x15
	lsl	x10,x17,#32		// L
	adds	x17,x17,x10		// m, carry is c
	lsr	x11,x17,#32		// H
	cinc	x12,x11,cs		// H+c
	subs	x10,x10,x12		// L-H-c
	sbc	x11,x11,xzr		// can't borrow
	adds	x11,x11,x17		// m+H
	adc	x12,x1,xzr		// carry and deferred borrow, at most 2
	subs	x19,x19,x10
	sbcs	x20,x20,x11
	sbcs	x21,x21,x12
	cset	x1,lo			// deferred borrow
	str	x17,[sp,#8*1]	// save the digit for the final addition

	mul	x10,x4,x3		// lo(a[0]*b[i])
	mul	x11,x5,x3		// lo(a[1]*b[i])
	mul	x12,x6,x3		// lo(a[2]*b[i])
	mul	x13,x7,x3		// lo(a[3]*b[i])
	mul	x14,x8,x3		// lo(a[4]*b[i])
	mul	x15,x9,x3		// lo(a[5]*b[i])

	adds	x19,x19,x10		// accumulate low parts of multiplication
	umulh	x10,x4,x3		// hi(a[0]*b[i])
	adcs	x20,x20,x11
	umulh	x11,x5,x3		// hi(a[1]*b[i])
	adcs	x21,x21,x12
	umulh	x12,x6,x3		// hi(a[2]*b[i])
	adcs	x22,x22,x13
	umulh	x13,x7,x3		// hi(a[3]*b[i])
	adcs	x23,x23,x14
	umulh	x14,x8,x3		// hi(a[4]*b[i])
	adcs	x16,x16,x15
	umulh	x15,x9,x3		// hi(a[5]*b[i])
	adc	x17,xzr,xzr
	ldr	x3,[x2,#8*(1+2)]	// b[1+2]
	adds	x20,x20,x10		// accumulate high parts of multiplication
	adcs	x21,x21,x11
	adcs	x22,x22,x12
	adcs	x23,x23,x13
	adcs	x16,x16,x14
	adc	x17,x17,x15
	lsl	x10,x19,#32		// L
	adds	x19,x19,x10		// m, carry is c
	lsr	x11,x19,#32		// H
	cinc	x12,x11,cs		// H+c
	subs	x10,x10,x12		// L-H-c
	sbc	x11,x11,xzr		// can't borrow
	adds	x11,x11,x19		// m+H
	adc	x12,x1,xzr		// carry and deferred borrow, at most 2
	subs	x20,x20,x10
	sbcs	x21,x21,x11
	sbcs	x22,x22,x12
	cset	x1,lo			// deferred borrow
	str	x19,[sp,#8*2]	// save the digit for the final addition

	mul	x10,x4,x3		// lo(a[0]*b[i])
	mul	x11,x5,x3		// lo(a[1]*b[i])
	mul	x12,x6,x3		// lo(a[2]*b[i])
	mul	x13,x7,x3		// lo(a[3]*b[i])
	mul	x14,x8,x3		// lo(a[4]*b[i])
	mul	x15,x9,x3		// lo(a[5]*b[i])

	adds	x20,x20,x10		// accumulate low parts of multiplication
	umulh	x10,x4,x3		// hi(a[0]*b[i])
	adcs	x21,x21,x11
	umulh	x11,x5,x3		// hi(a[1]*b[i])
	adcs	x22,x22,x12
	umulh	x12,x6,x3		// hi(a[2]*b[i])
	adcs	x23,x23,x13
	umulh	x13,x7,x3		// hi(a[3]*b[i])
	adcs	x16,x16,x14
	umulh	x14,x8,x3		// hi(a[4]*b[i])
	adcs	x17,x17,x15
	umulh	x15,x9,x3		// hi(a[5]*b[i])
	adc	x19,xzr,xzr
	ldr	x3,[x2,#8*(2+2)]	// b[2+2]
	adds	x21,x21,x10		// accumulate high parts of multiplication
	adcs	x22,x22,x11
	adcs	x23,x23,x12
	adcs	x16,x16,x13
	adcs	x17,x17,x14
	adc	x19,x19,x15
	lsl	x10,x20,#32		// L
	adds	x20,x20,x10		// m, carry is c
	lsr	x11,x20,#32		// H
	cinc	x12,x11,cs		// H+c
	subs	x10,x10,x12		// L-H-c
	sbc	x11,x11,xzr		// can't borrow
	adds	x11,x11,x20		// m+H
	adc	x12,x1,xzr		// carry and deferred borrow, at most 2
	subs	x21,x21,x10
	sbcs	x22,x22,x11
	sbcs	x23,x23,x12
	cset	x1,lo			// deferred borrow
	str	x20,[sp,#8*3]	// save the digit for the final addition

	mul	x10,x4,x3		// lo(a[0]*b[i])
	mul	x11,x5,x3		// lo(a[1]*b[i])
	mul	x12,x6,x3		// lo(a[2]*b[i])
	mul	x13,x7,x3		// lo(a[3]*b[i])
	mul	x14,x8,x3		// lo(a[4]*b[i])
	mul	x15,x9,x3		// lo(a[5]*b[i])

	adds	x21,x21,x10		// accumulate low parts of multiplication
	umulh	x10,x4,x3		// hi(a[0]*b[i])
	adcs	x22,x22,x11
	umulh	x11,x5,x3		// hi(a[1]*b[i])
	adcs	x23,x23,x12
	umulh	x12,x6,x3		// hi(a[2]*b[i])
	adcs	x16,x16,x13
	umulh	x13,x7,x3		// hi(a[3]*b[i])
	adcs	x17,x17,x14
	umulh	x14,x8,x3		// hi(a[4]*b[i])
	adcs	x19,x19,x15
	umulh	x15,x9,x3		// hi(a[5]*b[i])
	adc	x20,xzr,xzr
	ldr	x3,[x2,#8*(3+2)]	// b[3+2]
	adds	x22,x22,x10		// accumulate high parts of multiplication
	adcs	x23,x23,x11
	adcs	x16,x16,x12
	adcs	x17,x17,x13
	adcs	x19,x19,x14
	adc	x20,x20,x15
	lsl	x10,x21,#32		// L
	adds	x21,x21,x10		// m, carry is c
	lsr	x11,x21,#32		// H
	cinc	x12,x11,cs		// H+c
	subs	x10,x10,x12		// L-H-c
	sbc	x11,x11,xzr		// can't borrow
	adds	x11,x11,x21		// m+H
	adc	x12,x1,xzr		// carry and deferred borrow, at most 2
	subs	x22,x22,x10
	sbcs	x23,x23,x11
	sbcs	x16,x16,x12
	cset	x1,lo			// deferred borrow
	str	x21,[sp,#8*4]	// save the digit for the final addition

	mul	x10,x4,x3		// lo(a[0]*b[i])
	mul	x11,x5,x3		// lo(a[1]*b[i])
	mul	x12,x6,x3		// lo(a[2]*b[i])
	mul	x13,x7,x3		// lo(a[3]*b[i])
	mul	x14,x8,x3		// lo(a[4]*b[i])
	mul	x15,x9,x3		// lo(a[5]*b[i])

	adds	x22,x22,x10		// accumulate low parts of multiplication
	umulh	x10,x4,x3		// hi(a[0]*b[i])
	adcs	x23,x23,x11
	umulh	x11,x5,x3		// hi(a[1]*b[i])
	adcs	x16,x16,x12
	umulh	x12,x6,x3		// hi(a[2]*b[i])
	adcs	x17,x17,x13
	umulh	x13,x7,x3		// hi(a[3]*b[i])
	adcs	x19,x19,x14
	umulh	x14,x8,x3		// hi(a[4]*b[i])
	adcs	x20,x20,x15
	umulh	x15,x9,x3		// hi(a[5]*b[i])
	adc	x21,xzr,xzr
	adds	x23,x23,x10		// accumulate high parts of multiplication
	adcs	x16,x16,x11
	adcs	x17,x17,x12
	adcs	x19,x19,x13
	adcs	x20,x20,x14
	adc	x21,x21,x15
	lsl	x10,x22,#32		// L
	adds	x22,x22,x10		// m, carry is c
	lsr	x11,x22,#32		// H
	cinc	x12,x11,cs		// H+c
	subs	x10,x10,x12		// L-H-c
	sbc	x11,x11,xzr		// can't borrow
	adds	x11,x11,x22		// m+H
	adc	x12,x1,xzr		// carry and deferred borrow, at most 2
	subs	x23,x23,x10
	sbcs	x16,x16,x11
	sbcs	x17,x17,x12
	cset	x1,lo			// deferred borrow
	str	x22,[sp,#8*5]	// save the digit for the final addition

	// apply the deferred borrow and add the digits times 2^384
	sbcs	x19,x19,xzr
	sbcs	x20,x20,xzr
	sbcs	x21,x21,xzr
	sbc	x22,xzr,xzr
	ldp	x10,x11,[sp]
	ldp	x12,x13,[sp,#16]
	ldp	x14,x15,[sp,#32]
	adds	x23,x23,x10
	adcs	x16,x16,x11
	adcs	x17,x17,x12
	adcs	x19,x19,x13
	adcs	x20,x20,x14
	adcs	x21,x21,x15
	adc	x22,x22,xzr

	mov	x2,#0xffffffff
	mov	x3,#1
	subs	x10,x23,x2	// ret-modulus
	adcs	x11,x16,x2
	adcs	x12,x17,x3
	adcs	x13,x19,xzr
	adcs	x14,x20,xzr
	adcs	x15,x21,xzr
	sbcs	xzr,x22,xzr		// did it borrow?

	csel	x22,x21,x15,lo	// ret = borrow ? ret : ret-modulus
	csel	x21,x20,x14,lo
	csel	x20,x19,x13,lo
	csel	x19,x17,x12,lo
	csel	x17,x16,x11,lo
	csel	x16,x23,x10,lo
	stp	x16,x17,[x0]
	stp	x19,x20,[x0,#16]
	stp	x21,x22,[x0,#32]

	ret
.size	__ecp_nistz384_mul_mont,.-__ecp_nistz384_mul_mont

// note that __ecp_nistz384_sqr_mont expects a[0-5] input pre-loaded
// to x4-x9
.type	__ecp_nistz384_sqr_mont,%function
.align	4
__ecp_nistz384_sqr_mont:
	mul	x11,x4,x5		// a[0]*a[1]
	umulh	x12,x4,x5
	mul	x23,x4,x6	// a[0]*a[2]
	umulh	x13,x4,x6
	adds	x12,x12,x23
	mul	x23,x4,x7	// a[0]*a[3]
	umulh	x14,x4,x7
	adcs	x13,x13,x23
	mul	x23,x4,x8	// a[0]*a[4]
	umulh	x15,x4,x8
	adcs	x14,x14,x23
	mul	x23,x4,x9	// a[0]*a[5]
	umulh	x16,x4,x9
	adcs	x15,x15,x23
	adc	x16,x16,xzr
	mul	x22,x5,x6	// a[1]*a[2]
	adds	x13,x13,x22
	umulh	x23,x5,x6
	mul	x22,x5,x7	// a[1]*a[3]
	adcs	x14,x14,x22
	umulh	x3,x5,x7
	mul	x22,x5,x8	// a[1]*a[4]
	adcs	x15,x15,x22
	umulh	x2,x5,x8
	mul	x22,x5,x9	// a[1]*a[5]
	adcs	x16,x16,x22
	umulh	x10,x5,x9
	adc	x17,xzr,xzr
	adds	x14,x14,x23
	adcs	x15,x15,x3
	adcs	x16,x16,x2
	adcs	x17,x17,x10
	mul	x22,x6,x7	// a[2]*a[3]
	adds	x15,x15,x22
	umulh	x23,x6,x7
	mul	x22,x6,x8	// a[2]*a[4]
	adcs	x16,x16,x22
	umulh	x3,x6,x8
	mul	x22,x6,x9	// a[2]*a[5]
	adcs	x17,x17,x22
	umulh	x2,x6,x9
	adc	x19,xzr,xzr
	adds	x16,x16,x23
	adcs	x17,x17,x3
	adcs	x19,x19,x2
	mul	x22,x7,x8	// a[3]*a[4]
	adds	x17,x17,x22
	umulh	x23,x7,x8
	mul	x22,x7,x9	// a[3]*a[5]
	adcs	x19,x19,x22
	umulh	x3,x7,x9
	adc	x20,xzr,xzr
	adds	x19,x19,x23
	adcs	x20,x20,x3
	mul	x22,x8,x9	// a[4]*a[5]
	adds	x20,x20,x22
	umulh	x23,x8,x9
	adc	x21,xzr,xzr
	adds	x21,x21,x23

	adds	x11,x11,x11	// acc[1-10]*=2
	adcs	x12,x12,x12
	adcs	x13,x13,x13
	adcs	x14,x14,x14
	adcs	x15,x15,x15
	adcs	x16,x16,x16
	adcs	x17,x17,x17
	adcs	x19,x19,x19
	adcs	x20,x20,x20
	adcs	x21,x21,x21
	adc	x22,xzr,xzr

	mul	x10,x4,x4		// a[0]*a[0]
	umulh	x3,x4,x4
	adds	x11,x11,x3		// +a[i]*a[i]
	mul	x23,x5,x5	// a[1]*a[1]
	umulh	x3,x5,x5
	adcs	x12,x12,x23
	adcs	x13,x13,x3
	mul	x23,x6,x6	// a[2]*a[2]
	umulh	x3,x6,x6
	adcs	x14,x14,x23
	adcs	x15,x15,x3
	mul	x23,x7,x7	// a[3]*a[3]
	umulh	x3,x7,x7
	adcs	x16,x16,x23
	adcs	x17,x17,x3
	mul	x23,x8,x8	// a[4]*a[4]
	umulh	x3,x8,x8
	adcs	x19,x19,x23
	adcs	x20,x20,x3
	mul	x23,x9,x9	// a[5]*a[5]
	umulh	x3,x9,x9
	adcs	x21,x21,x23
	adcs	x22,x22,x3
	lsl	x4,x10,#32		// L
	adds	x10,x10,x4		// m, carry is c
	lsr	x5,x10,#32		// H
	cinc	x6,x5,cs		// H+c
	subs	x4,x4,x6		// L-H-c
	sbc	x5,x5,xzr		// can't borrow
	adds	x5,x5,x10		// m+H
	adc	x6,xzr,xzr		// carry and deferred borrow, at most 2
	subs	x11,x11,x4
	sbcs	x12,x12,x5
	sbcs	x13,x13,x6
	cset	x1,lo			// deferred borrow
	lsl	x4,x11,#32		// L
	adds	x11,x11,x4		// m, carry is c
	lsr	x5,x11,#32		// H
	cinc	x6,x5,cs		// H+c
	subs	x4,x4,x6		// L-H-c
	sbc	x5,x5,xzr		// can't borrow
	adds	x5,x5,x11		// m+H
	adc	x6,x1,xzr		// carry and deferred borrow, at most 2
	subs	x12,x12,x4
	sbcs	x13,x13,x5
	sbcs	x14,x14,x6
	cset	x1,lo			// deferred borrow
	lsl	x4,x12,#32		// L
	adds	x12,x12,x4		// m, carry is c
	lsr	x5,x12,#32		// H
	cinc	x6,x5,cs		// H+c
	subs	x4,x4,x6		// L-H-c
	sbc	x5,x5,xzr		// can't borrow
	adds	x5,x5,x12		// m+H
	adc	x6,x1,xzr		// carry and deferred borrow, at most 2
	subs	x13,x13,x4
	sbcs	x14,x14,x5
	sbcs	x15,x15,x6
	cset	x1,lo			// deferred borrow
	lsl	x4,x13,#32		// L
	adds	x13,x13,x4		// m, carry is c
	lsr	x5,x13,#32		// H
	cinc	x6,x5,cs		// H+c
	subs	x4,x4,x6		// L-H-c
	sbc	x5,x5,xzr		// can't borrow
	adds	x5,x5,x13		// m+H
	adc	x6,x1,xzr		// carry and deferred borrow, at most 2
	subs	x14,x14,x4
	sbcs	x15,x15,x5
	sbcs	x16,x16,x6
	cset	x1,lo			// deferred borrow
	lsl	x4,x14,#32		// L
	adds	x14,x14,x4		// m, carry is c
	lsr	x5,x14,#32		// H
	cinc	x6,x5,cs		// H+c
	subs	x4,x4,x6		// L-H-c
	sbc	x5,x5,xzr		// can't borrow
	adds	x5,x5,x14		// m+H
	adc	x6,x1,xzr		// carry and deferred borrow, at most 2
	subs	x15,x15,x4
	sbcs	x16,x16,x5
	sbcs	x17,x17,x6
	cset	x1,lo			// deferred borrow
	lsl	x4,x15,#32		// L
	adds	x15,x15,x4		// m, carry is c
	lsr	x5,x15,#32		// H
	cinc	x6,x5,cs		// H+c
	subs	x4,x4,x6		// L-H-c
	sbc	x5,x5,xzr		// can't borrow
	adds	x5,x5,x15		// m+H
	adc	x6,x1,xzr		// carry and deferred borrow, at most 2
	subs	x16,x16,x4
	sbcs	x17,x17,x5
	sbcs	x19,x19,x6
	cset	x1,lo			// deferred borrow

	// apply the deferred borrow and add the digits times 2^384
	sbcs	x20,x20,xzr
	sbcs	x21,x21,xzr
	sbcs	x22,x22,xzr
	sbc	x7,xzr,xzr
	adds	x16,x16,x10
	adcs	x17,x17,x11
	adcs	x19,x19,x12
	adcs	x20,x20,x13
	adcs	x21,x21,x14
	adcs	x22,x22,x15
	adc	x7,x7,xzr

	mov	x2,#0xffffffff
	mov	x23,#1
	subs	x10,x16,x2	// ret-modulus
	adcs	x11,x17,x2
	adcs	x12,x19,x23
	adcs	x13,x20,xzr
	adcs	x14,x21,xzr
	adcs	x15,x22,xzr
	sbcs	xzr,x7,xzr		// did it borrow?

	csel	x22,x22,x15,lo	// ret = borrow ? ret : ret-modulus
	csel	x21,x21,x14,lo
	csel	x20,x20,x13,lo
	csel	x19,x19,x12,lo
	csel	x17,x17,x11,lo
	csel	x16,x16,x10,lo
	stp	x16,x17,[x0]
	stp	x19,x20,[x0,#16]
	stp	x21,x22,[x0,#32]

	ret
.size	__ecp_nistz384_sqr_mont,.-__ecp_nistz384_sqr_mont

// Note that __ecp_nistz384_add_to expects both input vectors pre-loaded to
// x16-x22 and x10-x15. This is done because it's used in multiple
// contexts, e.g. in multiplication by 2 and 3...
.type	__ecp_nistz384_add_to,%function
.align	4
__ecp_nistz384_add_to:
	adds	x16,x16,x10		// ret = a+b
	adcs	x17,x17,x11
	adcs	x19,x19,x12
	adcs	x20,x20,x13
	adcs	x21,x21,x14
	adcs	x22,x22,x15
	adc	x1,xzr,xzr		// zap x1

	mov	x2,#0xffffffff
	mov	x23,#1
	subs	x10,x16,x2	// ret-modulus
	adcs	x11,x17,x2
	adcs	x12,x19,x23
	adcs	x13,x20,xzr
	adcs	x14,x21,xzr
	adcs	x15,x22,xzr
	sbcs	xzr,x1,xzr		// did it borrow?

	csel	x22,x22,x15,lo	// ret = borrow ? ret : ret-modulus
	csel	x21,x21,x14,lo
	csel	x20,x20,x13,lo
	csel	x19,x19,x12,lo
	csel	x17,x17,x11,lo
	csel	x16,x16,x10,lo
	stp	x16,x17,[x0]
	stp	x19,x20,[x0,#16]
	stp	x21,x22,[x0,#32]

	ret
.size	__ecp_nistz384_add_to,.-__ecp_nistz384_add_to

.type	__ecp_nistz384_sub_from,%function
.align	4
__ecp_nistz384_sub_from:
	ldp	x10,x11,[x2]
	ldp	x12,x13,[x2,#16]
	ldp	x14,x15,[x2,#32]
	subs	x16,x16,x10		// ret = a-b
	sbcs	x17,x17,x11
	sbcs	x19,x19,x12
	sbcs	x20,x20,x13
	sbcs	x21,x21,x14
	sbcs	x22,x22,x15
	sbc	x1,xzr,xzr		// zap x1
	and	x10,x1,#0xffffffff00000001
	and	x11,x1,#0x00000000ffffffff
	and	x12,x1,#1
	subs	x16,x16,x10		// ret = borrow ? ret+modulus : ret
	sbcs	x17,x17,x11
	sbcs	x19,x19,x12
	sbcs	x20,x20,xzr
	sbcs	x21,x21,xzr
	sbc	x22,x22,xzr
	stp	x16,x17,[x0]
	stp	x19,x20,[x0,#16]
	stp	x21,x22,[x0,#32]

	ret
.size	__ecp_nistz384_sub_from,.-__ecp_nistz384_sub_from

.type	__ecp_nistz384_sub_morf,%function
.align	4
__ecp_nistz384_sub_morf:
	ldp	x10,x11,[x2]
	ldp	x12,x13,[x2,#16]
	ldp	x14,x15,[x2,#32]
	subs	x16,x10,x16		// ret = b-a
	sbcs	x17,x11,x17
	sbcs	x19,x12,x19
	sbcs	x20,x13,x20
	sbcs	x21,x14,x21
	sbcs	x22,x15,x22
	sbc	x1,xzr,xzr		// zap x1
	and	x10,x1,#0xffffffff00000001
	and	x11,x1,#0x00000000ffffffff
	and	x12,x1,#1
	subs	x16,x16,x10		// ret = borrow ? ret+modulus : ret
	sbcs	x17,x17,x11
	sbcs	x19,x19,x12
	sbcs	x20,x20,xzr
	sbcs	x21,x21,xzr
	sbc	x22,x22,xzr
	stp	x16,x17,[x0]
	stp	x19,x20,[x0,#16]
	stp	x21,x22,[x0,#32]

	ret
.size	__ecp_nistz384_sub_morf,.-__ecp_nistz384_sub_morf

.type	__ecp_nistz384_div_by_2,%function
.align	4
__ecp_nistz384_div_by_2:
	// Adding P: x + 0xffffffff00000000 + carry == x + ~0x00000000ffffffff +
	// carry, x + 0xfffffffffffffffe + carry == x + ~1 + carry, and
	// x + 0xffffffffffffffff + carry == x - 1 + carry.
	mov	x2,#0xffffffff
	mov	x23,#1
	adds	x10,x16,x2	// tmp = a+modulus
	sbcs	x11,x17,x2
	sbcs	x12,x19,x23
	sbcs	x13,x20,xzr
	sbcs	x14,x21,xzr
	sbcs	x15,x22,xzr
	adc	x1,xzr,xzr		// zap x1
	tst	x16,#1		// is a even?

	csel	x16,x16,x10,eq	// ret = even ? a : a+modulus
	csel	x17,x17,x11,eq
	csel	x19,x19,x12,eq
	csel	x20,x20,x13,eq
	csel	x21,x21,x14,eq
	csel	x22,x22,x15,eq
	csel	x1,xzr,x1,eq

	extr	x16,x17,x16,#1	// ret >>= 1
	extr	x17,x19,x17,#1
	extr	x19,x20,x19,#1
	extr	x20,x21,x20,#1
	extr	x21,x22,x21,#1
	extr	x22,x1,x22,#1
	stp	x16,x17,[x0]
	stp	x19,x20,[x0,#16]
	stp	x21,x22,[x0,#32]

	ret
.size	__ecp_nistz384_div_by_2,.-__ecp_nistz384_div_by_2
.globl	ecp_nistz384_point_double
.hidden	ecp_nistz384_point_double
.type	ecp_nistz384_point_double,%function
.align	5
ecp_nistz384_point_double:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-96]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]
	stp	x25,x26,[sp,#64]
	stp	x27,x28,[sp,#80]
	sub	sp,sp,#240

.Ldouble_shortcut:
	ldp	x16,x17,[x1,#48]
	mov	x24,x0
	ldp	x19,x20,[x1,#64]
	mov	x25,x1
	ldp	x21,x22,[x1,#80]
	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	// forward load for p384_sqr_mont
	ldp	x4,x5,[x25,#96]
	ldp	x6,x7,[x25,#96+16]
	ldp	x8,x9,[x25,#96+32]
	add	x0,sp,#48
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(S, in_y);

	add	x0,sp,#144
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Zsqr, in_z);

	ldp	x10,x11,[x25,#0]
	ldp	x12,x13,[x25,#0+16]
	ldp	x14,x15,[x25,#0+32]
	// put Zsqr aside for p384_sub
	mov	x4,x16
	mov	x5,x17
	mov	x6,x19
	mov	x7,x20
	mov	x8,x21
	mov	x9,x22
	add	x0,sp,#96
	bl	__ecp_nistz384_add_to	// p384_add(M, Zsqr, in_x);

	add	x2,x25,#0
	// restore Zsqr
	mov	x16,x4
	mov	x17,x5
	mov	x19,x6
	mov	x20,x7
	mov	x21,x8
	mov	x22,x9
	// forward load for p384_sqr_mont
	ldp	x4,x5,[sp,#48]
	ldp	x6,x7,[sp,#48+16]
	ldp	x8,x9,[sp,#48+32]
	add	x0,sp,#144
	bl	__ecp_nistz384_sub_morf	// p384_sub(Zsqr, in_x, Zsqr);

	add	x0,sp,#48
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(S, S);

	ldr	x3,[x25,#48]
	ldp	x4,x5,[x25,#96]
	ldp	x6,x7,[x25,#96+16]
	ldp	x8,x9,[x25,#96+32]
	add	x2,x25,#48
	add	x0,sp,#192
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(tmp0, in_z, in_y);

	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	// forward load for p384_sqr_mont
	ldp	x4,x5,[sp,#48]
	ldp	x6,x7,[sp,#48+16]
	ldp	x8,x9,[sp,#48+32]
	add	x0,x24,#96
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(res_z, tmp0);

	add	x0,sp,#192
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(tmp0, S);

	ldr	x3,[sp,#144]		// forward load for p384_mul_mont
	ldp	x4,x5,[sp,#96]
	ldp	x6,x7,[sp,#96+16]
	ldp	x8,x9,[sp,#96+32]
	add	x0,x24,#48
	bl	__ecp_nistz384_div_by_2	// p384_div_by_2(res_y, tmp0);

	add	x2,sp,#144
	add	x0,sp,#96
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(M, M, Zsqr);

	// duplicate M
	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	// put M aside
	mov	x4,x16
	mov	x5,x17
	mov	x6,x19
	mov	x7,x20
	mov	x8,x21
	mov	x9,x22
	add	x0,sp,#96
	bl	__ecp_nistz384_add_to
	// restore M
	mov	x10,x4
	mov	x11,x5
	mov	x12,x6
	mov	x13,x7
	mov	x14,x8
	mov	x15,x9
	ldr	x3,[x25]		// forward load for p384_mul_mont
	ldp	x4,x5,[sp,#48]
	ldp	x6,x7,[sp,#48+16]
	ldp	x8,x9,[sp,#48+32]
	bl	__ecp_nistz384_add_to	// p384_mul_by_3(M, M);

	add	x2,x25,#0
	add	x0,sp,#48
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S, S, in_x);

	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	// forward load for p384_sqr_mont
	ldp	x4,x5,[sp,#96]
	ldp	x6,x7,[sp,#96+16]
	ldp	x8,x9,[sp,#96+32]
	add	x0,sp,#192
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(tmp0, S);

	add	x0,x24,#0
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(res_x, M);

	add	x2,sp,#192
	bl	__ecp_nistz384_sub_from	// p384_sub(res_x, res_x, tmp0);

	add	x2,sp,#48
	add	x0,sp,#48
	bl	__ecp_nistz384_sub_morf	// p384_sub(S, S, res_x);

	ldr	x3,[sp,#96]
	// copy S
	mov	x4,x16
	mov	x5,x17
	mov	x6,x19
	mov	x7,x20
	mov	x8,x21
	mov	x9,x22
	add	x2,sp,#96
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S, S, M);

	add	x2,x24,#48
	add	x0,x24,#48
	bl	__ecp_nistz384_sub_from	// p384_sub(res_y, S, res_y);

	add	sp,x29,#0		// destroy frame
	ldp	x19,x20,[x29,#16]
	ldp	x21,x22,[x29,#32]
	ldp	x23,x24,[x29,#48]
	ldp	x25,x26,[x29,#64]
	ldp	x27,x28,[x29,#80]
	ldp	x29,x30,[sp],#96
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_point_double,.-ecp_nistz384_point_double
.globl	ecp_nistz384_point_add
.hidden	ecp_nistz384_point_add
.type	ecp_nistz384_point_add,%function
.align	5
ecp_nistz384_point_add:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-96]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]
	stp	x25,x26,[sp,#64]
	stp	x27,x28,[sp,#80]
	sub	sp,sp,#624

	ldp	x4,x5,[x2,#96]	// in2_z
	ldp	x6,x7,[x2,#96+16]
	ldp	x8,x9,[x2,#96+32]
	mov	x24,x0
	mov	x25,x1
	mov	x26,x2
	orr	x10,x4,x5
	orr	x12,x6,x7
	orr	x14,x8,x9
	orr	x10,x10,x12
	orr	x28,x10,x14
	cmp	x28,#0
	csetm	x28,ne		// ~in2infty
	add	x0,sp,#336
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Z2sqr, in2_z);

	ldp	x4,x5,[x25,#96]
	ldp	x6,x7,[x25,#96+16]
	ldp	x8,x9,[x25,#96+32]
	// in1_z
	orr	x10,x4,x5
	orr	x12,x6,x7
	orr	x14,x8,x9
	orr	x10,x10,x12
	orr	x27,x10,x14
	cmp	x27,#0
	csetm	x27,ne		// ~in1infty
	add	x0,sp,#240
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Z1sqr, in1_z);

	ldr	x3,[x26,#96]
	ldp	x4,x5,[sp,#336]
	ldp	x6,x7,[sp,#336+16]
	ldp	x8,x9,[sp,#336+32]
	add	x2,x26,#96
	add	x0,sp,#528
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S1, Z2sqr, in2_z);

	ldr	x3,[x25,#96]
	ldp	x4,x5,[sp,#240]
	ldp	x6,x7,[sp,#240+16]
	ldp	x8,x9,[sp,#240+32]
	add	x2,x25,#96
	add	x0,sp,#576
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, Z1sqr, in1_z);

	ldr	x3,[x25,#48]
	ldr	x4,[sp,#528]
	ldr	x5,[sp,#528+8]
	ldr	x6,[sp,#528+16]
	ldr	x7,[sp,#528+24]
	ldr	x8,[sp,#528+32]
	ldr	x9,[sp,#528+40]
	add	x2,x25,#48
	add	x0,sp,#528
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S1, S1, in1_y);

	ldr	x3,[x26,#48]
	ldr	x4,[sp,#576]
	ldr	x5,[sp,#576+8]
	ldr	x6,[sp,#576+16]
	ldr	x7,[sp,#576+24]
	ldr	x8,[sp,#576+32]
	ldr	x9,[sp,#576+40]
	add	x2,x26,#48
	add	x0,sp,#576
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, S2, in2_y);

	add	x2,sp,#528
	ldr	x3,[sp,#336]	// forward load for p384_mul_mont
	ldp	x4,x5,[x25,#0]
	ldp	x6,x7,[x25,#0+16]
	ldp	x8,x9,[x25,#0+32]
	add	x0,sp,#288
	bl	__ecp_nistz384_sub_from	// p384_sub(R, S2, S1);

	add	x2,sp,#336
	add	x0,sp,#432
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U1, in1_x, Z2sqr);

	ldr	x3,[sp,#240]
	ldp	x4,x5,[x26,#0]
	ldp	x6,x7,[x26,#0+16]
	ldp	x8,x9,[x26,#0+32]
	add	x2,sp,#240
	add	x0,sp,#480
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, in2_x, Z1sqr);

	add	x2,sp,#432
	// forward load for p384_sqr_mont
	ldp	x4,x5,[sp,#288]
	ldp	x6,x7,[sp,#288+16]
	ldp	x8,x9,[sp,#288+32]
	add	x0,sp,#192
	bl	__ecp_nistz384_sub_from	// p384_sub(H, U2, U1);

	orr	x16,x16,x17	// see if result is zero
	orr	x19,x19,x20
	orr	x21,x21,x22
	orr	x16,x16,x19
	orr	x16,x16,x21	// ~is_equal(U1,U2)

	orr	x10,x4,x5		// see if R is zero
	orr	x12,x6,x7
	orr	x14,x8,x9
	orr	x10,x10,x12
	orr	x10,x10,x14		// ~is_equal(S1,S2)

	mvn	x11,x27		// -1/0 -> 0/-1
	mvn	x12,x28		// -1/0 -> 0/-1
	orr	x16,x16,x11
	orr	x16,x16,x12
	orr	x16,x16,x10
	cbnz	x16,.Ladd_proceed	// if(~is_equal(U1,U2) | in1infty | in2infty | ~is_equal(S1,S2))

.Ladd_double:
	mov	x1,x25
	mov	x0,x24
	add	sp,sp,#384	// #384 is from #48*(12-4). difference in stack frames
	b	.Ldouble_shortcut

.align	4
.Ladd_proceed:
	add	x0,sp,#336
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Rsqr, R);

	ldr	x3,[x25,#96]
	ldp	x4,x5,[sp,#192]
	ldp	x6,x7,[sp,#192+16]
	ldp	x8,x9,[sp,#192+32]
	add	x2,x25,#96
	add	x0,sp,#144
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_z, H, in1_z);

	ldp	x4,x5,[sp,#192]
	ldp	x6,x7,[sp,#192+16]
	ldp	x8,x9,[sp,#192+32]
	add	x0,sp,#240
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Hsqr, H);

	ldr	x3,[x26,#96]
	ldp	x4,x5,[sp,#144]
	ldp	x6,x7,[sp,#144+16]
	ldp	x8,x9,[sp,#144+32]
	add	x2,x26,#96
	add	x0,sp,#144
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_z, res_z, in2_z);

	ldr	x3,[sp,#192]
	ldp	x4,x5,[sp,#240]
	ldp	x6,x7,[sp,#240+16]
	ldp	x8,x9,[sp,#240+32]
	add	x2,sp,#192
	add	x0,sp,#384
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(Hcub, Hsqr, H);

	ldr	x3,[sp,#240]
	ldp	x4,x5,[sp,#432]
	ldp	x6,x7,[sp,#432+16]
	ldp	x8,x9,[sp,#432+32]
	add	x2,sp,#240
	add	x0,sp,#480
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, U1, Hsqr);

	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	add	x0,sp,#240
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(Hsqr, U2);

	add	x2,sp,#336
	add	x0,sp,#48
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_x, Rsqr, Hsqr);

	add	x2,sp,#384
	bl	__ecp_nistz384_sub_from	//  p384_sub(res_x, res_x, Hcub);

	add	x2,sp,#480
	ldr	x3,[sp,#384]		// forward load for p384_mul_mont
	ldr	x4,[sp,#528]
	ldr	x5,[sp,#528+8]
	ldr	x6,[sp,#528+16]
	ldr	x7,[sp,#528+24]
	ldr	x8,[sp,#528+32]
	ldr	x9,[sp,#528+40]
	add	x0,sp,#96
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_y, U2, res_x);

	add	x2,sp,#384
	add	x0,sp,#576
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, S1, Hcub);

	ldr	x3,[sp,#288]
	ldp	x4,x5,[sp,#96]
	ldp	x6,x7,[sp,#96+16]
	ldp	x8,x9,[sp,#96+32]
	add	x2,sp,#288
	add	x0,sp,#96
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_y, res_y, R);

	add	x2,sp,#576
	bl	__ecp_nistz384_sub_from	// p384_sub(res_y, res_y, S2);

	ldp	x4,x5,[sp,#48]
	ldp	x6,x7,[sp,#48+16]
	ldp	x8,x9,[sp,#48+32]
	// res
	ldp	x10,x11,[x26,#0]
	ldp	x12,x13,[x26,#0+16]
	ldp	x14,x15,[x26,#0+32]
	// in2
	ldp	x16,x17,[x25,#0]	// in1
	ldp	x19,x20,[x25,#0+16]
	ldp	x21,x22,[x25,#0+32]
	cmp	x27,#0			// ~, remember?
	csel	x10,x4,x10,ne
	csel	x11,x5,x11,ne
	csel	x12,x6,x12,ne
	csel	x13,x7,x13,ne
	csel	x14,x8,x14,ne
	csel	x15,x9,x15,ne
	cmp	x28,#0			// ~, remember?
	csel	x16,x10,x16,ne
	csel	x17,x11,x17,ne
	csel	x19,x12,x19,ne
	csel	x20,x13,x20,ne
	csel	x21,x14,x21,ne
	csel	x22,x15,x22,ne
	stp	x16,x17,[x24,#0]
	stp	x19,x20,[x24,#0+16]
	stp	x21,x22,[x24,#0+32]
	ldp	x4,x5,[sp,#96]
	ldp	x6,x7,[sp,#96+16]
	ldp	x8,x9,[sp,#96+32]
	// res
	ldp	x10,x11,[x26,#48]
	ldp	x12,x13,[x26,#48+16]
	ldp	x14,x15,[x26,#48+32]
	// in2
	ldp	x16,x17,[x25,#48]	// in1
	ldp	x19,x20,[x25,#48+16]
	ldp	x21,x22,[x25,#48+32]
	cmp	x27,#0			// ~, remember?
	csel	x10,x4,x10,ne
	csel	x11,x5,x11,ne
	csel	x12,x6,x12,ne
	csel	x13,x7,x13,ne
	csel	x14,x8,x14,ne
	csel	x15,x9,x15,ne
	cmp	x28,#0			// ~, remember?
	csel	x16,x10,x16,ne
	csel	x17,x11,x17,ne
	csel	x19,x12,x19,ne
	csel	x20,x13,x20,ne
	csel	x21,x14,x21,ne
	csel	x22,x15,x22,ne
	stp	x16,x17,[x24,#48]
	stp	x19,x20,[x24,#48+16]
	stp	x21,x22,[x24,#48+32]
	ldp	x4,x5,[sp,#144]
	ldp	x6,x7,[sp,#144+16]
	ldp	x8,x9,[sp,#144+32]
	// res
	ldp	x10,x11,[x26,#96]
	ldp	x12,x13,[x26,#96+16]
	ldp	x14,x15,[x26,#96+32]
	// in2
	ldp	x16,x17,[x25,#96]	// in1
	ldp	x19,x20,[x25,#96+16]
	ldp	x21,x22,[x25,#96+32]
	cmp	x27,#0			// ~, remember?
	csel	x10,x4,x10,ne
	csel	x11,x5,x11,ne
	csel	x12,x6,x12,ne
	csel	x13,x7,x13,ne
	csel	x14,x8,x14,ne
	csel	x15,x9,x15,ne
	cmp	x28,#0			// ~, remember?
	csel	x16,x10,x16,ne
	csel	x17,x11,x17,ne
	csel	x19,x12,x19,ne
	csel	x20,x13,x20,ne
	csel	x21,x14,x21,ne
	csel	x22,x15,x22,ne
	stp	x16,x17,[x24,#96]
	stp	x19,x20,[x24,#96+16]
	stp	x21,x22,[x24,#96+32]

.Ladd_done:
	add	sp,x29,#0		// destroy frame
	ldp	x19,x20,[x29,#16]
	ldp	x21,x22,[x29,#32]
	ldp	x23,x24,[x29,#48]
	ldp	x25,x26,[x29,#64]
	ldp	x27,x28,[x29,#80]
	ldp	x29,x30,[sp],#96
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_point_add,.-ecp_nistz384_point_add
.globl	ecp_nistz384_point_add_affine
.hidden	ecp_nistz384_point_add_affine
.type	ecp_nistz384_point_add_affine,%function
.align	5
ecp_nistz384_point_add_affine:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-96]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]
	stp	x25,x26,[sp,#64]
	stp	x27,x28,[sp,#80]
	sub	sp,sp,#528

	mov	x24,x0
	mov	x25,x1
	mov	x26,x2

	ldp	x4,x5,[x1,#96]
	ldp	x6,x7,[x1,#96+16]
	ldp	x8,x9,[x1,#96+32]
	// in1_z
	orr	x10,x4,x5
	orr	x12,x6,x7
	orr	x14,x8,x9
	orr	x10,x10,x12
	orr	x27,x10,x14
	cmp	x27,#0
	csetm	x27,ne		// ~in1infty

	ldp	x16,x17,[x2]	// in2_x
	ldp	x19,x20,[x2,#16]
	ldp	x21,x22,[x2,#32]
	ldp	x10,x11,[x2,#48]	// in2_y
	ldp	x12,x13,[x2,#64]
	ldp	x14,x15,[x2,#80]
	orr	x16,x16,x17
	orr	x19,x19,x20
	orr	x21,x21,x22
	orr	x10,x10,x11
	orr	x12,x12,x13
	orr	x14,x14,x15
	orr	x16,x16,x19
	orr	x10,x10,x12
	orr	x16,x16,x21
	orr	x10,x10,x14
	orr	x28,x16,x10
	cmp	x28,#0
	csetm	x28,ne		// ~in2infty

	add	x0,sp,#240
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Z1sqr, in1_z);

	mov	x4,x16
	mov	x5,x17
	mov	x6,x19
	mov	x7,x20
	mov	x8,x21
	mov	x9,x22
	ldr	x3,[x26]
	add	x2,x26,#0
	add	x0,sp,#192
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, Z1sqr, in2_x);

	add	x2,x25,#0
	ldr	x3,[x25,#96]	// forward load for p384_mul_mont
	ldp	x4,x5,[sp,#240]
	ldp	x6,x7,[sp,#240+16]
	ldp	x8,x9,[sp,#240+32]
	add	x0,sp,#288
	bl	__ecp_nistz384_sub_from	// p384_sub(H, U2, in1_x);

	add	x2,x25,#96
	add	x0,sp,#240
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, Z1sqr, in1_z);

	ldr	x3,[x25,#96]
	ldp	x4,x5,[sp,#288]
	ldp	x6,x7,[sp,#288+16]
	ldp	x8,x9,[sp,#288+32]
	add	x2,x25,#96
	add	x0,sp,#144
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_z, H, in1_z);

	ldr	x3,[x26,#48]
	ldp	x4,x5,[sp,#240]
	ldp	x6,x7,[sp,#240+16]
	ldp	x8,x9,[sp,#240+32]
	add	x2,x26,#48
	add	x0,sp,#240
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, S2, in2_y);

	add	x2,x25,#48
	// forward load for p384_sqr_mont
	ldp	x4,x5,[sp,#288]
	ldp	x6,x7,[sp,#288+16]
	ldp	x8,x9,[sp,#288+32]
	add	x0,sp,#336
	bl	__ecp_nistz384_sub_from	// p384_sub(R, S2, in1_y);

	add	x0,sp,#384
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Hsqr, H);

	ldp	x4,x5,[sp,#336]
	ldp	x6,x7,[sp,#336+16]
	ldp	x8,x9,[sp,#336+32]
	add	x0,sp,#480
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Rsqr, R);

	ldr	x3,[sp,#288]
	ldp	x4,x5,[sp,#384]
	ldp	x6,x7,[sp,#384+16]
	ldp	x8,x9,[sp,#384+32]
	add	x2,sp,#288
	add	x0,sp,#432
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(Hcub, Hsqr, H);

	ldr	x3,[x25]
	ldp	x4,x5,[sp,#384]
	ldp	x6,x7,[sp,#384+16]
	ldp	x8,x9,[sp,#384+32]
	add	x2,x25,#0
	add	x0,sp,#192
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, in1_x, Hsqr);

	mov	x10,x16
	mov	x11,x17
	mov	x12,x19
	mov	x13,x20
	mov	x14,x21
	mov	x15,x22
	add	x0,sp,#384
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(Hsqr, U2);

	add	x2,sp,#480
	add	x0,sp,#48
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_x, Rsqr, Hsqr);

	add	x2,sp,#432
	bl	__ecp_nistz384_sub_from	//  p384_sub(res_x, res_x, Hcub);

	add	x2,sp,#192
	ldr	x3,[x25,#48]	// forward load for p384_mul_mont
	ldp	x4,x5,[sp,#432]
	ldp	x6,x7,[sp,#432+16]
	ldp	x8,x9,[sp,#432+32]
	add	x0,sp,#96
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_y, U2, res_x);

	add	x2,x25,#48
	add	x0,sp,#240
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, in1_y, Hcub);

	ldr	x3,[sp,#336]
	ldp	x4,x5,[sp,#96]
	ldp	x6,x7,[sp,#96+16]
	ldp	x8,x9,[sp,#96+32]
	add	x2,sp,#336
	add	x0,sp,#96
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_y, res_y, R);

	add	x2,sp,#240
	bl	__ecp_nistz384_sub_from	// p384_sub(res_y, res_y, S2);

	ldp	x4,x5,[sp,#48]
	ldp	x6,x7,[sp,#48+16]
	ldp	x8,x9,[sp,#48+32]
	// res
	ldp	x10,x11,[x26,#0]
	ldp	x12,x13,[x26,#0+16]
	ldp	x14,x15,[x26,#0+32]
	// in2
	ldp	x16,x17,[x25,#0]	// in1
	ldp	x19,x20,[x25,#0+16]
	ldp	x21,x22,[x25,#0+32]
	cmp	x27,#0			// ~, remember?
	csel	x10,x4,x10,ne
	csel	x11,x5,x11,ne
	csel	x12,x6,x12,ne
	csel	x13,x7,x13,ne
	csel	x14,x8,x14,ne
	csel	x15,x9,x15,ne
	cmp	x28,#0			// ~, remember?
	csel	x16,x10,x16,ne
	csel	x17,x11,x17,ne
	csel	x19,x12,x19,ne
	csel	x20,x13,x20,ne
	csel	x21,x14,x21,ne
	csel	x22,x15,x22,ne
	stp	x16,x17,[x24,#0]
	stp	x19,x20,[x24,#0+16]
	stp	x21,x22,[x24,#0+32]
	ldp	x4,x5,[sp,#96]
	ldp	x6,x7,[sp,#96+16]
	ldp	x8,x9,[sp,#96+32]
	// res
	ldp	x10,x11,[x26,#48]
	ldp	x12,x13,[x26,#48+16]
	ldp	x14,x15,[x26,#48+32]
	// in2
	ldp	x16,x17,[x25,#48]	// in1
	ldp	x19,x20,[x25,#48+16]
	ldp	x21,x22,[x25,#48+32]
	cmp	x27,#0			// ~, remember?
	csel	x10,x4,x10,ne
	csel	x11,x5,x11,ne
	csel	x12,x6,x12,ne
	csel	x13,x7,x13,ne
	csel	x14,x8,x14,ne
	csel	x15,x9,x15,ne
	cmp	x28,#0			// ~, remember?
	csel	x16,x10,x16,ne
	csel	x17,x11,x17,ne
	csel	x19,x12,x19,ne
	csel	x20,x13,x20,ne
	csel	x21,x14,x21,ne
	csel	x22,x15,x22,ne
	stp	x16,x17,[x24,#48]
	stp	x19,x20,[x24,#48+16]
	stp	x21,x22,[x24,#48+32]
	adrp	x26,.Lone_mont
	add	x26,x26,:lo12:.Lone_mont
	sub	x26,x26,#96
	ldp	x4,x5,[sp,#144]
	ldp	x6,x7,[sp,#144+16]
	ldp	x8,x9,[sp,#144+32]
	// res
	ldp	x10,x11,[x26,#96]
	ldp	x12,x13,[x26,#96+16]
	ldp	x14,x15,[x26,#96+32]
	// in2
	ldp	x16,x17,[x25,#96]	// in1
	ldp	x19,x20,[x25,#96+16]
	ldp	x21,x22,[x25,#96+32]
	cmp	x27,#0			// ~, remember?
	csel	x10,x4,x10,ne
	csel	x11,x5,x11,ne
	csel	x12,x6,x12,ne
	csel	x13,x7,x13,ne
	csel	x14,x8,x14,ne
	csel	x15,x9,x15,ne
	cmp	x28,#0			// ~, remember?
	csel	x16,x10,x16,ne
	csel	x17,x11,x17,ne
	csel	x19,x12,x19,ne
	csel	x20,x13,x20,ne
	csel	x21,x14,x21,ne
	csel	x22,x15,x22,ne
	stp	x16,x17,[x24,#96]
	stp	x19,x20,[x24,#96+16]
	stp	x21,x22,[x24,#96+32]
	add	sp,x29,#0		// destroy frame
	ldp	x19,x20,[x29,#16]
	ldp	x21,x22,[x29,#32]
	ldp	x23,x24,[x29,#48]
	ldp	x25,x26,[x29,#64]
	ldp	x27,x28,[x29,#80]
	ldp	x29,x30,[sp],#96
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	ecp_nistz384_point_add_affine,.-ecp_nistz384_point_add_affine
////////////////////////////////////////////////////////////////////////
// void ecp_nistz384_select_w5(uint64_t *val, uint64_t *in_t, int index);
.globl	ecp_nistz384_select_w5
.hidden	ecp_nistz384_select_w5
.type	ecp_nistz384_select_w5,%function
.align	4
ecp_nistz384_select_w5:
	AARCH64_VALID_CALL_TARGET

    // x10 := x0
    // w9 := 0; loop counter and incremented internal index
	mov	x10, x0
	mov	w9, #0

    // [v16-v24] := 0
	movi	v16.16b, #0
	movi	v17.16b, #0
	movi	v18.16b, #0
	movi	v19.16b, #0
	movi	v20.16b, #0
	movi	v21.16b, #0
	movi	v22.16b, #0
	movi	v23.16b, #0
	movi	v24.16b, #0

.Lselect_w5_loop:
    // Loop 16 times.

    // Increment index (loop counter); tested at the end of the loop
	add	w9, w9, #1

    // [v25-v28] := Load the first four of the nine 128-bit vectors of a
    //  table entry starting at x1, and advance x1
	ld1	{v25.2d, v26.2d, v27.2d, v28.2d}, [x1],#64

    // x11 := (w9 == w2)? All 1s : All 0s
	cmp	w9, w2
	csetm	x11, eq

    // duplicate mask_64 into Mask (all 0s or all 1s)
	dup	v3.2d, x11

    // [v16-v19] := (Mask == all 1s)? [v25-v28] : [v16-v19]
    // i.e., values in output registers will remain the same if w9 != w2
	bit	v16.16b, v25.16b, v3.16b
	bit	v17.16b, v26.16b, v3.16b

	bit	v18.16b, v27.16b, v3.16b
	bit	v19.16b, v28.16b, v3.16b

    // continue loading ...
	ld1	{v25.2d, v26.2d, v27.2d, v28.2d}, [x1],#64

	bit	v20.16b, v25.16b, v3.16b
	bit	v21.16b, v26.16b, v3.16b

	bit	v22.16b, v27.16b, v3.16b
	bit	v23.16b, v28.16b, v3.16b

	ld1	{v25.2d}, [x1],#16

	bit	v24.16b, v25.16b, v3.16b

    // If bit #4 is not 0 (i.e. idx_ctr < 16) loop back
	tbz	w9, #4, .Lselect_w5_loop

    // Write [v16-v24] to memory at the output pointer
	st1	{v16.2d, v17.2d, v18.2d, v19.2d}, [x10],#64
	st1	{v20.2d, v21.2d, v22.2d, v23.2d}, [x10],#64
	st1	{v24.2d}, [x10]

	ret
.size	ecp_nistz384_select_w5,.-ecp_nistz384_select_w5


////////////////////////////////////////////////////////////////////////
// void ecp_nistz384_select_affine(P384_POINT_AFFINE *val,
//                                 const P384_POINT_AFFINE *in_t,
//                                 int index, size_t count);
.globl	ecp_nistz384_select_affine
.hidden	ecp_nistz384_select_affine
.type	ecp_nistz384_select_affine,%function
.align	4
ecp_nistz384_select_affine:
	AARCH64_VALID_CALL_TARGET

    // x10 := x0
    // w9 := 0; loop counter and incremented internal index
	mov	x10, x0
	mov	w9, #0

    // [v16-v21] := 0
	movi	v16.16b, #0
	movi	v17.16b, #0
	movi	v18.16b, #0
	movi	v19.16b, #0
	movi	v20.16b, #0
	movi	v21.16b, #0

.Lselect_affine_loop:
    // Loop x3 times.

    // Increment index (loop counter); tested at the end of the loop.
    // Writing w9 zero-extends into x9.
	add	w9, w9, #1

    // [v22-v27] := Load a (2*384-bit = 6*128-bit) table entry starting at x1
    //  and advance x1 to point to the next entry
	ld1	{v22.2d, v23.2d, v24.2d, v25.2d}, [x1],#64

    // x11 := (w9 == w2)? All 1s : All 0s
	cmp	w9, w2
	csetm	x11, eq

    // continue loading ...
	ld1	{v26.2d, v27.2d}, [x1],#32

    // duplicate mask_64 into Mask (all 0s or all 1s)
	dup	v3.2d, x11

    // [v16-v19] := (Mask == all 1s)? [v22-v25] : [v16-v19]
    // i.e., values in output registers will remain the same if w9 != w2
	bit	v16.16b, v22.16b, v3.16b
	bit	v17.16b, v23.16b, v3.16b

	bit	v18.16b, v24.16b, v3.16b
	bit	v19.16b, v25.16b, v3.16b

	bit	v20.16b, v26.16b, v3.16b
	bit	v21.16b, v27.16b, v3.16b

    // Loop while x9 < x3.
	cmp	x9, x3
	b.lo	.Lselect_affine_loop

    // Write [v16-v21] to memory at the output pointer
	st1	{v16.2d, v17.2d, v18.2d, v19.2d}, [x10],#64
	st1	{v20.2d, v21.2d}, [x10]

	ret
.size	ecp_nistz384_select_affine,.-ecp_nistz384_select_affine
#endif  // !OPENSSL_NO_ASM && defined(OPENSSL_AARCH64) && defined(__ELF__)
