// This file is generated from a similarly-named Perl script in the BoringSSL
// source tree. Do not edit by hand.

#include <openssl/asm_base.h>

#if !defined(OPENSSL_NO_ASM) && defined(OPENSSL_X86_64) && defined(__ELF__)
.text	

// The polynomial
.section	.rodata
.align	64
p384_constants:
.Lpoly:
.quad	0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff
.quad	0xffffffffffffffff, 0xffffffffffffffff

.align	32
.LOne:
.long	1,1,1,1,1,1,1,1
.LTwo:
.long	2,2,2,2,2,2,2,2
.LONE_mont:
.quad	0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001, 0x0000000000000000
.quad	0x0000000000000000, 0x0000000000000000
.text	

// ############################################################################## 
// void ecp_nistz384_neg(uint64_t res[6], uint64_t a[6]);
.globl	ecp_nistz384_neg
.hidden ecp_nistz384_neg
.type	ecp_nistz384_neg,@function
.align	32
ecp_nistz384_neg:
.cfi_startproc	
_CET_ENDBR
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-16
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-24
.Lneg_body:

// The result is P-a, masked to zero for a = 0.
	movq	0(%rsi),%rax
	orq	8(%rsi),%rax
	orq	16(%rsi),%rax
	orq	24(%rsi),%rax
	orq	32(%rsi),%rax
	orq	40(%rsi),%rax
	negq	%rax
	sbbq	%rax,%rax  // -1 if a is non-zero, 0 otherwise

	movq	.Lpoly+0(%rip),%r8
	subq	0(%rsi),%r8
	movq	.Lpoly+8(%rip),%r9
	sbbq	8(%rsi),%r9
	movq	.Lpoly+16(%rip),%r10
	sbbq	16(%rsi),%r10
	movq	$-1,%r11
	sbbq	24(%rsi),%r11
	movq	$-1,%r12
	sbbq	32(%rsi),%r12
	movq	$-1,%r13
	sbbq	40(%rsi),%r13

	andq	%rax,%r8
	andq	%rax,%r9
	andq	%rax,%r10
	andq	%rax,%r11
	andq	%rax,%r12
	andq	%rax,%r13

	movq	%r8,0(%rdi)
	movq	%r9,8(%rdi)
	movq	%r10,16(%rdi)
	movq	%r11,24(%rdi)
	movq	%r12,32(%rdi)
	movq	%r13,40(%rdi)

	movq	0(%rsp),%r13
.cfi_restore	%r13
	movq	8(%rsp),%r12
.cfi_restore	%r12
	leaq	16(%rsp),%rsp
.cfi_adjust_cfa_offset	-16
.Lneg_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_neg,.-ecp_nistz384_neg
// ############################################################################## 
// void ecp_nistz384_mul_mont(
// uint64_t res[6],
// uint64_t a[6],
// uint64_t b[6]);

.globl	ecp_nistz384_mul_mont_nohw
.hidden ecp_nistz384_mul_mont_nohw
.type	ecp_nistz384_mul_mont_nohw,@function
.align	32
ecp_nistz384_mul_mont_nohw:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$48+8,%rsp
.cfi_adjust_cfa_offset	48+8
.Lmulq_body:
	movq	%rdx,%rbp
	movq	0(%rbp),%rcx

	call	__ecp_nistz384_mul_montq

	leaq	104(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lmulq_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_mul_mont_nohw,.-ecp_nistz384_mul_mont_nohw

.type	__ecp_nistz384_mul_montq,@function
.align	32
__ecp_nistz384_mul_montq:
.cfi_startproc	
// #######################################################################
// Multiply by b[0]
	movq	%rcx,%rax
	mulq	0(%rsi)
	movq	%rax,%r15
	movq	%rdx,%r8
	movq	%rcx,%rax
	mulq	8(%rsi)
	addq	%rax,%r8
	adcq	$0,%rdx
	movq	%rdx,%r9
	movq	%rcx,%rax
	mulq	16(%rsi)
	addq	%rax,%r9
	adcq	$0,%rdx
	movq	%rdx,%r10
	movq	%rcx,%rax
	mulq	24(%rsi)
	addq	%rax,%r10
	adcq	$0,%rdx
	movq	%rdx,%r11
	movq	%rcx,%rax
	mulq	32(%rsi)
	addq	%rax,%r11
	adcq	$0,%rdx
	movq	%rdx,%r12
	movq	%rcx,%rax
	mulq	40(%rsi)
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%r14
	xorq	%r13,%r13
// #######################################################################
// Reduction step 0
	movq	%r15,%rax
	shlq	$32,%rax  // L
	movq	%r15,%rcx
	shrq	$32,%rcx
	addl	%r15d,%ecx  // H, carry is c
	leaq	(%r15,%rax,1),%r15  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r15,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r8
	sbbq	%rcx,%r9
	sbbq	%rdx,%r10
	setc	%r13b
	movq	%r15,8+0(%rsp)  // save the digit for the final addition
	xorq	%r15,%r15
// #######################################################################
// Multiply by b[1]
	movq	8(%rbp),%rcx
	xorl	%ebx,%ebx
	movq	%rcx,%rax
	mulq	0(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r8
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	8(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r9
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	16(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r10
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	24(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r11
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	32(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	40(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r14
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rbx,%r15
// #######################################################################
// Reduction step 1
	movq	%r8,%rax
	shlq	$32,%rax  // L
	movq	%r8,%rcx
	shrq	$32,%rcx
	addl	%r8d,%ecx  // H, carry is c
	leaq	(%r8,%rax,1),%r8  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r8,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r9
	sbbq	%rcx,%r10
	sbbq	%rdx,%r11
	setc	%r13b
	movq	%r8,8+8(%rsp)  // save the digit for the final addition
	xorq	%r8,%r8
// #######################################################################
// Multiply by b[2]
	movq	16(%rbp),%rcx
	xorl	%ebx,%ebx
	movq	%rcx,%rax
	mulq	0(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r9
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	8(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r10
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	16(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r11
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	24(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	32(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r14
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	40(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r15
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rbx,%r8
// #######################################################################
// Reduction step 2
	movq	%r9,%rax
	shlq	$32,%rax  // L
	movq	%r9,%rcx
	shrq	$32,%rcx
	addl	%r9d,%ecx  // H, carry is c
	leaq	(%r9,%rax,1),%r9  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r9,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r10
	sbbq	%rcx,%r11
	sbbq	%rdx,%r12
	setc	%r13b
	movq	%r9,8+16(%rsp)  // save the digit for the final addition
	xorq	%r9,%r9
// #######################################################################
// Multiply by b[3]
	movq	24(%rbp),%rcx
	xorl	%ebx,%ebx
	movq	%rcx,%rax
	mulq	0(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r10
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	8(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r11
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	16(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	24(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r14
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	32(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r15
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	40(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r8
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rbx,%r9
// #######################################################################
// Reduction step 3
	movq	%r10,%rax
	shlq	$32,%rax  // L
	movq	%r10,%rcx
	shrq	$32,%rcx
	addl	%r10d,%ecx  // H, carry is c
	leaq	(%r10,%rax,1),%r10  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r10,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r11
	sbbq	%rcx,%r12
	sbbq	%rdx,%r14
	setc	%r13b
	movq	%r10,8+24(%rsp)  // save the digit for the final addition
	xorq	%r10,%r10
// #######################################################################
// Multiply by b[4]
	movq	32(%rbp),%rcx
	xorl	%ebx,%ebx
	movq	%rcx,%rax
	mulq	0(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r11
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	8(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	16(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r14
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	24(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r15
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	32(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r8
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	40(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r9
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rbx,%r10
// #######################################################################
// Reduction step 4
	movq	%r11,%rax
	shlq	$32,%rax  // L
	movq	%r11,%rcx
	shrq	$32,%rcx
	addl	%r11d,%ecx  // H, carry is c
	leaq	(%r11,%rax,1),%r11  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r11,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r12
	sbbq	%rcx,%r14
	sbbq	%rdx,%r15
	setc	%r13b
	movq	%r11,8+32(%rsp)  // save the digit for the final addition
	xorq	%r11,%r11
// #######################################################################
// Multiply by b[5]
	movq	40(%rbp),%rcx
	xorl	%ebx,%ebx
	movq	%rcx,%rax
	mulq	0(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	8(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r14
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	16(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r15
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	24(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r8
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	32(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r9
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,%rax
	mulq	40(%rsi)
	addq	%rbx,%rax
	adcq	$0,%rdx
	addq	%rax,%r10
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rbx,%r11
// #######################################################################
// Reduction step 5
	movq	%r12,%rax
	shlq	$32,%rax  // L
	movq	%r12,%rcx
	shrq	$32,%rcx
	addl	%r12d,%ecx  // H, carry is c
	leaq	(%r12,%rax,1),%r12  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r12,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r14
	sbbq	%rcx,%r15
	sbbq	%rdx,%r8
	setc	%r13b
	movq	%r12,8+40(%rsp)  // save the digit for the final addition
// #######################################################################
// Apply the deferred borrow and add the digits times 2^384
	sbbq	$0,%r9
	sbbq	$0,%r10
	sbbq	$0,%r11
	sbbq	%r12,%r12
	addq	8+0(%rsp),%r14
	adcq	8+8(%rsp),%r15
	adcq	8+16(%rsp),%r8
	adcq	8+24(%rsp),%r9
	adcq	8+32(%rsp),%r10
	adcq	8+40(%rsp),%r11
	adcq	$0,%r12

// #######################################################################
// Branch-less conditional subtraction of P
	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_mul_montq,.-__ecp_nistz384_mul_montq
// ############################################################################## 
// void ecp_nistz384_sqr_mont(
// uint64_t res[6],
// uint64_t a[6]);

.globl	ecp_nistz384_sqr_mont_nohw
.hidden ecp_nistz384_sqr_mont_nohw
.type	ecp_nistz384_sqr_mont_nohw,@function
.align	32
ecp_nistz384_sqr_mont_nohw:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$96+8,%rsp
.cfi_adjust_cfa_offset	96+8
.Lsqrq_body:
	movq	0(%rsi),%r14
	movq	8(%rsi),%r15
	movq	16(%rsi),%r8
	movq	24(%rsi),%r9
	movq	32(%rsi),%r10
	movq	40(%rsi),%r11

	call	__ecp_nistz384_sqr_montq

	leaq	152(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lsqrq_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_sqr_mont_nohw,.-ecp_nistz384_sqr_mont_nohw

.type	__ecp_nistz384_sqr_montq,@function
.align	32
__ecp_nistz384_sqr_montq:
.cfi_startproc	
	movq	%r14,%rax
	mulq	%r15  // a[0]*a[1]
	movq	%rax,16(%rsp)
	movq	%rdx,%rcx
	movq	%r14,%rax
	mulq	%r8  // a[0]*a[2]
	addq	%rax,%rcx
	adcq	$0,%rdx
	movq	%rdx,%r12
	movq	%r14,%rax
	mulq	%r9  // a[0]*a[3]
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%r13
	movq	%r14,%rax
	mulq	%r10  // a[0]*a[4]
	addq	%rax,%r13
	adcq	$0,%rdx
	movq	%rdx,%rsi
	movq	%r14,%rax
	mulq	%r11  // a[0]*a[5]
	addq	%rax,%rsi
	adcq	$0,%rdx
	movq	%rdx,%rbx
	movq	%rcx,24(%rsp)
	movq	%r15,%rax
	mulq	%r8  // a[1]*a[2]
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r15,%rax
	mulq	%r9  // a[1]*a[3]
	addq	%rcx,%rax
	adcq	$0,%rdx
	addq	%rax,%r13
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r15,%rax
	mulq	%r10  // a[1]*a[4]
	addq	%rcx,%rax
	adcq	$0,%rdx
	addq	%rax,%rsi
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r15,%rax
	mulq	%r11  // a[1]*a[5]
	addq	%rcx,%rax
	adcq	$0,%rdx
	addq	%rax,%rbx
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r12,32(%rsp)
	movq	%r13,40(%rsp)
	movq	%rcx,%r12
	movq	%r8,%rax
	mulq	%r9  // a[2]*a[3]
	addq	%rax,%rsi
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r8,%rax
	mulq	%r10  // a[2]*a[4]
	addq	%rcx,%rax
	adcq	$0,%rdx
	addq	%rax,%rbx
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r8,%rax
	mulq	%r11  // a[2]*a[5]
	addq	%rcx,%rax
	adcq	$0,%rdx
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%rsi,48(%rsp)
	movq	%rbx,56(%rsp)
	movq	%rcx,%rsi
	movq	%r9,%rax
	mulq	%r10  // a[3]*a[4]
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r9,%rax
	mulq	%r11  // a[3]*a[5]
	addq	%rcx,%rax
	adcq	$0,%rdx
	addq	%rax,%rsi
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r12,64(%rsp)
	movq	%rsi,72(%rsp)
	movq	%rcx,%r12
	movq	%r10,%rax
	mulq	%r11  // a[4]*a[5]
	addq	%rax,%r12
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r12,80(%rsp)
	movq	%rcx,88(%rsp)
	movq	16(%rsp),%rax
	addq	%rax,%rax
	movq	%rax,16(%rsp)
	movq	24(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,24(%rsp)
	movq	32(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,32(%rsp)
	movq	40(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,40(%rsp)
	movq	48(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,48(%rsp)
	movq	56(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,56(%rsp)
	movq	64(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,64(%rsp)
	movq	72(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,72(%rsp)
	movq	80(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,80(%rsp)
	movq	88(%rsp),%rax
	adcq	%rax,%rax
	movq	%rax,88(%rsp)
	movl	$0,%eax
	adcq	$0,%rax
	movq	%rax,96(%rsp)

	movq	%r14,%rax
	mulq	%rax  // a[0]*a[0]
	movq	%rax,8(%rsp)
	movq	%rdx,%rcx
	movq	%r15,%rax
	mulq	%rax  // a[1]*a[1]
	addq	%rcx,16(%rsp)
	adcq	%rax,24(%rsp)
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r8,%rax
	mulq	%rax  // a[2]*a[2]
	addq	%rcx,32(%rsp)
	adcq	%rax,40(%rsp)
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r9,%rax
	mulq	%rax  // a[3]*a[3]
	addq	%rcx,48(%rsp)
	adcq	%rax,56(%rsp)
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r10,%rax
	mulq	%rax  // a[4]*a[4]
	addq	%rcx,64(%rsp)
	adcq	%rax,72(%rsp)
	adcq	$0,%rdx
	movq	%rdx,%rcx
	movq	%r11,%rax
	mulq	%rax  // a[5]*a[5]
	addq	%rcx,80(%rsp)
	adcq	%rax,88(%rsp)
	adcq	$0,%rdx
	movq	%rdx,%rcx
	addq	%rcx,96(%rsp)
// #########################################
// Now the reduction
	movq	8(%rsp),%r14
	movq	16(%rsp),%r15
	movq	24(%rsp),%r8
	movq	32(%rsp),%r9
	movq	40(%rsp),%r10
	movq	48(%rsp),%r11
	movq	56(%rsp),%r12
	movq	64(%rsp),%r13
	movq	72(%rsp),%rsi
	xorl	%ebx,%ebx
// #########################################
// Reduction step 0
	movq	%r14,%rax
	shlq	$32,%rax  // L
	movq	%r14,%rcx
	shrq	$32,%rcx
	addl	%r14d,%ecx  // H, carry is c
	leaq	(%r14,%rax,1),%r14  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r14,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r15
	sbbq	%rcx,%r8
	sbbq	%rdx,%r9
	setc	%bl
// #########################################
// Reduction step 1
	movq	%r15,%rax
	shlq	$32,%rax  // L
	movq	%r15,%rcx
	shrq	$32,%rcx
	addl	%r15d,%ecx  // H, carry is c
	leaq	(%r15,%rax,1),%r15  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r15,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r8
	sbbq	%rcx,%r9
	sbbq	%rdx,%r10
	setc	%bl
// #########################################
// Reduction step 2
	movq	%r8,%rax
	shlq	$32,%rax  // L
	movq	%r8,%rcx
	shrq	$32,%rcx
	addl	%r8d,%ecx  // H, carry is c
	leaq	(%r8,%rax,1),%r8  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r8,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r9
	sbbq	%rcx,%r10
	sbbq	%rdx,%r11
	setc	%bl
// #########################################
// Reduction step 3
	movq	%r9,%rax
	shlq	$32,%rax  // L
	movq	%r9,%rcx
	shrq	$32,%rcx
	addl	%r9d,%ecx  // H, carry is c
	leaq	(%r9,%rax,1),%r9  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r9,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r10
	sbbq	%rcx,%r11
	sbbq	%rdx,%r12
	setc	%bl
// #########################################
// Reduction step 4
	movq	%r10,%rax
	shlq	$32,%rax  // L
	movq	%r10,%rcx
	shrq	$32,%rcx
	addl	%r10d,%ecx  // H, carry is c
	leaq	(%r10,%rax,1),%r10  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r10,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r11
	sbbq	%rcx,%r12
	sbbq	%rdx,%r13
	setc	%bl
// #########################################
// Reduction step 5
	movq	%r11,%rax
	shlq	$32,%rax  // L
	movq	%r11,%rcx
	shrq	$32,%rcx
	addl	%r11d,%ecx  // H, carry is c
	leaq	(%r11,%rax,1),%r11  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r11,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r12
	sbbq	%rcx,%r13
	sbbq	%rdx,%rsi
	setc	%bl
// #########################################
// Add the digits times 2^384
	movq	80(%rsp),%rax
	sbbq	$0,%rax
	movq	88(%rsp),%rcx
	sbbq	$0,%rcx
	movq	96(%rsp),%rdx
	sbbq	$0,%rdx
	sbbq	%rbx,%rbx
	addq	%r12,%r14
	adcq	%r13,%r15
	adcq	%rsi,%r8
	adcq	%rax,%r9
	adcq	%rcx,%r10
	adcq	%rdx,%r11
	adcq	$0,%rbx
	movq	%rbx,%r12

// #########################################
// Branch-less conditional subtraction of P
	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_sqr_montq,.-__ecp_nistz384_sqr_montq
// ############################################################################## 
// void ecp_nistz384_mul_mont(
// uint64_t res[6],
// uint64_t a[6],
// uint64_t b[6]);

.globl	ecp_nistz384_mul_mont_adx
.hidden ecp_nistz384_mul_mont_adx
.type	ecp_nistz384_mul_mont_adx,@function
.align	32
ecp_nistz384_mul_mont_adx:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$48+8,%rsp
.cfi_adjust_cfa_offset	48+8
.Lmulx_body:
	movq	%rdx,%rbp
	movq	0(%rbp),%rdx

	call	__ecp_nistz384_mul_montx

	leaq	104(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lmulx_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_mul_mont_adx,.-ecp_nistz384_mul_mont_adx

.type	__ecp_nistz384_mul_montx,@function
.align	32
__ecp_nistz384_mul_montx:
.cfi_startproc	
// #######################################################################
// Multiply by b[0]
	mulxq	0(%rsi),%r15,%r8
	mulxq	8(%rsi),%rax,%r9
	addq	%rax,%r8
	mulxq	16(%rsi),%rax,%r10
	adcq	%rax,%r9
	mulxq	24(%rsi),%rax,%r11
	adcq	%rax,%r10
	mulxq	32(%rsi),%rax,%r12
	adcq	%rax,%r11
	mulxq	40(%rsi),%rax,%r14
	adcq	%rax,%r12
	adcq	$0,%r14
	xorq	%r13,%r13
// #######################################################################
// Reduction step 0
	movq	%r15,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r15,%rcx
	addl	%r15d,%ecx  // H, carry is c
	leaq	(%r15,%rax,1),%r15  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r15,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r8
	sbbq	%rcx,%r9
	sbbq	%rdx,%r10
	setc	%r13b
	movq	%r15,8+0(%rsp)  // save the digit for the final addition
	xorq	%r15,%r15
// #######################################################################
// Multiply by b[1]
	movq	8(%rbp),%rdx
	xorl	%ebx,%ebx
	mulxq	0(%rsi),%rax,%rcx
	adcxq	%rax,%r8
	adoxq	%rcx,%r9
	mulxq	8(%rsi),%rax,%rcx
	adcxq	%rax,%r9
	adoxq	%rcx,%r10
	mulxq	16(%rsi),%rax,%rcx
	adcxq	%rax,%r10
	adoxq	%rcx,%r11
	mulxq	24(%rsi),%rax,%rcx
	adcxq	%rax,%r11
	adoxq	%rcx,%r12
	mulxq	32(%rsi),%rax,%rcx
	adcxq	%rax,%r12
	adoxq	%rcx,%r14
	mulxq	40(%rsi),%rax,%rcx
	adcxq	%rax,%r14
	adoxq	%rcx,%r15
	adcxq	%rbx,%r15
// #######################################################################
// Reduction step 1
	movq	%r8,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r8,%rcx
	addl	%r8d,%ecx  // H, carry is c
	leaq	(%r8,%rax,1),%r8  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r8,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r9
	sbbq	%rcx,%r10
	sbbq	%rdx,%r11
	setc	%r13b
	movq	%r8,8+8(%rsp)  // save the digit for the final addition
	xorq	%r8,%r8
// #######################################################################
// Multiply by b[2]
	movq	16(%rbp),%rdx
	xorl	%ebx,%ebx
	mulxq	0(%rsi),%rax,%rcx
	adcxq	%rax,%r9
	adoxq	%rcx,%r10
	mulxq	8(%rsi),%rax,%rcx
	adcxq	%rax,%r10
	adoxq	%rcx,%r11
	mulxq	16(%rsi),%rax,%rcx
	adcxq	%rax,%r11
	adoxq	%rcx,%r12
	mulxq	24(%rsi),%rax,%rcx
	adcxq	%rax,%r12
	adoxq	%rcx,%r14
	mulxq	32(%rsi),%rax,%rcx
	adcxq	%rax,%r14
	adoxq	%rcx,%r15
	mulxq	40(%rsi),%rax,%rcx
	adcxq	%rax,%r15
	adoxq	%rcx,%r8
	adcxq	%rbx,%r8
// #######################################################################
// Reduction step 2
	movq	%r9,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r9,%rcx
	addl	%r9d,%ecx  // H, carry is c
	leaq	(%r9,%rax,1),%r9  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r9,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r10
	sbbq	%rcx,%r11
	sbbq	%rdx,%r12
	setc	%r13b
	movq	%r9,8+16(%rsp)  // save the digit for the final addition
	xorq	%r9,%r9
// #######################################################################
// Multiply by b[3]
	movq	24(%rbp),%rdx
	xorl	%ebx,%ebx
	mulxq	0(%rsi),%rax,%rcx
	adcxq	%rax,%r10
	adoxq	%rcx,%r11
	mulxq	8(%rsi),%rax,%rcx
	adcxq	%rax,%r11
	adoxq	%rcx,%r12
	mulxq	16(%rsi),%rax,%rcx
	adcxq	%rax,%r12
	adoxq	%rcx,%r14
	mulxq	24(%rsi),%rax,%rcx
	adcxq	%rax,%r14
	adoxq	%rcx,%r15
	mulxq	32(%rsi),%rax,%rcx
	adcxq	%rax,%r15
	adoxq	%rcx,%r8
	mulxq	40(%rsi),%rax,%rcx
	adcxq	%rax,%r8
	adoxq	%rcx,%r9
	adcxq	%rbx,%r9
// #######################################################################
// Reduction step 3
	movq	%r10,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r10,%rcx
	addl	%r10d,%ecx  // H, carry is c
	leaq	(%r10,%rax,1),%r10  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r10,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r11
	sbbq	%rcx,%r12
	sbbq	%rdx,%r14
	setc	%r13b
	movq	%r10,8+24(%rsp)  // save the digit for the final addition
	xorq	%r10,%r10
// #######################################################################
// Multiply by b[4]
	movq	32(%rbp),%rdx
	xorl	%ebx,%ebx
	mulxq	0(%rsi),%rax,%rcx
	adcxq	%rax,%r11
	adoxq	%rcx,%r12
	mulxq	8(%rsi),%rax,%rcx
	adcxq	%rax,%r12
	adoxq	%rcx,%r14
	mulxq	16(%rsi),%rax,%rcx
	adcxq	%rax,%r14
	adoxq	%rcx,%r15
	mulxq	24(%rsi),%rax,%rcx
	adcxq	%rax,%r15
	adoxq	%rcx,%r8
	mulxq	32(%rsi),%rax,%rcx
	adcxq	%rax,%r8
	adoxq	%rcx,%r9
	mulxq	40(%rsi),%rax,%rcx
	adcxq	%rax,%r9
	adoxq	%rcx,%r10
	adcxq	%rbx,%r10
// #######################################################################
// Reduction step 4
	movq	%r11,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r11,%rcx
	addl	%r11d,%ecx  // H, carry is c
	leaq	(%r11,%rax,1),%r11  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r11,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r12
	sbbq	%rcx,%r14
	sbbq	%rdx,%r15
	setc	%r13b
	movq	%r11,8+32(%rsp)  // save the digit for the final addition
	xorq	%r11,%r11
// #######################################################################
// Multiply by b[5]
	movq	40(%rbp),%rdx
	xorl	%ebx,%ebx
	mulxq	0(%rsi),%rax,%rcx
	adcxq	%rax,%r12
	adoxq	%rcx,%r14
	mulxq	8(%rsi),%rax,%rcx
	adcxq	%rax,%r14
	adoxq	%rcx,%r15
	mulxq	16(%rsi),%rax,%rcx
	adcxq	%rax,%r15
	adoxq	%rcx,%r8
	mulxq	24(%rsi),%rax,%rcx
	adcxq	%rax,%r8
	adoxq	%rcx,%r9
	mulxq	32(%rsi),%rax,%rcx
	adcxq	%rax,%r9
	adoxq	%rcx,%r10
	mulxq	40(%rsi),%rax,%rcx
	adcxq	%rax,%r10
	adoxq	%rcx,%r11
	adcxq	%rbx,%r11
// #######################################################################
// Reduction step 5
	movq	%r12,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r12,%rcx
	addl	%r12d,%ecx  // H, carry is c
	leaq	(%r12,%rax,1),%r12  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r12,%rcx  // m+H
	adcq	%r13,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r14
	sbbq	%rcx,%r15
	sbbq	%rdx,%r8
	setc	%r13b
	movq	%r12,8+40(%rsp)  // save the digit for the final addition
// #######################################################################
// Apply the deferred borrow and add the digits times 2^384
	sbbq	$0,%r9
	sbbq	$0,%r10
	sbbq	$0,%r11
	sbbq	%r12,%r12
	addq	8+0(%rsp),%r14
	adcq	8+8(%rsp),%r15
	adcq	8+16(%rsp),%r8
	adcq	8+24(%rsp),%r9
	adcq	8+32(%rsp),%r10
	adcq	8+40(%rsp),%r11
	adcq	$0,%r12

// #######################################################################
// Branch-less conditional subtraction of P
	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_mul_montx,.-__ecp_nistz384_mul_montx
// ############################################################################## 
// void ecp_nistz384_sqr_mont(
// uint64_t res[6],
// uint64_t a[6]);

.globl	ecp_nistz384_sqr_mont_adx
.hidden ecp_nistz384_sqr_mont_adx
.type	ecp_nistz384_sqr_mont_adx,@function
.align	32
ecp_nistz384_sqr_mont_adx:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$96+8,%rsp
.cfi_adjust_cfa_offset	96+8
.Lsqrx_body:
	movq	0(%rsi),%r14
	movq	8(%rsi),%r15
	movq	16(%rsi),%r8
	movq	24(%rsi),%r9
	movq	32(%rsi),%r10
	movq	40(%rsi),%r11

	call	__ecp_nistz384_sqr_montx

	leaq	152(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lsqrx_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_sqr_mont_adx,.-ecp_nistz384_sqr_mont_adx

.type	__ecp_nistz384_sqr_montx,@function
.align	32
__ecp_nistz384_sqr_montx:
.cfi_startproc	
	movq	%r14,%rdx
	mulxq	%r15,%rax,%rcx  // a[0]*a[1]
	movq	%rax,16(%rsp)
	mulxq	%r8,%rax,%r12  // a[0]*a[2]
	addq	%rax,%rcx
	mulxq	%r9,%rax,%r13  // a[0]*a[3]
	adcq	%rax,%r12
	mulxq	%r10,%rax,%rsi  // a[0]*a[4]
	adcq	%rax,%r13
	mulxq	%r11,%rax,%rbx  // a[0]*a[5]
	adcq	%rax,%rsi
	adcq	$0,%rbx
	movq	%rcx,24(%rsp)
	movq	%r15,%rdx
	xorl	%eax,%eax
	mulxq	%r8,%rax,%rcx  // a[1]*a[2]
	adcxq	%rax,%r12
	adoxq	%rcx,%r13
	mulxq	%r9,%rax,%rcx  // a[1]*a[3]
	adcxq	%rax,%r13
	adoxq	%rcx,%rsi
	mulxq	%r10,%rax,%rcx  // a[1]*a[4]
	adcxq	%rax,%rsi
	adoxq	%rcx,%rbx
	mulxq	%r11,%rax,%rcx  // a[1]*a[5]
	adcxq	%rax,%rbx
	movl	$0,%eax
	adoxq	%rax,%rcx
	adcq	$0,%rcx
	movq	%r12,32(%rsp)
	movq	%r13,40(%rsp)
	movq	%rcx,%r12
	movq	%r8,%rdx
	xorl	%eax,%eax
	mulxq	%r9,%rax,%rcx  // a[2]*a[3]
	adcxq	%rax,%rsi
	adoxq	%rcx,%rbx
	mulxq	%r10,%rax,%rcx  // a[2]*a[4]
	adcxq	%rax,%rbx
	adoxq	%rcx,%r12
	mulxq	%r11,%rax,%rcx  // a[2]*a[5]
	adcxq	%rax,%r12
	movl	$0,%eax
	adoxq	%rax,%rcx
	adcq	$0,%rcx
	movq	%rsi,48(%rsp)
	movq	%rbx,56(%rsp)
	movq	%rcx,%rsi
	movq	%r9,%rdx
	xorl	%eax,%eax
	mulxq	%r10,%rax,%rcx  // a[3]*a[4]
	adcxq	%rax,%r12
	adoxq	%rcx,%rsi
	mulxq	%r11,%rax,%rcx  // a[3]*a[5]
	adcxq	%rax,%rsi
	movl	$0,%eax
	adoxq	%rax,%rcx
	adcq	$0,%rcx
	movq	%r12,64(%rsp)
	movq	%rsi,72(%rsp)
	movq	%rcx,%r12
	movq	%r10,%rdx
	xorl	%eax,%eax
	mulxq	%r11,%rax,%rcx  // a[4]*a[5]
	adcxq	%rax,%r12
	adcq	$0,%rcx
	movq	%r12,80(%rsp)
	movq	%rcx,88(%rsp)
	xorl	%ebx,%ebx
	movq	%r14,%rdx
	mulxq	%rdx,%rax,%rcx  // a[0]*a[0]
	movq	%rax,8(%rsp)
	movq	16(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rcx,%rbx
	movq	%rbx,16(%rsp)
	movq	%r15,%rdx
	mulxq	%rdx,%rax,%rcx  // a[1]*a[1]
	movq	24(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rax,%rbx
	movq	%rbx,24(%rsp)
	movq	32(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rcx,%rbx
	movq	%rbx,32(%rsp)
	movq	%r8,%rdx
	mulxq	%rdx,%rax,%rcx  // a[2]*a[2]
	movq	40(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rax,%rbx
	movq	%rbx,40(%rsp)
	movq	48(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rcx,%rbx
	movq	%rbx,48(%rsp)
	movq	%r9,%rdx
	mulxq	%rdx,%rax,%rcx  // a[3]*a[3]
	movq	56(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rax,%rbx
	movq	%rbx,56(%rsp)
	movq	64(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rcx,%rbx
	movq	%rbx,64(%rsp)
	movq	%r10,%rdx
	mulxq	%rdx,%rax,%rcx  // a[4]*a[4]
	movq	72(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rax,%rbx
	movq	%rbx,72(%rsp)
	movq	80(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rcx,%rbx
	movq	%rbx,80(%rsp)
	movq	%r11,%rdx
	mulxq	%rdx,%rax,%rcx  // a[5]*a[5]
	movq	88(%rsp),%rbx
	adcxq	%rbx,%rbx
	adoxq	%rax,%rbx
	movq	%rbx,88(%rsp)
	movq	$0,%rbx
	adcxq	%rbx,%rbx
	adoxq	%rcx,%rbx
	movq	%rbx,96(%rsp)
// #########################################
// Now the reduction
	movq	8(%rsp),%r14
	movq	16(%rsp),%r15
	movq	24(%rsp),%r8
	movq	32(%rsp),%r9
	movq	40(%rsp),%r10
	movq	48(%rsp),%r11
	movq	56(%rsp),%r12
	movq	64(%rsp),%r13
	movq	72(%rsp),%rsi
	xorl	%ebx,%ebx
// #########################################
// Reduction step 0
	movq	%r14,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r14,%rcx
	addl	%r14d,%ecx  // H, carry is c
	leaq	(%r14,%rax,1),%r14  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r14,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r15
	sbbq	%rcx,%r8
	sbbq	%rdx,%r9
	setc	%bl
// #########################################
// Reduction step 1
	movq	%r15,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r15,%rcx
	addl	%r15d,%ecx  // H, carry is c
	leaq	(%r15,%rax,1),%r15  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r15,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r8
	sbbq	%rcx,%r9
	sbbq	%rdx,%r10
	setc	%bl
// #########################################
// Reduction step 2
	movq	%r8,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r8,%rcx
	addl	%r8d,%ecx  // H, carry is c
	leaq	(%r8,%rax,1),%r8  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r8,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r9
	sbbq	%rcx,%r10
	sbbq	%rdx,%r11
	setc	%bl
// #########################################
// Reduction step 3
	movq	%r9,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r9,%rcx
	addl	%r9d,%ecx  // H, carry is c
	leaq	(%r9,%rax,1),%r9  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r9,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r10
	sbbq	%rcx,%r11
	sbbq	%rdx,%r12
	setc	%bl
// #########################################
// Reduction step 4
	movq	%r10,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r10,%rcx
	addl	%r10d,%ecx  // H, carry is c
	leaq	(%r10,%rax,1),%r10  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r10,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r11
	sbbq	%rcx,%r12
	sbbq	%rdx,%r13
	setc	%bl
// #########################################
// Reduction step 5
	movq	%r11,%rax
	shlq	$32,%rax  // L
	rorxq	$32,%r11,%rcx
	addl	%r11d,%ecx  // H, carry is c
	leaq	(%r11,%rax,1),%r11  // m
	sbbq	%rcx,%rax  // L-H-c
	sbbq	$0,%rcx  // can't borrow
	xorl	%edx,%edx
	addq	%r11,%rcx  // m+H
	adcq	%rbx,%rdx  // carry and deferred borrow, at most 2
	subq	%rax,%r12
	sbbq	%rcx,%r13
	sbbq	%rdx,%rsi
	setc	%bl
// #########################################
// Add the digits times 2^384
	movq	80(%rsp),%rax
	sbbq	$0,%rax
	movq	88(%rsp),%rcx
	sbbq	$0,%rcx
	movq	96(%rsp),%rdx
	sbbq	$0,%rdx
	sbbq	%rbx,%rbx
	addq	%r12,%r14
	adcq	%r13,%r15
	adcq	%rsi,%r8
	adcq	%rax,%r9
	adcq	%rcx,%r10
	adcq	%rdx,%r11
	adcq	$0,%rbx
	movq	%rbx,%r12

// #########################################
// Branch-less conditional subtraction of P
	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_sqr_montx,.-__ecp_nistz384_sqr_montx
// ############################################################################## 
// void ecp_nistz384_select_w5_nohw(uint64_t *val, uint64_t *in_t, int index);
.globl	ecp_nistz384_select_w5_nohw
.hidden ecp_nistz384_select_w5_nohw
.type	ecp_nistz384_select_w5_nohw,@function
.align	32
ecp_nistz384_select_w5_nohw:
.cfi_startproc	
_CET_ENDBR
	movdqa	.LOne(%rip),%xmm0
	movd	%edx,%xmm1

	pxor	%xmm2,%xmm2
	pxor	%xmm3,%xmm3
	pxor	%xmm4,%xmm4
	pxor	%xmm5,%xmm5
	pxor	%xmm6,%xmm6
	pxor	%xmm7,%xmm7
	pxor	%xmm8,%xmm8
	pxor	%xmm9,%xmm9
	pxor	%xmm10,%xmm10

	movdqa	%xmm0,%xmm11
	pshufd	$0,%xmm1,%xmm1

	movq	$16,%rax
.Lselect_loop_sse_w5:

	movdqa	%xmm11,%xmm13
	paddd	%xmm0,%xmm11
	pcmpeqd	%xmm1,%xmm13

	movdqa	0(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm2
	movdqa	16(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm3
	movdqa	32(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm4
	movdqa	48(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm5
	movdqa	64(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm6
	movdqa	80(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm7
	movdqa	96(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm8
	movdqa	112(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm9
	movdqa	128(%rsi),%xmm12
	pand	%xmm13,%xmm12
	por	%xmm12,%xmm10
	leaq	144(%rsi),%rsi

	decq	%rax
	jnz	.Lselect_loop_sse_w5

	movdqu	%xmm2,0(%rdi)
	movdqu	%xmm3,16(%rdi)
	movdqu	%xmm4,32(%rdi)
	movdqu	%xmm5,48(%rdi)
	movdqu	%xmm6,64(%rdi)
	movdqu	%xmm7,80(%rdi)
	movdqu	%xmm8,96(%rdi)
	movdqu	%xmm9,112(%rdi)
	movdqu	%xmm10,128(%rdi)
	ret
.cfi_endproc	
.LSEH_end_ecp_nistz384_select_w5_nohw:
.size	ecp_nistz384_select_w5_nohw,.-ecp_nistz384_select_w5_nohw

// ############################################################################## 
// void ecp_nistz384_select_affine_nohw(P384_POINT_AFFINE *val,
// const P384_POINT_AFFINE *in_t,
// int index, size_t count);
.globl	ecp_nistz384_select_affine_nohw
.hidden ecp_nistz384_select_affine_nohw
.type	ecp_nistz384_select_affine_nohw,@function
.align	32
ecp_nistz384_select_affine_nohw:
.cfi_startproc	
_CET_ENDBR
	movdqa	.LOne(%rip),%xmm0
	movd	%edx,%xmm1

	pxor	%xmm2,%xmm2
	pxor	%xmm3,%xmm3
	pxor	%xmm4,%xmm4
	pxor	%xmm5,%xmm5
	pxor	%xmm6,%xmm6
	pxor	%xmm7,%xmm7

	movdqa	%xmm0,%xmm8
	pshufd	$0,%xmm1,%xmm1

	movq	%rcx,%rax
.Lselect_loop_sse_affine:

	movdqa	%xmm8,%xmm15
	paddd	%xmm0,%xmm8
	pcmpeqd	%xmm1,%xmm15

	movdqa	0(%rsi),%xmm9
	movdqa	16(%rsi),%xmm10
	movdqa	32(%rsi),%xmm11
	movdqa	48(%rsi),%xmm12
	movdqa	64(%rsi),%xmm13
	movdqa	80(%rsi),%xmm14
	leaq	96(%rsi),%rsi

	pand	%xmm15,%xmm9
	pand	%xmm15,%xmm10
	por	%xmm9,%xmm2
	pand	%xmm15,%xmm11
	por	%xmm10,%xmm3
	pand	%xmm15,%xmm12
	por	%xmm11,%xmm4
	pand	%xmm15,%xmm13
	por	%xmm12,%xmm5
	pand	%xmm15,%xmm14
	por	%xmm13,%xmm6
	prefetcht0	255(%rsi)
	por	%xmm14,%xmm7

	decq	%rax
	jnz	.Lselect_loop_sse_affine

	movdqu	%xmm2,0(%rdi)
	movdqu	%xmm3,16(%rdi)
	movdqu	%xmm4,32(%rdi)
	movdqu	%xmm5,48(%rdi)
	movdqu	%xmm6,64(%rdi)
	movdqu	%xmm7,80(%rdi)
	ret
.cfi_endproc	
.LSEH_end_ecp_nistz384_select_affine_nohw:
.size	ecp_nistz384_select_affine_nohw,.-ecp_nistz384_select_affine_nohw
// ############################################################################## 
// void ecp_nistz384_select_w5_avx2(uint64_t *val, uint64_t *in_t, int index);
.globl	ecp_nistz384_select_w5_avx2
.hidden ecp_nistz384_select_w5_avx2
.type	ecp_nistz384_select_w5_avx2,@function
.align	32
ecp_nistz384_select_w5_avx2:
.cfi_startproc	
_CET_ENDBR
	vzeroupper
	vmovdqa	.LTwo(%rip),%ymm0

	vpxor	%ymm2,%ymm2,%ymm2
	vpxor	%ymm3,%ymm3,%ymm3
	vpxor	%ymm4,%ymm4,%ymm4
	vpxor	%ymm5,%ymm5,%ymm5
	vpxor	%ymm6,%ymm6,%ymm6

	vmovdqa	.LOne(%rip),%ymm7
	vmovdqa	.LTwo(%rip),%ymm9

	vmovd	%edx,%xmm1
	vpermd	%ymm1,%ymm2,%ymm1

	movq	$8,%rax
.Lselect_loop_avx2_w5:

	vpcmpeqd	%ymm1,%ymm7,%ymm8
	vpcmpeqd	%ymm1,%ymm9,%ymm10

	vpaddd	%ymm0,%ymm7,%ymm7
	vpaddd	%ymm0,%ymm9,%ymm9

	vpand	0(%rsi),%ymm8,%ymm11
	vpxor	%ymm11,%ymm2,%ymm2
	vpand	32(%rsi),%ymm8,%ymm11
	vpxor	%ymm11,%ymm3,%ymm3
	vpand	64(%rsi),%ymm8,%ymm11
	vpxor	%ymm11,%ymm4,%ymm4
	vpand	96(%rsi),%ymm8,%ymm11
	vpxor	%ymm11,%ymm5,%ymm5
	vpand	128(%rsi),%xmm8,%xmm11
	vpxor	%xmm11,%xmm6,%xmm6
	vpand	144(%rsi),%ymm10,%ymm11
	vpxor	%ymm11,%ymm2,%ymm2
	vpand	176(%rsi),%ymm10,%ymm11
	vpxor	%ymm11,%ymm3,%ymm3
	vpand	208(%rsi),%ymm10,%ymm11
	vpxor	%ymm11,%ymm4,%ymm4
	vpand	240(%rsi),%ymm10,%ymm11
	vpxor	%ymm11,%ymm5,%ymm5
	vpand	272(%rsi),%xmm10,%xmm11
	vpxor	%xmm11,%xmm6,%xmm6
	leaq	288(%rsi),%rsi

	decq	%rax
	jnz	.Lselect_loop_avx2_w5

	vmovdqu	%ymm2,0(%rdi)
	vmovdqu	%ymm3,32(%rdi)
	vmovdqu	%ymm4,64(%rdi)
	vmovdqu	%ymm5,96(%rdi)
	vmovdqu	%xmm6,128(%rdi)
	vzeroupper
	ret
.cfi_endproc	
.LSEH_end_ecp_nistz384_select_w5_avx2:
.size	ecp_nistz384_select_w5_avx2,.-ecp_nistz384_select_w5_avx2

// ############################################################################## 
// void ecp_nistz384_select_affine_avx2(P384_POINT_AFFINE *val,
// const P384_POINT_AFFINE *in_t,
// int index, size_t count);
.globl	ecp_nistz384_select_affine_avx2
.hidden ecp_nistz384_select_affine_avx2
.type	ecp_nistz384_select_affine_avx2,@function
.align	32
ecp_nistz384_select_affine_avx2:
.cfi_startproc	
_CET_ENDBR
	vzeroupper
	vmovdqa	.LTwo(%rip),%ymm0

	vpxor	%ymm2,%ymm2,%ymm2
	vpxor	%ymm3,%ymm3,%ymm3
	vpxor	%ymm4,%ymm4,%ymm4

	vmovdqa	.LOne(%rip),%ymm5
	vmovdqa	.LTwo(%rip),%ymm10

	vmovd	%edx,%xmm1
	vpermd	%ymm1,%ymm2,%ymm1

	movq	%rcx,%rax
	shrq	$1,%rax
.Lselect_loop_avx2_affine:

	vmovdqa	0(%rsi),%ymm6
	vmovdqa	32(%rsi),%ymm7
	vmovdqa	64(%rsi),%ymm8

	vmovdqa	96(%rsi),%ymm11
	vmovdqa	128(%rsi),%ymm12
	vmovdqa	160(%rsi),%ymm13

	vpcmpeqd	%ymm1,%ymm5,%ymm9
	vpcmpeqd	%ymm1,%ymm10,%ymm14

	vpaddd	%ymm0,%ymm5,%ymm5
	vpaddd	%ymm0,%ymm10,%ymm10
	leaq	192(%rsi),%rsi

	vpand	%ymm9,%ymm6,%ymm6
	vpand	%ymm9,%ymm7,%ymm7
	vpand	%ymm9,%ymm8,%ymm8
	vpand	%ymm14,%ymm11,%ymm11
	vpand	%ymm14,%ymm12,%ymm12
	vpand	%ymm14,%ymm13,%ymm13

	vpxor	%ymm6,%ymm2,%ymm2
	vpxor	%ymm7,%ymm3,%ymm3
	vpxor	%ymm8,%ymm4,%ymm4
	vpxor	%ymm11,%ymm2,%ymm2
	vpxor	%ymm12,%ymm3,%ymm3
	vpxor	%ymm13,%ymm4,%ymm4

	decq	%rax
	jnz	.Lselect_loop_avx2_affine

	vmovdqu	%ymm2,0(%rdi)
	vmovdqu	%ymm3,32(%rdi)
	vmovdqu	%ymm4,64(%rdi)
	vzeroupper
	ret
.cfi_endproc	
.LSEH_end_ecp_nistz384_select_affine_avx2:
.size	ecp_nistz384_select_affine_avx2,.-ecp_nistz384_select_affine_avx2
.type	__ecp_nistz384_add_toq,@function
.align	32
__ecp_nistz384_add_toq:
.cfi_startproc	
	xorq	%r12,%r12
	addq	0(%rbp),%r14
	adcq	8(%rbp),%r15
	adcq	16(%rbp),%r8
	adcq	24(%rbp),%r9
	adcq	32(%rbp),%r10
	adcq	40(%rbp),%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_add_toq,.-__ecp_nistz384_add_toq

.type	__ecp_nistz384_sub_fromq,@function
.align	32
__ecp_nistz384_sub_fromq:
.cfi_startproc	
	subq	0(%rbp),%r14
	sbbq	8(%rbp),%r15
	sbbq	16(%rbp),%r8
	sbbq	24(%rbp),%r9
	sbbq	32(%rbp),%r10
	sbbq	40(%rbp),%r11
	sbbq	%r12,%r12
	movq	%r12,%rax
	andq	.LONE_mont+0(%rip),%rax
	movq	%r12,%rcx
	andq	.LONE_mont+8(%rip),%rcx
	movq	%r12,%rdx
	andq	.LONE_mont+16(%rip),%rdx
	subq	%rax,%r14
	sbbq	%rcx,%r15
	sbbq	%rdx,%r8
	sbbq	$0,%r9
	sbbq	$0,%r10
	sbbq	$0,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_sub_fromq,.-__ecp_nistz384_sub_fromq

// __ecp_nistz384_sub computes b-a, where b is loaded from $b_ptr. Unlike in
// the P-256 code, six limbs leave no room to pass b in registers.
.type	__ecp_nistz384_subq,@function
.align	32
__ecp_nistz384_subq:
.cfi_startproc	
	movq	0(%rbp),%rax
	subq	%r14,%rax
	movq	%rax,%r14
	movq	8(%rbp),%rax
	sbbq	%r15,%rax
	movq	%rax,%r15
	movq	16(%rbp),%rax
	sbbq	%r8,%rax
	movq	%rax,%r8
	movq	24(%rbp),%rax
	sbbq	%r9,%rax
	movq	%rax,%r9
	movq	32(%rbp),%rax
	sbbq	%r10,%rax
	movq	%rax,%r10
	movq	40(%rbp),%rax
	sbbq	%r11,%rax
	movq	%rax,%r11
	sbbq	%r12,%r12
	movq	%r12,%rax
	andq	.LONE_mont+0(%rip),%rax
	movq	%r12,%rcx
	andq	.LONE_mont+8(%rip),%rcx
	movq	%r12,%rdx
	andq	.LONE_mont+16(%rip),%rdx
	subq	%rax,%r14
	sbbq	%rcx,%r15
	sbbq	%rdx,%r8
	sbbq	$0,%r9
	sbbq	$0,%r10
	sbbq	$0,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_subq,.-__ecp_nistz384_subq

.type	__ecp_nistz384_mul_by_2q,@function
.align	32
__ecp_nistz384_mul_by_2q:
.cfi_startproc	
	xorq	%r12,%r12
	addq	%r14,%r14  // a0:a5+a0:a5
	adcq	%r15,%r15
	adcq	%r8,%r8
	adcq	%r9,%r9
	adcq	%r10,%r10
	adcq	%r11,%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_mul_by_2q,.-__ecp_nistz384_mul_by_2q
.globl	ecp_nistz384_point_double_nohw
.hidden ecp_nistz384_point_double_nohw
.type	ecp_nistz384_point_double_nohw,@function
.align	32
ecp_nistz384_point_double_nohw:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$344,%rsp
.cfi_adjust_cfa_offset	344
.Lpoint_doubleq_body:

.Lpoint_double_shortcutq:
	movdqu	0(%rsi),%xmm0  // copy	*(P384_POINT *)%rsi.x
	movdqu	16(%rsi),%xmm1
	movdqu	32(%rsi),%xmm2
	movq	48+0(%rsi),%r14  // load in_y in "6-7-0-1-2-3" order
	movq	48+8(%rsi),%r15
	movq	48+16(%rsi),%r8
	movq	48+24(%rsi),%r9
	movq	48+32(%rsi),%r10
	movq	48+40(%rsi),%r11
	movdqa	%xmm0,240(%rsp)
	movdqa	%xmm1,240+16(%rsp)
	movdqa	%xmm2,240+32(%rsp)
	leaq	48(%rdi),%rax
	leaq	96(%rdi),%rbx
	movq	%rdi,%xmm0
	movq	%rax,%xmm1
	movq	%rbx,%xmm2
	movq	%rsi,%xmm3

	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_mul_by_2q  // p384_mul_by_2(S, in_y);

	movq	%xmm3,%rsi
	movq	0+96(%rsi),%r14
	movq	8+96(%rsi),%r15
	movq	16+96(%rsi),%r8
	movq	24+96(%rsi),%r9
	movq	32+96(%rsi),%r10
	movq	40+96(%rsi),%r11
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Zsqr, in_z);

	movq	0+96(%rsp),%r14
	movq	8+96(%rsp),%r15
	movq	16+96(%rsp),%r8
	movq	24+96(%rsp),%r9
	movq	32+96(%rsp),%r10
	movq	40+96(%rsp),%r11
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(S, S);

	movq	%xmm3,%rbp
	movq	48(%rbp),%rcx
	leaq	96(%rbp),%rsi
	leaq	48(%rbp),%rbp
	movq	%xmm2,%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(res_z, in_z, in_y);
	call	__ecp_nistz384_mul_by_2q  // p384_mul_by_2(res_z, res_z);

	movq	0+240(%rsp),%r14
	movq	8+240(%rsp),%r15
	movq	16+240(%rsp),%r8
	movq	24+240(%rsp),%r9
	movq	32+240(%rsp),%r10
	movq	40+240(%rsp),%r11
	leaq	192(%rsp),%rbp
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_add_toq  // p384_add(M, in_x, Zsqr);

	movq	0+240(%rsp),%r14
	movq	8+240(%rsp),%r15
	movq	16+240(%rsp),%r8
	movq	24+240(%rsp),%r9
	movq	32+240(%rsp),%r10
	movq	40+240(%rsp),%r11
	leaq	192(%rsp),%rbp
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_sub_fromq  // p384_sub(Zsqr, in_x, Zsqr);

	movq	0+96(%rsp),%r14
	movq	8+96(%rsp),%r15
	movq	16+96(%rsp),%r8
	movq	24+96(%rsp),%r9
	movq	32+96(%rsp),%r10
	movq	40+96(%rsp),%r11
	movq	%xmm1,%rdi
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(res_y, S);
	xorq	%r12,%r12
	movq	%r14,%rax
	addq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	adcq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	adcq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	adcq	$-1,%r9
	movq	%r10,%rsi
	adcq	$-1,%r10
	movq	%r11,%r13
	adcq	$-1,%r11
	adcq	$0,%r12
	xorl	%ebp,%ebp
	testq	$1,%rax

	cmovzq	%rbp,%r12
	cmovzq	%rax,%r14
	cmovzq	%rcx,%r15
	cmovzq	%rdx,%r8
	cmovzq	%rbx,%r9
	cmovzq	%rsi,%r10
	cmovzq	%r13,%r11

	shrdq	$1,%r15,%r14  // a0:a5>>1
	shrdq	$1,%r8,%r15
	shrdq	$1,%r9,%r8
	shrdq	$1,%r10,%r9
	shrdq	$1,%r11,%r10
	shrdq	$1,%r12,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	movq	192(%rsp),%rcx
	leaq	192(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(M, M, Zsqr);

	leaq	288(%rsp),%rdi
	call	__ecp_nistz384_mul_by_2q

	leaq	144(%rsp),%rbp
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_add_toq  // p384_mul_by_3(M, M);

	movq	240(%rsp),%rcx
	leaq	240(%rsp),%rbp
	leaq	96(%rsp),%rsi
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S, S, in_x);

	leaq	288(%rsp),%rdi
	call	__ecp_nistz384_mul_by_2q  // p384_mul_by_2(tmp0, S);

	movq	0+144(%rsp),%r14
	movq	8+144(%rsp),%r15
	movq	16+144(%rsp),%r8
	movq	24+144(%rsp),%r9
	movq	32+144(%rsp),%r10
	movq	40+144(%rsp),%r11
	movq	%xmm0,%rdi
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(res_x, M);

	leaq	288(%rsp),%rbp
	call	__ecp_nistz384_sub_fromq  // p384_sub(res_x, res_x, tmp0);

	leaq	96(%rsp),%rbp
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_subq  // p384_sub(S, S, res_x);

	movq	%r14,%rcx  // harmonize sub output and mul input
	leaq	96(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S, S, M);

	movq	%xmm1,%rbp
	movq	%xmm1,%rdi
	call	__ecp_nistz384_sub_fromq  // p384_sub(res_y, S, res_y);

	leaq	392(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lpoint_doubleq_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_point_double_nohw,.-ecp_nistz384_point_double_nohw
.globl	ecp_nistz384_point_add_nohw
.hidden ecp_nistz384_point_add_nohw
.type	ecp_nistz384_point_add_nohw,@function
.align	32
ecp_nistz384_point_add_nohw:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$968,%rsp
.cfi_adjust_cfa_offset	968
.Lpoint_addq_body:

// copy	*(P384_POINT *)$a_ptr
	movdqu	0(%rsi),%xmm0
	movdqu	16(%rsi),%xmm1
	movdqu	32(%rsi),%xmm2
	movdqa	%xmm0,672+0(%rsp)
	movdqa	%xmm1,672+16(%rsp)
	movdqa	%xmm2,672+32(%rsp)
	movdqu	48(%rsi),%xmm0
	movdqu	64(%rsi),%xmm1
	movdqu	80(%rsi),%xmm2
	movdqa	%xmm0,672+48(%rsp)
	movdqa	%xmm1,672+64(%rsp)
	movdqa	%xmm2,672+80(%rsp)
	movdqu	96(%rsi),%xmm0
	movdqu	112(%rsi),%xmm1
	movdqu	128(%rsi),%xmm2
	movdqa	%xmm0,672+96(%rsp)
	movdqa	%xmm1,672+112(%rsp)
	movdqa	%xmm2,672+128(%rsp)
	movdqa	%xmm0,%xmm5
	por	%xmm1,%xmm5
	por	%xmm2,%xmm5
// copy	*(P384_POINT *)$b_ptr
	movdqu	0(%rdx),%xmm0
	movdqu	16(%rdx),%xmm1
	movdqu	32(%rdx),%xmm2
	movdqa	%xmm0,816+0(%rsp)
	movdqa	%xmm1,816+16(%rsp)
	movdqa	%xmm2,816+32(%rsp)
	movdqu	48(%rdx),%xmm0
	movdqu	64(%rdx),%xmm1
	movdqu	80(%rdx),%xmm2
	movdqa	%xmm0,816+48(%rsp)
	movdqa	%xmm1,816+64(%rsp)
	movdqa	%xmm2,816+80(%rsp)
	movdqu	96(%rdx),%xmm0
	movdqu	112(%rdx),%xmm1
	movdqu	128(%rdx),%xmm2
	movdqa	%xmm0,816+96(%rsp)
	movdqa	%xmm1,816+112(%rsp)
	movdqa	%xmm2,816+128(%rsp)
	movdqa	%xmm0,%xmm4
	por	%xmm1,%xmm4
	por	%xmm2,%xmm4
	pshufd	$0xb1,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pshufd	$0x1e,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm5
	pshufd	$0,%xmm5,%xmm5
// in1infty
	pshufd	$0xb1,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pshufd	$0x1e,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm4
	pshufd	$0,%xmm4,%xmm4
// in2infty
	movq	%rdi,%xmm0  // save %rdi
	movq	%rsi,%xmm1  // save %rsi

	movq	0+912(%rsp),%r14
	movq	8+912(%rsp),%r15
	movq	16+912(%rsp),%r8
	movq	24+912(%rsp),%r9
	movq	32+912(%rsp),%r10
	movq	40+912(%rsp),%r11
	leaq	240(%rsp),%rdi  // Z2^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Z2sqr, in2_z);

	movq	0+768(%rsp),%r14
	movq	8+768(%rsp),%r15
	movq	16+768(%rsp),%r8
	movq	24+768(%rsp),%r9
	movq	32+768(%rsp),%r10
	movq	40+768(%rsp),%r11
	leaq	144(%rsp),%rdi  // Z1^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Z1sqr, in1_z);

	movq	912(%rsp),%rcx
	leaq	912(%rsp),%rbp
	leaq	240(%rsp),%rsi
	leaq	432(%rsp),%rdi  // S1 = Z2^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S1, Z2sqr, in2_z);

	movq	768(%rsp),%rcx
	leaq	768(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	480(%rsp),%rdi  // S2 = Z1^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S2, Z1sqr, in1_z);

	movq	720(%rsp),%rcx
	leaq	720(%rsp),%rbp
	leaq	432(%rsp),%rsi
	leaq	432(%rsp),%rdi  // S1 = Y1*Z2^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S1, S1, in1_y);

	movq	864(%rsp),%rcx
	leaq	864(%rsp),%rbp
	leaq	480(%rsp),%rsi
	leaq	480(%rsp),%rdi  // S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S2, S2, in2_y);

	leaq	432(%rsp),%rbp
	leaq	192(%rsp),%rdi  // R = S2 - S1
	call	__ecp_nistz384_sub_fromq  // p384_sub(R, S2, S1);

	orq	%r15,%r14  // see if result is zero
	movdqa	%xmm4,%xmm2
	orq	%r8,%r14
	orq	%r9,%r14
	orq	%r10,%r14
	orq	%r11,%r14
	por	%xmm5,%xmm2  // in1infty || in2infty
	movq	%r14,%xmm3

	movq	672(%rsp),%rcx
	leaq	672(%rsp),%rbp
	leaq	240(%rsp),%rsi
	leaq	336(%rsp),%rdi  // U1 = X1*Z2^2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(U1, in1_x, Z2sqr);

	movq	816(%rsp),%rcx
	leaq	816(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	384(%rsp),%rdi  // U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(U2, in2_x, Z1sqr);

	leaq	336(%rsp),%rbp
	leaq	96(%rsp),%rdi  // H = U2 - U1
	call	__ecp_nistz384_sub_fromq  // p384_sub(H, U2, U1);

	orq	%r15,%r14  // see if result is zero
	orq	%r8,%r14
	orq	%r9,%r14
	orq	%r10,%r14
	orq	%r11,%r14  // 

	movq	%xmm2,%r8
	movq	%xmm3,%r9
	orq	%r8,%r14
.byte	0x3e  // predict taken
	jnz	.Ladd_proceedq  // 

// We now know A = B or A = -B and neither is infinity. Compare the
// y-coordinates via S1 and S2.
	testq	%r9,%r9
	jz	.Ladd_doubleq  // is_equal(S1, S2)

// A = -B, so the result is infinity.
// 
// TODO(davidben): Does .Ladd_proceed handle this case? It seems to, in
// which case we should eliminate this special-case and simplify the
// timing analysis.
	movq	%xmm0,%rdi  // restore %rdi
	pxor	%xmm0,%xmm0
	movdqu	%xmm0,0(%rdi)
	movdqu	%xmm0,16(%rdi)
	movdqu	%xmm0,32(%rdi)
	movdqu	%xmm0,48(%rdi)
	movdqu	%xmm0,64(%rdi)
	movdqu	%xmm0,80(%rdi)
	movdqu	%xmm0,96(%rdi)
	movdqu	%xmm0,112(%rdi)
	movdqu	%xmm0,128(%rdi)
	jmp	.Ladd_doneq

.align	32
.Ladd_doubleq:
	movq	%xmm1,%rsi  // restore %rsi
	movq	%xmm0,%rdi  // restore %rdi
	addq	$624,%rsp  // difference in frame sizes
.cfi_adjust_cfa_offset	-624
	jmp	.Lpoint_double_shortcutq
.cfi_adjust_cfa_offset	624

.align	32
.Ladd_proceedq:
	movq	0+192(%rsp),%r14
	movq	8+192(%rsp),%r15
	movq	16+192(%rsp),%r8
	movq	24+192(%rsp),%r9
	movq	32+192(%rsp),%r10
	movq	40+192(%rsp),%r11
	leaq	240(%rsp),%rdi  // R^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Rsqr, R);

	movq	768(%rsp),%rcx
	leaq	768(%rsp),%rbp
	leaq	96(%rsp),%rsi
	leaq	624(%rsp),%rdi  // Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(res_z, H, in1_z);

	movq	0+96(%rsp),%r14
	movq	8+96(%rsp),%r15
	movq	16+96(%rsp),%r8
	movq	24+96(%rsp),%r9
	movq	32+96(%rsp),%r10
	movq	40+96(%rsp),%r11
	leaq	144(%rsp),%rdi  // H^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Hsqr, H);

	movq	912(%rsp),%rcx
	leaq	912(%rsp),%rbp
	leaq	624(%rsp),%rsi
	leaq	624(%rsp),%rdi  // Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(res_z, res_z, in2_z);

	movq	96(%rsp),%rcx
	leaq	96(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	288(%rsp),%rdi  // H^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(Hcub, Hsqr, H);

	movq	336(%rsp),%rcx
	leaq	336(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	384(%rsp),%rdi  // U1*H^2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(U2, U1, Hsqr);

	xorq	%r12,%r12
	addq	%r14,%r14  // a0:a5+a0:a5
	adcq	%r15,%r15
	adcq	%r8,%r8
	adcq	%r9,%r9
	adcq	%r10,%r10
	adcq	%r11,%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
// lea	144(%rsp), %rdi	# 2*U1*H^2
// call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	leaq	240(%rsp),%rbp
	leaq	528(%rsp),%rdi
	call	__ecp_nistz384_subq  // p384_sub(res_x, Rsqr, Hsqr);

	leaq	288(%rsp),%rbp
	leaq	528(%rsp),%rdi
	call	__ecp_nistz384_sub_fromq  // p384_sub(res_x, res_x, Hcub);

	leaq	384(%rsp),%rbp
	leaq	576(%rsp),%rdi
	call	__ecp_nistz384_subq  // p384_sub(res_y, U2, res_x);

	movq	288(%rsp),%rcx
	leaq	288(%rsp),%rbp
	leaq	432(%rsp),%rsi
	leaq	480(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S2, S1, Hcub);

	movq	576(%rsp),%rcx
	leaq	576(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	576(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(res_y, R, res_y);

	leaq	480(%rsp),%rbp
	leaq	576(%rsp),%rdi
	call	__ecp_nistz384_sub_fromq  // p384_sub(res_y, res_y, S2);

	movq	%xmm0,%rdi  // restore %rdi

	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	624+0(%rsp),%xmm0
	pand	912+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	768+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	624+16(%rsp),%xmm0
	pand	912+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	768+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	624+32(%rsp),%xmm0
	pand	912+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	768+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+0(%rsp),%xmm0
	pand	816+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+16(%rsp),%xmm0
	pand	816+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+32(%rsp),%xmm0
	pand	816+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	576+0(%rsp),%xmm0
	pand	864+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	720+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	576+16(%rsp),%xmm0
	pand	864+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	720+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	576+32(%rsp),%xmm0
	pand	864+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	720+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+32(%rdi)

.Ladd_doneq:
	leaq	1016(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lpoint_addq_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_point_add_nohw,.-ecp_nistz384_point_add_nohw
.globl	ecp_nistz384_point_add_affine_nohw
.hidden ecp_nistz384_point_add_affine_nohw
.type	ecp_nistz384_point_add_affine_nohw,@function
.align	32
ecp_nistz384_point_add_affine_nohw:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$824,%rsp
.cfi_adjust_cfa_offset	824
.Ladd_affineq_body:

// copy	*(P384_POINT *)$a_ptr
	movdqu	0(%rsi),%xmm0
	movdqu	16(%rsi),%xmm1
	movdqu	32(%rsi),%xmm2
	movdqa	%xmm0,576+0(%rsp)
	movdqa	%xmm1,576+16(%rsp)
	movdqa	%xmm2,576+32(%rsp)
	movdqu	48(%rsi),%xmm0
	movdqu	64(%rsi),%xmm1
	movdqu	80(%rsi),%xmm2
	movdqa	%xmm0,576+48(%rsp)
	movdqa	%xmm1,576+64(%rsp)
	movdqa	%xmm2,576+80(%rsp)
	movdqu	96(%rsi),%xmm0
	movdqu	112(%rsi),%xmm1
	movdqu	128(%rsi),%xmm2
	movdqa	%xmm0,576+96(%rsp)
	movdqa	%xmm1,576+112(%rsp)
	movdqa	%xmm2,576+128(%rsp)
	movdqa	%xmm0,%xmm5
	por	%xmm1,%xmm5
	por	%xmm2,%xmm5
// copy	*(P384_POINT_AFFINE *)$b_ptr
	movdqu	0(%rdx),%xmm0
	movdqu	16(%rdx),%xmm1
	movdqu	32(%rdx),%xmm2
	movdqa	%xmm0,720+0(%rsp)
	movdqa	%xmm1,720+16(%rsp)
	movdqa	%xmm2,720+32(%rsp)
	movdqa	%xmm0,%xmm4
	por	%xmm1,%xmm4
	por	%xmm2,%xmm4
	movdqu	48(%rdx),%xmm0
	movdqu	64(%rdx),%xmm1
	movdqu	80(%rdx),%xmm2
	movdqa	%xmm0,720+48(%rsp)
	movdqa	%xmm1,720+64(%rsp)
	movdqa	%xmm2,720+80(%rsp)
	por	%xmm0,%xmm4
	por	%xmm1,%xmm4
	por	%xmm2,%xmm4
	pshufd	$0xb1,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pshufd	$0x1e,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm5
	pshufd	$0,%xmm5,%xmm5
// in1infty
	pshufd	$0xb1,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pshufd	$0x1e,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm4
	pshufd	$0,%xmm4,%xmm4
// in2infty
	movq	%rdi,%xmm0  // save %rdi

	movq	0+672(%rsp),%r14
	movq	8+672(%rsp),%r15
	movq	16+672(%rsp),%r8
	movq	24+672(%rsp),%r9
	movq	32+672(%rsp),%r10
	movq	40+672(%rsp),%r11
	leaq	144(%rsp),%rdi  // Z1^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Z1sqr, in1_z);

	movq	%r14,%rcx  // harmonize sqr output and mul input
	leaq	144(%rsp),%rbp
	leaq	720(%rsp),%rsi
	leaq	96(%rsp),%rdi  // U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(U2, Z1sqr, in2_x);

	leaq	576(%rsp),%rbp
	leaq	192(%rsp),%rdi  // H = U2 - U1
	call	__ecp_nistz384_sub_fromq  // p384_sub(H, U2, in1_x);

	movq	672(%rsp),%rcx
	leaq	672(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	144(%rsp),%rdi  // S2 = Z1^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S2, Z1sqr, in1_z);

	movq	672(%rsp),%rcx
	leaq	672(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	528(%rsp),%rdi  // Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(res_z, H, in1_z);

	movq	768(%rsp),%rcx
	leaq	768(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	144(%rsp),%rdi  // S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S2, S2, in2_y);

	leaq	624(%rsp),%rbp
	leaq	240(%rsp),%rdi  // R = S2 - S1
	call	__ecp_nistz384_sub_fromq  // p384_sub(R, S2, in1_y);

	movq	0+192(%rsp),%r14
	movq	8+192(%rsp),%r15
	movq	16+192(%rsp),%r8
	movq	24+192(%rsp),%r9
	movq	32+192(%rsp),%r10
	movq	40+192(%rsp),%r11
	leaq	288(%rsp),%rdi  // H^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Hsqr, H);

	movq	0+240(%rsp),%r14
	movq	8+240(%rsp),%r15
	movq	16+240(%rsp),%r8
	movq	24+240(%rsp),%r9
	movq	32+240(%rsp),%r10
	movq	40+240(%rsp),%r11
	leaq	384(%rsp),%rdi  // R^2
	call	__ecp_nistz384_sqr_montq  // p384_sqr_mont(Rsqr, R);

	movq	288(%rsp),%rcx
	leaq	288(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	336(%rsp),%rdi  // H^3
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(Hcub, Hsqr, H);

	movq	576(%rsp),%rcx
	leaq	576(%rsp),%rbp
	leaq	288(%rsp),%rsi
	leaq	96(%rsp),%rdi  // U1*H^2
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(U2, in1_x, Hsqr);

	xorq	%r12,%r12
	addq	%r14,%r14  // a0:a5+a0:a5
	adcq	%r15,%r15
	adcq	%r8,%r8
	adcq	%r9,%r9
	adcq	%r10,%r10
	adcq	%r11,%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
// lea	288(%rsp), %rdi	# 2*U1*H^2
// call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	leaq	384(%rsp),%rbp
	leaq	432(%rsp),%rdi
	call	__ecp_nistz384_subq  // p384_sub(res_x, Rsqr, Hsqr);

	leaq	336(%rsp),%rbp
	leaq	432(%rsp),%rdi
	call	__ecp_nistz384_sub_fromq  // p384_sub(res_x, res_x, Hcub);

	leaq	96(%rsp),%rbp
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_subq  // p384_sub(H, U2, res_x);

	movq	624(%rsp),%rcx
	leaq	624(%rsp),%rbp
	leaq	336(%rsp),%rsi
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(S2, Hcub, in1_y);

	movq	240(%rsp),%rcx
	leaq	240(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_mul_montq  // p384_mul_mont(H, H, R);

	leaq	144(%rsp),%rbp
	leaq	480(%rsp),%rdi
	call	__ecp_nistz384_sub_fromq  // p384_sub(res_y, H, S2);

	movq	%xmm0,%rdi  // restore %rdi

	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+0(%rsp),%xmm0
	pand	.LONE_mont+0(%rip),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+16(%rsp),%xmm0
	pand	.LONE_mont+16(%rip),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+32(%rsp),%xmm0
	pand	.LONE_mont+32(%rip),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	432+0(%rsp),%xmm0
	pand	720+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	576+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	432+16(%rsp),%xmm0
	pand	720+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	576+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	432+32(%rsp),%xmm0
	pand	720+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	576+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	480+0(%rsp),%xmm0
	pand	768+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	624+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	480+16(%rsp),%xmm0
	pand	768+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	624+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	480+32(%rsp),%xmm0
	pand	768+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	624+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+32(%rdi)

	leaq	872(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Ladd_affineq_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_point_add_affine_nohw,.-ecp_nistz384_point_add_affine_nohw
.type	__ecp_nistz384_add_tox,@function
.align	32
__ecp_nistz384_add_tox:
.cfi_startproc	
	xorq	%r12,%r12
	addq	0(%rbp),%r14
	adcq	8(%rbp),%r15
	adcq	16(%rbp),%r8
	adcq	24(%rbp),%r9
	adcq	32(%rbp),%r10
	adcq	40(%rbp),%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_add_tox,.-__ecp_nistz384_add_tox

.type	__ecp_nistz384_sub_fromx,@function
.align	32
__ecp_nistz384_sub_fromx:
.cfi_startproc	
	subq	0(%rbp),%r14
	sbbq	8(%rbp),%r15
	sbbq	16(%rbp),%r8
	sbbq	24(%rbp),%r9
	sbbq	32(%rbp),%r10
	sbbq	40(%rbp),%r11
	sbbq	%r12,%r12
	movq	%r12,%rax
	andq	.LONE_mont+0(%rip),%rax
	movq	%r12,%rcx
	andq	.LONE_mont+8(%rip),%rcx
	movq	%r12,%rdx
	andq	.LONE_mont+16(%rip),%rdx
	subq	%rax,%r14
	sbbq	%rcx,%r15
	sbbq	%rdx,%r8
	sbbq	$0,%r9
	sbbq	$0,%r10
	sbbq	$0,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_sub_fromx,.-__ecp_nistz384_sub_fromx

// __ecp_nistz384_sub computes b-a, where b is loaded from $b_ptr. Unlike in
// the P-256 code, six limbs leave no room to pass b in registers.
.type	__ecp_nistz384_subx,@function
.align	32
__ecp_nistz384_subx:
.cfi_startproc	
	movq	0(%rbp),%rax
	subq	%r14,%rax
	movq	%rax,%r14
	movq	8(%rbp),%rax
	sbbq	%r15,%rax
	movq	%rax,%r15
	movq	16(%rbp),%rax
	sbbq	%r8,%rax
	movq	%rax,%r8
	movq	24(%rbp),%rax
	sbbq	%r9,%rax
	movq	%rax,%r9
	movq	32(%rbp),%rax
	sbbq	%r10,%rax
	movq	%rax,%r10
	movq	40(%rbp),%rax
	sbbq	%r11,%rax
	movq	%rax,%r11
	sbbq	%r12,%r12
	movq	%r12,%rax
	andq	.LONE_mont+0(%rip),%rax
	movq	%r12,%rcx
	andq	.LONE_mont+8(%rip),%rcx
	movq	%r12,%rdx
	andq	.LONE_mont+16(%rip),%rdx
	subq	%rax,%r14
	sbbq	%rcx,%r15
	sbbq	%rdx,%r8
	sbbq	$0,%r9
	sbbq	$0,%r10
	sbbq	$0,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_subx,.-__ecp_nistz384_subx

.type	__ecp_nistz384_mul_by_2x,@function
.align	32
__ecp_nistz384_mul_by_2x:
.cfi_startproc	
	xorq	%r12,%r12
	addq	%r14,%r14  // a0:a5+a0:a5
	adcq	%r15,%r15
	adcq	%r8,%r8
	adcq	%r9,%r9
	adcq	%r10,%r10
	adcq	%r11,%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	ret
.cfi_endproc	
.size	__ecp_nistz384_mul_by_2x,.-__ecp_nistz384_mul_by_2x
.globl	ecp_nistz384_point_double_adx
.hidden ecp_nistz384_point_double_adx
.type	ecp_nistz384_point_double_adx,@function
.align	32
ecp_nistz384_point_double_adx:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$344,%rsp
.cfi_adjust_cfa_offset	344
.Lpoint_doublex_body:

.Lpoint_double_shortcutx:
	movdqu	0(%rsi),%xmm0  // copy	*(P384_POINT *)%rsi.x
	movdqu	16(%rsi),%xmm1
	movdqu	32(%rsi),%xmm2
	movq	48+0(%rsi),%r14  // load in_y in "6-7-0-1-2-3" order
	movq	48+8(%rsi),%r15
	movq	48+16(%rsi),%r8
	movq	48+24(%rsi),%r9
	movq	48+32(%rsi),%r10
	movq	48+40(%rsi),%r11
	movdqa	%xmm0,240(%rsp)
	movdqa	%xmm1,240+16(%rsp)
	movdqa	%xmm2,240+32(%rsp)
	leaq	48(%rdi),%rax
	leaq	96(%rdi),%rbx
	movq	%rdi,%xmm0
	movq	%rax,%xmm1
	movq	%rbx,%xmm2
	movq	%rsi,%xmm3

	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_mul_by_2x  // p384_mul_by_2(S, in_y);

	movq	%xmm3,%rsi
	movq	0+96(%rsi),%r14
	movq	8+96(%rsi),%r15
	movq	16+96(%rsi),%r8
	movq	24+96(%rsi),%r9
	movq	32+96(%rsi),%r10
	movq	40+96(%rsi),%r11
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Zsqr, in_z);

	movq	0+96(%rsp),%r14
	movq	8+96(%rsp),%r15
	movq	16+96(%rsp),%r8
	movq	24+96(%rsp),%r9
	movq	32+96(%rsp),%r10
	movq	40+96(%rsp),%r11
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(S, S);

	movq	%xmm3,%rbp
	movq	48(%rbp),%rdx
	leaq	96(%rbp),%rsi
	leaq	48(%rbp),%rbp
	movq	%xmm2,%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(res_z, in_z, in_y);
	call	__ecp_nistz384_mul_by_2x  // p384_mul_by_2(res_z, res_z);

	movq	0+240(%rsp),%r14
	movq	8+240(%rsp),%r15
	movq	16+240(%rsp),%r8
	movq	24+240(%rsp),%r9
	movq	32+240(%rsp),%r10
	movq	40+240(%rsp),%r11
	leaq	192(%rsp),%rbp
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_add_tox  // p384_add(M, in_x, Zsqr);

	movq	0+240(%rsp),%r14
	movq	8+240(%rsp),%r15
	movq	16+240(%rsp),%r8
	movq	24+240(%rsp),%r9
	movq	32+240(%rsp),%r10
	movq	40+240(%rsp),%r11
	leaq	192(%rsp),%rbp
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_sub_fromx  // p384_sub(Zsqr, in_x, Zsqr);

	movq	0+96(%rsp),%r14
	movq	8+96(%rsp),%r15
	movq	16+96(%rsp),%r8
	movq	24+96(%rsp),%r9
	movq	32+96(%rsp),%r10
	movq	40+96(%rsp),%r11
	movq	%xmm1,%rdi
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(res_y, S);
	xorq	%r12,%r12
	movq	%r14,%rax
	addq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	adcq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	adcq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	adcq	$-1,%r9
	movq	%r10,%rsi
	adcq	$-1,%r10
	movq	%r11,%r13
	adcq	$-1,%r11
	adcq	$0,%r12
	xorl	%ebp,%ebp
	testq	$1,%rax

	cmovzq	%rbp,%r12
	cmovzq	%rax,%r14
	cmovzq	%rcx,%r15
	cmovzq	%rdx,%r8
	cmovzq	%rbx,%r9
	cmovzq	%rsi,%r10
	cmovzq	%r13,%r11

	shrdq	$1,%r15,%r14  // a0:a5>>1
	shrdq	$1,%r8,%r15
	shrdq	$1,%r9,%r8
	shrdq	$1,%r10,%r9
	shrdq	$1,%r11,%r10
	shrdq	$1,%r12,%r11
	movq	%r14,0(%rdi)
	movq	%r15,8(%rdi)
	movq	%r8,16(%rdi)
	movq	%r9,24(%rdi)
	movq	%r10,32(%rdi)
	movq	%r11,40(%rdi)

	movq	192(%rsp),%rdx
	leaq	192(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(M, M, Zsqr);

	leaq	288(%rsp),%rdi
	call	__ecp_nistz384_mul_by_2x

	leaq	144(%rsp),%rbp
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_add_tox  // p384_mul_by_3(M, M);

	movq	240(%rsp),%rdx
	leaq	240(%rsp),%rbp
	leaq	96(%rsp),%rsi
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S, S, in_x);

	leaq	288(%rsp),%rdi
	call	__ecp_nistz384_mul_by_2x  // p384_mul_by_2(tmp0, S);

	movq	0+144(%rsp),%r14
	movq	8+144(%rsp),%r15
	movq	16+144(%rsp),%r8
	movq	24+144(%rsp),%r9
	movq	32+144(%rsp),%r10
	movq	40+144(%rsp),%r11
	movq	%xmm0,%rdi
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(res_x, M);

	leaq	288(%rsp),%rbp
	call	__ecp_nistz384_sub_fromx  // p384_sub(res_x, res_x, tmp0);

	leaq	96(%rsp),%rbp
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_subx  // p384_sub(S, S, res_x);

	movq	%r14,%rdx  // harmonize sub output and mul input
	leaq	96(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	96(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S, S, M);

	movq	%xmm1,%rbp
	movq	%xmm1,%rdi
	call	__ecp_nistz384_sub_fromx  // p384_sub(res_y, S, res_y);

	leaq	392(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lpoint_doublex_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_point_double_adx,.-ecp_nistz384_point_double_adx
.globl	ecp_nistz384_point_add_adx
.hidden ecp_nistz384_point_add_adx
.type	ecp_nistz384_point_add_adx,@function
.align	32
ecp_nistz384_point_add_adx:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$968,%rsp
.cfi_adjust_cfa_offset	968
.Lpoint_addx_body:

// copy	*(P384_POINT *)$a_ptr
	movdqu	0(%rsi),%xmm0
	movdqu	16(%rsi),%xmm1
	movdqu	32(%rsi),%xmm2
	movdqa	%xmm0,672+0(%rsp)
	movdqa	%xmm1,672+16(%rsp)
	movdqa	%xmm2,672+32(%rsp)
	movdqu	48(%rsi),%xmm0
	movdqu	64(%rsi),%xmm1
	movdqu	80(%rsi),%xmm2
	movdqa	%xmm0,672+48(%rsp)
	movdqa	%xmm1,672+64(%rsp)
	movdqa	%xmm2,672+80(%rsp)
	movdqu	96(%rsi),%xmm0
	movdqu	112(%rsi),%xmm1
	movdqu	128(%rsi),%xmm2
	movdqa	%xmm0,672+96(%rsp)
	movdqa	%xmm1,672+112(%rsp)
	movdqa	%xmm2,672+128(%rsp)
	movdqa	%xmm0,%xmm5
	por	%xmm1,%xmm5
	por	%xmm2,%xmm5
// copy	*(P384_POINT *)$b_ptr
	movdqu	0(%rdx),%xmm0
	movdqu	16(%rdx),%xmm1
	movdqu	32(%rdx),%xmm2
	movdqa	%xmm0,816+0(%rsp)
	movdqa	%xmm1,816+16(%rsp)
	movdqa	%xmm2,816+32(%rsp)
	movdqu	48(%rdx),%xmm0
	movdqu	64(%rdx),%xmm1
	movdqu	80(%rdx),%xmm2
	movdqa	%xmm0,816+48(%rsp)
	movdqa	%xmm1,816+64(%rsp)
	movdqa	%xmm2,816+80(%rsp)
	movdqu	96(%rdx),%xmm0
	movdqu	112(%rdx),%xmm1
	movdqu	128(%rdx),%xmm2
	movdqa	%xmm0,816+96(%rsp)
	movdqa	%xmm1,816+112(%rsp)
	movdqa	%xmm2,816+128(%rsp)
	movdqa	%xmm0,%xmm4
	por	%xmm1,%xmm4
	por	%xmm2,%xmm4
	pshufd	$0xb1,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pshufd	$0x1e,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm5
	pshufd	$0,%xmm5,%xmm5
// in1infty
	pshufd	$0xb1,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pshufd	$0x1e,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm4
	pshufd	$0,%xmm4,%xmm4
// in2infty
	movq	%rdi,%xmm0  // save %rdi
	movq	%rsi,%xmm1  // save %rsi

	movq	0+912(%rsp),%r14
	movq	8+912(%rsp),%r15
	movq	16+912(%rsp),%r8
	movq	24+912(%rsp),%r9
	movq	32+912(%rsp),%r10
	movq	40+912(%rsp),%r11
	leaq	240(%rsp),%rdi  // Z2^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Z2sqr, in2_z);

	movq	0+768(%rsp),%r14
	movq	8+768(%rsp),%r15
	movq	16+768(%rsp),%r8
	movq	24+768(%rsp),%r9
	movq	32+768(%rsp),%r10
	movq	40+768(%rsp),%r11
	leaq	144(%rsp),%rdi  // Z1^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Z1sqr, in1_z);

	movq	912(%rsp),%rdx
	leaq	912(%rsp),%rbp
	leaq	240(%rsp),%rsi
	leaq	432(%rsp),%rdi  // S1 = Z2^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S1, Z2sqr, in2_z);

	movq	768(%rsp),%rdx
	leaq	768(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	480(%rsp),%rdi  // S2 = Z1^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S2, Z1sqr, in1_z);

	movq	720(%rsp),%rdx
	leaq	720(%rsp),%rbp
	leaq	432(%rsp),%rsi
	leaq	432(%rsp),%rdi  // S1 = Y1*Z2^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S1, S1, in1_y);

	movq	864(%rsp),%rdx
	leaq	864(%rsp),%rbp
	leaq	480(%rsp),%rsi
	leaq	480(%rsp),%rdi  // S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S2, S2, in2_y);

	leaq	432(%rsp),%rbp
	leaq	192(%rsp),%rdi  // R = S2 - S1
	call	__ecp_nistz384_sub_fromx  // p384_sub(R, S2, S1);

	orq	%r15,%r14  // see if result is zero
	movdqa	%xmm4,%xmm2
	orq	%r8,%r14
	orq	%r9,%r14
	orq	%r10,%r14
	orq	%r11,%r14
	por	%xmm5,%xmm2  // in1infty || in2infty
	movq	%r14,%xmm3

	movq	672(%rsp),%rdx
	leaq	672(%rsp),%rbp
	leaq	240(%rsp),%rsi
	leaq	336(%rsp),%rdi  // U1 = X1*Z2^2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(U1, in1_x, Z2sqr);

	movq	816(%rsp),%rdx
	leaq	816(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	384(%rsp),%rdi  // U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(U2, in2_x, Z1sqr);

	leaq	336(%rsp),%rbp
	leaq	96(%rsp),%rdi  // H = U2 - U1
	call	__ecp_nistz384_sub_fromx  // p384_sub(H, U2, U1);

	orq	%r15,%r14  // see if result is zero
	orq	%r8,%r14
	orq	%r9,%r14
	orq	%r10,%r14
	orq	%r11,%r14  // 

	movq	%xmm2,%r8
	movq	%xmm3,%r9
	orq	%r8,%r14
.byte	0x3e  // predict taken
	jnz	.Ladd_proceedx  // 

// We now know A = B or A = -B and neither is infinity. Compare the
// y-coordinates via S1 and S2.
	testq	%r9,%r9
	jz	.Ladd_doublex  // is_equal(S1, S2)

// A = -B, so the result is infinity.
// 
// TODO(davidben): Does .Ladd_proceed handle this case? It seems to, in
// which case we should eliminate this special-case and simplify the
// timing analysis.
	movq	%xmm0,%rdi  // restore %rdi
	pxor	%xmm0,%xmm0
	movdqu	%xmm0,0(%rdi)
	movdqu	%xmm0,16(%rdi)
	movdqu	%xmm0,32(%rdi)
	movdqu	%xmm0,48(%rdi)
	movdqu	%xmm0,64(%rdi)
	movdqu	%xmm0,80(%rdi)
	movdqu	%xmm0,96(%rdi)
	movdqu	%xmm0,112(%rdi)
	movdqu	%xmm0,128(%rdi)
	jmp	.Ladd_donex

.align	32
.Ladd_doublex:
	movq	%xmm1,%rsi  // restore %rsi
	movq	%xmm0,%rdi  // restore %rdi
	addq	$624,%rsp  // difference in frame sizes
.cfi_adjust_cfa_offset	-624
	jmp	.Lpoint_double_shortcutx
.cfi_adjust_cfa_offset	624

.align	32
.Ladd_proceedx:
	movq	0+192(%rsp),%r14
	movq	8+192(%rsp),%r15
	movq	16+192(%rsp),%r8
	movq	24+192(%rsp),%r9
	movq	32+192(%rsp),%r10
	movq	40+192(%rsp),%r11
	leaq	240(%rsp),%rdi  // R^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Rsqr, R);

	movq	768(%rsp),%rdx
	leaq	768(%rsp),%rbp
	leaq	96(%rsp),%rsi
	leaq	624(%rsp),%rdi  // Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(res_z, H, in1_z);

	movq	0+96(%rsp),%r14
	movq	8+96(%rsp),%r15
	movq	16+96(%rsp),%r8
	movq	24+96(%rsp),%r9
	movq	32+96(%rsp),%r10
	movq	40+96(%rsp),%r11
	leaq	144(%rsp),%rdi  // H^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Hsqr, H);

	movq	912(%rsp),%rdx
	leaq	912(%rsp),%rbp
	leaq	624(%rsp),%rsi
	leaq	624(%rsp),%rdi  // Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(res_z, res_z, in2_z);

	movq	96(%rsp),%rdx
	leaq	96(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	288(%rsp),%rdi  // H^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(Hcub, Hsqr, H);

	movq	336(%rsp),%rdx
	leaq	336(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	384(%rsp),%rdi  // U1*H^2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(U2, U1, Hsqr);

	xorq	%r12,%r12
	addq	%r14,%r14  // a0:a5+a0:a5
	adcq	%r15,%r15
	adcq	%r8,%r8
	adcq	%r9,%r9
	adcq	%r10,%r10
	adcq	%r11,%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
// lea	144(%rsp), %rdi	# 2*U1*H^2
// call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	leaq	240(%rsp),%rbp
	leaq	528(%rsp),%rdi
	call	__ecp_nistz384_subx  // p384_sub(res_x, Rsqr, Hsqr);

	leaq	288(%rsp),%rbp
	leaq	528(%rsp),%rdi
	call	__ecp_nistz384_sub_fromx  // p384_sub(res_x, res_x, Hcub);

	leaq	384(%rsp),%rbp
	leaq	576(%rsp),%rdi
	call	__ecp_nistz384_subx  // p384_sub(res_y, U2, res_x);

	movq	288(%rsp),%rdx
	leaq	288(%rsp),%rbp
	leaq	432(%rsp),%rsi
	leaq	480(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S2, S1, Hcub);

	movq	576(%rsp),%rdx
	leaq	576(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	576(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(res_y, R, res_y);

	leaq	480(%rsp),%rbp
	leaq	576(%rsp),%rdi
	call	__ecp_nistz384_sub_fromx  // p384_sub(res_y, res_y, S2);

	movq	%xmm0,%rdi  // restore %rdi

	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	624+0(%rsp),%xmm0
	pand	912+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	768+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	624+16(%rsp),%xmm0
	pand	912+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	768+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	624+32(%rsp),%xmm0
	pand	912+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	768+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+0(%rsp),%xmm0
	pand	816+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+16(%rsp),%xmm0
	pand	816+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+32(%rsp),%xmm0
	pand	816+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	576+0(%rsp),%xmm0
	pand	864+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	720+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	576+16(%rsp),%xmm0
	pand	864+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	720+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	576+32(%rsp),%xmm0
	pand	864+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	720+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+32(%rdi)

.Ladd_donex:
	leaq	1016(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lpoint_addx_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_point_add_adx,.-ecp_nistz384_point_add_adx
.globl	ecp_nistz384_point_add_affine_adx
.hidden ecp_nistz384_point_add_affine_adx
.type	ecp_nistz384_point_add_affine_adx,@function
.align	32
ecp_nistz384_point_add_affine_adx:
.cfi_startproc	
_CET_ENDBR
	pushq	%rbp
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbp,-16
	pushq	%rbx
.cfi_adjust_cfa_offset	8
.cfi_offset	%rbx,-24
	pushq	%r12
.cfi_adjust_cfa_offset	8
.cfi_offset	%r12,-32
	pushq	%r13
.cfi_adjust_cfa_offset	8
.cfi_offset	%r13,-40
	pushq	%r14
.cfi_adjust_cfa_offset	8
.cfi_offset	%r14,-48
	pushq	%r15
.cfi_adjust_cfa_offset	8
.cfi_offset	%r15,-56
	subq	$824,%rsp
.cfi_adjust_cfa_offset	824
.Ladd_affinex_body:

// copy	*(P384_POINT *)$a_ptr
	movdqu	0(%rsi),%xmm0
	movdqu	16(%rsi),%xmm1
	movdqu	32(%rsi),%xmm2
	movdqa	%xmm0,576+0(%rsp)
	movdqa	%xmm1,576+16(%rsp)
	movdqa	%xmm2,576+32(%rsp)
	movdqu	48(%rsi),%xmm0
	movdqu	64(%rsi),%xmm1
	movdqu	80(%rsi),%xmm2
	movdqa	%xmm0,576+48(%rsp)
	movdqa	%xmm1,576+64(%rsp)
	movdqa	%xmm2,576+80(%rsp)
	movdqu	96(%rsi),%xmm0
	movdqu	112(%rsi),%xmm1
	movdqu	128(%rsi),%xmm2
	movdqa	%xmm0,576+96(%rsp)
	movdqa	%xmm1,576+112(%rsp)
	movdqa	%xmm2,576+128(%rsp)
	movdqa	%xmm0,%xmm5
	por	%xmm1,%xmm5
	por	%xmm2,%xmm5
// copy	*(P384_POINT_AFFINE *)$b_ptr
	movdqu	0(%rdx),%xmm0
	movdqu	16(%rdx),%xmm1
	movdqu	32(%rdx),%xmm2
	movdqa	%xmm0,720+0(%rsp)
	movdqa	%xmm1,720+16(%rsp)
	movdqa	%xmm2,720+32(%rsp)
	movdqa	%xmm0,%xmm4
	por	%xmm1,%xmm4
	por	%xmm2,%xmm4
	movdqu	48(%rdx),%xmm0
	movdqu	64(%rdx),%xmm1
	movdqu	80(%rdx),%xmm2
	movdqa	%xmm0,720+48(%rsp)
	movdqa	%xmm1,720+64(%rsp)
	movdqa	%xmm2,720+80(%rsp)
	por	%xmm0,%xmm4
	por	%xmm1,%xmm4
	por	%xmm2,%xmm4
	pshufd	$0xb1,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pshufd	$0x1e,%xmm5,%xmm3
	por	%xmm3,%xmm5
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm5
	pshufd	$0,%xmm5,%xmm5
// in1infty
	pshufd	$0xb1,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pshufd	$0x1e,%xmm4,%xmm3
	por	%xmm3,%xmm4
	pxor	%xmm3,%xmm3
	pcmpeqd	%xmm3,%xmm4
	pshufd	$0,%xmm4,%xmm4
// in2infty
	movq	%rdi,%xmm0  // save %rdi

	movq	0+672(%rsp),%r14
	movq	8+672(%rsp),%r15
	movq	16+672(%rsp),%r8
	movq	24+672(%rsp),%r9
	movq	32+672(%rsp),%r10
	movq	40+672(%rsp),%r11
	leaq	144(%rsp),%rdi  // Z1^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Z1sqr, in1_z);

	movq	%r14,%rdx  // harmonize sqr output and mul input
	leaq	144(%rsp),%rbp
	leaq	720(%rsp),%rsi
	leaq	96(%rsp),%rdi  // U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(U2, Z1sqr, in2_x);

	leaq	576(%rsp),%rbp
	leaq	192(%rsp),%rdi  // H = U2 - U1
	call	__ecp_nistz384_sub_fromx  // p384_sub(H, U2, in1_x);

	movq	672(%rsp),%rdx
	leaq	672(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	144(%rsp),%rdi  // S2 = Z1^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S2, Z1sqr, in1_z);

	movq	672(%rsp),%rdx
	leaq	672(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	528(%rsp),%rdi  // Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(res_z, H, in1_z);

	movq	768(%rsp),%rdx
	leaq	768(%rsp),%rbp
	leaq	144(%rsp),%rsi
	leaq	144(%rsp),%rdi  // S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S2, S2, in2_y);

	leaq	624(%rsp),%rbp
	leaq	240(%rsp),%rdi  // R = S2 - S1
	call	__ecp_nistz384_sub_fromx  // p384_sub(R, S2, in1_y);

	movq	0+192(%rsp),%r14
	movq	8+192(%rsp),%r15
	movq	16+192(%rsp),%r8
	movq	24+192(%rsp),%r9
	movq	32+192(%rsp),%r10
	movq	40+192(%rsp),%r11
	leaq	288(%rsp),%rdi  // H^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Hsqr, H);

	movq	0+240(%rsp),%r14
	movq	8+240(%rsp),%r15
	movq	16+240(%rsp),%r8
	movq	24+240(%rsp),%r9
	movq	32+240(%rsp),%r10
	movq	40+240(%rsp),%r11
	leaq	384(%rsp),%rdi  // R^2
	call	__ecp_nistz384_sqr_montx  // p384_sqr_mont(Rsqr, R);

	movq	288(%rsp),%rdx
	leaq	288(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	336(%rsp),%rdi  // H^3
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(Hcub, Hsqr, H);

	movq	576(%rsp),%rdx
	leaq	576(%rsp),%rbp
	leaq	288(%rsp),%rsi
	leaq	96(%rsp),%rdi  // U1*H^2
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(U2, in1_x, Hsqr);

	xorq	%r12,%r12
	addq	%r14,%r14  // a0:a5+a0:a5
	adcq	%r15,%r15
	adcq	%r8,%r8
	adcq	%r9,%r9
	adcq	%r10,%r10
	adcq	%r11,%r11
	adcq	$0,%r12

	movq	%r14,%rax
	subq	.Lpoly+0(%rip),%r14
	movq	%r15,%rcx
	sbbq	.Lpoly+8(%rip),%r15
	movq	%r8,%rdx
	sbbq	.Lpoly+16(%rip),%r8
	movq	%r9,%rbx
	sbbq	$-1,%r9
	movq	%r10,%rsi
	sbbq	$-1,%r10
	movq	%r11,%r13
	sbbq	$-1,%r11
	sbbq	$0,%r12

	cmovcq	%rax,%r14
	cmovcq	%rcx,%r15
	cmovcq	%rdx,%r8
	cmovcq	%rbx,%r9
	cmovcq	%rsi,%r10
	cmovcq	%r13,%r11
// lea	288(%rsp), %rdi	# 2*U1*H^2
// call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	leaq	384(%rsp),%rbp
	leaq	432(%rsp),%rdi
	call	__ecp_nistz384_subx  // p384_sub(res_x, Rsqr, Hsqr);

	leaq	336(%rsp),%rbp
	leaq	432(%rsp),%rdi
	call	__ecp_nistz384_sub_fromx  // p384_sub(res_x, res_x, Hcub);

	leaq	96(%rsp),%rbp
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_subx  // p384_sub(H, U2, res_x);

	movq	624(%rsp),%rdx
	leaq	624(%rsp),%rbp
	leaq	336(%rsp),%rsi
	leaq	144(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(S2, Hcub, in1_y);

	movq	240(%rsp),%rdx
	leaq	240(%rsp),%rbp
	leaq	192(%rsp),%rsi
	leaq	192(%rsp),%rdi
	call	__ecp_nistz384_mul_montx  // p384_mul_mont(H, H, R);

	leaq	144(%rsp),%rbp
	leaq	480(%rsp),%rdi
	call	__ecp_nistz384_sub_fromx  // p384_sub(res_y, H, S2);

	movq	%xmm0,%rdi  // restore %rdi

	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+0(%rsp),%xmm0
	pand	.LONE_mont+0(%rip),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+16(%rsp),%xmm0
	pand	.LONE_mont+16(%rip),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_z, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	528+32(%rsp),%xmm0
	pand	.LONE_mont+32(%rip),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_z, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	672+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,96+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	432+0(%rsp),%xmm0
	pand	720+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	576+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	432+16(%rsp),%xmm0
	pand	720+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	576+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_x, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	432+32(%rsp),%xmm0
	pand	720+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_x, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	576+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,0+32(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	480+0(%rsp),%xmm0
	pand	768+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	624+0(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+0(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	480+16(%rsp),%xmm0
	pand	768+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	624+16(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+16(%rdi)
	movdqa	%xmm5,%xmm0  // copy_conditional(res_y, in2, in1infty);
	movdqa	%xmm5,%xmm1
	pandn	480+32(%rsp),%xmm0
	pand	768+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqa	%xmm4,%xmm0  // copy_conditional(res_y, in1, in2infty);
	pandn	%xmm1,%xmm0
	movdqa	%xmm4,%xmm1
	pand	624+32(%rsp),%xmm1
	por	%xmm0,%xmm1
	movdqu	%xmm1,48+32(%rdi)

	leaq	872(%rsp),%rsi
.cfi_def_cfa	%rsi,8
	movq	-48(%rsi),%r15
.cfi_restore	%r15
	movq	-40(%rsi),%r14
.cfi_restore	%r14
	movq	-32(%rsi),%r13
.cfi_restore	%r13
	movq	-24(%rsi),%r12
.cfi_restore	%r12
	movq	-16(%rsi),%rbx
.cfi_restore	%rbx
	movq	-8(%rsi),%rbp
.cfi_restore	%rbp
	leaq	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Ladd_affinex_epilogue:
	ret
.cfi_endproc	
.size	ecp_nistz384_point_add_affine_adx,.-ecp_nistz384_point_add_affine_adx
#endif
