#! /usr/bin/env perl
# Copyright 2026 The BoringSSL Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# ECP_NISTZ384 module for ARMv8.
#
# This is the P-384 counterpart of p256-armv8-asm.pl. The functions, their
# calling sequences and the point formulas follow the P-256 code. The field
# arithmetic is specific to the P-384 prime, and uses the same reduction as
# p384-x86_64-asm.pl.

# The first two arguments should always be the flavour and output file path.
if ($#ARGV < 1) { die "Not enough arguments provided.
  Two arguments are necessary: the flavour and the output file path."; }

$flavour = shift;
$output = shift;

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
( $xlate="${dir}arm-xlate.pl" and -f $xlate ) or
( $xlate="${dir}../../../perlasm/arm-xlate.pl" and -f $xlate) or
die "can't locate arm-xlate.pl";

open OUT, "|-", $^X, $xlate, $flavour, $output;
*STDOUT=*OUT;

{
my ($rp,$ap,$bp,$bi,$a0,$a1,$a2,$a3,$a4,$a5,$t0,$t1,$t2,$t3,$t4,$t5,
    $acc0,$acc1,$acc2,$acc3,$acc4,$acc5,$acc6) =
    map("x$_",(0..17,19..23));
my @a=($a0,$a1,$a2,$a3,$a4,$a5);
my @t=($t0,$t1,$t2,$t3,$t4,$t5);
my @acc=($acc0,$acc1,$acc2,$acc3,$acc4,$acc5,$acc6);

# P = 2^384 - C with C = 2^128 + 2^96 - 2^32 + 1. The low three words of P are
# 0x00000000ffffffff, ~0x00000000ffffffff and ~1, and the upper three are all
# ones, so subtracting P only needs 0x00000000ffffffff and 1 in registers:
#
#	x - 0xffffffff00000000 - borrow == x + 0x00000000ffffffff + carry,
#	x - 0xfffffffffffffffe - borrow == x + 1 + carry,
#	x - 0xffffffffffffffff - borrow == x + carry.
my ($poly0,$one)=($bp,$acc6);

$code.=<<___;
.section .rodata
.align	5
p384_constants:
.Lone_mont:
.quad	0xffffffff00000001,0x00000000ffffffff,0x0000000000000001
.quad	0,0,0
.text

// void	ecp_nistz384_mul_mont(BN_ULONG x0[6],const BN_ULONG x1[6],
//					     const BN_ULONG x2[6]);
.globl	ecp_nistz384_mul_mont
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

	ldr	$bi,[$bp]		// bp[0]
	ldp	$a0,$a1,[$ap]
	ldp	$a2,$a3,[$ap,#16]
	ldp	$a4,$a5,[$ap,#32]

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
.type	ecp_nistz384_sqr_mont,%function
.align	4
ecp_nistz384_sqr_mont:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	$a0,$a1,[$ap]
	ldp	$a2,$a3,[$ap,#16]
	ldp	$a4,$a5,[$ap,#32]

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
.type	ecp_nistz384_div_by_2,%function
.align	4
ecp_nistz384_div_by_2:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	$acc0,$acc1,[$ap]
	ldp	$acc2,$acc3,[$ap,#16]
	ldp	$acc4,$acc5,[$ap,#32]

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
.type	ecp_nistz384_mul_by_2,%function
.align	4
ecp_nistz384_mul_by_2:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	$acc0,$acc1,[$ap]
	ldp	$acc2,$acc3,[$ap,#16]
	ldp	$acc4,$acc5,[$ap,#32]
	mov	$t0,$acc0
	mov	$t1,$acc1
	mov	$t2,$acc2
	mov	$t3,$acc3
	mov	$t4,$acc4
	mov	$t5,$acc5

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
.type	ecp_nistz384_mul_by_3,%function
.align	4
ecp_nistz384_mul_by_3:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	$acc0,$acc1,[$ap]
	ldp	$acc2,$acc3,[$ap,#16]
	ldp	$acc4,$acc5,[$ap,#32]
	mov	$t0,$acc0
	mov	$t1,$acc1
	mov	$t2,$acc2
	mov	$t3,$acc3
	mov	$t4,$acc4
	mov	$t5,$acc5
	mov	$a0,$acc0
	mov	$a1,$acc1
	mov	$a2,$acc2
	mov	$a3,$acc3
	mov	$a4,$acc4
	mov	$a5,$acc5

	bl	__ecp_nistz384_add_to	// ret = a+a	// 2*a

	mov	$t0,$a0
	mov	$t1,$a1
	mov	$t2,$a2
	mov	$t3,$a3
	mov	$t4,$a4
	mov	$t5,$a5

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
.type	ecp_nistz384_sub,%function
.align	4
ecp_nistz384_sub:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-64]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]

	ldp	$acc0,$acc1,[$ap]
	ldp	$acc2,$acc3,[$ap,#16]
	ldp	$acc4,$acc5,[$ap,#32]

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
.type	ecp_nistz384_neg,%function
.align	4
ecp_nistz384_neg:
	AARCH64_VALID_CALL_TARGET
	// The result is P-a, masked to zero for a = 0. Only caller-saved
	// registers are used, so no frame is needed.
	ldp	$a0,$a1,[$ap]
	ldp	$a2,$a3,[$ap,#16]
	ldp	$a4,$a5,[$ap,#32]
	orr	$t0,$a0,$a1
	orr	$t1,$a2,$a3
	orr	$t2,$a4,$a5
	orr	$t0,$t0,$t1
	orr	$t0,$t0,$t2
	cmp	$t0,#0
	csetm	$t0,ne			// -1 if a is non-zero, 0 otherwise

	mov	$t1,#0xffffffff		// P[0]
	mov	$t2,#0xffffffff00000000	// P[1]
	mov	$t3,#-2			// P[2]
	mov	$t4,#-1			// P[3..5]
	subs	$a0,$t1,$a0
	sbcs	$a1,$t2,$a1
	sbcs	$a2,$t3,$a2
	sbcs	$a3,$t4,$a3
	sbcs	$a4,$t4,$a4
	sbc	$a5,$t4,$a5

	and	$a0,$a0,$t0
	and	$a1,$a1,$t0
	and	$a2,$a2,$t0
	and	$a3,$a3,$t0
	and	$a4,$a4,$t0
	and	$a5,$a5,$t0
	stp	$a0,$a1,[$rp]
	stp	$a2,$a3,[$rp,#16]
	stp	$a4,$a5,[$rp,#32]

	ret
.size	ecp_nistz384_neg,.-ecp_nistz384_neg
___

# field_redc_slice performs one reduction step modulo P, as in
# p384-x86_64-asm.pl. The Montgomery digit is m = x*(2^32+1) mod 2^64, where
# x = @w[0]. With L = x<<32 mod 2^64, H = m>>32 and c the carry out of x+L,
#
#	m*C = x + (L-H-c)*2^64 + (m+H)*2^128.
#
# Subtracting m*C cancels x and leaves m*2^384 to be added once all six
# digits are known. The borrow out of @w[3] is not propagated. The value in
# the registers is instead larger than the true value by $borrow*2^192, and
# that deferred borrow is subtracted, together with m*C, in the next step.
# H+c is at most 2^32-1, so L-H-c can only borrow when L is zero, in which
# case c is zero and H is non-zero and can absorb the borrow. The digit m
# replaces @w[0].
sub field_redc_slice {
my ($borrow,$s0,$s1,$s2,@w)=@_;
my $in=$borrow eq "xzr"?"xzr":$borrow;
return <<___;
	lsl	$s0,$w[0],#32		// L
	adds	$w[0],$w[0],$s0		// m, carry is c
	lsr	$s1,$w[0],#32		// H
	cinc	$s2,$s1,cs		// H+c
	subs	$s0,$s0,$s2		// L-H-c
	sbc	$s1,$s1,xzr		// can't borrow
	adds	$s1,$s1,$w[0]		// m+H
	adc	$s2,$in,xzr		// carry and deferred borrow, at most 2
	subs	$w[1],$w[1],$s0
	sbcs	$w[2],$w[2],$s1
	sbcs	$w[3],$w[3],$s2
	cset	$ap,lo			// deferred borrow
___
}

# reduce_and_store reduces the seven-word value in @w, which is less than
# 2*P, writes it to @acc[0..5] and stores it to $rp. The destination
# registers are written from the top down, so @w may be @acc rotated by one.
sub reduce_and_store {
my ($poly0,$one,@w)=@_;
return <<___;
	mov	$poly0,#0xffffffff
	mov	$one,#1
	subs	$t0,$w[0],$poly0	// ret-modulus
	adcs	$t1,$w[1],$poly0
	adcs	$t2,$w[2],$one
	adcs	$t3,$w[3],xzr
	adcs	$t4,$w[4],xzr
	adcs	$t5,$w[5],xzr
	sbcs	xzr,$w[6],xzr		// did it borrow?

	csel	$acc5,$w[5],$t5,lo	// ret = borrow ? ret : ret-modulus
	csel	$acc4,$w[4],$t4,lo
	csel	$acc3,$w[3],$t3,lo
	csel	$acc2,$w[2],$t2,lo
	csel	$acc1,$w[1],$t1,lo
	csel	$acc0,$w[0],$t0,lo
	stp	$acc0,$acc1,[$rp]
	stp	$acc2,$acc3,[$rp,#16]
	stp	$acc4,$acc5,[$rp,#32]
___
}

$code.=<<___;

// note that __ecp_nistz384_mul_mont expects a[0-5] input pre-loaded
// to $a0-$a5 and b[0] - to $bi, and uses 48 bytes at sp for the
// reduction digits
.type	__ecp_nistz384_mul_mont,%function
.align	4
__ecp_nistz384_mul_mont:
	mul	$acc0,$a0,$bi		// a[0]*b[0]
	umulh	$t0,$a0,$bi

	mul	$acc1,$a1,$bi		// a[1]*b[0]
	umulh	$t1,$a1,$bi

	mul	$acc2,$a2,$bi		// a[2]*b[0]
	umulh	$t2,$a2,$bi

	mul	$acc3,$a3,$bi		// a[3]*b[0]
	umulh	$t3,$a3,$bi

	mul	$acc4,$a4,$bi		// a[4]*b[0]
	umulh	$t4,$a4,$bi

	mul	$acc5,$a5,$bi		// a[5]*b[0]
	umulh	$acc6,$a5,$bi
	ldr	$bi,[$bp,#8]		// b[1]

	adds	$acc1,$acc1,$t0		// accumulate high parts of multiplication
	adcs	$acc2,$acc2,$t1
	adcs	$acc3,$acc3,$t2
	adcs	$acc4,$acc4,$t3
	adcs	$acc5,$acc5,$t4
	adc	$acc6,$acc6,xzr
___
# After i rows, the true value is (a*b_lo - C*M_lo)/2^(64*i), where b_lo
# and M_lo are the low i words of b and of the reduction digits M. It is less
# than a, so with the deferred borrow and the next row added, the registers
# hold less than 2^448. After six rows, adding M gives (a*b + P*M)/2^384,
# which is less than 2*P. The accumulator is renamed rather than shifted, and
# each digit's register becomes the top word of the next row.
my @w=@acc;
for($i=0;$i<6;$i++) {
$code.=&field_redc_slice($i?$ap:"xzr",$t0,$t1,$t2,@w[0..3]);
$code.=<<___;
	str	$w[0],[sp,#8*$i]	// save the digit for the final addition
___
push(@w,shift(@w));
next if ($i==5);
$code.=<<___;

	mul	$t0,$a0,$bi		// lo(a[0]*b[i])
	mul	$t1,$a1,$bi		// lo(a[1]*b[i])
	mul	$t2,$a2,$bi		// lo(a[2]*b[i])
	mul	$t3,$a3,$bi		// lo(a[3]*b[i])
	mul	$t4,$a4,$bi		// lo(a[4]*b[i])
	mul	$t5,$a5,$bi		// lo(a[5]*b[i])

	adds	$w[0],$w[0],$t0		// accumulate low parts of multiplication
	 umulh	$t0,$a0,$bi		// hi(a[0]*b[i])
	adcs	$w[1],$w[1],$t1
	 umulh	$t1,$a1,$bi		// hi(a[1]*b[i])
	adcs	$w[2],$w[2],$t2
	 umulh	$t2,$a2,$bi		// hi(a[2]*b[i])
	adcs	$w[3],$w[3],$t3
	 umulh	$t3,$a3,$bi		// hi(a[3]*b[i])
	adcs	$w[4],$w[4],$t4
	 umulh	$t4,$a4,$bi		// hi(a[4]*b[i])
	adcs	$w[5],$w[5],$t5
	 umulh	$t5,$a5,$bi		// hi(a[5]*b[i])
	adc	$w[6],xzr,xzr
___
$code.=<<___	if ($i<4);
	ldr	$bi,[$bp,#8*($i+2)]	// b[$i+2]
___
$code.=<<___;
	adds	$w[1],$w[1],$t0		// accumulate high parts of multiplication
	adcs	$w[2],$w[2],$t1
	adcs	$w[3],$w[3],$t2
	adcs	$w[4],$w[4],$t3
	adcs	$w[5],$w[5],$t4
	adc	$w[6],$w[6],$t5
___
}
$code.=<<___;

	// apply the deferred borrow and add the digits times 2^384
	sbcs	$w[3],$w[3],xzr
	sbcs	$w[4],$w[4],xzr
	sbcs	$w[5],$w[5],xzr
	sbc	$w[6],xzr,xzr
	ldp	$t0,$t1,[sp]
	ldp	$t2,$t3,[sp,#16]
	ldp	$t4,$t5,[sp,#32]
	adds	$w[0],$w[0],$t0
	adcs	$w[1],$w[1],$t1
	adcs	$w[2],$w[2],$t2
	adcs	$w[3],$w[3],$t3
	adcs	$w[4],$w[4],$t4
	adcs	$w[5],$w[5],$t5
	adc	$w[6],$w[6],xzr

___
$code.=&reduce_and_store($bp,$bi,@w);
$code.=<<___;

	ret
.size	__ecp_nistz384_mul_mont,.-__ecp_nistz384_mul_mont

// note that __ecp_nistz384_sqr_mont expects a[0-5] input pre-loaded
// to $a0-$a5
.type	__ecp_nistz384_sqr_mont,%function
.align	4
__ecp_nistz384_sqr_mont:
___
{
# The square is computed into @p, by row, then doubled, and the diagonal
# terms are added. Columns 0 and 11 have no cross terms, so they are borrowed
# as scratch.
my @p=(@t,@acc[0..5]);
my @hi=($acc6,$bi,$bp,$p[0]);

$code.=<<___;
	mul	$p[1],$a0,$a1		// a[0]*a[1]
	umulh	$p[2],$a0,$a1
___
for(my $j=2;$j<6;$j++) {
my $op=$j==2?"adds":"adcs";
$code.=<<___;
	mul	$acc6,$a0,$a[$j]	// a[0]*a[$j]
	umulh	$p[$j+1],$a0,$a[$j]
	$op	$p[$j],$p[$j],$acc6
___
}
$code.=<<___;
	adc	$p[6],$p[6],xzr
___
for(my $i=1;$i<5;$i++) {
for(my $j=$i+1;$j<6;$j++) {
my $op=$j==$i+1?"adds":"adcs";
$code.=<<___;
	mul	$p[11],$a[$i],$a[$j]	// a[$i]*a[$j]
	$op	$p[$i+$j],$p[$i+$j],$p[11]
	umulh	$hi[$j-$i-1],$a[$i],$a[$j]
___
}
# The row prefix is bounded by a times its low i+1 words. The last high-half
# addition therefore cannot carry past column 6+i.
$code.=<<___;
	adc	$p[6+$i],xzr,xzr
___
for(my $j=$i+1;$j<6;$j++) {
my $op=$j==$i+1?"adds":"adcs";
$code.=<<___;
	$op	$p[$i+$j+1],$p[$i+$j+1],$hi[$j-$i-1]
___
}
}
$code.=<<___;

	adds	$p[1],$p[1],$p[1]	// acc[1-10]*=2
___
for(my $i=2;$i<11;$i++) {
$code.=<<___;
	adcs	$p[$i],$p[$i],$p[$i]
___
}
$code.=<<___;
	adc	$p[11],xzr,xzr

	mul	$p[0],$a0,$a0		// a[0]*a[0]
	umulh	$bi,$a0,$a0
	adds	$p[1],$p[1],$bi		// +a[i]*a[i]
___
for(my $i=1;$i<6;$i++) {
$code.=<<___;
	mul	$acc6,$a[$i],$a[$i]	// a[$i]*a[$i]
	umulh	$bi,$a[$i],$a[$i]
	adcs	$p[2*$i],$p[2*$i],$acc6
	adcs	$p[2*$i+1],$p[2*$i+1],$bi
___
}
# Compute D = (T - M*C)/2^384 first, where T is the square and M contains the
# six reduction digits, which replace the low words of the square. Then D+M
# = (T + M*P)/2^384, which is less than 2*P because T < P*2^384 and
# M < 2^384.
for(my $i=0;$i<6;$i++) {
$code.=&field_redc_slice($i?$ap:"xzr",$a0,$a1,$a2,@p[$i..$i+3]);
}
# Propagate the last borrow through the untouched upper words and sign-extend
# D before adding M. The resulting high word is zero or one.
my $hi=$a3;
$code.=<<___;

	// apply the deferred borrow and add the digits times 2^384
	sbcs	$p[9],$p[9],xzr
	sbcs	$p[10],$p[10],xzr
	sbcs	$p[11],$p[11],xzr
	sbc	$hi,xzr,xzr
	adds	$p[6],$p[6],$p[0]
	adcs	$p[7],$p[7],$p[1]
	adcs	$p[8],$p[8],$p[2]
	adcs	$p[9],$p[9],$p[3]
	adcs	$p[10],$p[10],$p[4]
	adcs	$p[11],$p[11],$p[5]
	adc	$hi,$hi,xzr

___
$code.=&reduce_and_store($bp,$acc6,@p[6..11],$hi);
}
$code.=<<___;

	ret
.size	__ecp_nistz384_sqr_mont,.-__ecp_nistz384_sqr_mont

// Note that __ecp_nistz384_add_to expects both input vectors pre-loaded to
// $acc0-$acc5 and $t0-$t5. This is done because it's used in multiple
// contexts, e.g. in multiplication by 2 and 3...
.type	__ecp_nistz384_add_to,%function
.align	4
__ecp_nistz384_add_to:
	adds	$acc0,$acc0,$t0		// ret = a+b
	adcs	$acc1,$acc1,$t1
	adcs	$acc2,$acc2,$t2
	adcs	$acc3,$acc3,$t3
	adcs	$acc4,$acc4,$t4
	adcs	$acc5,$acc5,$t5
	adc	$ap,xzr,xzr		// zap $ap

___
$code.=&reduce_and_store($bp,$acc6,@acc[0..5],$ap);
$code.=<<___;

	ret
.size	__ecp_nistz384_add_to,.-__ecp_nistz384_add_to
___

# add_masked_poly adds P to @acc modulo 2^384 if the preceding subtraction
# borrowed, by subtracting C = 2^384-P. The wrapped difference is at least
# 2^384-(P-1), so this cannot borrow.
sub add_masked_poly {
return <<___;
	sbc	$ap,xzr,xzr		// zap $ap
	and	$t0,$ap,#0xffffffff00000001
	and	$t1,$ap,#0x00000000ffffffff
	and	$t2,$ap,#1
	subs	$acc0,$acc0,$t0		// ret = borrow ? ret+modulus : ret
	sbcs	$acc1,$acc1,$t1
	sbcs	$acc2,$acc2,$t2
	sbcs	$acc3,$acc3,xzr
	sbcs	$acc4,$acc4,xzr
	sbc	$acc5,$acc5,xzr
	stp	$acc0,$acc1,[$rp]
	stp	$acc2,$acc3,[$rp,#16]
	stp	$acc4,$acc5,[$rp,#32]
___
}

$code.=<<___;

.type	__ecp_nistz384_sub_from,%function
.align	4
__ecp_nistz384_sub_from:
	ldp	$t0,$t1,[$bp]
	ldp	$t2,$t3,[$bp,#16]
	ldp	$t4,$t5,[$bp,#32]
	subs	$acc0,$acc0,$t0		// ret = a-b
	sbcs	$acc1,$acc1,$t1
	sbcs	$acc2,$acc2,$t2
	sbcs	$acc3,$acc3,$t3
	sbcs	$acc4,$acc4,$t4
	sbcs	$acc5,$acc5,$t5
___
$code.=&add_masked_poly();
$code.=<<___;

	ret
.size	__ecp_nistz384_sub_from,.-__ecp_nistz384_sub_from

.type	__ecp_nistz384_sub_morf,%function
.align	4
__ecp_nistz384_sub_morf:
	ldp	$t0,$t1,[$bp]
	ldp	$t2,$t3,[$bp,#16]
	ldp	$t4,$t5,[$bp,#32]
	subs	$acc0,$t0,$acc0		// ret = b-a
	sbcs	$acc1,$t1,$acc1
	sbcs	$acc2,$t2,$acc2
	sbcs	$acc3,$t3,$acc3
	sbcs	$acc4,$t4,$acc4
	sbcs	$acc5,$t5,$acc5
___
$code.=&add_masked_poly();
$code.=<<___;

	ret
.size	__ecp_nistz384_sub_morf,.-__ecp_nistz384_sub_morf

.type	__ecp_nistz384_div_by_2,%function
.align	4
__ecp_nistz384_div_by_2:
	// Adding P: x + 0xffffffff00000000 + carry == x + ~0x00000000ffffffff +
	// carry, x + 0xfffffffffffffffe + carry == x + ~1 + carry, and
	// x + 0xffffffffffffffff + carry == x - 1 + carry.
	mov	$poly0,#0xffffffff
	mov	$one,#1
	adds	$t0,$acc0,$poly0	// tmp = a+modulus
	sbcs	$t1,$acc1,$poly0
	sbcs	$t2,$acc2,$one
	sbcs	$t3,$acc3,xzr
	sbcs	$t4,$acc4,xzr
	sbcs	$t5,$acc5,xzr
	adc	$ap,xzr,xzr		// zap $ap
	tst	$acc0,#1		// is a even?

	csel	$acc0,$acc0,$t0,eq	// ret = even ? a : a+modulus
	csel	$acc1,$acc1,$t1,eq
	csel	$acc2,$acc2,$t2,eq
	csel	$acc3,$acc3,$t3,eq
	csel	$acc4,$acc4,$t4,eq
	csel	$acc5,$acc5,$t5,eq
	csel	$ap,xzr,$ap,eq

	extr	$acc0,$acc1,$acc0,#1	// ret >>= 1
	extr	$acc1,$acc2,$acc1,#1
	extr	$acc2,$acc3,$acc2,#1
	extr	$acc3,$acc4,$acc3,#1
	extr	$acc4,$acc5,$acc4,#1
	extr	$acc5,$ap,$acc5,#1
	stp	$acc0,$acc1,[$rp]
	stp	$acc2,$acc3,[$rp,#16]
	stp	$acc4,$acc5,[$rp,#32]

	ret
.size	__ecp_nistz384_div_by_2,.-__ecp_nistz384_div_by_2
___
########################################################################
# following subroutines are "literal" implementation of those found in
# ecp_nistz384.c
#
# The field operations above clobber x0-x17 and x19-x23. The point
# operations keep their pointers and infinity masks in x24-x28, and reserve
# 48 bytes at sp for the multiplication.
#
sub load_a {
my ($base,$off)=@_;
# LDP offsets are limited to 504, so use LDR for the upper stack slots.
return <<___ if ($off+32 > 504);
	ldr	$a0,[$base,#$off]
	ldr	$a1,[$base,#$off+8]
	ldr	$a2,[$base,#$off+16]
	ldr	$a3,[$base,#$off+24]
	ldr	$a4,[$base,#$off+32]
	ldr	$a5,[$base,#$off+40]
___
return <<___;
	ldp	$a0,$a1,[$base,#$off]
	ldp	$a2,$a3,[$base,#$off+16]
	ldp	$a4,$a5,[$base,#$off+32]
___
}
sub load_t {
my ($base,$off)=@_;
# LDP offsets are limited to 504, so use LDR for the upper stack slots.
return <<___ if ($off+32 > 504);
	ldr	$t0,[$base,#$off]
	ldr	$t1,[$base,#$off+8]
	ldr	$t2,[$base,#$off+16]
	ldr	$t3,[$base,#$off+24]
	ldr	$t4,[$base,#$off+32]
	ldr	$t5,[$base,#$off+40]
___
return <<___;
	ldp	$t0,$t1,[$base,#$off]
	ldp	$t2,$t3,[$base,#$off+16]
	ldp	$t4,$t5,[$base,#$off+32]
___
}
sub mov_t_acc {
return <<___;
	mov	$t0,$acc0
	mov	$t1,$acc1
	mov	$t2,$acc2
	mov	$t3,$acc3
	mov	$t4,$acc4
	mov	$t5,$acc5
___
}
sub mov_a_acc {
return <<___;
	mov	$a0,$acc0
	mov	$a1,$acc1
	mov	$a2,$acc2
	mov	$a3,$acc3
	mov	$a4,$acc4
	mov	$a5,$acc5
___
}
sub mov_acc_a {
return <<___;
	mov	$acc0,$a0
	mov	$acc1,$a1
	mov	$acc2,$a2
	mov	$acc3,$a3
	mov	$acc4,$a4
	mov	$acc5,$a5
___
}
sub mov_t_a {
return <<___;
	mov	$t0,$a0
	mov	$t1,$a1
	mov	$t2,$a2
	mov	$t3,$a3
	mov	$t4,$a4
	mov	$t5,$a5
___
}
sub prologue {
my ($name,$temps)=@_;
return <<___;
.globl	$name
.type	$name,%function
.align	5
$name:
	AARCH64_SIGN_LINK_REGISTER
	stp	x29,x30,[sp,#-96]!
	add	x29,sp,#0
	stp	x19,x20,[sp,#16]
	stp	x21,x22,[sp,#32]
	stp	x23,x24,[sp,#48]
	stp	x25,x26,[sp,#64]
	stp	x27,x28,[sp,#80]
	sub	sp,sp,#`48*$temps+48`
___
}
sub epilogue {
my ($name)=@_;
return <<___;
	add	sp,x29,#0		// destroy frame
	ldp	x19,x20,[x29,#16]
	ldp	x21,x22,[x29,#32]
	ldp	x23,x24,[x29,#48]
	ldp	x25,x26,[x29,#64]
	ldp	x27,x28,[x29,#80]
	ldp	x29,x30,[sp],#96
	AARCH64_VALIDATE_LINK_REGISTER
	ret
.size	$name,.-$name
___
}
########################################################################
# void ecp_nistz384_point_double(P384_POINT *out,const P384_POINT *inp);
#
{
my ($S,$M,$Zsqr,$tmp0)=map(48+48*$_,(0..3));
# above map() describes stack layout with 4 temporary
# 384-bit vectors on top of the multiplication scratch.
my ($rp_real,$ap_real) = map("x$_",(24,25));

$code.=&prologue("ecp_nistz384_point_double",4);
$code.=<<___;

.Ldouble_shortcut:
	ldp	$acc0,$acc1,[$ap,#48]
	 mov	$rp_real,$rp
	ldp	$acc2,$acc3,[$ap,#64]
	 mov	$ap_real,$ap
	ldp	$acc4,$acc5,[$ap,#80]
___
$code.=&mov_t_acc();
$code.="\t// forward load for p384_sqr_mont\n";
$code.=&load_a($ap_real,96);
$code.=<<___;
	add	$rp,sp,#$S
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(S, in_y);

	add	$rp,sp,#$Zsqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Zsqr, in_z);

___
$code.=&load_t($ap_real,0);
$code.="\t// put Zsqr aside for p384_sub\n";
$code.=&mov_a_acc();
$code.=<<___;
	add	$rp,sp,#$M
	bl	__ecp_nistz384_add_to	// p384_add(M, Zsqr, in_x);

	add	$bp,$ap_real,#0
	// restore Zsqr
___
$code.=&mov_acc_a();
$code.="\t// forward load for p384_sqr_mont\n";
$code.=&load_a("sp",$S);
$code.=<<___;
	add	$rp,sp,#$Zsqr
	bl	__ecp_nistz384_sub_morf	// p384_sub(Zsqr, in_x, Zsqr);

	add	$rp,sp,#$S
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(S, S);

	ldr	$bi,[$ap_real,#48]
___
$code.=&load_a($ap_real,96);
$code.=<<___;
	add	$bp,$ap_real,#48
	add	$rp,sp,#$tmp0
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(tmp0, in_z, in_y);

___
$code.=&mov_t_acc();
$code.="\t// forward load for p384_sqr_mont\n";
$code.=&load_a("sp",$S);
$code.=<<___;
	add	$rp,$rp_real,#96
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(res_z, tmp0);

	add	$rp,sp,#$tmp0
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(tmp0, S);

	 ldr	$bi,[sp,#$Zsqr]		// forward load for p384_mul_mont
___
$code.=&load_a("sp",$M);
$code.=<<___;
	add	$rp,$rp_real,#48
	bl	__ecp_nistz384_div_by_2	// p384_div_by_2(res_y, tmp0);

	add	$bp,sp,#$Zsqr
	add	$rp,sp,#$M
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(M, M, Zsqr);

	// duplicate M
___
$code.=&mov_t_acc();
$code.="\t// put M aside\n";
$code.=&mov_a_acc();
$code.=<<___;
	add	$rp,sp,#$M
	bl	__ecp_nistz384_add_to
	// restore M
___
$code.=&mov_t_a();
$code.=<<___;
	 ldr	$bi,[$ap_real]		// forward load for p384_mul_mont
___
$code.=&load_a("sp",$S);
$code.=<<___;
	bl	__ecp_nistz384_add_to	// p384_mul_by_3(M, M);

	add	$bp,$ap_real,#0
	add	$rp,sp,#$S
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S, S, in_x);

___
$code.=&mov_t_acc();
$code.="\t// forward load for p384_sqr_mont\n";
$code.=&load_a("sp",$M);
$code.=<<___;
	add	$rp,sp,#$tmp0
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(tmp0, S);

	add	$rp,$rp_real,#0
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(res_x, M);

	add	$bp,sp,#$tmp0
	bl	__ecp_nistz384_sub_from	// p384_sub(res_x, res_x, tmp0);

	add	$bp,sp,#$S
	add	$rp,sp,#$S
	bl	__ecp_nistz384_sub_morf	// p384_sub(S, S, res_x);

	ldr	$bi,[sp,#$M]
	// copy S
___
$code.=&mov_a_acc();
$code.=<<___;
	add	$bp,sp,#$M
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S, S, M);

	add	$bp,$rp_real,#48
	add	$rp,$rp_real,#48
	bl	__ecp_nistz384_sub_from	// p384_sub(res_y, S, res_y);

___
$code.=&epilogue("ecp_nistz384_point_double");
}

# select_result writes res, replaced by in2 if in1 is infinity and then by
# in1 if in2 is infinity, to $rp_real. $in1infty and $in2infty hold the
# complements of the masks. $bp_real is reloaded with .Lone_mont-96 before the
# Z coordinate if $affine is set.
sub select_result {
my ($res,$rp_real,$ap_real,$bp_real,$in1infty,$in2infty,$affine)=@_;
my $code;
for(my $i=0;$i<144;$i+=48) {
if ($affine && $i==96) {
$code.=<<___;
	adrp	$bp_real,:pg_hi21:.Lone_mont
	add	$bp_real,$bp_real,:lo12:.Lone_mont
	sub	$bp_real,$bp_real,#96
___
}
$code.=&load_a("sp",$res+$i);
$code.="\t// res\n";
$code.=&load_t($bp_real,$i);
$code.="\t// in2\n";
$code.=<<___;
	ldp	$acc0,$acc1,[$ap_real,#$i]	// in1
	ldp	$acc2,$acc3,[$ap_real,#$i+16]
	ldp	$acc4,$acc5,[$ap_real,#$i+32]
	cmp	$in1infty,#0			// ~$in1intfy, remember?
	csel	$t0,$a0,$t0,ne
	csel	$t1,$a1,$t1,ne
	csel	$t2,$a2,$t2,ne
	csel	$t3,$a3,$t3,ne
	csel	$t4,$a4,$t4,ne
	csel	$t5,$a5,$t5,ne
	cmp	$in2infty,#0			// ~$in2intfy, remember?
	csel	$acc0,$t0,$acc0,ne
	csel	$acc1,$t1,$acc1,ne
	csel	$acc2,$t2,$acc2,ne
	csel	$acc3,$t3,$acc3,ne
	csel	$acc4,$t4,$acc4,ne
	csel	$acc5,$t5,$acc5,ne
	stp	$acc0,$acc1,[$rp_real,#$i]
	stp	$acc2,$acc3,[$rp_real,#$i+16]
	stp	$acc4,$acc5,[$rp_real,#$i+32]
___
}
return $code;
}

########################################################################
# void ecp_nistz384_point_add(P384_POINT *out,const P384_POINT *in1,
#			      const P384_POINT *in2);
{
my ($res_x,$res_y,$res_z,
    $H,$Hsqr,$R,$Rsqr,$Hcub,
    $U1,$U2,$S1,$S2)=map(48+48*$_,(0..11));
my ($Z1sqr, $Z2sqr) = ($Hsqr, $Rsqr);
# above map() describes stack layout with 12 temporary
# 384-bit vectors on top of the multiplication scratch.
my ($rp_real,$ap_real,$bp_real,$in1infty,$in2infty)=map("x$_",(24..28));

$code.=&prologue("ecp_nistz384_point_add",12);
$code.=<<___;

	ldp	$a0,$a1,[$bp,#96]	// in2_z
	ldp	$a2,$a3,[$bp,#96+16]
	ldp	$a4,$a5,[$bp,#96+32]
	 mov	$rp_real,$rp
	 mov	$ap_real,$ap
	 mov	$bp_real,$bp
	orr	$t0,$a0,$a1
	orr	$t2,$a2,$a3
	orr	$t4,$a4,$a5
	orr	$t0,$t0,$t2
	orr	$in2infty,$t0,$t4
	cmp	$in2infty,#0
	csetm	$in2infty,ne		// ~in2infty
	add	$rp,sp,#$Z2sqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Z2sqr, in2_z);

___
$code.=&load_a($ap_real,96);
$code.="\t// in1_z\n";
$code.=<<___;
	orr	$t0,$a0,$a1
	orr	$t2,$a2,$a3
	orr	$t4,$a4,$a5
	orr	$t0,$t0,$t2
	orr	$in1infty,$t0,$t4
	cmp	$in1infty,#0
	csetm	$in1infty,ne		// ~in1infty
	add	$rp,sp,#$Z1sqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Z1sqr, in1_z);

	ldr	$bi,[$bp_real,#96]
___
$code.=&load_a("sp",$Z2sqr);
$code.=<<___;
	add	$bp,$bp_real,#96
	add	$rp,sp,#$S1
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S1, Z2sqr, in2_z);

	ldr	$bi,[$ap_real,#96]
___
$code.=&load_a("sp",$Z1sqr);
$code.=<<___;
	add	$bp,$ap_real,#96
	add	$rp,sp,#$S2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, Z1sqr, in1_z);

	ldr	$bi,[$ap_real,#48]
___
$code.=&load_a("sp",$S1);
$code.=<<___;
	add	$bp,$ap_real,#48
	add	$rp,sp,#$S1
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S1, S1, in1_y);

	ldr	$bi,[$bp_real,#48]
___
$code.=&load_a("sp",$S2);
$code.=<<___;
	add	$bp,$bp_real,#48
	add	$rp,sp,#$S2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, S2, in2_y);

	add	$bp,sp,#$S1
	 ldr	$bi,[sp,#$Z2sqr]	// forward load for p384_mul_mont
___
$code.=&load_a($ap_real,0);
$code.=<<___;
	add	$rp,sp,#$R
	bl	__ecp_nistz384_sub_from	// p384_sub(R, S2, S1);

	add	$bp,sp,#$Z2sqr
	add	$rp,sp,#$U1
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U1, in1_x, Z2sqr);

	ldr	$bi,[sp,#$Z1sqr]
___
$code.=&load_a($bp_real,0);
$code.=<<___;
	add	$bp,sp,#$Z1sqr
	add	$rp,sp,#$U2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, in2_x, Z1sqr);

	add	$bp,sp,#$U1
___
$code.="\t// forward load for p384_sqr_mont\n";
$code.=&load_a("sp",$R);
$code.=<<___;
	add	$rp,sp,#$H
	bl	__ecp_nistz384_sub_from	// p384_sub(H, U2, U1);

	orr	$acc0,$acc0,$acc1	// see if result is zero
	orr	$acc2,$acc2,$acc3
	orr	$acc4,$acc4,$acc5
	orr	$acc0,$acc0,$acc2
	orr	$acc0,$acc0,$acc4	// ~is_equal(U1,U2)

	orr	$t0,$a0,$a1		// see if R is zero
	orr	$t2,$a2,$a3
	orr	$t4,$a4,$a5
	orr	$t0,$t0,$t2
	orr	$t0,$t0,$t4		// ~is_equal(S1,S2)

	mvn	$t1,$in1infty		// -1/0 -> 0/-1
	mvn	$t2,$in2infty		// -1/0 -> 0/-1
	orr	$acc0,$acc0,$t1
	orr	$acc0,$acc0,$t2
	orr	$acc0,$acc0,$t0
	cbnz	$acc0,.Ladd_proceed	// if(~is_equal(U1,U2) | in1infty | in2infty | ~is_equal(S1,S2))

.Ladd_double:
	mov	$ap,$ap_real
	mov	$rp,$rp_real
	add	sp,sp,#384	// #384 is from #48*(12-4). difference in stack frames
	b	.Ldouble_shortcut

.align	4
.Ladd_proceed:
	add	$rp,sp,#$Rsqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Rsqr, R);

	ldr	$bi,[$ap_real,#96]
___
$code.=&load_a("sp",$H);
$code.=<<___;
	add	$bp,$ap_real,#96
	add	$rp,sp,#$res_z
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_z, H, in1_z);

___
$code.=&load_a("sp",$H);
$code.=<<___;
	add	$rp,sp,#$Hsqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Hsqr, H);

	ldr	$bi,[$bp_real,#96]
___
$code.=&load_a("sp",$res_z);
$code.=<<___;
	add	$bp,$bp_real,#96
	add	$rp,sp,#$res_z
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_z, res_z, in2_z);

	ldr	$bi,[sp,#$H]
___
$code.=&load_a("sp",$Hsqr);
$code.=<<___;
	add	$bp,sp,#$H
	add	$rp,sp,#$Hcub
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(Hcub, Hsqr, H);

	ldr	$bi,[sp,#$Hsqr]
___
$code.=&load_a("sp",$U1);
$code.=<<___;
	add	$bp,sp,#$Hsqr
	add	$rp,sp,#$U2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, U1, Hsqr);

___
$code.=&mov_t_acc();
$code.=<<___;
	add	$rp,sp,#$Hsqr
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(Hsqr, U2);

	add	$bp,sp,#$Rsqr
	add	$rp,sp,#$res_x
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_x, Rsqr, Hsqr);

	add	$bp,sp,#$Hcub
	bl	__ecp_nistz384_sub_from	//  p384_sub(res_x, res_x, Hcub);

	add	$bp,sp,#$U2
	 ldr	$bi,[sp,#$Hcub]		// forward load for p384_mul_mont
___
$code.=&load_a("sp",$S1);
$code.=<<___;
	add	$rp,sp,#$res_y
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_y, U2, res_x);

	add	$bp,sp,#$Hcub
	add	$rp,sp,#$S2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, S1, Hcub);

	ldr	$bi,[sp,#$R]
___
$code.=&load_a("sp",$res_y);
$code.=<<___;
	add	$bp,sp,#$R
	add	$rp,sp,#$res_y
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_y, res_y, R);

	add	$bp,sp,#$S2
	bl	__ecp_nistz384_sub_from	// p384_sub(res_y, res_y, S2);

___
$code.=&select_result($res_x,$rp_real,$ap_real,$bp_real,$in1infty,$in2infty,0);
$code.=<<___;

.Ladd_done:
___
$code.=&epilogue("ecp_nistz384_point_add");
}

########################################################################
# void ecp_nistz384_point_add_affine(P384_POINT *out,const P384_POINT *in1,
#				     const P384_POINT_AFFINE *in2);
{
my ($res_x,$res_y,$res_z,
    $U2,$S2,$H,$R,$Hsqr,$Hcub,$Rsqr)=map(48+48*$_,(0..9));
my $Z1sqr = $S2;
# above map() describes stack layout with 10 temporary
# 384-bit vectors on top of the multiplication scratch.
my ($rp_real,$ap_real,$bp_real,$in1infty,$in2infty)=map("x$_",(24..28));

$code.=&prologue("ecp_nistz384_point_add_affine",10);
$code.=<<___;

	mov	$rp_real,$rp
	mov	$ap_real,$ap
	mov	$bp_real,$bp

___
$code.=&load_a($ap,96);
$code.="\t// in1_z\n";
$code.=<<___;
	orr	$t0,$a0,$a1
	orr	$t2,$a2,$a3
	orr	$t4,$a4,$a5
	orr	$t0,$t0,$t2
	orr	$in1infty,$t0,$t4
	cmp	$in1infty,#0
	csetm	$in1infty,ne		// ~in1infty

	ldp	$acc0,$acc1,[$bp]	// in2_x
	ldp	$acc2,$acc3,[$bp,#16]
	ldp	$acc4,$acc5,[$bp,#32]
	ldp	$t0,$t1,[$bp,#48]	// in2_y
	ldp	$t2,$t3,[$bp,#64]
	ldp	$t4,$t5,[$bp,#80]
	orr	$acc0,$acc0,$acc1
	orr	$acc2,$acc2,$acc3
	orr	$acc4,$acc4,$acc5
	orr	$t0,$t0,$t1
	orr	$t2,$t2,$t3
	orr	$t4,$t4,$t5
	orr	$acc0,$acc0,$acc2
	orr	$t0,$t0,$t2
	orr	$acc0,$acc0,$acc4
	orr	$t0,$t0,$t4
	orr	$in2infty,$acc0,$t0
	cmp	$in2infty,#0
	csetm	$in2infty,ne		// ~in2infty

	add	$rp,sp,#$Z1sqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Z1sqr, in1_z);

___
$code.=&mov_a_acc();
$code.=<<___;
	ldr	$bi,[$bp_real]
	add	$bp,$bp_real,#0
	add	$rp,sp,#$U2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, Z1sqr, in2_x);

	add	$bp,$ap_real,#0
	 ldr	$bi,[$ap_real,#96]	// forward load for p384_mul_mont
___
$code.=&load_a("sp",$Z1sqr);
$code.=<<___;
	add	$rp,sp,#$H
	bl	__ecp_nistz384_sub_from	// p384_sub(H, U2, in1_x);

	add	$bp,$ap_real,#96
	add	$rp,sp,#$S2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, Z1sqr, in1_z);

	ldr	$bi,[$ap_real,#96]
___
$code.=&load_a("sp",$H);
$code.=<<___;
	add	$bp,$ap_real,#96
	add	$rp,sp,#$res_z
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_z, H, in1_z);

	ldr	$bi,[$bp_real,#48]
___
$code.=&load_a("sp",$S2);
$code.=<<___;
	add	$bp,$bp_real,#48
	add	$rp,sp,#$S2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, S2, in2_y);

	add	$bp,$ap_real,#48
___
$code.="\t// forward load for p384_sqr_mont\n";
$code.=&load_a("sp",$H);
$code.=<<___;
	add	$rp,sp,#$R
	bl	__ecp_nistz384_sub_from	// p384_sub(R, S2, in1_y);

	add	$rp,sp,#$Hsqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Hsqr, H);

___
$code.=&load_a("sp",$R);
$code.=<<___;
	add	$rp,sp,#$Rsqr
	bl	__ecp_nistz384_sqr_mont	// p384_sqr_mont(Rsqr, R);

	ldr	$bi,[sp,#$H]
___
$code.=&load_a("sp",$Hsqr);
$code.=<<___;
	add	$bp,sp,#$H
	add	$rp,sp,#$Hcub
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(Hcub, Hsqr, H);

	ldr	$bi,[$ap_real]
___
$code.=&load_a("sp",$Hsqr);
$code.=<<___;
	add	$bp,$ap_real,#0
	add	$rp,sp,#$U2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(U2, in1_x, Hsqr);

___
$code.=&mov_t_acc();
$code.=<<___;
	add	$rp,sp,#$Hsqr
	bl	__ecp_nistz384_add_to	// p384_mul_by_2(Hsqr, U2);

	add	$bp,sp,#$Rsqr
	add	$rp,sp,#$res_x
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_x, Rsqr, Hsqr);

	add	$bp,sp,#$Hcub
	bl	__ecp_nistz384_sub_from	//  p384_sub(res_x, res_x, Hcub);

	add	$bp,sp,#$U2
	 ldr	$bi,[$ap_real,#48]	// forward load for p384_mul_mont
___
$code.=&load_a("sp",$Hcub);
$code.=<<___;
	add	$rp,sp,#$res_y
	bl	__ecp_nistz384_sub_morf	// p384_sub(res_y, U2, res_x);

	add	$bp,$ap_real,#48
	add	$rp,sp,#$S2
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(S2, in1_y, Hcub);

	ldr	$bi,[sp,#$R]
___
$code.=&load_a("sp",$res_y);
$code.=<<___;
	add	$bp,sp,#$R
	add	$rp,sp,#$res_y
	bl	__ecp_nistz384_mul_mont	// p384_mul_mont(res_y, res_y, R);

	add	$bp,sp,#$S2
	bl	__ecp_nistz384_sub_from	// p384_sub(res_y, res_y, S2);

___
$code.=&select_result($res_x,$rp_real,$ap_real,$bp_real,$in1infty,$in2infty,1);
$code.=&epilogue("ecp_nistz384_point_add_affine");
}
}

########################################################################
# select subroutines
# These select functions are similar to those in p384-x86_64-asm.pl
# They load all points in the lookup table
# keeping in the output only the one corresponding to the input index.
{
my ($val,$in_t)=map("x$_",(0..1));
my ($index)=("w2");
my ($Idx_ctr,$Val_in, $Mask_64)=("w9", "x10", "x11");
my ($Mask)=("v3");
my ($Ra,$Rb,$Rc,$Rd,$Re,$Rf,$Rg,$Rh,$Ri)=map("v$_",(16..24));
my ($T0a,$T0b,$T0c,$T0d)=map("v$_",(25..28));
$code.=<<___;
////////////////////////////////////////////////////////////////////////
// void ecp_nistz384_select_w5(uint64_t *val, uint64_t *in_t, int index);
.globl	ecp_nistz384_select_w5
.type	ecp_nistz384_select_w5,%function
.align	4
ecp_nistz384_select_w5:
    AARCH64_VALID_CALL_TARGET

    // $Val_in := $val
    // $Idx_ctr := 0; loop counter and incremented internal index
    mov     $Val_in, $val
    mov     $Idx_ctr, #0

    // [$Ra-$Ri] := 0
    movi    $Ra.16b, #0
    movi    $Rb.16b, #0
    movi    $Rc.16b, #0
    movi    $Rd.16b, #0
    movi    $Re.16b, #0
    movi    $Rf.16b, #0
    movi    $Rg.16b, #0
    movi    $Rh.16b, #0
    movi    $Ri.16b, #0

.Lselect_w5_loop:
    // Loop 16 times.

    // Increment index (loop counter); tested at the end of the loop
    add $Idx_ctr, $Idx_ctr, #1

    // [$T0a-$T0d] := Load the first four of the nine 128-bit vectors of a
    //  table entry starting at $in_t, and advance $in_t
    ld1     {$T0a.2d, $T0b.2d, $T0c.2d, $T0d.2d}, [$in_t],#64

    // $Mask_64 := ($Idx_ctr == $index)? All 1s : All 0s
    cmp     $Idx_ctr, $index
    csetm   $Mask_64, eq

    // duplicate mask_64 into Mask (all 0s or all 1s)
    dup     $Mask.2d, $Mask_64

    // [$Ra-$Rd] := (Mask == all 1s)? [$T0a-$T0d] : [$Ra-$Rd]
    // i.e., values in output registers will remain the same if $Idx_ctr != $index
    bit     $Ra.16b, $T0a.16b, $Mask.16b
    bit     $Rb.16b, $T0b.16b, $Mask.16b

    bit     $Rc.16b, $T0c.16b, $Mask.16b
    bit     $Rd.16b, $T0d.16b, $Mask.16b

    // continue loading ...
    ld1     {$T0a.2d, $T0b.2d, $T0c.2d, $T0d.2d}, [$in_t],#64

    bit     $Re.16b, $T0a.16b, $Mask.16b
    bit     $Rf.16b, $T0b.16b, $Mask.16b

    bit     $Rg.16b, $T0c.16b, $Mask.16b
    bit     $Rh.16b, $T0d.16b, $Mask.16b

    ld1     {$T0a.2d}, [$in_t],#16

    bit     $Ri.16b, $T0a.16b, $Mask.16b

    // If bit #4 is not 0 (i.e. idx_ctr < 16) loop back
    tbz    $Idx_ctr, #4, .Lselect_w5_loop

    // Write [$Ra-$Ri] to memory at the output pointer
    st1     {$Ra.2d, $Rb.2d, $Rc.2d, $Rd.2d}, [$Val_in],#64
    st1     {$Re.2d, $Rf.2d, $Rg.2d, $Rh.2d}, [$Val_in],#64
    st1     {$Ri.2d}, [$Val_in]

	ret
.size	ecp_nistz384_select_w5,.-ecp_nistz384_select_w5
___
}
{
my ($val,$in_t)=map("x$_",(0..1));
my ($index)=("w2");
my ($count)=("x3");
my ($Idx_ctr,$Idx_ctr_x,$Val_in,$Mask_64)=("w9","x9","x10","x11");
my ($Mask)=("v3");
my ($Ra,$Rb,$Rc,$Rd,$Re,$Rf)=map("v$_",(16..21));
my ($T0a,$T0b,$T0c,$T0d,$T0e,$T0f)=map("v$_",(22..27));
$code.=<<___;


////////////////////////////////////////////////////////////////////////
// void ecp_nistz384_select_affine(P384_POINT_AFFINE *val,
//                                 const P384_POINT_AFFINE *in_t,
//                                 int index, size_t count);
.globl	ecp_nistz384_select_affine
.type	ecp_nistz384_select_affine,%function
.align	4
ecp_nistz384_select_affine:
    AARCH64_VALID_CALL_TARGET

    // $Val_in := $val
    // $Idx_ctr := 0; loop counter and incremented internal index
    mov     $Val_in, $val
    mov     $Idx_ctr, #0

    // [$Ra-$Rf] := 0
    movi    $Ra.16b, #0
    movi    $Rb.16b, #0
    movi    $Rc.16b, #0
    movi    $Rd.16b, #0
    movi    $Re.16b, #0
    movi    $Rf.16b, #0

.Lselect_affine_loop:
    // Loop $count times.

    // Increment index (loop counter); tested at the end of the loop.
    // Writing $Idx_ctr zero-extends into $Idx_ctr_x.
    add $Idx_ctr, $Idx_ctr, #1

    // [$T0a-$T0f] := Load a (2*384-bit = 6*128-bit) table entry starting at $in_t
    //  and advance $in_t to point to the next entry
    ld1     {$T0a.2d, $T0b.2d, $T0c.2d, $T0d.2d}, [$in_t],#64

    // $Mask_64 := ($Idx_ctr == $index)? All 1s : All 0s
    cmp     $Idx_ctr, $index
    csetm   $Mask_64, eq

    // continue loading ...
    ld1     {$T0e.2d, $T0f.2d}, [$in_t],#32

    // duplicate mask_64 into Mask (all 0s or all 1s)
    dup     $Mask.2d, $Mask_64

    // [$Ra-$Rd] := (Mask == all 1s)? [$T0a-$T0d] : [$Ra-$Rd]
    // i.e., values in output registers will remain the same if $Idx_ctr != $index
    bit     $Ra.16b, $T0a.16b, $Mask.16b
    bit     $Rb.16b, $T0b.16b, $Mask.16b

    bit     $Rc.16b, $T0c.16b, $Mask.16b
    bit     $Rd.16b, $T0d.16b, $Mask.16b

    bit     $Re.16b, $T0e.16b, $Mask.16b
    bit     $Rf.16b, $T0f.16b, $Mask.16b

    // Loop while $Idx_ctr_x < $count.
    cmp     $Idx_ctr_x, $count
    b.lo    .Lselect_affine_loop

    // Write [$Ra-$Rf] to memory at the output pointer
    st1     {$Ra.2d, $Rb.2d, $Rc.2d, $Rd.2d}, [$Val_in],#64
    st1     {$Re.2d, $Rf.2d}, [$Val_in]

	ret
.size	ecp_nistz384_select_affine,.-ecp_nistz384_select_affine
___
}

foreach (split("\n",$code)) {
	s/\`([^\`]*)\`/eval $1/ge;

	print $_,"\n";
}
close STDOUT or die "error closing STDOUT: $!";	# enforce flush
