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

# This is the P-384 counterpart of p256-x86_64-asm.pl. The functions, their
# calling sequences and the point formulas follow the P-256 code. The field
# arithmetic is specific to the P-384 prime.

$flavour = shift;
$output  = shift;
if ($flavour =~ /\./) { $output = $flavour; undef $flavour; }

$win64=0; $win64=1 if ($flavour =~ /[nm]asm|mingw64/ || $output =~ /\.asm$/);

$0 =~ m/(.*[\/\\])[^\/\\]+$/; $dir=$1;
( $xlate="${dir}x86_64-xlate.pl" and -f $xlate ) or
( $xlate="${dir}../../../perlasm/x86_64-xlate.pl" and -f $xlate) or
die "can't locate x86_64-xlate.pl";

open OUT, "|-", $^X, $xlate, $flavour, $output;
*STDOUT=*OUT;

$avx = 2;
$addx = 1;

$code.=<<___;
.text

# The polynomial
.section .rodata
.align 64
p384_constants:
.Lpoly:
.quad 0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff
.quad 0xffffffffffffffff, 0xffffffffffffffff

.align 32
.LOne:
.long 1,1,1,1,1,1,1,1
.LTwo:
.long 2,2,2,2,2,2,2,2
.LONE_mont:
.quad 0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001, 0x0000000000000000
.quad 0x0000000000000000, 0x0000000000000000
.text
___

{
my ($a0,$a1,$a2,$a3,$a4,$a5)=map("%r$_",(8..13));
my ($t0)=("%rax");
my ($r_ptr,$a_ptr)=("%rdi","%rsi");

$code.=<<___;

################################################################################
# void ecp_nistz384_neg(uint64_t res[6], uint64_t a[6]);
.globl	ecp_nistz384_neg
.type	ecp_nistz384_neg,\@function,2
.align	32
ecp_nistz384_neg:
.cfi_startproc
	_CET_ENDBR
	push	%r12
.cfi_push	%r12
	push	%r13
.cfi_push	%r13
.Lneg_body:

	# The result is P-a, masked to zero for a = 0.
	mov	8*0($a_ptr), $t0
	or	8*1($a_ptr), $t0
	or	8*2($a_ptr), $t0
	or	8*3($a_ptr), $t0
	or	8*4($a_ptr), $t0
	or	8*5($a_ptr), $t0
	neg	$t0
	sbb	$t0, $t0		# -1 if a is non-zero, 0 otherwise

	mov	.Lpoly+8*0(%rip), $a0
	sub	8*0($a_ptr), $a0
	mov	.Lpoly+8*1(%rip), $a1
	sbb	8*1($a_ptr), $a1
	mov	.Lpoly+8*2(%rip), $a2
	sbb	8*2($a_ptr), $a2
	mov	\$-1, $a3
	sbb	8*3($a_ptr), $a3
	mov	\$-1, $a4
	sbb	8*4($a_ptr), $a4
	mov	\$-1, $a5
	sbb	8*5($a_ptr), $a5

	and	$t0, $a0
	and	$t0, $a1
	and	$t0, $a2
	and	$t0, $a3
	and	$t0, $a4
	and	$t0, $a5

	mov	$a0, 8*0($r_ptr)
	mov	$a1, 8*1($r_ptr)
	mov	$a2, 8*2($r_ptr)
	mov	$a3, 8*3($r_ptr)
	mov	$a4, 8*4($r_ptr)
	mov	$a5, 8*5($r_ptr)

	mov	0(%rsp),%r13
.cfi_restore	%r13
	mov	8(%rsp),%r12
.cfi_restore	%r12
	lea	16(%rsp),%rsp
.cfi_adjust_cfa_offset	-16
.Lneg_epilogue:
	ret
.cfi_endproc
.size	ecp_nistz384_neg,.-ecp_nistz384_neg
___
}
{
my ($r_ptr,$a_ptr,$b_org,$b_ptr)=("%rdi","%rsi","%rdx","%rbp");
my ($acc0,$acc1,$acc2,$acc3,$acc4,$acc5,$acc6,$acc7)=map("%r$_",(8..15));
my @acc=($acc0,$acc1,$acc2,$acc3,$acc4,$acc5,$acc6,$acc7);
# Multiplication and squaring leave the result in the "6-7-0-1-2-3" name
# space, i.e. in $acc6, $acc7, $acc0, $acc1, $acc2 and $acc3.
my @res=($acc6,$acc7,$acc0,$acc1,$acc2,$acc3,$acc4,$acc5);
my %d=map { ("%r$_" => "%r${_}d") } (8..15);
my %b=map { ("%r$_" => "%r${_}b") } (8..15);

########################################################################
# The following subroutines generate the rows of the Montgomery
# multiplication and the reduction steps. They are shared between the MULQ
# and MULX code.

# mul_row_0 sets @t[0..6] to a*b[0] and zeroes @t[7]. b[0] is in %rcx
# for MULQ and in %rdx for MULX.
sub mul_row_0 {
my ($x,@t)=@_;
my $code;
if ($x ne "x") {
$code.=<<___;
	mov	%rcx, %rax
	mulq	8*0($a_ptr)
	mov	%rax, $t[0]
	mov	%rdx, $t[1]
___
for (my $i=1;$i<6;$i++) {
$code.=<<___;
	mov	%rcx, %rax
	mulq	8*$i($a_ptr)
	add	%rax, $t[$i]
	adc	\$0, %rdx
	mov	%rdx, $t[$i+1]
___
}
} else {
$code.=<<___;
	mulx	8*0($a_ptr), $t[0], $t[1]
	mulx	8*1($a_ptr), %rax, $t[2]
	add	%rax, $t[1]
	mulx	8*2($a_ptr), %rax, $t[3]
	adc	%rax, $t[2]
	mulx	8*3($a_ptr), %rax, $t[4]
	adc	%rax, $t[3]
	mulx	8*4($a_ptr), %rax, $t[5]
	adc	%rax, $t[4]
	mulx	8*5($a_ptr), %rax, $t[6]
	adc	%rax, $t[5]
	adc	\$0, $t[6]
___
}
$code.=<<___;
	xor	$t[7], $t[7]
___
return $code;
}

# mul_row adds a*b[i] to the accumulator. The deferred reduction bounds the
# accumulator to seven words, so the seventh word is zero between rows.
sub mul_row {
my ($x,$i,@t)=@_;
my $code;
if ($x ne "x") {
$code.=<<___;
	mov	8*$i($b_ptr), %rcx
	xor	%ebx, %ebx
___
for (my $j=0;$j<6;$j++) {
$code.=<<___;
	mov	%rcx, %rax
	mulq	8*$j($a_ptr)
	add	%rbx, %rax
	adc	\$0, %rdx
	add	%rax, $t[$j]
	adc	\$0, %rdx
	mov	%rdx, %rbx
___
}
$code.=<<___;
	mov	%rbx, $t[6]
___
} else {
$code.=<<___;
	mov	8*$i($b_ptr), %rdx
	xor	%ebx, %ebx
___
for (my $j=0;$j<6;$j++) {
$code.=<<___;
	mulx	8*$j($a_ptr), %rax, %rcx
	adcx	%rax, $t[$j]
	adox	%rcx, $t[$j+1]
___
}
$code.=<<___;
	adcx	%rbx, $t[6]
___
}
return $code;
}

# field_redc_slice performs one reduction step modulo P = 2^384 - C, where
# C = 2^128 + 2^96 - 2^32 + 1. The Montgomery digit is m = x*(2^32+1) mod 2^64,
# where x = @t[0]. With L = x<<32 mod 2^64, H = m>>32 and c the carry out of
# x+L,
#
#	m*C = x + (L-H-c)*2^64 + (m+H)*2^128.
#
# Subtracting m*C cancels x and leaves m*2^384 to be added once all six
# digits are known. The borrow out of @t[3] is not propagated. The value in
# the registers is instead larger than the true value by $borrow*2^192, and
# that deferred borrow is subtracted, together with m*C, in the next step.
# H+c is at most 2^32-1, so L-H-c can only borrow when L is zero, in which
# case c is zero and H is non-zero and can absorb the borrow.
sub field_redc_slice {
my ($x,$borrow,$borrow_b,@t)=@_;
my $code=<<___;
	mov	$t[0], %rax
	shl	\$32, %rax		# L
___
if ($x eq "x") {
$code.=<<___;
	rorx	\$32, $t[0], %rcx
___
} else {
$code.=<<___;
	mov	$t[0], %rcx
	shr	\$32, %rcx
___
}
$code.=<<___;
	add	$d{$t[0]}, %ecx		# H, carry is c
	lea	($t[0],%rax), $t[0]	# m
	sbb	%rcx, %rax		# L-H-c
	sbb	\$0, %rcx		# can't borrow
	xor	%edx, %edx
	add	$t[0], %rcx		# m+H
	adc	$borrow, %rdx		# carry and deferred borrow, at most 2
	sub	%rax, $t[1]
	sbb	%rcx, $t[2]
	sbb	%rdx, $t[3]
	setc	$borrow_b
___
return $code;
}

# subtract_poly reduces the seven-word value in @t[0..6], which is less than
# 2*P, and clobbers %rsi and @t[7].
sub subtract_poly {
my (@t)=@_;
my @copy=("%rax","%rcx","%rdx","%rbx","%rsi",$t[7]);
my $code;
for (my $i=0;$i<6;$i++) {
my $op=$i?"sbb":"sub";
my $limb=$i<3?".Lpoly+8*$i(%rip)":"\$-1";
$code.=<<___;
	mov	$t[$i], $copy[$i]
	$op	$limb, $t[$i]
___
}
$code.=<<___;
	sbb	\$0, $t[6]

	cmovc	$copy[0], $t[0]
	cmovc	$copy[1], $t[1]
	cmovc	$copy[2], $t[2]
	cmovc	$copy[3], $t[3]
	cmovc	$copy[4], $t[4]
	cmovc	$copy[5], $t[5]
___
return $code;
}

sub store_result {
my @t=@_;
my $code;
for (my $i=0;$i<6;$i++) {
$code.=<<___;
	mov	$t[$i], 8*$i($r_ptr)
___
}
return $code;
}

# square_product writes the twelve-word square of @a[0..5] to @$product. As
# in the P-256 code, the cross terms are computed by row, doubled, and the
# diagonal terms added.
sub square_product {
my ($x,$product,@a)=@_;
my @p=(undef,"%rax","%rcx",$acc4,$acc5,"%rsi","%rbx");
my $code;

# Row zero initializes columns 1 through 6.
if ($x eq "x") {
$code.=<<___;
	mov	$a[0], %rdx
	mulx	$a[1], $p[1], $p[2]	# a[0]*a[1]
	mov	$p[1], $product->[1]
	mulx	$a[2], %rax, $p[3]	# a[0]*a[2]
	add	%rax, $p[2]
	mulx	$a[3], %rax, $p[4]	# a[0]*a[3]
	adc	%rax, $p[3]
	mulx	$a[4], %rax, $p[5]	# a[0]*a[4]
	adc	%rax, $p[4]
	mulx	$a[5], %rax, $p[6]	# a[0]*a[5]
	adc	%rax, $p[5]
	adc	\$0, $p[6]
___
} else {
$code.=<<___;
	mov	$a[0], %rax
	mulq	$a[1]			# a[0]*a[1]
	mov	%rax, $product->[1]
	mov	%rdx, $p[2]
___
for (my $j=2;$j<6;$j++) {
$code.=<<___;
	mov	$a[0], %rax
	mulq	$a[$j]			# a[0]*a[$j]
	add	%rax, $p[$j]
	adc	\$0, %rdx
	mov	%rdx, $p[$j+1]
___
}
}
$code.=<<___;
	mov	$p[2], $product->[2]
___

# Rows one through four. Spill completed pairs of words so the remaining
# columns fit in registers.
for (my $i=1;$i<5;$i++) {
if ($x eq "x") {
$code.=<<___;
	mov	$a[$i], %rdx
	xor	%eax, %eax
___
for (my $j=$i+1;$j<6;$j++) {
my $k=$i+$j;
$code.=<<___;
	mulx	$a[$j], %rax, %rcx	# a[$i]*a[$j]
	adcx	%rax, $p[$k]
___
$code.=<<___	if ($j != 5);
	adox	%rcx, $p[$k+1]
___
}
# The high half of a limb product is at most 2^64-2, so adding OF cannot
# overflow before merging CF. The row prefix is bounded by a times its low
# i+1 words, which is less than 2^(64*(i+7)), so both carries fit.
$code.=<<___	if ($i != 4);
	mov	\$0, %eax
	adox	%rax, %rcx
___
$code.=<<___;
	adc	\$0, %rcx
___
} else {
for (my $j=$i+1;$j<6;$j++) {
$code.=<<___;
	mov	$a[$i], %rax
	mulq	$a[$j]			# a[$i]*a[$j]
___
$code.=<<___	if ($j != $i+1);
	add	%rcx, %rax
	adc	\$0, %rdx
___
$code.=<<___;
	add	%rax, $p[$i+$j]
	adc	\$0, %rdx
	mov	%rdx, %rcx
___
}
}
my $lo=2*$i+1;
$code.=<<___;
	mov	$p[$lo], $product->[$lo]
___
if ($i == 4) {
$code.=<<___;
	mov	%rcx, $product->[10]
___
} else {
$code.=<<___;
	mov	$p[$lo+1], $product->[$lo+1]
	mov	%rcx, $p[$lo]
___
$p[6+$i]=$p[$lo];
}
}

if ($x eq "x") {
# Double on CF and add the diagonal terms on OF. Each carry feeds the next
# word, independently of the other chain.
$code.=<<___;
	xor	%ebx, %ebx
___
for (my $i=0;$i<6;$i++) {
$code.=<<___;
	mov	$a[$i], %rdx
	mulx	%rdx, %rax, %rcx	# a[$i]*a[$i]
___
for my $j (2*$i, 2*$i+1) {
if ($j == 0) {
$code.=<<___;
	mov	%rax, $product->[0]
___
next;
}
my $src=$j==11?"\$0":$product->[$j];
my $half=$j&1?"%rcx":"%rax";
$code.=<<___;
	mov	$src, %rbx
	adcx	%rbx, %rbx
	adox	$half, %rbx
	mov	%rbx, $product->[$j]
___
}
}
} else {
for (my $i=1;$i<11;$i++) {
my $op=$i==1?"add":"adc";
$code.=<<___;
	mov	$product->[$i], %rax
	$op	%rax, %rax
	mov	%rax, $product->[$i]
___
}
$code.=<<___;
	mov	\$0, %eax
	adc	\$0, %rax
	mov	%rax, $product->[11]

	mov	$a[0], %rax
	mulq	%rax			# a[0]*a[0]
	mov	%rax, $product->[0]
	mov	%rdx, %rcx
___
for (my $i=1;$i<6;$i++) {
# The high half of a square is at most 2^64-2. Fold in the carry before
# MULQ overwrites the flags on the next iteration.
$code.=<<___;
	mov	$a[$i], %rax
	mulq	%rax			# a[$i]*a[$i]
	add	%rcx, $product->[2*$i-1]
	adc	%rax, $product->[2*$i]
	adc	\$0, %rdx
	mov	%rdx, %rcx
___
}
$code.=<<___;
	add	%rcx, $product->[11]
___
}
return $code;
}

########################################################################
# void ecp_nistz384_mul_mont(
#   uint64_t res[6],
#   uint64_t a[6],
#   uint64_t b[6]);
#
# __ecp_nistz384_mul_mont expects b[0] in %rcx (q) or %rdx (x), and uses
# 48 bytes above its return address for the reduction digits.
sub gen_mul () {
my $x=shift;
my $sfx=$x eq "x"?"_adx":"_nohw";
my $src0=$x eq "x"?"%rdx":"%rcx";

$code.=<<___;
################################################################################
# void ecp_nistz384_mul_mont(
#   uint64_t res[6],
#   uint64_t a[6],
#   uint64_t b[6]);

.globl	ecp_nistz384_mul_mont$sfx
.type	ecp_nistz384_mul_mont$sfx,\@function,3
.align	32
ecp_nistz384_mul_mont$sfx:
.cfi_startproc
	_CET_ENDBR
	push	%rbp
.cfi_push	%rbp
	push	%rbx
.cfi_push	%rbx
	push	%r12
.cfi_push	%r12
	push	%r13
.cfi_push	%r13
	push	%r14
.cfi_push	%r14
	push	%r15
.cfi_push	%r15
	sub	\$48+8, %rsp
.cfi_adjust_cfa_offset	48+8
.Lmul${x}_body:
	mov	$b_org, $b_ptr
	mov	8*0($b_ptr), $src0

	call	__ecp_nistz384_mul_mont$x

	lea	`48+8+48`(%rsp), %rsi
.cfi_def_cfa	%rsi,8
	mov	-48(%rsi),%r15
.cfi_restore	%r15
	mov	-40(%rsi),%r14
.cfi_restore	%r14
	mov	-32(%rsi),%r13
.cfi_restore	%r13
	mov	-24(%rsi),%r12
.cfi_restore	%r12
	mov	-16(%rsi),%rbx
.cfi_restore	%rbx
	mov	-8(%rsi),%rbp
.cfi_restore	%rbp
	lea	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lmul${x}_epilogue:
	ret
.cfi_endproc
.size	ecp_nistz384_mul_mont$sfx,.-ecp_nistz384_mul_mont$sfx

.type	__ecp_nistz384_mul_mont$x,\@abi-omnipotent
.align	32
__ecp_nistz384_mul_mont$x:
.cfi_startproc
___
# After i rows, the true value is (a*b_lo - C*M_lo)/2^(64*i), where b_lo
# and M_lo are the low i words of b and of the reduction digits M. It is less
# than a, so with the deferred borrow and the next row added, the registers
# hold less than 2^448. After six rows, adding M gives (a*b + P*M)/2^384,
# which is less than 2*P.
my @t=(@res[1..6],$res[0]);
my $borrow=$res[7];
for (my $i=0;$i<6;$i++) {
$code.="\t########################################################################\n";
$code.="\t# Multiply by b[$i]\n";
$code.=$i ? &mul_row($x,$i,@t) : &mul_row_0($x,@t,$borrow);
$code.="\t########################################################################\n";
$code.="\t# Reduction step $i\n";
$code.=&field_redc_slice($x,$borrow,$b{$borrow},@t[0..3]);
$code.=<<___;
	mov	$t[0], 8+8*$i(%rsp)	# save the digit for the final addition
___
# The last borrow is kept in CF for the final correction.
$code.=<<___	if ($i != 5);
	xor	$t[0], $t[0]
___
push(@t,shift(@t));
}
$code.=<<___;
	########################################################################
	# Apply the deferred borrow and add the digits times 2^384
	sbb	\$0, $t[3]
	sbb	\$0, $t[4]
	sbb	\$0, $t[5]
	sbb	$t[6], $t[6]
	add	8+8*0(%rsp), $t[0]
	adc	8+8*1(%rsp), $t[1]
	adc	8+8*2(%rsp), $t[2]
	adc	8+8*3(%rsp), $t[3]
	adc	8+8*4(%rsp), $t[4]
	adc	8+8*5(%rsp), $t[5]
	adc	\$0, $t[6]

	########################################################################
	# Branch-less conditional subtraction of P
___
$code.=&subtract_poly(@res);
$code.=&store_result(@res);
$code.=<<___;

	ret
.cfi_endproc
.size	__ecp_nistz384_mul_mont$x,.-__ecp_nistz384_mul_mont$x
___
}

########################################################################
# void ecp_nistz384_sqr_mont(
#   uint64_t res[6],
#   uint64_t a[6]);
#
# __ecp_nistz384_sqr_mont expects a[0-5] in the "6-7-0-1-2-3" name space,
# and uses 96 bytes above its return address for the product.
sub gen_sqr () {
my $x=shift;
my $sfx=$x eq "x"?"_adx":"_nohw";
my @product=map(8+8*$_."(%rsp)",(0..11));

$code.=<<___;
################################################################################
# void ecp_nistz384_sqr_mont(
#   uint64_t res[6],
#   uint64_t a[6]);

.globl	ecp_nistz384_sqr_mont$sfx
.type	ecp_nistz384_sqr_mont$sfx,\@function,2
.align	32
ecp_nistz384_sqr_mont$sfx:
.cfi_startproc
	_CET_ENDBR
	push	%rbp
.cfi_push	%rbp
	push	%rbx
.cfi_push	%rbx
	push	%r12
.cfi_push	%r12
	push	%r13
.cfi_push	%r13
	push	%r14
.cfi_push	%r14
	push	%r15
.cfi_push	%r15
	sub	\$96+8, %rsp
.cfi_adjust_cfa_offset	96+8
.Lsqr${x}_body:
	mov	8*0($a_ptr), $res[0]
	mov	8*1($a_ptr), $res[1]
	mov	8*2($a_ptr), $res[2]
	mov	8*3($a_ptr), $res[3]
	mov	8*4($a_ptr), $res[4]
	mov	8*5($a_ptr), $res[5]

	call	__ecp_nistz384_sqr_mont$x

	lea	`96+8+48`(%rsp), %rsi
.cfi_def_cfa	%rsi,8
	mov	-48(%rsi),%r15
.cfi_restore	%r15
	mov	-40(%rsi),%r14
.cfi_restore	%r14
	mov	-32(%rsi),%r13
.cfi_restore	%r13
	mov	-24(%rsi),%r12
.cfi_restore	%r12
	mov	-16(%rsi),%rbx
.cfi_restore	%rbx
	mov	-8(%rsi),%rbp
.cfi_restore	%rbp
	lea	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lsqr${x}_epilogue:
	ret
.cfi_endproc
.size	ecp_nistz384_sqr_mont$sfx,.-ecp_nistz384_sqr_mont$sfx

.type	__ecp_nistz384_sqr_mont$x,\@abi-omnipotent
.align	32
__ecp_nistz384_sqr_mont$x:
.cfi_startproc
___
$code.=&square_product($x,\@product,@res[0..5]);
# Compute D = (T - M*C)/2^384 first, where T is the square and M contains the
# six reduction digits. Then D+M = (T + M*P)/2^384, which is less than 2*P
# because T < P*2^384 and M < 2^384.
my @u=(@res,"%rsi");
$code.=<<___;
	##########################################
	# Now the reduction
___
for (my $i=0;$i<9;$i++) {
$code.=<<___;
	mov	$product[$i], $u[$i]
___
}
$code.=<<___;
	xor	%ebx, %ebx
___
for (my $i=0;$i<6;$i++) {
$code.="\t##########################################\n";
$code.="\t# Reduction step $i\n";
$code.=&field_redc_slice($x,"%rbx","%bl",@u[$i..$i+3]);
}
# Propagate the last borrow through the untouched upper words and
# sign-extend D before adding M. The resulting high word is zero or one.
my @upper=(@u[6..8],"%rax","%rcx","%rdx");
$code.=<<___;
	##########################################
	# Add the digits times 2^384
	mov	$product[9], $upper[3]
	sbb	\$0, $upper[3]
	mov	$product[10], $upper[4]
	sbb	\$0, $upper[4]
	mov	$product[11], $upper[5]
	sbb	\$0, $upper[5]
	sbb	%rbx, %rbx
	add	$upper[0], $u[0]
	adc	$upper[1], $u[1]
	adc	$upper[2], $u[2]
	adc	$upper[3], $u[3]
	adc	$upper[4], $u[4]
	adc	$upper[5], $u[5]
	adc	\$0, %rbx
	mov	%rbx, $u[6]

	##########################################
	# Branch-less conditional subtraction of P
___
$code.=&subtract_poly(@res);
$code.=&store_result(@res);
$code.=<<___;

	ret
.cfi_endproc
.size	__ecp_nistz384_sqr_mont$x,.-__ecp_nistz384_sqr_mont$x
___
}

&gen_mul("q");
&gen_sqr("q");
&gen_mul("x")	if ($addx);
&gen_sqr("x")	if ($addx);
}
{
my ($val,$in_t,$index)=$win64?("%rcx","%rdx","%r8d"):("%rdi","%rsi","%edx");
my ($ONE,$INDEX,$Ra,$Rb,$Rc,$Rd,$Re,$Rf,$Rg,$Rh,$Ri)=map("%xmm$_",(0..10));
my ($M0,$T0a,$TMP0)=map("%xmm$_",(11..13));
my @R=($Ra,$Rb,$Rc,$Rd,$Re,$Rf,$Rg,$Rh,$Ri);

$code.=<<___;
################################################################################
# void ecp_nistz384_select_w5_nohw(uint64_t *val, uint64_t *in_t, int index);
.globl	ecp_nistz384_select_w5_nohw
.type	ecp_nistz384_select_w5_nohw,\@abi-omnipotent
.align	32
ecp_nistz384_select_w5_nohw:
.cfi_startproc
	_CET_ENDBR
___
$code.=<<___	if ($win64);
	lea	-0x88(%rsp), %rax
.LSEH_begin_ecp_nistz384_select_w5_nohw:
	.byte	0x48,0x8d,0x60,0xe0		#lea	-0x20(%rax), %rsp
	.byte	0x0f,0x29,0x70,0xe0		#movaps	%xmm6, -0x20(%rax)
	.byte	0x0f,0x29,0x78,0xf0		#movaps	%xmm7, -0x10(%rax)
	.byte	0x44,0x0f,0x29,0x00		#movaps	%xmm8, 0(%rax)
	.byte	0x44,0x0f,0x29,0x48,0x10	#movaps	%xmm9, 0x10(%rax)
	.byte	0x44,0x0f,0x29,0x50,0x20	#movaps	%xmm10, 0x20(%rax)
	.byte	0x44,0x0f,0x29,0x58,0x30	#movaps	%xmm11, 0x30(%rax)
	.byte	0x44,0x0f,0x29,0x60,0x40	#movaps	%xmm12, 0x40(%rax)
	.byte	0x44,0x0f,0x29,0x68,0x50	#movaps	%xmm13, 0x50(%rax)
	.byte	0x44,0x0f,0x29,0x70,0x60	#movaps	%xmm14, 0x60(%rax)
	.byte	0x44,0x0f,0x29,0x78,0x70	#movaps	%xmm15, 0x70(%rax)
___
$code.=<<___;
	movdqa	.LOne(%rip), $ONE
	movd	$index, $INDEX

	pxor	$Ra, $Ra
	pxor	$Rb, $Rb
	pxor	$Rc, $Rc
	pxor	$Rd, $Rd
	pxor	$Re, $Re
	pxor	$Rf, $Rf
	pxor	$Rg, $Rg
	pxor	$Rh, $Rh
	pxor	$Ri, $Ri

	movdqa	$ONE, $M0
	pshufd	\$0, $INDEX, $INDEX

	mov	\$16, %rax
.Lselect_loop_sse_w5:

	movdqa	$M0, $TMP0
	paddd	$ONE, $M0
	pcmpeqd $INDEX, $TMP0

___
for (my $i=0;$i<9;$i++) {
$code.=<<___;
	movdqa	16*$i($in_t), $T0a
	pand	$TMP0, $T0a
	por	$T0a, $R[$i]
___
}
$code.=<<___;
	lea	16*9($in_t), $in_t

	dec	%rax
	jnz	.Lselect_loop_sse_w5

	movdqu	$Ra, 16*0($val)
	movdqu	$Rb, 16*1($val)
	movdqu	$Rc, 16*2($val)
	movdqu	$Rd, 16*3($val)
	movdqu	$Re, 16*4($val)
	movdqu	$Rf, 16*5($val)
	movdqu	$Rg, 16*6($val)
	movdqu	$Rh, 16*7($val)
	movdqu	$Ri, 16*8($val)
___
$code.=<<___	if ($win64);
	movaps	(%rsp), %xmm6
	movaps	0x10(%rsp), %xmm7
	movaps	0x20(%rsp), %xmm8
	movaps	0x30(%rsp), %xmm9
	movaps	0x40(%rsp), %xmm10
	movaps	0x50(%rsp), %xmm11
	movaps	0x60(%rsp), %xmm12
	movaps	0x70(%rsp), %xmm13
	movaps	0x80(%rsp), %xmm14
	movaps	0x90(%rsp), %xmm15
	lea	0xa8(%rsp), %rsp
___
$code.=<<___;
	ret
.cfi_endproc
.LSEH_end_ecp_nistz384_select_w5_nohw:
.size	ecp_nistz384_select_w5_nohw,.-ecp_nistz384_select_w5_nohw
___
}
{
my ($val,$in_t,$index,$count)=$win64?("%rcx","%rdx","%r8d","%r9"):("%rdi","%rsi","%edx","%rcx");
my ($ONE,$INDEX,$Ra,$Rb,$Rc,$Rd,$Re,$Rf)=map("%xmm$_",(0..7));
my ($M0,$T0a,$T0b,$T0c,$T0d,$T0e,$T0f,$TMP0)=map("%xmm$_",(8..15));

$code.=<<___;

################################################################################
# void ecp_nistz384_select_affine_nohw(P384_POINT_AFFINE *val,
#                                      const P384_POINT_AFFINE *in_t,
#                                      int index, size_t count);
.globl	ecp_nistz384_select_affine_nohw
.type	ecp_nistz384_select_affine_nohw,\@abi-omnipotent
.align	32
ecp_nistz384_select_affine_nohw:
.cfi_startproc
	_CET_ENDBR
___
$code.=<<___	if ($win64);
	lea	-0x88(%rsp), %rax
.LSEH_begin_ecp_nistz384_select_affine_nohw:
	.byte	0x48,0x8d,0x60,0xe0		#lea	-0x20(%rax), %rsp
	.byte	0x0f,0x29,0x70,0xe0		#movaps	%xmm6, -0x20(%rax)
	.byte	0x0f,0x29,0x78,0xf0		#movaps	%xmm7, -0x10(%rax)
	.byte	0x44,0x0f,0x29,0x00		#movaps	%xmm8, 0(%rax)
	.byte	0x44,0x0f,0x29,0x48,0x10	#movaps	%xmm9, 0x10(%rax)
	.byte	0x44,0x0f,0x29,0x50,0x20	#movaps	%xmm10, 0x20(%rax)
	.byte	0x44,0x0f,0x29,0x58,0x30	#movaps	%xmm11, 0x30(%rax)
	.byte	0x44,0x0f,0x29,0x60,0x40	#movaps	%xmm12, 0x40(%rax)
	.byte	0x44,0x0f,0x29,0x68,0x50	#movaps	%xmm13, 0x50(%rax)
	.byte	0x44,0x0f,0x29,0x70,0x60	#movaps	%xmm14, 0x60(%rax)
	.byte	0x44,0x0f,0x29,0x78,0x70	#movaps	%xmm15, 0x70(%rax)
___
$code.=<<___;
	movdqa	.LOne(%rip), $ONE
	movd	$index, $INDEX

	pxor	$Ra, $Ra
	pxor	$Rb, $Rb
	pxor	$Rc, $Rc
	pxor	$Rd, $Rd
	pxor	$Re, $Re
	pxor	$Rf, $Rf

	movdqa	$ONE, $M0
	pshufd	\$0, $INDEX, $INDEX

	mov	$count, %rax
.Lselect_loop_sse_affine:

	movdqa	$M0, $TMP0
	paddd	$ONE, $M0
	pcmpeqd $INDEX, $TMP0

	movdqa	16*0($in_t), $T0a
	movdqa	16*1($in_t), $T0b
	movdqa	16*2($in_t), $T0c
	movdqa	16*3($in_t), $T0d
	movdqa	16*4($in_t), $T0e
	movdqa	16*5($in_t), $T0f
	lea 16*6($in_t), $in_t

	pand	$TMP0, $T0a
	pand	$TMP0, $T0b
	por	$T0a, $Ra
	pand	$TMP0, $T0c
	por	$T0b, $Rb
	pand	$TMP0, $T0d
	por	$T0c, $Rc
	pand	$TMP0, $T0e
	por	$T0d, $Rd
	pand	$TMP0, $T0f
	por	$T0e, $Re
	prefetcht0	255($in_t)
	por	$T0f, $Rf

	dec	%rax
	jnz	.Lselect_loop_sse_affine

	movdqu	$Ra, 16*0($val)
	movdqu	$Rb, 16*1($val)
	movdqu	$Rc, 16*2($val)
	movdqu	$Rd, 16*3($val)
	movdqu	$Re, 16*4($val)
	movdqu	$Rf, 16*5($val)
___
$code.=<<___	if ($win64);
	movaps	(%rsp), %xmm6
	movaps	0x10(%rsp), %xmm7
	movaps	0x20(%rsp), %xmm8
	movaps	0x30(%rsp), %xmm9
	movaps	0x40(%rsp), %xmm10
	movaps	0x50(%rsp), %xmm11
	movaps	0x60(%rsp), %xmm12
	movaps	0x70(%rsp), %xmm13
	movaps	0x80(%rsp), %xmm14
	movaps	0x90(%rsp), %xmm15
	lea	0xa8(%rsp), %rsp
___
$code.=<<___;
	ret
.cfi_endproc
.LSEH_end_ecp_nistz384_select_affine_nohw:
.size	ecp_nistz384_select_affine_nohw,.-ecp_nistz384_select_affine_nohw
___
}
if ($avx>1) {
my ($val,$in_t,$index)=$win64?("%rcx","%rdx","%r8d"):("%rdi","%rsi","%edx");
my ($TWO,$INDEX,$Ra,$Rb,$Rc,$Rd,$Re)=map("%ymm$_",(0..6));
my ($M0,$TMP0,$M1,$TMP1,$T0)=map("%ymm$_",(7..11));
my @R=($Ra,$Rb,$Rc,$Rd,$Re);
(my $Re_x=$Re)=~s/ymm/xmm/;
(my $TMP0_x=$TMP0)=~s/ymm/xmm/;
(my $TMP1_x=$TMP1)=~s/ymm/xmm/;
(my $T0_x=$T0)=~s/ymm/xmm/;

$code.=<<___;
################################################################################
# void ecp_nistz384_select_w5_avx2(uint64_t *val, uint64_t *in_t, int index);
.globl	ecp_nistz384_select_w5_avx2
.type	ecp_nistz384_select_w5_avx2,\@abi-omnipotent
.align	32
ecp_nistz384_select_w5_avx2:
.cfi_startproc
	_CET_ENDBR
	vzeroupper
___
$code.=<<___	if ($win64);
	lea	-0x88(%rsp), %rax
	mov	%rsp,%r11
.LSEH_begin_ecp_nistz384_select_w5_avx2:
	.byte	0x48,0x8d,0x60,0xe0		# lea	-0x20(%rax), %rsp
	.byte	0xc5,0xf8,0x29,0x70,0xe0	# vmovaps %xmm6, -0x20(%rax)
	.byte	0xc5,0xf8,0x29,0x78,0xf0	# vmovaps %xmm7, -0x10(%rax)
	.byte	0xc5,0x78,0x29,0x40,0x00	# vmovaps %xmm8, 0(%rax)
	.byte	0xc5,0x78,0x29,0x48,0x10	# vmovaps %xmm9, 0x10(%rax)
	.byte	0xc5,0x78,0x29,0x50,0x20	# vmovaps %xmm10, 0x20(%rax)
	.byte	0xc5,0x78,0x29,0x58,0x30	# vmovaps %xmm11, 0x30(%rax)
	.byte	0xc5,0x78,0x29,0x60,0x40	# vmovaps %xmm12, 0x40(%rax)
	.byte	0xc5,0x78,0x29,0x68,0x50	# vmovaps %xmm13, 0x50(%rax)
	.byte	0xc5,0x78,0x29,0x70,0x60	# vmovaps %xmm14, 0x60(%rax)
	.byte	0xc5,0x78,0x29,0x78,0x70	# vmovaps %xmm15, 0x70(%rax)
___
$code.=<<___;
	vmovdqa	.LTwo(%rip), $TWO

	vpxor	$Ra, $Ra, $Ra
	vpxor	$Rb, $Rb, $Rb
	vpxor	$Rc, $Rc, $Rc
	vpxor	$Rd, $Rd, $Rd
	vpxor	$Re, $Re, $Re

	vmovdqa .LOne(%rip), $M0
	vmovdqa .LTwo(%rip), $M1

	vmovd	$index, %xmm1
	vpermd	$INDEX, $Ra, $INDEX

	mov	\$8, %rax
.Lselect_loop_avx2_w5:

	vpcmpeqd	$INDEX, $M0, $TMP0
	vpcmpeqd	$INDEX, $M1, $TMP1

	vpaddd	$TWO, $M0, $M0
	vpaddd	$TWO, $M1, $M1

___
# A P384_POINT is 144 bytes, four 32-byte vectors and one 16-byte vector.
for my $entry (0,1) {
my ($mask,$mask_x)=$entry?($TMP1,$TMP1_x):($TMP0,$TMP0_x);
for (my $i=0;$i<4;$i++) {
my $off=144*$entry+32*$i;
$code.=<<___;
	vpand	$off($in_t), $mask, $T0
	vpxor	$T0, $R[$i], $R[$i]
___
}
my $off=144*$entry+32*4;
$code.=<<___;
	vpand	$off($in_t), $mask_x, $T0_x
	vpxor	$T0_x, $Re_x, $Re_x
___
}
$code.=<<___;
	lea	144*2($in_t), $in_t

	dec %rax
	jnz .Lselect_loop_avx2_w5

	vmovdqu $Ra, 32*0($val)
	vmovdqu $Rb, 32*1($val)
	vmovdqu $Rc, 32*2($val)
	vmovdqu $Rd, 32*3($val)
	vmovdqu $Re_x, 32*4($val)
	vzeroupper
___
$code.=<<___	if ($win64);
	movaps	(%rsp), %xmm6
	movaps	0x10(%rsp), %xmm7
	movaps	0x20(%rsp), %xmm8
	movaps	0x30(%rsp), %xmm9
	movaps	0x40(%rsp), %xmm10
	movaps	0x50(%rsp), %xmm11
	movaps	0x60(%rsp), %xmm12
	movaps	0x70(%rsp), %xmm13
	movaps	0x80(%rsp), %xmm14
	movaps	0x90(%rsp), %xmm15
	lea	(%r11), %rsp
___
$code.=<<___;
	ret
.cfi_endproc
.LSEH_end_ecp_nistz384_select_w5_avx2:
.size	ecp_nistz384_select_w5_avx2,.-ecp_nistz384_select_w5_avx2
___
}
if ($avx>1) {
my ($val,$in_t,$index,$count)=$win64?("%rcx","%rdx","%r8d","%r9"):("%rdi","%rsi","%edx","%rcx");
my ($TWO,$INDEX,$Ra,$Rb,$Rc)=map("%ymm$_",(0..4));
my ($M0,$T0a,$T0b,$T0c,$TMP0)=map("%ymm$_",(5..9));
my ($M1,$T1a,$T1b,$T1c,$TMP1)=map("%ymm$_",(10..14));

$code.=<<___;

################################################################################
# void ecp_nistz384_select_affine_avx2(P384_POINT_AFFINE *val,
#                                      const P384_POINT_AFFINE *in_t,
#                                      int index, size_t count);
.globl	ecp_nistz384_select_affine_avx2
.type	ecp_nistz384_select_affine_avx2,\@abi-omnipotent
.align	32
ecp_nistz384_select_affine_avx2:
.cfi_startproc
	_CET_ENDBR
	vzeroupper
___
$code.=<<___	if ($win64);
	lea	-0x88(%rsp), %rax
	mov	%rsp,%r11
.LSEH_begin_ecp_nistz384_select_affine_avx2:
	.byte	0x48,0x8d,0x60,0xe0		# lea	-0x20(%rax), %rsp
	.byte	0xc5,0xf8,0x29,0x70,0xe0	# vmovaps %xmm6, -0x20(%rax)
	.byte	0xc5,0xf8,0x29,0x78,0xf0	# vmovaps %xmm7, -0x10(%rax)
	.byte	0xc5,0x78,0x29,0x40,0x00	# vmovaps %xmm8, 0(%rax)
	.byte	0xc5,0x78,0x29,0x48,0x10	# vmovaps %xmm9, 0x10(%rax)
	.byte	0xc5,0x78,0x29,0x50,0x20	# vmovaps %xmm10, 0x20(%rax)
	.byte	0xc5,0x78,0x29,0x58,0x30	# vmovaps %xmm11, 0x30(%rax)
	.byte	0xc5,0x78,0x29,0x60,0x40	# vmovaps %xmm12, 0x40(%rax)
	.byte	0xc5,0x78,0x29,0x68,0x50	# vmovaps %xmm13, 0x50(%rax)
	.byte	0xc5,0x78,0x29,0x70,0x60	# vmovaps %xmm14, 0x60(%rax)
	.byte	0xc5,0x78,0x29,0x78,0x70	# vmovaps %xmm15, 0x70(%rax)
___
$code.=<<___;
	vmovdqa	.LTwo(%rip), $TWO

	vpxor	$Ra, $Ra, $Ra
	vpxor	$Rb, $Rb, $Rb
	vpxor	$Rc, $Rc, $Rc

	vmovdqa .LOne(%rip), $M0
	vmovdqa .LTwo(%rip), $M1

	vmovd	$index, %xmm1
	vpermd	$INDEX, $Ra, $INDEX

	mov	$count, %rax
	shr	\$1, %rax
.Lselect_loop_avx2_affine:

	vmovdqa	32*0($in_t), $T0a
	vmovdqa	32*1($in_t), $T0b
	vmovdqa	32*2($in_t), $T0c

	vmovdqa	32*3($in_t), $T1a
	vmovdqa	32*4($in_t), $T1b
	vmovdqa	32*5($in_t), $T1c

	vpcmpeqd	$INDEX, $M0, $TMP0
	vpcmpeqd	$INDEX, $M1, $TMP1

	vpaddd	$TWO, $M0, $M0
	vpaddd	$TWO, $M1, $M1
	lea	32*6($in_t), $in_t

	vpand	$TMP0, $T0a, $T0a
	vpand	$TMP0, $T0b, $T0b
	vpand	$TMP0, $T0c, $T0c
	vpand	$TMP1, $T1a, $T1a
	vpand	$TMP1, $T1b, $T1b
	vpand	$TMP1, $T1c, $T1c

	vpxor	$T0a, $Ra, $Ra
	vpxor	$T0b, $Rb, $Rb
	vpxor	$T0c, $Rc, $Rc
	vpxor	$T1a, $Ra, $Ra
	vpxor	$T1b, $Rb, $Rb
	vpxor	$T1c, $Rc, $Rc

	dec %rax
	jnz .Lselect_loop_avx2_affine

	vmovdqu $Ra, 32*0($val)
	vmovdqu $Rb, 32*1($val)
	vmovdqu $Rc, 32*2($val)
	vzeroupper
___
$code.=<<___	if ($win64);
	movaps	(%rsp), %xmm6
	movaps	0x10(%rsp), %xmm7
	movaps	0x20(%rsp), %xmm8
	movaps	0x30(%rsp), %xmm9
	movaps	0x40(%rsp), %xmm10
	movaps	0x50(%rsp), %xmm11
	movaps	0x60(%rsp), %xmm12
	movaps	0x70(%rsp), %xmm13
	movaps	0x80(%rsp), %xmm14
	movaps	0x90(%rsp), %xmm15
	lea	(%r11), %rsp
___
$code.=<<___;
	ret
.cfi_endproc
.LSEH_end_ecp_nistz384_select_affine_avx2:
.size	ecp_nistz384_select_affine_avx2,.-ecp_nistz384_select_affine_avx2
___
} else {
$code.=<<___;
.globl	ecp_nistz384_select_affine_avx2
.type	ecp_nistz384_select_affine_avx2,\@function,4
.align	32
ecp_nistz384_select_affine_avx2:
	_CET_ENDBR
	.byte	0x0f,0x0b	# ud2
	ret
.size	ecp_nistz384_select_affine_avx2,.-ecp_nistz384_select_affine_avx2
___
}
{{{
########################################################################
# This block implements higher level point_double, point_add and
# point_add_affine. As in the P-256 code, the input data is copied to the
# stack, and each field operation is called with its operands staged so that
# the result of one operation is passed in registers to the next where
# possible.
#
# The multiplication and squaring routines use the 96 bytes at the bottom
# of the frame as scratch space, so the temporary values start above it.

my ($r_ptr,$a_ptr,$b_org,$b_ptr)=("%rdi","%rsi","%rdx","%rbp");
my ($acc0,$acc1,$acc2,$acc3,$acc4,$acc5,$acc6,$acc7)=map("%r$_",(8..15));
my $scratch=96;

sub load_for_mul () {
my ($a,$b,$src0) = @_;

"	mov	$b, $src0
	lea	$b, $b_ptr
	lea	$a, $a_ptr"
}

sub load_for_sqr () {
my ($a) = @_;

"	mov	8*0+$a, $acc6
	mov	8*1+$a, $acc7
	mov	8*2+$a, $acc0
	mov	8*3+$a, $acc1
	mov	8*4+$a, $acc2
	mov	8*5+$a, $acc3"
}

########################################################################
# operate in 6-7-0-1-2-3 "name space" that matches multiplication output
#
my ($a0,$a1,$a2,$a3,$a4,$a5,$t6)=($acc6,$acc7,$acc0,$acc1,$acc2,$acc3,$acc4);
my @a=($a0,$a1,$a2,$a3,$a4,$a5);

sub reduce_once {
# Reduce the seven-word value in @a and $t6, which is less than 2*P. Clobbers
# %rax, %rcx, %rdx, %rbx, %rsi and $acc5.
my @copy=("%rax","%rcx","%rdx","%rbx","%rsi",$acc5);
my $code;
for (my $i=0;$i<6;$i++) {
my $op=$i?"sbb":"sub";
my $limb=$i<3?".Lpoly+8*$i(%rip)":"\$-1";
$code.=<<___;
	mov	$a[$i], $copy[$i]
	$op	$limb, $a[$i]
___
}
$code.=<<___;
	sbb	\$0, $t6

	cmovc	$copy[0], $a0
	cmovc	$copy[1], $a1
	cmovc	$copy[2], $a2
	cmovc	$copy[3], $a3
	cmovc	$copy[4], $a4
	cmovc	$copy[5], $a5
___
return $code;
}

sub add_masked_poly {
# On borrow, add P modulo 2^384 by subtracting 2^384-P, which is .LONE_mont.
# The wrapped difference is at least 2^384-(P-1), so this cannot borrow.
my $code=<<___;
	sbb	$t6, $t6
	mov	$t6, %rax
	and	.LONE_mont+8*0(%rip), %rax
	mov	$t6, %rcx
	and	.LONE_mont+8*1(%rip), %rcx
	mov	$t6, %rdx
	and	.LONE_mont+8*2(%rip), %rdx
	sub	%rax, $a0
	sbb	%rcx, $a1
	sbb	%rdx, $a2
	sbb	\$0, $a3
	sbb	\$0, $a4
	sbb	\$0, $a5
___
return $code;
}

sub store_a {
my ($ptr)=@_;
my $code;
for (my $i=0;$i<6;$i++) {
$code.=<<___;
	mov	$a[$i], 8*$i($ptr)
___
}
return $code;
}

sub gen_helpers () {
my $x=shift;

$code.=<<___;
.type	__ecp_nistz384_add_to$x,\@abi-omnipotent
.align	32
__ecp_nistz384_add_to$x:
.cfi_startproc
	xor	$t6, $t6
	add	8*0($b_ptr), $a0
	adc	8*1($b_ptr), $a1
	adc	8*2($b_ptr), $a2
	adc	8*3($b_ptr), $a3
	adc	8*4($b_ptr), $a4
	adc	8*5($b_ptr), $a5
	adc	\$0, $t6

___
$code.=&reduce_once();
$code.=&store_a($r_ptr);
$code.=<<___;

	ret
.cfi_endproc
.size	__ecp_nistz384_add_to$x,.-__ecp_nistz384_add_to$x

.type	__ecp_nistz384_sub_from$x,\@abi-omnipotent
.align	32
__ecp_nistz384_sub_from$x:
.cfi_startproc
	sub	8*0($b_ptr), $a0
	sbb	8*1($b_ptr), $a1
	sbb	8*2($b_ptr), $a2
	sbb	8*3($b_ptr), $a3
	sbb	8*4($b_ptr), $a4
	sbb	8*5($b_ptr), $a5
___
$code.=&add_masked_poly();
$code.=&store_a($r_ptr);
$code.=<<___;

	ret
.cfi_endproc
.size	__ecp_nistz384_sub_from$x,.-__ecp_nistz384_sub_from$x

# __ecp_nistz384_sub computes b-a, where b is loaded from \$b_ptr. Unlike in
# the P-256 code, six limbs leave no room to pass b in registers.
.type	__ecp_nistz384_sub$x,\@abi-omnipotent
.align	32
__ecp_nistz384_sub$x:
.cfi_startproc
___
for (my $i=0;$i<6;$i++) {
my $op=$i?"sbb":"sub";
$code.=<<___;
	mov	8*$i($b_ptr), %rax
	$op	$a[$i], %rax
	mov	%rax, $a[$i]
___
}
$code.=&add_masked_poly();
$code.=&store_a($r_ptr);
$code.=<<___;

	ret
.cfi_endproc
.size	__ecp_nistz384_sub$x,.-__ecp_nistz384_sub$x

.type	__ecp_nistz384_mul_by_2$x,\@abi-omnipotent
.align	32
__ecp_nistz384_mul_by_2$x:
.cfi_startproc
	xor	$t6, $t6
	add	$a0, $a0		# a0:a5+a0:a5
	adc	$a1, $a1
	adc	$a2, $a2
	adc	$a3, $a3
	adc	$a4, $a4
	adc	$a5, $a5
	adc	\$0, $t6

___
$code.=&reduce_once();
$code.=&store_a($r_ptr);
$code.=<<___;

	ret
.cfi_endproc
.size	__ecp_nistz384_mul_by_2$x,.-__ecp_nistz384_mul_by_2$x
___
}

sub gen_double () {
    my $x = shift;
    my ($src0,$sfx);
    my ($S,$M,$Zsqr,$in_x,$tmp0)=map($scratch+48*$_,(0..4));

    if ($x ne "x") {
	$src0 = "%rcx";
	$sfx  = "_nohw";
    } else {
	$src0 = "%rdx";
	$sfx  = "_adx";
    }
$code.=<<___;
.globl	ecp_nistz384_point_double$sfx
.type	ecp_nistz384_point_double$sfx,\@function,2
.align	32
ecp_nistz384_point_double$sfx:
.cfi_startproc
	_CET_ENDBR
	push	%rbp
.cfi_push	%rbp
	push	%rbx
.cfi_push	%rbx
	push	%r12
.cfi_push	%r12
	push	%r13
.cfi_push	%r13
	push	%r14
.cfi_push	%r14
	push	%r15
.cfi_push	%r15
	sub	\$`$scratch+48*5+8`, %rsp
.cfi_adjust_cfa_offset	`$scratch+48*5+8`
.Lpoint_double${x}_body:

.Lpoint_double_shortcut$x:
	movdqu	0x00($a_ptr), %xmm0		# copy	*(P384_POINT *)$a_ptr.x
	movdqu	0x10($a_ptr), %xmm1
	movdqu	0x20($a_ptr), %xmm2
	 mov	0x30+8*0($a_ptr), $acc6		# load in_y in "6-7-0-1-2-3" order
	 mov	0x30+8*1($a_ptr), $acc7
	 mov	0x30+8*2($a_ptr), $acc0
	 mov	0x30+8*3($a_ptr), $acc1
	 mov	0x30+8*4($a_ptr), $acc2
	 mov	0x30+8*5($a_ptr), $acc3
	movdqa	%xmm0, $in_x(%rsp)
	movdqa	%xmm1, $in_x+0x10(%rsp)
	movdqa	%xmm2, $in_x+0x20(%rsp)
	lea	0x30($r_ptr), %rax
	lea	0x60($r_ptr), %rbx
	movq	$r_ptr, %xmm0
	movq	%rax, %xmm1
	movq	%rbx, %xmm2
	movq	$a_ptr, %xmm3

	lea	$S(%rsp), $r_ptr
	call	__ecp_nistz384_mul_by_2$x	# p384_mul_by_2(S, in_y);

	movq	%xmm3, $a_ptr
	`&load_for_sqr("0x60($a_ptr)")`
	lea	$Zsqr(%rsp), $r_ptr
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Zsqr, in_z);

	`&load_for_sqr("$S(%rsp)")`
	lea	$S(%rsp), $r_ptr
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(S, S);

	movq	%xmm3, $b_ptr
	mov	0x30($b_ptr), $src0
	lea	0x60($b_ptr), $a_ptr
	lea	0x30($b_ptr), $b_ptr
	movq	%xmm2, $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(res_z, in_z, in_y);
	call	__ecp_nistz384_mul_by_2$x	# p384_mul_by_2(res_z, res_z);

	`&load_for_sqr("$in_x(%rsp)")`
	lea	$Zsqr(%rsp), $b_ptr
	lea	$M(%rsp), $r_ptr
	call	__ecp_nistz384_add_to$x		# p384_add(M, in_x, Zsqr);

	`&load_for_sqr("$in_x(%rsp)")`
	lea	$Zsqr(%rsp), $b_ptr
	lea	$Zsqr(%rsp), $r_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(Zsqr, in_x, Zsqr);

	`&load_for_sqr("$S(%rsp)")`
	movq	%xmm1, $r_ptr
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(res_y, S);
___
{
######## ecp_nistz384_div_by_2(res_y, res_y); ##########################
# operate in 6-7-0-1-2-3 "name space" that matches squaring output
#
my @copy=("%rax","%rcx","%rdx","%rbx","%rsi",$acc5);
$code.=<<___;
	xor	$t6, $t6
___
for (my $i=0;$i<6;$i++) {
my $op=$i?"adc":"add";
my $limb=$i<3?".Lpoly+8*$i(%rip)":"\$-1";
$code.=<<___;
	mov	$a[$i], $copy[$i]
	$op	$limb, $a[$i]
___
}
$code.=<<___;
	adc	\$0, $t6
	xor	%ebp, %ebp
	test	\$1, $copy[0]

	cmovz	%rbp, $t6
	cmovz	$copy[0], $a0
	cmovz	$copy[1], $a1
	cmovz	$copy[2], $a2
	cmovz	$copy[3], $a3
	cmovz	$copy[4], $a4
	cmovz	$copy[5], $a5

	shrd	\$1, $a1, $a0		# a0:a5>>1
	shrd	\$1, $a2, $a1
	shrd	\$1, $a3, $a2
	shrd	\$1, $a4, $a3
	shrd	\$1, $a5, $a4
	shrd	\$1, $t6, $a5
___
$code.=&store_a($r_ptr);
}
$code.=<<___;

	`&load_for_mul("$M(%rsp)", "$Zsqr(%rsp)", "$src0")`
	lea	$M(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(M, M, Zsqr);

	lea	$tmp0(%rsp), $r_ptr
	call	__ecp_nistz384_mul_by_2$x

	lea	$M(%rsp), $b_ptr
	lea	$M(%rsp), $r_ptr
	call	__ecp_nistz384_add_to$x		# p384_mul_by_3(M, M);

	`&load_for_mul("$S(%rsp)", "$in_x(%rsp)", "$src0")`
	lea	$S(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S, S, in_x);

	lea	$tmp0(%rsp), $r_ptr
	call	__ecp_nistz384_mul_by_2$x	# p384_mul_by_2(tmp0, S);

	`&load_for_sqr("$M(%rsp)")`
	movq	%xmm0, $r_ptr
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(res_x, M);

	lea	$tmp0(%rsp), $b_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(res_x, res_x, tmp0);

	lea	$S(%rsp), $b_ptr
	lea	$S(%rsp), $r_ptr
	call	__ecp_nistz384_sub$x		# p384_sub(S, S, res_x);

	mov	$acc6, $src0			# harmonize sub output and mul input
	lea	$S(%rsp), $b_ptr
	lea	$M(%rsp), $a_ptr
	lea	$S(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S, S, M);

	movq	%xmm1, $b_ptr
	movq	%xmm1, $r_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(res_y, S, res_y);

	lea	`$scratch+48*5+56`(%rsp), %rsi
.cfi_def_cfa	%rsi,8
	mov	-48(%rsi),%r15
.cfi_restore	%r15
	mov	-40(%rsi),%r14
.cfi_restore	%r14
	mov	-32(%rsi),%r13
.cfi_restore	%r13
	mov	-24(%rsi),%r12
.cfi_restore	%r12
	mov	-16(%rsi),%rbx
.cfi_restore	%rbx
	mov	-8(%rsi),%rbp
.cfi_restore	%rbp
	lea	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lpoint_double${x}_epilogue:
	ret
.cfi_endproc
.size	ecp_nistz384_point_double$sfx,.-ecp_nistz384_point_double$sfx
___
}

# copy_point stages the nine 16-byte vectors of a P384_POINT, or the six of a
# P384_POINT_AFFINE, on the stack, and ORs the vectors at offset $first and
# above into $mask.
sub copy_point {
my ($src,$dst,$vectors,$first,$mask)=@_;
my $code;
for (my $i=0;$i<$vectors;$i+=3) {
for (my $j=0;$j<3;$j++) {
my $off=16*($i+$j);
$code.=<<___;
	movdqu	$off($src), %xmm$j
___
}
for (my $j=0;$j<3;$j++) {
my $off=16*($i+$j);
$code.=<<___;
	movdqa	%xmm$j, $dst+$off(%rsp)
___
}
next if (16*$i < $first);
my $op=16*$i==$first?"movdqa":"por";
$code.=<<___;
	$op	%xmm0, $mask
	por	%xmm1, $mask
	por	%xmm2, $mask
___
}
return $code;
}

# zero_mask sets every lane of $mask to all ones if $mask was zero, and to
# zero otherwise.
sub zero_mask {
my ($mask,$tmp)=@_;
return <<___;
	pshufd	\$0xb1, $mask, $tmp
	por	$tmp, $mask
	pshufd	\$0x1e, $mask, $tmp
	por	$tmp, $mask
	pxor	$tmp, $tmp
	pcmpeqd	$tmp, $mask
	pshufd	\$0, $mask, $mask
___
}

# copy_conditional_all writes res, replaced by in2 if in1infty (%xmm5) and
# then by in1 if in2infty (%xmm4), to \$r_ptr.
sub copy_conditional_all {
my @coords=@_;
my $code;
for my $coord (@coords) {
my ($res,$in2,$in2_base,$in1,$out,$name)=@$coord;
for (my $i=0;$i<48;$i+=16) {
$code.=<<___;
	movdqa	%xmm5, %xmm0		# copy_conditional($name, in2, in1infty);
	movdqa	%xmm5, %xmm1
	pandn	$res+$i(%rsp), %xmm0
	pand	$in2+$i($in2_base), %xmm1
	por	%xmm0, %xmm1
	movdqa	%xmm4, %xmm0		# copy_conditional($name, in1, in2infty);
	pandn	%xmm1, %xmm0
	movdqa	%xmm4, %xmm1
	pand	$in1+$i(%rsp), %xmm1
	por	%xmm0, %xmm1
	movdqu	%xmm1, $out+$i($r_ptr)
___
}
}
return $code;
}

sub gen_add () {
    my $x = shift;
    my ($src0,$sfx);
    my ($H,$Hsqr,$R,$Rsqr,$Hcub,
	$U1,$U2,$S1,$S2,
	$res_x,$res_y,$res_z,
	$in1_x,$in1_y,$in1_z,
	$in2_x,$in2_y,$in2_z)=map($scratch+48*$_,(0..17));
    my ($Z1sqr, $Z2sqr) = ($Hsqr, $Rsqr);

    if ($x ne "x") {
	$src0 = "%rcx";
	$sfx  = "_nohw";
    } else {
	$src0 = "%rdx";
	$sfx  = "_adx";
    }
$code.=<<___;
.globl	ecp_nistz384_point_add$sfx
.type	ecp_nistz384_point_add$sfx,\@function,3
.align	32
ecp_nistz384_point_add$sfx:
.cfi_startproc
	_CET_ENDBR
	push	%rbp
.cfi_push	%rbp
	push	%rbx
.cfi_push	%rbx
	push	%r12
.cfi_push	%r12
	push	%r13
.cfi_push	%r13
	push	%r14
.cfi_push	%r14
	push	%r15
.cfi_push	%r15
	sub	\$`$scratch+48*18+8`, %rsp
.cfi_adjust_cfa_offset	`$scratch+48*18+8`
.Lpoint_add${x}_body:

___
$code.="\t# copy	*(P384_POINT *)\$a_ptr\n";
$code.=&copy_point($a_ptr,$in1_x,9,0x60,"%xmm5");
$code.="\t# copy	*(P384_POINT *)\$b_ptr\n";
$code.=&copy_point($b_org,$in2_x,9,0x60,"%xmm4");
$code.=&zero_mask("%xmm5","%xmm3");
$code.=<<___;
							# in1infty
___
$code.=&zero_mask("%xmm4","%xmm3");
$code.=<<___;
							# in2infty
	movq	$r_ptr, %xmm0			# save $r_ptr
	movq	$a_ptr, %xmm1			# save $a_ptr

	`&load_for_sqr("$in2_z(%rsp)")`
	lea	$Z2sqr(%rsp), $r_ptr		# Z2^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Z2sqr, in2_z);

	`&load_for_sqr("$in1_z(%rsp)")`
	lea	$Z1sqr(%rsp), $r_ptr		# Z1^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Z1sqr, in1_z);

	`&load_for_mul("$Z2sqr(%rsp)", "$in2_z(%rsp)", "$src0")`
	lea	$S1(%rsp), $r_ptr		# S1 = Z2^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S1, Z2sqr, in2_z);

	`&load_for_mul("$Z1sqr(%rsp)", "$in1_z(%rsp)", "$src0")`
	lea	$S2(%rsp), $r_ptr		# S2 = Z1^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S2, Z1sqr, in1_z);

	`&load_for_mul("$S1(%rsp)", "$in1_y(%rsp)", "$src0")`
	lea	$S1(%rsp), $r_ptr		# S1 = Y1*Z2^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S1, S1, in1_y);

	`&load_for_mul("$S2(%rsp)", "$in2_y(%rsp)", "$src0")`
	lea	$S2(%rsp), $r_ptr		# S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S2, S2, in2_y);

	lea	$S1(%rsp), $b_ptr
	lea	$R(%rsp), $r_ptr		# R = S2 - S1
	call	__ecp_nistz384_sub_from$x	# p384_sub(R, S2, S1);

	or	$acc7, $acc6			# see if result is zero
	movdqa	%xmm4, %xmm2
	or	$acc0, $acc6
	or	$acc1, $acc6
	or	$acc2, $acc6
	or	$acc3, $acc6
	por	%xmm5, %xmm2			# in1infty || in2infty
	movq	$acc6, %xmm3

	`&load_for_mul("$Z2sqr(%rsp)", "$in1_x(%rsp)", "$src0")`
	lea	$U1(%rsp), $r_ptr		# U1 = X1*Z2^2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(U1, in1_x, Z2sqr);

	`&load_for_mul("$Z1sqr(%rsp)", "$in2_x(%rsp)", "$src0")`
	lea	$U2(%rsp), $r_ptr		# U2 = X2*Z1^2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(U2, in2_x, Z1sqr);

	lea	$U1(%rsp), $b_ptr
	lea	$H(%rsp), $r_ptr		# H = U2 - U1
	call	__ecp_nistz384_sub_from$x	# p384_sub(H, U2, U1);

	or	$acc7, $acc6			# see if result is zero
	or	$acc0, $acc6
	or	$acc1, $acc6
	or	$acc2, $acc6
	or	$acc3, $acc6			# !is_equal(U1, U2)

	movq	%xmm2, $acc0
	movq	%xmm3, $acc1
	or	$acc0, $acc6
	.byte	0x3e				# predict taken
	jnz	.Ladd_proceed$x			# !is_equal(U1, U2) || in1infty || in2infty

	# We now know A = B or A = -B and neither is infinity. Compare the
	# y-coordinates via S1 and S2.
	test	$acc1, $acc1
	jz	.Ladd_double$x			# is_equal(S1, S2)

	# A = -B, so the result is infinity.
	#
	# TODO(davidben): Does .Ladd_proceed handle this case? It seems to, in
	# which case we should eliminate this special-case and simplify the
	# timing analysis.
	movq	%xmm0, $r_ptr			# restore $r_ptr
	pxor	%xmm0, %xmm0
	movdqu	%xmm0, 0x00($r_ptr)
	movdqu	%xmm0, 0x10($r_ptr)
	movdqu	%xmm0, 0x20($r_ptr)
	movdqu	%xmm0, 0x30($r_ptr)
	movdqu	%xmm0, 0x40($r_ptr)
	movdqu	%xmm0, 0x50($r_ptr)
	movdqu	%xmm0, 0x60($r_ptr)
	movdqu	%xmm0, 0x70($r_ptr)
	movdqu	%xmm0, 0x80($r_ptr)
	jmp	.Ladd_done$x

.align	32
.Ladd_double$x:
	movq	%xmm1, $a_ptr			# restore $a_ptr
	movq	%xmm0, $r_ptr			# restore $r_ptr
	add	\$`48*(18-5)`, %rsp		# difference in frame sizes
.cfi_adjust_cfa_offset	`-48*(18-5)`
	jmp	.Lpoint_double_shortcut$x
.cfi_adjust_cfa_offset	`48*(18-5)`

.align	32
.Ladd_proceed$x:
	`&load_for_sqr("$R(%rsp)")`
	lea	$Rsqr(%rsp), $r_ptr		# R^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Rsqr, R);

	`&load_for_mul("$H(%rsp)", "$in1_z(%rsp)", "$src0")`
	lea	$res_z(%rsp), $r_ptr		# Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(res_z, H, in1_z);

	`&load_for_sqr("$H(%rsp)")`
	lea	$Hsqr(%rsp), $r_ptr		# H^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Hsqr, H);

	`&load_for_mul("$res_z(%rsp)", "$in2_z(%rsp)", "$src0")`
	lea	$res_z(%rsp), $r_ptr		# Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(res_z, res_z, in2_z);

	`&load_for_mul("$Hsqr(%rsp)", "$H(%rsp)", "$src0")`
	lea	$Hcub(%rsp), $r_ptr		# H^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(Hcub, Hsqr, H);

	`&load_for_mul("$Hsqr(%rsp)", "$U1(%rsp)", "$src0")`
	lea	$U2(%rsp), $r_ptr		# U1*H^2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(U2, U1, Hsqr);

___
{
#######################################################################
# operate in 6-7-0-1-2-3 "name space" that matches multiplication output
#
$code.=<<___;
	xor	$t6, $t6
	add	$a0, $a0		# a0:a5+a0:a5
	adc	$a1, $a1
	adc	$a2, $a2
	adc	$a3, $a3
	adc	$a4, $a4
	adc	$a5, $a5
	adc	\$0, $t6

___
$code.=&reduce_once();
$code.=<<___;
	#lea	$Hsqr(%rsp), $r_ptr	# 2*U1*H^2
	#call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	lea	$Rsqr(%rsp), $b_ptr
	lea	$res_x(%rsp), $r_ptr
	call	__ecp_nistz384_sub$x		# p384_sub(res_x, Rsqr, Hsqr);
___
}
$code.=<<___;

	lea	$Hcub(%rsp), $b_ptr
	lea	$res_x(%rsp), $r_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(res_x, res_x, Hcub);

	lea	$U2(%rsp), $b_ptr
	lea	$res_y(%rsp), $r_ptr
	call	__ecp_nistz384_sub$x		# p384_sub(res_y, U2, res_x);

	`&load_for_mul("$S1(%rsp)", "$Hcub(%rsp)", "$src0")`
	lea	$S2(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S2, S1, Hcub);

	`&load_for_mul("$R(%rsp)", "$res_y(%rsp)", "$src0")`
	lea	$res_y(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(res_y, R, res_y);

	lea	$S2(%rsp), $b_ptr
	lea	$res_y(%rsp), $r_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(res_y, res_y, S2);

	movq	%xmm0, $r_ptr		# restore $r_ptr

___
$code.=&copy_conditional_all([$res_z,$in2_z,"%rsp",$in1_z,0x60,"res_z"],
			     [$res_x,$in2_x,"%rsp",$in1_x,0x00,"res_x"],
			     [$res_y,$in2_y,"%rsp",$in1_y,0x30,"res_y"]);
$code.=<<___;

.Ladd_done$x:
	lea	`$scratch+48*18+56`(%rsp), %rsi
.cfi_def_cfa	%rsi,8
	mov	-48(%rsi),%r15
.cfi_restore	%r15
	mov	-40(%rsi),%r14
.cfi_restore	%r14
	mov	-32(%rsi),%r13
.cfi_restore	%r13
	mov	-24(%rsi),%r12
.cfi_restore	%r12
	mov	-16(%rsi),%rbx
.cfi_restore	%rbx
	mov	-8(%rsi),%rbp
.cfi_restore	%rbp
	lea	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Lpoint_add${x}_epilogue:
	ret
.cfi_endproc
.size	ecp_nistz384_point_add$sfx,.-ecp_nistz384_point_add$sfx
___
}

sub gen_add_affine () {
    my $x = shift;
    my ($src0,$sfx);
    my ($U2,$S2,$H,$R,$Hsqr,$Hcub,$Rsqr,
	$res_x,$res_y,$res_z,
	$in1_x,$in1_y,$in1_z,
	$in2_x,$in2_y)=map($scratch+48*$_,(0..14));
    my $Z1sqr = $S2;

    if ($x ne "x") {
	$src0 = "%rcx";
	$sfx  = "_nohw";
    } else {
	$src0 = "%rdx";
	$sfx  = "_adx";
    }
$code.=<<___;
.globl	ecp_nistz384_point_add_affine$sfx
.type	ecp_nistz384_point_add_affine$sfx,\@function,3
.align	32
ecp_nistz384_point_add_affine$sfx:
.cfi_startproc
	_CET_ENDBR
	push	%rbp
.cfi_push	%rbp
	push	%rbx
.cfi_push	%rbx
	push	%r12
.cfi_push	%r12
	push	%r13
.cfi_push	%r13
	push	%r14
.cfi_push	%r14
	push	%r15
.cfi_push	%r15
	sub	\$`$scratch+48*15+8`, %rsp
.cfi_adjust_cfa_offset	`$scratch+48*15+8`
.Ladd_affine${x}_body:

___
$code.="\t# copy	*(P384_POINT *)\$a_ptr\n";
$code.=&copy_point($a_ptr,$in1_x,9,0x60,"%xmm5");
$code.="\t# copy	*(P384_POINT_AFFINE *)\$b_ptr\n";
$code.=&copy_point($b_org,$in2_x,6,0x00,"%xmm4");
$code.=&zero_mask("%xmm5","%xmm3");
$code.=<<___;
							# in1infty
___
$code.=&zero_mask("%xmm4","%xmm3");
$code.=<<___;
							# in2infty
	movq	$r_ptr, %xmm0			# save $r_ptr

	`&load_for_sqr("$in1_z(%rsp)")`
	lea	$Z1sqr(%rsp), $r_ptr		# Z1^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Z1sqr, in1_z);

	mov	$acc6, $src0			# harmonize sqr output and mul input
	lea	$Z1sqr(%rsp), $b_ptr
	lea	$in2_x(%rsp), $a_ptr
	lea	$U2(%rsp), $r_ptr		# U2 = X2*Z1^2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(U2, Z1sqr, in2_x);

	lea	$in1_x(%rsp), $b_ptr
	lea	$H(%rsp), $r_ptr		# H = U2 - U1
	call	__ecp_nistz384_sub_from$x	# p384_sub(H, U2, in1_x);

	`&load_for_mul("$Z1sqr(%rsp)", "$in1_z(%rsp)", "$src0")`
	lea	$S2(%rsp), $r_ptr		# S2 = Z1^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S2, Z1sqr, in1_z);

	`&load_for_mul("$H(%rsp)", "$in1_z(%rsp)", "$src0")`
	lea	$res_z(%rsp), $r_ptr		# Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(res_z, H, in1_z);

	`&load_for_mul("$S2(%rsp)", "$in2_y(%rsp)", "$src0")`
	lea	$S2(%rsp), $r_ptr		# S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S2, S2, in2_y);

	lea	$in1_y(%rsp), $b_ptr
	lea	$R(%rsp), $r_ptr		# R = S2 - S1
	call	__ecp_nistz384_sub_from$x	# p384_sub(R, S2, in1_y);

	`&load_for_sqr("$H(%rsp)")`
	lea	$Hsqr(%rsp), $r_ptr		# H^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Hsqr, H);

	`&load_for_sqr("$R(%rsp)")`
	lea	$Rsqr(%rsp), $r_ptr		# R^2
	call	__ecp_nistz384_sqr_mont$x	# p384_sqr_mont(Rsqr, R);

	`&load_for_mul("$H(%rsp)", "$Hsqr(%rsp)", "$src0")`
	lea	$Hcub(%rsp), $r_ptr		# H^3
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(Hcub, Hsqr, H);

	`&load_for_mul("$Hsqr(%rsp)", "$in1_x(%rsp)", "$src0")`
	lea	$U2(%rsp), $r_ptr		# U1*H^2
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(U2, in1_x, Hsqr);

___
{
#######################################################################
# operate in 6-7-0-1-2-3 "name space" that matches multiplication output
#
$code.=<<___;
	xor	$t6, $t6
	add	$a0, $a0		# a0:a5+a0:a5
	adc	$a1, $a1
	adc	$a2, $a2
	adc	$a3, $a3
	adc	$a4, $a4
	adc	$a5, $a5
	adc	\$0, $t6

___
$code.=&reduce_once();
$code.=<<___;
	#lea	$Hsqr(%rsp), $r_ptr	# 2*U1*H^2
	#call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	lea	$Rsqr(%rsp), $b_ptr
	lea	$res_x(%rsp), $r_ptr
	call	__ecp_nistz384_sub$x		# p384_sub(res_x, Rsqr, Hsqr);
___
}
$code.=<<___;

	lea	$Hcub(%rsp), $b_ptr
	lea	$res_x(%rsp), $r_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(res_x, res_x, Hcub);

	lea	$U2(%rsp), $b_ptr
	lea	$H(%rsp), $r_ptr
	call	__ecp_nistz384_sub$x		# p384_sub(H, U2, res_x);

	`&load_for_mul("$Hcub(%rsp)", "$in1_y(%rsp)", "$src0")`
	lea	$S2(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(S2, Hcub, in1_y);

	`&load_for_mul("$H(%rsp)", "$R(%rsp)", "$src0")`
	lea	$H(%rsp), $r_ptr
	call	__ecp_nistz384_mul_mont$x	# p384_mul_mont(H, H, R);

	lea	$S2(%rsp), $b_ptr
	lea	$res_y(%rsp), $r_ptr
	call	__ecp_nistz384_sub_from$x	# p384_sub(res_y, H, S2);

	movq	%xmm0, $r_ptr		# restore $r_ptr

___
$code.=&copy_conditional_all([$res_z,".LONE_mont","%rip",$in1_z,0x60,"res_z"],
			     [$res_x,$in2_x,"%rsp",$in1_x,0x00,"res_x"],
			     [$res_y,$in2_y,"%rsp",$in1_y,0x30,"res_y"]);
$code.=<<___;

	lea	`$scratch+48*15+56`(%rsp), %rsi
.cfi_def_cfa	%rsi,8
	mov	-48(%rsi),%r15
.cfi_restore	%r15
	mov	-40(%rsi),%r14
.cfi_restore	%r14
	mov	-32(%rsi),%r13
.cfi_restore	%r13
	mov	-24(%rsi),%r12
.cfi_restore	%r12
	mov	-16(%rsi),%rbx
.cfi_restore	%rbx
	mov	-8(%rsi),%rbp
.cfi_restore	%rbp
	lea	(%rsi),%rsp
.cfi_def_cfa_register	%rsp
.Ladd_affine${x}_epilogue:
	ret
.cfi_endproc
.size	ecp_nistz384_point_add_affine$sfx,.-ecp_nistz384_point_add_affine$sfx
___
}

&gen_helpers("q");
&gen_double("q");
&gen_add("q");
&gen_add_affine("q");

########################################################################
# AD*X magic
#
if ($addx) {
&gen_helpers("x");
&gen_double("x");
&gen_add("x");
&gen_add_affine("x");
}
}}}

# EXCEPTION_DISPOSITION handler (EXCEPTION_RECORD *rec,ULONG64 frame,
#		CONTEXT *context,DISPATCHER_CONTEXT *disp)
if ($win64) {
$rec="%rcx";
$frame="%rdx";
$context="%r8";
$disp="%r9";

$code.=<<___;
.extern	__imp_RtlVirtualUnwind

.type	short_handler,\@abi-omnipotent
.align	16
short_handler:
	push	%rsi
	push	%rdi
	push	%rbx
	push	%rbp
	push	%r12
	push	%r13
	push	%r14
	push	%r15
	pushfq
	sub	\$64,%rsp

	mov	120($context),%rax	# pull context->Rax
	mov	248($context),%rbx	# pull context->Rip

	mov	8($disp),%rsi		# disp->ImageBase
	mov	56($disp),%r11		# disp->HandlerData

	mov	0(%r11),%r10d		# HandlerData[0]
	lea	(%rsi,%r10),%r10	# end of prologue label
	cmp	%r10,%rbx		# context->Rip<end of prologue label
	jb	.Lcommon_seh_tail

	mov	152($context),%rax	# pull context->Rsp

	mov	4(%r11),%r10d		# HandlerData[1]
	lea	(%rsi,%r10),%r10	# epilogue label
	cmp	%r10,%rbx		# context->Rip>=epilogue label
	jae	.Lcommon_seh_tail

	lea	16(%rax),%rax

	mov	-8(%rax),%r12
	mov	-16(%rax),%r13
	mov	%r12,216($context)	# restore context->R12
	mov	%r13,224($context)	# restore context->R13

	jmp	.Lcommon_seh_tail
.size	short_handler,.-short_handler

.type	full_handler,\@abi-omnipotent
.align	16
full_handler:
	push	%rsi
	push	%rdi
	push	%rbx
	push	%rbp
	push	%r12
	push	%r13
	push	%r14
	push	%r15
	pushfq
	sub	\$64,%rsp

	mov	120($context),%rax	# pull context->Rax
	mov	248($context),%rbx	# pull context->Rip

	mov	8($disp),%rsi		# disp->ImageBase
	mov	56($disp),%r11		# disp->HandlerData

	mov	0(%r11),%r10d		# HandlerData[0]
	lea	(%rsi,%r10),%r10	# end of prologue label
	cmp	%r10,%rbx		# context->Rip<end of prologue label
	jb	.Lcommon_seh_tail

	mov	152($context),%rax	# pull context->Rsp

	mov	4(%r11),%r10d		# HandlerData[1]
	lea	(%rsi,%r10),%r10	# epilogue label
	cmp	%r10,%rbx		# context->Rip>=epilogue label
	jae	.Lcommon_seh_tail

	mov	8(%r11),%r10d		# HandlerData[2]
	lea	(%rax,%r10),%rax

	mov	-8(%rax),%rbp
	mov	-16(%rax),%rbx
	mov	-24(%rax),%r12
	mov	-32(%rax),%r13
	mov	-40(%rax),%r14
	mov	-48(%rax),%r15
	mov	%rbx,144($context)	# restore context->Rbx
	mov	%rbp,160($context)	# restore context->Rbp
	mov	%r12,216($context)	# restore context->R12
	mov	%r13,224($context)	# restore context->R13
	mov	%r14,232($context)	# restore context->R14
	mov	%r15,240($context)	# restore context->R15

.Lcommon_seh_tail:
	mov	8(%rax),%rdi
	mov	16(%rax),%rsi
	mov	%rax,152($context)	# restore context->Rsp
	mov	%rsi,168($context)	# restore context->Rsi
	mov	%rdi,176($context)	# restore context->Rdi

	mov	40($disp),%rdi		# disp->ContextRecord
	mov	$context,%rsi		# context
	mov	\$154,%ecx		# sizeof(CONTEXT)
	.long	0xa548f3fc		# cld; rep movsq

	mov	$disp,%rsi
	xor	%rcx,%rcx		# arg1, UNW_FLAG_NHANDLER
	mov	8(%rsi),%rdx		# arg2, disp->ImageBase
	mov	0(%rsi),%r8		# arg3, disp->ControlPc
	mov	16(%rsi),%r9		# arg4, disp->FunctionEntry
	mov	40(%rsi),%r10		# disp->ContextRecord
	lea	56(%rsi),%r11		# &disp->HandlerData
	lea	24(%rsi),%r12		# &disp->EstablisherFrame
	mov	%r10,32(%rsp)		# arg5
	mov	%r11,40(%rsp)		# arg6
	mov	%r12,48(%rsp)		# arg7
	mov	%rcx,56(%rsp)		# arg8, (NULL)
	call	*__imp_RtlVirtualUnwind(%rip)

	mov	\$1,%eax		# ExceptionContinueSearch
	add	\$64,%rsp
	popfq
	pop	%r15
	pop	%r14
	pop	%r13
	pop	%r12
	pop	%rbp
	pop	%rbx
	pop	%rdi
	pop	%rsi
	ret
.size	full_handler,.-full_handler

.section	.pdata
.align	4
	.rva	.LSEH_begin_ecp_nistz384_neg
	.rva	.LSEH_end_ecp_nistz384_neg
	.rva	.LSEH_info_ecp_nistz384_neg

	.rva	.LSEH_begin_ecp_nistz384_mul_mont_nohw
	.rva	.LSEH_end_ecp_nistz384_mul_mont_nohw
	.rva	.LSEH_info_ecp_nistz384_mul_mont_nohw

	.rva	.LSEH_begin_ecp_nistz384_sqr_mont_nohw
	.rva	.LSEH_end_ecp_nistz384_sqr_mont_nohw
	.rva	.LSEH_info_ecp_nistz384_sqr_mont_nohw
___
$code.=<<___	if ($addx);
	.rva	.LSEH_begin_ecp_nistz384_mul_mont_adx
	.rva	.LSEH_end_ecp_nistz384_mul_mont_adx
	.rva	.LSEH_info_ecp_nistz384_mul_mont_adx

	.rva	.LSEH_begin_ecp_nistz384_sqr_mont_adx
	.rva	.LSEH_end_ecp_nistz384_sqr_mont_adx
	.rva	.LSEH_info_ecp_nistz384_sqr_mont_adx
___
$code.=<<___;
	.rva	.LSEH_begin_ecp_nistz384_select_w5_nohw
	.rva	.LSEH_end_ecp_nistz384_select_w5_nohw
	.rva	.LSEH_info_ecp_nistz384_select_wX_nohw

	.rva	.LSEH_begin_ecp_nistz384_select_affine_nohw
	.rva	.LSEH_end_ecp_nistz384_select_affine_nohw
	.rva	.LSEH_info_ecp_nistz384_select_wX_nohw
___
$code.=<<___	if ($avx>1);
	.rva	.LSEH_begin_ecp_nistz384_select_w5_avx2
	.rva	.LSEH_end_ecp_nistz384_select_w5_avx2
	.rva	.LSEH_info_ecp_nistz384_select_wX_avx2

	.rva	.LSEH_begin_ecp_nistz384_select_affine_avx2
	.rva	.LSEH_end_ecp_nistz384_select_affine_avx2
	.rva	.LSEH_info_ecp_nistz384_select_wX_avx2
___
$code.=<<___;
	.rva	.LSEH_begin_ecp_nistz384_point_double_nohw
	.rva	.LSEH_end_ecp_nistz384_point_double_nohw
	.rva	.LSEH_info_ecp_nistz384_point_double_nohw

	.rva	.LSEH_begin_ecp_nistz384_point_add_nohw
	.rva	.LSEH_end_ecp_nistz384_point_add_nohw
	.rva	.LSEH_info_ecp_nistz384_point_add_nohw

	.rva	.LSEH_begin_ecp_nistz384_point_add_affine_nohw
	.rva	.LSEH_end_ecp_nistz384_point_add_affine_nohw
	.rva	.LSEH_info_ecp_nistz384_point_add_affine_nohw
___
$code.=<<___ if ($addx);
	.rva	.LSEH_begin_ecp_nistz384_point_double_adx
	.rva	.LSEH_end_ecp_nistz384_point_double_adx
	.rva	.LSEH_info_ecp_nistz384_point_double_adx

	.rva	.LSEH_begin_ecp_nistz384_point_add_adx
	.rva	.LSEH_end_ecp_nistz384_point_add_adx
	.rva	.LSEH_info_ecp_nistz384_point_add_adx

	.rva	.LSEH_begin_ecp_nistz384_point_add_affine_adx
	.rva	.LSEH_end_ecp_nistz384_point_add_affine_adx
	.rva	.LSEH_info_ecp_nistz384_point_add_affine_adx
___
$code.=<<___;

.section	.xdata
.align	8
.LSEH_info_ecp_nistz384_neg:
	.byte	9,0,0,0
	.rva	short_handler
	.rva	.Lneg_body,.Lneg_epilogue		# HandlerData[]
.LSEH_info_ecp_nistz384_mul_mont_nohw:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lmulq_body,.Lmulq_epilogue		# HandlerData[]
	.long	48+8+48,0
.LSEH_info_ecp_nistz384_sqr_mont_nohw:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lsqrq_body,.Lsqrq_epilogue		# HandlerData[]
	.long	96+8+48,0
___
$code.=<<___ if ($addx);
.LSEH_info_ecp_nistz384_mul_mont_adx:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lmulx_body,.Lmulx_epilogue		# HandlerData[]
	.long	48+8+48,0
.LSEH_info_ecp_nistz384_sqr_mont_adx:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lsqrx_body,.Lsqrx_epilogue		# HandlerData[]
	.long	96+8+48,0
___
$code.=<<___;
.LSEH_info_ecp_nistz384_select_wX_nohw:
	.byte	0x01,0x33,0x16,0x00
	.byte	0x33,0xf8,0x09,0x00	#movaps 0x90(rsp),xmm15
	.byte	0x2e,0xe8,0x08,0x00	#movaps 0x80(rsp),xmm14
	.byte	0x29,0xd8,0x07,0x00	#movaps 0x70(rsp),xmm13
	.byte	0x24,0xc8,0x06,0x00	#movaps 0x60(rsp),xmm12
	.byte	0x1f,0xb8,0x05,0x00	#movaps 0x50(rsp),xmm11
	.byte	0x1a,0xa8,0x04,0x00	#movaps 0x40(rsp),xmm10
	.byte	0x15,0x98,0x03,0x00	#movaps 0x30(rsp),xmm9
	.byte	0x10,0x88,0x02,0x00	#movaps 0x20(rsp),xmm8
	.byte	0x0c,0x78,0x01,0x00	#movaps 0x10(rsp),xmm7
	.byte	0x08,0x68,0x00,0x00	#movaps 0x00(rsp),xmm6
	.byte	0x04,0x01,0x15,0x00	#sub	rsp,0xa8
	.align	8
___
$code.=<<___	if ($avx>1);
.LSEH_info_ecp_nistz384_select_wX_avx2:
	.byte	0x01,0x36,0x17,0x0b
	.byte	0x36,0xf8,0x09,0x00	# vmovaps 0x90(rsp),xmm15
	.byte	0x31,0xe8,0x08,0x00	# vmovaps 0x80(rsp),xmm14
	.byte	0x2c,0xd8,0x07,0x00	# vmovaps 0x70(rsp),xmm13
	.byte	0x27,0xc8,0x06,0x00	# vmovaps 0x60(rsp),xmm12
	.byte	0x22,0xb8,0x05,0x00	# vmovaps 0x50(rsp),xmm11
	.byte	0x1d,0xa8,0x04,0x00	# vmovaps 0x40(rsp),xmm10
	.byte	0x18,0x98,0x03,0x00	# vmovaps 0x30(rsp),xmm9
	.byte	0x13,0x88,0x02,0x00	# vmovaps 0x20(rsp),xmm8
	.byte	0x0e,0x78,0x01,0x00	# vmovaps 0x10(rsp),xmm7
	.byte	0x09,0x68,0x00,0x00	# vmovaps 0x00(rsp),xmm6
	.byte	0x04,0x01,0x15,0x00	# sub	  rsp,0xa8
	.byte	0x00,0xb3,0x00,0x00	# set_frame r11
	.align	8
___
$code.=<<___;
.LSEH_info_ecp_nistz384_point_double_nohw:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lpoint_doubleq_body,.Lpoint_doubleq_epilogue	# HandlerData[]
	.long	96+48*5+56,0
.LSEH_info_ecp_nistz384_point_add_nohw:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lpoint_addq_body,.Lpoint_addq_epilogue		# HandlerData[]
	.long	96+48*18+56,0
.LSEH_info_ecp_nistz384_point_add_affine_nohw:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Ladd_affineq_body,.Ladd_affineq_epilogue	# HandlerData[]
	.long	96+48*15+56,0
___
$code.=<<___ if ($addx);
.align	8
.LSEH_info_ecp_nistz384_point_double_adx:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lpoint_doublex_body,.Lpoint_doublex_epilogue	# HandlerData[]
	.long	96+48*5+56,0
.LSEH_info_ecp_nistz384_point_add_adx:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Lpoint_addx_body,.Lpoint_addx_epilogue		# HandlerData[]
	.long	96+48*18+56,0
.LSEH_info_ecp_nistz384_point_add_affine_adx:
	.byte	9,0,0,0
	.rva	full_handler
	.rva	.Ladd_affinex_body,.Ladd_affinex_epilogue	# HandlerData[]
	.long	96+48*15+56,0
___
}

$code =~ s/\`([^\`]*)\`/eval $1/gem;
print $code;
close STDOUT or die "error closing STDOUT: $!";
