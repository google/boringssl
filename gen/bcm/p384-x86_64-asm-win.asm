; This file is generated from a similarly-named Perl script in the BoringSSL
; source tree. Do not edit by hand.

%ifidn __OUTPUT_FORMAT__, win64
default	rel
%define XMMWORD
%define YMMWORD
%define ZMMWORD
%define _CET_ENDBR

%ifdef BORINGSSL_PREFIX
%include "boringssl_prefix_symbols_internal_x86_64_win_asm.inc"
%endif
section	.text code align=64


; The polynomial
section	.rdata rdata align=8
ALIGN	64
p384_constants:
$L$poly:
	DQ	0x00000000ffffffff,0xffffffff00000000,0xfffffffffffffffe,0xffffffffffffffff
	DQ	0xffffffffffffffff,0xffffffffffffffff

ALIGN	32
$L$One:
	DD	1,1,1,1,1,1,1,1
$L$Two:
	DD	2,2,2,2,2,2,2,2
$L$ONE_mont:
	DQ	0xffffffff00000001,0x00000000ffffffff,0x0000000000000001,0x0000000000000000
	DQ	0x0000000000000000,0x0000000000000000
section	.text code align=64


; ###############################################################################
; void ecp_nistz384_neg(uint64_t res[6], uint64_t a[6]);
global	ecp_nistz384_neg

ALIGN	32
ecp_nistz384_neg:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_neg:
	mov	rdi,rcx
	mov	rsi,rdx



_CET_ENDBR
	push	r12

	push	r13

$L$neg_body:

; The result is P-a, masked to zero for a = 0.
	mov	rax,QWORD[rsi]
	or	rax,QWORD[8+rsi]
	or	rax,QWORD[16+rsi]
	or	rax,QWORD[24+rsi]
	or	rax,QWORD[32+rsi]
	or	rax,QWORD[40+rsi]
	neg	rax
	sbb	rax,rax  ; -1 if a is non-zero, 0 otherwise

	mov	r8,QWORD[(($L$poly+0))]
	sub	r8,QWORD[rsi]
	mov	r9,QWORD[(($L$poly+8))]
	sbb	r9,QWORD[8+rsi]
	mov	r10,QWORD[(($L$poly+16))]
	sbb	r10,QWORD[16+rsi]
	mov	r11,-1
	sbb	r11,QWORD[24+rsi]
	mov	r12,-1
	sbb	r12,QWORD[32+rsi]
	mov	r13,-1
	sbb	r13,QWORD[40+rsi]

	and	r8,rax
	and	r9,rax
	and	r10,rax
	and	r11,rax
	and	r12,rax
	and	r13,rax

	mov	QWORD[rdi],r8
	mov	QWORD[8+rdi],r9
	mov	QWORD[16+rdi],r10
	mov	QWORD[24+rdi],r11
	mov	QWORD[32+rdi],r12
	mov	QWORD[40+rdi],r13

	mov	r13,QWORD[rsp]

	mov	r12,QWORD[8+rsp]

	lea	rsp,[16+rsp]

$L$neg_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_neg:
; ###############################################################################
; void ecp_nistz384_mul_mont(
; uint64_t res[6],
; uint64_t a[6],
; uint64_t b[6]);

global	ecp_nistz384_mul_mont_nohw

ALIGN	32
ecp_nistz384_mul_mont_nohw:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_mul_mont_nohw:
	mov	rdi,rcx
	mov	rsi,rdx
	mov	rdx,r8



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,48+8

$L$mulq_body:
	mov	rbp,rdx
	mov	rcx,QWORD[rbp]

	call	__ecp_nistz384_mul_montq

	lea	rsi,[104+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$mulq_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_mul_mont_nohw:


ALIGN	32
__ecp_nistz384_mul_montq:

; #######################################################################
; Multiply by b[0]
	mov	rax,rcx
	mul	QWORD[rsi]
	mov	r15,rax
	mov	r8,rdx
	mov	rax,rcx
	mul	QWORD[8+rsi]
	add	r8,rax
	adc	rdx,0
	mov	r9,rdx
	mov	rax,rcx
	mul	QWORD[16+rsi]
	add	r9,rax
	adc	rdx,0
	mov	r10,rdx
	mov	rax,rcx
	mul	QWORD[24+rsi]
	add	r10,rax
	adc	rdx,0
	mov	r11,rdx
	mov	rax,rcx
	mul	QWORD[32+rsi]
	add	r11,rax
	adc	rdx,0
	mov	r12,rdx
	mov	rax,rcx
	mul	QWORD[40+rsi]
	add	r12,rax
	adc	rdx,0
	mov	r14,rdx
	xor	r13,r13
; #######################################################################
; Reduction step 0
	mov	rax,r15
	shl	rax,32  ; L
	mov	rcx,r15
	shr	rcx,32
	add	ecx,r15d  ; H, carry is c
	lea	r15,[rax*1+r15]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r15  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r8,rax
	sbb	r9,rcx
	sbb	r10,rdx
	setc	r13b
	mov	QWORD[((8+0))+rsp],r15  ; save the digit for the final addition
	xor	r15,r15
; #######################################################################
; Multiply by b[1]
	mov	rcx,QWORD[8+rbp]
	xor	ebx,ebx
	mov	rax,rcx
	mul	QWORD[rsi]
	add	rax,rbx
	adc	rdx,0
	add	r8,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[8+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r9,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[16+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r10,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[24+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r11,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[32+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r12,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[40+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r14,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	r15,rbx
; #######################################################################
; Reduction step 1
	mov	rax,r8
	shl	rax,32  ; L
	mov	rcx,r8
	shr	rcx,32
	add	ecx,r8d  ; H, carry is c
	lea	r8,[rax*1+r8]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r8  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r9,rax
	sbb	r10,rcx
	sbb	r11,rdx
	setc	r13b
	mov	QWORD[((8+8))+rsp],r8  ; save the digit for the final addition
	xor	r8,r8
; #######################################################################
; Multiply by b[2]
	mov	rcx,QWORD[16+rbp]
	xor	ebx,ebx
	mov	rax,rcx
	mul	QWORD[rsi]
	add	rax,rbx
	adc	rdx,0
	add	r9,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[8+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r10,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[16+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r11,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[24+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r12,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[32+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r14,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[40+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r15,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	r8,rbx
; #######################################################################
; Reduction step 2
	mov	rax,r9
	shl	rax,32  ; L
	mov	rcx,r9
	shr	rcx,32
	add	ecx,r9d  ; H, carry is c
	lea	r9,[rax*1+r9]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r9  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r10,rax
	sbb	r11,rcx
	sbb	r12,rdx
	setc	r13b
	mov	QWORD[((8+16))+rsp],r9  ; save the digit for the final addition
	xor	r9,r9
; #######################################################################
; Multiply by b[3]
	mov	rcx,QWORD[24+rbp]
	xor	ebx,ebx
	mov	rax,rcx
	mul	QWORD[rsi]
	add	rax,rbx
	adc	rdx,0
	add	r10,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[8+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r11,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[16+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r12,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[24+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r14,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[32+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r15,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[40+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r8,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	r9,rbx
; #######################################################################
; Reduction step 3
	mov	rax,r10
	shl	rax,32  ; L
	mov	rcx,r10
	shr	rcx,32
	add	ecx,r10d  ; H, carry is c
	lea	r10,[rax*1+r10]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r10  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r11,rax
	sbb	r12,rcx
	sbb	r14,rdx
	setc	r13b
	mov	QWORD[((8+24))+rsp],r10  ; save the digit for the final addition
	xor	r10,r10
; #######################################################################
; Multiply by b[4]
	mov	rcx,QWORD[32+rbp]
	xor	ebx,ebx
	mov	rax,rcx
	mul	QWORD[rsi]
	add	rax,rbx
	adc	rdx,0
	add	r11,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[8+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r12,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[16+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r14,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[24+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r15,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[32+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r8,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[40+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r9,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	r10,rbx
; #######################################################################
; Reduction step 4
	mov	rax,r11
	shl	rax,32  ; L
	mov	rcx,r11
	shr	rcx,32
	add	ecx,r11d  ; H, carry is c
	lea	r11,[rax*1+r11]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r11  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r12,rax
	sbb	r14,rcx
	sbb	r15,rdx
	setc	r13b
	mov	QWORD[((8+32))+rsp],r11  ; save the digit for the final addition
	xor	r11,r11
; #######################################################################
; Multiply by b[5]
	mov	rcx,QWORD[40+rbp]
	xor	ebx,ebx
	mov	rax,rcx
	mul	QWORD[rsi]
	add	rax,rbx
	adc	rdx,0
	add	r12,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[8+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r14,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[16+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r15,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[24+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r8,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[32+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r9,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	rax,rcx
	mul	QWORD[40+rsi]
	add	rax,rbx
	adc	rdx,0
	add	r10,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	r11,rbx
; #######################################################################
; Reduction step 5
	mov	rax,r12
	shl	rax,32  ; L
	mov	rcx,r12
	shr	rcx,32
	add	ecx,r12d  ; H, carry is c
	lea	r12,[rax*1+r12]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r12  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r14,rax
	sbb	r15,rcx
	sbb	r8,rdx
	setc	r13b
	mov	QWORD[((8+40))+rsp],r12  ; save the digit for the final addition
; #######################################################################
; Apply the deferred borrow and add the digits times 2^384
	sbb	r9,0
	sbb	r10,0
	sbb	r11,0
	sbb	r12,r12
	add	r14,QWORD[((8+0))+rsp]
	adc	r15,QWORD[((8+8))+rsp]
	adc	r8,QWORD[((8+16))+rsp]
	adc	r9,QWORD[((8+24))+rsp]
	adc	r10,QWORD[((8+32))+rsp]
	adc	r11,QWORD[((8+40))+rsp]
	adc	r12,0

; #######################################################################
; Branch-less conditional subtraction of P
	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret


; ###############################################################################
; void ecp_nistz384_sqr_mont(
; uint64_t res[6],
; uint64_t a[6]);

global	ecp_nistz384_sqr_mont_nohw

ALIGN	32
ecp_nistz384_sqr_mont_nohw:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_sqr_mont_nohw:
	mov	rdi,rcx
	mov	rsi,rdx



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,96+8

$L$sqrq_body:
	mov	r14,QWORD[rsi]
	mov	r15,QWORD[8+rsi]
	mov	r8,QWORD[16+rsi]
	mov	r9,QWORD[24+rsi]
	mov	r10,QWORD[32+rsi]
	mov	r11,QWORD[40+rsi]

	call	__ecp_nistz384_sqr_montq

	lea	rsi,[152+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$sqrq_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_sqr_mont_nohw:


ALIGN	32
__ecp_nistz384_sqr_montq:

	mov	rax,r14
	mul	r15  ; a[0]*a[1]
	mov	QWORD[16+rsp],rax
	mov	rcx,rdx
	mov	rax,r14
	mul	r8  ; a[0]*a[2]
	add	rcx,rax
	adc	rdx,0
	mov	r12,rdx
	mov	rax,r14
	mul	r9  ; a[0]*a[3]
	add	r12,rax
	adc	rdx,0
	mov	r13,rdx
	mov	rax,r14
	mul	r10  ; a[0]*a[4]
	add	r13,rax
	adc	rdx,0
	mov	rsi,rdx
	mov	rax,r14
	mul	r11  ; a[0]*a[5]
	add	rsi,rax
	adc	rdx,0
	mov	rbx,rdx
	mov	QWORD[24+rsp],rcx
	mov	rax,r15
	mul	r8  ; a[1]*a[2]
	add	r12,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r15
	mul	r9  ; a[1]*a[3]
	add	rax,rcx
	adc	rdx,0
	add	r13,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r15
	mul	r10  ; a[1]*a[4]
	add	rax,rcx
	adc	rdx,0
	add	rsi,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r15
	mul	r11  ; a[1]*a[5]
	add	rax,rcx
	adc	rdx,0
	add	rbx,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	QWORD[32+rsp],r12
	mov	QWORD[40+rsp],r13
	mov	r12,rcx
	mov	rax,r8
	mul	r9  ; a[2]*a[3]
	add	rsi,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r8
	mul	r10  ; a[2]*a[4]
	add	rax,rcx
	adc	rdx,0
	add	rbx,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r8
	mul	r11  ; a[2]*a[5]
	add	rax,rcx
	adc	rdx,0
	add	r12,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	QWORD[48+rsp],rsi
	mov	QWORD[56+rsp],rbx
	mov	rsi,rcx
	mov	rax,r9
	mul	r10  ; a[3]*a[4]
	add	r12,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r9
	mul	r11  ; a[3]*a[5]
	add	rax,rcx
	adc	rdx,0
	add	rsi,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	QWORD[64+rsp],r12
	mov	QWORD[72+rsp],rsi
	mov	r12,rcx
	mov	rax,r10
	mul	r11  ; a[4]*a[5]
	add	r12,rax
	adc	rdx,0
	mov	rcx,rdx
	mov	QWORD[80+rsp],r12
	mov	QWORD[88+rsp],rcx
	mov	rax,QWORD[16+rsp]
	add	rax,rax
	mov	QWORD[16+rsp],rax
	mov	rax,QWORD[24+rsp]
	adc	rax,rax
	mov	QWORD[24+rsp],rax
	mov	rax,QWORD[32+rsp]
	adc	rax,rax
	mov	QWORD[32+rsp],rax
	mov	rax,QWORD[40+rsp]
	adc	rax,rax
	mov	QWORD[40+rsp],rax
	mov	rax,QWORD[48+rsp]
	adc	rax,rax
	mov	QWORD[48+rsp],rax
	mov	rax,QWORD[56+rsp]
	adc	rax,rax
	mov	QWORD[56+rsp],rax
	mov	rax,QWORD[64+rsp]
	adc	rax,rax
	mov	QWORD[64+rsp],rax
	mov	rax,QWORD[72+rsp]
	adc	rax,rax
	mov	QWORD[72+rsp],rax
	mov	rax,QWORD[80+rsp]
	adc	rax,rax
	mov	QWORD[80+rsp],rax
	mov	rax,QWORD[88+rsp]
	adc	rax,rax
	mov	QWORD[88+rsp],rax
	mov	eax,0
	adc	rax,0
	mov	QWORD[96+rsp],rax

	mov	rax,r14
	mul	rax  ; a[0]*a[0]
	mov	QWORD[8+rsp],rax
	mov	rcx,rdx
	mov	rax,r15
	mul	rax  ; a[1]*a[1]
	add	QWORD[16+rsp],rcx
	adc	QWORD[24+rsp],rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r8
	mul	rax  ; a[2]*a[2]
	add	QWORD[32+rsp],rcx
	adc	QWORD[40+rsp],rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r9
	mul	rax  ; a[3]*a[3]
	add	QWORD[48+rsp],rcx
	adc	QWORD[56+rsp],rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r10
	mul	rax  ; a[4]*a[4]
	add	QWORD[64+rsp],rcx
	adc	QWORD[72+rsp],rax
	adc	rdx,0
	mov	rcx,rdx
	mov	rax,r11
	mul	rax  ; a[5]*a[5]
	add	QWORD[80+rsp],rcx
	adc	QWORD[88+rsp],rax
	adc	rdx,0
	mov	rcx,rdx
	add	QWORD[96+rsp],rcx
; #########################################
; Now the reduction
	mov	r14,QWORD[8+rsp]
	mov	r15,QWORD[16+rsp]
	mov	r8,QWORD[24+rsp]
	mov	r9,QWORD[32+rsp]
	mov	r10,QWORD[40+rsp]
	mov	r11,QWORD[48+rsp]
	mov	r12,QWORD[56+rsp]
	mov	r13,QWORD[64+rsp]
	mov	rsi,QWORD[72+rsp]
	xor	ebx,ebx
; #########################################
; Reduction step 0
	mov	rax,r14
	shl	rax,32  ; L
	mov	rcx,r14
	shr	rcx,32
	add	ecx,r14d  ; H, carry is c
	lea	r14,[rax*1+r14]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r14  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r15,rax
	sbb	r8,rcx
	sbb	r9,rdx
	setc	bl
; #########################################
; Reduction step 1
	mov	rax,r15
	shl	rax,32  ; L
	mov	rcx,r15
	shr	rcx,32
	add	ecx,r15d  ; H, carry is c
	lea	r15,[rax*1+r15]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r15  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r8,rax
	sbb	r9,rcx
	sbb	r10,rdx
	setc	bl
; #########################################
; Reduction step 2
	mov	rax,r8
	shl	rax,32  ; L
	mov	rcx,r8
	shr	rcx,32
	add	ecx,r8d  ; H, carry is c
	lea	r8,[rax*1+r8]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r8  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r9,rax
	sbb	r10,rcx
	sbb	r11,rdx
	setc	bl
; #########################################
; Reduction step 3
	mov	rax,r9
	shl	rax,32  ; L
	mov	rcx,r9
	shr	rcx,32
	add	ecx,r9d  ; H, carry is c
	lea	r9,[rax*1+r9]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r9  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r10,rax
	sbb	r11,rcx
	sbb	r12,rdx
	setc	bl
; #########################################
; Reduction step 4
	mov	rax,r10
	shl	rax,32  ; L
	mov	rcx,r10
	shr	rcx,32
	add	ecx,r10d  ; H, carry is c
	lea	r10,[rax*1+r10]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r10  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r11,rax
	sbb	r12,rcx
	sbb	r13,rdx
	setc	bl
; #########################################
; Reduction step 5
	mov	rax,r11
	shl	rax,32  ; L
	mov	rcx,r11
	shr	rcx,32
	add	ecx,r11d  ; H, carry is c
	lea	r11,[rax*1+r11]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r11  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r12,rax
	sbb	r13,rcx
	sbb	rsi,rdx
	setc	bl
; #########################################
; Add the digits times 2^384
	mov	rax,QWORD[80+rsp]
	sbb	rax,0
	mov	rcx,QWORD[88+rsp]
	sbb	rcx,0
	mov	rdx,QWORD[96+rsp]
	sbb	rdx,0
	sbb	rbx,rbx
	add	r14,r12
	adc	r15,r13
	adc	r8,rsi
	adc	r9,rax
	adc	r10,rcx
	adc	r11,rdx
	adc	rbx,0
	mov	r12,rbx

; #########################################
; Branch-less conditional subtraction of P
	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret


; ###############################################################################
; void ecp_nistz384_mul_mont(
; uint64_t res[6],
; uint64_t a[6],
; uint64_t b[6]);

global	ecp_nistz384_mul_mont_adx

ALIGN	32
ecp_nistz384_mul_mont_adx:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_mul_mont_adx:
	mov	rdi,rcx
	mov	rsi,rdx
	mov	rdx,r8



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,48+8

$L$mulx_body:
	mov	rbp,rdx
	mov	rdx,QWORD[rbp]

	call	__ecp_nistz384_mul_montx

	lea	rsi,[104+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$mulx_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_mul_mont_adx:


ALIGN	32
__ecp_nistz384_mul_montx:

; #######################################################################
; Multiply by b[0]
	mulx	r8,r15,QWORD[rsi]
	mulx	r9,rax,QWORD[8+rsi]
	add	r8,rax
	mulx	r10,rax,QWORD[16+rsi]
	adc	r9,rax
	mulx	r11,rax,QWORD[24+rsi]
	adc	r10,rax
	mulx	r12,rax,QWORD[32+rsi]
	adc	r11,rax
	mulx	r14,rax,QWORD[40+rsi]
	adc	r12,rax
	adc	r14,0
	xor	r13,r13
; #######################################################################
; Reduction step 0
	mov	rax,r15
	shl	rax,32  ; L
	rorx	rcx,r15,32
	add	ecx,r15d  ; H, carry is c
	lea	r15,[rax*1+r15]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r15  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r8,rax
	sbb	r9,rcx
	sbb	r10,rdx
	setc	r13b
	mov	QWORD[((8+0))+rsp],r15  ; save the digit for the final addition
	xor	r15,r15
; #######################################################################
; Multiply by b[1]
	mov	rdx,QWORD[8+rbp]
	xor	ebx,ebx
	mulx	rcx,rax,QWORD[rsi]
	adcx	r8,rax
	adox	r9,rcx
	mulx	rcx,rax,QWORD[8+rsi]
	adcx	r9,rax
	adox	r10,rcx
	mulx	rcx,rax,QWORD[16+rsi]
	adcx	r10,rax
	adox	r11,rcx
	mulx	rcx,rax,QWORD[24+rsi]
	adcx	r11,rax
	adox	r12,rcx
	mulx	rcx,rax,QWORD[32+rsi]
	adcx	r12,rax
	adox	r14,rcx
	mulx	rcx,rax,QWORD[40+rsi]
	adcx	r14,rax
	adox	r15,rcx
	adcx	r15,rbx
; #######################################################################
; Reduction step 1
	mov	rax,r8
	shl	rax,32  ; L
	rorx	rcx,r8,32
	add	ecx,r8d  ; H, carry is c
	lea	r8,[rax*1+r8]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r8  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r9,rax
	sbb	r10,rcx
	sbb	r11,rdx
	setc	r13b
	mov	QWORD[((8+8))+rsp],r8  ; save the digit for the final addition
	xor	r8,r8
; #######################################################################
; Multiply by b[2]
	mov	rdx,QWORD[16+rbp]
	xor	ebx,ebx
	mulx	rcx,rax,QWORD[rsi]
	adcx	r9,rax
	adox	r10,rcx
	mulx	rcx,rax,QWORD[8+rsi]
	adcx	r10,rax
	adox	r11,rcx
	mulx	rcx,rax,QWORD[16+rsi]
	adcx	r11,rax
	adox	r12,rcx
	mulx	rcx,rax,QWORD[24+rsi]
	adcx	r12,rax
	adox	r14,rcx
	mulx	rcx,rax,QWORD[32+rsi]
	adcx	r14,rax
	adox	r15,rcx
	mulx	rcx,rax,QWORD[40+rsi]
	adcx	r15,rax
	adox	r8,rcx
	adcx	r8,rbx
; #######################################################################
; Reduction step 2
	mov	rax,r9
	shl	rax,32  ; L
	rorx	rcx,r9,32
	add	ecx,r9d  ; H, carry is c
	lea	r9,[rax*1+r9]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r9  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r10,rax
	sbb	r11,rcx
	sbb	r12,rdx
	setc	r13b
	mov	QWORD[((8+16))+rsp],r9  ; save the digit for the final addition
	xor	r9,r9
; #######################################################################
; Multiply by b[3]
	mov	rdx,QWORD[24+rbp]
	xor	ebx,ebx
	mulx	rcx,rax,QWORD[rsi]
	adcx	r10,rax
	adox	r11,rcx
	mulx	rcx,rax,QWORD[8+rsi]
	adcx	r11,rax
	adox	r12,rcx
	mulx	rcx,rax,QWORD[16+rsi]
	adcx	r12,rax
	adox	r14,rcx
	mulx	rcx,rax,QWORD[24+rsi]
	adcx	r14,rax
	adox	r15,rcx
	mulx	rcx,rax,QWORD[32+rsi]
	adcx	r15,rax
	adox	r8,rcx
	mulx	rcx,rax,QWORD[40+rsi]
	adcx	r8,rax
	adox	r9,rcx
	adcx	r9,rbx
; #######################################################################
; Reduction step 3
	mov	rax,r10
	shl	rax,32  ; L
	rorx	rcx,r10,32
	add	ecx,r10d  ; H, carry is c
	lea	r10,[rax*1+r10]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r10  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r11,rax
	sbb	r12,rcx
	sbb	r14,rdx
	setc	r13b
	mov	QWORD[((8+24))+rsp],r10  ; save the digit for the final addition
	xor	r10,r10
; #######################################################################
; Multiply by b[4]
	mov	rdx,QWORD[32+rbp]
	xor	ebx,ebx
	mulx	rcx,rax,QWORD[rsi]
	adcx	r11,rax
	adox	r12,rcx
	mulx	rcx,rax,QWORD[8+rsi]
	adcx	r12,rax
	adox	r14,rcx
	mulx	rcx,rax,QWORD[16+rsi]
	adcx	r14,rax
	adox	r15,rcx
	mulx	rcx,rax,QWORD[24+rsi]
	adcx	r15,rax
	adox	r8,rcx
	mulx	rcx,rax,QWORD[32+rsi]
	adcx	r8,rax
	adox	r9,rcx
	mulx	rcx,rax,QWORD[40+rsi]
	adcx	r9,rax
	adox	r10,rcx
	adcx	r10,rbx
; #######################################################################
; Reduction step 4
	mov	rax,r11
	shl	rax,32  ; L
	rorx	rcx,r11,32
	add	ecx,r11d  ; H, carry is c
	lea	r11,[rax*1+r11]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r11  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r12,rax
	sbb	r14,rcx
	sbb	r15,rdx
	setc	r13b
	mov	QWORD[((8+32))+rsp],r11  ; save the digit for the final addition
	xor	r11,r11
; #######################################################################
; Multiply by b[5]
	mov	rdx,QWORD[40+rbp]
	xor	ebx,ebx
	mulx	rcx,rax,QWORD[rsi]
	adcx	r12,rax
	adox	r14,rcx
	mulx	rcx,rax,QWORD[8+rsi]
	adcx	r14,rax
	adox	r15,rcx
	mulx	rcx,rax,QWORD[16+rsi]
	adcx	r15,rax
	adox	r8,rcx
	mulx	rcx,rax,QWORD[24+rsi]
	adcx	r8,rax
	adox	r9,rcx
	mulx	rcx,rax,QWORD[32+rsi]
	adcx	r9,rax
	adox	r10,rcx
	mulx	rcx,rax,QWORD[40+rsi]
	adcx	r10,rax
	adox	r11,rcx
	adcx	r11,rbx
; #######################################################################
; Reduction step 5
	mov	rax,r12
	shl	rax,32  ; L
	rorx	rcx,r12,32
	add	ecx,r12d  ; H, carry is c
	lea	r12,[rax*1+r12]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r12  ; m+H
	adc	rdx,r13  ; carry and deferred borrow, at most 2
	sub	r14,rax
	sbb	r15,rcx
	sbb	r8,rdx
	setc	r13b
	mov	QWORD[((8+40))+rsp],r12  ; save the digit for the final addition
; #######################################################################
; Apply the deferred borrow and add the digits times 2^384
	sbb	r9,0
	sbb	r10,0
	sbb	r11,0
	sbb	r12,r12
	add	r14,QWORD[((8+0))+rsp]
	adc	r15,QWORD[((8+8))+rsp]
	adc	r8,QWORD[((8+16))+rsp]
	adc	r9,QWORD[((8+24))+rsp]
	adc	r10,QWORD[((8+32))+rsp]
	adc	r11,QWORD[((8+40))+rsp]
	adc	r12,0

; #######################################################################
; Branch-less conditional subtraction of P
	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret


; ###############################################################################
; void ecp_nistz384_sqr_mont(
; uint64_t res[6],
; uint64_t a[6]);

global	ecp_nistz384_sqr_mont_adx

ALIGN	32
ecp_nistz384_sqr_mont_adx:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_sqr_mont_adx:
	mov	rdi,rcx
	mov	rsi,rdx



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,96+8

$L$sqrx_body:
	mov	r14,QWORD[rsi]
	mov	r15,QWORD[8+rsi]
	mov	r8,QWORD[16+rsi]
	mov	r9,QWORD[24+rsi]
	mov	r10,QWORD[32+rsi]
	mov	r11,QWORD[40+rsi]

	call	__ecp_nistz384_sqr_montx

	lea	rsi,[152+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$sqrx_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_sqr_mont_adx:


ALIGN	32
__ecp_nistz384_sqr_montx:

	mov	rdx,r14
	mulx	rcx,rax,r15  ; a[0]*a[1]
	mov	QWORD[16+rsp],rax
	mulx	r12,rax,r8  ; a[0]*a[2]
	add	rcx,rax
	mulx	r13,rax,r9  ; a[0]*a[3]
	adc	r12,rax
	mulx	rsi,rax,r10  ; a[0]*a[4]
	adc	r13,rax
	mulx	rbx,rax,r11  ; a[0]*a[5]
	adc	rsi,rax
	adc	rbx,0
	mov	QWORD[24+rsp],rcx
	mov	rdx,r15
	xor	eax,eax
	mulx	rcx,rax,r8  ; a[1]*a[2]
	adcx	r12,rax
	adox	r13,rcx
	mulx	rcx,rax,r9  ; a[1]*a[3]
	adcx	r13,rax
	adox	rsi,rcx
	mulx	rcx,rax,r10  ; a[1]*a[4]
	adcx	rsi,rax
	adox	rbx,rcx
	mulx	rcx,rax,r11  ; a[1]*a[5]
	adcx	rbx,rax
	mov	eax,0
	adox	rcx,rax
	adc	rcx,0
	mov	QWORD[32+rsp],r12
	mov	QWORD[40+rsp],r13
	mov	r12,rcx
	mov	rdx,r8
	xor	eax,eax
	mulx	rcx,rax,r9  ; a[2]*a[3]
	adcx	rsi,rax
	adox	rbx,rcx
	mulx	rcx,rax,r10  ; a[2]*a[4]
	adcx	rbx,rax
	adox	r12,rcx
	mulx	rcx,rax,r11  ; a[2]*a[5]
	adcx	r12,rax
	mov	eax,0
	adox	rcx,rax
	adc	rcx,0
	mov	QWORD[48+rsp],rsi
	mov	QWORD[56+rsp],rbx
	mov	rsi,rcx
	mov	rdx,r9
	xor	eax,eax
	mulx	rcx,rax,r10  ; a[3]*a[4]
	adcx	r12,rax
	adox	rsi,rcx
	mulx	rcx,rax,r11  ; a[3]*a[5]
	adcx	rsi,rax
	mov	eax,0
	adox	rcx,rax
	adc	rcx,0
	mov	QWORD[64+rsp],r12
	mov	QWORD[72+rsp],rsi
	mov	r12,rcx
	mov	rdx,r10
	xor	eax,eax
	mulx	rcx,rax,r11  ; a[4]*a[5]
	adcx	r12,rax
	adc	rcx,0
	mov	QWORD[80+rsp],r12
	mov	QWORD[88+rsp],rcx
	xor	ebx,ebx
	mov	rdx,r14
	mulx	rcx,rax,rdx  ; a[0]*a[0]
	mov	QWORD[8+rsp],rax
	mov	rbx,QWORD[16+rsp]
	adcx	rbx,rbx
	adox	rbx,rcx
	mov	QWORD[16+rsp],rbx
	mov	rdx,r15
	mulx	rcx,rax,rdx  ; a[1]*a[1]
	mov	rbx,QWORD[24+rsp]
	adcx	rbx,rbx
	adox	rbx,rax
	mov	QWORD[24+rsp],rbx
	mov	rbx,QWORD[32+rsp]
	adcx	rbx,rbx
	adox	rbx,rcx
	mov	QWORD[32+rsp],rbx
	mov	rdx,r8
	mulx	rcx,rax,rdx  ; a[2]*a[2]
	mov	rbx,QWORD[40+rsp]
	adcx	rbx,rbx
	adox	rbx,rax
	mov	QWORD[40+rsp],rbx
	mov	rbx,QWORD[48+rsp]
	adcx	rbx,rbx
	adox	rbx,rcx
	mov	QWORD[48+rsp],rbx
	mov	rdx,r9
	mulx	rcx,rax,rdx  ; a[3]*a[3]
	mov	rbx,QWORD[56+rsp]
	adcx	rbx,rbx
	adox	rbx,rax
	mov	QWORD[56+rsp],rbx
	mov	rbx,QWORD[64+rsp]
	adcx	rbx,rbx
	adox	rbx,rcx
	mov	QWORD[64+rsp],rbx
	mov	rdx,r10
	mulx	rcx,rax,rdx  ; a[4]*a[4]
	mov	rbx,QWORD[72+rsp]
	adcx	rbx,rbx
	adox	rbx,rax
	mov	QWORD[72+rsp],rbx
	mov	rbx,QWORD[80+rsp]
	adcx	rbx,rbx
	adox	rbx,rcx
	mov	QWORD[80+rsp],rbx
	mov	rdx,r11
	mulx	rcx,rax,rdx  ; a[5]*a[5]
	mov	rbx,QWORD[88+rsp]
	adcx	rbx,rbx
	adox	rbx,rax
	mov	QWORD[88+rsp],rbx
	mov	rbx,0
	adcx	rbx,rbx
	adox	rbx,rcx
	mov	QWORD[96+rsp],rbx
; #########################################
; Now the reduction
	mov	r14,QWORD[8+rsp]
	mov	r15,QWORD[16+rsp]
	mov	r8,QWORD[24+rsp]
	mov	r9,QWORD[32+rsp]
	mov	r10,QWORD[40+rsp]
	mov	r11,QWORD[48+rsp]
	mov	r12,QWORD[56+rsp]
	mov	r13,QWORD[64+rsp]
	mov	rsi,QWORD[72+rsp]
	xor	ebx,ebx
; #########################################
; Reduction step 0
	mov	rax,r14
	shl	rax,32  ; L
	rorx	rcx,r14,32
	add	ecx,r14d  ; H, carry is c
	lea	r14,[rax*1+r14]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r14  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r15,rax
	sbb	r8,rcx
	sbb	r9,rdx
	setc	bl
; #########################################
; Reduction step 1
	mov	rax,r15
	shl	rax,32  ; L
	rorx	rcx,r15,32
	add	ecx,r15d  ; H, carry is c
	lea	r15,[rax*1+r15]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r15  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r8,rax
	sbb	r9,rcx
	sbb	r10,rdx
	setc	bl
; #########################################
; Reduction step 2
	mov	rax,r8
	shl	rax,32  ; L
	rorx	rcx,r8,32
	add	ecx,r8d  ; H, carry is c
	lea	r8,[rax*1+r8]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r8  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r9,rax
	sbb	r10,rcx
	sbb	r11,rdx
	setc	bl
; #########################################
; Reduction step 3
	mov	rax,r9
	shl	rax,32  ; L
	rorx	rcx,r9,32
	add	ecx,r9d  ; H, carry is c
	lea	r9,[rax*1+r9]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r9  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r10,rax
	sbb	r11,rcx
	sbb	r12,rdx
	setc	bl
; #########################################
; Reduction step 4
	mov	rax,r10
	shl	rax,32  ; L
	rorx	rcx,r10,32
	add	ecx,r10d  ; H, carry is c
	lea	r10,[rax*1+r10]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r10  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r11,rax
	sbb	r12,rcx
	sbb	r13,rdx
	setc	bl
; #########################################
; Reduction step 5
	mov	rax,r11
	shl	rax,32  ; L
	rorx	rcx,r11,32
	add	ecx,r11d  ; H, carry is c
	lea	r11,[rax*1+r11]  ; m
	sbb	rax,rcx  ; L-H-c
	sbb	rcx,0  ; can't borrow
	xor	edx,edx
	add	rcx,r11  ; m+H
	adc	rdx,rbx  ; carry and deferred borrow, at most 2
	sub	r12,rax
	sbb	r13,rcx
	sbb	rsi,rdx
	setc	bl
; #########################################
; Add the digits times 2^384
	mov	rax,QWORD[80+rsp]
	sbb	rax,0
	mov	rcx,QWORD[88+rsp]
	sbb	rcx,0
	mov	rdx,QWORD[96+rsp]
	sbb	rdx,0
	sbb	rbx,rbx
	add	r14,r12
	adc	r15,r13
	adc	r8,rsi
	adc	r9,rax
	adc	r10,rcx
	adc	r11,rdx
	adc	rbx,0
	mov	r12,rbx

; #########################################
; Branch-less conditional subtraction of P
	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret


; ###############################################################################
; void ecp_nistz384_select_w5_nohw(uint64_t *val, uint64_t *in_t, int index);
global	ecp_nistz384_select_w5_nohw

ALIGN	32
ecp_nistz384_select_w5_nohw:

_CET_ENDBR
	lea	rax,[((-136))+rsp]
$L$SEH_begin_ecp_nistz384_select_w5_nohw:
	DB	0x48,0x8d,0x60,0xe0  ; lea	-0x20(%rax), %rsp
	DB	0x0f,0x29,0x70,0xe0  ; movaps	%xmm6, -0x20(%rax)
	DB	0x0f,0x29,0x78,0xf0  ; movaps	%xmm7, -0x10(%rax)
	DB	0x44,0x0f,0x29,0x00  ; movaps	%xmm8, 0(%rax)
	DB	0x44,0x0f,0x29,0x48,0x10  ; movaps	%xmm9, 0x10(%rax)
	DB	0x44,0x0f,0x29,0x50,0x20  ; movaps	%xmm10, 0x20(%rax)
	DB	0x44,0x0f,0x29,0x58,0x30  ; movaps	%xmm11, 0x30(%rax)
	DB	0x44,0x0f,0x29,0x60,0x40  ; movaps	%xmm12, 0x40(%rax)
	DB	0x44,0x0f,0x29,0x68,0x50  ; movaps	%xmm13, 0x50(%rax)
	DB	0x44,0x0f,0x29,0x70,0x60  ; movaps	%xmm14, 0x60(%rax)
	DB	0x44,0x0f,0x29,0x78,0x70  ; movaps	%xmm15, 0x70(%rax)
	movdqa	xmm0,XMMWORD[$L$One]
	movd	xmm1,r8d

	pxor	xmm2,xmm2
	pxor	xmm3,xmm3
	pxor	xmm4,xmm4
	pxor	xmm5,xmm5
	pxor	xmm6,xmm6
	pxor	xmm7,xmm7
	pxor	xmm8,xmm8
	pxor	xmm9,xmm9
	pxor	xmm10,xmm10

	movdqa	xmm11,xmm0
	pshufd	xmm1,xmm1,0

	mov	rax,16
$L$select_loop_sse_w5:

	movdqa	xmm13,xmm11
	paddd	xmm11,xmm0
	pcmpeqd	xmm13,xmm1

	movdqa	xmm12,XMMWORD[rdx]
	pand	xmm12,xmm13
	por	xmm2,xmm12
	movdqa	xmm12,XMMWORD[16+rdx]
	pand	xmm12,xmm13
	por	xmm3,xmm12
	movdqa	xmm12,XMMWORD[32+rdx]
	pand	xmm12,xmm13
	por	xmm4,xmm12
	movdqa	xmm12,XMMWORD[48+rdx]
	pand	xmm12,xmm13
	por	xmm5,xmm12
	movdqa	xmm12,XMMWORD[64+rdx]
	pand	xmm12,xmm13
	por	xmm6,xmm12
	movdqa	xmm12,XMMWORD[80+rdx]
	pand	xmm12,xmm13
	por	xmm7,xmm12
	movdqa	xmm12,XMMWORD[96+rdx]
	pand	xmm12,xmm13
	por	xmm8,xmm12
	movdqa	xmm12,XMMWORD[112+rdx]
	pand	xmm12,xmm13
	por	xmm9,xmm12
	movdqa	xmm12,XMMWORD[128+rdx]
	pand	xmm12,xmm13
	por	xmm10,xmm12
	lea	rdx,[144+rdx]

	dec	rax
	jnz	NEAR $L$select_loop_sse_w5

	movdqu	XMMWORD[rcx],xmm2
	movdqu	XMMWORD[16+rcx],xmm3
	movdqu	XMMWORD[32+rcx],xmm4
	movdqu	XMMWORD[48+rcx],xmm5
	movdqu	XMMWORD[64+rcx],xmm6
	movdqu	XMMWORD[80+rcx],xmm7
	movdqu	XMMWORD[96+rcx],xmm8
	movdqu	XMMWORD[112+rcx],xmm9
	movdqu	XMMWORD[128+rcx],xmm10
	movaps	xmm6,XMMWORD[rsp]
	movaps	xmm7,XMMWORD[16+rsp]
	movaps	xmm8,XMMWORD[32+rsp]
	movaps	xmm9,XMMWORD[48+rsp]
	movaps	xmm10,XMMWORD[64+rsp]
	movaps	xmm11,XMMWORD[80+rsp]
	movaps	xmm12,XMMWORD[96+rsp]
	movaps	xmm13,XMMWORD[112+rsp]
	movaps	xmm14,XMMWORD[128+rsp]
	movaps	xmm15,XMMWORD[144+rsp]
	lea	rsp,[168+rsp]
	ret

$L$SEH_end_ecp_nistz384_select_w5_nohw:


; ###############################################################################
; void ecp_nistz384_select_affine_nohw(P384_POINT_AFFINE *val,
; const P384_POINT_AFFINE *in_t,
; int index, size_t count);
global	ecp_nistz384_select_affine_nohw

ALIGN	32
ecp_nistz384_select_affine_nohw:

_CET_ENDBR
	lea	rax,[((-136))+rsp]
$L$SEH_begin_ecp_nistz384_select_affine_nohw:
	DB	0x48,0x8d,0x60,0xe0  ; lea	-0x20(%rax), %rsp
	DB	0x0f,0x29,0x70,0xe0  ; movaps	%xmm6, -0x20(%rax)
	DB	0x0f,0x29,0x78,0xf0  ; movaps	%xmm7, -0x10(%rax)
	DB	0x44,0x0f,0x29,0x00  ; movaps	%xmm8, 0(%rax)
	DB	0x44,0x0f,0x29,0x48,0x10  ; movaps	%xmm9, 0x10(%rax)
	DB	0x44,0x0f,0x29,0x50,0x20  ; movaps	%xmm10, 0x20(%rax)
	DB	0x44,0x0f,0x29,0x58,0x30  ; movaps	%xmm11, 0x30(%rax)
	DB	0x44,0x0f,0x29,0x60,0x40  ; movaps	%xmm12, 0x40(%rax)
	DB	0x44,0x0f,0x29,0x68,0x50  ; movaps	%xmm13, 0x50(%rax)
	DB	0x44,0x0f,0x29,0x70,0x60  ; movaps	%xmm14, 0x60(%rax)
	DB	0x44,0x0f,0x29,0x78,0x70  ; movaps	%xmm15, 0x70(%rax)
	movdqa	xmm0,XMMWORD[$L$One]
	movd	xmm1,r8d

	pxor	xmm2,xmm2
	pxor	xmm3,xmm3
	pxor	xmm4,xmm4
	pxor	xmm5,xmm5
	pxor	xmm6,xmm6
	pxor	xmm7,xmm7

	movdqa	xmm8,xmm0
	pshufd	xmm1,xmm1,0

	mov	rax,r9
$L$select_loop_sse_affine:

	movdqa	xmm15,xmm8
	paddd	xmm8,xmm0
	pcmpeqd	xmm15,xmm1

	movdqa	xmm9,XMMWORD[rdx]
	movdqa	xmm10,XMMWORD[16+rdx]
	movdqa	xmm11,XMMWORD[32+rdx]
	movdqa	xmm12,XMMWORD[48+rdx]
	movdqa	xmm13,XMMWORD[64+rdx]
	movdqa	xmm14,XMMWORD[80+rdx]
	lea	rdx,[96+rdx]

	pand	xmm9,xmm15
	pand	xmm10,xmm15
	por	xmm2,xmm9
	pand	xmm11,xmm15
	por	xmm3,xmm10
	pand	xmm12,xmm15
	por	xmm4,xmm11
	pand	xmm13,xmm15
	por	xmm5,xmm12
	pand	xmm14,xmm15
	por	xmm6,xmm13
	prefetcht0	[255+rdx]
	por	xmm7,xmm14

	dec	rax
	jnz	NEAR $L$select_loop_sse_affine

	movdqu	XMMWORD[rcx],xmm2
	movdqu	XMMWORD[16+rcx],xmm3
	movdqu	XMMWORD[32+rcx],xmm4
	movdqu	XMMWORD[48+rcx],xmm5
	movdqu	XMMWORD[64+rcx],xmm6
	movdqu	XMMWORD[80+rcx],xmm7
	movaps	xmm6,XMMWORD[rsp]
	movaps	xmm7,XMMWORD[16+rsp]
	movaps	xmm8,XMMWORD[32+rsp]
	movaps	xmm9,XMMWORD[48+rsp]
	movaps	xmm10,XMMWORD[64+rsp]
	movaps	xmm11,XMMWORD[80+rsp]
	movaps	xmm12,XMMWORD[96+rsp]
	movaps	xmm13,XMMWORD[112+rsp]
	movaps	xmm14,XMMWORD[128+rsp]
	movaps	xmm15,XMMWORD[144+rsp]
	lea	rsp,[168+rsp]
	ret

$L$SEH_end_ecp_nistz384_select_affine_nohw:

; ###############################################################################
; void ecp_nistz384_select_w5_avx2(uint64_t *val, uint64_t *in_t, int index);
global	ecp_nistz384_select_w5_avx2

ALIGN	32
ecp_nistz384_select_w5_avx2:

_CET_ENDBR
	vzeroupper
	lea	rax,[((-136))+rsp]
	mov	r11,rsp
$L$SEH_begin_ecp_nistz384_select_w5_avx2:
	DB	0x48,0x8d,0x60,0xe0  ; lea	-0x20(%rax), %rsp
	DB	0xc5,0xf8,0x29,0x70,0xe0  ; vmovaps %xmm6, -0x20(%rax)
	DB	0xc5,0xf8,0x29,0x78,0xf0  ; vmovaps %xmm7, -0x10(%rax)
	DB	0xc5,0x78,0x29,0x40,0x00  ; vmovaps %xmm8, 0(%rax)
	DB	0xc5,0x78,0x29,0x48,0x10  ; vmovaps %xmm9, 0x10(%rax)
	DB	0xc5,0x78,0x29,0x50,0x20  ; vmovaps %xmm10, 0x20(%rax)
	DB	0xc5,0x78,0x29,0x58,0x30  ; vmovaps %xmm11, 0x30(%rax)
	DB	0xc5,0x78,0x29,0x60,0x40  ; vmovaps %xmm12, 0x40(%rax)
	DB	0xc5,0x78,0x29,0x68,0x50  ; vmovaps %xmm13, 0x50(%rax)
	DB	0xc5,0x78,0x29,0x70,0x60  ; vmovaps %xmm14, 0x60(%rax)
	DB	0xc5,0x78,0x29,0x78,0x70  ; vmovaps %xmm15, 0x70(%rax)
	vmovdqa	ymm0,YMMWORD[$L$Two]

	vpxor	ymm2,ymm2,ymm2
	vpxor	ymm3,ymm3,ymm3
	vpxor	ymm4,ymm4,ymm4
	vpxor	ymm5,ymm5,ymm5
	vpxor	ymm6,ymm6,ymm6

	vmovdqa	ymm7,YMMWORD[$L$One]
	vmovdqa	ymm9,YMMWORD[$L$Two]

	vmovd	xmm1,r8d
	vpermd	ymm1,ymm2,ymm1

	mov	rax,8
$L$select_loop_avx2_w5:

	vpcmpeqd	ymm8,ymm7,ymm1
	vpcmpeqd	ymm10,ymm9,ymm1

	vpaddd	ymm7,ymm7,ymm0
	vpaddd	ymm9,ymm9,ymm0

	vpand	ymm11,ymm8,YMMWORD[rdx]
	vpxor	ymm2,ymm2,ymm11
	vpand	ymm11,ymm8,YMMWORD[32+rdx]
	vpxor	ymm3,ymm3,ymm11
	vpand	ymm11,ymm8,YMMWORD[64+rdx]
	vpxor	ymm4,ymm4,ymm11
	vpand	ymm11,ymm8,YMMWORD[96+rdx]
	vpxor	ymm5,ymm5,ymm11
	vpand	xmm11,xmm8,XMMWORD[128+rdx]
	vpxor	xmm6,xmm6,xmm11
	vpand	ymm11,ymm10,YMMWORD[144+rdx]
	vpxor	ymm2,ymm2,ymm11
	vpand	ymm11,ymm10,YMMWORD[176+rdx]
	vpxor	ymm3,ymm3,ymm11
	vpand	ymm11,ymm10,YMMWORD[208+rdx]
	vpxor	ymm4,ymm4,ymm11
	vpand	ymm11,ymm10,YMMWORD[240+rdx]
	vpxor	ymm5,ymm5,ymm11
	vpand	xmm11,xmm10,XMMWORD[272+rdx]
	vpxor	xmm6,xmm6,xmm11
	lea	rdx,[288+rdx]

	dec	rax
	jnz	NEAR $L$select_loop_avx2_w5

	vmovdqu	YMMWORD[rcx],ymm2
	vmovdqu	YMMWORD[32+rcx],ymm3
	vmovdqu	YMMWORD[64+rcx],ymm4
	vmovdqu	YMMWORD[96+rcx],ymm5
	vmovdqu	XMMWORD[128+rcx],xmm6
	vzeroupper
	movaps	xmm6,XMMWORD[rsp]
	movaps	xmm7,XMMWORD[16+rsp]
	movaps	xmm8,XMMWORD[32+rsp]
	movaps	xmm9,XMMWORD[48+rsp]
	movaps	xmm10,XMMWORD[64+rsp]
	movaps	xmm11,XMMWORD[80+rsp]
	movaps	xmm12,XMMWORD[96+rsp]
	movaps	xmm13,XMMWORD[112+rsp]
	movaps	xmm14,XMMWORD[128+rsp]
	movaps	xmm15,XMMWORD[144+rsp]
	lea	rsp,[r11]
	ret

$L$SEH_end_ecp_nistz384_select_w5_avx2:


; ###############################################################################
; void ecp_nistz384_select_affine_avx2(P384_POINT_AFFINE *val,
; const P384_POINT_AFFINE *in_t,
; int index, size_t count);
global	ecp_nistz384_select_affine_avx2

ALIGN	32
ecp_nistz384_select_affine_avx2:

_CET_ENDBR
	vzeroupper
	lea	rax,[((-136))+rsp]
	mov	r11,rsp
$L$SEH_begin_ecp_nistz384_select_affine_avx2:
	DB	0x48,0x8d,0x60,0xe0  ; lea	-0x20(%rax), %rsp
	DB	0xc5,0xf8,0x29,0x70,0xe0  ; vmovaps %xmm6, -0x20(%rax)
	DB	0xc5,0xf8,0x29,0x78,0xf0  ; vmovaps %xmm7, -0x10(%rax)
	DB	0xc5,0x78,0x29,0x40,0x00  ; vmovaps %xmm8, 0(%rax)
	DB	0xc5,0x78,0x29,0x48,0x10  ; vmovaps %xmm9, 0x10(%rax)
	DB	0xc5,0x78,0x29,0x50,0x20  ; vmovaps %xmm10, 0x20(%rax)
	DB	0xc5,0x78,0x29,0x58,0x30  ; vmovaps %xmm11, 0x30(%rax)
	DB	0xc5,0x78,0x29,0x60,0x40  ; vmovaps %xmm12, 0x40(%rax)
	DB	0xc5,0x78,0x29,0x68,0x50  ; vmovaps %xmm13, 0x50(%rax)
	DB	0xc5,0x78,0x29,0x70,0x60  ; vmovaps %xmm14, 0x60(%rax)
	DB	0xc5,0x78,0x29,0x78,0x70  ; vmovaps %xmm15, 0x70(%rax)
	vmovdqa	ymm0,YMMWORD[$L$Two]

	vpxor	ymm2,ymm2,ymm2
	vpxor	ymm3,ymm3,ymm3
	vpxor	ymm4,ymm4,ymm4

	vmovdqa	ymm5,YMMWORD[$L$One]
	vmovdqa	ymm10,YMMWORD[$L$Two]

	vmovd	xmm1,r8d
	vpermd	ymm1,ymm2,ymm1

	mov	rax,r9
	shr	rax,1
$L$select_loop_avx2_affine:

	vmovdqa	ymm6,YMMWORD[rdx]
	vmovdqa	ymm7,YMMWORD[32+rdx]
	vmovdqa	ymm8,YMMWORD[64+rdx]

	vmovdqa	ymm11,YMMWORD[96+rdx]
	vmovdqa	ymm12,YMMWORD[128+rdx]
	vmovdqa	ymm13,YMMWORD[160+rdx]

	vpcmpeqd	ymm9,ymm5,ymm1
	vpcmpeqd	ymm14,ymm10,ymm1

	vpaddd	ymm5,ymm5,ymm0
	vpaddd	ymm10,ymm10,ymm0
	lea	rdx,[192+rdx]

	vpand	ymm6,ymm6,ymm9
	vpand	ymm7,ymm7,ymm9
	vpand	ymm8,ymm8,ymm9
	vpand	ymm11,ymm11,ymm14
	vpand	ymm12,ymm12,ymm14
	vpand	ymm13,ymm13,ymm14

	vpxor	ymm2,ymm2,ymm6
	vpxor	ymm3,ymm3,ymm7
	vpxor	ymm4,ymm4,ymm8
	vpxor	ymm2,ymm2,ymm11
	vpxor	ymm3,ymm3,ymm12
	vpxor	ymm4,ymm4,ymm13

	dec	rax
	jnz	NEAR $L$select_loop_avx2_affine

	vmovdqu	YMMWORD[rcx],ymm2
	vmovdqu	YMMWORD[32+rcx],ymm3
	vmovdqu	YMMWORD[64+rcx],ymm4
	vzeroupper
	movaps	xmm6,XMMWORD[rsp]
	movaps	xmm7,XMMWORD[16+rsp]
	movaps	xmm8,XMMWORD[32+rsp]
	movaps	xmm9,XMMWORD[48+rsp]
	movaps	xmm10,XMMWORD[64+rsp]
	movaps	xmm11,XMMWORD[80+rsp]
	movaps	xmm12,XMMWORD[96+rsp]
	movaps	xmm13,XMMWORD[112+rsp]
	movaps	xmm14,XMMWORD[128+rsp]
	movaps	xmm15,XMMWORD[144+rsp]
	lea	rsp,[r11]
	ret

$L$SEH_end_ecp_nistz384_select_affine_avx2:


ALIGN	32
__ecp_nistz384_add_toq:

	xor	r12,r12
	add	r14,QWORD[rbp]
	adc	r15,QWORD[8+rbp]
	adc	r8,QWORD[16+rbp]
	adc	r9,QWORD[24+rbp]
	adc	r10,QWORD[32+rbp]
	adc	r11,QWORD[40+rbp]
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret




ALIGN	32
__ecp_nistz384_sub_fromq:

	sub	r14,QWORD[rbp]
	sbb	r15,QWORD[8+rbp]
	sbb	r8,QWORD[16+rbp]
	sbb	r9,QWORD[24+rbp]
	sbb	r10,QWORD[32+rbp]
	sbb	r11,QWORD[40+rbp]
	sbb	r12,r12
	mov	rax,r12
	and	rax,QWORD[(($L$ONE_mont+0))]
	mov	rcx,r12
	and	rcx,QWORD[(($L$ONE_mont+8))]
	mov	rdx,r12
	and	rdx,QWORD[(($L$ONE_mont+16))]
	sub	r14,rax
	sbb	r15,rcx
	sbb	r8,rdx
	sbb	r9,0
	sbb	r10,0
	sbb	r11,0
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret



; __ecp_nistz384_sub computes b-a, where b is loaded from $b_ptr. Unlike in
; the P-256 code, six limbs leave no room to pass b in registers.

ALIGN	32
__ecp_nistz384_subq:

	mov	rax,QWORD[rbp]
	sub	rax,r14
	mov	r14,rax
	mov	rax,QWORD[8+rbp]
	sbb	rax,r15
	mov	r15,rax
	mov	rax,QWORD[16+rbp]
	sbb	rax,r8
	mov	r8,rax
	mov	rax,QWORD[24+rbp]
	sbb	rax,r9
	mov	r9,rax
	mov	rax,QWORD[32+rbp]
	sbb	rax,r10
	mov	r10,rax
	mov	rax,QWORD[40+rbp]
	sbb	rax,r11
	mov	r11,rax
	sbb	r12,r12
	mov	rax,r12
	and	rax,QWORD[(($L$ONE_mont+0))]
	mov	rcx,r12
	and	rcx,QWORD[(($L$ONE_mont+8))]
	mov	rdx,r12
	and	rdx,QWORD[(($L$ONE_mont+16))]
	sub	r14,rax
	sbb	r15,rcx
	sbb	r8,rdx
	sbb	r9,0
	sbb	r10,0
	sbb	r11,0
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret




ALIGN	32
__ecp_nistz384_mul_by_2q:

	xor	r12,r12
	add	r14,r14  ; a0:a5+a0:a5
	adc	r15,r15
	adc	r8,r8
	adc	r9,r9
	adc	r10,r10
	adc	r11,r11
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret


global	ecp_nistz384_point_double_nohw

ALIGN	32
ecp_nistz384_point_double_nohw:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_point_double_nohw:
	mov	rdi,rcx
	mov	rsi,rdx



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,344

$L$point_doubleq_body:

$L$point_double_shortcutq:
	movdqu	xmm0,XMMWORD[rsi]  ; copy	*(P384_POINT *)%rsi.x
	movdqu	xmm1,XMMWORD[16+rsi]
	movdqu	xmm2,XMMWORD[32+rsi]
	mov	r14,QWORD[((48+0))+rsi]  ; load in_y in "6-7-0-1-2-3" order
	mov	r15,QWORD[((48+8))+rsi]
	mov	r8,QWORD[((48+16))+rsi]
	mov	r9,QWORD[((48+24))+rsi]
	mov	r10,QWORD[((48+32))+rsi]
	mov	r11,QWORD[((48+40))+rsi]
	movdqa	XMMWORD[240+rsp],xmm0
	movdqa	XMMWORD[(240+16)+rsp],xmm1
	movdqa	XMMWORD[(240+32)+rsp],xmm2
	lea	rax,[48+rdi]
	lea	rbx,[96+rdi]
	movq	xmm0,rdi
	movq	xmm1,rax
	movq	xmm2,rbx
	movq	xmm3,rsi

	lea	rdi,[96+rsp]
	call	__ecp_nistz384_mul_by_2q  ; p384_mul_by_2(S, in_y);

	movq	rsi,xmm3
	mov	r14,QWORD[((0+96))+rsi]
	mov	r15,QWORD[((8+96))+rsi]
	mov	r8,QWORD[((16+96))+rsi]
	mov	r9,QWORD[((24+96))+rsi]
	mov	r10,QWORD[((32+96))+rsi]
	mov	r11,QWORD[((40+96))+rsi]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Zsqr, in_z);

	mov	r14,QWORD[((0+96))+rsp]
	mov	r15,QWORD[((8+96))+rsp]
	mov	r8,QWORD[((16+96))+rsp]
	mov	r9,QWORD[((24+96))+rsp]
	mov	r10,QWORD[((32+96))+rsp]
	mov	r11,QWORD[((40+96))+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(S, S);

	movq	rbp,xmm3
	mov	rcx,QWORD[48+rbp]
	lea	rsi,[96+rbp]
	lea	rbp,[48+rbp]
	movq	rdi,xmm2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(res_z, in_z, in_y);
	call	__ecp_nistz384_mul_by_2q  ; p384_mul_by_2(res_z, res_z);

	mov	r14,QWORD[((0+240))+rsp]
	mov	r15,QWORD[((8+240))+rsp]
	mov	r8,QWORD[((16+240))+rsp]
	mov	r9,QWORD[((24+240))+rsp]
	mov	r10,QWORD[((32+240))+rsp]
	mov	r11,QWORD[((40+240))+rsp]
	lea	rbp,[192+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_add_toq  ; p384_add(M, in_x, Zsqr);

	mov	r14,QWORD[((0+240))+rsp]
	mov	r15,QWORD[((8+240))+rsp]
	mov	r8,QWORD[((16+240))+rsp]
	mov	r9,QWORD[((24+240))+rsp]
	mov	r10,QWORD[((32+240))+rsp]
	mov	r11,QWORD[((40+240))+rsp]
	lea	rbp,[192+rsp]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_sub_fromq  ; p384_sub(Zsqr, in_x, Zsqr);

	mov	r14,QWORD[((0+96))+rsp]
	mov	r15,QWORD[((8+96))+rsp]
	mov	r8,QWORD[((16+96))+rsp]
	mov	r9,QWORD[((24+96))+rsp]
	mov	r10,QWORD[((32+96))+rsp]
	mov	r11,QWORD[((40+96))+rsp]
	movq	rdi,xmm1
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(res_y, S);
	xor	r12,r12
	mov	rax,r14
	add	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	adc	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	adc	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	adc	r9,-1
	mov	rsi,r10
	adc	r10,-1
	mov	r13,r11
	adc	r11,-1
	adc	r12,0
	xor	ebp,ebp
	test	rax,1

	cmovz	r12,rbp
	cmovz	r14,rax
	cmovz	r15,rcx
	cmovz	r8,rdx
	cmovz	r9,rbx
	cmovz	r10,rsi
	cmovz	r11,r13

	shrd	r14,r15,1  ; a0:a5>>1
	shrd	r15,r8,1
	shrd	r8,r9,1
	shrd	r9,r10,1
	shrd	r10,r11,1
	shrd	r11,r12,1
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	mov	rcx,QWORD[192+rsp]
	lea	rbp,[192+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(M, M, Zsqr);

	lea	rdi,[288+rsp]
	call	__ecp_nistz384_mul_by_2q

	lea	rbp,[144+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_add_toq  ; p384_mul_by_3(M, M);

	mov	rcx,QWORD[240+rsp]
	lea	rbp,[240+rsp]
	lea	rsi,[96+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S, S, in_x);

	lea	rdi,[288+rsp]
	call	__ecp_nistz384_mul_by_2q  ; p384_mul_by_2(tmp0, S);

	mov	r14,QWORD[((0+144))+rsp]
	mov	r15,QWORD[((8+144))+rsp]
	mov	r8,QWORD[((16+144))+rsp]
	mov	r9,QWORD[((24+144))+rsp]
	mov	r10,QWORD[((32+144))+rsp]
	mov	r11,QWORD[((40+144))+rsp]
	movq	rdi,xmm0
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(res_x, M);

	lea	rbp,[288+rsp]
	call	__ecp_nistz384_sub_fromq  ; p384_sub(res_x, res_x, tmp0);

	lea	rbp,[96+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_subq  ; p384_sub(S, S, res_x);

	mov	rcx,r14  ; harmonize sub output and mul input
	lea	rbp,[96+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S, S, M);

	movq	rbp,xmm1
	movq	rdi,xmm1
	call	__ecp_nistz384_sub_fromq  ; p384_sub(res_y, S, res_y);

	lea	rsi,[392+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$point_doubleq_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_point_double_nohw:
global	ecp_nistz384_point_add_nohw

ALIGN	32
ecp_nistz384_point_add_nohw:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_point_add_nohw:
	mov	rdi,rcx
	mov	rsi,rdx
	mov	rdx,r8



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,968

$L$point_addq_body:

; copy	*(P384_POINT *)$a_ptr
	movdqu	xmm0,XMMWORD[rsi]
	movdqu	xmm1,XMMWORD[16+rsi]
	movdqu	xmm2,XMMWORD[32+rsi]
	movdqa	XMMWORD[(672+0)+rsp],xmm0
	movdqa	XMMWORD[(672+16)+rsp],xmm1
	movdqa	XMMWORD[(672+32)+rsp],xmm2
	movdqu	xmm0,XMMWORD[48+rsi]
	movdqu	xmm1,XMMWORD[64+rsi]
	movdqu	xmm2,XMMWORD[80+rsi]
	movdqa	XMMWORD[(672+48)+rsp],xmm0
	movdqa	XMMWORD[(672+64)+rsp],xmm1
	movdqa	XMMWORD[(672+80)+rsp],xmm2
	movdqu	xmm0,XMMWORD[96+rsi]
	movdqu	xmm1,XMMWORD[112+rsi]
	movdqu	xmm2,XMMWORD[128+rsi]
	movdqa	XMMWORD[(672+96)+rsp],xmm0
	movdqa	XMMWORD[(672+112)+rsp],xmm1
	movdqa	XMMWORD[(672+128)+rsp],xmm2
	movdqa	xmm5,xmm0
	por	xmm5,xmm1
	por	xmm5,xmm2
; copy	*(P384_POINT *)$b_ptr
	movdqu	xmm0,XMMWORD[rdx]
	movdqu	xmm1,XMMWORD[16+rdx]
	movdqu	xmm2,XMMWORD[32+rdx]
	movdqa	XMMWORD[(816+0)+rsp],xmm0
	movdqa	XMMWORD[(816+16)+rsp],xmm1
	movdqa	XMMWORD[(816+32)+rsp],xmm2
	movdqu	xmm0,XMMWORD[48+rdx]
	movdqu	xmm1,XMMWORD[64+rdx]
	movdqu	xmm2,XMMWORD[80+rdx]
	movdqa	XMMWORD[(816+48)+rsp],xmm0
	movdqa	XMMWORD[(816+64)+rsp],xmm1
	movdqa	XMMWORD[(816+80)+rsp],xmm2
	movdqu	xmm0,XMMWORD[96+rdx]
	movdqu	xmm1,XMMWORD[112+rdx]
	movdqu	xmm2,XMMWORD[128+rdx]
	movdqa	XMMWORD[(816+96)+rsp],xmm0
	movdqa	XMMWORD[(816+112)+rsp],xmm1
	movdqa	XMMWORD[(816+128)+rsp],xmm2
	movdqa	xmm4,xmm0
	por	xmm4,xmm1
	por	xmm4,xmm2
	pshufd	xmm3,xmm5,0xb1
	por	xmm5,xmm3
	pshufd	xmm3,xmm5,0x1e
	por	xmm5,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm5,xmm3
	pshufd	xmm5,xmm5,0
; in1infty
	pshufd	xmm3,xmm4,0xb1
	por	xmm4,xmm3
	pshufd	xmm3,xmm4,0x1e
	por	xmm4,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm4,xmm3
	pshufd	xmm4,xmm4,0
; in2infty
	movq	xmm0,rdi  ; save %rdi
	movq	xmm1,rsi  ; save %rsi

	mov	r14,QWORD[((0+912))+rsp]
	mov	r15,QWORD[((8+912))+rsp]
	mov	r8,QWORD[((16+912))+rsp]
	mov	r9,QWORD[((24+912))+rsp]
	mov	r10,QWORD[((32+912))+rsp]
	mov	r11,QWORD[((40+912))+rsp]
	lea	rdi,[240+rsp]  ; Z2^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Z2sqr, in2_z);

	mov	r14,QWORD[((0+768))+rsp]
	mov	r15,QWORD[((8+768))+rsp]
	mov	r8,QWORD[((16+768))+rsp]
	mov	r9,QWORD[((24+768))+rsp]
	mov	r10,QWORD[((32+768))+rsp]
	mov	r11,QWORD[((40+768))+rsp]
	lea	rdi,[144+rsp]  ; Z1^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Z1sqr, in1_z);

	mov	rcx,QWORD[912+rsp]
	lea	rbp,[912+rsp]
	lea	rsi,[240+rsp]
	lea	rdi,[432+rsp]  ; S1 = Z2^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S1, Z2sqr, in2_z);

	mov	rcx,QWORD[768+rsp]
	lea	rbp,[768+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[480+rsp]  ; S2 = Z1^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S2, Z1sqr, in1_z);

	mov	rcx,QWORD[720+rsp]
	lea	rbp,[720+rsp]
	lea	rsi,[432+rsp]
	lea	rdi,[432+rsp]  ; S1 = Y1*Z2^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S1, S1, in1_y);

	mov	rcx,QWORD[864+rsp]
	lea	rbp,[864+rsp]
	lea	rsi,[480+rsp]
	lea	rdi,[480+rsp]  ; S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S2, S2, in2_y);

	lea	rbp,[432+rsp]
	lea	rdi,[192+rsp]  ; R = S2 - S1
	call	__ecp_nistz384_sub_fromq  ; p384_sub(R, S2, S1);

	or	r14,r15  ; see if result is zero
	movdqa	xmm2,xmm4
	or	r14,r8
	or	r14,r9
	or	r14,r10
	or	r14,r11
	por	xmm2,xmm5  ; in1infty || in2infty
	movq	xmm3,r14

	mov	rcx,QWORD[672+rsp]
	lea	rbp,[672+rsp]
	lea	rsi,[240+rsp]
	lea	rdi,[336+rsp]  ; U1 = X1*Z2^2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(U1, in1_x, Z2sqr);

	mov	rcx,QWORD[816+rsp]
	lea	rbp,[816+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[384+rsp]  ; U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(U2, in2_x, Z1sqr);

	lea	rbp,[336+rsp]
	lea	rdi,[96+rsp]  ; H = U2 - U1
	call	__ecp_nistz384_sub_fromq  ; p384_sub(H, U2, U1);

	or	r14,r15  ; see if result is zero
	or	r14,r8
	or	r14,r9
	or	r14,r10
	or	r14,r11  ; !is_equal(U1, U2)

	movq	r8,xmm2
	movq	r9,xmm3
	or	r14,r8
	DB	0x3e  ; predict taken
	jnz	NEAR $L$add_proceedq  ; !is_equal(U1, U2) || in1infty || in2infty

; We now know A = B or A = -B and neither is infinity. Compare the
; y-coordinates via S1 and S2.
	test	r9,r9
	jz	NEAR $L$add_doubleq  ; is_equal(S1, S2)

; A = -B, so the result is infinity.
; 
; TODO(davidben): Does .Ladd_proceed handle this case? It seems to, in
; which case we should eliminate this special-case and simplify the
; timing analysis.
	movq	rdi,xmm0  ; restore %rdi
	pxor	xmm0,xmm0
	movdqu	XMMWORD[rdi],xmm0
	movdqu	XMMWORD[16+rdi],xmm0
	movdqu	XMMWORD[32+rdi],xmm0
	movdqu	XMMWORD[48+rdi],xmm0
	movdqu	XMMWORD[64+rdi],xmm0
	movdqu	XMMWORD[80+rdi],xmm0
	movdqu	XMMWORD[96+rdi],xmm0
	movdqu	XMMWORD[112+rdi],xmm0
	movdqu	XMMWORD[128+rdi],xmm0
	jmp	NEAR $L$add_doneq

ALIGN	32
$L$add_doubleq:
	movq	rsi,xmm1  ; restore %rsi
	movq	rdi,xmm0  ; restore %rdi
	add	rsp,624  ; difference in frame sizes

	jmp	NEAR $L$point_double_shortcutq


ALIGN	32
$L$add_proceedq:
	mov	r14,QWORD[((0+192))+rsp]
	mov	r15,QWORD[((8+192))+rsp]
	mov	r8,QWORD[((16+192))+rsp]
	mov	r9,QWORD[((24+192))+rsp]
	mov	r10,QWORD[((32+192))+rsp]
	mov	r11,QWORD[((40+192))+rsp]
	lea	rdi,[240+rsp]  ; R^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Rsqr, R);

	mov	rcx,QWORD[768+rsp]
	lea	rbp,[768+rsp]
	lea	rsi,[96+rsp]
	lea	rdi,[624+rsp]  ; Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(res_z, H, in1_z);

	mov	r14,QWORD[((0+96))+rsp]
	mov	r15,QWORD[((8+96))+rsp]
	mov	r8,QWORD[((16+96))+rsp]
	mov	r9,QWORD[((24+96))+rsp]
	mov	r10,QWORD[((32+96))+rsp]
	mov	r11,QWORD[((40+96))+rsp]
	lea	rdi,[144+rsp]  ; H^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Hsqr, H);

	mov	rcx,QWORD[912+rsp]
	lea	rbp,[912+rsp]
	lea	rsi,[624+rsp]
	lea	rdi,[624+rsp]  ; Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(res_z, res_z, in2_z);

	mov	rcx,QWORD[96+rsp]
	lea	rbp,[96+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[288+rsp]  ; H^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(Hcub, Hsqr, H);

	mov	rcx,QWORD[336+rsp]
	lea	rbp,[336+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[384+rsp]  ; U1*H^2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(U2, U1, Hsqr);

	xor	r12,r12
	add	r14,r14  ; a0:a5+a0:a5
	adc	r15,r15
	adc	r8,r8
	adc	r9,r9
	adc	r10,r10
	adc	r11,r11
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
; lea	144(%rsp), %rdi	# 2*U1*H^2
; call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	lea	rbp,[240+rsp]
	lea	rdi,[528+rsp]
	call	__ecp_nistz384_subq  ; p384_sub(res_x, Rsqr, Hsqr);

	lea	rbp,[288+rsp]
	lea	rdi,[528+rsp]
	call	__ecp_nistz384_sub_fromq  ; p384_sub(res_x, res_x, Hcub);

	lea	rbp,[384+rsp]
	lea	rdi,[576+rsp]
	call	__ecp_nistz384_subq  ; p384_sub(res_y, U2, res_x);

	mov	rcx,QWORD[288+rsp]
	lea	rbp,[288+rsp]
	lea	rsi,[432+rsp]
	lea	rdi,[480+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S2, S1, Hcub);

	mov	rcx,QWORD[576+rsp]
	lea	rbp,[576+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[576+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(res_y, R, res_y);

	lea	rbp,[480+rsp]
	lea	rdi,[576+rsp]
	call	__ecp_nistz384_sub_fromq  ; p384_sub(res_y, res_y, S2);

	movq	rdi,xmm0  ; restore %rdi

	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((624+0))+rsp]
	pand	xmm1,XMMWORD[((912+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((768+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((624+16))+rsp]
	pand	xmm1,XMMWORD[((912+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((768+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((624+32))+rsp]
	pand	xmm1,XMMWORD[((912+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((768+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+0))+rsp]
	pand	xmm1,XMMWORD[((816+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+16))+rsp]
	pand	xmm1,XMMWORD[((816+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+32))+rsp]
	pand	xmm1,XMMWORD[((816+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((576+0))+rsp]
	pand	xmm1,XMMWORD[((864+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((720+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((576+16))+rsp]
	pand	xmm1,XMMWORD[((864+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((720+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((576+32))+rsp]
	pand	xmm1,XMMWORD[((864+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((720+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+32)+rdi],xmm1

$L$add_doneq:
	lea	rsi,[1016+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$point_addq_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_point_add_nohw:
global	ecp_nistz384_point_add_affine_nohw

ALIGN	32
ecp_nistz384_point_add_affine_nohw:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_point_add_affine_nohw:
	mov	rdi,rcx
	mov	rsi,rdx
	mov	rdx,r8



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,824

$L$add_affineq_body:

; copy	*(P384_POINT *)$a_ptr
	movdqu	xmm0,XMMWORD[rsi]
	movdqu	xmm1,XMMWORD[16+rsi]
	movdqu	xmm2,XMMWORD[32+rsi]
	movdqa	XMMWORD[(576+0)+rsp],xmm0
	movdqa	XMMWORD[(576+16)+rsp],xmm1
	movdqa	XMMWORD[(576+32)+rsp],xmm2
	movdqu	xmm0,XMMWORD[48+rsi]
	movdqu	xmm1,XMMWORD[64+rsi]
	movdqu	xmm2,XMMWORD[80+rsi]
	movdqa	XMMWORD[(576+48)+rsp],xmm0
	movdqa	XMMWORD[(576+64)+rsp],xmm1
	movdqa	XMMWORD[(576+80)+rsp],xmm2
	movdqu	xmm0,XMMWORD[96+rsi]
	movdqu	xmm1,XMMWORD[112+rsi]
	movdqu	xmm2,XMMWORD[128+rsi]
	movdqa	XMMWORD[(576+96)+rsp],xmm0
	movdqa	XMMWORD[(576+112)+rsp],xmm1
	movdqa	XMMWORD[(576+128)+rsp],xmm2
	movdqa	xmm5,xmm0
	por	xmm5,xmm1
	por	xmm5,xmm2
; copy	*(P384_POINT_AFFINE *)$b_ptr
	movdqu	xmm0,XMMWORD[rdx]
	movdqu	xmm1,XMMWORD[16+rdx]
	movdqu	xmm2,XMMWORD[32+rdx]
	movdqa	XMMWORD[(720+0)+rsp],xmm0
	movdqa	XMMWORD[(720+16)+rsp],xmm1
	movdqa	XMMWORD[(720+32)+rsp],xmm2
	movdqa	xmm4,xmm0
	por	xmm4,xmm1
	por	xmm4,xmm2
	movdqu	xmm0,XMMWORD[48+rdx]
	movdqu	xmm1,XMMWORD[64+rdx]
	movdqu	xmm2,XMMWORD[80+rdx]
	movdqa	XMMWORD[(720+48)+rsp],xmm0
	movdqa	XMMWORD[(720+64)+rsp],xmm1
	movdqa	XMMWORD[(720+80)+rsp],xmm2
	por	xmm4,xmm0
	por	xmm4,xmm1
	por	xmm4,xmm2
	pshufd	xmm3,xmm5,0xb1
	por	xmm5,xmm3
	pshufd	xmm3,xmm5,0x1e
	por	xmm5,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm5,xmm3
	pshufd	xmm5,xmm5,0
; in1infty
	pshufd	xmm3,xmm4,0xb1
	por	xmm4,xmm3
	pshufd	xmm3,xmm4,0x1e
	por	xmm4,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm4,xmm3
	pshufd	xmm4,xmm4,0
; in2infty
	movq	xmm0,rdi  ; save %rdi

	mov	r14,QWORD[((0+672))+rsp]
	mov	r15,QWORD[((8+672))+rsp]
	mov	r8,QWORD[((16+672))+rsp]
	mov	r9,QWORD[((24+672))+rsp]
	mov	r10,QWORD[((32+672))+rsp]
	mov	r11,QWORD[((40+672))+rsp]
	lea	rdi,[144+rsp]  ; Z1^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Z1sqr, in1_z);

	mov	rcx,r14  ; harmonize sqr output and mul input
	lea	rbp,[144+rsp]
	lea	rsi,[720+rsp]
	lea	rdi,[96+rsp]  ; U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(U2, Z1sqr, in2_x);

	lea	rbp,[576+rsp]
	lea	rdi,[192+rsp]  ; H = U2 - U1
	call	__ecp_nistz384_sub_fromq  ; p384_sub(H, U2, in1_x);

	mov	rcx,QWORD[672+rsp]
	lea	rbp,[672+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[144+rsp]  ; S2 = Z1^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S2, Z1sqr, in1_z);

	mov	rcx,QWORD[672+rsp]
	lea	rbp,[672+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[528+rsp]  ; Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(res_z, H, in1_z);

	mov	rcx,QWORD[768+rsp]
	lea	rbp,[768+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[144+rsp]  ; S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S2, S2, in2_y);

	lea	rbp,[624+rsp]
	lea	rdi,[240+rsp]  ; R = S2 - S1
	call	__ecp_nistz384_sub_fromq  ; p384_sub(R, S2, in1_y);

	mov	r14,QWORD[((0+192))+rsp]
	mov	r15,QWORD[((8+192))+rsp]
	mov	r8,QWORD[((16+192))+rsp]
	mov	r9,QWORD[((24+192))+rsp]
	mov	r10,QWORD[((32+192))+rsp]
	mov	r11,QWORD[((40+192))+rsp]
	lea	rdi,[288+rsp]  ; H^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Hsqr, H);

	mov	r14,QWORD[((0+240))+rsp]
	mov	r15,QWORD[((8+240))+rsp]
	mov	r8,QWORD[((16+240))+rsp]
	mov	r9,QWORD[((24+240))+rsp]
	mov	r10,QWORD[((32+240))+rsp]
	mov	r11,QWORD[((40+240))+rsp]
	lea	rdi,[384+rsp]  ; R^2
	call	__ecp_nistz384_sqr_montq  ; p384_sqr_mont(Rsqr, R);

	mov	rcx,QWORD[288+rsp]
	lea	rbp,[288+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[336+rsp]  ; H^3
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(Hcub, Hsqr, H);

	mov	rcx,QWORD[576+rsp]
	lea	rbp,[576+rsp]
	lea	rsi,[288+rsp]
	lea	rdi,[96+rsp]  ; U1*H^2
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(U2, in1_x, Hsqr);

	xor	r12,r12
	add	r14,r14  ; a0:a5+a0:a5
	adc	r15,r15
	adc	r8,r8
	adc	r9,r9
	adc	r10,r10
	adc	r11,r11
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
; lea	288(%rsp), %rdi	# 2*U1*H^2
; call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	lea	rbp,[384+rsp]
	lea	rdi,[432+rsp]
	call	__ecp_nistz384_subq  ; p384_sub(res_x, Rsqr, Hsqr);

	lea	rbp,[336+rsp]
	lea	rdi,[432+rsp]
	call	__ecp_nistz384_sub_fromq  ; p384_sub(res_x, res_x, Hcub);

	lea	rbp,[96+rsp]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_subq  ; p384_sub(H, U2, res_x);

	mov	rcx,QWORD[624+rsp]
	lea	rbp,[624+rsp]
	lea	rsi,[336+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(S2, Hcub, in1_y);

	mov	rcx,QWORD[240+rsp]
	lea	rbp,[240+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_mul_montq  ; p384_mul_mont(H, H, R);

	lea	rbp,[144+rsp]
	lea	rdi,[480+rsp]
	call	__ecp_nistz384_sub_fromq  ; p384_sub(res_y, H, S2);

	movq	rdi,xmm0  ; restore %rdi

	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+0))+rsp]
	pand	xmm1,XMMWORD[(($L$ONE_mont+0))]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+16))+rsp]
	pand	xmm1,XMMWORD[(($L$ONE_mont+16))]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+32))+rsp]
	pand	xmm1,XMMWORD[(($L$ONE_mont+32))]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((432+0))+rsp]
	pand	xmm1,XMMWORD[((720+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((576+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((432+16))+rsp]
	pand	xmm1,XMMWORD[((720+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((576+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((432+32))+rsp]
	pand	xmm1,XMMWORD[((720+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((576+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((480+0))+rsp]
	pand	xmm1,XMMWORD[((768+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((624+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((480+16))+rsp]
	pand	xmm1,XMMWORD[((768+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((624+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((480+32))+rsp]
	pand	xmm1,XMMWORD[((768+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((624+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+32)+rdi],xmm1

	lea	rsi,[872+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$add_affineq_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_point_add_affine_nohw:

ALIGN	32
__ecp_nistz384_add_tox:

	xor	r12,r12
	add	r14,QWORD[rbp]
	adc	r15,QWORD[8+rbp]
	adc	r8,QWORD[16+rbp]
	adc	r9,QWORD[24+rbp]
	adc	r10,QWORD[32+rbp]
	adc	r11,QWORD[40+rbp]
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret




ALIGN	32
__ecp_nistz384_sub_fromx:

	sub	r14,QWORD[rbp]
	sbb	r15,QWORD[8+rbp]
	sbb	r8,QWORD[16+rbp]
	sbb	r9,QWORD[24+rbp]
	sbb	r10,QWORD[32+rbp]
	sbb	r11,QWORD[40+rbp]
	sbb	r12,r12
	mov	rax,r12
	and	rax,QWORD[(($L$ONE_mont+0))]
	mov	rcx,r12
	and	rcx,QWORD[(($L$ONE_mont+8))]
	mov	rdx,r12
	and	rdx,QWORD[(($L$ONE_mont+16))]
	sub	r14,rax
	sbb	r15,rcx
	sbb	r8,rdx
	sbb	r9,0
	sbb	r10,0
	sbb	r11,0
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret



; __ecp_nistz384_sub computes b-a, where b is loaded from $b_ptr. Unlike in
; the P-256 code, six limbs leave no room to pass b in registers.

ALIGN	32
__ecp_nistz384_subx:

	mov	rax,QWORD[rbp]
	sub	rax,r14
	mov	r14,rax
	mov	rax,QWORD[8+rbp]
	sbb	rax,r15
	mov	r15,rax
	mov	rax,QWORD[16+rbp]
	sbb	rax,r8
	mov	r8,rax
	mov	rax,QWORD[24+rbp]
	sbb	rax,r9
	mov	r9,rax
	mov	rax,QWORD[32+rbp]
	sbb	rax,r10
	mov	r10,rax
	mov	rax,QWORD[40+rbp]
	sbb	rax,r11
	mov	r11,rax
	sbb	r12,r12
	mov	rax,r12
	and	rax,QWORD[(($L$ONE_mont+0))]
	mov	rcx,r12
	and	rcx,QWORD[(($L$ONE_mont+8))]
	mov	rdx,r12
	and	rdx,QWORD[(($L$ONE_mont+16))]
	sub	r14,rax
	sbb	r15,rcx
	sbb	r8,rdx
	sbb	r9,0
	sbb	r10,0
	sbb	r11,0
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret




ALIGN	32
__ecp_nistz384_mul_by_2x:

	xor	r12,r12
	add	r14,r14  ; a0:a5+a0:a5
	adc	r15,r15
	adc	r8,r8
	adc	r9,r9
	adc	r10,r10
	adc	r11,r11
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	ret


global	ecp_nistz384_point_double_adx

ALIGN	32
ecp_nistz384_point_double_adx:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_point_double_adx:
	mov	rdi,rcx
	mov	rsi,rdx



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,344

$L$point_doublex_body:

$L$point_double_shortcutx:
	movdqu	xmm0,XMMWORD[rsi]  ; copy	*(P384_POINT *)%rsi.x
	movdqu	xmm1,XMMWORD[16+rsi]
	movdqu	xmm2,XMMWORD[32+rsi]
	mov	r14,QWORD[((48+0))+rsi]  ; load in_y in "6-7-0-1-2-3" order
	mov	r15,QWORD[((48+8))+rsi]
	mov	r8,QWORD[((48+16))+rsi]
	mov	r9,QWORD[((48+24))+rsi]
	mov	r10,QWORD[((48+32))+rsi]
	mov	r11,QWORD[((48+40))+rsi]
	movdqa	XMMWORD[240+rsp],xmm0
	movdqa	XMMWORD[(240+16)+rsp],xmm1
	movdqa	XMMWORD[(240+32)+rsp],xmm2
	lea	rax,[48+rdi]
	lea	rbx,[96+rdi]
	movq	xmm0,rdi
	movq	xmm1,rax
	movq	xmm2,rbx
	movq	xmm3,rsi

	lea	rdi,[96+rsp]
	call	__ecp_nistz384_mul_by_2x  ; p384_mul_by_2(S, in_y);

	movq	rsi,xmm3
	mov	r14,QWORD[((0+96))+rsi]
	mov	r15,QWORD[((8+96))+rsi]
	mov	r8,QWORD[((16+96))+rsi]
	mov	r9,QWORD[((24+96))+rsi]
	mov	r10,QWORD[((32+96))+rsi]
	mov	r11,QWORD[((40+96))+rsi]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Zsqr, in_z);

	mov	r14,QWORD[((0+96))+rsp]
	mov	r15,QWORD[((8+96))+rsp]
	mov	r8,QWORD[((16+96))+rsp]
	mov	r9,QWORD[((24+96))+rsp]
	mov	r10,QWORD[((32+96))+rsp]
	mov	r11,QWORD[((40+96))+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(S, S);

	movq	rbp,xmm3
	mov	rdx,QWORD[48+rbp]
	lea	rsi,[96+rbp]
	lea	rbp,[48+rbp]
	movq	rdi,xmm2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(res_z, in_z, in_y);
	call	__ecp_nistz384_mul_by_2x  ; p384_mul_by_2(res_z, res_z);

	mov	r14,QWORD[((0+240))+rsp]
	mov	r15,QWORD[((8+240))+rsp]
	mov	r8,QWORD[((16+240))+rsp]
	mov	r9,QWORD[((24+240))+rsp]
	mov	r10,QWORD[((32+240))+rsp]
	mov	r11,QWORD[((40+240))+rsp]
	lea	rbp,[192+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_add_tox  ; p384_add(M, in_x, Zsqr);

	mov	r14,QWORD[((0+240))+rsp]
	mov	r15,QWORD[((8+240))+rsp]
	mov	r8,QWORD[((16+240))+rsp]
	mov	r9,QWORD[((24+240))+rsp]
	mov	r10,QWORD[((32+240))+rsp]
	mov	r11,QWORD[((40+240))+rsp]
	lea	rbp,[192+rsp]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_sub_fromx  ; p384_sub(Zsqr, in_x, Zsqr);

	mov	r14,QWORD[((0+96))+rsp]
	mov	r15,QWORD[((8+96))+rsp]
	mov	r8,QWORD[((16+96))+rsp]
	mov	r9,QWORD[((24+96))+rsp]
	mov	r10,QWORD[((32+96))+rsp]
	mov	r11,QWORD[((40+96))+rsp]
	movq	rdi,xmm1
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(res_y, S);
	xor	r12,r12
	mov	rax,r14
	add	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	adc	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	adc	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	adc	r9,-1
	mov	rsi,r10
	adc	r10,-1
	mov	r13,r11
	adc	r11,-1
	adc	r12,0
	xor	ebp,ebp
	test	rax,1

	cmovz	r12,rbp
	cmovz	r14,rax
	cmovz	r15,rcx
	cmovz	r8,rdx
	cmovz	r9,rbx
	cmovz	r10,rsi
	cmovz	r11,r13

	shrd	r14,r15,1  ; a0:a5>>1
	shrd	r15,r8,1
	shrd	r8,r9,1
	shrd	r9,r10,1
	shrd	r10,r11,1
	shrd	r11,r12,1
	mov	QWORD[rdi],r14
	mov	QWORD[8+rdi],r15
	mov	QWORD[16+rdi],r8
	mov	QWORD[24+rdi],r9
	mov	QWORD[32+rdi],r10
	mov	QWORD[40+rdi],r11

	mov	rdx,QWORD[192+rsp]
	lea	rbp,[192+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(M, M, Zsqr);

	lea	rdi,[288+rsp]
	call	__ecp_nistz384_mul_by_2x

	lea	rbp,[144+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_add_tox  ; p384_mul_by_3(M, M);

	mov	rdx,QWORD[240+rsp]
	lea	rbp,[240+rsp]
	lea	rsi,[96+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S, S, in_x);

	lea	rdi,[288+rsp]
	call	__ecp_nistz384_mul_by_2x  ; p384_mul_by_2(tmp0, S);

	mov	r14,QWORD[((0+144))+rsp]
	mov	r15,QWORD[((8+144))+rsp]
	mov	r8,QWORD[((16+144))+rsp]
	mov	r9,QWORD[((24+144))+rsp]
	mov	r10,QWORD[((32+144))+rsp]
	mov	r11,QWORD[((40+144))+rsp]
	movq	rdi,xmm0
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(res_x, M);

	lea	rbp,[288+rsp]
	call	__ecp_nistz384_sub_fromx  ; p384_sub(res_x, res_x, tmp0);

	lea	rbp,[96+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_subx  ; p384_sub(S, S, res_x);

	mov	rdx,r14  ; harmonize sub output and mul input
	lea	rbp,[96+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[96+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S, S, M);

	movq	rbp,xmm1
	movq	rdi,xmm1
	call	__ecp_nistz384_sub_fromx  ; p384_sub(res_y, S, res_y);

	lea	rsi,[392+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$point_doublex_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_point_double_adx:
global	ecp_nistz384_point_add_adx

ALIGN	32
ecp_nistz384_point_add_adx:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_point_add_adx:
	mov	rdi,rcx
	mov	rsi,rdx
	mov	rdx,r8



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,968

$L$point_addx_body:

; copy	*(P384_POINT *)$a_ptr
	movdqu	xmm0,XMMWORD[rsi]
	movdqu	xmm1,XMMWORD[16+rsi]
	movdqu	xmm2,XMMWORD[32+rsi]
	movdqa	XMMWORD[(672+0)+rsp],xmm0
	movdqa	XMMWORD[(672+16)+rsp],xmm1
	movdqa	XMMWORD[(672+32)+rsp],xmm2
	movdqu	xmm0,XMMWORD[48+rsi]
	movdqu	xmm1,XMMWORD[64+rsi]
	movdqu	xmm2,XMMWORD[80+rsi]
	movdqa	XMMWORD[(672+48)+rsp],xmm0
	movdqa	XMMWORD[(672+64)+rsp],xmm1
	movdqa	XMMWORD[(672+80)+rsp],xmm2
	movdqu	xmm0,XMMWORD[96+rsi]
	movdqu	xmm1,XMMWORD[112+rsi]
	movdqu	xmm2,XMMWORD[128+rsi]
	movdqa	XMMWORD[(672+96)+rsp],xmm0
	movdqa	XMMWORD[(672+112)+rsp],xmm1
	movdqa	XMMWORD[(672+128)+rsp],xmm2
	movdqa	xmm5,xmm0
	por	xmm5,xmm1
	por	xmm5,xmm2
; copy	*(P384_POINT *)$b_ptr
	movdqu	xmm0,XMMWORD[rdx]
	movdqu	xmm1,XMMWORD[16+rdx]
	movdqu	xmm2,XMMWORD[32+rdx]
	movdqa	XMMWORD[(816+0)+rsp],xmm0
	movdqa	XMMWORD[(816+16)+rsp],xmm1
	movdqa	XMMWORD[(816+32)+rsp],xmm2
	movdqu	xmm0,XMMWORD[48+rdx]
	movdqu	xmm1,XMMWORD[64+rdx]
	movdqu	xmm2,XMMWORD[80+rdx]
	movdqa	XMMWORD[(816+48)+rsp],xmm0
	movdqa	XMMWORD[(816+64)+rsp],xmm1
	movdqa	XMMWORD[(816+80)+rsp],xmm2
	movdqu	xmm0,XMMWORD[96+rdx]
	movdqu	xmm1,XMMWORD[112+rdx]
	movdqu	xmm2,XMMWORD[128+rdx]
	movdqa	XMMWORD[(816+96)+rsp],xmm0
	movdqa	XMMWORD[(816+112)+rsp],xmm1
	movdqa	XMMWORD[(816+128)+rsp],xmm2
	movdqa	xmm4,xmm0
	por	xmm4,xmm1
	por	xmm4,xmm2
	pshufd	xmm3,xmm5,0xb1
	por	xmm5,xmm3
	pshufd	xmm3,xmm5,0x1e
	por	xmm5,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm5,xmm3
	pshufd	xmm5,xmm5,0
; in1infty
	pshufd	xmm3,xmm4,0xb1
	por	xmm4,xmm3
	pshufd	xmm3,xmm4,0x1e
	por	xmm4,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm4,xmm3
	pshufd	xmm4,xmm4,0
; in2infty
	movq	xmm0,rdi  ; save %rdi
	movq	xmm1,rsi  ; save %rsi

	mov	r14,QWORD[((0+912))+rsp]
	mov	r15,QWORD[((8+912))+rsp]
	mov	r8,QWORD[((16+912))+rsp]
	mov	r9,QWORD[((24+912))+rsp]
	mov	r10,QWORD[((32+912))+rsp]
	mov	r11,QWORD[((40+912))+rsp]
	lea	rdi,[240+rsp]  ; Z2^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Z2sqr, in2_z);

	mov	r14,QWORD[((0+768))+rsp]
	mov	r15,QWORD[((8+768))+rsp]
	mov	r8,QWORD[((16+768))+rsp]
	mov	r9,QWORD[((24+768))+rsp]
	mov	r10,QWORD[((32+768))+rsp]
	mov	r11,QWORD[((40+768))+rsp]
	lea	rdi,[144+rsp]  ; Z1^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Z1sqr, in1_z);

	mov	rdx,QWORD[912+rsp]
	lea	rbp,[912+rsp]
	lea	rsi,[240+rsp]
	lea	rdi,[432+rsp]  ; S1 = Z2^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S1, Z2sqr, in2_z);

	mov	rdx,QWORD[768+rsp]
	lea	rbp,[768+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[480+rsp]  ; S2 = Z1^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S2, Z1sqr, in1_z);

	mov	rdx,QWORD[720+rsp]
	lea	rbp,[720+rsp]
	lea	rsi,[432+rsp]
	lea	rdi,[432+rsp]  ; S1 = Y1*Z2^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S1, S1, in1_y);

	mov	rdx,QWORD[864+rsp]
	lea	rbp,[864+rsp]
	lea	rsi,[480+rsp]
	lea	rdi,[480+rsp]  ; S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S2, S2, in2_y);

	lea	rbp,[432+rsp]
	lea	rdi,[192+rsp]  ; R = S2 - S1
	call	__ecp_nistz384_sub_fromx  ; p384_sub(R, S2, S1);

	or	r14,r15  ; see if result is zero
	movdqa	xmm2,xmm4
	or	r14,r8
	or	r14,r9
	or	r14,r10
	or	r14,r11
	por	xmm2,xmm5  ; in1infty || in2infty
	movq	xmm3,r14

	mov	rdx,QWORD[672+rsp]
	lea	rbp,[672+rsp]
	lea	rsi,[240+rsp]
	lea	rdi,[336+rsp]  ; U1 = X1*Z2^2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(U1, in1_x, Z2sqr);

	mov	rdx,QWORD[816+rsp]
	lea	rbp,[816+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[384+rsp]  ; U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(U2, in2_x, Z1sqr);

	lea	rbp,[336+rsp]
	lea	rdi,[96+rsp]  ; H = U2 - U1
	call	__ecp_nistz384_sub_fromx  ; p384_sub(H, U2, U1);

	or	r14,r15  ; see if result is zero
	or	r14,r8
	or	r14,r9
	or	r14,r10
	or	r14,r11  ; !is_equal(U1, U2)

	movq	r8,xmm2
	movq	r9,xmm3
	or	r14,r8
	DB	0x3e  ; predict taken
	jnz	NEAR $L$add_proceedx  ; !is_equal(U1, U2) || in1infty || in2infty

; We now know A = B or A = -B and neither is infinity. Compare the
; y-coordinates via S1 and S2.
	test	r9,r9
	jz	NEAR $L$add_doublex  ; is_equal(S1, S2)

; A = -B, so the result is infinity.
; 
; TODO(davidben): Does .Ladd_proceed handle this case? It seems to, in
; which case we should eliminate this special-case and simplify the
; timing analysis.
	movq	rdi,xmm0  ; restore %rdi
	pxor	xmm0,xmm0
	movdqu	XMMWORD[rdi],xmm0
	movdqu	XMMWORD[16+rdi],xmm0
	movdqu	XMMWORD[32+rdi],xmm0
	movdqu	XMMWORD[48+rdi],xmm0
	movdqu	XMMWORD[64+rdi],xmm0
	movdqu	XMMWORD[80+rdi],xmm0
	movdqu	XMMWORD[96+rdi],xmm0
	movdqu	XMMWORD[112+rdi],xmm0
	movdqu	XMMWORD[128+rdi],xmm0
	jmp	NEAR $L$add_donex

ALIGN	32
$L$add_doublex:
	movq	rsi,xmm1  ; restore %rsi
	movq	rdi,xmm0  ; restore %rdi
	add	rsp,624  ; difference in frame sizes

	jmp	NEAR $L$point_double_shortcutx


ALIGN	32
$L$add_proceedx:
	mov	r14,QWORD[((0+192))+rsp]
	mov	r15,QWORD[((8+192))+rsp]
	mov	r8,QWORD[((16+192))+rsp]
	mov	r9,QWORD[((24+192))+rsp]
	mov	r10,QWORD[((32+192))+rsp]
	mov	r11,QWORD[((40+192))+rsp]
	lea	rdi,[240+rsp]  ; R^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Rsqr, R);

	mov	rdx,QWORD[768+rsp]
	lea	rbp,[768+rsp]
	lea	rsi,[96+rsp]
	lea	rdi,[624+rsp]  ; Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(res_z, H, in1_z);

	mov	r14,QWORD[((0+96))+rsp]
	mov	r15,QWORD[((8+96))+rsp]
	mov	r8,QWORD[((16+96))+rsp]
	mov	r9,QWORD[((24+96))+rsp]
	mov	r10,QWORD[((32+96))+rsp]
	mov	r11,QWORD[((40+96))+rsp]
	lea	rdi,[144+rsp]  ; H^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Hsqr, H);

	mov	rdx,QWORD[912+rsp]
	lea	rbp,[912+rsp]
	lea	rsi,[624+rsp]
	lea	rdi,[624+rsp]  ; Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(res_z, res_z, in2_z);

	mov	rdx,QWORD[96+rsp]
	lea	rbp,[96+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[288+rsp]  ; H^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(Hcub, Hsqr, H);

	mov	rdx,QWORD[336+rsp]
	lea	rbp,[336+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[384+rsp]  ; U1*H^2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(U2, U1, Hsqr);

	xor	r12,r12
	add	r14,r14  ; a0:a5+a0:a5
	adc	r15,r15
	adc	r8,r8
	adc	r9,r9
	adc	r10,r10
	adc	r11,r11
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
; lea	144(%rsp), %rdi	# 2*U1*H^2
; call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	lea	rbp,[240+rsp]
	lea	rdi,[528+rsp]
	call	__ecp_nistz384_subx  ; p384_sub(res_x, Rsqr, Hsqr);

	lea	rbp,[288+rsp]
	lea	rdi,[528+rsp]
	call	__ecp_nistz384_sub_fromx  ; p384_sub(res_x, res_x, Hcub);

	lea	rbp,[384+rsp]
	lea	rdi,[576+rsp]
	call	__ecp_nistz384_subx  ; p384_sub(res_y, U2, res_x);

	mov	rdx,QWORD[288+rsp]
	lea	rbp,[288+rsp]
	lea	rsi,[432+rsp]
	lea	rdi,[480+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S2, S1, Hcub);

	mov	rdx,QWORD[576+rsp]
	lea	rbp,[576+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[576+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(res_y, R, res_y);

	lea	rbp,[480+rsp]
	lea	rdi,[576+rsp]
	call	__ecp_nistz384_sub_fromx  ; p384_sub(res_y, res_y, S2);

	movq	rdi,xmm0  ; restore %rdi

	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((624+0))+rsp]
	pand	xmm1,XMMWORD[((912+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((768+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((624+16))+rsp]
	pand	xmm1,XMMWORD[((912+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((768+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((624+32))+rsp]
	pand	xmm1,XMMWORD[((912+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((768+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+0))+rsp]
	pand	xmm1,XMMWORD[((816+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+16))+rsp]
	pand	xmm1,XMMWORD[((816+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+32))+rsp]
	pand	xmm1,XMMWORD[((816+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((576+0))+rsp]
	pand	xmm1,XMMWORD[((864+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((720+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((576+16))+rsp]
	pand	xmm1,XMMWORD[((864+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((720+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((576+32))+rsp]
	pand	xmm1,XMMWORD[((864+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((720+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+32)+rdi],xmm1

$L$add_donex:
	lea	rsi,[1016+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$point_addx_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_point_add_adx:
global	ecp_nistz384_point_add_affine_adx

ALIGN	32
ecp_nistz384_point_add_affine_adx:
	mov	QWORD[8+rsp],rdi	;WIN64 prologue
	mov	QWORD[16+rsp],rsi
	mov	rax,rsp
$L$SEH_begin_ecp_nistz384_point_add_affine_adx:
	mov	rdi,rcx
	mov	rsi,rdx
	mov	rdx,r8



_CET_ENDBR
	push	rbp

	push	rbx

	push	r12

	push	r13

	push	r14

	push	r15

	sub	rsp,824

$L$add_affinex_body:

; copy	*(P384_POINT *)$a_ptr
	movdqu	xmm0,XMMWORD[rsi]
	movdqu	xmm1,XMMWORD[16+rsi]
	movdqu	xmm2,XMMWORD[32+rsi]
	movdqa	XMMWORD[(576+0)+rsp],xmm0
	movdqa	XMMWORD[(576+16)+rsp],xmm1
	movdqa	XMMWORD[(576+32)+rsp],xmm2
	movdqu	xmm0,XMMWORD[48+rsi]
	movdqu	xmm1,XMMWORD[64+rsi]
	movdqu	xmm2,XMMWORD[80+rsi]
	movdqa	XMMWORD[(576+48)+rsp],xmm0
	movdqa	XMMWORD[(576+64)+rsp],xmm1
	movdqa	XMMWORD[(576+80)+rsp],xmm2
	movdqu	xmm0,XMMWORD[96+rsi]
	movdqu	xmm1,XMMWORD[112+rsi]
	movdqu	xmm2,XMMWORD[128+rsi]
	movdqa	XMMWORD[(576+96)+rsp],xmm0
	movdqa	XMMWORD[(576+112)+rsp],xmm1
	movdqa	XMMWORD[(576+128)+rsp],xmm2
	movdqa	xmm5,xmm0
	por	xmm5,xmm1
	por	xmm5,xmm2
; copy	*(P384_POINT_AFFINE *)$b_ptr
	movdqu	xmm0,XMMWORD[rdx]
	movdqu	xmm1,XMMWORD[16+rdx]
	movdqu	xmm2,XMMWORD[32+rdx]
	movdqa	XMMWORD[(720+0)+rsp],xmm0
	movdqa	XMMWORD[(720+16)+rsp],xmm1
	movdqa	XMMWORD[(720+32)+rsp],xmm2
	movdqa	xmm4,xmm0
	por	xmm4,xmm1
	por	xmm4,xmm2
	movdqu	xmm0,XMMWORD[48+rdx]
	movdqu	xmm1,XMMWORD[64+rdx]
	movdqu	xmm2,XMMWORD[80+rdx]
	movdqa	XMMWORD[(720+48)+rsp],xmm0
	movdqa	XMMWORD[(720+64)+rsp],xmm1
	movdqa	XMMWORD[(720+80)+rsp],xmm2
	por	xmm4,xmm0
	por	xmm4,xmm1
	por	xmm4,xmm2
	pshufd	xmm3,xmm5,0xb1
	por	xmm5,xmm3
	pshufd	xmm3,xmm5,0x1e
	por	xmm5,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm5,xmm3
	pshufd	xmm5,xmm5,0
; in1infty
	pshufd	xmm3,xmm4,0xb1
	por	xmm4,xmm3
	pshufd	xmm3,xmm4,0x1e
	por	xmm4,xmm3
	pxor	xmm3,xmm3
	pcmpeqd	xmm4,xmm3
	pshufd	xmm4,xmm4,0
; in2infty
	movq	xmm0,rdi  ; save %rdi

	mov	r14,QWORD[((0+672))+rsp]
	mov	r15,QWORD[((8+672))+rsp]
	mov	r8,QWORD[((16+672))+rsp]
	mov	r9,QWORD[((24+672))+rsp]
	mov	r10,QWORD[((32+672))+rsp]
	mov	r11,QWORD[((40+672))+rsp]
	lea	rdi,[144+rsp]  ; Z1^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Z1sqr, in1_z);

	mov	rdx,r14  ; harmonize sqr output and mul input
	lea	rbp,[144+rsp]
	lea	rsi,[720+rsp]
	lea	rdi,[96+rsp]  ; U2 = X2*Z1^2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(U2, Z1sqr, in2_x);

	lea	rbp,[576+rsp]
	lea	rdi,[192+rsp]  ; H = U2 - U1
	call	__ecp_nistz384_sub_fromx  ; p384_sub(H, U2, in1_x);

	mov	rdx,QWORD[672+rsp]
	lea	rbp,[672+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[144+rsp]  ; S2 = Z1^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S2, Z1sqr, in1_z);

	mov	rdx,QWORD[672+rsp]
	lea	rbp,[672+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[528+rsp]  ; Z3 = H*Z1*Z2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(res_z, H, in1_z);

	mov	rdx,QWORD[768+rsp]
	lea	rbp,[768+rsp]
	lea	rsi,[144+rsp]
	lea	rdi,[144+rsp]  ; S2 = Y2*Z1^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S2, S2, in2_y);

	lea	rbp,[624+rsp]
	lea	rdi,[240+rsp]  ; R = S2 - S1
	call	__ecp_nistz384_sub_fromx  ; p384_sub(R, S2, in1_y);

	mov	r14,QWORD[((0+192))+rsp]
	mov	r15,QWORD[((8+192))+rsp]
	mov	r8,QWORD[((16+192))+rsp]
	mov	r9,QWORD[((24+192))+rsp]
	mov	r10,QWORD[((32+192))+rsp]
	mov	r11,QWORD[((40+192))+rsp]
	lea	rdi,[288+rsp]  ; H^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Hsqr, H);

	mov	r14,QWORD[((0+240))+rsp]
	mov	r15,QWORD[((8+240))+rsp]
	mov	r8,QWORD[((16+240))+rsp]
	mov	r9,QWORD[((24+240))+rsp]
	mov	r10,QWORD[((32+240))+rsp]
	mov	r11,QWORD[((40+240))+rsp]
	lea	rdi,[384+rsp]  ; R^2
	call	__ecp_nistz384_sqr_montx  ; p384_sqr_mont(Rsqr, R);

	mov	rdx,QWORD[288+rsp]
	lea	rbp,[288+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[336+rsp]  ; H^3
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(Hcub, Hsqr, H);

	mov	rdx,QWORD[576+rsp]
	lea	rbp,[576+rsp]
	lea	rsi,[288+rsp]
	lea	rdi,[96+rsp]  ; U1*H^2
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(U2, in1_x, Hsqr);

	xor	r12,r12
	add	r14,r14  ; a0:a5+a0:a5
	adc	r15,r15
	adc	r8,r8
	adc	r9,r9
	adc	r10,r10
	adc	r11,r11
	adc	r12,0

	mov	rax,r14
	sub	r14,QWORD[(($L$poly+0))]
	mov	rcx,r15
	sbb	r15,QWORD[(($L$poly+8))]
	mov	rdx,r8
	sbb	r8,QWORD[(($L$poly+16))]
	mov	rbx,r9
	sbb	r9,-1
	mov	rsi,r10
	sbb	r10,-1
	mov	r13,r11
	sbb	r11,-1
	sbb	r12,0

	cmovc	r14,rax
	cmovc	r15,rcx
	cmovc	r8,rdx
	cmovc	r9,rbx
	cmovc	r10,rsi
	cmovc	r11,r13
; lea	288(%rsp), %rdi	# 2*U1*H^2
; call	__ecp_nistz384_mul_by_2	# ecp_nistz384_mul_by_2(Hsqr, U2);

	lea	rbp,[384+rsp]
	lea	rdi,[432+rsp]
	call	__ecp_nistz384_subx  ; p384_sub(res_x, Rsqr, Hsqr);

	lea	rbp,[336+rsp]
	lea	rdi,[432+rsp]
	call	__ecp_nistz384_sub_fromx  ; p384_sub(res_x, res_x, Hcub);

	lea	rbp,[96+rsp]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_subx  ; p384_sub(H, U2, res_x);

	mov	rdx,QWORD[624+rsp]
	lea	rbp,[624+rsp]
	lea	rsi,[336+rsp]
	lea	rdi,[144+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(S2, Hcub, in1_y);

	mov	rdx,QWORD[240+rsp]
	lea	rbp,[240+rsp]
	lea	rsi,[192+rsp]
	lea	rdi,[192+rsp]
	call	__ecp_nistz384_mul_montx  ; p384_mul_mont(H, H, R);

	lea	rbp,[144+rsp]
	lea	rdi,[480+rsp]
	call	__ecp_nistz384_sub_fromx  ; p384_sub(res_y, H, S2);

	movq	rdi,xmm0  ; restore %rdi

	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+0))+rsp]
	pand	xmm1,XMMWORD[(($L$ONE_mont+0))]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+16))+rsp]
	pand	xmm1,XMMWORD[(($L$ONE_mont+16))]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_z, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((528+32))+rsp]
	pand	xmm1,XMMWORD[(($L$ONE_mont+32))]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_z, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((672+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(96+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((432+0))+rsp]
	pand	xmm1,XMMWORD[((720+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((576+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((432+16))+rsp]
	pand	xmm1,XMMWORD[((720+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((576+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_x, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((432+32))+rsp]
	pand	xmm1,XMMWORD[((720+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_x, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((576+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(0+32)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((480+0))+rsp]
	pand	xmm1,XMMWORD[((768+0))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((624+0))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+0)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((480+16))+rsp]
	pand	xmm1,XMMWORD[((768+16))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((624+16))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+16)+rdi],xmm1
	movdqa	xmm0,xmm5  ; copy_conditional(res_y, in2, in1infty);
	movdqa	xmm1,xmm5
	pandn	xmm0,XMMWORD[((480+32))+rsp]
	pand	xmm1,XMMWORD[((768+32))+rsp]
	por	xmm1,xmm0
	movdqa	xmm0,xmm4  ; copy_conditional(res_y, in1, in2infty);
	pandn	xmm0,xmm1
	movdqa	xmm1,xmm4
	pand	xmm1,XMMWORD[((624+32))+rsp]
	por	xmm1,xmm0
	movdqu	XMMWORD[(48+32)+rdi],xmm1

	lea	rsi,[872+rsp]

	mov	r15,QWORD[((-48))+rsi]

	mov	r14,QWORD[((-40))+rsi]

	mov	r13,QWORD[((-32))+rsi]

	mov	r12,QWORD[((-24))+rsi]

	mov	rbx,QWORD[((-16))+rsi]

	mov	rbp,QWORD[((-8))+rsi]

	lea	rsp,[rsi]

$L$add_affinex_epilogue:
	mov	rdi,QWORD[8+rsp]	;WIN64 epilogue
	mov	rsi,QWORD[16+rsp]
	ret

$L$SEH_end_ecp_nistz384_point_add_affine_adx:
EXTERN	__imp_RtlVirtualUnwind


ALIGN	16
short_handler:
	push	rsi
	push	rdi
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	pushfq
	sub	rsp,64

	mov	rax,QWORD[120+r8]  ; pull context->Rax
	mov	rbx,QWORD[248+r8]  ; pull context->Rip

	mov	rsi,QWORD[8+r9]  ; disp->ImageBase
	mov	r11,QWORD[56+r9]  ; disp->HandlerData

	mov	r10d,DWORD[r11]  ; HandlerData[0]
	lea	r10,[r10*1+rsi]  ; end of prologue label
	cmp	rbx,r10  ; context->Rip<end of prologue label
	jb	NEAR $L$common_seh_tail

	mov	rax,QWORD[152+r8]  ; pull context->Rsp

	mov	r10d,DWORD[4+r11]  ; HandlerData[1]
	lea	r10,[r10*1+rsi]  ; epilogue label
	cmp	rbx,r10  ; context->Rip>=epilogue label
	jae	NEAR $L$common_seh_tail

	lea	rax,[16+rax]

	mov	r12,QWORD[((-8))+rax]
	mov	r13,QWORD[((-16))+rax]
	mov	QWORD[216+r8],r12  ; restore context->R12
	mov	QWORD[224+r8],r13  ; restore context->R13

	jmp	NEAR $L$common_seh_tail



ALIGN	16
full_handler:
	push	rsi
	push	rdi
	push	rbx
	push	rbp
	push	r12
	push	r13
	push	r14
	push	r15
	pushfq
	sub	rsp,64

	mov	rax,QWORD[120+r8]  ; pull context->Rax
	mov	rbx,QWORD[248+r8]  ; pull context->Rip

	mov	rsi,QWORD[8+r9]  ; disp->ImageBase
	mov	r11,QWORD[56+r9]  ; disp->HandlerData

	mov	r10d,DWORD[r11]  ; HandlerData[0]
	lea	r10,[r10*1+rsi]  ; end of prologue label
	cmp	rbx,r10  ; context->Rip<end of prologue label
	jb	NEAR $L$common_seh_tail

	mov	rax,QWORD[152+r8]  ; pull context->Rsp

	mov	r10d,DWORD[4+r11]  ; HandlerData[1]
	lea	r10,[r10*1+rsi]  ; epilogue label
	cmp	rbx,r10  ; context->Rip>=epilogue label
	jae	NEAR $L$common_seh_tail

	mov	r10d,DWORD[8+r11]  ; HandlerData[2]
	lea	rax,[r10*1+rax]

	mov	rbp,QWORD[((-8))+rax]
	mov	rbx,QWORD[((-16))+rax]
	mov	r12,QWORD[((-24))+rax]
	mov	r13,QWORD[((-32))+rax]
	mov	r14,QWORD[((-40))+rax]
	mov	r15,QWORD[((-48))+rax]
	mov	QWORD[144+r8],rbx  ; restore context->Rbx
	mov	QWORD[160+r8],rbp  ; restore context->Rbp
	mov	QWORD[216+r8],r12  ; restore context->R12
	mov	QWORD[224+r8],r13  ; restore context->R13
	mov	QWORD[232+r8],r14  ; restore context->R14
	mov	QWORD[240+r8],r15  ; restore context->R15

$L$common_seh_tail:
	mov	rdi,QWORD[8+rax]
	mov	rsi,QWORD[16+rax]
	mov	QWORD[152+r8],rax  ; restore context->Rsp
	mov	QWORD[168+r8],rsi  ; restore context->Rsi
	mov	QWORD[176+r8],rdi  ; restore context->Rdi

	mov	rdi,QWORD[40+r9]  ; disp->ContextRecord
	mov	rsi,r8  ; context
	mov	ecx,154  ; sizeof(CONTEXT)
	DD	0xa548f3fc  ; cld; rep movsq

	mov	rsi,r9
	xor	rcx,rcx  ; arg1, UNW_FLAG_NHANDLER
	mov	rdx,QWORD[8+rsi]  ; arg2, disp->ImageBase
	mov	r8,QWORD[rsi]  ; arg3, disp->ControlPc
	mov	r9,QWORD[16+rsi]  ; arg4, disp->FunctionEntry
	mov	r10,QWORD[40+rsi]  ; disp->ContextRecord
	lea	r11,[56+rsi]  ; &disp->HandlerData
	lea	r12,[24+rsi]  ; &disp->EstablisherFrame
	mov	QWORD[32+rsp],r10  ; arg5
	mov	QWORD[40+rsp],r11  ; arg6
	mov	QWORD[48+rsp],r12  ; arg7
	mov	QWORD[56+rsp],rcx  ; arg8, (NULL)
	call	QWORD[__imp_RtlVirtualUnwind]

	mov	eax,1  ; ExceptionContinueSearch
	add	rsp,64
	popfq
	pop	r15
	pop	r14
	pop	r13
	pop	r12
	pop	rbp
	pop	rbx
	pop	rdi
	pop	rsi
	ret


section	.pdata rdata align=4
ALIGN	4
	DD	$L$SEH_begin_ecp_nistz384_neg wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_neg wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_neg wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_mul_mont_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_mul_mont_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_mul_mont_nohw wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_sqr_mont_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_sqr_mont_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_sqr_mont_nohw wrt ..imagebase
	DD	$L$SEH_begin_ecp_nistz384_mul_mont_adx wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_mul_mont_adx wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_mul_mont_adx wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_sqr_mont_adx wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_sqr_mont_adx wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_sqr_mont_adx wrt ..imagebase
	DD	$L$SEH_begin_ecp_nistz384_select_w5_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_select_w5_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_select_wX_nohw wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_select_affine_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_select_affine_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_select_wX_nohw wrt ..imagebase
	DD	$L$SEH_begin_ecp_nistz384_select_w5_avx2 wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_select_w5_avx2 wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_select_wX_avx2 wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_select_affine_avx2 wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_select_affine_avx2 wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_select_wX_avx2 wrt ..imagebase
	DD	$L$SEH_begin_ecp_nistz384_point_double_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_point_double_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_point_double_nohw wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_point_add_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_point_add_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_point_add_nohw wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_point_add_affine_nohw wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_point_add_affine_nohw wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_point_add_affine_nohw wrt ..imagebase
	DD	$L$SEH_begin_ecp_nistz384_point_double_adx wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_point_double_adx wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_point_double_adx wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_point_add_adx wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_point_add_adx wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_point_add_adx wrt ..imagebase

	DD	$L$SEH_begin_ecp_nistz384_point_add_affine_adx wrt ..imagebase
	DD	$L$SEH_end_ecp_nistz384_point_add_affine_adx wrt ..imagebase
	DD	$L$SEH_info_ecp_nistz384_point_add_affine_adx wrt ..imagebase

section	.xdata rdata align=8
ALIGN	8
$L$SEH_info_ecp_nistz384_neg:
	DB	9,0,0,0
	DD	short_handler wrt ..imagebase
	DD	$L$neg_body wrt ..imagebase,$L$neg_epilogue wrt ..imagebase  ; HandlerData[]
$L$SEH_info_ecp_nistz384_mul_mont_nohw:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$mulq_body wrt ..imagebase,$L$mulq_epilogue wrt ..imagebase  ; HandlerData[]
	DD	48+8+48,0
$L$SEH_info_ecp_nistz384_sqr_mont_nohw:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$sqrq_body wrt ..imagebase,$L$sqrq_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+8+48,0
$L$SEH_info_ecp_nistz384_mul_mont_adx:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$mulx_body wrt ..imagebase,$L$mulx_epilogue wrt ..imagebase  ; HandlerData[]
	DD	48+8+48,0
$L$SEH_info_ecp_nistz384_sqr_mont_adx:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$sqrx_body wrt ..imagebase,$L$sqrx_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+8+48,0
$L$SEH_info_ecp_nistz384_select_wX_nohw:
	DB	0x01,0x33,0x16,0x00
	DB	0x33,0xf8,0x09,0x00  ; movaps 0x90(rsp),xmm15
	DB	0x2e,0xe8,0x08,0x00  ; movaps 0x80(rsp),xmm14
	DB	0x29,0xd8,0x07,0x00  ; movaps 0x70(rsp),xmm13
	DB	0x24,0xc8,0x06,0x00  ; movaps 0x60(rsp),xmm12
	DB	0x1f,0xb8,0x05,0x00  ; movaps 0x50(rsp),xmm11
	DB	0x1a,0xa8,0x04,0x00  ; movaps 0x40(rsp),xmm10
	DB	0x15,0x98,0x03,0x00  ; movaps 0x30(rsp),xmm9
	DB	0x10,0x88,0x02,0x00  ; movaps 0x20(rsp),xmm8
	DB	0x0c,0x78,0x01,0x00  ; movaps 0x10(rsp),xmm7
	DB	0x08,0x68,0x00,0x00  ; movaps 0x00(rsp),xmm6
	DB	0x04,0x01,0x15,0x00  ; sub	rsp,0xa8
ALIGN	8
$L$SEH_info_ecp_nistz384_select_wX_avx2:
	DB	0x01,0x36,0x17,0x0b
	DB	0x36,0xf8,0x09,0x00  ; vmovaps 0x90(rsp),xmm15
	DB	0x31,0xe8,0x08,0x00  ; vmovaps 0x80(rsp),xmm14
	DB	0x2c,0xd8,0x07,0x00  ; vmovaps 0x70(rsp),xmm13
	DB	0x27,0xc8,0x06,0x00  ; vmovaps 0x60(rsp),xmm12
	DB	0x22,0xb8,0x05,0x00  ; vmovaps 0x50(rsp),xmm11
	DB	0x1d,0xa8,0x04,0x00  ; vmovaps 0x40(rsp),xmm10
	DB	0x18,0x98,0x03,0x00  ; vmovaps 0x30(rsp),xmm9
	DB	0x13,0x88,0x02,0x00  ; vmovaps 0x20(rsp),xmm8
	DB	0x0e,0x78,0x01,0x00  ; vmovaps 0x10(rsp),xmm7
	DB	0x09,0x68,0x00,0x00  ; vmovaps 0x00(rsp),xmm6
	DB	0x04,0x01,0x15,0x00  ; sub	  rsp,0xa8
	DB	0x00,0xb3,0x00,0x00  ; set_frame r11
ALIGN	8
$L$SEH_info_ecp_nistz384_point_double_nohw:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$point_doubleq_body wrt ..imagebase,$L$point_doubleq_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+48*5+56,0
$L$SEH_info_ecp_nistz384_point_add_nohw:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$point_addq_body wrt ..imagebase,$L$point_addq_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+48*18+56,0
$L$SEH_info_ecp_nistz384_point_add_affine_nohw:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$add_affineq_body wrt ..imagebase,$L$add_affineq_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+48*15+56,0
ALIGN	8
$L$SEH_info_ecp_nistz384_point_double_adx:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$point_doublex_body wrt ..imagebase,$L$point_doublex_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+48*5+56,0
$L$SEH_info_ecp_nistz384_point_add_adx:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$point_addx_body wrt ..imagebase,$L$point_addx_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+48*18+56,0
$L$SEH_info_ecp_nistz384_point_add_affine_adx:
	DB	9,0,0,0
	DD	full_handler wrt ..imagebase
	DD	$L$add_affinex_body wrt ..imagebase,$L$add_affinex_epilogue wrt ..imagebase  ; HandlerData[]
	DD	96+48*15+56,0
%else
; Work around https://bugzilla.nasm.us/show_bug.cgi?id=3392738
ret
%endif
