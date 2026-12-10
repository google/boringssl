// Copyright 2026 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef OPENSSL_HEADER_CRYPTO_FIPSMODULE_EC_P384_NISTZ_H
#define OPENSSL_HEADER_CRYPTO_FIPSMODULE_EC_P384_NISTZ_H

#include <openssl/base.h>

#include <openssl/bn.h>

#include "../../internal.h"
#include "../bn/internal.h"


#if !defined(OPENSSL_NO_ASM) &&                              \
    (defined(OPENSSL_X86_64) || defined(OPENSSL_AARCH64)) && \
    !defined(OPENSSL_SMALL)

BSSL_NAMESPACE_BEGIN

// P-384 field operations.
//
// An element mod P in P-384 is represented as a little-endian array of
// `P384_LIMBS` `BN_ULONG`s, spanning the full range of values.
//
// The following functions take fully-reduced inputs mod P and give
// fully-reduced outputs. They may be used in-place.

#define P384_LIMBS (384 / BN_BITS2)

// ecp_nistz384_neg sets `res` to -`a` mod P.
DECLARE_ASM_FUNCTION(void, ecp_nistz384_neg,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS]))

// ecp_nistz384_mul_mont sets `res` to `a` * `b` * 2^-384 mod P.
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_mul_mont_nohw,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS],
                      const BN_ULONG b[P384_LIMBS]))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_mul_mont_adx,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS],
                      const BN_ULONG b[P384_LIMBS]))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_mul_mont,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS],
                      const BN_ULONG b[P384_LIMBS]))
#endif

// ecp_nistz384_sqr_mont sets `res` to `a` * `a` * 2^-384 mod P.
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_sqr_mont_nohw,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS]))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_sqr_mont_adx,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS]))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_sqr_mont,
                     (BN_ULONG res[P384_LIMBS], const BN_ULONG a[P384_LIMBS]))
#endif


// P-384 point operations.
//
// The following functions may be used in-place. All coordinates are in the
// Montgomery domain.

// A P384_POINT represents a P-384 point in Jacobian coordinates.
typedef struct {
  BN_ULONG X[P384_LIMBS];
  BN_ULONG Y[P384_LIMBS];
  BN_ULONG Z[P384_LIMBS];
} P384_POINT;

// A P384_POINT_AFFINE represents a P-384 point in affine coordinates. Infinity
// is encoded as (0, 0).
typedef struct {
  BN_ULONG X[P384_LIMBS];
  BN_ULONG Y[P384_LIMBS];
} P384_POINT_AFFINE;

// ecp_nistz384_select_w5 sets `*val` to `in_t[index-1]` if 1 <= `index` <= 16
// and all zeros (the point at infinity) if `index` is 0. This is done in
// constant time.
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_select_w5_nohw,
                     (P384_POINT * val, const P384_POINT in_t[16], int index))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_select_w5_avx2,
                     (P384_POINT * val, const P384_POINT in_t[16], int index))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_select_w5,
                     (P384_POINT * val, const P384_POINT in_t[16], int index))
#endif

// ecp_nistz384_select_affine sets `*val` to `in_t[index-1]` if
// 1 <= `index` <= `count` and all zeros (the point at infinity) if `index` is
// 0. This is done in constant time. `in_t` must be 32-byte aligned, and `count`
// must be a positive even integer (at most INT_MAX).
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_select_affine_nohw,
                     (P384_POINT_AFFINE * val, const P384_POINT_AFFINE *in_t,
                      int index, size_t count))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_select_affine_avx2,
                     (P384_POINT_AFFINE * val, const P384_POINT_AFFINE *in_t,
                      int index, size_t count))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_select_affine,
                     (P384_POINT_AFFINE * val, const P384_POINT_AFFINE *in_t,
                      int index, size_t count))
#endif

// ecp_nistz384_point_double sets `r` to `a` doubled.
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_double_nohw,
                     (P384_POINT * r, const P384_POINT *a))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_double_adx,
                     (P384_POINT * r, const P384_POINT *a))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_double,
                     (P384_POINT * r, const P384_POINT *a))
#endif

// ecp_nistz384_point_add adds `a` to `b` and places the result in `r`.
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_add_nohw,
                     (P384_POINT * r, const P384_POINT *a, const P384_POINT *b))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_add_adx,
                     (P384_POINT * r, const P384_POINT *a, const P384_POINT *b))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_add,
                     (P384_POINT * r, const P384_POINT *a, const P384_POINT *b))
#endif

// ecp_nistz384_point_add_affine adds `a` to `b` and places the result in
// `r`. `a` and `b` must not represent the same point unless they are both
// infinity.
#if defined(OPENSSL_X86_64)
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_add_affine_adx,
                     (P384_POINT * r, const P384_POINT *a,
                      const P384_POINT_AFFINE *b))
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_add_affine_nohw,
                     (P384_POINT * r, const P384_POINT *a,
                      const P384_POINT_AFFINE *b))
#else
DECLARE_ASM_FUNCTION(void, ecp_nistz384_point_add_affine,
                     (P384_POINT * r, const P384_POINT *a,
                      const P384_POINT_AFFINE *b))
#endif

BSSL_NAMESPACE_END

#endif /* !defined(OPENSSL_NO_ASM) &&                              \
          (defined(OPENSSL_X86_64) || defined(OPENSSL_AARCH64)) && \
          !defined(OPENSSL_SMALL) */

#endif  // OPENSSL_HEADER_CRYPTO_FIPSMODULE_EC_P384_NISTZ_H
