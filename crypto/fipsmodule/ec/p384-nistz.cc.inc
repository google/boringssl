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

#include <openssl/ec.h>

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <array>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

#include "../../internal.h"
#include "../bn/internal.h"
#include "../delocate.h"
#include "internal.h"
#include "p384-nistz.h"


#if !defined(OPENSSL_NO_ASM) &&                              \
    (defined(OPENSSL_X86_64) || defined(OPENSSL_AARCH64)) && \
    !defined(OPENSSL_SMALL)

BSSL_NAMESPACE_BEGIN
namespace p384 {
namespace {

// The divstep inversion needs 128-bit integers. Without them, field inversion
// uses an addition chain and scalar inversion falls back to the generic
// implementation.
#if defined(BORINGSSL_HAS_UINT128)
#define P384_DIVSTEP_INVERSION
#endif

typedef P384_POINT_AFFINE PRECOMP384_ROW[32];

// One converted into the Montgomery domain
static const BN_ULONG ONE_MONT[P384_LIMBS] = {
    TOBN(0xffffffff, 0x00000001), TOBN(0x00000000, 0xffffffff),
    TOBN(0x00000000, 0x00000001), TOBN(0x00000000, 0x00000000),
    TOBN(0x00000000, 0x00000000), TOBN(0x00000000, 0x00000000),
};

// Precomputed tables for the default generator
#include "p384-nistz-table.h"

// Recode window to a signed digit, see `ec_GFp_nistp_recode_scalar_bits` in
// util.c for details
static crypto_word_t booth_recode_w5(crypto_word_t in) {
  crypto_word_t s, d;

  s = ~((in >> 5) - 1);
  d = (1 << 6) - in - 1;
  d = (d & s) | (in & ~s);
  d = (d >> 1) + (d & 1);

  return (d << 1) + (s & 1);
}

static crypto_word_t booth_recode_w6(crypto_word_t in) {
  crypto_word_t s, d;

  s = ~((in >> 6) - 1);
  d = (1 << 7) - in - 1;
  d = (d & s) | (in & ~s);
  d = (d >> 1) + (d & 1);

  return (d << 1) + (s & 1);
}

// copy_conditional copies `src` to `dst` if `move` is one and leaves it as-is
// if `move` is zero.
//
// WARNING: this breaks the usual convention of constant-time functions
// returning masks.
static void copy_conditional(BN_ULONG dst[P384_LIMBS],
                             const BN_ULONG src[P384_LIMBS], BN_ULONG move) {
  BN_ULONG mask1 = ((BN_ULONG)0) - move;
  BN_ULONG mask2 = ~mask1;

  dst[0] = (src[0] & mask1) ^ (dst[0] & mask2);
  dst[1] = (src[1] & mask1) ^ (dst[1] & mask2);
  dst[2] = (src[2] & mask1) ^ (dst[2] & mask2);
  dst[3] = (src[3] & mask1) ^ (dst[3] & mask2);
  dst[4] = (src[4] & mask1) ^ (dst[4] & mask2);
  dst[5] = (src[5] & mask1) ^ (dst[5] & mask2);
  if (P384_LIMBS == 12) {
    dst[6] = (src[6] & mask1) ^ (dst[6] & mask2);
    dst[7] = (src[7] & mask1) ^ (dst[7] & mask2);
    dst[8] = (src[8] & mask1) ^ (dst[8] & mask2);
    dst[9] = (src[9] & mask1) ^ (dst[9] & mask2);
    dst[10] = (src[10] & mask1) ^ (dst[10] & mask2);
    dst[11] = (src[11] & mask1) ^ (dst[11] & mask2);
  }
}

// is_not_zero returns one iff in != 0 and zero otherwise.
//
// WARNING: this breaks the usual convention of constant-time functions
// returning masks.
//
// (define-fun is_not_zero ((in (_ BitVec 64))) (_ BitVec 64)
//   (bvlshr (bvor in (bvsub #x0000000000000000 in)) #x000000000000003f)
// )
//
// (declare-fun x () (_ BitVec 64))
//
// (assert (and (= x #x0000000000000000) (= (is_not_zero x)
// #x0000000000000001))) (check-sat)
//
// (assert (and (not (= x #x0000000000000000)) (= (is_not_zero x)
// #x0000000000000000))) (check-sat)
//
static BN_ULONG is_not_zero(BN_ULONG in) {
  in |= (0 - in);
  in >>= BN_BITS2 - 1;
  return in;
}

#if defined(OPENSSL_X86_64)
// Dispatch between CPU variations. The "_adx" suffixed functions use MULX and
// RORX in addition to ADCX/ADOX. MULX and RORX are part of BMI2, not ADX, so we
// must check both capabilities.
static void ecp_nistz384_mul_mont(BN_ULONG res[P384_LIMBS],
                                  const BN_ULONG a[P384_LIMBS],
                                  const BN_ULONG b[P384_LIMBS]) {
  if (CRYPTO_is_BMI2_capable() && CRYPTO_is_ADX_capable()) {
    ecp_nistz384_mul_mont_adx(res, a, b);
  } else {
    ecp_nistz384_mul_mont_nohw(res, a, b);
  }
}

static void ecp_nistz384_sqr_mont(BN_ULONG res[P384_LIMBS],
                                  const BN_ULONG a[P384_LIMBS]) {
  if (CRYPTO_is_BMI2_capable() && CRYPTO_is_ADX_capable()) {
    ecp_nistz384_sqr_mont_adx(res, a);
  } else {
    ecp_nistz384_sqr_mont_nohw(res, a);
  }
}

static void ecp_nistz384_select_w5(P384_POINT *val, const P384_POINT in_t[16],
                                   int index) {
  if (CRYPTO_is_AVX2_capable()) {
    ecp_nistz384_select_w5_avx2(val, in_t, index);
  } else {
    ecp_nistz384_select_w5_nohw(val, in_t, index);
  }
}

static void ecp_nistz384_select_w6(P384_POINT_AFFINE *val,
                                   const P384_POINT_AFFINE in_t[32],
                                   int index) {
  if (CRYPTO_is_AVX2_capable()) {
    ecp_nistz384_select_w6_avx2(val, in_t, index);
  } else {
    ecp_nistz384_select_w6_nohw(val, in_t, index);
  }
}

static void ecp_nistz384_point_double(P384_POINT *r, const P384_POINT *a) {
  if (CRYPTO_is_BMI2_capable() && CRYPTO_is_ADX_capable()) {
    ecp_nistz384_point_double_adx(r, a);
  } else {
    ecp_nistz384_point_double_nohw(r, a);
  }
}

static void ecp_nistz384_point_add(P384_POINT *r, const P384_POINT *a,
                                   const P384_POINT *b) {
  if (CRYPTO_is_BMI2_capable() && CRYPTO_is_ADX_capable()) {
    ecp_nistz384_point_add_adx(r, a, b);
  } else {
    ecp_nistz384_point_add_nohw(r, a, b);
  }
}

static void ecp_nistz384_point_add_affine(P384_POINT *r, const P384_POINT *a,
                                          const P384_POINT_AFFINE *b) {
  if (CRYPTO_is_BMI2_capable() && CRYPTO_is_ADX_capable()) {
    ecp_nistz384_point_add_affine_adx(r, a, b);
  } else {
    ecp_nistz384_point_add_affine_nohw(r, a, b);
  }
}
#endif  // OPENSSL_X86_64

// ecp_nistz384_from_mont sets `res` to `in`, converted from Montgomery domain
// by multiplying with 1.
static void ecp_nistz384_from_mont(BN_ULONG res[P384_LIMBS],
                                   const BN_ULONG in[P384_LIMBS]) {
  static const BN_ULONG ONE[P384_LIMBS] = {1};
  ecp_nistz384_mul_mont(res, in, ONE);
}

#if !defined(P384_DIVSTEP_INVERSION)
// ecp_nistz384_mod_inverse_sqr_mont sets `r` to (`in` * 2^-384)^-2 * 2^384 mod
// p. That is, `r` is the modular inverse square of `in` for input and output in
// the Montgomery domain.
static void ecp_nistz384_mod_inverse_sqr_mont(const EC_GROUP *group,
                                              BN_ULONG r[P384_LIMBS],
                                              const BN_ULONG in[P384_LIMBS]) {
  // This implements the addition chain described in
  // https://briansmith.org/ecc-inversion-addition-chains-01#p384_field_inversion
  BN_ULONG x2[P384_LIMBS], x3[P384_LIMBS], x6[P384_LIMBS], x12[P384_LIMBS],
      x15[P384_LIMBS], x30[P384_LIMBS], x60[P384_LIMBS], x120[P384_LIMBS];
  ecp_nistz384_sqr_mont(x2, in);      // 2² - 2¹
  ecp_nistz384_mul_mont(x2, x2, in);  // 2² - 2⁰

  ecp_nistz384_sqr_mont(x3, x2);      // 2³ - 2¹
  ecp_nistz384_mul_mont(x3, x3, in);  // 2³ - 2⁰

  ecp_nistz384_sqr_mont(x6, x3);
  for (int i = 1; i < 3; i++) {
    ecp_nistz384_sqr_mont(x6, x6);
  }                                   // 2⁶ - 2³
  ecp_nistz384_mul_mont(x6, x6, x3);  // 2⁶ - 2⁰

  ecp_nistz384_sqr_mont(x12, x6);
  for (int i = 1; i < 6; i++) {
    ecp_nistz384_sqr_mont(x12, x12);
  }                                     // 2^12 - 2^6
  ecp_nistz384_mul_mont(x12, x12, x6);  // 2^12 - 2^0

  ecp_nistz384_sqr_mont(x15, x12);
  for (int i = 1; i < 3; i++) {
    ecp_nistz384_sqr_mont(x15, x15);
  }                                     // 2^15 - 2^3
  ecp_nistz384_mul_mont(x15, x15, x3);  // 2^15 - 2^0

  ecp_nistz384_sqr_mont(x30, x15);
  for (int i = 1; i < 15; i++) {
    ecp_nistz384_sqr_mont(x30, x30);
  }                                      // 2^30 - 2^15
  ecp_nistz384_mul_mont(x30, x30, x15);  // 2^30 - 2^0

  ecp_nistz384_sqr_mont(x60, x30);
  for (int i = 1; i < 30; i++) {
    ecp_nistz384_sqr_mont(x60, x60);
  }                                      // 2^60 - 2^30
  ecp_nistz384_mul_mont(x60, x60, x30);  // 2^60 - 2^0

  ecp_nistz384_sqr_mont(x120, x60);
  for (int i = 1; i < 60; i++) {
    ecp_nistz384_sqr_mont(x120, x120);
  }                                        // 2^120 - 2^60
  ecp_nistz384_mul_mont(x120, x120, x60);  // 2^120 - 2^0

  BN_ULONG ret[P384_LIMBS];
  ecp_nistz384_sqr_mont(ret, x120);
  for (int i = 1; i < 120; i++) {
    ecp_nistz384_sqr_mont(ret, ret);
  }                                       // 2^240 - 2^120
  ecp_nistz384_mul_mont(ret, ret, x120);  // 2^240 - 2^0

  for (int i = 0; i < 15; i++) {
    ecp_nistz384_sqr_mont(ret, ret);
  }                                      // 2^255 - 2^15
  ecp_nistz384_mul_mont(ret, ret, x15);  // 2^255 - 2^0

  for (int i = 0; i < 1 + 30; i++) {
    ecp_nistz384_sqr_mont(ret, ret);
  }                                      // 2^286 - 2^31
  ecp_nistz384_mul_mont(ret, ret, x30);  // 2^286 - 2^30 - 2^0

  ecp_nistz384_sqr_mont(ret, ret);
  ecp_nistz384_sqr_mont(ret, ret);      // 2^288 - 2^32 - 2^2
  ecp_nistz384_mul_mont(ret, ret, x2);  // 2^288 - 2^32 - 2^0

  for (int i = 0; i < 64 + 30; i++) {
    ecp_nistz384_sqr_mont(ret, ret);
  }                                      // 2^382 - 2^126 - 2^94
  ecp_nistz384_mul_mont(ret, ret, x30);  // 2^382 - 2^126 - 2^94 + 2^30 - 2^0

  ecp_nistz384_sqr_mont(ret, ret);
  ecp_nistz384_sqr_mont(r, ret);  // 2^384 - 2^128 - 2^96 + 2^32 - 2^2
}
#endif  // !P384_DIVSTEP_INVERSION

// r = p * p_scalar
static void ecp_nistz384_windowed_mul(const EC_GROUP *group, P384_POINT *r,
                                      const EC_JACOBIAN *p,
                                      const EC_SCALAR *p_scalar) {
  assert(p != nullptr);
  assert(p_scalar != nullptr);
  assert(group->field.N.width == P384_LIMBS);

  static const size_t kWindowSize = 5;
  static const crypto_word_t kMask = (1 << (5 /* kWindowSize */ + 1)) - 1;

  // A `P384_POINT` is (3 * 48) = 144 bytes, and the 64-byte alignment should
  // add no more than 63 bytes of overhead. Thus, `table` should require
  // ~2367 ((144 * 16) + 63) bytes of stack space.
  alignas(64) P384_POINT table[16];
  uint8_t p_str[49];
  OPENSSL_memcpy(p_str, p_scalar->words, 48);
  p_str[48] = 0;

  // table[0] is implicitly (0,0,0) (the point at infinity), therefore it is
  // not stored. All other values are actually stored with an offset of -1 in
  // table.
  P384_POINT *row = table;
  assert(group->field.N.width == P384_LIMBS);
  OPENSSL_memcpy(row[1 - 1].X, p->X.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(row[1 - 1].Y, p->Y.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(row[1 - 1].Z, p->Z.words, P384_LIMBS * sizeof(BN_ULONG));

  ecp_nistz384_point_double(&row[2 - 1], &row[1 - 1]);
  ecp_nistz384_point_add(&row[3 - 1], &row[2 - 1], &row[1 - 1]);
  ecp_nistz384_point_double(&row[4 - 1], &row[2 - 1]);
  ecp_nistz384_point_double(&row[6 - 1], &row[3 - 1]);
  ecp_nistz384_point_double(&row[8 - 1], &row[4 - 1]);
  ecp_nistz384_point_double(&row[12 - 1], &row[6 - 1]);
  ecp_nistz384_point_add(&row[5 - 1], &row[4 - 1], &row[1 - 1]);
  ecp_nistz384_point_add(&row[7 - 1], &row[6 - 1], &row[1 - 1]);
  ecp_nistz384_point_add(&row[9 - 1], &row[8 - 1], &row[1 - 1]);
  ecp_nistz384_point_add(&row[13 - 1], &row[12 - 1], &row[1 - 1]);
  ecp_nistz384_point_double(&row[14 - 1], &row[7 - 1]);
  ecp_nistz384_point_double(&row[10 - 1], &row[5 - 1]);
  ecp_nistz384_point_add(&row[15 - 1], &row[14 - 1], &row[1 - 1]);
  ecp_nistz384_point_add(&row[11 - 1], &row[10 - 1], &row[1 - 1]);
  ecp_nistz384_point_double(&row[16 - 1], &row[8 - 1]);

  BN_ULONG tmp[P384_LIMBS];
  alignas(32) P384_POINT h;
  size_t index = 380;
  crypto_word_t wvalue = p_str[(index - 1) / 8];
  wvalue = (wvalue >> ((index - 1) % 8)) & kMask;

  ecp_nistz384_select_w5(r, table, booth_recode_w5(wvalue) >> 1);

  while (index >= 5) {
    if (index != 380) {
      size_t off = (index - 1) / 8;

      wvalue = crypto_word_t{p_str[off]} | crypto_word_t{p_str[off + 1]} << 8;
      wvalue = (wvalue >> ((index - 1) % 8)) & kMask;

      wvalue = booth_recode_w5(wvalue);

      ecp_nistz384_select_w5(&h, table, wvalue >> 1);

      ecp_nistz384_neg(tmp, h.Y);
      copy_conditional(h.Y, tmp, (wvalue & 1));

      ecp_nistz384_point_add(r, r, &h);
    }

    index -= kWindowSize;

    ecp_nistz384_point_double(r, r);
    ecp_nistz384_point_double(r, r);
    ecp_nistz384_point_double(r, r);
    ecp_nistz384_point_double(r, r);
    ecp_nistz384_point_double(r, r);
  }

  // Final window
  wvalue = p_str[0];
  wvalue = (wvalue << 1) & kMask;

  wvalue = booth_recode_w5(wvalue);

  ecp_nistz384_select_w5(&h, table, wvalue >> 1);

  ecp_nistz384_neg(tmp, h.Y);
  copy_conditional(h.Y, tmp, wvalue & 1);

  ecp_nistz384_point_add(r, r, &h);
}

static crypto_word_t calc_first_wvalue(size_t *index, const uint8_t p_str[49]) {
  static const size_t kWindowSize = 6;
  static const crypto_word_t kMask = (1 << (6 /* kWindowSize */ + 1)) - 1;
  *index = kWindowSize;

  crypto_word_t wvalue = (p_str[0] << 1) & kMask;
  return booth_recode_w6(wvalue);
}

static crypto_word_t calc_wvalue(size_t *index, const uint8_t p_str[49]) {
  static const size_t kWindowSize = 6;
  static const crypto_word_t kMask = (1 << (6 /* kWindowSize */ + 1)) - 1;

  const size_t off = (*index - 1) / 8;
  crypto_word_t wvalue =
      crypto_word_t{p_str[off]} | crypto_word_t{p_str[off + 1]} << 8;
  wvalue = (wvalue >> ((*index - 1) % 8)) & kMask;
  *index += kWindowSize;

  return booth_recode_w6(wvalue);
}

static void ecp_nistz384_point_mul(const EC_GROUP *group, EC_JACOBIAN *r,
                                   const EC_JACOBIAN *p,
                                   const EC_SCALAR *scalar) {
  alignas(32) P384_POINT out;
  ecp_nistz384_windowed_mul(group, &out, p, scalar);

  assert(group->field.N.width == P384_LIMBS);
  OPENSSL_memcpy(r->X.words, out.X, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Y.words, out.Y, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Z.words, out.Z, P384_LIMBS * sizeof(BN_ULONG));
}

static void ecp_nistz384_point_mul_base(const EC_GROUP *group, EC_JACOBIAN *r,
                                        const EC_SCALAR *scalar) {
  uint8_t p_str[49];
  OPENSSL_memcpy(p_str, scalar->words, 48);
  p_str[48] = 0;

  // First window
  size_t index = 0;
  crypto_word_t wvalue = calc_first_wvalue(&index, p_str);

  alignas(32) P384_POINT_AFFINE t;
  alignas(32) P384_POINT p;
  ecp_nistz384_select_w6(&t, ecp_nistz384_precomputed[0], wvalue >> 1);
  ecp_nistz384_neg(p.Z, t.Y);
  copy_conditional(t.Y, p.Z, wvalue & 1);

  // Convert `t` from affine to Jacobian coordinates. We set Z to zero if `t`
  // is infinity and `ONE_MONT` otherwise. `t` was computed from the table, so
  // it is infinity iff `wvalue >> 1` is zero.
  OPENSSL_memcpy(p.X, t.X, sizeof(p.X));
  OPENSSL_memcpy(p.Y, t.Y, sizeof(p.Y));
  OPENSSL_memset(p.Z, 0, sizeof(p.Z));
  copy_conditional(p.Z, ONE_MONT, is_not_zero(wvalue >> 1));

  for (int i = 1; i < 65; i++) {
    wvalue = calc_wvalue(&index, p_str);

    ecp_nistz384_select_w6(&t, ecp_nistz384_precomputed[i], wvalue >> 1);

    alignas(32) BN_ULONG neg_Y[P384_LIMBS];
    ecp_nistz384_neg(neg_Y, t.Y);
    copy_conditional(t.Y, neg_Y, wvalue & 1);

    // Note `ecp_nistz384_point_add_affine` does not work if `p` and `t` are the
    // same non-infinity point.
    ecp_nistz384_point_add_affine(&p, &p, &t);
  }

  assert(group->field.N.width == P384_LIMBS);
  OPENSSL_memcpy(r->X.words, p.X, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Y.words, p.Y, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Z.words, p.Z, P384_LIMBS * sizeof(BN_ULONG));
}

static void ecp_nistz384_points_mul_public(const EC_GROUP *group,
                                           EC_JACOBIAN *r,
                                           const EC_SCALAR *g_scalar,
                                           const EC_JACOBIAN *p_,
                                           const EC_SCALAR *p_scalar) {
  assert(p_ != nullptr && p_scalar != nullptr && g_scalar != nullptr);

  alignas(32) P384_POINT p;
  uint8_t p_str[49];
  OPENSSL_memcpy(p_str, g_scalar->words, 48);
  p_str[48] = 0;

  // First window
  size_t index = 0;
  size_t wvalue = calc_first_wvalue(&index, p_str);

  // Convert `p` from affine to Jacobian coordinates. We set Z to zero if `p`
  // is infinity and `ONE_MONT` otherwise. `p` was computed from the table, so
  // it is infinity iff `wvalue >> 1` is zero.
  if ((wvalue >> 1) != 0) {
    OPENSSL_memcpy(p.X, &ecp_nistz384_precomputed[0][(wvalue >> 1) - 1].X,
                   sizeof(p.X));
    OPENSSL_memcpy(p.Y, &ecp_nistz384_precomputed[0][(wvalue >> 1) - 1].Y,
                   sizeof(p.Y));
    OPENSSL_memcpy(p.Z, ONE_MONT, sizeof(p.Z));
  } else {
    OPENSSL_memset(p.X, 0, sizeof(p.X));
    OPENSSL_memset(p.Y, 0, sizeof(p.Y));
    OPENSSL_memset(p.Z, 0, sizeof(p.Z));
  }

  if ((wvalue & 1) == 1) {
    ecp_nistz384_neg(p.Y, p.Y);
  }

  for (int i = 1; i < 65; i++) {
    wvalue = calc_wvalue(&index, p_str);
    if ((wvalue >> 1) == 0) {
      continue;
    }

    alignas(32) P384_POINT_AFFINE t;
    OPENSSL_memcpy(&t, &ecp_nistz384_precomputed[i][(wvalue >> 1) - 1],
                   sizeof(t));
    if ((wvalue & 1) == 1) {
      ecp_nistz384_neg(t.Y, t.Y);
    }

    // Note `ecp_nistz384_point_add_affine` does not work if `p` and `t` are
    // the same non-infinity point, so it is important that we compute the
    // `g_scalar` term before the `p_scalar` term.
    ecp_nistz384_point_add_affine(&p, &p, &t);
  }

  alignas(32) P384_POINT tmp;
  ecp_nistz384_windowed_mul(group, &tmp, p_, p_scalar);
  ecp_nistz384_point_add(&p, &p, &tmp);

  assert(group->field.N.width == P384_LIMBS);
  OPENSSL_memcpy(r->X.words, p.X, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Y.words, p.Y, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Z.words, p.Z, P384_LIMBS * sizeof(BN_ULONG));
}

#if defined(P384_DIVSTEP_INVERSION)

static constexpr size_t kP384DivstepBits = 60;
static constexpr size_t kP384DivstepBatches = 19;
static constexpr BN_ULONG kP384DivstepMask =
    (BN_ULONG{1} << kP384DivstepBits) - 1;
using P384Signed = std::array<BN_ULONG, P384_LIMBS + 1>;
using P384Residue = std::array<BN_ULONG, P384_LIMBS>;

struct P384DivstepMatrix {
  int64_t u, v, q, r;
};

// maybe_negate returns `-x` if `mask` is all ones and `x` if `mask` is all
// zeros.
static BN_ULONG maybe_negate(BN_ULONG x, BN_ULONG mask) {
  return (x ^ mask) - mask;
}

// Compute a batch of Bernstein-Yang divsteps from the low words. The
// returned matrix divided by 2^60 maps the old (f,g) to the new (f,g).
// eta = -delta; g's low bits alone determine parity for the entire batch.
static P384DivstepMatrix ecp_nistz384_divsteps(BN_ULONG *eta, BN_ULONG f,
                                               BN_ULONG g) {
  BN_ULONG e = *eta, u = 1, v = 0, q = 0, r = 1;
  for (size_t i = 0; i < kP384DivstepBits; i++) {
    // `negative` indicates whether eta < 0, i.e. delta > 0.
    const BN_ULONG negative = value_barrier_w(constant_time_msb_w(e));
    const BN_ULONG odd = value_barrier_w(0 - (g & 1));
    const BN_ULONG swap = value_barrier_w(negative & odd);
    // If g is odd, first add f (or subtract it when delta > 0).
    g += maybe_negate(f, negative) & odd;
    q += maybe_negate(u, negative) & odd;
    r += maybe_negate(v, negative) & odd;
    // On a swap, f + (g_old - f) is g_old. Apply the same operation
    // to f's coefficients. The doubling accounts for the common denominator.
    e = maybe_negate(e, swap) - 1;
    f += g & swap;
    u = (u + (q & swap)) << 1;
    v = (v + (r & swap)) << 1;
    g >>= 1;
  }
  *eta = e;
  return {static_cast<int64_t>(u), static_cast<int64_t>(v),
          static_cast<int64_t>(q), static_cast<int64_t>(r)};
}

// Apply one row of the matrix, (u * f + v * g) / 2^60, which will be an
// integer.
static P384Signed ecp_nistz384_divstep_fg(const P384Signed &f,
                                          const P384Signed &g, int64_t u,
                                          int64_t v) {
  // Interleave the multiplications and the shift into one loop.
  P384Signed out;
  int128_t acc = int128_t{u} * f[0] + int128_t{v} * g[0];
  BN_ULONG low = static_cast<BN_ULONG>(acc);
  for (size_t i = 1; i < P384_LIMBS; i++) {
    acc = (acc >> 64) + int128_t{u} * f[i] + int128_t{v} * g[i];
    const BN_ULONG next = static_cast<BN_ULONG>(acc);
    out[i - 1] = (low >> kP384DivstepBits) | (next << (64 - kP384DivstepBits));
    low = next;
  }
  // The last word is the sign extension and must be multiplied as a signed
  // value.
  acc = (acc >> 64) + int128_t{u} * static_cast<int64_t>(f[P384_LIMBS]) +
        int128_t{v} * static_cast<int64_t>(g[P384_LIMBS]);
  out[P384_LIMBS - 1] = (low >> kP384DivstepBits) |
                        (static_cast<BN_ULONG>(acc) << (64 - kP384DivstepBits));
  out[P384_LIMBS] = static_cast<BN_ULONG>(acc >> kP384DivstepBits);
  return out;
}

// Apply one row of the matrix, (u * d + v * e) / 2^60 (mod m).
static P384Residue ecp_nistz384_divstep_de(const BN_MONT_CTX &mont,
                                           const P384Residue &d,
                                           const P384Residue &e, int64_t u,
                                           int64_t v) {
  // Unlike `ecp_nistz384_divstep_fg` this division works mod m. To compute that
  // division, similar to Montgomery reduction, add a multiple of m to cancel
  // the low 60 bits using n0 = -1/m mod 2^64, then shift. As above, and in
  // word-by-word Montgomery multiplication, the multiplication and adjustment
  // are interleaved in a single loop.
  const BN_ULONG *m = mont.N.d;
  int128_t acc = int128_t{u} * d[0] + int128_t{v} * e[0];
  const BN_ULONG adjust =
      (static_cast<BN_ULONG>(acc) * mont.n0[0]) & kP384DivstepMask;
  acc += int128_t{adjust} * m[0];
  BN_ULONG low = static_cast<BN_ULONG>(acc);
  P384Residue out;
  for (size_t i = 1; i < P384_LIMBS; i++) {
    acc = (acc >> 64) + int128_t{u} * d[i] + int128_t{v} * e[i] +
          int128_t{adjust} * m[i];
    const BN_ULONG next = static_cast<BN_ULONG>(acc);
    out[i - 1] = (low >> kP384DivstepBits) | (next << (64 - kP384DivstepBits));
    low = next;
  }
  const int64_t high = static_cast<int64_t>(acc >> 64);
  out[P384_LIMBS - 1] =
      (low >> kP384DivstepBits) |
      (static_cast<BN_ULONG>(high) << (64 - kP384DivstepBits));
  BN_ULONG carry = static_cast<BN_ULONG>(high >> kP384DivstepBits);
  // A matrix row satisfies |u|+|v| <= 2^60, and we adjust by less than
  // 2^60 * m, so the signed accumulators fit in 128 bits and the shifted result
  // is strictly between -m and 2*m.
  const BN_ULONG negative = value_barrier_w(constant_time_msb_w(carry));
  P384Residue tmp;
  for (size_t i = 0; i < P384_LIMBS; i++) {
    tmp[i] = m[i] & negative;
  }
  carry += bn_add_words(out.data(), out.data(), tmp.data(), P384_LIMBS);
  bn_reduce_once_in_place(out.data(), carry, m, tmp.data(), P384_LIMBS);
  return out;
}

// ecp_nistz384_divstep_inverse0 sets `out` to `x`^-1 * R^2 mod m, or zero if
// `x` is zero, where m is the modulus of `mont`. The same primitive serves
// field and order inversion. If `x` is in Montgomery form, the output will be
// its inverse in Montgomery form.
//
// `out` and `x` may alias.
static void ecp_nistz384_divstep_inverse0(BN_ULONG out[P384_LIMBS],
                                          const BN_ULONG x[P384_LIMBS],
                                          const BN_MONT_CTX &mont) {
  // This is a variant of the extended Euclidean algorithm. Compute the GCD of
  // f = m and g = x, while maintaining d and e such that:
  //
  //   x * d = R^2 * f (mod m)
  //   x * e = R^2 * g (mod m)
  //
  // Starting e at R^2 adds a factor of R^2 to the invariants, which avoids a
  // conversion at the end. d and e are computed mod m, so they remain fully
  // reduced throughout.
  P384Signed f = {}, g = {};
  P384Residue d = {}, e;
  OPENSSL_memcpy(f.data(), mont.N.d, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(g.data(), x, P384_LIMBS * sizeof(BN_ULONG));
  if (!bn_copy_words(e.data(), P384_LIMBS, &mont.RR)) {
    abort();
  }
  // Maintain eta = -delta so that delta > 0 turns into eta < 0, which only
  // needs to check one bit.
  BN_ULONG eta = 0 - BN_ULONG{1};
  // Theorem 11.2 of https://gcd.cr.yp.to/safegcd-20190413.pdf bounds
  // the number of divsteps. 1140 exceeds the bound for 384-bit inputs.
  // More steps leave f,d unchanged once g is zero.
  for (size_t i = 0; i < kP384DivstepBatches; i++) {
    // Compute the overall linear transform, `t`, of the next batch of steps by
    // looking only at the low bits of `f` and `g`.
    const P384DivstepMatrix t = ecp_nistz384_divsteps(&eta, f[0], g[0]);
    // Now apply the linear transform to the full values.
    const P384Signed next_f = ecp_nistz384_divstep_fg(f, g, t.u, t.v);
    g = ecp_nistz384_divstep_fg(f, g, t.q, t.r);
    f = next_f;
    // Update d and e by applying the same linear transform.
    const P384Residue next_d = ecp_nistz384_divstep_de(mont, d, e, t.u, t.v);
    e = ecp_nistz384_divstep_de(mont, d, e, t.q, t.r);
    d = next_d;
  }
  // For nonzero x, f is either 1 or -1. If x was zero, f is still m and d is
  // still zero, so the same computation returns zero.
  P384Residue neg_d;
  bn_sub_words(neg_d.data(), mont.N.d, d.data(), P384_LIMBS);
  bn_select_words(out, constant_time_msb_w(f[P384_LIMBS]), neg_d.data(),
                  d.data(), P384_LIMBS);
}

// ecp_nistz384_inverse_sqr_divstep sets `r` to `in`^-2 for `in` in the
// Montgomery domain. The divstep inversion of the Montgomery-encoded `in`
// returns the Montgomery-encoded inverse.
static void ecp_nistz384_inverse_sqr_divstep(const EC_GROUP *group,
                                             BN_ULONG r[P384_LIMBS],
                                             const BN_ULONG in[P384_LIMBS]) {
  ecp_nistz384_divstep_inverse0(r, in, group->field);
  ecp_nistz384_sqr_mont(r, r);
}

static void ecp_nistz384_inv0_mod_ord_divstep(const EC_GROUP *group,
                                              EC_SCALAR *out,
                                              const EC_SCALAR *in) {
  ecp_nistz384_divstep_inverse0(out->words, in->words, group->order);
}
#endif  // P384_DIVSTEP_INVERSION

template <void (*InverseSqr)(const EC_GROUP *, BN_ULONG[P384_LIMBS],
                             const BN_ULONG[P384_LIMBS])>
static int ecp_nistz384_get_affine(const EC_GROUP *group,
                                   const EC_JACOBIAN *point, EC_FELEM *x,
                                   EC_FELEM *y) {
  if (constant_time_declassify_int(
          ec_GFp_simple_is_at_infinity(group, point))) {
    OPENSSL_PUT_ERROR(EC, EC_R_POINT_AT_INFINITY);
    return 0;
  }

  BN_ULONG z_inv2[P384_LIMBS];
  assert(group->field.N.width == P384_LIMBS);
  InverseSqr(group, z_inv2, point->Z.words);

  if (x != nullptr) {
    ecp_nistz384_mul_mont(x->words, z_inv2, point->X.words);
  }

  if (y != nullptr) {
    ecp_nistz384_sqr_mont(z_inv2, z_inv2);                            // z^-4
    ecp_nistz384_mul_mont(y->words, point->Y.words, point->Z.words);  // y * z
    ecp_nistz384_mul_mont(y->words, y->words, z_inv2);  // y * z^-3
  }

  return 1;
}

static void ecp_nistz384_add(const EC_GROUP *group, EC_JACOBIAN *r,
                             const EC_JACOBIAN *a_, const EC_JACOBIAN *b_) {
  P384_POINT a, b;
  OPENSSL_memcpy(a.X, a_->X.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(a.Y, a_->Y.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(a.Z, a_->Z.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(b.X, b_->X.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(b.Y, b_->Y.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(b.Z, b_->Z.words, P384_LIMBS * sizeof(BN_ULONG));
  ecp_nistz384_point_add(&a, &a, &b);
  OPENSSL_memcpy(r->X.words, a.X, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Y.words, a.Y, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Z.words, a.Z, P384_LIMBS * sizeof(BN_ULONG));
}

static void ecp_nistz384_dbl(const EC_GROUP *group, EC_JACOBIAN *r,
                             const EC_JACOBIAN *a_) {
  P384_POINT a;
  OPENSSL_memcpy(a.X, a_->X.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(a.Y, a_->Y.words, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(a.Z, a_->Z.words, P384_LIMBS * sizeof(BN_ULONG));
  ecp_nistz384_point_double(&a, &a);
  OPENSSL_memcpy(r->X.words, a.X, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Y.words, a.Y, P384_LIMBS * sizeof(BN_ULONG));
  OPENSSL_memcpy(r->Z.words, a.Z, P384_LIMBS * sizeof(BN_ULONG));
}

static int ecp_nistz384_cmp_x_coordinate(const EC_GROUP *group,
                                         const EC_JACOBIAN *p,
                                         const EC_SCALAR *r) {
  if (ec_GFp_simple_is_at_infinity(group, p)) {
    return 0;
  }

  assert(group->order.N.width == P384_LIMBS);
  assert(group->field.N.width == P384_LIMBS);

  // We wish to compare X/Z² with r. This is equivalent to comparing X with
  // r⋅Z². Note that X and Z are represented in Montgomery form, while r is
  // not.
  BN_ULONG r_Z2[P384_LIMBS], Z2_mont[P384_LIMBS], X[P384_LIMBS];
  ecp_nistz384_mul_mont(Z2_mont, p->Z.words, p->Z.words);
  ecp_nistz384_mul_mont(r_Z2, r->words, Z2_mont);
  ecp_nistz384_from_mont(X, p->X.words);

  if (OPENSSL_memcmp(r_Z2, X, sizeof(r_Z2)) == 0) {
    return 1;
  }

  // During signing the x coefficient is reduced modulo the group order.
  // Therefore there is a small possibility, less than 1/2^190, that group_order
  // < p.x < P. in that case we need not only to compare against `r` but also to
  // compare against r+group_order.
  BN_ULONG carry = bn_add_words(r_Z2, r->words, group->order.N.d, P384_LIMBS);
  if (carry == 0 && bn_less_than_words(r_Z2, group->field.N.d, P384_LIMBS)) {
    // r + group_order < p, so compare (r + group_order) ⋅ Z² against X.
    ecp_nistz384_mul_mont(r_Z2, r_Z2, Z2_mont);
    if (OPENSSL_memcmp(r_Z2, X, sizeof(r_Z2)) == 0) {
      return 1;
    }
  }

  return 0;
}

}  // namespace
}  // namespace p384

DEFINE_METHOD_FUNCTION(EC_METHOD, EC_GFp_nistz384_method) {
  // Unlike P-256, P-384 is used with the batch and precomputation APIs (e.g.
  // by trust tokens), so start from the generic Montgomery implementation.
  *out = *EC_GFp_mont_method();
  out->add = p384::ecp_nistz384_add;
  out->dbl = p384::ecp_nistz384_dbl;
  out->mul = p384::ecp_nistz384_point_mul;
  out->mul_base = p384::ecp_nistz384_point_mul_base;
  out->mul_public = p384::ecp_nistz384_points_mul_public;
  out->cmp_x_coordinate = p384::ecp_nistz384_cmp_x_coordinate;
#if defined(P384_DIVSTEP_INVERSION)
  out->point_get_affine_coordinates =
      p384::ecp_nistz384_get_affine<p384::ecp_nistz384_inverse_sqr_divstep>;
  out->scalar_inv0_montgomery = p384::ecp_nistz384_inv0_mod_ord_divstep;
#else
  out->point_get_affine_coordinates =
      p384::ecp_nistz384_get_affine<p384::ecp_nistz384_mod_inverse_sqr_mont>;
#endif
}

BSSL_NAMESPACE_END

#endif /* !defined(OPENSSL_NO_ASM) &&                              \
          (defined(OPENSSL_X86_64) || defined(OPENSSL_AARCH64)) && \
          !defined(OPENSSL_SMALL) */
