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

#include <openssl/base.h>

#include <stdio.h>
#include <string.h>

#include <array>
#include <vector>

#include <gtest/gtest.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/mem.h>
#include <openssl/nid.h>

#include "../../internal.h"
#include "../../test/abi_test.h"
#include "../../test/file_test.h"
#include "../../test/test_util.h"
#include "../bn/internal.h"
#include "internal.h"
#include "p384-nistz.h"


BSSL_NAMESPACE_BEGIN
namespace {

// Disable tests if BORINGSSL_SHARED_LIBRARY is defined. These tests need access
// to internal functions.
#if !defined(OPENSSL_NO_ASM) &&                              \
    (defined(OPENSSL_X86_64) || defined(OPENSSL_AARCH64)) && \
    !defined(BORINGSSL_SHARED_LIBRARY)

struct ImplTestNames {
  template <typename T>
  static const char *GetName(int) {
    return T::Name;
  }
};

#if defined(OPENSSL_X86_64)
struct NoHwAccel {
  static constexpr char Name[] = "NoHW";
  static constexpr bool IsCapable() { return true; }
  static constexpr auto &select_w5 = ecp_nistz384_select_w5_nohw;
  static constexpr auto &select_affine = ecp_nistz384_select_affine_nohw;
  static constexpr auto &neg = ecp_nistz384_neg;
  static constexpr auto &mul_mont = ecp_nistz384_mul_mont_nohw;
  static constexpr auto &sqr_mont = ecp_nistz384_sqr_mont_nohw;
  static constexpr auto &point_double = ecp_nistz384_point_double_nohw;
  static constexpr auto &point_add = ecp_nistz384_point_add_nohw;
  static constexpr auto &point_add_affine = ecp_nistz384_point_add_affine_nohw;
};
static_assert(AsmRaw<NoHwAccel::neg>::kRaw == asm_raw::ecp_nistz384_neg);

struct Avx2SelectAccel {
  static constexpr char Name[] = "AVX2";
  static bool IsCapable() { return CRYPTO_is_AVX2_capable(); }
  static constexpr auto &select_w5 = ecp_nistz384_select_w5_avx2;
  static constexpr auto &select_affine = ecp_nistz384_select_affine_avx2;
};
static_assert(AsmRaw<Avx2SelectAccel::select_w5>::kRaw ==
              asm_raw::ecp_nistz384_select_w5_avx2);

struct AdxAccel {
  static constexpr char Name[] = "ADX";
  static bool IsCapable() {
    return CRYPTO_is_BMI2_capable() && CRYPTO_is_ADX_capable();
  }
  static constexpr auto &neg = ecp_nistz384_neg;
  static constexpr auto &mul_mont = ecp_nistz384_mul_mont_adx;
  static constexpr auto &sqr_mont = ecp_nistz384_sqr_mont_adx;
  static constexpr auto &point_double = ecp_nistz384_point_double_adx;
  static constexpr auto &point_add = ecp_nistz384_point_add_adx;
  static constexpr auto &point_add_affine = ecp_nistz384_point_add_affine_adx;
};
static_assert(AsmRaw<AdxAccel::mul_mont>::kRaw ==
              asm_raw::ecp_nistz384_mul_mont_adx);

using P384NistzSelectImpls = testing::Types<NoHwAccel, Avx2SelectAccel>;
using P384NistzImpls = testing::Types<NoHwAccel, AdxAccel>;
#else
struct Impl {
  static constexpr char Name[] = "Impl";
  static constexpr bool IsCapable() { return true; }
  static constexpr auto &select_w5 = ecp_nistz384_select_w5;
  static constexpr auto &select_affine = ecp_nistz384_select_affine;
  static constexpr auto &neg = ecp_nistz384_neg;
  static constexpr auto &mul_mont = ecp_nistz384_mul_mont;
  static constexpr auto &sqr_mont = ecp_nistz384_sqr_mont;
  static constexpr auto &point_double = ecp_nistz384_point_double;
  static constexpr auto &point_add = ecp_nistz384_point_add;
  static constexpr auto &point_add_affine = ecp_nistz384_point_add_affine;
};
static_assert(AsmRaw<Impl::neg>::kRaw == asm_raw::ecp_nistz384_neg);

using P384NistzSelectImpls = testing::Types<Impl>;
using P384NistzImpls = testing::Types<Impl>;
#endif

template <typename T>
class P384NistzSelectImplTest : public testing::Test {
 protected:
  void SetUp() override {
    if (!T::IsCapable()) {
      GTEST_SKIP();
    }
  }
};

TYPED_TEST_SUITE(P384NistzSelectImplTest, P384NistzSelectImpls, ImplTestNames);

TYPED_TEST(P384NistzSelectImplTest, SelectW5) {
  // Fill a table with some garbage input.
  alignas(64) P384_POINT table[16];
  for (size_t i = 0; i < 16; i++) {
    OPENSSL_memset(table[i].X, static_cast<uint8_t>(3 * i), sizeof(table[i].X));
    OPENSSL_memset(table[i].Y, static_cast<uint8_t>(3 * i + 1),
                   sizeof(table[i].Y));
    OPENSSL_memset(table[i].Z, static_cast<uint8_t>(3 * i + 2),
                   sizeof(table[i].Z));
  }

  for (int i = 0; i <= 16; i++) {
    P384_POINT val;
    TypeParam::select_w5(&val, table, i);

    P384_POINT expected;
    if (i == 0) {
      OPENSSL_memset(&expected, 0, sizeof(expected));
    } else {
      expected = table[i - 1];
    }

    EXPECT_EQ(
        Bytes(reinterpret_cast<const char *>(&expected), sizeof(expected)),
        Bytes(reinterpret_cast<const char *>(&val), sizeof(val)));
  }

  // This is a constant-time function, so it is only necessary to instrument one
  // index for ABI checking.
  P384_POINT val;
  CHECK_ABI(TypeParam::select_w5, &val, table, 7);
}

TYPED_TEST(P384NistzSelectImplTest, SelectAffine) {
  // Fill a table with some garbage input.
  constexpr size_t kMaxCount = 64;
  alignas(64) P384_POINT_AFFINE table[kMaxCount];
  for (size_t i = 0; i < kMaxCount; i++) {
    OPENSSL_memset(table[i].X, static_cast<uint8_t>(2 * i), sizeof(table[i].X));
    OPENSSL_memset(table[i].Y, static_cast<uint8_t>(2 * i + 1),
                   sizeof(table[i].Y));
  }

  for (size_t count :
       {size_t{2}, size_t{8}, size_t{16}, size_t{32}, size_t{64}}) {
    for (int i = 0; i <= static_cast<int>(count); i++) {
      P384_POINT_AFFINE val;
      TypeParam::select_affine(&val, table, i, count);

      P384_POINT_AFFINE expected;
      if (i == 0) {
        OPENSSL_memset(&expected, 0, sizeof(expected));
      } else {
        expected = table[i - 1];
      }

      EXPECT_EQ(
          Bytes(reinterpret_cast<const char *>(&expected), sizeof(expected)),
          Bytes(reinterpret_cast<const char *>(&val), sizeof(val)));
    }
  }

  // An index past `count` must return infinity (all zeros), verifying the loop
  // actually stops after `count` entries.
  {
    P384_POINT_AFFINE val;
    P384_POINT_AFFINE expected;
    OPENSSL_memset(&expected, 0, sizeof(expected));
    TypeParam::select_affine(&val, table, 17, 16);
    EXPECT_EQ(
        Bytes(reinterpret_cast<const char *>(&expected), sizeof(expected)),
        Bytes(reinterpret_cast<const char *>(&val), sizeof(val)));
  }

  // This is a constant-time function, so it is only necessary to instrument one
  // index per count for ABI checking.
  P384_POINT_AFFINE val;
  CHECK_ABI(TypeParam::select_affine, &val, table, 7, 16);
  CHECK_ABI(TypeParam::select_affine, &val, table, 42, 64);
}

std::string FieldElementToString(const BN_ULONG a[P384_LIMBS]) {
  std::string ret;
  for (size_t i = P384_LIMBS - 1; i < P384_LIMBS; i--) {
    char buf[2 * BN_BYTES + 1];
    snprintf(buf, sizeof(buf), BN_HEX_FMT2, a[i]);
    ret += buf;
  }
  return ret;
}

testing::AssertionResult ExpectFieldElementsEqual(
    const char *expected_expr, const char *actual_expr,
    const BN_ULONG expected[P384_LIMBS], const BN_ULONG actual[P384_LIMBS]) {
  if (OPENSSL_memcmp(expected, actual, sizeof(BN_ULONG) * P384_LIMBS) == 0) {
    return testing::AssertionSuccess();
  }

  return testing::AssertionFailure()
         << "Expected: " << FieldElementToString(expected) << " ("
         << expected_expr << ")\n"
         << "Actual:   " << FieldElementToString(actual) << " (" << actual_expr
         << ")";
}

#define EXPECT_FIELD_ELEMENTS_EQUAL(a, b) \
  EXPECT_PRED_FORMAT2(ExpectFieldElementsEqual, a, b)


bool GetFieldElement(FileTest *t, BN_ULONG out[P384_LIMBS], const char *name) {
  std::vector<uint8_t> bytes;
  if (!t->GetBytes(&bytes, name)) {
    return false;
  }

  if (bytes.size() != BN_BYTES * P384_LIMBS) {
    ADD_FAILURE() << "Invalid length: " << name;
    return false;
  }

  // `byte` contains bytes in big-endian while `out` should contain `BN_ULONG`s
  // in little-endian.
  OPENSSL_memset(out, 0, P384_LIMBS * sizeof(BN_ULONG));
  for (size_t i = 0; i < bytes.size(); i++) {
    out[P384_LIMBS - 1 - (i / BN_BYTES)] <<= 8;
    out[P384_LIMBS - 1 - (i / BN_BYTES)] |= bytes[i];
  }

  return true;
}

bool PointToAffine(P384_POINT_AFFINE *out, const P384_POINT *in) {
  static const uint8_t kP[] = {
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff, 0xff,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
  };

  UniquePtr<BIGNUM> x(BN_new()), y(BN_new()), z(BN_new());
  UniquePtr<BIGNUM> p(BN_bin2bn(kP, sizeof(kP), nullptr));
  if (!x || !y || !z || !p || !bn_set_words(x.get(), in->X, P384_LIMBS) ||
      !bn_set_words(y.get(), in->Y, P384_LIMBS) ||
      !bn_set_words(z.get(), in->Z, P384_LIMBS)) {
    return false;
  }

  // Coordinates must be fully-reduced.
  if (BN_cmp(x.get(), p.get()) >= 0 || BN_cmp(y.get(), p.get()) >= 0 ||
      BN_cmp(z.get(), p.get()) >= 0) {
    return false;
  }

  if (BN_is_zero(z.get())) {
    // The point at infinity is represented as (0, 0).
    OPENSSL_memset(out, 0, sizeof(P384_POINT_AFFINE));
    return true;
  }

  UniquePtr<BN_CTX> ctx(BN_CTX_new());
  UniquePtr<BN_MONT_CTX> mont(BN_MONT_CTX_new_for_modulus(p.get(), ctx.get()));
  if (!ctx || !mont ||
      // Invert Z.
      !BN_from_montgomery(z.get(), z.get(), mont.get(), ctx.get()) ||
      !BN_mod_inverse(z.get(), z.get(), p.get(), ctx.get()) ||
      !BN_to_montgomery(z.get(), z.get(), mont.get(), ctx.get()) ||
      // Convert (X, Y, Z) to (X/Z^2, Y/Z^3).
      !BN_mod_mul_montgomery(x.get(), x.get(), z.get(), mont.get(),
                             ctx.get()) ||
      !BN_mod_mul_montgomery(x.get(), x.get(), z.get(), mont.get(),
                             ctx.get()) ||
      !BN_mod_mul_montgomery(y.get(), y.get(), z.get(), mont.get(),
                             ctx.get()) ||
      !BN_mod_mul_montgomery(y.get(), y.get(), z.get(), mont.get(),
                             ctx.get()) ||
      !BN_mod_mul_montgomery(y.get(), y.get(), z.get(), mont.get(),
                             ctx.get()) ||
      !bn_copy_words(out->X, P384_LIMBS, x.get()) ||
      !bn_copy_words(out->Y, P384_LIMBS, y.get())) {
    return false;
  }
  return true;
}

testing::AssertionResult ExpectPointsEqual(const char *expected_expr,
                                           const char *actual_expr,
                                           const P384_POINT_AFFINE *expected,
                                           const P384_POINT *actual) {
  // There are multiple representations of the same `P384_POINT`, so convert to
  // `P384_POINT_AFFINE` and compare.
  P384_POINT_AFFINE affine;
  if (!PointToAffine(&affine, actual)) {
    return testing::AssertionFailure()
           << "Could not convert " << actual_expr << " to affine: ("
           << FieldElementToString(actual->X) << ", "
           << FieldElementToString(actual->Y) << ", "
           << FieldElementToString(actual->Z) << ")";
  }

  if (OPENSSL_memcmp(expected, &affine, sizeof(P384_POINT_AFFINE)) != 0) {
    return testing::AssertionFailure()
           << "Expected: (" << FieldElementToString(expected->X) << ", "
           << FieldElementToString(expected->Y) << ") (" << expected_expr
           << "; affine)\n"
           << "Actual:   (" << FieldElementToString(affine.X) << ", "
           << FieldElementToString(affine.Y) << ") (" << actual_expr << ")";
  }

  return testing::AssertionSuccess();
}

#define EXPECT_POINTS_EQUAL(a, b) EXPECT_PRED_FORMAT2(ExpectPointsEqual, a, b)

template <typename T>
using P384NistzImplTest = P384NistzSelectImplTest<T>;

TYPED_TEST_SUITE(P384NistzImplTest, P384NistzImpls, ImplTestNames);

template <typename Impl>
static void TestNegate(FileTest *t) {
  BN_ULONG a[P384_LIMBS], b[P384_LIMBS];
  ASSERT_TRUE(GetFieldElement(t, a, "A"));
  ASSERT_TRUE(GetFieldElement(t, b, "B"));

  // Test that -A = B.
  BN_ULONG ret[P384_LIMBS];
  Impl::neg(ret, a);
  EXPECT_FIELD_ELEMENTS_EQUAL(b, ret);

  OPENSSL_memcpy(ret, a, sizeof(ret));
  Impl::neg(ret, ret /* a */);
  EXPECT_FIELD_ELEMENTS_EQUAL(b, ret);

  // Test that -B = A.
  Impl::neg(ret, b);
  EXPECT_FIELD_ELEMENTS_EQUAL(a, ret);

  OPENSSL_memcpy(ret, b, sizeof(ret));
  Impl::neg(ret, ret /* b */);
  EXPECT_FIELD_ELEMENTS_EQUAL(a, ret);
}

template <typename Impl>
static void TestMulMont(FileTest *t) {
  BN_ULONG a[P384_LIMBS], b[P384_LIMBS], result[P384_LIMBS];
  ASSERT_TRUE(GetFieldElement(t, a, "A"));
  ASSERT_TRUE(GetFieldElement(t, b, "B"));
  ASSERT_TRUE(GetFieldElement(t, result, "Result"));

  BN_ULONG ret[P384_LIMBS];
  Impl::mul_mont(ret, a, b);
  EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

  Impl::mul_mont(ret, b, a);
  EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

  OPENSSL_memcpy(ret, a, sizeof(ret));
  Impl::mul_mont(ret, ret /* a */, b);
  EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

  OPENSSL_memcpy(ret, a, sizeof(ret));
  Impl::mul_mont(ret, b, ret);
  EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

  OPENSSL_memcpy(ret, b, sizeof(ret));
  Impl::mul_mont(ret, a, ret /* b */);
  EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

  OPENSSL_memcpy(ret, b, sizeof(ret));
  Impl::mul_mont(ret, ret /* b */, a);
  EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

  if (OPENSSL_memcmp(a, b, sizeof(a)) == 0) {
    Impl::sqr_mont(ret, a);
    EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);

    OPENSSL_memcpy(ret, a, sizeof(ret));
    Impl::sqr_mont(ret, ret /* a */);
    EXPECT_FIELD_ELEMENTS_EQUAL(result, ret);
  }
}

template <typename Impl>
void TestPointAdd(FileTest *t) {
  P384_POINT a, b;
  P384_POINT_AFFINE result;
  ASSERT_TRUE(GetFieldElement(t, a.X, "A.X"));
  ASSERT_TRUE(GetFieldElement(t, a.Y, "A.Y"));
  ASSERT_TRUE(GetFieldElement(t, a.Z, "A.Z"));
  ASSERT_TRUE(GetFieldElement(t, b.X, "B.X"));
  ASSERT_TRUE(GetFieldElement(t, b.Y, "B.Y"));
  ASSERT_TRUE(GetFieldElement(t, b.Z, "B.Z"));
  ASSERT_TRUE(GetFieldElement(t, result.X, "Result.X"));
  ASSERT_TRUE(GetFieldElement(t, result.Y, "Result.Y"));

  P384_POINT ret;
  Impl::point_add(&ret, &a, &b);
  EXPECT_POINTS_EQUAL(&result, &ret);

  Impl::point_add(&ret, &b, &a);
  EXPECT_POINTS_EQUAL(&result, &ret);

  OPENSSL_memcpy(&ret, &a, sizeof(ret));
  Impl::point_add(&ret, &ret /* a */, &b);
  EXPECT_POINTS_EQUAL(&result, &ret);

  OPENSSL_memcpy(&ret, &a, sizeof(ret));
  Impl::point_add(&ret, &b, &ret /* a */);
  EXPECT_POINTS_EQUAL(&result, &ret);

  OPENSSL_memcpy(&ret, &b, sizeof(ret));
  Impl::point_add(&ret, &a, &ret /* b */);
  EXPECT_POINTS_EQUAL(&result, &ret);

  OPENSSL_memcpy(&ret, &b, sizeof(ret));
  Impl::point_add(&ret, &ret /* b */, &a);
  EXPECT_POINTS_EQUAL(&result, &ret);

  P384_POINT_AFFINE a_affine, b_affine, infinity;
  OPENSSL_memset(&infinity, 0, sizeof(infinity));
  ASSERT_TRUE(PointToAffine(&a_affine, &a));
  ASSERT_TRUE(PointToAffine(&b_affine, &b));

  // ecp_nistz384_point_add_affine does not work when a == b unless doubling the
  // point at infinity.
  if (OPENSSL_memcmp(&a_affine, &b_affine, sizeof(a_affine)) != 0 ||
      OPENSSL_memcmp(&a_affine, &infinity, sizeof(a_affine)) == 0) {
    Impl::point_add_affine(&ret, &a, &b_affine);
    EXPECT_POINTS_EQUAL(&result, &ret);

    OPENSSL_memcpy(&ret, &a, sizeof(ret));
    Impl::point_add_affine(&ret, &ret /* a */, &b_affine);
    EXPECT_POINTS_EQUAL(&result, &ret);

    Impl::point_add_affine(&ret, &b, &a_affine);
    EXPECT_POINTS_EQUAL(&result, &ret);

    OPENSSL_memcpy(&ret, &b, sizeof(ret));
    Impl::point_add_affine(&ret, &ret /* b */, &a_affine);
    EXPECT_POINTS_EQUAL(&result, &ret);
  }

  if (OPENSSL_memcmp(&a, &b, sizeof(a)) == 0) {
    Impl::point_double(&ret, &a);
    EXPECT_POINTS_EQUAL(&result, &ret);

    ret = a;
    Impl::point_double(&ret, &ret /* a */);
    EXPECT_POINTS_EQUAL(&result, &ret);
  }
}

TYPED_TEST(P384NistzImplTest, TestVectors) {
  using Impl = TypeParam;
  return FileTestGTest("crypto/fipsmodule/ec/p384-nistz_tests.txt",
                       [&](FileTest *t) {
                         if (t->GetParameter() == "Negate") {
                           TestNegate<Impl>(t);
                         } else if (t->GetParameter() == "MulMont") {
                           TestMulMont<Impl>(t);
                         } else if (t->GetParameter() == "PointAdd") {
                           TestPointAdd<Impl>(t);
                         } else {
                           FAIL() << "Unknown test type:" << t->GetParameter();
                         }
                       });
}

// Instrument the functions covered in TestVectors for ABI checking.
TYPED_TEST(P384NistzImplTest, ABI) {
  BN_ULONG a[P384_LIMBS], b[P384_LIMBS], c[P384_LIMBS];
  OPENSSL_memset(a, 0x01, sizeof(a));
  // These functions are all branchless, so it is only necessary to
  // instrument one call each for ABI checking.
  CHECK_ABI(TypeParam::neg, b, a);
  CHECK_ABI(TypeParam::mul_mont, c, a, b);
  CHECK_ABI(TypeParam::sqr_mont, c, a);

  // Point addition has some special cases around infinity and doubling. Test
  // a few different scenarios.
  static const P384_POINT kA = {
      {TOBN(0x96a343ee, 0xbb8379a5), TOBN(0xb4bc2610, 0xfd913b5a),
       TOBN(0x6d14099c, 0x46eca5bd), TOBN(0x2f268f62, 0xe03b497a),
       TOBN(0xfe9f033d, 0xeefaa784), TOBN(0xe43c2cb2, 0x7d71ee6c)},
      {TOBN(0x6c5acc96, 0xfe08cf3b), TOBN(0x0e42dcd4, 0x3ad74745),
       TOBN(0xebbb5c3d, 0xcd269988), TOBN(0x01b94b1d, 0xceb8b81a),
       TOBN(0xef24beb7, 0xbc6c5dc7), TOBN(0x6a519006, 0x2f663516)},
      {TOBN(0xd4121bef, 0xa4e547f3), TOBN(0x2af9be67, 0x4e2f66c6),
       TOBN(0xd358339a, 0xf05538f2), TOBN(0x199b08e3, 0xf0630c0e),
       TOBN(0xd2bbe86a, 0xf83168f2), TOBN(0x622c7957, 0x212b3d0a)},
  };
  static const P384_POINT kB = {
      {TOBN(0xba4e1fe8, 0x44102e46), TOBN(0x9ed20b16, 0xc24625fb),
       TOBN(0x41ac2b81, 0xaab6c709), TOBN(0xcdbca6da, 0xec5eee41),
       TOBN(0xf5f7f6f8, 0xcc7e3dbc), TOBN(0xb8ea74e5, 0xc43397b2)},
      {TOBN(0x4f61c8c8, 0x3b6aacf4), TOBN(0x8dd34940, 0x8f1114f3),
       TOBN(0x57ab90d8, 0xf969b35d), TOBN(0xf181f591, 0x37599261),
       TOBN(0x42308767, 0x79bd5b19), TOBN(0x4f082e23, 0x2df873a1)},
      {TOBN(0x6561f764, 0x6006940d), TOBN(0x6b340014, 0x25c304e7),
       TOBN(0x501c47f6, 0x0dfa61f6), TOBN(0x390bbc3e, 0xdf5b5810),
       TOBN(0x7b690ef8, 0xe46250cb), TOBN(0x69643172, 0xe387054c)},
  };
  // This file represents Jacobian infinity as (*, *, 0).
  static const P384_POINT kInfinity = {
      {TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0)},
      {TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0)},
      {TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0)},
  };

  P384_POINT p;
  CHECK_ABI(TypeParam::point_add, &p, &kA, &kB);
  CHECK_ABI(TypeParam::point_add, &p, &kA, &kA);
  OPENSSL_memcpy(&p, &kA, sizeof(P384_POINT));
  TypeParam::neg(p.Y, p.Y);
  CHECK_ABI(TypeParam::point_add, &p, &kA, &p);  // A + -A
  CHECK_ABI(TypeParam::point_add, &p, &kA, &kInfinity);
  CHECK_ABI(TypeParam::point_add, &p, &kInfinity, &kA);
  CHECK_ABI(TypeParam::point_add, &p, &kInfinity, &kInfinity);
  CHECK_ABI(TypeParam::point_double, &p, &kA);
  CHECK_ABI(TypeParam::point_double, &p, &kInfinity);

  static const P384_POINT_AFFINE kC = {
      {TOBN(0x43beb810, 0x7d080698), TOBN(0x6be2d726, 0x4ed831b8),
       TOBN(0x56c76960, 0x8f536fd0), TOBN(0xa7a92ab4, 0xa1d24485),
       TOBN(0xd9823cbf, 0x1311e8eb), TOBN(0xc0f7c20d, 0x58a1c733)},
      {TOBN(0xa87c7ea1, 0x3a49859a), TOBN(0xc82df99f, 0x67cf8058),
       TOBN(0x0d01e745, 0xfb70c30f), TOBN(0xe6b526b0, 0xe8051d15),
       TOBN(0xa11abb13, 0x301fb678), TOBN(0x9ce8e225, 0x51fe9787)},
  };
  // This file represents affine infinity as (0, 0).
  static const P384_POINT_AFFINE kInfinityAffine = {
      {TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0)},
      {TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0), TOBN(0, 0)},
  };

  CHECK_ABI(TypeParam::point_add_affine, &p, &kA, &kC);
  CHECK_ABI(TypeParam::point_add_affine, &p, &kA, &kInfinityAffine);
  CHECK_ABI(TypeParam::point_add_affine, &p, &kInfinity, &kInfinityAffine);
  CHECK_ABI(TypeParam::point_add_affine, &p, &kInfinity, &kC);
}

// TODO(davidben): Replace the following tests with test vector files in
// ec_test.cc, rather than something specific to this curve implementation.

using Words = std::array<BN_ULONG, P384_LIMBS>;

void MakeInputs(const BIGNUM *modulus, std::vector<Words> &out) {
  out = {{}, {1}, {2}, {0, 1}, {0, 0, 0, 0, 0, BN_ULONG{1} << 63}};
  UniquePtr<BIGNUM> n(BN_dup(modulus));
  ASSERT_TRUE(n);
  for (int i = 0; i < 2; i++) {
    ASSERT_TRUE(BN_sub_word(n.get(), 1));
    ASSERT_TRUE(bn_copy_words(out.emplace_back().data(), P384_LIMBS, n.get()));
  }
  // Add deterministic pseudorandom values, so the tests are reproducible. The
  // P-384 field and group orders exceed 2^383, so one subtraction reduces them.
  uint64_t state = 0;
  auto next = [&] {
    // SplitMix64.
    uint64_t z = (state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
  };
  for (int i = 0; i < 16; i++) {
    Words &w = out.emplace_back();
    for (BN_ULONG &limb : w) {
      limb = next();
    }
    if (!bn_less_than_words(w.data(), modulus->d, P384_LIMBS)) {
      bn_sub_words(w.data(), w.data(), modulus->d, P384_LIMBS);
    }
  }
}

EC_SCALAR ToScalar(const Words &a) {
  EC_SCALAR ret = {};
  OPENSSL_memcpy(ret.words, a.data(), sizeof(Words));
  return ret;
}

TEST(P384_NistzTest, BoothWindows) {
  const EC_GROUP *group = EC_group_p384();
  ASSERT_EQ(group->meth, EC_GFp_nistz384_method());
  std::vector<Words> inputs;
  ASSERT_NO_FATAL_FAILURE(MakeInputs(&group->order.N, inputs));

  // Test both sides of a sign change, Booth windows and comb subtables
  // spanning bytes and limbs, and the carry at bit 384 when bit 383 is set.
  UniquePtr<BIGNUM> value(BN_new());
  ASSERT_TRUE(value);
  for (int bit : {1,   3,   4,   5,   6,   7,   8,   15,  16,  31,
                  32,  63,  64,  127, 128, 191, 192, 194, 195, 255,
                  256, 319, 320, 350, 351, 377, 378, 382, 383}) {
    BN_zero(value.get());
    ASSERT_TRUE(BN_set_bit(value.get(), bit));
    ASSERT_TRUE(BN_sub_word(value.get(), 1));
    for (int i = 0; i < 3; i++) {
      ASSERT_TRUE(
          bn_copy_words(inputs.emplace_back().data(), P384_LIMBS, value.get()));
      ASSERT_TRUE(BN_add_word(value.get(), 1));
    }
  }

  // Test around the folding threshold (N - 1) / 2 and near N.
  ASSERT_TRUE(BN_copy(value.get(), &group->order.N));
  ASSERT_TRUE(BN_rshift1(value.get(), value.get()));
  ASSERT_TRUE(BN_sub_word(value.get(), 2));
  for (int i = 0; i < 5; i++) {
    ASSERT_TRUE(
        bn_copy_words(inputs.emplace_back().data(), P384_LIMBS, value.get()));
    ASSERT_TRUE(BN_add_word(value.get(), 1));
  }
  ASSERT_TRUE(BN_copy(value.get(), &group->order.N));
  ASSERT_TRUE(BN_sub_word(value.get(), 4));
  for (int i = 0; i < 2; i++) {
    ASSERT_TRUE(
        bn_copy_words(inputs.emplace_back().data(), P384_LIMBS, value.get()));
    ASSERT_TRUE(BN_add_word(value.get(), 1));
  }

  const EC_SCALAR zero = {};
  const EC_SCALAR seven = {{7}};
  EC_JACOBIAN p;
  ec_GFp_mont_mul_base(group, &p, &seven);
  for (size_t i = 0; i < inputs.size(); i++) {
    SCOPED_TRACE(i);
    const EC_SCALAR s = ToScalar(inputs[i]);
    EC_SCALAR secret_s = s;
    CONSTTIME_SECRET(secret_s.words, sizeof(secret_s.words));

    EC_JACOBIAN base, arbitrary, expected, out;
    ec_GFp_mont_mul_base(group, &base, &s);
    ASSERT_TRUE(ec_point_mul_scalar_base(group, &out, &secret_s));
    CONSTTIME_DECLASSIFY(&out, sizeof(out));
    EXPECT_TRUE(ec_GFp_simple_points_equal(group, &base, &out));

    ec_GFp_mont_mul(group, &arbitrary, &p, &s);
    out = p;
    ASSERT_TRUE(ec_point_mul_scalar(group, &out, &out, &secret_s));
    CONSTTIME_DECLASSIFY(&out, sizeof(out));
    EXPECT_TRUE(ec_GFp_simple_points_equal(group, &arbitrary, &out));

    ec_GFp_mont_add(group, &expected, &base, &arbitrary);
    ASSERT_TRUE(ec_point_mul_scalar_public(group, &out, &s, &p, &s));
    EXPECT_TRUE(ec_GFp_simple_points_equal(group, &expected, &out));

    // Also test mul_public with one zero scalar.
    ASSERT_TRUE(ec_point_mul_scalar_public(group, &out, &zero, &p, &s));
    EXPECT_TRUE(ec_GFp_simple_points_equal(group, &arbitrary, &out));
    ASSERT_TRUE(ec_point_mul_scalar_public(group, &out, &s, &p, &zero));
    EXPECT_TRUE(ec_GFp_simple_points_equal(group, &base, &out));
  }
}

#endif

}  // namespace
BSSL_NAMESPACE_END
